# Secure Relay v1 协议

所有时间为 Unix 秒，所有 JSON 协议对象按 RFC 8785 JCS 序列化。设备公钥为 32 字节原始 Ed25519 / X25519，二进制字段用无填充 Base64URL。HTTP Signature 和 Content-Digest 的 Structured Field 字节串使用标准有填充 Base64。算法固定，不支持客户端任意选择算法。服务端只接收 JSON 及密文；客户端签名、解密示例在 `clients/`。

## HTTP Message Signatures 固定 Profile

每次请求使用新的密码学随机 nonce；重试消息时保留原始信封及 message_id。所有受保护请求（包括 GET / DELETE）都必须有以下字段：

```
X-Workspace-ID: primary
X-Device-ID: owner
Content-Digest: sha-256=:BASE64_SHA256_EXACT_BODY:
Signature-Input: sig1=("@method" "@authority" "@path" "@query" "content-digest" "x-workspace-id" "x-device-id");created=UNIX;expires=UNIX;nonce="BASE64URL_RANDOM";keyid="key1";alg="ed25519"
Signature: sig1=:BASE64_ED25519_SIGNATURE:
```

签名基底由以下各行拼接，行之间一个 LF，无末尾 LF：

```
"@method": POST
"@authority": safe-message.lihongjie.cn
"@path": /v1/channels/sms-code/messages
"@query": ?
"content-digest": sha-256=:BASE64_SHA256_EXACT_BODY:
"x-workspace-id": primary
"x-device-id": owner
"@signature-params": ("@method" "@authority" "@path" "@query" "content-digest" "x-workspace-id" "x-device-id");created=UNIX;expires=UNIX;nonce="BASE64URL_RANDOM";keyid="key1";alg="ed25519"
```

这是 RFC 9421 的受限、明确的互操作 Profile，不是接受任意 Structured Fields 顺序和多签名组合的通用解析器。组件及参数顺序必须完全一致。Method 大写，authority 包含非默认端口，path 使用 URL 编码形式，query 包含 `?` 和原始参数顺序；没有查询参数时使用 `?`。空 body 使用空字节串的 SHA-256。JSON body 的摘要基于**实际发送字节**，不是重新序列化结果。

created 必须在服务端当前时间 ±30 秒以内；expires 不早于当前时间、不早于 created 且不晚于 created+30。nonce 为 16..128 个 Base64URL 字符，服务端保留 120 秒，设备 ID + nonce 唯一约束。签名验证后的 Nonce 插入为同步 SQL，校验和插入之间没有 await，防止并发重放。有效签名请求即使业务失败也消耗 Nonce；重试必须重新签名。关键业务多行写入使用 `transactionSync`；异步验签后重新读取设备状态和授权版本，防止验证过程中撤销或权限变更竞争。

参考：`clients/http.ts`、`src/security/crypto.ts` 和 `tests/relay.test.ts`。

## 初始化

`POST /v1/workspaces` 使用 `Authorization: Bearer <一次性初始化凭据>`，body 为 `{workspace_id?, name, owner, proof}`。owner 结构见 OpenAPI Device。proof 为所有者签名：

```json
{"action":"initialize","workspace_id":"primary","name":"My Secure Relay","owner":{"id":"owner","name":"owner","type":"CLI","key_id":"key1","signing_key":"...","encryption_key":"..."}}
```

服务端注册对象将同一凭据原子绑定一个 Workspace ID；即使并发请求也不能用于其他 Workspace。初始化成功后同一空间再次初始化返回 409。凭据预留但初始化失败时，可修正请求后对同一 Workspace 重试。新增 Workspace 需要运维人员轮换初始化 Secret；原有空间、设备及隔离对象不变。

## 配对和授权

1. 候选设备本地生成密钥及 32 字节随机 challenge，向 `/v1/pairings` 提交 device、challenge、proof。
2. proof 为候选设备签名 JCS `{action:"pair", workspace_id, device, challenge}`。可选 forwarding_policy 需要额外 policy_proof，签名 JCS `{action:"request-forwarding",workspace_id,challenge,forwarding_policy}`。先按 OpenAPI 应用规则默认空数组后签名。
3. 服务端返回 version、server、workspace_id、id、device 公钥、challenge、expires_at、pairing_token 和规则及摘要。二维码应包含这些公有身份字段、配对 ID 和过期时间；可以附带用于状态查询的短期 pairing_token，但绝不能包含私钥。该令牌只是查询 / complete 的辅助凭据，不具有批准能力。
4. 所有者通过二维码或独立可信渠道核验候选公钥、challenge 和规则摘要。不要只相信服务器返回的身份。扫码后可用 `X-Pairing-Token` + `X-Workspace-ID` 查询状态。
5. 所有者创建授权记录，version 为当前 Workspace 版本 +1，expires_at 最多未来 7 天，签名覆盖除 signature 外的完整 JCS。字段：version、workspace_id、device_id、signing_key、encryption_key、key_id、permissions、channels、expires_at，以及可选 forwarding_policy_digest。channels 是通道 ID 到权限列表的映射；全局 permissions 和通道 permissions **必须同时**包含所用权限。Owner 固有管理权限不依赖普通授权。普通设备所有权限默认拒绝。
6. 所有者签名 HTTPS `POST /v1/pairings/{id}/approve` 提交 `{authorization}`，服务端验证签名公钥为原始 Owner。配对规则摘要必须与授权摘要一致。
7. 候选设备可携带 `X-Workspace-ID` 与 `X-Pairing-Token` 轮询 `GET /v1/pairings/{id}`。返回保留原来的 id、status、expires_at 及可选规则字段；仅 `APPROVED` 状态额外包含完整 `authorization`（含 Owner signature），`PENDING` 不含该字段。候选设备独立验证已固定 Owner 公钥、候选身份和规则绑定、授权有效期及已知最大版本后，可直接计算持钥证明，无需手工回传第二张二维码。候选设备在原始 60 秒内向 `/complete` 提交 proof，签名 JCS `{action:"complete",workspace_id,pairing_id,challenge,authorization}`，并携带 pairing_token。只有最新的授权版本才能激活；并发其他授权推进版本后应重建配对。
8. 激活后配对会话删除，pairing_token 立即失效；再次 complete 返回 404。

状态查询不返回 pairing_token、token_hash 或任何私钥；authorization 内只有原有公钥、权限、期限、规则摘要和 Owner 签名。旧客户端可以忽略新增字段，手工授权 JSON / 回传二维码路径仍可用。查询和 approve 都不会延长配对的原始 expires_at：未过期会话缺失/错误令牌仍为 401 PAIRING_DENIED；会话过期、已完成删除或不存在仍为 404 NOT_FOUND。已完成的设备随后被撤销，不会恢复旧配对会话；原令牌仍不能查询或完成。

若其他 Owner 批准/撤销已推进全局授权版本，状态查询仍可返回原本 APPROVED 的公有授权，complete 仍按原规则返回 409 AUTHORIZATION_STALE；客户端应重建配对，不能修改签名授权中的 version。状态查询不承诺授权仍是最新版本，也不代替客户端的 Owner 验签或有效期检查。Publisher 的权限和原始 Owner 签发权不变：仅有发布权限的手机不能批准候选或自行签发授权。本扩展不解析已激活 Consumer 的 binding QR，也不解析业务端到端加密的 binding ACK JSON。

`GET /v1/devices` 返回设备、其公钥和签名授权历史。授权更新 / 续期通过 `PUT /v1/channels/{id}/permissions` 提交 `{authorization,forwarding_policy?}`，签名覆盖新版本、密钥、权限、有效期及规则摘要。它替换目标设备**完整**授权，包含所有通道权限，不能当作单通道增量。服务端不允许未签名权限或加密公钥更改。普通授权最长 7 天，到期后默认拒绝。PATCH 设备可提交 status=ACTIVE / SUSPENDED，状态变化时还需要 Owner 签名 `{action:"resume"或"suspend",workspace_id,device_id,version:当前版本+1}`。暂停关闭连接并保留尚未过期的待消费消息；恢复后原授权仍须有效。v1 未提供密钥轮换 / Owner 交接 API，需用新设备配对及撤销旧设备。

撤销：Owner 对 JCS `{action:"revoke",workspace_id,device_id,version:当前版本+1}` 签名，作为 DELETE `/v1/devices/{id}` 的 `{signature}` body。HTTPS 请求本身还需设备请求签名。不可撤销 Owner；删除 Workspace 用独立管理接口。撤销更新版本、清除待投递、清除票据、关闭现有连接。20 台设备限额按非 REVOKED 设备统计（包含 Owner、ACTIVE 和 SUSPENDED）；撤销后释放名额，但保留设备身份、公钥和授权记录，审计仍按配置期限保留。已撤销的设备 ID 永远不能重新配对，不删除记录来回收 ID。客户端必须持久化已知最大授权版本并独立验证所有者签名；授权版本只保证客户端拒绝**已知**回滚，无法防止服务器隐瞒未知的最新撤销。

## 端到端加密信封

固定套件：内容 XChaCha20-Poly1305（24 字节 nonce / 32 字节 DEK），HPKE RFC 9180 base mode，DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20Poly1305，套件标识精确为 `DHKEM(X25519,HKDF-SHA256)/HKDF-SHA256/ChaCha20Poly1305`。

固定内容 AAD 为以下对象的 UTF-8 JCS：version、message_id、workspace_id、channel_id、sender_id、sender_key_id、authorization_version、created_at、expires_at、algorithm。不得加入 ciphertext、nonce、recipients 或 signature。AEAD 自身认证 nonce，信封签名也绑定 nonce。

每个接收者的 HPKE info 为 JCS `{protocol:"secure-relay-dek-v1",message_id,device_id,key_id}` 的 UTF-8 字节，HPKE AAD 使用上述内容 AAD，明文为 DEK。输出 encapsulated_key 为 32 字节，wrapped_key 为 48 字节（32 字节 DEK + 16 字节认证标签）。所有接收者封装独立生成。

### 可裁剪接收者封装的签名

为避免向设备泄露其他设备的密钥封装，同时保持信封签名可验证：

1. 对 recipients 中每个完整元素计算 `Base64URL(SHA-256(JCS(recipient)))`。
2. 按原数组顺序生成承诺数组 `[{device_id,digest}, ...]`。顺序也是签名的一部分；不得重新排序。
3. 复制完整信封，去除 signature，将 recipients 替换为承诺数组。发送者对该 JCS 签名。
4. 发布时发送完整 recipients，服务端计算承诺并验证签名。拉取时只返回当前设备的 recipients 元素，同时额外返回 recipient_commitments 数组（包含全部承诺）。其他接收者封装不返回。
5. 消费端用 recipient_commitments 替代 recipients、去除 recipient_commitments / signature 后验证发送者签名；再计算自身封装摘要与对应承诺比较，成功后才能解封 DEK。

承诺暴露接收设备 ID 和不可逆摘要等元数据，这属于已声明的元数据边界。客户端必须从本地可信所有者公钥验证发送者及接收者授权，检查授权有效期、通道权限、密钥 ID 和单调版本。`clients/crypto.ts` 只接受已验证的可信发送者公钥；调用方负责授权链、来源白名单和重放状态的持久化。

拉取并不 ACK；客户端先验签、验证接收者及版本和过期时间、解密、执行业务且本地记录 message_id，再 ACK。多设备独立 ACK；全部 ACK 或撤销后删除密文。ACK 回执与幂等摘要额外保留至原消息过期后 300 秒，只含标识 / 摘要，无密钥和密文；超期消息不能重新发布或延长。

## WebSocket

先经签名 POST `/v1/events/tickets` 获取 30 秒单次 ticket。浏览器连接 `wss://safe-message.lihongjie.cn/v1/events/ws?workspace_id=primary&ticket=...`，可附 `channels=a,b` 过滤通道；未指定表示全部已授权通道。最多 3 个连接 / 设备，最多 3 张未过期票据。不要将连接 URL 写到客户端日志，反向代理也应禁记 query。

连接通过 `acceptWebSocket` 和 Attachment 保存身份及通道，无后台保活循环。每次推送重新检查 ACTIVE 和当前通道权限，休眠恢复后同样检查。协议是服务端单向推送；客户端数据帧会收到 server.error 并关闭连接，不支持数据帧内鉴权或发布消息。业务无需应用层高频心跳。

事件 JSON 为 `{type,...元数据}`：message.available / message.expired（message_id、channel_id）；device.revoked（device_id，随后关闭）；channel.updated（channel_id）；authorization.updated（authorization_version）；server.error（code）。无业务明文、完整密文或密钥封装。事件可能重复或错过，连接恢复后必须 HTTPS 补拉未 ACK 消息，不能依赖通知作为可靠存储。


### 永久设备授权

Owner 签名的设备授权 `expires_at = 0` 表示无自动到期；仍检查签名、固定 Owner、版本、设备密钥、权限、规则摘要以及撤销/停用状态。有限授权默认七天且继续保留原上限。此约定仅适用于设备授权，不适用于短信、请求签名、配对票据或绑定二维码；绑定二维码最长仍为 120 秒。升级所有客户端后才可签发永久授权，旧客户端会拒绝该授权。更新授权保留原设备密钥和转发规则，不自动重置绑定。
