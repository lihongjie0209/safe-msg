# Secure Relay

基于 Cloudflare Workers、SQLite Durable Objects 和 WebSocket Hibernation 的短生命周期密文消息中转 API。TypeScript / Hono / Zod，无外部数据库、服务器或消息队列。

API：`https://safe-message.lihongjie.cn`。健康检查 `/healthz`，协议版本 `/v1/version`。没有网页管理界面。

## 已实现

- 多 Workspace 隔离；每个 Workspace 一个 SQLite Durable Object。初始化凭据通过独立注册对象原子绑定一个 Workspace，不能被用来无限创建空间。初始化还需要所有者私钥持有证明。
- Ed25519 HTTP Message Signatures 固定协议、SHA-256 Content-Digest、时间窗、持久化 Nonce 防重放和设备限流。
- 设备配对、所有者签名授权、持钥激活、权限续期及设备撤销。
- 通道管理、密文发布、接收者独立投递、游标拉取、幂等发布及 ACK。
- 最长 300 秒消息 TTL、实时过期拦截和 Alarm 按需清理；全部 ACK 后逻辑删除密文。
- 30 秒一次性 WebSocket 票据、Hibernation Attachment、撤销关闭连接和断线补拉。
- 审计、配额和计数指标。日志不包含消息正文、票据或私钥。
- 配对时声明短信发送号码、短信签名、关键字规则；所有者签名绑定规则摘要，Android 在本地执行。
- 客户端 HPKE / X25519 / HKDF-SHA256 / ChaCha20-Poly1305 密钥封装与 XChaCha20-Poly1305 内容加密参考实现。

## 本地开发

需要 Node.js 24：

```sh
npm ci
npm run check
npm run dev
```

本地 `.dev.vars` 写入随机的 `BOOTSTRAP_TOKEN`；该文件已忽略，不要提交。Workers 模拟器和测试使用本地隔离存储，不会访问生产数据。测试凭据仅存在于测试配置中。

## 初始化自己的设备

```sh
npm run client -- keygen owner
passman run --env BOOTSTRAP_TOKEN=secure-relay/bootstrap#token -- node_modules/.bin/tsx clients/cli.ts init 'My Secure Relay'
npm run client -- request POST /v1/channels examples/channel.json
npm run client -- request GET /v1/devices
```

`keygen` 将设备私钥保存在本机 `.secrets/owner.json`（目录 0700 / 文件 0600），不覆盖已有文件。它是 CLI 参考存储，并非硬件密钥库。请自行安全备份；丢失所有者私钥没有服务端恢复后门。生产 Android 应使用 Keystore 保护私钥。

使用 `RELAY_SERVER`、`RELAY_WORKSPACE`、`RELAY_IDENTITY` 可指定服务地址、Workspace ID 和本地身份文件；前两个参数在 keygen 时写入身份配置。默认 Workspace ID 为 `primary`。

部署只安装中转服务及初始化 Secret，不替用户生成或持有所有者私钥，也不会自动消费初始化凭据。

## 文档

- [API / OpenAPI 3.1](docs/openapi.json)
- [加密、HTTP 签名、配对、WebSocket 协议](docs/protocol.md)
- [短信匹配规则及 Android 接入](docs/android.md)
- [部署、CI/CD、Secret、回滚与运维](docs/operations.md)
- [脱敏投递审计 v2](docs/delivery-audit.md)
- [安全测试与剩余风险](docs/security-report.md)
- [性能实测及验收范围](docs/performance-report.md)

协议的一个关键细节：发送者签名覆盖**全部接收者封装的摘要承诺**，消费者只收到自己的封装和全部承诺。这同时允许完整验证发送者签名和隔离其他设备的密钥封装。不要直接对裁剪后的 recipients 数组验证原始签名。见协议文档及 `clients/crypto.ts`。

消息删除属于应用层逻辑清理，不承诺 Cloudflare 备份或物理介质的即时擦除。第一阶段不提供前向保密。服务端完全失陷时仍可能泄露元数据、隐瞒撤销或拒绝服务，客户端必须维护可信所有者公钥及已知最大授权版本。
