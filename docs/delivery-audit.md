# 脱敏投递审计 v2

从部署 v2 代码并在对象首次唤醒应用迁移之后开始记录；**没有历史明细可以补录**。旧 `message.published` 只能证明服务接收过非重复发布，不能还原 channel、recipient、Consumer 拉取或 ACK。metrics 为 Workspace 累计值，不能代替特定窗口计数或证明某个 Consumer 收到验证码。

通过原有签名 GET `/v1/audit/events?cursor=<整数>` 查询，每页最多100行，仍要求现有 `audit:read`。不提供匿名入口，不新增 grant 或 Owner 签发权。原行字段 id、created_at、device_id、event 保持；新增事件有 JSON 对象 `metadata`，旧行省略它。created_at 是服务器记录事件的 UTC Unix 整数秒，不是短信时间，也不是毫秒。

| 固定事件 | device_id | metadata |
|---|---|---|
| `message.published` | Publisher | channel_id、message_id、信封原 created_at / expires_at、实际接收设备 recipient_ids（最多10） |
| `message.publish.duplicate` | Publisher | 同上；相同 Message ID / 摘要被接受为重复，**不代表再次创建投递** |
| `message.pulled` | Consumer | channel_id、count、messages（message_id / 原 created_at / expires_at） |
| `message.fetched` | Consumer | 同上，成功的单条 GET，count=1 |
| `message.acknowledged` | Consumer | channel_id、message_id、duplicate |
| `message.pull.empty` | Consumer | channel_id、count=0、messages=[]、poll_count、bucket_start、bucket_seconds=60、first_poll_at、last_poll_at |

publish 的行 created_at 是服务接收时间；metadata.created_at / expires_at 为信封生产时原值。二者可用于区分队列滞后与到达时剩余 TTL，但服务端不知道短信原始产生时间。recipient_ids 是接受的完整收件列表，不是推送连接列表，不推断 Consumer 已在线或已消费。

## 有界分块及空拉取

一次非空 pull 返回消息数量及游标完全不变，**审计**每行最多20个 message 时间对象。返回21..100条时，完整拆为多行，用新的公有 UUID batch_id、offset（0/20/40/60/80）、total_count 关联；count 为本行消息数。没有丢 ID 或静默截断。20条以内保持单行形状，不附 batch 字段。合法最大80字符 ID、整数时间、100行审计的 JSON 小于可信 Java RelayHttp 的1MiB上限；回归测试覆盖100条最长ID全量及100行总容量。没有扩大客户端上限，也不调整消息 API 大小限制。

空拉取**第一次立即插入可见行**。同一 Consumer+Channel+UTC分钟内后续空 pull 原地更新同一行的 poll_count 和 last_poll_at；count仍为0，created_at和first_poll_at保持首次请求时间。不同设备、通道或分钟有独立行，无丢弃采样。计数封顶1,000,000,000（远高于现有限流可达值），不引入每次轮询一条新日志。行按原审计保留期限由 Alarm 清理，唯一桶索引随行一起删除。

聚合行更新不会产生新 id：**仅按增量 cursor 看新行，会漏掉已有桶后续的 poll_count/last_poll_at 更新**。诊断应重读仍活跃的桶（从其首次行之前的 cursor 起），或在停止重试后重新扫描完整窗口。按 created_at 过滤也不能证明部分桶内没有轮询，应检查 `[first_poll_at,last_poll_at]` 是否与窗口重叠。跨边界桶的总次数不能当作窗口内精确次数；只能在其整个区间落在窗口内时归入该窗口，或标为重叠范围。缺少行可能来自部署前、保留过期、扫描不完整、权限拒绝或桶重读不足，**不能直接认定没有 poll**。

## ACK、兼容及隐私

每次成功 ACK 记录事件，重复成功请求标 duplicate=true，不改变原返回、投递状态、权限检查或幂等期限。v2 ACK 在独立 `ack_audit_context` 保留 channel_id，期限与原回执相同（原消息 expires_at+300），过期按 Alarm 清理。原 ack_receipts 三列保持不变，便于旧业务代码回滚。升级前留下的回执可能缺少通道，重复 ACK 明确记 channel_id=null、legacy_receipt=true，不伪造历史。

metadata 由固定字段投影生成，不展开原请求/信封。禁止短信内容、OTP、密文、wraps、nonce、原请求体、签名头、IP、UserAgent、URL/query、WebSocket票据及私钥。不启 Workers observability 或 tail。公开设备/通道/消息关系和时间也是元数据，应继续限制 audit:read 和保留期限。现有 v1 迁移不改写；v2 追加可空审计列、空桶索引及 ACK 审计旁表，不删除或回填历史业务数据。
