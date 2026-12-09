# 部署与运维

## Cloudflare

仅使用 Workers、SQLite Durable Objects、按需 Alarms、Hibernation WebSocket、Workers Secret 和边缘限流绑定。注册对象只管理一次性初始化凭据与 Workspace 路由；每个业务 Workspace 独立一个对象。不需要 D1、KV、R2、Redis 或外部服务器。

`wrangler.toml` 配置 `safe-message.lihongjie.cn` Custom Domain，关闭 workers.dev。新部署通过 Wrangler migration 创建 Workspace 和 BootstrapRegistry SQLite 类。SQLite v1 迁移源为 `src/storage/schema.ts`，对应交付 SQL `src/storage/migrations/0001.sql`；构造时以事务检查 migrations 版本，只执行尚未执行的版本。v2 使用 `src/storage/schema-v2.ts` / `src/storage/migrations/0002.sql` 追加审计 metadata / 空拉取桶和 ACK 审计旁表，版本检查及 ALTER/CREATE 位于同一 SQLite 事务中。v1 文件未修改；已有 Workspace、设备、公钥、授权、消息及投递保持不变。以后升级应追加迁移并保持兼容，禁止修改已部署迁移假装回滚。不要手动删除线上 Durable Object namespace。

本地开发使用 `wrangler dev` 独立存储；Vitest 用 Miniflare 本地实例，与生产隔离。需要共享测试环境时复制配置，修改 Worker 名称和域名并创建独立 namespace 绑定和 Secrets，不能复用生产 namespace_id。

## Secrets

- `CLOUDFLARE_API_TOKEN`：只用于部署工具；不是运行时设备认证凭据。存放在 GitHub production Environment Secret。
- `BOOTSTRAP_TOKEN`：随机的一次性 Workspace 初始化凭据，同时存放于 Passman、GitHub production Environment Secret 及 Worker Secret；不进入 Git 或 Actions artifact。
- `CLOUDFLARE_ACCOUNT_ID`：GitHub Variable，非机密。

本机通过 `passman run` 注入凭据。Passman 引用是本机目录，不包含在源码中；用户已有的 Cloudflare 凭据用于部署。运行时凭据用 `secure-relay/bootstrap#token` 管理。不要通过 `wrangler tail`、HTTP 代理访问日志或浏览器调试日志记录 WebSocket ticket URL。

部署命令：

```sh
passman run --env CLOUDFLARE_API_TOKEN=cloudflare/home-lab#api_token --env BOOTSTRAP_TOKEN=secure-relay/bootstrap#token -- node scripts/deploy.mjs
node scripts/smoke.mjs
```

上面的 `scripts/deploy.mjs` 是显式初次部署 / Secret 同步工具，会从 stdin 写入 BOOTSTRAP_TOKEN，不应在仅更新现有生产代码时使用。日常 CI 只执行 Wrangler deploy，保留已经绑定的 Secrets，不读写 Owner 身份，不初始化 Workspace。所有者密钥须由客户端生成。

同一初始化凭据只能预留一个 Workspace。成功后不可再次初始化。新建第二个 Workspace 时，用新的随机 bootstrap Secret 更新 Passman、GitHub Environment 和 Worker 三处，再用新的 Workspace ID 初始化。已有设备继续使用各自签名密钥，不受 bootstrap 轮换影响。轮换必须显式协调对应安全存储；日常代码 CI 不再自动覆盖运行时 Secret。

## CI/CD

`.github/workflows/release.yml`：PR / main / 手动触发先执行锁定依赖安装、TypeScript 检查、Workers 运行时集成与安全测试、依赖审计、敏感信息扫描、OpenAPI 一致性检查和 Wrangler 构建。

`main` 分支通过检查后才进入 production Environment，仅部署代码并保留既有 Secret，随后检查健康 / 协议版本 / 匿名初始化拒绝。成功后自动创建 `v<package.version>-build.<run_number>` GitHub prerelease，发布记录绑定对应 Git commit。修改 package.json version 代表新的产品版本线；每次 main 部署有独立 build 编号。发布记录不包含设备密钥、消息或环境文件。

工作流只为部署作业授予 contents:write；PR 检查无部署 Secrets。部署步骤不执行 PR 提供的分支，使用 `main`；GitHub Actions 依赖固定到 commit SHA。任务串行执行，避免两个构建交错写生产配置。不在 fork PR 中注入凭据。GitHub 自带 GITHUB_TOKEN 负责发版，不需要存储个人 GitHub token。

## 回滚

先定位 GitHub 最近成功的部署 Release 和 Cloudflare deployments。可用 `npx wrangler deployments list` 检查版本，然后按 Wrangler 当前提示执行 `npx wrangler rollback <version-id>`。回滚代码不会回滚或物理删除 SQLite 业务数据，新增 migration 需要向后兼容；回滚前核对 Secret 绑定。也可以对 main 提交经过测试的 revert，让正常 CI 重部署。不要自动降级数据库、重置 namespace 或强制恢复消息备份。

## 监控和清理

`GET /v1/metrics` 使用签名并需要 audit:read，返回累计 API / 消息计数、待消费消息数与 WebSocket 在线数；API duration_ms 为累计耗时，不能直接当 P95。平台请求 / CPU / 延迟分布通过 Cloudflare Dashboard 观察。审计通过 `/v1/audit/events?cursor=<整数>` 每页最多100条，默认7天，可 PATCH Workspace.audit_days 为1..30。旧审计只含事件、时间、设备 ID；v2 新投递事件增加严格投影的公有路由与时间 metadata，详见 `docs/delivery-audit.md`，不记录请求体或业务内容。

Cloudflare 自动请求日志在配置中关闭，以避免采集含 ticket 的完整 URL。应用没有 console 消息内容日志。边缘限流按 IP 120次/分钟（地域近似）；DO 对已认证设备精确60次/分钟，匿名配对每个 Workspace 10次/分钟 / 最多20个暂存会话。

Alarm 按最早过期记录设置，无常驻轮询。消息每次读取实时判断 TTL，即使 Alarm 延迟也无法访问。所有 ACK 后密文立即逻辑删除；幂等摘要和回执只保留到原有效期后300秒；Nonce120秒、配对60秒、票据30秒。Cloudflare 平台备份仍可能保留历史密文，不承诺底层物理擦除。

产品要求的单设备60次/分钟与每 Workspace 10条/秒持续发布存在约束冲突：一个设备不能以10条/秒持续发布，多个设备也受各自限流及全局配额限制。本版本优先强制安全限制，不以关闭限流来声称达成该性能目标。


v2 回滚注意：新增 audit 列为可空，原 ack_receipts 保持三列；旧业务代码仍能操作原表，ACK 诊断通道信息位于独立 ack_audit_context，和原回执同 expires_at。不能撤销 v2 数据库迁移或重置 namespace。回滚旧代码期间旁表清理可能暂停，恢复 v2 代码后继续按到期时间清理；旁表不包含密文或密钥。
