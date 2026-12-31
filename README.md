# imtree — 用即时通讯的用户模型转发资源的自建后端

imtree 是一个自建、邀请制的「会话式资源转发」系统后端：用即时通讯的账号与私聊/群关系做身份和授权层，把局域网主机上的服务（SSH、数据库、Jellyfin、Ollama、游戏服、WebDAV 目录等）以出站隧道接入，再按需转发给某个人、某个群或一次性二维码接收者。服务始终跑在资源所在的机器上，不需要公网 IP，也不需要在路由器上开端口。

- 客户端与在线演示：[ikuntar/imtree-frontend](https://github.com/ikuntar/imtree-frontend)（离线演示：<https://ikuntar.github.io/imtree-frontend/>）
- 当前阶段：后端可运行，消息 / 云盘 / 服务转发三条链路均有端到端测试；Web、Windows 桌面壳与 Android 壳可用。
- 协议与 HTTP 契约见 `docs/`（`PROTOCOL.md` / `API.md` / `ERRORS.md` 等）。

## 适用场景

- **家庭实验室 / 自托管服务**：把 NAS 或小主机上的 Home Assistant、Jellyfin、Ollama、Immich 等按需映射给手机 / 电脑，不必为每个服务配置路由器端口映射或 DDNS。
- **小团队共享内网工具**：把公司 / 工作室的 Git、Grafana、内部后台、测试环境按群授权给同事；入群生效、退群立即失效。
- **开发与调试**：把本地数据库、Jupyter、Webhook / 回调、游戏服临时分享给同事或朋友，对方客户端本地端口就是入口。
- **临时支援与运维**：用一次性二维码临时分享 SSH / RDP 给协助者，到期自动失效，不需要新建账号或改防火墙。
- **没有公网 IP 的受限网络**：节点只主动出站连接，适合家庭宽带、校园网、公司内网。

## 核心模型

- **资源节点**：`imtree-node`（或 imtreed 内置节点）在局域网主机上运行，主动出站连接云端 `node_addr`（mTLS + yamux 隧道），注册本机服务与共享目录；节点身份=证书，资源属主是真实账号。
- **授权对象**：属主把 `svc:...` / `share:...` 授权给个人（`user:`，默认 2 小时）、群 / 会话（`conv:`，长期有效；入群生效、退群立即失效）、agent，或签一次性临时分享；撤销、退群、解散会话都会级联失效并写审计。
- **转发数据面**：云网关只做鉴权 + 限速 + 管道透传（不解析内层协议）；客户端用 `STREAM_OPEN` 或 `/proxy/<service_id>/...` 访问；桌面 / Android 引擎按需把服务映射到本机 `127.0.0.1:<port>`，服务协议支持 HTTP / TCP / UDP；共享目录走 WebDAV 直读节点，不落云盘。
- **临时分享 / 仅转发**：`temp_shares` + 一次性 ticket（二维码 / 链接）；接收方 App 只兑换该服务的短时 token 并做单服务转发，不登录聊天账号、不写 grants。
- **局部性**：同局域网优先走 LAN 节点转发（`node.lan_relay`，云端鉴权、数据不过云），失败自动回落云端 relay；跨网走云端流式转发。

## 在线体验

- 纯前端离线演示：<https://ikuntar.github.io/imtree-frontend/>（示例数据，不连接后端；服务页点「连接 / 打开」可看 `127.0.0.1:<端口>` 映射模型）
- 前端仓库：[ikuntar/imtree-frontend](https://github.com/ikuntar/imtree-frontend)

## 目录

- [适用场景](#适用场景)
- [核心模型](#核心模型)
- [在线体验](#在线体验)
- [功能清单](#功能清单)
- [1. 构建](#1-构建)
- [2. 配置(config.json)](#2-配置configjson)
- [3. 启动](#3-启动)
- [4. 首个管理员与邀请 → 登录](#4-首个管理员与邀请--登录)
- [5. 部署(systemd + DDL)](#5-部署systemd--ddl)
- [6. 文档索引](#6-文档索引)
- [许可证](#许可证)

## 功能清单

- **服务转发（核心）**：局域网节点出站 yamux 隧道接入；`STREAM_OPEN` 或 `GET /proxy/<service_id>/...` 七层代理；授权 = 属主 / 显式 grant / **服务绑群（`bind_conv`）** / 会话分享（`conv:` principal）/ 共享目录会话 ACL。同机部署可在 `config.json` 的 `node` 节启用**内置资源节点**（imtreed 进程内跑节点，自动签发节点证书、资源属主落真实账号，免单独 `imtree-node`/`node.json`）；远程局域网主机仍用独立 `imtree-node`。
- **临时分享与仅转发**：`temp_shares` / `temp_sessions` 单服务短时授权 + 一次性 ticket（二维码 / 链接）；接收方 App 只转发该服务，不登录聊天账号、不写 grants；撤销 / 到期 / 停用用户 / 解散群级联失效。
- **资源生命周期**：资源（服务、共享目录）归属主，授权是带 `exp` / `revoked` 的策略行（`principal=user|agent|conv`），会话里的卡片只是引用；删会话只删引用；群授权按成员资格动态判定，解散会话显式撤销并进审计。
- **共享目录**：WebDAV 挂载（DAV Class 1 + Range + ETag，不实现锁）；节点目录直读不落云盘，大文件（>100MiB）走共享目录。
- **消息**：WS/裸 TCP 同一帧协议；会话内 `seq` 单调、`client_msg_id` 30 天幂等、断线补拉、已读游标（含对端已读）、群名；**消息不可编辑**（发送后仅可撤回）；撤回=作者 120 秒内或管理员（墓碑原地改写）。
- **云盘**：initiate → 分片 PUT → complete（整体 sha256）→ ready/linked；断点续传、hold 续命、GC、两档缩略图（256/1024 JPEG）。
- **邀请制账号**：首管理员离线自举 → 管理员签发邀请码 → 成员核销建号；无公开注册。
- **控制面 HTTP**：会话列表（未读 / 对端已读 / 群名）、用户查找、自助建私聊（幂等）/ 建群、自助签发 L1、登出、CORS 白名单；独立域名前端直连即可。
- **引擎公共包**：`pkg/imtreeclient`（桌面壳 / 安卓 / Linux 复用）——L1 登录、运行期端口映射、直传短路、WebDAV 挂载、状态持久化（重启免新 L1）、结构化事件、`imtree-cli daemon` 守护模式（unix socket / Windows 命名管道）。
- **账号安全**：L2 access 2h + refresh 7d 滑动轮换；改密全端下线；设备列表 / 单设备吊销；argon2id 口令；TLS 1.3（客户端 pin 根 CA SPKI）。
- **运维**：分项令牌桶限速、磁盘水位四档（90% 云盘写保护 / 96% 只读）、审计哈希链、每日 `VACUUM INTO` 冷备 + manifest、WAL checkpoint / integrity_check。

## 1. 构建

依赖:**Go 1.26+**、CGO 与 C 编译器(mattn/go-sqlite3 是 cgo 实现;Debian/Ubuntu 装 `build-essential`)。

```bash
# 只构建云节点守护进程(推荐显式 -o,go build ./... 不会留下可执行文件)
CGO_ENABLED=1 go build -trimpath -o bin/imtreed ./cmd/imtreed

# 或者走 Makefile(带 sqlite_fts5 tag,见下;make build 只做全包编译校验,
# 产物仍用上面的 -o 命令生成)
make build
```

其它入口(均为纯 Go,可 `CGO_ENABLED=0` 交叉编译;`make release` 一次性产出 3×5 平台矩阵):

```bash
go build -o bin/imtree-cli     ./cmd/imtree-cli      # 小客户端
go build -o bin/imtree-node    ./cmd/imtree-node     # 局域网资源节点
go build -o bin/imtree-certgen ./cmd/imtree-certgen  # 证书/密钥工具
```

**关于 `sqlite_fts5` tag(L-2 实测结论)**:Makefile 仍写 `-tags sqlite_fts5`,但 2026-10-19 的独立审计实测(见 `docs/audit-20261019/AUDIT-20261019.md` L-2)**不带该 tag 也能正常构建、启动并创建 FTS5 表/触发器**(go-sqlite3 v1.14.24 的默认构建已含 FTS5)。因此 quickstart 不要求 tag;仅当你的环境确实报 `store: 执行 DDL ... no such module: fts5` 时,再加 `-tags sqlite_fts5`(Makefile 保留 tag 属兼容性保守写法,不是运行必需)。

运行期**首次建库(空库)时**还必须有 DDL 文件:`db/schema.sql` **和** `db/schema_fts5.sql`。只拷二进制、不拷 `db/` 会在空库首启时报:

```
store: 读 DDL db/schema.sql: no such file or directory
```

这是审计 M-1 的实测失败根因,部署见 §5。

## 2. 配置(config.json)

加载顺序:**内置默认值 → JSON 文件覆盖 → 少量环境变量覆盖**。

- `-config <path>` 指定文件;不传时读 `<data_dir>/config.json`;都没有则全用默认值。
- 文件只需写要覆盖的字段;解析开启 `DisallowUnknownFields`——**拼错字段名会直接启动失败**,不会静默忽略。
- `Duration` 字段可写字符串(Go duration 语法:`"2h"`、`"720h"`、`"15m"`;**不支持 `"7d"`**)或数字(秒)。
- 大小字段单位是字节。

最小可用样例(生产):

```json
{
  "listen_addr": "0.0.0.0:8443",
  "data_dir": "/var/lib/imtree",
  "schema_dir": "/usr/local/share/imtree/db",
  "max_conns": 1024,
  "per_ip_conns": 64,
  "shutdown_timeout": "15s",
  "disk": {
    "warn_percent": 75,
    "predict_alert_pct": 85,
    "write_protect_pct": 90,
    "emergency_pct": 96,
    "free_warn_bytes": 4294967296,
    "free_protect_bytes": 2147483648,
    "free_emergency_bytes": 1073741824
  },
  "files": {
    "max_file_size_bytes": 104857600,
    "hard_cap_bytes": 4294967296,
    "user_quota_bytes": 2147483648,
    "chunk_size_bytes": 8388608,
    "gc_ready_grace": "48h",
    "gc_hold_duration": "720h",
    "tombstone_retention": "720h",
    "upload_grace_hours": 24,
    "ready_grace_hours": 48,
    "gc_tick_seconds": 3600
  },
  "tokens": {
    "access_ttl": "2h",
    "refresh_ttl": "168h",
    "refresh_force_relogin": "720h",
    "l1_min_ttl": "15m",
    "l1_max_ttl": "2h",
    "agent_max_ttl": "1h",
    "invite_ttl": "168h",
    "idempotency_window": "720h"
  },
  "messages": {
    "body_max_runes": 4000,
    "attachments_max": 8,
    "total_max_bytes": 65536,
    "sync_fast_window": 200,
    "sync_batch_size": 500
  },
  "pki": {
    "root_validity": "87600h",
    "leaf_validity_days": 397,
    "renew_before": "720h",
    "token_key_overlap": "168h"
  },
  "db": {
    "filename": "imtree.db",
    "journal_size_limit_bytes": 67108864,
    "busy_timeout_ms": 5000,
    "read_pool_size": 8,
    "checkpoint_interval": "24h"
  },
  "bw_limit": { "node_bulk_bps": 10485760 },
  "backup": { "every_hours": 24, "keep_copies": 7 }
}
```

### 2.1 顶层字段

| 字段 | 默认 | 含义 |
|---|---|---|
| `listen_addr` | `127.0.0.1:8443` | HTTP/WS 的 TLS 监听地址。**默认只绑回环**;对外服务必须显式改成 `0.0.0.0:8443` 或具体网卡 IP,不要依赖默认值暴露公网。 |
| `frame_addr` | `127.0.0.1:8444` | 帧协议裸 TCP(TLS)监听地址。**默认只绑回环**;可通过 `config.json` 或 `IMTREE_FRAME_ADDR` 覆盖。 |
| `node_addr` | `127.0.0.1:8445` | 节点隧道 mTLS 监听地址。**默认只绑回环**;可通过 `config.json` 或 `IMTREE_NODE_ADDR` 覆盖。 |
| `data_dir` | `/var/lib/imtree` | 数据根:`imtree.db`、`blobs/`、`thumbs/`、`pki/`、`backups/` 都在其下;运行用户必须可写。 |
| `schema_dir` | `""` | DDL 目录(须同时含 `schema.sql` 与 `schema_fts5.sql`,**空库首次建库时读取**;已有库 `PRAGMA user_version>0` 会跳过建表)。空值:store 默认按 `<cwd>/db` 读取;启动前还会探测 `<cwd>/schema.sql`(旧布局兼容),若 `<二进制目录>/db/schema.sql` 存在则优先改用它。生产建议写绝对路径,别依赖 CWD。 |
| `max_conns` | `1024` | 每个监听面(WS / 帧 TCP)各自的并发连接上限;`0`=不限。 |
| `per_ip_conns` | `64` | 每个监听面上每远端 IP 的并发连接上限;`0`=不限。 |
| `shutdown_timeout` | `15s` | 收到 SIGINT/SIGTERM 后优雅退出的总预算。 |

`frame_addr`(默认 `127.0.0.1:8444`,帧 TCP)与 `node_addr`(默认 `127.0.0.1:8445`,节点 mTLS 隧道)同样默认仅绑回环,可在 `config.json` 中配置或用环境变量 `IMTREE_FRAME_ADDR` / `IMTREE_NODE_ADDR` 覆盖。

### 2.2 磁盘水位 `disk`

四档阈值必须严格递增且最高 ≤100(默认 75 < 85 < 90 < 96,否则 `Validate` 拒绝启动)。百分比与剩余空间是"或"关系。

| 字段 | 默认 | 含义 |
|---|---|---|
| `warn_percent` | 75 | 提示档,只记日志。 |
| `predict_alert_pct` | 85 | 预测告警档;`free_warn_bytes`(默认 4GiB)并联触发。 |
| `write_protect_pct` | 90 | 云盘写保护:`initiate` / 分片 PUT 返回 507 `ERR_STORAGE_FULL`;`free_protect_bytes`(2GiB)并联触发。消息写入不受影响。 |
| `emergency_pct` | 96 | 紧急只读档;`free_emergency_bytes`(1GiB)并联触发。 |
| `free_warn_bytes` | 4294967296 | 85% 档的剩余空间并联条件。 |
| `free_protect_bytes` | 2147483648 | 90% 档的剩余空间并联条件。 |
| `free_emergency_bytes` | 1073741824 | 96% 档的剩余空间并联条件。 |

监控每 5 分钟采样一次;水位只约束云盘写路径,**"消息写入永不拒"**。

### 2.3 文件 `files`

| 字段 | 默认 | 含义 |
|---|---|---|
| `max_file_size_bytes` | 104857600(100MiB) | 单文件应用层上限,超过即 413。 |
| `hard_cap_bytes` | 4294967296(4GiB) | 绝对硬顶;超过引导走共享目录流式读。 |
| `user_quota_bytes` | 2147483648(2GiB) | 每用户云盘配额(含 uploading 中的文件)。 |
| `chunk_size_bytes` | 8388608(8MiB) | 默认分片大小;合法范围 1MiB–64MiB。客户端可在 initiate 请求更小片,单会话片长会落库并在 complete 复用。 |
| `gc_ready_grace` | `48h` | `ready ∧ 引用 0` 超过该时长被 GC。 |
| `gc_hold_duration` | `720h`(30 天) | hold 续命时长,与幂等窗对齐。 |
| `tombstone_retention` | `720h` | 删除墓碑保留期,之后物理删。 |
| `upload_grace_hours` | 24 | `uploading` 超过该小时数归 GC。 |
| `ready_grace_hours` | 48 | `gc_ready_grace` 的整数小时写法;前者优先,两者默认等价。 |
| `gc_tick_seconds` | 3600 | GC 扫描周期。 |

后三项(`upload_grace_hours` / `ready_grace_hours` / `gc_tick_seconds`)是审计 E-5C 从代码常量收敛出的配置项,`0`=使用默认,负值被拒。

### 2.4 凭证与 PKI `tokens` / `pki`

| 字段 | 默认 | 含义 |
|---|---|---|
| `tokens.access_ttl` | `2h` | L2 access token 有效期。 |
| `tokens.refresh_ttl` | `168h`(7 天) | refresh 滑动续期窗口;每次使用轮换,旧值立即失效。 |
| `tokens.refresh_force_relogin` | `720h`(30 天) | 累计强制重新登录上限。 |
| `tokens.l1_min_ttl` / `l1_max_ttl` | `15m` / `2h` | L1 一次性核销码的夹取边界。 |
| `tokens.agent_max_ttl` | `1h` | agent 凭证上限。 |
| `tokens.invite_ttl` | `168h` | 邀请码有效期。 |
| `tokens.idempotency_window` | `720h` | `client_msg_id` 幂等窗。 |
| `pki.root_validity` | `87600h`(10 年) | 根 CA 有效期。 |
| `pki.leaf_validity_days` | 397 | 叶证书有效期上限。 |
| `pki.renew_before` | `720h` | 到期前换发窗口。 |
| `pki.token_key_overlap` | `168h` | 验签双密钥重叠期(配置默认 168h;当前启动装配使用 24h 环,见 `cmd/imtreed/main.go`)。 |

根 CA 首次启动时在 `<data_dir>/pki/` 自签生成(私钥 0600);客户端应 pin 根 CA 的 SPKI SHA-256,而不是叶证书。

### 2.5 消息、数据库、带宽、备份

| 字段 | 默认 | 含义 |
|---|---|---|
| `messages.body_max_runes` | 4000 | 正文 rune 上限,超长拒收不拆分。 |
| `messages.attachments_max` | 8 | 单条消息附件上限。 |
| `messages.total_max_bytes` | 65536 | 整条消息落库上限。 |
| `messages.sync_fast_window` | 200 | 快速同步档条数。 |
| `messages.sync_batch_size` | 500 | 全量档分批条数。 |
| `db.filename` | `imtree.db` | 相对 `data_dir` 的库文件名。 |
| `db.journal_size_limit_bytes` | 67108864(64MiB) | WAL journal size limit。 |
| `db.busy_timeout_ms` | 5000 | SQLite busy timeout。 |
| `db.read_pool_size` | 8 | 读连接池上限;写侧恒为 1(单写队列)。 |
| `db.checkpoint_interval` | `24h` | 预留字段;当前实现固定每日 `wal_checkpoint(TRUNCATE)`。 |
| `bw_limit.node_bulk_bps` | 10485760(10MiB/s) | L3 节点 bulk 出口速率,应设为**出口标称带宽 × 80%**;默认值只是 100Mbps 出口的示例,上线前必须按实际带宽重算。`0`=该档不限速。 |
| `backup.every_hours` | 24 | `VACUUM INTO` 冷备周期。 |
| `backup.keep_copies` | 7 | 本地滚动保留份数。 |

### 2.6 内置资源节点 `node`

同机部署(云节点与资源在同一台机器)可不跑独立 `imtree-node`:在 `config.json` 写 `node` 节,imtreed 在进程内启动 `noded.NodeCore`,**自动签发节点客户端证书(CN=node.id)并经本机 `node_addr`(:8445)走 mTLS + 标准 `SVC_REG` 注册**,复用 `internal/noded`、`internal/services` 与 `internal/sharewebdav`。默认关闭(`enabled=false`)。**节点身份=证书,不是账号**:服务/共享归属由 `owner` 指向的真实账号决定。远程局域网主机仍用独立 `imtree-node` + `node.json`(独立节点边界不变)。

```json
"node": {
  "enabled": true,
  "id": "embedded",
  "owner": "u-admin",
  "services": { "node:echo": "127.0.0.1:9000" },
  "shares": [ { "name": "docs", "path": "/srv/docs" } ],
  "webdav": { "root": "/srv/dav", "addr": "127.0.0.1:0", "read_only": false }
}
```

| 字段 | 默认 | 含义 |
|---|---|---|
| `enabled` | `false` | 是否在 imtreed 进程内启动内置资源节点。 |
| `id` | `embedded` | 节点 ID(1..64 字符,`[A-Za-z0-9._-]`);进客户端证书 CN 与 SVC_REG.node_id。 |
| `owner` | 空 | 资源属主**真实账号**(用户 id 或用户名;1..128 字符)。留空取库内首个活跃 admin;不存在/已停用启动报错。服务/共享归属落该账号(`services.registered_by` / `shares.owner_id` / `nodes.owner_id`)。 |
| `services` | 空 | `service_id → 本地 host:port` 静态服务映射;本地服务需自行监听该地址。 |
| `svc_lan_map` | 空 | 按服务 opt-in 同局域网直传地址;`{"node:echo":"192.168.1.10:9000"}` 才通告 `direct_hint=lan`,不配=恒 `relay`。 |
| `svc_binds` | 空 | 服务绑群(`service_id → conv_id`,v1.1 可选字段 `bind_conv`),空=不绑会话。 |
| `shares` | 空 | 共享目录元数据声明(`name` 必填、`path`、`bind_conv`);空数组=不声明。 |
| `webdav.root` | 空 | 非空则额外在本地起内置 WebDAV 并自动注册 `node:webdav`(服务清单/共享目录文件访问由它提供)。 |
| `webdav.addr` | `127.0.0.1:0` | WebDAV 监听地址;默认仅回环、内核分配端口。 |
| `webdav.read_only` | `false` | WebDAV 只读模式。 |
| `webdav.allow_nonloopback` | `false` | 允许 WebDAV 绑非回环地址。**WebDAV 服务自身零鉴权**(访问控制在上层流平面),非回环绑定必须显式开启且风险自担(与 `imtree-node` 同边界)。 |
| `lan_relay` | 空 | 可选 LAN 节点转发入口(2026-12-24):`{ "enabled": true, "listen": "0.0.0.0:19445", "advertise": "192.168.1.10:19445" }`;默认关闭。启用时节点自动签发 ServerAuth-only 证书(CN/DNS=node.id),客户端同网时优先经此转发、云端仍鉴权(一次性 ticket 15s),失败回落 relay;服务无需暴露 LAN 端口 |

同局域网转发注意:
- 默认 `direct_hint=relay`:客户端经云端网关中继;内嵌节点与云同机时中继只多一段本机回环,不绕公网。
- 推荐 opt-in **LAN 节点转发**(`node.lan_relay`,默认关闭):客户端本地映射的 TCP 连接先向云端 `STREAM_OPEN(lan_relay=true)` 鉴权取一次性 ticket,再直连节点 LAN 入口做 TLS1.3 + ticket 握手;节点经已有 mTLS 控制隧道向云端核验后转发 `services[service_id]`,数据不过云、服务可继续只绑回环;失败自动回落云端 relay(不迁移已开始流)。节点入口需显式配置 `listen`/`advertise`(独立节点另需 `cert`/`key`,可用 `imtree-certgen -server` 签发),测试/协议见 docs/PROTOCOL.md §6.4。
- 要同局域网直传必须同时满足:① 本地服务**真的监听**客户端可达的 LAN 地址(WebDAV 需 `allow_nonloopback=true` + 非回环 `addr`,直传建议用固定端口而非 `:0`);② `svc_lan_map` 填该地址。否则客户端直传失败会按协议自动回落 `relay`(用户无感,只多一点中继开销)。
- 内置节点仍是独立节点身份/隧道(不直写云端注册表),`nodes.tunnel_status`、心跳离线、节点级限速、属主归属与审计语义与独立 `imtree-node` 完全一致。
- 服务/共享跟随 `owner` 真实账号:要在 `/v1/services` 看到/使用这些服务,用属主账号登录,配 `svc_binds` 绑到会话,或把 `owner` 改为自己的账号后重启。不存在“节点账号/节点口令”,也无需在 `config.json` 写口令。
- 独立 `imtree-node` 同理:`-owner` / `IMTREE_NODE_OWNER` / `node.json` 的 `owner` 必填(真实账号 id 或用户名),认证走节点证书 `AUTH(method=node_cert,device_id=node:<证书CN>)`;旧的 `-user`/`-pass`/`IMTREE_NODE_USER`/`IMTREE_NODE_PASS` 已移除。

### 2.7 环境变量

| 变量 | 作用 |
|---|---|
| `IMTREE_DATA_DIR` | 覆盖 `data_dir`;同时决定隐式 `config.json` 的查找位置。 |
| `IMTREE_LISTEN_ADDR` | 覆盖 `listen_addr`。 |
| `IMTREE_FRAME_ADDR` | 覆盖 `frame_addr`(帧 TCP 监听,默认 `127.0.0.1:8444`)。 |
| `IMTREE_NODE_ADDR` | 覆盖 `node_addr`(节点隧道 mTLS 监听,默认 `127.0.0.1:8445`)。 |
| `IMTREE_LIMIT_CONN` / `_MSG` / `_LOGIN` / `_HTTP` | 覆盖对应限速档的容量与速率(每分钟,`0`=不覆盖);用于压测,生产保持默认。 |

默认限速:登录 10/小时(同键连续失败 5 次冷却 15 分钟)、消息 30/分钟、上传会话 10/分钟、建连 5/分钟、HTTP 端点 240/分钟。

## 3. 启动

```bash
# 前台启动(默认读 /var/lib/imtree/config.json;首次会在 data_dir 下建库与 PKI)
./bin/imtreed -config /var/lib/imtree/config.json
```

启动成功后监听:

| 端口 | 用途 |
|---|---|
| `8443/tcp` | HTTPS:控制面 REST `/v1/*`、云盘 `/files/*`、七层代理 `/proxy/*`、WS `/ws`、`/healthz` |
| `8444/tcp` | 帧协议裸 TCP(TLS,首字节 `0x49` 协商) |
| `8445/tcp` | 节点隧道(mTLS + yamux,节点证书必须由本实例根 CA 签发) |

自检:

```bash
curl -k https://127.0.0.1:8443/healthz     # {"status":"ok"}
```

> 服务端证书是自签叶证书,客户端必须 pin 根 CA SPKI;curl 仅用于本机联调,生产客户端不要关闭校验。

### 3.1 本机试用(非 root)

不想动 `/var/lib` 时,用仓库内的 DDL 和相对数据目录跑一个临时实例:

```bash
mkdir -p data/db
cp db/schema.sql db/schema_fts5.sql data/db/
cat > data/config.json <<'JSON'
{ "listen_addr": "127.0.0.1:8443", "data_dir": "./data", "schema_dir": "./data/db" }
JSON

IMTREE_ADMIN_USER=root IMTREE_ADMIN_PASSWORD='dev-password' \
  ./bin/imtreed bootstrap -config data/config.json
IMTREE_DATA_DIR=./data ./bin/imtreed
```

此时数据、PKI、缩略图、备份都落在 `./data/`;删掉该目录即重置。

## 4. 首个管理员与邀请 → 登录

imtree 是邀请制:**没有公开注册,管理员也只能离线自举**。新库直接启动后,用 `bootstrap` 子命令写第一个管理员(不经过网络、不依赖 PKI/HTTP 监听)。

### 4.1 `imtreed bootstrap`

```bash
# 推荐:口令走环境变量,避免进 shell history / ps
IMTREE_ADMIN_USER=root IMTREE_ADMIN_PASSWORD='至少8位的口令' \
  imtreed bootstrap -config /var/lib/imtree/config.json

# 或显式 flag
imtreed bootstrap -config /var/lib/imtree/config.json -username root -password '至少8位的口令'
```

| 参数 | 说明 |
|---|---|
| `-config <path>` | 与守护进程同语义;决定 `data_dir` / `schema_dir`。 |
| `-username <name>` | 管理员登录名;缺省读 `IMTREE_ADMIN_USER`。 |
| `-password <pass>` | 管理员口令,**至少 8 位**;缺省读 `IMTREE_ADMIN_PASSWORD`(推荐)。 |

语义:

- 库中**没有任何 `role='admin'` 用户**时,用 argon2id 哈希口令创建该管理员,输出 `name / user_id / role=admin`。
- **幂等**:已有管理员时只打印提示、退出码 0,不会重复建号,也不会把第二个账号提升为管理员。
- 用户名被任何账号(含 member)占用时直接报错——登录按用户名定位,不允许重名。
- 该命令只依赖 `db/schema.sql` + `db/schema_fts5.sql`;可在 `systemctl start` 之前先跑。

### 4.2 登录拿 L2 凭证

客户端连 `wss://<host>:8443/ws`(或 `tls://<host>:8444`),先完成 `0x49` 传输协商,再发 `AUTH` 帧:

```json
{
  "proto_version": 1,
  "method": "password",
  "username": "root",
  "password": "至少8位的口令",
  "device_id": "客户端生成的稳定设备 id",
  "client_caps": {}
}
```

`AUTH_OK` 返回 `session_id`、`user_id`、`access_token`、`refresh_token`、`expires_at`、`server_time`、`max_frame_bytes`、`heartbeat_interval`。后续 HTTP 数据面在 `Authorization` 头使用 `Bearer` 方案,值为 `access_token`。

### 4.3 管理员发邀请 → 新成员建号

```bash
# 1) 管理员签发邀请码(明文 code 只在此响应出现一次)
curl -k -X POST https://127.0.0.1:8443/v1/admin/invites \
  -H "Authorization: Bearer $ACCESS" \
  -H 'Content-Type: application/json' \
  -d '{"note":"给 alice"}'
# → {"code":"XXXX-XXXX-...","id":"..."}

# 2) 新成员核销邀请码并建号(该端点无需登录,邀请码即一次性凭证)
curl -k -X POST https://127.0.0.1:8443/v1/invites/redeem \
  -H 'Content-Type: application/json' \
  -d '{"invite_code":"XXXX-XXXX-...","username":"alice","password":"alice的口令"}'
# → {"status":"redeemed","login_hint":"...","user_id":"..."}

# 3) alice 用 method=password 登录,流程同 4.2
```

也可由管理员直接建号:`POST /v1/admin/users {"name","password","role":"member"}`。邀请码默认 7 天有效、默认每周签发有配额(超限 429);泄露时用 `DELETE /v1/admin/invites/{id}` 吊销。

完整字段、状态码与错误码见 **[docs/API.md](docs/API.md)** 与 **[docs/ERRORS.md](docs/ERRORS.md)**。

## 5. 部署(systemd + DDL)

### 5.1 目录布局

```
/usr/local/bin/imtreed                       # 二进制
/usr/local/share/imtree/db/schema.sql        # 空库首次建库必需
/usr/local/share/imtree/db/schema_fts5.sql   # 同上;缺任一文件空库首启失败
/var/lib/imtree/config.json                  # 隐式配置(不传 -config 时读取)
/var/lib/imtree/imtree.db                    # 主库(+ -wal/-shm)
/var/lib/imtree/blobs/<file_id>/             # 云盘分片与主对象
/var/lib/imtree/thumbs/<file_id>_<size>.jpg  # 256/1024 缩略图
/var/lib/imtree/pki/root_ca.{crt,key}        # 根 CA(首次启动自签,key 0600)
/var/lib/imtree/backups/                     # VACUUM INTO 冷备 + manifest
```

> **M-1(实测)**:空库首次启动最常见的失败是"只拷了 imtreed,没拷 `db/`",日志为
> `store: 读 DDL db/schema.sql: no such file or directory`。
> 生产请把 `db/` 放到固定目录,并在 `config.json` 写绝对 `schema_dir`;不要把 DDL 依赖留给 CWD。
> 兜底顺序:`schema_dir` 为空时,store 用 `<cwd>/db`;启动前若 `<cwd>/schema.sql` 或 `<二进制目录>/db/schema.sql` 命中会调整路径;三处都没有则空库首启失败。

### 5.2 安装步骤

```bash
# 1) 低权用户与目录
useradd -r -s /usr/sbin/nologin -d /var/lib/imtree imtree
install -d -o imtree -g imtree -m 0750 /var/lib/imtree
install -d -m 0755 /usr/local/share/imtree/db

# 2) 二进制与 DDL(两个 SQL 文件都必须拷)
install -m 0755 imtreed /usr/local/bin/imtreed
install -m 0644 db/schema.sql db/schema_fts5.sql /usr/local/share/imtree/db/

# 3) 配置:schema_dir 指向上面的 db/,listen_addr 显式对外
install -o imtree -g imtree -m 0640 config.json /var/lib/imtree/config.json

# 4) 首管理员(离线写库,先于服务启动)
sudo -u imtree env IMTREE_ADMIN_USER=root IMTREE_ADMIN_PASSWORD='...' \
  /usr/local/bin/imtreed bootstrap -config /var/lib/imtree/config.json

# 5) systemd
install -m 0644 deploy/imtreed.service /etc/systemd/system/imtreed.service
systemctl daemon-reload
systemctl enable --now imtreed
systemctl status imtreed
journalctl -u imtreed -f
```

`config.json` 最少要显式写:

```json
{
  "listen_addr": "0.0.0.0:8443",
  "data_dir": "/var/lib/imtree",
  "schema_dir": "/usr/local/share/imtree/db"
}
```

### 5.3 网络与安全

- 放行 `8443/tcp`(HTTPS/WS)、`8444/tcp`(帧 TCP)、`8445/tcp`(节点隧道)。节点口强制 mTLS,节点证书必须由本实例根 CA 签发。
- 服务端默认只绑回环是**故意的**:对外监听必须在配置里显式声明,避免误暴露。
- systemd 单元已开 `ProtectSystem=strict` + `ReadWritePaths=/var/lib/imtree`;`data_dir` 若改到别处,必须同步改 `ReadWritePaths`。
- 根 CA 私钥(`pki/root_ca.key`)是信任根:备份、限权(0600)、不要随镜像分发。客户端 pin 的是根 SPKI SHA-256。
- 公网 IP/域名部署建议设置 `IMTREE_TLS_SANS=203.0.113.10,imtree.example.com`（逗号分隔）；否则自签叶证书的 SAN 只有 `localhost`、主机名、`127.0.0.1`/`::1`，用 IP 访问时浏览器/原生客户端仍会报主机名不匹配（即使已信任根 CA）。外部证书路线不受影响。
- 浏览器口未配置 `tls.cert_file/key_file` 时使用独立的 **ECDSA P-256 自签叶**（Chromium/Firefox/WebKit 不接受 Ed25519 证书，会报 `ERR_SSL_VERSION_OR_CIPHER_MISMATCH`）；帧口/节点口仍按协议用 Ed25519 叶 + 根 CA pin，互不影响。

## 6. 文档索引

| 文档 | 内容 |
|---|---|
| [docs/DESIGN.md](docs/DESIGN.md) | 产品定义、三平面架构、角色、安全模型、数据模型、已决事项与验收标准 |
| [docs/PROTOCOL.md](docs/PROTOCOL.md) | 应用协议 v1(冻结):帧布局、AUTH、消息语义、文件分片、服务转发、§7 错误码表 |
| [docs/API.md](docs/API.md) | **HTTP API 参考**:`/v1/*`、`/files/*`、`/proxy/*`、`/ws` 逐端点契约(鉴权/请求/响应/错误码) |
| [docs/MODULES.md](docs/MODULES.md) | 模块职责导读(每个目录/包做什么、依赖方向) |
| [docs/ADMIN-DESIGN.md](docs/ADMIN-DESIGN.md) | 管理端能力设计稿:治理四原则、三条授权轴、只读三表与生命周期动作的契约草案 |
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | 运维手册:日常、水位、升级、故障、引擎守护模式 |
| [docs/BACKEND-GAPS.md](docs/BACKEND-GAPS.md) | 前端契约请求 + 后端裁决与状态快照 |
| [docs/ERRORS.md](docs/ERRORS.md) | **错误码对照表**:帧层 vs HTTP 信封、retryable 两层口径、客户端动作 |
| [docs/PARAMS.md](docs/PARAMS.md) | Q4–Q16 已决参数(限速、水位、备份、消息/文件上限、PKI) |
| [docs/BACKUP.md](docs/BACKUP.md) | 三层备份、manifest 对账、离场仓库与恢复演练 |
| [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) | 安全评审结论与红线 |
| [docs/WIREGUARD.md](docs/WIREGUARD.md) / [docs/WINDOWS-MOUNT.md](docs/WINDOWS-MOUNT.md) | WireGuard 轮廓 / Windows 挂载说明 |
| [docs/OPEN-QUESTIONS.md](docs/OPEN-QUESTIONS.md) | 待多方验证清单 |
| [docs/audit-20261019/AUDIT-20261019.md](docs/audit-20261019/AUDIT-20261019.md) | 2026-10-19 独立审计(本文档修正的 M-1 / M-8 / L-1 / L-2 出处) |
| [AGENTS.md](AGENTS.md) | 仓库工作约定(分支、提交、子代理分工) |

## 一句话架构

云节点(消息 + 云盘 + 网关)为树根,局域网资源节点(只做资源共享代理/转发,出站隧道接入)为枝;同局域网直传不经云端,跨局域网经云端流式转发;共享目录挂载式(不自动同步),云盘文件存服务器。

## 许可证

本项目采用 **MIT + No Capture License (MITNC-1.1)**，SPDX 标识：`LicenseRef-MITNC-1.1`，版权归 `ikuntar` 所有，详见 [`LICENSE`](LICENSE)。

- 这是 **source-available** 许可，不是 OSI 认可的开源许可；
- `NC` 指 **No Capture**，不是 NonCommercial：非 Excluded Party 可自由使用、修改、分发和商用；被排除的 AI 实验室及其代表使用本作品不获授权；
- 再分发或发布衍生版本时，请保留 `LICENSE` 全文、版权声明与 SPDX 标识；
- 许可证来源：<https://github.com/the-shop/mitnc>（v1.1）。
