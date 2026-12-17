# 运维与数据闭环（P0，2026-12-17）

> 目标：让自建部署「出事可发现、可诊断、可恢复、升级可回退」。
> 范围：常驻观测/诊断入口、冷备清单与离场演练闭环、真实 1.5GB 旧库升级/回滚演练。
> 非范围：多实例 HA、Prometheus/告警平台本体、E2EE、公网证书（S1）。

## 1. 现状缺口（之前）

- 只有公开 `GET /healthz`；没有 readiness、Prometheus 指标、pprof 诊断入口，RSS/goroutine/磁盘/备份状态只能人工查。
- 冷备 manifest 只靠异步内存队列；进程退出时队列会丢/被 ctx 取消，历史缺 manifest 的旧快照永远不会补（48h 快照缺 manifest 案例）。
- `WriteManifest` 直接覆盖写文件，崩溃可能留下半截 JSON；`offsite.sh` 不校验快照与 manifest 内容是否匹配；`restore-drill.sh` 不做 sha256/size 对账；cron 无并发锁。
- 真实 1.6GB 库从 v12 升级到 v14 的耗时/完整性未实测；升级/回滚仍只是口头步骤。

## 2. 方案

### 2.1 观测与诊断（独立 loopback 运维面）

- `imtreed` 新增 `--ops-listen`（或 `IMTREE_OPS_LISTEN`），默认关闭；建议 `127.0.0.1:6060`，由反代/SSH 隧道/Prometheus 本机抓取。运维面与公开 HTTPS 口分离，不把 pprof/指标暴露到业务入口。`deploy/imtreed.service` 模板已启用 `IMTREE_OPS_LISTEN=127.0.0.1:6060`。
- 运维面端点：
  - `GET /healthz`：进程活着（liveness，最小 JSON）。
  - `GET /readyz`：只读 DB `SELECT 1` 探测；成功 200，失败 503（不泄露路径/错误明细）。
  - `GET /metrics`：Prometheus text 0.0.4；无第三方依赖，直接来自 runtime/`/proc`/文件 stat。
  - `GET /debug/pprof/*`：仅当 `--pprof` / `IMTREE_PPROF=1` 才注册，并且**只允许回环来源**（即使运维面监听非回环也拒绝其它 IP）；默认关闭。
- 指标集（命名 `imtree_*`）：
  - 进程：`imtree_up`、`imtree_uptime_seconds`、`imtree_goroutines`、`imtree_go_info{version=...}`、heap alloc/sys、RSS（`/proc/self/statm`）、打开 FD 数（`/proc/self/fd`）。
  - 存储：`imtree_db_bytes{kind="db|wal|shm"}`、`imtree_disk_free_bytes`、`imtree_disk_total_bytes`、`imtree_disk_used_percent`、`imtree_ready`。
  - 备份（每次抓取扫备份目录，成本 O(份数)）：`imtree_backup_snapshots`、`imtree_backup_missing_manifests`、`imtree_backup_latest_snapshot_timestamp_seconds`、`imtree_backup_latest_manifest_timestamp_seconds`、`imtree_backup_latest_size_bytes`。
- 告警阈值（写进 RUNBOOK/文档；由外部监控按指标判断）：
  - `imtree_up == 0` 持续 1m；`imtree_ready == 0` 持续 1m。
  - 磁盘水位 `>=85%` 预测告警、`>=90%` 写保护、`>=96%` 紧急。
  - 备份：`time() - imtree_backup_latest_snapshot_timestamp_seconds > 26h`（一天一备 + 2h 缓冲）；`imtree_backup_missing_manifests > 0`；manifest 时间落后快照超过 30m。
  - 进程：goroutine/FD 持续单调增长（按 7 天基线看）；RSS 超物理内存 80%。
  - 另保留外部看门狗：登录 429 激增（fail2ban）、审计 `chain_ok=false`、`restic check` 每周一次。

### 2.2 冷备 → manifest → 离场 → 恢复演练闭环

- **快照原子发布**：`backup.Do` 先把 `VACUUM INTO` 写到同目录隐藏临时名 `.<imtree-*.db>.partial-*`，成功 chmod 0600 后 `rename` 成正式 `imtree-*.db`；失败/崩溃删除临时文件，启动时 `CleanupPartials` 清理残留。修复了「大库启动时 manifest 扫描/offsite 读到正在写的半截 `.db` 并给它生成假 manifest」的竞态（本次 ECS 演练实测踩到并修复）。
- **manifest 生命周期**：
  - `backup.WriteManifest` 改为同目录临时文件 + `fsync` + `rename` + `0600` + 目录 `fsync`，崩溃只可能没有 manifest，不会留半截 JSON。
  - manifest worker 启动先扫描备份目录补齐全部缺 manifest/清单不可解析的快照（含历史 48h 快照），之后每 10 分钟补扫一次；备份完成投递队列尽快生成；关停时先排空队列再退出。日志增加 `manifest 开始` / `manifest 完成 elapsed_ms`。
  - `backup.Inspect` / `MissingManifests` / `ManifestUsable` 提供指标与自愈补扫；清单缺 `table_counts`/`integrity_ok!=true`/sha 长度不符均视为不可用。
- **offsite.sh**：
  - `flock -n` 防 cron 重入；失败保持一行 `OFFSITE-FAIL: ...`。
  - 上传前校验 manifest 的 `sha256` / `size_bytes` / `integrity_ok` / `table_counts` 与冷备文件一致；再 `restic backup --tag imtree-backup`；保留策略不变。
- **restore-drill.sh**：
  - 恢复临时目录默认改到 `/var/tmp`（`DRILL_WORKDIR` 可覆盖）：很多主机 `/tmp` 是 tmpfs，1.5GB 恢复首跑直接 ENOSPC。
  - 恢复出的 `.db` 先按 manifest 校验 `sha256` + `size_bytes` + `integrity_ok` + `integrity_check == ok` + 逐普通表行数完全一致，再报 `DRILL-OK` 和端到端 RTO（restore→对账结束）。
  - `DRILL_KEEP=1` 保留现场。

### 2.3 升级/回滚演练（真实 1.5GB 旧库）

- 升级前必须先有一份已对账（manifest 存在）的冷备，再在副本上用新二进制启动演练；生产升级步骤写进 RUNBOOK：
  1. `offsite.sh` 推送最近冷备并确认 manifest 存在且对账通过；
  2. 停旧服务 → 保存旧二进制；
  3. 启新二进制（迁移自动执行），日志记录 `存储就绪 open_ms / migrations`；
  4. `/healthz`、`/readyz`、登录发消息冒烟；失败回滚 = 停新服务、恢复升级前 `.db`、换回旧二进制。
- `imtreed` 启动日志新增 `存储就绪 open_ms=N migrations=N`，升级验收直接看日志。

## 3. 可验收标准（全部实测）

1. 运维面：指定 `--ops-listen` 后 `/healthz` 200、`/readyz` 200、`/metrics` 含全部指标；默认关闭；pprof 默认 404、开启后仅回环 200（非回环 403）。
2. 单测：metrics 渲染/备份 Inspect/MissingManifests/原子写/快照原子发布/CleanupPartials 均有回归。
3. 真实 1.5GB 旧库副本升级：实测耗时、v14、integrity/外键全绿，原文件 sha256 未变。
4. 真实 1.5GB 快照：缺 manifest 时由新 imtreed 启动自愈补齐 → `offsite.sh` 推送到 restic 仓库 → `restore-drill.sh` 恢复并全项对账通过，记录实测 RTO。
5. 文档：RUNBOOK 运维面/告警/升级回滚步骤、BACKUP.md 验证结果与证据、TASKS 勾选/残余项。

## 4. 实测记录（2026-12-17）

环境：ECS 2C/1.6G，Debian 13；快照 `/opt/imtree-soak/data/backups/imtree-20261214-165654.db`（1.5GiB，schema v12，sha256 `9dfed3f44bb84ff7708976b4aabcec77dddd8b932ec6baf2bef2233a1baf1c1f`）。

- **本地运维面冒烟**：`imtreed-p0 --ops-listen 127.0.0.1:19606 --pprof`；`/healthz` 200、`/readyz` 200、`/metrics` 返回 `imtree_up=1`/goroutine/DB bytes/磁盘/备份指标；pprof `/debug/pprof/` 回环 200；空库启动时自动为缺 manifest 的测试快照补齐并写日志。`--pprof` 非回环 403 由单测覆盖。
- **真实 1.5GB v12→v14 升级副本**：
  - 源快照 `schema_migrations`：`12|12`；复制到演练目录后启动新二进制：`elapsed ms to storage ready: 5660`，日志 `存储就绪 open_ms=5390 migrations=14`。
  - 退出后离线检查：`14|14`、`PRAGMA integrity_check=ok`、`PRAGMA foreign_key_check` 0 行；源快照 sha256 演练前后完全一致（原文件未被触碰）。
- **1.5GB 缺 manifest 自愈**：新建空库数据目录，备份目录仅放 48h 快照硬链接（无 manifest）；启动新二进制，后台 manifest worker 在 **283s** 补齐 `imtree-20261214-165654.db.manifest.json`（sha256/size/integrity/逐表计数齐全）；随后为新产生的小快照也生成清单。2C 老磁盘上 SHA+integrity+逐表统计约 5 分钟，仍远低于 30 分钟恢复目标。
- **离场 + 正式恢复演练**：
  - `restic` 仓库 `/opt/imtree-soak/restic`，`offsite.sh` 实测 `OFFSITE_RC=0 OFFSITE_ELAPSED=31s`，生成快照 `c63c3c5e`（tag `imtree-backup`，1.5GiB 快照压缩后仓库约 315MB）。
  - 首跑 `restore-drill.sh` 在 `restic restore` 到 `/tmp` 时失败（`/tmp` 为 842MB tmpfs，ENOSPC），因此补 `DRILL_WORKDIR` 并默认 `/var/tmp`。
  - 改用 `/opt/imtree-soak/p0` 作为 `DRILL_WORKDIR` 重跑：`DRILL-OK: 恢复演练通过 — 实测 RTO=266s,文件 imtree-20261214-165654.db,integrity ok,逐表对账全绿`；`DRILL_RC=0`（4m26s，目标 ≤30m）。
- **证据**：本地 `workspace/p0-ops-evidence/evidence/`（`run.log`、`run2.log`、`chain.log`、`drill.log`、manifest JSON）；ECS `/opt/imtree-soak/p0/evidence/`；restic 测试快照保留在 `/opt/imtree-soak/restic`。

### 残余与边界（如实标注）

- 离场仓库本次用 ECS 本地磁盘 `/opt/imtree-soak/restic` 做真实 restic 链路验证，**尚未接真实远端 S3/SFTP 仓库与保留策略 `forget --prune` 的跨日验证**；上线仍需配置真实远端地址并用 `restic check` 抽验。
- 告警阈值/Prometheus 抓取配置已给文档模板，**未实际部署 Prometheus/Alertmanager 或验证告警路由**。
- 升级演练在 1.5GB 快照**副本**上做，未在真实生产库上停机演练；回滚步骤按“恢复升级前冷备 + 旧二进制”文档化，旧二进制未实际回滚演练。
- 1.5GB 快照 manifest 生成在 2C ECS 上约 4m43s；若更大库（>5GB）需评估优化 BuildManifest（并行 sha/校验/计数）或放宽 manifest 告警阈值。
- 2C/1.6G 上磁盘只有 ~30GB：恢复演练需要同时容纳源冷备/restore 临时目录/仓库；大库部署必须单独规划恢复空间（`DRILL_WORKDIR`）。
