# 48h soak 首轮事故与 p95 劣化记录(2026-12-12)

> 用途:给后续更强模型做独立审计。本文尽量把**观测事实**、**推断**、**已修复**、
> **未验证/未修复**分开写;不要只读结论,先看 §3/§4 的证据和 §9 的遗留问题。
>
> 结论先行:两个独立问题叠加。
> 1. **p95 从毫秒涨到秒级**:`InsertMessage` 的幂等探测查询退化为按 `conv_id`
>    扫描整个长会话(单条消息约 4.6 万页读、2.5s),与内存/FD/FTS/磁盘 IOPS 无关。
> 2. **25h 时进程退出并触发重启/磁盘满**:24h `VACUUM INTO` 冷备期间
>    `file_cycle` 的 HTTP 读超时没有被捕获,soak 主进程退出;systemd 反复重启,
>    每次启动备份又造成 AUTH 超时,失败备份留下半截文件,最终 281 个/35G
>    撑满磁盘。第 2 个问题里的“冷备阻塞写/鉴权”**没有完全修复**,见 §9。

## 1. 运行环境与参数

- 机器:ECS 2 vCPU / 1.6GiB,Debian 13,cgroup v2,systemd 255;根盘 40G,测试时可用约 33G。
- 服务端:`imtreed`,数据目录 `/opt/imtree-soak/data`,仅监听
  `127.0.0.1:9443`(HTTP)/`9444`(frame)/`9445`(node tunnel)。
- soak:`scripts/soak/soak.py`,40 个常连客户端,总速率 20 msg/s,40 个用户/20 个 p2p 会话;
  每 15 分钟采样,每 2h 计划内重启 node,每 1h 云盘循环,每 110 分钟 refresh。
- systemd:`imtree-soak.service`,MemoryMax=1200M、MemorySwapMax=0、CPUQuota=190%、
  `Restart=on-failure`、`RestartSec=15`。
- 首轮启动:2026-12-11 11:06:54 CST;计划 2026-12-13 11:06 结束。
- 首轮实际在 2026-12-12 11:07 左右退出;最后一条正常采样是
  2026-12-12 10:52:27(elapsed 23.76h)。

## 2. 现象(观测事实)

### 2.1 p95 随库/会话增长而恶化

首轮 95 个采样点(完整数据在证据文件),关键点:

| elapsed(h) | p95(ms) | imtree.db(MB) | imtreed RSS(KB) | FD |
|---:|---:|---:|---:|---:|
| 0.25 | 2.3 | 8 | 50,184 | 57 |
| 1.5 | 10.9 | 49 | 50,556 | 57 |
| 3.0 | 26.9 | 99 | 48,916 | 57 |
| 6.0 | 62.6 | 197 | 114,552 | 57 |
| 9.0 | 110.8 | 300 | 51,200 | 57 |
| 12.0 | 224.2 | 396 | 118,788 | 57 |
| 15.01 | 2,319.4 | 491 | 53,760 | 61 |
| 18.01 | 2,688.2 | 571 | 119,688 | 61 |
| 21.01 | 3,019.5 | 641 | 56,224 | 61 |
| 23.01 | 3,222.4 | 684 | 56,032 | 61 |
| 23.76 | 3,289.3 | 699 | 56,288 | 61 |

最后一条正常采样(elapsed 23.76h):

- `sent=1,521,679`、`acked=1,521,679`、`dups=0`、`errors={}`
- `delivered=1,534,343`;`imtreed_restarts=0`;node 计划内重启 11 次;
  file cycle 成功 23 次;refresh 成功 12 次;`services_ok=true`;`health=true`
- WAL 约 8.0MB;磁盘可用约 34.5GB
- 吞吐从 20/s 降到约 12/s;但**没有**错误、没有重连风暴、没有进程重启

RSS 在约 50MB 与约 119MB 之间摆动,FD 57→61;这与“消息扫描”导致的 CPU/IO
开销一致,但**不足以单独证明内存泄漏**;至少没有单调增长。

### 2.2 24h 冷备后主进程退出

`soak.log` 的关键行(原始日志已归档):

```
[soak 10:57:09] access 续期成功
[soak 11:07:05] 节点重启(计划内,每 2h)
[soak 11:07:05] 节点重启完成 ok=True down=0.0s
Traceback ... line 728, in main
    res = file_cycle(token_holder["access"])
  ...
TimeoutError: The read operation timed out
[soak 11:07:46] 启动 imtreed(...)
Traceback ... line 655, in main
    alice = http_login(ALICE[1], ALICE[2], "soak-alice")
  ...
TimeoutError: 0x1 超时
[soak 11:08:14] 启动 imtreed(...)
...
```

时间线(均为 2026-12-12 CST):

- 11:06:54:imtreed 的 24h `VACUUM INTO` 冷备开始(日志在 11:07:21 记“备份完成”)
- 11:07:09:`file_cycle` 的 `POST /files` 读取响应超时(默认 HTTP 超时 10s)
- 11:07:31 左右:soak 主进程因未捕获的 `TimeoutError` 退出
- 11:07:46 起:systemd 每 15s 重启;每次启动 `start_imtreed()` 都做启动备份,
  705MB 库的启动备份期间 AUTH 在 10s 内拿不到响应,soak 再次退出
- 12:10:01:`imtreed.log` 出现 `备份失败 err="backup: VACUUM INTO: database or disk is full"`
- 到 16:16,`systemctl show` 的 `NRestarts=1109`;服务仍在自动重启
- 16:18 左右人工停止服务,发现 `data/backups` 有 **281 个半截快照**,合计约 35G;
  根盘已满;`config.json` 也被写成 0 字节

注意:11:07:05 的“节点重启完成 down=0.0s”是 soak 自己的记录,不代表 node 真的
完整重启;本次问题与 node 重启无直接关系。

## 3. 运行时分析方法(无需重启服务)

用户问“能直接运行时分析吗”:可以。没有 pprof 端点,但 root 下可以直接对
运行中的 `imtreed` 挂 `strace`,并用 SQLite 查询计划解释同一库。

实际使用的命令/方法:

```bash
# 1) 对一个只发一条消息的客户端窗口做系统调用采样
strace -f -e pread64 -y -p <imtreed-pid> -o /tmp/one2.txt

# 2) 统计 4KB 页读次数/页号范围
python3 - <<'PY'
import re, collections
pages = collections.Counter()
for line in open('/tmp/one2.txt'):
    m = re.search(r'pread64\([^,]+, [^,]+, 4096, ([0-9]+)\)', line)
    if m:
        pages[int(m.group(1)) // 4096] += 1
print('reads', sum(pages.values()), 'unique', len(pages),
      'min', min(pages), 'max', max(pages))
PY

# 3) 查询计划(在副本/只读库上执行)
sqlite3 /opt/imtree-soak/probe-data/imtree.db \
  'EXPLAIN QUERY PLAN SELECT seq FROM messages
   WHERE conv_id=? AND client_msg_id=? AND created_at>=?
   ORDER BY seq DESC LIMIT 1;'
```

没有使用 `SIGQUIT`(会退出进程)、没有 `pprof`、没有重启被测服务;`strace` 只
短暂暂停被 trace 的线程,属于可接受的在线诊断。

## 4. 根因:幂等探测全扫长会话

### 4.1 证据

对 705MB 的 probe 副本(与首轮库同 schema、约 150 万条消息)执行单条消息:

- 客户端到 ACK 的耗时:`2532.25ms`
- 捕获窗口内 `pread64(4096)`:**45,913 次**
- 唯一页:**45,886**,页号范围 **1..180,792**(DB 总页数约 180,793)
- 即单条消息把**整个库**几乎读了一遍,不是正常索引点查

对应 SQL 在 `internal/store/messages.go` 的 `InsertMessage` 幂等前置探测:

```sql
SELECT seq FROM messages
 WHERE conv_id=? AND client_msg_id=? AND created_at>=?
 ORDER BY seq DESC LIMIT 1
```

修复前 `EXPLAIN QUERY PLAN`:

```
SEARCH messages USING INDEX sqlite_autoindex_messages_1 (conv_id=?)
```

计划只用了 `conv_id`,没有使用 `client_msg_id`;`sqlite_autoindex_messages_1`
是 `(conv_id, seq)` 主键。长会话已有约 7.7 万条消息,因此每次发消息都扫描该
会话全部消息,再过滤 `client_msg_id`/`created_at`,最后排序取一条。扫描成本
随会话长度线性增长,正好对应 §2.1 的 p95 曲线。

### 4.2 排除项

- **不是内存/FD 泄漏**:RSS 在 50/119MB 间摆动,FD 57→61,无错误、无重启。
- **不是 FTS5 写入本身**:在 705MB 副本上用同样的服务端事务(IsMember、
  ConvState、幂等探测、UPDATE seq、INSERT、COMMIT)跑 50 次,
  min/median/p95/max = 0.08/0.11/0.78/17.26ms;FTS 触发器存在。
- **不是磁盘 IOPS 打满**:fio 4k randwrite iodepth1 fsync=1 基线约 533 IOPS;
  p95 恶化期间没有磁盘满或 IO 错误,最后正常采样磁盘还有 34.5GB。
- **不是 loadgen 的 Python GIL**:2 客户端、2 msg/s 的独立探针仍复现
  p50 80ms、单条 2.5s;10 客户端探针在修复前 p50 830ms,说明是服务端路径。
- **不是 WAL checkpoint 阻塞**:采样 WAL 4→8MB(远低于 64MB 上限);
  在 probe 上 `PRAGMA wal_checkpoint(PASSIVE)` 返回 `0|317|317`,没有 busy。
  这不排除 24h 冷备造成短时阻塞(见 §5),但它不是 p95 逐小时恶化的原因。

### 4.3 修复

在 `internal/store/messages.go` 的幂等探测(含唯一冲突兜底分支)加:

```sql
SELECT seq FROM messages INDEXED BY ix_messages_client_msg
 WHERE conv_id=? AND client_msg_id=? AND created_at>=?
 ORDER BY seq DESC LIMIT 1
```

`ix_messages_client_msg` 已存在:`(conv_id, client_msg_id)`。强制走索引后,
只对 `conv_id+client_msg_id` 命中的 0~1 行做临时排序;30 天窗口判断仍在 SQL 里。

修复后同一 705MB 副本:

- 查询计划:`SEARCH messages USING INDEX ix_messages_client_msg
  (conv_id=? AND client_msg_id=?)` + `USE TEMP B-TREE FOR ORDER BY`
- 1000 次“未命中”探测:6.7ms
- 单条消息:2,532ms → **3.59ms**
- 10 客户端、20 msg/s 探针:p50 1.6ms,p95 3.3ms,max 96ms;
  572 sent / 572 acked / 0 dups;`errors={'send:CONN': 1}`(一个连接级瞬时错误,
  不是消息错误;本次探针不是正式 48h 结果)

新增回归 `internal/store/messages_index_test.go`:对修复后的 SQL 做
`EXPLAIN QUERY PLAN`,要求出现 `ix_messages_client_msg` 且不出现
`SCAN messages`,防止以后改查询时退化。

## 5. 第二问题:冷备阻塞 + 未捕获超时 + 重启循环

这是独立于 p95 的可用性事故,不能因为修了查询就当作已解决。

### 5.1 事实链

1. 24h `VACUUM INTO` 冷备在 11:06:54 开始,11:07:21 完成。
2. `file_cycle` 在 11:07:09 发 `POST /files`;备份期间该 HTTP 请求 10s 读超时,
   抛出 `TimeoutError`。主循环当时没有 try/except,soak 进程直接退出。
3. systemd `Restart=on-failure` 重启 soak;每次启动都执行 `start_imtreed()`,
   而 `start_imtreed()` 只等 `/healthz`,不等启动备份完成;705MB 库的启动
   `VACUUM INTO` 期间 AUTH 超时(固定 10s),soak 再次退出。
4. `backup.Do` 在 `VACUUM INTO` 失败时没有删除目标半截文件;`Prune` 只在
   成功备份后执行。重启循环不断生成 200~700MB 半截文件,最终 281 个/35G。
5. 12:10 磁盘满;之后 `config.json` 也被写成 0 字节,重启继续失败。
6. 到 16:16 `NRestarts=1109`;16:18 人工停止并清理。

### 5.2 为什么这是“未完全修复”

- 已修:soak 对 `file_cycle`、refresh、node restart、启动/重启 imtreed 的异常做
  捕获/记录,不再因一次超时退出;启动登录改为最多 180s 重试;`backup.Do`
  失败时删除半截文件。
- **未修**:产品侧 `VACUUM INTO` 仍通过写连接执行,冷备期间会阻塞写入/鉴权
  约几十秒;大库重启时启动备份仍会造成 AUTH 超时。当前只是 soak 能扛过去,
  不是产品行为已修好。审计时请重点看这一点。
- 未修:`file_cycle` 失败后只记录 `ok=false` 并 `bump_err`,不会在下一次
  采样前重试;本轮 24h 备份窗口仍可能让该轮文件循环失败(但不会杀进程)。

### 5.3 已做的清理/重启

- 清理 `data/backups` 中 281 个半截文件,释放约 35G;保留证据日志到
  `/opt/imtree-soak/data/evidence-attempt1/`。
- 旧 25h 库文件已删除(只保留指标/日志/原始 strace),因此旧曲线不能续跑,
  只能作为首轮证据。
- 2026-12-12 16:56:54 用修复后的二进制/脚本从空库重新起跑 48h:
  40 常连 / 20 msg/s,node 在线,计划 12-14 16:56 结束。
- 记录本文时服务 active;首个 15min 采样点尚未到,不能宣称“新 48h 已通过”。

## 6. 代码变更与提交

后端仓库 `dev` 分支,提交(未 push):

- `d0d8827 fix(store): 幂等探测强制走 client_msg_id 索引,避免长会话全扫`
  - `internal/store/messages.go`
  - `internal/store/messages_index_test.go`
- `1651f14 fix(backup): 失败时清理半截快照,避免磁盘满累积`
  - `internal/backup/backup.go`
  - `internal/backup/backup_test.go`
- `6d8fb48 fix(soak): 捕获云盘/续期/节点异常并重试启动登录`
  - `scripts/soak/soak.py`
- `1a4c163 docs(tasks): 记录 48h soak 根因、事故链与重启`
  - `TASKS.md`

验证:后端 `gofmt`、`go vet ./...`、`go test ./...` 全绿;
`internal/store`、`internal/backup` 单测通过。未改前端。

## 7. 证据文件(审计入口)

本地(工作区,`workspace/` 不入 git):

- `/opt/imtree/workspace/soak-attempt1-metrics.jsonl`
  — 95 条采样,含 p95/DB/RSS/FD/counts/disk
- `/opt/imtree/workspace/soak-attempt1.log`
  — soak 原始日志(含 Traceback/时间线)
- `/opt/imtree/workspace/soak-attempt1-imtreed.log`
  — imtreed 原始日志(含 24h 备份、磁盘满失败)
- `/opt/imtree/workspace/soak-attempt1-strace-one-message.txt`
  — 单条消息的 45,913 行 `pread64` 原始 trace(5.5MB)

ECS(已保留):

- `/opt/imtree-soak/data/evidence-attempt1/`
  — metrics/soak.log/imtreed.log/node.log
- `/tmp/one2.txt`、`/tmp/one.txt`
  — 原始 strace(重启/清临时目录可能丢失,本地已有副本)

## 8. 复现/审计建议

1. 先读 `workspace/soak-attempt1-metrics.jsonl`,确认 p95 与 DB 增长的相关性,
   以及最后一条采样的 `errors={}`、`imtreed_restarts=0`。
2. 读 `soak-attempt1.log` 150–260 行,核对 11:07 的 file_cycle 超时和
   systemd 重启 Traceback。
3. 读 `soak-attempt1-imtreed.log` 中 11:07:21 的“备份完成”和 12:10:01 的
   “database or disk is full”。
4. 用 `EXPLAIN QUERY PLAN` 复现修复前/后计划;检查 `INDEXED BY` 在目标 SQLite
   版本上是否稳定,是否应改为复合索引 `(conv_id, client_msg_id, seq)`
   (可避免 temp B-tree,但会增加索引体积/写入成本)。
5. 重点审计 §5.2 的冷备阻塞:在 705MB 库上同时做 `VACUUM INTO` 与 AUTH/消息,
   测 AUTH/HTTP 的最长阻塞;确认 `VACUUM INTO` 是否应改用只读连接或
   SQLite backup API,或至少把启动备份延后/跳过。
6. 检查 `file_cycle` 失败重试策略是否足够;24h 备份窗口是否应避开文件循环。
7. 检查新 48h 在 24h 备份前后的采样:若 p95 已平稳但 24h 出现 file_cycle
   `ok=false` 或 AUTH 超时,说明 §5.2 仍未解决。

## 9. 遗留问题/风险(明确未验证)

- **冷备阻塞产品路径未修**:仅 soak 加重试;真实客户端在 24h 备份窗口仍可能
  遇到登录/写入超时。
- **启动备份仍可能让大库服务在启动后约 1~2 分钟内无法 AUTH**:soak 用 180s
  重试绕过,普通客户端没有这个重试。
- **`INDEXED BY` 的长期选择**:强制索引避免了全扫,但 `created_at` 仍需回表;
  大数据量下是否应加 `(conv_id, client_msg_id, seq)` 复合索引,待审计。
- **首轮 25h 的原始 DB 已删除**:无法再对旧库做 `dbstat`/页级复核;只能依赖
  归档的 metrics/log/strace。若审计需要旧库,已无法恢复。
- **新 48h 尚无采样结论**:16:56 起跑,记录时首个采样点未到;不能把本次修复的
  705MB 探针结果等同于“48h 已通过”。
- **strace 是短窗口**:45,913 页读窗口包含一条测试消息,但不排除同窗口内
  PING/后台线程的少量读;查询计划和单条 2.5s 的客户端耗时相互印证。
- **未做 pprof/heap**:没有给 `/healthz` 加 pprof;RSS 摆动的原因(Go GC/
  SQLite 页缓存)未做堆剖析,但本次 p95 根因不需要它。

## 10. 复跑结果(2026-12-14)

复跑已于 2026-12-14 17:06 完成,主测试通过:48.16h、3,455,837 条 ACK、
0 duplicate、0 数据丢失、0 imtreed 重启、p95 1.2~1.4ms(最大 4.4ms)、
`integrity_check=ok`、外键 0 违规;终检 audit 首次 401 是启动 admin token
过期,重新登录复检 `chain_ok=true`(278 条),已修 `scripts/soak/soak.py`
终检重登。详见 `docs/SOAK-48H-RESULT-2026-12-14.md`;遗留项仍以 §9 为准,
其中冷备阻塞产品路径仍未修。
