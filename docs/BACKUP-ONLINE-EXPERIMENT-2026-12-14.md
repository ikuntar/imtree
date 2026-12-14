# 冷备在线方案实测:只读 VACUUM INTO vs SQLite backup API(2026-12-14)

> 目的:验证「冷备不阻塞写/鉴权」的两种候选实现,给产品落地选型。
> 这是实验记录,不是已上线实现;测试工具只在 `workspace/backupbench`(未入库)。

## 1. 测试环境

- ECS 2C/1.6G,Debian 13,根盘 40G
- 源库:`/opt/imtree-soak/data/imtree.db` 的副本,约 **1.6GB**,约 345 万条 soak 消息
- imtreed:48h 复跑同一二进制;数据目录为副本,端口 10443/10444
- 并发负载:10 个常连客户端,总速率 20 msg/s;另每 0.5s 做一次新设备 AUTH
- 测量:客户端 MSG ACK 延迟、AUTH 延迟、错误;备份工具从 Python 并发启动
- SQLite:3.46.1(WSL/ECS 同版本);Go 驱动 `github.com/mattn/go-sqlite3 v1.14.24`
- 源库是 WAL 模式;备份目标为独立 `.db`

## 2. 方法 A:独立只读连接执行 `VACUUM INTO`

连接串:
```
file:/path/imtree.db?mode=ro&_busy_timeout=30000
```
执行:
```sql
VACUUM INTO '/path/backup.db';
```
**不经过 `store.DB.writer`**,因此不占用单写连接/写队列。

### 2.1 原始备份完成时间

- 无目标库 `PRAGMA integrity_check`: **4m16s**,产物 **1,601,269,760B**
- 有同步 `PRAGMA integrity_check`(在备份完成后对目标库做):原始 VACUUM 仍约 4m15s,
  但校验阶段在后台继续读 1.6GB

### 2.2 对在线负载的影响

| 场景 | MSG p95 | MSG max | AUTH max | 错误 |
|---|---:|---:|---:|---:|
| 只读 VACUUM,不做目标库校验 | **14.8ms** | **55.8ms** | **195ms** | 0 |
| 只读 VACUUM + 同步目标库 integrity_check | 14~16ms | **7,420ms** | **7,269ms** | 0 |

结论:只读 VACUUM 本身不占写连接,负载 p95 稳定;但**同步的 manifest/
integrity_check 会对同一磁盘造成明显 I/O 竞争**,出现 7 秒级尾延迟(未超 10s
AUTH 超时,但已不可接受)。

## 3. 方法 B:SQLite online backup API

使用 mattn/go-sqlite3 的 `SQLiteConn.Backup`:
```
destConn.Backup("main", srcConn, "main")
Step(1000) 循环
```
源库用只读连接,目标库独立打开。

### 3.1 对在线负载的影响

在 10 客户端 / 20 msg/s 持续写入下:

- 389s 内只写出 **约 75MB / 1.6GB**,未完成,人为终止
- MSG p95 **12.7ms**,max **138.5ms**
- AUTH max **268ms**,错误 0

### 3.2 解释

在线 backup API 在源库持续写入时会被页变更/锁竞争反复拖慢;本次 20 msg/s
持续写负载下,6.5 分钟只完成约 5%。它**尾延迟最好**,但**吞吐不可用**;
不适合作为 24h 在线冷备主路径(除非低写入窗口/停写,或大幅调优 step/优先级)。

> 注意:本实验的 API 是 `Step(1000)` + 1ms 间隔的原型,未做 step/优先级调优;
> 但差距是数量级,不是参数微调能解释的。

## 4. 结论与建议

1. **主路径选只读 VACUUM INTO**:1.6GB 库 4m16s 完成,不占写连接;
   p95 14.8ms、max 55.8ms、AUTH max 195ms(不含目标库校验)。
2. **必须把 manifest/integrity_check 移出热路径**:当前 `backup.BuildManifest`
   同步对 1.6GB 备份做 `PRAGMA integrity_check`,是 7.4s 尾延迟的来源。
   建议备份完成后先发布快照,再由低优先级异步任务生成 manifest/校验;
   offsite/restore-drill 只在 manifest 就绪后执行。
3. **backup API 不作为在线主路径**:尾延迟好,但持续写负载下吞吐不足;
   可保留为停写/低写入场景或后续调优实验。
4. 落地前还需:
   - 把 `internal/backup.Do` 的执行面从 `db.ExecRaw`(writer)改为专用只读连接;
   - 验证 `VACUUM INTO` 在生产 Go/mattn DSN 下与 Python/SQLite 结果一致;
   - 给备份加不阻塞的 manifest 队列、失败告警与 partial 清理;
   - 在 1.6GB 库上做一次「备份 + AUTH + 消息」验收并记录 p95/max。

## 5. 证据

本地 `/opt/imtree/workspace/backup-method-test/`:

- `compare-vacuum-no-verify.log` — 只读 VACUUM,不做目标库校验(推荐基线)
- `compare-vacuum-with-verify.log` — 只读 VACUUM + 同步 integrity,含 7.4s 尾部
- `compare-api.log` — backup API,389s/75MB 未完成

ECS:
- `/opt/imtree-soak/compare-vacuum3.log`、`compare-vacuum.log`、`compare-api.log`
- 测试库副本/目标文件已清理;原始 48h 数据仍在 `/opt/imtree-soak/data/`

测试工具:`workspace/backupbench/main.go`(临时实验,未提交)。

## 6. 已落地(2026-12-14)

- `internal/store/store.go`:新增 `OpenReadOnly()`(`mode=ro`,独立 1 连接)。
- `cmd/imtreed/main.go`:冷备 `VACUUM INTO` 走该只读连接,不再用 `db.ExecRaw`;
  `BuildManifest`/`integrity_check` 移入独立 worker,备份完成先发布快照。
- `internal/store/readonly_test.go`:覆盖只读连接可 VACUUM、不可写源库、
  目标可独立打开。
- 空库启动集成:日志顺序为 `备份完成` → `manifest 完成`;待补 1.6GB
  产品镜像启动/24h 窗口验收(见 TASKS)。
- 2026-12-14 产品镜像 1.6GB 产品级复测:备份 3m57s、manifest 后 4m14s;
  期间 AUTH 循环 300 次 p95 159ms/max 198ms(5 个启动期 CONN 错误,备份中无阻塞)。
  但 48h 复跑的 48h 末尾快照缺 manifest(收尾时进程被终止),offsite/restore 仍待补测。

