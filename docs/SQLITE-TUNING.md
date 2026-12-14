# SQLite 调优评估(2026-12-14)

结论:**当前不做全局 PRAGMA 调优**。48h soak 后 p95 1.2~1.4ms、0 imtreed 重启、
DB 1.58GB,没有证据表明 SQLite 是当前瓶颈;此前 p95 慢是**查询计划全表扫描**,
不是 cache/mmap/checkpoint 参数问题。先保持 Q8 的耐久性和单写模型,避免为了
微小收益在 2C/1.6G 上增加内存与故障面。

## 1. 当前已生效配置

`internal/store/store.go` / `driver.go`:

| 项 | 值 | 目的 |
|---|---|---|
| journal_mode | WAL | 读写并发 |
| synchronous | NORMAL | WAL 下提交不每次 fsync;兼顾耐久/吞吐 |
| busy_timeout | 5000ms | 短时锁等待 |
| journal_size_limit | 64MB | 限制 WAL 文件膨胀 |
| page_size | 4096 | Q8 拍板值 |
| foreign_keys | ON | schema 约束 |
| 单写连接 | writer MaxOpenConns=1 | 单写队列/顺序 seq |
| 读连接池 | ReadPoolSize | 读并发 |
| checkpoint | 每日 `wal_checkpoint(TRUNCATE)` | Q8 |

## 2. 实测基线

- 48h soak:3,455,837 条 ACK、0 duplicate、0 数据丢失、0 imtreed 重启;
  p95 **1.2~1.4ms**(最大 4.4ms),DB 1.58GB,RSS 51MB,FD 69
- 冷备只读 `VACUUM INTO`:1.6GB 库 4m16s;不计目标库校验时 p95 14.8ms、
  max 55.8ms、AUTH max 195ms
- 之前 p95 3.2s 的单条消息扫描问题已由 `INDEXED BY ix_messages_client_msg`
  修复;不是 SQLite 参数能解决的问题

## 3. 候选调优逐项评估

| 候选 | 潜在收益 | 风险/代价 | 现在做? |
|---|---|---|---|
| `cache_size` 调大(默认约 2MB/连接) | 冷缓存读略好 | 读池 × 多连接,1.6G 机上挤占页缓存/内存;无实测瓶颈 | 否 |
| `mmap_size` >0 | 减少 read 系统调用 | 计入 RSS/内存映射;1.6G 机器余量小;未测出收益 | 否 |
| `temp_store=MEMORY` | 排序临时表不落盘 | 当前幂等查询命中索引,临时排序只有 0~1 行 | 否 |
| `wal_autocheckpoint` 调整 | 可能减少 checkpoint 抖动 | 48h WAL 仅 8~14MB,p95 平稳;调大反而增加 WAL/恢复时间 | 否 |
| `synchronous=FULL` | 更强耐久 | 每次提交 fsync,写吞吐下降;Q8 明确 NORMAL | 否 |
| `synchronous=OFF` | 更快 | 掉电丢事务;不可接受 | 否 |
| `auto_vacuum` | 回收空闲页 | 需要 VACUUM/长期写放大;当前磁盘充足 | 否 |
| `page_size` 改大 | 顺序 IO 可能更好 | 需重建库;现有 4K 已验证 | 否 |
| `PRAGMA optimize` / `ANALYZE` | 改善查询计划 | 大库执行时机/耗时需控制;当前瓶颈已修复 | 暂缓;只在低优先级维护窗口评估 |
| FTS5 `optimize` | 压缩 FTS 索引 | 3.4M 消息后索引已稳定;重建耗 IO | 暂缓 |
| 只读备份连接单独 cache/mmap | 或缩短 4m16s 备份 | 只影响备份;尚未测出需要 | 可选后评估 |

## 4. 为什么不做

1. **瓶颈不是 SQLite 参数**:已定位并修复的是 `InsertMessage` 幂等查询的
   `conv_id` 全表扫描;修复后 20 msg/s 下 p95 1.3ms。
2. **2C/1.6G 内存约束**:`cache_size`/`mmap_size` 的收益可能被页缓存竞争抵消,
   而 OOM/尾延迟风险实在;Q8 已明确不要把内存留给 SQLite 缓存。
3. **耐久性优先**:`synchronous=NORMAL` 是拍板值;为了微秒级收益改 OFF/FULL
   都不可接受。
4. **B 计划不是调参**:若未来读放大,应先看查询计划和索引,而不是先加 cache。

## 5. 复评估触发条件

- 20 msg/s、1.6GB 库以上 p95 持续 > 50ms,且 `EXPLAIN QUERY PLAN` 不是全扫
- 读 IOPS 持续打满,而写入/CPU 未满
- 冷启动后首批读明显慢于热态,且 `cache_size` A/B 有可重复收益
- 内存余量 ≥ 512MB 且确认不会与 GOMEMLIMIT/页缓存冲突

到那时再做单变量 A/B(每次只改一个 PRAGMA,记录 p50/p95/max、RSS、WAL),
不要一次性改一组参数。

## 6. 本轮未做的事

- 没有改任何全局 PRAGMA;
- 没有做 `cache_size`/`mmap_size` 的正式 A/B(无当前瓶颈,避免无依据调参);
- 没有把 FTS5 `optimize` 放入日常任务;
- 备份只读连接的 cache/mmap 仍可用,但冷备主路径已满足可用性,先不叠加变量。
