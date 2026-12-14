# 48h soak 复跑结果(2026-12-14)

> 对 2026-12-12 首轮事故修复后的复跑记录;首轮现象/根因/证据见
> `docs/INCIDENT-2026-12-12-SOAK.md`。
>
> 结论:**主长稳测试通过**。48.16h、40 常连/20 msg/s、3,455,837 条发送全部
> ACK、0 duplicate、0 数据丢失、0 imtreed 重启;p95 稳定在 1.2~1.4ms
> (最大 4.4ms);`integrity_check=ok`、外键 0 违规。
>
> 唯一未通过项是**终检脚本自身**在 48h 后拿启动时的 admin token 访问审计接口,
> 因 access TTL=2h 返回 401;用重新登录的 admin token 复检得到
> `status=200, chain_ok=true`(278 条)。已修 `scripts/soak/soak.py` 的终检登录。
> 详细证据见 §5。

## 1. 运行参数

- 机器:ECS 2C/1.6G,Debian 13;根盘 40G
- imtreed:二进制 `522bc40` 修复后的 `INDEXED BY ix_messages_client_msg`
- 启动:2026-12-12 16:56:54 CST;结束:2026-12-14 17:06:30 CST
- 时长:**48.16h**;40 个常连客户端;总速率 20 msg/s;20 个 p2p 会话
- 采样:15min,共 **191** 条;每 1h 云盘循环、每 2h 计划内 node 重启、
  每 110min refresh

## 2. 结果摘要

| 项 | 结果 |
|---|---:|
| 发送 / ACK | 3,455,837 / 3,455,837 |
| duplicate | 0 |
| 服务端落库 `soak_message_rows` | 3,455,848 |
| 数据丢失 `data_loss` | **0** |
| 额外行 `extra_rows` | 11 |
| imtreed 重启 | **0** |
| p95(191 样本) | 最小 1.2ms / 中位 1.2ms / 最大 4.4ms;末样本 1.3ms |
| 最终 DB / WAL | 1.58GB(最后采样)/ 约 14MB |
| imtreed RSS / FD(末样本) | 51,676KB / 69 |
| 磁盘可用 | 约 30GB |
| node 计划内重启 | 23 次,均成功;正常 2.0s,一次记录 0.0s |
| file cycle | 47 次,全部 `ok=true` |
| refresh | 26 次成功 |
| `integrity_check` | `ok` |
| `foreign_key_check` | 0 |
| 审计链(复检) | `status=200, chain_ok=true`,278 条 |

p95 曲线没有随 DB 从 8MB→1.58GB 增长而恶化;与首轮 2ms→3.29s 的根因修复
预期一致。RSS 在 50~120MB 之间摆动,FD 57→69;**没有**单调内存/句柄增长,
没有 imtreed 重启。

## 3. 终检异常与解释

原始 `soak-summary.json` 的 `final` 字段:

```json
{
 "audit_status": 401,
 "audit_chain_ok": false,
 "audit_entries": 0,
 "integrity": "ok",
 "foreign_key_violations": 0,
 "soak_message_rows": 3455848,
 "normal_acked": 3455837,
 "data_loss": 0,
 "extra_rows": 11,
 "sent": 3455837
}
```

### 3.1 audit 401 是测试脚本问题,不是审计链失败

- soak 启动时取得 admin access token;`tokens.access_ttl=2h`;
- 终检在 48h 后执行,原 token 早已过期;`final_checks()` 未重新登录;
- 重新登录后对 `/v1/admin/audit?since_ts=0&limit=500` 复检:
  `status=200, chain_ok=true, entries=278`
- 已修 `scripts/soak/soak.py`:终检前 `http_login_retry(ADMIN...)`,
  失败才沿用旧 token 并记日志。下一次 48h 不会再有这个假阴性。

### 3.2 `extra_rows=11` 的解释

`counts.errors`:

```json
{"send:CONN": 2, "send:0x10 超时": 9}
```

- 9 次 MSG 发送超时 + 2 次连接级错误;这些请求可能已经在服务端落库,
  但客户端没有计入 `sent/acked`;因此 `served_rows = sent + 11`;
- `dups=0`、`data_loss=0`;不是重复消息、不是丢数据;
- 这类 ACK 丢失的额外行是幂等语义允许的“服务端已落库、客户端未确认”窗口,
  不是新增重复行(重复 cmid 会命中 duplicate,`dups` 会 >0)。

## 4. 与首轮对比

- 首轮:25h 时 p95 3,289ms,1.52M 条,DB 699MB;因 p95 劣化 + 24h 备份期间
  file_cycle 超时未捕获 → 重启/磁盘满,未完成 48h。
- 复跑:48.16h 完成,p95 1.3ms,3.46M 条,DB 1.58GB,**0 重启**;
  24h 冷备完成(含 manifest),文件循环 47/47 成功;48h 末尾快照 1.5G 已生成,
  但 manifest 在进程收尾时未落盘,offsite/restore 待补测。
- 根因(幂等探测按 conv_id 全扫)修复有效;冷备阻塞的**产品路径仍未改**,
  但本次 24h/48h 备份窗口没有触发 file_cycle 失败,soak 也不再因超时退出。
  这不等于普通客户端在大库启动/备份时不会遇到 AUTH 超时;见遗留项。

## 5. 证据

本地 `/opt/imtree/workspace/soak48/`:

- `soak-summary.json` — 原始终检摘要(含 audit 401 假阴性)
- `soak-final-audit.json` — 重新登录后的审计复检(`chain_ok=true`)
- `soak-metrics.jsonl` — 191 条采样
- `soak.log` — 运行/收尾日志

ECS `/opt/imtree-soak/data/`:

- `soak-summary.json`、`soak-final-audit.json`
- `soak-metrics.jsonl`、`soak.log`
- `imtree.db`(1.65GB)、`backups/`(24h/48h 冷备)
- `imtreed.log`(含 24h/48h 备份完成日志)

## 6. 遗留项(仍需审计)

- `VACUUM INTO` 仍走写连接;大库启动/24h 备份期间 AUTH/HTTP 可能短暂超时,
  soak 现在靠 `http_login_retry`/异常捕获兜底,产品侧未改。
- `extra_rows=11` 的逐消息 ID 未落档;仅从错误计数解释。若要严格证明均为
  “超时但已落库”,应在下一轮记录超时消息的 cmid 与最终行做对账。
- `INDEXED BY` 是否应换成 `(conv_id, client_msg_id, seq)` 复合索引未拍板;
  当前方案回归通过,但每次探测仍有一次临时排序/回表。
- 本复跑没有 pprof/heap;RSS 摆动未做堆剖析,仅有 RSS/FD 采样。
