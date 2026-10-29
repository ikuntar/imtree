# 取证验证(最小闭环)

`python3 scripts/verify/forensics/run.py` —— 起一套本地全链(复用 `scripts/e2e/journeys.py`),
只验三条取证断言,全 PASS 退出 0,任一 FAIL 退出 1。跑完 SIGTERM 收尾,现场留在 `J.BASE`。

原则:**库与磁盘是第一真相**,API 只复核「对外可观察行为一致」。链重算在 Python 侧独立
复刻 `internal/audit.ComputeEntryHash`(不 import Go),不看服务端自评。

## 三条断言 × 取证意义 × 排查入口

| # | 断言 | 取证意义 | 排查入口 |
|---|------|----------|----------|
| 1 | **审计链**(A1–A6):全链重算通过;任意前缀独立验过;改 `actor`/`detail`/`ts` 任一字段后库重算与服务端 `chain_ok` 双假;复原后重新验过 | 「某时间段内谁做了什么」这块证据自洽,且截取任意历史片段仍能单独证明未被改动;反之,一行被改必留痕,不能靠改库洗白历史 | `audit_log`(seq/prev_hash/entry_hash 列);公式 `SHA256(hex(prev_hash)‖"audit1\|seq\|ts\|" + len前缀字段…)`;服务端 `GET /v1/admin/audit` 的 `chain_ok`/`chain_broken_at`;Go 侧 `internal/audit/{audit,verify,sqlstore}.go` |
| 2 | **删除残留**(B0–B9):`files.status=deleted` 且 `deleted_at` 在;`blobs/<id>` 主对象与分片目录消失;`/v1/me.used_bytes` 回落;`messages.attachments` 里该 `file_id` 仍在;再下载 410 `ERR_FILE_DELETED` | 用户「删了」必须有可核验的终态:内容不可再读(410)、磁盘真的让位(不留孤儿)、配额真的归还;同时历史消息仍能展示「文件名 · 已删除」,即删内容≠改历史 | `files` 行(status/deleted_at/path);`<DataDir>/blobs/<id>`(文件或目录是否还在);`messages.attachments` JSON;`DELETE /files/{id}` 的 `freed_bytes`;`internal/files/handlers.go` `deleteFile`/`releaseFileBlobs`、`internal/store/files.go` `MarkFileDeleted` |
| 3 | **配额守恒**(C1–C4):3 个已知大小文件后 `used == sum`;API 值与 `SUM(size) WHERE status<>'deleted'` 同口径;删 1 个后精确减该 size;未删文件仍 `ready` | 配额是计费/限额的账本:账实必须相符,删除必须等额退回,且不能错杀邻居文件。容差 0,依赖默认 GC 宽限(48h)未触发 | `/v1/me.storage.used_bytes`;`files` 求和口径;`internal/files/store_bridge.go` `usedBytes`、`handlers.go` `deleteFile`;`internal/config/load.go` 配额/GC 默认值 |

## 读报告的姿势

- 每条断言输出 `PASS/FAIL` + 实际值(行数、seq、字节数、used 前后值),失败不中断,末尾汇总。
- `A5.*` 三条是**破坏性验证**:脚本改库后立刻复原,并断言复原后整链重新验过(A6);
  若 A5 PASS 而 A6 FAIL,说明改动没还原干净 —— 该现场不要复用,重新跑。
- B 组看 `B6` 与 `B7` 一起读:磁盘残留而配额已退 = 孤儿 blob(GC/巡检兜底),反之 = 账未销。
