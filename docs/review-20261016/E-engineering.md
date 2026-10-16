# 审计 E — 代码工程质量与并发正确性

- 仓库:`/opt/imtree`;基准文档:`docs/DESIGN.md`、`docs/PARAMS.md`、`docs/OPEN-QUESTIONS.md`、`docs/PROTOCOL.md`。
- 方法:**纯静态阅读**(本审计禁 terminal/execute_code),逐包核对 goroutine 生命周期、锁、共享状态、资源边界、错误处理、关停与部署。**未运行** `go vet`/`go test -race`/`staticcheck`,故并发结论以"静态未见/未见"标注,未证实处显式标『未证实』。
- 被审包:`internal/api`、`services`、`bwlimit`、`tunnel`、`noded`、`store`、`config`、`frame`、`transport`、`files`、`cmd/imtreed`、`deploy`。
- 每条发现格式:**文件:行号 + 证据片段 + 后果 + 修法**。行号基于当前工作副本。

---

## 1. 并发正确性

### 1.1 goroutine 生命周期与 ctx 取消

| 启动点 | 证据 | 取消/退出路径 | 判定 |
|---|---|---|---|
| 会话写循环 | `server.go:71` `go sess.writeLoop()` | 无 ctx;退出靠 `<-s.closed`(registry.go:206 `Close`)或写失败 | 有终止路径,但**强依赖 Close 被调用** |
| 每 TCP 连接 | `transport/tcp.go:118` `go func(){ t.apiSrv.ServeConn(conn); ... delete(t.conns,conn) }` | ServeConn 返回即收敛(注释:返回前保证 Close) | OK |
| 每 WS 连接 | `transport/ws.go:86` `w.apiSrv.ServeConn(newWSConn(ws))` | 同上 | OK |
| 节点本地→云端泵 | `noded/core_bridge.go:198` `go n.pumpLocalToCloud(s, b)` | `b.local.Read` 出错 / `close(b.stop)`;`core_bridge.go:40 shutdown()` 幂等关停 | OK,但发送无写超时(见 1.4) |
| DB 写循环 | `store/writer.go:39 writeLoop()` 单 goroutine | `close(d.tasks)`(store.go:75) | 有终止,**但与 InTx 竞争(见 §2 R8)** |
| 归档 GC | `cmd/imtreed/main.go:159` `go files.NewGCer(filesH).Run(ctx)` | `files/gc.go:31-42` ticker + `ctx.Done()` | OK |
| 定时冷备 | `main.go:192` 匿名 goroutine + `time.NewTicker(24h)` | `main.go:216-222` `select ctx.Done()` | 响应 ctx,但**无 WaitGroup、无人等待**(见 §4) |
| 隧道控制流等待 | `tunnel/server.go:48 Control()` 阻塞 `sess.Accept()` | `Close()`(109)后 Accept 返回 err | OK;但 Server 不持 ctx(见 §4 D2) |

**核查结论(原拟 1.1-A「bwlimit 计时器泄漏」**核验后**撤回)**:证据 `internal/bwlimit/bwlimit.go:149-155`:
```
149: 		t := time.NewTimer(wait)
150: 		select {
151: 		case <-ctx.Done():
152: 			t.Stop()
153: 			return ctx.Err()
154: 		case <-t.C:
```
ctx 取消分支已 `t.Stop()`(`152`),**无计时器泄漏**(正面)。

### 1.2 锁序与死锁风险

逐锁盘点(均在锁下访问,见 1.3):`api.Registry.mu`(session 表)、`api.Session.mu`/`wmu`、`api.streamRouter.mu`(路由表)、`services.Registry.mu`、`noded.session.mu`/`ridMu`/`writeMu`、`tunnel.Server.mu`、`transport.TCPServer.mu`/`WSServer.mu`、`wsConn.rmu`/`wmu`、`bwlimit.Limiter.mu`。

**结论:静态未发现跨包嵌套获取(held-and-wait)路径。** 证据:所有会话/流查找方法先释放自身锁再调用 `Enqueue`(如 `stream.go:132-160` lookup → 调用方在 `stream.go:262` 才 `Enqueue`;`handlers.go:205 deliver` 先 `SessionsOf` 返回切片再逐条 Enqueue)。`bwlimit.Wait` 在睡眠前释放全局 `l.mu`(`bwlimit.go:143` Unlock → 149 NewTimer → 下轮再 Lock),故限速不构成全局串行。

**发现 1.2-A(低,卡脸):流关闭绕过封装直取内部锁。** 证据 `internal/api/stream.go:276-278`:
```
276: srv.streams.mu.Lock()
277: (读取 byStream[...])
278: srv.streams.mu.Unlock()
```
随后又在 `286` `srv.streams.unbind(...)` 再次加同一把锁。后果:非死锁(两次获取已释放),但 handler 直接触碰路由表内部字段,破坏封装;若将来 `unbind` 内部再取他锁即成死锁面。修法:router 暴露 `LookupByStreamID`/`Unbind`,handler 只调方法。

### 1.3 数据竞态(共享 map 读写)

**结论:静态未见未加锁的共享 map 读写。** 证据(节选):
- session 表:`api/registry.go:33/45/60/75`(`Add`/`Remove`/`SessionsOf`/`attachDevice` 全在 `r.mu` 下)。
- 路由表:`api/stream.go:85/92/107/133/141/149`(bind/unbind/lookup* 全在 `r.mu` 下)。
- 服务表:`services/registry.go:72/101/119/128/156`(`Register`/`Unregister`/`Lookup`/`List`/`Summaries` 全在 `r.mu` 下)。
- 节点桥表:`noded/core_bridge.go:74/88/108/118/125`(`addBridge`/`removeBridge`/`dataTarget`/`lookupByStream`/`closeAll` 全在 `s.mu` 下)。
- 连接集:`transport/tcp.go:65/77/91/99/115/121/131`;`transport/ws.go:53/80/87/95`。
- 会话私有字段:`registry.go:116-134`(`UserID`/`DeviceID`/`IsAuthenticated`/`UnknownFrameCount`/`markAuthed`/`countUnknown`)。
- 正面:帧跨多处 Enqueue 共享,`stream.go:172 copyWithRID` 复制后改 RID,避免原地改共享帧。
- 补充(未证实):无 `go test -race` 证据;上述为静态判定,建议补 `-race` 与 `goleak`。

### 1.4 发送队列满时行为:不是「断连」而是**无界增长**

**发现 1.4-A(高):会话发送队列无上限,「队列满」永不发生,慢客户端可令单会话 OOM。**
- 证据 `internal/api/registry.go:102` 注释「发送队列:pending + wake 自信号;writer goroutine 独占 conn.Write」;`143-153`:
```
143: // Enqueue 把帧压入会话发送队列(非阻塞;会话已关闭则静默丢弃)。
145: func (s *Session) Enqueue(f *frame.Frame) {
...
151: 	s.wmu.Lock()
152: 	s.pending = append(s.pending, f)   // ← 无长度/字节上限
153: 	s.wmu.Unlock()
```
- 消费侧 `registry.go:189` `frame.WriteFrame(s.conn, f)`,而 **api 包内无 `SetWriteDeadline`**(全包 grep 无命中)。
- 后果:DESIGN 假设「丢消息=协议事故,背压交 TCP」不成立——队列没有上限,`Enqueue` 只 append,故**永远不会进入「满」状态、也永不触发 ERR_QUEUE_FULL 断连**(PROTOCOL.md:285 定义了 `ERR_QUEUE_FULL | 429`,代码无任何实现点)。当客户端不读(TCP 窗口 0),`WriteFrame` 在无写超时下阻塞,`writeLoop` 卡住,`pending` 无界增长 → 单个恶意/卡死会话即可耗尽进程内存(非全局锁阻塞,但内存放大为全进程级)。
- 修法:`Enqueue` 记录帧数/字节数并设上限(参考 `Messages.TotalMaxBytes` 或独立 `SessionQueueBytes`);超限时按 PROTOCOL.md:285 回 `ERR_QUEUE_FULL` 后 `closeAfter`(**真断连**);给 `conn` 设 `SetWriteDeadline`(或对 `WriteFrame` 包超时)。

---

## 2. 资源边界(内存上限 / 并发上限 / fd / 临时文件 / SQLite)

**发现 2-A(中):无「最大并发流」与「发送队列上限」的执行点,PARAMS 明文要求。**
- 基准 `docs/PARAMS.md:11`:「并发:每用户 in-flight bulk ≤3(FIFO 排队,队列≤20,满拒并回队列位置);每节点中继流 ≤8」;`docs/PROTOCOL.md:285` 定义 `ERR_QUEUE_FULL`。
- 代码:`api/stream.go` 的 `handleStreamOpen`(224-262)与 `(r *streamRouter) bind`(91)均**无计数/上限判断**;`noded/core_bridge.go:73 addBridge` 亦无「≤8 桥」限制;全仓 grep 无 `≤3`/`≤8`/`70` 等并发闸。后果:并发流数无界,可被单节点/单用户放大到任意多,叠加 2-B 每帧 16MiB → 资源放大。修法:在 `handleStreamOpen` 与 `addBridge` 处强制计数 + 超限回 `ERR_QUEUE_FULL`/断流。

**发现 2-B(中):单帧上限 16MiB,读缓冲按帧长分配,会话无内存预算。**
- 证据 `internal/frame/frame.go:21` `MaxFrameBytes uint32 = 16*1024*1024`;`frame.go:132-135` 校验后 `body := make([]byte, total)`;`frame.go:144` `payload := make([]byte, total-HeaderSize)`。后果:单个合法帧即可让一条连接占用 ~16MiB;并发 N 连接峰值 ≈ N×16MiB,无每会话读预算。修法:为控制类连接设更小的 `MaxFrameBytes`,或对每连接累计读字节设预算并在超限时断连。

**发现 2-C(高):流路由表绑定在异常断连时不清理 → 映射泄漏。**
- 证据:全仓 `unbind` **唯一调用者**是 `api/stream.go:286`(`handleStreamClose`);`api/registry.go:206-210` `Session.Close()` 只做 `s.srv.registry.Remove(s)` + `s.conn.Close()`。后果:客户端在流进行中掉线(不发 CLOSE),`streamRouter` 的 `byStream/bySess/byCliRID/byProvRID/pridSeq` 条目**永久驻留**,映射随每次异常断连单调增长(内存泄漏 + 陈旧 `bySess` 映射)。修法:`streamRouter` 增 `UnbindSession(sess)`,`Session.Close()` 时调用,清该会话全部绑定。

**发现 2-D(中):上传分片 idx 无上界 → 配额旁路与磁盘耗尽。**
- 证据 `internal/files/handlers.go:356-360`:
```
356: idx, err := strconv.Atoi(idxStr)
357: if err != nil || idx < 0 { ... }   // ← 只判非负,无上界(=chunk_total/≤size)
```
- 配额在 `initiate` 按**声明 size** 计(`handlers.go:255` `used+req.Size > UserQuotaBytes`),而 `putChunk` 每片实写 ≤8MiB 到新文件而不扣配额;`storageCheck` 仅在 `initiate`(245)。后果:客户端可 initiate 声明极小 size,然后 PUT `/files/{id}/chunks/0..N`(N 任意大)写入海量 8MiB 分片 → **磁盘被写满(配额/水位预检旁路)**。修法:`putChunk` 校验 `idx < chunkTotal`;按实写字节累计配额;对同 file_id 分片总字节设上限。

**发现 2-E(低):`mergeMain` 临时文件成孤儿且 GC 不回收。**
- 证据 `internal/files/blob.go:101` `tmp, err := os.CreateTemp(b.baseDir, ".tmp_main_*")`(落在 `blobs/` 根,非 `<id>/` 内);清理函数 `dropChunks`(133-151)只遍历并删 `<id>/` 目录内容。后果:合并中途崩溃留下的 `.tmp_main_*` 位于 `blobs/` 根,永不被 GC/`dropChunks` 触及 → 孤儿临时文件累积。修法:`mergeMain` 的 tmp 放 `<id>/` 内(与 `writeChunk` 一致,`blob.go:57`);或启动/GC 时扫 `blobs/.tmp_*`。

**正面**:`writeChunk`(blob.go:57-74)`CreateTemp`+`defer os.Remove`+`rename` 原子替换;`download` 有 `defer f.Close()`(handlers.go:605);`digestChunks` 逐片 `f.Close()`(handlers.go:652/655) — fd 未见明显泄漏。

**发现 2-F(高):写队列关闭与 InTx 入队竞争 → `send on closed channel` panic。**
- 证据 `internal/store/writer.go:22-29`:
```
22: 	t := &task{fn: fn, done: make(chan error, 1)}
23: 	select {
24: 	case d.tasks <- t: // 队列满=背压,提交侧阻塞(Q8 写路径)
25: 	case <-ctx.Done():
26: 		return ctx.Err()
27: 	case <-d.done:
28: 		return fmt.Errorf("store: 写队列已关闭")
```
- 关闭侧 `internal/store/store.go:75` `close(d.tasks) // 不再接受新任务`。
- 后果:`d.done` 只在 `writeLoop` **退出后**才 `close`(writer.go:40 `defer close(d.done)`)。若某 `InTx` 正阻塞在第 24 行(队满背压),此时 `Close()` 在第 75 行 `close(d.tasks)`,该 goroutine 从就绪的 `d.tasks <- t` 分支醒来 → **向已关闭 channel 发送,进程 panic**(§4 的关停顺序还会真实制造这个窗口)。修法:`Close` 用 `sync.Once`,先置 `closed` 标志再排空;`InTx` 首个 select 加 `case <-d.done`;或用 `WaitGroup` 等 `writeLoop` 排空后再关。

**发现 2-G(低):写队列容量 256 硬编码。** 证据 `store.go:67` `tasks: make(chan *task, 256)`。后果:背压阈值非配置项,与 PARAMS 无锚点。修法:入 config(`DB.WriteQueueSize`)并写 PARAMS。

---

## 3. 错误处理与 panic 路径

### 3.1 ★ 远程输入可触发的 panic(无 recover 兜底)

**发现 3-A(严重/最高危):缺 `client_msg_id` 的 MSG/REVOKE 帧 → nil 解引用 panic → 整进程崩溃。**
- 证据 `internal/api/handlers.go`(`handleMsg` 32-79,`handleRevoke` 80-100):
```
 37: 	cmid := *p.ClientMsgID          // ← 无 nil 判空
 61: 	convID, cmid := conv, *p.ClientMsgID
 99: 	convID, cmid, kind := conv, *p.ClientMsgID, "revoke"
```
- 校验缺口:`internal/frame/types.go:127-141` `MsgPayload.Validate()` 仅对 `conv_id`/`kind` 调 `requireField`(131:`kind`),**未对 `client_msg_id` 判空**(全文件 grep 无该字段的 nil 检查)。故缺该字段的帧能通过 `Validate` 进入 handler。
- 无隔离:`recover()` 全仓 **0 命中**(grep `recover\(\)` total_count=0);`transport/tcp.go:118`、`ws.go:86` 的每连接 goroutine 与 `api/server.go` 的 `ServeConn` 调用链上**均无 `defer recover()`**。
- 后果:任意**已鉴权客户端**发送一条 `{"conv_id":...,"kind":"text"}`(省略 `client_msg_id`)的 MSG 帧,或省略该字段的 REVOKE 帧,即触发 nil 指针解引用 → Go runtime 未捕获 panic → **整个 imtreed 进程退出**(全体用户/全部会话中断、节点隧道断开)。重连窗口内可反复触发 → 全服 DoS。此为可远程、低成本、致命的可用性缺陷。
- 修法:(1)`Validate` 增 `requireField("MSG","client_msg_id", p.ClientMsgID!=nil && *p.ClientMsgID!="")`,REVOKE 同理;(2)三个解引用点前判空并回 `ERR_*`;(3)`ServeConn` 顶层 `defer func(){ if r:=recover(); r!=nil { log + Close } }()` 作为纵深防御(至少隔离单连接,不拖垮进程)。

**发现 3-B(中):`MustJSONFrame` 序列化失败即 panic(文档化,但无隔离)。**
- 证据 `internal/frame/frame.go:149-151`(函数名 `Must*`,注释标注序列化失败 panic);调用点多处(如 `noded/core_bridge.go:206` 等)。后果:一旦某 payload 含不可序列化值(理论上 json.Marshal 对结构体不易失败),结合 3-A 的无 recover,仍是进程级风险。修法:改 `JSONFrame(...) (*Frame,error)` 由调用方处理;或确保输入恒可序列化并加 recover 兜底。

**未发现/正面**:`stream.go:249` `ps, _ := ent.Provider.Ref.(*Session)` 为带 `ok` 的类型断言(安全);`frame.go:132-135` 在 `make` 前已校验 `total > MaxFrameBytes`(无越界分配);未发现可由网络输入触发的索引越界(所有 `Atoi`/切分均判错)。**其余 panic 面(数组索引、双重断言)未证实**——需 `go vet`/fuzz 佐证。

### 3.2 被吞掉的 error(`_ =` / 忽略返回值)

全仓 `_ =`/`, _ :=` 共 **96 处**(含测试);生产路径关键项:
- `internal/store/writer.go:53` `_ = tx.Rollback()` — 可接受(回滚失败不可补救)。
- `internal/api/handlers.go:419` `_ = json.NewDecoder(r.Body).Decode(&req)` — **静默吞畸形 JSON**(注释称"允许空体",但也吞了坏体,客户端收到误导性成功)。
- `internal/api/handlers.go:485` `_ = h.blobs.writeState(id, per)` — 吞 sidecar 写失败,状态与磁盘不一致无告警。
- `cmd/imtreed/main.go:210` `n, _ := backup.Prune(dest, 7)` — 吞保留清理错误,备份堆积无感知。
- `internal/files/blob.go:159` `_ = os.Remove(...)`;`store.go:54/61/62` `_ = ...Close()`;`transport/tcp.go:68/102/110/139`、`ws.go:99` `_ = ...Close()` — 多为关连接,可接受;但 `tcp.go:102` 关连接失败时无日志,若真失败即 fd 泄漏**无迹可查**。
- **`internal/auth/*` 的 `pem.Decode`**(`pki.go:97/105`、`verify.go:14`)忽略 `ok` 返回值 → 非 PEM 输入返回 `(nil,nil)`,需下游判空(**是否存在 nil 解引用未证实**)。
- 空 `if err != nil {}` 形态:未发现明显样例(未证实,建议 `errcheck`/`ineffassign` 接入 CI)。

---

## 4. 优雅关停

**正面**:`cmd/imtreed/main.go:320` `signal.Notify(ch, os.Interrupt, syscall.SIGTERM)`;`329` `cfg.ShutdownTimeout`;`332-334` `wsSrv.Shutdown`/`tcpSrv.Shutdown`/`apiSrv.Shutdown`。各后台 goroutine(GC、备份、bwlimit 等待)均接收同一 ctx。

**发现 4-A(高):关停缺同步屏障 —— `cancel()` 只置位不等待,后台 goroutine 可能与 `db.Close()` 并发。**
- 证据 `cmd/imtreed/main.go:318-339`:第 `337` 行 `cancel() // 停写队列与后台任务` **显式调用**(在 `return` 前);随后 `return` 触发 defer 栈:`main.go:330 defer shutCancel()` → `main.go:136 defer db.Close()`(注册早在 136)。故实际顺序为 `cancel()`(337)→ `db.Close()`(136)。
- **修正说明**:此处**非**「db.Close() 早于 cancel()」的顺序倒置(`cancel()` 确在 337 先执行);真正的缺陷是 `cancel()`(main.go:129 的 ctx)仅发送取消信号,**不让出调度、不等待**。
- 后果:`main.go:159`(`go files.NewGCer(filesH).Run(ctx)`)与 `main.go:192`(备份 goroutine)**均未纳入任何 `WaitGroup`**,无人等待其退出;`db.Close()`(`store.go:74-84`,内含 `close(d.tasks)`)可在 GCer/备份仍处于 `InTx`(writer.go:24 队满阻塞)时执行 → 命中 §2-F 的 `send on closed channel` panic,或 `database is closed`。关停路径本身即可崩溃。
- 修法:引入 `sync.WaitGroup`:①停监听 + `srv.Shutdown` → ②`cancel()` → ③`wg.Wait()` 等 GCer/备份/写循环退出 → ④`db.Close()`;不要靠 defer 栈隐式排序。

**发现 4-B(中):备份/隧道 goroutine 未纳入关停等待。** 证据 `main.go:192-224` 备份 goroutine(`run()` 可能正执行 `VACUUM INTO` 长事务)无 WaitGroup;`tunnel.Server`(`tunnel/server.go`)不持 ctx,活动节点会话仅在进程退出时被动中断。后果:关停时备份可能被中途打断留半成品(`.db` 部分文件由 `VACUUM INTO` 保证原子,但 manifest 可能缺失)。修法:备份 goroutine 纳入 `sync.WaitGroup`,`ShutdownTimeout` 内等待。

**核查结论(原拟 4-C 撤回):** 同 §1.1 核验,`bwlimit.Wait` 在 ctx 取消时已 `t.Stop()`(`bwlimit.go:152`),**无定时器泄漏**,不列为发现。

---

## 5. 代码卡脸 / 遗留 / 包边界

**发现 5-A(高,卡脸):注释与实现不符 —— `MsgPayload.Validate` 文件注释声称校验 `client_msg_id`,代码未校验。**
- 证据 `internal/frame/types.go:125-138`:
```
125: // Validate 发送方向必填校验(conv_id/client_msg_id/kind);seq 由服务端分配,…
128: 	if err := requireField("MSG", "conv_id", p.ConvID != nil && *p.ConvID != ""); …
131: 	if err := requireField("MSG", "kind", p.Kind != nil && msgKinds[*p.Kind]); …
```
- 注释点名 `client_msg_id`,但函数体只校验 `conv_id`(128)与 `kind`(131)。后果:误导审阅者以为该字段已防,实为 §3-A 的根源。修法:补 `requireField("MSG","client_msg_id", …)`;注释与实现对齐。

**发现 5-B(中):占位/未接线实现(带关键词)。**
- `internal/files/handlers.go:512` `// TODO(Q12): complete 后异步生成缩略图(…本包只留钩子位)` — 缩略图未实现,静默返回 ready(客户端据 `thumb_status` 拉图会 404)。
- `internal/files/handlers.go:575-576` `// download … 鉴权占位(identify)…TODO(§5.4):接入 grants 验签+会话成员判定后只换鉴权` — **下载仅按 owner 鉴权**,grants 验签/成员判定缺失(安全面,详见审计 C/D,此处仅记遗留)。
- `internal/files/handlers.go:39` `// [已废弃]旧占位头` — 死常量注释。
- `internal/files/gc.go:4` `// deleted=tombstone 30 天后物理删的 janitor 为 TODO(与备份/磁盘水位(Q14)一并接线)` — 墓碑物理删除未实现,`deleted` 行永久驻留。
- `internal/config/config.go:41` `// HTTP/WS 监听占位(DESIGN 端口未裁决,P1 默认 :8443)` — 部署面见 §6-C。
- **未接线(死代码)**:`store.go:86-88` `Checkpoint()` 注释「P1 由主会话接调度」;全仓 grep `.Checkpoint(` / `IntegrityCheck(` **仅 2 命中,均为 store 包内定义,无任何调用者** → 每日 checkpoint 与每周 integrity_check(PARAMS.md:26)未接入(见 §6)。

**发现 5-C(低):重复常量/魔法数字。**
- `holdDays = 30`(`handlers.go:519`,hold 路径 `541` 使用)与 `cfg.Files.GCHoldDuration`(`handlers.go:268`,initiate 的 expect_message hold)两处各自表达「30 天」→ config 改一处、另一处不跟随(不一致)。
- `uploadGraceS = 24*3600`(`handlers.go:40`,注释「config 暂无此参」)与 GC 的 24h 判据(`gc.go:1-2`)、DB `ListGCCandidates` 各写一遍。
- `readyGraceS = 48*3600`、`gcTickS = 3600`(`gc.go:15-16`)未进 config;`store.go:67` 队列 256;`main.go:214` 备份周期 24h、`main.go:210` `Prune(dest, 7)` 保留份数 — 均为硬编码。
- 修法:统一收敛到 config 并写入 PARAMS(项目自身规则:config.go:3「改默认值必须同步改 PARAMS.md」)。

**发现 5-D(中):魔法数字与 PARAMS 不一致(bwlimit burst / L3)。**
- 基准 `docs/PARAMS.md:9`:「三层令牌桶(…burst 64KB)」。
- 代码 `cmd/imtreed/main.go:190` `apiSrv.SetBWLimit(bwlimit.New(ps, pu, pn, 0))` → `burst=0`;`internal/bwlimit/bwlimit.go:74` 「burst<=0 时取各档自身速率值」→ L1 burst = 1MB(默认单流速率),**与 PARAMS 64KB 不符**。后果:突发容忍度被放大 ~16 倍,突发整形失效。
- 另:`main.go:187-188` 注释自承「节点档 10MB/s 占位——节点档应按出口标称 80% 配」,而 PARAMS.md:9 要求 L3=出口标称×80% → **L3 未按出口标称计算,用常量占位**。
- 修法:装配处传 `64<<10`;L3 由运行时出口标称 ×0.8 计算或写入 config 并同步 PARAMS。

**包边界(正面)**:未发现下层包 import 上层(依赖方向 `cmd→api/noded/files/tunnel/store/config`;`noded→frame/tunnel`;`files→store/config/audit`),无倒置。

---

## 6. 配置与部署

**发现 6-A(中):`Validate` 缺下界校验 → `chunk_size=0` 触发整数除零 panic。**
- 证据 `internal/config/load.go:132-157` 校验项:ListenAddr/DataDir 非空(`133`)、水位单调(`136-139`)、MaxFileSize≤HardCap(`142`)、L1 TTL 窗(`145`)、agent TTL(`148`)、PKI 叶 1..397(`151`)、DB BusyTimeout>0 & ReadPoolSize≥1(`154`)。**未校验** `Files.ChunkSizeBytes`/`UserQuotaBytes`/`MaxFileSizeBytes` 的正下界。
- 触发点 `internal/files/handlers.go:280` `chunkTotal := int((req.Size + chunkSize - 1) / chunkSize)` — 以片长为除数;若配置 `chunk_size_bytes: 0`,首个 `POST /files` initiate 即整数除零 panic → 结合全仓无 recover(§3-A),全进程崩溃。
- 修法:`Validate` 增 `ChunkSizeBytes>0 && UserQuotaBytes>0 && MaxFileSizeBytes>0`。

**发现 6-B(低):未知配置字段静默忽略。** 证据 `load.go:113` `json.Unmarshal(raw, cfg)`(合并进默认)。后果:字段名拼错被静默丢弃,运维以为生效。修法:改用 `json.Decoder`+`DisallowUnknownFields`,或校验已解析键集合。

**发现 6-C(中):默认监听绑定全网卡,`Validate` 不校验绑定安全。** 证据 `config.go:41` 「P1 默认 :8443」(等价 `0.0.0.0`);`load.go:133` 仅判 `ListenAddr != ""`。后果:NAT/防火墙未挡时控制面直接暴露公网(即便自签 TLS,仍是面)。修法:默认绑 `127.0.0.1` 并在部署文档要求显式放开;`Validate` 对通配绑定给出显式确认项。附带:`DataDir` 的存在/可写性亦未校验。

**部署加固(deploy/imtreed.service,已核实):**
- **已有(良好)**:`User/Group=imtree`(:13-14)、`NoNewPrivileges=true`(:20)、`ProtectSystem=strict`(:21)、`ProtectHome=true`(:22)、`PrivateTmp=true`(:23)、`ReadWritePaths=/var/lib/imtree`(:24)、`CapabilityBoundingSet=`(空,:25)、`AmbientCapabilities=`(空,:26)、`LimitNOFILE=65535`(:27)、`Restart=on-failure`+`RestartSec=2`(:17-18)。
- **缺口(建议补)**:
  - `ProtectKernelTunables=true`、`ProtectKernelModules=true`、`ProtectKernelLogs=true`、`ProtectControlGroups=true`
  - `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`(限网络族)
  - `SystemCallFilter=@system-service`、`SystemCallArchitectures=native`
  - `PrivateDevices=true`、`ProtectClock=true`、`ProtectHostname=true`、`ProtectProc=invisible`
  - `MemoryMax=`/`MemoryHigh=`(配合 §1.4/§2-B 的内存放大,作为 OOM 最后防线)
  - `TimeoutStopSec=`(与 §4 优雅关停对齐)、`WatchdogSec=`
  - **注意**:切勿加 `MemoryDenyWriteExecute=true`(与 Go runtime JIT/写执行冲突)。
- 说明:`Restart=on-failure` 会自动重启 panic 崩溃,缓解 §3-A 的**持续时间**但**不缓解**在途会话/内存丢失;不能替代修复。

---

## Top 10 风险清单(按严重度)

1. **[P0 严重] 远程 nil 解引用 panic 且全仓零 recover** — `handlers.go:37/61/99` 对 `*p.ClientMsgID` 无判空,`types.go:128/131` Validate 未覆盖该字段,`recover()` 0 命中 → 已鉴权客户端发一条缺 `client_msg_id` 的 MSG/REVOKE 帧即**整进程崩溃、全服中断**,可反复触发(§3-A)。修:Validate 补字段 + 解引用判空 + `ServeConn` 顶层 recover。
2. **[P0 高] 会话发送队列无上限 + 无写超时** — `registry.go:145-158` `pending` 只 append 无上限,`registry.go:189` `WriteFrame` 无 deadline → 不读的客户端令单会话内存无界增长至 OOM,且「满→ERR_QUEUE_FULL 断连」永不触发(§1.4-A)。修:队列上限 + 写超时 + 超限真断连。
3. **[P1 高] 写队列关闭与 `InTx` 入队竞争 → `send on closed channel` panic** — `store.go:75` `close(d.tasks)` vs `writer.go:22-28` 队满阻塞 select;§4-A 关停无屏障使窗口在退出时真实存在(§2-F/§4-A)。修:`sync.Once`+关闭标志+WaitGroup。
4. **[P1 高] 流路由表异常断连不清理 → 绑定泄漏** — `unbind` 唯一调用点在正常 CLOSE(`stream.go:286`),`registry.go:206-213 Session.Close` 不清 `bySess/byCliRID/byProvRID/byStream`(§2-C)。修:`UnbindSession` 挂到 Close。
5. **[P1 高] 上传分片 idx 无上界 + 配额按声明计 → 磁盘耗尽/配额旁路** — `handlers.go:356-360` 只判非负,`handlers.go:255` 配额只算声明 size(§2-D)。修:idx<chunk_total + 实写字节计额。
6. **[P1 高] PARAMS 明文的并发/队列闸未实现** — `PARAMS.md:11`(≤3/≤20/≤8)与 `PROTOCOL.md:285` `ERR_QUEUE_FULL` 在 `stream.go`/`core_bridge.go` 无执行点(§1.4-A/§2-A)。修:在 STREAM_OPEN/桥注册处强制计数+拒绝。
7. **[P2 中] WAL 每日 checkpoint 与每周 integrity_check 未接线** — `store.go:86-88` `Checkpoint()` 无调用者(全仓 grep 仅定义),`PARAMS.md:26` 要求每日 TRUNCATE + 每周 integrity_check 落空(§2/§5-B)。修:接入 ctx 定时器(主会话调度)。
8. **[P2 中] config 缺下界校验 + 默认绑全网卡** — `chunk_size=0` 致 `handlers.go:280` 除零 panic;`config.go:41` 默认 `:8443` 全接口,`load.go:133` 不校验绑定(§6-A/§6-C)。修:Validate 补下界;默认回环。
9. **[P2 中] noded 桥无数量上限 + 本地写无超时/无背压** — `core_bridge.go:193-198` 每条 STREAM_OPEN 起一个泵 goroutine、`addBridge` 无 ≤8 限制;`handleData` 同步 `local.Write` 无 deadline,慢本地服务拖住整条控制循环(§1.1/§2-A)。修:桥计数上限 + 写超时。
10. **[P3 低] 部署加固不完整 + 卡脸遗留** — `deploy/imtreed.service` 缺 syscall/地址族/内存/Proc 类加固(§6);`handlers.go:512/575-576`、`gc.go:4` 占位,TODO 散布,注释与实现不符(`types.go:125`)(§5)。

**正面小结**:锁全面、共享 map 均在锁下(`api`/`services`/`noded`/`transport`)、无跨锁嵌套、包边界无倒置、`bwlimit` 计时器正确 Stop、`writeChunk`/`download` 的 fd 与临时文件基本干净、帧长先校验后 `make`(无越界分配)。**主要问题集中在「边界/上限缺失」「错误处理零兜底」「关停同步」三类**——正是弱模型实现最易遗漏之处。

*(审计局限:全程只读静态分析,未运行 `go vet`/`go test -race`/`staticcheck`/`goleak`;§1 竞态结论为静态判定,建议后续补运行时证据。未证实项已在正文标注。)*

