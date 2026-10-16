# C3 — 数据面安全审计

范围:internal/files/、internal/adminapi/、internal/sharewebdav/、internal/store/(全部 SQL)、internal/adapters/store_adapter.go、internal/backup/、cmd/imtree-node 中调用 sharewebdav 的部分。
只读审计,未改代码。

## 发现

### C3-01 [P1] files:配额按「声明 size」计,磁盘实际可写入远超声明——配额/磁盘绕过
`internal/files/store_bridge.go:47-57` `usedBytes` 求和的是 `files.size`(initiate 时客户端声明的 size),不是已落盘分片字节:
```sql
SELECT SUM(size) FROM files WHERE owner_id=? AND status != 'deleted'
```
而 `internal/files/handlers.go:339-395` `putChunk` **完全不校验 idx 是否落在 `ceil(size/chunkSize)` 范围内**,也不校验「已收分片累计字节 ≤ 声明 size」;`file_chunks` 里同一 file_id 可有任意多 idx(仅 complete 时才用 `sum != row.Size` 拒收,但那时字节已落盘)。
利用场景:普通用户 initiate 一个 `size=8MiB`(甚至 `size=1`)的文件,配额只消耗 8MiB,然后 `PUT /files/{id}/chunks/0..N` 各 8MiB,`<DataDir>/blobs/<id>/` 实际增长 N×8MiB,而 `usedBytes` 恒为 8MiB。重复 initiate 即可无上限写满 `<DataDir>`(磁盘水位只在 initiate 时检查一次,见 C3-03),填满后全会话/消息入库都可能受影响。属认证后 DoS + 配额绕过。
修复:①`usedBytes` 改为 `SUM(files.size)` 之外再叠加 `(SELECT COALESCE(SUM(size),0) FROM file_chunks fc JOIN files f ON f.id=fc.file_id AND f.owner_id=?)`,或直接对 file_chunks 按 owner 求和;②`putChunk` 增校验:idx 必须 `< (row.Size + ChunkSizeBytes - 1)/ChunkSizeBytes`,且 `SUM(已收分片 size)+n <= row.Size`。

### C3-02 [P2] files:超限分片先落盘后拒绝,遗留未记账脏文件(可无限累积)
`internal/files/handlers.go:378-387`:先 `writeChunk`(内部 rename 到位),再判 `if n > ChunkSizeBytes` 返回 413:
```go
n, err := h.blobs.writeChunk(id, idx, io.TeeReader(io.LimitReader(r.Body, lim), hasher))
...
if n > h.cfg.Files.ChunkSizeBytes { writeErr(...); return }   // 文件已落盘且未写 file_chunks
```
`lim = ChunkSizeBytes+1`,每次可留下 8MiB+1 字节的 `chunk_<idx>`,且**不进 `file_chunks`** → 连 C3-01 里那层(错误的)记账都绕过,也不被 24h GC 的 DB 扫描覆盖(物理清理只看文件行)。修复:先在临时文件上写并计数,超限即删 tmp 不 rename(或写 `0o` 前先判断),再记账。

### C3-03 [P2] files:磁盘水位只在 initiate 检查,分片写路径无水位门
`internal/files/handlers.go:244-248`(仅 initiate 调 `storageCheck`)、`:339-395`(putChunk 无任何 Statfs 检查)。配合 C3-01,可在 initiate 通过后继续写满盘。修复:`putChunk` 每次(或每 N 次)复查 `storageCheck`。

### C3-04 [P2] files:complete 允许请求体 sha256 覆盖 initiate 声明,且不回写 files.sha256
`internal/files/handlers.go:430-433`:
```go
declared := strings.ToLower(req.SHA256)
if declared == "" { declared = row.SHA256 }
```
`CompleteFile`(internal/store/files.go:39-51)只置 status/completed_at,**不更新 sha256**。于是 initiate 声明 `sha256=A`、complete 提交 `sha256=B`(B=实际内容)可成功 ready,而 `files.sha256` 永远停在 A。任何以 `files.sha256` 做去重/完整性/分享判定的下游逻辑会拿到错误值(本仓库内去重实现未证实)。修复:complete 成功后 `UPDATE files SET sha256=?`;或禁止请求体覆盖、只认 initiate 声明。

### C3-05 [P2] files:hold 端点恒失败(参数不合法)
`internal/files/handlers.go:542` 传 `reason="outbox"`,而 `internal/store/files.go:56-58` 只接受 `"manual"|"expect_message"`,直接 `return fmt.Errorf(...)` → 每次 `POST /files/{id}/hold` 都回 `ERR_INTERNAL`(500),Q13「outbox 续命」实际不可用。另外 `handlers.go:537` 的 `row.Status == "deleted"` 分支不可达(loadOwnFile 已把 deleted 映射成 410)。修复:handler 传 `"manual"`,或 store 白名单加 `"outbox"`。

### C3-06 [P2] files:download 只做「属主」判定,§5.4 的 grant/会话成员资格未实现
`internal/files/handlers.go:577-608`:`loadOwnFile`(owner 校验)后直接 `openMain`+`http.ServeContent`;handler 注释自认 `TODO(§5.4):接入 grants 验签+会话成员判定后只换鉴权`。结论:未实现——当前既没有「会话成员可读」的授权路径(消息里分享给会话成员的文件对端拿不到),也没有 grant 校验代码可被绕过。若后续把判定改为「同一会话成员」需重审。`/files` 无任何 ACL 中间件。修复:接入 grants 验签 + 会话成员判定。

### 已确认安全(数据面 files)
- 路径穿越:`validFileID`(handlers.go:183-193)只允许 `[0-9a-f]` 且 ≤64 字符;`chunkPath/mainPath`(blob.go:41-49)由 `filepath.Join(baseDir,fileID,...)` 拼,fileID 不含 `/`、`..` → 无穿越。chunk idx 经 `strconv.Atoi` 成 int 再 `strconv.Itoa` 拼 `chunk_<n>`(blob.go:42)→ 无穿越、无负号注入。
- 负数 idx:`handlers.go:357` `idx < 0` 已拒。
- IDOR:PUT chunk / complete / hold / release / GET 全部经 `loadOwnFile`(handlers.go:313-333)`r.OwnerID != uid → 404`,用户 A 无法对 B 的 file_id 操作(含 complete/hold/release)。✔
- complete 整体哈希是对**已落盘分片字节**重算:`digestChunks`(handlers.go:641-659)逐片 `os.Open` + `io.Copy(io.MultiWriter(hs, overall), f)` 现算 sha256,与 DB 记录比对后合并,不是信任客户端声明。✔(`file_chunks.hash` 也是服务端写盘时 TeeReader 实算的,handlers.go:378)
- Range/条件请求走标准库 `http.ServeContent`(handlers.go:607),多段 Range/整数溢出/畸形头由 stdlib 处理;ETag=内容 sha256。✔
- 落盘原子性:`writeChunk`/`mergeMain` 均 `os.CreateTemp`+`os.Rename`(blob.go:52-75、99-129),同盘原子替换,无半写主对象。✔
- 分片目录权限 `0o750`、blobs 基目录 `0o750`(blob.go:24、54)。

### C3-07 [P2] sharewebdav:库层写入非原子(直接覆盖目标文件),且无 symlink 防护
- `internal/sharewebdav/server.go:77-81` 直接把 `webdav.Handler{FileSystem: webdav.Dir(s.root)}` 交出,写入原语是库的 `Dir.OpenFile`(`x/net@v0.61.0/webdav/file.go:95-104`,直接 `os.OpenFile(resolve(name), flag, perm)`),**无临时文件+rename**。客户端 PUT 中断/并发同名写会留下半截文件并对外可见(读侧可能读到破损内容)。修复:自定义 FileSystem,把 PUT 落 `.tmp` 再 `os.Rename`,或改为只读共享。
- **符号链接可跨出共享根**(未证实到具体利用链,但库行为已确认):`Dir.resolve`(`file.go:75-86`)只做 `path.Clean`+`filepath.Join`,`OpenFile/Stat/RemoveAll/Rename` 全部直接对拼出的路径调 `os.*` → **不校验 realpath,不拒绝 symlink**。若共享根内存在指向根外的符号链接(用户自建,或该目录被解压/同步自不可信来源),WebDAV 客户端经该路径即可读/写根外文件。修复:在 `Handler()` 前包一层自研 FileSystem,对 resolve 结果做 `filepath.EvalSymlinks` + 前缀包含校验(且要求 root 自身 realpath 化),或挂载前用 `find -type l` 拒绝共享树内符号链接。

### 已确认安全(sharewebdav / cmd/imtree-node)
- 只读白名单不可经方法大小写绕过:`readOnlyWhitelist[r.Method]`(server.go:25-30、86-94)是区分大小写的 map;Go 的 `http.Server` 不做方法规范化,`put`/`PUT`/`Move` 等一律落到白名单外 → 403。库侧 `webdav.Handler` 亦按字面量比较方法。
- `X-HTTP-Method-Override` 不可绕过:在 `internal/sharewebdav/` 与 `x/net@v0.61.0/webdav/` 全量检索 `MethodOverride|Method-Override|X-HTTP` **零命中**(0 matches),两边都不读该头。`OPTIONS` 在白名单内,但库对 OPTIONS 只回 Allow 列表,不产生写。
- MOVE/COPY 的 `Destination` 逃逸被库拦住:`webdav.go:340-368` 解析 Destination,`u.Host != "" && u.Host != r.Host` → 502 `errInvalidDestination`(跨主机拒),路径经 `stripPrefix`+`Dir.resolve` 净化;只读模式下 MOVE/COPY 根本不进 handler。
- 非回环监听只告警不阻断:server.go:103-107 + `cmd/imtree-node/main.go:90-94`(`IMTREE_WEBDAV_ADDR` 默认 `127.0.0.1:0`)。**本服务自身零鉴权**(server.go 头注:鉴权/ACL 归流平面)——若运维把 `IMTREE_WEBDAV_ADDR` 设为 `0.0.0.0:8080`,共享目录即成**未授权读写**入口,而代码只打 Warn。升级 C3-08。

### C3-08 [P1,配置触发] sharewebdav:非回环绑定 = 无鉴权的读写共享目录
`internal/sharewebdav/server.go:103-107`(`slog.Warn` 后继续 `net.Listen("tcp", s.addr)`)+ `cmd/imtree-node/main.go:91`(addr 来自环境变量,无校验)。WebDAV handler 无任何认证/ACL(注释显式把 ACL 推给「云端流平面」,而流平面并不在这条链路上)。利用场景:运维设 `IMTREE_WEBDAV_ADDR=0.0.0.0:8080`(或在容器/docker `-p` 暴露)即可被同网段任意人 `PROPFIND`/`GET` 拉走整个共享目录、`PUT` 写入任意文件(结合 C3-07 的 symlink 更可越界)。修复:`Run` 对非回环地址直接 `return error`(需显式 opt-in 开关绕过),或强制叠加 Bearer/基本认证中间件。

### C3-09 [P2] backup:冷备 `.db` 未 chmod,实际权限 = sqlite 默认(umask 决定,通常 0644)——确认哨兵
`internal/backup/backup.go:19-30`:`Do` 只 `os.MkdirAll(destDir, 0o750)`,`VACUUM INTO ?` 生成的 `.db` **没有任何 `os.Chmod`** → sqlite 以 `0666 & ~umask` 创建,默认 umask 022 时即 **0644**(与你观察一致,已确认)。对照:`manifest.go:75` 的伴随清单是 `os.WriteFile(path, raw, 0o600)` —— 同一目录里 `*.db` 0644、`*.manifest.json` 0600,明显是漏改。备份库内含全部消息、`users.pass_hash`(argon2 串)、邀请/L1 `code_hash`、审计链,属最高敏感件。
严重度 P2(目录 `0o750` 时其他本地用户无法穿越);**若备份目录早已存在且为 0755(注意 `MkdirAll` 对已存在目录不改权限,且 `MkdirAll` 这里的 0o750 只在新目录生效),则升级为 P1 本地信息泄露**。
修复:`VACUUM INTO` 成功后紧接 `if err := os.Chmod(path, 0o600); err != nil { return "", ... }`(失败即删除该产物并报错,避免留下 0644 文件);启动时对既有 `imtree-*.db` 做一次 `Chmod` 收敛。
- `VACUUM INTO` 路径拼接:安全 —— `backup.go:23-26` 文件名由 `now.Format("20060102-150405")` 生成,路径 `"VACUUM INTO ?"` 用占位参数传,无字符串拼接注入;`Prune` 的候选名来自 `os.ReadDir`(backup.go:46-59),无用户输入。

### C3-10 [P2] adminapi:全部端点确实要求 admin 角色(答案:是),但有两点加固缺口
`internal/adminapi/routes.go:27-33` 在**分发前**对全部 `/v1/*`(含 `auth/l1`)统一调 `requireAdmin`;`requireAdmin`(同文件 65-90)验 Bearer L2 token(`VerifyAccess`)→ `claims.Sub` 取 uid → `SELECT role FROM users WHERE id=?` → `role != "admin"` 回 `ERR_SCOPE_DENIED`(403)。**结论:任意普通用户(token 合法但非 admin)不能建号 / 发邀请 / 建会话 / 为他人签 L1;旧 `X-Imtree-User` 头信任路径已删**(routes.go:13-16 仅留常量给测试,无读取点)。
缺口:①`createL1` 的 `req.UserID`(endpoints.go:111-146)**不校验该用户是否存在/是否已被禁用**,`CreateL1Code` 也只 INSERT(无 users 外键校验证据,`l1_codes` 表在 auth 包里自建,见 `auth/redeem.go:18-39`)→ 可为不存在的 uid 签码(孤码,低危);②`createConv`(endpoints.go:48-106)**不校验 `members` 里的 uid 真实存在**,且可由 admin 任意拉人入会话(members 无存在性/同意校验)。建议:两者都先 `SELECT 1 FROM users WHERE id=?`。
- 请求体上限:`bodyLimit = 64<<10`(routes.go:18-19),每个端点经 `decode()` 用 `io.LimitReader(r.Body, bodyLimit)` + `DisallowUnknownFields`(endpoints.go:36-43)→ 有界,超长体在解码处失败(413/400 语义为 400,可接受)。
- SQL 注入:adminapi 全部 SQL 均为 `?` 占位(users/conversations/conversation_members 三处 INSERT),无 `fmt.Sprintf`/拼接。
- 邀请码状态机竞态:**未发现竞态**。`auth.RedeemInvite`(auth/invite.go:52-90)与 `RevokeInvite`(:93-105)都是「单事务内条件 UPDATE + `RowsAffected` 判定」(`WHERE status='pending' AND use_count<max_uses AND expires_at>?`),且走 `store.InTx` 单写队列串行;`CreateInvite` 的每周配额检查(:24-30)在事务**之外**用读连接查 `COUNT(*)`,并发签发可略微超发 Q10 的「每周 10 张」上限(TOCTOU,内存/写队列瞬时窗口)→ **P2,未证实可利用性**(需要同一 admin 并发打 10+ 请求)。

### 已确认安全(store / 数据层)
- SQL 参数化:全仓检索 `fmt.Sprintf("…SELECT/INSERT/UPDATE/DELETE/WHERE/FROM/PRAGMA…")` **零命中**;唯一的字符串拼 SQL 是 `store.go:99` `"PRAGMA " + mode`,而 `mode` 在 :95-97 白名单为 `integrity_check|quick_check`;`driver.go:33` 用 `strconv.FormatInt` 拼 `journal_size_limit`(数值,无注入面)。`store.InTx/Query/QueryRow` 对外只接受 SQL 字面量+`?` 参数。✔
- seq 分配并发正确:`writer.go:38-60` 单 goroutine 串行消费写队列,`Begin→fn→Commit/Rollback`;`messages.go:41-52` 在同一事务内 `UPDATE conversations SET seq=seq+1` 再 `SELECT seq` 回读;失败整体回滚 → **无空洞、无重复**(§4.1「分配失败不消耗号」成立)。✔
- 事务回滚正确:`runTx`(`writer.go:52-55`)`fn` 返回错即 `Rollback`;`messages.go` 各路径(幂等命中 `return nil` 只读、`ErrNotFound`、唯一索引冲突)自洽;`AttachFileToMessage` 用条件 UPDATE + `RowsAffected==0 → ErrNotFound` 回滚,不会产生「消息在、文件未 linked」的脏状态。✔
- FTS5 MATCH 注入:**无面**。全仓 `MATCH` 仅出现在 `db/schema_fts5.sql:59` 的注释示例与文档里,Go 侧 **零** MATCH 查询(DESIGN §7 裁决:搜索在客户端本地做),故不存在把用户输入拼进 `MATCH` 的路径。✔(若二期上服务端搜索,须对输入做 FTS5 短语转义)
- PRAGMA:WAL + busy_timeout + foreign_keys 均经 DSN 在每条物理连接重放(`store.go:40-41` `_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=%d&_foreign_keys=on&_page_size=4096`),并在建库后**回读校验** `journal_mode == "wal"`(store.go:149-155);`journal_size_limit` 因驱动不识别 DSN 参数改用 ConnectHook(driver.go:25-38)。✔

### C3-11 [P2] store:InTx 在 ctx 取消时返回失败但事务可能已提交;Close 与在途 InTx 存在 send-on-closed-channel panic 窗口
`internal/store/writer.go:21-36`:`InTx` 提交后 `select { case err := <-t.done: ... case <-ctx.Done(): return ctx.Err() }` —— 若 ctx 恰在 writer 侧已提交后取消,调用方拿到 `ctx.Err()` 而**写其实已生效**(不是数据损坏,但调用方可能误判为「未落盘」而重试;消息侧有 `client_msg_id` 幂等兜底,initiate 侧会留下 uploading 行等 24h GC)。
更硬的一处:`Close()`(store.go:74-84)先 `close(d.tasks)`;而 `InTx` 在 `select` 里 `case d.tasks <- t:` 向已关闭 channel 发送会 **panic: send on closed channel**(select 中向已关闭 channel 发送同样 panic,done 分支不能救)。任何在停机窗口内到达的业务请求(HTTP handler 或后台 GC/备份 goroutine)都可能触发;handler goroutine 内 panic 被 net/http 回收成断连,但**后台 goroutine 内 panic 会终结进程**。标记 **未证实**(未构造并发复现),但代码路径明确。
修复:用 `sync.RWMutex`/`atomic.Bool` 关闭标志在发送前判断(或让 `writeLoop` 只排空不 close,以 `done`+mutex 收尾);`InTx` 的 ctx 语义建议改为「提交后一律返回事务结果」,把取消只用于排队等待。

### C3-12 [P2] files GC:候选判定与物理删除之间无二次状态确认 → 可与 complete 竞争删掉刚合并的主对象(数据丢失)
`internal/files/gc.go:45-72`:`ListGCCandidates` 在 t0 取候选(uploading 超 24h)后,**无条件** `dropChunks` → `dropMain` → 才 `markDeleted`;期间没有任何「重新读状态」或行锁。而 `handlers.complete`(handlers.go:420-426)对 uploading 文件是放行的(只要 owner 一致、`row.Status=="uploading"`)——若一个上传超过 24h 的会话恰在 GC 这一轮里完成合并,GC 会先把**主对象**删掉,随后 markDeleted 因 `WHERE status!='deleted'` 返回 0 行(此时已是 ready)被记为失败,磁盘上文件没了、DB 行仍 ready → 后续下载 500(ERR_INTERNAL),用户内容永久丢失。窗口小(需 24h+ 未完成的会话 + 恰逢 1h 一次的 GC tick),但属**数据丢失**类。修复:删除前在同一事务/条件 UPDATE 抢占(`UPDATE files SET status='deleting' WHERE id=? AND status IN ('ready','uploading') AND …` 且带 `RowsAffected==1` 才继续),或至少在物理删除前重读状态+hold_until;`markDeleted` 失败时应把物理删除结果日志化并重试。

### 必答项收口(逐条明确结论)
1. **分片索引上界/超大索引**:`handlers.go:356-360` 只拒 `idx<0`,`idx` 无上界(`strconv.Atoi` 到 int64 上限)。**不构成越界/崩溃** —— `digestChunks`/`mergeMain` 只按 `len(hashes)`(DB 行数)顺序读 `chunk_0..n-1`,超大 idx 不会引发数组越界;但超大 idx 会创建 `chunk_<巨大数字>` 孤儿文件(与 C3-01/C3-02 叠加成磁盘填充)。**同时缺「idx ≥ ceil(size/chunkSize) → 拒」校验,这才是 C3-01 的直接成因。**
2. **配额**:initiate 有上限(默认 100MB / 硬顶 4GB,handlers.go:227-234)与用户配额预检(:249-258),但口径是**声明 size**,实际分片写入不设防 → 见 C3-01;重复上传同一分片(同 idx UPSERT,store_bridge.go:61-72)不会重复计费,也不会重复计费磁盘(覆盖写),这条**是安全的**✔。
3. **complete 的 sha256**:确实对已落盘字节重算(见「已确认安全」);但对账用的「声明值」可被请求体覆盖且不回写 → C3-04。
4. **下载鉴权**:只有属主判定,§5.4 的 grants/会话成员资格**未实现**(C3-06)。
5. **Range**:走 `http.ServeContent`,未自研解析 → 无自研整数溢出/多段缺陷面 ✔。
6. **磁盘水位**:仅 initiate 预检,写路径无复查(C3-03)。
7. **adminapi**:全端点要求 admin(§见 C3-10)✔;邀请状态机无竞态(仅签发配额 TOCTOU)。
8. **sharewebdav**:沙箱外路径=库内 `Dir.resolve` 只防 `..` 不防 symlink(C3-07);写非原子(C3-07);只读白名单无绕过(大小写/覆盖方法均不可)✔;非回环绑定是真正的暴露面(C3-08)。
9. **store**:SQL 全参数化 ✔、seq 单写事务内正确 ✔、回滚正确 ✔、无服务端 MATCH 查询 ✔、PRAGMA 四项齐备且回读校验 ✔;`InTx` 的 ctx/Close 语义有加固缺口(C3-11)。
10. **backup**:`.db` 0644 已确认(无 chmod,C3-09);`VACUUM INTO` 参数化、无路径拼接风险 ✔;`manifest.json` 已是 0600(对照证据)。
11. **internal/adapters/store_adapter.go**:SQL 全 `?` 参数化 ✔;`IsMember`/`MemberIDs` 正确剥/加 `user:` 前缀 ✔;`PullMessages`(`store_adapter.go:156-160`)把调用方 `limit` 直接绑进 `LIMIT ?` —— 若 api 层传入 `limit<=0`,`SQLite` 中 `LIMIT 0` 返回空、**负数 `LIMIT -1` 表示无上限**,可能拉全表(内存/带宽放大)。api 侧是否夹取未在本报告范围内确认 → **未证实**,建议在适配器内统一 `if limit<=0 || limit>1024 { limit=1024 }`。

### 覆盖与局限
- 本报告未逐行审计的相邻面:`internal/api/*`(消息写路径/`AttachFileToMessage` 的调用方是否有「只能挂自己的文件」校验 —— 若缺,已知 file_id 者可在自己的消息里挂他人文件、把对方文件钉成 linked 阻断其 GC;需另立一条由 api 审计覆盖,**未证实**)、`internal/auth/*`(除邀请/L1 状态机)、`cmd/imtree-node` 其余部分。
- 未运行任何动态验证(任务禁 terminal/execute_code),所有结论均为静态阅读;标『未证实』者需复现。
- 已读文件:files/{handlers,blob,store_bridge,gc}.go、store/{store,writer,messages,files,driver,helpers}.go、adminapi/{routes,handlers,endpoints,invites}.go、sharewebdav/server.go、backup/{backup,manifest}.go、adapters/store_adapter.go、auth/{redeem,invite}.go、cmd/imtree-node/main.go(55-114)、x/net@v0.61.0/webdav/{webdav,file}.go(选段)。

<!--END-->

## 已确认安全

<!--SAFE-END-->
