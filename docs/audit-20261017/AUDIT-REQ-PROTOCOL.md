# 协议契约符合性审计(AUDIT-REQ-PROTOCOL)

- 审计对象:`imtree` Go 后端 vs `docs/PROTOCOL.md`(FROZEN v1.0,2026-10-12)与 `docs/DESIGN.md §9` 验收标准
- 方式:纯只读审计(未运行 `go test`,未改任何源码;仅落盘本报告)
- 日期:2026-10-17
- 结论口径:每条给「结论(符合/部分/不符)/依据(文件:行)/反面意见/具体建议」

---

## 0. 总体结论

`internal/conformance` 六条 TV-01/02/03/04/08/10 走**真组件**(真 sqlite、真 auth/pki、真 api 帧会话)自动化;TV-06/07/09/11/12 由各包既有测试覆盖。**12 条测试向量中 11 条有自动化落地,TV-05 仅被 `api/stream_multi_test.go` 部分覆盖(3 流,非协议要求的 8 流),README 仍标 ⏳**。帧层/凭证/消息语义/网关哑管道主体符合冻结契约;主要缺口集中在 §7 码表逐码对齐、幂等窗语义、版本协商失败路径、审计可查端点四处。共 **10 项缺口**,最大缺口 = **§9 验收标准① TV-05 未达成**(协议要求 8 流并发复用,实现只有 3 流且靠 RID 流标签 + 单活跃流回退,无 yamux 多流)。

---

## 1. §9 验收标准① 协议一致性(TV-01~TV-12 覆盖)

**结论:部分**

**依据**
- `internal/conformance/conformance_test.go` —— 真组件覆盖 **TV-01**(`TestTV01_幂等`:192)、**TV-02**(`TestTV02_补拉恰好`:223)、**TV-03**(`TestTV03_空洞不跳`:257)、**TV-04**(`TestTV04_并发seq唯一`:292)、**TV-08**(`TestTV08_墓碑不破补拉`:512)、**TV-10**(`TestTV10_兼容窗`:399);另有 `TestDumbPipe_字节原样`:463。
- TV-06 → `internal/auth/auth_test.go:298` `TestL1ExpiredNoConsume` ✅
- TV-07 → `internal/auth/auth_test.go:251` `TestRefreshReuseRevokesAll` ✅
- TV-09 → `internal/files/files_test.go:244` `TestTV09HoldGCImmune` ✅
- TV-11 → `internal/frame/frame_test.go:15` `TestTV11ByteExact` ✅
- TV-12 → `internal/auth/auth_test.go:221` `TestBindL1DeviceMismatch` ✅
- **TV-05** → `internal/conformance/README.md:13` 标 ⏳「待 yamux 数据流升级」;实际已有 `internal/api/stream_multi_test.go:47` `TestMultiStreamInterleave` 覆盖,但注释明言「并发数取上限 **3**(原 TV-05 的 8 条从第 4 条起会被排队)」。

**反面意见**
- TV-05 向量原文要求「并发 **8** 条 STREAM_OPEN …… 8 条数据流 1KB 块随机交错」(PROTOCOL.md:353-356)。现测试砍到 3 流,判据「其余 7 流零扰动」无法成立;这不是 yamux 未接入的小事,而是 §1「每用户 in-flight bulk ≤3」并发闸(PARAMS 拍板)与 TV-05 的 **直接冲突**——向量本身在冻结协议里,未被勘误。
- README 头部引用「PROTOCOL.md 303-362 行」已过期,现 TV 节在 **329-392 行**(文档漂移)。

**具体建议**
1. 二选一并回改协议/向量:①把 TV-05 的「8 流」勘误为「≤并发闸上限(3)流」;②为 conformance 提供绕过并发闸的测试钩子,恢复 8 流断言。
2. `conformance/README.md` 的 TV-05 行改指向 `api/stream_multi_test.go`(状态改「部分/3 流」),并更新行号引用。

---

## 2. §9 验收标准② 三条旅程的服务端支撑(仅查代码路径,不跑)

**结论:符合(路径完整;J3 有实现形态说明)**

**依据**
- **J1 双人聊天 + 杀进程重连补拉**:`internal/api/handlers.go` `handleMsg`(22)/`handlePull`(213)/`deliver`(485);`internal/store/messages.go` `InsertMessage`(23,事务内 seq、client_msg_id 幂等);重连免密重 AUTH=`api/server.go` `handleAuth`(215);补拉恰好由 `TestTV02_补拉恰好` 实证。
- **J2 云盘发文件断点续传**:`internal/files/handlers.go`(initiate/分片 PUT/complete,包注 207-236 覆盖 4GB 顶/水位预检)+ `internal/store/files.go`;断点续传=`files_test.go:192` `TestChunkOverwriteResume`、`TestCompleteHashMismatch`:215。
- **J3 共享目录挂载 + 跨局域网取文件**:WebDAV 挂载=`internal/sharewebdav/server.go`(RFC4918 Class 1,`davclass_test.go` 断言只宣告 Class 1 + Range/If-Match);发现=`api/stream.go` `handleSvcList`(552,按 canConnect 过滤);跨局域网取文件=同一 `handleStreamOpen`(570)/`handleData`(713)经云端中继流式转发;节点侧直连宿主=`internal/noded/core.go`(yamux 隧道 + 本地 TCP 桥接)。

**反面意见**
- J3 的「**跨局域网**取文件」当前只能走云端中继(永久可用,符合 §6.2 兜底);同网直传(direct)是 node 通告 LAN 私网地址的 opt-in,未在服务端强约束,属设计内取舍但旅程验收时需明确覆盖哪条路径。
- yamux 多流(§1「bulk 与交互分两条物理 TCP」「一条服务连接=一条 yamux 流」)在 api 会话层是 **RID 流标签 + 单活跃流回退**(`stream.go` 包注 6-15),与 J3「多文件/多流并发取」的稳态目标有距离。

**具体建议**
- 增补一条 J3 端到端回归(复用 `noded` 假云端钩子 + `api` 帧会话 + `sharewebdav`),把三段式直传判定(候选→探测→失败回 relay)纳入 CI。

---

## 3. §9 验收标准③ 安全底线复测

**结论:部分**

**依据**
- **限速生效**:`api/server.go` dispatch 对 `TypeMsg`(145-153)、`handleAuth`(236-242)前置 `limiter.Allow`;`api/crosscut.go` `SetLimiter`;`api/ratelimit_test.go:13` `TestMSGRateLimit`、`:40` `TestLoginRateLimit`;HTTP 面 `files/errors.go` `errRateLimited`(89)、`adminapi/routes.go` `allowIn`(36/52/81)。✅
- **口令过期**:`auth/jwt.go` `ParseToken` exp 检查(139-141);`auth_test.go:278` `TestVerifyAccessExpired`、`:298` `TestL1ExpiredNoConsume`(L1 过期不消耗状态)。✅
- **设备绑定**:`auth/redeem.go` `BindL1`(110,kid 变更→`ERR_DEVICE_MISMATCH`);`auth/device.go` `UpsertDevice`(13,同 device_id 顶号);`auth_test.go:221` `TestBindL1DeviceMismatch`、`api/api_test.go:410` `TestSupersedeSameDevice`。✅
- **审计可查**:`internal/audit/audit.go`(哈希链 Logger)、`audit/sqlstore.go`、`audit/rotate.go` `VerifyChain`;`db/schema.sql:372` 显式注释「分级事件查询(§9 验收"审计可查")」建了 `idx_audit_action`。**但 `adminapi/routes.go` 无任何审计查询路由**,`internal/adminapi` 全量搜索只有 `auditOp` 写入,无 GET/查询端点。

**反面意见**
- 「审计可查」目前止步于 **DB 表 + 索引 + 链校验函数**;无对外(admin HTTP)查询端点,验收时只能靠 SQL/CLI 直查,「可查」缺乏可操作入口。
- 审计主体(session/日志关联)以 `device_id`/`username` 兜底(`crosscut.go:29-37`),无客户端 IP(Conn 抽象无 RemoteAddr),与 §3.3「节点注册必审计」的取证粒度有差距(已在代码注释申报)。

**具体建议**
- 增补 admin `GET /v1/audit?actor=&action=&from=&to=`(requireAdmin + 分页),或在文档明确「审计可查=DB 层 + `VerifyChain` 校验」并给出查询 SQL。

---

## 4. PROTOCOL 原则层(一个传输一个解析器一次鉴权 / 网关哑管道 / 版本化)

**结论:部分**

**依据**
- **一个解析器**:`internal/frame/frame.go` 被 WS/TCP/yamux 共用(`transport/wsconn.go`、`tcp.go`);`api/server.go` `negotiateTransport`(99)统一首字节协商。✅
- **一次鉴权**:连接内 `sess.IsAuthenticated()` 前置闸 + `handleAuth` 重复鉴权拒(`server.go:216` `ERR_PROTOCOL_STATE`)。✅
- **网关哑管道**:`api/stream.go` `handleData`(713)只按 RID 查表转发、`copyWithRID`(508)只改帧头不改载荷;`conformance_test.go:463` `TestDumbPipe_字节原样` 断言恶意样字节逐字节原样。✅
- **版本化**:帧头 `ver` 校验(`frame.go:107`);`AuthPayload.Validate` 强校验 `proto_version==1`(`frame/types.go:64`);`svc_schema` 独立轴(`types.go:377`);transport ID `0x49`(`frame.go:19`)。协商失败路径:
  - transport ≠ 0x49 → `negotiateTransport` 返错、**直接关闭、不发 ERR**(`server.go:99-111`)✅ 与 2026-10-16 勘误一致。
  - **帧头 `ver` 不符** → `ReadFrame` 返 `ErrVersionMismatch` → `serveConn.failFrame`(`server.go:114-127`)**回 `ERR_VERSION_MISMATCH` 后再断连**。
  - AUTH.payload `proto_version` 越窗 → 回 `ERR_VERSION_MISMATCH`、不断连(`server.go:229-232`,经 `authErrToCode` 按 "proto_version" 子串归码)。

**反面意见**
- 勘误(2026-10-16)明文:「**主版本不支持→直接关闭连接(不发 ERR——对端可能无法解析本端组帧)**」。而实现对手持错误 `ver` 的对端仍先发一帧 `ERR_VERSION_MISMATCH`(用 `ver=1` 组帧)——正是勘误要避免的情形,属**契约偏差**。
- AUTH 载荷 `proto_version` 越窗回帧不断连,符合勘误「其他协商失败→回 ERR」,但归类依赖 `strings.Contains(msg,"proto_version")` 的**字符串嗅探**(`api/errors.go:118`),脆弱。

**具体建议**
- `failFrame`/`serveConn` 对 `ErrVersionMismatch` 与 transport 不符**改为静默关闭**(与勘误对齐);若坚持发 ERR,则回改勘误文本。
- `proto_version` 归码改为按 `frame.AuthPayload.Validate` 的类型化哨兵(`errors.Is`)判定,不用字符串前缀。

---

## 5. §2 帧层(8B 帧头 / 长度前缀 / 16MiB / 未知帧型 / 0x49 / rid 回填)

**结论:符合(附 1 处代码卫生问题)**

**依据**
- 8B 帧头字段 ver/type/flags/rid:`frame.go` `Header`(69)/`encode`(94)/`decodeHeader`(102)。
- 4B 大端长度前缀(=头+载荷,不含前缀):`Bytes`(84)/`ReadFrame`(124)。
- 16MiB 上限(含头):`MaxFrameBytes`(21)、`total > MaxFrameBytes → ErrFrameTooLarge`(136)。
- `total < 8 → ErrBadFrame`(133);半包/粘包安全(长度前缀驱动,`io.ReadFull`,不粘不拆)。
- 未知帧型忽略+计数:`server.go` dispatch `default: sess.countUnknown()`(183-184)。
- transport 协商 0x49:客户端先发、服务端回(`server.go:99-111`)。
- rid 回填:应答帧 `MSG_ACK`/`ERR`/`ACK`/`PONG` 用请求 `f.RID`;服务端主动帧 rid=0(`serverPingFrame` rid=0、`notifyGroupChange` rid=0、心跳 CLOSE rid=0)。
- TV-11:`frame_test.go:15` 字节全等(前缀 `00000015` + 头 `01f000000000002a`),`:30` 两进两出不粘不拆。

**反面意见**
- `heartbeat.go:96` `handlePong` **已定义但从未被调用**:`server.go` dispatch 的 switch **没有 `TypePong` 分支**,客户端 PONG 落入 `default` 被当「未知帧」计数。功能上无害(读循环已对每帧 `noteInbound`,PONG 保活仍生效),但「已知帧型被当未知帧计数」与 §2.2「未列 type 值才忽略」的字面不符,且留下一段死代码。

**具体建议**
- dispatch 增 `case frame.TypePong: srv.handlePong(sess,f)`,消除死代码与误计数。

---

## 6. §3 凭证(L1 一次性核销 / L2 JWT EdDSA / 首用绑设备 + jti 黑名单)

**结论:符合**

**依据**
- **L1 一次性核销**:`auth/redeem.go` `RedeemL1`(147)——单事务 `UPDATE ... WHERE status IN('pending','bound') AND expires_at>?`,affected=0 即败;`TestL1RedeemDoubleSpend`(auth_test.go:172)、`TestL1RedeemConcurrent`(188)、`redeem_concurrent_test.go:19`。码只存 `code_hash`(`code.go` `HashCode`:81,Crockford base32 130bit)。
- **L2 JWT EdDSA**:`auth/jwt.go` 头白名单钉死 `alg=="EdDSA"`(104),ES256/HS256/none 全拒;`TestAlgPinning`(auth_test.go:369)。access 2h/refresh 7d 滑动(`session.go:14-18`);旧 refresh 重用→全会话吊销(`session.go:107-117`)+`TestRefreshReuseRevokesAll`。
- **首用绑设备**:`BindL1` kid 不符→`ERR_DEVICE_MISMATCH`(redeem.go:133);DPoP 式 `verifyProof`/`VerifyProof`(`auth.go:132/159`,真验签)。
- **jti 黑名单**:`issued_tokens.status='revoked'` 即黑名单;`VerifyAccess` 查 status(`session.go:198-207`);吊销同时清 `devices.token_hash`(`revokeAllTx`:156-166)。

**反面意见**
- §3.1 允许 `JWT(...) 或 PASETO v4.public`,实现**只做 JWT EdDSA**(PASETO 未实现)。契约用「或」,故不违约,但需在文档显式声明 v1 收窄为 JWT。
- 「首用绑设备」的 `device_id` 与 `cnf`(proof 公钥)是**两条独立校验**(`l1_codes.device_id` 列存在但 `BindL1` 只写 `cnf_pubkey`),TV-12 的「D2 提交 → DEVICE_MISMATCH」靠 kid 指纹而非 device_id,语义等价但列名易误导。

**具体建议**
- `session.go` 注释声明「v1 仅 JWT EdDSA,PASETO 二期」;或补 PASETO 分支。

---

## 7. §4 消息语义(幂等窗 / seq 不跳号 / 空洞检测 / 编辑原地 / 撤回墓碑 / NOTE read 水位)

**结论:部分**

**依据**
- **client_msg_id 幂等**:`store/messages.go` `InsertMessage`(23)事务内先探测同 `(conv_id,client_msg_id)`,命中回原 seq、`duplicate=true`、不新增行。✅
- **seq 连续不跳号**:`INSERT` 同事务 `UPDATE conversations SET seq=seq+1` 后回读(43-53),回滚不消耗号(`store_test.go:130` `TestRollbackDoesNotConsumeSeq`)。✅
- **PULL 空洞检测**:服务端原样返回区间(`handlePull`),跳号由客户端检出(§4.4,gap 检测在客户端);`TestTV03_空洞不跳`。✅
- **编辑原地 update**:`store/messages.go` `EditMessage`(182)——原地 `UPDATE`、不改 client_msg_id、不产生新 seq、叠 `edited_at`/`edit_count`;`api/handlers.go` `handleEdit`(119);`msg_edit_readmark_test.go:28` `TestEditInPlace`。✅
- **撤回墓碑**:`store/messages.go` `RevokeMessage`(143)——原地改写原行 kind=revoke、清 body/attachments、`禁止物理删行`;`handleRevoke`(175);`TestTV08_墓碑不破补拉`。✅
- **NOTE read 水位**:`store/messages.go` `AdvanceReadSeq`(246)——`WHERE last_read_seq < ?` 单调不回退;`handleNote`(281);`msg_edit_readmark_test.go:85` `TestNoteReadAdvancesReadSeq`。✅

**反面意见**
- **§4.2 幂等窗 30 天未在服务端实现**:`InsertMessage` 靠 `(conv_id,client_msg_id)` **唯一索引长期去重**,代码注释自承「窗口裁剪属应用层策略」「按唯一索引长期去重」(messages.go:20-22)。即窗口外重复在 v1 会被永久判为 duplicate,与 §4.2「窗口外的重复按新消息处理」不一致(属可接受的保守偏差,但需回改协议或声明)。
- 该幂等探测依赖运行时唯一索引;若 schema 缺 `UNIQUE(conv_id,client_msg_id)` 则退化为纯探测,需核对 DDL(本次未展开 db/schema.sql)。

**具体建议**
- 要么在 `messages` 表加 `created_at` 窗口判定(30 天内去重、外按新消息),要么在 §4.2 明确「v1 幂等 = 长期,窗口裁剪延后」。

---

## 8. §7 错误码表(逐码对齐 + retryable/断连清单 vs `retryableFor`)

**结论:部分**

**依据**
- **码表规模**:PROTOCOL.md:294-323 共 **28 行** `ERR_*` 码(非 27)。另 `ERR_STREAM_TIMEOUT` 仅出现在 §7:327 的「断连清单」与正文,未单列成行。
- **实现常量分布(三平面各一份)**:
  - 帧层 `api/errors.go:13-47` 25 个常量;
  - 文件面 `files/errors.go:13-32`(含 6 个文件码)+ `files/errors.go:36-40` `retryableCodes`;
  - 管理面 `adminapi/errors.go:16-28`。
- **逐一比对结果**:28 码中,`ERR_NOT_AUTHENTICATED / TOKEN_EXPIRED / TOKEN_REVOKED / DEVICE_MISMATCH / SCOPE_DENIED / SESSION_SUPERSEDED / PROTOCOL_STATE / VERSION_MISMATCH / FRAME_TOO_LARGE / BAD_FRAME / MSG_TOO_LARGE / CONV_NOT_FOUND / NOT_MEMBER / SEQ_GAP / RATE_LIMITED / QUEUE_FULL / FILE_NOT_FOUND / FILE_NOT_READY / FILE_RECYCLED / HASH_MISMATCH / UPLOAD_EXPIRED / STORAGE_FULL / QUOTA_EXCEEDED / SVC_NOT_FOUND / NODE_OFFLINE / SVC_CONFLICT / INTERNAL` **共 27 个有实现常量**;**`ERR_DIRECT_FAILED` 全仓无常量**(仅 `docs/` 出现)。
- **表外多出码(4 个)**:`ERR_MSG_NOT_FOUND`(`api/errors.go:26`)、`ERR_FILE_TOO_LARGE`/`ERR_BAD_REQUEST`(`files/errors.go:27/29`)、`ERR_BAD_REQUEST`(`adminapi/errors.go:27`);另有正文码 `ERR_STREAM_TIMEOUT`(`api/errors.go:41`)。
- **retryable 一致性**:
  - §7 retryable 清单 = `RATE_LIMITED / QUEUE_FULL / NODE_OFFLINE / HASH_MISMATCH / FILE_NOT_READY(仅一次) / INTERNAL(≤3)`。
  - `api/errors.go:60-69` `retryableFor` = `RATE_LIMITED / NODE_OFFLINE / QUEUE_FULL / INTERNAL / FILE_NOT_READY` —— **漏 `HASH_MISMATCH`**,而函数注释却声称「与 PROTOCOL §7 一一对齐」。
  - `files/errors.go:36-40` `retryableCodes` = `FILE_NOT_READY / HASH_MISMATCH / RATE_LIMITED`;但 `statusOf` default 的 `ERR_INTERNAL` 走 `newErr`→`retryable=false`,与 §7「INTERNAL retryable」**相反**。
  - `adminapi/errors.go:31-33` 仅 `RATE_LIMITED`;其 `ERR_INTERNAL`(500)同样 `retryable=false`,与 §7 相反。
- **断连清单一致性**(§7:327 = `BAD_FRAME / FRAME_TOO_LARGE / VERSION_MISMATCH / QUEUE_FULL / STREAM_TIMEOUT / SESSION_SUPERSEDED`):逐项实现——`BAD_FRAME`→`sess.closeAfter`(handlers.go:25 等);`FRAME_TOO_LARGE`/`VERSION_MISMATCH`→`failFrame`+返回(`server.go:114-127`);`QUEUE_FULL` 发送队列满→断连(`api/connlimits_test.go:72`);`STREAM_TIMEOUT`→`onHeartbeatTimeout` 先 CLOSE 后 `Close`(`heartbeat.go:87`);`SESSION_SUPERSEDED`→旧会话 `closeAfter`(`server.go:265`)。✅ **六项全对齐**。

**反面意见**
- §7 是**冻结规范表**,却被拆成三个包的常量副本,天然有漂移风险;已出现 `HASH_MISMATCH` 在 api 层 retryable 缺失、`ERR_INTERNAL` 语义在 files/adminapi 与帧层不一致。
- `ERR_DIRECT_FAILED`(502)在 §6.2/§7 均为规范码,实现侧(clid 直传回退,`clid_test.go:384` `TestDirectFallbackRelay`)不产生该码,「自动降级 + 冷却」对用户透明但没有可观测的码落点。
- `ERR_MSG_NOT_FOUND`/`ERR_FILE_TOO_LARGE`/`ERR_BAD_REQUEST`/`ERR_STREAM_TIMEOUT` 属「实现自造码」,虽符合 §7 末注「未列码按 retryable=false 透传」,但缺协议正名。

**具体建议**
1. 抽出单一 `internal/errcode` 常量包(或生成器),三平面共用,消除副本漂移。
2. `api/errors.go` `retryableFor` 补 `HASH_MISMATCH`(或改注释为「帧层面子集」)。
3. 统一 `ERR_INTERNAL` 的 retryable:files/adminapi 的 500 响应显式置 `retryable=true`(按 §7)或回改 §7。
4. 回改 PROTOCOL:把 `ERR_DIRECT_FAILED`、`ERR_STREAM_TIMEOUT`、`ERR_MSG_NOT_FOUND` 的落位写清(或标注二期)。

---

## 9. 测试向量映射(conformance README 的 TV 映射 vs 实际测试名)

**结论:部分**

**依据**
- README(`internal/conformance/README.md`)声明的自动化位置与实际**测试名一致**:`TestTV01_幂等`(192)、`TestTV02_补拉恰好`(223)、`TestTV03_空洞不跳`(257)、`TestTV04_并发seq唯一`(292)、`TestTV08_墓碑不破补拉`(512)、`TestTV10_兼容窗`(399),与 README 第 9-20 行逐行对上。✅
- 跨包映射:`TV-06 → auth_test.go TestL1ExpiredNoConsume`、`TV-07 → TestRefreshReuseRevokesAll`、`TV-12 → TestBindL1DeviceMismatch`、`TV-09 → files_test.go`、`TV-11 → frame_test.go` —— **实际测试名均存在且吻合**。✅

**反面意见**
- **代码注释用错向量号**:`auth_test.go:171` 把 L1 防双花测试 `TestL1RedeemDoubleSpend` 注释为「TV-05 L1 防双花」,但 §8 的 **TV-05 是「流复用交错」**(PROTOCOL.md:353),L1 防双花根本不是任何编号 TV(是 §3.2 语义)。README 也把 TV-05 记为流复用。该注释会误导后续维护者。
- README TV-05 行状态(⏳)与 `api/stream_multi_test.go` 实际存在的部分覆盖不一致(见 §1)。
- README 头部行号引用「PROTOCOL.md 303-362」过期(现 329-392)。

**具体建议**
- 改 `auth_test.go:171` 注释为「§3.2 L1 防双花(非编号 TV)」;更新 README 的 TV-05 行与行号引用,并在表内补一列「是否真组件」。

---

## 10. 缺口汇总(共 10 项)

| # | 缺口 | 严重度 | 位置 |
|---|------|--------|------|
| 1 | TV-05 未达协议要求(3 流 vs 8 流;并发闸冲突) | **高**(直接卡验收①) | `conformance/README.md:13`、`api/stream_multi_test.go:47` |
| 2 | `ERR_DIRECT_FAILED` 全仓无实现常量 | 中 | `docs/PROTOCOL.md:322`;无源码 |
| 3 | §7 码表规模 28(非 27);表外多 4 码未正名 | 中 | `api/errors.go:26,41`、`files/errors.go:27,29`、`adminapi/errors.go:27` |
| 4 | `retryableFor` 漏 `HASH_MISMATCH`,注释谎称「一一对齐」 | 中 | `api/errors.go:57-69` |
| 5 | `ERR_INTERNAL` retryable 在 files/adminapi 与 §7 相反 | 中 | `files/errors.go:77`、`adminapi/errors.go:45` |
| 6 | 审计可查无 HTTP 查询端点(仅 DB/链校验) | 中 | `adminapi/routes.go`(缺路由) |
| 7 | 幂等窗 30 天未在服务端裁剪(长期去重) | 中 | `store/messages.go:20-22,28-40` |
| 8 | 帧头 ver 不符先发 ERR 再关闭,违 2026-10-16 勘误 | 中 | `api/server.go:114-127` |
| 9 | `handlePong` 死代码;PONG 落入 default 误计数 | 低 | `api/heartbeat.go:96`、`api/server.go:183` |
| 10 | 测试注释误标 TV-05;README 行号/状态漂移 | 低 | `auth_test.go:171`、`conformance/README.md:3,13` |

## 11. 最大缺口

**§9 验收标准① 的 TV-05 未达成**:协议冻结向量要求 8 条流并发复用且互不串流,实现只有 3 条(RID 流标签 + 单活跃流回退,无 yamux 多流),且与 §1「每用户 in-flight bulk ≤3」并发闸直接冲突、未被勘误覆盖。它是验收标准①「测试向量全过」唯一的硬缺口,故判为最大缺口。

---

*本审计仅基于静态阅读;所有「✅」为代码路径/测试存在性判定,未实跑 `go test`。*
