# 审计 B —— 协议设计评审:`docs/PROTOCOL.md`

- **评审对象**:`docs/PROTOCOL.md`(366 行 / 31,779 B,v1 冻结稿)
- **需求基准**:`docs/DESIGN.md` §1-§5、`docs/PARAMS.md`(Q4-Q16 拍板值)、`docs/OPEN-QUESTIONS.md`
- **代码比对范围**:`internal/frame/`(帧编解码与载荷校验)、`internal/api/`(分发/处理器/流路由/错误码);旁证 `internal/files/`、`internal/services/`、`internal/transport/`、`internal/store/`
- **交叉检查**:`docs/SECURITY-REVIEW.md`(维度⑤)、`internal/conformance/README.md`(测试向量实现状态)
- **方法**:先读三份基准文档建立需求/参数基线,再逐节读 PROTOCOL.md 并对其关键论断做代码取证;凡"文档承诺 vs 代码实现"不一致处均列双向证据(`文件:行号`)。
- **限制(如实声明)**:本次**只读**代码与文档,未运行任何测试或服务;`internal/frame/frame.go` 的编解码实现、`internal/auth/`、`internal/store/` 仅做了针对性取证,非全文逐行审计;凡未能取得直接证据的判断均标注**未证实**。
- **行号约定**:`PROTOCOL.md:NN` / `代码文件:NN`;引用原文时用「」括起。

## 结论速览

| 维度 | 最严重发现 | 定级 |
|---|---|---|
| ① 健壮性 | 心跳/空闲超时语义不自洽且全无实现;投递队列无上限且协议无流控;错误码表无可重试性列且与实现冲突 | P1 |
| ② 易用性 | DATA 载体在同一文档内有两种互斥形态,第三方实现者无法决定写哪种客户端 | **P0** |
| ③ 合理性 | 「DATA 用帧头 RID 做流标签」的临时约定与 §2.1「应答回填 rid」语义冲突,且其回退语义会静默串流 | **P0** |
| ④ 完整性 | 服务 ACL 授权的客户端侧接口、群组/成员/设备/改密/邀请核销等需求在协议层无帧无端点 | **P0** |
| ⑤ 安全属性 | STREAM_OPEN 无 grant/scope/成员校验;stream_id 客户端自选且无归属校验(可拆他人流);撤回无授权规则 | **P0** |
| ⑥ 一致性 | 文档类型码段划分、错误码可重试性、时间戳单位、SVC_LIST 方向 与代码逐项不符 | P1 |

**总计**:P0 6 条、P1 14 条、P2 20 条(见 §⑦/§⑧)。冻结稿的整体框架是合理的(8B 定长头 + 长度前缀 + JSON 载荷 + seq 单真相),**但在"能否据此写出一个第三方客户端"和"协议层授权"两件事上尚未达到可冻结标准**。

**严重度定义**:P0=阻塞上线(协议无法实现/实现即出事);P1=重要(会导致互操作失败、安全缺口或运维事故);P2=优化(可上线但不理想)。

---

## ① 健壮性

### 1.1 长度前缀与上限
- **正向**:`PROTOCOL.md:32-33` 规定长度前缀 u32 大端、每帧 ≤16MiB、超限即断流回 `ERR_FRAME_TOO_LARGE`;实现 `internal/frame/frame.go:132` 先算 `total` 再判断再分配(超限时不读体、不分配),防 OOM 的顺序是对的。
- **缺口 P2**:文档未定义「长度前缀与帧头/载荷不一致」的两类情形——① `total < 8`(长度比帧头还短);② WS 绑定下"每 WS 二进制消息=一帧"(`PROTOCOL.md:34`)与实现把 WS 消息当**字节流**处理(`internal/transport/ws.go:3-5`)不一致,故"恰好一帧"并非可观测约束:客户端把两帧塞进一条 WS 消息、或把一帧拆成两条 WS 消息,当前实现都能工作。**建议**:在 §2.1 增一行「解析器必须按长度前缀切分;`total<8` → `ERR_BAD_FRAME`」,并把 WS 一段改为「WS 消息边界与帧边界**不必**对齐,长度前缀是唯一权威」(与实现一致)。

### 1.2 黏形帧 / 半包
- 裸 TCP 下必须重组(`internal/transport/tcp.go` 直接喂字节给 `frame.ReadFrame`),协议侧只有 `PROTOCOL.md:32` 的一句抽象描述,没有"必须按长度前缀切分/不得依赖读到一次就是完整帧"的强制措辞。**建议**:在 §2.1 加一句"帧边界由长度前缀唯一确定,实现必须支持半包与粘包"。
- `PROTOCOL.md:48` 把 `0x80-0x9F` 全划为"二进制帧 DATA",但 `:67-68` 的 `0x90 SVC_REG / 0x91 SVC_LIST` 是 JSON 帧,`:72` 又把 `0x92-0x9F` 列为"预留待忽略"——三段自相矛盾(详见 §⑥ 一致性表 P1-10)。

### 1.3 版本协商失败路径 【P1】
- `PROTOCOL.md:9` 写兼容窗口=「服务端同时接受 v1 与下一 minor」,但线上只有两处版本表达:帧头 1 字节 `ver`(`:30-31`)与 `AUTH.proto_version`(单个 int,`:98` 附近)。**minor 没有任何线上表达**,该句不可实现;实现 `internal/frame/frame.go:103-105` 是 `ver != Version` 精确相等即 `ErrVersionMismatch`,不存在回退分支。
- 失败时**用哪个版本回 ERR** 未定义:`internal/api/server.go:106-107` 把 `ErrVersionMismatch` 映射成 `ERR_VERSION_MISMATCH` 并用**本端 v1** 组帧下发——对端若 `ver=9`,`ERR` 帧本身可能无法解析,协议未给"对端无法解析时的兜底"(如要求 `ver` 不匹配时直接关闭连接)。
- `transport` 首字节协商(双向 `0x49`,`PROTOCOL.md:30`)失败**没有任何错误码**:`internal/api/server.go:67-70` 只 `log.Printf` 后 `return`(连接关闭),客户端只能看到"连接被关闭"。§7 无对应码。
- **建议改法**:① 明确 `ver`=主版本(仅在**不兼容**变更时 +1),minor 一律走 `AUTH.proto_version`,并把 `:9` 改写为"服务端按主版本分流";② 新增 §2.1「协商失败」小节:主版本不支持→直接关闭连接(不发 ERR),其他协商失败→回 `ERR_VERSION_MISMATCH` 并以**对端可解析**的版本下发;③ 为 transport 协商失败新增 `ERR_TRANSPORT_UNSUPPORTED`(或书面写明"关闭即不支持",两者取一)。

### 1.4 未知帧型容忍
- **正向**:`PROTOCOL.md:72` 保留段"未列 type 值必须忽略",实现 `internal/api/server.go:166-168` 对未知类型只计数、不回 ERR、不断连,方向正确。
- **缺口 P1**:容忍规则只覆盖**帧型**,不覆盖 **enum 值**。`MSG.kind` / `NOTE.type` / `proto_hint` 收到未知值时行为未定义,而实现是硬拒:`internal/frame/types.go:131` 用白名单校验 `kind`,失败即 `ERR_BAD_FRAME`,且报文路径 `closeAfter=true`(断连)。第三方客户端按 `:72` 的"忽略未知"精神实现 forward-compat 会与服务端对撞。
- **缺口 P2**:被忽略的**请求型**未知帧是否应答未定义(当前不该答),协议未写"客户端须自设帧级超时"。
- **建议改法**:§2.2 增「未知帧型/未知 enum」小节,给三档规则:未知帧型=忽略且不回;未知 enum 值=忽略该帧并回 `ERR_UNSUPPORTED_VALUE`(不断连);结构性非法=断连。§6.3 的"未知字段/未知 enum 取最安全缺省"应升级为全协议通则。

### 1.5 rid 关联:重用与回绕
- `PROTOCOL.md:42`「rid 客户端随意取;应答帧必须回填请求的 rid,是应答匹配的唯一依据」——**未定义**:同一会话内 rid 是否必须唯一、何时可重用、服务端是否维护 in-flight 表、32bit 回绕语义。实现侧没有任何 in-flight 表(无按 rid 索引的请求登记结构,证据:`internal/api/registry.go`/`server.go` 中 rid 只做透传与回填),所以"唯一依据"实际把全部责任推给客户端。
- 服务端自用标签 `prid`(`internal/api/stream.go:87-88`)是每提供方会话的单调 `uint32`,**无回绕保护、无回收**(`pridSeq` 从不 `delete`,见 §1.7 重连)。
- **建议改法**:§2.1 补「rid 生命周期」:同一会话内 rid 在收到对应应答前必须唯一;服务端**不得**用 rid 去重(幂等靠 client_msg_id);`rid=0` 保留给"无请求关联"的服务端主动帧;`prid` 回绕按 2^32 后从 1 重开并声明实际不可达。

### 1.6 重放
- 帧层**没有任何重放防护字段**(§2.1/§3 无 nonce/时间窗口/序列防重),文档也没有一句话声明这件事。第三方实现者读完 `PROTOCOL.md:152`(L1 `proof+cnf`,DPoP 式)会以为帧层有请求签名,从而**跳过**必要的自防护。与 `SECURITY-REVIEW.md` 对 L1 现状的说明(首用只绑 `kid`、不验 `Sig`)合看,协议当前的"防重放"完全落在四处:jti 黑名单、`client_msg_id` 幂等(§4.2)、seq 墓碑、`refresh` 轮换即旧失效(`:146`)。
- 另外 `SVC_REG` 是**覆盖式注册**(`internal/api/stream.go:180-201`),重放/重复注册会覆盖既有服务表项(与 §1.7 的服务身份问题合看)。
- **建议改法**:§2.1 增一句"帧层不提供重放/请求签名保护;幂等与防重放由 §3(AUTH/jti)、§4.2(client_msg_id)、§4.3(seq 墓碑)分别承担",并在 §6.1 明确 `SVC_REG` 幂等窗口与冲突语义(`ERR_SVC_CONFLICT` 的判定条件)。【P1,文档缺失声明】

### 1.7 重连语义
- `PROTOCOL.md:163`「一连接一会话,断线重连必须重新 AUTH」、`:164` 顶号仅限同 `device_id`——这两条清晰且与实现一致(`internal/api/server.go:181` 起对重复 AUTH 的处理是"已认证再 AUTH→ERR";实现选用 `ERR_INTERNAL`,见 §⑥)。
- **缺口 P1(服务端资源生命周期未定义)**:连接断开后,会话持有的**流绑定、标签表、服务注册**是否立即失效,协议没写。实现里 `internal/api/registry.go:206-213` 的 `Close()` 只摘会话注册表并停 writer,**不清** `streamRouter` 的 `byStream/bySess/byCliRID/byProvRID/pridSeq`,也不调用 `services.Unregister`(全仓无调用点)→ 每个断开的客户端/节点都会留下绑定与 `PING` 计数(map 无界增长),而 `Alive` 仍是 `sess.IsAuthenticated`(`internal/api/stream.go:199`,该字段在 `Close` 后不会被清)→ **已离线节点的 `node.online` 恒为 true、`STREAM_OPEN` 照样 ACK**,与 `:238`「隧道断→网关向客户端回 `CLOSE(ERR_NODE_OFFLINE)`」、§6.3 的 `node.online` 字段、§7 的 `ERR_NODE_OFFLINE` 三方承诺全部落空。
- **缺口 P1(客户端侧)**:重连后客户端如何恢复"已读水位/未读"没有任何协议接口:`:189-190` 只说 `last_read_seq` 按用户存、设备各自维护 `since_seq`,而 §2.3/§4.4 无任何可读该水位的帧(`PULL_RESP` 只有 `messages/max_seq/has_more`)。
- **建议改法**:① §3.4 增一条"连接断开即所有流/服务注册失效,服务端必须向对端补发 `CLOSE(ERR_* )` 并释放绑定;`node.online` 由隧道存活驱动";② §4.4 增"水位查询/上报"帧或字段(如 `PULL_RESP.last_read_seq`,或新增 `NOTE(read)` 的双向语义说明)。

### 1.8 错误码是否可判定重试性 【P1】
- §7(`PROTOCOL.md:265-299`)只有「码 / HTTP / 触发 / 客户端动作」四列,**没有 `retryable` 列**;`:299` 又规定"未列码默认 `retryable=false`",而 `:102` 的 `retryable` 是服务端在 ERR 载荷里填的字段——"码的天然可重试性"与"本次应答是否可重试"两个概念被混在同一个字段里。
- 实现只在两个码上返回 `true`:`internal/api/errors.go:47-48`(`ERR_RATE_LIMITED`、`ERR_NODE_OFFLINE`),而该函数的**自身注释**(`internal/api/errors.go:44-46`)与 §7 都把 `ERR_QUEUE_FULL/ERR_HASH_MISMATCH/ERR_FILE_NOT_READY/ERR_INTERNAL` 计入可重试。第三方客户端严格按 §7 实现会**拒绝重试**服务端本意可重试的 `ERR_INTERNAL`。
- `ERR_INTERNAL` 语义过载:同一码被用于"重复 AUTH"(`internal/api/server.go:181-183` 附近)、"流经平面未装配"(`internal/api/stream.go:226`)、store 未分类错误(`internal/api/handlers.go:96` 等)。
- **建议改法**:§7 增两列「`retryable`(默认)」「是否断连」,并与 `internal/api/errors.go` 的 `retryableFor` 一一对齐;把 `ERR_INTERNAL` 拆成 `ERR_INTERNAL`(500,可重试)与 `ERR_PROTOCOL_STATE`(409,不可重试,用于重复 AUTH 一类状态错误)。

### 1.9 超时与心跳是否自洽 【P1,不自洽】
三套存活机制并存且互不引用:
1. `PROTOCOL.md:137`「连续 3 个 `heartbeat_interval` 无 PONG 即**拆流**」;
2. `PROTOCOL.md:165`「authenticated 但持续无帧**且** PING 无应答 3 个周期 → 服务端**拆连接**」;
3. `PROTOCOL.md:18-19` 的 yamux `KeepAlive 15-30s` + 每流 read deadline(`PARAMS.md:6` 的 GO-2025-3408 缓解)。
未定义项:谁发起 PING(§2.2 标"双向",但 `:165` 把时长归给服务端)、"拆流"与"拆连接"的界线、"持续无帧"是否**单独**触发拆连接(若单独成立,则空闲但健康的会话会被误杀)、周期以谁的 `heartbeat_interval` 为准(该值由服务端在 `AUTH_OK` 下发,`internal/api/server.go:22/251`,客户端在认证成功前无从得知)。
实现现状:**全仓没有任何服务端 PING 发起、没有任何 idle 计时器**(`TypePing` 仅命中测试与 PONG 应答 `internal/api/handlers.go:184`;`internal/api/registry.go:89-109` 的 `Session` 无定时器字段)→ 半开连接不会被清理,`:137/:165` 的两条承诺目前都是"纸面语义"。
- **建议改法**:① 明确**服务端**每 `heartbeat_interval` 主动 PING、客户端必须 PONG(客户端也可 PING,服务端必须 PONG);② 超时公式唯一化:`idle = 3 × heartbeat_interval`,以服务端计时;③ 超时动作顺序 = 先对相关流 `CLOSE(ERR_STREAM_TIMEOUT)` 再断连接;④ 声明 PING/PONG 不受 bulk 限速与背压影响(与 §1.10 联动);⑤ 为流级超时新增错误码(`PARAMS.md:8` 的"流式路径 idle 60s + 绝对 deadline"目前在协议里没有任何落点)。

### 1.10 并发下锁序的协议级隐患
- **协议层未声明"同一会话内帧的处理是否串行"**。实现是单读循环串行分发(`internal/api/server.go:73-80`),但 DATA 路径会**在读循环内等待背压**(`internal/api/stream.go:295` 起的 `handleData` 调用限速器),于是一条大批量流的 DATA 可以把同一连接上的 PING/ACK/MSG 一起堵住——`:137/:165` 的心跳语义在这一刻失效,且 §1:19「bulk 与交互分两条物理 TCP 缓解队头阻塞」的承诺在 v1(DATA 在会话连接上)不成立。
- **帧共享不变量**:`internal/api/stream.go:255-256` 明确"帧被多处共享 → 拷贝帧,严禁原地改"(`copyWithRID`),`handlers.go` 的投递也把同一个 `*frame.Frame` 入多个会话队列(`internal/api/handlers.go:215` 前后)。协议应把这条升格为强制条款:"同一帧投递多条连接时,实现不得改写其帧头",否则会出现跨连接串扰。
- **锁序**:服务端写队列串行化与 `streamRouter` 内部锁的具体次序本次**未取到证据(未证实)**,不作结论;但从协议角度应补一句"任何会话级状态的变更不得在持有连接写锁时等待网络 I/O"(当前 `handleData` 在等待限速器时已持有会话读循环,属同类风险)。
- **建议改法**:§1 增「并发与背压」小节:DATA 的处理不得阻塞控制帧;实现必须保证 PING/PONG/ACK 的优先通道;并写明帧共享不得改写帧头。

---

<!--END-->

