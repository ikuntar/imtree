# 审计 B2 —— 协议评审续:②易用性 / ③合理性 / ④完整性

- **评审对象**:`docs/PROTOCOL.md`(366 行 / 31,779 B,v1 冻结稿)
- **需求基准**:`docs/DESIGN.md` §1-§5、`docs/PARAMS.md`(Q4-Q16)、`docs/OPEN-QUESTIONS.md`
- **代码比对范围**:`internal/frame/{frame.go,types.go}`、`internal/api/*.go`(非测试)
- **前序**:`docs/review-20261016/B-protocol.md`(第①节健壮性,已发现项此处不重复)
- **方法**:只读代码/文档,逐节读 PROTOCOL.md 并对其关键论断做代码取证;凡「文档承诺 vs 代码实现」不一致均列双向证据(`文件:行号`)。
- **限制**:只读,未运行任何测试或服务;凡未取得直接证据的判断标注**未证实**。
- **行号约定**:`PROTOCOL.md:NN` / `代码:NN`;引用原文用「」括起。
- **严重度**:P0=阻塞上线;P1=重要;P2=优化。

## ② 易用性(第三方客户端实现者视角)

### 2.0 实现一个最小客户端需读懂的章节

| 目标 | 必读章节 | 备注 |
|---|---|---|
| 握手/分帧 | §2.1(连接序、4B 大端长度前缀、8B 帧头)、§2.2(类型枚举) | **必须** |
| 登录 | §3.1(口令)/§3.2(L1 核销→设备绑定) | 最少读 §3.1+§3.2 |
| 发/收消息 | §4.1-§4.5 + §2.3 的 MSG/MSG_ACK/PULL/PULL_RESP 字段表 | **必须** |
| 发文件 | §5.1(initiate/PUT/complete)+ §4.3 head.attachments | 走 HTTP/2,**不在帧层** |
| 用服务流 | §6.2 + §2.3 STREAM_OPEN/CLOSE/ACK,**外加** §2.3「DATA 流归属」prose | 见 ③:这句 prose 是孤岛 |
| 错误处理 | §7 全表(27 码) | 必须整表读 |

结论:最小「登录+收发消息」客户端须读 **§2.1/§2.2/§2.3/§3.1/§3.2/§4/§7**,共 7 节,量级合理,无冗余。但**帧类型码段在 §2.1 与 §2.2 之间不一致**(U1),照 §2.1 实现者会写错解析器。

### 2.1 歧义 / 空白 / 自相矛盾

**U1 [P0] JSON/二进制码段三处互斥,§2.1 与 §2.2 冲突(已知项,此处补全第三处)**
- 证据:`PROTOCOL.md:48`「**二进制帧**(type 0x80-0x9F):载荷 = 裸字节流」;`:67-68` 逐型表把 `0x90 SVC_REG`/`0x91 SVC_LIST` 标 **JSON**;`:72` 又把二期 JSON 帧预留在「`0x92-0x9F`」——**该段在 §2.1 明确定性为二进制**。代码 `internal/frame/frame.go:48-50` 只能硬编码例外绕过:`IsJSONType = 0x01-0x3F ∪ {0x90,0x91}`。
- 影响:第三方照 §2.1 写解析器 → 把 0x90/0x91 当二进制 DATA 转发(网关哑管道下会静默丢 SVC_LIST);二期新增任何 0x92+ JSON 帧同样被 `frame.go:48` 判为二进制。
- 改法:§2.1 统一表述为「JSON=0x01-0x3F ∪ 0x90-0x9F(逐型表 §2.2 为准);二进制 DATA=0x80;0x81-0x8F 二进制预留」;并把 `IsJSONType` 改成表驱动,消除硬编码。

**U2 [P1] 协议自违「时间戳一律 RFC3339」**
- 证据:`PROTOCOL.md:49`「时间戳一律:JSON 层用 RFC 3339 UTC 字符串」;同一文档 `:98` AUTH_OK.server_time=int、`:109/:112` MSG.ts_client=int、`:116` MSG_ACK.msg_ts=int、`:102` ERR.after_ms=int。实现全按 int 走(`frame/types.go:79/112/148/92`)。
- 影响:第三方需自行判定"哪些时间戳是字符串、哪些是 int",无规则可循。
- 改法:改为「**帧内时间戳一律 int(unix 毫秒)**;仅人类/展示字段(expires_at、expires)用 RFC3339」。

**U3 [P1] 同一字段两台实现注释单位冲突(秒 vs 毫秒)**
- 证据:`internal/frame/types.go:148` `msg_ts` 注释「服务端落库时间(unix **秒**)」vs `internal/api/server.go:30` `msg_ts` 注释「unix **毫秒**」;`PROTOCOL.md:116` 未标单位。客户端据哪个都"合理"。
- 改法:§2.3 钉死 `msg_ts` 单位(建议 unix ms,与 server_time 对齐),两处代码注释同步。

**U4 [P1] 未知枚举值:文档说"取最安全缺省",实现对 kind 直接判非法帧**
- 证据:`PROTOCOL.md:263`「未知 enum 值取最安全缺省」(仅 svc_schema 语境);`:10`「未知**必填 JSON 字段**→拒帧」——但 `kind` 是**值**不是字段,未规定。实现 `frame/types.go:131` 对未知 kind 直接返回 `ErrBadFrame`,而 `api/handlers.go:24` 对 ErrBadFrame 走 `closeAfter` → **断连**。
- 影响:二期新增 kind(如 typing/系统通知)服务端下发时,旧客户端**断连**,违背"字段只增不删"的兼容承诺。
- 改法:未知 kind 应降级(按未知类型仅展示 body)或忽略计数,**不得**断连;或在 §版本化显式声明"新增 kind 值必须升 minor,旧客户端按最保守方式展示"。

**U5 [P1] 关联语义双载体(帧头 rid + 载荷 rid_ref),第三方需两套处理**
- 证据:`PROTOCOL.md:43`「应答帧必须回填请求的 rid(应答匹配唯一依据)」+ `:70` PONG「回填 PING 的 rid」;同时 `:102/:131` 又给 ERR/ACK 载荷加了 `rid_ref` 字段。实现两者都填(`stream.go:162-168` ackFrame 同填帧头 rid 与 `rid_ref`)。
- 影响:两载体若不一致(无规范约束)客户端不知信谁。
- 改法:明确「关联以**帧头 rid 为唯一真相**;载荷 `rid_ref` 仅冗余/可省略」。

**U6 [P2] 三个版本轴无统一协商矩阵**
- 证据:`PROTOCOL.md:9-11`(帧头 `ver`/AUTH `proto_version`/`svc_schema` 三轴)+ `:263`(svc_schema 独立兼容窗)。文档未给"三轴取值组合 → 接受/拒绝"的判定表。
- 改法:补一张协商矩阵;或在帧头 `ver` 之外由 AUTH 交换 `client_minor/server_minor`(见 2.5)。

**U7 [P2] ACK 方向标注 S→C,但 SVC_REG 是 node→S**
- 证据:`PROTOCOL.md:65` ACK 方向标 `S→C`;`:131` 却写「PULL/NOTE/STREAM_OPEN/CLOSE/**SVC_REG** 均以此应答」——SVC_REG 是 node→S,收 ACK 的 node 不在 S→C 约定内。实现里提供方腿从不收 ACK(`stream.go:262` 只 ACK 客户端)。
- 改法:ACK 方向改 `S↔C` 并注"仅对发起端应答"。

### 2.2 字段命名/大小写

- §2.1:47 声明「字段名 snake_case」;**全量遵守**:抽查 `frame/types.go` 的 AuthPayload/MsgPayload/PullRespPayload/SvcEntry 全部 snake_case 且 `omitempty` 一致,**未发现大小写违规** → 通过。
- 唯一的"一名多写":同一关联概念写作 `rid`(帧头)与 `rid_ref`(载荷)——见 U5,P2。

### 2.3 错误信息可诊断性

- §7 给 27 个 `ERR_*` 码 + HTTP 映射 + 客户端处理建议,载荷含 `retryable/after_ms`,可诊断性**总体合格**。
- **[P1] 文档 retryable 集与实现不一致**:§7:284-297 标 retryable 的有 5 码(RATE_LIMITED/QUEUE_FULL/NODE_OFFLINE/HASH_MISMATCH/FILE_NOT_READY),实现 `api/errors.go:47-49` 只对 **RATE_LIMITED/NODE_OFFLINE** 两码置 true。客户端按帧内 `retryable` 字段决策时,`ERR_QUEUE_FULL` 等会得到 retryable=false 而不再重试 → 上传排队场景卡死。改法:`retryableFor` 补齐码表或改为查 §7 表。
- **[P2] ERR 无可机读字段定位**:`errFromCode` 的 `detail` 恒 nil(`errors.go:53`),message 为中文自由文本,第三方只能靠 `rid_ref` 定位请求、无法定位到具体字段。建议 message 附带字段名或 `detail` 带 `{"field":"body"}`。

### 2.4 版本演进路径

- §版本化:9-11 只给"兼容窗一个版本"的原则,未给**弃用流程**;帧头 `ver` 仅主版本,minor 无载体 → 服务端无法从帧头判断客户端 minor,只能靠连接级 `AUTH.proto_version`。
- **[P2]** 建议:在 AUTH/AUTH_OK 增加 `minor` 字段;补"帧型弃用时间表"章节(何时可停发某类型)。

<!--/②-->

## ③ 合理性(设计选择理由 / 过度设计 / 设计不足)

### 3.0 总体判断

框架层面合理:8B 定长头 + 4B 长度前缀 + JSON 载荷 + `seq` 单真相 + 原地 update 墓碑(`PROTOCOL.md:31-44/§4`)均为成熟取舍,理由已在 §4 自洽论证,**无异议**。问题集中在"服务流归属"这一处临时约定(§3.1-3.5)与协议覆盖面(见④)。

### 3.1 「DATA 用帧头 RID 做流标签」与 §2.1「应答帧回填请求 rid」的冲突判定

**结论:非硬性语义冲突,属「一字段两职 + 规范位置错误」,定 P0(可实现性)。**

- 原文 §2.1:42-43 定义 rid 为「请求关联 ID … 客户端生成的帧**随意取**,**应答帧必须回填请求的 rid**(应答匹配唯一依据)」。DATA 是客户端生成帧、非应答,故**不直接违反**该句。
- 但冲突在**角色**层面:STREAM_OPEN 的帧头 rid 同时被用作①请求关联(`handleStreamOpen` 回 `ackFrame(f.RID, …)`,`stream.go:262`)与②该流后续**全部** DATA 的**长生命周期标签**(`cliRID: f.RID`,`stream.go:253`)。§2.1 说客户端"随意取"rid、实现者朴素读法是"每帧换一个 rid";一旦如此,DATA 的 rid 就不再等于 STREAM_OPEN 的 rid → 流无法定位。整个约定只写在 `PROTOCOL.md:127` 的一段 prose 里,**不在 §2.2 类型表、也不在 §2.1 字段定义中** → 规范位置错误,第三方按 §2.1 实现必踩。
- 第二重隐患:短生命周期的应答 rid(ACK/PONG)与长生命周期的流标签共享同一 32bit 空间,客户端若无"rid 分配器"概念(文档未要求),控制帧与流标签会互相污染。

### 3.2 旧客户端回退「会话单活跃流」→ **会静默串流**(代码取证,P0)

- 文档承诺 `PROTOCOL.md:127`「旧客户端(DATA 用随机 RID)回退『会话单活跃流』语义,**故向后兼容**」。
- 反证:`stream.go:91-104 bound()` 每次 `bind` 都执行 `bySess[b.client] = b.streamID`(覆盖式),不检查该会话是否已有活跃流 → 旧客户端并发开 2 条流时 `bySess` 只留**最后一条**。随后 `handleData`(`stream.go:307-308`)对随机 RID 的 DATA 落 `activeOf(sess)` → **全部转发到最后一条流的对端**(`stream.go:321-325`),第一条流向的数据被**静默丢弃到错误的目的流**,无 ERR、无 `countUnknown`(因命中 activeOf 分支)、无日志。
- 结论:"向后兼容"只对**单流**旧客户端成立;**多流 + 旧客户端 = 确定性串流**。改法(三选一,建议全做):① 回退分支仅当该会话**恰有一条**活跃流时启用,否则丢弃 + 计数;② `bind` 时若 `bySess[sess]` 已存在且未 unbind,回 `ERR_...`(或先隐式关旧流);③ 在 §2.3 明写"v1 客户端每会话至多一条活跃服务流"。

### 3.3 cliRID 撞号无校验 → 跨流劫持(P0/P1)

- `stream.go:101` `byCliRID[ridKey{b.client, b.cliRID}] = b` 直接覆盖,**无唯一性检查**;`unbind`(`stream.go:117`)因 `byCliRID[k] != b` 而跳过清理 → 旧绑定的 `byStream/bySess` 残留。
- 影响:客户端若对两条 STREAM_OPEN 用同一 rid,或 rid 生成器回绕后复用,第一条流的 DATA 会被路由到第二条流 → 串流;且旧流永不被清理(资源泄漏 + 后续 unbind 误删新绑定,`stream.go:114` 的 `if r.bySess[b.client] == streamID` 保护不完全覆盖 byCliRID/byProvRID 之外的竞态)。
- 改法:`bind` 检测 `byCliRID`/`byProvRID` 键已存在 → 拒绝 STREAM_OPEN 并回 ERR;`unbind` 无条件清理本绑定占用的键(需存键副本)。

### 3.4 提供方腿 prid 契约在官方文档中缺失(P1)

- `stream.go:6-15` 包注声明:提供方**必须**用网关改写后的 STREAM_OPEN 头 rid(prid)作为其 DATA/CLOSE 的帧头 rid。但 `PROTOCOL.md:127` 只说网关"转发 STREAM_OPEN 与 DATA 时只改写帧头 RID",**未写明提供方必须回显该 rid**。
- 影响:第三方(或二期分离实现的节点侧)按 PROTOCOL.md 写,会用自己的 rid 发 DATA → `lookupByProvRID` 不命中(`stream.go:305`)→ 落 `activeOf`(若提供方非会话化则彻底丢弃),**下行数据全丢**。
- 改法:把该约定升格进 §2.3/§6.2 规范性文字:"提供方腿的流标签由网关在 STREAM_OPEN 帧头下发,提供方**必须**在该流所有 DATA 帧头原样回填"。

### 3.5 rid 回绕/碰撞风险(P2)

- `nextProvRID`(`stream.go:81-89`)u32 单调 `++`,无上限/回绕检查;`prid==0` 被用作"提供方非会话化"哨兵(`stream.go:82-83`),回绕到 0 时与哨兵语义重合。单会话 4G 条流不现实,但语义不干净。
- 改法:prid 自 1 起,回绕时回 ERR 并要求重建;或改用 u64 计数器(帧头仍 u32,映射表内部 u64)。

### 3.6 替代设计利弊与推荐

| 方案 | 利 | 弊 | 结论 |
|---|---|---|---|
| **A. DATA 载荷前缀 stream 编号** | 归属显式、与 rid 空间解耦 | 网关**必须解析 DATA 载荷**才知归属 → **直接违反哑管道不变量**(`PROTOCOL.md:6/237`、`stream.go:3-4`);每帧 +4B 开销 | **否决** |
| **B. 升 v2,帧头加 `stream_id`(或专用 DATA_V2 帧型)** | 语义最干净,rid 恢复纯请求关联;可强制唯一性 | 8B 定长头 → 12B;**全部解析器/§8 测试向量/TV-11 字节向量重写**;主版本升级,已实现客户端全需改;与 §1"一个解析器"目标冲突成本高 | **长期备选**(yamux 若推迟则提前) |
| **C. 全走 yamux 数据流按流分离** | 不需要流标签,传输层天然隔离;**正是 §2.2:66 / §6.2:237 已冻结的描述** | v1 尚未接入 yamux(`stream.go:6` 明言"v1 无 yamux") | **推荐终态** |
| **D. 保留 RID 流标签但收紧(PROTOCOL 零改动 + 补规范)** | 帧格式零改动、可立即落地 | 需补规范 + 校验代码 | **推荐 v1 过渡** |

**推荐组合**:立即执行 **D**(把 `PROTOCOL.md:127` 的 prose 升为 §2.3 规范性条文,并新增三条硬规则:① cliRID 会话内唯一,bind 冲突回 ERR;② DATA 归属未命中时**禁止** bySess 回退到"多条流之一",仅单活跃流可回退、否则丢弃计数;③ 提供方必须回显 STREAM_OPEN 头 rid);中期按 **C** 接入 yamux,届时取消 DATA 帧的流标签含义(帧头 rid 对 DATA 无定义);若 yamux 接入推迟到 v2,则以 **B** 为主版本升级内容。**A 在任何版本都不可取**(破坏核心不变量)。

### 3.7 其他合理性:过度设计 / 设计不足

- **过度设计 [P2]**:`PROTOCOL.md:20` QUIC 预留 + Transport 抽象 + 首字节协商,对"熟人小团队自建"场景偏重;但属既定路线,非缺陷。
- **设计不足 [P2]**:无帧级流控/背压机制(§1:24 只给三层令牌桶,§2 无窗口/credit 帧),慢消费者场景靠 TCP 背压(`registry.go:8-10` 自认"背压交 TCP"),实现层 `pending` 队列无上限(详见前序 B-protocol ①)。
- **设计不足 [P1]**:"应用协议 v1"实际只覆盖**消息 + 云盘 + 服务流**三块,群组/成员/设备/授权等业务语义完全无帧(见④),与"应用协议"命名不符;若二期才补,应现在就预留帧段并声明(§2.2:72 只预留了打字/回执,未预留业务管理帧)。

<!--/③-->

## ④ 完整性(对照 DESIGN 需求逐项)

图例:**协议里有(章节)** / **只能带外**(协议无,须用 HTTP/本地/人工) / **完全缺失**(协议与代码皆无)。

| # | DESIGN 需求(出处) | 协议层 | 代码实现 | 定级 |
|---|---|---|---|---|
| 1 | **群组/成员管理、添加/踢除**(§3 消息平面「账号/会话」、§8 群上限 50) | **完全缺失**:§2.2 无任何成员管理帧,§4 只管消息 | 仅 `internal/adminapi/endpoints.go:48-106` `POST /v1/admin/convs`:admin-only 建会话、建时**一次性**列 members,无增/删/改角色/退出/踢人 | **P0** |
| 2 | **搜索(FTS5 的客户端接口)** | 协议**不应有**:DESIGN §1:7 明示「服务端全文搜索」为**非目标**,设计=客户端本地搜 → 协议无搜索帧**合理** | **自相矛盾**:服务端却建了 FTS5(`db/schema_fts5.sql`;`store/store.go:118,136-142` 启动执行 DDL;`store/messages.go:200` 墓碑摘索引),且**无任何查询接口**暴露它 | P2 |
| 3 | **附件引用云盘文件**(§4.3、§5.1) | **协议里有**:§4.3:183 `head.attachments`(≤8,`{file_id,kind,name,mime,size,…}`);§5.1:211 ready→linked 与 messages INSERT 同事务 | 有:`api/handlers.go:221-234` `splitHead` 抽出 attachments 双列落库;PULL 回填(`handlers.go:140-148`) | ✅ 通过(P2) |
| 4 | **上传进度**(§5.1 分片续传) | **只能带外**:§5.1 无 status/查询端点,initiate 仅回「已存在分片 idx 列表」,无已上传字节数 | `internal/files/handlers.go:151-167` 路由只有 initiate/PUT/complete/hold/release/下载,**无进度查询**;`GET /files/{id}` 仅下载(`:166,575`) | P1 |
| 5 | **服务 ACL 授权的客户端侧接口**(§6.2「网关验 grant/scope+会话 ACL」;§7 grants 表) | **完全缺失**:§6.2 只写网关侧「验 grant」,**无**客户端列举/申请/撤销 grant 的帧或端点 | adminapi 无 grants 路由(`routes.go:39-58` 仅 4 条 `/v1/*`);SVC_LIST 只暴露 `required_scope/access`,不含用户自身授权 | **P0** |
| 6 | **设备管理/撤销**(§3.1、devices 表) | **完全缺失**:§3.1:146-147 仅提「devices.token_hash 删除」作为吊销**副作用**,无设备列表/撤销帧或端点 | 无设备端点(`routes.go` 无 `/devices`;`auth/device.go` 仅内部绑定) | **P0** |
| 7 | **改密**(§3.1:147「改密/登出/管理员吊销:同路径失效」) | **完全缺失**:无改密帧/端点 | `adminapi/endpoints.go:158` 仅建号,h**无改密端点** | P1 |
| 8 | **邀请核销**(§8 邀请制、§3.2 L1 核销) | 协议**缺失**(邀请是控制面 HTTP,可不入帧) | **部分**:admin 侧签发/吊销有(`routes.go:46-54`、`invites.go:12,35`);**客户端侧核销(用邀请码注册/激活)未找到 HTTP 端点**(`auth/invite.go` 服务存在但无 HTTP 面)——标注**未证实**是否有其他入口 | P1 |
| 9 | **已读水位查询**(§4.4「读游标按用户存」、§7 last_read_seq→未读/已读) | **只能带外**:NOTE(read) 是转发不持久化(§4.5:194);无"查询 last_read_seq/未读数"帧 | 未实现:`api/handlers.go:159` 明写 `TODO(store): last_read_seq 用户级游标持久化待补` | **P0** |
| 10 | **缩略图**(§4.3 head.attachments 预留 `thumb_*?`) | **完全缺失**:仅预留键名,无生成/获取接口 | `files/` 无缩略图生成/路由;协议无 thumb URL 字段 | P1 |
| + | **会话列举**(客户端需先知道 conv_id 才能 PULL) | **完全缺失**:§2.2 无「列会话」帧,PULL 必带 conv_id | 无列会话端点(adminapi 只有建) | P1 |

### 4.1 观察

- **覆盖面结论**:PROTOCOL v1 实际只覆盖「消息收发 + 云盘分片 + 服务流」三条纵切;**群组/成员、授权(grant)、设备、改密、已读水位、会话列举**六大块在协议层与代码层**双双缺席**——第三方仅凭本协议无法实现一个可用的多用户 IM 客户端(能登录、能发消息,但**无法加入/管理会话、无法授权服务流**)。
- 其中 **#1 群组/成员、#5 服务 ACL 客户端接口、#6 设备撤销、#9 已读水位** 属 P0:前者使 §6.2 的"会话 ACL"无来源,后者使"未读/已读"这一核心 IM 语义无实现路径。
- **#2 搜索**是唯一的"协议正确地不做、代码却多做了"项(服务端建了 FTS5 索引与触发器却无接口),建议明确取舍:FTS5 若仅服务管理面检索则补文档,否则移除以免与 DESIGN「客户端本地搜」冲突。
- **#8 邀请核销**需人工确认客户端激活路径(`auth/invite.go` 的服务方法是否已挂在某个 HTTP 路由上)——本次只读代码未找到,**未证实**。

<!--/④-->

## 附:证据索引

### A. 文档内部矛盾(文件名:行号)

| 断言 | 证据 | 冲突对象 | 定级 |
|---|---|---|---|
| 0x80-0x9F 全为二进制 | `PROTOCOL.md:48` | `:67-68`(0x90/0x91 JSON)、`:72`(0x92-0x9F 预留 JSON) | P0 |
| 时间戳一律 RFC3339 | `PROTOCOL.md:49` | `:98/:102/:109/:112/:116`(int 时间戳) | P1 |
| 未知 enum 取最安全缺省 | `PROTOCOL.md:263` | `:10`(未知字段拒帧)+`frame/types.go:131`(未知 kind=非法帧) | P1 |
| 应答唯一依据=帧头 rid | `PROTOCOL.md:43` | `:102/:131`(载荷 `rid_ref` 第二载体) | P1 |
| ACK 方向 S→C | `PROTOCOL.md:65` | `:131`(含 node→S 的 SVC_REG) | P2 |
| msg_ts 单位 | `frame/types.go:148`(秒) | `api/server.go:30`(毫秒) | P1 |

### B. 文档承诺 vs 代码实现

| 承诺 | 文档 | 实现 | 定级 |
|---|---|---|---|
| 旧客户端回退安全 | `PROTOCOL.md:127` | `api/stream.go:95,307-308`(bySess 覆盖→静默串流) | P0 |
| 提供方腿 prid 契约 | `PROTOCOL.md:127`(仅讲网关改写) | `api/stream.go:6-15`(要求提供方回显,文档未载) | P1 |
| retryable 集 | `PROTOCOL.md:284-297`(5 码) | `api/errors.go:47-49`(仅 2 码) | P1 |
| 搜索非目标 | `DESIGN.md:7` | `store/store.go:118,136-142`+`db/schema_fts5.sql`(服务端建 FTS5) | P2 |
| 已读游标持久化 | `PROTOCOL.md:189` | `api/handlers.go:159`(TODO 未实现) | P0 |
| 邀请核销客户端面 | `DESIGN.md:77`(邀请制) | `adminapi/routes.go`(仅 admin 签发/吊销) | P1(未证实) |

### C. 结论速览(本报告 ②③④)

| 维度 | 最严重发现 | 定级 |
|---|---|---|
| ② 易用性 | §2.1/§2.2/§2.2 预留段三处码段互斥;未知 kind 断连 | **P0** |
| ③ 合理性 | DATA 用 RID 做流标签:规范位置错误 + 旧客户端多流静默串流 + cliRID 无唯一校验 | **P0** |
| ④ 完整性 | 群组/成员、grant 客户端接口、设备撤销、已读水位 四块协议与代码双缺失 | **P0** |

**本报告新增计数**:P0 = 6(U1、3.1、3.2、3.3、④#1、④#5、④#6、④#9 合并计 6 个独立问题面);P1 = 9(U2/U3/U4/U5、3.4、retryable、④#4/#7/#8/#10/#+);P2 = 6(U6/U7、3.5、3.7×2、④#2、命名)。
**与前序 B-protocol.md 的重叠**:①健壮性已结论不动;本报告 U1 与 B-protocol ②「DATA 载体两种互斥形态」同根,此处补全**第三处**(0x92-0x9F 预留段)并给出改法;③的 RID 流标签专项为前序未展开的**代码取证版**(stream.go 行号)。

**未证实项**:④#8 客户端邀请核销入口;3.1 第二重隐患(rid 分配器缺失)对具体客户端实现的影响程度。

---
(本报告只读代码/文档,未运行任何测试或服务;所有行号以本次读取为准。完)

<!--END-->
