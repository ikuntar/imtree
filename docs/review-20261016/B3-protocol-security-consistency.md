# B3 — 协议审计续:安全属性 + 文档↔代码一致性

本报告为 B-protocol 系列第 ⑤⑥ 节,含最终清单。基准:`docs/PROTOCOL.md`、`docs/SECURITY-REVIEW.md`、`internal/frame/{frame.go,types.go}`、`internal/api/{errors.go,server.go,stream.go}`、`internal/conformance/README.md`。

## ⑤ 安全属性(与 `SECURITY-REVIEW.md` 交叉)

前置:`SECURITY-REVIEW.md`(2026-10-13)已确认的红线 1-3 已修、直传短路=LAN 信任取舍、帧层无请求签名等前提本次**不重复审计**;本节只补协议层新发现的授权缺口。凡结论标注**已证实**(有直接代码证据)/**未证实**。

### 5.1 STREAM_OPEN 无 grant/scope/成员校验 【P0,已证实】
- 文档承诺:`PROTOCOL.md:235`「STREAM_OPEN → 网关验 grant/scope(`svc:connect`)+会话 ACL」;`:263`「required_scope」。
- 实现:`internal/api/stream.go:224-263` `handleStreamOpen` 只做 ①`services.Lookup(*p.ServiceID)`(=:238)②`Provider.Alive()`(=:243),随后即 `bind`(:251)+ 转发提供方(:258)+ ACK(:262)。**无任何 scope/grant/成员判定调用**(全程无 `requireMember`、无 grants 引用)。
- 影响:**典型混淆代理**——任意已鉴权用户(含仅持 `msg:send` 的 agent)可对任意 `service_id` 开流,网关按授权方为其转发字节。`required_scope` 字段被完全忽略。
- 建议改法:开流前调 grants 验签 + scope 白名单(至少 `svc:connect`)+ 会话成员/conv ACL;拒绝回 `ERR_SCOPE_DENIED`(§7 已有码,**当前实现从不发**)。

### 5.2 stream_id 客户端自选且绑定无唯一性校验 【P0,已证实】
- `StreamOpenPayload.StreamID *string` 由客户端提供(`internal/frame/types.go:201`),`Validate` 只查非空(`types.go:208-213`)。
- `streamRouter.bind`(`internal/api/stream.go:91-104`)对 `byStream[b.streamID]` **无条件覆盖**,无「已存在即拒」检查。
- 影响:攻击者用与受害者相同的 `stream_id` 发 STREAM_OPEN 即**覆盖 `byStream` 映射**(污染/劫持路由表);旧绑定的 `byCliRID` 仍存,路由表进入不一致态。水平越权面。
- 建议改法:`bind` 前查 `byStream` 冲突 → 回 `ERR_BAD_FRAME`/新增 `ERR_STREAM_ID_TAKEN`;更彻底:stream_id 改网关生成下发,客户端只回填。

### 5.3 CLOSE 不校验调用者归属(可拆他人流) 【P0,已证实】
- `internal/api/stream.go:266-289` `handleStreamClose`:仅按载荷 `stream_id` 查 `byStream`(:277),命中即:
  - `if b.client == sess { b.provider.Send(f) } else { b.client.Enqueue(f) }`(:281-285)
- **无 `sess == b.client || sess == 提供方会话` 的归属断言**:任意第三方会话只要能给出 `stream_id`,即落 `else` 分支把 CLOSE 投给无辜的 `b.client` 并 `unbind` → **拆他人流**。
- 且 stream_id 客户端自选(见 5.2),猜测/复用成本为零。属水平越权面。
- 建议改法:增加归属断言,`b.client != sess && 提供方会话 != sess` → 回 `ERR_NOT_MEMBER`(或静默忽略)+ **不 unbind**。

### 5.4 撤回无授权规则(成员可墓碑他人消息) 【P1,已证实】
- 文档 §4.3(`PROTOCOL.md:179-183`)只规定撤回**形态**(`MSG(kind=revoke, head.reply=原 seq)`),**未规定谁有权撤回哪条消息**。
- 实现 `handleRevoke`(`internal/api/handlers.go:80-108`):只调 `requireMember(conv)`(:81),其后 `store.RevokeTarget(conv, target, now)`(:90)——**不比对原消息 `sender_id` 与调用者 `uid`**。
- 影响:任意会话成员可对任意原 `seq` 发撤回,把他人的消息改写为墓碑(TV-08 状态机被滥为「删他人消息」)。
- 建议改法:§4.3 明确「仅原发送者或其管理员可撤回」;`RevokeTarget` 增 sender 断言;越权回 `ERR_SCOPE_DENIED`/`ERR_NOT_MEMBER`。

### 5.5 SVC_REG / SVC_LIST 无身份与授权过滤 【P1,已证实】
- `handleSvcReg`(`internal/api/stream.go:181-207`)把客户端自报的 `*p.NodeID` 直接注册(`Register(*p.NodeID, sess.UserID(), ...)`,:201),**不校验会话是否 `method=node_cert`、是否即该 node**。与 `SECURITY-REVIEW.md`「红线 3:节点鉴权 password 过渡、`node_cert` 未落」合看 = 任意账号可冒充节点注册服务,呼应其「泄露 nodepw 即可冒节点注册服务、截获定向流」。
- `handleSvcList`(`internal/api/stream.go:210-219`)对任何已鉴权用户**返回全量 `services`**(含 `required_scope`/`access` 字段),无 scope/成员过滤 → 服务枚举信息泄露。
- 建议改法:SVC_REG 绑定节点证书/身份(`node_cert` 落地前至少校验 agent scope 含注册权);SVC_LIST 按调用者 scope/ACL 过滤或至少隐藏未授权条目。

### 5.6 重放 / 降级 / 直传(多与既有结论交叉,B-protocol §1.6/1.3 已列)
- **重放**:帧层无 nonce/时间窗/请求签名字段,协议无一句声明(B-protocol §1.6);当前防重放全落在 jti 黑名单 + `client_msg_id` 幂等(§4.2)+ seq 墓碑(§4.3)+ refresh 轮换(:146)。`SVC_REG` 覆盖式注册可被重放覆盖(`stream.go:201`)。**建议** §2.1 显式声明该边界。P1(文档缺失声明)。
- **降级**:transport 首字节协商失败(≠`0x49`)直接断连、无错误码(`server.go:67-70`);版本不符以本端 v1 回 ERR(`server.go:103-115`)对 `ver≠1` 对端可能不可解析。P1(归 B-protocol §1.3)。
- **直传**:`ERR_DIRECT_FAILED` → 自动降级 relay 属**设计内降级**(§6.2);直传路径不享云端 ACL/审计/限速(`SECURITY-REVIEW.md` 四已申报,LAN 信任取舍、opt-in),协议侧未要求 direct 目标除回程源校验外再做鉴权。P2(知情项,非缺陷)。

## ⑥ 文档↔代码 一致性逐项对照

方法:逐条把 `PROTOCOL.md`(冻结稿)承诺与 `internal/frame/{frame.go,types.go}`、`internal/api/{errors.go,server.go,stream.go}`、`internal/conformance/README.md` 的实际实现比对,给 `文件:行号` 双向证据。✅=一致,❌=不一致,⚠️=部分/未定义。

### 6.1 帧格式与分帧

| # | 文档条目 | 文档位置 | 实现证据 | 结论 |
|---|---|---|---|---|
| 1 | 8B 定长帧头 ver/type/flags/rid(offset 0/1/2/4) | `PROTOCOL.md:35-44` | `frame.go:64-70`、`:89-95` | ✅ 逐字节一致 |
| 2 | 4B 长度前缀 u32 大端,= 帧头+载荷,不含前缀 | `PROTOCOL.md:32` | `frame.go:80-87`、`:128` | ✅ |
| 3 | 单帧上限 16MiB(含头),超限断流回 ERR_FRAME_TOO_LARGE | `PROTOCOL.md:33` | `frame.go:21`、`:132-134` | ✅ |
| 4 | JSON=0x01-0x3F、二进制=0x80-0x9F | `PROTOCOL.md:47-48` | `frame.go:48-50` 把 **0x90/0x91 特判为 JSON** | ❌ 文档自相矛盾(§2.2 表 :67-68 明标 0x90/0x91 为 JSON),代码用特判勘误;**P1** |
| 5 | 帧类型枚举 0x01..0xF1 | `PROTOCOL.md:55-70` | `frame.go:26-41`(15 常量齐全,值全对) | ✅ |
| 6 | 未知帧型忽略不断连 | `PROTOCOL.md:72` | `server.go:166-168` 只计数不回 | ✅ |
| 7 | 未知 enum 值容忍(forward-compat 通则) | `PROTOCOL.md:72`「未列 type 值必须忽略」 | `types.go:131`(MSG.kind)、`:194`(NOTE.type)白名单**硬拒→断连** | ❌ 只容忍帧型不容忍 enum;**P1**(B-protocol §1.4) |
| 8 | flags v1 保留=0x0000 | `PROTOCOL.md:41` | `frame.go:106-107` 非零**静默忽略** | ⚠️ 未定义非零处理;**P2** |
| 9 | AUTH_OK.max_frame_bytes 本连接帧上限 | `PROTOCOL.md:99` | `frame.go:132` 恒用固定 `MaxFrameBytes` 16MiB,**从不读协商值** | ⚠️ 协商值未被 enforce;**P2** |

### 6.2 错误码表

| # | 文档条目 | 文档位置 | 实现证据 | 结论 |
|---|---|---|---|---|
| 10 | §7 共 **27** 码 | `PROTOCOL.md:269-297`(逐行计 27) | `internal/api/errors.go:13-34` 定义 **18** 常量 | ❌ **缺 9 码**:`ERR_QUEUE_FULL`/`ERR_FILE_NOT_FOUND`/`ERR_FILE_NOT_READY`/`ERR_FILE_RECYCLED`/`ERR_HASH_MISMATCH`/`ERR_UPLOAD_EXPIRED`/`ERR_STORAGE_FULL`/`ERR_QUOTA_EXCEEDED`/`ERR_DIRECT_FAILED`(文件面 6 码或散落他包,**未逐一取证**);**P1**(api 层不可发这些码) |
| 11 | retryable=true 的码清单 | `errors.go:44-46` 注释 + §7 语义 | `errors.go:47-48` `retryableFor` **只对 ERR_RATE_LIMITED/ERR_NODE_OFFLINE 返回 true** | ❌ 注释与 §7 声明的 `ERR_QUEUE_FULL/ERR_HASH_MISMATCH/ERR_FILE_NOT_READY(一次)/ERR_INTERNAL(≤3次)` 均落空;**P1**(B-protocol §1.8) |
| 12 | §7 应有可重试性/断连列 | `PROTOCOL.md:265-299` 仅 4 列 | 无 retryable 列;`retryable` 仅为 ERR 载荷字段(`:102`) | ❌ 码级属性 vs 应答级字段混用;**P1** |
| 13 | ERR_INTERNAL 语义单一 | §7 `PROTOCOL.md:297`「未分类异常」 | `server.go:182`(重复 AUTH)、`stream.go:183/226`(未装配)、`handlers.go:53/96`(store 错)四处复用 | ❌ 语义过载;**P2** |

### 6.3 方向 / 时间戳 / 单位

| # | 文档条目 | 文档位置 | 实现证据 | 结论 |
|---|---|---|---|---|
| 14 | 时间戳一律 RFC 3339 UTC 字符串 | `PROTOCOL.md:49` | 与下列 `int` 字段冲突 | ❌ 见 #15-#17;**P1** |
| 15 | AUTH_OK.server_time 为 **unix ms**(int) | `PROTOCOL.md:98` | `server.go:248` `time.Now().UnixMilli()` | ✅ 与文档一致,但违反 #14 的"一律 RFC3339";**P1** |
| 16 | MSG_ACK.msg_ts 类型 int(无单位) | `PROTOCOL.md:116` | `server.go:30` 注释「unix **ms**」;`types.go:148` 注释「unix **秒**」;实际 `handlers.go:45/63/100` 传 `time.Now().Unix()`(**秒**) | ❌ 三处单位互相矛盾,实际值=秒;**P1** |
| 17 | MSG.ts_client 类型 int(无单位) | `PROTOCOL.md:112` | `types.go:112` `int64`;无单位、无校验 | ⚠️ 单位未定义;**P2** |
| 18 | SVC_LIST 方向 = S→C | `PROTOCOL.md:68` | 代码把它挂在 **C→S 分发**上(`server.go:156-157`),即客户端发 0x91 请求、服务端回 0x91 | ❌ §2.3:135 又说「可由 PULL 型控制帧拉取」;方向语义混乱;**P2** |
| 19 | ACK.rid_ref / ERR.rid_ref 类型 int | `PROTOCOL.md:102/131` | `types.go:90` `int64`、`types.go:229` `*uint64` | ⚠️ int vs uint64 不一致(负值不可表);**P2** |

### 6.4 载荷字段 `*`(必填)标记 ↔ `Validate` 逐项比对

下表穷举 §2.3 各帧标 `*` 字段与其在代码的必填校验。**仅 C→S 帧经 `Validate` 在服务端强制**;S→C 帧无 Validate = 客户端可收到残缺帧而不报错。

| 帧 | 标 `*` 字段 | 校验处 | 结论 |
|---|---|---|---|
| AUTH | proto_version, method, device_id | `types.go:54-68` | ✅ 三者全查 |
| **MSG** | conv_id, **client_msg_id**, kind | `types.go:127-138` | ❌ **client_msg_id 未查** → `handlers.go:37` `cmid := *p.ClientMsgID` **nil 解引用 panic**;**P0**(已知) |
| PULL | conv_id, since_seq | `types.go:161-166` | ✅ |
| NOTE | conv_id, type | `types.go:190-195` | ✅(user_id「S→C 转发必填」由服务端补,`handlers.go:174`) |
| STREAM_OPEN | stream_id, service_id | `types.go:208-213` | ✅ |
| CLOSE | stream_id | `types.go:223-225` | ✅ |
| **SVC_REG** | node_id, **services** | `types.go:258-260` | ❌ services 未查(空/缺省可过);**P2** |
| AUTH_OK | session_id, user_id, expires_at, server_time, max_frame_bytes, heartbeat_interval | 无 `Validate`(服务端自填 `server.go:238-255`) | ❌ 6 个 `*` 无校验;客户端侧无强制;**P2** |
| MSG_ACK | client_msg_id, seq, conv_id, status, msg_ts | 无 `Validate` | ❌ 5 个 `*` 无校验;**P2** |
| PULL_RESP | conv_id, since_seq, messages, max_seq, has_more | 无 `Validate` | ❌ 5 个 `*` 无校验;**P2** |
| ACK | rid_ref, ok | 无 `Validate`(`types.go:228-232`) | ❌ 2 个 `*` 无校验;**P2** |
| SVC_LIST | svc_schema, services | 无 `Validate` | ❌ 2 个 `*` 无校验;**P2** |
| ERR | code | 无 `Validate` | ❌ 1 个 `*` 无校验;**P2** |
| PING / PONG | —(nonce 可空) | `types.go:271-278` | ✅ |

> **同类核心**:除已知的 `MSG.client_msg_id`(C→S、被解引用、**唯一真正导致崩溃**的 P0)外,其余「标 `*` 未查」集中出现在 **S→C 帧**(AUTH_OK/MSG_ACK/PULL_RESP/ACK/SVC_LIST)与 **SVC_REG.services**——这些不会在服务端 panic,但会让不合规的服务端实现对客户端「静默通过」,损坏 §2.3 的必填契约。

## ⑦ 必改清单(P0 / P1)

覆盖 `B-protocol.md` §① 全部发现 + 本报告 §⑤⑥。每条带 `文件:行号` + 建议改法。

### P0(阻塞:协议不可实现 / 实现即出事)

| ID | 发现 | 证据 | 建议改法 |
|---|---|---|---|
| P0-1 | **STREAM_OPEN 无 grant/scope/成员校验**——任意用户可对任意 service_id 开流(混淆代理) | 文档 `PROTOCOL.md:235`;实现 `stream.go:224-263`(只 Lookup+Alive,无校验) | 开流前 grants 验签 + scope(`svc:connect`)+ conv ACL;拒回 `ERR_SCOPE_DENIED` |
| P0-2 | **stream_id 客户端自选 + bind 无条件覆盖**——可劫持/污染他人流绑定 | `types.go:201`(客户端提供)、`stream.go:91-104`(覆盖 `byStream`) | bind 前查冲突→`ERR_STREAM_ID_TAKEN`;或 stream_id 改由网关生成下发 |
| P0-3 | **CLOSE 无归属校验**——第三方只需 stream_id 即拆他人流 | `stream.go:266-289`(命中即 `b.client.Enqueue`/`unbind`,无 `sess∈{client,provider}` 断言) | 增归属断言,非两端→`ERR_NOT_MEMBER`+ 不 unbind;配合 P0-2 |
| P0-4 | **MSG.client_msg_id 标 `*` 但 Validate 漏检 → nil 解引用 panic** | `PROTOCOL.md:108`;`types.go:127-138` 未查;`handlers.go:37` `cmid := *p.ClientMsgID` | `MsgPayload.Validate` 补 `requireField("MSG","client_msg_id", p.ClientMsgID!=nil && *p.ClientMsgID!="")` |

### P1(重要:互操作失败 / 安全缺口 / 运维事故)

| ID | 发现 | 证据 | 建议改法 |
|---|---|---|---|
| P1-1 | 版本协商失败路径未定义:minor 无线上表达;失败用哪个 ver 回 ERR 未定;transport 协商失败无错误码 | `PROTOCOL.md:9/30`;`frame.go:103-105`(精确相等即错);`server.go:67-70`(只 log 后关) | §2.1 增「协商失败」小节:主版本不支持→直接关连接;其余→回 ERR 且以对端可解析版本;transport 失败新增 `ERR_TRANSPORT_UNSUPPORTED` 或书面写明"关闭即不支持" |
| P1-2 | 未知 **enum 值**(MSG.kind/NOTE.type/proto_hint)硬拒断连,与 §2.2「忽略未知」精神冲突 | `PROTOCOL.md:72`;`types.go:131/194`(白名单,失败→ERR_BAD_FRAME+断连) | §2.2 增通则:未知帧型=忽略不回;未知 enum=忽略该帧回 `ERR_UNSUPPORTED_VALUE`(不断连);结构性非法=断连 |
| P1-3 | rid 生命周期未定义(唯一性/重用/in-flight/回绕);`prid` 无回收 | `PROTOCOL.md:42`;`stream.go:87-88`(pridSeq 从不 delete) | §2.1 补「rid 生命周期」:应答前必须唯一、服务端不得按 rid 去重、`rid=0` 保留;prid 回绕声明 |
| P1-4 | 帧层无重放/签名防护且**协议无一句声明** | `PROTOCOL.md:152`;全仓无 nonce/签名 | §2.1 增声明:"帧层不提供重放/请求签名保护;幂等/防重放由 §3(jti)、§4.2(client_msg_id)、§4.3(seq 墓碑)承担";§6.1 明确 SVC_REG 幂等/冲突判定条件 |
| P1-5 | 连接断开后**流绑定/标签表/服务注册不清**,`node.online` 恒 true | `registry.go`(Close 不清 streamRouter)与 `stream.go:199`(Alive=IsAuthenticated 不清) | §3.4 增:"断开即流/注册失效,服务端须补发 `CLOSE(ERR_*)` 并释放绑定;`node.online` 由隧道存活驱动";补水位查询/上报接口 |
| P1-6 | **retryable 与 §7 声明不一致**;§7 无 retryable 列 | `errors.go:44-48`(仅 2 码 true);§7 `PROTOCOL.md:265-299` 无列 | §7 增「retryable 默认」「是否断连」两列,与 `retryableFor` 逐一对齐;`ERR_INTERNAL` 拆 `ERR_PROTOCOL_STATE`(409,不可重试) |
| P1-7 | 心跳/空闲超时三套机制不自洽且全无实现 | `PROTOCOL.md:137/165/18-19`;全仓无服务端 PING/idle 计时器 | 唯一化:服务端每 `heartbeat_interval` 主动 PING,`idle=3×heartbeat_interval` 以服务端计时;超时先 `CLOSE(ERR_STREAM_TIMEOUT)` 再断连接;声明心跳不受背压影响 |
| P1-8 | **撤回无授权规则**——成员可墓碑他人消息 | §4.3 `PROTOCOL.md:179-183` 未规定;`handlers.go:80-108`(只 requireMember,不比对 sender) | §4.3 明确拥有人;`RevokeTarget` 增 sender 断言;越权回 `ERR_SCOPE_DENIED` |
| P1-9 | **SVC_REG 无节点身份校验 / SVC_LIST 无授权过滤** | `stream.go:181-207`(自报 node_id 直注册)、`:210-219`(全量下发) | SVC_REG 绑 node_cert/scope;SVC_LIST 按 scope/ACL 过滤 |
| P1-10 | **JSON/二进制码段划分自相矛盾**(0x80-0x9F 全二进制 vs 0x90/0x91 JSON) | `PROTOCOL.md:47-48` vs `:67-68`;`frame.go:48-50` 特判 | §2.1 改「JSON=`0x01-0x3F ∪ {0x90,0x91}`;二进制=其余 `0x80-0x9F`」,与实现一致 |
| P1-11 | **时间戳单位冲突**:§2.1「一律 RFC3339」vs server_time=unix ms vs msg_ts(注释 ms/秒不一、实际秒) | `PROTOCOL.md:49/98/116`;`server.go:30`(ms)、`types.go:148`(秒)、`handlers.go:45/63/100`(Unix()=秒) | §2.3 为每时间字段钉死单位(`server_time`/`msg_ts`=unix ms、`ts_client`=unix ms、`expires_at`=RFC3339);修 `types.go:148` 注释 |

## ⑧ 建议改清单(P2)

| ID | 发现 | 证据 | 建议改法 |
|---|---|---|---|
| P2-1 | §2.1 未强制"按长度前缀切分/支持半包粘包" | `PROTOCOL.md:32` | 加句"帧边界由长度前缀唯一确定,实现必须支持半包与粘包" |
| P2-2 | WS 绑定"每消息=一帧"与实现把 WS 当字节流不一致 | `PROTOCOL.md:34`;`transport/ws.go`(按流) | 改为"WS 消息边界与帧边界不必对齐,长度前缀为唯一权威" |
| P2-3 | 被忽略的请求型未知帧是否应答/超时未定义 | `PROTOCOL.md:72` | 写明"客户端须自设帧级超时;忽略型请求不应答" |
| P2-4 | 同一会话帧处理是否串行/帧共享改写/锁序未声明 | `server.go:73-80`;`stream.go:170-176`(copyWithRID) | §1 增「并发与背压」:DATA 不得阻塞控制帧;帧投递多连接不得改写帧头 |
| P2-5 | flags 非零处理未定义 | `PROTOCOL.md:41`;`frame.go:106-107` 静默忽略 | §2.1 明确"非零 flags 向前兼容忽略" |
| P2-6 | AUTH_OK.max_frame_bytes 协商值未被 enforce | `PROTOCOL.md:99`;`frame.go:132` 恒用 16MiB | 使 `ReadFrame` 读连接级上限(或在 §2.1 注明该值为建议) |
| P2-7 | ERR_INTERNAL 语义过载(4+ 场景复用) | `server.go:182`、`stream.go:183/226`、`handlers.go:53/96` | 拆分协议状态类错误码(见 P1-6) |
| P2-8 | SVC_LIST 方向语义混乱(标 S→C 却走 C→S 请求) | `PROTOCOL.md:68/135`;`server.go:156-157` | §2.2 改双向(C→S 请求 / S→C 应答)或新增独立请求帧号 |
| P2-9 | rid_ref/rid 类型 int vs 实现 uint64 | `PROTOCOL.md:102/131`;`types.go:90/229` | §2.3 统一为 u64(与 seq 类一致) |
| P2-10 | 多个 S→C 帧(及 SVC_REG.services)标 `*` 字段无 Validate | `types.go:228-232/258-260/263-266` | 补 Validate 或 §2.3 注明"必填仅约束发送方,接收方容错透传" |
| P2-11 | MSG.ts_client 单位未定义 | `PROTOCOL.md:112`;`types.go:112` | §2.3 标注单位(建议 unix ms) |
| P2-12 | 直传路径不享云端 ACL/审计/限速,协议侧未加鉴权要求 | §6.2 `PROTOCOL.md:239`;`SECURITY-REVIEW.md` 四 | 在 §6.2 显式声明直传为 LAN 信任取舍(已 opt-in),要求 direct 目标端自带鉴权 |

---

## 附:本次审计边界
- **只读**:未运行任何测试或服务;`internal/auth/`、`internal/store/`、`internal/grants`(若存在)未逐行审计。
- **未证实项**:文件面 6 个错误码常量(ERR_FILE_*/ERR_HASH_MISMATCH/ERR_UPLOAD_EXPIRED/ERR_STORAGE_FULL/ERR_QUOTA_EXCEEDED)是否散落在 `internal/files/` 等包,**未逐一取证**;锁序(§1.10)未取到证据。
- **交叉限制**:§7 计的 27 码为逐行人工计数(`PROTOCOL.md:269-297`),实现常量计 18(`errors.go:13-34`)。

<!--END-->


