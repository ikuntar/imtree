# imtree 全面审计总报告(2026-10-16)

> 审计对象:此前主要由 mimo-v2.6-pro 产出的 imtree 后端(21 包,覆盖率 64.5%)。
> 方法:5 类 × 14 份子代理只读审计(原始报告在本目录 A1-3/B/B2/B3/C1-3/D/D2/E),
> **主会话对关键断言逐条独立复现**(PoC 测试 internal/api/poc_audit_test.go + 代码核对)。
> 局限:子代理只读静态分析,未跑 race/staticcheck;下表「✅复现」=主会话亲自验证,「📄报告」=仅子代理断言。

## 一、总评(直说)

**做对的部分(审计也证实了):**
- 帧层:长度先校验后分配、未知帧型容忍、前置鉴权闸(未认证帧一律拒)。
- 凭证:L1 核销真原子(条件 UPDATE+RowsAffected)、JWT 钉死 EdDSA、jti 黑名单、argon2id 参数达标、比较常量时间、TLS1.3+节点 mTLS 不可绕过、日志无凭证泄露、clid 仅绑 127.0.0.1。
- 数据面:SQL 全参数化、seq 单写事务内正确、路径穿越/IDOR 全走属主校验、sha256 对已落盘字节重算、adminapi 全端点 requireAdmin、只读白名单不可绕过。
- 并发:锁覆盖完整、无跨锁嵌套、包边界无倒置。

**但有一个结构性问题:「设计文档声称有,代码里没有或只是占位」。** 协议文档(PROTOCOL.md §6.2)明写
STREAM_OPEN 验 grant/scope+会话 ACL,代码里**一行都没有**;设计的授权模型(required_scope/bind_conv/grants 表)
schema 里有、全仓无人消费。此前我报告「协议完整、旅程全 PASS」是**功能路径通了**,而不是**授权/边界/异常路径对了**——
旅程测试只走 happy path,这类缺陷测不出来。这是此前汇报需要更正的地方。

## 二、已复现的真缺陷(✅ 主会话亲手验证)

| # | 严重度 | 缺陷 | 证据 | 状态 |
|---|---|---|---|---|
| 1 | **P0** | 缺 client_msg_id 的 MSG/REVOKE 帧 → nil 解引用 panic,全仓 recover()=0 → **一帧杀全网关** | PoC TestPoC_MsgMissingClientMsgID_NoPanic 红 | 修复中 |
| 2 | **P0** | STREAM_OPEN 无任何授权检查:bob 成功开 alice 的服务流 → 经网关进他人局域网 | PoC TestPoC_StreamOpen_NoAuthorization 红 | 修复中 |
| 3 | **P0** | SVC_REG 可劫持:冲突只比 node_id 字符串,不比注册者;别人传同 node_id 顶替 | registry.go:75-79 代码核对 | 修复中 |
| 4 | **P0** | CLOSE 不验归属:任何会话可按 stream_id 拆他人流 | stream.go:266-289 核对 | 修复中 |
| 5 | **P1** | L1 首用绑定不验 proof 签名(verifyProof 全仓零调用)→ 拿到 L1 码即可用自己的公钥抢绑 | grep 零调用点 | 修复中 |
| 6 | P1 | 客户端断连后流绑定/服务注册不清理(泄漏+残留路由,Unregister 无生产调用点) | PoC TestPoC_DisconnectCleansStreamBindings 红 | 修复中 |
| 7 | P1 | hold 端点恒失败:传 "outbox" 而 store 只接受 manual/expect_message | handlers.go:542 vs store/files.go:56 | 修复中 |
| 8 | P1 | WebDAV 宣告 `DAV: 1, 2` + LOCK/UNLOCK:违反 Q1「不宣告 Class 2」(规避 Office/davfs2 锁坑) | 实测 OPTIONS 头 | **待修** |
| 9 | P1 | 编辑被当新消息插入(kind=edit 无特判,edited_at 永不写)→ 违背「编辑=原地 update」 | grep 无特判 | **待修** |
| 10 | P1 | msg_ts 单位矛盾:types.go 写「秒」,server.go 写「毫秒」 | 两处注释+代码 | **待修(先定标准)** |
| 11 | P1 | 已读水位 last_read_seq 无写路径(TODO),未读计数不可用 | handlers.go:159 TODO | **待修** |
| 12 | P1 | agent_token 登录被拒 → Q11「agent 作为 L2 principal」未实现 | auth_adapter.go:59 | **待修** |

## 三、📄 仅报告断言、尚待复现(修完上面后逐条打)

- 发送队列无上限+WriteFrame 无写超时 → 不读的客户端致内存无界增长(E P0;registry.go:145-158,189)
- 分片 idx 无上界、配额按声明 size 计不按实写 → 认证后可无限写盘(C3-01/E;**修复中**)
- 无心跳发起/idle 超时:半开连接不清理(B/E);帧读取无读超时/并发连接上限(slowloris,C2-F6)
- SVC_LIST 全量泄露所有节点 LAN 地址(C1;**修复中**)
- store 关闭时 `close(d.tasks)` vs InTx 入队竞争 → send on closed channel(E,关停窗口)
- GC 与 complete 竞争可能删掉刚合并的主对象(C3-12)
- 未认证用户枚举:不存在用户不跑 argon2,耗时可区分(C2)
- clid 只 pin 根 CA + 服务端叶双用 EKU(C2-F8);根 CA 私钥与进程同处(F4,设计取舍,需文档化)
- JWT 缺 nbf/iss 校验(C2)
- sharewebdav 绑非回环地址时零鉴权(C3-08,仅 Warn);写非原子+symlink 跨根(C3-07)

## 四、设计声称有但**未实现**(A 路,❌/🟠)

| 项 | 状态 | 说明 |
|---|---|---|
| 群组成员管理(加人/踢人/退出) | ❌ | 无帧无端点,只有建会话 |
| 改密 / 设备列表与撤销 | ❌ | Logout/RevokeAll 是无人调用的库函数 |
| 服务端缩略图两档(Q12) | ❌ | 仅 TODO 注释 |
| 邀请核销入口(RedeemInvite) | 🟠 | 库函数在,无注册端点 |
| 附件挂接(MSG 路径调 AttachFileToMessage) | 🟠 | 未接线:不翻 linked,无 ERR_FILE_NOT_READY |
| 云盘下载鉴权「会话成员资格」 | ❌ | 仅属主可下,§5.4 TODO |
| 磁盘水位 75/85/96 档 | ❌ | 仅 90% 在 initiate 预检;无监控 goroutine |
| 审计 180 天轮转 | ❌ | Rotate() 仅测试调用,main 无定时器 |
| 审计事件覆盖 | 🟠 | 仅 login_fail+管理员发 L1 实写;grant/stream_open/node_register 零调用 |
| WAL 每日 checkpoint/每周 integrity_check | ❌ | Checkpoint() 无调用者 |
| UDP 伪连接(Q6) | ❌ | proto_hint=udp 仍走 TCP relay,整条无代码 |
| Q15 并发上限(limits.conns)/出口 80% | ❌/🟠 | 只声明不执行;节点档 10MB/s 占位 |
| 大文件分流 50MB~4GB 走云盘 | ❌ | 仅文档 |
| Q7 默认「仅绑 127.0.0.1」 | ❌ | 默认 `:8443` 全网卡(部署需要对外,应改文档而非代码,待拍板) |
| 节点掉线向既有流回 CLOSE(ERR_NODE_OFFLINE) | ❌ | 随断连清理一并修 |

> 更正:A3 报告称「yamux 未引入」——**错误**,internal/tunnel 即 yamux v0.1.2(已核对);其余 A 路条目抽查属实。

## 五、协议文档自身的问题(B 路)

- **P0**:码段自相矛盾(§2.1「0x80-0x9F 全二进制」vs 0x90/0x91 是 JSON vs 0x92-9F 预留);
  DATA 以帧头 RID 作流标签的约定只在一处 prose,**不在字段定义**;旧客户端(随机 RID)多流时 bySess 覆盖→静默串流。
- **P0 缺失**(协议层无帧/端点):群组成员管理、服务 grant 客户端接口、设备撤销、已读水位查询。
- P1:时间戳「一律 RFC3339」自违;错误码表无 retryable 列且实现只对 2 码返回 true;`ERR_INTERNAL` 语义过载;
  版本协商失败路径未定义(minor 无线上表达);心跳/空闲超时三套互不引用且**全无实现**;
  27 码文档 vs 代码 23 常量(缺 9 个);8 处 S→C 载荷缺 Validate。
- 推荐方案(B2):v1 收紧 RID 约定(文档升格到 §2.1 字段定义、要求同会话 RID 唯一、prid 避开 0),中期 DATA 走 yamux 数据流按流分离(§6.2 既定终态);**否决**载荷前缀(违反哑管道不变量)。

## 六、测试审计(D 路)

- 总覆盖 64.5%;**store 43%、config 47%、auth 55%** 偏低——且低在关键路径:
  argon2 全链、verifyProof、吊销族、pki/tokenkeys 整文件、audit/sqlstore 整文件、ListGCCandidates(GC 删除唯一判据)、files hold/release 全 0%。
- TV-09「GC hold 免疫」是**假覆盖**(测的路径不含 hold 判据);旅程测试只覆盖 happy path。
- 最值得补的 15 个测试见 D2-top15-tests.md(并发双核销、refresh 重用并发、伪造 proof、hold 往返、分片越界、队列满真断连、frame Validate 模糊测试等)。

## 七、整改计划

**批次 1(进行中)**:#1-#7 + 分片上界 + 备份文件 0600 + config 下界 + SVC_LIST 过滤。
**批次 2(待派)**:#8 WebDAV 去 Class 2(包一层剥掉 LOCK/UNLOCK、DAV 头只报 1);#9 编辑原地 update;#10 msg_ts 统一(拍板:毫秒,与 server.go 一致,改 types.go 注释与 PROTOCOL 文档);
  #11 已读水位写路径;发送队列上限+写超时;心跳/idle 超时+读超时+并发连接上限;Close() 清理已含于批次 1。
**批次 3(待你拍板的设计缺口)**:群组成员管理、设备撤销/改密、agent_token、缩略图、水位 75/85/96 监控、审计轮转接线、UDP(Q6)——需求大、产品取舍多,不应由我自行决定范围。
**批次 4**:D2 的 15 条测试 + PoC 转正式回归;文档对齐(PROTOCOL 码段/RID 约定/retryable 列/时间戳单位)。

## 八、需要你决定的

1. **授权模型**(批次 1 的默认假设,可否决):「服务属主永远有权连自己的服务;非属主需要显式授权」。
   「会话/群组 ACL」当前无数据模型(没有 grants 表的写路径),批次 1 只做属主检查,**共享给他人的授权入口需另设计**——这意味着现在 A 的节点服务**无法**被 B 访问(之前是谁都能访问,安全了但功能收窄)。
2. Q7「默认仅绑 127.0.0.1」:ECS 部署需要对外监听,建议改拍板(服务端默认回环、部署显式配置对外),还是保持现状?
3. 批次 3 里的缺口,哪些是你真正要的(群组管理/设备撤销/改密/缩略图/agent_token)?
