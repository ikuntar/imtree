# imtree 需求符合性审计:产品定义原始需求(DESIGN.md 逐条对照)

> 审计对象:`/opt/imtree`(Go 后端 + 局域网节点/小客户端 + WebDAV 共享)。
> 基准:`docs/DESIGN.md`(2026-10-12 冻结版,103 行)。
> 方法:只读静态审计(读源码 + DDL + 既有 review 报告),禁用 terminal/execute_code,未跑测试/race。
> 局限:客户端(安卓 APK/PC SAF/Windows 挂载器/二维码前端)不在本仓,涉及端侧体验的判据只能判「服务端是否具备支撑」,不能判端到端结果。
> 结论字段:结论(符合/部分/不符)/ 依据(文件:行)/ 反面意见(为什么可能判错)/ 具体建议。

## 总评

- **架构骨架与 DESIGN 高度吻合:** 三平面分离、哑管道不变量、TLS1.3、JWT EdDSA+黑名单、L1 首用绑定、云盘分片状态机、WebDAV Class 1、直传 opt-in+探测+回落 —— 均有真实生产代码与调用点(DESIGN 声称「有」的东西这次大多真的「有」了,与 2026-10-16 总报告「文档声称有代码里没有」的旧结论相比已大幅收敛)。
- **最大缺口:DDL 里有两张被判据点点名、但全仓零消费者的表 —— `shares` 与 `nodes`。** §7「资源→节点定位 → 挂载发现」与 §4「共享目录 ACL=会话/群组」因此落空:当前共享的可达性由**内存服务注册表 + 属主/grants** 决定,而非「会话/群组 ACL」,`shares.bind_conv` 无任何读写。
- 其余为部分符合:多为「设计为客户端/二期行为」或「服务端未接线」,不是结构性错误。
- 统计:符合 20 项,部分符合 15 项,不符 2 项(合计需整改/跟进 17 项)。

---

## §1 产品定义

### 1.1 用户与场景(熟人/小团队、自建服务器、邀请制、安卓+PC 主力端)
- **结论:符合(邀请制);主力端无法在本仓验证。**
- 依据:`internal/adminapi/routes.go:35-42`(唯一免登录入口 = `POST /v1/invites/redeem`,邀请码即凭证);`internal/adminapi/account.go:91-150`(核销流程 + 建号 + 单事务防双花);`db/schema.sql:325-340`(invites 表);`internal/auth/invite.go`。
- 反面意见:本仓仅服务端 + 节点 + clid,安卓 APK / PC 挂载器不存在,「主力端 = 安卓+PC」的**交互体验**不可证;`cmd/imtree-wg` 与 PC 形态仅为轮廓生成,非成品客户端。
- 具体建议:在 DESIGN 顶部标注「主力端客户端在独立仓」,本仓审计只对服务端能力负责;跨仓体验另立验收。

### 1.2 非目标:后台推送
- **结论:符合(未实现)。**
- 依据:全仓 grep `push|fcm|firebase|apns|webpush` 零命中;`internal/config/config.go`、`cmd/imtreed/main.go` 无推送装配。无推送的体验边界(打开客户端才收、重连补拉)由 `handlePull`(handlers.go:213)与重连续期(auth_adapter.go:150)兜底。
- 反面意见:无。
- 具体建议:无。

### 1.3 非目标:E2EE
- **结论:符合(未实现,且明示不做)。**
- 依据:DESIGN.md:44「不做 E2EE」;服务端可见明文(store 落库 body)。全仓无 E2EE/双棘轮类代码。
- 反面意见:四层透传流(SSH 等自带加密)仍端到端加密,属 §6 不变量,非 E2EE 冲突面。
- 具体建议:无。

### 1.4 非目标:音视频
- **结论:符合(无音视频通话/流)。**
- 依据:无 WebRTC/RTP/媒体流代码。`internal/frame/types.go:146-149` 的 `kind` 词表含 `audio|video`,但语义是**消息附件类型**(云盘文件),非音视频通话。
- 反面意见:`audio/video` kind 易被误读为「音视频功能存在」;实为附件分类。
- 具体建议:在 PROTOCOL §2.3 kind 表注明 `audio|video = 媒体文件附件`,避免与「非目标-音视频」混淆。

### 1.5 非目标:公开注册
- **结论:符合(仅邀请/管理员建号)。**
- 依据:`internal/adminapi/routes.go:31-104`(无公开注册端点;建号仅 `admin/users` 需 requireAdmin);`account.go:95-150`(注册必须持邀请码)。
- 反面意见:无。
- 具体建议:无。

### 1.6 非目标:服务端全文搜索
- **结论:部分符合。**
- 依据:服务端 store 启动即**加载并执行 FTS5 DDL**:`internal/store/store.go:160`(`schema.sql` + `schema_fts5.sql` 一并 Exec)、`db/schema_fts5.sql:15-54`(`messages_fts` 虚表 + 4 个 INSERT/UPDATE/DELETE 同步触发器)。但**无任何搜索端点/帧消费**:grep `messages_fts|MATCH` 在 Go 业务代码零命中(仅 backup/manifest.go 影子表跳过名)。
- 反面意见:`schema.sql:2` 注释称 DDL「客户端本地库可复用」,可辩称此 FTS 表是给客户端复用的——但服务端确实建立了索引并随每条消息增量维护,承担了「服务端全文搜索」的状态与成本(正是非目标想避免的),只是未开 API。
- 具体建议:服务端 `initSchema` 只加载 `schema.sql`,把 `schema_fts5.sql` 划归客户端本地库(或加 `config` 开关默认禁用);若确要保留,须在 DESIGN 非目标处显式豁免说明「索引在服务端但搜索 API 不提供」。

---

## §2 交互效率判据

### 2.1 发送动作 ≤2 次交互(帧层:MSG 单帧 + ACK)
- **结论:符合(帧层可判定部分)。**
- 依据:`internal/api/handlers.go:22-114`(一个 MSG 帧完成落库+回执+投递);`internal/frame/types.go:132-204`(`MsgPayload` 单帧 + `MsgAckPayload` 单帧应答);无二次握手。
- 反面意见:「≤2 次交互」的产品判据是端侧 UI(键盘优先/去填充),帧层只能证明**协议不需要额外往返**,不能证明 UI 达标。
- 具体建议:把该判据的服务端断言固化为 conformance 用例(单 MSG 帧 → 单 MSG_ACK,无中间帧),端侧另测。

### 2.2 MSG_ACK.msg_ts 单位一致
- **结论:不符(单位自相矛盾)。**
- 依据:`handlers.go:59` + `:100-102`(MSG 路径 `now := time.Now().Unix()` = **秒**,回填 `MsgTs`);`handlers.go:200-203`(revoke 路径同用秒);`handlers.go:128` + `:150`(edit 路径 `time.Now().UnixMilli()` = **毫秒**)。而 `frame/types.go:185` 注释与 `server.go:31` 明写 `msg_ts = epoch 毫秒`。
- 反面意见:同一 ACK 帧型在不同 kind 下时间单位不同,客户端无法统一解析;这是 2026-10-16 报告 #10 的已知项,本次仍复现。
- 具体建议:统一为毫秒(改 `handlers.go:59/200` 为 `UnixMilli()`,落库 created_at 另用秒),并同步 PROTOCOL §2.3。

### 2.3 消息到达 <500ms(架构阻塞点)
- **结论:部分符合。**
- 依据:`handleMsg` 单帧 → 单写事务落库(store/messages.go:26-74)→ 非阻塞 `Enqueue` 投递(registry.go:174-201,writer goroutine 独立)→ `deliver`(handlers.go:485-498)。无同步网络往返阻塞点。但**全仓无任何端到端延迟度量/测试**(grep 无 latency/500ms 断言)。
- 反面意见:单 writer 串行队列(`store.go:76` 缓冲 256)+ 写队列满即阻塞提交侧是**高压排队点**;慢客户端靠 `maxPendingFrames=256 / 8MiB` 断连(registry.go:88-94),但正常负载下未量化。
- 具体建议:补一条端到端延迟基准(单帧 in→ACK/投递 out,P95<500ms),纳入 §9 验收旅程。

### 2.4 断网发送队列 + 联网补发(client_msg_id 幂等 + outbox 语义服务端支撑)
- **结论:符合(服务端支撑)。**
- 依据:幂等——`store/messages.go:28-40`(同 conv 同 client_msg_id 命中回原 seq + duplicate)、`db/schema.sql:142`(`ux_messages_client_msg` 唯一索引)、`handlers.go:96-105`(duplicate 回 ACK 不重播);outbox 续命——`files/handlers.go:277-279`(initiate `expect_message` 自动 hold 30 天)、`:593-622`(hold/release)、`db/schema.sql:177-179`(hold_until/hold_reason)。
- 反面意见:幂等窗 30 天由「唯一索引长期去重」近似,`InsertMessage` 注释自认窗口裁剪属应用层——服务端不强制 30 天后可复用 cmid。客户端 outbox 不在本仓。
- 具体建议:接受现状;把「30 天窗」的责任方写进 DESIGN §8(现为默认值行),避免误以为服务端已裁剪。

### 2.5 共享目录挂载体验(隧道建立 → 注册 → 自动出现)
- **结论:部分符合。**
- 依据:`cmd/imtree-node/main.go:88-119`(设 `IMTREE_WEBDAV_ROOT` 即本地起 WebDAV 并**自动注册** `node:webdav`);`internal/noded/core_session.go:73`(SVC_REG 全量注册);发现经 `SVC_LIST`(api/stream.go:552-565)。
- 反面意见:「自动出现」被 `canConnect` 过滤——只有**属主或持 grant 者**能在 SVC_LIST 看到该共享(stream.go:561-563),并非「该会话成员一律可见」;且真正的「挂载点自动出现在目录树」依赖客户端挂载器(SAF/Windows),不在本仓。
- 具体建议:明确「自动出现 = 对该会话成员可见」是否需要 `shares.bind_conv` 驱动(见 §4.4 / §7.5);端侧挂载器单独验收。

---

## §3 三平面架构

### 3.1 消息 / 存储 / 流经 职责分离
- **结论:符合。**
- 依据:消息平面=`internal/store/messages.go` + `internal/api/handlers.go`(`conversations.seq` 单一真相,store.go:2-4);存储平面=`internal/files/*`(分片续传、落盘);流经平面=`internal/api/stream.go` + `internal/noded/core_bridge.go`(字节桥,**明确不落盘**:stream.go:3-15、`handleData` 不解析载荷)。
- 反面意见:三平面同进程、同 SQLite 库,物理隔离弱(流经平面与消息平面共用一个 `db` 句柄);语义分离成立,故障隔离不成立。
- 具体建议:在 DESIGN §3 注明「逻辑分离、单机同进程」;若要物理隔离,列为演进项。

### 3.2 局域网直传短路(直传 opt-in + 探测 + 回落)
- **结论:符合。**
- 依据:opt-in——`noded/core_auth.go:64-69`(仅 `SVCLan[id]` 非空才通告 `node.lan` 且 `DirectHint=lan`,否则 relay);探测+回落——`internal/clid/ops.go:219-270`(`directLANSet/Get/Fail`,`tryDirect` 2s 探测成功即本地↔LAN 双向对拷,失败删候选回落 relay)。
- 反面意见:直传是**客户端发起**的短路(节点侧仍 advertises LAN 私网地址);「回落」是 per-session 摘除本会话候选,不影响他人。
- 具体建议:无(实现与 §7 三段式前两段一致)。

### 3.3 局域网断网:内部共享照常(对外不可用)
- **结论:不符(缺本地引导机制)。**
- 依据:直传候选**唯一来源**是云端 `SVC_LIST`(`clid/ops.go:193-209` 只在收到云端信封后填 `directLAN`);无 mDNS/zeroconf/本地发现(grep 零命中);云端不可达时 `clid` 无法取得候选,也无候选持久化。节点侧 `sharewebdav` 仍在跑(cmd/imtree-node/main.go:101),但没有「不含云端的局域网内发现并直连」的通路。
- 反面意见:可辩称「局域网断网」指节点↔云链路断而客户端仍有云会话(此时旧 SVC_LIST 缓存仍可用)——但代码里候选表随每个会话刷新、无跨会话缓存,一旦重连无网即丢。
- 具体建议:二选一——(a) 候选表持久化 + 带外/局域网发现(mDNS)补齐「无云可用」形态;或 (b) 在 DESIGN §3 把「局域网断网内部共享照常」降级为「二期,依赖本地发现」并说明当前依赖云会话。

### 3.4 同网判定三段式(候选提示→实测探测→中继永久兜底;缓存 TTL + 网络切换作废)
- **结论:部分符合。**
- 依据:候选提示(`node.lan`/`DirectHint`,core_auth.go:60-69)+ 实测探测(`tryDirect`,ops.go:245)+ 中继兜底(`bindStreamOpen` ACK `transport:"relay"`,stream.go:654)——三段齐全。**缓存 TTL / 网络切换作废缺失**:`directLANSet` 按会话整体刷新(ops.go:219),无 TTL、无网络变更事件清表。
- 反面意见:会话级刷新可近似「网络切换作废」(切网→重连→新 SVC_LIST),但有网内漫游(同会话内 IP 变化)不触发清表,候选可能陈旧直到直传失败才 `directLANFail`。
- 具体建议:给 `directLAN` 加 TTL(如几分钟)或监听网络变更事件清表;失败回落已有,成本低。

---

## §4 文件双模式

### 4.1 共享目录 = 挂载式(WebDAV over HTTPS / 出现在目录树 / 点开即用)
- **结论:符合。**
- 依据:`internal/sharewebdav/server.go` 全文件(RFC 4918 Class 1 挂载型);节点本地回环起服务 + 经流平面桥出(cmd/imtree-node/main.go:88-119)。传输加密由云端 TLS1.3 提供(节点本地回环明文,边界在上层,见 server.go:3-7)。
- 反面意见:不是字面「WebDAV over HTTPS」——节点侧是回环 HTTP,客户端挂载点经云网关 TLS;加密在链路上成立,但节点本地段明文。
- 具体建议:文档口径改为「客户端↔云端 TLS1.3,节点本地回环 HTTP(零鉴权、仅回环)」,消除「HTTPS 到节点」的误解。

### 4.2 不自动同步 / 点开即用
- **结论:符合。**
- 依据:挂载型无同步器;write=直落宿主(fs.go:180-237);`DESIGN §8:85`「挂载缓存默认无缓存(纯穿透)」。
- 反面意见:无(并发写为 last-writer-wins,见 schema.sql:93 对应 DESIGN)。
- 具体建议:无。

### 4.3 写 = 直落宿主(临时文件 + 原子替换)
- **结论:符合。**
- 依据:`internal/sharewebdav/fs.go:161-237`(`openAtomic` → `os.CreateTemp` 同目录临时文件 → `Close` 时 `os.Rename` 原子替换;ctx 取消/关闭失败则删临时文件,目标保持旧内容)。
- 反面意见:无(且附带符号链接跨根防护 secureJoin,fs.go:63-102)。
- 具体建议:无。

### 4.4 共享目录 ACL = 会话/群组
- **结论:不符。**
- 依据:`shares` 表带 `bind_conv`(`db/schema.sql:238-253`,注释明写「ACL=此会话」),但**全仓零消费者**:grep `shares`/`ListShares`/`FROM shares` 在业务代码零命中。实现中的共享可达性由 `defaultCanConnect`(**仅属主**)+ `grants` `svc:connect`(api/stream.go:86-88,151-169)决定,即「属主 + 显式授权」,与「会话/群组成员」无关。
- 反面意见:2026-10-16 总报告 §八 已就「授权模型批次1 默认只做属主检查」请求拍板,可辩称这是**已知收窄**而非缺陷;但对 DESIGN §4 原文「ACL=会话/群组」而言,当前确实未实现。
- 具体建议:实现 `shares` 写路径 + `bind_conv` 作为 `canConnect` 的一个判定源(会话成员即放行),或正式修订 DESIGN §4 把共享 ACL 改为「属主 + grants 显式授权」。二者必须择一,不能留 DDL 有字段、代码无消费的悬空。

### 4.5 云盘 initiate / 分片 PUT / complete + sha256
- **结论:符合。**
- 依据:`files/handlers.go:211`(initiate)、`:372`(PUT chunks,同 idx 覆盖=断点续传)、`:465-586`(complete:逐片+整体 sha256、bad_chunks 定位、mergeMain 原子落位、清分片);`db/schema.sql:199-207`(file_chunks)。
- 反面意见:无。
- 具体建议:无。

### 4.6 配额(单文件默认 100MB / 每用户配额)
- **结论:符合。**
- 依据:`files/handlers.go:234-244`(硬顶 4GB + 默认 100MB 双限)、`:259-268`(用户配额,uploading 也计入防白嫖)。
- 反面意见:配额按**声明 size** 计(注释自认),分片上界已在 `:405-413` 补;残留面见 2026-10-16 C3。
- 具体建议:无(已在修复轨道)。

### 4.7 未挂接文件 GC
- **结论:符合。**
- 依据:`files/gc.go` 全文件(判据 `ready∧引用0∧completed_at>48h` ∨ `uploading∧initiated_at>24h`;hold 免疫;`ClaimGCFile` 条件抢占与 complete 互斥;分片先删主对象后删);`cmd/imtreed/main.go:167` 接线 GC 循环。
- 反面意见:deleted→30 天物理删的 janitor 仍为 TODO(gc.go:5 注释)——tombstone 到期物理删未接线,属残留。
- 具体建议:接 tombstone janitor,或在 DESIGN §8 注明「tombstone 物理删二期」。

### 4.8 下载鉴权 = 会话成员资格
- **结论:符合。**
- 依据:`files/handlers.go:335-366`(`loadOwnFile`:属主恒可访问;非属主须 `status=linked ∧ conv_id 非空 ∧ IsMember`);`store/messages.go:261-274`(IsMember)。
- 反面意见:未挂接文件非属主一律 404(IDOR 防护);此处「会话成员」判定成立,但没有叠加 grant(§4 只说成员资格,一致)。
- 具体建议:无。

### 4.9 大文件分流(50MB~4GB 走云盘分片;>4GB 仅共享目录流式读)
- **结论:部分符合。**
- 依据:硬顶 4GB 有(`files/handlers.go:237-240`,超顶回 ERR_FILE_TOO_LARGE 并提示「改走共享目录流式」);「50MB~4GB 走云盘」的分流**决策在客户端**,服务端无强制(小文件也走同一 initiate 端点)。
- 反面意见:「>4GB 仅共享目录流式读」在服务端**无任何校验或实现**(共享目录流式读由 WebDAV Range GET + 挂载器承担,服务端不感知 4GB);属设计为客户端行为。
- 具体建议:明确该条为客户端策略并在 DESIGN 标注;服务端至少保留 4GB 硬顶(已有)。

### 4.10 协议只宣告 DAV Class 1 + Range GET + If-Match/ETag(不实现锁)
- **结论:符合。**
- 依据:`sharewebdav/server.go:111-116`(LOCK/UNLOCK 外层直接 403)、`:129-140`(OPTIONS 外层权威只宣告 `DAV: 1`)、`:158-172`(`davClass1Writer` 强制覆写库写的 `1, 2`);Range/ETag 由 `x/net/webdav` 提供。
- 反面意见:2026-10-16 报告 #8「宣告 DAV:1,2 + LOCK/UNLOCK」**已修复**;`davclass_test.go`/`atomic_test.go` 有回归。
- 具体建议:无。

---

## §5 服务转发消费模型

### 5.1 网页控制面(登录 / ACL / 发口令,文本 + 二维码)
- **结论:部分符合。**
- 依据:ACL=`adminapi/grants.go`(签/列/撤 grant);发口令=`adminapi/endpoints.go:141-184`(`createL1`);管理/自助=`routes.go:24-104`。
- 反面意见:**二维码生成未实现**(grep 无 qrcode);**无 HTTP 登录端点**——登录走 WS/帧 AUTH 通道(`transport/ws.go` + `handleAuth`),网页控制面须自建 WS 会话。文本口令可用。
- 具体建议:补一个 `GET /v1/auth/l1/{id}?qrcode` 或前端渲染二维码(纯前端可解);在 DESIGN §5.1 注明「登录经帧 AUTH(/ws),非 REST」。

### 5.2 网页 HTTP 服务七层代理
- **结论:不符。**
- 依据:无任何 L7 代理——grep `ReverseProxy|httputil` 零命中;服务转发是**四层 TCP 字节中继**(`api/stream.go:709-744` `handleData` 按流标签搬字节;`noded/core_bridge.go` 桥到本地 TCP)。`services` DDL 有 `proto=http|ws` 列(schema.sql:266),但无 HTTP 层感知/改写。
- 反面意见:七层代理与「哑管道不变量」天然张力(§6 要求网关禁解析内层);DESIGN §5.1 却把「HTTP 服务七层代理」列入网页形态——两处本身有歧义(到底 L4 中继还是 L7 代理?)。当前实现坚定站在 L4/哑管道一侧。
- 具体建议:**先澄清 DESIGN 冲突**——若坚持哑管道(§6),则 §5.1「七层代理」应改为「四层透传代理」;若确需 L7,须说明它如何不违反哑管道(例如仅在网页数据面临时终结,不进隧道 mux)。

### 5.3 云盘数据面(HTTP)
- **结论:符合。**
- 依据:`files/handlers.go` 全套 REST(`/files` 注册进 mux,main.go:306);Bearer L2 鉴权(main.go:185-191,fail-closed)。
- 反面意见:无。
- 具体建议:无。

### 5.4 小客户端(Go 单文件):贴口令 → 统一协议 → 拆流 → 本地端口(默认仅绑 127.0.0.1),启动打印映射表
- **结论:符合。**
- 依据:`internal/clid/ops.go:329`(监听地址硬编码 `"127.0.0.1:" + port`)、`:338`(`映射 %s → %s` 打印)、`:112-167`(L1 口令贴入 + proof 绑定)、`:276-363`(每映射一条本地流,拆流按 RID 投递)。
- 反面意见:仅绑回环是**硬编码**而非可配置(更安全,但与「默认仅绑」措辞一致);映射表在启动时打印。
- 具体建议:无。

### 5.5 WireGuard 轮廓:opt-in 进阶形态(不做默认)
- **结论:符合。**
- 依据:`internal/wgprofile/wgprofile.go`(整机轮廓生成,包注「opt-in 补充,非默认」;`cmd/imtree-wg`);手机默认=原生 APK 小客户端(端侧,不在本仓)。
- 反面意见:仅生成配置文本,不调用 wg-quick/不改内核(wgprofile.go:6),属配套工具而非「常驻形态」。
- 具体建议:无(与 DESIGN §5.3「opt-in」定位一致)。

### 5.6 裸公网端口:基本不做;仅游戏服类显式「低安全模式」(IP 白名单 + 短时开启)
- **结论:符合(「基本不做」成立)。**
- 依据:无裸公网服务端口暴露路径;节点服务一律经流平面(需 AUTH + 属主/grant);`services.local_addr` 禁 localhost/link-local/多播(schema.sql:260)。
- 反面意见:该条的第二半「低安全模式」**未实现**(grep 无 IP 白名单/短时开启的裸端口通道)——但 DESIGN 原文是「基本不做」,不实现即符合意图。
- 具体建议:接受;如未来要开,须独立设计(现无任何实现)。

---

## §6 安全模型与不变量

### 6.1 传输 TLS 1.3;不做 E2EE
- **结论:符合。**
- 依据:`cmd/imtreed/main.go:95`(`MinVersion: tls.VersionTLS13`);全仓无 E2EE;四层透传流不改写载荷(哑管道)。
- 反面意见:无。
- 具体建议:无。

### 6.2 不变量:网关 = 鉴权 + 限速 + 透传,禁止解析内层(哑管道)
- **结论:符合。**
- 依据:鉴权=前置闸(`server.go:138-142` 未鉴权一律拒 + STREAM_OPEN 授权 `stream.go:589-595`);限速=`server.go:147`(MSG)、`main.go:172-175`(分项);透传=`stream.go:3-15` + `handleData`(只按流标签搬字节,不解析)+ `copyWithRID` 严禁原地改载荷。
- 反面意见:DATA 归属用帧头 RID 作流标签是**协议约定**(stream.go:6-15),仍需读帧头做路由——这是元数据路由,不是内层解析,合规。
- 具体建议:无。

### 6.3 委托凭证:签名(user,scope,exp,jti)+ 时效 15min~2h + jti 撤销
- **结论:部分符合。**
- 依据:JWT 钉死 EdDSA(`auth/jwt.go:103-106`)+ iss/nbf/exp 校验(`:131-141`);jti 黑名单=`auth/session.go:197-207`(查 `issued_tokens.status`)、`store/grants.go:110-125`(`CheckGrant` 查 `revoked=0 AND exp>?`);时效=access 2h/refresh 7d(session.go:15-17)、grant ≤2h(adminapi/grants.go:21,82-84)。
- 反面意见:**`grants` 表本身不是「凭证」**——它是服务端 DB 行,`createGrant`(adminapi/grants.go:101)不写 `cnf_pubkey`、无客户端持有签名、无 DPoP。DESIGN「委托凭证」的签名+jti+首用绑定语义由 **L1 码 → L2 JWT** 这一路实现(见 6.4);`grants` 是另一套「授权」模型(批次1 新增)。
- 具体建议:二选一——把 `grants` 升级为签发的短期凭证(含 cnf 绑定 + 客户端持有),或明确「grants = 服务端授权行,非委托凭证」并让「委托凭证」专指 L1/L2。

### 6.4 首次使用绑定客户端临时公钥
- **结论:部分符合。**
- 依据:L1 路**已实现真验签**:`adapters/auth_adapter.go:184-204`(`auth.VerifyProof(HashCode(token), deviceID, proof)` 验提交者持有私钥 → `BindL1` 写 `cnf_pubkey`=`kid` 指纹);`auth/redeem.go:107-141`(首用绑定 + 换 kid=ERR_DEVICE_MISMATCH);客户端签名侧 `clid/ops.go:124-129`。`grants` 路**未绑定**:`cnf_pubkey` 列存在(schema.sql:308)但 createGrant 从不填。
- 反面意见:2026-10-16 #5「首用绑定不验 proof 签名」**已修复**(现在 VerifyProof 有真调用点);剩余缺口只在 grants 侧。
- 具体建议:若保留 grants 作为可连服务的授权,给它也加首用 cnf 绑定(或明确 grants 不承载该不变量)。

### 6.5 节点认证:云端签发节点证书;假节点注册为明示攻击面,需证书 + 审计
- **结论:部分符合。**
- 依据:mTLS 强制——`main.go:368-369`(节点口 `ClientAuth=RequireAndVerifyClientCert` + `ClientCAs=自家根池`);`pki.IssueLeaf` 可签发节点叶;`db/schema.sql:210-229`(nodes 表含 pubkey/cert_serial/cert_expires_at)。
- 反面意见:**节点身份 v1 仍用 `method=password`**(noded/core_auth.go:36-48 明写过渡),`node_cert` method 占位拒签(adapters/auth_adapter.go:56-59);`nodes` 表**零消费者**(grep `FROM/INSERT INTO nodes` 零命中),无节点注册入表、无证书序列/到期落库;审计 `node_register/node_remove` 常量存在但**零生产调用点**(见 6.7)。即「证书+审计」两半都未接线,只有传输层 mTLS 生效。
- 具体建议:收口节点身份(节点注册入 nodes 表 + 存证书序列/到期 + `node_register/remove` 审计),或正式把 node_cert 列为二期并在 DESIGN 标注「v1 节点身份=agent 口令 + 传输层 mTLS」。

### 6.6 滥用控制:登录/发消息/上传/连接分项限速
- **结论:符合。**
- 依据:`ratelimit.DefaultRules`(login/msg/upload/conn 四档,ratelimit.go:54-64);接线:MSG=`server.go:147`、AUTH=`server.go:236`、上传=`files/handlers.go:219/379`、连接=`main.go:345/308`(WS/TCP `SetLimiter`)。
- 反面意见:`fail2ban 仅兜底` 属部署面(无代码);限速为纯内存,重启即归零(设计接受)。
- 具体建议:无。

### 6.7 访问审计日志(who/what/when)+ 分级必录
- **结论:部分符合。**
- 依据:哈希链+分级+轮转+不可静默删:`audit/audit.go`(entry_hash 链)、`db/schema.sql:352-372`(append-only + CHECK `deleted=0 OR is_security_event=0`)、`main.go:253-269`(每日轮转)、`audit/rotate.go`。已落事件:login_fail、login_ok、admin_op、invite_redeem、l1 签发、hold/release。
- 反面意见:**覆盖不全**——`ActionGrantIssue/Revoke/StreamOpen/NodeRegister/NodeRemove` 常量仅在 `audit_test.go` 使用,生产路径零调用;grant 签发/撤销被记成泛化的 `admin_op`(adminapi/grants.go:105),`stream_open`/`node_register` 完全未记。DESIGN §6「STREAM_OPEN 必录但精简」「节点注册摘除必录」未落地。
- 具体建议:在 `handleStreamOpen`、`handleSvcReg`(节点注册)、grants 端点补审计调用,动作码用专用常量而非 admin_op。

### 6.8 残余攻击面明示
- **结论:符合。**
- 依据:DESIGN.md:53-54(凭证被偷时效内被用/网关后端 0day/云主机被入侵/七层代理明文/元数据不防护);`docs/SECURITY-REVIEW.md` 存在。
- 反面意见:文档化即满足「明示」;根 CA 私钥与服务同机已在 DESIGN §8 与 SUMMARY 记录(取舍已明示)。
- 具体建议:无。

### 6.9 后端保留自身认证(纵深防御)
- **结论:符合。**
- 依据:`files/handlers.go:117-139`(Bearer 校验,fail-closed)、`adminapi/routes.go:111-154`(requireAdmin/requireUser 走 VerifyAccess);不把安全全押网关。
- 反面意见:无。
- 具体建议:无。

---

## §7 数据模型(12 表)判定点 → 消费者

> 12 表:schema.sql 含 users/devices/conversations/conversation_members/messages/files/file_chunks/nodes/shares/services/grants/audit_log(+invites)。逐判定点核对「有真实消费者」。

### 7.1 conv 内 seq(事务内递增)→ 补拉空洞/未读/回执游标(三路共用一个真相)
- **结论:部分符合。**
- 依据:seq 事务内递增 `store/messages.go:43-53`;补拉 `handlers.go:213-273`(`since_seq`/`max_seq`/`has_more`,拥塞序列共用);回执游标 `AdvanceReadSeq`(`store/messages.go:246`)+ `LastReadSeq`(:278)。**三路共用同一 `conversations.seq` 成立**。
- 反面意见:「未读数」无**服务端计算**(仅下发 `last_read_seq`,客户端自算);「空洞检测」是客户端语义,服务端只给 `has_more`。
- 具体建议:若 §7 要求服务端未读计数,补一个 derived 字段/端点;否则在 DESIGN 注明未读数=客户端计算。

### 7.2 client_msg_id 唯一索引 → 客户端重试去重
- **结论:符合。**
- 依据:`db/schema.sql:140-142`;`store/messages.go:28-40`(+ `:62-70` 唯一冲突兜底);`handlers.go:96-105`。
- 反面意见:无(判据点有真实消费者)。
- 具体建议:无。

### 7.3 内存 presence → 直推/只落库、typing、在线展示
- **结论:部分符合。**
- 依据:在线集=`registry.SessionsOf`(api/registry.go:61-74)驱动投递(handlers.go:490-497);`devices.last_seen` 由 `TouchDevice`(`auth/device.go:66`)维护。
- 反面意见:**typing 未实现**(handlers.go:280 明写二期,仅 ACK 不转发);**在线状态展示**无端点/无推送给他人(仅内部用于投递)。DESIGN §8 自注 typing/在线为「二期顺手做」。
- 具体建议:接受二期定位;若已承诺「在线展示」,补一个 presence 广播或 SVC_LIST 式查询。

### 7.4 last_read_seq → 未读数、对方「已读」
- **结论:符合。**
- 依据:`AdvanceReadSeq`(单调不回退,store/messages.go:246-256)、`LastReadSeq`(:278-290)、PULL_RESP 回填(handlers.go:257-271)、NOTE read 转发(handlers.go:301-314)。
- 反面意见:2026-10-16 #11「last_read_seq 无写路径」**已修复**。
- 具体建议:无。

### 7.5 资源 → 节点定位 → 挂载发现、传输路由
- **结论:部分符合。**
- 依据:传输路由=`services.Registry`(内存,svc id → Provider 会话)+ SVC_LIST(api/stream.go:516-565);节点身份=`node.id`。
- 反面意见:**`shares` 表零消费者**(见 §4.4),「挂载发现」在服务端不落库——一个共享目录的存在仅靠节点 SVC_REG 通告的内存条目,进程重启即失、且无 `bind_conv` 维度;`nodes` 表同样零消费者。
- 具体建议:实现 shares 写路径(注册共享→落库 bind_conv→按会话语义发现),否则从 DDL 移除或标注「预留」。

### 7.6 同局域网判定(三段式)→ 直连短路 vs 云端转发
- **结论:部分符合(与 3.4 同源)。**
- 依据:见 3.4(候选/探测/兜底齐全,缺 TTL/网络切换作废)。
- 反面意见:同 3.4。
- 具体建议:同 3.4。

### 7.7 grants 验签 → 挂载/下载/服务连接放行
- **结论:部分符合。**
- 依据:唯一消费者是**服务连接**——`api/stream.go:151-169`(`canConnect` 非属主路径调 `CheckGrant(userID, "svc:"+id, "svc:connect")`);`grants` 写路径=`adminapi/grants.go`。
- 反面意见:**挂载(`dav:mount`)与下载(`file:read`)无 grant 消费者** —— 下载鉴权走会话成员(files/handlers.go:343-356,与 §4.8 一致),挂载鉴权走 `canConnect`/属主。「grants 验签 → 挂载/下载」在代码中不存在对应放行点,`file:read`/`dav:mount` perm 仅 DDL 白名单占位。
- 具体建议:明确 grants 的 perm 是否要驱动下载/挂载;若不要,收紧 `grantPerms` 只留 `svc:connect`(现白名单 5 个但只用 1 个)。

### 7.8 12 表消费者总表(小结)
- **结论:部分符合。**
- 依据:有真实消费者的表:users、devices、conversations、conversation_members、messages、files、file_chunks、services、grants(svc:connect)、audit_log、invites(**11 表**)。
- 反面意见:**零消费者表 = `shares`(全表)、`nodes`(全表)**;`grants` 仅 1/5 perm 有消费者。这两张表恰是 §7 判定点「资源→节点定位」与 §4「ACL=会话」的落地面。
- 具体建议:为 shares/nodes 补消费者或降级为「预留表」并在 schema.sql 注释区标明;避免「判定点声称有、代码里没有」的旧病复发。

---

## 附:不符/部分清单(17 项,供整改排序)

| # | 面 | 结论 | 一句话 |
|---|---|---|---|
| 1 | §1.6 | 部分 | 服务端建立并维护 FTS5 全文索引但无搜索 API(非目标未彻底回避) |
| 2 | §2.2 | 不符 | MSG_ACK.msg_ts 单位不一致(MSG/revoke=秒,edit=毫秒) |
| 3 | §2.3 | 部分 | <500ms 无任何度量/测试;单 writer 队列是潜在排队点 |
| 4 | §2.5 | 部分 | 共享「自动出现」受 canConnect 过滤,且客户端挂载器不在本仓 |
| 5 | §3.3 | 不符 | 局域网断网内部共享缺本地发现(直传候选唯一来源是云端 SVC_LIST) |
| 6 | §3.4 | 部分 | 直传候选表无 TTL / 网络切换作废 |
| 7 | §4.4 | 不符 | 共享目录 ACL=会话未实现(shares.bind_conv 零消费者,实为属主+grant) |
| 8 | §4.9 | 部分 | 50MB~4GB 云盘分流=客户端策略,服务端无强制 |
| 9 | §5.1 | 部分 | 二维码生成缺;登录经帧 AUTH 非 REST |
| 10 | §5.2 | 不符 | 网页 HTTP 七层代理未实现(仅四层字节中继;与哑管道不变量本身冲突) |
| 11 | §6.3 | 部分 | grants 是 DB 行非凭证:无客户端签名、无 cnf 首用绑定 |
| 12 | §6.5 | 部分 | 节点证书签发流/nodes 表/节点审计均未接线(v1 用口令+mTLS) |
| 13 | §6.7 | 部分 | 审计事件覆盖不全:grant/stream_open/node_register 未落 |
| 14 | §7.1 | 部分 | 未读计数无服务端消费者(仅下发水位) |
| 15 | §7.3 | 部分 | typing/在线展示未实现(二期定位) |
| 16 | §7.5 | 部分 | 资源→节点定位/挂载发现:shares 表零消费者 |
| 17 | §7.7 | 部分 | grants 仅 svc:connect 有消费者;file:read/dav:mount 无放行点 |

**符合项(20):** §1.1 §1.2 §1.3 §1.4 §1.5 / §2.1 §2.4 / §3.1 §3.2 / §4.1 §4.2 §4.3 §4.5 §4.6 §4.7 §4.8 §4.10 / §5.3 §5.4 §5.5 §5.6 / §6.1 §6.2 §6.6 §6.8 §6.9 / §7.2 §7.4。

## 附:与 2026-10-16 总报告相比的「已修复」抽查(本次确认)
- #8 WebDAV `DAV: 1,2`+LOCK → **已修**(server.go:111/129)。
- #9 编辑被当新消息 → **已修**(handlers.go:119 handleEdit 原地 update)。
- #11 last_read_seq 无写路径 → **已修**(handlers.go:304 AdvanceReadSeq)。
- #5 L1 首用不验 proof → **已修**(auth_adapter.go:191 VerifyProof)。
- #2 STREAM_OPEN 无授权 → **已修/收窄**(stream.go:589-595 + grants)。
- 群成员管理(旧报告 ❌「无帧无端点」)→ **已实现**(handlers.go:330-465 + 帧 0x21-0x23)。
- 磁盘水位监控/审计轮转/WAL 定时 → **已接线**(main.go:245/253/274)。

> 结论:该项目对 DESIGN 原始需求的符合度显著高于既往报告;当前最大、最该先修的是「**两张表(shares/nodes)判定点声称有、代码里零消费者**」与「**§7 悬挂判定点**」,其次是 §3.3 局域网断网本地发现与 §5.2 L7 代理的设计口径澄清(二选一)。
