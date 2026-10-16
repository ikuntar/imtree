# 审计整改计划(2026-10-16)——逐问题分析与阶段划分

> 输入:docs/review-20261016/ 全部 14 份报告(SUMMARY 为索引)。本文=每问题的处置分析+阶段归属+默认拍板。
> 执行纪律(AGENTS.md):写码交子代理(规格内联、禁 terminal),主会话验收/测试/提交;每阶段验证后 push backup。

## 默认拍板(SUMMARY §八「需要你决定」的默认值,可否决)

1. **授权模型**:「服务属主永远有权连自己的服务;非属主需要显式授权(grants)」。阶段2只做属主检查+防劫持;
   共享给他人的授权入口(grants 写路径+客户端接口)进阶段5。代价:A 的节点服务暂无法被 B 访问(安全优先,功能收窄,可否决)。
2. **Q7 监听绑定**:改拍板为「代码默认 127.0.0.1:8443,部署显式配置对外」(SUMMARY 八.2 推荐项);deploy/imtreed.service 注释写明显式绑定方式。
3. **批次3 范围**:全做,按通用方案落默认值(见阶段5),实现取舍优先性能(AGENTS.md)。

## 阶段1 批次1(P0/P1 已复现缺陷)——已收口

| # | 缺陷 | 处置 | 验证 |
|---|---|---|---|
| 1 | 缺 client_msg_id → nil panic 一帧杀全网关 | Validate 补必填+解引用判空+分发 recover | PoC TestPoC_MsgMissingClientMsgID_NoPanic 绿 |
| 2 | STREAM_OPEN 无授权检查 | 属主授权(默认拍板1) | PoC TestPoC_StreamOpen_NoAuthorization 绿 |
| 3 | SVC_REG 劫持(只比 node_id) | 比注册者身份 | 代码核对+提交 dcf28bf |
| 4 | CLOSE 不验归属 | 归属校验 | PoC TestPoC_CloseOtherUsersStream_Rejected 绿 |
| 5 | L1 首用绑定不验 proof | verifyProof 真验签(clid 同步签名) | 全量测试绿 |
| 6 | 断连不清理流绑定/服务注册 | UnbindSession/Unregister 挂 Close | PoC TestPoC_DisconnectCleansStreamBindings 绿 |
| 7 | hold 端点恒失败(reason="outbox") | reason 修正 | 全量测试绿 |
| + | 分片 idx 上界/大小校验、备份 0600、config 下界、SVC_LIST 过滤 | 同提交 | PoC TestPoC_SvcList_NoLeak 绿 |

验证记录:2026-10-16 `go vet`+`go test ./...` 全绿(21 包),PoC 5 项全 PASS。

## 阶段2 批次2(并发/生命周期/语义修正)——进行中

| # | 问题 | 分析 | 处置 |
|---|---|---|---|
| 8 | WebDAV 宣告 DAV: 1,2 + LOCK/UNLOCK | 违 Q1「不宣告 Class 2」,Office/davfs2 锁坑 | DAV 头只报 "1",LOCK/UNLOCK 403 |
| 9 | 编辑被当新消息插入,edited_at 永不写 | 违 §4.3「编辑=原地 update」 | kind=edit 特判:UPDATE 同行+edited_at/edit_count,不产生新 seq;非作者拒 |
| 10 | msg_ts 单位矛盾(注释一处秒一处毫秒) | 两文档不一致 | **拍板:毫秒**(与 server.go 一致),types.go 注释+PROTOCOL 对齐 |
| 11 | last_read_seq 无写路径,未读不可用 | NOTE(read) 未实现 | NOTE(read) 写游标(单调不回退)+ACK+转发成员;PULL_RESP 带 last_read_seq |
| E-1.4 | 发送队列无上限+写无超时 → 单会话 OOM | Enqueue 只 append;ERR_QUEUE_FULL 纸面语义 | 上限 256 帧/8MiB+写 deadline 30s+超限回 ERR_QUEUE_FULL 后真断连 |
| E-2A | 并发闸缺失(in-flight bulk≤3/队列≤20/中继≤8) | PARAMS 明文无执行点 | STREAM_OPEN 计数+queue_pos;noded 桥 ≤8 |
| B-1.9 | 心跳/空闲三套互不引用且全无实现 | 半开连接不清理 | 服务端发起 PING,3 周期无 PONG 拆(先 CLOSE 流再断);读 deadline=3×interval;MaxConns/PerIPConns |

## 阶段3 📄断言复现+工程加固(修完批次2逐条打)

| 问题 | 来源 | 处置 |
|---|---|---|
| store 关停 close(d.tasks) vs InTx 竞争(send on closed) | E-2F/C3-11 | 关闭标志+sync.Once+排空;InTx 语义改「提交后回事务结果」 |
| 关停无同步屏障(GC/备份 goroutine 无人等) | E-4A/4B | WaitGroup:停监听→cancel→wg.Wait→db.Close |
| GC×complete 竞争删刚合并主对象(数据丢失) | C3-12 | 删除前条件 UPDATE 抢占(status 判定+RowsAffected) |
| putChunk 无水位门 | C3-03 | 分片写路径复查 storageCheck |
| complete sha256 不回写 files.sha256 | C3-04 | complete 后 UPDATE sha256 |
| sharewebdav 写非原子+symlink 跨根 | C3-07 | 自研 FileSystem:.tmp+rename;EvalSymlinks 前缀校验 |
| sharewebdav 非回环绑定零鉴权 | C3-08 | 非回环直接拒(需显式 opt-in 开关) |
| mergeMain 临时文件孤儿 | E-2E | tmp 移入 <id>/ 内 |
| bwlimit burst=0 与 PARAMS 64KB 不符;L3 占位 | E-5D | 装配传 64<<10;L3 出口×80% 进 config |
| adminapi 可为不存在 uid 签码/拉人 | C3-10 | users 存在性校验 |
| adapters PullMessages limit 未夹取(-1=全表) | C3-11-11 | limit<=0||>1024 → 1024 |
| JWT 缺 nbf/iss 校验 | C2 | 补校验 |
| 未认证用户枚举(不存在用户不跑 argon2) | C2 | 假哈希常量时间路径 |
| clid 只 pin 根 CA+叶双用 EKU | C2-F8 | 叶证书 EKU 分离+clid pin 叶(评估后定) |
| 根 CA 私钥与进程同处 | C2-F4 | 文档化取舍(DESIGN 已决事项) |
| deploy 加固缺 syscall/地址族/内存档 | E-6 | 补 systemd 加固项(不加 MemoryDenyWriteExecute) |
| config 未知字段静默忽略 | E-6B | DisallowUnknownFields |
| MustJSONFrame panic 面 | E-3B | recover 兜底(随分发 recover 覆盖) |
| 死常量/魔法数字(holdDays/uploadGraceS 等) | E-5C | 收敛进 config 并同步 PARAMS |

## 阶段4 批次4(测试补强+文档对齐)

- D2-top15-tests.md 15 个测试全落地(并发双核销、refresh 重用、伪造 proof、hold 往返、分片越界、队列满真断连、Validate 模糊等)。
- PoC 5 项转正式回归(改名/去 PoC 前缀语义,归档 internal/api 回归组)。
- PROTOCOL.md 对齐:码段自相矛盾(0x80-0x9F)、RID 流标签升格进 §2.1 字段定义+同会话唯一+prid≠0、错误码表加 retryable/断连两列(与 errors.go 对齐)、时间戳单位、心跳语义统一(B-1.9 改法)、版本协商失败路径、未知 enum 三档规则、§1 并发与背压小节。ERR_INTERNAL 拆 ERR_PROTOCOL_STATE。
- TV-09 假覆盖修正(hold 判据真进测试路径)。

## 阶段5 批次3(设计缺口,通用方案默认值)

| 缺口 | 默认方案 | 备注 |
|---|---|---|
| 群组成员管理(加人/踢人/退出) | 帧型 0x21-0x2F 预留段:GRP_ADD/GRP_KICK/GRP_LEAVE;仅群主/管理员可加踢;退出=墓碑成员行 | 协议 v1 补节 |
| 设备列表/撤销/改密 | HTTP 端点:/v1/devices(GET/DELETE)、/v1/password;撤销即 jti 黑名单+device.token 失效 | adminapi+api 分工 |
| agent_token 登录(Q11) | auth_adapter 接受 agent=L2 principal,SVC_LIST 信封 JSON+scope 词表 | |
| 服务 grant 客户端接口 | 签发/撤销/列表 API+grants 写路径(补默认拍板1的共享入口) | |
| 服务端缩略图两档(Q12) | complete 后异步生成 256/1024 两档(image/*),thumb_status 状态机 | |
| 磁盘水位 75/85/96 监控 | 监控 goroutine:75 预警日志/85 拒 initiate/96 只读+拒写;消息永不拒 | |
| 审计 180 天轮转接线 | 定时器接 Rotate(),热 180 天+归档 1 年 | |
| WAL checkpoint/integrity_check | 每日 TRUNCATE+每周 integrity_check 定时器接线 | |
| UDP 伪连接(Q6) | 4-tuple 伪连接表+30s 回收+RFC 9298 源校验 | 二期 datagram 化 |
| Q15 出口 80%/节点档 | 出口标称进 config,L3=×80% | |
| 大文件分流 50MB~4GB | 挂载读写超 50MB 引导云盘分片协议 | |
| 节点掉线回 CLOSE(ERR_NODE_OFFLINE) | 随断连清理实现(阶段2基础) | |
| 附件挂接(MSG 路径) | AttachFileToMessage 接线+ERR_FILE_NOT_READY | |
| 云盘下载鉴权=会话成员资格 | grants 验签+成员判定(§5.4) | 随 grant 接口一并 |
| 邀请核销入口 | HTTP 端点注册 RedeemInvite | |
