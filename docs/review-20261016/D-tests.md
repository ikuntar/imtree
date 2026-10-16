# 审计 D —— 测试覆盖与质量审计(imtree)

- 日期:2026-10-16 ｜ 性质:**只读审计**(未改动任何代码/文档) ｜ 仓库:`/opt/imtree`
- 数据源:`docs/review-20261016/cover-func.txt`(423 个函数行)、`cover-summary.txt`(包级汇总,总体 **64.5%**)、28 个 `*_test.go`、相关源码。行号证据一律写作 `文件:行`。

## 0. 方法,以及两个必须先声明的度量学前提

- **前提 1(度量学)**:`go test` 覆盖率是**逐包**统计,其他包的测试执行本包代码**不计入本包覆盖率**。`cover-summary.txt:9`(conformance)、`:15`(regress)显示 `coverage: [no statements]` —— 即这两包**只有测试、没有被测源码**,它们端到端跑通了 store/api/auth/pki,却对分数零贡献。
- **前提 2(判定)**:因此 `0.0%` 的正确读法是「**本包自测没碰过**」,而不等于「从未被执行」。本报告对每个 0% 函数都做了全仓 `*_test.go` 符号检索作反证:
  - 检索**零命中** ⇒ 标 **【真黑洞】**(无任何测试路径触达);
  - 检索命中或存在跨包调用 ⇒ 标 **【自测缺失/他包集成】**(有集成覆盖,但缺单元级与负向断言)。
- **阈值**:覆盖 < 40%。`cover-func.txt` 中 `0.0%` 函数 **103** 个、10–39.x% **2** 个、1–9.x% **0** 个(按 `\t0\.0%$` 等正则计数);经排除 `main`/简单 getter/`String` 后,下表示意**非平凡**者。
- **§9 说明**:用户所指「PROTOCOL.md §9 测试向量」在冻结文档里实为 **§8**(`PROTOCOL.md:301` 起,`TV-01..TV-12`,303–362 行);下文按 `TV-xx` 直引。

---

## 1. 覆盖率黑洞清单(0% / <40% 的非平凡函数)

排除项:`main`、纯 getter/setter 转发、`String()`/`Error()` 之类样板,以及纯工具小函数(如 `store/files.go:102 nullInt64`、`store/messages.go:238 nullStr`、`files/handlers.go:672 sortInts`)。

### 1.A `internal/auth`(包覆盖 54.8%)—— **密码学与吊销路径整片 0%**

| 函数(文件:行) | 覆盖 | 测试检索 | 业务重要性 / 证据 |
|---|---|---|---|
| `HashPassword` `auth/argon2.go:44` | 0.0% | 【真黑洞】 | **口令哈希唯一入口**。全仓测试零引用;`argon2.go` 四个函数全部 0%。注册/改密若走此码,现无任何回归保护 |
| `VerifyPasswordHash` `auth/argon2.go:76` | 0.0% | 【真黑洞】 | **口令校验关键路径**。0% ⇒ 错口令/篡改哈希的负向行为完全未测 |
| `IsLegacySHA256Hash` `auth/argon2.go:60` | 0.0% | 【真黑洞】 | 旧哈希识别(迁移/兼容分支),0% |
| `parseParams` `auth/argon2.go:101` | 0.0% | 【真黑洞】 | 解析 PHC 参数串,畸形输入的最主要攻击面,0% |
| `verifyProof` `auth/auth.go:132` | 0.0% | 【真黑洞】 | **设备证明签名校验**(TV-12 的 proof 分支),0% |
| `NormalizeCode` `auth/code.go:60` | 0.0% | 【真黑洞】 | **邀请/核销码规范化**(大小写/分隔符),0% |
| `constantTimeEqHex` `auth/code.go:93` | 0.0% | 【真黑洞】 | **常量时间比较**(防时序侧信道),0% —— 安全原语却零测试 |
| `UpsertDevice` `auth/device.go:13` | 0.0% | 【真黑洞】 | **设备注册写路径**,0% |
| `GetDeviceToken` `auth/device.go:54` | 0.0% | 【真黑洞】 | **设备令牌读取**(吊销判定依据),0% |
| `TouchDevice` `auth/device.go:67` | 0.0% | 【真黑洞】 | 设备最后活跃更新,0% |
| `RevokeL1` `auth/redeem.go:181` | 0.0% | 【真黑洞】 | **L1 核销码吊销**(黑名单一手),0% |
| `RevokeInvite` `auth/invite.go:93` | 0.0% | 【真黑洞】 | **邀请吊销**,0% |
| `RevokeAll` `auth/session.go:169` | 0.0% | 【真黑洞】 | **全会话吊销**(改密/被盗应急),0% —— TV-07 只从 `Rotate` 内部间接触发 |
| `Logout` `auth/session.go:174` | 0.0% | 【真黑洞】 | 登出,0% |

> 结论:**auth 的「加解密原语 + 设备持久化 + 吊销」三类函数,在单元测试层面是整片空白**。已被测的只有高层编排(`RedeemL1` 85.7%、`BindL1` 77.8%、`Rotate` 71.7%、`VerifyAccess` 78.6%、`SignToken` 68.4%、`CreateInvite` 72.2%、`RedeemInvite` 79.2%)。

### 1.B `internal/files`(包覆盖 56.3%)—— **GC 调度、路由接线、hold/release 三处真空**

| 函数(文件:行) | 覆盖 | 测试检索 | 业务重要性 / 证据 |
|---|---|---|---|
| `GCer.Run` `files/gc.go:31` | 0.0% | 【真黑洞】 | **GC 定时调度主循环**(周期触发 + ctx 停止)。测试只调 `GCer.Once`(`files_test.go`,Once 60%)。GC 直接决定**配额回收/空间水位**,调度层零测试 |
| `hold` `files/handlers.go:522` | 0.0% | 【真黑洞】 | **文件占位端点**(TV-09 的 hold 语义入口)。`files_test.go` 只经 `store_bridge.HoldFile` 走桩,**HTTP 端点从未被调用**;且内部 `reason` 传参疑非法(见 §2) |
| `release` `files/handlers.go:552` | 0.0% | 【真黑洞】 | 与 `hold` 成对的**释放端点**,零测试 |
| `releaseHold` `files/store_bridge.go:121` | 0.0% | 【真黑洞】 | 释放占位的 **SQL 写路径**,零测试 |
| `Register` `files/handlers.go:146` | 0.0% | 【真黑洞】 | **HTTP 路由注册**(方法/路径/鉴权顺序)。未测 ⇒ 「默认拒绝 / fail-closed」的接线无任何保护(`bearerIdentify` 虽 70%,但注册层没测) |
| `SetLimiter`/`SetAudit`/`auditOp` `files/handlers.go:83,86,89` | 0.0% | 【真黑洞】 | 限流器/审计器的**装配与埋点**,0% —— 接线漏接不会被测出 |
| `errRateLimited` `files/errors.go:89` | 0.0% | 【真黑洞】 | **429 限流错误构造**,0%(限流负向无测) |
| `chunkCount` `files/blob.go:83` | 0.0% | 【真黑洞】 | **分片计数校验**(判断分片是否收齐),与上传完整性相关,0% |
| `containsInt` `files/handlers.go:662` | 0.0% | 小工具 | 被 `gapChunks`/`digestChunks` 使用,低重要性;`errors.go:95 Error()` 为样板,已排除 |

### 1.C `internal/store`(包覆盖 43.0%,**全仓最低**)—— **文件生命周期 + GC 判据 + 完整性全 0%**

| 函数(文件:行) | 覆盖 | 测试检索 | 业务重要性 / 证据 |
|---|---|---|---|
| `InitiateFile` `store/files.go:16` | 0.0% | 【自测缺失/他包集成】 | 文件记录创建;经 files 包间接执行,但 store 自测 0%,无单元断言 |
| `CompleteFile` `store/files.go:39` | 0.0% | 【自测缺失/他包集成】 | **完成上传的落库事务**(置 ready/字节数/sha),资金/空间关键,0% |
| `HoldFile` `store/files.go:55` | 0.0% | 【真黑洞】 | **占位写路径**;且**无任何实际调用者**(hold 端点传参非法 → 见 §2),bug 潜伏 |
| `ListGCCandidates` `store/files.go:76` | 0.0% | 【真黑洞】 | **GC 候选判据查询**(ready∧ref=0∧超时 / uploading 超时)。**删除决策的唯一依据**,0% —— 误删/漏删无测试可挡 |
| `RevokeMessage` `store/messages.go:185` | 0.0% | 【自测缺失/集成未证实】 | 撤回写路径(墓碑化);TV-08 端到端走 api,是否经此函数**未证实** |
| `CreateConv` `store/messages.go:82` | 0.0% | 【他包集成】 | 会话创建;conformance `seedConv` 调用(跨包),store 自测 0% |
| `isUniqueViolation` `store/messages.go:247` | 0.0% | 【真黑洞】 | **唯一约束冲突分支**(幂等的落库判据),0% |
| `fileIDsFromJSON` `store/messages.go:221` | 0.0% | 【真黑洞】 | 消息附件 id 反序列化,0% |
| `Checkpoint` `store/store.go:88` | 0.0% | 【真黑洞】 | **WAL 检查点**(崩溃恢复/数据安全),0% |
| `IntegrityCheck` `store/store.go:94` | 0.0% | 【真黑洞】 | **完整性自检**(数据安全),0% |
| `ExecRaw`/`RawDB` `store/store.go:110,116` | 0.0% | 【他包集成】 | 测试专用口,被 conformance 大量使用(跨包) |
| `QueryRow`/`Query` `store/writer.go:63,68` | 0.0% | 【真黑洞】 | 读接口(单写协程模型的读侧),0% |

> store 已测的仅写主链:`InsertMessage` 67.9%、`InTx` 57.1%、`writeLoop` 100%、`runTx` 77.8%、`Open`/`Close`/`initSchema` 63–70%。**「文件」与「完整性/检查点」两条子链几乎全空**。

### 1.D `internal/api`(包覆盖 66.7%)—— **错误码映射与撤回/备注端点 0%**

| 函数(文件:行) | 覆盖 | 测试检索 | 业务重要性 / 证据 |
|---|---|---|---|
| `authErrToCode` `api/errors.go:76` | 0.0% | 【真黑洞】 | **§7 错误码映射**:Token 过期/吊销/设备不符如何回客户端。**权限与鉴权失败的可观测契约**,0% |
| `storeErrToCode` `api/errors.go:92` | 0.0% | 【真黑洞】 | store 错误 → 协议码映射,0% |
| `handleRevoke` `api/handlers.go:80` | 0.0% | 【真黑洞·自测】 | **撤回端点**(成员校验 + 墓碑写入)。负向(非成员撤回 / 未鉴权)无测 |
| `handleNote` `api/handlers.go:160` | 0.0% | 【真黑洞】 | 备注(note)端点,0% |
| `headReplySeq` `api/handlers.go:237` | 0.0% | 【真黑洞】 | 从 `head.reply` 提取撤回目标 seq(TV-08 用),0% |
| `frameYield` `api/handlers.go:15` | 0.0% | 【真黑洞】 | 让帧(yield)路由,0% |
| `UnknownFrameCount` `api/registry.go:125` | 0.0% | 【真黑洞】 | **未知帧计数**(前向兼容监控指标),0% |
| `SetAudit` `api/crosscut.go:23` | 0.0% | 【真黑洞】 | 审计器装配,0% |
| `SetBWLimit` `api/stream.go:35` | 0.0% | 【真黑洞】 | 带宽限制装配,0% |
| `auditLogin` `api/crosscut.go:41` | **33.3%** | 弱 | **登录审计**(成功/失败分支)—— 只覆盖约三分之一路径 |
| `splitHead` `api/handlers.go:221` | **25.0%** | 弱 | head 字段拆解(撤回/引用解析),负向几乎未覆盖 |
| `loginKey` `api/crosscut.go:29` | 40.0% | 临界 | 恰在阈值上;`Registry`(server.go:58)为纯 getter,已排除 |

### 1.E `internal/pki`(包覆盖 56.8%)—— 令牌密钥环自测 0%,根证书导出 0%

| 函数(文件:行) | 覆盖 | 测试检索 | 业务重要性 / 证据 |
|---|---|---|---|
| `NewKeyRing` `pki/tokenkeys.go:32` | 0.0% | 【他包集成】 | **令牌签名密钥环**构造;conformance harness(conformance_test.go:50)在跨包调用它 |
| `Rotate` `pki/tokenkeys.go:38` | 0.0% | 【他包集成】 | **密钥轮换**(签发侧安全核心);跨包被调,本包 0% |
| `Sign` `pki/tokenkeys.go:60` | 0.0% | 【他包集成】 | **令牌签发**,本包 0% |
| `Verify` `pki/tokenkeys.go:72` | 0.0% | 【他包集成】 | **令牌验证**(鉴权地基),本包 0% —— 负向(过期/篡改/旧密钥)无单元断言 |
| `ActiveKeyCount` `pki/tokenkeys.go:87` | 0.0% | 弱 | 轮换监控指标,0% |
| `RootPEM` `pki/pki.go:130` | 0.0% | 【真黑洞】 | **根证书 PEM 导出**(信任分发/运维),0%,仅 `RootFingerprint`/`RootCertPool` 100% |

### 1.F `internal/config`(46.7%)与 `internal/audit`(59.0%)—— **配置解析 0%,审计链 SQL 后端整文件 0%**

| 函数(文件:行) | 覆盖 | 测试检索 | 业务重要性 / 证据 |
|---|---|---|---|
| `UnmarshalJSON` `config/config.go:17` | 0.0% | 【真黑洞】 | **自定义配置类型解析**(如字节/时长);解析错误未被测 |
| `Validate` `config/load.go:132` | **53.3%** | 弱 | **配置校验**仅有半覆盖;非法值/必填缺失等负向未测全 |
| `ShutdownTimeout` `config/config.go:123` | 0.0% | getter | 低重要性 |
| `NewSQLStore` `audit/sqlstore.go:16` | 0.0% | 【真黑洞】 | **审计日志 SQL 后端**:整文件 0%。审计(安全)落库路径零测试 |
| `Append`/`Latest`/`Chain`/`MarkDeleted` `audit/sqlstore.go:18,37,61,84` | 0.0% | 【真黑洞】 | **追加 / 读尾哈希 / 全链读取 / 标记删除** —— **哈希链防篡改的核心读路径**,0% |
| `WithArchiveDir`/`RetentionDays`/`ArchiveDir` `audit/audit.go:91`,`audit/rotate.go:66,69` | 0.0% | 弱 | 保留期/归档选项,0% |

> 注:audit 包另有 `ComputeEntryHash` 100%、`VerifyChain` 76%、`Rotate` 82.4% —— 说明**文件型审计链被测**,但**SQL 后端变体整片未测**。

### 1.G 小结:低覆盖包一览(`cover-summary.txt`)

| 包 | 覆盖 | 主要黑洞 |
|---|---|---|
| store | **43.0%** | 文件生命周期、GC 候选、检查点/完整性 |
| config | **46.7%** | `UnmarshalJSON` 0%、`Validate` 半测 |
| auth | 54.8% | argon2/设备/吊销整片 0% |
| files | 56.3% | GC 调度、hold/release、路由注册 |
| pki | 56.8% | tokenkeys 全 0%、`RootPEM` |
| audit | 59.0% | `sqlstore.go` 整文件 0% |
| frame | 62.1% | `WriteFrame`/`NewDataFrame` 0%、6/7 个 `Validate` 0% |
| api | 66.7% | 错误码映射、撤回/备注端点 |

`conformance`、`regress` 两包 `[no statements]`(纯测试包,对分数零贡献)。

## 2. 测试质量抓样:四包 `*_test.go` 逐用例判读

判读方法:逐条读断言文本(非只看文件名/覆盖率)。判定基准:①断言是否检查**结果值**(而非只 `err==nil`);②是否用被测实现自身算期望(同语反复);③是否只走 happy path;④mock/桩是否把要测的逻辑挂空;⑤并发代码有无并发用例;⑥`time.Sleep` 驱动的定时依赖。

**先给反证**:在 `internal/{auth,store,files,api}` 的测试里 **未出现 `time.Sleep`**(全仓仅 `clid_test.go`、`regress_test.go`、`sharewebdav/server_test.go` 用睡眠同步;`regress_test.go:62` 甚至 `Sleep(30s)`)。核心四包用 `SetReadDeadline`+`time.After` 超时兜底,无明显睡等。

### 2.1 `internal/auth/auth_test.go`(8 个用例)

| 用例(行) | 断言强度 | 问题 |
|---|---|---|
| `TestL1RedeemDoubleSpend` :172 | 强 | 检查 `uid=="u1"` **结果值**,二次核销期望 `ErrL1Invalid` ✓。但注释标「(TV-05)」:213 —— **与 PROTOCOL §8 冲突**(TV-05 是流复用交错) |
| `TestL1RedeemConcurrent` :188 | 强 | 真并发(`wg`,:196),断言「成功恰 1 次、其余须 `ErrL1Invalid`」:201,210,213 —— **并发双花强用例** |
| `TestBindL1DeviceMismatch` :221 | 强 | 首绑/同 kid 幂等/换 kid 拒(:238)/绑定后可核销(:241),TV-12 覆盖扎实 |
| `TestRefreshReuseRevokesAll` :251 | 中强 | 旧值重用→`ERR_TOKEN_REVOKED`(:265)+吊销后新 access/refresh 均拒(:269,273)。**未断言** devices.token_hash 清除、jti 黑名单、审计事件 |
| `TestVerifyAccessExpired` :278 | 中 | 注释标「(TV-06)」:290 —— 张冠李戴:TV-06 是 **L1 过期**,此为 access 过期;真 TV-06 见下行 |
| `TestL1ExpiredNoConsume` :298 | 强 | 断言过期后 `status` 仍 `pending`(:315-319)—— **「不消耗状态」负向断言到位**,是真 TV-06 |
| `TestRedeemInviteConcurrent` :327 | 强 | 并发邀请双花(:335,341-353),期望恰 1 次成功 |
| `TestAlgPinning` :369 | 强 | `alg` 钉死负向(:377-378) |

> **结构性问题(挂空)**:auth_test 自建**桩签名/验签**(:131 `未知 kid`、:134 `验签失败`),即**在 auth 自测里把真 pki 的令牌 Sign/Verify 挂空**;而 `pki/tokenkeys.go` 本包 **0%**。⇒ **令牌签发/验证的负向(过期/篡改/旧密钥)在任何单元测试中都未被真正执行**(仅 conformance 端到端凑合覆盖,`conformance_test.go:50`)。

### 2.2 `internal/store/store_test.go`(5 个用例)—— **四包里质量最高**

| 用例(行) | 断言强度 | 说明 |
|---|---|---|
| `TestConcurrentSeqUnique` :60 | 强 | 真并发(`wg`,:64),断言 seq 无重复(:85)、无跳号(:91),对应 TV-04/不变式「seq 无空洞」 |
| `TestClientMsgIDIdempotent` :98 | 强 | 断言 `seq2==seq1`、`dup2` 真(:111),并**直查 SQL** 断言行数=1、`conv.seq` 未被推进(:117-124)—— 幂等语义检查到副作用层面 |
| `TestRollbackDoesNotConsumeSeq` :130 | 强 | 事务失败后 seq 仍=2(:147)且**回读 `conversations.seq`** 断言未耗号(:162-166)|
| `TestAttachFileSameTransaction` :172 | 强 | 挂接后回读 `status/ref_count`(:201-205),并断言失败时**消息行无残留**(:223-227)—— 同事务原子性有实证 |
| `TestOpenPragmas` :232 | 中 | 逐条比对 pragma 期望值(:242-246)—— 但**期望值硬编码**(非用被测实现推导),可接受 |

> 缺点:store 自测**完全不碰文件生命周期/GC**(`files.go` 全 0%),也不碰 `Checkpoint`/`IntegrityCheck`(0%)。

### 2.3 `internal/files/files_test.go`(6 个用例)—— **有负向,但 TV-09 是「假覆盖」**

`newHandler`(:38)建**真库**(`store.Open`)+ 真 handler,`identify` 用注入桩(:66 `tok-` 前缀)—— 鉴权桩化可接受(正测业务)。

| 用例(行) | 断言强度 | 说明 |
|---|---|---|
| initiate 正例 :14x | 强 | 断言 201 + 响应含 `file_id`(:151-155)|
| `TestInitiateRejects` :161 | 强 | 413 超大(:169)、507 配额(:178)、507 水位(:187)—— **三负向齐全** |
| `TestChunkOverwriteResume` :192 | 强 | 同 idx 覆盖=断点续传(:203),complete 后 `ready`(:210)|
| `TestCompleteHashMismatch` :215 | 强 | 422 + `bad_chunks` 非空(:226,239)|
| **`TestTV09HoldGCImmune` :244** | **有洞** | GC 免疫(:270,273)、F2 回收 410(:276)。**但 hold 是靠 `initiate` 的 `expect_message=true` 触发**(:248-250),**从未调用 `POST /files/{id}/hold`** |
| `TestDownloadStateGuards` :281 | 强 | 409/`ERR_FILE_NOT_READY`(:290)、410/`ERR_FILE_RECYCLED`(:306)|

> **本审计最硬的一条发现(实测对照源码)**:`handlers.go:542` 调用 `h.db.HoldFile(ctx, id, until, "outbox")`,而 `store.HoldFile`(`store/files.go:55-58`)的 `reason` 枚举**只允许 `manual`/`expect_message`**,否则返回 `hold_reason 非法`。`h.db` 静态类型即 `*store.DB`(`handlers.go:71`)。⇒ **`POST /files/{id}/hold` 一旦被调用必然 500**(`ErrInternal`)。因该端点在所有测试中 0% 覆盖(`handlers.go:522` 0.0%),README 却把 TV-09 标 ✅(`conformance/README.md:17`),**bug 被「绿色」掩盖**。判定:**静态分析结论,未实际运行**。

### 2.4 `internal/api` 包(4 个测试文件,10 个用例)

| 用例(文件:行) | 断言强度 | 说明 |
|---|---|---|
| `TestAuthGate` `api_test.go:237` | 强 | 未鉴权→`ERR_NOT_AUTHENTICATED` 且 rid 对齐(:243);鉴权后放行(:248)—— **默认拒绝有真测** |
| `TestMsgIdempotent` :253 | 中 | 同 seq(:270)✓,但 `status 应 ok/duplicate`(:273)**接受二值、不校验先后**,弱 |
| `TestPullBatchTombstone` :283 | 强 | 5 条 + `has_more`(:310,322)、升序(:314)、墓碑形态(:318)|
| `TestUnknownFrameIgnored` :327 | 强 | 未知帧忽略后仍能 PONG(:335)—— 前向兼容正测 |
| `TestSupersedeSameDevice` :340 | 强 | 同设备顶号→`ERR_SESSION_SUPERSEDED`(:350)|
| `TestStreamEcho` `stream_test.go:43` | 强 | 上下行 DATA 均断言「失真」(:65,71)—— **哑管道字节保真** |
| `TestStreamUnknownService` :84 | 强 | `ERR_SVC_NOT_FOUND` + rid(:93,96)|
| `TestSvcListEnvelope` :100 | 中 | schema=1(:116)与集合(:119),不校验条目字段 |
| `TestMultiStreamInterleave` `stream_multi_test.go:45` | 中强 | prid 不撞(:60)、逐帧 RID/载荷检测(:88,91)—— **但交错由测试单向顺序驱动,非真随机并发;CLOSE 隔离、慢消费未测** |
| `TestTwoClientsSameRID` :98 | 强 | 两客户端同 RID 分得不同 prid(:109,127)|
| `TestMSGRateLimit`/`TestLoginRateLimit` `ratelimit_test.go:13,40` | 强 | `ERR_RATE_LIMITED` + rid 对齐(:31,35,51,55)|

> **api 包的空缺**:`handleRevoke`/`handleNote`/`authErrToCode`/`storeErrToCode` 全 0% ⇒ **撤回端点的权限负向、错误码映射表均无用例**。

## 3. 功能-测试对应矩阵

TV 定义取自 `docs/PROTOCOL.md:303-362`(§「测试向量」,文档内为 §8,非 §9)。强度评级:强=断言结果值+负向齐全;中=只覆盖主路径或断言偏松;弱/假=判定条件由测试自证或覆盖错位。

| 向量(PROTOCOL.md 行) | 覆盖测试函数 | 强度 | 缺口 / 证据 |
|---|---|---|---|
| **TV-01** 幂等 :305 | `TestTV01_幂等` `conformance_test.go:192` | **强** | 三发含真实断线重发(:201-205),断言三 ACK 同 seq(:207)、2/3=duplicate(:210)、**直查 SQL count==1**(:214)。旁证:store `:98`、api `:253`。缺:并发同 client_msg_id 竞态 |
| **TV-02** 补拉恰好 :310 | `TestTV02_补拉恰好` `conformance_test.go:223` | **强** | limit=5 分批、has_more 先真后假(:237,244)、升序无洞(:247)。缺:未断言向量要求的 `max_seq` 字段;非真实断线(直接连发) |
| **TV-03** 空洞检测 :315 | `TestTV03_空洞不跳` `conformance_test.go:257` | **弱/同义反复** | 向量判定是**客户端**侧(日志含 gap 事件、游标 ≤104、禁吞洞);测试**无客户端组件**,只在服务端看序列出现跳变即 `return`(:283),且失败条件写死为「跳变必须恰 +2 且洞前=last-2」(:280)—— **判定由测试自身构造,未验证 ERR_SEQ_GAP 上报/游标停留** |
| **TV-04** 并发 seq 唯一 :320 | `TestTV04_并发seq唯一` `conformance_test.go:292` | **强** | 100 真并发、断言无重(:344)、区间连续 `hi-lo==99`(:363)、SQL count==100(:367)。旁证 store `:60` |
| **TV-05** 流复用交错 :325 | *无 conformance*;近似 `TestMultiStreamInterleave` `stream_multi_test.go:45` | **中/不达标** | ①「1KB 块**随机**交错」未实现(测试单向顺序驱动);②向量判定的 **`CLOSE(S3) 不影响其余 7 流`** 完全无用例;③`conformance/README.md:13` 自认 `⏳ 待 yamux` |
| **TV-06** L1 过期拒 :330 | `TestL1ExpiredNoConsume` `auth_test.go:298` | **中** | service 层断言到位(过期→ERR、`status` 仍 `pending` :315-319)。缺:向量判定「**AUTH_OK 缺席;随后 MSG 得 ERR_NOT_AUTHENTICATED**」的**帧级端到端**未测(不经 api/帧)。注:`auth_test.go:290` 另把 access 过期误标为 TV-06 |
| **TV-07** refresh 重用吊销 :335 | `TestRefreshReuseRevokesAll` `auth_test.go:251` | **中强** | ①②已测(r0/r1/access 三路径全拒 :265,269,273)。缺:③`devices.token_hash` 清除、jti 黑名单;**④审计记录泄露事件**;④「旧会话连接收 ERR 并断开」的连接级断言 |
| **TV-08** 墓碑不破补拉 :340 | `TestTV08_墓碑不破补拉` `conformance_test.go:512` | **强** | 恰 5 条(:537)、连续(:540)、墓碑 `kind=revoke`+body 清空(:550-555)、`max_seq` 不变(:568)、二次拉幂等(:559)。缺:向量要求的 **`client_msg_id` 保留 / attachments 清空 / 无物理删行**未断言 |
| **TV-09** GC 不误删 hold :345 | `TestTV09HoldGCImmune` `files_test.go:244` | **假/有洞** | 见 §2.3:hold 由 `expect_message` 触发,**hold 端点 0% 且已坏**;向量要求的「F1 字节与 sha256 完好 / F2 分片与主对象均不存在 / MSG 引用 F1 翻 linked / 引用 F2 引导重传」**多未断言** |
| **TV-10** SVC_LIST 兼容窗 :350 | `TestTV10_兼容窗` `conformance_test.go:399` | **中强** | 未知字段/未知 proto 条目不报错(:415-420)、schema=1(:428)、改名同 id 仍可开(:452-458)。缺:向量判定「**STREAM_OPEN(未知 proto 条目)失败**」**未断言** |
| **TV-11** 帧字节级一致 :355 | `TestTV11ByteExact` `frame_test.go:15` + `TestRoundTripStickySplit` :30 + `TestBadFrameSemantics` :75 | **强** | 硬编码 hex 全等(:20-26)、粘包/半包快慢读(:37,48)、容错语义(:81-104)。注:向量要求「三实现字节全等」,实为单实现 vs 常量 |
| **TV-12** 设备绑定跨设备拒 :360 | `TestBindL1DeviceMismatch` `auth_test.go:221` | **中强** | 首绑/幂等/换 kid 拒(:238)/绑定后可核销(:241)。缺:向量输入是 `AUTH(... proof=D2 签名)`,真路径经 **`verifyProof`(0%)**;测试走 `BindL1(code,kid)` 抽象,**proof 验证从未执行**;「审计记录异常使用尝试」未断言 |

### 3.1 关键不变式的测试有无(逐条判定)

| 不变式 | 有无测试 | 证据 / 判定 |
|---|---|---|
| **哑管道不解析载荷** | ✅ **有,强** | `TestDumbPipe_字节原样` `conformance_test.go:463`:恶意载荷(伪帧头/JSON/NUL/UTF-8 边界 :487-491)**逐字节比对**(:500);旁证 `stream_test.go:65,71`、`stream_multi_test.go:88,91` |
| **队列满断连** | ❌ **无,且实现口径不符** | 实现走**背压/阻塞**与「队列不设上限」(`api/registry.go:145 Enqueue` 注释、`store/writer.go` 提交侧);全包搜索「队列满/背压/backpressure」仅 **3 命中且皆注释**,无用例。⇒ 「队列满→断连」在本实现**无对应行为**,亦无慢消费者/背压测试 |
| **默认拒绝(fail-closed)** | ⚠️ **部分** | api:`TestAuthGate`(:237)未鉴权→ERR ✅、`TestUnknownFrameIgnored`(:327)✅;files:默认 Bearer + `default→ErrBadRequest`(`handlers.go:168`)但 `Register`(0%)与默认分支**无直接用例**(测试注入 `verifyToken` 桩 :66);auth:缺凭证的 AUTH 失败无自测用例 |
| **seq 无空洞** | ✅ **有,强** | `TestConcurrentSeqUnique` `store_test.go:60`(:85,91)、TV-02(:247)、TV-04(:363) |
| **幂等** | ✅ **有,强(小洞)** | TV-01(:192)至 SQL 层 + `TestClientMsgIDIdempotent` `store_test.go:98`(:111,117-124)+ `TestMsgIdempotent` `api_test.go:253` + TV-08 幂等读(:559)。缺:并发同 `client_msg_id` |

### 3.2 「功能存在但没有任何测试」清单(带证据)

1. **`POST /files/{id}/hold` / `release` 端点**(`handlers.go:522,552`)—— 0%,且 **hold 已坏**(`handlers.go:542` 传 `outbox` vs `store/files.go:56` 枚举);连带 `releaseHold`(`store_bridge.go:121`)、`store.HoldFile`(`store/files.go:55`)零覆盖。
2. **`store.ListGCCandidates`**(`store/files.go:76`)—— GC 删除决策唯一判据,0%。
3. **argon2 全链**(`auth/argon2.go:44,60,76,101`):口令哈希 / 校验 / 遗留识别 / 参数解析。
4. **`verifyProof`**(`auth/auth.go:132`):设备证明签名校验(TV-12 真路径)。
5. **核销码规范化与常量时间比较**(`auth/code.go:60,93`)。
6. **设备持久化**(`auth/device.go:13,54,67`)。
7. **吊销族**:`RevokeL1`(`redeem.go:181`)、`RevokeInvite`(`invite.go:93`)、`RevokeAll`/`Logout`(`session.go:169,174`)。
8. **`pki/tokenkeys.go` 整个文件**(`:32,38,60,72,87`)—— 令牌密钥环/轮换/签发/验证,本包零测试(仅 conformance 跨包集成)。
9. **`pki.RootPEM`**(`pki/pki.go:130`)。
10. **`audit/sqlstore.go` 整个文件**(`:16,18,37,61,84`)—— 审计哈希链 SQL 后端(追加/读尾/全链/删除)。
11. **`config.UnmarshalJSON`**(`config/config.go:17`);`config.Validate` 仅 53.3%(`load.go:132`)。
12. **api 错误码映射**(`api/errors.go:76,92`)与端点 `handleRevoke`/`handleNote`/`headReplySeq`/`frameYield`(`handlers.go:80,160,237,15`)、`UnknownFrameCount`(`registry.go:125`)。
13. **`store.Checkpoint`/`IntegrityCheck`**(`store/store.go:88,94`)。
14. **frame 的 6/7 个 `Validate`**(`frame/types.go:54,161,190,208,223,258`)、`WriteFrame`(`frame.go:111`)、`NewDataFrame`(`frame.go:171`)。
15. **files 路由/装配**(`Register`/`SetLimiter`/`SetAudit`/`auditOp`/`errRateLimited`;`handlers.go:146,83,86,89`、`errors.go:89`)与 **`blob.go:83 chunkCount`**。

<!-- ==CURSOR== -->




