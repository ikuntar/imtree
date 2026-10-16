# D2 —— 最值得补的 15 个测试(优先列表)

- 日期:2026-10-16 ｜ 性质:只读审计(唯一写入=本文件) ｜ 仓库:`/opt/imtree`
- 输入依据:前序 `D-tests.md`(§1 覆盖率黑洞、§3.2「功能存在但无测试」清单)、源码行号、`internal/api/poc_audit_test.go`(已人工复现 3 条真缺陷的 PoC)。
- 排序依据(**硬序**):**安全/资金关键路径 > 已知真缺陷的回归防护 > 并发正确性 > 参数边界**。
- 每条字段:测试名(建议函数名) | 所在包与文件 | 要测的完整行为 | 输入 | 期待结果 | 为什么优先(关联风险/已知缺陷) | 工作量(S/M/L)。
- 已知真缺陷(佐证,均有 PoC,无需重写):①缺 `client_msg_id` 的 MSG → nil panic;②`STREAM_OPEN` 无授权检查;③客户端断连后流绑定残留;④`hold` 端点传 `reason="outbox"` 与枚举 `manual|expect_message` 不匹配 → hold 恒失败。

---

## 1. 安全 / 资金关键路径(最高优先)

### 1. `TestVerifyProofForgeReject`
- **包/文件**:`internal/auth` → 新增 `auth/proof_test.go`
- **要测的完整行为**:设备证明 proof(§3.2 DPoP 式)在伪造/篡改输入下的 fail-closed 语义,直接驱动 `verifyProof`(`auth/auth.go:132`,覆盖 **0%**)。规则:消息 = `"imtree-proof-v1|"+codeHash+"|"+deviceID`。
- **输入**(表驱动):①合法 32B pubkey + **用别的私钥**对同一消息签名;②签名不变但改 codeHash / deviceID;③pubkey base64url 非法或解出长度≠32B;④sig base64url 非法或长度≠64B;⑤`p==nil`(完全缺 proof);⑥正例(正确签名)。
- **期待结果**:①②=`ErrBadProof`;③④⑤=`ErrCodeNotAuthenticated`;⑥ 返回**规范化 base64url 公钥**且 `err==nil`。两类错误码精确区分,绝不 nil-err 放行。
- **为什么优先**:**安全地基、越过即账号接管**。TV-12 真路径经 `verifyProof`,但现测只走 `BindL1(code,kid)` 抽象(D-tests §2.1/§3 TV-12 行),**proof 验证从未真正执行**;伪造签名=设备绑定绕过。全仓 0% 真黑洞(§1.A)。
- **工作量**:**M**

### 2. `TestPasswordHashUpgradeAndVerifyNegative`
- **包/文件**:`internal/auth` → 新增 `auth/argon2_test.go`
- **要测的完整行为**:argon2id 全链(`HashPassword`/`VerifyPasswordHash`/`IsLegacySHA256Hash`/`parseParams`,均 **0%**)+ 旧 sha256「登录即升级」路径。
- **输入**:①明文→`HashPassword`→断言 5 段编码串、前缀 `argon2id`、`v=19`、`m=65536,t=3,p=2`,且**同口令两次哈希盐不同**(随机盐);②原串验正确口令=通过、错口令=拒;③篡改任一段(段数/版本/参数/base64 盐/哈希)=拒;④`IsLegacySHA256Hash`:64 位小写 hex→true,argon2 串 / 含大写 / 65 字符 / 含 `$`→false;⑤升级路径:构造 `sha256(pwd)` hex 旧串,正确口令=通过、错口令=拒;⑥`parseParams` 畸形(`m=65536,t=3` 缺段 / 键序错 `t=3,m=65536,p=2` / 非数字 / 超 uint32)=拒。
- **期待结果**:上列每项精确布尔/错误;旧串判据成立(登录后可安全重算回写)。
- **为什么优先**:**口令校验唯一入口,覆盖 0%**。`argon2.go` 四函数全 0%(§1.A),错口令/篡改哈希/畸形 PHC 负向零保护;升级路径是存量旧串清零的唯一机制,无回归保护。
- **工作量**:**M**

### 3. `TestHoldReleaseEndpoint`
- **包/文件**:`internal/files` → 新增 `files/hold_test.go`(真库 + 真 handler,复用 files_test.go 脚手架)
- **要测的完整行为**:**HTTP 层** `POST /files/{id}/hold` 与 `POST /files/{id}/release` 全路径(`handlers.go:522,552`,均 **0%**),含 DB 落库断言。
- **输入**:initiate 一个 ready 文件 → `POST /hold` → 回读 DB `hold_until/hold_reason`;`POST /release` → 再回读;另测重复 hold(幂等顺延)、非属主 hold(404)、deleted 态 hold(410)、非法 file_id。
- **期待结果**:hold 返回 200 且 `hold_until = now+30d`、DB `hold_reason ∈ {manual,expect_message}`;release 后 `hold_until` 回 NULL。
- **为什么优先**:**已知真缺陷回归防护**。`handlers.go:542` 传 `reason="outbox"`,而 `store.HoldFile`(`store/files.go:56`)枚举仅 `manual|expect_message` ⇒ **hold 恒 500(ErrInternal)**,bug 被 TV-09 假覆盖掩盖(§2.3)。此用例一写即红,锁死回归,并连带覆盖 `releaseHold`(`store_bridge.go:121`,0%)。
- **工作量**:**S**

### 4. `TestPutChunkIndexBoundsAndQuotaBypass`
- **包/文件**:`internal/files` → `files/handlers.go:339` `putChunk`,用例入 `files/chunk_bounds_test.go`
- **要测的完整行为**:分片 PUT 的**索引上界**与**配额/磁盘占用**约束。`putChunk` 仅拒 `idx<0`(:357),**不校验 idx ≤ chunkTotal-1 也不校验累计片数**;initiate 的配额闸(`used+req.Size>UserQuotaBytes`,:255)只按**声明 size** 计,分片总字节无二次闸。
- **输入**:①声明 size=1 片(8MiB)却 PUT `idx=999999`;②声明 size=8MiB 却 PUT 数百个不同 idx、每片 8MiB;③PUT 超声明 size 的额外片;④`idx=-1` / 非数字(负例基线)。
- **期待结果**:越界 idx 应被拒(400 `ERR_BAD_REQUEST` 或 `ERR_FILE_TOO_LARGE`),且**不落盘**;累计分片字节超声明 size / 用户配额时应拒。**当前实现会全部 200 落盘** ⇒ 用例应现红。
- **为什么优先**:**磁盘资源/资金关键路径**。可无限写 `chunk_*` 绕过配额(配额只在 initiate 按声明 size 判),并污染 `chunkDigests` 的 `len(hashes)`→连带打乱 `gapChunks` 对账。属「功能存在但闸门缺失」的静默风险。
- **工作量**:**M**

### 5. `TestListGCCandidatesHoldImmuneAndWindow`
- **包/文件**:`internal/store` → `store/files.go:76` `ListGCCandidates`,用例入 `store/files_test.go`
- **要测的完整行为**:GC 删除决策唯一判据 —`(ready ∧ ref_count=0 ∧ completed_at<now-readyGrace ∧ hold 未到期豁免) ∨ (uploading ∧ initiated_at<now-uploadGrace ∧ hold 未到期豁免)`;覆盖 `ListGCCandidates`(与 `HoldFile`/`InitiateFile`/`CompleteFile`,均 **0%** §1.C)。
- **输入**:构造 6 行文件:①ready+ref0+completed_at 超窗+无 hold → 候选;②同①但 `hold_until>now` → **豁免**(TV-09 核心);③同①但 `hold_until<now` → 候选;④ready+ref_count>0 → 不候选;⑤ready+completed_at 未超窗 → 不候选;⑥uploading+initiated_at 超 24h → 候选。
- **期待结果**:候选集精确等于 {①,③,⑥},②④⑤ 缺席;边界(恰等 `now-readyGrace`)按实现 `<` 严格区分。
- **为什么优先**:**数据/资金安全(误删不可逆)**。这是删除决策的唯一依据却 0% 覆盖;hold 免疫(TV-09)虽被端到端测,但**判据查询层无单元断言**,误删/漏删无测试可挡(§1.C/§3 TV-09)。
- **工作量**:**M**

### 6. `TestNonMemberPullAndMsgDenied`
- **包/文件**:`internal/api` → `handlers.go:21` `handleMsg` / `:113` `handlePull`(`requireMember` `:190`),用例入 `api/api_test.go`
- **要测的完整行为**:已鉴权但**非会话成员**时,PULL 与 MSG 必须被 `ERR_NOT_MEMBER` 拒绝且**不落库、不投递**。
- **输入**:两个已鉴权会话(成员 A、非成员 B),B 分别发 `PULL{conv_id=c}`、`MSG{conv_id=c,kind=text,...}`;另测 `kind=revoke` 分支(handleRevoke 也过 requireMember)。
- **期待结果**:各回 `ERR_NOT_MEMBER` 且 rid 对齐;B 的 MSG **未写入 messages**、其他成员**未收到投递**;A 同请求正常。
- **为什么优先**:**越权访问关键路径**(§7 权限码)。`requireMember` 是统一闸,但**无任何非成员负向用例**;`handleRevoke` 权限负向亦 0%(§1.D)。
- **工作量**:**S**

### 7. `TestSQLStoreChainTamperDetect`
- **包/文件**:`internal/audit` → `audit/sqlstore.go`(整文件 **0%**),用例入 `audit/sqlstore_test.go`
- **要测的完整行为**:审计哈希链 SQL 后端 `Append`/`Latest`/`Chain`/`MarkDeleted` + 与 `VerifyChain` 联动的**篡改可检出**。
- **输入**:真 `*sql.DB`(表 = `db/schema.sql` `audit_log`);①Append 3 条 `Row`(第 1 条 `PrevHash==""`→SQL NULL)→ `Latest` 返回链尾、首条 prev 空串;②`Chain` 升序回读,字段逐项比对(`nullable` 空串↔NULL、`b2i`);③**篡改中间行** `entry_hash`(直 UPDATE SQL)→ `VerifyChain(Chain())` 必须报失败;④篡改 `prev_hash` → 检出;⑤`MarkDeleted(安全事件 seq,true)`→`ErrNotSecurity`;非安全 seq→`deleted=1` 且 `Chain` 回读 `Deleted=true`;⑥空表 `Latest`→`false,nil`。
- **期待结果**:①②③④⑥ 精确;任何链上字节被改,校验必须归 false 而非静默通过。
- **为什么优先**:**审计防篡改是安全合规地基**。文件型审计链被测(`ComputeEntryHash` 100%/`VerifyChain` 76%),但 **SQL 后端整片 0%**(§1.F)——生产落库路径与防篡改读路径无任何测试。
- **工作量**:**M**

### 8. `TestKeyRingRotationAndSignVerify`
- **包/文件**:`internal/pki` → `pki/tokenkeys.go`(全文件 **0%**),用例入 `pki/tokenkeys_test.go`
- **要测的完整行为**:双密钥重叠轮换环 `Rotate`/`Sign`/`Verify`/`ActiveKeyCount`(注入 `nowFn` 时钟)。
- **输入**:`NewKeyRing(overlap=1h)`;①空环 `Sign`→错误「密钥环空」(不 panic);②`Rotate("k1")`→`ActiveKeyCount==1`,`Sign` 用 k1;③`Rotate("k2")`→count==2,`Sign` 恒用**最新** k2;④用 k1 可验签(**旧钥重叠期接受**);⑤未知 kid→拒;⑥篡改 msg/sig→拒;⑦时钟推进过 overlap 后再 `Rotate("k3")`→过期 k1/k2 被清扫,`Verify(k1)`→拒;⑧并发 `Sign`/`Rotate`/`Verify`(race,gofmt `-race`)。
- **期待结果**:②③④⑤⑥⑦ 精确;k2 诞生后 k1 仍可验、过 overlap 彻底退役;`ActiveKeyCount` 重叠期=2/稳态=1。
- **为什么优先**:**令牌签发/验证安全核心**。JWT/PASETO 地基,本包 0%(仅 conformance 跨包集成);且 auth_test 用**桩签名/验签**把真 pki 挂空(D-tests §2.1 结构性问题),⇒过期/篡改/旧密钥三类负向在任何单元测试中都未真跑。`Rotate` 非幂等清扫逻辑易错。
- **工作量**:**M**

### 9. `TestStreamOpenAuthorizationRequired`
- **包/文件**:`internal/api` → `stream.go`(STREAM_OPEN 处理),用例入 `api/stream_test.go`(已有 `TestStreamUnknownService`)
- **要测的完整行为**:**已知真缺陷回归防护** — `STREAM_OPEN` 必须先校验调用者对该 `service_id` 的授权/成员资格,未授权必须 `ERR_SVC_NOT_FOUND`/权限码拒绝且**不建立中继**。
- **输入**:已鉴权会话 A 发起对未授权服务 `svc-x` 的 `STREAM_OPEN`(**PoC 已复现:现无授权检查,直接放行**);对照 `TestStreamUnknownService` 的未知服务路径。
- **期待结果**:未授权 → 拒帧 + 无流绑定;授权 → 放行。既有 PoC 用例 `internal/api/poc_audit_test.go` 可作为红基线。
- **为什么优先**:**已知真缺陷 + 越权访问**。PoC 已证 `STREAM_OPEN` 无授权检查=可横向访问任意注册服务;回归测试是最低成本的锁。
- **工作量**:**S**

## 2. 并发正确性

### 10. `TestRedeemL1ConcurrentNoDoubleSpend`
- **包/文件**:`internal/auth` → `auth/redeem.go:147` `RedeemL1`(85.7%),用例入 `auth/auth_test.go`(扩展现有 `TestL1RedeemConcurrent:188`)
- **要测的完整行为**:同一 L1 码的**并发核销恰好一次成功**(`UPDATE ... WHERE status IN ('pending','bound')` 的 affected==0 语义),并补齐现有用例未覆盖的**分支轴**:`bound` 态并发核销 + **RedeemL1 与 RevokeL1 竞态**。
- **输入**:①同码 N=8 goroutine 并发 `RedeemL1`,真库;②先 `BindL1` 到 kid 再并发 `RedeemL1`;③一 goroutine `RedeemL1`、另一 `RevokeL1(id)` 并发;④过期码并发核销。
- **期待结果**:①恰 1 个 `uid` 成功、其余全部 `ErrL1Invalid`;②同①且 `status` 终态单一(`consumed`,绝不 `revoked`);③`RedeemL1` 成功与 `RevokeL1` 成功**互斥**,且码终态唯一(consumed XOR revoked);④全部 `ErrTokenExpired` 且 `status` 仍 `pending`(不消耗)。
- **为什么优先**:**并发双花=资金/凭证安全**(TV-05 核心)。现有用例已覆盖基础并发双花(强),但 `RedeemL1` 仍仅 85.7%,且**未与吊销做竞态**——这正是并发下「已作废码被消耗/已耗码被作废」的窗口。`-race` 必跑。
- **工作量**:**M**

### 11. `TestRefreshReuseConcurrentRevocation`
- **包/文件**:`internal/auth` → `auth/session.go` `Rotate` / 吊销路径,用例入 `auth/session_test.go`
- **要测的完整行为**:旧 refresh token 被**重用时触发全吊销**,且该触发在**并发**下仍收敛为单次、且吊销后所有凭据不可用。
- **输入**:真库;①并发 N=8 用同一旧 refresh 调 `Rotate`;②成功者产出新 access/refresh 后重放旧值。
- **期待结果**:①至多一个成功,其余(含后续)返回 `ERR_TOKEN_REVOKED`(或既有吊销错误);②**`devices.token_hash` 被清除**、jti 进黑名单(直查 SQL 断言);③吊销后旧值产生的 access/refresh 均拒(D-tests §3 TV-07 指出此三点未断言);④并发不产生「吊销后又放行」的时序漏洞。
- **为什么优先**:**并发正确性 + 凭证安全**。现 `TestRefreshReuseRevokesAll`(`auth_test.go:251`)是**串行**的,且未断言 token_hash 清除/黑名单(§3 TV-07 缺口);重用检测本身是安全响应动作,并发窗口下漏吊销=会话无法失效。
- **工作量**:**M**

### 12. `TestSendQueueSlowConsumerContract`
- **包/文件**:`internal/api` → `api/registry.go:145` `Enqueue`/`:161` `writeLoop`,用例入 `api/stream_test.go`
- **要测的完整行为**:慢消费者/发送队列压力下的**真实契约**。实现为**无上限队列 + 非阻塞 Enqueue**(`registry.go:145` 注释「会话已关闭则静默丢弃」),D-tests §3.1 已判定**不存在「队列满→断连」字节**,故本测试要**钉死实际语义并暴露设计缺口**。
- **输入**:真 conn 但**消费者极慢**(读端限速或不读);生产者 `Enqueue` 快速灌入 M 帧(如 ACK/广播)。
- **期待结果**:断言 (a) 帧**不丢失、不乱序**(逐帧字节比对);(b) 会话关闭后 `Enqueue` 静默丢弃且不 panic(幂等);(c) 记录内存/队列增长——**若无上限则偏离「队列满真断连」的既定口径,应作为待裁决项显式标注**而非静默通过。
- **为什么优先**:**并发正确性 + 规范缺口**。这是「不变式 队列满断连」的**唯一空白项**(§3.1 判定为 ❌ 且实现口径不符);慢消费者下的丢帧/乱序是数据一致性风险,须有用例把现状与 PROTOCOL 口径对齐或走显式变更。
- **工作量**:**M**

## 3. 数据完整性 / 参数边界

### 13. `TestCheckpointAndIntegrityCheck`
- **包/文件**:`internal/store` → `store/store.go:88` `Checkpoint` / `:94` `IntegrityCheck`(均 **0%**),用例入 `store/store_test.go`
- **要测的完整行为**:WAL 检查点与完整性自检的**可执行性与状态可观测**。
- **输入**:真库;①写入若干事务后 `Checkpoint()` → 断言无错,且 `-wal` 文件被 TRUNCATE(检查 WAL 尺寸回落/`PRAGMA wal_checkpoint` 返回值);②`IntegrityCheck("integrity_check")` 与 `"quick_check"` → 返回 nil;③传非法 mode(如 `"bogus"`)→ 回落 `integrity_check` 仍 nil(枚举兜底);④**人为破坏库文件后再 `IntegrityCheck`** → 返回非 nil 错误(`result != "ok"` 分支)。
- **期待结果**:①②为 nil、③走默认分支、④必须报错而非静默返回 nil。
- **为什么优先**:**数据安全(崩溃恢复/静默损坏)**。两函数是每日/每周运维数据安全动作,却 0% 覆盖(§1.C/§3.2 第 13 条);特别是 `:102 result!="ok"` 的错误分支无任何测试,损坏被吞=数据丢失无告警。
- **工作量**:**M**

### 14. `TestConfigValidateLowerBounds`
- **包/文件**:`internal/config` → `config/load.go:132` `Validate`(53.3%),用例入 `config/config_test.go`
- **要测的完整行为**:`Validate` 对**每个下界/必填**的拒绝路径,重点补**当前缺失的 `chunk_size` 下界**(`Files.ChunkSizeBytes` 在 Validate 中**完全未被检查**)。
- **输入**(表驱动,每项只违反一个约束=默认合法其余):①`ListenAddr==""`、`DataDir==""`(必填);②水位非单调(如 `Warn=85,Predict=85,...`);③`MaxFileSizeBytes>HardCapBytes`;④`L1MinTTL>L1MaxTTL`;⑤`AgentMaxTTL>24h`;⑥`LeafValidityDays=0` 与 `>397`;⑦`DB.BusyTimeoutMs<=0`、`ReadPoolSize<1`;⑧**`Files.ChunkSizeBytes=0`**(需求指名)与负数;⑨`Files.UserQuotaBytes=0`。
- **期待结果**:①②③④⑤⑥⑦ → 对应错误;⑧⑨ **当前 `Validate` 会返回 nil ⇒ 用例应现红**,暴露出缺少分片大小/配额下界校验(0 分片 → initiate 侧 `(size+chunkSize-1)/chunkSize` 除零 panic 隐患)。
- **为什么优先**:**参数边界 + 崩溃防护**。`Validate` 半覆盖(§1.F),而下界缺失(尤其 `chunk_size=0`)会引发除零/无限分片等启动期不可控行为;配置是首道防线,成本低、收益直接。
- **工作量**:**S**

### 15. `TestFrameValidateRequiredFields` + `FuzzFrameValidate`
- **包/文件**:`internal/frame` → `frame/types.go`(`AuthPayload.Validate:54`、`MsgPayload.Validate:127`、`PullPayload.Validate:161`、`NotePayload.Validate:190`、`StreamOpenPayload.Validate:208`、`ClosePayload.Validate:223`、`SvcRegPayload.Validate:258`,**6/7 个 0%**)
- **要测的完整行为**:逐帧型的**全字段必填/白名单**校验,并用 `go test -fuzz` 做属性化模糊测试(输入永不 panic、必填缺失恒 `ErrBadFrame`)。
- **输入**:①表驱动:每个 `*Payload` 逐个把必填字段置空/nil/零值 → 期望 `ErrBadFrame`;②词表负例:`MsgPayload.Kind` 非白名单值、`NotePayload.Type` 非 `read|kp|typing`;③防御项:**客户端 MSG 携带 `seq`** → 严格拒(`:134`);④`AuthPayload.ProtoVersion != 1` → `ErrVersionMismatch`;⑤`FuzzFrameValidate`:随机 JSON 字节/随机字段组合喂所有 `Validate`,断言**不 panic** 且「任一必填缺失 ⇒ 非 nil 错误」。
- **期待结果**:所有必填缺失均拒;`seq` 防御、版本窗、词表负例精确;模糊测试无 panic、无「缺字段却放行」。
- **为什么优先**:**参数边界 + 帧解析攻击面**。帧是可被任意对端构造的输入边界,`6/7 个 Validate` 0%(§1.G frame 62.1%/§3.2 第 14 条);必填漏校验=畸形帧下 nil 解引用(与已知「缺 `client_msg_id` 的 MSG→nil panic」同源),模糊测试能系统性拦这类回归。
- **工作量**:**M**(表驱动 S + 模糊语料 M)

---

## 附:覆盖对照速查

| # | 测试名 | 包 | 关联覆盖(现) | 关联风险/缺陷 | 量 |
|---|---|---|---|---|---|
| 1 | `TestVerifyProofForgeReject` | auth | `verifyProof` 0% | 设备绑定绕过 | M |
| 2 | `TestPasswordHashUpgradeAndVerifyNegative` | auth | `argon2.go` 0% | 口令安全/升级路径 | M |
| 3 | `TestHoldReleaseEndpoint` | files | `hold/release` 0% | **hold 恒失败(真缺陷)** | S |
| 4 | `TestPutChunkIndexBoundsAndQuotaBypass` | files | `putChunk` 无上界 | 配额绕过/磁盘 | M |
| 5 | `TestListGCCandidatesHoldImmuneAndWindow` | store | `ListGCCandidates` 0% | 误删/漏删(TV-09) | M |
| 6 | `TestNonMemberPullAndMsgDenied` | api | `requireMember` 无负向 | 越权 | S |
| 7 | `TestSQLStoreChainTamperDetect` | audit | `sqlstore.go` 0% | 审计防篡改 | M |
| 8 | `TestKeyRingRotationAndSignVerify` | pki | `tokenkeys.go` 0% | 令牌签名/轮换 | M |
| 9 | `TestStreamOpenAuthorizationRequired` | api | 无授权检查 | **越权(真缺陷)** | S |
| 10 | `TestRedeemL1ConcurrentNoDoubleSpend` | auth | `RedeemL1` 85.7% | 并发双花/吊销竞态 | M |
| 11 | `TestRefreshReuseConcurrentRevocation` | auth | 串行未并发 | 会话无法失效 | M |
| 12 | `TestSendQueueSlowConsumerContract` | api | 队列契约空缺 | 丢帧/乱序/口径不符 | M |
| 13 | `TestCheckpointAndIntegrityCheck` | store | 两函数 0% | 数据损坏无告警 | M |
| 14 | `TestConfigValidateLowerBounds` | config | `Validate` 53.3% | **chunk_size=0 未校验** | S |
| 15 | `TestFrameValidateRequiredFields`/`FuzzFrameValidate` | frame | 6/7 `Validate` 0% | 畸形帧 nil panic | M |

> 建议落地顺序:先 **3、9(真缺陷回归,红即证)**,再 **1、2、6(安全负向)**,再 **4、5、7、8、14(资金/数据/配置)**,最后 **10–13、15(并发与模糊)**。所有并发用例须 `go test -race`;模糊用例须 `go test -fuzz=FuzzFrameValidate`。

<!--END-->
