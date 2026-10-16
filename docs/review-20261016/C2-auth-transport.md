# C2 — 凭证与传输面审计报告

审计范围: internal/auth/ + internal/adapters/auth_adapter.go + internal/transport/ + internal/pki/ + internal/frame/(编解码) + cmd/imtreed/main.go + cmd/imtree-node/main.go + internal/clid/(clid.go/session.go/ops.go 的 TLS/监听部分)
方法: 只读静态审计。严重度 P0=远程未授权/数据越权, P1=认证后可利用/DoS, P2=加固。
参考: docs/PROTOCOL.md, docs/SECURITY-REVIEW.md

## 发现

### F1 [P1] L1 首用证明(Proof)签名从未被校验 —— 私钥持有证明形同虚设
- 证据: `internal/auth/auth.go:132-149` 定义了 `verifyProof()`(Ed25519 校验 `sig` over `"imtree-proof-v1|"+codeHash+"|"+deviceID`)。但全仓库搜索 `verifyProof` **仅有定义、零调用**(search_files 命中 2 处,均在本行/注释)。
- 实际路径 `internal/adapters/auth_adapter.go:157-173` `authL1()` 只做 `kid, err := auth.KidFingerprint(p.Proof.Pubkey)`(取公钥哈希),随后 `BindL1(ctx, p.Token, kid)`,**从不调用 verifyProof,不校验 `p.Proof.Sig`**。
- 影响: proof 的 DPoP 式「证明持有私钥」设计被完全绕过——攻击者只需提交**任意** Ed25519 公钥(不持有对应私钥、签名留空或乱填即可)。任何获得/截获 L1 码的人(转发、截图、中间人)都能绑到自己伪造的 key 上,并可**抢先绑定(TV-12 TOFU)**把码锁定,令合法用户 `ERR_DEVICE_MISMATCH`。
- 利用场景: 攻击者拿到另一人的 L1 码 → 生成随机 Ed25519 密钥对 → 提交 `proof:{pubkey:B64(自己的pub), sig:""}` → 绑定成功 → `RedeemL1` → 拿到 `IssuePair`(access+refresh)→ 完全登录他人账户。
- 修复: `authL1` 在 `BindL1` 前调用 `auth.verifyProof(HashCode(p.Token), deviceID, p.Proof)` 并强制要求 sig 通过;BindL1 应绑定 `verifyProof` 返回的**规范化** pubkey 而非调用方自报指纹。

### F2 [P1] 用户枚举 —— 不存在用户与口令错误耗时差异巨大
- 证据: `internal/adapters/auth_adapter.go:72-84`。`SELECT ... WHERE name=?` 命中 `sql.ErrNoRows` 时**直接**返回 `ErrUserNotFound`(line 75-78);命中但口令错时才调用 `a.VerifyPassword(passHash,...)`(line 82)——即才执行一次 argon2id(m=64MiB,t=3,p=2,约几十~上百 ms)。
- 影响: 响应体虽同为 `ErrUserNotFound`(注释声称「不区分」),但**耗时**在「用户不存在」(~亚毫秒)与「用户存在口令错」(argon2 数十 ms)之间相差 2-3 个数量级,可稳定做用户名枚举。
- 修复: 未命中用户时也执行一次固定参数的 dummy argon2id 校验(或对已知常量 hash 校验),再返回统一错误。

### F3 [P2] Rotate 轮换 UPDATE 无 `status='active'` 守卫 / 无 RowsAffected 检查(纵深防御缺失)
- 证据: `internal/auth/session.go:98-131`。先 `SELECT status ...`(line 98),再 `UPDATE issued_tokens SET status='rotated' ... WHERE jti=?`(line 127-129)——**WHERE 无 status 条件、未检查 RowsAffected**。对比 L1 路径 `redeem.go:122-130`/`158-170` 均用 `WHERE ... status=...` + RowsAffected,做法不一致。
- 当前是否可利用: **在单进程内不可利用**——store 写路径为单 writer goroutine 串行化(`internal/store/writer.go:39-44` `writeLoop` 顺序 `runTx` 并 commit 后才回执),并发的第二次 Rotate 会在第一次 commit 后读到 `rotated` 而触发 TV-07。故 TV-07 重用检测在单实例下**生效**(已核查确认安全,见后)。
- 残余风险: 若将来出现(或已存在)第二个写进程/绕过 InTx 的写路径,该缺守卫的 UPDATE 会允许同一 active refresh 被并发轮换两次且**不触发**重用吊销。属纵深防御缺口。修复: 改 `UPDATE ... SET status='rotated' WHERE jti=? AND status='active'` 并校验 RowsAffected==1,否则按重用处理。

### F4 [P1] 根 CA 私钥与终端服务同处一机(明文 0600 落盘于 DataDir)
- 证据: `internal/pki/pki.go:42-93`。`LoadOrInit` 把 `root_ca.key`(PKCS8 Ed25519 根私钥,PEM)写入 `filepath.Join(cfg.DataDir,"pki")`(line 48、88),即与守护进程同一台主机、同一数据目录。文件头注释自认「生产『离线保存』由部署流程把根挪出线上」——即一期实现**根私钥在线可用**。
- 影响: 任一可读 DataDir 的本地/容器逃逸/备份泄露 → 攻击者持根私钥可**签发任意叶证书**(任意 CN/SAN),配合客户端只 pin 根 SPKI(§3.3)即可中间人所有 mTLS 通道并伪造节点身份。
- 修复: 生产部署强制把根私钥移出服务主机(离线/HSM),运行时只保留叶证书;或至少将 DataDir 权限与本进程最小化。

### F5 [P2] 默认叶证书 EKU=ServerAuth+ClientAuth 双用,服务端叶可当客户端证书用
- 证据: `internal/pki/pki.go:175` `eku := []x509.ExtKeyUsage{ServerAuth, ClientAuth}` 为默认;仅 `LeafRequest.ClientOnly=true` 时收敛为 ClientAuth(line 176-178)。注释 line 149-151 明确「零值=false,现有双用叶签发语义不变」。
- 影响: 若 mTLS 监听器(节点口)的 `ClientCAs` 只验链+未额外限制 EKU,则任一**服务端**叶证书(双用)可被拿去当客户端证书通过节点口 mTLS。是否可利用取决于监听器实现(F6,待核 tunnel/noded)。修复: 对客户端校验启用 `x509.VerifyOptions.KeyUsages={ExtKeyUsageClientAuth}` 且节点客户端叶统一 `ClientOnly=true`。

### F6 [P1] 帧会话读循环无读超时/空闲超时 + 无并发连接硬上限(slowloris / 连接耗尽)
- 证据: `internal/api/server.go:63-83` `ServeConn` 读循环 `frame.ReadFrame(conn)` 全程**未调用 `conn.SetReadDeadline`**(transport/tcp.go、ws.go 亦无)。传输层 `TCPServer.Serve`(`transport/tcp.go:87-126`)对 accept 到的连接也无任何超时;`WSServer` 无 `SetReadDeadline`/`SetPongHandler` 保活。
- 影响: 客户端完成 0x49 协商后**保持静默或每次只发 1 字节**,连接与其 goroutine(及 writer goroutine)将无限期存活。`frame.ReadFrame` 用 `io.ReadFull` 无期限阻塞——攻击者开 N 条连接各发 `4B 长度前缀=0x01000000` 后滴流,每条连接即锁住最多 32MiB(见 F7)且永不超时。连接上限仅有可选令牌桶 `limiter.Allow(KindConn, ip)`(限**新建**速率,不回收到期旧连接;`limiter==nil` 时无限。main.go 已注入,故非 nil)。
- 修复: 读循环按 §2.3 `heartbeat_interval` 设置空闲读截止时间(超时即断连),PING 保活;transport 层设 `conn.SetReadDeadline` 初始值;引入显式并发连接上限(如 semaphore / netutil.LimitListener)。

### F7 [P2] 未认证状态无更严帧预算,单帧 16MiB 在读前已分配(内存放大)
- 证据: `internal/frame/frame.go:132` 先判 `total > MaxFrameBytes`(16MiB)后才 `make([]byte, total)`(line 135),**再** `make([]byte, total-8)` 拷出 payload(line 144)——单帧瞬时占 ~2×16MiB。`MaxFrameBytes` 对已认证与**未认证**连接同一上限,`dispatch` 在 AUTH 前对非 AUTH 帧只回 ERR,但**帧早已读完并分配**(server.go:122-131)。WS 侧 `ws.SetReadLimit(16MiB+64)` 亦同。
- 影响: 单条未认证连接即可让服务端分配 32MiB/帧,配合 F6 的无限连接 → 内存耗尽 DoS。
- 修复: 未认证会话用更严预算(如 64KiB,AUTH 帧足够);`body` 与 `payload` 复用同一缓冲避免拷贝;认证后再放宽到 16MiB。

### F8 [P1] 客户端只 pin 根 CA + 默认叶双用 EKU ⇒ CA 签出的任意叶可冒充服务端 MITM clid
- 证据: clid 拨号只做「链校验到指定根 CA 文件」(`clid/session.go:24-32`,`RootCAs=pool`),不校叶 SPKI/SAN 白名单;`pki.IssueLeaf` 默认 EKU=ServerAuth+ClientAuth 双用(`pki.go:175`,F5)。节点侧 `IMTREE_CA` 使每个节点都持有根证书(公开)但**不**持有根私钥。
- 影响: 若任何由该根签发的叶证书(尤其节点叶,或本机服务端叶)私钥落入他人之手,攻击者可在 :443/:8444 上以**合法链**的叶出示为**服务端证书**(双用叶含 ServerAuth),clid 因只 pin 根 CA 而接受 → 中间人截获 L1/refresh/AUTH。单 pin 根 + 双用叶放大了叶私钥泄露的影响面(叶钥不再仅能作客户端)。
- 修复: 节点叶一律 `ClientOnly=true`(杜绝其作服务端);服务端叶用 `ClientOnly=false` 且**单独**;客户端在 pin 根之外增检叶 EKU=ServerAuth 与 SAN 或直接 pin 叶 SPKI。
- 备注: 仓库内**无节点客户端叶签发代码**(search 仅 pki 与测试),签发路径在仓库外,风险取决于签发方是否用 ClientOnly —— 该约束应固化为签发工具默认。

### F9 [P2] KeyRing 仅启动 Rotate 一次,无周期轮换;kid 固定 "k1"、重启重新生成
- 证据: `cmd/imtreed/main.go:146-149` 仅启动时 `ring.Rotate("k1")` 一次,无定时器/后台 goroutine 再轮换。`pki/tokenkeys.go:38-57` 的退役清扫**只在 Rotate 内**执行——不 Rotate 则旧钥永不移除(kid 不变,token 永久可验);`Sign` 恒用最新。
- 影响: ①§3.1/TV 的「双密钥重叠轮换」实际不生效(密钥进程内静态);②重启后同一 kid="k1" 指向**新**密钥,Verify 按 kid 取钥 → 重启即令全部已发 token 验签失败(全员掉线);③固定 kid 跨密钥复用是轮换正确性/审计隐患。
- 修复: 起定时 Rotate(周期< overlap)并让 kid 含密钥指纹/世代号;重启从持久化加载密钥环,禁止同 kid 换钥。

### F10 [P2] WS 升级 CheckOrigin 全放(跨站 WS 劫持面)
- 证据: `internal/transport/ws.go:44` `websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}`,注释自认 `TODO(P2):按部署形态收紧 Origin 白名单`。
- 影响: 浏览器可跨站发起 ws 连接;因协议用应用层 token(非 Cookie),劫持需攻击者已持 token,风险有限,但仍应白名单。修复: 部署形态下发 Origin 白名单。

### F11 [P2] 节点/客户端口令经命令行 flag 或环境变量传入,进程表可见
- 证据: `cmd/imtree-node/main.go:44-58` `-pass/IMTREE_NODE_PASS`、`-user`;`-cert/-key` 同理。经 `-pass` 传入时 `ps aux` 可见明文。
- 修复: 优先环境变量/文件(0600)/stdin;文档明确禁用 `-pass`。环境变量亦会经 /proc/<pid>/environ 泄露给同机同权限用户(不证实性:取决于宿主隔离)。

### F12 [P2] JWT 缺 nbf;iss 未校验
- 证据: `internal/auth/jwt.go:19-31` Claims **无 `nbf` 字段**,`ParseToken` 只校 `exp`(line 118),不校 `nbf`;`Iss` 字段存在但**无处**比对期望签发者。
- 影响: 若签发侧将来设置 nbf,验证侧会忽略;iss 未钉死不构成当前漏洞(单签发者),但不符合 §3.1 「exp/nbf/iss/aud 全检」表述。aud 已由 `VerifyAccess`(session.go:194)与 `Rotate`(session.go:86)按 access/refresh 校验 ✓。修复: 补 nbf 校验与 iss 期望值比对。

### F13 [P2] argon2 参数 m/t/p 取自库内编码串,可致内存耗尽(需写权限)
- 证据: `internal/auth/argon2.go:87-96` `parseParams` 接受库内 `m,t,p` 任意值后直接 `argon2.IDKey(..., m, uint8(p), ...)`。另有 `uint8(p)` 截断隐患(p>255)。
- 影响: 仅当攻击者可写 `users.pass_hash`(SQL 注入/DB 写)时,将 m 设为极大值 → 登录时巨额内存分配 DoS(**未证实**存在该写路径,故 P2)。修复: 校验 m/t/p 落在允许区间,越界拒。

### F14 [P2] 旧 sha256 兼容路径本质上不可被外部用于「降级已升级账户」
- 证据: `argon2.go:60-71` 判定为「恰 64 位小写 hex」;`VerifyPasswordHash`(76-82)据存储串形态选算法。argon2id 编码串含 `$`/大写 base64,不会误判为 hex。
- 结论(澄清项): 外部**无法**把某已升级账户降级——算法选择依赖**库内**已存 hash,**不是**客户端可控输入;要降级须能写 `pass_hash`(同 F13 前提)。登录成功后 `auth_adapter.go:88-90` 才做升级回写,且回写失败不阻断登录(合理)。此项记录为「查了、设计可接受」。

### F15 [P2] pki 叶序列号在进程内递增,重启后重复
- 证据: `pki.go:31、120、172` `nextSerial` 为内存计数器(初值=根序列号+1),每次 `IssueLeaf` ++;进程重启后复位,可能与历史叶重号。
- 影响: 无 CRL(§3.3 主动不续签),重号目前无直接危害,但若将来引入 CRL/吊销列表会歧义。P2。

### F16 [P2] 设备绑定 TOFU:竞态本身不成立,但「先到先得」被 F1 放大为可抢绑;device_id 可跨用户占用
- TOFU 竞态: `BindL1` 用条件 UPDATE + RowsAffected(`redeem.go:122-130`),store 单写队列串行化(`store/writer.go`),故**并发首绑无 TOCTOU**——先绑者胜,第二者因 status/kid 不符得 `ERR_DEVICE_MISMATCH`(已核)。但因 proof 签名不校验(F1),「先绑者」可以是任一掌握码字符串且自报自造公钥指纹的攻击者 → TOFU 沦为抢绑锁定(DoS)。
- device_id 占用: `internal/auth/device.go:38-44` `INSERT ... ON CONFLICT(id) DO UPDATE SET token_hash,last_seen,ua` —— 冲突时**不改 user_id**,仅覆盖 token_hash。若用户 B 用已被 A 注册的 device_id 登录,该行 user_id 仍=A 而 token_hash 变为 B 的凭证哈希;`GetDeviceToken`(device.go:56)按 device_id 返回 B 的哈希。跨用户 device_id 抢占的后果取决于吊销路径消费方式(**未证实**是否导致 A 的会话被误吊销或 B 借用 A 的设备行,故 P2)。修复: 设备表主键改 `(user_id,device_id)`,冲突时校验 user_id 归属。

<!--END-->


## 已核查确认安全项

- [JWT alg 钉死] `ParseToken` 对头 `alg != "EdDSA"` 一律拒(`auth/jwt.go:91-93`),go.mod 无第三方 JWT 库;`none/HS256/ES256/大小写变体`均被拒——**无 alg 混淆**(已核)。
- [JWT exp + 黑名单不可绕过] `exp<=now` 拒并归 `ERR_TOKEN_EXPIRED`(`jwt.go:118`);jti 黑名单在**每次**使用点校验:`VerifyAccess` 查 `issued_tokens.status=='active'`(`session.go:197-207`)、`Rotate` 查 status 且 `rotated` 触发全会话吊销(`session.go:98-117`)。`ParseToken` 自身不查库,但**所有**调用点(VerifyAccess/Rotate)都查,无绕过路径(已核)。
- [JWT aud] `VerifyAccess` 要求 `aud=="access"`、`Rotate` 要求 `aud=="refresh"`(`session.go:194/86`)——**aud 已按用途区分**(已核)。
- [L1 核销原子性] `RedeemL1` 用 `UPDATE ... WHERE id=? AND status IN('pending','bound') AND expires_at>?` 并检 `RowsAffected==1`(`auth/redeem.go:158-170`),`BindL1` 同理条件 UPDATE + RowsAffected(`redeem.go:122-130`)——**无先 SELECT 后 UPDATE 的 TOCTOU**,并发双花败者 affected=0 一律 `ErrL1Invalid`。与 Rotate(F3)形成对照(已核)。
- [TV-07 refresh 重用检测] store 为单 writer goroutine 串行化(`store/writer.go:39-44`,commit 后才回执),故并发提交同一 refresh 在进程内被串行:第二次 `SELECT status` 读到 `rotated` → `revokeAllTx` 吊销全用户会话(session.go:108-114)。**单实例下 TV-07 生效**;残余(跨进程第二条写路径)见 F3(已核)。
- [argon2id 参数] m=64MiB(t=3,p=2)、v=19、盐 16B `crypto/rand`、键 32B(`auth/argon2.go:32-40`);编码串校验版本与参数字段(`argon2.go:83-90`)。参数达标(已核)。
- [口令常量时间比较] argon2id 路径与旧 sha256 路径均用 `subtle.ConstantTimeCompare`(`argon2.go:79、97`),无短路比较(已核)。
- [帧长上限在分配前检查] `ReadFrame` 先判 `total<8`、`total>16MiB` 再 `make`(`frame.go:129-135`);WS 层 `SetReadLimit`(`transport/ws.go:78`)(已核,但未认证不更严见 F7)。
- [JSON 解码] `json.Unmarshal` 于帧上限(16MiB)内,Go 标准库自带嵌套深度上限;未开 `DisallowUnknownFields` 属**有意**前向兼容(`jwt.go:110-111`)(已核)。
- [pki 密钥文件权限] `root_ca.key` 落盘 0600、pki 目录 0700、根证书 0644(`pki.go:44、81、88`)(已核;同处泄露面见 F4)。
- [TLS 最低版本与套件] 服务端 `MinVersion=TLS1.3`(`cmd/imtreed/main.go:93`)、clid(`clid/session.go:30`)、noded(`noded/core_session.go:97`)均 TLS1.3;未显式设 `CipherSuites`——TLS1.3 套件由 Go 固定,**非缺陷**(已核)。
- [节点口 mTLS 不可绕过] `ClientAuth=RequireAndVerifyClientCert` + `ClientCAs=ca.RootCertPool()`(`main.go:285-287`);Go 对 require-and-verify 默认以 `ExtKeyUsageClientAuth` 验链,非本 CA 签发/无 ClientAuth EKU 的叶握手失败(已核)。服务端叶双用作客户端叶的残余风险见 F5/F8。
- [pki 链+pin 双校验] `VerifyChainAgainstPin` 既跑步标准链验证,又逐链比对根 SPKI 指纹==pin(`pki/verify.go:38-48`),防同名 CN 假根(已核)。注意其 `KeyUsages=ExtKeyUsageAny`(不约束 EKU,见 F5/F8)。
- [clid 本地监听仅回环] 映射监听 `net.Listen("tcp","127.0.0.1:"+port)`(`clid/ops.go:319-320`)——仅绑 127.0.0.1(已核)。
- [clid/noded 不跳过证书校验] `crypto/tls.Config` **未设** `InsecureSkipVerify`(clid/session.go:28-32、noded/core_session.go:95-99),且**无**任何环境变量可翻转该开关(已核)。
- [无凭证日志泄露] 全 internal/ 非测试代码搜索 `token/password/pass/secret/proof/Debug(` 未发现打印令牌或口令(仅 method 字符串 `"password"` 与 adminapi JSON 字段名)(已核)。L1 码明文在本次扫描范围内未见落日志(未证实是否在 adminapi 打印,超本 C2 范围)。
