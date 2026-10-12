# 待多方验证清单(设计细节)

状态标记:待验证 / 验证中 / 已验证(结论附后)

- Q1 WebDAV 挂载生态现实:Windows 映射网络驱动器、rclone/davfs2、安卓文件App 的真实支持与坑
  (断线行为、鉴权头、性能)→ 决定共享目录主协议是否维持 WebDAV。[验证中]
- Q2 隧道/多路复用选型:Go 生态 yamux / quic-go / HTTP2 与 frp 连接模型对比;NAT/移动网络表现。
  [验证中]
- Q3 委托凭证格式。[已验证] 结论:**两段式**——L1 一次性核销码(高熵,Crockford base32、去易混字符、≈130bit/26 字符分组显示;服务端只存 code_hash,不存明文;15min 默认/2h 上限;status: pending|bound|consumed|revoked;记录 bound_kid/redeem_ip/redeem_ua)+ L2 核销后换发的绑定长会话凭证。
  格式选 JWT(库层钉死 alg=EdDSA/Ed25519)或 PASETO v4.public 皆可;macaroon 不适合(验签需 HMAC 根密钥,与公钥签发体系矛盾,且无自助降权需求);Biscuit 留作未来(需要委托链时)。
  首用绑设备先例:DPoP(RFC 9449 的 cnf.jkt)、Azure Token Protection、mTLS(RFC 8705);机制=凭证内嵌设备公钥指纹(cnf)+使用时附签名 proof。TOFU(首用才绑)弱于签发时绑定,存在先到先得抢注竞争窗口 → 配套一次性核销、短 TTL、绑定对用户可见可撤销。
  可撤销:jti 黑名单(有界,只需保留到凭证自然过期)+ 短时效自愈,组合而非二选一(RFC 9700 OAuth BCP);黑名单多实例不同步的负债在 TTL≤2h 下自愈。
  钓鱼/肩窥:QRLJacking(OWASP)、device-code 钓鱼为反例;缓解=number matching(网页核对数字)、口令纯文本 ≤32 字符防整屏肩窥、绑定设备用户可见可撤销。
  依据:RFC 9449/9700/8628、OWASP Qrljacking、IETF 121 one-time tokens via macaroons、Azure token protection 文档、ACM AsiaCCS'19 misbinding attacks。反面:TOFU 竞争窗口无法根除(除非签发时绑定,但那要网页先拿到设备公钥,牺牲"贴码即用")。
- Q4 跨局域网取文件:流式转发 vs 云端落盘暂存的体验/带宽取舍(100MB 文件在典型上下行的耗时推算)。
- Q5 同局域网判定鲁棒性:网段+出站源 IP 判定在热点切换/VPN/IPv6 下的误判率与兜底。
- Q6 UDP 转发语义:会话表、回程路由、超时回收(mosh 场景为验收用例)。
- Q7 小客户端平台限制:Windows/Linux/macOS 本地监听无碍;Termux/安卓的本地端口映射现实
  (决定手机端是否默认 WireGuard 而不用小客户端)。
- Q8 SQLite WAL 并发上限:几百用户+文件元数据场景是否够;不够时 PG 迁移点在哪(schema 已按标准 SQL 写)。
- Q9 审计日志的保留/轮转与磁盘占用。
- Q10 邀请码机制细节:签发/失效/滥用(批量注册)防护。

产出要求:每题给「结论 + 依据(来源/实测) + 反面意见」;结论回填 DESIGN.md 已决事项表,任务入 TASKS.md。
