# 需求审计 A1 — 消息平面 + 凭证体系

审计范围：PROTOCOL.md §3-§5、PARAMS.md Q10-Q12/Q16、DESIGN.md §1-§5。代码在 internal/ 下。只读不改代码。

| 需求条目 | 实现位置(文件:行) | 测试位置 | 状态 | 差距说明 |
|---|---|---|---|---|
| 邀请制 Q10:invites 表+单事务核销+限流 | 表 `db/schema.sql:325`;`internal/auth/invite.go:20 CreateInvite/:52 RedeemInvite/:93 RevokeInvite`;`internal/adminapi/invites.go:12/:35`;限流 `internal/ratelimit/ratelimit.go:56`(login 10/h+5 失败冷却 15min) | `auth_test.go:327 TestRedeemInviteConcurrent`;`ratelimit_test.go` | 🟠 | 表/核销事务(affected=0)/每周配额 10/一键 revoke 齐;但**没有注册端点调用 RedeemInvite**——全仓搜 `RedeemInvite` 仅定义+测试,无 `/v1/auth/register` 或 AUTH 注册路径,邀请核销无入口;配额硬编码 10 非 5-10 可配 |
| 限流三件套接线 | `internal/api/server.go:137`(MSG→KindMsg)、`:202`(AUTH→KindLogin+ReportFailure/Success) | `api/ratelimit_test.go:12 TestMSGRateLimit/:39 TestLoginRateLimit` | ✅ | Q10「注册端点 IP 限流」落在 AUTH 上(注册端点本就不存在);adminapi 端点另走 KindConn |
| 会话创建(群组) | `internal/store/messages.go:82 CreateConv`;`internal/adminapi/endpoints.go:48 createConv`(POST /v1/admin/convs) | adminapi_test / store_test | 🟠 | 仅 **admin REST** 可建会话,无普通用户建会话/建群入口、无群组管理帧;角色仅 owner/member |
| 成员管理:加人/踢人/退出 | 全仓搜 `AddMember|Kick|Leave|add_member|kick|leave` 未找到 | 无 | ❌ | 无帧无端点。conversation_members 仅在 CreateConv 首次写入,创建后成员集合不可变 |
| MSG 发送 + client_msg_id 幂等 | `internal/api/handlers.go:21 handleMsg`;`internal/store/messages.go:22 InsertMessage`;`internal/frame/types.go:127 Validate` | `conformance` TV-01;`store_test.go:96 TestClientMsgIDIdempotent`;`api_test.go:261` | ✅ | 幂等命中回原 seq/duplicate 且不广播;唯一索引长期去重(30 天窗口裁剪属应用层,未见裁剪代码) |
| seq 事务内递增无空洞 | `internal/store/messages.go:42`(UPDATE conversations seq+1 同事务);`handlers.go` 不存在回滚即不耗号 | `store_test.go:58 TestConcurrentSeqUnique`;`conformance` TV-03/TV-04 | ✅ | 分配失败(会话不存在/事务回滚)不消耗号 |
| MSG_ACK | `internal/api/handlers.go:62`(MSG)、`:101`(revoke);`frame.MsgAckPayload` | `conformance` TV-01;`api_test.go:261` | ✅ | ok/duplicate 两态、rid 回填 |
| PULL 补拉(分批/起始 seq/has_more/max_seq) | `internal/api/handlers.go:113 handlePull`;`limit` 钳制 `clampPullLimit` | `conformance` TV-02 | ✅ | 升序区间含墓碑;has_more 依 rows==limit 且末尾<max_seq |
| 回执 read / 未读计数 | `internal/api/handlers.go:160 handleNote`(仅转发);`:159 TODO(store)` last_read_seq 持久化待补 | 无 | ❌ | NOTE(read) 只转发不落库;`conversation_members.last_read_seq` 列存在(`schema.sql:107`)但**无任何写路径**;未读计数(搜 `unread`)仅有注释,零实现 |
| 撤回 kind=revoke 禁物理删 | `internal/api/handlers.go:80 handleRevoke`;`internal/store/messages.go:185 RevokeMessage`(原地墓碑、清 body/attachments、降 ref_count) | `conformance` TV-08 | ✅ | 保留原 seq、不占新号、幂等;墓碑经 PULL 以 tombstone=true 下发 |
| 编辑 edited_at(原地 update) | 列存在 `db/schema.sql:135 edited_at`;但全仓搜 `edited_at|UpdateMessage|edit_count` 仅 schema 注释,**无写路径** | 无 | ❌ | `handleMsg` 对 kind=edit 直接走 InsertMessage **插新行+新 seq**,与 §4.3「原地 update 同行、不产生新 seq、递增 edited_at/edit_count」相悖 |
| 附件 attachments 引用 file_id 且同事务挂接 | `internal/store/messages.go:112 AttachFileToMessage`(ready→linked 与 INSERT 同事务) | `store_test.go:191`(AttachFileToMessage 单测) | 🟠 | 方法实现且有单测,但**MSG 路径未接线**:`handleMsg` 只把 attachments 存 JSON,不调 AttachFileToMessage → 不校验 ready、不回 ERR_FILE_NOT_READY、不翻 linked、ref_count 不增 |
| 消息 64KB / body 4000 rune 上限 | `internal/api/handlers.go:31`;常量 `api/errors.go:38 MaxBodyRunes=4000/:39 MaxMsgBytes=64KB` | 未定位专测 | 🟡 | 超限回 ERR_MSG_TOO_LARGE(不拆分);未见针对体积闸的断言测试 |
| 服务端缩略图两档 Q12 | 列 `db/schema.sql:182 thumb_status/:185 thumbs_info`;`internal/files/handlers.go:512 TODO(Q12)` | 无 | ❌ | 仅列+TODO 注释,无生成器、无 320/800 两档 WebP/JPEG、无 EXIF 剥离实现 |
| FTS5 增量索引 + 两档同步 Q16 | `db/schema_fts5.sql`(external-content+trigram+AI/AU/AD 触发器,墓碑排除);`internal/store/store.go:136` 装载 | `store_test.go`(DB 初始化) | 🟠 | 索引 DDL+触发器齐,但:①无查询端点(设计定「客户端本地搜索」,server 侧仅 DDL);②**两档同步断点 `sync_state` 表缺失**(搜 `sync_state` 未找到);③因编辑未原地更新,AU 触发器路径实际走不到 |
| 顶号 ERR_SESSION_SUPERSEDED | `internal/api/registry.go:74 attachDevice`;`api/server.go` handleAuth;`internal/auth/device.go:13 UpsertDevice`(旧凭证置 superseded) | `api_test.go:339` | ✅ | 同 device_id 顶号,旧连接先收 ERR 再断;不同 device_id 多连接并存 |
| 凭证 L1 一次性核销码 | `internal/auth/redeem.go:78 CreateL1Code/:110 BindL1/:147 RedeemL1`(单事务 affected=0 防双花);签发 `adminapi/endpoints.go:111 createL1`(POST /v1/auth/l1);帧 `adapters/auth_adapter.go:157 authL1` | `auth_test.go:172/:188/:298` | ✅ | TTL 夹 15min~2h;只存 code_hash;过期不消耗 |
| L2 access+refresh 轮换 + TV-07 重用吸销 | `internal/auth/session.go:81 Rotate`(:108 rotated→revokeAllTx)、`:156 revokeAllTx`;adapter `authAccessToken` | `auth_test.go:251 TestRefreshReuseRevokesAll` | ✅ | access 2h/refresh 7d 滑动/累计 30 天强制重登;重用→吊销全会话+清 devices.token_hash |
| TV-12 首用绑设备 | `internal/auth/redeem.go:110 BindL1`(bound+kid 不同→ERR_DEVICE_MISMATCH);adapter authL1 | `auth_test.go:221 TestBindL1DeviceMismatch` | ✅ | DPoP 式 proof 公钥指纹绑定 |
| 黑名单 jti | `issued_tokens.status`(active|rotated|superseded|revoked);`session.go:189 VerifyAccess` 查 status,未知 jti 按吊销 | `auth_test.go:278 TestVerifyAccessExpired` | ✅ | 用 status 表代独立黑名单表,语义等价;logout/改密路径共用 revokeAllTx |
| 设备列表与撤销端点 | 库方法 `auth/device.go:54 GetDeviceToken`、`auth/session.go:174 Logout`;但全仓搜 `devices` **仅表定义+库方法,无端点** | 无 | ❌ | 无设备列表端点、无单设备撤销端点;Logout()/RevokeAll() 无调用者(库函数孤岛) |
| 改密端点 | 全仓搜 `change_password|ChangePassword|/password` 未找到;仅 `adapters/auth_adapter.go:95 upgradePassHash`(登录时旧 sha256→argon2id 迁移,非改密) | 无 | ❌ | 无改密端点;§3.1「改密→jti 黑名单+清 token_hash」只有半数人(revokeAllTx 存在但无改密触发) |
| agent 作为 L2 principal Q11 | `internal/adapters/auth_adapter.go:59` default 分支:agent_token→**ERR_NOT_AUTHENTICATED**;全仓搜 agent scope 词表未找到 | 无 | ❌ | 明示拒:agent_token method 未实现,无 `signed(user,agent_id,scope,exp,jti,cnf)`、无 scope 白名单校验、无 per-agent 限速/注册撤销;§3.2「agent=L2 principal」完全缺失 |

<!--END-->

