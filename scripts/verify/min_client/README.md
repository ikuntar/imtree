# 最小第三方客户端:契约错位清单

**立场**:我是"只看文档写客户端"的第三方。源码(`internal/`、`pkg/`)一行没看,唯一允许的仓库文件是
`docs/PROTOCOL.md`、`docs/API.md`、`docs/ERRORS.md`、`docs/RUNBOOK.md`,以及 `scripts/e2e/journeys.py`
(只用于 build / 起网关 / 种用户的启动基建,不抄它的客户端逻辑)。

```
scripts/verify/min_client/
├── client.py    仅标准库的极简客户端:帧连接(0x49 握手 + AUTH/MSG/PULL/NOTE/GRP_*)+ HTTP(Bearer/上传下载)+ 续期
├── run.py       旅程:注册邀请→登录→建群→发消息→对端收→PULL 补拉→编辑→撤回→上传→附件→下载→已读→改名→冻结→解散→续期
└── README.md    本文件
```

跑法(需要 go 工具链;脚本自己构建并起 127.0.0.1 上的临时网关):

```bash
python3 scripts/verify/min_client/run.py            # 跑完即净
python3 scripts/verify/min_client/run.py --keep     # 保留现场(BASE 目录 + gw.log)
```

前置:端口 `28080/28444/28445` 空闲(沿用 `scripts/e2e/journeys.py` 的固定口,冲突时换 `journeys.PORTS`);
脚本用 `journeys.seed_users()` 直写 `users` 表,因此**必须先起网关建库** —— 这正是下面的错位 #24。

退出码:`0` 全部断言通过;`1` 有 FAIL(契约错位);`2` 环境/启动失败。

## 断言分级

| 级别 | 含义 |
|---|---|
| **PASS** | 文档承诺的字段/状态码/语义都成立 |
| **FAIL** | 文档**明确承诺**但实测不符(或文档自相矛盾到无法实现),附条款位置 |
| **WARN** | 文档两处互相打架 / 关键字段完全没定义,无法判定谁对 —— 需要产品拍板后回改文档 |

`run.py` 每条断言都带 `P§/A§/E§/TV-` 条款。FAIL 输出格式:`步骤 / 条款 / 实际值`。

## 一、契约错位清单

> 状态列严格区分:**文档矛盾(静态确证)**= 只读文档即可证伪,与实现无关;
> **待首跑**= 断言已写进 run.py,实际行为需主会话执行后回填(我不臆断服务端实现)。

### A. 会直接让前端做错的地方

| # | 文档条款 | 文档说什么 | 冲突/缺口 | 影响 | 状态 |
|---|---|---|---|---|---|
| 1 | P§3.1 vs A§1.21 | 续期 = `AUTH(method=access_token, token=<refresh>)` | `PROTOCOL` 全文没有 `/v1/token/refresh`;而帧面续期两条路都堵死:①已认证连接再发 AUTH → `ERR_PROTOCOL_STATE`(P§7 明列);②新开连接带同 `device_id` → 顶号,旧连接收 `ERR_SESSION_SUPERSEDED` 被关(A§1.21)。A§1.21 的 HTTP 续期是**唯一**无损路径 | 照协议写 = 每次续期把自己踢下线;长连接只能硬撑 2h 后重登 | 文档矛盾(静态确证);run.py 用 probe-reauth 验证 ERR_PROTOCOL_STATE |
| 2 | A§0.2 vs E§3 | A§0.2:缺失/无效/**过期**一律 401 `ERR_NOT_AUTHENTICATED`,**不区分原因** | E§3 的 `/v1/*` 表又把 `ERR_TOKEN_EXPIRED`/`ERR_TOKEN_REVOKED`/`ERR_DEVICE_MISMATCH`/`ERR_SESSION_SUPERSEDED` 列为可返回码 | 客户端无法判断"401 该静默续期还是强制重登";按 A§0.2 实现会把可恢复的过期当致命错误 | 文档矛盾(静态确证);run.py 记录实测码 |
| 3 | P§2.3 MSG 表 vs A§0.7 | MSG 字段表:conv_id/client_msg_id/kind/body/head/ts_client/seq/sender_id —— **没有服务端时间字段** | 但 PULL 返回"MSG 载荷数组",聊天必须显示消息时间;`MSG_ACK.msg_ts` 只覆盖发送方本端。`/changes` 又叫 `created_at`/`updated_at` → 同一概念三个名字 | 客户端只能靠猜字段名(实测见过 `msg_ts`/`created_at`),猜错就整片时间空白;单位还要再从 A§0.7 反推 | 文档缺口(静态确证) |
| 4 | P§2.3 head vs A§1.24 | 编辑后 `edited_at`/`edit_count` 在 **head 里**(`head: edit 时 edited_at/edit_count`) | `/v1/convs/{id}/changes` 把它们放**消息顶层**;同名不同层 | 同一个"已编辑"标记,PULL 路径与 changes 路径读法不同,前端必然写两份解析 | 文档矛盾(静态确证) |
| 5 | P§2.2 ACK 行 vs P§2.3 | ACK 是"对 **PULL**/NOTE/STREAM_OPEN/CLOSE/SVC_* 的通用确认" | PULL 的真实应答是 `PULL_RESP`(0x13),`journeys.py` 也只等 PULL_RESP;若 PULL 还另发 ACK,rid 会重复匹配 | 客户端按 ACK 行等 ACK → 超时;反之把 ACK 当 PULL 结果 → 解析失败 | 文档矛盾(静态确证);run.py 统计 pending 里的 ACK |
| 6 | P§2.3 GRP_ADD vs P§2.3 NOTE | GRP_ADD 成功"向其他在线成员投递 NOTE(type=kp)" | 同一份文档的 NOTE 行写 `type: read\|kp\|typing(后两二期)` —— kp 既在 v1 生效又标注二期 | 群成员变更没有任何可用的推送信号(见 #7),前端只能轮询 | 文档矛盾(静态确证) |
| 7 | A§1.13 rev vs A§1.24 | `rev` = "编辑/撤回原地改写旧 seq 时 +1";客户端"与 since_rev 对比即知有无变更" | 改名(A§1.19)、加人/踢人(P§2.3)都**不 bump rev**;服务端"不推会话事件"(A§1.13 末行) | 改名/成员变更没有任何增量通道;离线期间改的名、加的群成员,客户端永远不知道 → 必须整表轮询 `/v1/convs` | 文档矛盾(静态确证) |

### B. 字段形态/必填性对不上

| # | 文档条款 | 文档说什么 | 冲突/缺口 | 影响 | 状态 |
|---|---|---|---|---|---|
| 8 | P§2.3 PULL_RESP vs §4.3 vs TV-08 | PULL 的 `messages` 是"MSG 载荷数组"(MSG 必填 conv_id/client_msg_id/kind);墓碑形态是 `{kind:"revoke", seq, tombstone:true}` | 墓碑对象**缺** MSG 的必填字段(conv_id/client_msg_id);而 TV-08 判定行又要求"原 client_msg_id 保留"。两种描述互斥 | 严格按 schema 校验的客户端会把墓碑判为非法消息;宽松客户端则会在"撤回后重新拉取"时丢掉墓碑 id | 文档矛盾(静态确证) |
| 9 | P§4.3 vs P§2.3 | 编辑:`MSG(kind=edit)` 顶层带 `seq` | 撤回:`MSG(kind=revoke, client_msg_id=新 UUID, head.reply=原 seq)` —— 目标 seq 放在 `head.reply` | 同一"指向既有消息"的语义两种载体;`head` 又声明为"预留键",实现是否读 `head.reply` 无保证 | 文档矛盾(静态确证) |
| 10 | P§2.3 统一口径 | MSG/PULL 的 `sender_id` = `user:<id>`;HTTP 面(`/v1/convs` members、`/v1/users`)是裸 id | AUTH_OK 的 `user_id` 被描述为"用户/agent 主体(`user:<id>`)"但从未给示例;`/v1/me.user_id` 是裸 id | 客户端要维护 `bareUserId()` 双向归一;AUTH_OK 到底带不带前缀只能试 | 文档矛盾(静态确证);run.py 断言 AUTH_OK 前缀 |
| 11 | P§2.1 vs P§2.2 | `rid=0` 保留给"服务端主动帧(心跳/超时收尾/广播投递)" | PONG 声明"回填 PING 的 rid":服务端 PING 的 rid=0 → 回填 0 就落进保留值,无法与"无请求关联"区分;不回填又违反条款 | 心跳应答匹配语义不确定;实现若有 rid 校验,客户端 PONG 会被当噪声 | 文档矛盾(静态确证) |
| 12 | P§4.4 未读 | "未读 = max_seq − last_read_seq,**由客户端本地计算**" + "墓碑不占 seq、**不计入未读**" | 两句不可兼得:墓碑保留原 seq 且 ≤ max_seq,公式必然把它算进未读 | 撤回一条未读消息后,角标撤不掉(或前端私自改公式,与服务端 `max_seq` 语义漂移) | 文档矛盾(静态确证) |
| 13 | P§4.2 幂等 | 幂等窗口 **30 天**;"窗口外的重复按新消息处理" | 同一段又说 `client_msg_id` 是"会话内唯一索引"(无时间条件)→ 窗口外重用同 UUID 会被唯一键挡住,无法"按新消息处理" | outbox 超过 30 天续命后重发会拿到 DB 冲突而非新 seq | 文档矛盾(静态确证) |
| 14 | A§1.13 `my_role` | 取值 `owner\|admin\|member`,前端据此显隐"改名/加人/踢人" | 文档里**没有任何**把成员提升为群 `admin` 的路径(建群只写 owner/member,GRP_ADD 只加 member,管理端只读) | `admin` 是不可达枚举值;前端写了分支永远不亮,或后端私下有接口而文档没有 | 文档缺口(静态确证) |
| 15 | A§1.22 / A§2.1 / A§2.4 | 文件主键:initiate 返回 `file_id`;列表项是 `id`;hold 响应是 `file_id` | 同一个主键三种写法(实际是两种) | 客户端每个调用点都要写归一;`journeys.py` 自己就在 `out.get("file_id") or out.get("id")` | 文档矛盾(静态确证) |

### C. 单位 / 分页 / 状态码

| # | 文档条款 | 文档说什么 | 冲突/缺口 | 影响 | 状态 |
|---|---|---|---|---|---|
| 16 | A§0.7 vs A§1.25 | A§0.7 单位表:`devices.last_seen` = unix **秒**(A§1.2 示例 1760000000 也是秒) | A§1.25 admin 用户列表示例 `last_seen: 1792664199455`(毫秒),并写"时间字段出口一律毫秒";A§0.7 表没覆盖 admin 面 | 同一字段名两种单位;按 A§0.7 归一会差 1000 倍(显示 1970 年) | 文档矛盾(静态确证) |
| 17 | A§1.22 vs A§2.4 | `/files` 列表 `hold_until: 0`(单位未标) | hold 响应 `hold_until: 1790000000`(秒);列表里同一字段单位无定义 | 前端无法判断"是否仍被 hold" | 文档缺口(静态确证) |
| 18 | A§1.13 分页 | `/v1/convs` 用 `limit`+`offset`+`has_more`,排序 `updated_ts DESC` | 排序键是**可变**的(来新消息就变);翻页期间 offset 分页必然重复/跳过。而 `/files`、admin 面用 keyset `cursor`,`/changes` 用 `since_rev` | 会话多于一页时,前端翻页会漏群/重复群;四种分页风格要写四套 | 文档缺陷(静态确证) |
| 19 | A§1 vs A§0.3 | `/v1/*` 未知路由 404、方法不符 405,但**码都是** `ERR_BAD_REQUEST` | 400/404/405 同码;客户端不能用 `code` 区分"路由写错/参数错/方法错",只能看状态码 | 错误提示只能笼统"请求错误";重试策略也做不了细分 | 文档矛盾(静态确证) |
| 20 | A§1.1 | 核销响应 `user_id` "仅在本次新建账号时出现" | 同节又写 username/password 已必填、"只核销不建号"模式已移除 → 唯一合法路径**必然**新建 | 客户端不该把它当可选字段;文档措辞会导致前端写 `if user_id` 分支并以为能缺失 | 文档矛盾(静态确证);run.py 断言其存在 |
| 21 | P§2.1 vs E§2 | P§2.2③:"结构性非法(缺必填字段/类型不符)→ 拒帧回 ERR,MSG/REVOKE 类报文路径**断连**" | E§2 表:`ERR_BAD_REQUEST` 断连=**否**;E§6.1 又说超限帧可能直接断连不发码 | 客户端在"要不要重连"上无确定答案:同一个 ERR 可能连着断也可能不断 | 文档矛盾(静态确证);run.py 记录实际断连与否 |
| 22 | P§5.1 vs A§2.1 | initiate 响应:`{file_id, upload_url, chunks}` | A§2.1 才有 `chunk_size`/`chunk_total`;纯协议实现只能按默认 8MiB 自算片数,而服务端可改片长 | 自算片数与服务端不一致 → 末片边界错 → complete 覆盖/长度对账失败(`bad_chunks:[]` 无从修) | 文档缺口(静态确证) |
| 23 | P§2.3 head.attachments | 附件项 `{file_id,kind,name,mime,size,w?,h?,dur?,thumb_*?}` | `thumb_*` 是谁填、填 URL 还是状态、何时可读,文档没定义;`GET /files/{id}/thumb` 的鉴权/404 语义又在 A§2.7 | 前端拼附件卡片缺一半字段来源,只能先渲染占位 | 文档缺口(静态确证) |
| 24 | P§3.5 / A§1.6 / RUNBOOK | "口令以 argon2id 编码存储";RUNBOOK 有启停/备份/水位,但**没有"首个管理员怎么建"** | 从零部署后没有任何文档化路径签发第一个邀请码/第一个 admin;`journeys.py` 直接 `INSERT users(pass_hash=sha256(明文))` 才进得去,而 sha256 兼容从未写进文档 | 第三方客户端/自动化无法在"干净实例"上自举;安全上等于默认存在 sha256 弱哈希兼容路径而无人知晓 | 文档缺口(静态确证);run.py 首步即验证 |
| 25 | A§1.34 vs P§5.4 | 解散"消息与文件保留(审计/追溯用)",成员关系清空 | 附件下载鉴权依赖"会话成员"(P§5.4)→ 解散后原成员读历史附件失去授权;文档没定义"群已解散"的客户端语义 | 群从列表直接消失,本地缓存成孤岛;历史附件要么全 404,要么靠未文档化的例外 | 待首跑(run.py 记录实际码) |

### D. 已由文档自认但客户端仍需特殊处理

| # | 条款 | 内容 |
|---|---|---|
| 26 | E§6.2 | `ERR_QUOTA_EXCEEDED` 一码两义:HTTP=云盘配额,帧层=群成员 >50。同一客户端两条通道要按上下文解释 |
| 27 | A§0.4 | 未知 JSON 字段:`/v1/*` **拒绝**(400)、`/files` initiate **忽略**、complete 解析失败按空体处理。同一客户端两套序列化策略,且 complete 的静默失败会退化成"只用 initiate 声明值" |
| 28 | P§4.3 | 撤回授权 = 作者 120s 内 **或** 管理员不限时;但超窗与"非作者"同码 `ERR_SCOPE_DENIED`(E§2),客户端无法提示"超时了,只能找管理员" |
| 29 | P§2.3 GRP_ADD | `members` "总人数≤50" 与 A§1.14 建群"含自己后 ≤50" 两个口径;members 传裸 id 且**不含自己**,客户端加人前得自己算剩余名额(满了回 `ERR_QUOTA_EXCEEDED`,不是专用码) |

**共 25 条错位**(#1–#25):其中 24 条可由文档互证(静态确证,与实现无关),#25 由 run.py 实测回填;
另附 4 条文档已自认、但客户端仍必须特判的偏差(#26–#29)。最刺痛前端的 5 条是 #1/#2/#8/#12/#18。

## 二、最影响前端接入的 3 条

1. **#1 续期有两条互斥路径,协议文档只写了会自伤的那条**。照 `PROTOCOL §3.1` 用 `AUTH(method=access_token, token=refresh)` 续期,会因同 `device_id` 顶号把自己踢下线(`ERR_SESSION_SUPERSEDED`);真正无损的 `POST /v1/token/refresh` 只在 `API.md §1.21` 出现,协议正文完全没提。→ 建议:`PROTOCOL §3.1` 补一句"在线续期必须走 HTTP 续期端点,AUTH 续期仅用于重连"。
2. **#6/#7 群维度没有任何变更推送**。`NOTE.type=kp` 一边被 `GRP_ADD` 使用、一边标"二期";`rev` 只随编辑/撤回递增,改名/加人/踢人不 bump;服务端又"不推会话事件"。→ 前端无法做到"别人改了群名/拉了人,我这边自动更新",只能定时全量拉 `/v1/convs`。建议给 `rev` 扩到"任何会话元数据变更",或让 `kp` 正式进 v1。
3. **#3/#4 消息时间与编辑标记没有单一字段契约**。`PULL` 的消息元素按 MSG 表**没有时间字段**,`edited_at` 又在 `head` 与顶层两处;`/changes` 另用 `created_at/updated_at`。→ 同一份"消息对象"前端要写三套解析与三套单位判断。建议:MSG 表补 `msg_ts`(毫秒)+ 明确 `edited_at` 唯一位置(顶层),`head` 只放业务扩展。

> 次席:**#2 401 码不区分原因**,直接决定"静默续期 vs 强制重登"这条最敏感的 UX 分支。

## 三、覆盖范围与未覆盖

已覆盖(每步都有字段/状态码断言):邀请注册、密码登录、建群、发消息(含幂等)、在线投递、断线补拉(limit 分批恰好性)、编辑、撤回(墓碑形态/seq 不消耗)、已读 NOTE、分片上传/complete/下载/ETag、附件消息与会话成员下载、群改名(权限)、GRP_ADD/KICK/LEAVE、冻结(写入拒/编辑可/PULL 可)、解散(列表消失/码/PULL/附件可见性)、HTTP 续期 + refresh 重用全端吊销、若干错误码与断连行为。

未覆盖(超出"最小客户端"):yamux 隧道与 `STREAM_OPEN`/`DATA`(需要 node 端配合,#25 之类服务面契约未验)、WebDAV、L1 一次性码首用绑定(`proof`/cnf)、顶号(`ERR_SESSION_SUPERSEDED`)、管理端生命周期(停用/重置口令/踢线)、CORS/`/proxy`。

## 四、给文档维护者的最小修补建议(按性价比排序)

1. `PROTOCOL §3.1` 补 HTTP 续期入口与"禁止用 AUTH 续期在线会话"。
2. `MSG` 字段表补 `msg_ts`(u64 毫秒),并把 `edited_at`/`edit_count` 统一放消息顶层。
3. `rev` 语义扩到"会话任何元数据变更",并把 `NOTE(kp)` 正式纳入 v1,或在 `GRP_ADD` 行删掉 kp 承诺。
4. `AUTH_OK` 增加示例,明确 `user_id` 是否带 `user:` 前缀;或直接改成裸 id 与 HTTP 面统一。
5. `POST /files` 响应补 `chunk_total`(P§5.1),并统一文件主键名(建议全用 `file_id`)。
6. `A§0.7` 单位表补 admin 面 `last_seen`、`hold_until`、`created_at`。
7. `RUNBOOK` 增加"首个管理员 bootstrap"(一次性 `admin init` 或首启环境变量),并说明 sha256 兼容是否仍存在。
