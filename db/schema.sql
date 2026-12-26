-- ============================================================================
-- imtree 数据层 DDL —— 标准 SQL 部分(云节点主库;客户端本地库可复用)
--
-- 来源依据(产品定义只活在文档里,本文件不新增裁决,只把裁决翻译成 DDL):
--   docs/DESIGN.md   §7 数据模型(12 表骨架+判定点)、§3 三平面、§4 文件双模式、
--                    §6 安全模型(委托凭证/jti 黑名单/审计)、§8 已决事项表
--   docs/PARAMS.md   Q8 存储(SQLite WAL/PG 迁移触发点)、Q9 审计(哈希链/保留/
--                    安全事件不可静默删)、Q10 邀请(invites 字段/单事务核销/
--                    配额)、Q11 agent=L2 principal+scope 白名单+SVC_LIST、
--                    Q12 消息 schema(kind/attachments/墓碑;编辑已移除)、
--                    Q13 文件状态机(uploading|ready|linked|deleted、completed_at/
--                    initiated_at/hold、GC 判据、tombstone 30 天)、Q16 同步
--   docs/PROTOCOL.md §4 消息语义(seq/client_msg_id/head)、§5 文件与共享、§6 服务转发
--
-- SQLite 专有部分(FTS5 全文索引+触发器)隔离在 db/schema_fts5.sql,本文件不含
-- 任何 SQLite 方言(无 PRAGMA/无 AUTOINCREMENT/无 STRICT),以便按 PARAMS Q8
-- 的 5 个触发点迁移 PG。
--
-- 全局约定:
--   1. 时间列统一 INTEGER unixepoch 秒(跨库无歧义;消息排序只认 seq,时间戳仅
--      展示,DESIGN §8);迁 PG 可无损转 TIMESTAMPTZ。
--   2. 主键一律应用生成 TEXT id(UUID/ULID),不用自增 → 迁 PG 不动数据。
--   3. JSON 列(attachments/head/http_hints/detail)存 TEXT,不加 JSON CHECK
--      (json_valid 是 SQLite 专有);迁 PG 建议改 JSONB。
--   4. partial index(WHERE 子句)SQLite(≥3.8.0)与 PG 语法等价,本文件仅在
--      语义明确可移植处使用;两库等价,迁 PG 无需改写。
--   5. 布尔一律 INTEGER 0/1(避开 SQLite <3.23 无 TRUE/FALSE 关键字)。
--   6. FK + ON DELETE CASCADE 两库均支持;SQLite 需连接级 PRAGMA foreign_keys=ON
--      (属 SQLite 专有,不在本文件,由应用初始化设置)。
--   7. 业务数值上限(body ≤4000 rune、附件 ≤8、整条消息 ≤64KB、群 ≤50 人、
--      单文件 ≤100MB、配额、限速、邀请配额/周限)全部应用层校验,DDL 不背;
--      DDL 只背"结构不变量"(枚举白名单、唯一性、主键)。
--   8. messages 表不加 WITHOUT ROWID:rowid 是 schema_fts5.sql external-content
--      的联接键,两文件必须配套。
--   9. schema_version 表为本子代理添加的最小迁移簿(文档未裁决,无既有裁决可
--      偏离;主会话如认为多余可删,已在最终答复中申报)。
--  10. 骨架未给的簿记列(created_at/joined_at/linked_at 等 unixepoch 时间戳)
--      按"每表可追溯"惯例补齐;均为附加列,不改变任何裁决语义,扩展列的逐条
--      依据写在各表头注释,超出文档的软性添加在文件末尾"申报区"集中列出。
--
-- 未建表说明(避免发明,裁决未要求落库):UDP 4-tuple 伪连接表、presence/
-- typing(内存,DESIGN §7)、限速计数(内存/Redis)、缩略图(目录 <DataDir>/
-- thumbs/ + 终态标记文件承载,Q12;files.thumbs_info 仅预留 blurhash 位)、
-- jti 黑名单:委托凭证行由 grants.revoked 承载(短时效自愈,Q11/§6);L2 会话
-- 凭证的 jti 簿记现由 auth 包在运行期建 issued_tokens/l1_codes 承载,尚未收编
-- 进本文件(2026-10-17 复核,见申报区 A10)——「12 表」口径按 A10 收敛。
-- ============================================================================

-- ----------------------------------------------------------------------------
-- users —— 骨架 DESIGN §7(id,name,pass_hash)。
-- 扩展依据:§8 邀请制+管理员发码 → role(Q10 新账户默认无签发权,仅管理员);
-- §4 云盘"每用户配额" + Q14 默认 2G/人 → quota_bytes。
-- ----------------------------------------------------------------------------
CREATE TABLE users (
  id           TEXT PRIMARY KEY,               -- 应用生成 UUID/ULID
  name         TEXT NOT NULL,                  -- 展示名;**唯一**(ux_users_name,2026-10-21 G-17 拍板:重名建号 409、存量重名拒绝启动)
  email        TEXT,                           -- 可空;规范小写
  pass_hash    TEXT NOT NULL,                  -- argon2id/bcrypt 编码串,格式由应用约定
  role         TEXT NOT NULL DEFAULT 'member'
               CHECK (role IN ('admin','member')),
  quota_bytes  INTEGER,                        -- 云盘配额(字节);NULL=用全局默认(Q14)
  disabled     INTEGER NOT NULL DEFAULT 0
               CHECK (disabled IN (0,1)),      -- 1=停用(拒绝登录/续期;凭证与设备同时撤销)
  disabled_at  INTEGER,                        -- 停用时刻(unixepoch 秒);NULL=未停用
  created_at   INTEGER NOT NULL                -- unixepoch 秒
);
-- 用户名唯一(2026-10-21 拍板,G-17):登录按 name 查用户,重名即歧义登录。
-- 存量库由 store.migrateUsersNameUnique 补建(遇重名会拒绝启动并点名,先改名再启)。
CREATE UNIQUE INDEX ux_users_name ON users(name);
CREATE UNIQUE INDEX ux_users_email ON users(email) WHERE email IS NOT NULL AND email <> '';

-- ----------------------------------------------------------------------------
-- devices —— 骨架 DESIGN §7(id,user_id,token_hash,last_seen,ua)。
-- 扩展依据:PARAMS 凭证与 PKI(refresh 轮换即旧失效;旧 refresh 重用=泄露信号→
-- 吊销该用户全部会话;改密/登出/管理员吊销 → token_hash 删除)、DESIGN §6
-- 委托凭证"首次使用绑定客户端临时公钥"(cnf,DPoP 式)、Q11 agent 首用绑密钥、
-- Q12 缩略图不计设备——本表只承载:绑定公钥+吊销位。
-- ----------------------------------------------------------------------------
CREATE TABLE devices (
  id                 TEXT NOT NULL,
  user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash         TEXT,                    -- refresh token 哈希;吊销现行实现=置空串
                                              -- (auth: UPDATE token_hash=''),NULL/'' 均=无活跃凭证
  bound_pubkey       TEXT,                    -- 首用绑定的临时公钥(cnf);NULL=未首用
  bound_at           INTEGER,                 -- 首用绑定时间
  refresh_rotated_at INTEGER,                 -- 最近一次 refresh 轮换(重用检测辅助)
  revoked            INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
  last_seen          INTEGER,
  ua                 TEXT,                    -- 客户端 UA/标识
  created_at         INTEGER NOT NULL,
  PRIMARY KEY (user_id, id)
);
CREATE INDEX idx_devices_user ON devices(user_id);
CREATE INDEX idx_devices_token ON devices(token_hash);  -- 按 token 反查会话(jti 吊销路径)

-- ----------------------------------------------------------------------------
-- conversations —— 骨架 DESIGN §7(id,type[p2p|grp],seq)。
-- seq=会话内已分配的最大 seq,事务内递增(§7 判定点:补拉空洞检测、未读、
-- 回执游标三路共用这一个真相)。群上限 50 人=应用层(§8)。
--
-- rev = 会话级**变更计数**(第三批需求 #2 方案 A,2026-10-23):
--   产品无推送、客户端离线是常态;PULL 按 since_seq 只补「新增」,而编辑/撤回
--   是原地改写旧 seq、不产生新 seq —— 离线期间别人编辑/撤回了已拉过的消息,
--   重连补拉得到 0 条,本地永远保留原文。故用单调计数 rev 当「变更游标」:
--     · 每次**原地变更**(编辑/撤回)在写事务内 rev = rev + 1,并把该值写回被改
--       的那一行 messages.rev(行级标记 = 我上次是在哪一代被改的);
--     · 新消息插队**不** bump rev(新增已由 seq 覆盖,避免双重游标互相追尾);
--     · 不依赖时钟(created_at/edited_at 都是调用方传入的时间戳,可回拨)。
--   客户端上报 since_rev,服务端回 rev > since_rev 的行 + 当前 rev(见
--   store.ListChangesSince)。rev 只增不减,删会话随 CASCADE 一并消失。
--   rev 非负由应用维护(不加 CHECK,存量库 ALTER 补列时保持最小变更面)。
-- ----------------------------------------------------------------------------
CREATE TABLE conversations (
  id         TEXT PRIMARY KEY,
  type       TEXT NOT NULL CHECK (type IN ('p2p','grp')),
  seq        INTEGER NOT NULL DEFAULT 0 CHECK (seq >= 0),  -- seq 从 1 起分配
  rev        INTEGER NOT NULL DEFAULT 0,               -- 会话级变更计数(见上)
  name       TEXT,                                     -- 群名(G-4):NULL/空=未命名;仅 grp 有意义
  created_by TEXT REFERENCES users(id),
  frozen       INTEGER NOT NULL DEFAULT 0
               CHECK (frozen IN (0,1)),          -- 1=管理员冻结(只读:不发新消息/不改成员/不改名)
  frozen_at    INTEGER,                          -- 冻结时刻(unixepoch 秒)
  frozen_by    TEXT,                             -- 执行冻结的管理员(裸 uid)
  dissolved_at INTEGER,                          -- 解散时刻;非 NULL=群已解散(成员关系已清空)
  dissolved_by TEXT,                             -- 执行解散的群主(裸 uid)
  created_at INTEGER NOT NULL
);

-- ----------------------------------------------------------------------------
-- conversation_members —— 骨架 DESIGN §7(conv_id,user_id,role,last_read_seq)。
-- last_read_seq 按用户存(PROTOCOL §4"游标按用户存,设备级增量按各自 since_seq"),
-- 消费:未读数、对方"已读"(DESIGN §7 判定点)。
-- ----------------------------------------------------------------------------
CREATE TABLE conversation_members (
  conv_id       TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role          TEXT NOT NULL DEFAULT 'member'
                CHECK (role IN ('owner','admin','member')),
  last_read_seq INTEGER NOT NULL DEFAULT 0 CHECK (last_read_seq >= 0),
  joined_at     INTEGER NOT NULL,
  PRIMARY KEY (conv_id, user_id)
);
CREATE INDEX idx_members_user ON conversation_members(user_id);  -- 反向查"我的会话列表"

-- ----------------------------------------------------------------------------
-- messages —— 骨架 DESIGN §7(conv_id,seq,sender_id,client_msg_id,body,head)
-- + PK(conv_id,seq);扩展依据 PARAMS Q12 / PROTOCOL §4:
--   kind: text|image|file|audio|video|revoke(编辑已移除;CHECK 保留 edit 兼容旧库)
--   attachments: JSON 数组 [{file_id,kind,name,mime,size,w?,h?,dur?,thumb_*?}]
--   消息不可编辑(2026-12-24 拍板):发送后仅可撤回;edited_at/edit_count 列
--   保留为历史兼容(新行恒 NULL/0)
--   撤回 = 原地 kind='revoke' + 清空 body/attachments,**保留 seq 墓碑行,
--          禁止物理删行**(否则补拉空洞检测/游标全崩)→ 应用层禁止 DELETE,
--          DDL 无法强制禁删,在 FTS 触发器里体现为"墓碑不进索引"
--   created_at: §8 时间戳以服务器为准,仅展示/按时间归档(Q16 全量档按时间分页)
--   rev/updated_at(第三批需求 #2 方案 A):行级变更标记。
--     rev=0 → 从未变更;>0 → 该行最近一次原地变更所对应的会话 rev 代次。
--     updated_at=最近一次撤回的毫秒时刻(NULL=从未变更)。
--   新消息插入不写这两列(取默认 0/NULL),变更只由 RevokeMessage 触发。
-- 应用层校验(不背进 DDL):body ≤4000 rune、整条落库 ≤64KB、附件 ≤8。
-- ----------------------------------------------------------------------------
CREATE TABLE messages (
  conv_id       TEXT    NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  seq           INTEGER NOT NULL CHECK (seq >= 1),
  sender_id     TEXT    REFERENCES users(id),      -- NULL=系统消息(邀请核销通知等未裁决,预留位申报)
  client_msg_id TEXT,                              -- 客户端 UUID;幂等键
  kind          TEXT    NOT NULL DEFAULT 'text'
                CHECK (kind IN ('text','image','file','audio','video','edit','revoke')),
  body          TEXT,                              -- revoke 墓碑置 NULL/'';≤4000 rune 应用层
  attachments   TEXT,                              -- JSON 数组或 NULL;≤8 项应用层
  head          TEXT,                              -- JSON:replace/del 位 + reply/mentions 预留(§8)
  edited_at     INTEGER,                           -- 历史兼容(编辑已移除,新行恒 NULL)
  edit_count    INTEGER NOT NULL DEFAULT 0 CHECK (edit_count >= 0),  -- 历史兼容(恒 0)
  rev           INTEGER NOT NULL DEFAULT 0,         -- 行级变更标记:最近一次变更的会话 rev 代次
  updated_at    INTEGER,                           -- 最近一次撤回毫秒时刻,NULL=从未变更
  created_at    INTEGER NOT NULL,
  PRIMARY KEY (conv_id, seq)
);
-- client_msg_id 幂等(§7 判定点):判定口径是「30 天窗」而非永久唯一(§8 幂等
-- 窗口),故这里必须是**普通(非唯一)索引**——只服务窗内探测:
--   SELECT seq FROM messages WHERE conv_id=? AND client_msg_id=?
--     AND created_at >= now-30d ORDER BY seq DESC LIMIT 1
-- 幂等裁决在单写事务内「先查窗内再插」(store.InsertMessage /
-- store.AttachFilesToMessage),单 writer 串行化即无竞态,不依赖 UNIQUE 约束。
-- 命名用 ix_(非 ux_):存量库由 store.migrateIdempotencyWindow 执行
-- DROP ux_messages_client_msg + CREATE ix_messages_client_msg;新库在此直接建
-- ix_,迁移对该库是幂等空操作。唯一约束会误拒「窗口外同 cmid 再次插入」,
-- 不得回退为 UNIQUE(2026-10-17 schema 收口,见 docs/schema-review-20261017.md)。
CREATE INDEX ix_messages_client_msg ON messages(conv_id, client_msg_id);
CREATE INDEX idx_messages_sender ON messages(sender_id, conv_id, seq);
-- rev 增量补拉支撑(第三批需求 #2 方案 A,store.ListChangesSince):
--   WHERE conv_id=? AND rev>? ORDER BY rev ASC —— 覆盖索引扫,免全表按会话过滤。
-- 存量库由 store.migrateChangeRev 以 CREATE INDEX IF NOT EXISTS 补建。
CREATE INDEX ix_messages_rev ON messages(conv_id, rev);

-- ----------------------------------------------------------------------------
-- files —— 骨架 DESIGN §7(id,owner_id,conv_id,size,sha256,path,status)。
-- 状态机(PARAMS Q13):uploading → ready → linked,deleted;
--   ready→linked 置位与 messages INSERT 同一 SQLite 事务(单库红利)。
-- GC 判据(Q13): (ready ∧ 引用 0 ∧ completed_at 超 48h)
--               ∨ (uploading ∧ initiated_at 超 24h);分片(session)先删。
--   → 用 idx_files_gc_ready / idx_files_gc_uploading 支撑扫描。
-- hold/outbox 续命(Q13):POST /files/{id}/hold 或 initiate 带 expect_message=true,
--   hold=30 天(对齐幂等窗)→ hold_until(=置位时刻+30d);到期应用自动回 ready;
--   用户可主动 release(hold_until 直接置 NULL)。
-- 删除先 tombstone 30 天再物理删(Q13)→ deleted_at。
-- 引用计数:ref_count(消息 attachments 挂接 +1、墓碑/删除 -1,应用层维护;
--   "引用 0"是 GC 判据的硬条件,故落列而非每次扫 messages)。
-- 缩略图(Q12):服务端 complete 后异步生成,仅 image/jpeg|png|gif 一期,
--   256/1024 两档 JPEG(近邻缩放),产物 thumbs/<file_id>_<size>.jpg,
--   终态标记 thumbs/<file_id>.none|.failed;解码前按头部宽高限 8192/32M 像素
--   (防解压炸弹)。配额:派生产物不计入用户 2G(只结算主对象 size),
--   生成前查一次磁盘水位(Q14)。
--   ★ thumb_status / thumbs_info 两列当前无写路径(预留):运行期状态由
--   产物+标记推导 ready/none/failed/generating,见 internal/files/thumbs.go。
-- 单文件默认上限 100MB(§4/§8)= initiate 时应用层校验,DDL 不背。
-- ----------------------------------------------------------------------------
CREATE TABLE files (
  id             TEXT PRIMARY KEY,
  owner_id       TEXT NOT NULL REFERENCES users(id),
  conv_id        TEXT,                           -- NULL=私有区/未挂接;挂接后置目标会话
  name           TEXT NOT NULL,
  size           INTEGER NOT NULL CHECK (size >= 0),
  sha256         TEXT NOT NULL,                  -- initiate 时声明,complete 时实测校验
  path           TEXT NOT NULL,                  -- 存储相对路径(blobs/<id> 等,布局由应用约定)
  mime           TEXT,
  chunk_size     INTEGER NOT NULL DEFAULT 0 CHECK (chunk_size >= 0),
                 -- 上传会话片长(字节,0=用配置 Files.ChunkSizeBytes,Q4)。
                 -- 审计 H-2:POST /files 允许请求更小片,片长是会话契约的一部分,
                 -- 必须落库;否则 putChunk/complete 按配置重算上界,自定义片长上传
                 -- 永远越界(契约违约)。存量库由 store.migrateFilesChunkSize 补列。
  status         TEXT NOT NULL DEFAULT 'uploading'
                 CHECK (status IN ('uploading','ready','linked','deleted')),
  initiated_at   INTEGER NOT NULL,               -- initiate 时间(uploading 超 24h GC 判据)
  completed_at   INTEGER,                        -- complete 校验通过时间(ready 超 48h GC 判据)
  linked_at      INTEGER,                        -- ready→linked 同事务时写入
  hold_until     INTEGER,                        -- outbox 续命到期时刻(Q13,30 天)
  hold_reason    TEXT
                 CHECK (hold_reason IS NULL OR hold_reason IN ('expect_message','manual')),
  ref_count      INTEGER NOT NULL DEFAULT 0 CHECK (ref_count >= 0),  -- GC"引用 0"判据
  pinned         INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0,1)), -- 1=个人云盘常驻(豁免 ready∧ref_count=0 的 48h GC)
  deleted_at     INTEGER,                        -- tombstone 起点(30 天后物理删,Q13)
  thumb_status   TEXT
                 CHECK (thumb_status IS NULL OR thumb_status IN ('pending','done','failed','skipped')),
                 -- ★预留列(无写路径,DDL 枚举未启用):运行期状态由
                 -- thumbs/<id>_<size>.jpg + <id>.none|.failed 推导为
                 -- ready/none/failed/generating,不落本列(见 internal/files/thumbs.go)。
  thumbs_info    TEXT,                           -- ★预留列(无写路径):档位/blurhash JSON 位,一期不用
  created_at     INTEGER NOT NULL
);
CREATE INDEX idx_files_owner ON files(owner_id, status);      -- 配额结算(求和非 deleted 大小)
CREATE INDEX idx_files_conv  ON files(conv_id, status) WHERE conv_id IS NOT NULL;
CREATE INDEX idx_files_gc_ready ON files(status, completed_at, ref_count);   -- GC 判据 A
CREATE INDEX idx_files_gc_ready_pin ON files(status, pinned, completed_at, ref_count); -- GC 判据 A(含云盘常驻)
CREATE INDEX idx_files_gc_uploading ON files(status, initiated_at);          -- GC 判据 B
CREATE INDEX idx_files_tombstone ON files(status, deleted_at);               -- tombstone 到期物理删扫描

-- ----------------------------------------------------------------------------
-- file_chunks —— 骨架 DESIGN §7(file_id,idx,size,hash)。
-- 分片 8MB/片、每上传并发 2-4 片(Q4);"分片(session)先删"(Q13 GC 顺序)——
-- 应用层先删 chunks 行再删 files 行/块文件。
-- ----------------------------------------------------------------------------
CREATE TABLE file_chunks (
  file_id TEXT NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  idx     INTEGER NOT NULL CHECK (idx >= 0),
  size    INTEGER NOT NULL CHECK (size >= 0),
  hash    TEXT NOT NULL,                         -- 该片 sha256
  received_at INTEGER,                            -- NULL=未收到(断点续传缺口)
  PRIMARY KEY (file_id, idx)
);
CREATE INDEX idx_chunks_missing ON file_chunks(file_id, received_at);  -- complete 前查缺口

-- ----------------------------------------------------------------------------
-- nodes —— 骨架 DESIGN §7(id,name,addr,tunnel_status,pubkey)。
-- 扩展依据:§3 云节点(树根)与局域网资源节点、节点证书云端签发(§6)、Q5 资源
-- 节点上报 LAN 私网地址(同网直传防 hairpin 回环)、§7 判定点"资源→节点定位"。
-- 2026-12-24 应用自助节点:v18 增 enrollment_source(默认 static)/enrolled_by/
-- revoked_at/revoked_by/lan_cert_*(软吊销保留墓碑,禁止物理删行)。
-- ----------------------------------------------------------------------------
CREATE TABLE nodes (
  id             TEXT PRIMARY KEY,
  name           TEXT NOT NULL,
  addr           TEXT,                           -- 公网可达地址(节点自报)
  lan_addr       TEXT,                           -- [兼容保留] 旧全局 LAN 地址;三段式直传
                                                 -- 候选现按**服务粒度**由节点通告(SVCLan),
                                                 -- 本列不进 SVC_LIST,per-service LAN 地址
                                                 -- 尚无落库列(见申报区 A12)
  type           TEXT NOT NULL DEFAULT 'lan'
                 CHECK (type IN ('cloud','lan')), -- 树根=cloud(全库至多一条,见下方唯一索引)
  tunnel_status  TEXT NOT NULL DEFAULT 'down'
                 CHECK (tunnel_status IN ('up','down')),  -- 出站长连接状态(心跳维护)
  pubkey         TEXT NOT NULL,                  -- 节点证书公钥(Ed25519,PKI 节)
  cert_serial    TEXT,                           -- 云端签发叶证书序列号(397 天,到期前 30 天换发)
  cert_expires_at INTEGER,                       -- 到期即吊销(不做 CRL,节点吊销=主动不续签)
  owner_id       TEXT REFERENCES users(id),      -- 节点资源属主(真实账号;SVC_REG.owner 解析落库,非节点账号)
  enrollment_source TEXT NOT NULL DEFAULT 'static'
                 CHECK (enrollment_source IN ('static','self')), -- static=预置/运维签发;self=用户自助注册
  enrolled_by    TEXT REFERENCES users(id),      -- 自助注册者(users.id,绑定账号)
  revoked_at     INTEGER,                        -- 软吊销时刻(unixepoch 秒);NULL=未吊销
  revoked_by     TEXT REFERENCES users(id),      -- 吊销执行者(users.id)
  lan_cert_serial TEXT,                          -- LAN 服务端叶证书序列号(可选;ServerAuth-only)
  lan_cert_expires_at INTEGER,                   -- LAN 叶证书到期(unixepoch 秒)
  last_seen      INTEGER,
  created_at     INTEGER NOT NULL
);
CREATE INDEX idx_nodes_status ON nodes(tunnel_status);       -- SVC_LIST 的 online 字段来源(Q11)
CREATE INDEX idx_nodes_owner_enroll ON nodes(enrolled_by, revoked_at);  -- 自助节点配额/属主列表
CREATE INDEX idx_nodes_cert_serial ON nodes(cert_serial) WHERE cert_serial IS NOT NULL;  -- 证书序列号反查
-- 树根唯一:type='cloud' 全库至多一条是结构不变量(上文注释),由 DDL 兜底而非
-- 只靠应用层保证;partial unique index 两库语法等价(文件头约定 4)。
CREATE UNIQUE INDEX ux_nodes_single_cloud ON nodes(type) WHERE type='cloud';

-- ----------------------------------------------------------------------------
-- shares —— 骨架 DESIGN §7(id,node_id,name,path,mode[dir|cloud],bind_conv)。
-- 两类实体(§3/§4/§5):node_id 非空=局域网共享目录(WebDAV 流经,ACL=会话/群组);
-- node_id 空 + file_id 非空=云盘共享链接(gateway 直出,不流经节点);二者恰居其一
-- → 互斥 CHECK。bind_conv 空=未挂载(不向任何会话宣告,SVC_LIST 只发 bind_conv 非空
-- 项;bind_conv 语义是 ACL 而非开关)。WebDAV 仅 Class 1+Range+ETag,无锁列(§8)。
-- ----------------------------------------------------------------------------
CREATE TABLE shares (
  id         TEXT PRIMARY KEY,
  node_id    TEXT REFERENCES nodes(id) ON DELETE CASCADE,    -- 共享目录:所在资源节点
  file_id    TEXT REFERENCES files(id) ON DELETE SET NULL,   -- 云盘共享:指向文件
  name       TEXT NOT NULL,                                  -- 挂载发现展示名
  path       TEXT,                                           -- 节点上宿主路径(云盘共享=NULL)
  mode       TEXT NOT NULL CHECK (mode IN ('dir','cloud')),
  bind_conv  TEXT REFERENCES conversations(id) ON DELETE SET NULL,  -- NULL=未挂载;ACL=此会话(删除会话只清绑定)
  public     INTEGER NOT NULL DEFAULT 1 CHECK (public IN (0,1)),    -- 1=未挂载时对全体可见(旧语义);一旦显式绑定/解绑/解散→0(只认授权)
  owner_id   TEXT REFERENCES users(id),                      -- 共享创建者(审计/回收)
  created_at INTEGER NOT NULL,
  CHECK ((node_id IS NULL) <> (file_id IS NULL)),            -- 恰居其一:node_id 与 file_id
  CHECK ((mode = 'dir'  AND node_id IS NOT NULL)
     OR  (mode = 'cloud' AND file_id IS NOT NULL))           -- mode 与实体一致
);
CREATE INDEX idx_shares_bindconv ON shares(bind_conv);       -- 挂载发现:按会话列举
CREATE INDEX idx_shares_node ON shares(node_id) WHERE node_id IS NOT NULL;

-- ----------------------------------------------------------------------------
-- services —— 骨架 DESIGN §7(id,node_id,name,proto[tcp|udp|http],local_addr,bind_conv)。
-- 扩展依据:§6 服务转发、Q11 SVC_LIST(原则"id 稳定 name 可弃"→ id 直接取
-- 主键=注册即冻结;机器执行字段 spec 区缺省=最安全;描述字段永不参与鉴权)。
-- proto 增 'ws'=HTTP/2 网页服务经隧道透传 WS 升级(见最终答复申报项,如需收敛可并
-- 入 http)。local_addr 禁 localhost/link-local/多播/广播(Q6)=应用层注册校验。
-- ----------------------------------------------------------------------------
CREATE TABLE services (
  id              TEXT PRIMARY KEY,             -- 稳定 id(注册即冻结;SVC_LIST 同名复用)
  node_id         TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  name            TEXT,                         -- 可弃展示名(SVC_LIST.name)
  proto           TEXT NOT NULL CHECK (proto IN ('tcp','udp','http','ws')),
  local_addr      TEXT NOT NULL,                -- 节点局域网监听地址:port
  bind_conv       TEXT REFERENCES conversations(id) ON DELETE SET NULL,  -- 会话删除只清绑定,不删服务(2026-11-12)
  required_scope  TEXT NOT NULL DEFAULT 'svc:connect'
                  CHECK (required_scope IN ('svc:connect')),  -- 白名单校验拒未知(Q11);禁 admin:*
  access          TEXT NOT NULL DEFAULT 'auth'
                  CHECK (access IN ('auth','public')),        -- 缺省=最安全(SVC_LIST.access)
  http_hints      TEXT,                         -- JSON(SVC_LIST.http_hints?,仅 proto=http/ws)
  direct_hint     TEXT NOT NULL DEFAULT 'auto'
                  CHECK (direct_hint IN ('auto','lan','relay')), -- SVC_LIST.direct_hint
  rps_limit       INTEGER,                      -- 预留 SVC_LIST.limits.rps(NULL=最安全)
  conns_limit     INTEGER,                      -- 预留 SVC_LIST.limits.conns
  desc            TEXT,                         -- 纯展示,永不参与鉴权(Q11)
  registered_by   TEXT REFERENCES users(id),    -- 注册/摘除者(§9 审计:节点注册摘除必录)
  registered_at   INTEGER NOT NULL,
  removed_at      INTEGER                       -- NULL=活跃;软摘除保留稳定 id 位
);
CREATE UNIQUE INDEX ux_services_node_addr ON services(node_id, proto, local_addr)
  WHERE removed_at IS NULL AND local_addr <> ''; -- 同节点同协议端口去重;空串=地址未知,不参与去重
CREATE INDEX idx_services_bindconv ON services(bind_conv) WHERE removed_at IS NULL;  -- ACL 随会话
CREATE INDEX idx_services_node ON services(node_id) WHERE removed_at IS NULL;        -- SVC_REG/发现按节点

-- ----------------------------------------------------------------------------
-- grants —— 骨架 DESIGN §7(id,principal,resource,perm,exp,jti)。
-- 扩展依据:§6 委托凭证(签名+首用绑定+可撤销 jti 黑名单)、Q11 agent=L2 的
-- principal 类型(signed(user, agent_id, scope, exp, jti, cnf)),scope 白名单
-- {svc:connect,msg:send,file:read,file:write,dav:mount},禁 admin:*;agent TTL≤1h。
-- principal 三形态:
--   'user:<id>'   自然人直授(Q11 审计 actor=`user:<id>`)
--   'agent:<id>'  L2 agent 主体(Q11;审计 actor=`agent:<id>`)
--   'conv:<id>'   会话型主体 = §8「服务转发到群/会话」(2026-10-17 拍板):该会话
--                 **全体成员**可用;**成员资格在判定时动态求值**(EXISTS
--                 conversation_members),入群即生效/退群即失效,授权行本身不随
--                 成员变动改写,持久至签发者撤销。行内不展开成员名单=单真相。
-- resource: 'svc:<service_id>' | 'share:<share_id>' | 'file:<file_id>' | 'conv:<id>'
--   (命名空间由应用统一;§7 判定点"grants 验签→挂载/下载/服务连接放行")。
-- 本表存的是**授权行**,不是凭证本体:签名/格式/首用绑定验签在 auth 层
-- (issued_tokens + cnf proof)完成;此处"验签"落地为一行判定——
-- 未撤销 ∧ 未过期 ∧ 设备相符(cnf)。消费路径:STREAM_OPEN → 网关 CheckGrant
-- (PROTOCOL §6,当前唯一接通的 perm='svc:connect');下载鉴权=grant+会话成员(§5)。
-- ----------------------------------------------------------------------------
CREATE TABLE grants (
  id         TEXT PRIMARY KEY,
  principal  TEXT NOT NULL,                     -- user:<id> / agent:<id> / conv:<id>(三形态,见上)
  resource   TEXT NOT NULL,                     -- 资源标识(svc:/share:/file:/conv:)
  perm       TEXT NOT NULL
             CHECK (perm IN ('svc:connect','svc:forward','msg:send','file:read','file:write','dav:mount')),
             -- Q11 scope 白名单,DDL 级硬约束,拒未知
  exp        INTEGER NOT NULL,                  --  unixepoch;L1 15min~2h,agent≤1h
  jti        TEXT NOT NULL,                     -- 凭证唯一 id(撤销黑名单键)
  issued_by  TEXT REFERENCES users(id),         -- 签发者(网页控制面发口令)
  cnf_pubkey TEXT,                              -- 首用绑定的客户端临时公钥(§6/DPoP 式)
  kind       TEXT NOT NULL DEFAULT 'token'
             CHECK (kind IN ('token','acl')),  -- token=短时凭证;jti 唯一;acl=长期策略行(exp=0 不过期)
  revoked    INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),  -- jti 黑名单落列(短时效自愈)
  revoked_at INTEGER,
  revoked_reason TEXT,                          -- grant_revoke 原因:'conv_dissolved'/'owner_revoke'/NULL
  issued_at  INTEGER NOT NULL,
  UNIQUE (jti)
);
CREATE INDEX idx_grants_expiry ON grants(exp);              -- 过期清扫(黑名单有界,§6)
CREATE INDEX idx_grants_principal ON grants(principal, perm, exp);  -- 放行校验主查询
CREATE INDEX idx_grants_resource ON grants(resource, perm);          -- 资源侧回收
-- 「我签发的」视图(GET /v1/grants,含 conv: 行以支持签发者撤销)此前无支撑索引,
-- 走全表扫 + 排序(2026-10-17 复核补,只增)。
CREATE INDEX idx_grants_issued_by ON grants(issued_by, exp);

-- ----------------------------------------------------------------------------
-- temp_shares / temp_sessions —— 临时服务转发（独立于 grants，访客不写 grants）
-- 一次性 ticket 只存 hash；一次分享可签发一个短时会话（浏览器 cookie 或 App
-- agent 身份）。授权由 TempForwardAuthorizer 校验，访问 `/proxy` 走内存缓存。
-- ----------------------------------------------------------------------------
CREATE TABLE temp_shares (
  id                    TEXT PRIMARY KEY,
  issuer_user_id        TEXT NOT NULL,
  service_owner_user_id TEXT NOT NULL,
  service_id            TEXT NOT NULL,
  ticket_hash           TEXT NOT NULL UNIQUE,
  mode                  TEXT NOT NULL CHECK (mode IN ('browser','app','both')),
  forward_grant_id      TEXT,
  expires_at            INTEGER NOT NULL,
  max_uses              INTEGER NOT NULL DEFAULT 1,
  used_count            INTEGER NOT NULL DEFAULT 0,
  revoked               INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
  revoked_at            INTEGER,
  revoked_by            TEXT,
  revoked_reason        TEXT,
  created_at            INTEGER NOT NULL,
  last_used_at          INTEGER
);
CREATE INDEX ix_temp_shares_issuer ON temp_shares(issuer_user_id, expires_at);
CREATE INDEX ix_temp_shares_service ON temp_shares(service_id, expires_at);
CREATE INDEX ix_temp_shares_grant ON temp_shares(forward_grant_id);
CREATE TABLE temp_sessions (
  id           TEXT PRIMARY KEY,
  share_id     TEXT NOT NULL REFERENCES temp_shares(id) ON DELETE CASCADE,
  kind         TEXT NOT NULL CHECK (kind IN ('browser','app')),
  token_hash   TEXT UNIQUE,
  agent_id     TEXT UNIQUE,
  expires_at   INTEGER NOT NULL,
  revoked      INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
  revoked_at   INTEGER,
  created_at   INTEGER NOT NULL,
  last_seen_at INTEGER
);
CREATE INDEX ix_temp_sessions_share ON temp_sessions(share_id);

-- ----------------------------------------------------------------------------
-- invites —— PARAMS Q10 逐字段(DESIGN §7 未列;§8"管理员发邀请码":
-- 本表按任务书"若 DESIGN 未列 invites 以 PARAMS 为准"建之)。
-- 核销单事务:UPDATE … SET status='redeemed' WHERE status='pending' AND
-- use_count<max_uses,affected=0 即失败(防并发双花)→ 该 UPDATE 走 PK/部分索引。
-- 码只存哈希(code_hash,明文不落库);expires_at 默认 7d。
-- ----------------------------------------------------------------------------
CREATE TABLE invites (
  id          TEXT PRIMARY KEY,
  code_hash   TEXT NOT NULL,                    -- 邀请码哈希(明文只出现在二维码/文本)
  issuer      TEXT NOT NULL REFERENCES users(id),           -- 仅管理员(role=admin 应用层校验)
  max_uses    INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1),
  use_count   INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),
  expires_at  INTEGER NOT NULL,                 -- 创建 +7d(Q10)
  status      TEXT NOT NULL DEFAULT 'pending'
              CHECK (status IN ('pending','redeemed','expired','revoked')),
  redeemed_by TEXT REFERENCES users(id),        -- 核销产生的新用户
  redeemed_at INTEGER,                          -- 核销时刻(unixepoch 秒);管理端邀请列表用
  created_at  INTEGER NOT NULL,
  note        TEXT,                             -- 签发备注(审计/追溯)
  UNIQUE (code_hash)
);
CREATE INDEX idx_invites_status_expiry ON invites(status, expires_at);  -- 过期清扫+待用查询
CREATE INDEX idx_invites_issuer ON invites(issuer, created_at);         -- 每邀请人每周配额 5-10(Q10)

-- ----------------------------------------------------------------------------
-- audit_log —— 骨架 DESIGN §7(id,ts,actor,action,target) + PARAMS Q9 扩展:
-- seq / prev_hash / entry_hash(SHA-256 哈希链,tamper-evident;链头周期签名存
-- 独立文件,不宣称 tamper-proof——故本表是 append-only,撤销/修订不存在)。
-- 分级必录(Q9):登录失败/grant 签发撤销/邀请码核销/管理员操作/节点注册摘除;
-- STREAM_OPEN 必录但精简;不录 DATA 内容(哑管道)。
-- 安全事件不可静默删(Q9):is_security_event + 硬 CHECK——deleted 状态仅允许
-- 非安全事件(轮转删除由应用执行,此 CHECK 在 DDL 层兜底"绝不静默删安全事件")。
-- 保留:热表 180 天(应用自管轮转)→ 归档 gzip JSONL;本表只承载热层。
-- ----------------------------------------------------------------------------
CREATE TABLE audit_log (
  id              TEXT PRIMARY KEY,             -- 应用生成 id(事件 uuid)
  seq             INTEGER NOT NULL UNIQUE CHECK (seq >= 1),  -- 全库单调递增链序(Q9)
  ts              INTEGER NOT NULL,
  actor           TEXT NOT NULL,                -- 'user:<id>'/'agent:<id>'/'system'/'ip:<addr>'(登录失败无主体时,Q11 actor 语义)
  action          TEXT NOT NULL,                -- 事件码(login_fail/grant_issue/grant_revoke/
                                                -- invite_redeem/admin_op/node_register/node_remove/
                                                -- node_enroll/node_renew/node_revoke/
                                                -- stream_open/lan_relay/rotate/delete/conv_create/logout/
                                                -- conv_rename/l1_issue… 词表应用层枚举)
  target          TEXT,                         -- 资源标识(可空)
  detail          TEXT,                         -- JSON,精简;禁 DATA 内容(§6/§9 哑管道)
  is_security_event INTEGER NOT NULL DEFAULT 0 CHECK (is_security_event IN (0,1)),
  prev_hash       TEXT,                         -- 上一条 entry_hash;首条 NULL
  entry_hash      TEXT NOT NULL,                -- SHA-256(prev_hash || 本条规范化字节)
  deleted         INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0,1)),  -- 归档后清理位
  -- 硬约束兜底 Q9"绝不静默删安全事件":安全事件行永远不允许置 deleted=1,
  -- 触顶回收(删非安全事件)之外的删除路径在 DDL 层直接封死。
  CHECK (deleted = 0 OR is_security_event = 0)
);
CREATE INDEX idx_audit_ts ON audit_log(ts);                    -- 180 天热层轮转扫描
CREATE INDEX idx_audit_actor_ts ON audit_log(actor, ts);       -- "谁/何时/什么"(§6)
CREATE INDEX idx_audit_action ON audit_log(action, ts);        -- 分级事件查询(§9 验收"审计可查")

-- ----------------------------------------------------------------------------
-- schema_version —— 迁移簿(添加申报见头部约定 9;迁移脚本用,非产品表)
-- ----------------------------------------------------------------------------
CREATE TABLE schema_version (
  version    INTEGER PRIMARY KEY,
  applied_at INTEGER NOT NULL,
  note       TEXT
);

-- ============================================================================
-- 申报区:超出 DESIGN/PARAMS 明文裁决的软性添加(均可一行删改,不动其他表)
-- ----------------------------------------------------------------------------
-- A1. files.ref_count / thumb_status / thumbs_info / mime —— Q13 GC 判据含
--     "引用 0"但未说引用计数落哪;落列避免每次全扫 messages.attachments。
--     thumb_status / thumbs_info 为**预留列**(无写路径):一期缩略图不落库,
--     由产物 jpg + <id>.none/.failed 标记推导 ready/none/failed/generating
--     (见 internal/files/thumbs.go);本表 CHECK 的 pending/done/failed/skipped
--     仅是 DDL 预置,与实现枚举不一致、未启用。两列均可一行删;thumbs_info 的
--     blurhash 位(Q12)保留未用。
-- A2. files.hold_reason —— Q13 两种触发(expect_message / 主动 hold)需可区分,
--     便于 release 与审计;若只要 hold_until 可删此列。
-- A3. nodes.lan_addr / cert_serial / cert_expires_at —— Q5 判据"节点通告 LAN
--     私网地址"必须有处存;证书序列/到期承载 PKI 节"到期前 30 天自动换发、
--     节点吊销=主动不续签"。★ lan_addr 已被「按服务粒度通告」取代,现状与
--     去留见 A12(本列标兼容保留,勿作为三段式候选来源)。
-- A4. shares 双实体设计(共享目录=node_id+path,云盘共享=file_id)+互斥 CHECK ——
--     §7 骨架只给一行 shares(node_id,...,mode[dir|cloud]);mode='cloud' 时
--     node_id 语义空缺,按 §4"云盘下载鉴权=会话成员资格"解释为云盘共享链接。
--     ★ 若本意是"云盘共享也经云节点(树根)流经",应改为 node_id 恒指向云节点、
--     file_id 恒非空——此为 DDL 阶段发现的骨架歧义,列入最终答复待拍板。
-- A5. services.required_scope/access/http_hints/direct_hint/rps_limit/
--     conns_limit/desc/removed_at —— 全部来自 Q11 SVC_LIST 信封字段;DDL 落列
--     = Q11 "id(稳定)" 与 spec 区的持久化,rps/conns 仅预留列、限速权威在
--     内存令牌桶(Q15)。
-- A6. grants.revoked / revoked_at / cnf_pubkey / issued_by —— §6"可撤销
--     (jti 黑名单)"+Q11"jti 黑名单共用"落到列;黑名单不另建表(短时效自愈,
--     Q11;有界,§6)。
-- A7. messages.sender_id 可 NULL —— 为"系统消息"预留(裁决未提,若不想要可改
--     NOT NULL,应用注入 user_id=0 保留账号占位)。
-- A8. devices.bound_pubkey / bound_at / refresh_rotated_at / revoked —— 凭证
--     PKI 节"首用绑设备公钥/旧 refresh 重用检测/吊销"的落库面。
-- A9. schema_version 表 —— 见头部约定 9。
-- ----------------------------------------------------------------------------
-- 以下 A10-A13 为 2026-10-17「12 表 schema 定稿」复核新增(只申报不改裁决,
-- 逐条见 docs/schema-review-20261017.md):
-- A10. ★ 表数口径:本文件 12 张产品表 + schema_version(簿记),但 auth 包在
--     运行期另建 l1_codes / issued_tokens 两表(内部/auth:auth.go Init,
--     CREATE TABLE IF NOT EXISTS),实为 14 张业务表。二者是 L1 一次性核销码
--     与 L2 会话 jti 簿记(PARAMS 凭证节/Q11「黑名单共用」的落位面),属产品
--     定义而非脚手架。建议:在 DESIGN §7 补这两表并给出 14 表口径,或明确
--     「DDL 分裂(启动期建表)」为既定形态;本文件不擅自并表(并表须先补文档)。
-- A11. devices.revoked 现为预留位:吊销实现走 token_hash 置空串(auth 侧),
--      revoked 列无写路径。二者语义重叠,建议二期二选一(推荐保留 token_hash
--      =单真相,删 revoked 或改为设备禁用位),当前不改列。
-- A12. ★ 同网三段式的「候选提示」缺落库面:直传 LAN 地址已从 nodes.lan_addr
--     (全局单地址)迁到**按服务粒度**通告(SVC_REG 的 SVCLan:map[service_id]
--     addr),而 services 表无 lan_addr 列 → 该权威数据只在内存会话里,重启/
--     多实例即丢。建议给 services 增 lan_addr TEXT(或 svc_lan_* 列),并把
--     nodes.lan_addr 标为废弃;因属列变更,本次只提建议不动手。
-- A13. services 表当前无 store 写/读路径(服务注册表在 internal/services 内存,
--     流经平面按会话生命周期存在)——本表是 Q11 spec 区的持久化定义,落库面
--     尚未接通;属实现缺口而非 DDL 漂移,记此备查。
-- A14. files.chunk_size —— 审计 H-2 修复新增:initiate 接受自定义片长(≤8MiB),
--     片长必须随行持久化,putChunk/complete 才有一致上界;0=回配置默认(Q4),
--     故对既有行与既有调用方语义不变。只增列,不动其他表/索引。
-- A15. conversations.rev / messages.rev / messages.updated_at + ix_messages_rev
--     —— 第三批需求 #2「会话级 rev 变更同步」方案 A(2026-10-23 拍板)的数据基础。
--     裁决要点:无推送产品里「编辑/撤回原地改写旧 seq、不产生新 seq」导致离线
--     补拉(按 since_seq)永远看不到这些变更;用会话级单调计数 rev 作变更游标,
--     不依赖时钟。三列默认值 0/0/NULL ⇒ 既有行语义 = 「从未变更」,无回填;
--     新消息插入不写这三列(bump 只发生在 RevokeMessage 的事务内)。
--     消息编辑已于 2026-12-24 移除;messages.kind CHECK 仍保留 'edit' 仅供
--     旧库/历史数据兼容,协议层与该写路径均已删除。
--     存量库由 store.migrateChangeRev 幂等补列补索引。均可一行删改,不动其他表。
--     ★ 遗留边界(未裁决,本文件不擅自定):①会话名/成员变动是否也 bump rev
--     (当前不 bump,只覆盖消息原地变更);
--     ②rev 无上界保护(INTEGER 溢出前需切代际,远景问题)。
-- ============================================================================

-- ------------------------------------------------------------------ 凭证簿记
-- 历史上这两表由 auth.Init 运行期建(schema.sql 注释声明"尚未收编"),但 store 层的
-- 管理端止损动作(停用/重置口令要吊销全部凭证)会直接改 issued_tokens——建表
-- 责任分散会让 store 单测/新库初始化出现 no such table。2026-10-23 收编到 schema,
-- auth.Init 保留 CREATE IF NOT EXISTS 兼容旧库。
CREATE TABLE IF NOT EXISTS issued_tokens (
  jti            TEXT PRIMARY KEY,
  user_id        TEXT NOT NULL,
  device_id      TEXT NOT NULL,
  aud            TEXT NOT NULL CHECK (aud IN ('access','refresh')),
  token_hash     TEXT NOT NULL,
  status         TEXT NOT NULL DEFAULT 'active'
                 CHECK (status IN ('active','rotated','superseded','revoked')),
  family_jti     TEXT,
  session_since  INTEGER NOT NULL,
  issued_at       INTEGER NOT NULL,
  expires_at      INTEGER NOT NULL,
  last_used_at    INTEGER,
  session_max_exp INTEGER
);
CREATE INDEX IF NOT EXISTS idx_issued_ud ON issued_tokens(user_id, device_id, status);
CREATE INDEX IF NOT EXISTS idx_issued_hash ON issued_tokens(token_hash, status);

CREATE TABLE IF NOT EXISTS l1_codes (
  id          TEXT PRIMARY KEY,
  code_hash   TEXT NOT NULL UNIQUE,
  user_id     TEXT NOT NULL,
  max_uses    INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1),
  use_count   INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),
  status      TEXT NOT NULL DEFAULT 'pending'
              CHECK (status IN ('pending','bound','consumed','revoked')),
  device_id   TEXT,
  cnf_pubkey  TEXT,
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  bound_at    INTEGER
);

-- ------------------------------------------------------------------ 邮箱验证码
-- 邮箱验证码簿记:一次性码只存 hash+salt,purpose 枚举限定使用场景;
-- 存量库由 store.migrateUserEmailAndCodes 幂等补建。
CREATE TABLE IF NOT EXISTS email_codes (
  id           TEXT PRIMARY KEY,
  email        TEXT NOT NULL,
  user_id      TEXT,
  purpose      TEXT NOT NULL
               CHECK (purpose IN ('login','register','change_password','change_email_old','change_email_new','bind_email','reset_password')),
  code_hash    TEXT NOT NULL,
  salt         TEXT NOT NULL,
  attempts     INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
  expires_at   INTEGER NOT NULL,
  consumed_at  INTEGER,
  created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_email_codes_lookup ON email_codes(email, purpose, consumed_at, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_email_codes_user ON email_codes(user_id, consumed_at) WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_email_codes_expires ON email_codes(expires_at);

-- ------------------------------------------------------------------ 系统设置与邮件发送
-- 系统设置键值表与邮件发送审计/配额簿记;存量库由 store.migrateMailAdminAndQuotas 幂等补建。
CREATE TABLE IF NOT EXISTS system_settings (
  key        TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_by TEXT,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mail_send_log (
  id          TEXT PRIMARY KEY,
  day_utc     TEXT NOT NULL,
  email       TEXT NOT NULL,
  purpose     TEXT NOT NULL
              CHECK (purpose IN ('login','register','change_password','change_email_old','change_email_new','bind_email','reset_password','admin_test')),
  invite_hash TEXT,
  status      TEXT NOT NULL DEFAULT 'pending'
              CHECK (status IN ('pending','sent','failed')),
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_mail_send_day_status ON mail_send_log(day_utc, status);
CREATE INDEX IF NOT EXISTS ix_mail_send_day_email  ON mail_send_log(day_utc, email, status);
CREATE INDEX IF NOT EXISTS ix_mail_send_invite     ON mail_send_log(invite_hash, status) WHERE invite_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_mail_send_created    ON mail_send_log(created_at);

-- ------------------------------------------------------------------ 扫码临时登录
CREATE TABLE IF NOT EXISTS qr_login_requests (
  id               TEXT PRIMARY KEY,
  poll_secret_hash TEXT NOT NULL,
  device_id        TEXT NOT NULL,
  device_name      TEXT NOT NULL DEFAULT '',
  ua               TEXT NOT NULL DEFAULT '',
  ip               TEXT NOT NULL DEFAULT '',
  status           TEXT NOT NULL DEFAULT 'pending'
                   CHECK (status IN ('pending','approved','rejected','consumed','expired')),
  approved_by      TEXT,
  approved_device  TEXT,
  session_ttl_secs INTEGER NOT NULL DEFAULT 7200 CHECK (session_ttl_secs >= 60),
  created_at       INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL,
  approved_at      INTEGER,
  consumed_at      INTEGER
);
CREATE INDEX IF NOT EXISTS ix_qr_login_expires ON qr_login_requests(expires_at);
CREATE INDEX IF NOT EXISTS ix_qr_login_status ON qr_login_requests(status, expires_at);

-- ------------------------------------------------------------------ 离线唤醒推送订阅
CREATE TABLE IF NOT EXISTS push_subscriptions (
  id           TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL,
  device_id    TEXT NOT NULL,
  kind         TEXT NOT NULL CHECK (kind IN ('webpush','unifiedpush','webhook')),
  endpoint     TEXT NOT NULL,
  p256dh       TEXT NOT NULL DEFAULT '',
  auth_secret  TEXT NOT NULL DEFAULT '',
  secret_token TEXT NOT NULL DEFAULT '',
  fail_count   INTEGER NOT NULL DEFAULT 0,
  disabled     INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0,1)),
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL,
  last_ok_at   INTEGER NOT NULL DEFAULT 0,
  UNIQUE (user_id, device_id, endpoint)
);
CREATE INDEX IF NOT EXISTS idx_push_sub_user ON push_subscriptions(user_id, disabled);

-- ------------------------------------------------------------------ 迁移簿
-- store.Open 的显式版本迁移表(internal/store/migrations.go):每应用一条迁移记录
-- 一行,version 从 1 连续;未记录版本按序执行 Up,已记录跳过。新建库由本段直接
-- 建表(保证新库也有表),存量库由 applyMigrations 以 IF NOT EXISTS 补建。
-- 与上方历史占位 schema_version 并存(后者无运行期读写,保留不动)。
CREATE TABLE IF NOT EXISTS schema_migrations (
  version    INTEGER PRIMARY KEY,   -- 迁移版本号(从 1 连续递增)
  name       TEXT NOT NULL,         -- 迁移名(与 internal/store 的 migrate* 同名)
  applied_at INTEGER NOT NULL       -- 应用时刻(unixepoch 秒)
);
