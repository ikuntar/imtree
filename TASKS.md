# imtree 项目待办

## P0 前端契约缺口(docs/BACKEND-GAPS.md,2026-10-21 拍板,契约定稿)
- [x] 契约落档:前端 BACKEND-GAPS.md 收进 docs/ + 第三部分后端裁决(G-1~G-3 HTTP 形态/L1 自助/Web 不做代理/引擎库化分两步)+ DESIGN §8 四条拍板
- [x] 代码批 A 控制面:`GET /v1/convs`(limit/offset、updated_ts 排序、members 有序)、`GET /v1/me`、`GET /v1/users?q=|ids=`、`POST /v1/convs`(p2p 幂等/grp ≤50/审计 conv_create)、`POST /v1/logout`——2026-10-21;审计动作入词表 conv_create/logout/l1_issue;`users?q=` 转义 LIKE 通配符
- [x] 代码批 A2 L1 自助(G-20 方案 A):非 admin 只能给自己,他人 → 403 ERR_SCOPE_DENIED;admin 语义不变——2026-10-21
- [x] 代码批 B CORS + WS Origin 白名单:配置 `http.allowed_origins`(支持 `*`);OPTIONS 预检免鉴权;暴露头 Retry-After/ETag/Content-Range/Content-Length;WS CheckOrigin 按白名单(空配置=拒带 Origin 的浏览器升级)——2026-10-21,Flusher/Hijacker 透传已验(/ws 101 与流式不断)
- [x] 代码批 C 引擎库化第一步:`internal/clid` → `pkg/imtreeclient`;StateStore(Load/Save,**refresh 轮换先 Save 再使用**);稳定 device_id(`eng-<hex>`,不再默认 "clid");`cmd/imtree-cli` 改为只依赖公共包——2026-10-21(CLI 无 L1 + 有 state 时不再强求 L1)
- [x] 文档批:API.md §1.13-§1.18(/v1/convs|me|users|logout + CORS 节)与 §0.6 索引、§0.7 时间单位表;ERRORS.md ERR_SCOPE_DENIED 新场景;PROTOCOL.md G-10 edit 例外/G-11 心跳 15/G-13 未读口径——2026-10-21
- [x] 验收脚本(可复跑):`scripts/e2e/contract_controlplane.py`(23 项:两 member 账号建 p2p 幂等/建群/用户目录/L1 自助与越权 403/登出失效/邀请码注册与纯核销 400/邀请防双花)、`scripts/e2e/restart_engine.py`(9 项:引擎重启免新 L1、device_id 与私钥稳定、refresh 轮换落盘)、`scripts/e2e/smoke-cors-ws.sh`(CORS 预检/实际请求头、WS Origin 403/101)——2026-10-21 全绿
- [x] 引擎分发形态定档(2026-10-22):**自用不发布**——前端与本仓同机/同网,用 go.work+replace 引用,tag 已打到 v0.1.2 可锁版本。module 改名(可解析 Gitea 地址 + GOPRIVATE)降为「需要外地 go get 时再做」,当前不做
- [x] Android 集成形态定档(2026-10-22):**走守护模式,不做 gomobile AAR**——`GOOS=android GOARCH=arm64 CGO_ENABLED=0` 构建 imtree-cli 已验证通过(纯 Go,7.8MB);Android 侧由前端用前台服务跑引擎 + 走 E-7 的本地 JSON 控制面。gomobile 降为「将来要进程内嵌时再验」
- [x] G-5 服务清单入口(2026-10-21):`GET /v1/services` —— 四来源合并(owner > grant > conv_share > share_acl)、`node_online`/`direct_hint`/`lan`/`via`、无来源不输出;API §1.20;main.go 已注入注册表活表
- [x] 服务注册落库(2026-10-21):SVC_REG → `services` 表(全量覆盖 + 软摘除 + 复活,`local_addr` 取 node.lan→node.addr)
- [x] 服务绑群协议扩展(2026-10-22,协议 v1.1 只增字段):`SvcEntry.bind_conv` 可选 → 落 `services.bind_conv`(会话不存在=丢绑定继续注册,不拒)→ `canConnect` 新增「绑定会话成员可连」放行分支(退群立即失效),G-5 的 `conv_share` 由此可达;节点侧 `node_service_binds` / `IMTREE_SVC_BINDS` 配置下发;PROTOCOL §6.1/§6.3 已补说明
- [x] E-7 守护模式(2026-10-21):`imtree-cli daemon` + unix socket JSON 行协议(status/services/map/unmap/stop),socket 0600、TCP 仅回环;RUNBOOK 已写;真链验收 12 项(`scripts/e2e/daemon_smoke.py`)
- [x] Windows 命名管道(2026-10-22):daemon 控制面走 `\.\pipe\imtree-engine-<用户名>`(go-winio,ACL 限当前用户,SID 取不到则 fail-closed);CLI Windows 默认路径即管道名;`tcp:` 保留作调试。**未在真机 Windows 验证**(构建通过),`daemon_test` Windows 平台跳过
- [x] E-3 运行期映射(2026-10-21):`Map/Unmap/Status`,监听与会话解耦(重连期间映射仍在、恢复后同端口可收发);顺带修掉「会话掉线后 Run 不返回 → 退避重连实际不生效」的旧缺陷;-race 绿
- [x] E-4 引擎事件化(2026-10-21):`Event` + `Client.OnEvent`(state/services/mapping/direct/error),`OnEvent==nil` 退回原打印;回调 recover 包裹、同步执行
- [x] 前端契约确认项:G-14 编辑/撤回权限(撤回=作者或管理员,作者窗口 120 秒,管理员不限;编辑仅作者)、G-17 用户名唯一(UNIQUE + 重名 409 + 存量库重名拒绝启动)——2026-10-21 落档(PROTOCOL §4.3 / PARAMS / API §1.6 与 §5 / ERRORS);G-14 实现属二期
- [x] G-16 纯核销移除(2026-10-21 拍板):注册只经邀请码——`/v1/invites/redeem` 的 username/password 必填,缺 → 400;`auth.RedeemInvite` 前置拦截空主体;API §1.1/§5-11、DESIGN §8 同步
- [x] 前端契约余项:G-4 群名(`conversations.name` + `POST /v1/convs/{id}/name`,owner/群 admin 可改,审计 conv_rename)、G-6 对端已读(`members_read`)、G-8 设备 `current` 标记——2026-10-21;API §1.13/§1.19/§1.2 同步,契约 e2e 扩到 27 项
- [x] G-14 撤回授权落地(2026-10-22):修**安全缺口**——此前撤回不做任何授权判定(任何成员可撤他人消息)。现作者本人 120s 内(可配 `tokens.retract_window`)/管理员不限时,其余 403;目标不存在 404;编辑仍仅作者
- [x] `services/shares.bind_conv` 外键 `CASCADE → SET NULL`(2026-11-12):删会话只清绑定;存量库整表重建迁移 `migrateBindConvSetNull` + 单测

## 验证批次(2026-10-26~29,见 docs/VERIFY-PLAN.md / VERIFY-REPORT.md / TRACEABILITY.md)
- [x] 判据与停止条件落档(VERIFY-PLAN):7 条可判定目标 + 12 类判据 + 覆盖基线
- [x] 白盒红队 8 假设 → 7 类缺陷修复(v0.3.2)
- [x] 黑盒红队 77 例 → 3 类缺陷修复(v0.3.3)
- [x] 第三方客户端 207 断言 → 4 类契约修复 + 9 处口径澄清(v0.3.4)
- [x] 时序/边界 33 项 → 2 类修复(管理员撤回优先级、TTL 配置接线)(v0.3.5)
- [x] 运维/灾难 35 项 → 34 PASS + 1 MANUAL(真磁盘满);kill -9 零丢失、备份对账、证书热加载均过
- [x] 取证 23 项 → 全 PASS(审计链可验/可定位篡改、删除残留、配额守恒)
- [x] 需求追溯矩阵 250 行(docs/TRACEABILITY.md),缺口清单与修订记录在内
- [x] 压测(2C1.6G 画像):100 连接/20 msg/s p95≈26ms;发现并修复 argon2 并发内存爆炸 —— docs/VERIFY-LOAD.md
- [x] 长稳 48h soak(ECS 2C1.6G,40 常连/20 msg/s;2026-12-14 完成,主测试通过)
  - 2026-12-12 第一轮跑至 25h 发现 p95 随会话消息数线性恶化(2ms→3.2s),根因是幂等探测按 conv_id 全扫;修复后 705MB 库单条 2.5s→3.6ms、10 客户端 p95 3.3ms
  - 同日 24h 备份期间 `file_cycle` 超时未捕获 → soak 退出/systemd 重启循环,失败半截备份累积 281 个/35G 撑满磁盘;已补备份失败清理、异常捕获与启动登录重试
  - 2026-12-14 复跑 48.16h:发送/ACK 3,455,837、dups 0、0 数据丢失、0 imtreed 重启;p95 1.2~1.4ms(最大 4.4ms);integrity ok、FK 0;24h/48h 冷备完成,file cycle 47/47 成功
  - 终检 audit 首次 401 是启动 token 过期(2h TTL),重新登录复检 `chain_ok=true`;已修终检重登;原始摘要与新复检见 `workspace/soak48/`
  - 完整记录:`docs/SOAK-48H-RESULT-2026-12-14.md`;首轮事故/证据:`docs/INCIDENT-2026-12-12-SOAK.md`
- [x] 冷备执行面改造(2026-12-14):`store.OpenReadOnly()` + `VACUUM INTO` 不再走 writer;`BuildManifest`/`integrity_check` 由独立 worker 异步处理,备份完成先发布快照。单测 `TestOpenReadOnlyCanVacuum` 通过;空库启动集成已验证 backup→manifest 顺序
  - 2026-12-14 实测(1.6GB,10 客户端/20 msg/s):只读连接 `VACUUM INTO` 4m16s,p95 14.8ms/max 55.8ms/AUTH max 195ms(不含目标库校验);同步做目标库 integrity_check 时 max 7.42s/AUTH 7.27s。SQLite backup API 尾延迟最好(max 138ms/AUTH 268ms)但 389s 仅 75MB/1.6GB,持续写负载下不可用。结论:选只读 VACUUM,manifest/integrity 异步化;详见 `docs/BACKUP-ONLINE-EXPERIMENT-2026-12-14.md`
- [x] 冷备长库产品级验收(启动/备份窗口,2026-12-14):新 imtreed 在 1.6GB 库副本上备份 3m57s、manifest 在其后 4m14s 完成;期间 300 次 AUTH 循环 p95 159ms/max 198ms(5 个启动期 CONN 错误,备份中无阻塞)
- [x] 冷备 offsite/restore 与收尾快照验收(2026-12-17):修 manifest 生命周期（快照隐藏临时名+VACUUM+rename 原子发布、启动清 partial、manifest 原子写、启动/10min 自愈补扫、关停排空队列）、offsite `flock`+sha/size/integrity 预检、restore-drill sha/size 对账+`DRILL_WORKDIR` 默认 `/var/tmp`。真实 ECS 1.5GiB v12 快照：缺 manifest 自愈 283s → `offsite.sh` 31s（restic 快照 `c63c3c5e`）→ `restore-drill.sh` `DRILL-OK` RTO=266s（首跑 `/tmp` tmpfs ENOSPC 已修）。证据 `workspace/p0-ops-evidence/`、`docs/OPS-DATA-LOOP-2026-12-17.md`
- [x] 运维可观测/诊断 P0(2026-12-17):`internal/ops` 独立运维面 `--ops-listen`/`IMTREE_OPS_LISTEN`（默认关闭；`/healthz`、`/readyz`、Prometheus `/metrics`；`--pprof` 仅回环）；指标含进程/DB/WAL/磁盘/备份快照与缺失 manifest；deploy 单元启用 `127.0.0.1:6060`；RUNBOOK 告警阈值/升级回滚步骤更新；单测 + 本地真进程冒烟
- [x] 真实大库升级演练(2026-12-17):1.5GiB schema v12 副本启动新二进制 `open_ms=5390 migrations=14`（总 5.66s 到存储就绪）、`integrity_check=ok`、外键 0 违规、源快照 sha256 未变；升级/回滚步骤落 RUNBOOK
- [x] 运维数据闭环残余(2026-12-17 模拟/演练完成):①SFTP 跨主机 restic（ECS 临时受限 key）+ `OFFSITE_SNAPSHOT_TIME` 模拟 16 个日期，真实 `keep-daily7/weekly4/monthly6` 保留 12/prune 4，SFTP 恢复 `DRILL-OK` RTO=86s；②Prometheus 2.55.1 + Alertmanager 0.28.1 模板 `deploy/monitoring/`、`scripts/ops/monitoring-drill.sh`，杀掉 imtreed 85s firing / 重启 11s resolved，修复 `ImtreeDown` 用 `up{job=imtreed}==0 or imtree_up==0`；③1.5GiB 副本旧二进制（b2767a7/v12）回滚：升级 14|14 → 恢复冷备 → 旧二进制 12|12 `ROLLBACK_DRILL_OK`；④5.476GiB 合成库 manifest 评估：并行 sha+integrity+counts 本地 warm 4.96→4.02s/cold 10.68→7.90s，ECS 1.5GiB 283s→86.2s。证据 `workspace/p0-ops-evidence/`、`docs/OPS-DATA-LOOP-2026-12-17.md` §5
- [ ] 运维上线项：生产环境真实远端 restic 仓库（S3/SFTP 凭据、多日 cron、每周 restic check）与真实通知渠道（webhook/邮件/IM）配置；生产实例停机升级切换窗口演练；>10GiB 库 manifest 进度/耗时复测
- [x] SQLite 调优评估(2026-12-14):当前 Q8 PRAGMA(WAL/NORMAL/64MB journal/4K page)已覆盖关键项;48h p95 1.2~1.4ms、0 重启,不做全局 cache/mmap/checkpoint 调优;候选与复评估条件见 `docs/SQLITE-TUNING.md`
- [ ] 资源转发测试补齐(2026-12-14 审计):核心链路已有 `journeys.py` J3(WebDAV 穿云)/J4(LAN 直传)/J5(8 流交错)、`resource_lifecycle.py` 17/17、`daemon_smoke.py` 15/15 和 api/noded/sharewebdav 单测;但 48h soak 只探 `/v1/services` 与文件云盘,没有持续 STREAM/WebDAV 数据面负载;`redteam_black` 的 `/proxy/*` 三轴鉴权因未起 node 只覆盖 B12;也缺真实跨机 LAN 验收。补:长负载转发、起 node 的代理鉴权攻击、跨机 LAN/ECS 路径
- [x] 审计新 48h 的 24h 备份窗口:file_cycle 47/47 `ok=true`、p95 平稳、备份完成未触发 AUTH 失败;仍需产品侧修冷备阻塞,并复核 `INDEXED BY` vs `(conv_id,client_msg_id,seq)` 复合索引
- [x] 心跳 PING→PONG 回归测试:节点 `internal/noded/heartbeat_test.go`、引擎 `pkg/imtreeclient/heartbeat_test.go`(2026-11-12;此前两端都漏,会话每 45 秒被拆)
- [x] `imtree-node` 读 JSON 配置文件(`-config` / `IMTREE_NODE_CONFIG` / `$XDG_CONFIG_HOME/imtree/node.json`),优先级 flag > env > 文件
- [ ] 真机验证:Windows 命名管道、Android 产物、浏览器端联调

## 第三批前端来件(BACKEND-REQUESTS-batch3,2026-10-23)
- [x] #1 P0 编辑授权:`EditMessage` 作者比对后补 `author=true`(此前 UPDATE 落库却回 ERR_SCOPE_DENIED 且不重投);store 层三条正反例钉住——2026-10-23
- [x] #2 会话级 rev 变更同步:conversations.rev / messages.rev+updated_at(撤回时刻首次落库)、编辑撤回同事务 bump、`GET /v1/convs/{id}/changes?since_rev`、列表项带 rev——2026-10-23
- [x] #3 `GET /v1/me` 增 storage(used/quota/max_file/hard_cap),used 含 uploading 不含已删——2026-10-23
- [x] #4 `GET /files` 列表(本人/keyset 游标/uploading 不入列)+ `DELETE /files/{id}`(被引用也照删、立即释放磁盘、行留墓碑)+ 读取已删回 410 ERR_FILE_DELETED——2026-10-23
- [x] #5 `GET /v1/convs` 增 my_role(owner|admin|member)——2026-10-23
- [x] #6 管理端能力(按 docs/ADMIN-DESIGN.md 实现,2026-10-23):A 只读三表+用户详情、B 停用/恢复/改角色(四处同时生效+防自锁护栏)、C 重置口令/踢线;e2e `scripts/e2e/admin_plane.py`
- [x] 会话治理(2026-10-26):管理员冻结/解冻(只读:拒新消息/加人/踢人/改名,放行编辑撤回退群)+ 群主解散(打墓碑+清成员,历史与文件保留);列表带 frozen;`ERR_CONV_FROZEN`
- [ ] 管理端后续(未做,非 v1 必须):批量动作、审计 actor/target 过滤、邀请 note 编辑、群/文件超级管理(设计上明确不做,除非需求变化)
- [x] #7 `AUTH.client_caps.device_name` → devices.ua;引擎默认上报 imtree-cli GOOS/GOARCH——2026-10-23
- [x] #8 `AUTH_OK.heartbeat_interval` 下发真实值(15,不再硬编码 25)——2026-10-23
- [x] #9 PROTOCOL §2.3 成文 sender_id 双形态(线协议 principal / 库与 HTTP 裸 id)——2026-10-23
- [x] #10 HTTPS 外部证书 + 热加载(internal/tlsx,tls.cert_file/key_file 成对;只作用浏览器口;RUNBOOK 补 Certbot IP 证书与反代陷阱)——2026-10-23
- [x] #11 `POST /v1/token/refresh`:refresh 换新对且**不登记设备**(不顶号),旧值重放按 TV-07 吊销——2026-10-23

## 第二批前端来件(BACKEND-CHANGES-2026-10-22,全部处置完毕)
- [x] #1 投递帧 rid=0(P1,协议不变量):`deliver()` 复制帧头并置 0;单测钉住接收方 rid==0,发送方 ACK 仍带原 rid——2026-10-22
- [x] #2 `Map(serviceID, port)` 指定本地端口(0=自动):冲突明确报错且不动已有映射;daemon `map` 支持可选 `port`;e2e 补固定端口/占用两例——2026-10-22
- [x] #3 `db/schema.sql` 的 `users.name` 注释改为「唯一(ux_users_name)」——2026-10-22
- [x] #4 module 路径:答复**暂不做**(自用 replace + tag;CI 需 checkout 后端),触发条件写进 BACKEND-GAPS 决定 12——2026-10-22
- [x] #5a `--parent-pid` 父进程看门(unix/Android 支持,Windows 装配期显式拒绝);实测父进程死后 ≤1s 退出——2026-10-22
- [x] #5b `make release` 增 `android/arm64`(仅 cli,矩阵 16 件)——2026-10-22
- [x] #6 安卓回环可见性落档(DESIGN 监听绑定 + RUNBOOK 守护模式节)——2026-10-22

## P0 设计完善(当前)
- [x] 多方验证 Q1-Q16 完成,拍板值落 docs/PARAMS.md(2026-10-12,5 路一般解调研)
- [x] L2 长会话凭证生命周期拍板:access 2h+refresh 7d 滑动/重用检测,见 PARAMS.md「凭证与 PKI」
- [x] 自产 CA 与密钥轮换拍板:根 CA 10 年/pin 根 SPKI/叶证书 397 天自动换发(见 PARAMS.md「凭证与 PKI」);实现项并入 P1
- [x] agent 调用形态设计(Q11):agent=L2 principal + SVC_LIST 信封 JSON + scope 词表,拍板值见 PARAMS.md
- [x] 核心缺口五项(Q12-Q16)一般解拍板完成(见 PARAMS.md),落实进协议 v1 与 P1 实现
- [x] 协议 v1 冻结:docs/PROTOCOL.md 364 行冻结版+27 错误码+12 测试向量(2026-10-12,子代理产出经主会话验收;4 矛盾已裁决勘误:单文件上限 100MB/硬顶 4GB、多设备顶号仅限同 device_id、编辑撤回语义进 v1、双版本轴有意为之)
- [x] 12 表 schema 定稿:db/schema.sql(14 表 25 索引)+db/schema_fts5.sql(FTS5 增量),本地 sqlite3 验证+功能自测通过
- [ ] 上线前真机 fio 4k randwrite 重估 SQLite 阈值(Q8,云盘 IOPS 可能缩 1-2 个量级)
- [x] 安卓 APK 小客户端技术验证:FGS(前台服务)+固定回环(127.0.0.1:47821)+息屏 30min 存活——前端 M7 真机已验(2026-12-01,LG G8/Android 10);ACCESS_LOCAL_NETWORK 未单独验(回环路径不需要)
- [x] 备份/恢复流水线(Q14):VACUUM INTO 后伴随 manifest(sha256/表计数/integrity)+scripts/backup/{offsite,restore-drill}.sh+docs/BACKUP.md;restic 真仓库干跑已过(offsite→restore-drill DRILL-OK,RTO=1s,2026-10-18)
- [x] 12 表 schema 定稿复核(docs/schema-review-20261017.md):幂等索引回写 schema、grants 三形态注释、补 grants.issued_by/nodes 唯一索引;遗留=同网三段式 LAN 候选列待设计(D5)——2026-10-18
- [x] 命名拍板(2026-10-17):正式定名 imtree,不再改

## P1 云端内核 + 云盘(已收口 2026-10-13)
- [x] 账号/邀请制/设备登录(users/devices/grants)
- [x] 会话/消息/seq/幂等/补拉/回执/未读
- [x] 云盘:分片上传/断点续传/sha256/配额/GC
- [x] 帧会话接线:WS+裸 TCP 监听 → api.ServeConn(真连冒烟过)
- [x] 限速(登录/发消息/上传/连接分项)+ 审计日志(Q9 哈希链,真连核验)
- [x] 临时口令签发 API(L1)+ 账号管理 API(建号/发邀请)
- [x] 部署:systemd 低权单元(deploy/imtreed.service)+ 备份定时(VACUUM INTO 滚动 7 份)
- [x] TLS1.3 三监听(pki 叶证书,pin 根 SPKI)与 transport 双绑定测试

## P2 流经平面 + 共享目录(进行中)
- [x] 服务注册/发现(SVC_REG/SVC_LIST)+ STREAM 复用转发(哑管道;双会话 echo 测试过)
- [x] 节点接入:出站隧道(yamux)+ 本地服务桥 + 退避重连(imtree-node;端到端真链贯通)
- [x] 多流并发(TV-05):DATA 帧头 RID 作流标签,网关 prid 重映射/节点多桥/客户端去流闸,旧客户端回退单活跃流;J5 真链 8 流无串流
- [x] 节点证书鉴权:mTLS(imtree-certgen 签发,RequireAndVerifyClientCert;口令降为第二因子)
- [x] 隧道落地(Q2)yamux v0.1.2 显式配置(KeepAlive 20s/窗口 512KiB/双超时,6 测试 -race 过)
- [ ] 隧道二期:流窗口分级、bulk/交互双 TCP 分道
- [x] Go 工具链:GOTOOLCHAIN=auto 已随 x/net 自动拉起 go1.26(quic-go 二期已解锁)
- [x] 共享目录:WebDAV 网关(sharewebdav 内置,IMTREE_WEBDAV_ROOT 一键启用;HTTP-over-stream 真链贯通)
- [x] 流式转发(STREAM 哑管道,旅程三验)+ 带宽配额(Q15 三层限速接 DATA 路径)
- [x] 应用内嵌节点自助注册(2026-12-24 修正版):`POST /v1/nodes/enroll|{id}/renew`、`DELETE /v1/nodes/{id}`、`GET /v1/nodes`;v18 迁移与软吊销/序列号白名单/属主绑定/级联清理;`pkg/nodecore` 内存凭据/状态/多共享目录;注册表 Name 冲突修复
- [x] LAN 节点转发(2026-12-24 拍板,opt-in):`STREAM_OPEN(lan_relay=true)` 云端鉴权后签发一次性内存 ticket(TTL 15s,绑定 uid/设备/节点/服务;不占云流槽、不发 STREAM_OPEN 给节点);节点 `lan_relay` 独立 TLS1.3 入口(ServerAuth-only CN/DNS=node_id;内置节点自动签发,独立节点 `imtree-certgen -server`)经已有节点 mTLS 控制隧道发新帧 `LAN_AUTH_REQ(0x92)`/`LAN_AUTH_RESP(0x93)` 让云端原子消费并重查服务/`canConnect`;节点只拨已声明非 UDP 本地服务并透传;客户端引擎优先 LAN、失败(尚未转发业务字节)回落云端 relay;`SVC_REG.lan_relay`→`node.relay` 通告;UDP/`/proxy/`/旧直连模式不变;测试覆盖 frame/api/noded/config/embeddednode/cmd/imtree-node/pkg imtreeclient,`go test ./...` + race 通过
- [x] 节点共享目录声明:config 文件 `shares` / `IMTREE_NODE_SHARES` → SVC_REG.shares → 云端 shares 表;开发网关 `--with-node` 实测 node:webdav 与 docs 在线(2026-12-10)
- [x] 消息编辑移除(2026-12-24 拍板):`kind=edit` 移出 MSG kind 白名单(未知 kind → `ERR_BAD_FRAME`),删除 api `handleEdit`、store `EditMessage`/`mergeHeadEditMeta`、adapter/interface 写路径;发送后消息仅可撤回(墓碑);DB `edited_at`/`edit_count` 列与 kind CHECK `'edit'` 保留历史兼容(新行恒 NULL/0);文档(PROTOCOL/DESIGN/PARAMS/ERRORS/API/ADMIN-DESIGN/README)同步;回归 `TestMsgEditRemovedRejected`、`TestMessagesNeverGainEditMeta` 等全绿
- [x] 内置资源节点(2026-12-23;2026-12-24 归属修正):`config.json` `node` 节在同进程起 `noded.NodeCore`,自动签发 ClientAuth 节点证书(CN=node.id),经本机 `:8445` mTLS 走 `AUTH(method=node_cert)` + 标准 `SVC_REG`;节点身份=证书(主体 `node:<id>`),不建节点账号/口令;资源属主=`node.owner` 真实账号(缺省首个活跃 admin),经 `SVC_REG.owner` 解析落 `services.registered_by`/`shares.owner_id`/`nodes.owner_id`(migration v17);独立 `imtree-node` 同改 `-owner`/`IMTREE_NODE_OWNER` 并移除 user/pass;复用 `internal/sharewebdav`(默认回环)与既有服务注册表;`svc_lan_map` 按服务 opt-in 直传,未配恒 relay;测试覆盖配置校验/属主解析/node_cert 鉴权/owner 落库/migration v17/协议注册(`internal/config`、`internal/embeddednode`、`cmd/imtreed`、`internal/api`、`internal/store`、`cmd/imtree-node`)、全量 `go test ./...` 通过

## P3 消费件(进行中)
- [x] 小客户端 imtree-cli:L1 口令委托、服务表输出、本地端口映射(旅程一真链贯通 2026-10-13)
- [x] 跨平台构建(make release:cli/node/certgen × linux amd64+arm64/windows/darwin 双架,15 件+SHA256SUMS,魔数验过;imtreed 留 linux/sqlite)——2026-10-22 改动后复跑:15 件全出、SHA256 15 条全过、三平台魔数(ELF/PE/Mach-O)逐个核对、linux 二进制 `--help` 与 `daemon` 子命令冒烟通过
- [x] 2026-10-22 v0.2.0 再次复跑:15 件全出、SHA256 全过、魔数全对(Windows 版含 go-winio,5.91MB),linux daemon 冒烟正常
- [x] 节点 LAN 通告(direct_hint 铺垫):SVC_REG 带 lan 地址,服务表透传
- [x] 网页临时口令流程(文本;二维码未做,拍板项 D7):发码/关闭即抹/一键配对已由前端 M4 实现并纳入 e2e(2026-12-10 复核)
- [x] 直传短路(§6.2 三段式,按服务 opt-in):noded 服务粒度 lan 通告+clid 探测直传/失败回落,J4 真链验字节不进云
- [x] WireGuard 轮廓生成(internal/wgprofile + cmd/imtree-wg + docs/WIREGUARD.md;星型 hub,opt-in;未真机 wg-quick 验证)
- [x] 挂载体验(Q1)Windows 侧:imtree-cli mount(内置 net use→UNC→.reg fallback)+trust-ca(TOFU 指纹)+docs/WINDOWS-MOUNT.md——2026-10-18;[ ] 安卓 SAF DocumentsProvider(前端项目)

## 横切(全程)
- [x] 限速/审计贯穿对外端点:盘点 34 入口,补 6 族限速(KindHTTP 240/min)+4 处审计;adminapi 限速接线(此前未装配);封禁=fail2ban 兜底不新造——2026-10-18
- [x] 安全复测(docs/SECURITY-REVIEW.md:三不变量实测过)
- [x] 三条上线红线修复:管理面/files Bearer token 鉴权、argon2id KDF、节点 mTLS+certgen(2026-10-13 三旅程带加固全 PASS)
- [x] 每日 push 备份 Gitea(cron 6d96e3671f2d,每日 04:00,看门狗模式;远端 backup=root/imtree)
- [x] 交付验收:三条端到端旅程(scripts/e2e/journeys.py 可复跑,J1 消息/J2 云盘/J3 服务全 PASS 2026-10-13)
- [x] 交付验收:协议一致性测试(internal/conformance:TV-01/02/03/04/08/10 真组件自动化,余五条包测覆盖、TV-05 已由 internal/api/stream_multi_test.go 8 流交错+J5 真链覆盖;映射见其 README)
- [x] 选型挂钩回归(Q2)三件:停滞30s不挂死/丢包代理p95≈184ms/断线1.0s恢复(internal/regress+noded,近似边界见 README)

## 审计整改(docs/review-20261016,计划与逐问题分析=同目录 PLAN.md)
- [x] 阶段1 批次1:#1-#7+分片上界+备份0600+config 下界+SVC_LIST 过滤(dcf28bf;2026-10-16 PoC 5 项+全量 21 包测试验证绿)
- [x] 阶段2 批次2:#8 WebDAV 去 Class 2(OPTIONS 外层作答,LOCK/UNLOCK 403);#9 编辑原地 update;#10 msg_ts 毫秒统一;#11 NOTE(read) 水位写路径;发送队列上限+写超时(ERR_QUEUE_FULL 真断连);心跳/读超时/并发连接上限;并发闸(bulk≤3/队列≤20/中继桥≤8)——2026-10-16 全量测试+4 包 -race 绿,新增 10 回归测试
- [x] 阶段3 📄断言复现+工程加固:store 关停竞争(sendMu+closed 标志,InTx 提交后回事务结果)、关停 WaitGroup 屏障、GC×complete 竞争(ClaimGCFile 条件抢占)、分片水位门、sha256 回写、sharewebdav 原子写+symlink 拦截+非回环拒(opt-in)、mergeMain 孤儿 tmp+sweep、bwlimit burst 64KB、adminapi 存在性校验、adapters limit clamp、JWT nbf/iss、用户枚举假 argon2、clid EKU 拆分+叶断言+根 pin、根 CA 同机文档化(DESIGN)、deploy 加固、config 未知字段拒——2026-10-16 全量+8 包 -race 绿,16 新回归测试
- [x] 阶段4 批次4:D2 top15 测试全落地(auth proof/argon2/并发双花/refresh 重用、files hold/分片边界、store GC 判据矩阵/Checkpoint/IntegrityCheck、api 非成员闸/STREAM_OPEN 授权/队列契约、audit SQL 链篡改检出、pki KeyRing 轮换、frame Validate 全覆盖+Fuzz)+PoC 转正式回归+PROTOCOL 对齐(码段/rid 生命周期/帧边界/重放声明/并发背压/版本协商/未知 enum/心跳唯一化/重连语义/§7 retryable+断连清单/ERR_PROTOCOL_STATE 拆码)——2026-10-16 全量 21 包+8 包 -race 绿
- [x] 阶段5 批次3 设计缺口:群组成员管理(GRP_ADD/KICK/LEAVE 0x21-0x23+owner 闸+50 上限)、附件挂接(ERR_FILE_NOT_READY)、设备列表/撤销/改密(除当前全端下线)、邀请核销入口、agent 登录(Q11 scope)、缩略图两档(Q12)、下载鉴权=会话成员(§5.4)、水位四档监控、审计轮转+WAL 定时接线、节点掉线 CLOSE(ERR_NODE_OFFLINE)、UDP 伪连接转发(Q6)、Q7 默认回环——2026-10-17 全量 21 包+7 包 -race 绿
- [x] 阶段5 追加:服务 grant 客户端接口(grants 写路径+POST/GET/DELETE /v1/grants,仅资源属主签发/仅签发者撤销;STREAM_OPEN 消费=属主 OR grant 命中)——2026-10-17 落地;大文件分流 50MB 引导=前端项目职责(后端裁决已在 DESIGN §4)
- [x] 遗留小项(从阶段3顺延):魔法数字收敛进 config、MustJSONFrame recover 兜底——已随 2026-10-17 小项收口

## 终审缺口(docs/audit-20261017/AUDIT-20261017.md,2026-10-17)
- [x] shares/nodes 表消费:挂载发现(GET /v1/shares)+共享目录 ACL=会话(bind_conv 成员第三放行路径)+node_register/stream_open 落审计——2026-10-17
- [x] §5.2 网页 HTTP 七层代理(/proxy/ 反代+流式拨号,Bearer L2+canConnect,404 不泄露/502 离线)——2026-10-17
- [x] 审计查询端点(GET /v1/admin/audit+chain_ok);幂等窗 30 天服务端判定(created_at 限窗,ux 索引放宽迁移)——2026-10-17
- [x] grant cnf 设备绑定(可选 device_pubkey,指纹归一比对;会话公钥接通后自动启用)+ERR_DIRECT_FAILED 可观测(clid 降级出口)——2026-10-17
- [x] 小项:ver 不符处理对齐勘误(不发 ERR 直接断连)、handlePong 死代码清理、魔法数字收敛进 config(HoldDays/UploadGraceHours/ReadyGraceHours/GCTickSeconds/Backup 节,PARAMS 已同步)、MustJSONFrame recover 兜底(goroutine 入口)、store 边角补测——2026-10-17 全量 22 包+5 包 -race 绿

## 外部审计整改(docs/audit-20261019/AUDIT-20261019.md,2026-10-19)
- [x] 高危三项:H-1 bootstrap 离线自举、H-2 分片长度落库、H-3 msg_ts 统一毫秒——d666301
- [x] 中危六项:M-2 登录限速双键(IP+device)、M-3 错误码映射+SQL 串不外泄、M-4 帧协议三违例+DecodeJSON 白名单、M-5 附件≤8、M-6 缩略图治理、M-7 上传限速档、M-9 审计 actor 格式——d666301
- [x] 文档三件套:README 重写(quickstart/部署布局)、docs/API.md、docs/ERRORS.md、deploy schema 必装注释、PARAMS 对齐——df9eef5
- [x] 余项:L-3 REST 语义统一(grant DELETE 404/405 独立码 ERR_METHOD_NOT_ALLOWED/穿越路径 404)+docs/MODULES.md+docs/RUNBOOK.md——2026-10-19;[ ] 审计「未验证」清单(水位 507 真机/故障注入类)留上线前

- [ ] 静态托管 `web_root`(可选,**待前端 S1 结论**):若 S1 选"同源"则做 —— 单端口同发静态+`/v1`,GET/HEAD、禁目录列表、防路径穿越/符号链接逃逸、Cache-Control、SPA fallback;若选"独立部署"则不做(现有 CORS 已满足)。约 0.3 agent-日。

## 三层资源/授权模型(2026-11-15 交接)
- [x] P0-2 解散显式撤销 conv: 授权(`revoked_reason='conv_dissolved'`)+ 解绑目录,同事务;审计 `grant_revoke_bulk`(detail 含条数);响应带 `revoked_grants`
- [x] P0-1 `GET /v1/shares` 认 grants(user:/agent:/conv:,acl 不过期),回填 `visible_reason`/`via`;新增 `shares.public` 防「解绑变公开」
- [x] grants 增列 `kind`(token|acl)+`revoked_reason`;签发支持 `share:<id>` 资源与 `kind:acl`(exp=0)
- [x] P1-3 `GET /v1/convs/{id}/resources`(bind ∪ conv: 授权)
- [x] P1-4 `POST/DELETE /v1/shares/{id}/bind`(属主或 admin、须是成员、未解散、幂等、审计)
- [ ] P2-5 conv_pins(纯 UI 引用表 + 三端点)—— 本轮未做,等前端确认字段
- [ ] P2-6 `/v1/services` 的 `source`/`via` 结构化(破坏性,暂缓)
- [x] e2e `scripts/e2e/resource_lifecycle.py` 15 项

## 安全与架构审计整改（2026-12-09）

### Phase 1（P0 安全红线，已完成）
- [x] C-1 邀请注册并发原子化、抗用户名枚举与抗 Argon2 DoS（`CheckInvitePending` 预检 + `RegisterWithInvite` 单事务入库与条件核销）
- [x] C-2 节点 `:8445` 强制 mTLS、客户端证书 CN=`node_id` 校验、`bind_conv` 活跃成员校验、节点离线属主归属校验与 `:8445` 限流/优雅关闭
- [x] C-3 `sharewebdav` 禁用 Windows `\`/`:` 路径穿越、拦截 `PUT /` 根路径临时文件写入、`RemoveAll`/`Rename` 不跟随末段符号链接
- [x] C-4 文件分片上传/合并限制单文件最大分片数（`maxChunksPerFile = 4096`），消除 `chunk_size=1` OOM 放大

### Phase 2（P1 高危风险，已完成）
- [x] H-1 多用户同 `device_id` 串号/互踢（`devices` 改为 `(user_id, device_id)` 复合主键与 `KickDevice(userID, deviceID)`）
- [x] H-2 `:8444`/`:8445` `negotiateTransport` 握手/AUTH 超时与 16KiB 帧限；修复 `ratelimit.Limiter` `expired()` 条件反转、调度 `Recycle()`、`overrideRule` 保留 `Period` 及 `device_id` ≤64 校验
- [x] H-3 `node_listen`（`:8445`）与 `listen_internal`（`:8444`）默认绑定收窄为 `127.0.0.1`
- [x] H-4 流平面去 `s.last`/`len(sinks)==1` 跨流串流、每流有界缓冲防卡死节点、修复 `closeStreamsForSession` 空指针/槽位泄漏、`Alive()` 判 `!IsClosed()` 与 UDP 协议校验
- [x] H-5 三层共享模型收口：`ListShareACLForUser` 补 `s.public=1`、`UpsertNodeShares` 写 `owner_id` 且不覆盖控制面绑定、`canConnect` 认 `share:` grant、`DissolveConv` 清理 `services.bind_conv`
- [x] H-6 账号与会话生命周期一致性：改密/重置/登出/TV-07 补全踢线、停用单事务原子化、`VerifyAccess` 校验 `disabled=0`、最后管理员降级/停用 TOCTOU 进事务
- [x] H-7 Agent 体系加固：`Scope` 在帧路由层强检、`sameIdentity` 禁止混用 `user:`/`agent:`、`grants` 禁止对 `agent:*` 授予永久 `acl`
- [x] H-8 文件/缩略图/撤回附件防护：配额单事务扣减、缩略图改有界 worker 池、GC 清理孤儿缩略图、`RevokeMessage` 清理关联附件或阻断已撤回附件下载
- [x] H-9 客户端安全：`imtreeclient` `tryDirect` 校验 `node.lan` 私网 IP、`mount.go` `ServiceID` 白名单防 `.reg` 注入、`trust-ca` 确认证书指纹

### Phase 3（P2 中危与系统缺陷，已完成）
- [x] M-1 `dissolve` 非成员 404 抗枚举
- [x] M-2 改密接口限速、口令长度阈值统一、`GeneratePassword` 去模偏置
- [x] M-3 `/v1` 与 `/admin` 500 响应集中脱敏
- [x] M-4 `GRP_KICK` 禁止自踢、`renameConv` 冻结判空 fail-closed、撤回时间写毫秒、`closeAfterFlush` 停止读循环
- [x] M-5 `/proxy/` 仅放行 `http`/`ws` 协议并做安全隔离、`/files` 响应补 `X-Content-Type-Options: nosniff`
- [x] M-6 PKI 改为随机 serial、`tlsx.Reloader` 增加退避重试
- [x] M-7 `imtreeclient` 处理 `TypeClose`、状态文件保存 `access_token` 及 Windows 状态文件收紧 ACL
- [x] D-1 收窄 `ux_services_node_addr` 至 `local_addr <> ''`、离线属主检查穿透 DB
- [x] D-2 审计导出改为只读连接池流式校验
- [x] D-3 `KeyRing` 持久化与 `Rotate` 重叠期修复、过期行定时 GC、`convChanges` `has_more` 修复、`ListAdminInvites` 过滤已过期记录
- [x] D-4 `bwlimit` 下行限速计在消费端而非发送入队前
- [ ] 流级信用窗口(协议 v1.1,替代 4MiB/流有界缓冲)


## 后续架构清债与真机验收（2026-12-10）
- [ ] 协议 v1 保持冻结（当前无破坏性改动必要）；v1.1 流级信用窗口与轻量群/会话事件推送按需演进
- [x] 后端 `Principal` 类型收口:新增 internal/principal(Parse/ParseOrUser/Same/RegistryKeys),收口 api/store/adminapi 全部非测试调用点(2026-12-10)
- [x] SQLite 迁移版本表统一收口:12 个 `migrate*` 收口到 `schema_migrations`(版本 1..12,重建类带结构 Verify 与外键闸门;2026-12-10)
- [x] 按会话列附件接口 `GET /v1/convs/{id}/files`(成员鉴权、已删文件/已撤回消息过滤、kind/q 过滤、seq 游标分页;2026-12-10)
- [ ] 真机与生产路径验收:ECS 公网 IP 证书(S1)热加载、Windows 命名管道实测(48h 长稳 soak 已通过 2026-12-14)
- [x] 服务扫码临时访问（2026-12-17 已完成：v13 `svc:forward` 迁移、v14 `temp_shares`/`temp_sessions`、`POST/GET/DELETE /v1/temp-shares`、`POST /v1/temp-shares/{id}/stop`、`inspect`/`redeem`、agent token、`/s` 落地页、`/proxy` 唯一 cookie + 严格路径校验 + 内存授权缓存、`CloseByShare`、grant/停用用户/群解散级联、审计；`redeem` 响应带 `share_id` 供 App 停止；Android `imtree://share` 仅转发模式已落地并 LG 真机深链验收（见前端 `docs/ANDROID.md`/`TASKS.md`））；完整方案见前端 `docs/TEMP-FORWARD-DESIGN-2026-12-15.md`；登录二维码见 `docs/QR-TEMPORARY-ACCESS-2026-12-15.md`
- [ ] 临时转发残余验收：真机相机实扫二维码、`proto=http` 服务在 ForwardOnly 的浏览器打开按钮实测、熄屏返回键退出清理按键实测（当前仅 UI 停止/代码路径验证）
- [x] 多方式登录与邮箱验证码体系（2026-12-19）：文档（DESIGN/PROTOCOL/API/ERRORS/PARAMS）先行；迁移 v15（`users.email` 部分唯一索引 + `email_codes` 表 + 过期 GC）；`internal/mail`（标准库 `net/smtp` 支持 465 implicit/587 STARTTLS + 开发 `log`）；密码登录支持 `name`（禁 `@`）/`id`/`email`；WS `AUTH(method="email_code")` + `/v1/auth/capabilities` + `/v1/auth/email-code`（login 防枚举异步发信/register 需邀请码）+ `/v1/account/email-code` + `/v1/password` 双方式（旧口令/邮箱码互斥，全端下线）+ `/v1/email`（首次绑定/换绑双方式，换绑踢其他设备）；全量单测、`-race` 与真进程 E2E `scripts/e2e/email_auth.py` 29/29 通过
- [x] 邮件系统管理配置、MX 预检与多层防刷日限（2026-12-21）：迁移 v16（`system_settings`/`mail_send_log` + 30d GC）、管理面 `GET/PUT/DELETE /v1/admin/mail`（`<DataDir>/pki/settings.key` AES-256-GCM 加密热生效、`remaining_today=-1` 表不限）与 `POST /v1/admin/mail/test` 诊断、DNS MX/A 预检（RFC 7505 Null MX/fail-open）、四层配额（全局日限/软降级/单邮箱日限/单邀请码上限）与失败不占冷却/冷却拦截不计 `failed_today`、`login_code_enabled` 开关（HTTP+WS）、`/metrics` 邮件指标与 `alerts.yml` 告警规则（共 11 条）；全量 `go test -race ./...` 通过、`email_auth.py` 29/29 通过、真进程 E2E `scripts/e2e/mail_admin.py` 56/56 通过、`alerts.yml` YAML 校验通过（注：本机无 `promtool`）

## 近期提交审计整改（2026-12-22）
- [x] 改密/重置口令/验证码改密/停用账号同事务作废该用户未消费 `email_codes`（`ChangePassword`/`SetPassword`/`ChangePasswordByEmailCode`/`DisableUserAtomic`），回归测试覆盖
- [x] 登录发码响应 `cooldown_secs` 统一取 `auth.Service.EmailCodeCooldownSecs()` 配置值，抹平真实/不存在邮箱响应差异；回归测试覆盖
- [x] `username`/`name` 禁止 32 位十六进制（大小写均拒，保留给 `user_id`）同步到校验与 PROTOCOL/API 文档
- [x] 软降级阈值统一 `store.SoftThreshold`（向上取整且至少 1，修复小 `daily_limit` 恒软降级）；`/metrics` 新增 `imtree_mail_daily_soft_ratio`，`alerts.yml`/RUNBOOK 去除硬编码 80% 阈值
- [x] 邮件 `Manager.Update/Reset` 增加 `writeMu` 串行化落库+热切换，消除并发内存/DB 不一致
- [x] SMTP `DATA` 已成功提交后忽略 `QUIT` 错误，不再误判失败并回滚用户已收到的验证码
- [x] `docs/PROTOCOL.md` §3.1/§3.5 与实现及 `docs/API.md` 对齐（capabilities 两字段、email-code purpose 必填、绑定/换绑踢线口径、username 约束）
- [x] 验证：`go build ./...`、`go vet ./...`、`go test ./... -count=1`、目标包 `-race` 全绿；`alerts.yml` YAML 校验通过
- [ ] 残余风险待评估（本轮未改）：登录发码对真实活跃账号同步执行 SQLite 写事务造成理论时序差；PUT `/v1/admin/mail` 留空密码会把当前生效口令（含 env/config 来源）加密落库导致之后 env 口令轮换不再生效；`KindEmailCode` 每邮箱桶可被未登录请求（purpose=login）耗尽造成受害者登录验证码短时 DoS

## 产品级升级 Phase 1–3（2026-12-25）
- [x] 云盘常驻与零上传副本：`POST /files/{id}/pin`（`files.pinned`，迁移 v19，索引 `idx_files_gc_ready_pin`，`ready∧pinned=1` 豁免 48h GC）、`POST /files/{id}/copy`（hardlink 优先回退流式复制，计入个人配额）
- [x] 自助找回密码：`email-code` 新增 `reset_password` 用途（绕过 `login_code_enabled` 与软降级，保留日硬上限与防枚举 200）、`POST /v1/auth/password-reset` 核验后改密并全端吊销
- [x] 群治理（owner/admin/member）：`POST /v1/convs/{id}/members/{uid}/role`、`POST /v1/convs/{id}/transfer`；`GRP_ADD` 放宽至 `owner|admin`，`GRP_KICK` 按层级校验
- [x] 扫码临时登录（迁移 v20）：`/v1/qr/login/{start,status,redeem,approve,reject}` + `GET /qr` 落地页，独立临时设备会话（`issued_tokens.session_max_exp`）
- [x] 零成本 wake-only 离线推送（迁移 v21）：`internal/push`（WebPush VAPID / UnifiedPush / webhook、SSRF 校验、强制 HTTPS、按 `(user_id, conv_id)` 合并、连续失败禁用、404/410 删除）、`/v1/push/*`、`pki/vapid.key`
- [x] 管理台系统概览与用户配额：`GET /v1/admin/overview`、`PUT /v1/admin/users/{id}/quota`，`GET /v1/admin/users/{id}` 的 `storage` 补齐 `quota_is_custom`/`default_quota_bytes`/`effective_quota_bytes`
- [x] 运维：`imtreed doctor` 只读自检、`web_dir` 静态托管（仅主 mux）、`IMTREE_ALLOWED_ORIGINS`、`deploy/docker`（Dockerfile/compose/Caddyfile/README）
- [x] 文档更新（API/PARAMS/RUNBOOK）；验证：`make test` 全绿、`go build ./...` 通过

## 近期提交审计（2026-12-26，commit 170067f「产品级升级 Phase 1–3」）
- [x] 6 单元独立审计 + 主会话回源抽查；报告归档 `docs/audit-20261226/AUDIT-20261226.md`（H=2 / M=21 / L=35 / 待拍板 5；make test 全绿、go build 通过）
- [ ] H-1 扫码临时会话经 `POST /v1/auth/l1` + WS `AUTH(l1_token)` → `IssuePair(maxAge=0)` 升为无上限会话（session_max_exp 不变量失效，30 天滑动）
- [ ] H-2 `ResetPasswordByEmailCode`/`ChangePassword`/`SetPassword`/管理员吊销不清理未消费 `l1_codes`（预签 L1 可在口令重置后复活会话）
- [ ] M-1 QR 审批无定向绑定（双向 QR 钓鱼/登录混淆；契约补桌面确认 `user_id`、手机确认设备信息）【待拍板】
- [ ] M-2 `qrPublicBase` TLS 终结反代下 scheme 判成 http，二维码/深链明文降级
- [ ] M-3 未配 `public_url` 时 `qr_url` 原样使用未校验 `r.Host`（Host 注入/钓鱼）
- [ ] M-4 匿名 `GET /v1/qr/login/{id}/status` 无限速；start/redeem 共用 `KindInvite` 10/min/IP 且无全局在途上限
- [ ] M-5 匿名 start 接受任意 `device_id`，redeem `UpsertDevice` 可对审批者同 id 设备顶号/清 token_hash
- [ ] M-6 `reset_password` 绕过软降级却计入 login 软阈值全站计数（可把登录验证码推过 80% 暂停线）
- [ ] M-7 push dispatcher `Close`×`flushKey` 竞态向已关闭 channel 发送 → 关停 panic
- [ ] M-8 push `Close` 排空最多 512 条队列 ×15s → 关停挂起数十分钟
- [ ] M-9 push 单事件共享 15s ctx 串行投递 20 订阅 → 慢端点连坐禁用健康订阅（取消也计 fail）
- [ ] M-10 push 单用户 20 订阅上限检查与写入非原子（可并发绕过）
- [ ] M-11 push SSRF 黑名单缺 NAT64/6to4/Teredo 与 192.0.0.0/24、198.18.0.0/15（启用网络下升 H）
- [ ] M-12 消息热路径同步 `notifyOfflineMembers`（成员查询+无订阅也建定时器+unread 恒 1）
- [ ] M-13 copy 时源缩略图未就绪 → 副本永不生成缩略图（永久 generating / 10min 后误报 failed）
- [ ] M-14 帧面 GRP_ADD/GRP_KICK 授权与写入非同一事务（TOCTOU 可致无主群）+ `MemberRole` 错误被弃/`==admin` fail-open
- [ ] M-15 PROTOCOL/API 契约漂移（GRP_ADD/KICK 仍写仅 owner、缺 role/transfer/members_roles、API.md `my_role` 自相矛盾）
- [ ] M-16 `GET /v1/admin/overview` 的 `disk` 恒 `{}`（`DiskState` 未导出字段且无 MarshalJSON）
- [ ] M-17 overview 8 条串行查询（messages `kind<>'revoke'` 全表）+ 后 4 条错误被静默吞
- [ ] M-18 `PUT /v1/admin/users/{id}/quota` 对 `{}`/`null` 静默重置自定义配额且无上限校验
- [ ] M-19 WS `allowed_origins` 空语义 API.md/PARAMS/ws.go 三口径矛盾（配置键 `http.allowed_origins` 也错）
- [ ] M-20 QR 契约失配：API.md redeem 写头实现读 body、API.md 缺响应/参数/错误码、ERRORS.md 缺 `ERR_QR_INVALID`、CORS 缺 `X-QR-Poll-Secret`
- [ ] M-21 迁移 v19（`files.pinned` + email_codes/mail_send_log purpose CHECK 重建 + Verify 自愈）无测试执行
- [ ] L 级 35 项：QR/推送/云盘/群治理/运维/文档（详报告 §低）；含 DESIGN/PROTOCOL/ERRORS/ADMIN-DESIGN/TRACEABILITY 同步
