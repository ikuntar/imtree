# 白盒红队(实现层):假设表与复现集

只读 `internal/` 源码(不看 `docs/`),按「实现分支」推可断言缺陷,再落到可执行帧序列 /
HTTP 请求。与 `scripts/verify/redteam_black/`(文档→外部攻法)互补:黑队问「承诺的防护在不在」,
白队问「代码里这条分支到底判没判」。

- 脚本:`scripts/verify/redteam_white/run.py`(自包含;复用 `scripts/e2e/journeys.py` 的
  `build()/start_gateway()/seed_users()/PORTS/FrameClient`,种子账号 admin/alice/bob)
- 跑法:`python3 scripts/verify/redteam_white/run.py`(全量)/ `-k W3`(单条)
- 判定:**PASS=防御有效**、**FAIL=可利用/实现缺陷**、**ERROR=脚本或环境异常(不构成结论)**
- 退出码:任一条 FAIL 或 ERROR 即 1;全 PASS 时清理临时目录,否则保留现场并打印 `gw.log` 尾

## 假设表

| ID | 代码位置(file:line) | 缺陷类型 | 复现手法(最小请求/帧) | 预期防护 | 严重度 |
|----|--------------------|----------|----------------------|----------|--------|
| W1 | `internal/store/messages.go:228`(EditMessage;sender 判定 244,UPDATE 256)/ `internal/api/handlers.go:144`(handleEdit,无墓碑/状态闸) | 状态机缺口:墓碑非终态 | alice 发 `MSG(kind=text)` 得 seq=S → `MSG(kind=revoke, head.reply=S)` → `MSG(kind=edit, seq=S, body="复活")` → bob `PULL` | 对 `kind='revoke'` 行的编辑应被拒(`ERR_MSG_NOT_FOUND`/`ERR_SCOPE_DENIED`);PULL 中该 seq 的 `body` 必须为空 | **高**(管理员审核撤回可被作者原地复写) |
| W2 | `internal/api/handlers.go:154`(`headJSON, _ := splitHead(...)`,丢弃 attachJSON,不调 AttachMessage);对照 `handleMsg:90-111` 的逐附件校验 | 校验遗漏:附件属主/ready 判定被 edit 路径绕过 | bob 上传 ready 文件 F(未挂接)→ alice 在自己消息上 `MSG(kind=edit, seq=S, head.attachments=[{file_id:F}])` → bob `PULL` 看 `head.attachments` | `head.attachments` 只能引用「属主=发送者 ∧ status=ready」的文件(`AttachFilesToMessage` 条件 UPDATE),edit 路径同样受限 | 中(伪造附件指针 + 客户端展示不存在/他人文件) |
| W3 | `internal/files/handlers.go:398`(loadOwnFile:属主 *或* 挂接会话成员)、`:700`(hold)、`:738`(release)、`:569`(complete 幂等分支);`internal/store/files.go:61`(HoldFile 无 owner 条件) | 读写权限混淆:能读即可改资源属性 | alice 上传 F 并以 `head.attachments` 挂进 c(alice+bob)→ bob `POST /files/F/hold`、`/release`、`/complete` | 非属主的 hold/release 应 403/404(只读权限不得改 hold);complete 对非属主不应回 200 | 中(跨用户改写资源保留策略;黑队 B4 只覆盖「未挂接私有文件」,此条是 linked 分支) |
| W4 | `internal/store/group.go:60`(AddMembers;循环 INSERT 73-95 无存在性/长度校验)/ `internal/api/handlers.go:426`(错误映射只认 GroupFull/ConvMissing);对照 `internal/adminapi/endpoints.go:90-100`(createConv 逐个 userExists) | 入参校验缺失 + 错误码错位 | owner alice `GRP_ADD{members:["u-ghost-w4"]}` / `{members:["a"*3000]}` | 非法成员应回 `ERR_BAD_REQUEST`/`ERR_NOT_MEMBER` 等 4xx 业务码,且不写库 | 中低(靠 FK 兜底成 `ERR_INTERNAL`;同一语义在两处口径不同) |
| W5 | `internal/api/handlers.go:368`(AdvanceReadSeq 传客户端 seq)/ `internal/store/messages.go:309`(WHERE 仅 `last_read_seq < ?`,无 max_seq 上界) | 缺上界夹取:自报水位污染 | bob `NOTE{type:"read", seq:1e9}` → bob `PULL` 看 `last_read_seq` / `members_read` | 水位应夹到会话当前 `max_seq`(否则未读计数永久 0,且该值广播给其他成员) | 低 |
| W6 | `internal/api/handlers.go:473`(handleGrpLeave:任何成员含 owner)/ `internal/store/group.go:110`(LeaveConv 无 owner 拦截)/ `internal/store/conv_gov.go:96-101`(解散只认 role='owner') | 状态机缺口:无主群 | alice(owner)`GRP_LEAVE` → alice `GRP_ADD` / bob `GRP_ADD` / 双方 `POST /v1/convs/{id}/dissolve` | owner 退群应被拒或自动转移 owner,群不得进入「无人可治理」态 | 中低(群永久不可解散/不可加人,只能被平台冻结) |
| W7 | `internal/api/registry.go:79`(attachDevice 按 deviceID 全局)、`internal/api/server.go:325`(顶号踢线)、`internal/auth/device.go:39`(devices PK=id,ON CONFLICT 不改 user_id) | 命名空间塌缩:跨用户顶号 | bob 以 `device_id=shared-w7`(alice 在用)登录 → 观察 alice 连接是否收到 `ERR_SESSION_SUPERSEDED`/EOF | 顶号只应发生在同一 user 的同一 device;他人 device_id 不得断开我的连接 | **高**(任意用户可踢任意在线会话;设备行归属串号) |
| W8 | `internal/api/shares.go:230`(sanitizeSvcBind 只查会话存在性,不查成员);对照 `internal/adminapi/grants.go:148-161`(conv 型分享要求签发者为成员) | 策略不一致:服务可挂进他人群 | alice(不在 c-w8)`SVC_REG{services:[{id:"svc:w8", bind_conv:"c-w8"}]}` → bob `SVC_LIST` | 非该会话成员声明 `bind_conv` 时应忽略该绑定(与 grants conv 型同口径);或至少在服务条目里暴露属主 | 中低(向他人群的共享服务列表注入条目;SVC_LIST 不含 owner,成员无法辨别来源) |

## 结论口径(为什么这些「能据代码直接断言」)

- **W1**:`EditMessage` 的 SQL 只有 `WHERE conv_id=? AND seq=? AND sender_id=?`,没有任何
  `kind<>'revoke'` 条件;`handleEdit` 也不查 `ConvState`。撤回把行改成 `kind='revoke', body=NULL`,
  但 `sender_id` 保留 —— 于是「作者」与「墓碑」两条事实同时成立,编辑必然命中。
- **W2**:`handleMsg` 走 `AttachMessage`(条件 UPDATE `owner_id=? AND status='ready'`,失败整体回滚),
  `handleEdit` 却是 `headJSON, _ := splitHead(p.Head)` —— 显式丢弃 attachments 子集、直接写 head 列。
  这不是「少加一层防护」,而是两条写 head 的路径校验强度不同。
- **W3**:`loadOwnFile` 的注释自己写着「鉴权=属主或会话成员」,但 hold/release/complete 三个**写**端点
  复用它;`store.HoldFile` 的 UPDATE 只有 `WHERE id=? AND status IN ('ready','linked')`,不带 owner。
  结果:读权限 = 写权限。
- **W4**:`AddMembers` 的注释只承诺「幂等跳过 + 上限 50」,没有任何 `users` 存在性查询;而同一语义在
  `adminapi.createConv` 里是逐个 `userExists`。缺校验的直接后果是 FK 报错走 `default:`
  分支 → `ERR_INTERNAL`(客户端非法输入被报成 500 语义)。
- **W5**:`AdvanceReadSeq` 的 `WHERE last_read_seq < ?` 只保证单调,不保证 ≤ `conversations.seq`;
  该列同时是 `PULL_RESP.last_read_seq` 与列表页 `members_read` 的数据源。
- **W6**:`grpPrecheck(needOwner=false)` 对退群放行(注释:「冻结不该把人关在群里」),但 owner 也走这条
  分支,而 store 侧没有任何 owner 转移;`DissolveConv` 的授权判定是
  `SELECT role ... WHERE conv_id=? AND user_id=?` + `role!='owner' → notOwner`,群主一走就再无 owner。
- **W7**:`registry.attachDevice(deviceID, sess)` 的键只有 device_id,`devices` 表主键也只有 `id`
  (`ON CONFLICT(id) DO UPDATE` 不改 `user_id`)。所以 device_id 实际上是**全局唯一命名空间**,
  由客户端自选:任何人填别人的 device_id 就能顶掉对方连接。
- **W8**:`sanitizeSvcBind` 的注释明确「校验用会话表而非成员表」;而 `createGrant` 对 `conv:` 型
  principal 强制 `convMembership(convID, uid)`。同一件事(把资源分享给某个会话)两条路径两套策略。

## 附:未列入断言、但读代码时记录的可疑点(供人工复核)

1. `internal/adminapi/account.go:128-136`(邀请核销建号)与 `:172`(管理员建号)都不校验口令长度/
   用户名长度,而 `auth.SetPassword` 要求 ≥8 rune —— 口令策略只在「重置口令」路径成立。
2. `internal/adminapi/conv_gov_api.go:74` 的 p2p 拦截写成 `if typ, terr := ...; terr == nil && typ != "" && typ != "grp"`:
   取会话类型出错时**跳过** p2p 判定,而 store.DissolveConv 自己不再判 type(注释写「上层先判」)——
   取数故障即可让 p2p 会话被「解散」。正常不可触发,故不计入假设。
3. `internal/store/attach.go:56-70` 对同一 `file_id` 重复出现(客户端把同一附件写两次)会在第二次
   条件 UPDATE 命中 0 行 → 整个消息回滚成 `ERR_FILE_NOT_READY`(幂等语义被误用为失败)。
4. `pkg/imtreeclient/daemon_unix.go:35-48` 的「连不上就删残留 socket」判据:守护进程存活但
   accept 队列满/瞬时拒绝时会被误判为死文件并删除。
