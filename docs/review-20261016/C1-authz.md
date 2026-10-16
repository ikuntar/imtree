# C1 帧通道授权面审计（越权重点）

范围：internal/api/ 非测试文件（server.go/handlers.go/stream.go/registry.go）+ internal/services/ + internal/adapters/
只读审计。结论分「确认有漏洞 / 确认安全 / 未证实」。

## 待查问题清单
1. STREAM_OPEN 绑定前是否检查 service_id 授权（重点）
2. SVC_LIST 是否按调用者过滤
3. SVC_REG 身份/冲突规则
4. 多流 DATA 路由隔离（ridKey/bySess/byStream/CLOSE）
5. MSG/PULL/NOTE 成员资格
6. 未认证前置闸

## 发现

### (1) STREAM_OPEN 授权检查 —— 确认有漏洞【P0/P1】
`internal/api/stream.go:224-263 handleStreamOpen`：仅做 `services.Lookup(service_id)` + `Provider.Alive()` + `Validate()`，随后 `bind` 并把帧转发给提供方。**全流程无任何调用者授权判定**——不查 grant、不查 scope(svc:connect)、不查会话 ACL、不查「服务属主==调用者」。
证据：
- `stream.go:238 ent, ok := srv.services.Lookup(*p.ServiceID)`（仅存在性）
- `stream.go:243 if !ent.Provider.Alive()`（仅在线）
- `stream.go:251 srv.streams.bind(...)`（直接绑定，无授权闸）
利用场景：任意已登录用户（只要能否通过前置认证闸）发送 `STREAM_OPEN{service_id="某人家NAS:445"}` 即可绑定并**经网关访问他人局域网内网资源**，正是任务担心的越权。
修复：绑定前校验 (caller, service_id) 授权——grant 表/scope `svc:connect`/服务属主或显式 ACL；无授权回 ERR_FORBIDDEN。

### (2) SVC_LIST 是否按调用者过滤 —— 确认有漏洞【P1 信息泄露】
`internal/api/stream.go:210-219 handleSvcList`：直接 `srv.services.List()` 回全量，**无任何按调用者过滤**。
证据：`stream.go:217 Services: srv.services.List(),`
利用场景：任意登录用户拉取全量服务清单，若条目含他人节点 lan 内网地址/服务名，即泄露内网拓扑（配合 (1) 直接可用作越权目标清单）。
修复：按调用者可见性（属主/ACL/grant）过滤 List 结果。

### (4) DATA 路由隔离 —— 部分确认安全 + 确认有漏洞
- **ridKey 含 *Session，确认安全**：`stream.go:50-53 ridKey{sess, rid}`；`lookupByCliRID`(132)/`lookupByProvRID`(140) 均以 (会话,RID) 复合键查。用户 A 无法猜指针伪造他人会话键，跨用户注入 RID 不成立。
- **bySess 回退不跨用户，确认安全**：`activeOf`(148) 仅按 `bySess[sess]` 返回**调用者自己**的单活跃流，A 只能命中自己的流。
- **CLOSE 不校验归属 —— 确认有漏洞【P0/P1】**：`stream.go:266-289 handleStreamClose` 用全局 `byStream[stream_id]` 定位(276-278)，命中后：`if b.client==sess { b.provider.Send(f) } else { b.client.Enqueue(f) }`(281-285)。**未检查 sess 是否属于该流**。用户 A 用猜测的 stream_id 发 CLOSE → 命中 B 的流 → 把 CLOSE 帧塞给 B 的 client/provider 且 `unbind` 销毁 B 的绑定（关他人流/DoS）。
- **stream_id 碰撞 —— 确认有漏洞【P2 加固】**：`bind`(91-104) 用全局 `byStream[b.streamID]=b`，`unbind`(106-129) 也按裸 stream_id 调度。两用户用相同 stream_id 时后者覆盖 byStream，且 A 关流会误删/触发 B 的绑定清理（`if r.byCliRID[k]==b` 防误删，但 byStream 已覆盖 → 归属错乱/DoS）。
  修复：CLOSE 与 unbind 校验调用者属于该流；byStream 键改为 (client,*Session) 或 (streamID,发起会话)。

### (3) SVC_REG 身份/冲突 —— 确认有漏洞（服务劫持）【P0/P1】
`internal/api/stream.go:181-207 handleSvcReg` 用**客户端自报的 `*p.NodeID`** 调 `services.Register(*p.NodeID, sess.UserID(), p.Services, prov)`(201)。`internal/services/registry.go:71-97 Register` 的冲突判定为 `old.NodeID != nodeID`(75/79)——**只比对 node_id 字符串，与 owner/user 无关**。
- **node_id 可伪造/未绑定账号**：无节点类账号要求；`node_cert` method 在 `adapters/auth_adapter.go:55-58` 直接占位拒（"二期接线"），任何 `user:` 会话都能 SVC_REG。
- **同名覆盖=劫持（确认可利用）**：攻击者传 `node_id = 受害者 node_id` → `old.NodeID == nodeID` → 不触发 conflict → `removeNodeLocked(nodeID)`(84) **删除受害者全部条目** → 装入攻击者服务集，Owner=攻击者。受害者服务被顶替。
- **任意 service_id**：scheduler 无白名单，攻击者可注册任意 id/name；仅当该 id 已被**其他 node_id** 持有才报 ErrSvcConflict(76)。
- **同 node 重注册**：允许（幂等覆盖，符合 §6.1）。
- 附带：`registry.go:100 Unregister` 全仓**无生产调用点**（仅测试）——节点断连不清服务，离线节点条目常驻（与 B-protocol 结论一致，影响可见性/劫持窗口）。
修复：node_id 必须由会话身份派生或校验 nodes 表属主（拒绝 node_id != 本账号），冲突判定改为按 (owner/node 属主) 而非裸字符串。

### (5) MSG/PULL/NOTE 成员资格 —— 确认安全（有 1 处加固项）
- `handlers.go:42` MSG、`80-83` revoke、`124` PULL、`171` NOTE 均先调 `requireMember(sess,f,conv,uid)`→`store.IsMember`(`adapters/store_adapter.go:107-120`，SQL `conversation_members WHERE conv_id=? AND user_id=?`)。**conv_id 来自客户端时确实按成员资格校验**；非成员回 `ERR_NOT_MEMBER`(§7)。发/拉/收三路径成员判定到位。
- `deliver`(`handlers.go:205-218`)按 `store.MemberIDs(conv)` 取全体成员，非成员不可收。
- 【加固 P2】`handlers.go:190 requireMember` 未判 `srv.store==nil`：`NewServer` 允许 nil store(`server.go:53`)，却在此之前调用 `srv.store.IsMember` → nil 接口 panic。生产装配必接 store，风险限于错配部署；与 `server.go` 注释「缺依赖回 ERR_INTERNAL」不符。

### (6) 未认证前置闸 —— 确认安全
`internal/api/server.go:122-131 dispatch`：`TypeAuth` 单独放行(123)，其余先 `if !sess.IsAuthenticated()`(127) → 回 `ERR_NOT_AUTHENTICATED` 并 return。未经 AUTH 无法到达 STREAM_OPEN/SVC_REG/SVC_LIST/DATA/MSG/PULL/NOTE 任一分发，前置闸成立。

### 授权面总论
全仓 grep `grant|svc:connect|authorize|Forbidden` 在 `internal/` 下**无任何服务连接授权判定点**（命中仅 docs/schema.sql/adminapi 的 HTTP 403 与 files 的 TODO）。schema 已定义 `services.required_scope`(`db/schema.sql:269` 默认 `svc:connect`)与 `services.bind_conv`(264)、`grants` 表(298)，但 **api 层 STREAM_OPEN/SVC_LIST 完全未消费这些字段** → 协议预期的「网关验 grant + 会话成员」未实现，正是 (1)(2)(3) 三个越权的根因。

<!--END-->
