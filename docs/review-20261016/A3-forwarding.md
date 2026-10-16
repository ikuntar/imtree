# A3 需求审计——服务转发 + 局域网 + 限速 + 交互判据

审计对象:imtree(Go,`/opt/imtree`),只读审计。
需求基准:`docs/DESIGN.md`(§2/§3/§5)、`docs/PARAMS.md`(Q2/Q4/Q5/Q6/Q7/Q15)、`docs/PROTOCOL.md`(§6.2)。
审计日期:2026-10-16。

| 需求条目 | 实现位置(文件:行) | 测试位置(测试函数名) | 状态 | 差距说明 |
|---|---|---|---|---|

| SVC_REG/SVC_LIST 注册发现(DESIGN §5.3/PROTOCOL §6)|internal/api/stream.go:190-219(handleSvcReg/handleSvcList)+internal/services/registry.go:71-152(Register/List/Summaries)|stream_test.go(handleSvcReg/LIST 相关)|✅|注册全量覆盖幂等、冲突 ERR_SVC_CONFLICT、node.online 实时位均在 |
| STREAM 流转发不落盘(Q4)|internal/api/stream.go:291-326(handleData 哑管道)+services/registry.go 包注|stream_test.go/handleData 系列|✅|载荷裸字节转发,拷贝帧仅改 RID,无 temp 缓冲 |
| **STREAM_OPEN 验 grant/scope(svc:connect)+会话 ACL(PROTOCOL §6.2 第1步)**|internal/api/stream.go:224-263(handleStreamOpen)|internal/api/stream_test.go|❌|**搜 `svc:connect`/`ScopeDenied`/ACL 在 internal 全库:仅 adminapi/auth 包有 ERR_SCOPE_DENIED,stream.go 全无调用。handleStreamOpen 只做 Validate()→Lookup()→Alive()→bind→转发→ACK,无任何 scope/grant/会话成员校验。文档声称的第1步鉴权缺失。** |
| 服务可见性按权限过滤(SVC_LIST)|internal/services/registry.go:127-152(List 返回全部条目)|—|❌|List() 无 principal/scope 入参,返回注册表全部服务;对无权限客户端不隐藏任何条目。搜 `access`/`required_scope` 过滤未找到 |
| 局域网直传 Q5(候选提示+实测探测+中继兜底)|internal/noded/core_auth.go:61-70(DirectHint=lan/relay)+internal/clid/ops.go:191-197 候选登记、206-260(实测探测 tryDirect DialContext 2s)+226-230(失败降级 directLANFail)|noded_test.go:TestSvcRegLANAnnouncement;clid_test.go:TestDirectShortcut/TestDirectFallbackRelay|✅|三段式齐:①候选提示(direct_hint=lan+LAN 私网地址);②直传前实测探测(拨号超时 2s);③失败即摘候选走云端 relay(永久可用)。**小差:判定缓存 TTL/网络切换作废(Q5)未见实现** |
| UDP Q6(4-tuple/30s 回收/RFC9298/mosh 迁移)|仅 internal/frame/types.go:203(ProtoHint 字段保留 tcp\|udp)|—|❌|搜 `udp`/`4-tuple`/`9298`/`9221` 在 internal:除 ProtoHint/SvcEntry 字段与 wgprofile 监听端口外无 UDP 路径。proto_hint=udp 无任何处理分支,实际仍走 yamux TCP 转发。伪连接表/回收/源校验/回程迁移全缺 |
| 隐私:网关哑管道不解析载荷(DESIGN 裁决)|internal/api/stream.go:291-294 + services/registry.go:2-3 + api/server.go:159|stream_test.go|✅|多处显式注释+仅改帧头 RID 不改载荷 |
| 限速 Q15 三层字节令牌桶(流/用户/节点)|internal/bwlimit/bwlimit.go:1-177(New/Wait 三层)+stream.go:313-320(handleData 接线)|bwlimit_test.go:TestDefaultQ15|🟠|三档默认 `DefaultQ15`=1MB/s 单流、2MB/s 用户、**10MB/s 节点**(硬编码);与拍板「节点档=出口标称×80%」不符——代码注释自承 10MB/s 是 100Mbps 出口**示例值/占位**,「80% 出口」未实现(New 需按实际出口重算)。流/用户两档与拍板一致 |
| Q15 并发上限(conns/rps)|仅 frame/types.go:246-257(SvcEntry.limits{rps,conns} 字段)|—|❌|搜 `MaxConns`/`conns`/并发上限 无实现;limits.conns 只声明不执行,STREAM_OPEN 无限连流保护 |
| 节点证书鉴权(node_cert / mTLS)|internal/noded/core.go:39-44(ClientCertPath/KeyPath)+core_auth.go:14-41|noded_test.go(newTestNode 注释:证书链有独立集成测试)|🟠|mTLS 客户端叶证书装载已实现,**但节点身份鉴权 v1 走 AUTH method=password 的 agent 账号**(core_auth.go:37-41),node_cert 设备证书鉴权为设计申报、后续替换(「node_cert 鉴权落地后替换 buildAuthPayload」)|
| 消息到达<500ms 服务端支撑(广播路径同步性/队列上限)|internal/api/handlers.go:203-218(deliver 同步遍历成员)+registry.go:1-8、102-104|api_test.go:TestMsgIdempotent|🟡|deliver 在帧循环内**同步**遍历 MemberIDs→逐会话非阻塞 Enqueue,每会话独立 writer goroutine;**队列无上限**(registry 注:「v1 队列不设上限——丢消息=协议事故」)。无 500ms 端到端时延测试 |
| 断网发送队列的服务端支撑(client_msg_id 幂等)|internal/store/messages.go:19-68(InsertMessage 幂等)+api/handlers.go:56-66(status=duplicate)|store_test.go:TestClientMsgIDIdempotent(V/API_doc TV-01)|✅|同 conv 同 client_msg_id 命中→回原 seq、duplicate 不重播;唯一约束兜底并发。客户端侧断网队列不在本仓 |
| 限流接线各关键点|api/server.go:132-143(MSG 分发前 KindMsg)+files/handlers.go:210/347(KindUpload)+transport/tcp.go:108 & ws.go/67(KindConn)|ratelimit_test.go:TestMSGRateLimit/TestLoginRateLimit|🟠|限流接入 MSG/上传/连接建立;**STREAM_OPEN、SVC_REG 未接 KindMsg/流级限流**(流字节走 bwlimit 但无 rps 闸)|
| 审计接线各关键点|internal/audit/audit.go:23-35(Action 词表含 stream_open/node_register)|audit_test.go(仅直接调用 Log)|🟠|审计器与动作词表齐备,**但 ActionStreamOpen/ActionNodeRegister 在 internal 生产代码零调用**(搜索仅出现在 audit_test.go);files 侧仅接线 admin_op(SetAudit)。STREAM_OPEN/节点注册未落审计 |
| Q7「仅绑 127.0.0.1」默认|internal/config/load.go:17|—|❌|默认 `ListenAddr=":8443"` **绑全部网卡**,非 127.0.0.1;文档「端口未裁决」占位。Q7 要求手机小客户端绑回环,服务端默认未收敛到回环 |
| Q2 挂钩(隧道/多路复用选型 yamux)|stream.go:1-15 包注(v1 无 yamux,改用帧头 RID 流标签)|stream_multi_test.go:TestMultiStreamInterleave/TestTwoClientsSameRID|🟠|Q2 拍板首期 hashicorp/yamux over TLS1.3;**本仓未引入 yamux**,以「帧头 RID=流标签」替代数据流并申报「yamux 接入时仅替换 DATA 归属判定一处」。quic 二期未见 |
| 节点离线收敛(SVC_LIST node.online=false / 隧道断回 CLOSE)|services/registry.go:127-152(List 用 Provider.Alive)+stream.go:243-245(ERR_NODE_OFFLINE)|noded_test.go:TestCloseConvergence/TestReconnectAfterKick;reconnect_regress_test.go:TestRegress_断线5s恢复|🟠|发现路径 online 实时位已实现(条目保留);STREAM_OPEN 对离线提供方回 ERR_NODE_OFFLINE。**§6.2 第4步「隧道断→网关向客户端回 CLOSE(ERR_NODE_OFFLINE)」未在 api 找到主动下发路径**,既有流在节点掉线时无主动收敛(仅新连接被拒) |
<!--END-->
