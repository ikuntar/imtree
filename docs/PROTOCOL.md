# imtree 应用协议 v1(草案)

原则:文档先行,先于实现冻结;一个传输、一个解析器、一次鉴权;网关哑管道。
版本化:握手带 proto_version,老客户端兼容窗口一个版本;破坏性变更升主版本号。

## 1. 传输绑定
- 消息/控制面:WebSocket over TLS(浏览器/小客户端通吃)
- 隧道复用(Q2 已验证):hashicorp/yamux v0.1.2 over TLS1.3;强制显式配置 KeepAliveInterval 15-30s、
  MaxStreamWindowSize 分级(交互 256KB-1MB/批量≤4MB)、每流读 deadline(规避 GO-2025-3408 挂读);
  bulk 与交互分两条物理 TCP 缓解队头阻塞
- 传输抽象:Transport 接口(StreamListener/StreamDialer)+ 首字节协商 transport ID,预留 QUIC 位
  (quic-go 二期,需 Go≥1.24;UDP 被封 300ms 探测失败回退 TCP;UDP 服务转发将来走 RFC 9221 datagram)
- HTTP/2 仅用于网页控制面/云盘数据面,不做隧道 mux
- 所有平面(消息/控制/服务流)复用同一协议栈,按帧类型区分——即"同一个应用协议"

## 2. 会话与鉴权
- 账号登录:username + password → access token(短时)+ refresh token(绑 device_id)
- 委托凭证(小客户端):网页签发 signed(user, scope, exp, jti),客户端首用时提交临时公钥,
  绑定后凭证=该设备专用;握手携带,jti 黑名单可吊销
- 节点接入:出站长连接,持节点证书(云端签发);心跳保活,断线自动重连

## 3. 帧类型(统一分帧,长度前缀)
| 类型 | 方向 | 用途 |
|---|---|---|
| AUTH / AUTH_OK | C↔S | 登录或委托凭证校验 |
| MSG / MSG_ACK | C↔S | 消息发送(携带 conv_id, client_msg_id)与确认(分配 seq) |
| PULL | C→S | since_seq 补拉/历史分页 |
| NOTE | C→S | read/kp(recv 二期) |
| STREAM_OPEN / DATA / CLOSE | C↔S | 服务流复用(stream_id + service_id);网关只转发字节 |
| SVC_REG / SVC_LIST | node↔S | 服务注册/发现 |
| PING / PONG | 双向 | 心跳(隧道与会话共用) |

## 4. 消息语义(必须写死,不给实现留二义)
- seq:会话内事务递增,唯一排序依据;时间戳仅展示
- client_msg_id:客户端生成 UUID,幂等窗口 30 天,重复发送返回原 ACK
- head 键预留:attachments、reply、mentions;**编辑=原地 update+edited_at**(单真相系统,不用追加式);
  **撤回=原地 kind=revoke+墓碑行**(保留 seq,禁止物理删行,否则补拉空洞检测/游标全崩)(Q12 裁决)
- 补拉:PULL(conv_id, since_seq) → 区间列表;客户端检测到 seq 不连续即报空洞
- 多设备:游标按用户存(last_read_seq),设备级增量按各自 since_seq 拉取

## 5. 文件与共享
- 云盘:initiate(name,size,sha256) → 分片 PUT(chunk idx) → complete(sha256 校验) → 消息引用
- 共享目录:WebDAV(独立 HTTP 入口,鉴权用同一 grant 体系);挂载发现经 SVC_LIST
- 下载鉴权:grant(资源、权限、时效)+ 会话成员判定

## 6. 服务转发
- 服务 = services 表一条(node, proto, local_addr, bind_conv);ACL 随会话
- 流路径:小客户端 STREAM_OPEN(service_id) → 网关验 grant → 经节点隧道转发 → 局域网服务
- 同局域网优化:客户端与资源同网段时直连局域网节点(网关下发直连提示),否则走云端
- 连接中途 ACL 变更:存量连接不断,新连接按新规则

## 7. 测试向量(协议一致性,实现期补全)
- 幂等:同 client_msg_id 重发 N 次 → 恰一条消息、同一 seq
- 补拉:断线期间发 10 条 → since_seq 补拉恰好 10 条、顺序一致
- 流复用:同连接并发 8 条 STREAM,交错 DATA,互不串流
- 过期凭证:exp 后握手必须拒;绑定凭证在第二台设备必须拒
