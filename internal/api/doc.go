// Package api:帧会话分发层(PROTOCOL §2.2/§3.4/§4)——把一条已建立帧层的
// 连接(net.Conn 或任何 io.ReadWriteCloser)跑成一个会话循环:
// 读帧 → 鉴权前置闸 → 按帧型分发(MSG/PULL/NOTE/PING/AUTH…)→ 回帧。
//
// 设计约束:
//   - 传输无关:WS/裸 TCP 绑定属 cmd 层,本包只吃 io 抽象,帧收发全走 frame 包;
//   - 鉴权解耦:凭证逻辑在 internal/auth(并行开发中),本包只定义 Authenticator
//     小接口,auth 包编译不过不影响本包(主会话接线时替换实现);
//   - 存储解耦:同理只定义 Store 小接口,方法与 internal/store 的
//     InsertMessage/InTx/QueryRow 签名对齐,接线是薄适配器;
//   - 向前兼容:未知帧型忽略并计数(§版本化),不断连、不回 ERR。
package api

import (
	"context"
	"io"
	"net"
	"time"

	"imtree/internal/frame"
)

// ---------------------------------------------------------------- 鉴权接口

// AuthResult 鉴权成功后的主体身份(帧层据 user_id 建会话;凭证下发细节在
// AUTH_OK 载荷里由 auth 实现自填,见 AuthenticateResult)。
type AuthResult struct {
	UserID    string // user:<id> / agent:<id>(§2.3)
	DeviceID  string // 服务端权威设备号(空则回落请求 DeviceID)
	SessionID string // 会话标识(§2.3 AUTH_OK.session_id)
	ExpiresAt string // RFC3339 UTC(§2.3)
	// DevicePubkey 会话设备公钥(§6 cnf;base64url 裸 32B 或 64 位 hex 指纹)。
	// auth 实现能取到「首用绑定公钥」时填入(L1 验签通过的公钥/设备绑定指纹);
	// 取不到留空——此时 grant 带 cnf 绑定的放行路径一律拒(安全方向,见
	// Server.canConnect)。字段只增,旧实现不填不影响既有语义。
	DevicePubkey string
	IsAgent      bool     // 是否 agent 主体(H-7)
	Scopes       []string // agent 作用域白名单(H-7)
}

// AuthenticateResult S→C 的 AUTH_OK 载荷 + 身份,一次返回。
type AuthenticateResult struct {
	AuthResult
	OK *frame.AuthOKPayload // AUTH_OK 帧载荷(auth 实现填 access/refresh 等)
}

// Authenticator 凭证校验小接口——internal/auth 的接线面。
// 约定:失败必须返回 *auth.Error 形态的错误(错误串以 "ERR_XXX:" 开头),
// 本包 toErrCode 前缀映射回 ERR 帧;非该形态归 ERR_INTERNAL(§7)。
// superseded 语义(§3.4 顶号):同一 device_id 重复 AUTH 成功后,
// 旧连接由 Server 负责收到 ERR_SESSION_SUPERSEDED 并关闭,Authenticator
// 实现不必关心连接层,只做凭证与设备绑定校验。
type Authenticator interface {
	Authenticate(method string, p *frame.AuthPayload) (*AuthenticateResult, error)
}

// ---------------------------------------------------------------- 存储接口

// MsgRow 一条消息的存储行(PULL 回填用)。Tombstone=true 时 Kind 必为 "revoke",
// Body/Attachments 已在落库侧清空(§4.3,api 层只搬运形态)。
type MsgRow struct {
	Seq         uint64
	SenderID    string
	ClientMsgID string
	Kind        string
	Body        string
	Head        string // JSON 原文(可空)
	CreatedAt   int64
	Tombstone   bool
}

// Store 会话循环需要的最小存储面(与 internal/store 对齐,见各方法注释)。
type Store interface {
	// InsertMessage:seq 事务内递增 + client_msg_id 幂等(§4.1/§4.2)。
	// 幂等命中时返回原 seq、duplicate=true、err=nil;conv 不存在返回 ErrConvNotFound。
	InsertMessage(convID, senderID, clientMsgID, kind, body, attachments, head string,
		createdAt int64) (seq uint64, duplicate bool, err error)

	// RevokeTarget 把 head.reply 指向的原行改写墓碑(不占新 seq,§4.3)。
	// 返回被墓碑化的原 seq;目标行/会话不存在返回 ErrConvNotFound。
	RevokeTarget(convID string, targetSeq uint64, now int64) (seq uint64, err error)

	// MessageMeta 撤回授权所需的目标行元信息(G-14:作者 120 秒窗口 / 管理员不限)。
	// found=false 表示目标消息不存在(上层回 ERR_MSG_NOT_FOUND);senderID 空=
	// 系统消息(无作者,任何人都不算作者)。
	MessageMeta(convID string, targetSeq uint64) (senderID string, createdAt int64, found bool, err error)

	// UserRole 取用户角色(admin|member),撤回的「管理员可撤他人消息」判定用。
	// 用户不存在返回空串(按非管理员处理)。
	UserRole(userID string) (string, error)

	// ConvState 会话治理状态(冻结/解散):发送与群成员变更前的准入闸。
	// found=false = 会话不存在。
	ConvState(convID string) (frozen, dissolved, found bool, err error)

	// AdvanceReadSeq 推进用户已读水位(§2.3):仅当 seq > 当前值才更新(单调
	// 不回退);非成员/回退值一律静默 no-op。
	AdvanceReadSeq(convID, userID string, seq uint64) error

	// LastReadSeq 读用户在某会话的已读水位(未读计数/对端已读,§4.4);
	// 无成员行返回 0。
	LastReadSeq(convID, userID string) (uint64, error)

	// CheckGrant 显式授权判定(grants 表;授权模型拍板1的共享入口):
	// principal 裸 uid 或 user:<id> 均可(实现内双候选);命中未撤销未过期
	// 授权=true。devicePubkey=会话设备公钥(base64url 32B 或 kid 指纹;空=未知):
	// 授权行 cnf_pubkey 为空=任何设备可用;非空=仅同公钥设备可用,空 devicePubkey
	// 不匹配(安全方向)。流经平面 STREAM_OPEN 的非属主放行路径消费此判定。
	CheckGrant(principal, resource, perm, devicePubkey string, now int64) (bool, error)

	// ConvExists 会话存在性(ERR_CONV_NOT_FOUND 判定)。
	ConvExists(convID string) (bool, error)

	// IsMember 成员判定(ERR_NOT_MEMBER 判定,§7)。
	IsMember(convID, userID string) (bool, error)

	// MemberIDs 会话全部成员 id(广播/NOTE 转发的连接集来源)。
	MemberIDs(convID string) ([]string, error)

	// PullMessages 补拉:since_seq < seq ≤ since_seq+limit 升序,含墓碑(§4.4);
	// 同时返回会话当前 max_seq。行数可等于 limit(分批由 api 层算 has_more)。
	PullMessages(convID string, sinceSeq uint64, limit int) (rows []MsgRow, maxSeq uint64, err error)

	// MaxSeq 会话当前最大 seq(ERR_SEQ_GAP 兜底路径也可复用)。
	MaxSeq(convID string) (uint64, error)

	// ConvType 会话类型(p2p|grp;p2p 拒群成员管理)。会话不存在 → errConvMissing 语义。
	ConvType(convID string) (string, error)

	// MemberRole 成员角色(owner|admin|member);非成员 → ""(空串,nil 错误)。
	MemberRole(convID, userID string) (string, error)

	// MemberCount 会话当前成员数(群上限 50 判定)。
	MemberCount(convID string) (int, error)

	// AddMembers 加人(单事务;超出群上限 50 → ErrGroupFull)。返回实际新增数。
	AddMembers(convID string, userIDs []string, now int64) (int, error)

	// RemoveMember 踢人(条件 DELETE + RowsAffected;非成员 → errConvMissing 语义)。
	RemoveMember(convID, userID string) error

	// LeaveConv 退出(任何成员可退出=删除本人成员行;非成员 → errConvMissing 语义)。
	LeaveConv(convID, userID string) error

	// Members 会话成员裸 user_id 数组(PULL_RESP.members;字段只增)。
	Members(convID string) ([]string, error)

	// AttachMessage MSG 携带 head.attachments 时的原子落库:fileIDs 内每个文件须
	// 属主=发送者且 status='ready'(ready→linked ∧ 消息 INSERT 同一事务)。
	// 返回 AttachNotReady(非 ready)/AttachNotFound(不存在或非属主)时整体回滚、
	// 无消息行;AttachDuplicate=client_msg_id 幂等命中(seq=原 seq,零副作用)。
	AttachMessage(convID, senderID, clientMsgID, kind, body, attachments, head string,
		fileIDs []string, createdAt int64) (seq uint64, res AttachResult, err error)
}

// AttachResult MSG 附件挂接结果(api 层按此映射 §7 码)。
type AttachResult int

const (
	// AttachOK 全部挂接成功且消息落库。
	AttachOK AttachResult = iota
	// AttachDuplicate client_msg_id 幂等命中。
	AttachDuplicate
	// AttachNotReady 文件非 ready → ERR_FILE_NOT_READY。
	AttachNotReady
	// AttachNotFound 文件不存在/非属主 → ERR_FILE_NOT_FOUND。
	AttachNotFound
)

// errConvMissing store 适配器对"会话/目标行不存在"的归一化哨兵
// (对应 internal/store.ErrNotFound 语义)。
var errConvMissing = errSentinel("api: 会话或目标行不存在")

// errSentinel 最小自建哨兵(不引入 errors 包依赖面,行为同 errors.New)。
func errSentinel(msg string) error { return &sentinelError{msg} }

type sentinelError struct{ s string }

func (e *sentinelError) Error() string { return e.s }

// ---------------------------------------------------------------- 连接抽象

// Conn 一条帧连接的抽象:读写 + 干净关闭。net.Conn/WS 包装均可实现;
// 测试用 net.Pipe 的半端直接满足(只需 Read/Write/Close)。
type Conn interface {
	io.ReadWriteCloser
}

// deadlineConn 可选连接能力:读写截止期限(半开连接防护)。裸 TCP/TLS
// (net.Conn)天然实现;internal/transport 的 WS 包装(wsConn)补委托实现。
// 会话层经类型断言使用:假连接不带此能力时读写超时降级为「不设」,不影响
// 既有行为与既有测试。
type deadlineConn interface {
	SetWriteDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
}

// readLimitConn 可选连接能力:WS 连接在 AUTH 成功后放宽单帧读上限(H-2)。
type readLimitConn interface {
	SetReadLimit(int64)
}

// NodeCertConn 可选连接能力:携带经 mTLS 节点口(:8445)校验通过的客户端证书 CN。
// 生产装配下开启 SetRequireNodeMTLS(true) 后,仅实现该接口且 CN 与 SVC_REG.node_id
// 一致的连接允许注册节点/服务(安全红线三)。
type NodeCertConn interface {
	Conn
	VerifiedNodeCN() string
}

// NodeCertSerialConn 可选连接能力:携带经 mTLS 节点口校验通过的客户端证书
// 序列号(证书吊销/换证后旧会话失效判定的比对依据;空=未知,自助注册节点拒)。
type NodeCertSerialConn interface {
	VerifiedNodeCertSerial() string
}

type verifiedNodeConn struct {
	Conn
	cn     string
	serial string
}

// WithVerifiedNodeCN 把底层连接包装为带 mTLS 客户端证书 CN 身份的 Conn,
// 同时透传 SetReadDeadline/SetWriteDeadline/RemoteAddr 等可选能力。
// 证书序列号留空(仅兼容旧调用;生产节点口用 WithVerifiedNodeCert)。
func WithVerifiedNodeCN(c Conn, cn string) Conn {
	return &verifiedNodeConn{Conn: c, cn: cn}
}

// WithVerifiedNodeCert 同 WithVerifiedNodeCN,并附带证书序列号(自助注册节点
// 强制校验用:证书吊销/换证后序列号不再匹配 → 拒绝鉴权)。
func WithVerifiedNodeCert(c Conn, cn, serial string) Conn {
	return &verifiedNodeConn{Conn: c, cn: cn, serial: serial}
}

func (c *verifiedNodeConn) VerifiedNodeCN() string { return c.cn }

func (c *verifiedNodeConn) VerifiedNodeCertSerial() string { return c.serial }

func (c *verifiedNodeConn) SetReadDeadline(t time.Time) error {
	if dc, ok := c.Conn.(interface{ SetReadDeadline(time.Time) error }); ok {
		return dc.SetReadDeadline(t)
	}
	return nil
}

func (c *verifiedNodeConn) SetWriteDeadline(t time.Time) error {
	if dc, ok := c.Conn.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return dc.SetWriteDeadline(t)
	}
	return nil
}

func (c *verifiedNodeConn) RemoteAddr() net.Addr {
	if ra, ok := c.Conn.(interface{ RemoteAddr() net.Addr }); ok {
		return ra.RemoteAddr()
	}
	return nil
}

func (c *verifiedNodeConn) SetReadLimit(n int64) {
	if rlc, ok := c.Conn.(readLimitConn); ok {
		rlc.SetReadLimit(n)
	}
}

// ---------------------------------------------------------------- 节点自助注册

// NodeEnrollState 节点自助注册/登记状态的最小视图(adapters 从
// store.NodeEnrollState 转换;api 包不 import store)。Source=="self" 表示
// 自助注册节点,须强制校验绑定属主与当前证书序列号;非 self(legacy/static)
// 或 Found=false 时旧行为完全不变。
type NodeEnrollState struct {
	Source        string
	EnrolledBy    string
	OwnerID       string
	CertSerial    string
	LanCertSerial string
	Revoked       bool
	OwnerDisabled bool
	Found         bool
}

// nodeEnrollmentStore 节点自助注册状态取数面(可选:StoreAdapter 实现;桩/旧
// 装配未实现时按 Found=false 处理,legacy 行为不变)。
type nodeEnrollmentStore interface {
	NodeEnrollment(ctx context.Context, nodeID string) (NodeEnrollState, error)
}

// __APPEND_DOC__
