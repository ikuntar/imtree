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
	"io"
	"time"

	"imtree/internal/frame"
)

// ---------------------------------------------------------------- 鉴权接口

// AuthResult 鉴权成功后的主体身份(帧层据 user_id 建会话;凭证下发细节在
// AUTH_OK 载荷里由 auth 实现自填,见 AuthenticateResult)。
type AuthResult struct {
	UserID    string // user:<id> / agent:<id>(§2.3)
	SessionID string // 会话标识(§2.3 AUTH_OK.session_id)
	ExpiresAt string // RFC3339 UTC(§2.3)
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

	// EditMessage 原地更新编辑(§4.3):仅原 sender 可编辑,不产生新 seq、不改
	// client_msg_id;head JSON 与列同步 edited_at(epoch 毫秒)/edit_count。
	// found=false=目标消息不存在;found=true 且 author=false=非作者被拒;
	// editCount 为更新后的编辑计数(仅 author=true 时有意义)。
	EditMessage(convID, senderID string, targetSeq uint64, body, head string,
		editedAt int64) (found, author bool, editCount int64, err error)

	// AdvanceReadSeq 推进用户已读水位(§2.3):仅当 seq > 当前值才更新(单调
	// 不回退);非成员/回退值一律静默 no-op。
	AdvanceReadSeq(convID, userID string, seq uint64) error

	// LastReadSeq 读用户在某会话的已读水位(未读计数/对端已读,§4.4);
	// 无成员行返回 0。
	LastReadSeq(convID, userID string) (uint64, error)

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
}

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

// __APPEND_DOC__
