// §7 错误码常量与映射:本包所有错误路径统一走 frame.NewErrFrame。
// auth 包错误(*auth.Error 序列化为 "ERR_XXX: message")在 api 层做前缀解析,
// 不 import internal/auth——解耦并行开发,auth 编译不过不影响本包。
package api

import (
	"errors"
	"log"
	"strings"

	"imtree/internal/frame"
)

// §7 码表(会话分发层会用到的全集;HTTP 映射仅供对照,本包只发帧)。
const (
	ErrNotAuthenticated    = "ERR_NOT_AUTHENTICATED"
	ErrTokenExpired        = "ERR_TOKEN_EXPIRED"
	ErrTokenRevoked        = "ERR_TOKEN_REVOKED"
	ErrDeviceMismatch      = "ERR_DEVICE_MISMATCH"
	ErrScopeDenied         = "ERR_SCOPE_DENIED"
	ErrSessionSuperseded   = "ERR_SESSION_SUPERSEDED"
	ErrVersionMismatchCode = "ERR_VERSION_MISMATCH"
	ErrFrameTooLargeCode   = "ERR_FRAME_TOO_LARGE"
	ErrBadFrameCode        = "ERR_BAD_FRAME"
	ErrMsgTooLarge         = "ERR_MSG_TOO_LARGE"
	ErrConvNotFound        = "ERR_CONV_NOT_FOUND"
	ErrConvFrozen          = "ERR_CONV_FROZEN" // 会话被管理员冻结(只读)
	ErrNotMember           = "ERR_NOT_MEMBER"
	ErrMsgNotFound         = "ERR_MSG_NOT_FOUND"
	ErrSeqGap              = "ERR_SEQ_GAP"
	ErrRateLimitedCode     = "ERR_RATE_LIMITED"
	ErrInternalCode        = "ERR_INTERNAL"
	// ErrBadRequestCode 业务层参数拒绝(HTTP 400 语义;§7 无帧面 400 专码,
	// 与 files/adminapi 的 ERR_BAD_REQUEST 同值)。语义:请求可解析、帧边界完好,
	// 仅业务前置条件不满足 → 回 ERR 但**不断连**(区别于 ERR_BAD_FRAME)。
	ErrBadRequestCode = "ERR_BAD_REQUEST"
	// 附件挂接(§7 文件面码;MSG 路径引用文件时本包直接发)。
	ErrFileNotFound = "ERR_FILE_NOT_FOUND" // 404 文件不存在/非属主
	ErrFileNotReady = "ERR_FILE_NOT_READY" // 409 引用非 ready 文件
	// ErrQuotaExceeded 群成员数超上限(§7 507;群 ≤50 人,DESIGN §8)。
	ErrQuotaExceeded = "ERR_QUOTA_EXCEEDED"
	// §7/§6 服务流相关码(PROTOCOL §7 码表;TV-12 文本用 "ERR_SVC_NOT_FOUND",
	// §7 表钉死同名,以此为准)。
	ErrSvcNotFoundCode = "ERR_SVC_NOT_FOUND"
	ErrSvcConflictCode = "ERR_SVC_CONFLICT"
	ErrNodeOfflineCode = "ERR_NODE_OFFLINE"
	// ERR_STREAM_TIMEOUT 心跳失联时对绑定流回 CLOSE(近似 HTTP 408;retryable=false)。
	ErrStreamTimeoutCode = "ERR_STREAM_TIMEOUT"
	// ERR_PROTOCOL_STATE 状态机冲突(如重复 AUTH;§7 拆码,与 ERR_INTERNAL 区分)。
	ErrProtocolStateCode = "ERR_PROTOCOL_STATE"
	// ERR_QUEUE_FULL 并发闸拒绝(§7;429,retryable=true):每用户 in-flight bulk
	// 流 >3 且等待队列满(≥20)、或排队 10min 超时。载荷带 queue_pos(见 ErrPayload)。
	ErrQueueFullCode = "ERR_QUEUE_FULL"
	// ErrDirectFailedCode 直传短路探测/传输失败、自动降级云端中继(§7 502)。
	// 降级是成功路径(云端中继永久兜底);该码只用于可观测(客户端 warn 日志/
	// 本地提示),服务端不主动发此 ERR 帧。码值与 frame.ErrDirectFailed 同源。
	ErrDirectFailedCode = frame.ErrDirectFailed
)

// 消息体上限(§4.3:body ≤4000 rune、整条 ≤64KB,超限拒收不拆分)。
const (
	MaxBodyRunes     = 4000
	MaxMsgBytes      = 64 * 1024
	DefaultPullLimit = 200 // §2.3 PULL limit 默认
	MaxPullLimit     = 500 // §2.3 PULL limit 上限
)

// retryableFor 码表 retryable 判定:与 PROTOCOL §7「retryable=true 码清单」
// 一一对齐(勘误 2026-10-16):ERR_RATE_LIMITED/ERR_QUEUE_FULL/ERR_NODE_OFFLINE/
// ERR_INTERNAL(≤3 次,由客户端限次)给 true;其余一律 false(未列码默认 false)。
func retryableFor(code string) bool {
	switch code {
	case ErrRateLimitedCode, ErrNodeOfflineCode, ErrQueueFullCode, ErrInternalCode:
		return true
	// ERR_FILE_NOT_READY=retryable 仅一次(§7 注;次数控制归客户端)
	case ErrFileNotReady:
		return true
	}
	return false
}

// ErrGroupFull 群成员数超上限哨兵(store→适配器→api 同值传递,errors.Is 可判;
// api 层映射 ERR_QUOTA_EXCEEDED)。
var ErrGroupFull = errSentinel("api: 群成员数超上限")

// ErrUnknownMember 待加入成员不存在/id 非法(W4):客户端输入错误,API 层映射
// ERR_BAD_REQUEST,不得落成 500(此前靠 FK 报错兜底)。
var ErrUnknownMember = errSentinel("api: 待加入成员不存在或 id 非法")

// errFromCode 统一构造 ERR 帧:rid 回填请求帧 rid;retryable 查码表。
func errFromCode(code, message string, rid uint32) *frame.Frame {
	return frame.NewErrFrame(code, message, rid, retryableFor(code), afterMsFor(code))
}

// errFromCodeQueue 语义同 errFromCode,额外带 queue_pos(ERR_QUEUE_FULL 专用:
// 回填该用户当前 in-flight 流数/排队位置;字段只增,其余码不设此字段)。
func errFromCodeQueue(code, message string, rid uint32, queuePos int) *frame.Frame {
	p := frame.ErrPayload{
		Code: &code, Message: message, RIDRef: int64(rid),
		Retryable: retryableFor(code), QueuePos: queuePos,
	}
	return frame.MustJSONFrame(frame.TypeErr, rid, p)
}

// errFromCodeAfter 允许调用方指定退避提示(after_ms,ERR_RATE_LIMITED 用)。
func errFromCodeAfter(code, message string, rid uint32, afterMs int64) *frame.Frame {
	return frame.NewErrFrame(code, message, rid, retryableFor(code), afterMs)
}

// afterMsFor 各码默认 after_ms:仅 retryable 码有意义,限速类示意 1000ms。
func afterMsFor(code string) int64 {
	if code == ErrRateLimitedCode {
		return 1000
	}
	return 0
}

// internalErrMessage 对外统一内部错误文案:M-3 通则——内部错误串(store:/SQL
// constraint 名/驱动文本)只进日志,不进 ERR.message(防泄露表结构与 SQL 串)。
const internalErrMessage = "服务端内部错误,请稍后重试(§7)"

// enqueueInternalErr 内部错误统一出口:日志留原始错误串,帧里只回通用文案。
func (srv *Server) enqueueInternalErr(sess *Session, f *frame.Frame, err error) {
	rid := uint32(0)
	typ := byte(0)
	if f != nil {
		rid, typ = f.RID, f.Type
	}
	log.Printf("api: 帧 0x%02X(rid=%d)内部错误: %v", typ, rid, err)
	sess.Enqueue(errFromCode(ErrInternalCode, internalErrMessage, rid))
}

// authErrToCode 把 Authenticator 返回的错误映射为 §7 码:
// ① frame 层哨兵优先按 errors.Is 判定(含 %w 包装):版本超窗 →
// ERR_VERSION_MISMATCH,AUTH 必填缺失/词表非法 → ERR_BAD_FRAME;
//
// ② *auth.Error 的 Error() 串钉死以 "ERR_" 开头(见 internal/auth/errors.go),
//
//	取 "ERR_...:" 前缀即码——纯字符串解析,不依赖 auth 包可编译;
//
// ③ 其余未知错误 → ERR_INTERNAL + 通用文案(原始串只进日志,§7 未列码默认)。
func authErrToCode(err error) (code, message string) {
	// 顺序钉死:版本哨兵先判(不与 ErrBadFrame 相互包装),再判帧非法。
	if errors.Is(err, frame.ErrVersionMismatch) {
		return ErrVersionMismatchCode, "协议版本不受支持(§7)"
	}
	if errors.Is(err, frame.ErrBadFrame) {
		return ErrBadFrameCode, "AUTH 帧必填字段缺失或非法(§2.3)"
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "ERR_") {
		if i := strings.IndexByte(msg, ':'); i > 0 {
			// auth.Error.Error() 形如 "ERR_XXX: message";按冒号切后必须 TrimSpace,
			// 否则 ERR 帧的 message 带一个前导空格(L-8①,客户端展示/断言都难看)。
			return msg[:i], strings.TrimSpace(msg[i+1:])
		}
	}
	log.Printf("api: AUTH 未知错误(归 ERR_INTERNAL): %v", err)
	return ErrInternalCode, internalErrMessage
}

// storeErrToCode 存储层错误 → §7 码(会话不存在归一化);对外文案一律通用,
// 原始串仅日志(避免 SQL/表结构外泄)。
func storeErrToCode(err error, fallback string) (code, message string) {
	if strings.Contains(err.Error(), errConvMissing.Error()) ||
		strings.Contains(err.Error(), "store: 未找到") {
		log.Printf("api: 存储层未找到(归 %s): %v", ErrConvNotFound, err)
		return ErrConvNotFound, "会话或目标不存在(§7)"
	}
	log.Printf("api: 存储层错误(归 %s): %v", fallback, err)
	return fallback, internalErrMessage
}

// clampPullLimit limit 钳制(§2.3:缺省 200、上限 500;≤0 取默认,>500 封顶)。
func clampPullLimit(limit int) int {
	switch {
	case limit <= 0:
		return DefaultPullLimit
	case limit > MaxPullLimit:
		return MaxPullLimit
	default:
		return limit
	}
}

// __APPEND_ERRORS__
