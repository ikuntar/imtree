// §7 错误码表(auth 相关子集)+类型化错误。帧层(P2)把 Code 直接填进 ERR 帧。
package auth

import (
	"errors"
	"fmt"
)

// Code 是 PROTOCOL §7 的 ERR_* 码字符串。
type Code string

const (
	ErrCodeNotAuthenticated  Code = "ERR_NOT_AUTHENTICATED"
	ErrCodeTokenExpired      Code = "ERR_TOKEN_EXPIRED"
	ErrCodeTokenRevoked      Code = "ERR_TOKEN_REVOKED"
	ErrCodeDeviceMismatch    Code = "ERR_DEVICE_MISMATCH"
	ErrCodeScopeDenied       Code = "ERR_SCOPE_DENIED"
	ErrCodeSessionSuperseded Code = "ERR_SESSION_SUPERSEDED"
	ErrCodeRateLimited       Code = "ERR_RATE_LIMITED"
	ErrCodeInternal          Code = "ERR_INTERNAL"
	// ErrCodeBadRequest 参数/状态不可执行(HTTP 面 400;如撤销已核销邀请)。
	ErrCodeBadRequest Code = "ERR_BAD_REQUEST"
	// ErrCodeAccountDisabled 账号已停用(管理端治理动作,HTTP 403)。
	// 停用是"四处同时生效"的:标志位 + 全部凭证 revoked + 设备撤销 + 踢线。
	ErrCodeAccountDisabled Code = "ERR_ACCOUNT_DISABLED"
	// ErrCodeMailUnavailable 邮件服务未配置或暂不可用。
	ErrCodeMailUnavailable Code = "ERR_MAIL_UNAVAILABLE"
)

// Error 携带 §7 码;retryable 一律 false(§7 鉴权类码无自动重试路径,
// ERR_TOKEN_REVOKED/ERR_DEVICE_MISMATCH 明文禁止重试)。
type Error struct {
	Code    Code
	Message string
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Message }

// Is 让 errors.Is 按码匹配(同码即同类;§7 语义:客户端只认码)。
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && e.Code == t.Code
}

// newErr 构造类型化错误。
func newErr(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// CodeOf 提取错误的 §7 码;非 *Error 归 ERR_INTERNAL。
func CodeOf(err error) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ErrCodeInternal
}

// IsExpired 判定是否过期类错误(TV-06:过期码不消耗)。
func IsExpired(err error) bool {
	return errors.Is(err, ErrTokenExpired)
}

// 哨兵错误(errors.Is 可直接比较;Message 供人读)。
var (
	ErrNotAuthenticated  = &Error{ErrCodeNotAuthenticated, "未鉴权或凭证失效"}
	ErrTokenExpired      = &Error{ErrCodeTokenExpired, "凭证过期"}
	ErrTokenRevoked      = &Error{ErrCodeTokenRevoked, "凭证已吊销(泄露信号或黑名单)"}
	ErrDeviceMismatch    = &Error{ErrCodeDeviceMismatch, "凭证已绑定其他设备(TV-12)"}
	ErrScopeDenied       = &Error{ErrCodeScopeDenied, "scope 不在白名单"}
	ErrSessionSuperseded = &Error{ErrCodeSessionSuperseded, "同 device_id 顶号(§3.4)"}
	ErrL1Invalid         = &Error{ErrCodeNotAuthenticated, "L1 核销码无效/已消耗(单事务防双花)"}
	ErrInviteInvalid     = &Error{ErrCodeNotAuthenticated, "邀请码无效/已核销/过期(单事务防双花)"}
	ErrQuotaExceeded     = &Error{ErrCodeRateLimited, "邀请签发超每周配额(Q10)"}
	ErrBadToken          = &Error{ErrCodeNotAuthenticated, "token 结构/算法非法(alg 非 EdDSA 一律拒,§3.1)"}
	ErrBadProof          = &Error{ErrCodeDeviceMismatch, "DPoP 式 proof 验签失败"}
	ErrUserNotFound      = &Error{ErrCodeNotAuthenticated, "用户不存在或口令不符"}
	ErrAccountDisabled   = &Error{ErrCodeAccountDisabled, "账号已停用(管理端处置;请联系管理员恢复)"}
	// ErrInviteNotFound 邀请行不存在(管理面撤销 → 404;与「已吊销」幂等语义
	// 区分)。普通哨兵:调用方 errors.Is 判定即可。
	ErrInviteNotFound = errors.New("invite: 邀请不存在")
	// ErrUserConflict 建号用户名唯一键冲突(供控制面映射 409 ERR_CONFLICT)。
	ErrUserConflict = errors.New("auth: 用户名已存在")
	// ErrMailUnavailable 邮件服务未配置或暂不可用。
	ErrMailUnavailable = &Error{ErrCodeMailUnavailable, "邮件服务未配置或暂不可用"}
	// ErrEmailCodeInvalid 邮箱验证码无效或已过期。
	ErrEmailCodeInvalid = &Error{ErrCodeNotAuthenticated, "邮箱验证码无效或已过期"}
	// ErrEmailConflict 邮箱已被占用(唯一键冲突)。
	ErrEmailConflict = errors.New("auth: 邮箱已被占用")
)
