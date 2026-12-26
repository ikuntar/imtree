// §7 错误码子集 + 错误 JSON 形态(外层键 error,内层 code/message/retryable,
// 严格仿 internal/files/errors.go;码→HTTP 映射照 PROTOCOL §7 表)。
package adminapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"

	"imtree/internal/auth"
)

// §7 码常量(命名严格照表;ERR_RATE_LIMITED=429 retryable,
// ERR_SCOPE_DENIED=403,ERR_NOT_AUTHENTICATED=401)。
const (
	ErrNotAuthenticated  = "ERR_NOT_AUTHENTICATED"  // 401
	ErrTokenExpired      = "ERR_TOKEN_EXPIRED"      // 401
	ErrTokenRevoked      = "ERR_TOKEN_REVOKED"      // 401
	ErrDeviceMismatch    = "ERR_DEVICE_MISMATCH"    // 403
	ErrScopeDenied       = "ERR_SCOPE_DENIED"       // 403
	ErrAccountDisabled   = "ERR_ACCOUNT_DISABLED"   // 403(管理端停用)
	ErrConvFrozen        = "ERR_CONV_FROZEN"        // 403(会话冻结)
	ErrSessionSuperseded = "ERR_SESSION_SUPERSEDED" // 409
	ErrRateLimited       = "ERR_RATE_LIMITED"       // 429(retryable,§7)
	ErrInternal          = "ERR_INTERNAL"           // 500
	// CodeBadRequest:§7 无 HTTP 面 400 专码(ERR_BAD_FRAME 是帧边界语义不可挪),
	// 按 §7 末注「未列码=retryable=false 透传」新增,与 files 包口径一致。
	CodeBadRequest = "ERR_BAD_REQUEST" // 400
	// ErrNotFound 管理面资源不存在(404;删不存在的设备/邀请)。§7 无通用
	// NOT_FOUND,HTTP 面新增,避免把「不存在」错报成 401 凭证失效。
	ErrNotFound = "ERR_NOT_FOUND" // 404
	// ErrMethodNotAllowed 方法不匹配(L-3 REST 语义统一:405 独立码,不再复用
	// ERR_BAD_REQUEST;语义=路径存在但方法不对,客户端应换方法)。
	ErrMethodNotAllowed = "ERR_METHOD_NOT_ALLOWED" // 405
	// ErrConflict 唯一键冲突(409;重复 conv_id)。message 只用通用文案,
	// SQL UNIQUE 串只进日志。
	ErrConflict = "ERR_CONFLICT" // 409
	// ErrMailUnavailable 邮件服务未配置或暂不可用(503;邮箱验证码端点)。
	ErrMailUnavailable = "ERR_MAIL_UNAVAILABLE" // 503
)

// retryable 表(§7:RATE_LIMITED 可按 after_ms 退避重试;其余鉴权类禁止自动重试)。
var retryableCodes = map[string]bool{
	ErrRateLimited: true,
}

// APIError 一次协议错误。
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Retry   bool   `json:"retryable"`
}

func (e *APIError) Error() string { return e.Code + ": " + e.Message }

func newErr(code, format string, args ...any) *APIError {
	return &APIError{Code: code, Message: fmt.Sprintf(format, args...), Retry: retryableCodes[code]}
}

// statusOf 码→HTTP 状态(§7 映射列;§7 鉴权类码全部不可自动重试)。
func statusOf(code string) int {
	switch code {
	case ErrNotAuthenticated, ErrTokenExpired, ErrTokenRevoked:
		return http.StatusUnauthorized
	case ErrScopeDenied, ErrDeviceMismatch, ErrAccountDisabled, ErrConvFrozen:
		return http.StatusForbidden
	case ErrSessionSuperseded:
		return http.StatusConflict
	case ErrRateLimited:
		return http.StatusTooManyRequests
	case CodeBadRequest, ErrQRInvalid:
		return http.StatusBadRequest
	case ErrMethodNotAllowed:
		return http.StatusMethodNotAllowed
	case ErrNotFound:
		return http.StatusNotFound
	case ErrConflict:
		return http.StatusConflict
	case ErrMailUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

// errEnvelope {error:{code,message,retryable}}。
type errEnvelope struct {
	Error *APIError `json:"error"`
}

// writeErr 落 HTTP 错误响应。M-3:500 的原始 message 可能含 SQL/内部细节,
// 只进日志;对外统一回「服务端内部错误」,码与 retryable 不变(客户端只认码)。
func writeErr(w http.ResponseWriter, e *APIError) {
	status := statusOf(e.Code)
	if status == http.StatusInternalServerError {
		log.Printf("adminapi: 500 %s: %s", e.Code, e.Message)
		writeJSON(w, status, errEnvelope{Error: &APIError{
			Code: e.Code, Message: "服务端内部错误", Retry: e.Retry,
		}})
		return
	}
	writeJSON(w, status, errEnvelope{Error: e})
}

// writeJSON 统一 JSON 应答(默认禁缓存,防令牌/证书/邀请码响应被中间件或浏览器缓存)。
func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	if h.Get("Cache-Control") == "" {
		h.Set("Cache-Control", "no-store")
		h.Set("Pragma", "no-cache")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// isUniqueViolation 判定唯一键冲突(mattn/go-sqlite3 错误串含
// "UNIQUE constraint failed";不 import 驱动常量以保持错误面解耦)。
func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "unique constraint")
}

// mapAuthErr 把 *auth.Error 的 §7 码透传成 HTTP 面 APIError;非类型化错误归
// ERR_INTERNAL(500;原始错误串只进日志)。auth 包错误一律不吞码——客户端只认码(§7)。
func mapAuthErr(err error) *APIError {
	var ae *auth.Error
	if errors.As(err, &ae) {
		code := string(ae.Code)
		return &APIError{Code: code, Message: ae.Message, Retry: retryableCodes[code]}
	}
	log.Printf("adminapi: 未类型化错误(归 ERR_INTERNAL): %v", err)
	return newErr(ErrInternal, "服务端内部错误")
}
