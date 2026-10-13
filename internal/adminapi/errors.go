// §7 错误码子集 + 错误 JSON 形态(外层键 error,内层 code/message/retryable,
// 严格仿 internal/files/errors.go;码→HTTP 映射照 PROTOCOL §7 表)。
package adminapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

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
	ErrSessionSuperseded = "ERR_SESSION_SUPERSEDED" // 409
	ErrRateLimited       = "ERR_RATE_LIMITED"       // 429(retryable,§7)
	ErrInternal          = "ERR_INTERNAL"           // 500
	// CodeBadRequest:§7 无 HTTP 面 400 专码(ERR_BAD_FRAME 是帧边界语义不可挪),
	// 按 §7 末注「未列码=retryable=false 透传」新增,与 files 包口径一致。
	CodeBadRequest = "ERR_BAD_REQUEST" // 400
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
	case ErrScopeDenied, ErrDeviceMismatch:
		return http.StatusForbidden
	case ErrSessionSuperseded:
		return http.StatusConflict
	case ErrRateLimited:
		return http.StatusTooManyRequests
	case CodeBadRequest:
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

// errEnvelope {error:{code,message,retryable}}。
type errEnvelope struct {
	Error *APIError `json:"error"`
}

// writeErr 落 HTTP 错误响应。
func writeErr(w http.ResponseWriter, e *APIError) {
	writeJSON(w, statusOf(e.Code), errEnvelope{Error: e})
}

// writeJSON 统一 JSON 应答。
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// mapAuthErr 把 *auth.Error 的 §7 码透传成 HTTP 面 APIError;非类型化错误归
// ERR_INTERNAL(500)。auth 包错误一律不吞码——客户端只认码(§7)。
func mapAuthErr(err error) *APIError {
	var ae *auth.Error
	if errors.As(err, &ae) {
		code := string(ae.Code)
		return &APIError{Code: code, Message: ae.Message, Retry: retryableCodes[code]}
	}
	return newErr(ErrInternal, "internal: %v", err)
}
