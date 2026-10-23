// Package files:云盘文件数据面(HTTP handler 层,标准库 net/http)。
// 协议依据 PROTOCOL §5(分片状态机/hold/GC/下载)、§7(错误码表)、PARAMS Q13/Q14。
// 状态迁移与 GC 判据的 SQL 全部复用 internal/store/files.go 既有 API,本包只做
// HTTP 绑定、预检(大小/配额/水位)、分片物理读写与 complete 整体校验。
package files

import (
	"encoding/json"
	"net/http"
)

// §7 错误码常量(命名严格照表;码→HTTP 映射同表)。
const (
	ErrNotAuthenticated = "ERR_NOT_AUTHENTICATED" // 401
	ErrFileNotFound     = "ERR_FILE_NOT_FOUND"    // 404
	ErrFileNotReady     = "ERR_FILE_NOT_READY"    // 409
	ErrFileRecycled     = "ERR_FILE_RECYCLED"     // 410
	ErrUploadExpired    = "ERR_UPLOAD_EXPIRED"    // 410
	ErrHashMismatch     = "ERR_HASH_MISMATCH"     // 422
	ErrStorageFull      = "ERR_STORAGE_FULL"      // 507(全局水位,§7)
	ErrQuotaExceeded    = "ERR_QUOTA_EXCEEDED"    // 507(个人配额,与水位区分,§7)
	ErrInternal         = "ERR_INTERNAL"          // 500

	// ErrFileTooLarge:§7 表内无单文件超限专用码(ERR_FRAME/MSG_TOO_LARGE 均是
	// 控制面/消息语义,不能挪用);按 §7 末注「未列码=retryable=false 透传」新增,
	// 映射 413。已列入待主会话验证项(是否回填 PROTOCOL)。
	ErrFileTooLarge = "ERR_FILE_TOO_LARGE" // 413
	// ErrBadRequest 同理:HTTP 数据面无 ERR_BAD_FRAME(那是帧边界语义),新增 400。
	ErrBadRequest = "ERR_BAD_REQUEST" // 400
	// ErrRateLimited:§7 正表码(429,retryable,退避提示放 error.after_ms)。
	ErrRateLimited = "ERR_RATE_LIMITED" // 429
)

// 前端第三批 #4(我的文件列表 + 删除)新增码。
const (
	// ErrFileDeleted 墓碑文件的读取拦截:下载/缩略图/分片续传/complete/hold/release
	// 在 status=='deleted' 时一律 410 且**不碰磁盘**,附 name/size 供前端渲染
	// 「文件名 · 已删除」。用户主动删除与 GC 回收都落 deleted,故本码统一取代此前
	// 按 completed_at 是否为空分流的 ERR_UPLOAD_EXPIRED/ERR_FILE_RECYCLED
	// (两个旧码保留在 §7 常量表里,数据面不再发)。
	ErrFileDeleted = "ERR_FILE_DELETED" // 410
	// ErrScopeDenied 非属主删除文件(§7 既有 403 通用码,语义=动作不在权限内)。
	ErrScopeDenied = "ERR_SCOPE_DENIED" // 403
)

// retryable 表(§7:未列码一律 false=禁止自动重试)。
// ERR_FILE_NOT_READY=retryable 仅一次(§7 注,次数控制归客户端);其余按表。
var retryableCodes = map[string]bool{
	ErrFileNotReady: true,
	ErrHashMismatch: true,
	ErrRateLimited:  true, // §7:可按 after_ms 退避重试
}

// APIError 一次协议错误:码 + 人类可读 message + 可选附加数据(bad_chunks 等)。
type APIError struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Retry   bool           `json:"retryable"`
	Extra   map[string]any `json:"extra,omitempty"` // {bad_chunks:[...]} 等
}

// statusOf 码→HTTP 状态(§7 映射列)。
func statusOf(code string) int {
	switch code {
	case ErrNotAuthenticated:
		return http.StatusUnauthorized
	case ErrFileNotFound:
		return http.StatusNotFound
	case ErrFileNotReady:
		return http.StatusConflict
	case ErrFileRecycled, ErrUploadExpired, ErrFileDeleted:
		return http.StatusGone
	case ErrScopeDenied:
		return http.StatusForbidden
	case ErrFileTooLarge:
		return http.StatusRequestEntityTooLarge
	case ErrHashMismatch:
		return http.StatusUnprocessableEntity
	case ErrStorageFull, ErrQuotaExceeded:
		return http.StatusInsufficientStorage
	case ErrRateLimited:
		return http.StatusTooManyRequests // §7:429
	case ErrBadRequest:
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

// newErr 构造协议错误(带 retryable 标记)。
func newErr(code, msg string) *APIError {
	return &APIError{Code: code, Message: msg, Retry: retryableCodes[code]}
}

// with 附加数据(bad_chunks 下发等,§5.1 v1 冻结)。
func (e *APIError) with(kv map[string]any) *APIError {
	e.Extra = kv
	return e
}

// errRateLimited 限速命中(接线②/补线):429 + after_ms 平铺进 error 对象
// (writeErr 把 Extra 并入 error,body 含 code=ERR_RATE_LIMITED/after_ms/retryable)。
// 文案保持通用:同一构造器现在服务上传档(KindUpload)与逐请求档(KindHTTP)。
func errRateLimited(afterMs int64) *APIError {
	return newErr(ErrRateLimited, "请求超配额,按 after_ms 退避后重试(§7)").
		with(map[string]any{"after_ms": afterMs})
}

// Error 实现 error,便于内部流转。
func (e *APIError) Error() string { return e.Code + ": " + e.Message }

// errEnvelope §7:HTTP 数据面用「状态码 + 同结构 JSON body」表达 ERR 帧。
// body 结构 {error:{code,message,retryable,...extra}};extra 平铺进 error 对象。
type errEnvelope struct {
	Error map[string]any `json:"error"`
}

// writeErr 落 HTTP 错误响应(响应已提交头则只记状态码)。
func writeErr(w http.ResponseWriter, e *APIError) {
	body := map[string]any{"code": e.Code, "message": e.Message, "retryable": e.Retry}
	for k, v := range e.Extra {
		body[k] = v
	}
	writeJSON(w, statusOf(e.Code), errEnvelope{Error: body})
}

// writeJSON 统一 JSON 应答。
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
