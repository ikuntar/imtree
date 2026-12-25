// token_refresh.go:POST /v1/token/refresh —— HTTP 面续期(第三批 #11)。
//
// 为什么需要:HTTP 面只认 access(2h),而 access 原本只能经 WS 的 AUTH 帧换取;
// 常开的网页标签在 access 到期后 /v1/*、/files/* 全部 401,只能"新开连接 + 用
// refresh 做 AUTH",而那条路会走设备登记 → 同 device_id 顶号 → 旧 WS 连接被踢。
//
// 本端点直接用 refresh 换新对:*auth.Service.Rotate 只轮换凭证、不登记设备,
// 所以既续上了 HTTP,又不动在线连接。refresh 一次性(旧值重放=泄露信号,
// 按 TV-07 吊销该用户全部会话)——语义与帧面续期完全一致。
package adminapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// tokenRefreshRequest 续期请求体。device_id 仅用于日志/排障,不参与鉴权
// (设备归属以 refresh token 自身的 device 声明为准)。
type tokenRefreshRequest struct {
	RefreshToken string `json:"refresh_token"`
	DeviceID     string `json:"device_id,omitempty"`
}

// tokenRefresh 处理 POST /v1/token/refresh(无需 access token:access 过期正是
// 本端点的使用场景)。
func (h *Handler) tokenRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
			Error: newErr(ErrMethodNotAllowed, "method must be POST, got %s", r.Method)})
		return
	}
	if h.refresh == nil {
		writeErr(w, newErr(ErrInternal, "服务未装配 refresh 续期面"))
		return
	}
	// 防刷:按来源 IP 固定键(无 uid 可用),避免拿别人的 refresh 做离线爆破。
	ip := h.clientIP(r)
	if ip == "" {
		ip = "unknown"
	}
	if ok, afterMs := h.allowIn("refresh:" + ip); !ok {
		writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
		return
	}

	var req tokenRefreshRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, bodyLimit))
	if err := dec.Decode(&req); err != nil {
		writeErr(w, newErr(CodeBadRequest, "请求体不是合法 JSON: %v", err))
		return
	}
	req.RefreshToken = strings.TrimSpace(req.RefreshToken)
	if req.RefreshToken == "" {
		writeErr(w, newErr(CodeBadRequest, "refresh_token 必填"))
		return
	}
	req.DeviceID = strings.TrimSpace(req.DeviceID)
	if len(req.DeviceID) > 64 {
		writeErr(w, newErr(CodeBadRequest, "device_id 长度不能超过 64"))
		return
	}

	pair, err := h.refresh.Rotate(r.Context(), req.RefreshToken)
	if err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  pair.AccessToken,
		"refresh_token": pair.RefreshToken,
		"expires_at":    time.Unix(pair.ExpiresAt, 0).UTC().Format(time.RFC3339),
	})
}

// clientIP 取来源 IP(仅用于限速键;不信任任何 X-Forwarded-For)。
func clientIP(r *http.Request) string {
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i > 0 {
		host = host[:i]
	}
	if host == "" {
		return "unknown"
	}
	return host
}
