// qr_login.go:扫码临时登录端点(QR-TEMPORARY-ACCESS-2026-12-15 §2)。
//
// 安全模型：
//   - 二维码只编码 `https://<host>/qr#<request_id>`，不含任何口令/refresh/poll_secret；
//   - start 返回独立 poll_secret，桌面端凭 poll_secret 查询 status 与 redeem，
//     防旁观者拿到 request_id 抢先换取会话；
//   - 审批与核销均走 SQLite 单事务条件 UPDATE（原子防重放）；
//   - 签发的会话带独立 device_id 及 session_max_exp（默认 2h），手机端可随时吊销。
package adminapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strings"
	"time"

	"imtree/internal/audit"
	"imtree/internal/auth"
	"imtree/internal/ratelimit"
	"imtree/internal/store"
)

const (
	qrLoginRequestTTLSecs int64 = 90
	qrLoginDefaultSessTTL int64 = 7200
	qrLoginMinSessTTL     int64 = 300
	qrLoginMaxSessTTL     int64 = 86400
	ErrQRInvalid                = "ERR_QR_INVALID"
)

type qrLoginStore interface {
	CreateQRLogin(ctx context.Context, r store.QRLoginRow) error
	GetQRLogin(ctx context.Context, id string) (store.QRLoginRow, bool, error)
	ApproveQRLogin(ctx context.Context, id, userID, approverDevice string, ttlSecs, now int64) (bool, error)
	RejectQRLogin(ctx context.Context, id string, now int64) (bool, error)
	ConsumeQRLogin(ctx context.Context, id, pollSecretHash string, now int64) (store.QRLoginRow, bool, error)
}

type qrSessionIssuer interface {
	EnsureActive(ctx context.Context, userID string) error
	UpsertDevice(ctx context.Context, userID, deviceID, tokenHash, ua string) ([]string, error)
	IssuePairWithSessionTTL(ctx context.Context, userID, deviceID string, maxAge time.Duration) (*auth.TokenPair, error)
}

func qrSecretHash(secret string) string {
	sum := sha256.Sum256([]byte("imtree-qr-poll-v1|" + secret))
	return hex.EncodeToString(sum[:])
}

func qrRandHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func errQRInvalid() *APIError {
	return newErr(ErrQRInvalid, "二维码已过期、已被使用或无效")
}

func (h *Handler) qrPublicBase(r *http.Request) string {
	if h.tempPublicURL != nil {
		if base := strings.TrimRight(h.tempPublicURL(r), "/"); base != "" {
			return base
		}
	}
	// 反代 TLS 终结时 r.TLS==nil 但 XFP=https(仅受信代理可信),必须优先
	// TrustedScheme,否则会把二维码/深链降级成明文 http(M-2)。
	scheme := "https"
	if h.trustedProxies != nil {
		scheme = h.trustedProxies.TrustedScheme(r)
	} else if r.TLS == nil {
		scheme = "http"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" || strings.ContainsAny(host, " 	\r\n\x00/@\\") {
		host = "localhost" // 与 tempBaseURL 同口径:非法 Host 不原样回显(M-3)
	}
	return scheme + "://" + host
}

func (h *Handler) allowQRKind(r *http.Request, kind, keyPrefix string) bool {
	if h.limiter == nil {
		return true
	}
	ok, _ := h.limiter.Allow(kind, keyPrefix+":"+h.clientIP(r))
	return ok
}

func (h *Handler) allowQRStart(r *http.Request) bool {
	return h.allowQRKind(r, ratelimit.KindQRStart, "qr")
}

// qrLoginStart POST /v1/qr/login/start(免登录)
func (h *Handler) qrLoginStart(w http.ResponseWriter, r *http.Request) {
	if !checkPOST(w, r) {
		return
	}
	if !h.allowQRStart(r) {
		writeErr(w, newErr(ErrRateLimited, "请求过于频繁,请稍后再试"))
		return
	}
	qs, ok := h.users.(qrLoginStore)
	if !ok {
		writeErr(w, newErr(ErrInternal, "扫码登录存储面未装配"))
		return
	}
	var req struct {
		DeviceName string `json:"device_name"`
		UA         string `json:"ua"`
	}
	if e := decodeOptional(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	reqID, err := qrRandHex(16)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "生成请求 ID: %v", err))
		return
	}
	pollSecret, err := qrRandHex(24)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "生成轮询密钥: %v", err))
		return
	}
	// M-5:扫码会话的 device_id 一律服务端生成(qr-<12hex>),忽略客户端值,
	// 避免指定既有 device_id 触发 redeem 顶号/清 token_hash。
	sfx, err := qrRandHex(6)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "生成设备 ID: %v", err))
		return
	}
	devID := "qr-" + sfx
	devName := strings.TrimSpace(req.DeviceName)
	if len(devName) > 80 {
		devName = devName[:80]
	}
	ua := strings.TrimSpace(req.UA)
	if ua == "" {
		ua = r.UserAgent()
	}
	if len(ua) > 160 {
		ua = ua[:160]
	}
	now := h.now().Unix()
	exp := now + qrLoginRequestTTLSecs
	if err := qs.CreateQRLogin(r.Context(), store.QRLoginRow{
		ID:             reqID,
		PollSecretHash: qrSecretHash(pollSecret),
		DeviceID:       devID,
		DeviceName:     devName,
		UA:             ua,
		IP:             h.clientIP(r),
		SessionTTLSecs: qrLoginDefaultSessTTL,
		CreatedAt:      now,
		ExpiresAt:      exp,
	}); err != nil {
		writeErr(w, newErr(ErrInternal, "创建扫码请求: %v", err))
		return
	}
	h.auditOp(audit.IPActor(h.clientIP(r)), audit.ActionQRLoginStart, "qr:"+reqID, true)
	qrURL := h.qrPublicBase(r) + "/qr#" + reqID
	writeJSON(w, http.StatusOK, map[string]any{
		"request_id":  reqID,
		"poll_secret": pollSecret,
		"device_id":   devID,
		"expires_at":  exp,
		"qr_url":      qrURL,
	})
}

// qrLoginStatus GET /v1/qr/login/{id}/status(免登录,需 X-QR-Poll-Secret)
func (h *Handler) qrLoginStatus(w http.ResponseWriter, r *http.Request, id string) {
	if !checkGET(w, r) {
		return
	}
	if !h.allowQRKind(r, ratelimit.KindQRStatus, "qr-status") {
		writeErr(w, newErr(ErrRateLimited, "请求过于频繁,请稍后再试"))
		return
	}
	qs, ok := h.users.(qrLoginStore)
	if !ok {
		writeErr(w, newErr(ErrInternal, "扫码登录存储面未装配"))
		return
	}
	secret := strings.TrimSpace(r.Header.Get("X-QR-Poll-Secret"))
	if secret == "" {
		writeErr(w, errQRInvalid())
		return
	}
	row, found, err := qs.GetQRLogin(r.Context(), id)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "读扫码请求: %v", err))
		return
	}
	if !found || subtle.ConstantTimeCompare([]byte(row.PollSecretHash), []byte(qrSecretHash(secret))) != 1 {
		writeErr(w, errQRInvalid())
		return
	}
	status := row.Status
	if (status == "pending" || status == "approved") && row.ExpiresAt <= h.now().Unix() {
		status = "expired"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"request_id": row.ID,
		"status":     status,
		"expires_at": row.ExpiresAt,
	})
}

// qrLoginRedeem POST /v1/qr/login/{id}/redeem(免登录,需 poll_secret)
func (h *Handler) qrLoginRedeem(w http.ResponseWriter, r *http.Request, id string) {
	if !checkPOST(w, r) {
		return
	}
	if !h.allowQRKind(r, ratelimit.KindQRRedeem, "qr-redeem") {
		writeErr(w, newErr(ErrRateLimited, "请求过于频繁,请稍后再试"))
		return
	}
	qs, ok := h.users.(qrLoginStore)
	if !ok {
		writeErr(w, newErr(ErrInternal, "扫码登录存储面未装配"))
		return
	}
	issuer, ok := h.cred.(qrSessionIssuer)
	if !ok {
		writeErr(w, newErr(ErrInternal, "会话签发面不支持临时时长"))
		return
	}
	var req struct {
		PollSecret string `json:"poll_secret"`
	}
	if e := decode(r, &req); e != nil {
		// 兼容旧口径:允许仅用 X-QR-Poll-Secret 头传密钥(空体/无 body)。
		if strings.TrimSpace(r.Header.Get("X-QR-Poll-Secret")) == "" {
			writeErr(w, e)
			return
		}
	}
	secret := strings.TrimSpace(req.PollSecret)
	if secret == "" {
		secret = strings.TrimSpace(r.Header.Get("X-QR-Poll-Secret"))
	}
	if secret == "" {
		writeErr(w, errQRInvalid())
		return
	}
	now := h.now().Unix()
	// L-6:先做只读预检(存在/已批准/未过期/密钥匹配/审批者仍活跃),避免
	// 账号停用等可预期失败把有效请求先烧掉;最终仍以 ConsumeQRLogin 的事务
	// 条件更新为准(防重放/并发双花)。
	if pre, found, gerr := qs.GetQRLogin(r.Context(), id); gerr != nil {
		writeErr(w, newErr(ErrInternal, "读扫码请求: %v", gerr))
		return
	} else if !found || pre.Status != "approved" || pre.ExpiresAt <= now ||
		subtle.ConstantTimeCompare([]byte(pre.PollSecretHash), []byte(qrSecretHash(secret))) != 1 {
		h.auditOp(audit.IPActor(h.clientIP(r)), audit.ActionQRLoginDenied, "qr:"+id, true)
		writeErr(w, errQRInvalid())
		return
	} else if err := issuer.EnsureActive(r.Context(), pre.ApprovedBy); err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	row, consumed, err := qs.ConsumeQRLogin(r.Context(), id, qrSecretHash(secret), now)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "核销扫码请求: %v", err))
		return
	}
	if !consumed || row.ApprovedBy == "" {
		h.auditOp(audit.IPActor(h.clientIP(r)), audit.ActionQRLoginDenied, "qr:"+id, true)
		writeErr(w, errQRInvalid())
		return
	}
	if err := issuer.EnsureActive(r.Context(), row.ApprovedBy); err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	ua := row.DeviceName
	if ua == "" {
		ua = row.UA
	}
	if ua == "" {
		ua = "扫码临时登录"
	}
	kicked, err := issuer.UpsertDevice(r.Context(), row.ApprovedBy, row.DeviceID, "", ua)
	if err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	if len(kicked) > 0 && h.kicker != nil {
		h.kicker.KickDevice(row.ApprovedBy, row.DeviceID)
	}
	ttl := time.Duration(row.SessionTTLSecs) * time.Second
	if ttl <= 0 {
		ttl = time.Duration(qrLoginDefaultSessTTL) * time.Second
	}
	pair, err := issuer.IssuePairWithSessionTTL(r.Context(), row.ApprovedBy, row.DeviceID, ttl)
	if err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	maxExpOut := pair.SessionMaxExp
	if maxExpOut <= 0 {
		maxExpOut = now + row.SessionTTLSecs
	}
	h.auditOpDetail(row.ApprovedBy, audit.ActionQRLoginRedeem, "qr:"+id,
		map[string]any{"device_id": row.DeviceID, "ttl_secs": row.SessionTTLSecs}, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":         row.ApprovedBy,
		"device_id":       row.DeviceID,
		"access_token":    pair.AccessToken,
		"refresh_token":   pair.RefreshToken,
		"expires_at":      time.Unix(pair.ExpiresAt, 0).UTC().Format(time.RFC3339),
		"session_max_exp": maxExpOut,
	})
}

// qrLoginInspect GET /v1/qr/login/{id}(手机端已登录)
func (h *Handler) qrLoginInspect(w http.ResponseWriter, r *http.Request, id string) {
	if !checkGET(w, r) {
		return
	}
	qs, ok := h.users.(qrLoginStore)
	if !ok {
		writeErr(w, newErr(ErrInternal, "扫码登录存储面未装配"))
		return
	}
	row, found, err := qs.GetQRLogin(r.Context(), id)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "读扫码请求: %v", err))
		return
	}
	if !found {
		writeErr(w, errQRInvalid())
		return
	}
	status := row.Status
	if (status == "pending" || status == "approved") && row.ExpiresAt <= h.now().Unix() {
		status = "expired"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"request_id":  row.ID,
		"device_name": row.DeviceName,
		"ua":          row.UA,
		"ip":          row.IP,
		"status":      status,
		"expires_at":  row.ExpiresAt,
	})
}

// qrLoginApprove POST /v1/qr/login/{id}/approve(手机端已登录)
func (h *Handler) qrLoginApprove(w http.ResponseWriter, r *http.Request, uid, deviceID, id string) {
	if !checkPOST(w, r) {
		return
	}
	// H-1:临时会话不得批准新的扫码登录(否则可自助续出最长 24h 的新会话,
	// 绕过临时会话硬上限)。
	if sc, ok := h.cred.(SessionCapChecker); ok {
		capped, cerr := sc.DeviceSessionCapped(r.Context(), uid, deviceID)
		if cerr != nil {
			writeErr(w, newErr(ErrInternal, "查受限会话: %v", cerr))
			return
		}
		if capped {
			h.auditOp(uid, audit.ActionQRLoginDenied, "qr:"+id, true)
			writeErr(w, newErr(ErrScopeDenied, "临时会话不可批准扫码登录"))
			return
		}
	}
	qs, ok := h.users.(qrLoginStore)
	if !ok {
		writeErr(w, newErr(ErrInternal, "扫码登录存储面未装配"))
		return
	}
	var req struct {
		SessionTTLSecs int64 `json:"session_ttl_secs"`
	}
	if e := decodeOptional(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	ttl := req.SessionTTLSecs
	if ttl <= 0 {
		ttl = qrLoginDefaultSessTTL
	}
	if ttl < qrLoginMinSessTTL {
		ttl = qrLoginMinSessTTL
	}
	if ttl > qrLoginMaxSessTTL {
		ttl = qrLoginMaxSessTTL
	}
	approved, err := qs.ApproveQRLogin(r.Context(), id, uid, deviceID, ttl, h.now().Unix())
	if err != nil {
		writeErr(w, newErr(ErrInternal, "批准扫码请求: %v", err))
		return
	}
	if !approved {
		h.auditOp(uid, audit.ActionQRLoginDenied, "qr:"+id, true)
		writeErr(w, errQRInvalid())
		return
	}
	h.auditOpDetail(uid, audit.ActionQRLoginApprove, "qr:"+id,
		map[string]any{"approver_device": deviceID, "ttl_secs": ttl}, true)
	writeJSON(w, http.StatusOK, map[string]any{"request_id": id, "status": "approved", "session_ttl_secs": ttl})
}

// qrLoginReject POST /v1/qr/login/{id}/reject(手机端已登录)
func (h *Handler) qrLoginReject(w http.ResponseWriter, r *http.Request, uid, id string) {
	if !checkPOST(w, r) {
		return
	}
	qs, ok := h.users.(qrLoginStore)
	if !ok {
		writeErr(w, newErr(ErrInternal, "扫码登录存储面未装配"))
		return
	}
	rejected, err := qs.RejectQRLogin(r.Context(), id, h.now().Unix())
	if err != nil {
		writeErr(w, newErr(ErrInternal, "拒绝扫码请求: %v", err))
		return
	}
	if !rejected {
		writeErr(w, errQRInvalid())
		return
	}
	h.auditOp(uid, audit.ActionQRLoginDenied, "qr:"+id, true)
	writeJSON(w, http.StatusOK, map[string]any{"request_id": id, "status": "rejected"})
}
