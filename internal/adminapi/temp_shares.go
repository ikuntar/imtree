// temp_shares.go:临时服务转发控制面(/v1/temp-shares)与落地页逻辑。
//
// 访客不进入 grants：temp_shares/temp_sessions 是唯一访客授权记录；
// `svc:forward` 仅用于真实用户/群的"谁可以再分享"权限。
package adminapi

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"time"

	"imtree/internal/audit"
	"imtree/internal/ratelimit"
	"imtree/internal/store"
)

const (
	tempDefaultTTL = 10 * 60
	tempMinTTL     = 60
	tempMaxTTL     = 30 * 60
	tempAppTTL     = 10 * 60
)

func randToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashToken(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func uidFromPrincipal(p string) string {
	return strings.TrimPrefix(strings.TrimSpace(p), "user:")
}

// serviceMeta 从活表快照取协议与名字；拿不到时 proto 按 tcp（只允许 App）。
func (h *Handler) serviceMeta(serviceID string) (name, proto string, live bool) {
	if h.svcList != nil {
		for _, s := range h.svcList() {
			if s.ID == serviceID {
				return s.Name, s.Proto, true
			}
		}
	}
	return "", "tcp", false
}

func (h *Handler) tempOwner(serviceID string) (string, bool) {
	if h.ownerOf == nil {
		return "", false
	}
	owner, ok := h.ownerOf("svc:" + serviceID)
	if !ok || owner == "" {
		return "", false
	}
	return uidFromPrincipal(owner), true
}

// tempUsable 校验 share 当前仍可用（服务存在、转发权仍在、未撤销/过期/用完）。
// 返回 (share, ok)；ok=false 时调用方统一按 404/403，不泄露内部原因。
func (h *Handler) tempUsable(r *http.Request, share store.TempShareRow, now int64) bool {
	if h.tempShares == nil || share.Revoked || share.ExpiresAt <= now || share.UsedCount >= share.MaxUses {
		return false
	}
	owner, ok := h.tempOwner(share.ServiceID)
	if !ok {
		return false
	}
	if share.ForwardGrantID == "" {
		return owner == share.IssuerUserID
	}
	valid, err := h.tempShares.TempForwardGrantStillValid(r.Context(), share.ForwardGrantID, share.IssuerUserID, share.ServiceID, now)
	return err == nil && valid
}

func (h *Handler) tempBaseURL(r *http.Request) string {
	if h.tempPublicURL != nil {
		if u := strings.TrimRight(h.tempPublicURL(r), "/"); u != "" {
			return u
		}
	}
	scheme := h.trustedProxies.TrustedScheme(r)
	host := strings.TrimSpace(r.Host)
	if host == "" || strings.ContainsAny(host, " \t\r\n\x00/@\\") {
		host = "localhost"
	}
	return scheme + "://" + host
}

func (h *Handler) tempProxyHost() string {
	if h.tempProxyURL == "" {
		return ""
	}
	u, err := url.Parse(h.tempProxyURL)
	if err != nil {
		return ""
	}
	return u.Host
}

// createTempShare POST /v1/temp-shares（需 L2；属主或有 svc:forward 的用户）。
func (h *Handler) createTempShare(w http.ResponseWriter, r *http.Request, uid string) {
	if h.tempShares == nil {
		writeErr(w, newErr(ErrInternal, "临时转发面未装配"))
		return
	}
	if !checkPOST(w, r) {
		return
	}
	var req struct {
		ServiceID string `json:"service_id"`
		TTLSecs   int64  `json:"ttl_secs"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	sid := strings.TrimPrefix(strings.TrimSpace(req.ServiceID), "svc:")
	if !validResourceID(sid) || strings.Contains(sid, "/") || strings.Contains(sid, "..") {
		writeErr(w, newErr(CodeBadRequest, "service_id 非法"))
		return
	}
	now := h.now().Unix()
	owner, ownerOK := h.tempOwner(sid)
	if !ownerOK {
		writeErr(w, newErr(ErrNotFound, "服务不存在"))
		return
	}
	var forwardGrant string
	if owner != uid {
		gid, ok, err := h.tempShares.FindForwardGrant(r.Context(), uid, sid, now)
		if err != nil {
			writeErr(w, newErr(ErrInternal, "查转发权: %v", err))
			return
		}
		if !ok {
			writeErr(w, newErr(ErrScopeDenied, "没有该服务的 svc:forward 转发权"))
			return
		}
		forwardGrant = gid
	}
	ttl := req.TTLSecs
	if ttl == 0 {
		ttl = tempDefaultTTL
	}
	if ttl < tempMinTTL {
		ttl = tempMinTTL
	}
	if ttl > tempMaxTTL {
		ttl = tempMaxTTL
	}
	_, proto, _ := h.serviceMeta(sid)
	mode := "app"
	if proto == "http" {
		mode = "both"
	}
	id, err := newID()
	if err != nil {
		writeErr(w, newErr(ErrInternal, "生成 id: %v", err))
		return
	}
	ticket, err := randToken(32)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "生成 ticket: %v", err))
		return
	}
	row := store.TempShareRow{
		ID: id, IssuerUserID: uid, ServiceOwnerUserID: owner, ServiceID: sid,
		Mode: mode, ForwardGrantID: forwardGrant, ExpiresAt: now + ttl,
		MaxUses: 1, CreatedAt: now,
	}
	if err := h.tempShares.CreateTempShare(r.Context(), row, hashToken(ticket)); err != nil {
		writeErr(w, newErr(ErrInternal, "写临时分享: %v", err))
		return
	}
	h.auditOpDetail(uid, audit.ActionTempForwardIssue, "temp_share:"+id, map[string]any{
		"share_id": id, "service_id": sid, "mode": mode, "expires_at": row.ExpiresAt,
		"via_grant": forwardGrant,
	}, true)
	base := h.tempBaseURL(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"id": id, "ticket": ticket, "url": base + "/s#" + ticket,
		"expires_at": row.ExpiresAt, "mode": mode, "service_id": sid,
		"service_name": func() string { n, _, _ := h.serviceMeta(sid); return n }(),
		"server":       base,
	})
}

// listTempShares GET /v1/temp-shares?view=mine|managed&service_id=...
// mine=只返回自己签发的；managed=仅服务属主可看该服务全部签发记录。
func (h *Handler) listTempShares(w http.ResponseWriter, r *http.Request, uid string) {
	if h.tempShares == nil {
		writeErr(w, newErr(ErrInternal, "临时转发面未装配"))
		return
	}
	if !checkGET(w, r) {
		return
	}
	view := r.URL.Query().Get("view")
	if view == "" {
		view = "mine"
	}
	switch view {
	case "mine":
		rows, err := h.tempShares.ListTempSharesByIssuer(r.Context(), uid)
		if err != nil {
			writeErr(w, newErr(ErrInternal, "列临时分享: %v", err))
			return
		}
		if rows == nil {
			rows = []store.TempShareRow{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"shares": rows, "view": "mine"})
	case "managed":
		sid := strings.TrimPrefix(strings.TrimSpace(r.URL.Query().Get("service_id")), "svc:")
		if sid == "" || !validResourceID(sid) {
			writeErr(w, newErr(CodeBadRequest, "managed 视图必须带 service_id"))
			return
		}
		owner, ok := h.tempOwner(sid)
		if !ok || owner != uid {
			writeErr(w, newErr(ErrScopeDenied, "仅服务属主可查看该服务全部临时分享"))
			return
		}
		rows, err := h.tempShares.ListTempSharesByService(r.Context(), sid)
		if err != nil {
			writeErr(w, newErr(ErrInternal, "列临时分享: %v", err))
			return
		}
		if rows == nil {
			rows = []store.TempShareRow{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"shares": rows, "view": "managed", "service_id": sid})
	default:
		writeErr(w, newErr(CodeBadRequest, "view 仅支持 mine / managed"))
	}
}

// revokeTempShare DELETE /v1/temp-shares/{id}（服务属主或该分享 issuer）。
func (h *Handler) revokeTempShare(w http.ResponseWriter, r *http.Request, uid, id string) {
	if h.tempShares == nil {
		writeErr(w, newErr(ErrInternal, "临时转发面未装配"))
		return
	}
	share, found, err := h.tempShares.GetTempShare(r.Context(), id)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "查临时分享: %v", err))
		return
	}
	if !found {
		writeErr(w, newErr(ErrNotFound, "临时分享不存在"))
		return
	}
	owner, ok := h.tempOwner(share.ServiceID)
	if !ok {
		owner = share.ServiceOwnerUserID
	}
	role := ""
	switch {
	case owner == uid:
		role = "owner"
	case share.IssuerUserID == uid:
		role = "issuer"
	default:
		writeErr(w, newErr(ErrScopeDenied, "只有服务属主或分享签发者可撤销"))
		return
	}
	now := h.now().Unix()
	revoked, _, err := h.tempShares.RevokeTempShare(r.Context(), id, role, "owner_revoke", now)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "撤销临时分享: %v", err))
		return
	}
	h.auditOpDetail(uid, audit.ActionTempForwardRevoke, "temp_share:"+id, map[string]any{
		"share_id": id, "service_id": share.ServiceID, "by_role": role, "reason": "owner_revoke",
	}, true)
	if revoked && h.tempCloser != nil {
		h.tempCloser.CloseByShare(id)
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "revoked": revoked})
}

// tempGuestRateLimit 未登录 inspect/redeem 的来源 IP 限速（复用 KindInvite 严格档）。
func (h *Handler) tempGuestRateLimit(w http.ResponseWriter, r *http.Request) bool {
	if h.limiter == nil {
		return true
	}
	if ok, afterMs := h.limiter.Allow(ratelimit.KindInvite, "temp:"+h.clientIP(r)); !ok {
		writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
		return false
	}
	return true
}

// stopTempShare POST /v1/temp-shares/{id}/stop（接收方凭自己的临时凭证停止）。
// 只允许该 share 的 agent token 或浏览器临时 cookie；属主/签发者走 DELETE。
func (h *Handler) stopTempShare(w http.ResponseWriter, r *http.Request, id string) {
	if !checkPOST(w, r) || !h.tempGuestRateLimit(w, r) {
		return
	}
	if h.tempShares == nil {
		writeErr(w, newErr(ErrInternal, "临时转发面未装配"))
		return
	}
	now := h.now().Unix()
	share, found, err := h.tempShares.GetTempShare(r.Context(), id)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "查临时分享: %v", err))
		return
	}
	if !found {
		writeErr(w, newErr(ErrNotFound, "临时分享不存在"))
		return
	}
	actor := "ip:" + h.clientIP(r)
	authorized := false
	if tok := bearerToken(r); tok != "" {
		if h.tempAgent == nil {
			writeErr(w, newErr(ErrInternal, "临时凭证校验面未装配"))
			return
		}
		claims, verr := h.tempAgent.VerifyAgentToken(r.Context(), tok)
		if verr != nil || claims == nil {
			writeErr(w, newErr(ErrNotAuthenticated, "临时凭证无效"))
			return
		}
		// agent id 形态 tmp-<shareID>-<rand>，只允许停止自己的 share。
		if !strings.HasPrefix(claims.Sub, "agent:tmp-"+id+"-") {
			writeErr(w, newErr(ErrScopeDenied, "临时凭证不属于该分享"))
			return
		}
		actor = claims.Sub
		authorized = true
	} else {
		// 优先使用 /v1/temp-shares/{id}/stop 专用 Path 的 stop cookie,兼容旧 cookie 名。
		for _, name := range []string{"__Secure-imtree-temp-stop-" + id, "__Secure-imtree-temp-" + id} {
			if c, cerr := r.Cookie(name); cerr == nil && c.Value != "" {
				e, ok, eerr := h.tempShares.TempSessionByTokenHash(r.Context(), hashToken(c.Value), now)
				if eerr == nil && ok && e.ShareID == id {
					authorized = true
					break
				}
			}
		}
	}
	if !authorized {
		writeErr(w, newErr(ErrNotAuthenticated, "缺少该分享的临时凭证"))
		return
	}
	_ = share
	revoked, _, err := h.tempShares.RevokeTempShare(r.Context(), id, "recipient", "recipient_stop", now)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "停止临时分享: %v", err))
		return
	}
	h.auditOpDetail(actor, audit.ActionTempForwardRevoke, "temp_share:"+id, map[string]any{
		"share_id": id, "by_role": "recipient", "reason": "recipient_stop",
	}, true)
	if revoked && h.tempCloser != nil {
		h.tempCloser.CloseByShare(id)
	}
	// 浏览器侧同时清掉代理 cookie 与 stop 专用 cookie（失败不影响服务端撤销）。
	http.SetCookie(w, &http.Cookie{
		Name: "__Secure-imtree-temp-" + id, Value: "", Path: "/proxy/" + share.ServiceID + "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
	http.SetCookie(w, &http.Cookie{
		Name: "__Secure-imtree-temp-stop-" + id, Value: "", Path: "/v1/temp-shares/" + id + "/stop",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "revoked": revoked})
}

// closeTempShares 级联撤销后关闭活跃流并逐条记审计（actor=发起撤销的人）。
func (h *Handler) closeTempShares(actor, byRole, reason string, ids []string) {
	for _, sid := range ids {
		if h.tempCloser != nil {
			h.tempCloser.CloseByShare(sid)
		}
		h.auditOpDetail(actor, audit.ActionTempForwardRevoke, "temp_share:"+sid, map[string]any{
			"share_id": sid, "by_role": byRole, "reason": reason,
		}, true)
	}
}

// inspectTempShare POST /v1/temp-shares/inspect（无登录，不消费 ticket）。
func (h *Handler) inspectTempShare(w http.ResponseWriter, r *http.Request) {
	if !checkPOST(w, r) || !h.tempGuestRateLimit(w, r) {
		return
	}
	if h.tempShares == nil {
		writeErr(w, newErr(ErrInternal, "临时转发面未装配"))
		return
	}
	var req struct {
		Ticket string `json:"ticket"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if req.Ticket == "" || len(req.Ticket) > 512 {
		writeErr(w, newErr(CodeBadRequest, "ticket 非法"))
		return
	}
	now := h.now().Unix()
	share, found, err := h.tempShares.GetTempShareByTicketHash(r.Context(), hashToken(req.Ticket))
	if err != nil {
		writeErr(w, newErr(ErrInternal, "查临时分享: %v", err))
		return
	}
	if !found || !h.tempUsable(r, share, now) {
		writeErr(w, newErr(ErrNotFound, "分享不存在或已失效"))
		return
	}
	name, proto, _ := h.serviceMeta(share.ServiceID)
	browserOK := proto == "http" && (share.Mode == "browser" || share.Mode == "both")
	appOK := share.Mode == "app" || share.Mode == "both"
	resp := map[string]any{
		"service_id": share.ServiceID, "service_name": name, "proto": proto,
		"browser_ok": browserOK, "app_ok": appOK, "mode": share.Mode,
		"expires_at": share.ExpiresAt,
	}
	if browserOK && h.tempProxyURL != "" {
		resp["proxy_origin"] = h.tempProxyURL
	}
	writeJSON(w, http.StatusOK, resp)
}

// redeemTempShare POST /v1/temp-shares/redeem（无登录，原子核销）。
func (h *Handler) redeemTempShare(w http.ResponseWriter, r *http.Request) {
	if !checkPOST(w, r) || !h.tempGuestRateLimit(w, r) {
		return
	}
	if h.tempShares == nil {
		writeErr(w, newErr(ErrInternal, "临时转发面未装配"))
		return
	}
	var req struct {
		Ticket string `json:"ticket"`
		Client string `json:"client"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if req.Ticket == "" || len(req.Ticket) > 512 || (req.Client != "browser" && req.Client != "app") {
		writeErr(w, newErr(CodeBadRequest, "ticket/client 非法"))
		return
	}
	now := h.now().Unix()
	share, found, err := h.tempShares.GetTempShareByTicketHash(r.Context(), hashToken(req.Ticket))
	if err != nil {
		writeErr(w, newErr(ErrInternal, "查临时分享: %v", err))
		return
	}
	if !found || !h.tempUsable(r, share, now) {
		h.auditOpDetail("ip:"+h.clientIP(r), audit.ActionTempForwardDenied, "temp_forward", map[string]any{
			"client": req.Client,
		}, true)
		writeErr(w, newErr(ErrNotFound, "分享不存在或已失效"))
		return
	}
	name, proto, _ := h.serviceMeta(share.ServiceID)
	sessionID, err := newID()
	if err != nil {
		writeErr(w, newErr(ErrInternal, "生成会话: %v", err))
		return
	}
	guestActor := "ip:" + h.clientIP(r)
	switch req.Client {
	case "browser":
		if proto != "http" || (share.Mode != "browser" && share.Mode != "both") {
			writeErr(w, newErr(ErrNotFound, "该服务不支持浏览器打开"))
			return
		}
		// 若配置了独立隔离域,禁止在主站源核销并种下浏览器临时代理 Cookie。
		if ph := h.tempProxyHost(); ph != "" && !strings.EqualFold(r.Host, ph) {
			writeErr(w, newErr(ErrScopeDenied, "请通过隔离代理域名打开该分享"))
			return
		}
		token, err := randToken(32)
		if err != nil {
			writeErr(w, newErr(ErrInternal, "生成会话 token: %v", err))
			return
		}
		_, sess, ok, err := h.tempShares.RedeemTempShare(r.Context(), hashToken(req.Ticket), "browser",
			sessionID, hashToken(token), "", share.ExpiresAt, now)
		if err != nil || !ok {
			writeErr(w, newErr(ErrNotFound, "分享不存在或已失效"))
			return
		}
		maxAge := int(sess.ExpiresAt - now)
		http.SetCookie(w, &http.Cookie{
			Name: "__Secure-imtree-temp-" + share.ID, Value: token, Path: "/proxy/" + share.ServiceID + "/",
			HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
			MaxAge: maxAge,
		})
		// 停止专用 Cookie:Path 精确限定到 /v1/temp-shares/{id}/stop,让浏览器访客可自行停止分享。
		http.SetCookie(w, &http.Cookie{
			Name: "__Secure-imtree-temp-stop-" + share.ID, Value: token, Path: "/v1/temp-shares/" + share.ID + "/stop",
			HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
			MaxAge: maxAge,
		})
		h.auditOpDetail(guestActor, audit.ActionTempForwardOpen, "temp_share:"+share.ID, map[string]any{
			"share_id": share.ID, "service_id": share.ServiceID, "mode": "browser", "issuer": share.IssuerUserID,
		}, true)
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{
			"share_id": share.ID, "redirect": "/proxy/" + share.ServiceID + "/", "service_id": share.ServiceID,
			"service_name": name, "proto": proto, "expires_at": sess.ExpiresAt,
		})
	case "app":
		if share.Mode != "app" && share.Mode != "both" {
			writeErr(w, newErr(ErrNotFound, "该分享不支持 App 打开"))
			return
		}
		if h.tempAgent == nil {
			writeErr(w, newErr(ErrInternal, "App 临时凭证签发面未装配"))
			return
		}
		agentID, err := newID()
		if err != nil {
			writeErr(w, newErr(ErrInternal, "生成 agent id: %v", err))
			return
		}
		agentID = "tmp-" + share.ID + "-" + agentID[:12]
		ttl := share.ExpiresAt - now
		if ttl > tempAppTTL {
			ttl = tempAppTTL
		}
		_, sess, ok, err := h.tempShares.RedeemTempShare(r.Context(), hashToken(req.Ticket), "app",
			sessionID, "", agentID, now+ttl, now)
		if err != nil || !ok {
			writeErr(w, newErr(ErrNotFound, "分享不存在或已失效"))
			return
		}
		tok, err := h.tempAgent.IssueAgentToken(r.Context(), agentID, []string{"svc:connect"}, time.Duration(ttl)*time.Second)
		if err != nil {
			writeErr(w, newErr(ErrInternal, "签发临时凭证: %v", err))
			return
		}
		h.auditOpDetail(guestActor, audit.ActionTempForwardOpen, "temp_share:"+share.ID, map[string]any{
			"share_id": share.ID, "service_id": share.ServiceID, "mode": "app", "issuer": share.IssuerUserID,
		}, true)
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{
			"share_id": share.ID, "token": tok, "service_id": share.ServiceID, "service_name": name, "proto": proto,
			"expires_at": sess.ExpiresAt, "server": h.tempBaseURL(r),
		})
	}
}
