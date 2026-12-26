// routes.go:注册与分发 + 鉴权占位。路由解析手解路径(仿 internal/files,
// 不依赖 Go 1.22 ServeMux 模式语法;前缀 /v1/ 一条规则接管)。
package adminapi

import (
	"context"
	"database/sql"
	"errors"
	"imtree/internal/auth"
	"imtree/internal/principal"
	"imtree/internal/ratelimit"
	"net/http"
	"strings"
)

// [已废弃] 旧占位头常量保留仅为测试引用兼容;红线①后鉴权走
// Authorization: Bearer <access token>,任何代码不得再读该头。
// TODO(internal/auth): 接 §3.1 凭证校验,替代表头声明。
const headerUser = "X-Imtree-User"

// bodyLimit 请求 JSON 体上限(防御,同 files 包口径)。
const bodyLimit = 64 << 10

// Register 挂进 mux(装配根 cmd 层调用;与 files.Handler.Register 并存)。
func (h *Handler) Register(mux *http.ServeMux) { mux.Handle("/v1/", h) }

// ServeHTTP 分发(三层鉴权):
//   - 无需登录:POST /v1/invites/redeem(邀请码即凭证,§8/Q10)、
//     POST /v1/token/refresh(第三批 #11:refresh 换新 access,不顶号);
//   - 用户自助面(仅需有效 L2 token,任意角色):GET /v1/devices、
//     DELETE /v1/devices/{id}、POST /v1/password(§3.1/§3.4)、grants/shares、
//     控制面 GET|POST /v1/convs、GET /v1/me、GET /v1/users、POST /v1/logout、
//     POST /v1/auth/l1(任意登录用户可自助签发,非 admin 只能给自己);
//   - 管理面(requireAdmin):admin/users(GET 列表/POST 建号,/{id} GET 详情,
//     /{id}/disable|enable|password|role|kick POST)、admin/invites(GET/POST/DELETE {id})、
//     admin/convs(GET 列表/POST 建会话)、admin/audit(GET)。见 docs/ADMIN-DESIGN.md。
//
// 路由解析手解路径(仿 internal/files)。
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")

	// ① 邀请核销入口:无需登录(邀请码即一次性凭证)。按**来源 IP** 用独立严格档
	// (KindInvite 10/分钟)防穷举 —— 原来寄在 KindHTTP(240/min)下,12 次错码
	// 一次都没触发限速(黑盒红队 D6)。
	if rest == "invites/redeem" {
		key := "invite:" + h.clientIP(r)
		if h.limiter != nil {
			if ok, afterMs := h.limiter.Allow(ratelimit.KindInvite, key); !ok {
				writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
				return
			}
		}
		h.redeemInvite(w, r)
		return
	}

	// ①b HTTP 续期入口:无需登录(access 过期正是使用场景;refresh 自身即凭证,
	// 旧值重放按 TV-07 吊销全部会话)。不登记设备,故不会顶号踢掉在线 WS 连接。
	if rest == "token/refresh" {
		h.tokenRefresh(w, r)
		return
	}

	// ①b2 登录能力探测与公开邮箱验证码入口:无需登录。
	if rest == "auth/capabilities" {
		h.authCapabilities(w, r)
		return
	}
	if rest == "auth/email-code" {
		h.authEmailCode(w, r)
		return
	}
	if rest == "auth/password-reset" {
		h.authPasswordReset(w, r)
		return
	}

	// ①b3 扫码临时登录公开入口(无需登录,poll_secret 隔离)。
	if rest == "qr/login/start" {
		h.qrLoginStart(w, r)
		return
	}
	if strings.HasPrefix(rest, "qr/login/") {
		sub := strings.TrimPrefix(rest, "qr/login/")
		if id, act, has := strings.Cut(sub, "/"); has && validID(id) {
			if act == "status" {
				h.qrLoginStatus(w, r, id)
				return
			}
			if act == "redeem" {
				h.qrLoginRedeem(w, r, id)
				return
			}
		}
	}

	// ①c 临时转发访客入口：ticket 即一次性凭证，无需登录（严格按来源 IP 限速）。
	if rest == "temp-shares/inspect" {
		h.inspectTempShare(w, r)
		return
	}
	if rest == "temp-shares/redeem" {
		h.redeemTempShare(w, r)
		return
	}
	if strings.HasPrefix(rest, "temp-shares/") && strings.HasSuffix(rest, "/stop") {
		id := strings.TrimSuffix(strings.TrimPrefix(rest, "temp-shares/"), "/stop")
		if !validID(id) || strings.Contains(id, "/") {
			writeErr(w, newErr(CodeBadRequest, "temp share id 非法"))
			return
		}
		h.stopTempShare(w, r, id)
		return
	}

	// ② 用户自助面:自己的 L2 token 即可,不要求 admin 角色。
	if rest == "devices" || strings.HasPrefix(rest, "devices/") || rest == "password" ||
		rest == "account/email-code" || rest == "email" ||
		rest == "grants" || strings.HasPrefix(rest, "grants/") || rest == "shares" ||
		strings.HasPrefix(rest, "shares/") ||
		rest == "convs" || strings.HasPrefix(rest, "convs/") ||
		rest == "temp-shares" || strings.HasPrefix(rest, "temp-shares/") ||
		rest == "me" || rest == "users" || rest == "logout" || rest == "auth/l1" ||
		rest == "nodes" || strings.HasPrefix(rest, "nodes/") ||
		rest == "push" || strings.HasPrefix(rest, "push/") ||
		rest == "services" || strings.HasPrefix(rest, "qr/login/") {
		uid, deviceID, e := h.requireUser(r)
		if e != nil {
			writeErr(w, e)
			return
		}
		if ok, afterMs := h.allowIn(uid); !ok {
			writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
			return
		}
		switch {
		case rest == "devices":
			h.listDevices(w, r, uid, deviceID)
		case strings.HasPrefix(rest, "devices/"):
			id := strings.TrimPrefix(rest, "devices/")
			if !validID(id) || strings.Contains(id, "/") {
				writeErr(w, newErr(CodeBadRequest, "device id 非法"))
				return
			}
			h.revokeDevice(w, r, uid, deviceID, id)
		case rest == "grants" || strings.HasPrefix(rest, "grants/"):
			h.handleGrants(w, r, uid, strings.TrimPrefix(rest, "grants"))
		case rest == "temp-shares":
			switch r.Method {
			case http.MethodGet:
				h.listTempShares(w, r, uid)
			case http.MethodPost:
				h.createTempShare(w, r, uid)
			default:
				writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
					Error: newErr(ErrMethodNotAllowed, "method must be GET|POST, got %s", r.Method)})
			}
		case strings.HasPrefix(rest, "temp-shares/"):
			id := strings.TrimPrefix(rest, "temp-shares/")
			if !validID(id) || strings.Contains(id, "/") {
				writeErr(w, newErr(CodeBadRequest, "temp share id 非法"))
				return
			}
			if r.Method != http.MethodDelete {
				writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
					Error: newErr(ErrMethodNotAllowed, "method must be DELETE, got %s", r.Method)})
				return
			}
			h.revokeTempShare(w, r, uid, id)
		case rest == "shares":
			h.listShares(w, r, uid)
		case strings.HasPrefix(rest, "shares/"):
			// POST/DELETE /v1/shares/{id}/bind
			path := strings.TrimPrefix(rest, "shares/")
			id, action, ok := strings.Cut(path, "/")
			if !ok || !validResourceID(id) || action != "bind" {
				writeJSON(w, http.StatusNotFound,
					errEnvelope{Error: newErr(CodeBadRequest, "unknown route %q", r.URL.Path)})
				return
			}
			h.handleShareBind(w, r, uid, id)
		case strings.HasPrefix(rest, "convs/"):
			// POST /v1/convs/{id}/name|dissolve|transfer, GET changes|resources|files,
			// POST /v1/convs/{id}/members/{uid}/role
			path := strings.TrimPrefix(rest, "convs/")
			id, action, ok := strings.Cut(path, "/")
			if !ok || !validID(id) {
				writeJSON(w, http.StatusNotFound,
					errEnvelope{Error: newErr(CodeBadRequest, "unknown route %q", r.URL.Path)})
				return
			}
			if strings.HasPrefix(action, "members/") && strings.HasSuffix(action, "/role") {
				targetUID := strings.TrimSuffix(strings.TrimPrefix(action, "members/"), "/role")
				if !validID(targetUID) || strings.Contains(targetUID, "/") {
					writeErr(w, newErr(CodeBadRequest, "user id 非法"))
					return
				}
				h.setConvMemberRole(w, r, uid, id, targetUID)
				return
			}
			if action == "transfer" {
				h.transferConv(w, r, uid, id)
				return
			}
			if action != "name" && action != "changes" && action != "dissolve" && action != "resources" && action != "files" {
				writeJSON(w, http.StatusNotFound,
					errEnvelope{Error: newErr(CodeBadRequest, "unknown route %q", r.URL.Path)})
				return
			}
			if action == "files" {
				h.convFiles(w, r, uid, id) // 会话附件列表(按消息 seq 倒序)
				return
			}
			if action == "changes" {
				h.convChanges(w, r, uid, id) // 第三批 #2:原地变更(撤回)同步
				return
			}
			if action == "resources" {
				h.convResources(w, r, uid, id) // 会话资源聚合(P1-3)
				return
			}
			if action == "dissolve" {
				h.dissolveConv(w, r, uid, id) // 群主解散群(会话治理)
				return
			}
			h.renameConv(w, r, uid, id)
		case strings.HasPrefix(rest, "qr/login/"):
			sub := strings.TrimPrefix(rest, "qr/login/")
			id, act, has := strings.Cut(sub, "/")
			if !validID(id) {
				writeErr(w, newErr(CodeBadRequest, "qr request id 非法"))
				return
			}
			if !has {
				h.qrLoginInspect(w, r, id)
				return
			}
			if act == "approve" {
				h.qrLoginApprove(w, r, uid, deviceID, id)
				return
			}
			if act == "reject" {
				h.qrLoginReject(w, r, uid, id)
				return
			}
			writeJSON(w, http.StatusNotFound,
				errEnvelope{Error: newErr(CodeBadRequest, "unknown route %q", r.URL.Path)})
		case rest == "convs":
			// 同一资源两种方法:GET=列举,POST=自建;其它方法一律 405。
			switch r.Method {
			case http.MethodGet:
				h.listConvs(w, r, uid)
			case http.MethodPost:
				h.createConvSelf(w, r, uid)
			default:
				writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
					Error: newErr(ErrMethodNotAllowed, "method must be GET|POST, got %s", r.Method)})
			}
		case rest == "me":
			h.me(w, r, uid, deviceID)
		case rest == "users":
			h.listUsers(w, r)
		case rest == "logout":
			h.logout(w, r, uid, deviceID)
		case rest == "auth/l1":
			// 任意登录用户可自助签发;非 admin 只能给自己(见 handleL1Self)。
			h.handleL1Self(w, r, uid, deviceID)
		case rest == "services":
			// G-5:我当前可用的服务清单(属主/授权/会话分享/共享 ACL)。
			h.listServices(w, r, uid)
		case rest == "nodes" || strings.HasPrefix(rest, "nodes/"):
			// 应用自助节点:GET 列表 / POST enroll / POST renew / DELETE 吊销。
			h.handleNodes(w, r, uid, rest)
		case rest == "push" || strings.HasPrefix(rest, "push/"):
			h.handlePush(w, r, uid, deviceID, strings.Trim(strings.TrimPrefix(rest, "push"), "/"))
		case rest == "account/email-code":
			h.accountEmailCode(w, r, uid)
		case rest == "email":
			// 绑定/换绑邮箱提交复用 KindLogin 双键限速(账号 + 来源 IP)。
			if h.limiter != nil {
				ok, afterMs := h.limiter.Allow(ratelimit.KindLogin, "em:"+uid)
				if ok {
					ok, afterMs = h.limiter.Allow(ratelimit.KindLogin, "emip:"+h.clientIP(r))
				}
				if !ok {
					writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
					return
				}
			}
			h.changeEmail(w, r, uid, deviceID)
		default: // rest == "password"
			// M-2:改密按 用户 + 来源 IP 双键限速(旧口令穷举面)。KindLogin
			// 档 10/小时;任一键命中即 429,两个键都必须放行。
			if h.limiter != nil {
				ok, afterMs := h.limiter.Allow(ratelimit.KindLogin, "pw:"+uid)
				if ok {
					ok, afterMs = h.limiter.Allow(ratelimit.KindLogin, "pwip:"+h.clientIP(r))
				}
				if !ok {
					writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
					return
				}
			}
			h.changePassword(w, r, uid, deviceID)
		}
		return
	}

	// ③ 管理面:requireAdmin 前置。
	ctx := r.Context()
	uid, e := h.requireAdmin(ctx, r)
	if e != nil {
		writeErr(w, e)
		return
	}
	if ok, afterMs := h.allowIn(uid); !ok { // 端点防刷(KindHTTP 档,§7 ERR_RATE_LIMITED)
		writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
		return
	}
	switch {
	case rest == "admin/overview":
		h.adminOverview(w, r)
	case rest == "admin/users":
		// 同一资源两种方法:GET=列表(只读),POST=建号。
		switch r.Method {
		case http.MethodGet:
			h.listAdminUsers(w, r)
		case http.MethodPost:
			h.createUser(w, r, uid)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
				Error: newErr(ErrMethodNotAllowed, "method must be GET|POST, got %s", r.Method)})
		}
	case strings.HasPrefix(rest, "admin/users/"):
		path := strings.TrimPrefix(rest, "admin/users/")
		id, action, hasAction := strings.Cut(path, "/")
		if !validID(id) {
			writeErr(w, newErr(CodeBadRequest, "user id 非法"))
			return
		}
		if !hasAction {
			if r.Method != http.MethodGet {
				writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
					Error: newErr(ErrMethodNotAllowed, "method must be GET, got %s", r.Method)})
				return
			}
			h.adminUserDetail(w, r, id)
			return
		}
		switch action {
		case "disable":
			h.disableUser(w, r, uid, id)
		case "enable":
			h.enableUser(w, r, uid, id)
		case "password":
			h.resetUserPassword(w, r, uid, id)
		case "role":
			h.setUserRole(w, r, uid, id)
		case "kick":
			h.kickUser(w, r, uid, id)
		case "quota":
			h.setAdminUserQuota(w, r, uid, id)
		default:
			writeJSON(w, http.StatusNotFound, errEnvelope{
				Error: newErr(CodeBadRequest, "unknown route %q", r.URL.Path)})
		}
	case rest == "admin/invites":
		switch r.Method {
		case http.MethodGet:
			h.listAdminInvites(w, r)
		case http.MethodPost:
			h.createInvite(w, r, uid)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
				Error: newErr(ErrMethodNotAllowed, "method must be GET|POST, got %s", r.Method)})
		}
	case strings.HasPrefix(rest, "admin/invites/"):
		id := strings.TrimPrefix(rest, "admin/invites/")
		if !validID(id) || strings.Contains(id, "/") {
			writeErr(w, newErr(CodeBadRequest, "invite id 非法"))
			return
		}
		h.revokeInvite(w, r, uid, id)
	case rest == "admin/convs":
		switch r.Method {
		case http.MethodGet:
			h.listAdminConvs(w, r)
		case http.MethodPost:
			h.createConv(w, r, uid)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
				Error: newErr(ErrMethodNotAllowed, "method must be GET|POST, got %s", r.Method)})
		}
	case strings.HasPrefix(rest, "admin/convs/"):
		// 会话治理(冻结/解冻):POST /v1/admin/convs/{id}/freeze|unfreeze
		path := strings.TrimPrefix(rest, "admin/convs/")
		id, action, hasAction := strings.Cut(path, "/")
		if !validID(id) || !hasAction {
			writeJSON(w, http.StatusNotFound, errEnvelope{
				Error: newErr(CodeBadRequest, "unknown route %q", r.URL.Path)})
			return
		}
		switch action {
		case "freeze":
			h.convFreeze(w, r, uid, id)
		case "unfreeze":
			h.convUnfreeze(w, r, uid, id)
		default:
			writeJSON(w, http.StatusNotFound, errEnvelope{
				Error: newErr(CodeBadRequest, "unknown route %q", r.URL.Path)})
		}
	case rest == "admin/mail":
		switch r.Method {
		case http.MethodGet:
			h.getAdminMail(w, r)
		case http.MethodPut:
			h.putAdminMail(w, r, uid)
		case http.MethodDelete:
			h.deleteAdminMail(w, r, uid)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
				Error: newErr(ErrMethodNotAllowed, "method must be GET|PUT|DELETE, got %s", r.Method)})
		}
	case rest == "admin/mail/test":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
				Error: newErr(ErrMethodNotAllowed, "method must be POST, got %s", r.Method)})
			return
		}
		if h.limiter != nil {
			if ok, afterMs := h.limiter.Allow(ratelimit.KindLogin, "mtest:"+uid); !ok {
				writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
				return
			}
		}
		h.testAdminMail(w, r, uid)
	case rest == "admin/audit":
		h.listAudit(w, r) // Q9 审计可查:审计行 + 链完整性(见 audit.go)
	default:
		// §7 无路由未命中专码→404 + ERR_BAD_REQUEST(retryable=false,申报)。
		writeJSON(w, http.StatusNotFound, errEnvelope{Error: newErr(CodeBadRequest, "unknown route %q", r.URL.Path)})
	}
}

// requireAdmin 真鉴权(SECURITY-REVIEW 红线①修复):Authorization: Bearer
// <L2 access token> → VerifyAccess 验签/过期/黑名单 → sub 取用户 → 查 role。
// 缺/无效 token → ERR_NOT_AUTHENTICATED(401,不泄露差异);非 admin →
// ERR_SCOPE_DENIED(403,§7)。旧 X-Imtree-User 头信任路径已删(防伪造头)。
func (h *Handler) requireAdmin(ctx context.Context, r *http.Request) (string, *APIError) {
	token := bearerToken(r)
	if token == "" {
		return "", newErr(ErrNotAuthenticated, "缺少 Authorization: Bearer 凭证(§3.1)")
	}
	claims, err := h.cred.VerifyAccess(ctx, token)
	if err != nil {
		if auth.CodeOf(err) == auth.ErrCodeAccountDisabled {
			return "", mapAuthErr(err)
		}
		return "", newErr(ErrNotAuthenticated, "凭证无效或已过期(§3.1)")
	}
	if claims == nil {
		return "", newErr(ErrNotAuthenticated, "凭证无效或已过期(§3.1)")
	}
	pr, perr := principal.Parse(claims.Sub)
	if perr != nil || !pr.IsUser() {
		return "", newErr(ErrNotAuthenticated, "凭证主体非法")
	}
	uid := pr.ID
	var role string
	err = h.users.QueryRow(ctx, `SELECT role FROM users WHERE id=?`, uid).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", newErr(ErrNotAuthenticated, "用户 %q 不存在", uid)
	}
	if err != nil {
		return "", newErr(ErrInternal, "查用户角色: %v", err)
	}
	if role != "admin" {
		return "", newErr(ErrScopeDenied, "用户 %q role=%q,管理面要求 admin", uid, role)
	}
	return uid, nil
}

// requireUser 用户自助面真鉴权(§3.1/§3.4):Authorization: Bearer <L2 access token>
// → VerifyAccess 验签/过期/黑名单 → 取 uid 与当前会话 device_id。**不校验角色**
// (任意角色皆可管自己的设备/改自己的口令);缺/无效 token → ERR_NOT_AUTHENTICATED。
func (h *Handler) requireUser(r *http.Request) (uid, deviceID string, e *APIError) {
	token := bearerToken(r)
	if token == "" {
		return "", "", newErr(ErrNotAuthenticated, "缺少 Authorization: Bearer <L2 token>")
	}
	claims, err := h.cred.VerifyAccess(r.Context(), token)
	if err != nil {
		if auth.CodeOf(err) == auth.ErrCodeAccountDisabled {
			return "", "", mapAuthErr(err)
		}
		return "", "", newErr(ErrNotAuthenticated, "凭证无效或已过期(§3.1)")
	}
	if claims == nil {
		return "", "", newErr(ErrNotAuthenticated, "凭证无效或已过期(§3.1)")
	}
	pr, perr := principal.Parse(claims.Sub)
	if perr != nil || !pr.IsUser() {
		return "", "", newErr(ErrNotAuthenticated, "凭证主体非 user:<id>")
	}
	return pr.ID, claims.DeviceID, nil
}

// bearerToken 解 Authorization 头 Bearer 段(大小写不敏感前缀)。
func bearerToken(r *http.Request) string {
	const p = "Bearer "
	v := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(v) > len(p) && strings.EqualFold(v[:len(p)], p) {
		return strings.TrimSpace(v[len(p):])
	}
	return ""
}

// checkPOST 方法闸:非 POST → 405(ERR_METHOD_NOT_ALLOWED,L-3 语义统一)。
func checkPOST(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodPost {
		return true
	}
	writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{Error: methodErr(r.Method)})
	return false
}
