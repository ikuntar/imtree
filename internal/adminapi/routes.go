// routes.go:注册与分发 + 鉴权占位。路由解析手解路径(仿 internal/files,
// 不依赖 Go 1.22 ServeMux 模式语法;前缀 /v1/ 一条规则接管)。
package adminapi

import (
	"context"
	"database/sql"
	"errors"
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

// ServeHTTP 分发:/v1/auth/l1 → 签发; /v1/admin/users → 建号;
// /v1/admin/invites[/{id}] → 邀请签发/吊销。鉴权占位闸前置(④):
// 所有 /v1 端点均要求 X-Imtree-User 指向 role=admin 的用户。
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	uid, e := h.requireAdmin(ctx, r)
	if e != nil {
		writeErr(w, e)
		return
	}
	if ok, afterMs := h.allowIn(uid); !ok { // 端点防刷(KindConn 档,§7 ERR_RATE_LIMITED)
		writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")
	switch {
	case rest == "auth/l1":
		h.createL1(w, r, uid)
	case rest == "admin/users":
		h.createUser(w, r, uid)
	case rest == "admin/convs":
		h.createConv(w, r, uid)
	case rest == "admin/invites":
		h.createInvite(w, r, uid)
	case strings.HasPrefix(rest, "admin/invites/"):
		id := strings.TrimPrefix(rest, "admin/invites/")
		if !validID(id) || strings.Contains(id, "/") {
			writeErr(w, newErr(CodeBadRequest, "invite id 非法"))
			return
		}
		h.revokeInvite(w, r, uid, id)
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
	if err != nil || claims == nil {
		return "", newErr(ErrNotAuthenticated, "凭证无效或已过期(§3.1)")
	}
	uid := strings.TrimPrefix(claims.Sub, "user:")
	if uid == "" {
		return "", newErr(ErrNotAuthenticated, "凭证主体非法")
	}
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

// bearerToken 解 Authorization 头 Bearer 段(大小写不敏感前缀)。
func bearerToken(r *http.Request) string {
	const p = "Bearer "
	v := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(v) > len(p) && strings.EqualFold(v[:len(p)], p) {
		return strings.TrimSpace(v[len(p):])
	}
	return ""
}

// checkPOST 方法闸:非 POST → 405(码复用 ERR_BAD_REQUEST,retryable=false)。
func checkPOST(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodPost {
		return true
	}
	writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{Error: methodErr(r.Method)})
	return false
}
