// grants.go:服务共享授权 API(grants 表;授权模型拍板1:属主恒可连,
// 非属主需显式授权——本组端点=授权的写路径/管理面)。
//
//	POST   /v1/grants        → 签发 {resource,principal,perm,exp_seconds}(仅资源属主)
//	GET    /v1/grants        → 列本人持有的授权
//	DELETE /v1/grants/<id>   → 撤销(仅签发者,SQL 条件下沉)
//
// 资源属主判定:注入 ServiceOwnerLookup(服务注册表 Entry.Owner);未注入
// 即拒绝(不开放无属主校验的授权面)。
package adminapi

import (
	"net/http"
	"strings"

	"imtree/internal/audit"
	"imtree/internal/store"
)

// grantMaxExpSeconds 授权时效上限(拍板:L2 授权 2h,与委托凭证窗一致)。
const grantMaxExpSeconds = 7200

// grantsStore 解析授权持久面:显式注入优先,否则断言 users(生产=*store.DB)。
func (h *Handler) grantsStore() GrantsStore {
	if h.grants != nil {
		return h.grants
	}
	if g, ok := h.users.(GrantsStore); ok {
		return g
	}
	return nil
}

// handleGrants /v1/grants 路由分发(sub 已剥 "grants" 前缀:""或"/<id>")。
func (h *Handler) handleGrants(w http.ResponseWriter, r *http.Request, uid, sub string) {
	switch {
	case sub == "" && r.Method == http.MethodPost:
		h.createGrant(w, r, uid)
	case sub == "" && r.Method == http.MethodGet:
		h.listGrants(w, r, uid)
	case strings.HasPrefix(sub, "/") && r.Method == http.MethodDelete:
		id := strings.TrimPrefix(sub, "/")
		if id == "" || strings.Contains(id, "/") {
			writeErr(w, newErr(CodeBadRequest, "grant id 非法"))
			return
		}
		h.revokeGrant(w, r, uid, id)
	default:
		writeJSON(w, http.StatusMethodNotAllowed,
			errEnvelope{Error: newErr(CodeBadRequest, "method/path 不匹配 grants 端点")})
	}
}

// createGrant POST /v1/grants(仅资源属主可签发)。
func (h *Handler) createGrant(w http.ResponseWriter, r *http.Request, uid string) {
	gs := h.grantsStore()
	if gs == nil || h.ownerOf == nil {
		writeErr(w, newErr(ErrInternal, "grants 面未装配"))
		return
	}
	var req struct {
		Resource   string `json:"resource"`
		Principal  string `json:"principal"`
		Perm       string `json:"perm"`
		ExpSeconds int64  `json:"exp_seconds"`
		// DevicePubkey 可选 cnf 设备绑定(§6):客户端临时公钥 base64url 裸 32B
		// (亦接受 64 位 hex kid 指纹)。省略/空=不绑定,任何设备可用。
		DevicePubkey string `json:"device_pubkey"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if !strings.HasPrefix(req.Resource, "svc:") || req.Principal == "" {
		writeErr(w, newErr(CodeBadRequest, "resource 须为 svc:<id> 且 principal 非空"))
		return
	}
	if req.Perm == "" {
		req.Perm = "svc:connect" // 拍板:服务共享当前只开 connect
	}
	if req.Perm != "svc:connect" {
		writeErr(w, newErr(CodeBadRequest, "perm 仅支持 svc:connect"))
		return
	}
	if req.ExpSeconds <= 0 || req.ExpSeconds > grantMaxExpSeconds {
		req.ExpSeconds = grantMaxExpSeconds // 越界夹取(≤2h)
	}
	// 资源属主校验:只有服务属主能授权他人。
	owner, ok := h.ownerOf(req.Resource)
	if !ok || !sameIdentity(owner, uid) {
		writeErr(w, newErr(CodeBadRequest, "仅资源属主可签发授权"))
		return
	}
	principal := req.Principal
	if !strings.Contains(principal, ":") {
		principal = "user:" + principal
	}
	// 可选 cnf 设备绑定:归一/校验先行,非法值 400(不静默降级为「不绑定」,
	// 否则调用方以为已绑定、实际任何设备可用)。
	cnf, cerr := store.NormalizeCnfPubkey(req.DevicePubkey)
	if cerr != nil {
		writeErr(w, newErr(CodeBadRequest, "device_pubkey 非法: %v", cerr))
		return
	}
	id, err := newID()
	if err != nil {
		writeErr(w, newErr(ErrInternal, "生成 id: %v", err))
		return
	}
	exp := h.now().Unix() + req.ExpSeconds
	if err := gs.InsertGrantBound(r.Context(), id, principal, req.Resource, req.Perm, id, uid, cnf, exp); err != nil {
		writeErr(w, newErr(ErrInternal, "写授权: %v", err))
		return
	}
	h.auditOp(uid, audit.ActionAdminOp, "grant:"+req.Resource+":"+principal, true)
	resp := map[string]any{"id": id, "exp": exp, "principal": principal}
	if cnf != "" {
		resp["cnf_pubkey"] = cnf // 回显绑定值(观测:确认按设备绑定生效)
	}
	writeJSON(w, http.StatusOK, resp)
}

// listGrants GET /v1/grants → 本人持有的授权。
func (h *Handler) listGrants(w http.ResponseWriter, r *http.Request, uid string) {
	gs := h.grantsStore()
	if gs == nil {
		writeErr(w, newErr(ErrInternal, "grants 面未装配"))
		return
	}
	list, err := gs.ListGrantsByPrincipal(r.Context(), uid)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列授权: %v", err))
		return
	}
	if list == nil {
		list = []store.GrantRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": list})
}

// revokeGrant DELETE /v1/grants/<id>(仅签发者可撤:issued_by 条件下沉 SQL;
// 幂等,未命中=已撤/非签发者统一 revoked:false)。
func (h *Handler) revokeGrant(w http.ResponseWriter, r *http.Request, uid, id string) {
	gs := h.grantsStore()
	if gs == nil {
		writeErr(w, newErr(ErrInternal, "grants 面未装配"))
		return
	}
	done, err := gs.RevokeGrant(r.Context(), id, uid)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "撤销授权: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "revoked": done})
}

// sameIdentity 身份归一比较(裸 uid / user:<id> / agent:<id> 双形态)。
func sameIdentity(a, b string) bool {
	na := strings.TrimPrefix(strings.TrimPrefix(a, "user:"), "agent:")
	nb := strings.TrimPrefix(strings.TrimPrefix(b, "user:"), "agent:")
	return na != "" && na == nb
}
