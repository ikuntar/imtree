// grants.go:服务共享授权 API(grants 表;授权模型拍板1:属主恒可连,
// 非属主需显式授权——本组端点=授权的写路径/管理面)。
//
//	POST   /v1/grants        → 签发 {resource,principal,perm,exp_seconds}(仅资源属主)
//	GET    /v1/grants        → 列本人持有的授权 + 本人签发的授权
//	DELETE /v1/grants/<id>   → 撤销(仅签发者,SQL 条件下沉)
//
// principal 三形态:user:<id> / agent:<id> / conv:<conv_id>。conv 型=「服务分享到
// 会话」:该会话全体成员可用(成员资格在使用时由 store.CheckGrant 动态判定,入群
// 即生效/退群即失效);签发者须先是该会话成员,时效默认 3650 天(「直到我撤销」),
// 不套 user/agent 型的 2h 上限。
//
// 资源属主判定:注入 ServiceOwnerLookup(服务注册表 Entry.Owner);未注入
// 即拒绝(不开放无属主校验的授权面)。
package adminapi

import (
	"context"
	"net/http"
	"strings"

	"imtree/internal/audit"
	prin "imtree/internal/principal"
	"imtree/internal/store"
)

// grantMaxExpSeconds 授权时效上限(拍板:L2 授权 2h,与委托凭证窗一致)。
// 仅适用于 user 型主体;agent 型见 agentGrantMaxExpSeconds,conv 型见 grantConvDefaultExpSeconds。
const (
	grantMaxExpSeconds      = 7200
	agentGrantMaxExpSeconds = 3600
)

// grantConvDefaultExpSeconds conv 型(服务分享到会话)默认时效=3650 天:
// 产品语义「直到我撤销」;显式给正数按正数,0/负数回落到本默认值,不设上限。
const grantConvDefaultExpSeconds = 3650 * 24 * 60 * 60

// shareOwnerLookup 共享目录属主判定面(生产=*store.DB;未装配则拒绝目录类授权)。
type shareOwnerLookup interface {
	ShareOwner(ctx context.Context, shareID string) (string, bool, error)
}

// convMemberStore 会话成员判定面(生产=*store.DB.IsMember;测试桩实现同签名)。
// 用于签发 conv 型授权时校验「签发者是该会话成员」。
type convMemberStore interface {
	IsMember(ctx context.Context, convID, userID string) (bool, error)
}

// convMembership 会话成员判定(签发 conv 型授权前的校验):
//   - 优先 ctx 版(生产 *store.DB.IsMember,签名见 convMemberStore);
//   - 兼容无 ctx 版适配器(*adapters.StoreAdapter.IsMember);
//   - 两者都未装配 → wired=false(调用方按「判定面未装配」拒签发)。
func (h *Handler) convMembership(ctx context.Context, convID, uid string) (member, wired bool, err error) {
	if mc, ok := h.users.(convMemberStore); ok {
		m, e := mc.IsMember(ctx, convID, uid)
		return m, true, e
	}
	if mc, ok := h.users.(interface {
		IsMember(convID, userID string) (bool, error)
	}); ok {
		m, e := mc.IsMember(convID, uid)
		return m, true, e
	}
	return false, false, nil
}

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
		// Kind 可选:token(默认,短时凭证)| acl(长期策略行,exp=0 不自动过期)。
		// 目录/文件类授权默认 acl(2026-11-15 三层模型)。
		Kind string `json:"kind"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if req.Principal == "" {
		writeErr(w, newErr(CodeBadRequest, "principal 非空"))
		return
	}
	// 资源类型(2026-11-15):svc:<id> 服务;share:<id> 共享目录。file: 暂不开放
	// (云盘授权走文件自身的 ACL 面,不在本轮范围)。
	isShare := strings.HasPrefix(req.Resource, "share:")
	switch {
	case strings.HasPrefix(req.Resource, "svc:"):
		if req.Perm == "" {
			req.Perm = "svc:connect"
		}
		if req.Perm != "svc:connect" && req.Perm != "svc:forward" {
			writeErr(w, newErr(CodeBadRequest, "服务授权 perm 仅支持 svc:connect / svc:forward"))
			return
		}
	case isShare:
		if req.Perm == "" {
			req.Perm = "dav:mount"
		}
		if req.Perm != "dav:mount" && req.Perm != "file:read" {
			writeErr(w, newErr(CodeBadRequest, "目录授权 perm 仅支持 dav:mount / file:read"))
			return
		}
	default:
		writeErr(w, newErr(CodeBadRequest, "resource 须为 svc:<id> 或 share:<id>"))
		return
	}
	// principal 一次型解析:user:<id> / agent:<id> / conv:<id>,历史裸用户 id
	// 兼容为 user:<id>;未知前缀 / 空 id 一律 400(agent 不得混成 user:agent:*)。
	pr, perr := prin.ParseOrUser(req.Principal)
	if perr != nil {
		writeErr(w, newErr(CodeBadRequest, "principal 须为 user:<id> / agent:<id> / conv:<id>"))
		return
	}
	isAgent := pr.IsAgent()
	// kind:目录类默认 acl(长期策略行),服务类/agent 主体保持 token(短时凭证)。
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		if isShare && !isAgent {
			kind = "acl"
		} else {
			kind = "token"
		}
	}
	if kind != "token" && kind != "acl" {
		writeErr(w, newErr(CodeBadRequest, "kind 仅支持 token / acl"))
		return
	}
	// principal 形态与时效:conv: 型=服务分享到会话(不套 2h 上限),agent 型≤1h,
	// user 型≤2h(0/负数=上限)。
	conv := pr.IsConv()
	if isAgent && kind == "acl" {
		writeErr(w, newErr(CodeBadRequest, "agent 主体禁止签发永久 acl 授权"))
		return
	}
	if !isShare && !conv && kind == "acl" {
		writeErr(w, newErr(CodeBadRequest, "用户/agent 服务授权仅支持短时 token，不支持永久 acl"))
		return
	}
	if conv {
		if req.ExpSeconds <= 0 {
			req.ExpSeconds = grantConvDefaultExpSeconds // 「直到我撤销」默认 3650 天
		}
	} else if isAgent {
		if req.ExpSeconds <= 0 || req.ExpSeconds > agentGrantMaxExpSeconds {
			req.ExpSeconds = agentGrantMaxExpSeconds // agent 越界夹取(≤1h)
		}
	} else if kind == "acl" {
		req.ExpSeconds = 0 // 策略行不自动过期(exp=0;读路径按 kind='acl' 判)
	} else if req.ExpSeconds <= 0 || req.ExpSeconds > grantMaxExpSeconds {
		req.ExpSeconds = grantMaxExpSeconds // 越界夹取(≤2h)
	}
	// 资源属主校验:只有资源属主能授权他人。
	if isShare {
		lookup, ok := h.sharesStore().(shareOwnerLookup)
		if !ok {
			writeErr(w, newErr(ErrInternal, "共享目录属主判定面未装配"))
			return
		}
		// 注意:shares.id 本身带 "share:" 前缀(ShareID 语义),这里用完整 resource 查。
		owner, found, err := lookup.ShareOwner(r.Context(), req.Resource)
		if err != nil {
			writeErr(w, newErr(ErrInternal, "查共享属主: %v", err))
			return
		}
		if !found || !sameIdentity(owner, uid) {
			writeErr(w, newErr(CodeBadRequest, "仅资源属主可签发授权"))
			return
		}
	} else {
		owner, ok := h.ownerOf(req.Resource)
		if !ok || !sameIdentity(owner, uid) {
			writeErr(w, newErr(CodeBadRequest, "仅资源属主可签发授权"))
			return
		}
	}
	// conv 型额外校验:签发者必须是该会话成员(不能把服务分享进自己不在的群;
	// 成员资格实时查库,授权行写入后成员变动不影响该行本身)。
	if conv {
		member, wired, err := h.convMembership(r.Context(), pr.ID, uid)
		if !wired {
			writeErr(w, newErr(ErrInternal, "会话成员判定面未装配"))
			return
		}
		if err != nil {
			writeErr(w, newErr(ErrInternal, "会话成员判定: %v", err))
			return
		}
		if !member {
			writeErr(w, newErr(CodeBadRequest, "仅会话成员可将服务分享到该会话"))
			return
		}
	}
	principal := pr.String() // 裸 id 已在解析时归一为 user:<id>,其余形态原样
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
	if kind == "acl" {
		exp = 0
	}
	if err := gs.InsertGrantKind(r.Context(), id, principal, req.Resource, req.Perm, id, uid, cnf, kind, exp); err != nil {
		writeErr(w, newErr(ErrInternal, "写授权: %v", err))
		return
	}
	h.auditOp(uid, audit.ActionAdminOp, "grant:"+req.Resource+":"+principal, true)
	resp := map[string]any{"id": id, "exp": exp, "principal": principal, "kind": kind}
	if cnf != "" {
		resp["cnf_pubkey"] = cnf // 回显绑定值(观测:确认按设备绑定生效)
	}
	writeJSON(w, http.StatusOK, resp)
}

// listGrants GET /v1/grants → 本人持有的授权 + 本人签发的授权。
// 视角说明(实现取简单者):grants=principal 命中我(我持有的,含他人分享给我的
// conv: 行需先入群再逐行判定——此处仍按 principal 列出,不展开群成员身份);
// issued=issued_by=我(我签发的,含我分享到会话的 conv: 行,供撤销)。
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
	issued, err := gs.ListGrantsIssuedBy(r.Context(), uid)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列签发授权: %v", err))
		return
	}
	if issued == nil {
		issued = []store.GrantRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"grants": list, "issued": issued})
}

// revokeGrant DELETE /v1/grants/<id>(仅签发者可撤;L-3 REST 语义:不存在→404,
// 存在→200{revoked}(已撤/非签发者同码幂等 revoked:false,不泄露差异)。
func (h *Handler) revokeGrant(w http.ResponseWriter, r *http.Request, uid, id string) {
	gs := h.grantsStore()
	if gs == nil {
		writeErr(w, newErr(ErrInternal, "grants 面未装配"))
		return
	}
	var (
		done, found bool
		shareIDs    []string
		err         error
	)
	if c, ok := gs.(interface {
		RevokeGrantCascade(ctx context.Context, id, issuedBy string, now int64) (bool, bool, []string, error)
	}); ok {
		done, found, shareIDs, err = c.RevokeGrantCascade(r.Context(), id, uid, h.now().Unix())
	} else {
		done, found, err = gs.RevokeGrant(r.Context(), id, uid)
	}
	if err != nil {
		writeErr(w, newErr(ErrInternal, "撤销授权: %v", err))
		return
	}
	for _, sid := range shareIDs {
		if h.tempCloser != nil {
			h.tempCloser.CloseByShare(sid)
		}
		h.auditOpDetail(uid, audit.ActionTempForwardRevoke, "temp_share:"+sid, map[string]any{
			"share_id": sid, "by_role": "owner", "reason": "forward_grant_revoked", "grant_id": id,
		}, true)
	}
	// 审计(Q9:撤销授权=权限回收,安全事件必录)。幂等未命中(revoked=false)也记:
	// 「谁尝试撤了哪个 id」本身是安全观测面,不因目标已不存在而丢失。
	h.auditOp(uid, audit.ActionGrantRevoke, "grant:"+id, true)
	if !found {
		writeErr(w, newErr(ErrNotFound, "grant 不存在"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "revoked": done})
}

// sameIdentity 身份归一比较(principal.Same 的薄包装:要求主体类别一致,
// 禁止 agent:alice 冒充 user:alice;非法输入恒 false)。
func sameIdentity(a, b string) bool { return prin.Same(a, b) }
