// admin_read.go:管理端只读四端点(docs/ADMIN-DESIGN.md §3 A1-A4)。
//
// 只读 = 纯投影:库里的秒在这里一次性换成毫秒(§3「时间出口一律毫秒,库内秒」),
// 其余字段直出,不做二次业务判断。所有列表用 keyset 游标(limit+cursor),
// 不用 offset——管理页翻页期间数据在变,offset 会漏行/重行。
package adminapi

import (
	"net/http"
	"strconv"
	"strings"

	"imtree/internal/store"
)

// 管理端列表分页口径(§3:默认 50、上限 200)。与 store 侧 clamp 常量分开声明:
// 这里是**契约**(超限夹紧、非法即 400),store 侧是兜底,两处各自演进不互相绑死。
const (
	adminReadDefaultLimit = 50
	adminReadMaxLimit     = 200
)

// adminReadLimit 解析 ?limit。非正整数一律 400 而不是静默取默认值:
// 管理页参数写错必须立刻暴露,否则运维会拿着一页「看起来正常」的残缺数据做决策。
func adminReadLimit(r *http.Request) (int, *APIError) {
	s := strings.TrimSpace(r.URL.Query().Get("limit"))
	if s == "" {
		return adminReadDefaultLimit, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return 0, newErr(CodeBadRequest, "limit 非法(需正整数),得到 %q", s)
	}
	if n > adminReadMaxLimit {
		n = adminReadMaxLimit
	}
	return n, nil
}

// adminReadMillis 秒 → 毫秒。0 乘出来仍是 0,正好表达「从未发生」
// (未停用/从未登录),不必再区分 NULL 与 0。
func adminReadMillis(sec int64) int64 { return sec * 1000 }

// adminReadUserJSON A1 列表项。与 store.AdminUserRow 解耦:store 字段重命名
// 不该悄悄改掉前端契约。
type adminReadUserJSON struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Email       string `json:"email"`
	Role        string `json:"role"`
	Disabled    bool   `json:"disabled"`
	CreatedAt   int64  `json:"created_at"` // 毫秒
	LastSeen    int64  `json:"last_seen"`  // 毫秒;0=从未登录
	DeviceCount int    `json:"device_count"`
}

// adminReadUsersMeta 列表聚合计数。admin_count=未停用管理员数,前端据此直接
// 禁用「降级/停用最后一个管理员」按钮,不必先点一次吃 403。
type adminReadUsersMeta struct {
	AdminCount int `json:"admin_count"`
	// Total 与当前过滤条件一致的总人数(管理页"共 N 人"/总页数用)。
	Total int `json:"total"`
}

type adminReadUsersResp struct {
	Items      []adminReadUserJSON `json:"items"`
	NextCursor string              `json:"next_cursor"`
	Meta       adminReadUsersMeta  `json:"meta"`
}

// listAdminUsers GET /v1/admin/users(A1)。
func (h *Handler) listAdminUsers(w http.ResponseWriter, r *http.Request) {
	if !checkGET(w, r) {
		return
	}
	if h.admin == nil {
		writeErr(w, newErr(ErrInternal, "管理端数据面未装配"))
		return
	}
	qv := r.URL.Query()
	role := strings.TrimSpace(qv.Get("role"))
	if role != "" && role != "admin" && role != "member" {
		writeErr(w, newErr(CodeBadRequest, "role 必须为 admin|member,得到 %q", role))
		return
	}
	status := strings.TrimSpace(qv.Get("status"))
	if status != "" && status != "active" && status != "disabled" {
		writeErr(w, newErr(CodeBadRequest, "status 必须为 active|disabled,得到 %q", status))
		return
	}
	limit, e := adminReadLimit(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	q := strings.TrimSpace(qv.Get("q"))
	rows, next, adminCount, err := h.admin.ListAdminUsers(r.Context(),
		q, role, status, limit, qv.Get("cursor"))
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列用户: %v", err))
		return
	}
	total, terr := h.admin.CountAdminUsers(r.Context(), q, role, status)
	if terr != nil {
		writeErr(w, newErr(ErrInternal, "数用户: %v", terr))
		return
	}
	// 预分配 0 长度:空列表要序列化成 [] 而不是 null(前端少一处判空)。
	items := make([]adminReadUserJSON, 0, len(rows))
	for _, u := range rows {
		items = append(items, adminReadUserJSON{
			ID:          u.ID,
			Name:        u.Name,
			Email:       u.Email,
			Role:        u.Role,
			Disabled:    u.Disabled,
			CreatedAt:   adminReadMillis(u.CreatedAt),
			LastSeen:    adminReadMillis(u.LastSeen),
			DeviceCount: u.DeviceCount,
		})
	}
	writeJSON(w, http.StatusOK, adminReadUsersResp{
		Items:      items,
		NextCursor: next,
		Meta:       adminReadUsersMeta{AdminCount: adminCount, Total: total},
	})
}

// adminReadDeviceJSON A2 设备行。
type adminReadDeviceJSON struct {
	ID       string `json:"id"`
	UA       string `json:"ua"`
	LastSeen int64  `json:"last_seen"` // 毫秒
	Revoked  bool   `json:"revoked"`
}

// adminReadStorageJSON A2 云盘口径。quota_bytes=0 表示未单独配置,
// 前端回落到 /v1/me 下发的全局默认值。
type adminReadStorageJSON struct {
	UsedBytes           int64 `json:"used_bytes"`
	QuotaBytes          int64 `json:"quota_bytes"`
	QuotaIsCustom       bool  `json:"quota_is_custom"`
	DefaultQuotaBytes   int64 `json:"default_quota_bytes"`
	EffectiveQuotaBytes int64 `json:"effective_quota_bytes"`
}

type adminReadUserDetailResp struct {
	ID         string                `json:"id"`
	Name       string                `json:"name"`
	Email      string                `json:"email"`
	Role       string                `json:"role"`
	Disabled   bool                  `json:"disabled"`
	DisabledAt int64                 `json:"disabled_at"` // 毫秒;0=未停用
	CreatedAt  int64                 `json:"created_at"`  // 毫秒
	Devices    []adminReadDeviceJSON `json:"devices"`
	ConvCount  int                   `json:"conv_count"`
	Storage    adminReadStorageJSON  `json:"storage"`
}

// adminUserDetail GET /v1/admin/users/{id}(A2)。admin 面上「存在性」不是秘密,
// 故不存在回 404 而非 401(401 会被前端误判成自己掉线)。
func (h *Handler) adminUserDetail(w http.ResponseWriter, r *http.Request, id string) {
	if !checkGET(w, r) {
		return
	}
	if h.admin == nil {
		writeErr(w, newErr(ErrInternal, "管理端数据面未装配"))
		return
	}
	d, found, err := h.admin.AdminUserDetail(r.Context(), id)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "读用户详情: %v", err))
		return
	}
	if !found {
		writeErr(w, newErr(ErrNotFound, "用户 %q 不存在", id))
		return
	}
	devices := make([]adminReadDeviceJSON, 0, len(d.Devices))
	for _, dv := range d.Devices {
		devices = append(devices, adminReadDeviceJSON{
			ID:       dv.ID,
			UA:       dv.UA,
			LastSeen: adminReadMillis(dv.LastSeen),
			Revoked:  dv.Revoked,
		})
	}
	defQuota, effQuota := h.effectiveQuota(d.QuotaIsCustom, d.QuotaBytes)
	writeJSON(w, http.StatusOK, adminReadUserDetailResp{
		ID:         d.ID,
		Name:       d.Name,
		Email:      d.Email,
		Role:       d.Role,
		Disabled:   d.Disabled,
		DisabledAt: adminReadMillis(d.DisabledAt),
		CreatedAt:  adminReadMillis(d.CreatedAt),
		Devices:    devices,
		ConvCount:  d.ConvCount,
		Storage: adminReadStorageJSON{
			UsedBytes:           d.UsedBytes,
			QuotaBytes:          d.QuotaBytes,
			QuotaIsCustom:       d.QuotaIsCustom,
			DefaultQuotaBytes:   defQuota,
			EffectiveQuotaBytes: effQuota,
		},
	})
}

// adminReadInviteJSON A3 列表项(expired 由 store 读时判定,不靠后台回写)。
type adminReadInviteJSON struct {
	ID         string `json:"id"`
	Note       string `json:"note"`
	Status     string `json:"status"`
	Issuer     string `json:"issuer"`
	CreatedAt  int64  `json:"created_at"`  // 毫秒
	ExpiresAt  int64  `json:"expires_at"`  // 毫秒
	RedeemedBy string `json:"redeemed_by"` // 空=未核销
	RedeemedAt int64  `json:"redeemed_at"` // 毫秒;0=未核销
}

type adminReadInvitesResp struct {
	Items      []adminReadInviteJSON `json:"items"`
	NextCursor string                `json:"next_cursor"`
}

// listAdminInvites GET /v1/admin/invites(A3)。
func (h *Handler) listAdminInvites(w http.ResponseWriter, r *http.Request) {
	if !checkGET(w, r) {
		return
	}
	if h.admin == nil {
		writeErr(w, newErr(ErrInternal, "管理端数据面未装配"))
		return
	}
	qv := r.URL.Query()
	status := strings.TrimSpace(qv.Get("status"))
	switch status {
	case "", "pending", "redeemed", "expired", "revoked":
	default:
		writeErr(w, newErr(CodeBadRequest,
			"status 必须为 pending|redeemed|expired|revoked,得到 %q", status))
		return
	}
	limit, e := adminReadLimit(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	rows, next, err := h.admin.ListAdminInvites(r.Context(), status, limit, qv.Get("cursor"))
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列邀请: %v", err))
		return
	}
	items := make([]adminReadInviteJSON, 0, len(rows))
	for _, v := range rows {
		items = append(items, adminReadInviteJSON{
			ID:         v.ID,
			Note:       v.Note,
			Status:     v.Status,
			Issuer:     v.Issuer,
			CreatedAt:  adminReadMillis(v.CreatedAt),
			ExpiresAt:  adminReadMillis(v.ExpiresAt),
			RedeemedBy: v.RedeemedBy,
			RedeemedAt: adminReadMillis(v.RedeemedAt),
		})
	}
	writeJSON(w, http.StatusOK, adminReadInvitesResp{Items: items, NextCursor: next})
}

// adminReadConvJSON A4 列表项。updated_ts 用会话创建时刻(库内 c.created_at),
// 本端点只读不做活跃度排序,前端要「最近活跃」请等后续字段。
type adminReadConvJSON struct {
	ConvID      string `json:"conv_id"`
	Type        string `json:"type"`
	Name        string `json:"name"`
	Owner       string `json:"owner"`
	MemberCount int    `json:"member_count"`
	MaxSeq      int64  `json:"max_seq"`
	UpdatedTs   int64  `json:"updated_ts"` // 毫秒
	// 会话治理状态(冻结/解散):管理员要能一眼看出哪些群被冻结、哪些已解散。
	Frozen      bool  `json:"frozen"`
	DissolvedAt int64 `json:"dissolved_at"` // 毫秒;0=未解散
}

type adminReadConvsResp struct {
	Items      []adminReadConvJSON `json:"items"`
	NextCursor string              `json:"next_cursor"`
}

// listAdminConvs GET /v1/admin/convs(A4)。只读:群治理仍走群内角色,
// 管理端不在这里长出第二套会话写入语义。
func (h *Handler) listAdminConvs(w http.ResponseWriter, r *http.Request) {
	if !checkGET(w, r) {
		return
	}
	if h.admin == nil {
		writeErr(w, newErr(ErrInternal, "管理端数据面未装配"))
		return
	}
	qv := r.URL.Query()
	typ := strings.TrimSpace(qv.Get("type"))
	if typ != "" && typ != "p2p" && typ != "grp" {
		writeErr(w, newErr(CodeBadRequest, "type 必须为 p2p|grp,得到 %q", typ))
		return
	}
	limit, e := adminReadLimit(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	rows, next, err := h.admin.ListAdminConvs(r.Context(), typ, limit, qv.Get("cursor"))
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列会话(管理端): %v", err))
		return
	}
	items := make([]adminReadConvJSON, 0, len(rows))
	for _, c := range rows {
		items = append(items, adminReadConvJSON{
			ConvID:      c.ConvID,
			Type:        c.Type,
			Name:        c.Name,
			Owner:       c.Owner,
			MemberCount: c.MemberCount,
			MaxSeq:      c.MaxSeq,
			UpdatedTs:   adminReadMillis(c.UpdatedTs),
			Frozen:      c.Frozen,
			DissolvedAt: adminReadMillis(c.DissolvedAt),
		})
	}
	writeJSON(w, http.StatusOK, adminReadConvsResp{Items: items, NextCursor: next})
}

// 编译期断言:真实数据面必须满足 AdminStore(签名漂移在编译期暴露,
// 而不是等运行时 nil 断言失败)。
var _ AdminStore = (*store.DB)(nil)
