// controlplane.go:控制面端点(会话列举/自建会话、我的身份、用户检索、登出、
// 自助 L1 签发)。routes.go 只做分发,业务校验全在本文件。
//
//	GET  /v1/convs        ?limit&offset → {convs,has_more}
//	POST /v1/convs        {type,members} → {conv_id,type,created}
//	GET  /v1/me           → {user_id,name,role,device_id}
//	GET  /v1/users        ?q | ?ids → {users:[{user_id,name}]}
//	POST /v1/logout       → {status:"logged_out"}
//	POST /v1/auth/l1      {user_id?,ttl_secs} → {code,expires_at}(非 admin 只能给自己)
package adminapi

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"imtree/internal/audit"
	"imtree/internal/config"
	"imtree/internal/store"
)

// ConvStore 控制面会话/用户数据面(生产=*store.DB;测试可注入桩)。
// 签名与 store 包逐字一致,故生产零适配。
type ConvStore interface {
	ListConvs(ctx context.Context, userID string, limit, offset int) ([]store.ConvSummary, bool, error)
	CreateP2PConv(ctx context.Context, convID, userA, userB string, now int64) (string, bool, error)
	UserBrief(ctx context.Context, userID string) (store.UserBrief, error)
	UserBriefs(ctx context.Context, ids []string) ([]store.UserBrief, error)
	SearchUsers(ctx context.Context, q string, limit int) ([]store.UserBrief, error)
	CreateConv(ctx context.Context, convID, convType, createdBy string, memberIDs []string, now int64) error
	SetConvName(ctx context.Context, convID, name string) error
}

// LogoutService 单设备登出面(生产=*auth.Service.Logout)。
type LogoutService interface {
	Logout(ctx context.Context, userID, deviceID string) error
}

// WithConvs 注入控制面数据面(nil=回退 h.users 类型断言;生产 *store.DB 天然满足)。
func WithConvs(c ConvStore) Option { return func(h *Handler) { h.convs = c } }

// WithLogoutService 注入登出面(nil=回退 h.cred 类型断言;生产 *auth.Service 天然满足)。
func WithLogoutService(l LogoutService) Option { return func(h *Handler) { h.logouts = l } }

// convStore 取会话数据面;都未装配 → ERR_INTERNAL(不静默降级)。
func (h *Handler) convStore() (ConvStore, *APIError) {
	if h.convs != nil {
		return h.convs, nil
	}
	if c, ok := h.users.(ConvStore); ok {
		return c, nil
	}
	return nil, newErr(ErrInternal, "存储不支持该操作")
}

// logoutService 取登出面;都未装配 → ERR_INTERNAL。
func (h *Handler) logoutService() (LogoutService, *APIError) {
	if h.logouts != nil {
		return h.logouts, nil
	}
	if l, ok := h.cred.(LogoutService); ok {
		return l, nil
	}
	return nil, newErr(ErrInternal, "存储不支持该操作")
}

// checkGET 方法闸:非 GET → 405(与 checkPOST 同口径)。
func checkGET(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet {
		return true
	}
	writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
		Error: newErr(ErrMethodNotAllowed, "method must be GET, got %s", r.Method)})
	return false
}

// dedupeStrings 去重且保留首次出现顺序(空串一并丢弃)。
func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// convJSON 会话摘要的线格式(与 store.ConvSummary 解耦,字段名前缀短)。
type convJSON struct {
	ConvID      string           `json:"conv_id"`
	Type        string           `json:"type"`
	Name        string           `json:"name"` // G-4:群名,空串=未命名
	Members     []string         `json:"members"`
	MembersRead map[string]int64 `json:"members_read"` // G-6:对端已读水位
	MaxSeq      int64            `json:"max_seq"`
	LastReadSeq int64            `json:"last_read_seq"`
	UpdatedTs   int64            `json:"updated_ts"`
}

// listConvs GET /v1/convs:只列我是成员的会话。limit 默认 100 夹 1..500,
// offset 默认 0 且 ≥0(非法/负值 → 400)。
func (h *Handler) listConvs(w http.ResponseWriter, r *http.Request, uid string) {
	if !checkGET(w, r) {
		return
	}
	cs, e := h.convStore()
	if e != nil {
		writeErr(w, e)
		return
	}
	qv := r.URL.Query()
	limit, offset := 100, 0
	if s := strings.TrimSpace(qv.Get("limit")); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			writeErr(w, newErr(CodeBadRequest, "limit 非法(需正整数)"))
			return
		}
		if n > 500 {
			n = 500
		}
		limit = n
	}
	if s := strings.TrimSpace(qv.Get("offset")); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			writeErr(w, newErr(CodeBadRequest, "offset 非法(需 ≥0)"))
			return
		}
		offset = n
	}
	convs, hasMore, err := cs.ListConvs(r.Context(), uid, limit, offset)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列会话失败"))
		return
	}
	out := make([]convJSON, 0, len(convs))
	for _, c := range convs {
		m := c.Members
		if m == nil {
			m = []string{}
		}
		reads := c.MembersRead
		if reads == nil {
			reads = map[string]int64{}
		}
		out = append(out, convJSON{
			ConvID: c.ConvID, Type: c.Type, Name: c.Name, Members: m, MembersRead: reads,
			MaxSeq: c.MaxSeq, LastReadSeq: c.LastReadSeq, UpdatedTs: c.UpdatedTs,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"convs": out, "has_more": hasMore})
}

// convMaxMembers 群成员上限(含自己;与 store.MaxGroupMembers 同值,解耦声明)。
const convMaxMembers = 50

// createConvSelf POST /v1/convs:普通用户自助建会话。
//   - p2p:members 必须恰好 1 人;两人已有 p2p 则复用既有会话(created=false)。
//   - grp:members+自己 ≤50;memberIDs 首元素=自己(owner)。
func (h *Handler) createConvSelf(w http.ResponseWriter, r *http.Request, uid string) {
	if !checkPOST(w, r) {
		return
	}
	cs, e := h.convStore()
	if e != nil {
		writeErr(w, e)
		return
	}
	var req struct {
		Type    string   `json:"type"`
		Members []string `json:"members"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if req.Type == "" {
		req.Type = "grp"
	}
	if req.Type != "p2p" && req.Type != "grp" {
		writeErr(w, newErr(CodeBadRequest, "type 必须为 p2p|grp"))
		return
	}
	if len(req.Members) == 0 {
		writeErr(w, newErr(CodeBadRequest, "members 必填"))
		return
	}
	for _, m := range req.Members {
		if m == uid {
			writeErr(w, newErr(CodeBadRequest, "members 不能包含自己"))
			return
		}
	}
	// 去重(保序):重复成员会在建会话时撞 (conv_id,user_id) 主键 → 500;
	// 这里归一为 400 语义之外的「同一人只加一次」,更符合调用方意图。
	req.Members = dedupeStrings(req.Members)
	if len(req.Members) == 0 {
		writeErr(w, newErr(CodeBadRequest, "members 必填"))
		return
	}
	// C3-10:成员必须真实存在(防出现悬空引用)。
	for _, m := range req.Members {
		ok, err := h.userExists(r.Context(), m)
		if err != nil {
			writeErr(w, newErr(ErrInternal, "查成员 %q 存在性: %v", m, err))
			return
		}
		if !ok {
			writeErr(w, newErr(CodeBadRequest, "成员 %q 不存在", m))
			return
		}
	}
	switch req.Type {
	case "p2p":
		if len(req.Members) != 1 {
			writeErr(w, newErr(CodeBadRequest, "p2p 会话 members 必须恰好 1 人"))
			return
		}
		id, err := newID()
		if err != nil {
			writeErr(w, newErr(ErrInternal, "生成会话 id: %v", err))
			return
		}
		convID := "c-" + id
		got, created, err := cs.CreateP2PConv(r.Context(), convID, uid, req.Members[0], h.now().Unix())
		if err != nil {
			h.auditOp(uid, audit.ActionConvCreate, convID, false)
			writeErr(w, newErr(ErrInternal, "建 p2p 会话失败"))
			return
		}
		h.auditOp(uid, audit.ActionConvCreate, got, true)
		writeJSON(w, http.StatusOK, map[string]any{"conv_id": got, "type": "p2p", "created": created})
	default: // grp
		if len(req.Members)+1 > convMaxMembers {
			writeErr(w, newErr(CodeBadRequest, "群成员数不能超过 %d 人(含自己)", convMaxMembers))
			return
		}
		id, err := newID()
		if err != nil {
			writeErr(w, newErr(ErrInternal, "生成会话 id: %v", err))
			return
		}
		convID := "c-" + id
		members := append([]string{uid}, req.Members...)
		if err := cs.CreateConv(r.Context(), convID, "grp", uid, members, h.now().Unix()); err != nil {
			h.auditOp(uid, audit.ActionConvCreate, convID, false)
			if isUniqueViolation(err) {
				writeErr(w, newErr(ErrConflict, "会话创建冲突"))
				return
			}
			writeErr(w, newErr(ErrInternal, "建群失败"))
			return
		}
		h.auditOp(uid, audit.ActionConvCreate, convID, true)
		writeJSON(w, http.StatusOK, map[string]any{"conv_id": convID, "type": "grp", "created": true})
	}
}

// renameConv POST /v1/convs/{id}/name:改群名(G-4)。群 owner 与群 admin 可改,
// 普通成员 403;非成员一律 404(不泄露会话是否存在)。p2p 会话不可命名。
func (h *Handler) renameConv(w http.ResponseWriter, r *http.Request, uid, convID string) {
	if !checkPOST(w, r) {
		return
	}
	cs, e := h.convStore()
	if e != nil {
		writeErr(w, e)
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	name := strings.TrimSpace(req.Name)
	if n := utf8.RuneCountInString(name); n == 0 || n > 64 {
		writeErr(w, newErr(CodeBadRequest, "群名长度需在 1~64 字符"))
		return
	}
	var role, convType string
	err := h.users.QueryRow(r.Context(),
		`SELECT m.role, c.type FROM conversation_members m JOIN conversations c ON c.id=m.conv_id
		  WHERE m.conv_id=? AND m.user_id=?`, convID, uid).Scan(&role, &convType)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, newErr(ErrNotFound, "会话不存在"))
		return
	}
	if err != nil {
		writeErr(w, newErr(ErrInternal, "查会话成员: %v", err))
		return
	}
	if convType != "grp" {
		writeErr(w, newErr(CodeBadRequest, "p2p 会话不支持命名"))
		return
	}
	if role != "owner" && role != "admin" {
		writeErr(w, newErr(ErrScopeDenied, "仅群主或群管理员可改群名"))
		return
	}
	if err := cs.SetConvName(r.Context(), convID, name); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, newErr(ErrNotFound, "会话不存在"))
			return
		}
		writeErr(w, newErr(ErrInternal, "改群名失败"))
		return
	}
	h.auditOp(uid, audit.ActionConvRename, convID, true)
	writeJSON(w, http.StatusOK, map[string]any{"conv_id": convID, "name": name})
}

// me GET /v1/me:返回当前 token 主体的 id/name/role 与设备 id。
func (h *Handler) me(w http.ResponseWriter, r *http.Request, uid, deviceID string) {
	if !checkGET(w, r) {
		return
	}
	var name, role string
	err := h.users.QueryRow(r.Context(), `SELECT COALESCE(name,''), role FROM users WHERE id=?`, uid).
		Scan(&name, &role)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, newErr(ErrNotAuthenticated, "用户 %q 不存在", uid))
		return
	}
	if err != nil {
		writeErr(w, newErr(ErrInternal, "查用户: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id": uid, "name": name, "role": role, "device_id": deviceID,
	})
}

// listUsers GET /v1/users:q(name 子串)与 ids(逗号分隔)互斥;二者必居其一。
func (h *Handler) listUsers(w http.ResponseWriter, r *http.Request) {
	if !checkGET(w, r) {
		return
	}
	cs, e := h.convStore()
	if e != nil {
		writeErr(w, e)
		return
	}
	qv := r.URL.Query()
	q := strings.TrimSpace(qv.Get("q"))
	rawIDs := strings.TrimSpace(qv.Get("ids"))
	if q != "" && rawIDs != "" {
		writeErr(w, newErr(CodeBadRequest, "q 与 ids 互斥,只能给一个"))
		return
	}
	if q == "" && rawIDs == "" {
		writeErr(w, newErr(CodeBadRequest, "需给 q 或 ids"))
		return
	}
	var briefs []store.UserBrief
	if q != "" {
		if len(q) > 64 {
			writeErr(w, newErr(CodeBadRequest, "q 长度不能超过 64"))
			return
		}
		got, err := cs.SearchUsers(r.Context(), q, 50)
		if err != nil {
			writeErr(w, newErr(ErrInternal, "搜索用户失败"))
			return
		}
		briefs = got
	} else {
		parts := strings.Split(rawIDs, ",")
		ids := make([]string, 0, len(parts))
		for _, p := range parts {
			if v := strings.TrimSpace(p); v != "" {
				ids = append(ids, v)
			}
		}
		if len(ids) == 0 {
			writeErr(w, newErr(CodeBadRequest, "ids 不能为空"))
			return
		}
		if len(ids) > 100 {
			writeErr(w, newErr(CodeBadRequest, "ids 数量不能超过 100"))
			return
		}
		got, err := cs.UserBriefs(r.Context(), ids)
		if err != nil {
			writeErr(w, newErr(ErrInternal, "查用户失败"))
			return
		}
		briefs = got
	}
	out := make([]map[string]string, 0, len(briefs))
	for _, b := range briefs {
		out = append(out, map[string]string{"user_id": b.UserID, "name": b.Name})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

// logout POST /v1/logout:吊销当前设备会话(重复调用幂等,均 200)。
func (h *Handler) logout(w http.ResponseWriter, r *http.Request, uid, deviceID string) {
	if !checkPOST(w, r) {
		return
	}
	ls, e := h.logoutService()
	if e != nil {
		writeErr(w, e)
		return
	}
	if err := ls.Logout(r.Context(), uid, deviceID); err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	h.auditOp(uid, audit.ActionLogout, "device:"+deviceID, true)
	writeJSON(w, http.StatusOK, map[string]any{"status": "logged_out"})
}

// handleL1Self POST /v1/auth/l1:自助签发 L1 临时口令。
// 非 admin 只能给自己签(指定他人 → 403 ERR_SCOPE_DENIED);admin 可指定他人。
// TTL 夹取与响应形态与 createL1 完全一致(§3.2)。
func (h *Handler) handleL1Self(w http.ResponseWriter, r *http.Request, uid, _ string) {
	if !checkPOST(w, r) {
		return
	}
	var req struct {
		UserID  string `json:"user_id"`
		TTLSecs int64  `json:"ttl_secs"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	var role string
	err := h.users.QueryRow(r.Context(), `SELECT role FROM users WHERE id=?`, uid).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, newErr(ErrNotAuthenticated, "用户 %q 不存在", uid))
		return
	}
	if err != nil {
		writeErr(w, newErr(ErrInternal, "查用户角色: %v", err))
		return
	}
	target := strings.TrimSpace(req.UserID)
	if role != "admin" {
		if target == "" {
			target = uid
		} else if target != uid {
			writeErr(w, newErr(ErrScopeDenied, "只能给自己签发 L1"))
			return
		}
	} else if target == "" {
		target = uid
	}
	// C3-10:目标用户必须真实存在(防签孤码)。
	if ok, err := h.userExists(r.Context(), target); err != nil {
		writeErr(w, newErr(ErrInternal, "查用户 %q 存在性: %v", target, err))
		return
	} else if !ok {
		writeErr(w, newErr(CodeBadRequest, "user_id %q 不存在", target))
		return
	}
	cfg := config.Default()
	minT, maxT := cfg.Tokens.L1MinTTL.Duration, cfg.Tokens.L1MaxTTL.Duration
	ttl := time.Duration(req.TTLSecs) * time.Second
	switch {
	case req.TTLSecs <= 0, ttl < minT:
		ttl = minT
	case ttl > maxT:
		ttl = maxT
	}
	code, _, err := h.cred.CreateL1Code(r.Context(), target, ttl)
	if err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	h.auditOp(uid, audit.ActionL1Issue, "l1:"+target, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"code":       code,
		"expires_at": h.now().Add(ttl).UTC().Format(time.RFC3339),
	})
}
