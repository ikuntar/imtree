// conv_gov_api.go:会话治理的两个面(docs/ADMIN-DESIGN.md「会话治理」节):
//
//	POST /v1/admin/convs/{id}/freeze   管理员冻结(只读,可解冻)
//	POST /v1/admin/convs/{id}/unfreeze 管理员解冻
//	POST /v1/convs/{id}/dissolve       群主解散(不可逆;成员关系清空)
//
// 授权轴刻意分开:冻结=平台治理(系统 admin),解散=群主权利(群内 owner)。
// 管理员不解散别人的群(他可以冻结),群主也不能冻结自己的群(他可以解散或退群)。
package adminapi

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"imtree/internal/audit"
)

// convFreeze POST /v1/admin/convs/{id}/freeze
func (h *Handler) convFreeze(w http.ResponseWriter, r *http.Request, actor, convID string) {
	h.convSetFrozen(w, r, actor, convID, true)
}

// convUnfreeze POST /v1/admin/convs/{id}/unfreeze
func (h *Handler) convUnfreeze(w http.ResponseWriter, r *http.Request, actor, convID string) {
	h.convSetFrozen(w, r, actor, convID, false)
}

// convSetFrozen 冻结/解冻共用实现(freeze=true|false)。
func (h *Handler) convSetFrozen(w http.ResponseWriter, r *http.Request, actor, convID string, freeze bool) {
	if !checkPOST(w, r) {
		return
	}
	if h.admin == nil {
		writeErr(w, newErr(ErrInternal, "管理端数据面未装配"))
		return
	}
	found, changed, err := h.admin.SetConvFrozen(r.Context(), convID, freeze, actor, h.now().Unix())
	if err != nil {
		writeErr(w, newErr(ErrInternal, "冻结/解冻会话: %v", err))
		return
	}
	if !found {
		writeErr(w, newErr(ErrNotFound, "会话 %q 不存在", convID))
		return
	}
	action := audit.ActionConvFreeze
	if !freeze {
		action = audit.ActionConvUnfreeze
	}
	h.auditOp(actor, action, "conv:"+convID, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"conv_id": convID, "frozen": freeze, "changed": changed,
	})
}

// dissolveConv POST /v1/convs/{id}/dissolve —— **群主**解散群。
//
// 语义:会话打墓碑(dissolved_at/by)+ 清空成员关系;消息与文件保留(审计追溯),
// 但所有仅成员可见的路径(列表/补拉/发送)此后一律 404,客户端刷新列表后群就没了。
// p2p 会话不可解散(它是两人对话,不是可以被"关掉"的组织单位)。
func (h *Handler) dissolveConv(w http.ResponseWriter, r *http.Request, uid, convID string) {
	if !checkPOST(w, r) {
		return
	}
	cs, e := h.convStore()
	if e != nil {
		writeErr(w, e)
		return
	}
	// M-1:先做**不泄露存在性**的授权闸。非成员对 grp/p2p/不存在一律 404
	// (不能先查 type 再判成员——那会让非成员按 400/404 的差异探出 p2p 与否)。
	// 已解散会话只对解散人本人保持幂等 200,其他人同样 404。
	var (
		typ         string
		dissolvedAt sql.NullInt64
		dissolvedBy string
		role        string
	)
	err := h.users.QueryRow(r.Context(),
		`SELECT c.type, c.dissolved_at, COALESCE(c.dissolved_by,''), COALESCE(m.role,'')
		   FROM conversations c
		   LEFT JOIN conversation_members m ON m.conv_id=c.id AND m.user_id=?
		  WHERE c.id=?`, uid, convID).
		Scan(&typ, &dissolvedAt, &dissolvedBy, &role)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeErr(w, newErr(ErrNotFound, "会话 %q 不存在或你不是成员", convID))
		return
	case err != nil:
		writeErr(w, newErr(ErrInternal, "查会话: %v", err))
		return
	}
	if !dissolvedAt.Valid && role == "" {
		writeErr(w, newErr(ErrNotFound, "会话 %q 不存在或你不是成员", convID))
		return
	}
	if dissolvedAt.Valid && dissolvedBy != uid {
		writeErr(w, newErr(ErrNotFound, "会话 %q 不存在或你不是成员", convID))
		return
	}
	// p2p 不是可解散的组织单位(成员只有两人,退群即可);此处调用者已是成员,
	// 可以安全告知是 p2p。
	if !dissolvedAt.Valid && typ != "grp" {
		writeErr(w, newErr(CodeBadRequest, "p2p 会话不支持解散(退群即可)"))
		return
	}
	found, already, notOwner, revoked, err := cs.DissolveConv(r.Context(), convID, uid, h.now().Unix())
	if err != nil {
		writeErr(w, newErr(ErrInternal, "解散会话: %v", err))
		return
	}
	if !found {
		writeErr(w, newErr(ErrNotFound, "会话 %q 不存在或你不是成员", convID))
		return
	}
	if notOwner {
		writeErr(w, newErr(ErrScopeDenied, "仅群主可以解散该群"))
		return
	}
	if !already {
		h.auditOp(uid, audit.ActionConvDissolve, "conv:"+convID, true)
		// 批量撤销单独留痕(一条汇总 + 条数):解散一个大群可能撤销几十条,
		// 不逐条写审计(文档 §8 审计爆炸)。
		if revoked > 0 {
			h.auditOpDetail(uid, audit.ActionGrantRevokeBulk, "conv:"+convID,
				map[string]any{"revoked": revoked, "reason": "conv_dissolved"}, true)
		}
		// 群解散：级联撤销依赖该群 svc:forward 的临时分享并关闭活跃流。
		if h.tempShares != nil {
			if ids, terr := h.tempShares.RevokeTempSharesForConv(r.Context(), convID, "conv_dissolved", h.now().Unix()); terr == nil {
				h.closeTempShares(uid, "owner", "conv_dissolved", ids)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"conv_id": convID, "dissolved": true,
		"already": already, "revoked_grants": revoked})
}

type convRoleStore interface {
	SetMemberRole(ctx context.Context, convID, actorID, targetID, newRole string) (string, error)
	TransferOwnership(ctx context.Context, convID, currentOwnerID, targetID string) (string, error)
}

// setConvMemberRole POST /v1/convs/{id}/members/{uid}/role —— 群主设置/取消群管理员。
func (h *Handler) setConvMemberRole(w http.ResponseWriter, r *http.Request, actor, convID, targetUID string) {
	if !checkPOST(w, r) {
		return
	}
	rs, ok := h.users.(convRoleStore)
	if !ok {
		writeErr(w, newErr(ErrInternal, "群角色管理面未装配"))
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	status, err := rs.SetMemberRole(r.Context(), convID, actor, targetUID, req.Role)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "变更群成员角色: %v", err))
		return
	}
	switch status {
	case "ok":
		h.auditOpDetail(actor, audit.ActionConvRoleChange, "conv:"+convID,
			map[string]any{"target": targetUID, "role": req.Role}, true)
		writeJSON(w, http.StatusOK, map[string]any{"conv_id": convID, "user_id": targetUID, "role": req.Role})
	case "not_found":
		writeErr(w, newErr(ErrNotFound, "会话不存在或你不是成员"))
	case "frozen":
		writeErr(w, newErr(ErrConvFrozen, "会话已被管理员冻结,暂不能调整角色"))
	case "not_grp":
		writeErr(w, newErr(CodeBadRequest, "p2p 会话不支持群角色管理"))
	case "not_owner":
		writeErr(w, newErr(ErrScopeDenied, "仅群主可调整群管理员"))
	case "bad_role":
		writeErr(w, newErr(CodeBadRequest, "role 必须为 admin|member"))
	case "self":
		writeErr(w, newErr(CodeBadRequest, "不能修改群主自身角色(请使用转让群主)"))
	case "target_is_owner":
		writeErr(w, newErr(CodeBadRequest, "不能修改群主角色(请使用转让群主)"))
	case "target_missing":
		writeErr(w, newErr(ErrNotFound, "目标用户不是该群成员"))
	default:
		writeErr(w, newErr(ErrInternal, "未知状态: %s", status))
	}
}

// transferConv POST /v1/convs/{id}/transfer —— 群主转让群主。
func (h *Handler) transferConv(w http.ResponseWriter, r *http.Request, actor, convID string) {
	if !checkPOST(w, r) {
		return
	}
	rs, ok := h.users.(convRoleStore)
	if !ok {
		writeErr(w, newErr(ErrInternal, "群转让面未装配"))
		return
	}
	var req struct {
		ToUserID string `json:"to_user_id"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if !validID(req.ToUserID) {
		writeErr(w, newErr(CodeBadRequest, "to_user_id 非法"))
		return
	}
	status, err := rs.TransferOwnership(r.Context(), convID, actor, req.ToUserID)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "转让群主: %v", err))
		return
	}
	switch status {
	case "ok":
		h.auditOpDetail(actor, audit.ActionConvTransfer, "conv:"+convID,
			map[string]any{"from": actor, "to": req.ToUserID}, true)
		writeJSON(w, http.StatusOK, map[string]any{"conv_id": convID, "owner": req.ToUserID})
	case "not_found":
		writeErr(w, newErr(ErrNotFound, "会话不存在或你不是成员"))
	case "frozen":
		writeErr(w, newErr(ErrConvFrozen, "会话已被管理员冻结,暂不能转让"))
	case "not_grp":
		writeErr(w, newErr(CodeBadRequest, "p2p 会话不支持转让"))
	case "not_owner":
		writeErr(w, newErr(ErrScopeDenied, "仅群主可转让群主"))
	case "self":
		writeErr(w, newErr(CodeBadRequest, "你已经是群主"))
	case "target_missing":
		writeErr(w, newErr(ErrNotFound, "目标用户不是该群成员"))
	case "target_disabled":
		writeErr(w, newErr(CodeBadRequest, "目标账号已停用,不能转让群主"))
	default:
		writeErr(w, newErr(ErrInternal, "未知状态: %s", status))
	}
}
