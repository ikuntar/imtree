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
