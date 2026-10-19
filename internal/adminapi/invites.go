// invites.go:邀请签发/吊销(Q10/§8;仅管理员,requireAdmin 已前置)。
package adminapi

import (
	"errors"
	"net/http"

	"imtree/internal/audit"
	"imtree/internal/auth"
)

// createInvite 签发邀请码;uid = 当前管理员(由路由自鉴权结果传入,幂等可信)。
// 超每周配额 → auth 包回 ERR_RATE_LIMITED(Q10),mapAuthErr 透传码 → 429。
func (h *Handler) createInvite(w http.ResponseWriter, r *http.Request, uid string) {
	if !checkPOST(w, r) {
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	code, id, err := h.cred.CreateInvite(r.Context(), uid, req.Note)
	if err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	h.auditOp(uid, audit.ActionAdminOp, "invite:"+id, false)
	writeJSON(w, http.StatusOK, map[string]any{"code": code, "id": id})
}

// revokeInvite 一键吊销(Q10 泄露止血)。DELETE /v1/admin/invites/{id};
// 幂等语义:已 revoked 再撤 → 200(重复操作不报错);已核销 → 400;
// 不存在 → 404(不再错报 401 ERR_TOKEN_REVOKED)。
func (h *Handler) revokeInvite(w http.ResponseWriter, r *http.Request, uid, id string) {
	if r.Method != http.MethodDelete {
		writeJSON(w, http.StatusMethodNotAllowed,
			errEnvelope{Error: newErr(CodeBadRequest, "method must be DELETE, got %s", r.Method)})
		return
	}
	if err := h.cred.RevokeInvite(r.Context(), id); err != nil {
		if errors.Is(err, auth.ErrInviteNotFound) {
			writeErr(w, newErr(ErrNotFound, "邀请不存在"))
			return
		}
		writeErr(w, mapAuthErr(err))
		return
	}
	h.auditOp(uid, audit.ActionAdminOp, "invite:"+id+":revoke", false)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": "revoked"})
}
