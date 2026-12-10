// shares_bind.go:共享目录与会话的绑定写路径(2026-11-15 P1-4)。
//
//	POST   /v1/shares/{id}/bind   {"conv_id":"c-…"} → {id, bind_conv}
//	DELETE /v1/shares/{id}/bind                     → {id, bind_conv:""}
//
// 权限:目录属主(owner_id)或管理员;目标会话须存在且未解散,且调用者是该会话成员
// (不能把目录挂到自己不在的群)。幂等:重复绑定/重复解绑均 200。
// 审计:share_bind / share_unbind。副作用只动 bind_conv,不触碰授权行。
package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"imtree/internal/audit"
	"imtree/internal/principal"
	"imtree/internal/store"
)

// shareBindStore 绑定写路径需要的数据面(生产=*store.DB;未装配则 500)。
type shareBindStore interface {
	ShareOwner(ctx context.Context, shareID string) (string, bool, error)
	BindShare(ctx context.Context, shareID, convID string, clear bool) (found, badConv bool, err error)
}

// validResourceID 资源 id 校验:允许 ':'(share:<node>:<name>)与 '.'、长度 ≤200,
// 禁止路径分隔符与控制字符。validID 只收 [A-Za-z0-9_-],不能用于资源 id。
func validResourceID(s string) bool {
	if s == "" || len(s) > 200 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '_', c == '-', c == ':', c == '.':
		default:
			return false
		}
	}
	return true
}

// roleOf 取用户角色(轻量;仅用于「属主或管理员」判定)。
func (h *Handler) roleOf(ctx context.Context, uid string) string {
	var role string
	if err := h.users.QueryRow(ctx, `SELECT role FROM users WHERE id=?`, uid).Scan(&role); err != nil {
		return ""
	}
	return role
}

// handleShareBind /v1/shares/{id}/bind(POST 绑定 / DELETE 解绑)。
func (h *Handler) handleShareBind(w http.ResponseWriter, r *http.Request, uid, shareID string) {
	if shareID == "" || strings.Contains(shareID, "/") {
		writeErr(w, newErr(CodeBadRequest, "share id 非法"))
		return
	}
	bs, ok := h.sharesStore().(shareBindStore)
	if !ok {
		writeErr(w, newErr(ErrInternal, "共享目录绑定面未装配"))
		return
	}
	owner, found, err := bs.ShareOwner(r.Context(), shareID)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "查共享属主: %v", err))
		return
	}
	if !found {
		writeErr(w, newErr(ErrNotFound, "共享目录不存在"))
		return
	}
	if !principal.Same(owner, uid) && h.roleOf(r.Context(), uid) != "admin" {
		writeErr(w, newErr(ErrScopeDenied, "仅目录属主或管理员可绑定"))
		return
	}

	switch r.Method {
	case http.MethodPost:
		var req struct {
			ConvID string `json:"conv_id"`
		}
		if e := decode(r, &req); e != nil {
			writeErr(w, e)
			return
		}
		convID := strings.TrimSpace(req.ConvID)
		if convID == "" {
			writeErr(w, newErr(CodeBadRequest, "conv_id 不能为空"))
			return
		}
		// 调用者必须是目标会话成员(管理员也不例外:绑定是「挂到我参与的群」)。
		member, wired, me := h.convMembership(r.Context(), convID, uid)
		if !wired {
			writeErr(w, newErr(ErrInternal, "会话成员判定面未装配"))
			return
		}
		if me != nil {
			writeErr(w, newErr(ErrInternal, "会话成员判定: %v", me))
			return
		}
		if !member {
			writeErr(w, newErr(ErrScopeDenied, "不是目标会话成员"))
			return
		}
		_, badConv, e := bs.BindShare(r.Context(), shareID, convID, false)
		if e != nil {
			writeErr(w, newErr(ErrInternal, "绑定: %v", e))
			return
		}
		if badConv {
			writeErr(w, newErr(ErrNotFound, "会话不存在或已解散"))
			return
		}
		h.auditOpDetail(uid, audit.ActionShareBind, "share:"+shareID,
			map[string]any{"conv_id": convID}, false)
		writeJSON(w, http.StatusOK, map[string]any{"id": shareID, "bind_conv": convID})

	case http.MethodDelete:
		_, _, e := bs.BindShare(r.Context(), shareID, "", true)
		if e != nil {
			writeErr(w, newErr(ErrInternal, "解绑: %v", e))
			return
		}
		h.auditOp(uid, audit.ActionShareUnbind, "share:"+shareID, false)
		writeJSON(w, http.StatusOK, map[string]any{"id": shareID, "bind_conv": ""})

	default:
		writeErr(w, newErr(ErrMethodNotAllowed, "method must be POST or DELETE"))
	}
}

// convResources GET /v1/convs/{id}/resources → {services:[…], shares:[…]}
// 只能看自己参与的会话;已解散按不存在处理(与解散后各路径统一 404 一致)。
func (h *Handler) convResources(w http.ResponseWriter, r *http.Request, uid, convID string) {
	if r.Method != http.MethodGet {
		writeErr(w, newErr(ErrMethodNotAllowed, "method must be GET"))
		return
	}
	member, wired, err := h.convMembership(r.Context(), convID, uid)
	if !wired {
		writeErr(w, newErr(ErrInternal, "会话成员判定面未装配"))
		return
	}
	if err != nil {
		writeErr(w, newErr(ErrInternal, "会话成员判定: %v", err))
		return
	}
	if !member {
		writeErr(w, newErr(ErrNotFound, "会话不存在或你不是成员"))
		return
	}
	cs, ok := h.users.(interface {
		ListConvResources(ctx context.Context, convID string) (store.ConvResources, error)
	})
	if !ok {
		writeErr(w, newErr(ErrInternal, "会话资源面未装配"))
		return
	}
	res, err := cs.ListConvResources(r.Context(), convID)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列会话资源: %v", err))
		return
	}
	if res.Services == nil {
		res.Services = []store.ConvServiceRow{}
	}
	if res.Shares == nil {
		res.Shares = []store.ShareRow{}
	}
	writeJSON(w, http.StatusOK, res)
}

// decode 小工具(与其它 handler 保持同一错误封装)。
func decodeJSON(r *http.Request, v any) *APIError {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		return newErr(CodeBadRequest, "请求体非法: %v", err)
	}
	return nil
}
