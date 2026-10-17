// shares.go:挂载发现端点(用户自助面,L2 Bearer,requireUser 鉴权)。
//
//	GET /v1/shares → {shares:[{id,name,path,node_id,node,online,bind_conv}]}
//
// 过滤规则(ACL=会话):只返回 bind_conv 为空(未挂载,对全体可见)或当前用户
// 是该会话成员的行;mode 限于 'dir'(共享目录)。过滤在 SQL 里完成
// (store.ListSharesForUser),本层只做鉴权与序列化。
package adminapi

import (
	"net/http"

	"imtree/internal/store"
)

// sharesResp 挂载发现响应信封(空列表序列化为 [],不输出 null)。
type sharesResp struct {
	Shares []store.ShareRow `json:"shares"`
}

// sharesStore 解析共享目录数据面:显式注入优先,否则断言 users(生产=*store.DB)。
func (h *Handler) sharesStore() SharesStore {
	if h.shares != nil {
		return h.shares
	}
	if s, ok := h.users.(SharesStore); ok {
		return s
	}
	return nil
}

// listShares GET /v1/shares(uid 已由 requireUser 去掉 "user:" 前缀)。
func (h *Handler) listShares(w http.ResponseWriter, r *http.Request, uid string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed,
			errEnvelope{Error: newErr(CodeBadRequest, "method must be GET, got %s", r.Method)})
		return
	}
	ss := h.sharesStore()
	if ss == nil {
		writeErr(w, newErr(ErrInternal, "shares 面未装配"))
		return
	}
	rows, err := ss.ListSharesForUser(r.Context(), uid)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列可挂载共享: %v", err))
		return
	}
	if rows == nil {
		rows = []store.ShareRow{} // 空集合:JSON 输出 [] 而非 null
	}
	writeJSON(w, http.StatusOK, sharesResp{Shares: rows})
}
