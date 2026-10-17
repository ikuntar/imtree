// audit.go:审计查询端点(Q9「审计可查」:who/what/when 可查 + 链完整性)。
//
//	GET /v1/admin/audit?since_ts=<unix秒>&limit=<1..500>&action=<词表>
//	  → {entries:[{seq,ts,actor,action,target,is_security_event}],
//	     chain_ok, chain_broken_at, chain_reason, since_ts, limit}
//
// 参数口径:
//   - since_ts 缺省 = now-7d(audit.DefaultQueryWindowDays);负数/非整数 → 400;
//   - limit 缺省 100,>500 夹到 500(audit.MaxQueryLimit),<=0/非整数 → 400;
//   - action 可选,按词表透传(参数绑定,不做拼串;未知动作=空结果,不报错)。
//
// chain_ok 来自 audit.VerifyChain(全链逐行重算哈希 + prev 链接 + seq 连续),
// 与 entries 是两件事:entries 是「since_ts 窗口内的业务行」,chain_ok 是「整链是否
// 自洽」——查询参数不影响链校验范围(否则可用 since_ts 掩盖断链)。
package adminapi

import (
	"net/http"
	"strconv"

	"imtree/internal/audit"
)

// listAudit GET /v1/admin/audit(requireAdmin 已由路由前置)。
func (h *Handler) listAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed,
			errEnvelope{Error: newErr(CodeBadRequest, "method must be GET, got %s", r.Method)})
		return
	}
	if h.auditor == nil { // 未注入审计器=装配缺失,不能假装「无事件」
		writeErr(w, newErr(ErrInternal, "审计器未注入,无法查询审计(Q9)"))
		return
	}

	q := r.URL.Query()
	since := h.now().Unix() - int64(audit.DefaultQueryWindowDays)*24*3600
	if raw := q.Get("since_ts"); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeErr(w, newErr(CodeBadRequest, "since_ts 须为 unix 秒(>=0),得到 %q", raw))
			return
		}
		since = v
	}
	limit := audit.DefaultQueryLimit
	if raw := q.Get("limit"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			writeErr(w, newErr(CodeBadRequest, "limit 须为正整数,得到 %q", raw))
			return
		}
		if v > audit.MaxQueryLimit {
			v = audit.MaxQueryLimit // 上限 500:防单请求拉全量热表(1GB 预算,Q14)
		}
		limit = v
	}

	entries, err := h.auditor.Query(r.Context(), audit.QueryFilter{
		SinceTs: since, Action: q.Get("action"), Limit: limit,
	})
	if err != nil {
		writeErr(w, newErr(ErrInternal, "查询审计: %v", err))
		return
	}
	if entries == nil {
		entries = []audit.Entry{} // 空结果序列化为 [] 而非 null
	}
	vr, err := h.auditor.VerifyDetail()
	if err != nil {
		writeErr(w, newErr(ErrInternal, "校验审计链: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries":         entries,
		"chain_ok":        vr.OK,
		"chain_broken_at": vr.BrokenAtSeq,
		"chain_reason":    vr.Reason,
		"since_ts":        since,
		"limit":           limit,
	})
}
