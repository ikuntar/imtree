// options.go:adminapi 可选注入(变参 Option,向后兼容 NewHandler(cred, users))。
// WithAudit/WithLimiter 语义同 api/files 的 setter:nil=不启用。
package adminapi

import (
	"imtree/internal/audit"
	"imtree/internal/ratelimit"
)

// Option 装配选项。
type Option func(*Handler)

// WithAudit 注入审计器(建号/邀请/吊销/发码落审计,Q9)。
func WithAudit(a *audit.Logger) Option {
	return func(h *Handler) { h.auditor = a }
}

// WithLimiter 注入限速器(端点防刷,复用 KindConn 档按操作者计)。
func WithLimiter(l *ratelimit.Limiter) Option {
	return func(h *Handler) { h.limiter = l }
}

// auditOp 统一落审计(nil 安全;审计失败不阻断业务,记入响应外日志由上层看)。
func (h *Handler) auditOp(actor, action, target string, security bool) {
	if h.auditor == nil {
		return
	}
	_ = h.auditor.Log(actor, action, target, security)
}

// allowIn 端点防刷(nil 安全;拒绝时 afterMs 可作响应退避)。
func (h *Handler) allowIn(uid string) (bool, int64) {
	if h.limiter == nil {
		return true, 0
	}
	return h.limiter.Allow(ratelimit.KindConn, uid) // 复用连接档防刷(操作者维度)
}
