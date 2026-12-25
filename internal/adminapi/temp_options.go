// temp_options.go:临时转发管理面的装配接口与 Option。
package adminapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"imtree/internal/auth"
	"imtree/internal/store"
)

// TempShareStore 临时转发持久面（生产=*store.DB；测试注入桩）。
type TempShareStore interface {
	CreateTempShare(ctx context.Context, s store.TempShareRow, ticketHash string) error
	GetTempShareByTicketHash(ctx context.Context, ticketHash string) (store.TempShareRow, bool, error)
	GetTempShare(ctx context.Context, id string) (store.TempShareRow, bool, error)
	RedeemTempShare(ctx context.Context, ticketHash, kind, sessionID, tokenHash, agentID string, sessionExpiresAt, now int64) (store.TempShareRow, store.TempSessionRow, bool, error)
	ListTempSharesByIssuer(ctx context.Context, issuer string) ([]store.TempShareRow, error)
	ListTempSharesByService(ctx context.Context, serviceID string) ([]store.TempShareRow, error)
	RevokeTempShare(ctx context.Context, id, revokedBy, reason string, now int64) (revoked, found bool, err error)
	FindForwardGrant(ctx context.Context, uid, serviceID string, now int64) (string, bool, error)
	TempForwardGrantStillValid(ctx context.Context, grantID, issuer, serviceID string, now int64) (bool, error)
	TempSessionByTokenHash(ctx context.Context, tokenHash string, now int64) (store.TempAuthEntry, bool, error)
	RevokeTempSharesForUser(ctx context.Context, uid, reason string, now int64) ([]string, error)
	RevokeTempSharesForConv(ctx context.Context, convID, reason string, now int64) ([]string, error)
}

// TempShareCloser 撤销时掐断某 share 的活跃流/代理请求（生产=*api.Server）。
type TempShareCloser interface {
	CloseByShare(shareID string)
}

// TempAgentIssuer App 临时 agent 凭证签发面（生产=*auth.Service）。
type TempAgentIssuer interface {
	IssueAgentToken(ctx context.Context, agentID string, scope []string, ttl time.Duration) (string, error)
	VerifyAgentToken(ctx context.Context, token string) (*auth.Claims, error)
}

// WithTempShareStore 注入临时转发持久面。
func WithTempShareStore(ts TempShareStore) Option {
	return func(h *Handler) { h.tempShares = ts }
}

// WithTempShareCloser 注入活跃流关闭钩子。
func WithTempShareCloser(c TempShareCloser) Option {
	return func(h *Handler) { h.tempCloser = c }
}

// WithTempAgentIssuer 注入 App 临时 agent 凭证签发器。
func WithTempAgentIssuer(i TempAgentIssuer) Option {
	return func(h *Handler) { h.tempAgent = i }
}

// TempPublicURLFunc 计算落地页服务器地址（反向代理/外部域名）。
type TempPublicURLFunc func(*http.Request) string

// WithTempPublicURL 覆盖落地页链接的基地址（反向代理/外部域名部署时用）。
func WithTempPublicURL(fn TempPublicURLFunc) Option {
	return func(h *Handler) { h.tempPublicURL = fn }
}

// WithTempProxyURL 配置 /proxy/ 隔离域基地址（非空时浏览器核销与代理仅允许该 Host）。
func WithTempProxyURL(rawURL string) Option {
	return func(h *Handler) { h.tempProxyURL = strings.TrimRight(strings.TrimSpace(rawURL), "/") }
}
