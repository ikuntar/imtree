// options.go:adminapi 可选注入(变参 Option,向后兼容 NewHandler(cred, users))。
// WithAudit/WithLimiter 语义同 api/files 的 setter:nil=不启用。
package adminapi

import (
	"context"
	"encoding/json"
	"net"
	"net/http"

	"imtree/internal/audit"
	"imtree/internal/auth"
	"imtree/internal/httpx"
	"imtree/internal/mail"
	"imtree/internal/pki"
	"imtree/internal/ratelimit"
	"imtree/internal/store"
)

// Option 装配选项。
type Option func(*Handler)

// WithAudit 注入审计器(建号/邀请/吊销/发码落审计,Q9)。
func WithAudit(a *audit.Logger) Option {
	return func(h *Handler) { h.auditor = a }
}

// WithLimiter 注入限速器(端点防刷,KindHTTP 档按操作者计;见 allowIn)。
func WithLimiter(l *ratelimit.Limiter) Option {
	return func(h *Handler) { h.limiter = l }
}

// WithTrustedProxies 注入可信反向代理 IP/CIDR 白名单(nil=不信任任何转发头)。
func WithTrustedProxies(tp *httpx.TrustedProxies) Option {
	return func(h *Handler) { h.trustedProxies = tp }
}

// clientIP 返回经可信代理校验后的客户端 IP;未配置可信代理时恒返回 r.RemoteAddr 主机部分。
func (h *Handler) clientIP(r *http.Request) string {
	if h != nil && h.trustedProxies != nil {
		if ip := h.trustedProxies.ClientIP(r); ip != "" {
			return ip
		}
	}
	return peerHost(r.RemoteAddr)
}

// WithMailer 注入邮件发送通道(nil 安全:未配置=邮箱验证码端点 503)。
func WithMailer(m mail.Sender) Option {
	return func(h *Handler) { h.mailer = m }
}

// WithMailManager 注入动态邮件管理器(热切换/配额/MX 预检/管理端点)。
func WithMailManager(m *mail.Manager) Option {
	return func(h *Handler) { h.mailMgr = m }
}

// WithNodeEnroll 注入自助节点持久面/CA/踢线面(2026-12-24)。
// 任一为 nil 时节点端点 fail-closed 回 500(不在请求路径隐式建 CA)。
func WithNodeEnroll(s NodeEnrollStore, ca *pki.CA, kicker NodeKicker) Option {
	return func(h *Handler) {
		h.nodes = s
		h.nodeCA = ca
		h.nodeKicker = kicker
	}
}

// WithMailSendLog 注入邮件发送日志与配额面(nil 安全:未装配则不做配额预占)。
func WithMailSendLog(s MailSendLogStore) Option {
	return func(h *Handler) { h.mailLog = s }
}

// WithEmailAuth 注入邮箱验证码服务面(nil 安全:默认由 NewHandler 从 cred 断言)。
func WithEmailAuth(ea EmailAuthService) Option {
	return func(h *Handler) { h.emailAuth = ea }
}

// WaitMail 等待异步发信 goroutine 收敛(优雅退出在 db.Close 之前调用)。
func (h *Handler) WaitMail() {
	if h == nil {
		return
	}
	h.mailWG.Wait()
}

// SessionKicker 可选:把某设备当前活跃会话立即踢下线(§3.4)。
// 生产实现=api 帧会话注册表(按 device_id 关闭连接);本包不 import api 包,
// 保持依赖解耦。未注入时不影响正确性——吊销已落 jti 黑名单,连接在下次
// VerifyAccess 时自然失效(§3.1),只是不走「立即断连」的即时路径。
type SessionKicker interface {
	KickDevice(userID, deviceID string)
}

// WithSessionKicker 注入会话踢线面(nil 安全:未注入即跳过即时踢线)。
func WithSessionKicker(k SessionKicker) Option {
	return func(h *Handler) {
		h.kicker = k
		// 同一实现通常也支持按用户踢线(api.Registry 两者都有):顺手接上,
		// 不给装配层再加一个 Option。
		if uk, ok := k.(UserKicker); ok {
			h.ukicker = uk
		}
		if uek, ok := k.(UserExceptKicker); ok {
			h.uekicker = uek
		}
	}
}

// ServiceOwnerLookup 可选:resource(如 svc:<id>)→ 属主身份(来自服务注册表
// Entry.Owner)。grants 签发/撤销依赖它做资源属主校验;未注入时相关端点
// 拒绝(不开放无属主校验的授权面)。
type ServiceOwnerLookup func(resource string) (owner string, ok bool)

// WithServiceOwnerLookup 注入资源属主查询(nil=grants 签发/撤销拒绝)。
func WithServiceOwnerLookup(f ServiceOwnerLookup) Option {
	return func(h *Handler) { h.ownerOf = f }
}

// GrantsStore 授权持久面(生产=store.DB;测试注入桩)。
type GrantsStore interface {
	InsertGrant(ctx context.Context, id, principal, resource, perm, jti, issuedBy string, exp int64) error
	// InsertGrantBound 同 InsertGrant,额外写可选 cnf 设备绑定(空=任何设备可用)。
	InsertGrantBound(ctx context.Context, id, principal, resource, perm, jti, issuedBy, cnfPubkey string, exp int64) error
	// InsertGrantKind 指定 kind('token'|'acl');acl 行 exp=0 不自动过期。
	InsertGrantKind(ctx context.Context, id, principal, resource, perm, jti, issuedBy, cnfPubkey, kind string, exp int64) error
	RevokeGrant(ctx context.Context, id, issuedBy string) (revoked, found bool, err error)
	ListGrantsByPrincipal(ctx context.Context, principal string) ([]store.GrantRow, error)
	ListGrantsByResource(ctx context.Context, resource string) ([]store.GrantRow, error)
	// ListGrantsIssuedBy 列某用户签发的授权(「我签发的」视角,含 conv: 分享行)。
	ListGrantsIssuedBy(ctx context.Context, issuedBy string) ([]store.GrantRow, error)
	// CheckGrant devicePubkey=会话设备公钥(空=未知);cnf 绑定的授权仅匹配设备放行。
	CheckGrant(ctx context.Context, principal, resource, perm, devicePubkey string, now int64) (bool, error)
}

// WithGrants 注入授权持久面(nil=grants 端点拒绝)。
func WithGrants(g GrantsStore) Option {
	return func(h *Handler) { h.grants = g }
}

// SharesStore 挂载发现数据面(生产=store.DB;测试注入桩)。
// 只读:按 bind_conv 为空或请求者为该会话成员过滤(mode='dir')。
type SharesStore interface {
	ListSharesForUser(ctx context.Context, userID string) ([]store.ShareRow, error)
}

// WithShares 注入共享目录数据面(nil=回退断言 users;生产 *store.DB 天然满足)。
func WithShares(s SharesStore) Option {
	return func(h *Handler) { h.shares = s }
}

// auditOp 统一落审计(nil 安全;审计失败不阻断业务,记入响应外日志由上层看)。
// actor 归一为 Q9 schema:user:<uid> / ip:<addr> / system(见 audit.NormalizeActor);
// 调用点传裸 uid 或已带前缀的 principal 都可,输出不会出现混合格式。
func (h *Handler) auditOp(actor, action, target string, security bool) {
	h.auditOpDetail(actor, action, target, nil, security)
}

// auditOpDetail 带精简 detail 的审计(detail 序列化为 JSON;禁 DATA 内容)。
// detail=nil 时等价于 auditOp。
func (h *Handler) auditOpDetail(actor, action, target string, detail map[string]any, security bool) {
	if h.auditor == nil {
		return
	}
	if detail == nil {
		_ = h.auditor.Log(audit.NormalizeActor(actor), action, target, security)
		return
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		_ = h.auditor.Log(audit.NormalizeActor(actor), action, target, security)
		return
	}
	_ = h.auditor.LogDetail(audit.NormalizeActor(actor), action, target, string(raw), security)
}

// peerHost 取 HTTP 请求远端地址的 IP 部分(未认证端点审计 actor=ip:<addr>)。
// 不信任 X-Forwarded-For:部署层若无受信反代,该头可被客户端任意伪造,
// 与帧面 loginKeys 的「不可伪造键」原则保持一致。
func peerHost(remoteAddr string) string {
	if remoteAddr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

// allowIn 端点防刷(nil 安全;拒绝时 afterMs 可作响应退避)。
// 档位=KindHTTP(操作者维度,240/min):/v1/* 是逐请求端点,不能套 KindConn
// (那档语义是「建连」,5/min,会把一次页面加载误伤成 429)。
func (h *Handler) allowIn(uid string) (bool, int64) {
	if h.limiter == nil {
		return true, 0
	}
	return h.limiter.Allow(ratelimit.KindHTTP, uid)
}

// StorageLimits 云盘额度口径(第三批 #3):给 GET /v1/me 下发,前端据此在上传前
// 提示并画配额条,不必等 initiate 回 413。零值=不下发该字段(未装配)。
type StorageLimits struct {
	MaxFileBytes int64 // 单文件上限(Files.MaxFileSizeBytes)
	HardCapBytes int64 // 全站硬顶(Files.HardCapBytes)
	DefaultQuota int64 // 未单独配额的用户的默认配额(Files.UserQuotaBytes)
}

// WithStorageLimits 注入云盘额度口径(nil/零值安全:未注入则 /v1/me 不带 storage)。
func WithStorageLimits(l StorageLimits) Option {
	return func(h *Handler) { h.storage = &l }
}

// TokenRefresher 可选:refresh → 新 access+refresh 的轮换面(第三批 #11 HTTP 续期)。
// 生产实现=*auth.Service.Rotate,它**只轮换凭证、不登记设备**,所以不会触发
// 「同 device_id 顶号」把长开的 WS 连接踢掉——这正是 HTTP 续期相对于
// 「新开连接 + refresh 做 AUTH」的关键差别。
type TokenRefresher interface {
	Rotate(ctx context.Context, refreshToken string) (*auth.TokenPair, error)
}

// AdminStore 管理端数据面(生产=*store.DB;docs/ADMIN-DESIGN.md §3)。
// 单独成接口:adminapi 只依赖"字段级"能力,不 import 整个 store 的其它语义。
type AdminStore interface {
	ListAdminUsers(ctx context.Context, q, role, status string, limit int, cursor string) ([]store.AdminUserRow, string, int, error)
	CountActiveAdmins(ctx context.Context) (int, error)
	CountAdminUsers(ctx context.Context, q, role, status string) (int, error)
	AdminUserDetail(ctx context.Context, id string) (store.AdminUserDetail, bool, error)
	ListAdminInvites(ctx context.Context, status string, limit int, cursor string) ([]store.AdminInviteRow, string, error)
	ListAdminConvs(ctx context.Context, typ string, limit int, cursor string) ([]store.AdminConvRow, string, error)
	SetUserDisabled(ctx context.Context, id string, disabled bool, now int64) (bool, bool, error)
	DisableUserAtomic(ctx context.Context, id string, now int64) (found, changed bool, devices, tokens int, err error)
	SetUserRole(ctx context.Context, id, role string) (bool, error)
	SetUserRoleAtomic(ctx context.Context, id, role string) (found, changed bool, err error)
	UserAdminMeta(ctx context.Context, id string) (role string, disabled, found bool, err error)
	RevokeAllUserCredentials(ctx context.Context, id string) (devices int, tokens int, err error)
	// ConvState 会话治理状态(冻结/解散);改名等写操作前判定。
	ConvState(ctx context.Context, convID string) (store.ConvState, bool, error)
	// SetConvFrozen 会话冻结/解冻(管理员治理动作;幂等)。
	SetConvFrozen(ctx context.Context, convID string, frozen bool, by string, now int64) (found, changed bool, err error)
}

// AccountAdmin 账号治理面(生产=*auth.Service):停用/重置口令时的凭证吊销。
type AccountAdmin interface {
	RevokeAllForUser(ctx context.Context, userID string) (devices int, tokens int, err error)
	SetPassword(ctx context.Context, userID, password string) error
	NewPassword() (string, error)
}

// UserKicker 按用户踢线(生产=api.Registry;未装配则跳过即时断连)。
// 与 SessionKicker(按设备)分开声明:加方法到既有接口会破坏所有测试桩。
type UserKicker interface {
	KickUser(userID, code, message string) int
}

// UserExceptKicker 按用户踢除除指定设备外的全部活跃会话(改密保活发起端)。
type UserExceptKicker interface {
	KickUserExcept(userID, exceptDeviceID, code, message string) int
}
