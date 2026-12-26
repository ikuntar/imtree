// Package adminapi:管理面/口令签发 REST(标准库 net/http,前缀 /v1,注册进 *http.ServeMux)。
// 协议依据:PROTOCOL §7(错误码表)、§3.2(L1 码)、§8(邀请制+管理员发码)、
// PARAMS Q10(邀请配额)、Q14(配额列)。响应/错误 JSON 形态仿 internal/files/errors.go:
// 外层键 error,内含 code/message/retryable。
//
// 依赖方向(仿 internal/api 的接口注入,但本包 import internal/auth 仅取类型化
// 错误做 §7 码映射):
//   - CredService:*auth.Service 的方法子集(签发 L1 码/邀请、吊销邀请);
//   - Store:*store.DB 的方法子集(InTx 建号 INSERT users;QueryRow 查 role)。
//
// 装配根见 handlers.go NewHandler,生产传 (*auth.Service, *store.DB) 即可。
package adminapi

import (
	"context"
	"database/sql"
	"sync"
	"time"

	"imtree/internal/audit"
	"imtree/internal/auth"
	"imtree/internal/httpx"
	"imtree/internal/mail"
	"imtree/internal/pki"
	"imtree/internal/push"
	"imtree/internal/ratelimit"
	"imtree/internal/store"
)

// CredService 凭证签发面(测试可注入 stub;*auth.Service 天然满足)。
type CredService interface {
	CreateL1Code(ctx context.Context, userID string, ttl time.Duration) (string, string, error)
	CreateInvite(ctx context.Context, issuer, note string) (string, string, error)
	RevokeInvite(ctx context.Context, id string) error
	// VerifyAccess L2 access token 校验(红线①:管理面真鉴权;与
	// *auth.Service.VerifyAccess 精确同形,生产直配零适配)。
	VerifyAccess(ctx context.Context, token string) (*auth.Claims, error)

	// —— 用户自助面(设备面板/吊销、改密)与邀请核销入口(§3.1/§3.4/Q10)——
	ListDevices(ctx context.Context, userID string) ([]auth.DeviceInfo, error)
	RevokeDevice(ctx context.Context, userID, deviceID string) error
	ChangePassword(ctx context.Context, userID, currentDeviceID, oldPassword, newPassword string) error
	RedeemInvite(ctx context.Context, code, redeemedBy string) (string, error)
}

// Store 用户落库面:写走 InTx(*store.DB 的单写队列,Q8),读走 QueryRow。
type Store interface {
	InTx(ctx context.Context, fn func(tx *sql.Tx) error) error
	QueryRow(ctx context.Context, query string, args ...any) *sql.Row
}

// 编译期接线断言:真实依赖必须满足上面两个小接口(签名漂移在编译期暴露)。
var (
	_ CredService             = (*auth.Service)(nil)
	_ EmailAuthService        = (*auth.Service)(nil)
	_ EmailCodeTrackedService = (*auth.Service)(nil)
	_ Store                   = (*store.DB)(nil)
	_ MailSendLogStore        = (*store.DB)(nil)
)

// EmailAuthService 邮箱验证码可选面(测试 stub 可不实现;*auth.Service 天然满足)。
// 单独成接口:加方法到 CredService 会破坏所有既有测试桩。
type EmailAuthService interface {
	CreateEmailCode(ctx context.Context, email, userID, purpose string) (code string, expiresAt int64, cooldownSecs int, err error)
	ChangePasswordByEmailCode(ctx context.Context, userID, currentDeviceID, code, newPassword string) error
	ChangeEmailByPassword(ctx context.Context, userID, currentDeviceID, password, newEmail, newEmailCode string) (oldEmail string, err error)
	ChangeEmailByEmailCode(ctx context.Context, userID, currentDeviceID, oldEmailCode, newEmail, newEmailCode string) (oldEmail string, err error)
}

// EmailCodeTrackedService 可追踪验证码行 id 的邮箱验证码服务面(测试 stub 可不实现)。
// 发送失败时按 id 回滚验证码行并释放冷却;单独成接口避免破坏既有测试桩。
type EmailCodeTrackedService interface {
	CreateEmailCodeTracked(ctx context.Context, email, userID, purpose string) (id, code string, expiresAt int64, cooldownSecs int, err error)
	DeleteEmailCode(ctx context.Context, id string) error
}

// MailSendLogStore 邮件发送预占/完成与日用量统计面(生产=*store.DB;测试 stub 可不实现)。
// 单独成接口避免给 Store 加方法破坏既有测试桩。
type MailSendLogStore interface {
	ReserveMailSend(ctx context.Context, req store.ReserveMailReq) (reason string, err error)
	FinishMailSend(ctx context.Context, id, status string) error
	CancelMailSend(ctx context.Context, id string) error
	MailDailyCounts(ctx context.Context, dayUTC string, now int64) (sentToday, failedToday int64, err error)
}

// mailPurposeCounter 可选面:按 purpose 统计当日邮件用量(login 软降级阈值只
// 看 login 自身,不被 reset_password 挤占;测试 stub 未实现时回落总计数)。
type mailPurposeCounter interface {
	MailDailyCountsByPurpose(ctx context.Context, dayUTC string, now int64, purpose string) (sentToday, failedToday int64, err error)
}

// SessionCapChecker 受限会话判定面(*auth.Service 实现:扫码临时会话的
// session_max_exp 非空)。受限会话不得再签 L1 或批准扫码登录(防上限绕过,H-1)。
type SessionCapChecker interface {
	DeviceSessionCapped(ctx context.Context, userID, deviceID string) (bool, error)
}

// emailRegisterRegistrar 邮箱验证码 + 邀请码原子注册面(*auth.Service 实现)。
// 供 redeemInvite 带邮箱分支类型断言;缺失时该分支 500(不回退无验证码建号)。
type emailRegisterRegistrar interface {
	RegisterWithInviteEmail(ctx context.Context, code, userID, username, email, emailCode, passHash, role string, createdAt int64) (string, error)
}

// Handler REST 处理器:cred 为凭证服务,users 为库面,Now 为时钟注入位
// (测试拨表用;零值/nil=时间走 time.Now);auditor/limiter 见 options.go,
// kicker 为可选会话踢线面(设备吊销时尽力踢活跃会话,见 options.go)。
type Handler struct {
	cred             CredService
	users            Store
	Now              func() time.Time
	auditor          *audit.Logger
	limiter          *ratelimit.Limiter
	kicker           SessionKicker
	mailer           mail.Sender             // 静态邮件发送通道(nil=邮箱验证码不可用;向后兼容)
	mailMgr          *mail.Manager           // 动态邮件管理器(nil=回落 mailer)
	emailAuth        EmailAuthService        // 邮箱验证码服务面(NewHandler 从 cred 自动断言)
	emailCodeTracked EmailCodeTrackedService // 可回滚的验证码行 id 面(NewHandler 自动断言)
	mailLog          MailSendLogStore        // 邮件发送日志/配额面(NewHandler 从 users 自动断言)
	mailWG           sync.WaitGroup          // 异步发信收敛屏障(优雅退出 WaitMail)
	ownerOf          ServiceOwnerLookup      // 资源属主查询(grants 校验;见 options.go)
	grants           GrantsStore             // 授权持久面(nil=回退 h.users 断言)
	shares           SharesStore             // 共享目录数据面(nil=回退 h.users 断言;见 options.go)
	convs            ConvStore               // 控制面会话/用户数据面(nil=回退 h.users 断言;见 controlplane.go)
	logouts          LogoutService           // 单设备登出面(nil=回退 h.cred 断言;见 controlplane.go)
	svcList          ServiceListFunc         // 服务注册表活表快照(nil=只有 DB 数据源;见 services_list.go)
	storage          *StorageLimits          // 云盘额度口径(nil=不下发 storage;见 options.go)
	refresh          TokenRefresher          // HTTP 续期面(nil=端点回 501;见 options.go)
	admin            AdminStore              // 管理端数据面(nil=回退 h.users 类型断言)
	acct             AccountAdmin            // 账号治理面(nil=回退 h.cred 类型断言)
	ukicker          UserKicker              // 按用户踢线面(nil=不即时断连)
	uekicker         UserExceptKicker        // 按用户踢线(保留指定设备)
	// 临时服务转发（独立于 grants；见 temp_options.go）
	tempShares     TempShareStore  // 持久面(nil=端点 503)
	tempCloser     TempShareCloser // 活跃流关闭钩子(nil=只撤库)
	tempAgent      TempAgentIssuer // App 临时 agent 凭证签发器
	tempPublicURL  TempPublicURLFunc
	tempProxyURL   string // /proxy/ 隔离域基地址(如 https://proxy.example.com)
	trustedProxies *httpx.TrustedProxies
	// 应用自助节点(2026-12-24;见 nodes.go / WithNodeEnroll)
	nodes      NodeEnrollStore
	nodeCA     *pki.CA
	nodeKicker NodeKicker
	// 离线唤醒推送(wake-only;见 push.go / WithPush)
	pushDisp    PushDispatcher
	pushDB      PushStore
	pushEnabled bool
	pushSSRF    push.SSRFOptions
	// 管理台概览提供方(见 admin_overview.go / WithOverviewProviders)
	onlineStatsFn func() (users, agents, nodes int)
	diskStateFn   func() any
	backupDir     string
	startedAt     time.Time
	// overview 统计短 TTL 缓存(5s):避免管理台轮询反复全表 COUNT/SUM。
	ovMu     sync.Mutex
	ovAt     time.Time
	ovCounts store.OverviewCounts
	ovValid  bool
}

// NewHandler 装配;cred 为 *auth.Service(或其方法子集实现),users 为 *store.DB;
// opts 可选(WithAudit/WithLimiter),不传即不启用横切面(向后兼容)。
func NewHandler(cred CredService, users Store, opts ...Option) *Handler {
	h := &Handler{cred: cred, users: users}
	if r, ok := cred.(TokenRefresher); ok {
		h.refresh = r // *auth.Service 直接满足;测试桩不实现则端点回 501
	}
	if aa, ok := cred.(AccountAdmin); ok {
		h.acct = aa // 生产=*auth.Service
	}
	if ea, ok := cred.(EmailAuthService); ok {
		h.emailAuth = ea // 生产=*auth.Service;stub 未实现则邮箱验证码面不可用
	}
	if ect, ok := cred.(EmailCodeTrackedService); ok {
		h.emailCodeTracked = ect
	}
	if a, ok := users.(AdminStore); ok {
		h.admin = a // 生产=*store.DB
	}
	if ml, ok := users.(MailSendLogStore); ok {
		h.mailLog = ml
	}
	for _, o := range opts {
		o(h)
	}
	return h
}

func (h *Handler) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// methodPOST/methodDELETE 405 统一口径(§7 无专码→新增 ERR_BAD_REQUEST,仿 files)。
func methodErr(got string) *APIError {
	return newErr(ErrMethodNotAllowed, "method must be POST, got %s", got)
}

// validID 路径段白名单:仅 [0-9a-zA-Z_-],长度 ≤64(防路径注入/超长枚举)。
func validID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}
