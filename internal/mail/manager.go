package mail

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"imtree/internal/config"
)

// SettingKeyMail 是 system_settings 表中邮件动态配置的键。
const SettingKeyMail = "mail"

// secretAADMail 是 SMTP 密码密文绑定的 additional authenticated data。
const secretAADMail = "imtree-setting-mail-v1"

// SettingsStore 是邮件配置所需的 system_settings 最小只读/写接口(*store.DB 满足)。
type SettingsStore interface {
	GetSetting(ctx context.Context, key string) (valueJSON, updatedBy string, updatedAt int64, found bool, err error)
	SetSetting(ctx context.Context, key, valueJSON, updatedBy string, updatedAt int64) error
	DeleteSetting(ctx context.Context, key string) (bool, error)
}

// QuotaPolicy 是发信配额策略(0 均表示不限/关闭软阈值)。
type QuotaPolicy struct {
	DailyLimit         int `json:"daily_limit"`
	DailySoftRatioPct  int `json:"daily_soft_ratio_pct"`
	PerEmailDailyLimit int `json:"per_email_daily_limit"`
	PerInviteSendLimit int `json:"per_invite_send_limit"`
}

// ConfigView 是管理端邮件配置只读视图(永不包含明文密码)。
type ConfigView struct {
	Source               string `json:"source"`
	Enabled              bool   `json:"enabled"`
	Provider             string `json:"provider"`
	Host                 string `json:"host"`
	Port                 int    `json:"port"`
	TLSMode              string `json:"tls_mode"`
	Username             string `json:"username"`
	PasswordSet          bool   `json:"password_set"`
	PasswordDecryptError bool   `json:"password_decrypt_error"`
	From                 string `json:"from"`
	FromName             string `json:"from_name"`
	TimeoutSecs          int    `json:"timeout_secs"`
	DailyLimit           int    `json:"daily_limit"`
	DailySoftRatioPct    int    `json:"daily_soft_ratio_pct"`
	PerEmailDailyLimit   int    `json:"per_email_daily_limit"`
	PerInviteSendLimit   int    `json:"per_invite_send_limit"`
	MXCheck              bool   `json:"mx_check"`
	LoginCodeEnabled     bool   `json:"login_code_enabled"`
	UpdatedBy            string `json:"updated_by"`
	UpdatedAt            int64  `json:"updated_at"`
}

// UpdateConfigRequest 是 PUT /v1/admin/mail 请求体。
type UpdateConfigRequest struct {
	Provider           string `json:"provider"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	TLSMode            string `json:"tls_mode"`
	Username           string `json:"username"`
	Password           string `json:"password"`
	ClearPassword      bool   `json:"clear_password"`
	From               string `json:"from"`
	FromName           string `json:"from_name"`
	TimeoutSecs        int    `json:"timeout_secs"`
	DailyLimit         int    `json:"daily_limit"`
	DailySoftRatioPct  int    `json:"daily_soft_ratio_pct"`
	PerEmailDailyLimit int    `json:"per_email_daily_limit"`
	PerInviteSendLimit int    `json:"per_invite_send_limit"`
	MXCheck            *bool  `json:"mx_check"`
	LoginCodeEnabled   *bool  `json:"login_code_enabled"`
}

// MetricsSnapshot 是邮件发送与预检指标快照。
type MetricsSnapshot struct {
	Enabled           bool             `json:"enabled"`
	LoginCodeEnabled  bool             `json:"login_code_enabled"`
	DailyLimit        int              `json:"daily_limit"`
	DailySoftRatioPct int              `json:"daily_soft_ratio_pct"`
	SendOK            int64            `json:"send_ok"`
	SendFail          int64            `json:"send_fail"`
	QuotaBlocked      map[string]int64 `json:"quota_blocked"`
	MXChecks          map[string]int64 `json:"mx_checks"`
}

// persistedMailConfig 是 system_settings.key='mail' 的 JSON 落库结构。
type persistedMailConfig struct {
	Provider           string `json:"provider"`
	Host               string `json:"host"`
	Port               int    `json:"port"`
	TLSMode            string `json:"tls_mode"`
	Username           string `json:"username"`
	PasswordEnc        string `json:"password_enc"`
	From               string `json:"from"`
	FromName           string `json:"from_name"`
	TimeoutSecs        int    `json:"timeout_secs"`
	DailyLimit         int    `json:"daily_limit"`
	DailySoftRatioPct  int    `json:"daily_soft_ratio_pct"`
	PerEmailDailyLimit int    `json:"per_email_daily_limit"`
	PerInviteSendLimit int    `json:"per_invite_send_limit"`
	MXCheck            bool   `json:"mx_check"`
	LoginCodeEnabled   bool   `json:"login_code_enabled"`
}

// ValidationError 表示管理端请求参数非法(400),区别于内部错误(500)。
type ValidationError struct {
	Msg string
}

func (e *ValidationError) Error() string {
	if e == nil {
		return ""
	}
	return e.Msg
}

// IsValidationError 判断 err 是否为参数校验错误。
func IsValidationError(err error) bool {
	var ve *ValidationError
	return errors.As(err, &ve)
}

func validationErrorf(format string, args ...any) error {
	return &ValidationError{Msg: fmt.Sprintf(format, args...)}
}

// ManagerOption 配置 Manager 可选依赖。
type ManagerOption func(*Manager)

// WithDomainChecker 注入收件域名预检器(用于测试或自定义 DNS 策略)。
func WithDomainChecker(c DomainChecker) ManagerOption {
	return func(m *Manager) {
		if c != nil {
			m.checker = c
		}
	}
}

// WithClock 注入时钟(用于测试更新/缓存时间)。
func WithClock(fn func() time.Time) ManagerOption {
	return func(m *Manager) {
		if fn != nil {
			m.nowFn = fn
		}
	}
}

// Manager 管理启动配置与 DB 动态邮件配置的热切换、配额策略、MX 预检与指标。
type Manager struct {
	// writeMu 串行化 Update/Reset 的落库与热切换。
	writeMu sync.Mutex
	mu      sync.RWMutex

	baseCfg    config.Mail
	baseSource string

	activeCfg          config.Mail
	sender             Sender
	source             string
	updatedBy          string
	updatedAt          int64
	passwordDecryptErr bool

	store   SettingsStore
	box     *SecretBox
	checker DomainChecker
	nowFn   func() time.Time

	sendOK         atomic.Int64
	sendFail       atomic.Int64
	quotaDailyHard atomic.Int64
	quotaDailySoft atomic.Int64
	quotaPerEmail  atomic.Int64
	quotaPerInvite atomic.Int64
	mxOK           atomic.Int64
	mxRejected     atomic.Int64
	mxError        atomic.Int64
	mxSkipped      atomic.Int64
}

func normalizeMailConfig(cfg config.Mail) config.Mail {
	if cfg.Timeout.Duration <= 0 {
		cfg.Timeout.Duration = defaultSMTPTimeout
	}
	if cfg.MXCheck == nil {
		cfg.MXCheck = new(true)
	}
	if cfg.LoginCodeEnabled == nil {
		cfg.LoginCodeEnabled = new(true)
	}
	provider := strings.ToLower(strings.TrimSpace(cfg.Provider))
	cfg.Host = strings.TrimSpace(cfg.Host)
	if provider == "" && cfg.Host != "" {
		provider = "smtp"
	}
	cfg.Provider = provider
	cfg.TLSMode = strings.ToLower(strings.TrimSpace(cfg.TLSMode))
	cfg.From = strings.TrimSpace(cfg.From)
	return cfg
}

// NewManager 以启动配置构造初始 sender 并创建管理器。
func NewManager(baseCfg config.Mail, store SettingsStore, box *SecretBox, opts ...ManagerOption) (*Manager, error) {
	baseCfg = normalizeMailConfig(baseCfg)
	baseSender, err := NewFromConfig(baseCfg)
	if err != nil {
		return nil, err
	}
	baseSource := "disabled"
	if baseSender != nil {
		baseSource = "config"
	}
	m := &Manager{
		baseCfg:    baseCfg,
		baseSource: baseSource,
		activeCfg:  baseCfg,
		sender:     baseSender,
		source:     baseSource,
		store:      store,
		box:        box,
		checker:    &DNSChecker{},
		nowFn:      time.Now,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m, nil
}

func (m *Manager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

func persistedToConfig(pc persistedMailConfig, password string) config.Mail {
	return normalizeMailConfig(config.Mail{
		Provider:           pc.Provider,
		Host:               pc.Host,
		Port:               pc.Port,
		TLSMode:            pc.TLSMode,
		Username:           pc.Username,
		Password:           password,
		From:               pc.From,
		FromName:           pc.FromName,
		Timeout:            config.Duration{Duration: time.Duration(pc.TimeoutSecs) * time.Second},
		DailyLimit:         pc.DailyLimit,
		DailySoftRatioPct:  pc.DailySoftRatioPct,
		PerEmailDailyLimit: pc.PerEmailDailyLimit,
		PerInviteSendLimit: pc.PerInviteSendLimit,
		MXCheck:            new(pc.MXCheck),
		LoginCodeEnabled:   new(pc.LoginCodeEnabled),
	})
}

func configToPersisted(cfg config.Mail, passwordEnc string) persistedMailConfig {
	return persistedMailConfig{
		Provider:           cfg.Provider,
		Host:               cfg.Host,
		Port:               cfg.Port,
		TLSMode:            cfg.TLSMode,
		Username:           cfg.Username,
		PasswordEnc:        passwordEnc,
		From:               cfg.From,
		FromName:           cfg.FromName,
		TimeoutSecs:        int(cfg.Timeout.Duration / time.Second),
		DailyLimit:         cfg.DailyLimit,
		DailySoftRatioPct:  cfg.DailySoftRatioPct,
		PerEmailDailyLimit: cfg.PerEmailDailyLimit,
		PerInviteSendLimit: cfg.PerInviteSendLimit,
		MXCheck:            cfg.MXCheckEnabled(),
		LoginCodeEnabled:   cfg.AllowLoginCode(),
	}
}

// LoadFromDB 读取 system_settings 中的动态邮件配置;不存在时保持启动配置。
// 密码解密失败不阻断启动:暂停发信并置 password_decrypt_error=true 等待管理员重设。
func (m *Manager) LoadFromDB(ctx context.Context) error {
	if m.store == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	raw, updatedBy, updatedAt, found, err := m.store.GetSetting(ctx, SettingKeyMail)
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	var pc persistedMailConfig
	if err := json.Unmarshal([]byte(raw), &pc); err != nil {
		return fmt.Errorf("mail: 解析 DB 邮件配置失败: %w", err)
	}

	var password string
	if pc.PasswordEnc != "" {
		var decErr error
		if m.box == nil {
			decErr = errors.New("mail: 未初始化加密密钥")
		} else {
			password, decErr = m.box.Decrypt(secretAADMail, pc.PasswordEnc)
		}
		if decErr != nil {
			slog.Error("mail: 解密 DB 中的 SMTP 密码失败，已暂停发信等待管理员重设", "err", decErr)
			cfg := persistedToConfig(pc, "")
			m.mu.Lock()
			m.activeCfg = cfg
			m.sender = nil
			m.source = "db"
			m.updatedBy = updatedBy
			m.updatedAt = updatedAt
			m.passwordDecryptErr = true
			m.mu.Unlock()
			return nil
		}
	}

	cfg := persistedToConfig(pc, password)
	nextSender, err := NewFromConfig(cfg)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.activeCfg = cfg
	m.sender = nextSender
	m.source = "db"
	m.updatedBy = updatedBy
	m.updatedAt = updatedAt
	m.passwordDecryptErr = false
	m.mu.Unlock()
	return nil
}

// Update 校验并热切换动态邮件配置,成功后落库并返回最新视图。
func (m *Manager) Update(ctx context.Context, req UpdateConfigRequest, actorUID string) (ConfigView, error) {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	if req.ClearPassword && req.Password != "" {
		return ConfigView{}, validationErrorf("mail: clear_password 与 password 不能同时提供")
	}
	if req.TimeoutSecs < 0 || req.TimeoutSecs > 60 {
		return ConfigView{}, validationErrorf("mail: timeout_secs=%d 非法(须 0..60,0 表示默认 10s)", req.TimeoutSecs)
	}
	if req.DailyLimit < 0 {
		return ConfigView{}, validationErrorf("mail: daily_limit=%d 非法(须 ≥0)", req.DailyLimit)
	}
	if req.DailySoftRatioPct < 0 || req.DailySoftRatioPct > 100 {
		return ConfigView{}, validationErrorf("mail: daily_soft_ratio_pct=%d 非法(须 0..100)", req.DailySoftRatioPct)
	}
	if req.PerEmailDailyLimit < 0 {
		return ConfigView{}, validationErrorf("mail: per_email_daily_limit=%d 非法(须 ≥0)", req.PerEmailDailyLimit)
	}
	if req.PerInviteSendLimit < 0 {
		return ConfigView{}, validationErrorf("mail: per_invite_send_limit=%d 非法(须 ≥0)", req.PerInviteSendLimit)
	}
	timeoutSecs := req.TimeoutSecs
	if timeoutSecs == 0 {
		timeoutSecs = 10
	}

	m.mu.RLock()
	curCfg := m.activeCfg
	m.mu.RUnlock()

	pass := curCfg.Password
	if req.ClearPassword {
		pass = ""
	} else if req.Password != "" {
		pass = req.Password
	}
	mxCheck := curCfg.MXCheckEnabled()
	if req.MXCheck != nil {
		mxCheck = *req.MXCheck
	}
	loginEnabled := curCfg.AllowLoginCode()
	if req.LoginCodeEnabled != nil {
		loginEnabled = *req.LoginCodeEnabled
	}

	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	host := strings.TrimSpace(req.Host)
	if provider == "" && host != "" {
		provider = "smtp"
	}
	nextCfg := normalizeMailConfig(config.Mail{
		Provider:           provider,
		Host:               host,
		Port:               req.Port,
		TLSMode:            strings.ToLower(strings.TrimSpace(req.TLSMode)),
		Username:           req.Username,
		Password:           pass,
		From:               strings.TrimSpace(req.From),
		FromName:           req.FromName,
		Timeout:            config.Duration{Duration: time.Duration(timeoutSecs) * time.Second},
		DailyLimit:         req.DailyLimit,
		DailySoftRatioPct:  req.DailySoftRatioPct,
		PerEmailDailyLimit: req.PerEmailDailyLimit,
		PerInviteSendLimit: req.PerInviteSendLimit,
		MXCheck:            new(mxCheck),
		LoginCodeEnabled:   new(loginEnabled),
	})

	nextSender, err := NewFromConfig(nextCfg)
	if err != nil {
		return ConfigView{}, &ValidationError{Msg: err.Error()}
	}

	var passEnc string
	if pass != "" {
		if m.box == nil {
			return ConfigView{}, errors.New("mail: 未初始化加密密钥，无法保存 SMTP 密码")
		}
		passEnc, err = m.box.Encrypt(secretAADMail, pass)
		if err != nil {
			return ConfigView{}, fmt.Errorf("mail: 加密 SMTP 密码失败: %w", err)
		}
	}
	pc := configToPersisted(nextCfg, passEnc)
	raw, err := json.Marshal(pc)
	if err != nil {
		return ConfigView{}, fmt.Errorf("mail: 序列化邮件配置失败: %w", err)
	}
	if m.store == nil {
		return ConfigView{}, errors.New("mail: 设置存储未初始化")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	nowUnix := m.now().Unix()
	if err := m.store.SetSetting(ctx, SettingKeyMail, string(raw), actorUID, nowUnix); err != nil {
		return ConfigView{}, err
	}

	m.mu.Lock()
	m.activeCfg = nextCfg
	m.sender = nextSender
	m.source = "db"
	m.updatedBy = actorUID
	m.updatedAt = nowUnix
	m.passwordDecryptErr = false
	view := m.viewLocked()
	m.mu.Unlock()
	return view, nil
}

// Reset 删除 DB 动态配置并热切回启动配置。
func (m *Manager) Reset(ctx context.Context) (ConfigView, error) {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	baseSender, err := NewFromConfig(m.baseCfg)
	if err != nil {
		return ConfigView{}, err
	}
	if m.store != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		if _, err := m.store.DeleteSetting(ctx, SettingKeyMail); err != nil {
			return ConfigView{}, err
		}
	}
	m.mu.Lock()
	m.activeCfg = m.baseCfg
	m.sender = baseSender
	m.source = m.baseSource
	m.updatedBy = ""
	m.updatedAt = 0
	m.passwordDecryptErr = false
	view := m.viewLocked()
	m.mu.Unlock()
	return view, nil
}

// CurrentSender 返回当前生效 sender 与 provider;未启用时 sender 为 nil 但 provider 保留配置值。
func (m *Manager) CurrentSender() (Sender, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.sender == nil {
		return nil, m.activeCfg.Provider
	}
	provider := strings.ToLower(strings.TrimSpace(m.activeCfg.Provider))
	if provider == "" {
		switch m.sender.(type) {
		case *SMTPSender:
			provider = "smtp"
		case *LogSender:
			provider = "log"
		}
	}
	return m.sender, provider
}

// Enabled 表示当前是否有可用发信通道。
func (m *Manager) Enabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sender != nil
}

// LoginCodeEnabled 表示是否启用邮箱验证码登录(需发信通道可用且配置允许)。
func (m *Manager) LoginCodeEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sender != nil && m.activeCfg.AllowLoginCode()
}

// MXCheckEnabled 表示是否启用发信前 DNS MX 预检。
func (m *Manager) MXCheckEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.activeCfg.MXCheckEnabled()
}

// QuotaPolicy 返回当前配额策略。
func (m *Manager) QuotaPolicy() QuotaPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return QuotaPolicy{
		DailyLimit:         m.activeCfg.DailyLimit,
		DailySoftRatioPct:  m.activeCfg.DailySoftRatioPct,
		PerEmailDailyLimit: m.activeCfg.PerEmailDailyLimit,
		PerInviteSendLimit: m.activeCfg.PerInviteSendLimit,
	}
}

// View 返回当前配置只读视图。
func (m *Manager) View() ConfigView {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.viewLocked()
}

func (m *Manager) viewLocked() ConfigView {
	timeoutSecs := int(m.activeCfg.Timeout.Duration / time.Second)
	if timeoutSecs <= 0 {
		timeoutSecs = 10
	}
	return ConfigView{
		Source:               m.source,
		Enabled:              m.sender != nil,
		Provider:             m.activeCfg.Provider,
		Host:                 m.activeCfg.Host,
		Port:                 m.activeCfg.Port,
		TLSMode:              m.activeCfg.TLSMode,
		Username:             m.activeCfg.Username,
		PasswordSet:          m.activeCfg.Password != "",
		PasswordDecryptError: m.passwordDecryptErr,
		From:                 m.activeCfg.From,
		FromName:             m.activeCfg.FromName,
		TimeoutSecs:          timeoutSecs,
		DailyLimit:           m.activeCfg.DailyLimit,
		DailySoftRatioPct:    m.activeCfg.DailySoftRatioPct,
		PerEmailDailyLimit:   m.activeCfg.PerEmailDailyLimit,
		PerInviteSendLimit:   m.activeCfg.PerInviteSendLimit,
		MXCheck:              m.activeCfg.MXCheckEnabled(),
		LoginCodeEnabled:     m.activeCfg.AllowLoginCode(),
		UpdatedBy:            m.updatedBy,
		UpdatedAt:            m.updatedAt,
	}
}

// CheckRecipientDomain 对收件邮箱执行 MX 预检:仅 smtp 且启用 mx_check 时生效;
// 瞬时 DNS 错误 fail-open 返回 ("error", nil)。
func (m *Manager) CheckRecipientDomain(ctx context.Context, email string) (mxResult string, err error) {
	m.mu.RLock()
	provider := strings.ToLower(strings.TrimSpace(m.activeCfg.Provider))
	mxOn := m.activeCfg.MXCheckEnabled()
	hasSender := m.sender != nil
	checker := m.checker
	m.mu.RUnlock()

	if !hasSender || provider != "smtp" || !mxOn {
		m.mxSkipped.Add(1)
		return "skipped", nil
	}
	if checker == nil {
		checker = &DNSChecker{}
	}
	domain := domainFromEmail(email)
	if err := checker.CheckDomain(ctx, domain); err != nil {
		if errors.Is(err, ErrDomainInvalid) {
			m.mxRejected.Add(1)
			return "rejected", ErrDomainInvalid
		}
		m.mxError.Add(1)
		slog.Warn("mail: DNS MX 预检临时失败，已 fail-open 放行", "domain", domain, "err", err)
		return "error", nil
	}
	m.mxOK.Add(1)
	return "ok", nil
}

// RecordSendOK 记录一次成功发信。
func (m *Manager) RecordSendOK() { m.sendOK.Add(1) }

// RecordSendFail 记录一次失败发信。
func (m *Manager) RecordSendFail() { m.sendFail.Add(1) }

// RecordQuotaBlocked 记录一次配额拦截(reason 取 daily_hard/daily_soft/per_email_daily/per_invite)。
func (m *Manager) RecordQuotaBlocked(reason string) {
	switch reason {
	case "daily_hard":
		m.quotaDailyHard.Add(1)
	case "daily_soft":
		m.quotaDailySoft.Add(1)
	case "per_email_daily":
		m.quotaPerEmail.Add(1)
	case "per_invite":
		m.quotaPerInvite.Add(1)
	}
}

// MetricsSnapshot 返回当前发信与预检指标快照。
func (m *Manager) MetricsSnapshot() MetricsSnapshot {
	m.mu.RLock()
	enabled := m.sender != nil
	loginEnabled := enabled && m.activeCfg.AllowLoginCode()
	dailyLimit := m.activeCfg.DailyLimit
	dailySoftRatioPct := m.activeCfg.DailySoftRatioPct
	m.mu.RUnlock()
	return MetricsSnapshot{
		Enabled:           enabled,
		LoginCodeEnabled:  loginEnabled,
		DailyLimit:        dailyLimit,
		DailySoftRatioPct: dailySoftRatioPct,
		SendOK:            m.sendOK.Load(),
		SendFail:          m.sendFail.Load(),
		QuotaBlocked: map[string]int64{
			"daily_hard":      m.quotaDailyHard.Load(),
			"daily_soft":      m.quotaDailySoft.Load(),
			"per_email_daily": m.quotaPerEmail.Load(),
			"per_invite":      m.quotaPerInvite.Load(),
		},
		MXChecks: map[string]int64{
			"ok":       m.mxOK.Load(),
			"rejected": m.mxRejected.Load(),
			"error":    m.mxError.Load(),
			"skipped":  m.mxSkipped.Load(),
		},
	}
}
