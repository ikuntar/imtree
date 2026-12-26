// config 加载:默认值(PARAMS.md 拍板值)+ JSON 文件覆盖 + 环境变量兜底。
// 文件优先取 -config 指定路径;为空则取 <DataDir>/config.json;再不存在用纯默认值。
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"imtree/internal/httpx"
)

// boolPtr 返回布尔值指针(用于 *bool 可选配置字段的默认值)。
func boolPtr(v bool) *bool { return &v }

// Default 返回与 PARAMS.md 逐条对齐的默认配置。
// 每个非零魔数都注锚点;改值先改 PARAMS.md。
func Default() *Config {
	c := &Config{
		ListenAddr: "127.0.0.1:8443", // Q7 拍板(2026-10-16):默认仅绑回环;部署对外监听须在配置文件显式设置 listen_addr(如 0.0.0.0:8443)
		FrameAddr:  "127.0.0.1:8444", // 默认仅绑回环;IMTREE_FRAME_ADDR 或 config.json 可覆盖
		NodeAddr:   "127.0.0.1:8445", // 默认仅绑回环;IMTREE_NODE_ADDR 或 config.json 可覆盖
		MaxConns:   1024,             // 并发连接上限(新增 config 字段,需同步 PARAMS.md)
		PerIPConns: 64,               // 每远端 IP 连接上限(需同步 PARAMS.md)
		DataDir:    "/var/lib/imtree",
		SchemaDir:  "", // 空=相对可执行文件的 db/(开发态);生产用绝对路径
		Shutdown:   Duration{15 * time.Second},
	}

	// ---- Q14 磁盘水位:75/85/90/96 + 并联剩余空间阈值 4G/2G/1G ----
	c.Disk = Disk{
		WarnPercent:       75,
		PredictAlertPct:   85,
		WriteProtectPct:   90,
		EmergencyPct:      96,
		FreeWarnBytes:     4 * GiB,
		FreeProtectBytes:  2 * GiB,
		FreeEmergencyByte: 1 * GiB,
	}

	// ---- 文件:默认 100MB/硬顶 4GB(§4/§8、Q4「>4GB 引导」)/配额 2G(Q14)/8MB 片(Q4) ----
	c.Files = Files{
		MaxFileSizeBytes:   100 * MiB,
		HardCapBytes:       4 * GiB,
		UserQuotaBytes:     2 * GiB,
		ChunkSizeBytes:     8 * MiB,
		GCReadyGrace:       Duration{48 * time.Hour},      // Q13:ready∧引用0 超 48h
		GCHoldDuration:     Duration{30 * 24 * time.Hour}, // Q13:hold=30 天,对齐幂等窗
		TombstoneRetention: Duration{30 * 24 * time.Hour}, // Q13:tombstone 30 天后物理删
		// E-5C 收敛:与收敛前代码硬编码逐字一致;须同步 PARAMS.md。
		UploadGraceHours: 24,   // §5.2/Q13:uploading 超 24h 归 GC
		ReadyGraceHours:  48,   // §5.2/Q13:ready∧引用0 超 48h(整数小时写法,gc_ready_grace 为主)
		GCTickSeconds:    3600, // §5.2:GC 扫描周期 1h
	}

	// ---- 凭证 TTL(PARAMS 凭证与 PKI 节 / PROTOCOL §3.1/§3.2/§3、Q10、§4.2) ----
	c.Tokens = Tokens{
		AccessTTL:           Duration{2 * time.Hour},       // access 2h(§3.1)
		RefreshTTL:          Duration{7 * 24 * time.Hour},  // refresh 7d(§3.1)
		RefreshForceRelogin: Duration{30 * 24 * time.Hour}, // 累计 30d 强制重登(§3.1)
		L1MinTTL:            Duration{15 * time.Minute},    // L1 下限 15min(§3.2)
		L1MaxTTL:            Duration{2 * time.Hour},       // L1 上限 2h(§3.2)
		AgentMaxTTL:         Duration{1 * time.Hour},       // agent TTL≤1h(Q11)
		InviteTTL:           Duration{7 * 24 * time.Hour},  // 邀请码 7d(Q10)
		IdempotencyWindow:   Duration{30 * 24 * time.Hour}, // client_msg_id 幂等窗 30d(§4.2)
		RetractWindow:       Duration{120 * time.Second},   // 作者撤回窗口 120s(G-14)
	}

	// ---- Q12 消息上限:body ≤4000 rune、附件 ≤8、整条 ≤64KB ----
	c.Messages = Messages{
		BodyMaxRunes:   4000,
		AttachmentsMax: 8,
		TotalMaxBytes:  64 * 1024,
		SyncFastWindow: 200, // Q16 快速档
		SyncBatchSize:  500, // Q16 全量档分批
	}

	// ---- PKI(§3.3:根 10 年/叶 397 天/到期前 30 天换发;token 双密钥重叠) ----
	c.PKI = PKI{
		RootValidity:     Duration{10 * 365 * 24 * time.Hour}, // 10 年(§3.3)
		LeafValidityDays: 397,                                 // 397 天(§3.3)
		RenewBefore:      Duration{30 * 24 * time.Hour},       // 到期前 30 天(§3.3)
		TokenKeyOverlap:  Duration{7 * 24 * time.Hour},        // 旧签验密钥重叠窗(默认 7d;PARAMS 未钉死,取保守值)
	}

	// ---- Q8 PRAGMA / 写路径参数 ----
	c.DB = DB{
		Filename:           "imtree.db",
		JournalSizeLimit:   64 * MiB,                 // journal_size_limit=64MB(Q8)
		BusyTimeoutMs:      5000,                     // busy_timeout=5000(Q8)
		ReadPoolSize:       8,                        // 读连接池(写侧恒 1,Q8 单 writer 串行化)
		CheckpointInterval: Duration{24 * time.Hour}, // wal_checkpoint(TRUNCATE) 每日凌晨(Q8)
	}

	// ---- Q15 三层字节限速:L3 节点档出口速率(= 出口标称 × 80%,默认 100Mbps 示例)----
	c.BWLimit = BWLimit{
		NodeBulkBps: 10 * MiB, // 10MB/s 占位 = 100Mbps 出口 × 80% 示例;须按实际出口重算并同步 PARAMS.md
	}

	// ---- 运维:定时冷备(E-5C 收敛:原 main.go 硬编码 24h / Prune 7 份)----
	// 需同步 PARAMS.md。
	c.Backup = Backup{
		EveryHours: 24, // 冷备周期 24h 一档
		KeepCopies: 7,  // 滚动保留 7 份
	}

	// ---- 邮件与验证码(Task 2A,对齐 PARAMS「邮件与验证码」)----
	// Provider=/Host= 均空=未启用;SMTP 连接细节按配置/环境变量覆盖。
	c.Mail = Mail{
		Timeout:      Duration{10 * time.Second}, // 发信超时 10s
		CodeTTL:      Duration{10 * time.Minute}, // 验证码有效期 10m
		CodeCooldown: Duration{60 * time.Second}, // 同邮箱同用途发码冷却 60s
		MaxAttempts:  5,                          // 单码最大错误尝试次数 5

		DailyLimit:         200,           // 全局每日发信上限(UTC)
		DailySoftRatioPct:  80,            // 软阈值百分比
		PerEmailDailyLimit: 10,            // 单邮箱每日发信上限
		PerInviteSendLimit: 5,             // 单未核销邀请码累计发码上限
		MXCheck:            boolPtr(true), // 发信前 DNS MX 预检(仅 smtp 生效)
		LoginCodeEnabled:   boolPtr(true), // 是否允许邮箱验证码登录
	}
	c.Push = Push{
		Enabled:         false,
		Subject:         "mailto:admin@example.com",
		CoalesceSeconds: 5,
		MaxFails:        10,
		TimeoutSeconds:  8,
	}
	return c
}

// 单位常量(配置可读性)。
const (
	KiB = 1 << 10
	MiB = 1 << 20
	GiB = 1 << 30
)

// Load 组装最终配置:Default → 合并 JSON 文件(若存在)→ 环境变量覆盖(IMTREE_ 前缀,仅关键字段)。
func Load(path string) (*Config, error) {
	cfg := Default()

	// DataDir 环境变量先行,决定隐式配置文件位置
	if v := os.Getenv("IMTREE_DATA_DIR"); v != "" {
		cfg.DataDir = v
	}

	file := path
	if file == "" {
		candidate := filepath.Join(cfg.DataDir, "config.json")
		if _, err := os.Stat(candidate); err == nil {
			file = candidate
		}
	}
	if file != "" {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("读配置文件 %s: %w", file, err)
		}
		// E-6B:禁未知字段——拼错的字段名必须报错而非静默丢弃默认值。
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(cfg); err != nil { // 直接合并进默认值,文件只写需要覆盖的字段
			return nil, fmt.Errorf("解析配置文件 %s: %w", file, err)
		}
	} else if path != "" {
		return nil, fmt.Errorf("配置文件不存在: %s", path)
	}

	// 关键运维字段的环境变量兜底(容器部署常用)
	if v := os.Getenv("IMTREE_LISTEN_ADDR"); v != "" {
		cfg.ListenAddr = v
	}
	if v := os.Getenv("IMTREE_FRAME_ADDR"); v != "" {
		cfg.FrameAddr = v
	}
	if v := os.Getenv("IMTREE_NODE_ADDR"); v != "" {
		cfg.NodeAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_TRUSTED_PROXIES")); v != "" {
		parts := strings.Split(v, ",")
		proxies := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				proxies = append(proxies, p)
			}
		}
		cfg.TrustedProxies = proxies
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_PUBLIC_URL")); v != "" {
		cfg.PublicURL = v
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_PROXY_PUBLIC_URL")); v != "" {
		cfg.ProxyPublicURL = v
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_PROXY_LISTEN_ADDR")); v != "" {
		cfg.ProxyListenAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_WEB_DIR")); v != "" {
		cfg.WebDir = v
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_ALLOWED_ORIGINS")); v != "" {
		parts := strings.Split(v, ",")
		origins := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				origins = append(origins, p)
			}
		}
		cfg.AllowedOrigins = origins
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_PUSH_ENABLED")); v != "" {
		cfg.Push.Enabled = v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_PUSH_SUBJECT")); v != "" {
		cfg.Push.Subject = v
	}

	// 浏览器 HTTPS 口的外部证书(前端第三批 #10)。Certbot 续期脚本可直接用
	// 环境变量指路,免改 config.json;两个变量分别覆盖各自字段,只设一个会在
	// Validate 里报「必须同时配置」。
	if v := strings.TrimSpace(os.Getenv("IMTREE_TLS_CERT_FILE")); v != "" {
		cfg.TLS.CertFile = v
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_TLS_KEY_FILE")); v != "" {
		cfg.TLS.KeyFile = v
	}

	// 节点侧服务绑群(v1.1 可选字段 bind_conv):IMTREE_SVC_BINDS 为 JSON 对象,
	// 形如 {"node:webdav":"c-xxxx"};整体覆盖配置文件里的 node_service_binds。
	// 解析失败=启动失败(配置打错必须立刻暴露,而不是静默退回「不绑会话」)。
	if v := strings.TrimSpace(os.Getenv("IMTREE_SVC_BINDS")); v != "" {
		binds := map[string]string{}
		if err := json.Unmarshal([]byte(v), &binds); err != nil {
			return nil, fmt.Errorf("解析 IMTREE_SVC_BINDS 失败(需 JSON 对象,"+
				`如 {"node:webdav":"c-xxxx"}): %w`, err)
		}
		cfg.NodeServiceBinds = binds
	}

	// 邮件与验证码(Task 2A):SMTP 凭据推荐环境变量注入,优先级 环境变量 > 配置文件 > 默认。
	if v := strings.TrimSpace(os.Getenv("IMTREE_MAIL_PROVIDER")); v != "" {
		cfg.Mail.Provider = v
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_SMTP_HOST")); v != "" {
		cfg.Mail.Host = v
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_SMTP_PORT")); v != "" {
		port, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("解析 IMTREE_SMTP_PORT %q 失败(SMTP 端口须为 1..65535 整数): %w", v, err)
		}
		cfg.Mail.Port = port
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_SMTP_TLS_MODE")); v != "" {
		cfg.Mail.TLSMode = v
	}
	if v := os.Getenv("IMTREE_SMTP_USERNAME"); v != "" {
		cfg.Mail.Username = v
	}
	if v := os.Getenv("IMTREE_SMTP_PASSWORD"); v != "" {
		cfg.Mail.Password = v
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_SMTP_FROM")); v != "" {
		cfg.Mail.From = v
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_SMTP_FROM_NAME")); v != "" {
		cfg.Mail.FromName = v
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_MAIL_DAILY_LIMIT")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("解析 IMTREE_MAIL_DAILY_LIMIT %q 失败(须为整数): %w", v, err)
		}
		cfg.Mail.DailyLimit = n
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_MAIL_DAILY_SOFT_RATIO_PCT")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("解析 IMTREE_MAIL_DAILY_SOFT_RATIO_PCT %q 失败(须为整数): %w", v, err)
		}
		cfg.Mail.DailySoftRatioPct = n
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_MAIL_PER_EMAIL_DAILY_LIMIT")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("解析 IMTREE_MAIL_PER_EMAIL_DAILY_LIMIT %q 失败(须为整数): %w", v, err)
		}
		cfg.Mail.PerEmailDailyLimit = n
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_MAIL_PER_INVITE_SEND_LIMIT")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("解析 IMTREE_MAIL_PER_INVITE_SEND_LIMIT %q 失败(须为整数): %w", v, err)
		}
		cfg.Mail.PerInviteSendLimit = n
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_MAIL_MX_CHECK")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("解析 IMTREE_MAIL_MX_CHECK %q 失败(须为布尔值): %w", v, err)
		}
		cfg.Mail.MXCheck = boolPtr(b)
	}
	if v := strings.TrimSpace(os.Getenv("IMTREE_MAIL_LOGIN_CODE_ENABLED")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("解析 IMTREE_MAIL_LOGIN_CODE_ENABLED %q 失败(须为布尔值): %w", v, err)
		}
		cfg.Mail.LoginCodeEnabled = boolPtr(b)
	}
	// 只配了 host 没写 provider:按 SMTP 启用(与 internal/mail.NewFromConfig 一致)。
	if strings.TrimSpace(cfg.Mail.Provider) == "" && strings.TrimSpace(cfg.Mail.Host) != "" {
		cfg.Mail.Provider = "smtp"
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// 分片大小边界(P2 资源边界修复)。chunk_size_bytes=0 会让 files 分片数计算
// (size+chunk-1)/chunk 整数除零 panic;上界防单片超 64MiB 撑爆内存/带宽。
const (
	MinChunkSizeBytes int64 = 1 * MiB
	MaxChunkSizeBytes int64 = 64 * MiB
)

// Validate 拒绝偏离 PARAMS 拍板下界的非法值(水位单调、TTL 正数、L1 窗合法)。
func (c *Config) Validate() error {
	if strings.TrimSpace(c.ListenAddr) == "" || strings.TrimSpace(c.FrameAddr) == "" ||
		strings.TrimSpace(c.NodeAddr) == "" || strings.TrimSpace(c.DataDir) == "" {
		return fmt.Errorf("config: listen_addr/frame_addr/node_addr/data_dir 不能为空")
	}
	if !(c.Disk.WarnPercent < c.Disk.PredictAlertPct &&
		c.Disk.PredictAlertPct < c.Disk.WriteProtectPct &&
		c.Disk.WriteProtectPct < c.Disk.EmergencyPct && c.Disk.EmergencyPct <= 100) {
		return fmt.Errorf("config: 水位阈值必须满足 75<85<90<96 单调(Q14),实际 %d/%d/%d/%d",
			c.Disk.WarnPercent, c.Disk.PredictAlertPct, c.Disk.WriteProtectPct, c.Disk.EmergencyPct)
	}
	// Files 数值下界(Q4/Q13/Q14;P2:chunk_size 越界/为零会引发分片除零或不可控行为)。
	if c.Files.ChunkSizeBytes < MinChunkSizeBytes || c.Files.ChunkSizeBytes > MaxChunkSizeBytes {
		return fmt.Errorf("config: chunk_size_bytes %d 越界(须 %d..%d,Q4/P2)",
			c.Files.ChunkSizeBytes, MinChunkSizeBytes, MaxChunkSizeBytes)
	}
	if c.Files.MaxFileSizeBytes <= 0 || c.Files.HardCapBytes <= 0 || c.Files.UserQuotaBytes <= 0 {
		return fmt.Errorf("config: 单文件上限/硬顶/用户配额须 >0(Q4/Q14),实际 %d/%d/%d",
			c.Files.MaxFileSizeBytes, c.Files.HardCapBytes, c.Files.UserQuotaBytes)
	}
	if c.Files.MaxFileSizeBytes > c.Files.HardCapBytes {
		return fmt.Errorf("config: 单文件上限 %d 超硬顶 4GB(Q4)", c.Files.MaxFileSizeBytes)
	}
	// GC/墓碑保留窗口须为正(Q13):0 会导致 ready∧引用0 立即可回收等失控语义。
	if c.Files.GCReadyGrace.Duration <= 0 || c.Files.GCHoldDuration.Duration <= 0 ||
		c.Files.TombstoneRetention.Duration <= 0 {
		return fmt.Errorf("config: GC/墓碑保留窗口须 >0(Q13)")
	}
	if c.Tokens.L1MinTTL.Duration > c.Tokens.L1MaxTTL.Duration {
		return fmt.Errorf("config: L1 TTL 窗口倒置(§3.2 应为 15min~2h)")
	}
	if c.Tokens.AgentMaxTTL.Duration > 24*time.Hour {
		return fmt.Errorf("config: agent TTL 明显超界(Q11 裁决 ≤1h)")
	}
	if c.PKI.LeafValidityDays <= 0 || c.PKI.LeafValidityDays > 397 {
		return fmt.Errorf("config: 叶证书有效期 %d 天非法(§3.3 上限 397)", c.PKI.LeafValidityDays)
	}
	if c.DB.BusyTimeoutMs <= 0 || c.DB.ReadPoolSize < 1 {
		return fmt.Errorf("config: DB 参数非法(Q8)")
	}
	// Q15 节点档出口速率:0=不限速;负值非法(装配处 bwlimit.New 视 <=0 为不限,
	// 负值语义含混,直接拒)。
	if c.BWLimit.NodeBulkBps < 0 {
		return fmt.Errorf("config: node_bulk_bps %d 非法(Q15 须 ≥0,0=不限)", c.BWLimit.NodeBulkBps)
	}
	// E-5C 收敛字段:0=用默认(使用点回落 PARAMS 拍板值),负值非法(与 node_bulk_bps
	// 同风格:0 是「未配置」的合法表达,负数只可能是笔误)。
	if c.Files.UploadGraceHours < 0 || c.Files.ReadyGraceHours < 0 || c.Files.GCTickSeconds < 0 {
		return fmt.Errorf("config: upload_grace_hours/ready_grace_hours/gc_tick_seconds 须 ≥0(0=默认),实际 %d/%d/%d",
			c.Files.UploadGraceHours, c.Files.ReadyGraceHours, c.Files.GCTickSeconds)
	}
	if c.Backup.EveryHours < 0 || c.Backup.KeepCopies < 0 {
		return fmt.Errorf("config: backup.every_hours/keep_copies 须 ≥0(0=默认),实际 %d/%d",
			c.Backup.EveryHours, c.Backup.KeepCopies)
	}
	// 外部证书(前端第三批 #10):两个路径必须同时给或同时空。只配一个多半是
	// 手滑——若静默沿用自签叶,浏览器会告警而运维以为已切换成功,故直接拒。
	c.TLS.CertFile = strings.TrimSpace(c.TLS.CertFile)
	c.TLS.KeyFile = strings.TrimSpace(c.TLS.KeyFile)
	if (c.TLS.CertFile == "") != (c.TLS.KeyFile == "") {
		return fmt.Errorf("config: tls.cert_file 与 tls.key_file 必须同时配置"+
			"(或都留空=沿用自签叶),当前 cert_file=%q key_file=%q", c.TLS.CertFile, c.TLS.KeyFile)
	}

	// 邮件与验证码(Task 2A,对齐 PARAMS「邮件与验证码」)。
	c.Mail.Provider = strings.ToLower(strings.TrimSpace(c.Mail.Provider))
	switch c.Mail.Provider {
	case "", "smtp", "log":
	default:
		return fmt.Errorf("config: mail.provider %q 非法(仅支持 \"\"/\"smtp\"/\"log\")", c.Mail.Provider)
	}
	c.Mail.TLSMode = strings.ToLower(strings.TrimSpace(c.Mail.TLSMode))
	switch c.Mail.TLSMode {
	case "", "implicit", "starttls", "none":
	default:
		return fmt.Errorf("config: mail.tls_mode %q 非法(仅支持 \"\"/\"implicit\"/\"starttls\"/\"none\")", c.Mail.TLSMode)
	}
	if c.Mail.Timeout.Duration < 0 {
		return fmt.Errorf("config: mail.timeout=%v 非法(须 ≥0)", c.Mail.Timeout.Duration)
	}
	if c.Mail.CodeTTL.Duration < 0 {
		return fmt.Errorf("config: mail.code_ttl=%v 非法(须 ≥0)", c.Mail.CodeTTL.Duration)
	}
	if c.Mail.CodeCooldown.Duration < 0 {
		return fmt.Errorf("config: mail.code_cooldown=%v 非法(须 ≥0)", c.Mail.CodeCooldown.Duration)
	}
	if c.Mail.MaxAttempts < 0 {
		return fmt.Errorf("config: mail.max_attempts=%d 非法(须 ≥0)", c.Mail.MaxAttempts)
	}
	if c.Mail.DailyLimit < 0 {
		return fmt.Errorf("config: mail.daily_limit=%d 非法(须 ≥0,0=不限)", c.Mail.DailyLimit)
	}
	if c.Mail.DailySoftRatioPct < 0 || c.Mail.DailySoftRatioPct > 100 {
		return fmt.Errorf("config: mail.daily_soft_ratio_pct=%d 非法(须 0..100)", c.Mail.DailySoftRatioPct)
	}
	if c.Mail.PerEmailDailyLimit < 0 {
		return fmt.Errorf("config: mail.per_email_daily_limit=%d 非法(须 ≥0,0=不限)", c.Mail.PerEmailDailyLimit)
	}
	if c.Mail.PerInviteSendLimit < 0 {
		return fmt.Errorf("config: mail.per_invite_send_limit=%d 非法(须 ≥0,0=不限)", c.Mail.PerInviteSendLimit)
	}
	if c.Mail.Provider == "smtp" {
		if err := rejectHeaderControl("mail.host", c.Mail.Host); err != nil {
			return fmt.Errorf("config: %w", err)
		}
		c.Mail.Host = strings.TrimSpace(c.Mail.Host)
		if c.Mail.Host == "" {
			return fmt.Errorf("config: mail.provider=smtp 时 mail.host 必填")
		}
		if c.Mail.Port < 1 || c.Mail.Port > 65535 {
			return fmt.Errorf("config: mail.port=%d 非法(smtp 模式须为 1..65535;implicit 常用 465、starttls 常用 587)", c.Mail.Port)
		}
		if err := rejectHeaderControl("mail.from", c.Mail.From); err != nil {
			return fmt.Errorf("config: %w", err)
		}
		c.Mail.From = strings.TrimSpace(c.Mail.From)
		if c.Mail.From == "" {
			return fmt.Errorf("config: mail.provider=smtp 时 mail.from 必填")
		}
		if err := rejectHeaderControl("mail.from_name", c.Mail.FromName); err != nil {
			return fmt.Errorf("config: %w", err)
		}
		if c.Mail.TLSMode == "none" && !isLoopbackHost(c.Mail.Host) {
			return fmt.Errorf("config: mail.tls_mode=none 仅允许回环主机(127.0.0.1/localhost/::1),实际 %q", c.Mail.Host)
		}
	}
	if _, err := httpx.ParseTrustedProxies(c.TrustedProxies); err != nil {
		return fmt.Errorf("config: trusted_proxies 非法: %w", err)
	}
	if c.PublicURL != "" {
		u, err := validateBaseURL("public_url", c.PublicURL)
		if err != nil {
			return err
		}
		c.PublicURL = u
	}
	if c.ProxyPublicURL != "" {
		u, err := validateBaseURL("proxy_public_url", c.ProxyPublicURL)
		if err != nil {
			return err
		}
		c.ProxyPublicURL = u
	}
	if c.ProxyListenAddr != "" {
		if strings.ContainsAny(c.ProxyListenAddr, " \t\r\n\x00") {
			return fmt.Errorf("config: proxy_listen_addr 含非法空白或控制字符")
		}
	}
	if c.Push.CoalesceSeconds < 0 {
		return fmt.Errorf("config: push.coalesce_seconds=%d 非法(须 ≥0)", c.Push.CoalesceSeconds)
	}
	if c.Push.MaxFails < 0 {
		return fmt.Errorf("config: push.max_fails=%d 非法(须 ≥0)", c.Push.MaxFails)
	}
	if c.Push.TimeoutSeconds < 0 {
		return fmt.Errorf("config: push.timeout_seconds=%d 非法(须 ≥0)", c.Push.TimeoutSeconds)
	}
	if c.Push.Subject != "" {
		s := strings.TrimSpace(c.Push.Subject)
		u, uerr := url.Parse(s)
		if uerr != nil {
			return fmt.Errorf("config: push.subject 非法: %w", uerr)
		}
		switch {
		case strings.HasPrefix(s, "mailto:"):
			addr := strings.TrimPrefix(s, "mailto:")
			if addr == "" || !strings.Contains(addr, "@") || strings.HasPrefix(addr, "@") || strings.HasSuffix(addr, "@") {
				return fmt.Errorf("config: push.subject mailto 须含合法邮箱地址: %q", s)
			}
		case u.Scheme == "https" && u.Host != "":
		default:
			return fmt.Errorf("config: push.subject 须为 mailto:<addr> 或 https://<host>")
		}
		c.Push.Subject = s
	}
	// allowed_origins:校验并归一化为 scheme://host[:port](合法 Origin 无路径/
	// 查询/尾斜;大小写统一,避免逐字比较永不命中,F-08)。
	for i, raw := range c.AllowedOrigins {
		s := strings.TrimSpace(raw)
		if s == "*" {
			c.AllowedOrigins[i] = "*"
			continue
		}
		s = strings.TrimRight(s, "/")
		u, uerr := url.Parse(s)
		if uerr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
			u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return fmt.Errorf("config: allowed_origins[%d]=%q 非法(须为 http(s)://host[:port],不含路径/查询)", i, raw)
		}
		c.AllowedOrigins[i] = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	}
	if err := validateEmbeddedNode(&c.Node); err != nil {
		return err
	}
	return nil
}

// validateBaseURL 校验 http/https 基地址并规范化去掉尾随 '/'。
func validateBaseURL(name, raw string) (string, error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", fmt.Errorf("config: %s 含非法控制字符", name)
	}
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(s)
	if err != nil {
		return "", fmt.Errorf("config: %s 解析失败: %w", name, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("config: %s 仅支持 http/https,实际 %q", name, u.Scheme)
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("config: %s 非法(须含合法 host 且禁止 userinfo/query/fragment)", name)
	}
	return s, nil
}

// rejectHeaderControl 拒绝邮件头关键字段中的 CR/LF/NUL(防头注入)。
func rejectHeaderControl(name, s string) error {
	if strings.ContainsAny(s, "\r\n\x00") {
		return fmt.Errorf("%s 含非法控制字符(禁止 CR/LF/NUL)", name)
	}
	return nil
}

// isLoopbackHost 判定主机是否仅回环(域名 localhost 或回环 IP)。
func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}
