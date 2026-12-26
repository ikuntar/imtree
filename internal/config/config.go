// Package config:imtreed 配置结构与默认值。
// 取值严格对齐 docs/PARAMS.md(2026-10-12 拍板版);锚点写在字段注释上,
// 改默认值必须同步改 PARAMS.md,禁止实现期私改(PROTOCOL 头「文档先行」原则)。
package config

import (
	"encoding/json"
	"fmt"
	"time"
)

// Duration 包装 time.Duration:JSON 里写字符串("2h")或秒数(7200)均可,
// 避免默认 time.Duration 按纳序数字写配置的可读性灾难。
type Duration struct{ time.Duration }

// UnmarshalJSON 支持 `"7d"` 与 `604800`(秒)两种写法。
func (d *Duration) UnmarshalJSON(b []byte) error {
	s := string(b)
	if len(s) > 1 && s[0] == '"' {
		var str string
		if err := json.Unmarshal(b, &str); err != nil {
			return err
		}
		v, err := time.ParseDuration(str)
		if err != nil {
			return fmt.Errorf("时长字段解析失败 %q: %w", str, err)
		}
		d.Duration = v
		return nil
	}
	var sec float64
	if err := json.Unmarshal(b, &sec); err != nil {
		return err
	}
	d.Duration = time.Duration(sec * float64(time.Second))
	return nil
}

// Config 全量配置树;Load() 给出与 PARAMS.md 一致的默认值。
type Config struct {
	ListenAddr string `json:"listen_addr"`  // 监听绑定(Q7 拍板:默认 127.0.0.1:8443 仅回环,部署显式配置对外)
	FrameAddr  string `json:"frame_addr"`   // 帧 TCP 监听绑定(默认 127.0.0.1:8444 仅回环)
	NodeAddr   string `json:"node_addr"`    // 节点隧道 mTLS 监听绑定(默认 127.0.0.1:8445 仅回环)
	MaxConns   int    `json:"max_conns"`    // 并发连接上限(0=不限;新增 config 字段,需同步 PARAMS.md)
	PerIPConns int    `json:"per_ip_conns"` // 每远端 IP 连接上限(0=不限;需同步 PARAMS.md)

	// AllowedOrigins 浏览器跨域白名单(HTTP CORS 响应头 + WS 升级 Origin 校验)。
	// 空=不发任何 CORS 头,且 /ws 拒绝带 Origin 的浏览器升级(非浏览器客户端
	// 无 Origin 头,不受影响);支持单个元素 "*" 表示全放;桌面壳 WebView 的
	// Origin 形如 http://wails.localhost 或 wails://wails,需显式列入。
	AllowedOrigins []string `json:"allowed_origins"`
	// TrustedProxies 可信反向代理 IP/CIDR 白名单(默认空=不信任任何转发头)。
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	// PublicURL 主站外部基地址(用于生成 /s#ticket 分享链接,防 Host 头注入)。
	PublicURL string `json:"public_url,omitempty"`
	// ProxyPublicURL /proxy/ 隔离域外部基地址(如 https://proxy.example.com)。
	// 非空时主站拒绝直接核销浏览器临时代理 cookie,并仅在该 Host 提供 /proxy/ 与 /s/proxy。
	ProxyPublicURL string `json:"proxy_public_url,omitempty"`
	// ProxyListenAddr 可选独立 HTTPS 代理监听地址(仅挂载 /proxy/、/s/proxy 及临时核销/停止端点)。
	ProxyListenAddr string `json:"proxy_listen_addr,omitempty"`
	DataDir         string `json:"data_dir"`   // 数据根目录:imtree.db、blobs/、pki/、thumbs/ 均在其下
	SchemaDir      string   `json:"schema_dir"` // DDL 目录(db/schema.sql+schema_fts5.sql)
	WebDir         string   `json:"web_dir,omitempty"`
	Disk           Disk     `json:"disk"`       // PARAMS Q14 水位
	Files          Files    `json:"files"`      // PARAMS Q4/Q13/DESIGN §4
	Tokens         Tokens   `json:"tokens"`     // PARAMS「凭证与 PKI 节」/PROTOCOL §3
	Messages       Messages `json:"messages"`   // PARAMS Q12
	PKI            PKI      `json:"pki"`        // PARAMS「凭证与 PKI 节」
	DB             DB       `json:"db"`         // PARAMS Q8
	BWLimit        BWLimit  `json:"bw_limit"`   // PARAMS Q15 三层字节限速(节点档出口)
	Backup         Backup   `json:"backup"`     // PARAMS 运维节:定时冷备周期/保留份数
	TLS            TLS      `json:"tls"`        // 浏览器 HTTPS 口的外部证书(前端第三批 #10)
	Mail           Mail     `json:"mail"`       // 验证码/通知邮件发送(Task 2A)
	Push           Push     `json:"push"`       // 零成本 wake-only 离线推送
	Shutdown       Duration `json:"shutdown_timeout"`

	// Node 内置资源节点(同机模式;config.json "node" 节):imtreed 进程内起
	// noded.NodeCore,经本机 mTLS 节点口走标准协议注册/桥接;默认关闭。
	// 远程局域网主机仍用独立 imtree-node + node.json。
	Node EmbeddedNode `json:"node"`

	// NodeServiceBinds 节点侧「服务 → 绑定会话」配置(节点程序读,imtreed 不使用):
	// map[service_id]conv_id,如 {"node:webdav":"c-xxxx"}。命中的服务在 SVC_REG
	// 条目里带 v1.1 可选字段 bind_conv(该会话成员即可连接);缺省/空值=不绑会话,
	// 与 v1 行为完全一致。环境变量 IMTREE_SVC_BINDS(同形 JSON)可整体覆盖。
	// 仅影响节点进程装配(见 internal/noded),不进任何鉴权判定。
	NodeServiceBinds map[string]string `json:"node_service_binds,omitempty"`
}

// EmbeddedNode 内置资源节点配置(config.json "node" 节,默认关闭)。
//   - Enabled=true 时 imtreed 同进程起 noded.NodeCore:自动签发节点客户端证书,
//     经本机 node_addr 走 mTLS/标准隧道协议注册服务与共享目录;
//   - 节点身份=mTLS 节点证书(CN=id),不建用户账号;资源属主由 Owner 指定
//     真实账号(id 或用户名;留空=库内首个活跃 admin),落 services.registered_by /
//     shares.owner_id / nodes.owner_id(服务/共享跟随账号,不跟随节点);
//   - Services:service_id → 本地 host:port;WebDAV.Root 非空额外自动起内置
//     sharewebdav 并注册 node:webdav;
//   - SVCLan 按服务 opt-in 同局域网直传地址(不配=direct_hint=relay 走云端中继);
//   - Shares 声明共享目录元数据;SvcBinds 声明服务绑群(可空)。
type EmbeddedNode struct {
	Enabled  bool              `json:"enabled"`
	ID       string            `json:"id,omitempty"`
	Owner    string            `json:"owner,omitempty"`
	Services map[string]string `json:"services,omitempty"`
	SVCLan   map[string]string `json:"svc_lan_map,omitempty"`
	SvcBinds map[string]string `json:"svc_binds,omitempty"`
	Shares   []EmbeddedShare   `json:"shares,omitempty"`
	WebDAV   *EmbeddedWebDAV   `json:"webdav,omitempty"`
	// LanRelay 节点 LAN 转发入口(opt-in,§6.4):启用时独立 TLS 1.3 监听,
	// 经 SVC_REG.lan_relay 通告 advertise(证书由 imtreed 启动时签发)。
	LanRelay *EmbeddedLanRelay `json:"lan_relay,omitempty"`
}

// EmbeddedLanRelay 内置节点 LAN 转发入口配置(默认关闭)。
// Listen 为监听 host:port;Advertise 为通告给云端的 host:port(可省略:当
// Listen 主机明确非通配时推导为 listen,否则必填)。
type EmbeddedLanRelay struct {
	Enabled   bool   `json:"enabled"`
	Listen    string `json:"listen"`
	Advertise string `json:"advertise,omitempty"`
}

// EmbeddedShare 内置节点声明的一条共享目录元数据(实际文件访问由 WebDAV.Root 提供)。
type EmbeddedShare struct {
	Name     string `json:"name"`
	Path     string `json:"path,omitempty"`
	BindConv string `json:"bind_conv,omitempty"`
}

// EmbeddedWebDAV 内置共享目录 WebDAV 服务设置(零鉴权:访问控制在流平面)。
// 默认只绑回环;非回环绑定必须显式 AllowNonLoopback=true(与 imtree-node 同边界)。
type EmbeddedWebDAV struct {
	Root             string `json:"root"`
	Addr             string `json:"addr,omitempty"`
	ReadOnly         bool   `json:"read_only,omitempty"`
	AllowNonLoopback bool   `json:"allow_nonloopback,omitempty"`
}

// Disk —— PARAMS Q14 水位阈值:75 提示 / 85(或<4G)预测告警 /
// 90(或<2G)写满保护(云盘 initiate、WebDAV PUT/MKCOL/COPY/MOVE 预检 507,
// 审计降级,消息写入永不拒)/ 96(<1G)紧急回收+云盘只读横幅。
type Disk struct {
	WarnPercent       int   `json:"warn_percent"`         // 75:提示
	PredictAlertPct   int   `json:"predict_alert_pct"`    // 85:预测告警(avail 斜率 <48h)
	WriteProtectPct   int   `json:"write_protect_pct"`    // 90:写满保护
	EmergencyPct      int   `json:"emergency_pct"`        // 96:紧急回收
	FreeWarnBytes     int64 `json:"free_warn_bytes"`      // 4GiB(与 85% 并联触发)
	FreeProtectBytes  int64 `json:"free_protect_bytes"`   // 2GiB(与 90% 并联触发)
	FreeEmergencyByte int64 `json:"free_emergency_bytes"` // 1GiB(与 96% 并联触发)
}

// Files —— 单文件上限默认 100MB(DESIGN §4/§8,initiate 应用层校验);
// 硬顶 4GB(Q4:显式落盘触发之一「>4GB 引导」,超过直接拒收不分片绕行);
// 用户配额默认 2G/人(Q14「云盘≤12G(用户默认 2G/人)」);分片 8MB/片(Q4)。
type Files struct {
	MaxFileSizeBytes   int64    `json:"max_file_size_bytes"` // 100MB 默认上限
	HardCapBytes       int64    `json:"hard_cap_bytes"`      // 4GB 硬顶
	UserQuotaBytes     int64    `json:"user_quota_bytes"`    // 2GiB/人
	ChunkSizeBytes     int64    `json:"chunk_size_bytes"`    // 8MiB/片(PARAMS Q4)
	GCReadyGrace       Duration `json:"gc_ready_grace"`      // 48h:ready∧引用0 超此时长 GC(Q13);GC 实际读它(主)
	GCHoldDuration     Duration `json:"gc_hold_duration"`    // 720h=30 天 hold,对齐幂等窗(Q13);hold/expect_message 共用
	TombstoneRetention Duration `json:"tombstone_retention"` // 30 天删除墓碑期(Q13)

	// 需同步 PARAMS.md:以下三项由审计 E-5C 从代码硬编码收敛而来(原
	// handlers.go uploadGraceS、gc.go readyGraceS/gcTickS),默认值与收敛前逐字一致。
	// 0=用默认(装配/GC 侧回落),负值被 Validate 拒。
	//
	// PARAMS 锚点:§5.2/Q13「uploading 超 24h 未 complete → GC 回收」。
	UploadGraceHours int `json:"upload_grace_hours"`
	// PARAMS 锚点:§5.2/Q13「ready∧引用 0 超 48h → GC 回收」的整数小时写法。
	// 生效优先级:gc_ready_grace(时长写法,主)> 本字段;两者默认同为 48h。
	// 需同步 PARAMS.md。
	ReadyGraceHours int `json:"ready_grace_hours"`
	// PARAMS 锚点:§5.2 GC 扫描周期 1h(3600s)。需同步 PARAMS.md。
	GCTickSeconds int `json:"gc_tick_seconds"`
}

// Backup —— PARAMS 运维节:VACUUM INTO 冷备快照的调度与滚动保留。
// 由审计 E-5C 从 cmd/imtreed/main.go 硬编码(24h 周期 / Prune 保留 7 份)收敛而来,
// 默认值与收敛前逐字一致;0=用默认,负值被 Validate 拒。需同步 PARAMS.md。
type Backup struct {
	// PARAMS 锚点:冷备周期 24h 一档。需同步 PARAMS.md。
	EveryHours int `json:"every_hours"`
	// PARAMS 锚点:滚动保留 7 份(backup.Prune keep)。需同步 PARAMS.md。
	KeepCopies int `json:"keep_copies"`
}

// Tokens —— PARAMS「凭证与 PKI 参数」+ PROTOCOL §3.1/§3.2:
// L2 人用:access 2h + refresh 7d 滑动续期(累计 30 天强制重登);
// L1 一次性核销码 15min~2h;agent TTL≤1h;refresh 轮换即旧失效。
type Tokens struct {
	AccessTTL           Duration `json:"access_ttl"`            // 2h(§3.1)
	RefreshTTL          Duration `json:"refresh_ttl"`           // 7d 滑动(§3.1)
	RefreshForceRelogin Duration `json:"refresh_force_relogin"` // 30d 累计强制重登(§3.1)
	L1MinTTL            Duration `json:"l1_min_ttl"`            // 15min(L1 下限,§3.2)
	L1MaxTTL            Duration `json:"l1_max_ttl"`            // 2h(L1 上限,§3.2)
	AgentMaxTTL         Duration `json:"agent_max_ttl"`         // 1h(agent≤1h,Q11/§3.2)
	InviteTTL           Duration `json:"invite_ttl"`            // 7d(Q10)
	IdempotencyWindow   Duration `json:"idempotency_window"`    // 30d client_msg_id 幂等窗(§4.2)
	// RetractWindow 作者撤回窗口(G-14 拍板:120s)。管理员撤他人消息不受此限。
	// ≤0 视为用协议缺省(api.RetractWindowDefaultSecs),不在此处夹取。
	RetractWindow Duration `json:"retract_window"`
}

// Messages —— PARAMS Q12:body ≤4000 rune(超长拒收不拆分)、
// 附件 ≤8 项、整条消息落库 ≤64KB(ERR_MSG_TOO_LARGE,§4.3)。
type Messages struct {
	BodyMaxRunes   int `json:"body_max_runes"`
	AttachmentsMax int `json:"attachments_max"`
	TotalMaxBytes  int `json:"total_max_bytes"`
	SyncFastWindow int `json:"sync_fast_window"` // 200 条(Q16 快速档)
	SyncBatchSize  int `json:"sync_batch_size"`  // 500 条(Q16 全量档分批)
}

// PKI —— PARAMS「凭证与 PKI 节」/PROTOCOL §3.3:
// 根 CA=Ed25519、10 年、离线保存;叶证书 Ed25519、397 天、到期前 30 天换发;
// 客户端 pin 根 CA 的 SPKI SHA-256(非叶证书)。
type PKI struct {
	RootValidity     Duration `json:"root_validity"`      // 87600h=10 年
	LeafValidityDays int      `json:"leaf_validity_days"` // 397
	RenewBefore      Duration `json:"renew_before"`       // 720h=30 天自动换发窗
	TokenKeyOverlap  Duration `json:"token_key_overlap"`  // 双密钥重叠期:验签接受旧钥至旧过期
}

// BWLimit —— PARAMS Q15 三层字节限速的 L3 节点档参数(装配处传给 bwlimit.New)。
// NodeBulkBps = 节点出口速率上限(字节/秒)。PARAMS 要求 = 出口标称带宽 × 80%;
// 默认 10MB/s 仅为「100Mbps 出口」的示例值——上线前须按实际出口标称重算,
// 并同步 PARAMS.md(文档先行:改默认值先改 PARAMS;0 表示该档不限速)。
type BWLimit struct {
	NodeBulkBps int64 `json:"node_bulk_bps"`
}

// TLS —— 浏览器 HTTPS 口的外部证书(前端第三批 #10:ECS 用 Let's Encrypt
// IP 证书,shortlived 档约 6 天,须每 2–3 天换)。
//
// 作用域红线:仅 HTTP/WS 口(浏览器访问)。帧口 8444 与节点口 8445 恒用 pki
// 自产 CA 签的叶证书——原生端 pin 根 CA 的 SPKI,节点口还有 mTLS,换成公共
// 证书会直接断链。
//
// 两字段都空 = 不启用外部证书,沿用自签叶(与旧版行为完全一致);只配一个 =
// 启动报错(见 Validate)。文件变化后热加载,无需重启进程。
type TLS struct {
	CertFile string `json:"cert_file"` // 证书链 PEM(可含中间证书,叶在前)
	KeyFile  string `json:"key_file"`  // 私钥 PEM(PKCS#8 或 PKCS#1/EC)
}

// Mail —— 邮件发送配置(Task 2A,对齐 PARAMS「邮件与验证码」):
// Provider 为空且 Host 为空=未启用(邮箱验证码端点回 503);"log"=仅本地开发,
// 验证码写服务端日志;"smtp"=经标准库 net/smtp 发信。Password 推荐走
// IMTREE_SMTP_PASSWORD,避免明文落盘。
type Mail struct {
	Provider     string   `json:"provider"`      // ""(未启用) | "smtp" | "log"(仅本地开发)
	Host         string   `json:"host"`          // SMTP 主机
	Port         int      `json:"port"`          // SMTP 端口(默认 587/465 由 tls_mode 决定)
	TLSMode      string   `json:"tls_mode"`      // "" | "implicit" | "starttls" | "none"(仅回环)
	Username     string   `json:"username"`      // SMTP AUTH 用户名(可空)
	Password     string   `json:"password"`      // SMTP AUTH 密码(推荐走 IMTREE_SMTP_PASSWORD)
	From         string   `json:"from"`          // 发件人邮箱地址
	FromName     string   `json:"from_name"`     // 发件人展示名(可空,默认 "imtree")
	Timeout      Duration `json:"timeout"`       // 发信超时(默认 10s)
	CodeTTL      Duration `json:"code_ttl"`      // 验证码有效期(默认 10m)
	CodeCooldown Duration `json:"code_cooldown"` // 同邮箱同用途发码冷却(默认 60s)
	MaxAttempts  int      `json:"max_attempts"`  // 单码最大错误尝试次数(默认 5)

	DailyLimit         int   `json:"daily_limit"`                  // 全局每日发信上限(UTC, 默认 200, 0=不限)
	DailySoftRatioPct  int   `json:"daily_soft_ratio_pct"`         // 软阈值百分比(默认 80, 0=不软降级, 0..100)
	PerEmailDailyLimit int   `json:"per_email_daily_limit"`        // 单邮箱每日发信上限(默认 10, 0=不限)
	PerInviteSendLimit int   `json:"per_invite_send_limit"`        // 单未核销邀请码累计发码上限(默认 5, 0=不限)
	MXCheck            *bool `json:"mx_check,omitempty"`           // 发信前 DNS MX 预检(默认 true; 仅 smtp 生效)
	LoginCodeEnabled   *bool `json:"login_code_enabled,omitempty"` // 是否允许邮箱验证码登录(默认 true)
}

// MXCheckEnabled 返回是否启用发信前 DNS MX 预检(默认 true)。
func (m Mail) MXCheckEnabled() bool {
	if m.MXCheck == nil {
		return true
	}
	return *m.MXCheck
}

// AllowLoginCode 返回是否允许邮箱验证码登录(默认 true)。
func (m Mail) AllowLoginCode() bool {
	if m.LoginCodeEnabled == nil {
		return true
	}
	return *m.LoginCodeEnabled
}

// Push —— 零成本 wake-only 离线唤醒推送配置(Web Push / UnifiedPush / Webhook)。
type Push struct {
	Enabled                  bool     `json:"enabled"`
	Subject                  string   `json:"subject,omitempty"`
	AllowedHosts             []string `json:"allowed_hosts,omitempty"`
	AllowPrivateWebhookHosts bool     `json:"allow_private_webhook_hosts,omitempty"`
	CoalesceSeconds          int      `json:"coalesce_seconds,omitempty"`
	MaxFails                 int      `json:"max_fails,omitempty"`
	TimeoutSeconds           int      `json:"timeout_seconds,omitempty"`
}

// DB —— PARAMS Q8 PRAGMA 与应用侧运维参数。
type DB struct {
	Filename           string   `json:"filename"`                 // 相对 DataDir,默认 imtree.db
	JournalSizeLimit   int64    `json:"journal_size_limit_bytes"` // 64MiB
	BusyTimeoutMs      int      `json:"busy_timeout_ms"`          // 5000
	ReadPoolSize       int      `json:"read_pool_size"`           // 读连接池上限(写侧恒 1,Q8 单写串行化)
	CheckpointInterval Duration `json:"checkpoint_interval"`      // wal_checkpoint(TRUNCATE) 调度(凌晨),P1 占位
}

// ShutdownTimeout 返回优雅退出时限。
func (c *Config) ShutdownTimeout() time.Duration { return c.Shutdown.Duration }
