// imtreed:imtree 单云节点守护进程入口。
// 生命周期:加载配置 → 打开 store → 初始化 PKI → 起 HTTP/WS 监听(占位)→ 优雅退出。
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"imtree/internal/adapters"
	"imtree/internal/adminapi"
	"imtree/internal/api"
	"imtree/internal/audit"
	"imtree/internal/auth"
	"imtree/internal/backup"
	"imtree/internal/bwlimit"
	"imtree/internal/config"
	"imtree/internal/files"
	"imtree/internal/httpx"
	"imtree/internal/mail"
	"imtree/internal/ops"
	"imtree/internal/pki"
	"imtree/internal/push"
	"imtree/internal/ratelimit"
	"imtree/internal/services"
	"imtree/internal/store"
	"imtree/internal/tlsx"
	"imtree/internal/transport"
	"imtree/internal/tunnel"
)

// overrideRule 环境变量覆盖限速档(形如 "100"=容量与速率同值;"0"/空=不覆盖;
// 配额可配规格,压测/多会话场景调大,生产默认表不动)。
func overrideRule(rules map[string]ratelimit.Rule, kind, v string) {
	if v == "" || v == "0" {
		return
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return
	}
	r := rules[kind]
	if r.Period <= 0 {
		r.Period = time.Minute
	}
	r.Cap, r.Per = float64(n), float64(n)
	rules[kind] = r
}

// pathGuard 穿越/畸形路径 404(L-3:ServeMux 对未清路径回 301/307 重定向,
// 语义混乱且可能绕外层鉴权;本闸在分发前拒 ".." 段与 "//",直接 404)。
func pathGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.Contains(p, "//") || strings.Contains(p, "/../") || strings.HasSuffix(p, "/..") || p == "/.." {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func main() {
	// 子命令前置路由:只认 `imtreed bootstrap`(离线自举首管理员,审计 H-1)。
	// 其余参数形态一律走原有守护进程启动路径(flag 解析不变,不破坏现有部署)。
	if len(os.Args) > 1 && os.Args[1] == "bootstrap" {
		if err := runBootstrap(os.Args[2:]); err != nil {
			slog.Error("imtreed bootstrap 失败", "err", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "doctor" {
		os.Exit(runDoctor(os.Args[2:]))
	}
	if err := run(); err != nil {
		slog.Error("imtreed 退出", "err", err)
		os.Exit(1)
	}
}

// serverTLS 组装**自签叶** TLS 基座(§1/§3.3):pki 自产 CA 签叶(Ed25519,叶钥随进程)。
// 客户端 pin 根 CA SPKI(DESIGN 加密裁决),故叶钥/叶证书可自由换发。
// 用途有两处:帧口/节点口**恒用**这份(原生端 pin 本 CA、节点口还有 mTLS);
// 浏览器 HTTPS 口在未配置外部证书(tls.cert_file/key_file)时也用它。
// TODO: 叶证书落盘+到期前 30 天自动换发(PKI 换发里程碑)。
func serverTLS(ca *pki.CA) (*tls.Config, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	extraDNS, extraIPs := parseExtraSANs(os.Getenv("IMTREE_TLS_SANS"))
	leafPEM, _, err := ca.IssueLeaf(pki.LeafRequest{
		CommonName: "imtree-" + host,
		DNSNames:   append([]string{"localhost", host}, extraDNS...),
		IPs:        append([]net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, extraIPs...),
		PublicKey:  pub,
		ServerOnly: true, // 审计 C2-F8:服务端叶仅 ServerAuth(客户端叶不可冒充)
	})
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13, // §1 钉死 TLS 1.3
		NextProtos:   []string{"h2", "http/1.1"},
	}, nil
}

// browserSelfSignedCert 生成浏览器 HTTPS 口专用自签叶(ECDSA P-256)。
// Chromium/Firefox/WebKit 当前都拒绝 Ed25519 证书(表现为 ERR_SSL_VERSION_OR_CIPHER_MISMATCH),
// 而原生帧口/节点口按协议固定 Ed25519 + pin 根 CA;故浏览器回退证书独立用 ECDSA,
// 不影响协议 PKI。未配置公网证书时浏览器点"继续访问"即可;生产用 tls.cert_file/key_file。
func browserSelfSignedCert(host string, extraDNS []string, extraIPs []net.IP) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("生成浏览器自签叶密钥: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("生成浏览器自签叶序列号: %w", err)
	}
	dns := append([]string{"localhost"}, host)
	dns = append(dns, extraDNS...)
	ips := append([]net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, extraIPs...)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"imtree"}, CommonName: "imtree-" + host},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(397 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("签发浏览器自签叶: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("编码浏览器自签叶私钥: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("装载浏览器自签叶: %w", err)
	}
	return cert, nil
}

// parseExtraSANs 解析 IMTREE_TLS_SANS(逗号分隔):IP 进 IPAddresses,其余进 DNSNames。
// 用于 IP/域名公网部署:自签叶默认只有 localhost/主机名/回环,不含公网 8.x IP,
// 否则即使客户端信任根 CA 也会因主机名不匹配失败。重复无害(去重见下)。
func parseExtraSANs(raw string) (dns []string, ips []net.IP) {
	seenDNS := map[string]bool{"localhost": true}
	seenIP := map[string]bool{"127.0.0.1": true, "::1": true}
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if ip := net.ParseIP(p); ip != nil {
			key := ip.String()
			if !seenIP[key] {
				seenIP[key] = true
				ips = append(ips, ip)
			}
			continue
		}
		if !seenDNS[p] {
			seenDNS[p] = true
			dns = append(dns, p)
		}
	}
	return dns, ips
}

func envTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func run() error {
	// ---- 0. 命令行与日志 ----
	configPath := flag.String("config", "", "配置文件路径(留空则用数据目录下 config.json 或默认值)")
	opsListen := flag.String("ops-listen", os.Getenv("IMTREE_OPS_LISTEN"), "运维面监听地址(默认关闭;建议 127.0.0.1:6060,提供 /healthz /readyz /metrics)")
	pprofEnable := flag.Bool("pprof", envTruthy(os.Getenv("IMTREE_PPROF")), "运维面开启 /debug/pprof/*(仅允许回环来源)")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	// ---- 1. 加载配置(PARAMS.md:水位/配额/TTL 等取值) ----
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	logger.Info("配置加载完成",
		"listen", cfg.ListenAddr,
		"dataDir", cfg.DataDir,
		"quota", cfg.Files.UserQuotaBytes)

	// SchemaDir 兜底:默认相对 "db"(部署约定=二进制旁);CWD 找不到时退到
	// 可执行文件同目录 db/(systemd/任意 cwd 下可跑)。bootstrap 子命令共用。
	resolveSchemaDir(cfg)

	// ctx 在收到退出信号后取消,驱动写队列与后台任务收敛
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// ---- 2. 打开 SQLite store(WAL + 单写队列;PRAGMA 见 PARAMS Q8) ----
	storeOpenStart := time.Now()
	db, err := store.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer db.Close()
	var migrationCount int
	if qerr := db.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&migrationCount); qerr != nil {
		logger.Warn("读迁移版本数失败", "err", qerr)
	}
	logger.Info("存储就绪",
		"open_ms", time.Since(storeOpenStart).Milliseconds(),
		"migrations", migrationCount,
		"db", filepath.Join(cfg.DataDir, cfg.DB.Filename))

	// 邮件系统(验证码发送通道 + 动态配置/配额/统计):依赖 store 读取
	// system_settings 与发信日志,故在 store.Open 之后立即装配。
	secretBox, err := mail.LoadOrInitSecretBox(filepath.Join(cfg.DataDir, "pki", "settings.key"))
	if err != nil {
		return fmt.Errorf("初始化设置加密密钥: %w", err)
	}
	mailMgr, err := mail.NewManager(cfg.Mail, db, secretBox)
	if err != nil {
		return fmt.Errorf("邮件管理器初始化: %w", err)
	}
	if err := mailMgr.LoadFromDB(ctx); err != nil {
		return fmt.Errorf("加载 DB 邮件配置: %w", err)
	}
	v := mailMgr.View()
	logger.Info("邮件系统就绪",
		"source", v.Source,
		"enabled", v.Enabled,
		"provider", v.Provider,
		"login_code_enabled", v.LoginCodeEnabled,
		"password_decrypt_error", v.PasswordDecryptError)

	backupDir := filepath.Join(cfg.DataDir, "backups")
	var opsSrv *ops.Server
	if strings.TrimSpace(*opsListen) != "" {
		opsSrv, err = ops.Start(*opsListen, ops.Deps{
			DataDir:   cfg.DataDir,
			DBPath:    filepath.Join(cfg.DataDir, cfg.DB.Filename),
			BackupDir: backupDir,
			StartedAt: time.Now(),
			Pprof:     *pprofEnable,
			Ready: func(c context.Context) error {
				if e := db.ReadDB().PingContext(c); e != nil {
					return e
				}
				var one int
				return db.ReadDB().QueryRowContext(c, `SELECT 1`).Scan(&one)
			},
			MailStats: func(c context.Context) *ops.MailStats {
				now := time.Now().UTC()
				sent, failed, qerr := db.MailDailyCounts(c, now.Format("2006-01-02"), now.Unix())
				if qerr != nil {
					logger.Warn("采集邮件日统计失败", "err", qerr)
				}
				snap := mailMgr.MetricsSnapshot()
				return &ops.MailStats{
					Enabled:           snap.Enabled,
					LoginCodeEnabled:  snap.LoginCodeEnabled,
					DailyLimit:        int64(snap.DailyLimit),
					DailySoftRatioPct: snap.DailySoftRatioPct,
					DailySent:         sent,
					DailyFailed:       failed,
					SendOK:            snap.SendOK,
					SendFail:          snap.SendFail,
					QuotaBlocked:      snap.QuotaBlocked,
					MXChecks:          snap.MXChecks,
				}
			},
		})
		if err != nil {
			return err
		}
		logger.Info("运维面启动", "addr", opsSrv.Addr, "pprof", *pprofEnable)
	} else if *pprofEnable {
		logger.Warn("已设置 pprof 但未配置 --ops-listen/IMTREE_OPS_LISTEN,pprof 不可用")
	}

	// ---- 3. 首个管理员 bootstrap(一次性) ----
	// 冷启动死锁:注册只经邀请码,邀请只由管理员签发 —— 空库里没有任何管理员,
	// 系统无法进入。这里提供一次性引导:仅当 users 为空且配置了两个环境变量时
	// 建出首个 admin;库非空则完全忽略(不会覆盖/重置任何账号)。
	if err := bootstrapFirstAdmin(ctx, db, logger); err != nil {
		return err
	}

	// ---- 3. 初始化 PKI(根 CA 离线加载,叶证书 397 天,见 PARAMS PKI 节) ----
	ca, err := pki.LoadOrInit(cfg)
	if err != nil {
		return err
	}
	logger.Info("PKI 就绪", "rootFingerprint", ca.RootFingerprint())

	// ---- 3.5 鉴权/会话/云盘服务装配(adapters 接线,全链路进网) ----
	overlap := cfg.PKI.TokenKeyOverlap.Duration
	if overlap <= 0 {
		overlap = 24 * time.Hour // 双密钥重叠窗(PARAMS「凭证与 PKI」)
	}
	ring, err := pki.LoadOrInitKeyRing(filepath.Join(cfg.DataDir, "pki", "token_keys.json"), overlap)
	if err != nil {
		return err
	}
	authSvc := auth.NewService(db, cfg, ring.Sign, ring.Verify)
	if err := authSvc.Init(ctx); err != nil {
		return err
	}
	authAdapter := adapters.NewAuthAdapter(authSvc, db)
	authAdapter.AllowEmailLogin = mailMgr.LoginCodeEnabled
	apiSrv := api.NewServer(adapters.NewStoreAdapter(db), authAdapter)
	// H-6 TV-07:refresh 重用触发全会话吊销时同步踢掉在线帧会话
	startedAt := time.Now()
	authSvc.SetUserKicker(apiSrv.Registry())
	authSvc.SetPushCleaner(db)
	// 接口类型 nil = 未启用(不要用 *push.Dispatcher nil 传接口,typed-nil 会让
	// h.pushDisp != nil 恒真,C-11)。
	var pushDisp adminapi.PushDispatcher
	if cfg.Push.Enabled {
		vapidPath := filepath.Join(cfg.DataDir, "pki", "vapid.key")
		vk, verr := push.LoadOrGenerateVAPID(vapidPath, cfg.Push.Subject)
		if verr != nil {
			return fmt.Errorf("初始化 VAPID 密钥: %w", verr)
		}
		d := push.NewDispatcher(db, vk, push.Config{
			Coalesce: time.Duration(max(1, cfg.Push.CoalesceSeconds)) * time.Second,
			MaxFails: max(1, cfg.Push.MaxFails),
			SSRF: push.SSRFOptions{
				Timeout:           time.Duration(max(1, cfg.Push.TimeoutSeconds)) * time.Second,
				AllowedHosts:      cfg.Push.AllowedHosts,
				AllowPrivateHosts: cfg.Push.AllowPrivateWebhookHosts,
			},
		})
		defer d.Close()
		apiSrv.SetPushNotifier(d)
		pushDisp = d
		logger.Info("离线唤醒推送已启用", "vapid_key", vapidPath)
	}
	// M-5:附件上限读配置(config.Messages.AttachmentsMax,缺省 8),不在 api 层硬编码。
	apiSrv.SetAttachmentsMax(cfg.Messages.AttachmentsMax)
	apiSrv.SetRetractWindow(int64(cfg.Tokens.RetractWindow.Duration / time.Second)) // G-14:作者撤回窗口
	filesH, err := files.NewHandler(cfg, db)
	if err != nil {
		return err
	}
	// 后台任务纳管:GC 与定时冷备均随 ctx 收敛;关停时经 bgWG 同步等待,
	// 保证 db.Close() 不与它们并发(见第 5 节同步屏障)。
	var bgWG sync.WaitGroup
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		// GC 扫描周期读 config(Files.GCTickSeconds,默认 3600s;E-5C 前为包内常量)。
		files.NewGCer(filesH, time.Duration(cfg.Files.GCTickSeconds)*time.Second).Run(ctx)
	}()

	// 横切装配:限速器(分项令牌桶,档位可配)+审计哈希链(nil 语义的对立面)
	rules := ratelimit.DefaultRules()
	overrideRule(rules, ratelimit.KindConn, os.Getenv("IMTREE_LIMIT_CONN"))
	overrideRule(rules, ratelimit.KindMsg, os.Getenv("IMTREE_LIMIT_MSG"))
	overrideRule(rules, ratelimit.KindLogin, os.Getenv("IMTREE_LIMIT_LOGIN"))
	overrideRule(rules, ratelimit.KindHTTP, os.Getenv("IMTREE_LIMIT_HTTP"))
	overrideRule(rules, ratelimit.KindEmailCode, os.Getenv("IMTREE_LIMIT_EMAIL_CODE"))
	overrideRule(rules, ratelimit.KindEmailCodeIP, os.Getenv("IMTREE_LIMIT_EMAIL_CODE_IP"))
	lim := ratelimit.New(rules)
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				lim.Recycle()
			}
		}
	}()
	auditor, err := audit.New(audit.NewSQLStoreWithReader(db.RawDB(), db.ReadDB()))
	if err != nil {
		return err
	}
	apiSrv.SetLimiter(lim)
	apiSrv.SetAudit(auditor)
	filesH.SetLimiter(lim)
	filesH.SetAudit(auditor)
	// 红线①:HTTP 数据面 Bearer L2 token 验证(失败 fail-closed 401)
	filesH.SetTokenVerifier(func(tok string) (string, error) {
		cl, err := authSvc.VerifyAccess(context.Background(), tok)
		if err != nil {
			return "", err
		}
		return strings.TrimPrefix(cl.Sub, "user:"), nil
	})
	// 流经平面装配(服务注册表+STREAM 路由;哑管道,§6.2)
	svcReg := services.NewRegistry()
	apiSrv.SetServices(svcReg)
	apiSrv.SetStreams(api.NewStreamRouter())
	apiSrv.SetTempShares(db) // 临时转发会话缓存（访客不写 grants）
	apiSrv.SetRequireNodeMTLS(true)
	// Q15 三层字节限速:单流 1MB/s、用户 2MB/s 取 bwlimit 默认;节点档(L3)速率
	// 改读配置 cfg.BWLimit.NodeBulkBps(= 出口标称 × 80%,PARAMS Q15),不再用包内
	// 10MB/s 占位。第 4 参 burst 用拍板值 64KiB——此前传 0 会回落到「各档速率值」
	// (L1 档即 1MB),与 PARAMS 不符。
	ps, pu, _ := bwlimit.DefaultQ15()
	const bwBurst = 64 << 10 // 统一突发上限 64KiB(PARAMS Q15 拍板值)
	apiSrv.SetBWLimit(bwlimit.New(ps, pu, cfg.BWLimit.NodeBulkBps, bwBurst))
	// 定期清理过期凭证行(D-3:issued_tokens 保留 30 天防 TV-07 重放误放行,l1_codes 保留 7 天)
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, _, perr := db.PruneExpired(ctx, time.Now().Unix()); perr != nil && !errors.Is(perr, context.Canceled) {
					logger.Warn("过期凭证清理失败", "err", perr)
				}
			}
		}
	}()
	// 定时冷备:VACUUM INTO 快照,滚动保留 cfg.Backup.KeepCopies 份(默认 7),
	// 周期 cfg.Backup.EveryHours(默认 24h)。两者 E-5C 前硬编码在 main,现读 config
	// (0=用默认,负值 Validate 已拒)。
	// VACUUM 走独立只读连接,不占业务 writer;manifest/integrity 由单独 worker
	// 异步处理,避免 1.6GB 备份的完整性校验拖住 AUTH/消息(2026-12-14 实测)。
	manifestCh := make(chan string, 8)
	processManifest := func(p string) {
		if _, serr := os.Stat(p); serr != nil {
			return // 已被 Prune 或人工清理
		}
		if backup.ManifestUsable(p) {
			return
		}
		started := time.Now()
		logger.Info("manifest 开始", "path", p)
		m, merr := backup.BuildManifest(p)
		if merr != nil {
			logger.Warn("manifest 生成失败", "path", p, "err", merr)
			return
		}
		if werr := backup.WriteManifest(p+".manifest.json", m); werr != nil {
			logger.Warn("manifest 写入失败", "path", p, "err", werr)
			return
		}
		logger.Info("manifest 完成", "path", p, "elapsed_ms", time.Since(started).Milliseconds())
	}
	// manifest worker:启动先补扫历史缺清单快照(含进程曾异常退出留下的),
	// 之后每 10 分钟补扫一次;关停时先排空队列再从 bgWG 退出。
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		scanPending := func() {
			for _, p := range backup.MissingManifests(backupDir) {
				processManifest(p)
			}
		}
		scanPending()
		retry := time.NewTicker(10 * time.Minute)
		defer retry.Stop()
		for {
			select {
			case p := <-manifestCh:
				processManifest(p)
			case <-retry.C:
				scanPending()
			case <-ctx.Done():
				for {
					select {
					case p := <-manifestCh:
						processManifest(p)
					default:
						return
					}
				}
			}
		}
	}()
	// 经 bgWG 纳管,关停时同 GC 一起被同步等待。
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		if backup.CleanupPartials(backupDir) > 0 {
			logger.Warn("已清理上次遗留的临时快照", "dir", backupDir)
		}
		dest := backupDir
		every := time.Duration(cfg.Backup.EveryHours) * time.Hour
		if every <= 0 {
			every = 24 * time.Hour // PARAMS 默认 24h 一档
		}
		keep := cfg.Backup.KeepCopies
		if keep <= 0 {
			keep = 7 // PARAMS 默认保留 7 份
		}
		run := func() {
			ro, err := db.OpenReadOnly()
			if err != nil {
				logger.Warn("冷备只读连接失败", "err", err)
				return
			}
			exec := func(c context.Context, q string, args ...any) error {
				_, e := ro.ExecContext(c, q, args...)
				return e
			}
			p, err := backup.Do(ctx, exec, dest, time.Now())
			_ = ro.Close()
			if err != nil {
				logger.Warn("备份失败", "err", err)
				return
			}
			n, _ := backup.Prune(dest, keep)
			logger.Info("备份完成", "path", p, "pruned", n)
			// manifest 是旁路对账件,不阻塞备份 goroutine;队列满时跳过本轮,
			// 下一轮会生成最新快照的 manifest。
			select {
			case manifestCh <- p:
			default:
				logger.Warn("manifest 队列满,10 分钟补扫会处理", "path", p)
			}
		}
		run() // 启动即首备
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				run()
			}
		}
	}()

	// 磁盘水位监控(Q14):每 5min 采样,按 75/85/90/96 分档记日志。≥90% 置云盘
	// 写保护、≥96% 置只读(initiate/putChunk 的 storageCheck 读该共享原子标志)。
	// 经 bgWG 纳管,关停随 ctx 收敛。「消息写入永不拒」不受本路径影响。
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		filesH.RunDiskMonitor(ctx)
	}()

	// 审计轮转(Q9):每日一次热层轮转(热 180 天,归档 1 年;Rotate 幂等且自记
	// rotate 事件)。经 bgWG 纳管,失败只记日志不退出(下轮重试)。
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := auditor.Rotate(); err != nil {
					logger.Warn("审计轮转失败", "err", err)
				} else if n > 0 {
					logger.Info("审计轮转完成", "removed", n)
				}
			}
		}
	}()

	// WAL 运维(Q8):每日 wal_checkpoint(TRUNCATE)、每周 integrity_check。
	// 经 bgWG 纳管,失败只记日志不退出(下轮重试;退出路径 store.Close 另有兜底 checkpoint)。
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		cp := time.NewTicker(24 * time.Hour)
		defer cp.Stop()
		ic := time.NewTicker(7 * 24 * time.Hour)
		defer ic.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-cp.C:
				if err := db.Checkpoint(); err != nil {
					logger.Warn("WAL checkpoint 失败", "err", err)
				}
			case <-ic.C:
				if err := db.IntegrityCheck("integrity_check"); err != nil {
					logger.Warn("integrity_check 失败", "err", err)
				}
			}
		}
	}()

	// ---- 4. HTTP/WS/TCP 监听(含 §5.2 网页七层代理挂载)----
	// §5.2 网页 HTTP 七层代理:/proxy/<service_id>/<path> → 服务流(DATA 通道)
	// → 隧道后的服务。鉴权=Bearer L2(VerifyAccess,失败 fail-closed 401);
	// 连接授权与 STREAM_OPEN 共用 canConnect(owner/grant/成员),拒绝与不存在
	// 同码同体 404;响应流式透传,每请求一条流(不池化)。
	httpProxy := api.NewHTTPProxy(apiSrv)
	httpProxy.SetTokenVerifier(func(tok string) (string, error) {
		cl, err := authSvc.VerifyAccess(context.Background(), tok)
		if err != nil {
			return "", err
		}
		return cl.Sub, nil // 已是 "user:<id>" principal(与 services.Entry.Owner 同形态)
	})
	httpProxy.SetLimiter(lim) // 补线:/proxy/ 请求按操作者限速(KindHTTP)
	// 自签叶 TLS 基座:**帧口与节点口恒用**此份(pki 自产 CA 签叶,原生端 pin
	// 根 CA 的 SPKI,节点口还在此之上开 mTLS)。
	tlsCfg, err := serverTLS(ca)
	if err != nil {
		return err
	}
	// 浏览器 HTTPS 口:配了外部证书(Let's Encrypt IP 证书,前端第三批 #10)就用
	// 外部证书 + 热加载,未配置则与旧版完全一致(自签叶)。从基线 Clone 后再改,
	// 保证外部证书绝不会随 nodeTLS := tlsCfg.Clone() 泄漏到帧口/节点口。
	webTLS := tlsCfg.Clone()
	if cfg.TLS.CertFile != "" || cfg.TLS.KeyFile != "" {
		reloader, err := tlsx.NewReloader(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		if err != nil {
			return err // fail fast:配错证书不静默回落自签(否则浏览器告警而运维不知)
		}
		webTLS.Certificates = nil // 只走 GetCertificate,避免自签叶被优先选中
		webTLS.GetCertificate = reloader.GetCertificate
		logger.Info("HTTPS 口使用外部证书",
			"cert", cfg.TLS.CertFile, "key", cfg.TLS.KeyFile, "fingerprint", reloader.Fingerprint())
	} else {
		// 浏览器引擎拒绝 Ed25519 证书→浏览器口单独用 ECDSA P-256 自签叶;
		// 帧口/节点口仍用 tlsCfg(Ed25519+根 CA pin),协议 PKI 不变。
		extraDNS, extraIPs := parseExtraSANs(os.Getenv("IMTREE_TLS_SANS"))
		hostName, _ := os.Hostname()
		browserCert, berr := browserSelfSignedCert(hostName, extraDNS, extraIPs)
		if berr != nil {
			return berr
		}
		webTLS.Certificates = []tls.Certificate{browserCert}
	}
	trustedProxies, err := httpx.ParseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return err
	}
	var proxyHost string
	if cfg.ProxyPublicURL != "" {
		pu, perr := url.Parse(cfg.ProxyPublicURL)
		if perr != nil || pu.Host == "" {
			return fmt.Errorf("config: proxy_public_url 非法: %q", cfg.ProxyPublicURL)
		}
		proxyHost = pu.Host
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	filesH.Register(mux) // 云盘数据面(/files,PROTOCOL §5)
	if proxyHost != "" {
		httpProxy.SetIsolatedOrigin(true)
		mux.Handle("/proxy/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, http.StatusText(http.StatusMisdirectedRequest), http.StatusMisdirectedRequest)
		}))
	} else {
		httpProxy.SetIsolatedOrigin(false)
		mux.Handle("/proxy/", httpProxy.Handler()) // 同源模式:强制 sandbox CSP
	}
	wsSrv := transport.NewWSServer(apiSrv) // WS 帧通道(/ws,PROTOCOL §2.1)
	wsSrv.SetLimiter(lim)
	wsSrv.SetConnLimits(cfg.MaxConns, cfg.PerIPConns) // 并发连接上限(config 拍板)
	wsSrv.SetOrigins(cfg.AllowedOrigins)              // 浏览器 Origin 白名单(空=严格同源)
	wsSrv.SetPublicURL(cfg.PublicURL)
	wsSrv.SetTrustedProxies(trustedProxies)
	mux.Handle("/ws", wsSrv.Handler())
	// 管理/口令 REST(L1/建号/邀请/账号自助/grants,§8/§3.5)。
	// grants 资源属主查询=服务注册表 Entry.Owner;授权持久面=store.DB。
	adminOpts := []adminapi.Option{
		adminapi.WithServiceOwnerLookup(func(resource string) (string, bool) {
			sid := strings.TrimPrefix(resource, "svc:")
			if ent, ok := svcReg.Lookup(sid); ok {
				return ent.Owner, true
			}
			owner, found, err := db.ServiceOwner(context.Background(), sid)
			if err != nil || !found || owner == "" {
				return "", false
			}
			return "user:" + owner, true
		}),
		adminapi.WithGrants(db),
		adminapi.WithServiceRegistry(svcReg), // G-5:/v1/services 的在线态/LAN 提示/属主真相源(活表)
		// 应用内嵌节点自助注册(2026-12-24):store 持久面 + 现有 CA + 节点踢线收尾。
		adminapi.WithNodeEnroll(db, ca, apiSrv),
		adminapi.WithStorageLimits(adminapi.StorageLimits{ // 第三批 #3:GET /v1/me 下发云盘额度
			MaxFileBytes: cfg.Files.MaxFileSizeBytes,
			HardCapBytes: cfg.Files.HardCapBytes,
			DefaultQuota: cfg.Files.UserQuotaBytes,
		}),
		adminapi.WithSessionKicker(apiSrv.Registry()), // 管理端停用/踢线立即断连(§3.4)
		adminapi.WithAudit(auditor),                   // Q9:管理面操作落审计 + GET /v1/admin/audit 查询面
		adminapi.WithLimiter(lim),                     // 补线:/v1/* 端点防刷(KindHTTP,按操作者)
		adminapi.WithTrustedProxies(trustedProxies),   // 可信反代白名单(空=不信任转发头)
		adminapi.WithMailManager(mailMgr),             // 邮件管理器(动态配置/发信/统计)
		adminapi.WithMailSendLog(db),                  // 发信日志(日统计/列表)
		adminapi.WithTempShareStore(db),
		adminapi.WithTempAgentIssuer(authSvc),
		adminapi.WithTempShareCloser(apiSrv),
		adminapi.WithPush(pushDisp, cfg.Push),
		adminapi.WithOverviewProviders(apiSrv.Registry().OnlineStats, func() any { return filesH.DiskState() }, backupDir, startedAt),
	}
	if cfg.PublicURL != "" {
		pubURL := cfg.PublicURL
		adminOpts = append(adminOpts, adminapi.WithTempPublicURL(func(*http.Request) string { return pubURL }))
	}
	if cfg.ProxyPublicURL != "" {
		adminOpts = append(adminOpts, adminapi.WithTempProxyURL(cfg.ProxyPublicURL))
	}
	adminH := adminapi.NewHandler(authSvc, db, adminOpts...)
	mux.Handle("/v1/", adminH)
	mux.HandleFunc("GET /s", adminH.LandingPage)         // 临时分享落地页(服务器地址 /s#ticket)
	mux.HandleFunc("GET /qr", adminH.QRLoginLandingPage) // 扫码登录落地页(/qr#request_id)
	if cfg.WebDir != "" {
		if st, serr := os.Stat(cfg.WebDir); serr != nil || !st.IsDir() {
			return fmt.Errorf("config: web_dir %q 不存在或不是目录: %v", cfg.WebDir, serr)
		}
		mux.Handle("/", newWebStaticHandler(cfg.WebDir)) // 仅主 mux 托管 SPA,绝不挂 proxyMux
		logger.Info("托管静态前端产物", "web_dir", cfg.WebDir)
	}
	var proxyMux *http.ServeMux
	if proxyHost != "" || cfg.ProxyListenAddr != "" {
		proxyMux = http.NewServeMux()
		proxyMux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		})
		proxyMux.Handle("/proxy/", httpProxy.Handler())
		proxyMux.HandleFunc("GET /s/proxy", adminH.ProxyLandingPage)
		proxyMux.HandleFunc("POST /v1/temp-shares/redeem", adminH.ServeHTTP)
		proxyMux.HandleFunc("POST /v1/temp-shares/{id}/stop", adminH.ServeHTTP)
	}
	if proxyHost != "" {
		mux.HandleFunc("GET /s/proxy", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, http.StatusText(http.StatusMisdirectedRequest), http.StatusMisdirectedRequest)
		})
	}

	mainHandler := httpx.CORS(cfg.AllowedOrigins, pathGuard(mux))
	if proxyHost != "" {
		isolatedHandler := pathGuard(proxyMux)
		baseMain := mainHandler
		mainHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.EqualFold(r.Host, proxyHost) {
				isolatedHandler.ServeHTTP(w, r)
				return
			}
			baseMain.ServeHTTP(w, r)
		})
	}

	// 超时策略(审计 L-4):此前只有 ReadHeaderTimeout,慢速 body/坏客户端可长期
	// 占用连接与 goroutine。ReadTimeout 覆盖「头+body」总读取时长(客户端上传
	// 8MiB 分片/JSON 体足够);WriteTimeout 必须兼容 /proxy/ 与 /files 下载的
	// 流式响应——正常长流(视频/大文件)可能持续数分钟,故给 300s 大值而非按
	// 小请求收紧;超过 300s 的长流由客户端重连/205 续传兜底。IdleTimeout 管
	// keep-alive 空转。若后续要「长流不受限」,应在 /proxy/ 与下载 handler 内用
	// http.NewResponseController 按连接延长 deadline,而不是把全局 WriteTimeout
	// 设为 0(那等于放弃半开写保护)。
	// CORS 必须在 pathGuard 外层:OPTIONS 预检不带业务凭证,不能被路径闸拦。
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mainHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       120 * time.Second,
		WriteTimeout:      300 * time.Second,
		IdleTimeout:       120 * time.Second,
		TLSConfig:         webTLS, // 浏览器口:外部证书(已配置时)或自签叶
	}

	errCh := make(chan error, 3)
	go func() {
		logger.Info("HTTP 监听启动(TLS)", "addr", cfg.ListenAddr)
		if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	var proxySrv *http.Server
	if cfg.ProxyListenAddr != "" {
		proxySrv = &http.Server{
			Addr:              cfg.ProxyListenAddr,
			Handler:           pathGuard(proxyMux),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       120 * time.Second,
			WriteTimeout:      300 * time.Second,
			IdleTimeout:       120 * time.Second,
			TLSConfig:         webTLS,
		}
		go func() {
			logger.Info("隔离代理 HTTPS 监听启动", "addr", cfg.ProxyListenAddr)
			if err := proxySrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	// 帧会话 TCP 监听(PROTOCOL §1;默认 127.0.0.1:8444,config/IMTREE_FRAME_ADDR 覆盖)
	frameAddr := cfg.FrameAddr
	tcpSrv := transport.NewTCPServer(apiSrv)
	tcpSrv.SetLimiter(lim)                             // 连接限速(KindConn,远端 IP)
	tcpSrv.SetConnLimits(cfg.MaxConns, cfg.PerIPConns) // 并发连接上限(config 拍板)
	if err := tcpSrv.Listen(frameAddr, tlsCfg); err != nil {
		return err
	}
	go func() {
		logger.Info("帧 TCP 监听启动", "addr", frameAddr)
		if err := tcpSrv.Serve(); err != nil {
			errCh <- err
		}
	}()

	// 节点隧道监听(PROTOCOL §6;默认 127.0.0.1:8445,config/IMTREE_NODE_ADDR 覆盖):
	// TLS 接入→yamux 会话→控制流跑标准帧会话(node=agent 身份,哑管道)。
	//
	// 安全红线三:节点口单独克隆一份 tls.Config 开 mTLS——
	// ClientAuth=RequireAndVerifyClientCert + ClientCAs=自家根池,节点必须出示
	// 本 CA 签的客户端叶(EKU ClientAuth)才能完成握手;口令(AUTH password)
	// 降为第二因子。HTTP/帧口不受影响,仍纯服务端证书。
	nodeAddr := cfg.NodeAddr
	nodeTLS := tlsCfg.Clone()
	nodeTLS.ClientAuth = tls.RequireAndVerifyClientCert
	nodeTLS.ClientCAs = ca.RootCertPool()
	nodeLn, err := tls.Listen("tcp", nodeAddr, nodeTLS)
	if err != nil {
		return err
	}
	var (
		nodeMu      sync.Mutex
		nodeClosed  bool
		nodeActive  int
		nodeTunnels = map[*tunnel.Server]struct{}{}
		nodeWG      sync.WaitGroup
	)
	go func() {
		logger.Info("节点隧道监听启动", "addr", nodeAddr)
		for {
			conn, err := nodeLn.Accept()
			if err != nil {
				return // 监听关闭=优雅退出路径
			}
			ip := conn.RemoteAddr().String()
			if h, _, serr := net.SplitHostPort(ip); serr == nil {
				ip = h
			}
			if ok, _ := lim.Allow(ratelimit.KindConn, ip); !ok {
				_ = conn.Close()
				continue
			}
			nodeMu.Lock()
			if nodeClosed || (cfg.MaxConns > 0 && nodeActive >= cfg.MaxConns) {
				nodeMu.Unlock()
				_ = conn.Close()
				continue
			}
			nodeActive++
			nodeWG.Add(1)
			nodeMu.Unlock()

			go func(c net.Conn) {
				defer func() {
					nodeMu.Lock()
					nodeActive--
					nodeMu.Unlock()
					nodeWG.Done()
				}()
				tc, ok := c.(*tls.Conn)
				if !ok {
					_ = c.Close()
					return
				}
				hsCtx, hsCancel := context.WithTimeout(ctx, 10*time.Second)
				err := tc.HandshakeContext(hsCtx)
				hsCancel()
				if err != nil {
					logger.Warn("节点 TLS 握手失败", "nodeConn", c.RemoteAddr().String(), "err", err)
					_ = c.Close()
					return
				}
				st := tc.ConnectionState()
				if len(st.PeerCertificates) == 0 {
					_ = c.Close()
					return
				}
				cn := strings.TrimSpace(st.PeerCertificates[0].Subject.CommonName)
				if cn == "" {
					logger.Warn("节点证书缺少 CN,拒绝", "nodeConn", c.RemoteAddr().String())
					_ = c.Close()
					return
				}
				// 叶证书序列号(小写 hex)透传给节点会话:自助节点续期/吊销靠它校验当前证书
				// (PROTOCOL §3.3,2026-12-24);旧静态/内置节点不启用序列号白名单。
				certSerial := strings.ToLower(strings.TrimSpace(st.PeerCertificates[0].SerialNumber.Text(16)))
				ts, err := tunnel.NewServer(c, tunnel.DefaultConfig())
				if err != nil {
					logger.Warn("yamux 会话建立失败", "err", err)
					_ = c.Close()
					return
				}
				nodeMu.Lock()
				if nodeClosed {
					nodeMu.Unlock()
					_ = ts.Close()
					return
				}
				nodeTunnels[ts] = struct{}{}
				nodeMu.Unlock()
				defer func() {
					nodeMu.Lock()
					delete(nodeTunnels, ts)
					nodeMu.Unlock()
					_ = ts.Close()
				}()

				ctrlTimer := time.AfterFunc(10*time.Second, func() { _ = ts.Close() })
				ctrl, err := ts.Control() // 约定:首条流=控制流(应用协议帧)
				ctrlTimer.Stop()
				if err != nil {
					logger.Warn("取控制流失败", "cn", cn, "err", err)
					return
				}
				_ = apiSrv.ServeConn(api.WithVerifiedNodeCert(ctrl, cn, certSerial))
				logger.Info("节点隧道会话结束", "nodeConn", c.RemoteAddr().String(), "cn", cn)
			}(conn)
		}
	}()

	// 内置资源节点(config.node,可选):与云节点同进程的局域网资源节点。
	// 复用 internal/noded + sharewebdav,经本机 :8445 mTLS 走标准 SVC_REG 注册,
	// 不绕过隧道/注册表;节点监听就绪后才启动(避免启动瞬间退避重试)。
	var stopEmbeddedNode func()
	if cfg.Node.Enabled {
		en, eerr := startEmbeddedNode(ctx, cfg, db, ca, logger)
		if eerr != nil {
			return fmt.Errorf("启动内置资源节点: %w", eerr)
		}
		stopEmbeddedNode = en.Stop
		// 兜底:错误分支提前 return 时也先停内置节点再关 store(正常路径已显式停过,Stop 幂等).
		defer stopEmbeddedNode()
	}

	// ---- 5. 优雅退出:SIGINT/SIGTERM → 关 HTTP → 取消 ctx → 关 store ----
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		return err
	case sig := <-sigCh:
		logger.Info("收到退出信号", "signal", sig.String())
	}

	shutCtx, shutCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout())
	defer shutCancel()
	if stopEmbeddedNode != nil {
		stopEmbeddedNode() // 先停内置节点(取消隧道/WebDAV 并等待),避免关闭监听期间反复重连
	}
	_ = nodeLn.Close() // 停收新节点隧道
	nodeMu.Lock()
	nodeClosed = true
	liveTunnels := make([]*tunnel.Server, 0, len(nodeTunnels))
	for ts := range nodeTunnels {
		liveTunnels = append(liveTunnels, ts)
	}
	nodeMu.Unlock()
	for _, ts := range liveTunnels {
		_ = ts.Close()
	}
	_ = wsSrv.Shutdown()  // 掐 WS 在活连接并等会话收敛(http.Shutdown 不管 hijack)
	_ = tcpSrv.Shutdown() // 关帧 TCP 监听与在连
	if err := srv.Shutdown(shutCtx); err != nil {
		logger.Warn("HTTP 优雅关闭超时", "err", err)
	}
	if proxySrv != nil {
		if err := proxySrv.Shutdown(shutCtx); err != nil {
			logger.Warn("隔离代理 HTTP 优雅关闭超时", "err", err)
		}
	}
	if opsSrv != nil {
		opsCtx, opsCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer opsCancel()
		if err := opsSrv.Close(opsCtx); err != nil {
			logger.Warn("运维面关闭超时", "err", err)
		}
	}
	// 缩略图 worker 池必须先于 db.Close 停掉:Close 取消 ctx 并等 worker 退出,
	// 保证 store 收尾(checkpoint/关连接)时不再有文件副作用后台任务在跑。
	filesH.Close()

	// ---- 5.1 关停同步屏障(顺序显式,不依赖 defer 栈隐式排序)----
	// 停监听 → cancel()(驱动 GC/冷备随 ctx 收敛)→ 等后台任务退出(ShutdownTimeout
	// 内)→ db.Close()。确保 store 收尾(checkpoint/关连接)不与仍在跑的 GC/冷备并发。
	cancel()
	bgCtx, bgCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout())
	defer bgCancel()
	bgDone := make(chan struct{})
	go func() { bgWG.Wait(); nodeWG.Wait(); close(bgDone) }()
	select {
	case <-bgDone:
	case <-bgCtx.Done():
		logger.Warn("后台任务(GC/冷备)退出超时,继续关停 store")
	}
	// 等异步邮箱验证码发信收敛(10s 超时),再关 store/退出。
	adminH.WaitMail()
	if err := db.Close(); err != nil { // 显式关 store(同步屏障落地);defer 仅作错误路径兜底
		logger.Warn("store 关闭出错", "err", err)
	}
	logger.Info("imtreed 已退出")
	return nil
}

// resolveSchemaDir 定位 DDL 目录:cfg.SchemaDir 为空/无效(默认相对 CWD 的 "db")
// 时,退到可执行文件同目录的 db/。守护进程与 bootstrap 子命令共用同一判定,
// 避免「systemd/任意 cwd 下能启动却无法自举」的分裂行为。
func resolveSchemaDir(cfg *config.Config) {
	if _, err := os.Stat(filepath.Join(cfg.SchemaDir, "schema.sql")); err == nil {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	alt := filepath.Join(filepath.Dir(exe), "db")
	if _, err := os.Stat(filepath.Join(alt, "schema.sql")); err == nil {
		cfg.SchemaDir = alt
	}
}

// bootstrapFirstAdmin 空库首次启动建首个管理员。
//
//	IMTREE_BOOTSTRAP_ADMIN=admin  IMTREE_BOOTSTRAP_PASSWORD=<≥8 位>
//	IMTREE_BOOTSTRAP_EMAIL=<可选邮箱>
//
// 只认环境变量(不写进 config.json:口令不该落在可提交的文件里);建成功后
// 每次启动都会因"已有用户"而跳过,等价于自动失效。
func bootstrapFirstAdmin(ctx context.Context, db *store.DB, logger *slog.Logger) error {
	user := strings.TrimSpace(os.Getenv("IMTREE_BOOTSTRAP_ADMIN"))
	pass := os.Getenv("IMTREE_BOOTSTRAP_PASSWORD")
	var n int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return fmt.Errorf("bootstrap: 数用户: %w", err)
	}
	if n > 0 {
		if user != "" {
			logger.Info("已存在账号,bootstrap 环境变量被忽略(不会覆盖)")
		}
		return nil
	}
	if user == "" || pass == "" {
		logger.Warn("空库且未设置 IMTREE_BOOTSTRAP_ADMIN/PASSWORD:没有管理员将无法签发邀请码",
			"hint", "首次部署请设置这两个环境变量后启动一次")
		return nil
	}
	if err := auth.ValidateUsername(user); err != nil {
		return fmt.Errorf("bootstrap: IMTREE_BOOTSTRAP_ADMIN 非法: %w", err)
	}
	if len([]rune(pass)) < 8 {
		return fmt.Errorf("bootstrap: IMTREE_BOOTSTRAP_PASSWORD 至少 8 个字符")
	}
	var emailArg any
	if raw := strings.TrimSpace(os.Getenv("IMTREE_BOOTSTRAP_EMAIL")); raw != "" {
		normEmail, err := auth.NormalizeEmail(raw)
		if err != nil {
			return fmt.Errorf("bootstrap: IMTREE_BOOTSTRAP_EMAIL 非法: %w", err)
		}
		emailArg = normEmail
	}
	hash, err := auth.HashPassword(pass)
	if err != nil {
		return fmt.Errorf("bootstrap: 口令哈希: %w", err)
	}
	// 用户 id 用 16 字节随机 hex(与 adminapi 的 newID 同风格;auth 包的 newID 未导出)。
	rb := make([]byte, 16)
	if _, err := rand.Read(rb); err != nil {
		return fmt.Errorf("bootstrap: 生成 id: %w", err)
	}
	id := hex.EncodeToString(rb)
	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx,
			`INSERT INTO users(id,name,email,pass_hash,role,created_at) VALUES(?,?,?,?,'admin',?)`,
			id, user, emailArg, hash, time.Now().Unix())
		return e
	}); err != nil {
		return fmt.Errorf("bootstrap: 建首个管理员: %w", err)
	}
	logger.Info("已创建首个管理员(bootstrap)", "user", user, "user_id", id)
	return nil
}
