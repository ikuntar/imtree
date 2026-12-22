// ops.go:独立运维面(loopback 优先):健康/就绪、Prometheus 指标与可选 pprof。
//
// 与公开 HTTPS 业务口分离:--ops-listen/IMTREE_OPS_LISTEN 默认不开启;建议绑
// 127.0.0.1:6060 由 Prometheus/SSH 隧道抓取。/metrics 不带 secret;pprof 默认关闭,
// 开启后也只允许回环来源(即便运维面监听在非回环地址也拒绝其它 IP)。
package ops

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"

	"imtree/internal/backup"
)

// MailStats 邮件发送与配额指标快照。
type MailStats struct {
	Enabled           bool
	LoginCodeEnabled  bool
	DailyLimit        int64
	DailySoftRatioPct int
	DailySent         int64
	DailyFailed       int64
	SendOK            int64
	SendFail          int64
	QuotaBlocked      map[string]int64
	MXChecks          map[string]int64
}

// Deps 运维面依赖(全部只读;nil 回调在测试/最小装配下可用)。
type Deps struct {
	DataDir   string
	DBPath    string
	BackupDir string
	Ready     func(context.Context) error
	Now       func() time.Time
	StartedAt time.Time
	Pprof     bool
	MailStats func(context.Context) *MailStats
}

// Server 已启动的运维面监听。
type Server struct {
	Addr string
	srv  *http.Server
	ln   net.Listener
}

// Start 在 addr 上起运维面;addr 为空返回错误(调用方负责仅显式配置时调用)。
func Start(addr string, deps Deps) (*Server, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil, errors.New("ops: 缺少监听地址")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("ops: 监听 %s: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           NewHandler(deps),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Warn("运维面监听退出", "err", err)
		}
	}()
	return &Server{Addr: ln.Addr().String(), srv: srv, ln: ln}, nil
}

// Close 优雅关闭运维面。
func (s *Server) Close(ctx context.Context) error {
	if s == nil || s.srv == nil {
		return nil
	}
	return s.srv.Shutdown(ctx)
}

// NewHandler 构造运维面 handler(healthz/readyz/metrics,按需 pprof)。
func NewHandler(d Deps) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if readyErr(r.Context(), d) != nil {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":"not_ready"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(RenderMetrics(d)))
	})
	if d.Pprof {
		wrap := loopbackOnly
		mux.Handle("/debug/pprof/", wrap(http.HandlerFunc(pprof.Index)))
		mux.Handle("/debug/pprof/cmdline", wrap(http.HandlerFunc(pprof.Cmdline)))
		mux.Handle("/debug/pprof/profile", wrap(http.HandlerFunc(pprof.Profile)))
		mux.Handle("/debug/pprof/symbol", wrap(http.HandlerFunc(pprof.Symbol)))
		mux.Handle("/debug/pprof/trace", wrap(http.HandlerFunc(pprof.Trace)))
	}
	return mux
}

func loopbackOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil || !ip.IsLoopback() {
			http.Error(w, "pprof 只允许回环来源", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// readyErr 只读探活;错误内容不向运维面响应体泄露细节。
func readyErr(parent context.Context, d Deps) error {
	if d.Ready == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	return d.Ready(ctx)
}

func normTime(d Deps) (now, started time.Time) {
	nowFn := d.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now = nowFn()
	started = d.StartedAt
	if started.IsZero() {
		started = now
	}
	if now.Before(started) {
		now = started
	}
	return now, started
}

func metricFloat(name, help string, v float64) string {
	return fmt.Sprintf("# HELP %s %s\n# TYPE %s gauge\n%s %g\n", name, help, name, name, v)
}

func metricInt(name, help string, v int64) string {
	return fmt.Sprintf("# HELP %s %s\n# TYPE %s gauge\n%s %d\n", name, help, name, name, v)
}

func labelEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\"", `\"`, "\n", `\n`).Replace(s)
}

// RenderMetrics 生成 Prometheus text 指标。所有采集失败都静默降级为 0/跳过,
// 不能让监控抓取本身影响业务。
func RenderMetrics(d Deps) string {
	now, started := normTime(d)
	var b strings.Builder
	uptime := now.Sub(started).Seconds()
	if uptime < 0 {
		uptime = 0
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Fprintf(&b, "# HELP imtree_up 进程存活(运维面可响应)\n# TYPE imtree_up gauge\nimtree_up 1\n")
	fmt.Fprintf(&b, "# HELP imtree_uptime_seconds 运维面启动以来秒数\n# TYPE imtree_uptime_seconds gauge\nimtree_uptime_seconds %g\n", uptime)
	fmt.Fprintf(&b, "# HELP imtree_go_info Go 运行时版本\n# TYPE imtree_go_info gauge\nimtree_go_info{version=\"%s\"} 1\n", labelEscape(runtime.Version()))
	b.WriteString(metricInt("imtree_goroutines", "当前 goroutine 数", int64(runtime.NumGoroutine())))
	b.WriteString(metricInt("imtree_gomaxprocs", "GOMAXPROCS", int64(runtime.GOMAXPROCS(0))))
	b.WriteString(metricInt("imtree_heap_alloc_bytes", "Go 堆分配字节", int64(ms.HeapAlloc)))
	b.WriteString(metricInt("imtree_heap_sys_bytes", "Go 堆向系统申请字节", int64(ms.HeapSys)))
	b.WriteString(metricInt("imtree_rss_bytes", "进程 RSS(读 /proc/self/statm)", readRSS()))
	b.WriteString(metricInt("imtree_open_fds", "进程打开文件描述符数(读 /proc/self/fd)", readFDs()))

	b.WriteString("# HELP imtree_db_bytes SQLite 数据文件/ WAL/SHM 字节数\n# TYPE imtree_db_bytes gauge\n")
	for _, kind := range []struct {
		name string
		path string
	}{
		{"db", d.DBPath},
		{"wal", d.DBPath + "-wal"},
		{"shm", d.DBPath + "-shm"},
	} {
		var size int64
		if d.DBPath != "" {
			if fi, err := os.Stat(kind.path); err == nil {
				size = fi.Size()
			}
		}
		fmt.Fprintf(&b, "imtree_db_bytes{kind=\"%s\"} %d\n", kind.name, size)
	}
	if d.DataDir != "" {
		var fs syscall.Statfs_t
		if err := syscall.Statfs(d.DataDir, &fs); err == nil {
			total := uint64(fs.Blocks) * uint64(fs.Bsize)
			free := uint64(fs.Bavail) * uint64(fs.Bsize)
			usedPct := 0.0
			if total > 0 {
				usedPct = 100 * float64(total-free) / float64(total)
			}
			b.WriteString(metricInt("imtree_disk_total_bytes", "数据目录磁盘总字节", int64(total)))
			b.WriteString(metricInt("imtree_disk_free_bytes", "数据目录可用字节(非 root 可写)", int64(free)))
			b.WriteString(metricFloat("imtree_disk_used_percent", "数据目录磁盘使用率", usedPct))
		}
	}
	if d.BackupDir != "" {
		st := backup.Inspect(d.BackupDir)
		b.WriteString(metricInt("imtree_backup_snapshots", "冷备快照份数", int64(st.Snapshots)))
		b.WriteString(metricInt("imtree_backup_missing_manifests", "缺可用 manifest 的快照份数", int64(st.MissingManifests)))
		b.WriteString(metricInt("imtree_backup_latest_snapshot_timestamp_seconds", "最新冷备快照 mtime(Unix 秒)", st.LatestSnapshotUnix))
		b.WriteString(metricInt("imtree_backup_latest_manifest_timestamp_seconds", "最新冷备快照 manifest mtime(Unix 秒)", st.LatestManifestUnix))
		b.WriteString(metricInt("imtree_backup_latest_size_bytes", "最新冷备快照字节数", st.LatestSizeBytes))
	}
	ready := 0
	if readyErr(context.Background(), d) == nil {
		ready = 1
	}
	b.WriteString(metricInt("imtree_ready", "只读 DB 探测是否就绪", int64(ready)))
	if d.MailStats != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if ms := d.MailStats(ctx); ms != nil {
			enabled, loginEnabled := 0, 0
			if ms.Enabled {
				enabled = 1
			}
			if ms.LoginCodeEnabled {
				loginEnabled = 1
			}
			ratio := 0.0
			if ms.DailyLimit > 0 {
				ratio = float64(ms.DailySent) / float64(ms.DailyLimit)
			}
			softRatio := 0.0
			if ms.DailyLimit > 0 && ms.DailySoftRatioPct > 0 {
				softRatio = float64(ms.DailySoftRatioPct) / 100
			}
			b.WriteString(metricInt("imtree_mail_enabled", "是否启用邮件发送", int64(enabled)))
			b.WriteString(metricInt("imtree_mail_login_code_enabled", "是否启用邮箱验证码登录", int64(loginEnabled)))
			b.WriteString(metricInt("imtree_mail_daily_limit", "全局每日邮件发送上限(0=不限)", ms.DailyLimit))
			b.WriteString(metricInt("imtree_mail_daily_sent", "今日已成功发送邮件数", ms.DailySent))
			b.WriteString(metricInt("imtree_mail_daily_failed", "今日发送失败邮件数", ms.DailyFailed))
			b.WriteString(metricFloat("imtree_mail_daily_usage_ratio", "每日邮件额度使用率", ratio))
			b.WriteString(metricFloat("imtree_mail_daily_soft_ratio", "每日邮件软降级阈值比例(0=不启用)", softRatio))
			b.WriteString("# HELP imtree_mail_send_total 邮件发送次数\n# TYPE imtree_mail_send_total counter\n")
			fmt.Fprintf(&b, "imtree_mail_send_total{result=\"ok\"} %d\n", ms.SendOK)
			fmt.Fprintf(&b, "imtree_mail_send_total{result=\"fail\"} %d\n", ms.SendFail)
			b.WriteString("# HELP imtree_mail_quota_blocked_total 因配额被拦截的邮件发送次数\n# TYPE imtree_mail_quota_blocked_total counter\n")
			for _, reason := range []string{"daily_hard", "daily_soft", "per_email_daily", "per_invite"} {
				fmt.Fprintf(&b, "imtree_mail_quota_blocked_total{reason=\"%s\"} %d\n", reason, ms.QuotaBlocked[reason])
			}
			b.WriteString("# HELP imtree_mail_mx_check_total 收件域 MX 校验次数\n# TYPE imtree_mail_mx_check_total counter\n")
			for _, result := range []string{"ok", "rejected", "error", "skipped"} {
				fmt.Fprintf(&b, "imtree_mail_mx_check_total{result=\"%s\"} %d\n", result, ms.MXChecks[result])
			}
		}
	}
	return b.String()
}

func readRSS() int64 {
	raw, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 2 {
		return 0
	}
	var pages int64
	if _, err := fmt.Sscanf(fields[1], "%d", &pages); err != nil || pages < 0 {
		return 0
	}
	return pages * int64(os.Getpagesize())
}

func readFDs() int64 {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0
	}
	return int64(len(ents))
}
