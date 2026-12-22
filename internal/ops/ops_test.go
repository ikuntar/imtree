// ops_test.go:运维面 health/ready/metrics/pprof 回归。
package ops

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"imtree/internal/backup"
)

func TestRenderMetrics(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	backupDir := filepath.Join(dir, "backups")
	dbPath := filepath.Join(dataDir, "imtree.db")
	_ = os.MkdirAll(dataDir, 0o700)
	_ = os.MkdirAll(backupDir, 0o700)
	_ = os.WriteFile(dbPath, []byte("db-bytes"), 0o600)
	_ = os.WriteFile(dbPath+"-wal", []byte("wal"), 0o600)
	snap := filepath.Join(backupDir, "imtree-20261217-000000.db")
	_ = os.WriteFile(snap, []byte("snapshot"), 0o600)
	m := &backup.Manifest{
		CreatedAt: "2026-12-17T00:00:00Z", SourceDB: snap,
		SHA256: strings.Repeat("b", 64), SizeBytes: 8, IntegrityOK: true,
		TableCounts: map[string]int64{"users": 1},
	}
	if err := backup.WriteManifest(snap+".manifest.json", m); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000100, 0)
	d := Deps{
		DataDir: dataDir, DBPath: dbPath, BackupDir: backupDir,
		Ready: func(context.Context) error { return nil },
		Now:   func() time.Time { return now }, StartedAt: now.Add(-42 * time.Second),
	}
	out := RenderMetrics(d)
	for _, want := range []string{
		"imtree_up 1",
		"imtree_uptime_seconds 42",
		"imtree_goroutines ",
		"imtree_rss_bytes ",
		"imtree_open_fds ",
		`imtree_db_bytes{kind="db"} 8`,
		`imtree_db_bytes{kind="wal"} 3`,
		`imtree_db_bytes{kind="shm"} 0`,
		"imtree_disk_used_percent ",
		"imtree_backup_snapshots 1",
		"imtree_backup_missing_manifests 0",
		"imtree_backup_latest_size_bytes 8",
		"imtree_ready 1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics 缺 %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "imtree_mail_enabled") {
		t.Errorf("未设 MailStats 不应输出 imtree_mail_enabled:\n%s", out)
	}
	d.Ready = func(context.Context) error { return errors.New("boom") }
	if got := RenderMetrics(d); !strings.Contains(got, "imtree_ready 0") {
		t.Fatalf("ready 失败应出 0:\n%s", got)
	}
}

func TestRenderMailMetrics(t *testing.T) {
	now := time.Unix(1700000100, 0)
	d := Deps{
		Now: func() time.Time { return now },
		MailStats: func(context.Context) *MailStats {
			return &MailStats{
				Enabled: true, LoginCodeEnabled: true,
				DailyLimit: 100, DailySent: 25, DailyFailed: 3, DailySoftRatioPct: 80,
				SendOK: 22, SendFail: 3,
				QuotaBlocked: map[string]int64{
					"daily_hard": 2, "daily_soft": 4, "per_email_daily": 5, "per_invite": 7,
				},
				MXChecks: map[string]int64{
					"ok": 10, "rejected": 2, "error": 1, "skipped": 3,
				},
			}
		},
	}
	out := RenderMetrics(d)
	for _, want := range []string{
		"imtree_mail_enabled 1",
		"imtree_mail_login_code_enabled 1",
		"imtree_mail_daily_limit 100",
		"imtree_mail_daily_sent 25",
		"imtree_mail_daily_failed 3",
		"imtree_mail_daily_usage_ratio 0.25",
		"imtree_mail_daily_soft_ratio 0.8",
		"# TYPE imtree_mail_send_total counter",
		`imtree_mail_send_total{result="ok"} 22`,
		`imtree_mail_send_total{result="fail"} 3`,
		`imtree_mail_quota_blocked_total{reason="daily_hard"} 2`,
		`imtree_mail_quota_blocked_total{reason="daily_soft"} 4`,
		`imtree_mail_quota_blocked_total{reason="per_email_daily"} 5`,
		`imtree_mail_quota_blocked_total{reason="per_invite"} 7`,
		`imtree_mail_mx_check_total{result="ok"} 10`,
		`imtree_mail_mx_check_total{result="rejected"} 2`,
		`imtree_mail_mx_check_total{result="error"} 1`,
		`imtree_mail_mx_check_total{result="skipped"} 3`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("mail metrics 缺 %q\n%s", want, out)
		}
	}

	d.MailStats = func(context.Context) *MailStats {
		return &MailStats{Enabled: true, DailyLimit: 0, DailySent: 5}
	}
	out = RenderMetrics(d)
	for _, want := range []string{
		"imtree_mail_daily_usage_ratio 0\n",
		"imtree_mail_daily_soft_ratio 0\n",
		`imtree_mail_send_total{result="ok"} 0`,
		`imtree_mail_send_total{result="fail"} 0`,
		`imtree_mail_quota_blocked_total{reason="daily_hard"} 0`,
		`imtree_mail_quota_blocked_total{reason="daily_soft"} 0`,
		`imtree_mail_quota_blocked_total{reason="per_email_daily"} 0`,
		`imtree_mail_quota_blocked_total{reason="per_invite"} 0`,
		`imtree_mail_mx_check_total{result="ok"} 0`,
		`imtree_mail_mx_check_total{result="rejected"} 0`,
		`imtree_mail_mx_check_total{result="error"} 0`,
		`imtree_mail_mx_check_total{result="skipped"} 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("DailyLimit=0 或缺失键应出 0,缺 %q\n%s", want, out)
		}
	}
}

func TestHandlerEndpoints(t *testing.T) {
	var readyErr error
	d := Deps{
		Ready: func(context.Context) error { return readyErr },
		Now:   func() time.Time { return time.Unix(1700000000, 0) },
	}
	h := NewHandler(d)
	do := func(method, path, remote string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		if remote != "" {
			req.RemoteAddr = remote
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := do("GET", "/healthz", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("healthz=%d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", "/readyz", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ready"`) {
		t.Fatalf("readyz=%d %s", rec.Code, rec.Body)
	}
	readyErr = errors.New("db down")
	if rec := do("GET", "/readyz", ""); rec.Code != 503 || strings.Contains(rec.Body.String(), "db down") {
		t.Fatalf("readyz error=%d %s(不应泄露错误详情)", rec.Code, rec.Body)
	}
	if rec := do("GET", "/metrics", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "imtree_up 1") {
		t.Fatalf("metrics=%d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", "/debug/pprof/", "127.0.0.1:1234"); rec.Code != 404 {
		t.Fatalf("pprof 默认应 404,实际 %d", rec.Code)
	}
	// 开启 pprof:回环 200,非回环 403。
	d.Pprof = true
	h = NewHandler(d)
	if rec := do("GET", "/debug/pprof/", "127.0.0.1:1234"); rec.Code != 200 {
		t.Fatalf("pprof 回环=%d %s", rec.Code, rec.Body)
	}
	if rec := do("GET", "/debug/pprof/cmdline", "10.1.2.3:5555"); rec.Code != 403 {
		t.Fatalf("pprof 非回环应为 403,实际 %d", rec.Code)
	}
}
