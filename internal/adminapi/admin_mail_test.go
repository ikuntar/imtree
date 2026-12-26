package adminapi

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"imtree/internal/audit"
	"imtree/internal/auth"
	"imtree/internal/config"
	"imtree/internal/mail"
	"imtree/internal/ratelimit"
	"imtree/internal/store"
)

type fakeSMTPMail struct {
	to   string
	body string
	auth string
}

type fakeSMTPServer struct {
	ln       net.Listener
	host     string
	port     int
	mode     atomic.Value // "ok" | "auth_fail" | "data_fail"
	mu       sync.Mutex
	received []fakeSMTPMail
	lastAuth string
	wg       sync.WaitGroup
}

func startFakeSMTP(t *testing.T) *fakeSMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake SMTP: %v", err)
	}
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("split fake SMTP addr: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("atoi fake SMTP port: %v", err)
	}
	s := &fakeSMTPServer{ln: ln, host: host, port: port}
	s.mode.Store("ok")
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				s.handleConn(c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
	})
	return s
}

func (s *fakeSMTPServer) setMode(m string) { s.mode.Store(m) }
func (s *fakeSMTPServer) getMode() string  { v, _ := s.mode.Load().(string); return v }

func (s *fakeSMTPServer) resetMails() {
	s.mu.Lock()
	s.received = nil
	s.mu.Unlock()
}

func (s *fakeSMTPServer) mails() []fakeSMTPMail {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]fakeSMTPMail, len(s.received))
	copy(out, s.received)
	return out
}

func (s *fakeSMTPServer) getLastAuth() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastAuth
}

func (s *fakeSMTPServer) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(line string) {
		_, _ = rw.WriteString(line + "\r\n")
		_ = rw.Flush()
	}
	writeLine("220 fake.local ESMTP ready")
	var curTo, curAuth string
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			writeLine("250-fake.local")
			writeLine("250-AUTH PLAIN")
			writeLine("250 OK")
		case strings.HasPrefix(upper, "AUTH PLAIN"):
			if s.getMode() == "auth_fail" {
				writeLine("535 5.7.8 Authentication failed")
				continue
			}
			arg := strings.TrimSpace(line[len("AUTH PLAIN"):])
			if arg == "" {
				writeLine("334 ")
				arg, err = rw.ReadString('\n')
				if err != nil {
					return
				}
				arg = strings.TrimSpace(arg)
			}
			if dec, derr := base64.StdEncoding.DecodeString(arg); derr == nil {
				curAuth = string(dec)
				s.mu.Lock()
				s.lastAuth = curAuth
				s.mu.Unlock()
			}
			writeLine("235 2.7.0 Authentication successful")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			writeLine("250 OK")
		case strings.HasPrefix(upper, "RCPT TO:"):
			curTo = strings.Trim(strings.TrimSpace(line[len("RCPT TO:"):]), "<>")
			writeLine("250 OK")
		case upper == "DATA":
			writeLine("354 End data with <CR><LF>.<CR><LF>")
			var body strings.Builder
			for {
				dl, derr := rw.ReadString('\n')
				if derr != nil {
					return
				}
				trimmed := strings.TrimRight(dl, "\r\n")
				if trimmed == "." {
					break
				}
				body.WriteString(dl)
			}
			if s.getMode() == "data_fail" {
				writeLine("451 4.3.0 Temporary failure")
				continue
			}
			s.mu.Lock()
			s.received = append(s.received, fakeSMTPMail{to: curTo, body: body.String(), auth: curAuth})
			s.mu.Unlock()
			writeLine("250 OK queued")
		case upper == "RSET":
			curTo = ""
			writeLine("250 OK")
		case upper == "NOOP":
			writeLine("250 OK")
		case upper == "QUIT":
			writeLine("221 Bye")
			return
		default:
			writeLine("250 OK")
		}
	}
}

type fakeDomainChecker struct {
	mu     sync.Mutex
	calls  []string
	errByD map[string]error
	defErr error
}

func (f *fakeDomainChecker) CheckDomain(_ context.Context, domain string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := strings.ToLower(strings.TrimSpace(domain))
	f.calls = append(f.calls, d)
	if f.errByD != nil {
		if err, ok := f.errByD[d]; ok {
			return err
		}
	}
	return f.defErr
}

func (f *fakeDomainChecker) reset() {
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
}

func (f *fakeDomainChecker) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type mailAdminEnv struct {
	h       *Handler
	db      *store.DB
	svc     *auth.Service
	mgr     *mail.Manager
	checker *fakeDomainChecker
	smtp    *fakeSMTPServer
	now     time.Time
}

func newMailAdminEnv(t *testing.T) *mailAdminEnv {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.SchemaDir = "../../db"
	db, err := store.Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(msg []byte) (string, []byte, error) { return "k1", ed25519.Sign(priv, msg), nil }
	verify := func(kid string, msg, sig []byte) error {
		if kid != "k1" || !ed25519.Verify(pub, msg, sig) {
			return fmt.Errorf("bad sig")
		}
		return nil
	}
	now := time.Unix(1_766_304_000, 0).UTC() // 2025-12-21T08:00:00Z
	svc := auth.NewService(db, cfg, sign, verify)
	if err := svc.Init(context.Background()); err != nil {
		t.Fatalf("auth.Init: %v", err)
	}
	svc.Now = func() time.Time { return now }

	auditor, err := audit.New(audit.NewSQLStoreWithReader(db.RawDB(), db.ReadDB()))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	rules := ratelimit.DefaultRules()
	rules[ratelimit.KindLogin] = ratelimit.Rule{Cap: 100, Per: 100, Period: time.Hour}
	rules[ratelimit.KindEmailCode] = ratelimit.Rule{Cap: 100, Per: 100, Period: time.Hour}
	rules[ratelimit.KindEmailCodeIP] = ratelimit.Rule{Cap: 200, Per: 200, Period: time.Hour}
	rules[ratelimit.KindHTTP] = ratelimit.Rule{Cap: 500, Per: 500, Period: time.Minute}
	lim := ratelimit.New(rules)

	box, err := mail.NewSecretBoxFromKey(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	checker := &fakeDomainChecker{}
	mgr, err := mail.NewManager(config.Mail{}, db, box,
		mail.WithDomainChecker(checker),
		mail.WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("mail.NewManager: %v", err)
	}
	smtpSrv := startFakeSMTP(t)

	h := NewHandler(svc, db,
		WithAudit(auditor),
		WithLimiter(lim),
		WithMailManager(mgr),
		WithMailSendLog(db),
	)
	h.Now = func() time.Time { return now }
	return &mailAdminEnv{h: h, db: db, svc: svc, mgr: mgr, checker: checker, smtp: smtpSrv, now: now}
}

func (e *mailAdminEnv) setClock(ts time.Time) {
	e.now = ts
	e.h.Now = func() time.Time { return e.now }
	e.svc.Now = func() time.Time { return e.now }
}

func (e *mailAdminEnv) do(method, path string, body any, bearer string) *httptest.ResponseRecorder {
	var rdr *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.RemoteAddr = "127.0.0.1:23456"
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *mailAdminEnv) seedUser(t *testing.T, id, name, email, role, dev string) string {
	t.Helper()
	hash, err := auth.HashPassword("StrongPass1!")
	if err != nil {
		t.Fatal(err)
	}
	var emailArg any
	if email != "" {
		emailArg = email
	}
	if _, err := e.db.ExecRaw(context.Background(),
		`INSERT INTO users(id,name,email,pass_hash,role,disabled,created_at) VALUES(?,?,?,?,?,0,?)`,
		id, name, emailArg, hash, role, e.now.Unix()); err != nil {
		t.Fatalf("seed user %s: %v", id, err)
	}
	if _, err := e.svc.UpsertDevice(context.Background(), id, dev, "", "test"); err != nil {
		t.Fatalf("upsert device: %v", err)
	}
	pair, err := e.svc.IssuePair(context.Background(), id, dev)
	if err != nil {
		t.Fatalf("issue pair: %v", err)
	}
	return pair.AccessToken
}

func (e *mailAdminEnv) smtpConfigBody(overrides map[string]any) map[string]any {
	b := map[string]any{
		"provider":              "smtp",
		"host":                  e.smtp.host,
		"port":                  e.smtp.port,
		"tls_mode":              "none",
		"username":              "mailer",
		"password":              "TopSecretPass!",
		"from":                  "noreply@ok.test",
		"from_name":             "imtree",
		"timeout_secs":          5,
		"daily_limit":           20,
		"daily_soft_ratio_pct":  80,
		"per_email_daily_limit": 10,
		"per_invite_send_limit": 5,
		"mx_check":              true,
		"login_code_enabled":    true,
	}
	for k, v := range overrides {
		b[k] = v
	}
	return b
}

func TestAdminMailRBACAndHotConfig(t *testing.T) {
	env := newMailAdminEnv(t)
	adminTok := env.seedUser(t, "u-admin", "admin", "admin@ok.test", "admin", "dev-admin")
	memberTok := env.seedUser(t, "u-member", "member", "mem@ok.test", "member", "dev-mem")

	// 1. RBAC 与方法闸
	for _, ep := range []struct{ method, path string }{
		{http.MethodGet, "/v1/admin/mail"},
		{http.MethodPut, "/v1/admin/mail"},
		{http.MethodDelete, "/v1/admin/mail"},
		{http.MethodPost, "/v1/admin/mail/test"},
	} {
		if rec := env.do(ep.method, ep.path, nil, ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s unauth expected 401, got %d", ep.method, ep.path, rec.Code)
		}
		rec := env.do(ep.method, ep.path, nil, memberTok)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), ErrScopeDenied) {
			t.Fatalf("%s %s member expected 403 ERR_SCOPE_DENIED, got %d %s", ep.method, ep.path, rec.Code, rec.Body.String())
		}
	}
	if rec := env.do(http.MethodPost, "/v1/admin/mail", nil, adminTok); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /v1/admin/mail expected 405, got %d", rec.Code)
	}
	if rec := env.do(http.MethodGet, "/v1/admin/mail/test", nil, adminTok); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v1/admin/mail/test expected 405, got %d", rec.Code)
	}

	// 2. 初始未启用 + 未启用时 test 503
	rec := env.do(http.MethodGet, "/v1/auth/capabilities", nil, "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"email_code_enabled":false`) || !strings.Contains(rec.Body.String(), `"email_login_enabled":false`) {
		t.Fatalf("initial capabilities unexpected: %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(http.MethodGet, "/v1/admin/mail", nil, adminTok)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"source":"disabled"`) || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("initial GET /v1/admin/mail unexpected: %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/admin/mail/test", map[string]any{}, adminTok); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("disabled test expected 503, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. PUT 热切换 fake SMTP, daily_limit=0 => remaining_today=-1, 绝不泄露密码
	rec = env.do(http.MethodPut, "/v1/admin/mail", env.smtpConfigBody(map[string]any{"daily_limit": 0}), adminTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /v1/admin/mail failed: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "TopSecretPass!") {
		t.Fatalf("PUT response leaked password: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"source":"db"`) || !strings.Contains(rec.Body.String(), `"enabled":true`) ||
		!strings.Contains(rec.Body.String(), `"password_set":true`) || !strings.Contains(rec.Body.String(), `"remaining_today":-1`) {
		t.Fatalf("PUT response missing expected fields: %s", rec.Body.String())
	}
	rec = env.do(http.MethodGet, "/v1/auth/capabilities", nil, "")
	if !strings.Contains(rec.Body.String(), `"email_code_enabled":true`) || !strings.Contains(rec.Body.String(), `"email_login_enabled":true`) {
		t.Fatalf("hot capabilities unexpected: %s", rec.Body.String())
	}

	// 4. testAdminMail 空 body 缺省管理员邮箱; auth_fail 诊断脱敏; 显式 to 规范化
	if rec = env.do(http.MethodPost, "/v1/admin/mail/test", nil, adminTok); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) || !strings.Contains(rec.Body.String(), `"to":"admin@ok.test"`) {
		t.Fatalf("test mail default to failed: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(env.smtp.getLastAuth(), "TopSecretPass!") {
		t.Fatalf("fake SMTP did not receive expected password")
	}

	// 二次 PUT 省略 password 保留原密码
	rec = env.do(http.MethodPut, "/v1/admin/mail", env.smtpConfigBody(map[string]any{"password": "", "daily_limit": 20}), adminTok)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"password_set":true`) {
		t.Fatalf("PUT keep password failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/admin/mail/test", map[string]any{"to": "OTHER@OK.TEST"}, adminTok); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":true`) || !strings.Contains(rec.Body.String(), `"to":"other@ok.test"`) {
		t.Fatalf("test mail explicit to failed: %d %s", rec.Code, rec.Body.String())
	}

	// auth_fail 诊断
	env.smtp.setMode("auth_fail")
	rec = env.do(http.MethodPost, "/v1/admin/mail/test", map[string]any{"to": "diag@ok.test"}, adminTok)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok":false`) || !strings.Contains(rec.Body.String(), `"stage":"auth"`) {
		t.Fatalf("auth_fail diag unexpected: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "TopSecretPass!") {
		t.Fatalf("auth_fail response leaked password: %s", rec.Body.String())
	}
	env.smtp.setMode("ok")

	// password 与 clear_password 互斥 -> 400
	if rec = env.do(http.MethodPut, "/v1/admin/mail", env.smtpConfigBody(map[string]any{"clear_password": true}), adminTok); rec.Code != http.StatusBadRequest {
		t.Fatalf("clear_password + password expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	// clear_password=true 清空密码
	rec = env.do(http.MethodPut, "/v1/admin/mail", env.smtpConfigBody(map[string]any{"password": "", "clear_password": true}), adminTok)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"password_set":false`) {
		t.Fatalf("clear_password failed: %d %s", rec.Code, rec.Body.String())
	}

	// DELETE 重置回启动配置
	rec = env.do(http.MethodDelete, "/v1/admin/mail", nil, adminTok)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"source":"disabled"`) || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("DELETE reset failed: %d %s", rec.Code, rec.Body.String())
	}

	// 审计验证: 必须有 mail_config_update 与 mail_test 且 is_security_event=1, 不含密码
	rows, err := env.db.ReadDB().Query(`SELECT action, is_security_event, COALESCE(detail,'') FROM audit_log WHERE action IN (?, ?)`,
		audit.ActionMailConfigUpdate, audit.ActionMailTest)
	if err != nil {
		t.Fatalf("query audit_log: %v", err)
	}
	defer rows.Close()
	var sawUpdate, sawReset, sawTest bool
	for rows.Next() {
		var action, detail string
		var sec int
		if err := rows.Scan(&action, &sec, &detail); err != nil {
			t.Fatal(err)
		}
		if sec != 1 {
			t.Fatalf("audit %s must be security event", action)
		}
		if strings.Contains(detail, "TopSecretPass!") {
			t.Fatalf("audit detail leaked password: %s", detail)
		}
		if action == audit.ActionMailConfigUpdate && strings.Contains(detail, `"action":"update"`) {
			sawUpdate = true
		}
		if action == audit.ActionMailConfigUpdate && strings.Contains(detail, `"action":"reset"`) {
			sawReset = true
		}
		if action == audit.ActionMailTest {
			sawTest = true
		}
	}
	if !sawUpdate || !sawReset || !sawTest {
		t.Fatalf("missing audit rows: update=%v reset=%v test=%v", sawUpdate, sawReset, sawTest)
	}
}

func TestAdminMailLoginToggleAndMXCheck(t *testing.T) {
	env := newMailAdminEnv(t)
	adminTok := env.seedUser(t, "u-admin", "admin", "admin@ok.test", "admin", "dev-admin")
	unboundTok := env.seedUser(t, "u-unbound", "unbound", "", "member", "dev-unbound")
	invCode, _, err := env.svc.CreateInvite(context.Background(), "u-admin", "mx")
	if err != nil {
		t.Fatal(err)
	}

	// 关闭 login_code_enabled, 开启 mx_check
	rec := env.do(http.MethodPut, "/v1/admin/mail", env.smtpConfigBody(map[string]any{
		"login_code_enabled": false,
		"mx_check":           true,
	}), adminTok)
	if rec.Code != 200 {
		t.Fatalf("PUT failed: %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(http.MethodGet, "/v1/auth/capabilities", nil, "")
	if !strings.Contains(rec.Body.String(), `"email_code_enabled":true`) || !strings.Contains(rec.Body.String(), `"email_login_enabled":false`) {
		t.Fatalf("capabilities expected true/false, got %s", rec.Body.String())
	}
	for _, em := range []string{"admin@ok.test", "ghost@ok.test"} {
		if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": em, "purpose": "login"}, ""); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("login disabled (%s) expected 503, got %d %s", em, rec.Code, rec.Body.String())
		}
	}

	// register 与 change_password 仍可用
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "new1@ok.test", "purpose": "register", "invite_code": invCode}, ""); rec.Code != 200 {
		t.Fatalf("register expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "change_password"}, adminTok); rec.Code != 200 {
		t.Fatalf("change_password expected 200, got %d %s", rec.Code, rec.Body.String())
	}

	// MX 预检: invalid -> 400, transient -> fail-open 200
	env.checker.errByD = map[string]error{
		"bad.test":  mail.ErrDomainInvalid,
		"temp.test": errors.New("dns timeout"),
	}
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "x@bad.test", "purpose": "register", "invite_code": invCode}, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("register invalid domain expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "bind_email", "new_email": "x@bad.test"}, unboundTok); rec.Code != http.StatusBadRequest {
		t.Fatalf("bind_email invalid domain expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "change_email_new", "new_email": "x@bad.test"}, adminTok); rec.Code != http.StatusBadRequest {
		t.Fatalf("change_email_new invalid domain expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "x@temp.test", "purpose": "register", "invite_code": invCode}, ""); rec.Code != 200 {
		t.Fatalf("register transient DNS error should fail-open 200, got %d %s", rec.Code, rec.Body.String())
	}

	// mx_check=false 跳过 checker
	env.checker.reset()
	if rec = env.do(http.MethodPut, "/v1/admin/mail", env.smtpConfigBody(map[string]any{"mx_check": false}), adminTok); rec.Code != 200 {
		t.Fatalf("PUT mx_check=false failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "y@bad.test", "purpose": "register", "invite_code": invCode}, ""); rec.Code != 200 {
		t.Fatalf("mx_check=false should skip check, got %d %s", rec.Code, rec.Body.String())
	}
	if env.checker.count() != 0 {
		t.Fatalf("mx_check=false must not call checker, calls=%d", env.checker.count())
	}

	// provider=log 也跳过 checker
	if rec = env.do(http.MethodPut, "/v1/admin/mail", map[string]any{"provider": "log", "mx_check": true, "daily_limit": 20, "per_email_daily_limit": 10, "per_invite_send_limit": 10}, adminTok); rec.Code != 200 {
		t.Fatalf("PUT provider=log failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "z@bad.test", "purpose": "register", "invite_code": invCode}, ""); rec.Code != 200 {
		t.Fatalf("provider=log should skip MX check, got %d %s", rec.Code, rec.Body.String())
	}
	if env.checker.count() != 0 {
		t.Fatalf("provider=log must not call checker, calls=%d", env.checker.count())
	}
}

func TestAdminMailQuotasAndFailureRollback(t *testing.T) {
	env := newMailAdminEnv(t)
	adminTok := env.seedUser(t, "u-admin", "admin", "admin@ok.test", "admin", "dev-admin")
	inv1, _, err := env.svc.CreateInvite(context.Background(), "u-admin", "q1")
	if err != nil {
		t.Fatal(err)
	}
	inv2, _, err := env.svc.CreateInvite(context.Background(), "u-admin", "q2")
	if err != nil {
		t.Fatal(err)
	}

	// 配置: daily_limit=5, soft=60%(3), per_email=1, per_invite=2
	rec := env.do(http.MethodPut, "/v1/admin/mail", env.smtpConfigBody(map[string]any{
		"mx_check":              false,
		"daily_limit":           5,
		"daily_soft_ratio_pct":  60,
		"per_email_daily_limit": 1,
		"per_invite_send_limit": 2,
	}), adminTok)
	if rec.Code != 200 {
		t.Fatalf("PUT failed: %d %s", rec.Code, rec.Body.String())
	}

	// 1. 失败释放配额且不占 60s 冷却; 冷却拦截不污染 failed_today
	env.smtp.setMode("data_fail")
	if rec = env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "change_password"}, adminTok); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("data_fail expected 503, got %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(http.MethodGet, "/v1/admin/mail", nil, adminTok)
	if !strings.Contains(rec.Body.String(), `"sent_today":0`) || !strings.Contains(rec.Body.String(), `"failed_today":1`) {
		t.Fatalf("after data_fail expected sent=0 failed=1: %s", rec.Body.String())
	}
	env.smtp.setMode("ok")
	// 不拨表立即重试应成功 (1 封: admin@ok.test 达单邮箱上限 1)
	if rec = env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "change_password"}, adminTok); rec.Code != 200 {
		t.Fatalf("retry immediately after send failure expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	// 单邮箱日限: login 静默 200 不发信 (防枚举)
	env.smtp.resetMails()
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "admin@ok.test", "purpose": "login"}, ""); rec.Code != 200 {
		t.Fatalf("login per-email limit must stay 200, got %d %s", rec.Code, rec.Body.String())
	}
	env.h.WaitMail()
	if len(env.smtp.mails()) != 0 {
		t.Fatalf("login per-email limit must not send mail, got %d", len(env.smtp.mails()))
	}
	// 放宽 per_email_daily_limit=10 来测冷却 CancelMailSend 不污染 failed_today
	if rec = env.do(http.MethodPut, "/v1/admin/mail", env.smtpConfigBody(map[string]any{
		"mx_check":              false,
		"daily_limit":           5,
		"daily_soft_ratio_pct":  60,
		"per_email_daily_limit": 10,
		"per_invite_send_limit": 2,
	}), adminTok); rec.Code != 200 {
		t.Fatalf("PUT failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "change_password"}, adminTok); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("cooldown expected 429, got %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(http.MethodGet, "/v1/admin/mail", nil, adminTok)
	if !strings.Contains(rec.Body.String(), `"failed_today":1`) {
		t.Fatalf("cooldown CancelMailSend must not increment failed_today: %s", rec.Body.String())
	}

	// 2. 单邀请码上限 (per_invite=2): 同码发 a/b 成功 (累计 sent=3 触发软阈值 60%)
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "a@ok.test", "purpose": "register", "invite_code": inv1}, ""); rec.Code != 200 {
		t.Fatalf("inv1 #1 expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "b@ok.test", "purpose": "register", "invite_code": inv1}, ""); rec.Code != 200 {
		t.Fatalf("inv1 #2 expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	// inv1 第 3 次 -> 429
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "c@ok.test", "purpose": "register", "invite_code": inv1}, ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("inv1 #3 expected 429, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. 软阈值只统计 login 自身用量:前三封是 change_password/register,不应把
	// login 推过 80% 软阈值(新口径 A-02),存在/不存在邮箱统一 200(防枚举)。
	for _, em := range []string{"admin@ok.test", "ghost@ok.test"} {
		if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": em, "purpose": "login"}, ""); rec.Code != http.StatusOK {
			t.Fatalf("non-login usage must not soft-degrade login (%s), got %d %s", em, rec.Code, rec.Body.String())
		}
	}
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "d@ok.test", "purpose": "register", "invite_code": inv2}, ""); rec.Code != 200 {
		t.Fatalf("soft degraded register expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	// 4 封已发出 + 1 封新 pending = 5 == daily_limit,硬顶已到:change_password 也 503
	env.setClock(env.now.Add(2 * time.Minute))
	if rec = env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "change_password"}, adminTok); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("hard limit change_password expected 503, got %d %s", rec.Code, rec.Body.String())
	}

	// 4. 全局硬顶 (sent=5 == daily_limit): 所有发码统一 503
	for _, em := range []string{"admin@ok.test", "ghost@ok.test"} {
		if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": em, "purpose": "login"}, ""); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("hard limit login (%s) expected 503, got %d %s", em, rec.Code, rec.Body.String())
		}
	}
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "e@ok.test", "purpose": "register", "invite_code": inv2}, ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("hard limit register expected 503, got %d %s", rec.Code, rec.Body.String())
	}
	env.setClock(env.now.Add(2 * time.Minute))
	if rec = env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "change_password"}, adminTok); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("hard limit change_password expected 503, got %d %s", rec.Code, rec.Body.String())
	}
}
