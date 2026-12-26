package adminapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"imtree/internal/audit"
	"imtree/internal/auth"
	"imtree/internal/config"
	"imtree/internal/mail"
	"imtree/internal/ratelimit"
	"imtree/internal/store"
)

type mockMailer struct {
	mu   sync.Mutex
	msgs []mail.Message
}

func (m *mockMailer) Send(_ context.Context, msg mail.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.msgs = append(m.msgs, msg)
	return nil
}

func (m *mockMailer) all() []mail.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]mail.Message, len(m.msgs))
	copy(out, m.msgs)
	return out
}

func (m *mockMailer) lastCode(t *testing.T, to string) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.msgs) - 1; i >= 0; i-- {
		if m.msgs[i].To != to {
			continue
		}
		txt := m.msgs[i].Text
		for j := 0; j+6 <= len(txt); j++ {
			seg := txt[j : j+6]
			ok := true
			for k := 0; k < 6; k++ {
				if seg[k] < '0' || seg[k] > '9' {
					ok = false
					break
				}
			}
			if ok {
				return seg
			}
		}
	}
	t.Fatalf("未找到发给 %q 的 6 位验证码", to)
	return ""
}

type emailTestEnv struct {
	h      *Handler
	db     *store.DB
	svc    *auth.Service
	mailer *mockMailer
	kicker *recordingExceptKicker
	now    time.Time
}

type recordingExceptKicker struct {
	mu    sync.Mutex
	calls []string
}

func (k *recordingExceptKicker) KickDevice(userID, deviceID string) {}
func (k *recordingExceptKicker) KickUserExcept(userID, exceptDeviceID, code, message string) int {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls = append(k.calls, userID+"/"+exceptDeviceID+"/"+code)
	return 1
}

func newEmailTestEnv(t *testing.T, withMailer bool) *emailTestEnv {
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
	svc := auth.NewService(db, cfg, sign, verify)
	if err := svc.Init(context.Background()); err != nil {
		t.Fatalf("auth.Init: %v", err)
	}
	now := time.Unix(1_760_000_000, 0).UTC()
	svc.Now = func() time.Time { return now }

	auditor, err := audit.New(audit.NewSQLStoreWithReader(db.RawDB(), db.ReadDB()))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	rules := ratelimit.DefaultRules()
	rules[ratelimit.KindLogin] = ratelimit.Rule{Cap: 50, Per: 50, Period: time.Hour}
	rules[ratelimit.KindEmailCode] = ratelimit.Rule{Cap: 20, Per: 20, Period: time.Hour}
	rules[ratelimit.KindEmailCodeIP] = ratelimit.Rule{Cap: 50, Per: 50, Period: time.Hour}
	rules[ratelimit.KindHTTP] = ratelimit.Rule{Cap: 500, Per: 500, Period: time.Minute}
	lim := ratelimit.New(rules)

	mailer := &mockMailer{}
	kicker := &recordingExceptKicker{}
	opts := []Option{WithAudit(auditor), WithLimiter(lim), WithSessionKicker(kicker)}
	if withMailer {
		opts = append(opts, WithMailer(mailer))
	}
	h := NewHandler(svc, db, opts...)
	h.Now = func() time.Time { return now }
	return &emailTestEnv{h: h, db: db, svc: svc, mailer: mailer, kicker: kicker, now: now}
}

func (e *emailTestEnv) do(method, path string, body any, bearer string) *httptest.ResponseRecorder {
	var rdr *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.RemoteAddr = "127.0.0.1:12345"
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	return rec
}

func (e *emailTestEnv) seedUserAndToken(t *testing.T, id, name, email, password, role, dev string) string {
	t.Helper()
	hash, err := auth.HashPassword(password)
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
		t.Fatalf("seed user: %v", err)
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

func TestEmailCapabilitiesAndPublicCodes(t *testing.T) {
	noMail := newEmailTestEnv(t, false)
	rec := noMail.do(http.MethodGet, "/v1/auth/capabilities", nil, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"email_code_enabled":false`) {
		t.Fatalf("capabilities(false) got %d %s", rec.Code, rec.Body.String())
	}
	rec = noMail.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "a@example.com", "purpose": "login"}, "")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), ErrMailUnavailable) {
		t.Fatalf("expected 503 ERR_MAIL_UNAVAILABLE, got %d %s", rec.Code, rec.Body.String())
	}

	env := newEmailTestEnv(t, true)
	adminTok := env.seedUserAndToken(t, "u-admin", "admin", "admin@example.com", "admin-pass-1", "admin", "dev-admin")

	rec = env.do(http.MethodGet, "/v1/auth/capabilities", nil, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"email_code_enabled":true`) {
		t.Fatalf("capabilities(true) got %d %s", rec.Code, rec.Body.String())
	}

	// 登录发码防枚举:存在和不存在都返回 200,但只有真实活跃邮箱真正发信。
	r1 := env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "ADMIN@example.com", "purpose": "login"}, "")
	r2 := env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "ghost@example.com", "purpose": "login"}, "")
	env.h.WaitMail()
	if r1.Code != http.StatusOK || r2.Code != http.StatusOK {
		t.Fatalf("expected 200/200, got %d/%d (%s / %s)", r1.Code, r2.Code, r1.Body.String(), r2.Body.String())
	}
	msgs := env.mailer.all()
	if len(msgs) != 1 || msgs[0].To != "admin@example.com" {
		t.Fatalf("expected exactly 1 mail to admin@example.com, got %+v", msgs)
	}

	// 冷却期内二次登录发码仍防枚举:真实活跃账号与不存在邮箱均返回 200 且键一致,不重复发信。
	r1b := env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "admin@example.com", "purpose": "login"}, "")
	r2b := env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "ghost@example.com", "purpose": "login"}, "")
	env.h.WaitMail()
	if r1b.Code != http.StatusOK || r2b.Code != http.StatusOK {
		t.Fatalf("cooldown expected 200/200, got %d/%d (%s / %s)", r1b.Code, r2b.Code, r1b.Body.String(), r2b.Body.String())
	}
	var b1, b2 map[string]any
	if err := json.Unmarshal(r1b.Body.Bytes(), &b1); err != nil {
		t.Fatalf("unmarshal r1b: %v", err)
	}
	if err := json.Unmarshal(r2b.Body.Bytes(), &b2); err != nil {
		t.Fatalf("unmarshal r2b: %v", err)
	}
	if _, ok1 := b1["status"]; !ok1 {
		t.Fatalf("r1b missing status: %v", b1)
	}
	if _, ok1 := b1["cooldown_secs"]; !ok1 {
		t.Fatalf("r1b missing cooldown_secs: %v", b1)
	}
	if _, ok2 := b2["status"]; !ok2 {
		t.Fatalf("r2b missing status: %v", b2)
	}
	if _, ok2 := b2["cooldown_secs"]; !ok2 {
		t.Fatalf("r2b missing cooldown_secs: %v", b2)
	}
	if len(b1) != len(b2) {
		t.Fatalf("cooldown response shape differs: %v vs %v", b1, b2)
	}
	if got := env.mailer.all(); len(got) != 1 {
		t.Fatalf("cooldown must not send duplicate mail, got %d", len(got))
	}

	// 邀请注册发码
	invCode, _, err := env.svc.CreateInvite(context.Background(), "u-admin", "test")
	if err != nil {
		t.Fatal(err)
	}
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "new@example.com", "purpose": "register"}, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("register missing invite_code expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "admin@example.com", "purpose": "register", "invite_code": invCode}, ""); rec.Code != http.StatusConflict {
		t.Fatalf("register duplicate email expected 409, got %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "new@example.com", "purpose": "register", "invite_code": invCode}, ""); rec.Code != http.StatusOK {
		t.Fatalf("register send code expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	regCode := env.mailer.lastCode(t, "new@example.com")

	// 用户名禁 @、email/email_code 成对、带码成功注册
	if rec = env.do(http.MethodPost, "/v1/invites/redeem", map[string]any{"invite_code": invCode, "username": "bad@name", "password": "password123"}, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("redeem @ username expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/invites/redeem", map[string]any{"invite_code": invCode, "username": "newbie", "password": "password123", "email": "new@example.com"}, ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("redeem email without code expected 400, got %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/invites/redeem", map[string]any{"invite_code": invCode, "username": "newbie", "password": "password123", "email": "new@example.com", "email_code": regCode}, ""); rec.Code != http.StatusOK {
		t.Fatalf("redeem with email expected 200, got %d %s", rec.Code, rec.Body.String())
	}

	// 管理员建号禁 @、可选 email、重复邮箱 409、详情/列表返回 email
	if rec = env.do(http.MethodPost, "/v1/admin/users", map[string]any{"name": "x@y", "password": "password123"}, adminTok); rec.Code != http.StatusBadRequest {
		t.Fatalf("admin create @ username expected 400, got %d", rec.Code)
	}
	if rec = env.do(http.MethodPost, "/v1/admin/users", map[string]any{"name": "dup", "password": "password123", "email": "new@example.com"}, adminTok); rec.Code != http.StatusConflict {
		t.Fatalf("admin create dup email expected 409, got %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/admin/users", map[string]any{"name": "bob", "password": "password123", "email": "BOB@Example.com"}, adminTok); rec.Code != http.StatusOK {
		t.Fatalf("admin create bob expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	var created map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	bobID, _ := created["user_id"].(string)
	rec = env.do(http.MethodGet, "/v1/admin/users/"+bobID, nil, adminTok)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"email":"bob@example.com"`) {
		t.Fatalf("admin user detail missing email: %d %s", rec.Code, rec.Body.String())
	}
	rec = env.do(http.MethodGet, "/v1/me", nil, adminTok)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"email":"admin@example.com"`) {
		t.Fatalf("/v1/me missing email: %d %s", rec.Code, rec.Body.String())
	}
}

func TestEmailPasswordAndEmailChangeFlows(t *testing.T) {
	env := newEmailTestEnv(t, true)
	tok1 := env.seedUserAndToken(t, "u-alice", "alice", "", "alice-pass-1", "member", "dev-1")
	_, _ = env.svc.UpsertDevice(context.Background(), "u-alice", "dev-2", "", "test")
	if _, err := env.svc.IssuePair(context.Background(), "u-alice", "dev-2"); err != nil {
		t.Fatal(err)
	}

	// 未绑定邮箱禁止发 change_password / change_email_old / change_email_new
	for _, p := range []string{"change_password", "change_email_old", "change_email_new"} {
		body := map[string]any{"purpose": p}
		if p == "change_email_new" {
			body["new_email"] = "a1@example.com"
		}
		if rec := env.do(http.MethodPost, "/v1/account/email-code", body, tok1); rec.Code != http.StatusBadRequest {
			t.Fatalf("unbound %s expected 400, got %d %s", p, rec.Code, rec.Body.String())
		}
	}

	// 首次绑定邮箱(密码 + bind_email 码),不踢其他设备
	if rec := env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "bind_email", "new_email": "a1@example.com"}, tok1); rec.Code != http.StatusOK {
		t.Fatalf("bind_email send expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	bindCode := env.mailer.lastCode(t, "a1@example.com")
	rec := env.do(http.MethodPost, "/v1/email", map[string]any{"new_email": "a1@example.com", "new_email_code": bindCode, "password": "alice-pass-1"}, tok1)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"bound"`) || !strings.Contains(rec.Body.String(), `"revoked_others":false`) {
		t.Fatalf("bind email failed: %d %s", rec.Code, rec.Body.String())
	}

	// 互斥校验:change_password 与 /v1/email 都填/都空 -> 400
	if rec = env.do(http.MethodPost, "/v1/password", map[string]any{"new_password": "new-password-1"}, tok1); rec.Code != http.StatusBadRequest {
		t.Fatalf("password missing verifier expected 400, got %d", rec.Code)
	}
	if rec = env.do(http.MethodPost, "/v1/password", map[string]any{"old_password": "alice-pass-1", "email_code": "123456", "new_password": "new-password-1"}, tok1); rec.Code != http.StatusBadRequest {
		t.Fatalf("password both verifiers expected 400, got %d", rec.Code)
	}
	if rec = env.do(http.MethodPost, "/v1/email", map[string]any{"new_email": "a2@example.com", "new_email_code": "123456"}, tok1); rec.Code != http.StatusBadRequest {
		t.Fatalf("email missing verifier expected 400, got %d", rec.Code)
	}
	if rec = env.do(http.MethodPost, "/v1/email", map[string]any{"new_email": "a2@example.com", "new_email_code": "123456", "password": "alice-pass-1", "old_email_code": "654321"}, tok1); rec.Code != http.StatusBadRequest {
		t.Fatalf("email both verifiers expected 400, got %d", rec.Code)
	}

	// 改密(邮箱验证码)成功并踢其他设备
	if rec = env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "change_password", "new_email": "ignored@example.com"}, tok1); rec.Code != http.StatusBadRequest {
		t.Fatalf("change_password with new_email expected 400, got %d", rec.Code)
	}
	if rec = env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "change_password"}, tok1); rec.Code != http.StatusOK {
		t.Fatalf("change_password send expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	pwCode := env.mailer.lastCode(t, "a1@example.com")
	if rec = env.do(http.MethodPost, "/v1/password", map[string]any{"email_code": "000000", "new_password": "alice-pass-2"}, tok1); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong pw email code expected 401, got %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/password", map[string]any{"email_code": pwCode, "new_password": "alice-pass-2"}, tok1); rec.Code != http.StatusOK {
		t.Fatalf("change password by email code failed: %d %s", rec.Code, rec.Body.String())
	}

	// 修改邮箱(密码 + 新码)成功并踢线
	if rec = env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "change_email_new", "new_email": "a2@example.com"}, tok1); rec.Code != http.StatusOK {
		t.Fatalf("change_email_new send expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	newCode2 := env.mailer.lastCode(t, "a2@example.com")
	if rec = env.do(http.MethodPost, "/v1/email", map[string]any{"new_email": "a2@example.com", "new_email_code": newCode2, "password": "alice-pass-2"}, tok1); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"revoked_others":true`) {
		t.Fatalf("change email by password failed: %d %s", rec.Code, rec.Body.String())
	}

	// 修改邮箱(原邮箱码 + 新邮箱码)成功并踢线
	env.now = env.now.Add(2 * time.Minute)
	env.h.Now = func() time.Time { return env.now }
	env.svc.Now = func() time.Time { return env.now }
	if rec = env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "change_email_old"}, tok1); rec.Code != http.StatusOK {
		t.Fatalf("change_email_old send expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	if rec = env.do(http.MethodPost, "/v1/account/email-code", map[string]any{"purpose": "change_email_new", "new_email": "a3@example.com"}, tok1); rec.Code != http.StatusOK {
		t.Fatalf("change_email_new(a3) send expected 200, got %d %s", rec.Code, rec.Body.String())
	}
	oldCode3 := env.mailer.lastCode(t, "a2@example.com")
	newCode3 := env.mailer.lastCode(t, "a3@example.com")
	if rec = env.do(http.MethodPost, "/v1/email", map[string]any{"new_email": "a3@example.com", "new_email_code": newCode3, "old_email_code": oldCode3}, tok1); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"email":"a3@example.com"`) {
		t.Fatalf("change email by email codes failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestForgotPasswordResetSelf(t *testing.T) {
	env := newEmailTestEnv(t, true)
	tok1 := env.seedUserAndToken(t, "u-bob", "bob", "bob@example.com", "old-password-1", "member", "dev-1")

	// 防枚举：存在和不存在邮箱均返回 200，且仅真实活跃账号发信
	r1 := env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "bob@example.com", "purpose": "reset_password"}, "")
	r2 := env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "nobody@example.com", "purpose": "reset_password"}, "")
	env.h.WaitMail()
	if r1.Code != http.StatusOK || r2.Code != http.StatusOK {
		t.Fatalf("expected 200/200, got %d/%d", r1.Code, r2.Code)
	}
	if got := env.mailer.all(); len(got) != 1 || got[0].To != "bob@example.com" {
		t.Fatalf("expected 1 reset mail to bob, got %+v", got)
	}
	resetCode := env.mailer.lastCode(t, "bob@example.com")

	// H-2:重置前预签一个未消费 L1 码,口令重置后必须一并作废(不可复活会话)
	preL1, _, l1err := env.svc.CreateL1Code(context.Background(), "u-bob", 10*time.Minute)
	if l1err != nil {
		t.Fatalf("CreateL1Code: %v", l1err)
	}

	// 错码拒
	rec := env.do(http.MethodPost, "/v1/auth/password-reset", map[string]any{
		"email": "bob@example.com", "code": "000000", "new_password": "new-password-9",
	}, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong reset code expected 401, got %d %s", rec.Code, rec.Body.String())
	}

	// 正确验证码重置成功
	rec = env.do(http.MethodPost, "/v1/auth/password-reset", map[string]any{
		"email": "bob@example.com", "code": resetCode, "new_password": "new-password-9",
	}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("reset password expected 200, got %d %s", rec.Code, rec.Body.String())
	}

	// 原设备 token 已全部吊销
	if _, err := env.svc.VerifyAccess(context.Background(), tok1); err == nil {
		t.Fatal("old access token should be revoked after self password reset")
	}
	// H-2:重置前预签的 L1 码在重置后不可再核销
	if _, err := env.svc.RedeemL1(context.Background(), preL1); err == nil {
		t.Fatal("pre-signed L1 code must be revoked after self password reset")
	}

	// 关闭 login_code_enabled 时仍允许发 reset_password 码
	env.now = env.now.Add(2 * time.Minute)
	env.h.Now = func() time.Time { return env.now }
	env.svc.Now = func() time.Time { return env.now }
	loginOff := false
	mgr, err := mail.NewManager(config.Mail{
		Provider:          "log",
		DailyLimit:        10,
		DailySoftRatioPct: 50,
		LoginCodeEnabled:  &loginOff,
	}, env.db, nil)
	if err != nil {
		t.Fatalf("mail.NewManager: %v", err)
	}
	env.h.mailMgr = mgr
	// 预置 6 条 sent 记录 (60% >= 50% 软阈值, < 100% 硬顶)
	day := env.now.UTC().Format("2006-01-02")
	for i := 0; i < 6; i++ {
		if _, err := env.db.ExecRaw(context.Background(),
			`INSERT INTO mail_send_log(id,day_utc,email,purpose,status,created_at) VALUES(?,?,?,'login','sent',?)`,
			fmt.Sprintf("ml-%d", i), day, "x@example.com", env.now.Unix()); err != nil {
			t.Fatal(err)
		}
	}
	// login 码应被禁用拦截
	if r := env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "bob@example.com", "purpose": "login"}, ""); r.Code != http.StatusServiceUnavailable {
		t.Fatalf("login code should be blocked when disabled, got %d", r.Code)
	}
	// reset_password 仍应放行 (不受 login_code_enabled / 软阈值影响)
	if r := env.do(http.MethodPost, "/v1/auth/email-code", map[string]any{"email": "bob@example.com", "purpose": "reset_password"}, ""); r.Code != http.StatusOK {
		t.Fatalf("reset_password should bypass soft throttle & login switch, got %d %s", r.Code, r.Body.String())
	}
	env.h.WaitMail()
	var resetLogCount int
	if err := env.db.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM mail_send_log WHERE email='bob@example.com' AND purpose='reset_password' AND status='sent'`).Scan(&resetLogCount); err != nil {
		t.Fatal(err)
	}
	if resetLogCount != 1 {
		t.Fatalf("expected 1 reset_password mail_send_log row sent, got %d", resetLogCount)
	}
}
