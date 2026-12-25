// auth_adapter_test.go:agent 登录(method=agent/agent_token,Q11)与密码/邮箱
// 验证码登录(identifier/email_code,Task 3B)分派及错误口径用例。
package adapters

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"imtree/internal/auth"
	"imtree/internal/frame"
	"imtree/internal/store"
)

// noopStore 满足 auth.Store;仅为构造 Service(agent 路径不经存储)。
type noopStore struct{}

func (noopStore) InTx(context.Context, func(tx *sql.Tx) error) error       { return nil }
func (noopStore) QueryRow(context.Context, string, ...any) *sql.Row        { return nil }
func (noopStore) Query(context.Context, string, ...any) (*sql.Rows, error) { return nil, nil }

func newAgentAdapter(t *testing.T) *AuthAdapter {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid := "k1"
	sign := func(msg []byte) (string, []byte, error) { return kid, ed25519.Sign(priv, msg), nil }
	verify := func(k string, msg, sig []byte) error {
		if k != kid {
			return fmt.Errorf("未知 kid %q", k)
		}
		if !ed25519.Verify(pub, msg, sig) {
			return fmt.Errorf("验签失败")
		}
		return nil
	}
	return &AuthAdapter{Svc: auth.NewService(noopStore{}, nil, sign, verify)}
}

func TestAuthenticateAgent(t *testing.T) {
	a := newAgentAdapter(t)
	ctx := context.Background()
	tok, err := a.Svc.IssueAgentToken(ctx, "agent-1", []string{"svc:connect"}, time.Minute)
	if err != nil {
		t.Fatalf("签发 agent 凭证: %v", err)
	}
	method, dev := "agent", "dev-1"

	// 正例:有效 agent token → L2 principal agent:<id>。
	res, err := a.Authenticate("agent", &frame.AuthPayload{Method: &method, Token: tok, DeviceID: &dev})
	if err != nil {
		t.Fatalf("agent 登录应成功: %v", err)
	}
	if res.AuthResult.UserID != "agent:agent-1" {
		t.Fatalf("principal 应为 agent:agent-1,得到 %q", res.AuthResult.UserID)
	}
	if res.OK == nil || res.OK.ExpiresAt == nil {
		t.Fatal("AUTH_OK 应带 expires_at")
	}
	// 别名 method=agent_token 同入口(帧层词表写法)。
	if _, err := a.Authenticate("agent_token", &frame.AuthPayload{Method: &method, Token: tok, DeviceID: &dev}); err != nil {
		t.Fatalf("method=agent_token 应成功: %v", err)
	}

	// 负例:坏 token → 拒。
	if _, err := a.Authenticate("agent", &frame.AuthPayload{Method: &method, Token: "not-a-token", DeviceID: &dev}); err == nil {
		t.Fatal("坏 token 应拒")
	}
	// 负例:空 token → 拒。
	if _, err := a.Authenticate("agent", &frame.AuthPayload{Method: &method, DeviceID: &dev}); err == nil {
		t.Fatal("空 token 应拒")
	}
}

// newRealAuthAdapter 真 SQLite + 真 auth.Service(含签发密钥与初始化表)。
func newRealAuthAdapter(t *testing.T) (*AuthAdapter, *store.DB) {
	t.Helper()
	db := newAdapterDB(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid := "test-kid-1"
	sign := func(msg []byte) (string, []byte, error) { return kid, ed25519.Sign(priv, msg), nil }
	verify := func(k string, msg, sig []byte) error {
		if k != kid {
			return fmt.Errorf("未知 kid %q", k)
		}
		if !ed25519.Verify(pub, msg, sig) {
			return fmt.Errorf("验签失败")
		}
		return nil
	}
	svc := auth.NewService(db, nil, sign, verify)
	if err := svc.Init(context.Background()); err != nil {
		t.Fatalf("auth.Service.Init: %v", err)
	}
	return &AuthAdapter{Svc: svc, DB: db, VerifyPassword: auth.VerifyPasswordHash}, db
}

// seedAuthUser 插入测试账号;email 为空时写 NULL(不占唯一索引)。
func seedAuthUser(t *testing.T, db *store.DB, id, name, email, password string, disabled int) {
	t.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	var emailVal any
	if email != "" {
		emailVal = email
	}
	if _, err := db.ExecRaw(context.Background(),
		`INSERT INTO users(id,name,email,pass_hash,role,disabled,created_at)
		 VALUES(?,?,?,?, 'member', ?, 1)`,
		id, name, emailVal, hash, disabled); err != nil {
		t.Fatalf("seed user %s: %v", id, err)
	}
}

// emailCodeHashForTest 复刻 auth.hashEmailCode 口径。
func emailCodeHashForTest(purpose, email, code, salt string) string {
	sum := sha256.Sum256([]byte("imtree-email-code-v1|" + salt + "|" + purpose + "|" + email + "|" + code))
	return hex.EncodeToString(sum[:])
}

// seedEmailCode 直接播种 email_codes 行(登录码/指定过期时刻;userID 空串写 NULL)。
func seedEmailCode(t *testing.T, db *store.DB, id, userID, email, purpose, code string, expiresAt int64) {
	t.Helper()
	salt := "test-salt-" + id
	var uidArg any
	if userID != "" {
		uidArg = userID
	}
	if _, err := db.ExecRaw(context.Background(),
		`INSERT INTO email_codes(id,user_id,email,purpose,code_hash,salt,expires_at,created_at)
		 VALUES(?,?,?,?,?,?,?,?)`,
		id, uidArg, email, purpose, emailCodeHashForTest(purpose, email, code, salt), salt, expiresAt, time.Now().Unix()); err != nil {
		t.Fatalf("seed email_codes %s: %v", id, err)
	}
}

// TestAuthenticatePasswordIdentifiers 密码登录标识路由:username / user_id(经
// Identifier 与旧字段 Username)/ 邮箱(大写+首尾空格)/ identifier 优先级。
func TestAuthenticatePasswordIdentifiers(t *testing.T) {
	a, db := newRealAuthAdapter(t)
	seedAuthUser(t, db, "u-alice", "alice", "alice@example.com", "alice-secret", 0)
	seedAuthUser(t, db, "u-bob", "bob", "bob@example.com", "bob-secret", 0)

	method := "password"
	cases := []struct {
		name              string
		ident, legacyUser string
		password          string
	}{
		{"用户名(旧字段)", "", "alice", "alice-secret"},
		{"用户名(Identifier)", "alice", "", "alice-secret"},
		{"用户名带首尾空格(Identifier)", "  alice  ", "", "alice-secret"},
		{"user_id(Identifier)", "u-alice", "", "alice-secret"},
		{"user_id(旧字段 Username)", "", "u-alice", "alice-secret"},
		{"邮箱(大写+首尾空格)", "  ALICE@Example.COM  ", "", "alice-secret"},
		{"Identifier 优先于 Username", "alice", "bob", "alice-secret"},
	}
	for i, tc := range cases {
		dev := fmt.Sprintf("dev-pw-%d", i)
		res, err := a.Authenticate("password", &frame.AuthPayload{
			Method: &method, Identifier: tc.ident, Username: tc.legacyUser,
			Password: tc.password, DeviceID: &dev,
		})
		if err != nil {
			t.Fatalf("%s: 登录应成功,实际 %v", tc.name, err)
		}
		if res.AuthResult.UserID != "user:u-alice" {
			t.Fatalf("%s: UserID 应为 user:u-alice,得到 %q", tc.name, res.AuthResult.UserID)
		}
		if res.OK == nil || res.OK.AccessToken == "" || res.OK.RefreshToken == "" {
			t.Fatalf("%s: AUTH_OK 应下发 access/refresh", tc.name)
		}
	}

	// 空标识/空口令 → 未认证。
	for _, p := range []*frame.AuthPayload{
		{Method: &method, Password: "alice-secret", DeviceID: ptr("dev-empty-1")},
		{Method: &method, Identifier: "alice", DeviceID: ptr("dev-empty-2")},
	} {
		if _, err := a.Authenticate("password", p); !errors.Is(err, auth.ErrNotAuthenticated) {
			t.Fatalf("空标识/空口令应 ErrNotAuthenticated,实际 %v", err)
		}
	}
}

func ptr(s string) *string { return &s }

// TestAuthenticatePasswordUnknownEmailAndWrongPasswordSameError 未知邮箱与错口令
// 返回同一错误(防枚举口径)。
func TestAuthenticatePasswordUnknownEmailAndWrongPasswordSameError(t *testing.T) {
	a, db := newRealAuthAdapter(t)
	seedAuthUser(t, db, "u-known", "known", "known@example.com", "correct-secret", 0)
	method := "password"

	dev1 := "dev-unk"
	_, errUnknown := a.Authenticate("password", &frame.AuthPayload{
		Method: &method, Identifier: "nobody@example.com", Password: "whatever", DeviceID: &dev1,
	})
	dev2 := "dev-wrong"
	_, errWrong := a.Authenticate("password", &frame.AuthPayload{
		Method: &method, Identifier: "known@example.com", Password: "wrong-secret", DeviceID: &dev2,
	})
	if errUnknown == nil || errWrong == nil {
		t.Fatalf("未知邮箱/错密码都应拒绝,实际 %v / %v", errUnknown, errWrong)
	}
	if !errors.Is(errUnknown, auth.ErrUserNotFound) || !errors.Is(errWrong, auth.ErrUserNotFound) {
		t.Fatalf("应同返回 ErrUserNotFound,实际 %v / %v", errUnknown, errWrong)
	}
	if errUnknown.Error() != errWrong.Error() {
		t.Fatalf("未知邮箱与错密码错误不一致: %q vs %q", errUnknown, errWrong)
	}
}

// TestAuthEmailCodeDisabled 邮箱验证码登录关闭时回 ERR_MAIL_UNAVAILABLE,且
// 不得消费验证码;重新开启后同一验证码仍可成功登录。
func TestAuthEmailCodeDisabled(t *testing.T) {
	a, db := newRealAuthAdapter(t)
	seedAuthUser(t, db, "u-mail-off", "mailuser", "mail@example.com", "mail-secret", 0)
	seedEmailCode(t, db, "ec-login-off", "u-mail-off", "mail@example.com", auth.EmailPurposeLogin,
		"123456", time.Now().Add(10*time.Minute).Unix())
	method := "email_code"

	a.AllowEmailLogin = func() bool { return false }
	dev1 := "dev-mail-off"
	_, err := a.Authenticate("email_code", &frame.AuthPayload{
		Method: &method, Email: "mail@example.com", Code: "123456", DeviceID: &dev1,
	})
	if err == nil {
		t.Fatal("邮箱验证码登录关闭时应拒登")
	}
	if auth.CodeOf(err) != auth.ErrCodeMailUnavailable {
		t.Fatalf("邮箱验证码登录关闭应回 ERR_MAIL_UNAVAILABLE,实际 %v", err)
	}

	// 关闭期间不得消费验证码:重新开启后同一验证码仍可登录。
	a.AllowEmailLogin = func() bool { return true }
	dev2 := "dev-mail-on"
	res, err := a.Authenticate("email_code", &frame.AuthPayload{
		Method: &method, Email: "mail@example.com", Code: "123456", DeviceID: &dev2,
	})
	if err != nil {
		t.Fatalf("重新开启邮箱验证码登录后验证码应仍有效: %v", err)
	}
	if res.AuthResult.UserID != "user:u-mail-off" {
		t.Fatalf("UserID 应为 user:u-mail-off,得到 %q", res.AuthResult.UserID)
	}
}

// TestAuthenticateEmailCodeLogin 邮箱(含大写/首尾空格)+验证码登录成功,且验证码
// 一次性不可复用。
func TestAuthenticateEmailCodeLogin(t *testing.T) {
	a, db := newRealAuthAdapter(t)
	seedAuthUser(t, db, "u-mail", "mailuser", "mail@example.com", "mail-secret", 0)
	seedEmailCode(t, db, "ec-login-1", "u-mail", "mail@example.com", auth.EmailPurposeLogin,
		"123456", time.Now().Add(10*time.Minute).Unix())
	method := "email_code"

	dev := "dev-mail"
	res, err := a.Authenticate("email_code", &frame.AuthPayload{
		Method: &method, Email: "  MAIL@Example.COM  ", Code: " 123456 ", DeviceID: &dev,
	})
	if err != nil {
		t.Fatalf("邮箱验证码登录应成功: %v", err)
	}
	if res.AuthResult.UserID != "user:u-mail" {
		t.Fatalf("UserID 应为 user:u-mail,得到 %q", res.AuthResult.UserID)
	}
	if res.OK == nil || res.OK.AccessToken == "" || res.OK.RefreshToken == "" {
		t.Fatal("AUTH_OK 应下发 access/refresh")
	}

	// 同一验证码再次提交:一次性消费,必须拒绝。
	dev2 := "dev-mail-2"
	if _, err := a.Authenticate("email_code", &frame.AuthPayload{
		Method: &method, Email: "mail@example.com", Code: "123456", DeviceID: &dev2,
	}); err == nil {
		t.Fatal("验证码复用应被拒绝")
	} else if auth.CodeOf(err) != auth.ErrCodeNotAuthenticated {
		t.Fatalf("验证码复用应回 ERR_NOT_AUTHENTICATED,实际 %v", err)
	}
}

// TestAuthenticateEmailCodeRejects 错码/过期码/停用账号/未知邮箱拒登。
func TestAuthenticateEmailCodeRejects(t *testing.T) {
	method := "email_code"

	t.Run("错码", func(t *testing.T) {
		a, db := newRealAuthAdapter(t)
		seedAuthUser(t, db, "u-mail", "mailuser", "mail@example.com", "mail-secret", 0)
		seedEmailCode(t, db, "ec-wrong", "u-mail", "mail@example.com", auth.EmailPurposeLogin,
			"123456", time.Now().Add(10*time.Minute).Unix())
		dev := "dev-wrong-code"
		_, err := a.Authenticate("email_code", &frame.AuthPayload{
			Method: &method, Email: "mail@example.com", Code: "654321", DeviceID: &dev,
		})
		if err == nil {
			t.Fatal("错码应拒登")
		}
		if auth.CodeOf(err) != auth.ErrCodeNotAuthenticated {
			t.Fatalf("错码应回 ERR_NOT_AUTHENTICATED,实际 %v", err)
		}
	})

	t.Run("过期码", func(t *testing.T) {
		a, db := newRealAuthAdapter(t)
		seedAuthUser(t, db, "u-mail", "mailuser", "mail@example.com", "mail-secret", 0)
		seedEmailCode(t, db, "ec-expired", "u-mail", "mail@example.com", auth.EmailPurposeLogin,
			"123456", time.Now().Add(-time.Minute).Unix())
		dev := "dev-expired-code"
		_, err := a.Authenticate("email_code", &frame.AuthPayload{
			Method: &method, Email: "mail@example.com", Code: "123456", DeviceID: &dev,
		})
		if err == nil {
			t.Fatal("过期码应拒登")
		}
		if auth.CodeOf(err) != auth.ErrCodeNotAuthenticated {
			t.Fatalf("过期码应回 ERR_NOT_AUTHENTICATED,实际 %v", err)
		}
	})

	t.Run("停用账号", func(t *testing.T) {
		a, db := newRealAuthAdapter(t)
		seedAuthUser(t, db, "u-disabled", "disabled", "disabled@example.com", "disabled-secret", 1)
		seedEmailCode(t, db, "ec-disabled", "u-disabled", "disabled@example.com", auth.EmailPurposeLogin,
			"123456", time.Now().Add(10*time.Minute).Unix())
		dev := "dev-disabled"
		_, err := a.Authenticate("email_code", &frame.AuthPayload{
			Method: &method, Email: "disabled@example.com", Code: "123456", DeviceID: &dev,
		})
		if err == nil {
			t.Fatal("停用账号应拒登")
		}
		if auth.CodeOf(err) != auth.ErrCodeAccountDisabled {
			t.Fatalf("停用账号应回 ERR_ACCOUNT_DISABLED,实际 %v", err)
		}
		// 停用拦截在设备登记之前:不得留下设备行。
		var n int
		if err := db.QueryRow(context.Background(),
			`SELECT COUNT(*) FROM devices WHERE user_id='u-disabled'`).Scan(&n); err != nil {
			t.Fatalf("查设备: %v", err)
		}
		if n != 0 {
			t.Fatalf("停用拒登不应登记设备,实际 %d 行", n)
		}
	})

	t.Run("未知邮箱", func(t *testing.T) {
		a, _ := newRealAuthAdapter(t)
		dev := "dev-unknown-mail"
		_, err := a.Authenticate("email_code", &frame.AuthPayload{
			Method: &method, Email: "ghost@example.com", Code: "123456", DeviceID: &dev,
		})
		if !errors.Is(err, auth.ErrEmailCodeInvalid) {
			t.Fatalf("未知邮箱应回 ErrEmailCodeInvalid,实际 %v", err)
		}
	})

	t.Run("绑定其他用户", func(t *testing.T) {
		a, db := newRealAuthAdapter(t)
		seedAuthUser(t, db, "u-mail", "mailuser", "mail@example.com", "mail-secret", 0)
		seedAuthUser(t, db, "u-other", "otheruser", "other@example.com", "other-secret", 0)
		seedEmailCode(t, db, "ec-other-uid", "u-other", "mail@example.com", auth.EmailPurposeLogin,
			"123456", time.Now().Add(10*time.Minute).Unix())
		dev := "dev-other-uid"
		_, err := a.Authenticate("email_code", &frame.AuthPayload{
			Method: &method, Email: "mail@example.com", Code: "123456", DeviceID: &dev,
		})
		if !errors.Is(err, auth.ErrEmailCodeInvalid) {
			t.Fatalf("绑定其他用户的登录码应回 ErrEmailCodeInvalid,实际 %v", err)
		}
	})

	t.Run("缺字段", func(t *testing.T) {
		a, _ := newRealAuthAdapter(t)
		dev := "dev-missing"
		for _, p := range []*frame.AuthPayload{
			{Method: &method, Code: "123456", DeviceID: &dev},
			{Method: &method, Email: "mail@example.com", DeviceID: &dev},
		} {
			if _, err := a.Authenticate("email_code", p); !errors.Is(err, auth.ErrNotAuthenticated) {
				t.Fatalf("缺 email/code 应 ErrNotAuthenticated,实际 %v", err)
			}
		}
	})
}

// TestAuthAccessAndRefreshDeviceBinding H-2 + L-5 回归:
// 1. access_token 与 refresh 携带不匹配 device_id 均返回 ERR_DEVICE_MISMATCH 且不消耗 refresh;
// 2. L1 登录写入 DevicePubkey,后续 access_token 复用保持该公钥,口令登录清空该公钥。
func TestAuthAccessAndRefreshDeviceBinding(t *testing.T) {
	a, db := newRealAuthAdapter(t)
	seedAuthUser(t, db, "u-dev", "devuser", "dev@example.com", "dev-secret", 0)
	ctx := context.Background()

	// Create and redeem L1 code with Ed25519 proof.
	l1Code, _, err := a.Svc.CreateL1Code(ctx, "u-dev", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64url(pub)
	devA := "dev-A"
	msg := "imtree-proof-v1|" + auth.HashCode(l1Code) + "|" + devA
	sigB64 := base64url(ed25519.Sign(priv, []byte(msg)))
	mL1 := "l1_token"
	l1Res, err := a.Authenticate("l1_token", &frame.AuthPayload{
		Method: &mL1, Token: l1Code, DeviceID: &devA,
		Proof: &frame.AuthProof{Pubkey: pubB64, Sig: sigB64},
	})
	if err != nil {
		t.Fatalf("L1 login failed: %v", err)
	}
	if l1Res.DevicePubkey == "" {
		t.Fatal("L1 login should populate DevicePubkey")
	}
	if l1Res.DeviceID != devA {
		t.Fatalf("DeviceID = %q, want %q", l1Res.DeviceID, devA)
	}

	// Wrong device_id with access_token -> ERR_DEVICE_MISMATCH.
	mTok := "access_token"
	devGhost := "dev-ghost"
	if _, err := a.Authenticate("access_token", &frame.AuthPayload{
		Method: &mTok, Token: l1Res.OK.AccessToken, DeviceID: &devGhost,
	}); auth.CodeOf(err) != auth.ErrCodeDeviceMismatch {
		t.Fatalf("access_token mismatch expected ERR_DEVICE_MISMATCH, got %v", err)
	}

	// Matching device_id with access_token -> succeeds and preserves DevicePubkey.
	okRes, err := a.Authenticate("access_token", &frame.AuthPayload{
		Method: &mTok, Token: l1Res.OK.AccessToken, DeviceID: &devA,
	})
	if err != nil {
		t.Fatalf("access_token match failed: %v", err)
	}
	if okRes.DevicePubkey != l1Res.DevicePubkey || okRes.DeviceID != devA {
		t.Fatalf("access_token should preserve DevicePubkey/DeviceID: got %+v vs %+v", okRes, l1Res)
	}

	// Wrong device_id with refresh_token -> ERR_DEVICE_MISMATCH and refresh NOT rotated.
	if _, err := a.Authenticate("access_token", &frame.AuthPayload{
		Method: &mTok, Token: l1Res.OK.RefreshToken, DeviceID: &devGhost,
	}); auth.CodeOf(err) != auth.ErrCodeDeviceMismatch {
		t.Fatalf("refresh_token mismatch expected ERR_DEVICE_MISMATCH, got %v", err)
	}
	rotRes, err := a.Authenticate("access_token", &frame.AuthPayload{
		Method: &mTok, Token: l1Res.OK.RefreshToken, DeviceID: &devA,
	})
	if err != nil {
		t.Fatalf("refresh_token should remain usable after mismatch rejection: %v", err)
	}
	if rotRes.DevicePubkey != l1Res.DevicePubkey {
		t.Fatalf("rotated session should preserve DevicePubkey, got %q", rotRes.DevicePubkey)
	}

	// Password login on same device clears prior L1 DevicePubkey binding.
	mPW := "password"
	pwRes, err := a.Authenticate("password", &frame.AuthPayload{
		Method: &mPW, Identifier: "devuser", Password: "dev-secret", DeviceID: &devA,
	})
	if err != nil {
		t.Fatalf("password login failed: %v", err)
	}
	if pwRes.DevicePubkey != "" {
		t.Fatalf("password login should clear DevicePubkey, got %q", pwRes.DevicePubkey)
	}
}

func base64url(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}
