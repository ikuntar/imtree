// email_code_test.go:邮箱规范化、验证码生命周期、双方式改密/绑定/修改邮箱、
// 带邮箱验证码邀请注册行为用例。
package auth

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// updateUserProfile 设置测试用户邮箱(空串=未绑定)与口令哈希。
func updateUserProfile(t *testing.T, db *sql.DB, id, email, passHash string) {
	t.Helper()
	var emailArg any
	if email != "" {
		emailArg = email
	}
	if _, err := db.Exec(`UPDATE users SET email=?, pass_hash=? WHERE id=?`, emailArg, passHash, id); err != nil {
		t.Fatalf("更新用户资料: %v", err)
	}
}

// setupTwoDevices 登记 dev-cur/dev-other 两台设备并各自签发活跃凭证。
func setupTwoDevices(t *testing.T, s *Service, ctx context.Context, userID string) {
	t.Helper()
	for _, d := range []string{"dev-cur", "dev-other"} {
		if _, err := s.UpsertDevice(ctx, userID, d, "h-"+d, ""); err != nil {
			t.Fatalf("登记设备 %s: %v", d, err)
		}
		if _, err := s.IssuePair(ctx, userID, d); err != nil {
			t.Fatalf("签发凭证 %s: %v", d, err)
		}
	}
}

func countActiveTokens(t *testing.T, db *sql.DB, userID, deviceID string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM issued_tokens
		WHERE user_id=? AND device_id=? AND status='active'`, userID, deviceID).Scan(&n); err != nil {
		t.Fatalf("查活跃凭证: %v", err)
	}
	return n
}

func deviceRevokedState(t *testing.T, db *sql.DB, userID, deviceID string) (tokenHash string, revoked int) {
	t.Helper()
	if err := db.QueryRow(`SELECT COALESCE(token_hash,''), revoked FROM devices
		WHERE user_id=? AND id=?`, userID, deviceID).Scan(&tokenHash, &revoked); err != nil {
		t.Fatalf("查设备状态: %v", err)
	}
	return tokenHash, revoked
}

func latestEmailCodeState(t *testing.T, db *sql.DB, email, purpose string) (attempts int, consumedAt int64) {
	t.Helper()
	if err := db.QueryRow(`SELECT attempts, COALESCE(consumed_at,0) FROM email_codes
		WHERE email=? AND purpose=? ORDER BY created_at DESC, id DESC LIMIT 1`,
		email, purpose).Scan(&attempts, &consumedAt); err != nil {
		t.Fatalf("查验证码状态: %v", err)
	}
	return attempts, consumedAt
}

func TestNormalizeEmail(t *testing.T) {
	got, err := NormalizeEmail("  User.Name+tag@Example.COM \t")
	if err != nil {
		t.Fatalf("合法邮箱归一化应成功: %v", err)
	}
	if got != "user.name+tag@example.com" {
		t.Fatalf("归一化结果=%q,期望 user.name+tag@example.com", got)
	}
	if got, err := NormalizeEmail("A@B.CO"); err != nil || got != "a@b.co" {
		t.Fatalf("A@B.CO 应归一化为 a@b.co,实际 %q err=%v", got, err)
	}

	longTotal := strings.Repeat("a", 64) + "@" + strings.Repeat("b", 190) + ".com" // >254
	bad := []string{
		"",
		"   ",
		longTotal,
		strings.Repeat("a", 65) + "@example.com",
		"a b@example.com",
		"a\tb@example.com",
		"a\x01b@example.com",
		"a\rb@example.com",
		"a\nb@example.com",
		"a@localhost",
		"a@.example.com",
		"a@example.com.",
		"a@example..com",
		"Name <a@b.com>",
		"a@b@c.com",
	}
	for _, raw := range bad {
		if _, err := NormalizeEmail(raw); errCode(err) != ErrCodeBadRequest {
			t.Errorf("NormalizeEmail(%q) 应 ERR_BAD_REQUEST,实际 %v [%s]", raw, err, errCode(err))
		}
	}
}

func TestValidateUsername(t *testing.T) {
	good := []string{
		"alice",
		"张三",
		strings.Repeat("a", 64),
		strings.Repeat("名", 64),
	}
	for _, name := range good {
		if err := ValidateUsername(name); err != nil {
			t.Errorf("ValidateUsername(%q) 应通过,实际 %v", name, err)
		}
	}
	bad := []string{
		"",
		" alice",
		"alice ",
		"ali@ce",
		"ali\x01ce",
		"ali\x7fce",
		"ali\nce",
		strings.Repeat("a", 65),
		strings.Repeat("名", 65),
	}
	for _, name := range bad {
		if err := ValidateUsername(name); errCode(err) != ErrCodeBadRequest {
			t.Errorf("ValidateUsername(%q) 应 ERR_BAD_REQUEST,实际 %v [%s]", name, err, errCode(err))
		}
	}
}

func TestEmailCodeCooldown(t *testing.T) {
	s, _, clock := newService(t)
	ctx := context.Background()
	const email = "cooldown@example.com"

	code1, expiresAt, cooldownSecs, err := s.CreateEmailCode(ctx, email, "", EmailPurposeLogin)
	if err != nil {
		t.Fatalf("首次发码应成功: %v", err)
	}
	if cooldownSecs != 60 {
		t.Fatalf("cooldownSecs=%d,期望 60", cooldownSecs)
	}
	if expiresAt != clock.Now().Unix()+600 {
		t.Fatalf("expiresAt=%d,期望 now+600", expiresAt)
	}
	if len(code1) != 6 {
		t.Fatalf("验证码=%q,期望 6 位", code1)
	}
	if _, _, _, err := s.CreateEmailCode(ctx, email, "", EmailPurposeLogin); errCode(err) != ErrCodeRateLimited {
		t.Fatalf("冷却期内二次发码应 ERR_RATE_LIMITED,实际 %v [%s]", err, errCode(err))
	}
	clock.Advance(60 * time.Second)
	code2, _, _, err := s.CreateEmailCode(ctx, email, "", EmailPurposeLogin)
	if err != nil {
		t.Fatalf("冷却结束后发码应成功: %v", err)
	}
	if err := s.VerifyAndConsumeEmailCode(ctx, email, "", EmailPurposeLogin, code2); err != nil {
		t.Fatalf("新验证码应可校验消费: %v", err)
	}
	if err := s.VerifyAndConsumeEmailCode(ctx, email, "", EmailPurposeLogin, code1); err != ErrEmailCodeInvalid {
		t.Fatalf("旧验证码应已作废,实际 %v", err)
	}
}

func TestEmailCodePurposeIsolation(t *testing.T) {
	s, _, _ := newService(t)
	ctx := context.Background()
	const email = "isolation@example.com"

	code, _, _, err := s.CreateEmailCode(ctx, email, "", EmailPurposeLogin)
	if err != nil {
		t.Fatal(err)
	}
	for _, purpose := range []string{
		EmailPurposeRegister,
		EmailPurposeChangePassword,
		EmailPurposeChangeEmailOld,
		EmailPurposeChangeEmailNew,
		EmailPurposeBindEmail,
	} {
		if err := s.VerifyAndConsumeEmailCode(ctx, email, "", purpose, code); err != ErrEmailCodeInvalid {
			t.Fatalf("purpose=%s 不应命中 login 验证码,实际 %v", purpose, err)
		}
	}
	if err := s.VerifyAndConsumeEmailCode(ctx, email, "", EmailPurposeLogin, code); err != nil {
		t.Fatalf("原 login 验证码应仍有效: %v", err)
	}
}

func TestEmailCodeMaxAttemptsLockout(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()
	const email = "lock@example.com"

	code, _, _, err := s.CreateEmailCode(ctx, email, "", EmailPurposeLogin)
	if err != nil {
		t.Fatal(err)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	for i := 0; i < 5; i++ {
		if err := s.VerifyAndConsumeEmailCode(ctx, email, "", EmailPurposeLogin, wrong); err != ErrEmailCodeInvalid {
			t.Fatalf("第 %d 次错误码应 ErrEmailCodeInvalid,实际 %v", i+1, err)
		}
	}
	attempts, consumedAt := latestEmailCodeState(t, db, email, EmailPurposeLogin)
	if attempts != 5 {
		t.Fatalf("attempts=%d,期望 5(错误尝试必须提交)", attempts)
	}
	if consumedAt == 0 {
		t.Fatalf("达到 5 次失败后 consumed_at 应非 NULL")
	}
	if err := s.VerifyAndConsumeEmailCode(ctx, email, "", EmailPurposeLogin, code); err != ErrEmailCodeInvalid {
		t.Fatalf("锁定后正确码也应拒,实际 %v", err)
	}
}

func TestEmailCodeConcurrentDoubleSpend(t *testing.T) {
	s, _, _ := newService(t)
	ctx := context.Background()
	const email = "race@example.com"

	code, _, _, err := s.CreateEmailCode(ctx, email, "", EmailPurposeLogin)
	if err != nil {
		t.Fatal(err)
	}
	var ok, other int64
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.VerifyAndConsumeEmailCode(ctx, email, "", EmailPurposeLogin, code)
			if err == nil {
				atomic.AddInt64(&ok, 1)
			} else if err != ErrEmailCodeInvalid {
				atomic.AddInt64(&other, 1)
			}
		}()
	}
	wg.Wait()
	if other != 0 {
		t.Fatalf("并发出现非 ErrEmailCodeInvalid 失败: %d 例", other)
	}
	if ok != 1 {
		t.Fatalf("验证码并发双花!成功 %d 次,期望恰 1", ok)
	}
}

func TestChangePasswordByEmailCode(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()
	const uid = "u1"
	const email = "pw@example.com"

	oldHash, err := HashPassword("old-secret")
	if err != nil {
		t.Fatal(err)
	}
	updateUserProfile(t, db, uid, email, oldHash)
	setupTwoDevices(t, s, ctx, uid)
	code, _, _, err := s.CreateEmailCode(ctx, email, uid, EmailPurposeChangePassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ChangePasswordByEmailCode(ctx, uid, "dev-cur", code, "new-secret"); err != nil {
		t.Fatalf("邮箱验证码改密应成功: %v", err)
	}
	var newHash string
	if err := db.QueryRow(`SELECT pass_hash FROM users WHERE id=?`, uid).Scan(&newHash); err != nil {
		t.Fatal(err)
	}
	if !VerifyPasswordHash(newHash, "new-secret") || VerifyPasswordHash(newHash, "old-secret") {
		t.Fatal("pass_hash 未按新口令更新")
	}
	if countActiveTokens(t, db, uid, "dev-cur") == 0 {
		t.Fatal("当前设备应保留 active 凭证")
	}
	if countActiveTokens(t, db, uid, "dev-other") != 0 {
		t.Fatal("其他设备凭证应被吊销")
	}
	tokHash, revoked := deviceRevokedState(t, db, uid, "dev-other")
	if tokHash != "" || revoked != 1 {
		t.Fatalf("其他设备应 token_hash='' 且 revoked=1,得到 %q/%d", tokHash, revoked)
	}
}

func TestChangeEmailByPasswordBind(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()
	const uid = "u1"
	const newEmail = "bound@example.com"

	hash, err := HashPassword("old-secret")
	if err != nil {
		t.Fatal(err)
	}
	updateUserProfile(t, db, uid, "", hash)
	setupTwoDevices(t, s, ctx, uid)
	code, _, _, err := s.CreateEmailCode(ctx, newEmail, uid, EmailPurposeBindEmail)
	if err != nil {
		t.Fatal(err)
	}
	oldEmail, err := s.ChangeEmailByPassword(ctx, uid, "dev-cur", "old-secret", "Bound@Example.COM", code)
	if err != nil {
		t.Fatalf("首次绑定邮箱应成功: %v", err)
	}
	if oldEmail != "" {
		t.Fatalf("oldEmail=%q,期望空串", oldEmail)
	}
	var gotEmail string
	if err := db.QueryRow(`SELECT COALESCE(email,'') FROM users WHERE id=?`, uid).Scan(&gotEmail); err != nil {
		t.Fatal(err)
	}
	if gotEmail != newEmail {
		t.Fatalf("users.email=%q,期望 %q", gotEmail, newEmail)
	}
	if countActiveTokens(t, db, uid, "dev-cur") == 0 || countActiveTokens(t, db, uid, "dev-other") == 0 {
		t.Fatal("首次绑定邮箱不应吊销其他设备凭证")
	}
	if tokHash, revoked := deviceRevokedState(t, db, uid, "dev-other"); tokHash == "" || revoked != 0 {
		t.Fatalf("首次绑定不应清空/撤销其他设备,得到 %q/%d", tokHash, revoked)
	}
}

func TestChangeEmailByPasswordChange(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()
	const uid = "u1"
	const oldEmail = "old@example.com"
	const newEmail = "new@example.com"

	hash, err := HashPassword("old-secret")
	if err != nil {
		t.Fatal(err)
	}
	updateUserProfile(t, db, uid, oldEmail, hash)
	setupTwoDevices(t, s, ctx, uid)
	code, _, _, err := s.CreateEmailCode(ctx, newEmail, uid, EmailPurposeChangeEmailNew)
	if err != nil {
		t.Fatal(err)
	}
	gotOld, err := s.ChangeEmailByPassword(ctx, uid, "dev-cur", "old-secret", newEmail, code)
	if err != nil {
		t.Fatalf("密码+新邮箱码改绑应成功: %v", err)
	}
	if gotOld != oldEmail {
		t.Fatalf("oldEmail=%q,期望 %q", gotOld, oldEmail)
	}
	var gotEmail string
	if err := db.QueryRow(`SELECT COALESCE(email,'') FROM users WHERE id=?`, uid).Scan(&gotEmail); err != nil {
		t.Fatal(err)
	}
	if gotEmail != newEmail {
		t.Fatalf("users.email=%q,期望 %q", gotEmail, newEmail)
	}
	if countActiveTokens(t, db, uid, "dev-cur") == 0 {
		t.Fatal("当前设备应保留 active 凭证")
	}
	if countActiveTokens(t, db, uid, "dev-other") != 0 {
		t.Fatal("其他设备凭证应被吊销")
	}
	if tokHash, revoked := deviceRevokedState(t, db, uid, "dev-other"); tokHash != "" || revoked != 1 {
		t.Fatalf("其他设备应 token_hash='' 且 revoked=1,得到 %q/%d", tokHash, revoked)
	}
}

func TestChangeEmailByEmailCode(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()
	const uid = "u1"
	const oldEmail = "old@example.com"
	const newEmail = "new@example.com"

	updateUserProfile(t, db, uid, oldEmail, "x")
	setupTwoDevices(t, s, ctx, uid)
	oldCode, _, _, err := s.CreateEmailCode(ctx, oldEmail, uid, EmailPurposeChangeEmailOld)
	if err != nil {
		t.Fatal(err)
	}
	newCode, _, _, err := s.CreateEmailCode(ctx, newEmail, uid, EmailPurposeChangeEmailNew)
	if err != nil {
		t.Fatal(err)
	}
	gotOld, err := s.ChangeEmailByEmailCode(ctx, uid, "dev-cur", oldCode, "New@Example.COM", newCode)
	if err != nil {
		t.Fatalf("旧码+新码改绑应成功: %v", err)
	}
	if gotOld != oldEmail {
		t.Fatalf("oldEmail=%q,期望 %q", gotOld, oldEmail)
	}
	var gotEmail string
	if err := db.QueryRow(`SELECT COALESCE(email,'') FROM users WHERE id=?`, uid).Scan(&gotEmail); err != nil {
		t.Fatal(err)
	}
	if gotEmail != newEmail {
		t.Fatalf("users.email=%q,期望 %q", gotEmail, newEmail)
	}
	if countActiveTokens(t, db, uid, "dev-cur") == 0 {
		t.Fatal("当前设备应保留 active 凭证")
	}
	if countActiveTokens(t, db, uid, "dev-other") != 0 {
		t.Fatal("其他设备凭证应被吊销")
	}
	if tokHash, revoked := deviceRevokedState(t, db, uid, "dev-other"); tokHash != "" || revoked != 1 {
		t.Fatalf("其他设备应 token_hash='' 且 revoked=1,得到 %q/%d", tokHash, revoked)
	}
	if _, consumed := latestEmailCodeState(t, db, oldEmail, EmailPurposeChangeEmailOld); consumed == 0 {
		t.Fatal("旧邮箱验证码应已消费")
	}
	if _, consumed := latestEmailCodeState(t, db, newEmail, EmailPurposeChangeEmailNew); consumed == 0 {
		t.Fatal("新邮箱验证码应已消费")
	}
}

func TestChangeEmailByEmailCodeOldWrongDoesNotBurnNew(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()
	const uid = "u1"
	const oldEmail = "old@example.com"
	const newEmail = "new@example.com"

	updateUserProfile(t, db, uid, oldEmail, "x")
	oldCode, _, _, err := s.CreateEmailCode(ctx, oldEmail, uid, EmailPurposeChangeEmailOld)
	if err != nil {
		t.Fatal(err)
	}
	newCode, _, _, err := s.CreateEmailCode(ctx, newEmail, uid, EmailPurposeChangeEmailNew)
	if err != nil {
		t.Fatal(err)
	}
	wrongOld := "000000"
	if wrongOld == oldCode {
		wrongOld = "111111"
	}
	if _, err := s.ChangeEmailByEmailCode(ctx, uid, "dev-cur", wrongOld, newEmail, newCode); err != ErrEmailCodeInvalid {
		t.Fatalf("旧码错误应 ErrEmailCodeInvalid,实际 %v", err)
	}
	attempts, consumed := latestEmailCodeState(t, db, newEmail, EmailPurposeChangeEmailNew)
	if attempts != 0 || consumed != 0 {
		t.Fatalf("旧码错误不应消耗/计数新码: attempts=%d consumed=%d", attempts, consumed)
	}
	if oldAttempts, _ := latestEmailCodeState(t, db, oldEmail, EmailPurposeChangeEmailOld); oldAttempts != 1 {
		t.Fatalf("旧码错误应 attempts=1,得到 %d", oldAttempts)
	}
	gotOld, err := s.ChangeEmailByEmailCode(ctx, uid, "dev-cur", oldCode, newEmail, newCode)
	if err != nil {
		t.Fatalf("随后正确旧码+原新码应成功: %v", err)
	}
	if gotOld != oldEmail {
		t.Fatalf("oldEmail=%q,期望 %q", gotOld, oldEmail)
	}
}

func TestChangeEmailByEmailCodeNewWrongDoesNotBurnOld(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()
	const uid = "u1"
	const oldEmail = "old@example.com"
	const newEmail = "new@example.com"

	updateUserProfile(t, db, uid, oldEmail, "x")
	oldCode, _, _, err := s.CreateEmailCode(ctx, oldEmail, uid, EmailPurposeChangeEmailOld)
	if err != nil {
		t.Fatal(err)
	}
	newCode, _, _, err := s.CreateEmailCode(ctx, newEmail, uid, EmailPurposeChangeEmailNew)
	if err != nil {
		t.Fatal(err)
	}
	wrongNew := "000000"
	if wrongNew == newCode {
		wrongNew = "111111"
	}
	if _, err := s.ChangeEmailByEmailCode(ctx, uid, "dev-cur", oldCode, newEmail, wrongNew); err != ErrEmailCodeInvalid {
		t.Fatalf("新码错误应 ErrEmailCodeInvalid,实际 %v", err)
	}
	attempts, consumed := latestEmailCodeState(t, db, oldEmail, EmailPurposeChangeEmailOld)
	if attempts != 0 || consumed != 0 {
		t.Fatalf("新码错误不应消耗/计数旧码: attempts=%d consumed=%d", attempts, consumed)
	}
	if newAttempts, _ := latestEmailCodeState(t, db, newEmail, EmailPurposeChangeEmailNew); newAttempts != 1 {
		t.Fatalf("新码错误应 attempts=1,得到 %d", newAttempts)
	}
	gotOld, err := s.ChangeEmailByEmailCode(ctx, uid, "dev-cur", oldCode, newEmail, newCode)
	if err != nil {
		t.Fatalf("随后原旧码+正确新码应成功: %v", err)
	}
	if gotOld != oldEmail {
		t.Fatalf("oldEmail=%q,期望 %q", gotOld, oldEmail)
	}
}

func TestRegisterWithInviteEmail(t *testing.T) {
	t.Run("success", func(t *testing.T) {
		s, db, _ := newService(t)
		ctx := context.Background()
		invCode, invID, err := s.CreateInvite(ctx, "u1", "test")
		if err != nil {
			t.Fatal(err)
		}
		const email = "new@example.com"
		code, _, _, err := s.CreateEmailCode(ctx, email, "", EmailPurposeRegister)
		if err != nil {
			t.Fatal(err)
		}
		gotID, err := s.RegisterWithInviteEmail(ctx, invCode, "u-new", "newname",
			"New@Example.COM", code, "hash-placeholder", "member", s.Now().Unix())
		if err != nil {
			t.Fatalf("带邮箱验证码邀请注册应成功: %v", err)
		}
		if gotID != invID {
			t.Fatalf("返回邀请 id=%q,期望 %q", gotID, invID)
		}
		var name, gotEmail, passHash, role string
		if err := db.QueryRow(`SELECT name, COALESCE(email,''), pass_hash, role
			FROM users WHERE id='u-new'`).Scan(&name, &gotEmail, &passHash, &role); err != nil {
			t.Fatalf("查新用户: %v", err)
		}
		if name != "newname" || gotEmail != email || passHash != "hash-placeholder" || role != "member" {
			t.Fatalf("新用户字段不符: name=%q email=%q pass=%q role=%q", name, gotEmail, passHash, role)
		}
		var status, redeemedBy string
		var useCount int
		if err := db.QueryRow(`SELECT status, use_count, COALESCE(redeemed_by,'')
			FROM invites WHERE id=?`, invID).Scan(&status, &useCount, &redeemedBy); err != nil {
			t.Fatal(err)
		}
		if status != "redeemed" || useCount != 1 || redeemedBy != "u-new" {
			t.Fatalf("邀请未正确核销: status=%q use_count=%d redeemed_by=%q", status, useCount, redeemedBy)
		}
		if attempts, consumed := latestEmailCodeState(t, db, email, EmailPurposeRegister); attempts != 0 || consumed == 0 {
			t.Fatalf("注册邮箱验证码应已消费: attempts=%d consumed=%d", attempts, consumed)
		}
	})

	t.Run("invalid_email_code", func(t *testing.T) {
		s, db, _ := newService(t)
		ctx := context.Background()
		invCode, invID, err := s.CreateInvite(ctx, "u1", "test")
		if err != nil {
			t.Fatal(err)
		}
		const email = "new@example.com"
		code, _, _, err := s.CreateEmailCode(ctx, email, "", EmailPurposeRegister)
		if err != nil {
			t.Fatal(err)
		}
		wrong := "000000"
		if wrong == code {
			wrong = "111111"
		}
		id, err := s.RegisterWithInviteEmail(ctx, invCode, "u-new", "newname",
			email, wrong, "hash-placeholder", "member", s.Now().Unix())
		if err != ErrEmailCodeInvalid {
			t.Fatalf("错误邮箱码应 ErrEmailCodeInvalid,实际 %v (id=%q)", err, id)
		}
		var users int
		if err := db.QueryRow(`SELECT COUNT(*) FROM users WHERE id='u-new'`).Scan(&users); err != nil {
			t.Fatal(err)
		}
		if users != 0 {
			t.Fatalf("错误邮箱码不得建号,得到 %d 行", users)
		}
		var status string
		var useCount int
		if err := db.QueryRow(`SELECT status, use_count FROM invites WHERE id=?`, invID).Scan(&status, &useCount); err != nil {
			t.Fatal(err)
		}
		if status != "pending" || useCount != 0 {
			t.Fatalf("错误邮箱码不得核销邀请: status=%q use_count=%d", status, useCount)
		}
		if attempts, consumed := latestEmailCodeState(t, db, email, EmailPurposeRegister); attempts != 1 || consumed != 0 {
			t.Fatalf("错误尝试应提交且未消费: attempts=%d consumed=%d", attempts, consumed)
		}
	})

	t.Run("invalid_invite_code", func(t *testing.T) {
		s, db, _ := newService(t)
		ctx := context.Background()
		const email = "new@example.com"
		code, _, _, err := s.CreateEmailCode(ctx, email, "", EmailPurposeRegister)
		if err != nil {
			t.Fatal(err)
		}
		id, err := s.RegisterWithInviteEmail(ctx, "INVALID-INVITE-CODE", "u-new", "newname",
			email, code, "hash-placeholder", "member", s.Now().Unix())
		if err != ErrInviteInvalid {
			t.Fatalf("无效邀请码应 ErrInviteInvalid,实际 %v (id=%q)", err, id)
		}
		var users int
		if err := db.QueryRow(`SELECT COUNT(*) FROM users WHERE id='u-new'`).Scan(&users); err != nil {
			t.Fatal(err)
		}
		if users != 0 {
			t.Fatalf("无效邀请码不得建号,得到 %d 行", users)
		}
		if attempts, consumed := latestEmailCodeState(t, db, email, EmailPurposeRegister); attempts != 0 || consumed != 0 {
			t.Fatalf("邀请核销失败应回滚验证码消费: attempts=%d consumed=%d", attempts, consumed)
		}
	})

	t.Run("duplicate_email", func(t *testing.T) {
		s, db, _ := newService(t)
		ctx := context.Background()
		const taken = "taken@example.com"
		updateUserProfile(t, db, "u1", taken, "x")
		invCode, invID, err := s.CreateInvite(ctx, "u1", "test")
		if err != nil {
			t.Fatal(err)
		}
		code, _, _, err := s.CreateEmailCode(ctx, taken, "", EmailPurposeRegister)
		if err != nil {
			t.Fatal(err)
		}
		id, err := s.RegisterWithInviteEmail(ctx, invCode, "u-new", "newname",
			"Taken@Example.COM", code, "hash-placeholder", "member", s.Now().Unix())
		if err != ErrEmailConflict {
			t.Fatalf("重复邮箱应 ErrEmailConflict,实际 %v (id=%q)", err, id)
		}
		var users int
		if err := db.QueryRow(`SELECT COUNT(*) FROM users WHERE id='u-new'`).Scan(&users); err != nil {
			t.Fatal(err)
		}
		if users != 0 {
			t.Fatalf("重复邮箱不得建号,得到 %d 行", users)
		}
		var status string
		var useCount int
		if err := db.QueryRow(`SELECT status, use_count FROM invites WHERE id=?`, invID).Scan(&status, &useCount); err != nil {
			t.Fatal(err)
		}
		if status != "pending" || useCount != 0 {
			t.Fatalf("重复邮箱不得核销邀请: status=%q use_count=%d", status, useCount)
		}
		if attempts, consumed := latestEmailCodeState(t, db, taken, EmailPurposeRegister); attempts != 0 || consumed != 0 {
			t.Fatalf("邮箱冲突回滚应保持验证码未消费: attempts=%d consumed=%d", attempts, consumed)
		}
	})
}

func TestEmailCodeTrackedDeleteClearsCooldown(t *testing.T) {
	s, db, clock := newService(t)
	ctx := context.Background()
	const email = "tracked-delete@example.com"

	id, code, expiresAt, cooldownSecs, err := s.CreateEmailCodeTracked(ctx, email, "", EmailPurposeLogin)
	if err != nil {
		t.Fatalf("首次发码应成功: %v", err)
	}
	if id == "" || len(code) != 6 || cooldownSecs != 60 || expiresAt != clock.Now().Unix()+600 {
		t.Fatalf("发码返回不符: id=%q code=%q cooldown=%d expiresAt=%d", id, code, cooldownSecs, expiresAt)
	}
	if _, _, _, _, err := s.CreateEmailCodeTracked(ctx, email, "", EmailPurposeLogin); errCode(err) != ErrCodeRateLimited {
		t.Fatalf("冷却期内二次发码应 ERR_RATE_LIMITED,实际 %v [%s]", err, errCode(err))
	}
	if err := s.DeleteEmailCode(ctx, id); err != nil {
		t.Fatalf("删除验证码应成功: %v", err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM email_codes WHERE id=?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("旧验证码行应已删除,剩余 %d 行", n)
	}
	id2, _, _, _, err := s.CreateEmailCodeTracked(ctx, email, "", EmailPurposeLogin)
	if err != nil {
		t.Fatalf("删除后不拨表重发应成功: %v", err)
	}
	if id2 == id {
		t.Fatalf("重发应生成新行,id 仍为 %q", id2)
	}
	if err := s.DeleteEmailCode(ctx, ""); err != nil {
		t.Fatalf("空 id 删除应返回 nil,实际 %v", err)
	}
}
