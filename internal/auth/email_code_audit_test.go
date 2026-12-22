// email_code_audit_test.go:认证/账号审计缺陷回归——改密/重置口令/验证码改密
// 必须作废该用户全部未消费邮箱验证码;用户名不得占用 32 位十六进制用户 ID 形态。
package auth

import (
	"context"
	"strings"
	"testing"
)

func TestChangePasswordRevokesUnusedEmailCodes(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()
	const uid = "u1"
	const email = "audit-change@example.com"

	oldHash, err := HashPassword("old-secret")
	if err != nil {
		t.Fatal(err)
	}
	updateUserProfile(t, db, uid, email, oldHash)
	code, _, _, err := s.CreateEmailCode(ctx, email, uid, EmailPurposeLogin)
	if err != nil {
		t.Fatalf("创建登录验证码: %v", err)
	}
	if err := s.ChangePassword(ctx, uid, "dev-cur", "old-secret", "new-secret"); err != nil {
		t.Fatalf("改密应成功: %v", err)
	}
	if err := s.VerifyAndConsumeEmailCode(ctx, email, uid, EmailPurposeLogin, code); err != ErrEmailCodeInvalid {
		t.Fatalf("改密后旧登录验证码应作废,实际 %v", err)
	}
}

func TestSetPasswordRevokesUnusedEmailCodes(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()
	const uid = "u1"
	const email = "audit-set@example.com"

	updateUserProfile(t, db, uid, email, "x")
	code, _, _, err := s.CreateEmailCode(ctx, email, uid, EmailPurposeLogin)
	if err != nil {
		t.Fatalf("创建登录验证码: %v", err)
	}
	if err := s.SetPassword(ctx, uid, "reset-secret"); err != nil {
		t.Fatalf("重置口令应成功: %v", err)
	}
	if err := s.VerifyAndConsumeEmailCode(ctx, email, uid, EmailPurposeLogin, code); err != ErrEmailCodeInvalid {
		t.Fatalf("重置口令后旧登录验证码应作废,实际 %v", err)
	}
}

func TestChangePasswordByEmailCodeRevokesOtherUnusedCodes(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()
	const uid = "u1"
	const email = "audit-pwcode@example.com"

	updateUserProfile(t, db, uid, email, "x")
	changeCode, _, _, err := s.CreateEmailCode(ctx, email, uid, EmailPurposeChangePassword)
	if err != nil {
		t.Fatalf("创建改密验证码: %v", err)
	}
	loginCode, _, _, err := s.CreateEmailCode(ctx, email, uid, EmailPurposeLogin)
	if err != nil {
		t.Fatalf("创建登录验证码: %v", err)
	}
	if err := s.ChangePasswordByEmailCode(ctx, uid, "dev-cur", changeCode, "new-secret"); err != nil {
		t.Fatalf("验证码改密应成功: %v", err)
	}
	if err := s.VerifyAndConsumeEmailCode(ctx, email, uid, EmailPurposeLogin, loginCode); err != ErrEmailCodeInvalid {
		t.Fatalf("验证码改密后其余未用验证码应作废,实际 %v", err)
	}
}

func TestValidateUsernameRejectsHex32(t *testing.T) {
	hex32 := []string{
		strings.Repeat("a", 32),
		strings.Repeat("A", 32),
		strings.Repeat("0", 32),
		"0123456789abcdef0123456789ABCDEF",
	}
	for _, name := range hex32 {
		if err := ValidateUsername(name); errCode(err) != ErrCodeBadRequest {
			t.Errorf("ValidateUsername(%q) 应 ERR_BAD_REQUEST,实际 %v [%s]", name, err, errCode(err))
		}
	}
	good := []string{
		"alice",
		strings.Repeat("a", 31),
		strings.Repeat("g", 32),
		strings.Repeat("a", 33),
		"张三",
	}
	for _, name := range good {
		if err := ValidateUsername(name); err != nil {
			t.Errorf("ValidateUsername(%q) 应通过,实际 %v", name, err)
		}
	}
}
