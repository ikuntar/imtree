// email_code.go:邮箱验证码生命周期(规范化/发码/校验/消费)与双方式
// 改密/绑定/修改邮箱(§3.1 邮箱验证码)。
package auth

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/mail"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// purpose 白名单值(与 email_codes.purpose CHECK 一致)。
const (
	EmailPurposeLogin          = "login"
	EmailPurposeRegister       = "register"
	EmailPurposeChangePassword = "change_password"
	EmailPurposeChangeEmailOld = "change_email_old"
	EmailPurposeChangeEmailNew = "change_email_new"
	EmailPurposeBindEmail      = "bind_email"
	EmailPurposeResetPassword  = "reset_password"
)

func validEmailPurpose(purpose string) bool {
	switch purpose {
	case EmailPurposeLogin, EmailPurposeRegister, EmailPurposeChangePassword,
		EmailPurposeChangeEmailOld, EmailPurposeChangeEmailNew, EmailPurposeBindEmail,
		EmailPurposeResetPassword:
		return true
	}
	return false
}

// NormalizeEmail 去除首尾空白并转小写;拒绝空、超长、空白/控制字符、
// display-name 形态以及 local/domain 结构非法。
func NormalizeEmail(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", newErr(ErrCodeBadRequest, "邮箱不能为空")
	}
	if len(s) > 254 {
		return "", newErr(ErrCodeBadRequest, "邮箱长度超过 254")
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '\r' || r == '\n' {
			return "", newErr(ErrCodeBadRequest, "邮箱含空白或控制字符")
		}
	}
	addr, err := mail.ParseAddress(s)
	if err != nil || addr.Address != s {
		return "", newErr(ErrCodeBadRequest, "邮箱格式非法")
	}
	local, domain, ok := strings.Cut(s, "@")
	if !ok || strings.Contains(domain, "@") || local == "" || len(local) > 64 ||
		domain == "" || !strings.Contains(domain, ".") ||
		strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") ||
		strings.Contains(domain, "..") {
		return "", newErr(ErrCodeBadRequest, "邮箱格式非法")
	}
	return s, nil
}

// ValidateUsername 校验展示名:无首尾空白、非空、≤64 rune、不含 @ 与控制字符。
func ValidateUsername(name string) error {
	if name == "" || strings.TrimSpace(name) != name {
		return newErr(ErrCodeBadRequest, "用户名不能为空或含首尾空白")
	}
	if utf8.RuneCountInString(name) > 64 {
		return newErr(ErrCodeBadRequest, "用户名长度超过 64 字符")
	}
	if isHex32(name) {
		return newErr(ErrCodeBadRequest, "用户名不能为 32 位十六进制(保留给用户 ID)")
	}
	for _, r := range name {
		if r == '@' || r < 0x20 || r == 0x7f {
			return newErr(ErrCodeBadRequest, "用户名含非法字符")
		}
	}
	return nil
}

// isHex32 判断是否为 32 位十六进制串(0-9a-fA-F,保留给用户 ID 形态)。
func isHex32(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

// GenerateEmailCode 生成 6 位十进制邮箱验证码(000000-999999)。
func GenerateEmailCode() (string, error) {
	n, err := cryptorand.Int(cryptorand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", fmt.Errorf("auth: 生成邮箱验证码: %w", err)
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// hashEmailCode 绑定盐/purpose/email/code 的 SHA-256 十六进制摘要。
func hashEmailCode(salt, purpose, email, code string) string {
	sum := sha256.Sum256([]byte("imtree-email-code-v1|" + salt + "|" +
		purpose + "|" + email + "|" + code))
	return fmt.Sprintf("%x", sum)
}

func (s *Service) emailCodeTTL() time.Duration {
	const def = 10 * time.Minute
	if s.cfg == nil || s.cfg.Mail.CodeTTL.Duration <= 0 {
		return def
	}
	return s.cfg.Mail.CodeTTL.Duration
}

func (s *Service) emailCodeCooldown() time.Duration {
	const def = 60 * time.Second
	if s.cfg == nil || s.cfg.Mail.CodeCooldown.Duration <= 0 {
		return def
	}
	return s.cfg.Mail.CodeCooldown.Duration
}

// EmailCodeCooldownSecs 返回配置的验证码发送冷却秒数(管理端响应防枚举取配置值)。
func (s *Service) EmailCodeCooldownSecs() int {
	return int(s.emailCodeCooldown() / time.Second)
}

func (s *Service) emailCodeMaxAttempts() int {
	const def = 5
	if s.cfg == nil || s.cfg.Mail.MaxAttempts <= 0 {
		return def
	}
	return s.cfg.Mail.MaxAttempts
}

// CreateEmailCode 生成并落库邮箱验证码;同邮箱同用途冷却期内拒绝。
func (s *Service) CreateEmailCode(ctx context.Context, email, userID, purpose string) (code string, expiresAt int64, cooldownSecs int, err error) {
	_, code, expiresAt, cooldownSecs, err = s.CreateEmailCodeTracked(ctx, email, userID, purpose)
	return code, expiresAt, cooldownSecs, err
}

// CreateEmailCodeTracked 生成并落库邮箱验证码,返回数据库行 id 供发送失败回滚。
func (s *Service) CreateEmailCodeTracked(ctx context.Context, email, userID, purpose string) (id, code string, expiresAt int64, cooldownSecs int, err error) {
	if !validEmailPurpose(purpose) {
		return "", "", 0, 0, newErr(ErrCodeBadRequest, "邮箱验证码用途非法: %s", purpose)
	}
	normEmail, err := NormalizeEmail(email)
	if err != nil {
		return "", "", 0, 0, err
	}
	now := s.Now().Unix()
	cooldown := int64(s.emailCodeCooldown() / time.Second)
	expiresAt = now + int64(s.emailCodeTTL()/time.Second)
	cooldownSecs = int(cooldown)
	maxAttempts := s.emailCodeMaxAttempts()

	id, err = newID()
	if err != nil {
		return "", "", 0, 0, err
	}
	saltBytes := make([]byte, 16)
	if _, err := cryptorand.Read(saltBytes); err != nil {
		return "", "", 0, 0, fmt.Errorf("auth: 生成验证码盐: %w", err)
	}
	salt := hex.EncodeToString(saltBytes)
	code, err = GenerateEmailCode()
	if err != nil {
		return "", "", 0, 0, err
	}
	var uid any
	if userID != "" {
		uid = userID
	}
	codeHash := hashEmailCode(salt, purpose, normEmail, code)
	err = s.store.InTx(ctx, func(tx *sql.Tx) error {
		var lastCreatedAt int64
		e := tx.QueryRowContext(ctx, `SELECT created_at FROM email_codes
			WHERE email=? AND purpose=? ORDER BY created_at DESC LIMIT 1`,
			normEmail, purpose).Scan(&lastCreatedAt)
		if e == nil {
			if now-lastCreatedAt < cooldown {
				return newErr(ErrCodeRateLimited, "验证码发送过于频繁,请 %d 秒后重试", cooldownSecs)
			}
		} else if !errors.Is(e, sql.ErrNoRows) {
			return newErr(ErrCodeInternal, "查发码冷却: %v", e)
		}
		if _, e := tx.ExecContext(ctx, `UPDATE email_codes SET consumed_at=?
			WHERE email=? AND purpose=? AND consumed_at IS NULL`,
			now, normEmail, purpose); e != nil {
			return newErr(ErrCodeInternal, "作废旧验证码: %v", e)
		}
		if _, e := tx.ExecContext(ctx, `INSERT INTO email_codes
			(id,email,user_id,purpose,code_hash,salt,attempts,max_attempts,expires_at,consumed_at,created_at)
			VALUES (?,?,?,?,?,?,0,?,?,NULL,?)`,
			id, normEmail, uid, purpose, codeHash, salt, maxAttempts, expiresAt, now); e != nil {
			return newErr(ErrCodeInternal, "落邮箱验证码: %v", e)
		}
		return nil
	})
	if err != nil {
		return "", "", 0, 0, err
	}
	return id, code, expiresAt, cooldownSecs, nil
}

// DeleteEmailCode 删除指定验证码行(发送失败时回滚,同时释放同邮箱同用途冷却)。
func (s *Service) DeleteEmailCode(ctx context.Context, id string) error {
	if id == "" {
		return nil
	}
	return s.store.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM email_codes WHERE id=?`, id); err != nil {
			return newErr(ErrCodeInternal, "回滚邮箱验证码: %v", err)
		}
		return nil
	})
}

// findEmailCodeTx 查最新一条未消费验证码(可选按 user_id 过滤)。
func findEmailCodeTx(ctx context.Context, tx *sql.Tx, email, userID, purpose string) (
	id, salt, codeHash string, attempts, maxAttempts int, expiresAt int64, ok bool, err error) {
	q := `SELECT id, salt, code_hash, attempts, max_attempts, expires_at
		FROM email_codes
		WHERE email=? AND purpose=? AND consumed_at IS NULL`
	args := []any{email, purpose}
	if userID != "" {
		q += ` AND user_id=?`
		args = append(args, userID)
	}
	q += ` ORDER BY created_at DESC, id DESC LIMIT 1`
	e := tx.QueryRowContext(ctx, q, args...).
		Scan(&id, &salt, &codeHash, &attempts, &maxAttempts, &expiresAt)
	if errors.Is(e, sql.ErrNoRows) {
		return "", "", "", 0, 0, 0, false, nil
	}
	if e != nil {
		return "", "", "", 0, 0, 0, false, newErr(ErrCodeInternal, "查邮箱验证码: %v", e)
	}
	return id, salt, codeHash, attempts, maxAttempts, expiresAt, true, nil
}

// recordEmailCodeMismatchTx 错误尝试 +1;达到上限时顺带锁定(写 consumed_at)。
func recordEmailCodeMismatchTx(ctx context.Context, tx *sql.Tx, id string, now int64) error {
	if _, err := tx.ExecContext(ctx, `UPDATE email_codes
		SET attempts = attempts + 1,
		    consumed_at = CASE WHEN attempts + 1 >= max_attempts THEN ? ELSE consumed_at END
		WHERE id = ?`, now, id); err != nil {
		return newErr(ErrCodeInternal, "记录验证码错误尝试: %v", err)
	}
	return nil
}

// verifyAndConsumeEmailCodeTx 校验并消费一条验证码;不匹配时 attempts+1。
func verifyAndConsumeEmailCodeTx(ctx context.Context, tx *sql.Tx, email, userID, purpose, code string, now int64) (bool, error) {
	id, salt, codeHash, attempts, maxAttempts, expiresAt, found, err :=
		findEmailCodeTx(ctx, tx, email, userID, purpose)
	if err != nil {
		return false, err
	}
	if !found || expiresAt <= now || attempts >= maxAttempts {
		return false, nil
	}
	got := hashEmailCode(salt, purpose, email, strings.TrimSpace(code))
	if !constantTimeEqHex(got, codeHash) {
		if err := recordEmailCodeMismatchTx(ctx, tx, id, now); err != nil {
			return false, err
		}
		return false, nil
	}
	res, err := tx.ExecContext(ctx, `UPDATE email_codes SET consumed_at=?
		WHERE id=? AND consumed_at IS NULL AND expires_at>? AND attempts<max_attempts`,
		now, id, now)
	if err != nil {
		return false, newErr(ErrCodeInternal, "消费邮箱验证码: %v", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, newErr(ErrCodeInternal, "消费邮箱验证码影响行: %v", err)
	}
	return n == 1, nil
}

// checkEmailCodeTx 校验但不消费;匹配时返回 id,不匹配时 attempts+1。
func checkEmailCodeTx(ctx context.Context, tx *sql.Tx, email, userID, purpose, code string, now int64) (string, bool, error) {
	id, salt, codeHash, attempts, maxAttempts, expiresAt, found, err :=
		findEmailCodeTx(ctx, tx, email, userID, purpose)
	if err != nil {
		return "", false, err
	}
	if !found || expiresAt <= now || attempts >= maxAttempts {
		return "", false, nil
	}
	got := hashEmailCode(salt, purpose, email, strings.TrimSpace(code))
	if !constantTimeEqHex(got, codeHash) {
		if err := recordEmailCodeMismatchTx(ctx, tx, id, now); err != nil {
			return "", false, err
		}
		return "", false, nil
	}
	return id, true, nil
}

// VerifyAndConsumeEmailCode 校验并一次性消费验证码;错误尝试须随事务提交,
// 故 verifyErr 在事务闭包返回 nil 后于事务外返回。
func (s *Service) VerifyAndConsumeEmailCode(ctx context.Context, email, userID, purpose, code string) error {
	if !validEmailPurpose(purpose) {
		return newErr(ErrCodeBadRequest, "邮箱验证码用途非法: %s", purpose)
	}
	normEmail, err := NormalizeEmail(email)
	if err != nil {
		return err
	}
	var verifyErr error
	err = s.store.InTx(ctx, func(tx *sql.Tx) error {
		now := s.Now().Unix()
		ok, err := verifyAndConsumeEmailCodeTx(ctx, tx, normEmail, userID, purpose, code, now)
		if err != nil {
			return err
		}
		if !ok {
			verifyErr = ErrEmailCodeInvalid
			return nil
		}
		return nil
	})
	if err != nil {
		return err
	}
	return verifyErr
}

// ChangePasswordByEmailCode 邮箱验证码改密:消费验证码 + 写新口令哈希 +
// 吊销除当前设备外的全部凭证与设备。
func (s *Service) ChangePasswordByEmailCode(ctx context.Context, userID, currentDeviceID, code, newPassword string) error {
	if err := ValidatePassword(newPassword); err != nil {
		return err
	}
	if strings.TrimSpace(code) == "" {
		return newErr(ErrCodeBadRequest, "缺少邮箱验证码")
	}
	var email string
	err := s.store.QueryRow(ctx, `SELECT COALESCE(email,'') FROM users WHERE id=?`, userID).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUserNotFound
	}
	if err != nil {
		return newErr(ErrCodeInternal, "查用户邮箱: %v", err)
	}
	if email == "" {
		return newErr(ErrCodeBadRequest, "账号未绑定邮箱")
	}
	encoded, err := HashPassword(newPassword)
	if err != nil {
		return newErr(ErrCodeInternal, "口令哈希: %v", err)
	}
	var verifyErr error
	err = s.store.InTx(ctx, func(tx *sql.Tx) error {
		now := s.Now().Unix()
		ok, err := verifyAndConsumeEmailCodeTx(ctx, tx, email, userID, EmailPurposeChangePassword, code, now)
		if err != nil {
			return err
		}
		if !ok {
			verifyErr = ErrEmailCodeInvalid
			return nil
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET pass_hash=? WHERE id=?`, encoded, userID); err != nil {
			return newErr(ErrCodeInternal, "更新口令: %v", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE issued_tokens SET status='revoked'
			WHERE user_id=? AND device_id<>? AND status IN ('active','rotated')`,
			userID, currentDeviceID); err != nil {
			return newErr(ErrCodeInternal, "吊销其他设备会话: %v", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE devices SET token_hash='', revoked=1 WHERE user_id=? AND id<>?`,
			userID, currentDeviceID); err != nil {
			return newErr(ErrCodeInternal, "清其他设备凭证: %v", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE email_codes SET consumed_at=? WHERE user_id=? AND consumed_at IS NULL`,
			now, userID); err != nil {
			return newErr(ErrCodeInternal, "作废未用邮箱验证码: %v", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if verifyErr == nil {
		s.cleanPushUserExcept(ctx, userID, currentDeviceID)
	}
	return verifyErr
}

// ResetPasswordByEmailCode 未登录忘记密码自助重置:验证邮箱验证码后改密,
// 并全端吊销该用户的全部设备与凭证。不存在/停用账号统一返回 ErrEmailCodeInvalid 防枚举。
func (s *Service) ResetPasswordByEmailCode(ctx context.Context, email, code, newPassword string) (string, error) {
	if err := ValidatePassword(newPassword); err != nil {
		return "", err
	}
	if strings.TrimSpace(code) == "" {
		return "", newErr(ErrCodeBadRequest, "缺少邮箱验证码")
	}
	normEmail, err := NormalizeEmail(email)
	if err != nil {
		return "", err
	}
	encoded, err := HashPassword(newPassword)
	if err != nil {
		return "", newErr(ErrCodeInternal, "口令哈希: %v", err)
	}
	var (
		userID    string
		verifyErr error
	)
	err = s.store.InTx(ctx, func(tx *sql.Tx) error {
		now := s.Now().Unix()
		var disabled int
		e := tx.QueryRowContext(ctx,
			`SELECT id, disabled FROM users WHERE email=?`, normEmail).
			Scan(&userID, &disabled)
		if errors.Is(e, sql.ErrNoRows) || (e == nil && disabled != 0) {
			verifyErr = ErrEmailCodeInvalid
			return nil
		}
		if e != nil {
			return newErr(ErrCodeInternal, "查用户: %v", e)
		}
		ok, e := verifyAndConsumeEmailCodeTx(ctx, tx, normEmail, userID, EmailPurposeResetPassword, code, now)
		if e != nil {
			return e
		}
		if !ok {
			verifyErr = ErrEmailCodeInvalid
			return nil
		}
		if _, e := tx.ExecContext(ctx,
			`UPDATE users SET pass_hash=? WHERE id=?`, encoded, userID); e != nil {
			return newErr(ErrCodeInternal, "更新口令: %v", e)
		}
		if _, e := tx.ExecContext(ctx, `UPDATE issued_tokens SET status='revoked'
			WHERE user_id=? AND status IN ('active','rotated')`, userID); e != nil {
			return newErr(ErrCodeInternal, "吊销全部会话: %v", e)
		}
		if _, e := tx.ExecContext(ctx,
			`UPDATE devices SET token_hash='', revoked=1 WHERE user_id=?`, userID); e != nil {
			return newErr(ErrCodeInternal, "清全部设备凭证: %v", e)
		}
		if _, e := tx.ExecContext(ctx,
			`UPDATE email_codes SET consumed_at=? WHERE user_id=? AND consumed_at IS NULL`,
			now, userID); e != nil {
			return newErr(ErrCodeInternal, "作废未用邮箱验证码: %v", e)
		}
		if e := revokeL1CodesTx(ctx, tx, userID); e != nil {
			return e
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if verifyErr == nil {
		s.cleanPushUser(ctx, userID)
	}
	if verifyErr != nil {
		return "", verifyErr
	}
	return userID, nil
}

// ChangeEmailByPassword 密码 + 新邮箱验证码绑定/修改邮箱。首次绑定不踢其他设备;
// 已有邮箱改绑则吊销除当前设备外的凭证与设备。
func (s *Service) ChangeEmailByPassword(ctx context.Context, userID, currentDeviceID, password, newEmail, newEmailCode string) (oldEmail string, err error) {
	normNew, err := NormalizeEmail(newEmail)
	if err != nil {
		return "", err
	}
	var passHash, curEmail string
	err = s.store.QueryRow(ctx, `SELECT pass_hash, COALESCE(email,'') FROM users WHERE id=?`, userID).
		Scan(&passHash, &curEmail)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUserNotFound
	}
	if err != nil {
		return "", newErr(ErrCodeInternal, "查用户: %v", err)
	}
	if !VerifyPasswordHash(passHash, password) {
		return "", ErrUserNotFound
	}
	if curEmail == normNew {
		return "", newErr(ErrCodeBadRequest, "新邮箱与当前邮箱相同")
	}
	purpose := EmailPurposeChangeEmailNew
	if curEmail == "" {
		purpose = EmailPurposeBindEmail
	}
	var verifyErr error
	err = s.store.InTx(ctx, func(tx *sql.Tx) error {
		now := s.Now().Unix()
		var one int
		e := tx.QueryRowContext(ctx, `SELECT 1 FROM users WHERE email=? AND id<>?`, normNew, userID).Scan(&one)
		if e == nil {
			return ErrEmailConflict
		}
		if !errors.Is(e, sql.ErrNoRows) {
			return newErr(ErrCodeInternal, "查邮箱占用: %v", e)
		}
		ok, e := verifyAndConsumeEmailCodeTx(ctx, tx, normNew, userID, purpose, newEmailCode, now)
		if e != nil {
			return e
		}
		if !ok {
			verifyErr = ErrEmailCodeInvalid
			return nil
		}
		if _, e := tx.ExecContext(ctx, `UPDATE users SET email=? WHERE id=?`, normNew, userID); e != nil {
			if strings.Contains(strings.ToLower(e.Error()), "unique constraint") {
				return ErrEmailConflict
			}
			return newErr(ErrCodeInternal, "更新邮箱: %v", e)
		}
		if curEmail == "" {
			if _, e := tx.ExecContext(ctx, `UPDATE email_codes SET consumed_at=?
				WHERE consumed_at IS NULL AND user_id=?`, now, userID); e != nil {
				return newErr(ErrCodeInternal, "作废剩余验证码: %v", e)
			}
		} else {
			if _, e := tx.ExecContext(ctx, `UPDATE email_codes SET consumed_at=?
				WHERE consumed_at IS NULL AND (user_id=? OR email=?)`, now, userID, curEmail); e != nil {
				return newErr(ErrCodeInternal, "作废剩余验证码: %v", e)
			}
			if _, e := tx.ExecContext(ctx, `UPDATE issued_tokens SET status='revoked'
				WHERE user_id=? AND device_id<>? AND status IN ('active','rotated')`,
				userID, currentDeviceID); e != nil {
				return newErr(ErrCodeInternal, "吊销其他设备会话: %v", e)
			}
			if _, e := tx.ExecContext(ctx,
				`UPDATE devices SET token_hash='', revoked=1 WHERE user_id=? AND id<>?`,
				userID, currentDeviceID); e != nil {
				return newErr(ErrCodeInternal, "清其他设备凭证: %v", e)
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if verifyErr != nil {
		return "", verifyErr
	}
	if curEmail != "" {
		s.cleanPushUserExcept(ctx, userID, currentDeviceID)
	}
	return curEmail, nil
}

// ChangeEmailByEmailCode 旧邮箱验证码 + 新邮箱验证码改绑邮箱。
// 两码分别 check(不消费)以隔离错误尝试,任一错误只累加对应码次数;
// 两码均有效后在同一事务内条件消费,任一失败整体回滚。
func (s *Service) ChangeEmailByEmailCode(ctx context.Context, userID, currentDeviceID, oldEmailCode, newEmail, newEmailCode string) (oldEmail string, err error) {
	normNew, err := NormalizeEmail(newEmail)
	if err != nil {
		return "", err
	}
	var curEmail string
	err = s.store.QueryRow(ctx, `SELECT COALESCE(email,'') FROM users WHERE id=?`, userID).Scan(&curEmail)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUserNotFound
	}
	if err != nil {
		return "", newErr(ErrCodeInternal, "查用户邮箱: %v", err)
	}
	if curEmail == "" {
		return "", newErr(ErrCodeBadRequest, "账号尚未绑定邮箱,请先使用密码绑定")
	}
	if curEmail == normNew {
		return "", newErr(ErrCodeBadRequest, "新邮箱与当前邮箱相同")
	}
	var verifyErr error
	err = s.store.InTx(ctx, func(tx *sql.Tx) error {
		now := s.Now().Unix()
		oldID, ok, e := checkEmailCodeTx(ctx, tx, curEmail, userID, EmailPurposeChangeEmailOld, oldEmailCode, now)
		if e != nil {
			return e
		}
		if !ok {
			verifyErr = ErrEmailCodeInvalid
			return nil
		}
		var one int
		e = tx.QueryRowContext(ctx, `SELECT 1 FROM users WHERE email=? AND id<>?`, normNew, userID).Scan(&one)
		if e == nil {
			return ErrEmailConflict
		}
		if !errors.Is(e, sql.ErrNoRows) {
			return newErr(ErrCodeInternal, "查邮箱占用: %v", e)
		}
		newID, ok, e := checkEmailCodeTx(ctx, tx, normNew, userID, EmailPurposeChangeEmailNew, newEmailCode, now)
		if e != nil {
			return e
		}
		if !ok {
			verifyErr = ErrEmailCodeInvalid
			return nil
		}
		for _, cid := range []string{oldID, newID} {
			res, e := tx.ExecContext(ctx, `UPDATE email_codes SET consumed_at=?
				WHERE id=? AND consumed_at IS NULL AND expires_at>? AND attempts<max_attempts`,
				now, cid, now)
			if e != nil {
				return newErr(ErrCodeInternal, "消费邮箱验证码: %v", e)
			}
			n, e := res.RowsAffected()
			if e != nil {
				return newErr(ErrCodeInternal, "消费邮箱验证码影响行: %v", e)
			}
			if n != 1 {
				return ErrEmailCodeInvalid
			}
		}
		if _, e := tx.ExecContext(ctx, `UPDATE users SET email=? WHERE id=?`, normNew, userID); e != nil {
			if strings.Contains(strings.ToLower(e.Error()), "unique constraint") {
				return ErrEmailConflict
			}
			return newErr(ErrCodeInternal, "更新邮箱: %v", e)
		}
		if _, e := tx.ExecContext(ctx, `UPDATE email_codes SET consumed_at=?
			WHERE consumed_at IS NULL AND (user_id=? OR email=?)`, now, userID, curEmail); e != nil {
			return newErr(ErrCodeInternal, "作废剩余验证码: %v", e)
		}
		if _, e := tx.ExecContext(ctx, `UPDATE issued_tokens SET status='revoked'
			WHERE user_id=? AND device_id<>? AND status IN ('active','rotated')`,
			userID, currentDeviceID); e != nil {
			return newErr(ErrCodeInternal, "吊销其他设备会话: %v", e)
		}
		if _, e := tx.ExecContext(ctx,
			`UPDATE devices SET token_hash='', revoked=1 WHERE user_id=? AND id<>?`,
			userID, currentDeviceID); e != nil {
			return newErr(ErrCodeInternal, "清其他设备凭证: %v", e)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if verifyErr != nil {
		return "", verifyErr
	}
	s.cleanPushUserExcept(ctx, userID, currentDeviceID)
	return curEmail, nil
}
