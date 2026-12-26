// admin.go:管理端生命周期动作在凭证层的实现(docs/ADMIN-DESIGN.md §3 B 批)。
//
// 分工:停用的**语义**在 adminapi(护栏/审计/响应);这里只提供三件原子能力:
//
//	EnsureActive  —— 入口拦截(登录/续期),停用即拒;
//	RevokeAllForUser —— 止损:全部凭证 revoked + 全部设备撤销;
//	SetPassword   —— 重置口令(只存哈希)+ 顺带吊销全部凭证。
//
// 为什么"停用"必须吊销而不是只查标志位:access 是 JWT,不查库就还有 2 小时
// 有效期;只置标志位会出现"界面已停用、旧 token 还能用"的假停用。
package auth

import (
	"context"
	cryptorand "crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
)

// MinPasswordLen 口令最小长度(按字符/runes 计,不按字节)。
const MinPasswordLen = 8

// ValidatePassword 统一口令强度下限:至少 MinPasswordLen 个字符。
// 管理端重置(SetPassword)与自助改密(ChangePassword)共用同一口径,
// 避免两条入口长度规则漂移。
func ValidatePassword(password string) error {
	if len([]rune(password)) < MinPasswordLen {
		return newErr(ErrCodeBadRequest, "口令至少 8 个字符")
	}
	return nil
}

// EnsureActive 账号未停用才放行(登录/续期入口)。不存在按未认证处理,避免
// 枚举"这个 id 存不存在"。
func (s *Service) EnsureActive(ctx context.Context, userID string) error {
	var disabled int
	err := s.store.QueryRow(ctx, `SELECT disabled FROM users WHERE id=?`, userID).Scan(&disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotAuthenticated
	}
	if err != nil {
		return newErr(ErrCodeInternal, "查账号状态: %v", err)
	}
	if disabled == 1 {
		return ErrAccountDisabled
	}
	return nil
}

// RevokeAllForUser 吊销该用户全部未失效凭证并把所有设备置撤销态(清 token_hash)。
// 返回被影响的设备数与凭证数,供管理端回执(幂等:重复调用计数为 0)。
func (s *Service) RevokeAllForUser(ctx context.Context, userID string) (devices int, tokens int, err error) {
	err = s.store.InTx(ctx, func(tx *sql.Tx) error {
		res, e := tx.ExecContext(ctx,
			`UPDATE issued_tokens SET status='revoked' WHERE user_id=? AND status='active'`, userID)
		if e != nil {
			return newErr(ErrCodeInternal, "吊销凭证: %v", e)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			tokens = int(n)
		}
		res, e = tx.ExecContext(ctx,
			`UPDATE devices SET revoked=1, token_hash='' WHERE user_id=?`, userID)
		if e != nil {
			return newErr(ErrCodeInternal, "撤销设备: %v", e)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			devices = int(n)
		}
		if e := revokeL1CodesTx(ctx, tx, userID); e != nil {
			return e
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	s.cleanPushUser(ctx, userID)
	return devices, tokens, nil
}

// SetPassword 重置口令:argon2id 哈希入库,并吊销全部凭证(强制重新登录,
// 避免旧 refresh 在改密后继续可用)。明文不入库、不入日志、不入审计。
func (s *Service) SetPassword(ctx context.Context, userID, password string) error {
	if err := ValidatePassword(password); err != nil {
		return err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return newErr(ErrCodeInternal, "计算口令哈希: %v", err)
	}
	err = s.store.InTx(ctx, func(tx *sql.Tx) error {
		res, e := tx.ExecContext(ctx, `UPDATE users SET pass_hash=? WHERE id=?`, hash, userID)
		if e != nil {
			return newErr(ErrCodeInternal, "写口令: %v", e)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrUserNotFound
		}
		if _, e := tx.ExecContext(ctx,
			`UPDATE issued_tokens SET status='revoked' WHERE user_id=? AND status IN ('active','rotated')`, userID); e != nil {
			return newErr(ErrCodeInternal, "吊销凭证: %v", e)
		}
		if _, e := tx.ExecContext(ctx,
			`UPDATE devices SET revoked=1, token_hash='' WHERE user_id=?`, userID); e != nil {
			return newErr(ErrCodeInternal, "撤销设备: %v", e)
		}
		if _, e := tx.ExecContext(ctx,
			`UPDATE email_codes SET consumed_at=? WHERE user_id=? AND consumed_at IS NULL`,
			s.Now().Unix(), userID); e != nil {
			return newErr(ErrCodeInternal, "作废未用邮箱验证码: %v", e)
		}
		if e := revokeL1CodesTx(ctx, tx, userID); e != nil {
			return e
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.cleanPushUser(ctx, userID)
	return nil
}

// NewPassword 生成一次性临时口令(方法形态:管理端经接口调用,便于测试桩替换)。
func (s *Service) NewPassword() (string, error) { return GeneratePassword() }

// GeneratePassword 生成一次性临时口令(管理端重置口令用):16 位,大小写+数字,
// 去掉了容易混淆的 0/O/1/l/I,便于用户口头转述或手抄。字符选择用
// crypto/rand.Int 拒绝采样消除取模偏置(62 不整除 256,`%len` 会让前部字符
// 出现概率更高)。
func GeneratePassword() (string, error) {
	const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"
	limit := big.NewInt(int64(len(alphabet)))
	out := make([]byte, 16)
	for i := range out {
		n, err := cryptorand.Int(cryptorand.Reader, limit)
		if err != nil {
			return "", fmt.Errorf("auth: 生成临时口令: %w", err)
		}
		out[i] = alphabet[n.Int64()]
	}
	return string(out), nil
}
