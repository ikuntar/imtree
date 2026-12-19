// 邀请(Q10/PARAMS):invites 表在 schema.sql;单事务核销防双花、
// 每邀请人每周签发配额、一键 revoke;码只存哈希(HashCode)。
package auth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// 参数(Q10:默认 7 天过期;配额 5-10 取上限 10)。
// TODO(config): 并入 cfg.Auth 配置面(申报主会话)。
const (
	inviteTTL        = 7 * 24 * 3600 // 7 天(Q10)
	weeklyIssueQuota = 10            // 每邀请人每周签发上限(Q10)
)

// CreateInvite 签发邀请码;超配额→ERR_RATE_LIMITED(Q10 防滥用)。
// 返回明文码(仅此一次)与行 id。
func (s *Service) CreateInvite(ctx context.Context, issuer, note string) (code, id string, err error) {
	now := s.Now()
	weekStart := now.AddDate(0, 0, -int(now.Weekday())).Truncate(24 * time.Hour).Unix()
	var n int
	if err := s.store.QueryRow(ctx, `SELECT COUNT(*) FROM invites
		WHERE issuer=? AND created_at>=?`, issuer, weekStart).Scan(&n); err != nil {
		return "", "", newErr(ErrCodeInternal, "查签发配额: %v", err)
	}
	if n >= weeklyIssueQuota {
		return "", "", newErr(ErrCodeRateLimited, "本周邀请签发已达 %d 张(Q10 配额)", weeklyIssueQuota)
	}
	code, err = GenerateInviteCode() // code.go:Crockford,去易混
	if err != nil {
		return "", "", err
	}
	id, err = newID()
	if err != nil {
		return "", "", err
	}
	if err := s.store.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO invites
			(id,code_hash,issuer,max_uses,use_count,status,expires_at,created_at,note)
			VALUES (?,?,?,1,0,'pending',?,?,?)`,
			id, HashCode(code), issuer, now.Unix()+inviteTTL, now.Unix(), note)
		return err
	}); err != nil {
		return "", "", newErr(ErrCodeInternal, "落邀请: %v", err)
	}
	return code, id, nil
}

// CheckInvitePending 只读前置检查邀请码是否可用(用于注册前拦截无效码,
// 避免对无效请求跑 argon2id 与泄露用户名重名信息)。
func (s *Service) CheckInvitePending(ctx context.Context, code string) error {
	var one int
	err := s.store.QueryRow(ctx,
		`SELECT 1 FROM invites WHERE code_hash=? AND status='pending' AND use_count<max_uses AND expires_at>?`,
		HashCode(code), s.Now().Unix()).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return newErr(ErrCodeNotAuthenticated, "邀请码无效或不可用")
	}
	if err != nil {
		return newErr(ErrCodeInternal, "查邀请: %v", err)
	}
	return nil
}

// RegisterWithInvite 单事务原子建号并核销邀请码(C-1 修复):
// 若核销失败(竞态被抢用/过期/吊销),整个事务回滚,绝不残留孤儿账号。
func (s *Service) RegisterWithInvite(ctx context.Context, code, userID, username, passHash, role string, createdAt int64) (string, error) {
	if userID == "" || username == "" || passHash == "" || role == "" {
		return "", newErr(ErrCodeBadRequest, "注册参数缺失")
	}
	hash := HashCode(code)
	var id string
	err := s.store.InTx(ctx, func(tx *sql.Tx) error {
		if _, e := tx.ExecContext(ctx,
			`INSERT INTO users (id, name, pass_hash, role, quota_bytes, created_at)
			 VALUES (?, ?, ?, ?, NULL, ?)`,
			userID, username, passHash, role, createdAt); e != nil {
			if strings.Contains(strings.ToLower(e.Error()), "unique constraint") {
				return ErrUserConflict
			}
			return newErr(ErrCodeInternal, "建号落库: %v", e)
		}
		now := s.Now().Unix()
		res, e := tx.ExecContext(ctx, `UPDATE invites
			SET use_count=use_count+1, status='redeemed', redeemed_by=?, redeemed_at=?
			WHERE code_hash=? AND status='pending' AND use_count<max_uses AND expires_at>?`,
			userID, now, hash, now)
		if e != nil {
			return newErr(ErrCodeInternal, "核销邀请: %v", e)
		}
		n, e := res.RowsAffected()
		if e != nil {
			return newErr(ErrCodeInternal, "核销影响行: %v", e)
		}
		if n == 0 {
			return ErrInviteInvalid
		}
		return tx.QueryRowContext(ctx, `SELECT id FROM invites WHERE code_hash=?`, hash).Scan(&id)
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// RegisterWithInviteEmail 邮箱验证码 + 邀请码单事务原子建号:
// 验证码失败仅提交错误尝试计数(不建号不核销邀请);邀请核销失败整体回滚。
func (s *Service) RegisterWithInviteEmail(ctx context.Context, code, userID, username, email, emailCode, passHash, role string, createdAt int64) (string, error) {
	if err := ValidateUsername(username); err != nil {
		return "", err
	}
	if userID == "" || passHash == "" || role == "" {
		return "", newErr(ErrCodeBadRequest, "注册参数缺失")
	}
	var normEmail string
	if email != "" {
		ne, err := NormalizeEmail(email)
		if err != nil {
			return "", err
		}
		normEmail = ne
		if strings.TrimSpace(emailCode) == "" {
			return "", newErr(ErrCodeBadRequest, "缺少邮箱验证码")
		}
	}
	hash := HashCode(code)
	var id string
	var verifyErr error
	err := s.store.InTx(ctx, func(tx *sql.Tx) error {
		now := s.Now().Unix()
		if email != "" {
			ok, e := verifyAndConsumeEmailCodeTx(ctx, tx, normEmail, "", EmailPurposeRegister, emailCode, now)
			if e != nil {
				return e
			}
			if !ok {
				verifyErr = ErrEmailCodeInvalid
				return nil
			}
		}
		var emailArg any
		if normEmail != "" {
			emailArg = normEmail
		}
		if _, e := tx.ExecContext(ctx, `INSERT INTO users
			(id, name, email, pass_hash, role, quota_bytes, created_at)
			VALUES (?, ?, ?, ?, ?, NULL, ?)`,
			userID, username, emailArg, passHash, role, createdAt); e != nil {
			lower := strings.ToLower(e.Error())
			if strings.Contains(lower, "unique constraint") {
				if strings.Contains(lower, "email") {
					return ErrEmailConflict
				}
				return ErrUserConflict
			}
			return newErr(ErrCodeInternal, "建号落库: %v", e)
		}
		res, e := tx.ExecContext(ctx, `UPDATE invites
			SET use_count=use_count+1, status='redeemed', redeemed_by=?, redeemed_at=?
			WHERE code_hash=? AND status='pending' AND use_count<max_uses AND expires_at>?`,
			userID, now, hash, now)
		if e != nil {
			return newErr(ErrCodeInternal, "核销邀请: %v", e)
		}
		n, e := res.RowsAffected()
		if e != nil {
			return newErr(ErrCodeInternal, "核销影响行: %v", e)
		}
		if n == 0 {
			return ErrInviteInvalid
		}
		if e := tx.QueryRowContext(ctx, `SELECT id FROM invites WHERE code_hash=?`, hash).Scan(&id); e != nil {
			return newErr(ErrCodeInternal, "查邀请: %v", e)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	if verifyErr != nil {
		return "", verifyErr
	}
	return id, nil
}

// RedeemInvite 核销(单事务防并发双花,Q10):affected=0 即失败。
func (s *Service) RedeemInvite(ctx context.Context, code, redeemedBy string) (string, error) {
	// 核销记录必须有主体(G-16,2026-10-21):invites.redeemed_by REFERENCES
	// users(id),空串在 foreign_keys=ON 下必然被拒。这里前置拦截,避免未来调用方
	// 又把「只核销不建号」这条死路接回来。
	if redeemedBy == "" {
		return "", newErr(ErrCodeInternal, "核销邀请缺主体(先建号再核销)")
	}
	hash := HashCode(code)
	var id string
	err := s.store.InTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE invites
			SET use_count=use_count+1, status='redeemed', redeemed_by=?, redeemed_at=?
			WHERE code_hash=? AND status='pending' AND use_count<max_uses AND expires_at>?`,
			redeemedBy, s.Now().Unix(), hash, s.Now().Unix())
		if err != nil {
			return newErr(ErrCodeInternal, "核销邀请: %v", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return newErr(ErrCodeInternal, "核销影响行: %v", err)
		}
		if n == 0 {
			// 失败细分:不存在/已用/过期/吊销(Q10 错误可辨)
			var status string
			var exp int64
			e := tx.QueryRowContext(ctx, `SELECT status, expires_at FROM invites WHERE code_hash=?`, hash).
				Scan(&status, &exp)
			if e == sql.ErrNoRows {
				return newErr(ErrCodeNotAuthenticated, "邀请码无效")
			}
			if e != nil {
				return newErr(ErrCodeInternal, "查邀请: %v", e)
			}
			if exp <= s.Now().Unix() {
				return newErr(ErrCodeTokenExpired, "邀请码已过期")
			}
			return newErr(ErrCodeTokenRevoked, "邀请码不可用(status=%s)", status)
		}
		return tx.QueryRowContext(ctx, `SELECT id FROM invites WHERE code_hash=?`, hash).Scan(&id)
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// RevokeInvite 一键吊销(Q10 泄露止血),幂等:
//   - pending → 置 revoked,nil;
//   - 已 revoked → nil(重复撤销=成功,不制造 401);
//   - 已核销 → ERR_BAD_REQUEST(不可撤销已用邀请);
//   - 不存在 → ErrInviteNotFound(管理面 404)。
func (s *Service) RevokeInvite(ctx context.Context, id string) error {
	return s.store.InTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE invites SET status='revoked' WHERE id=? AND status='pending'`, id)
		if err != nil {
			return newErr(ErrCodeInternal, "吊销邀请: %v", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			return nil
		}
		var status string
		e := tx.QueryRowContext(ctx, `SELECT status FROM invites WHERE id=?`, id).Scan(&status)
		switch {
		case errors.Is(e, sql.ErrNoRows):
			return ErrInviteNotFound
		case e != nil:
			return newErr(ErrCodeInternal, "查邀请状态: %v", e)
		case status == "revoked":
			return nil // 幂等:已经是吊销态
		default:
			return newErr(ErrCodeBadRequest, "邀请已核销,不可吊销")
		}
	})
}
