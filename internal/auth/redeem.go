// L1 一次性核销码:首用绑定(Bind)与核销消耗(Redeem),单事务防双花。
// 表 l1_codes(任务书钉死列面):id/code_hash/user_id/status
// [pending|bound|consumed|revoked]/bound_kid/exp;只存 code_hash,明文不落库。
package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// EnsureL1Table 测试/独立路径的建表入口。DDL 与 auth.go Init() 完全一致
// (曾有两套列名打架,已统一到 Init 口径;两边都是 IF NOT EXISTS,先建无碍)。
func (s *Service) EnsureL1Table(ctx context.Context) error {
	return s.store.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS l1_codes (
			id          TEXT PRIMARY KEY,
			code_hash   TEXT NOT NULL UNIQUE,
			user_id     TEXT NOT NULL,
			max_uses    INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1),
			use_count   INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),
			status      TEXT NOT NULL DEFAULT 'pending'
			            CHECK (status IN ('pending','bound','consumed','revoked')),
			device_id   TEXT,
			cnf_pubkey  TEXT,
			created_at  INTEGER NOT NULL,
			expires_at  INTEGER NOT NULL,
			bound_at    INTEGER
		)`)
		if err != nil {
			return fmt.Errorf("auth: 建 l1_codes: %w", err)
		}
		return nil
	})
}

// KidFingerprint kid=客户端公钥指纹:SHA-256(裸 32 字节 Ed25519 公钥)十六进制小写。
func KidFingerprint(pubkeyB64 string) (string, error) {
	raw, err := jwtB64.DecodeString(pubkeyB64)
	if err != nil || len(raw) != 32 {
		return "", newErr(ErrCodeNotAuthenticated, "公钥非法(期望 base64url 裸 32B Ed25519)")
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// l1Row l1_codes 行内存形态。
type l1Row struct {
	id       string
	userID   string
	status   string
	boundKid sql.NullString
	exp      int64
}

// lookupL1 事务内按 code_hash 取行;不存在=ErrL1Invalid(不区分「码错/码没」,
// 防枚举;码熵 130bit 本不可枚举,统一口径简化客户端)。
func lookupL1(ctx context.Context, tx *sql.Tx, codeHash string) (*l1Row, error) {
	var r l1Row
	err := tx.QueryRowContext(ctx,
		`SELECT id, user_id, status, cnf_pubkey, expires_at FROM l1_codes WHERE code_hash = ?`,
		codeHash).Scan(&r.id, &r.userID, &r.status, &r.boundKid, &r.exp)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrL1Invalid
	}
	if err != nil {
		return nil, fmt.Errorf("auth: 查 l1_codes: %w", err)
	}
	return &r, nil
}

// CreateL1Code 签发 L1 码(TTL 夹进 [L1MinTTL, L1MaxTTL] 即 15min~2h,§3.2)。
// 返回明文码(只出现在这一次)+行 id;库里只留 code_hash。
func (s *Service) CreateL1Code(ctx context.Context, userID string, ttl time.Duration) (string, string, error) {
	if ttl < s.cfg.Tokens.L1MinTTL.Duration {
		ttl = s.cfg.Tokens.L1MinTTL.Duration
	}
	if ttl > s.cfg.Tokens.L1MaxTTL.Duration {
		ttl = s.cfg.Tokens.L1MaxTTL.Duration
	}
	code, err := GenerateL1Code()
	if err != nil {
		return "", "", err
	}
	id, err := newID()
	if err != nil {
		return "", "", err
	}
	now := s.Now().Unix()
	exp := now + int64(ttl.Seconds())
	err = s.store.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO l1_codes (id, code_hash, user_id, status, created_at, expires_at) VALUES (?, ?, ?, 'pending', ?, ?)`,
			id, HashCode(code), userID, now, exp)
		return err
	})
	if err != nil {
		return "", "", fmt.Errorf("auth: 存 L1 码: %w", err)
	}
	return code, id, nil
}

// BindL1 首用绑定:status='pending' 时写 bound_kid(=公钥指纹)并转 'bound';
// 已 bound 且 kid 相同=幂等成功;kid 不同=ERR_DEVICE_MISMATCH(TV-12)。
// 过期拒(TV-06:不消耗状态)。
func (s *Service) BindL1(ctx context.Context, code, kid string) error {
	return s.store.InTx(ctx, func(tx *sql.Tx) error {
		r, err := lookupL1(ctx, tx, HashCode(code))
		if err != nil {
			return err
		}
		now := s.Now().Unix()
		switch r.status {
		case "pending":
			if r.exp <= now {
				return ErrTokenExpired
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE l1_codes SET status='bound', cnf_pubkey=? WHERE id=? AND status='pending' AND expires_at>?`,
				kid, r.id, now)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n != 1 {
				return ErrL1Invalid // 并发窗口内已被消耗/吊销
			}
			return nil
		case "bound":
			if r.boundKid.String != kid {
				return newErr(ErrCodeDeviceMismatch, "L1 码已绑定其他设备指纹(TV-12)")
			}
			return nil
		default: // consumed / revoked:均不可再绑
			return ErrL1Invalid
		}
	})
}

// RedeemL1 核销消耗:单事务原子 UPDATE status='consumed'
// WHERE id=? AND status IN ('pending','bound') AND exp>now;
// affected=0 → 失败(双花/已耗/过期/吊销统一 ErrL1Invalid,TV-05 防双花)。
// 返回码归属的 user_id(调用方据此签 L2 会话)。
func (s *Service) RedeemL1(ctx context.Context, code string) (string, error) {
	var userID string
	err := s.store.InTx(ctx, func(tx *sql.Tx) error {
		r, err := lookupL1(ctx, tx, HashCode(code))
		if err != nil {
			return err
		}
		now := s.Now().Unix()
		if r.exp <= now {
			return ErrTokenExpired // TV-06:过期归 ERR_TOKEN_EXPIRED,不消耗
		}
		res, err := tx.ExecContext(ctx,
			`UPDATE l1_codes SET status='consumed' WHERE id=? AND status IN ('pending','bound') AND expires_at>?`,
			r.id, now)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrL1Invalid // affected=0:并发双花败者/revoked
		}
		userID = r.userID
		return nil
	})
	if err != nil {
		return "", err
	}
	return userID, nil
}

// revokeL1CodesTx 作废该用户全部未消费的 L1 码(改密/口令重置/停用路径必须
// 调用):预签的 L1 码(最长 2h)在口令重置后仍可换取新会话,会绕过「全端吊销」。
func revokeL1CodesTx(ctx context.Context, tx *sql.Tx, userID string) error {
	if _, err := tx.ExecContext(ctx,
		`UPDATE l1_codes SET status='revoked' WHERE user_id=? AND status IN ('pending','bound')`, userID); err != nil {
		return newErr(ErrCodeInternal, "作废未用 L1 码: %v", err)
	}
	return nil
}

// RevokeL1 管理员作废一个未消耗码(pending/bound → revoked)。
func (s *Service) RevokeL1(ctx context.Context, id string) error {
	return s.store.InTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE l1_codes SET status='revoked' WHERE id=? AND status IN ('pending','bound')`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrL1Invalid
		}
		return nil
	})
}
