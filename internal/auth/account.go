// account.go:账号/设备自助面(§3.1/§3.4)——设备列举与吊销、改密。
// 供 REST 自助端点(adminapi)复用,不引入新的存储面(auth.Store 已有 Query/InTx)。
package auth

import (
	"context"
	"database/sql"
	"errors"
)

// DeviceInfo 设备列表行(设备面板展示面:§3.4 的 id/last_seen/ua 三列)。
type DeviceInfo struct {
	ID       string `json:"id"`
	LastSeen int64  `json:"last_seen"`
	UA       string `json:"ua"`
	// Current 由 HTTP 层按「本次请求所用 access token 的 device_id」标注(G-8),
	// 不在数据层判定——同一设备可能存在多个历史会话。
	Current bool `json:"current"`
}

// ListDevices 列当前用户全部设备(id/last_seen/ua;§3.4 设备面板)。
// 无条件按 user_id 过滤,绝不跨用户泄露(离线设备同样列出,last_seen 可能为 0)。
func (s *Service) ListDevices(ctx context.Context, userID string) ([]DeviceInfo, error) {
	rows, err := s.store.Query(ctx,
		`SELECT id, COALESCE(last_seen,0), COALESCE(ua,'')
		 FROM devices WHERE user_id=? ORDER BY COALESCE(last_seen,0) DESC, id`, userID)
	if err != nil {
		return nil, newErr(ErrCodeInternal, "列设备: %v", err)
	}
	defer rows.Close()
	out := make([]DeviceInfo, 0, 8)
	for rows.Next() {
		var d DeviceInfo
		if err := rows.Scan(&d.ID, &d.LastSeen, &d.UA); err != nil {
			return nil, newErr(ErrCodeInternal, "扫设备行: %v", err)
		}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, newErr(ErrCodeInternal, "遍历设备: %v", err)
	}
	return out, nil
}

// RevokeDevice 吊销指定设备的全部凭证(§3.1 吊销路径/§3.4)。
// 单事务:① 该设备全部活凭证置 revoked(=jti 黑名单,§3.1)② 清 devices.token_hash。
// 先校验设备归属 user_id(防越权:传入他人 device_id 不得生效,不泄露差异)。
// 「踢活跃会话」由调用方在成功后经 SessionKicker 尽力执行(auth 包不持有连接面)。
func (s *Service) RevokeDevice(ctx context.Context, userID, deviceID string) error {
	err := s.store.InTx(ctx, func(tx *sql.Tx) error {
		var exists int
		err := tx.QueryRowContext(ctx,
			`SELECT 1 FROM devices WHERE user_id=? AND id=?`, userID, deviceID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return newErr(ErrCodeNotAuthenticated, "设备不存在或未登记")
		}
		if err != nil {
			return newErr(ErrCodeInternal, "查设备归属: %v", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE issued_tokens SET status='revoked'
			WHERE user_id=? AND device_id=? AND status IN ('active','rotated')`,
			userID, deviceID); err != nil {
			return newErr(ErrCodeInternal, "吊销设备会话: %v", err)
		}
		// 设备行标记吊销(L-8④):此前 revoked 列无任何写路径,设备面板/审计
		// 无法区分「换过 token」与「已被吊销」。token_hash 置空仍是凭证失效的
		// 判据,revoked=1 是持久语义位(重新登录时 UpsertDevice 会复位 0)。
		if _, err := tx.ExecContext(ctx,
			`UPDATE devices SET token_hash='', revoked=1 WHERE user_id=? AND id=?`, userID, deviceID); err != nil {
			return newErr(ErrCodeInternal, "清设备凭证: %v", err)
		}
		return nil
	})
	if err == nil {
		s.cleanPushDevice(ctx, userID, deviceID)
	}
	return err
}

// ChangePassword 改密(§3.1):验旧口令(argon2id,常量时间)→ 写新哈希 → 吊销
// 「除当前设备外」全部设备凭证。
//
// 拍板(改密即全端下线):改密是泄露止血动作,保留发起改密的当前设备在线可避免
// 用户改完立即被踢、拿不到新凭证;其余设备凭证一律吊销(jti 黑名单),需重新登录。
// 旧口令不符 → ErrUserNotFound(与登录同口径,不区分「无此人/口令错」,防枚举)。
func (s *Service) ChangePassword(ctx context.Context, userID, currentDeviceID, oldPassword, newPassword string) error {
	if err := ValidatePassword(newPassword); err != nil {
		return err
	}
	var passHash string
	err := s.store.QueryRow(ctx, `SELECT pass_hash FROM users WHERE id=?`, userID).Scan(&passHash)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUserNotFound
	}
	if err != nil {
		return newErr(ErrCodeInternal, "查口令: %v", err)
	}
	if !VerifyPasswordHash(passHash, oldPassword) {
		return ErrUserNotFound
	}
	encoded, err := HashPassword(newPassword)
	if err != nil {
		return newErr(ErrCodeInternal, "口令哈希: %v", err)
	}
	err = s.store.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`UPDATE users SET pass_hash=? WHERE id=?`, encoded, userID); err != nil {
			return newErr(ErrCodeInternal, "更新口令: %v", err)
		}
		// 除当前设备外全部吊销(jti 黑名单):device_id<>当前。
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
			s.Now().Unix(), userID); err != nil {
			return newErr(ErrCodeInternal, "作废未用邮箱验证码: %v", err)
		}
		if err := revokeL1CodesTx(ctx, tx, userID); err != nil {
			return err
		}
		return nil
	})
	if err == nil {
		s.cleanPushUserExcept(ctx, userID, currentDeviceID)
	}
	return err
}
