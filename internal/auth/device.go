// 设备(§3.4 顶号):注册/查询/顶号标记。同 device_id 新登录→旧活凭证置
// superseded 并返回其 jti(调用方=api 注册表负责踢旧连接,§3.4 分工)。
package auth

import (
	"context"
	"database/sql"
	"time"
)

// UpsertDevice 注册/更新设备;返回需踢下线的旧凭证 jti(同 device_id 顶号)。
// tokenHash 为该设备新 L2 凭证哈希(hashToken),空串表示仅更新元数据。
func (s *Service) UpsertDevice(ctx context.Context, userID, deviceID, tokenHash, ua string) (kickedJtis []string, err error) {
	now := s.Now().Unix()
	err = s.store.InTx(ctx, func(tx *sql.Tx) error {
		// 顶号(§3.4):同 device_id 旧活凭证 → superseded;先查后更(SQLite 兼容)
		rows, e := tx.QueryContext(ctx, `SELECT jti FROM issued_tokens
			WHERE user_id=? AND device_id=? AND status='active'`, userID, deviceID)
		if e != nil {
			return newErr(ErrCodeInternal, "查旧会话: %v", e)
		}
		defer rows.Close()
		kickedJtis = nil
		for rows.Next() {
			var j string
			if err := rows.Scan(&j); err != nil {
				return newErr(ErrCodeInternal, "扫旧会话: %v", err)
			}
			kickedJtis = append(kickedJtis, j)
		}
		if len(kickedJtis) > 0 {
			if _, e := tx.ExecContext(ctx, `UPDATE issued_tokens SET status='superseded'
				WHERE user_id=? AND device_id=? AND status='active'`, userID, deviceID); e != nil {
				return newErr(ErrCodeInternal, "置 superseded: %v", e)
			}
		}
		// 设备行复合主键 (user_id, id):不同用户共享同一 device_id 时各自独立一行,
		// 不互相覆盖或吊销。revoked 复位 0:重新登录/重新登记=该设备恢复可用。
		if _, e := tx.ExecContext(ctx, `INSERT INTO devices(id,user_id,token_hash,last_seen,ua,created_at)
			VALUES (?,?,?,?,?,?)
			ON CONFLICT(user_id, id) DO UPDATE SET
				token_hash=excluded.token_hash,
				last_seen=excluded.last_seen, ua=excluded.ua, revoked=0`,
			deviceID, userID, tokenHash, now, ua, now); e != nil {
			return newErr(ErrCodeInternal, "登记设备: %v", e)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return kickedJtis, nil
}

// GetDeviceToken 取设备当前凭证哈希(空串=已清,§3.1 吊销路径)。
func (s *Service) GetDeviceToken(ctx context.Context, userID, deviceID string) (string, error) {
	var h string
	err := s.store.QueryRow(ctx, `SELECT COALESCE(token_hash,'') FROM devices WHERE user_id=? AND id=?`,
		userID, deviceID).Scan(&h)
	if err == sql.ErrNoRows {
		return "", newErr(ErrCodeNotAuthenticated, "设备未注册")
	}
	if err != nil {
		return "", newErr(ErrCodeInternal, "查设备: %v", err)
	}
	return h, nil
}

// TouchDevice 心跳更新 last_seen(presence 辅助;§3.4)。
func (s *Service) TouchDevice(ctx context.Context, userID, deviceID string) error {
	return s.store.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE devices SET last_seen=? WHERE user_id=? AND id=?`,
			time.Now().Unix(), userID, deviceID)
		return err
	})
}

// BindDevicePubkey 更新设备绑定的 cnf 公钥指纹(空串表示清除绑定)。
func (s *Service) BindDevicePubkey(ctx context.Context, userID, deviceID, cnfPubkey string) error {
	return s.store.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE devices SET cnf_pubkey=? WHERE user_id=? AND id=?`,
			cnfPubkey, userID, deviceID)
		return err
	})
}

// GetDevicePubkey 读取设备绑定的 cnf 公钥指纹;行不存在返回空串。
func (s *Service) GetDevicePubkey(ctx context.Context, userID, deviceID string) (string, error) {
	var pk string
	err := s.store.QueryRow(ctx, `SELECT COALESCE(cnf_pubkey,'') FROM devices WHERE user_id=? AND id=?`,
		userID, deviceID).Scan(&pk)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", newErr(ErrCodeInternal, "查设备公钥: %v", err)
	}
	return pk, nil
}
