// 设备(§3.4 顶号):注册/查询/顶号标记。同 device_id 新登录→旧活凭证置
// superseded 并返回其 jti(调用方=api 注册表负责踢旧连接,§3.4 分工)。
package auth

import (
	"context"
	"database/sql"
	"errors"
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
		// W7(跨用户 device_id):设备归属转移。device_id 是客户端自报值,不同账号
		// 用同一个 id(共享终端换账号)时,必须把**原属主**在该设备上的活凭证吊销,
		// 并把行归属改成新用户;否则会留下"设备行属 A、凭证属 B"的串号状态,
		// A 的设备列表/吊销都会作用错对象。
		var prevOwner string
		if e := tx.QueryRowContext(ctx, `SELECT user_id FROM devices WHERE id=?`, deviceID).
			Scan(&prevOwner); e == nil && prevOwner != "" && prevOwner != userID {
			if _, e := tx.ExecContext(ctx, `UPDATE issued_tokens SET status='revoked'
				WHERE user_id=? AND device_id=? AND status='active'`, prevOwner, deviceID); e != nil {
				return newErr(ErrCodeInternal, "转移设备前吊销旧凭证: %v", e)
			}
		} else if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return newErr(ErrCodeInternal, "查设备归属: %v", e)
		}

		// 设备行 upsert(devices.id=device_id,schema.sql;created_at 仅插入时定,NOT NULL)。
		// revoked 复位 0:重新登录/重新登记=该设备恢复可用,否则吊销位会永久粘住。
		if _, e := tx.ExecContext(ctx, `INSERT INTO devices(id,user_id,token_hash,last_seen,ua,created_at)
			VALUES (?,?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET user_id=excluded.user_id,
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
func (s *Service) GetDeviceToken(ctx context.Context, deviceID string) (string, error) {
	var h string
	err := s.store.QueryRow(ctx, `SELECT token_hash FROM devices WHERE id=?`, deviceID).Scan(&h)
	if err == sql.ErrNoRows {
		return "", newErr(ErrCodeNotAuthenticated, "设备未注册")
	}
	if err != nil {
		return "", newErr(ErrCodeInternal, "查设备: %v", err)
	}
	return h, nil
}

// TouchDevice 心跳更新 last_seen(presence 辅助;§3.4)。
func (s *Service) TouchDevice(ctx context.Context, deviceID string) error {
	return s.store.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE devices SET last_seen=? WHERE id=?`,
			time.Now().Unix(), deviceID)
		return err
	})
}
