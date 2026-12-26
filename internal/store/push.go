// push.go:离线唤醒推送订阅 CRUD(零成本 wake-only,不存任何消息正文)。
package store

import (
	"context"
	"database/sql"
	"fmt"
)

// PushSubscription 一条推送订阅记录。
type PushSubscription struct {
	ID          string
	UserID      string
	DeviceID    string
	Kind        string // "webpush" | "unifiedpush" | "webhook"
	Endpoint    string
	P256DH      string
	AuthSecret  string
	SecretToken string
	FailCount   int
	Disabled    bool
	CreatedAt   int64
	UpdatedAt   int64
	LastOKAt    int64
}

// UpsertPushSubscription 新增或更新订阅(按 user_id+device_id+endpoint 唯一)。
// 返回实际落库的 ID(冲突更新时沿用已有 ID)。
func (d *DB) UpsertPushSubscription(ctx context.Context, s PushSubscription) (string, error) {
	id, _, err := d.UpsertPushSubscriptionWithLimit(ctx, s, 0)
	return id, err
}

// UpsertPushSubscriptionWithLimit 同 UpsertPushSubscription,但把「单用户订阅数
// 上限」与写入放进同一事务(limit<=0 表示不限制):已有订阅更新不受上限影响,
// 新增在 count>=limit 时返回 limitHit=true 且不落库(C-04 并发绕过修复)。
func (d *DB) UpsertPushSubscriptionWithLimit(ctx context.Context, s PushSubscription, limit int) (id string, limitHit bool, err error) {
	var outID string
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var existingID string
		err := tx.QueryRowContext(ctx,
			`SELECT id FROM push_subscriptions WHERE user_id=? AND device_id=? AND endpoint=?`,
			s.UserID, s.DeviceID, s.Endpoint).Scan(&existingID)
		if err == sql.ErrNoRows {
			if limit > 0 {
				var cnt int
				if e := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM push_subscriptions WHERE user_id=?`, s.UserID).Scan(&cnt); e != nil {
					return e
				}
				if cnt >= limit {
					limitHit = true
					return nil
				}
			}
			outID = s.ID
			_, e := tx.ExecContext(ctx,
				`INSERT INTO push_subscriptions(
					id, user_id, device_id, kind, endpoint, p256dh, auth_secret, secret_token,
					fail_count, disabled, created_at, updated_at, last_ok_at
				) VALUES(?,?,?,?,?,?,?,?,0,0,?,?,0)`,
				s.ID, s.UserID, s.DeviceID, s.Kind, s.Endpoint, s.P256DH, s.AuthSecret, s.SecretToken,
				s.CreatedAt, s.UpdatedAt)
			return e
		}
		if err != nil {
			return err
		}
		outID = existingID
		_, e := tx.ExecContext(ctx,
			`UPDATE push_subscriptions
			 SET kind=?, p256dh=?, auth_secret=?, secret_token=?, fail_count=0, disabled=0, updated_at=?
			 WHERE id=?`,
			s.Kind, s.P256DH, s.AuthSecret, s.SecretToken, s.UpdatedAt, existingID)
		return e
	})
	if err != nil {
		return "", false, fmt.Errorf("store: upsert push subscription: %w", err)
	}
	if limitHit {
		return "", true, nil
	}
	return outID, false, nil
}

// CountUserPushSubscriptions 统计用户订阅数(含禁用,用于上限校验)。
func (d *DB) CountUserPushSubscriptions(ctx context.Context, userID string) (int, error) {
	var n int
	if err := d.QueryRow(ctx, `SELECT COUNT(*) FROM push_subscriptions WHERE user_id=?`, userID).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count push subscriptions: %w", err)
	}
	return n, nil
}

// ListUserPushSubscriptions 列出某用户的全部推送订阅。
func (d *DB) ListUserPushSubscriptions(ctx context.Context, userID string) ([]PushSubscription, error) {
	return d.queryPushSubscriptions(ctx,
		`SELECT id, user_id, device_id, kind, endpoint, p256dh, auth_secret, secret_token,
		        fail_count, disabled, created_at, updated_at, last_ok_at
		 FROM push_subscriptions WHERE user_id=? ORDER BY created_at DESC`, userID)
}

// ListActivePushSubscriptions 列出某用户的活跃推送订阅。
func (d *DB) ListActivePushSubscriptions(ctx context.Context, userID string) ([]PushSubscription, error) {
	return d.queryPushSubscriptions(ctx,
		`SELECT id, user_id, device_id, kind, endpoint, p256dh, auth_secret, secret_token,
		        fail_count, disabled, created_at, updated_at, last_ok_at
		 FROM push_subscriptions WHERE user_id=? AND disabled=0 ORDER BY created_at DESC`, userID)
}

func (d *DB) queryPushSubscriptions(ctx context.Context, q string, args ...any) ([]PushSubscription, error) {
	rows, err := d.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list push subscriptions: %w", err)
	}
	defer rows.Close()
	var out []PushSubscription
	for rows.Next() {
		var s PushSubscription
		var dis int
		if err := rows.Scan(&s.ID, &s.UserID, &s.DeviceID, &s.Kind, &s.Endpoint,
			&s.P256DH, &s.AuthSecret, &s.SecretToken, &s.FailCount, &dis,
			&s.CreatedAt, &s.UpdatedAt, &s.LastOKAt); err != nil {
			return nil, fmt.Errorf("store: scan push subscription: %w", err)
		}
		s.Disabled = dis != 0
		out = append(out, s)
	}
	return out, rows.Err()
}

// DeletePushSubscription 删除用户自己的指定订阅(返回是否真正删除)。
func (d *DB) DeletePushSubscription(ctx context.Context, userID, id string) (bool, error) {
	var deleted bool
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		res, e := tx.ExecContext(ctx, `DELETE FROM push_subscriptions WHERE id=? AND user_id=?`, id, userID)
		if e != nil {
			return e
		}
		n, e := res.RowsAffected()
		if e != nil {
			return e
		}
		deleted = n > 0
		return nil
	})
	return deleted, err
}

// DeletePushSubscriptionByID 按 ID 物理删除(404/410 失效自动清理)。
func (d *DB) DeletePushSubscriptionByID(ctx context.Context, id string) error {
	return d.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM push_subscriptions WHERE id=?`, id)
		return err
	})
}

// DeletePushSubscriptionsByDevice 清理指定设备的订阅(登出/设备吊销)。
func (d *DB) DeletePushSubscriptionsByDevice(ctx context.Context, userID, deviceID string) error {
	return d.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM push_subscriptions WHERE user_id=? AND device_id=?`, userID, deviceID)
		return err
	})
}

// DeletePushSubscriptionsByUser 清理用户的全部订阅(停用/重置密码/重用吊销)。
func (d *DB) DeletePushSubscriptionsByUser(ctx context.Context, userID string) error {
	return d.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM push_subscriptions WHERE user_id=?`, userID)
		return err
	})
}

// DeletePushSubscriptionsByUserExcept 清理用户除 keepDeviceID 外的全部订阅(改密/改邮箱)。
func (d *DB) DeletePushSubscriptionsByUserExcept(ctx context.Context, userID, keepDeviceID string) error {
	return d.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM push_subscriptions WHERE user_id=? AND device_id<>?`, userID, keepDeviceID)
		return err
	})
}

// MarkPushSuccess 记录推送成功,清零 fail_count。
func (d *DB) MarkPushSuccess(ctx context.Context, id string, now int64) error {
	return d.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE push_subscriptions SET fail_count=0, disabled=0, last_ok_at=?, updated_at=? WHERE id=?`,
			now, now, id)
		return err
	})
}

// MarkPushFailure 累增失败次数;达到 maxFails 自动置 disabled=1。
func (d *DB) MarkPushFailure(ctx context.Context, id string, now int64, maxFails int) (bool, error) {
	if maxFails <= 0 {
		maxFails = 10
	}
	var disabled bool
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		var fc int
		if err := tx.QueryRowContext(ctx, `SELECT fail_count FROM push_subscriptions WHERE id=?`, id).Scan(&fc); err != nil {
			if err == sql.ErrNoRows {
				return nil
			}
			return err
		}
		fc++
		dis := 0
		if fc >= maxFails {
			dis = 1
			disabled = true
		}
		_, err := tx.ExecContext(ctx,
			`UPDATE push_subscriptions SET fail_count=?, disabled=?, updated_at=? WHERE id=?`,
			fc, dis, now, id)
		return err
	})
	return disabled, err
}

// ActivePushSubscriptionCount 统计全站启用中的订阅数(管理概览用)。
func (d *DB) ActivePushSubscriptionCount(ctx context.Context) (int, error) {
	var n int
	err := d.QueryRow(ctx, `SELECT COUNT(*) FROM push_subscriptions WHERE disabled=0`).Scan(&n)
	return n, err
}

// PushSubscribedMembers 返回会话成员中有活跃推送订阅的用户集合(消息唤醒
// 扇出前过滤:无订阅者不建合并定时器、不产生空投递,C-06)。
func (d *DB) PushSubscribedMembers(ctx context.Context, convID string) (map[string]bool, error) {
	rows, err := d.Query(ctx,
		`SELECT DISTINCT p.user_id FROM push_subscriptions p
		 JOIN conversation_members m ON m.user_id = p.user_id
		 WHERE m.conv_id=? AND p.disabled=0`, convID)
	if err != nil {
		return nil, fmt.Errorf("store: 查推送订阅成员: %w", err)
	}
	defer rows.Close()
	out := make(map[string]bool)
	for rows.Next() {
		var uid string
		if err := rows.Scan(&uid); err != nil {
			return nil, fmt.Errorf("store: 扫推送订阅成员: %w", err)
		}
		out[uid] = true
	}
	return out, rows.Err()
}
