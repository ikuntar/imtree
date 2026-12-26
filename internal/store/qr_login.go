// qr_login.go:扫码临时登录请求持久化(atomic state transitions)。
package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
)

// QRLoginRow qr_login_requests 表行。
type QRLoginRow struct {
	ID             string
	PollSecretHash string
	DeviceID       string
	DeviceName     string
	UA             string
	IP             string
	Status         string
	ApprovedBy     string
	ApprovedDevice string
	SessionTTLSecs int64
	CreatedAt      int64
	ExpiresAt      int64
	ApprovedAt     int64
	ConsumedAt     int64
}

// CreateQRLogin 创建一条 pending 扫码登录请求。
func (d *DB) CreateQRLogin(ctx context.Context, r QRLoginRow) error {
	if r.ID == "" || r.PollSecretHash == "" || r.DeviceID == "" {
		return errors.New("store: qr login 缺必填字段")
	}
	if r.SessionTTLSecs < 60 {
		r.SessionTTLSecs = 7200
	}
	return d.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO qr_login_requests
			(id,poll_secret_hash,device_id,device_name,ua,ip,status,session_ttl_secs,created_at,expires_at)
			VALUES(?,?,?,?,?,?,'pending',?,?,?)`,
			r.ID, r.PollSecretHash, r.DeviceID, r.DeviceName, r.UA, r.IP,
			r.SessionTTLSecs, r.CreatedAt, r.ExpiresAt)
		return err
	})
}

// GetQRLogin 按 id 读取扫码登录请求。
func (d *DB) GetQRLogin(ctx context.Context, id string) (QRLoginRow, bool, error) {
	var r QRLoginRow
	var appBy, appDev sql.NullString
	var appAt, conAt sql.NullInt64
	err := d.QueryRow(ctx, `SELECT id, poll_secret_hash, device_id, device_name, ua, ip,
		status, approved_by, approved_device, session_ttl_secs, created_at, expires_at,
		approved_at, consumed_at
		FROM qr_login_requests WHERE id=?`, id).
		Scan(&r.ID, &r.PollSecretHash, &r.DeviceID, &r.DeviceName, &r.UA, &r.IP,
			&r.Status, &appBy, &appDev, &r.SessionTTLSecs, &r.CreatedAt, &r.ExpiresAt,
			&appAt, &conAt)
	if errors.Is(err, sql.ErrNoRows) {
		return QRLoginRow{}, false, nil
	}
	if err != nil {
		return QRLoginRow{}, false, fmt.Errorf("store: 读 qr login: %w", err)
	}
	r.ApprovedBy = appBy.String
	r.ApprovedDevice = appDev.String
	r.ApprovedAt = appAt.Int64
	r.ConsumedAt = conAt.Int64
	return r, true, nil
}

// ApproveQRLogin 手机端原子批准 pending 且未过期的请求。
func (d *DB) ApproveQRLogin(ctx context.Context, id, userID, approverDevice string, ttlSecs, now int64) (bool, error) {
	ok := false
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		res, e := tx.ExecContext(ctx,
			`UPDATE qr_login_requests
			    SET status='approved', approved_by=?, approved_device=?, session_ttl_secs=?, approved_at=?
			  WHERE id=? AND status='pending' AND expires_at>?`,
			userID, approverDevice, ttlSecs, now, id, now)
		if e != nil {
			return e
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

// RejectQRLogin 手机端原子拒绝 pending 请求。
func (d *DB) RejectQRLogin(ctx context.Context, id string, now int64) (bool, error) {
	ok := false
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		res, e := tx.ExecContext(ctx,
			`UPDATE qr_login_requests SET status='rejected'
			  WHERE id=? AND status='pending' AND expires_at>?`,
			id, now)
		if e != nil {
			return e
		}
		n, _ := res.RowsAffected()
		ok = n == 1
		return nil
	})
	return ok, err
}

// ConsumeQRLogin 桌面端凭 poll_secret_hash 原子核销 approved 且未过期的请求。
func (d *DB) ConsumeQRLogin(ctx context.Context, id, pollSecretHash string, now int64) (QRLoginRow, bool, error) {
	var row QRLoginRow
	ok := false
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		var appBy, appDev sql.NullString
		e := tx.QueryRowContext(ctx,
			`SELECT id, poll_secret_hash, device_id, device_name, ua, ip, status,
			        approved_by, approved_device, session_ttl_secs, created_at, expires_at
			   FROM qr_login_requests WHERE id=?`, id).
			Scan(&row.ID, &row.PollSecretHash, &row.DeviceID, &row.DeviceName, &row.UA, &row.IP,
				&row.Status, &appBy, &appDev, &row.SessionTTLSecs, &row.CreatedAt, &row.ExpiresAt)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		if subtle.ConstantTimeCompare([]byte(row.PollSecretHash), []byte(pollSecretHash)) != 1 {
			return nil
		}
		if row.Status != "approved" || row.ExpiresAt <= now {
			return nil
		}
		res, e := tx.ExecContext(ctx,
			`UPDATE qr_login_requests SET status='consumed', consumed_at=?
			  WHERE id=? AND status='approved' AND expires_at>?`,
			now, id, now)
		if e != nil {
			return e
		}
		n, _ := res.RowsAffected()
		if n != 1 {
			return nil
		}
		row.ApprovedBy = appBy.String
		row.ApprovedDevice = appDev.String
		row.Status = "consumed"
		row.ConsumedAt = now
		ok = true
		return nil
	})
	return row, ok, err
}
