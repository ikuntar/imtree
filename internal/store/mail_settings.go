// mail_settings.go:system_settings 键值表读写(管理端设置面)。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// GetSetting 读取设置项;不存在返回 found=false, err=nil。
func (d *DB) GetSetting(ctx context.Context, key string) (valueJSON, updatedBy string, updatedAt int64, found bool, err error) {
	err = d.QueryRow(ctx,
		`SELECT value_json, COALESCE(updated_by,''), updated_at FROM system_settings WHERE key=?`, key).
		Scan(&valueJSON, &updatedBy, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", 0, false, nil
	}
	if err != nil {
		return "", "", 0, false, fmt.Errorf("store: 读设置 %q: %w", key, err)
	}
	return valueJSON, updatedBy, updatedAt, true, nil
}

// SetSetting 写入或覆盖设置项;updatedBy 为空时写 NULL。
func (d *DB) SetSetting(ctx context.Context, key, valueJSON, updatedBy string, updatedAt int64) error {
	var by any
	if updatedBy != "" {
		by = updatedBy
	}
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx,
			`INSERT INTO system_settings(key,value_json,updated_by,updated_at) VALUES(?,?,?,?)
			 ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_by=excluded.updated_by, updated_at=excluded.updated_at`,
			key, valueJSON, by, updatedAt)
		return e
	})
	if err != nil {
		return fmt.Errorf("store: 写设置 %q: %w", key, err)
	}
	return nil
}

// DeleteSetting 删除设置项;返回是否确有行被删除。
func (d *DB) DeleteSetting(ctx context.Context, key string) (bool, error) {
	var deleted bool
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		res, e := tx.ExecContext(ctx, `DELETE FROM system_settings WHERE key=?`, key)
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
	if err != nil {
		return false, fmt.Errorf("store: 删设置 %q: %w", key, err)
	}
	return deleted, nil
}
