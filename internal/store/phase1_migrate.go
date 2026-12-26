// phase1_migrate.go:Phase 1 增量迁移(v19):
//   - files.pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0,1))
//   - 覆盖索引 idx_files_gc_ready_pin(云盘常驻豁免 48h GC);
//   - email_codes / mail_send_log 的 purpose CHECK 扩展 'reset_password'(忘记密码自助重置)。
//
// 全部幂等:新库已由 schema.sql 带齐,存量库在此补列/重建表。
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

const emailCodesResetDDL = `CREATE TABLE email_codes__new (
  id           TEXT PRIMARY KEY,
  email        TEXT NOT NULL,
  user_id      TEXT,
  purpose      TEXT NOT NULL
               CHECK (purpose IN ('login','register','change_password','change_email_old','change_email_new','bind_email','reset_password')),
  code_hash    TEXT NOT NULL,
  salt         TEXT NOT NULL,
  attempts     INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
  expires_at   INTEGER NOT NULL,
  consumed_at  INTEGER,
  created_at   INTEGER NOT NULL
)`

const mailSendLogResetDDL = `CREATE TABLE mail_send_log__new (
  id          TEXT PRIMARY KEY,
  day_utc     TEXT NOT NULL,
  email       TEXT NOT NULL,
  purpose     TEXT NOT NULL
              CHECK (purpose IN ('login','register','change_password','change_email_old','change_email_new','bind_email','reset_password','admin_test')),
  invite_hash TEXT,
  status      TEXT NOT NULL DEFAULT 'pending'
              CHECK (status IN ('pending','sent','failed')),
  created_at  INTEGER NOT NULL
)`

func migrateCloudPinAndResetPurpose(w *sql.DB) error {
	// 1. files.pinned
	cols, err := tableColumns(w, "files")
	if err != nil {
		return fmt.Errorf("store: 探测 files 表(pinned 迁移): %w", err)
	}
	if len(cols) > 0 {
		hasPinned := false
		for _, c := range cols {
			if c == "pinned" {
				hasPinned = true
				break
			}
		}
		if !hasPinned {
			if _, err := w.Exec(`ALTER TABLE files ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0,1))`); err != nil {
				return fmt.Errorf("store: 迁移 files.pinned: %w", err)
			}
		}
		if _, err := w.Exec(`CREATE INDEX IF NOT EXISTS idx_files_gc_ready_pin ON files(status, pinned, completed_at, ref_count)`); err != nil {
			return fmt.Errorf("store: 建 idx_files_gc_ready_pin: %w", err)
		}
	}

	// 2. email_codes purpose CHECK 扩 reset_password
	if err := ensurePurposeResetPassword(w, "email_codes", emailCodesResetDDL); err != nil {
		return err
	}
	// 3. mail_send_log purpose CHECK 扩 reset_password
	if err := ensurePurposeResetPassword(w, "mail_send_log", mailSendLogResetDDL); err != nil {
		return err
	}
	return nil
}

func ensurePurposeResetPassword(w *sql.DB, table, newDDL string) error {
	var ddl string
	err := w.QueryRow(`SELECT COALESCE(sql,'') FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&ddl)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("store: 读 %s 建表语句: %w", table, err)
	}
	if ddl == "" {
		return nil // 表不存在(纯库外工具/旧库缺表):跳过
	}
	if strings.Contains(ddl, "'reset_password'") {
		return nil
	}
	return rebuildTable(w, table, newDDL)
}

func phase1MigrationApplied(w *sql.DB) (bool, error) {
	cols, err := tableColumns(w, "files")
	if err != nil {
		return false, err
	}
	if len(cols) > 0 {
		hasPinned := false
		for _, c := range cols {
			if c == "pinned" {
				hasPinned = true
				break
			}
		}
		if !hasPinned {
			return false, nil
		}
	}
	for _, table := range []string{"email_codes", "mail_send_log"} {
		var ddl string
		err := w.QueryRow(`SELECT COALESCE(sql,'') FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&ddl)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		if ddl == "" {
			continue // 表不存在:视为已满足
		}
		if !strings.Contains(ddl, "'reset_password'") {
			return false, nil
		}
	}
	return true, nil
}
