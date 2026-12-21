// mail_admin_migrate.go:system_settings 与 mail_send_log 表的幂等迁移(v16)。
//
// 新库由 db/schema.sql 直接建好表/索引;存量库在此幂等补建(DDL 与 schema.sql 逐字一致)。
package store

import (
	"database/sql"
	"fmt"
	"strings"
)

// mailAdminDDL 与 db/schema.sql 的 system_settings / mail_send_log 段逐字一致(分号切句执行)。
const mailAdminDDL = `CREATE TABLE IF NOT EXISTS system_settings (
  key        TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_by TEXT,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mail_send_log (
  id          TEXT PRIMARY KEY,
  day_utc     TEXT NOT NULL,
  email       TEXT NOT NULL,
  purpose     TEXT NOT NULL
              CHECK (purpose IN ('login','register','change_password','change_email_old','change_email_new','bind_email','admin_test')),
  invite_hash TEXT,
  status      TEXT NOT NULL DEFAULT 'pending'
              CHECK (status IN ('pending','sent','failed')),
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_mail_send_day_status ON mail_send_log(day_utc, status);
CREATE INDEX IF NOT EXISTS ix_mail_send_day_email  ON mail_send_log(day_utc, email, status);
CREATE INDEX IF NOT EXISTS ix_mail_send_invite     ON mail_send_log(invite_hash, status) WHERE invite_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_mail_send_created    ON mail_send_log(created_at);`

// migrateMailAdminAndQuotas 幂等补齐 system_settings、mail_send_log 及其索引。
func migrateMailAdminAndQuotas(w *sql.DB) error {
	for _, stmt := range strings.Split(mailAdminDDL, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if _, err := w.Exec(stmt); err != nil {
			return fmt.Errorf("store: 迁移 mail_admin/mail_send_log: %w", err)
		}
	}
	return nil
}
