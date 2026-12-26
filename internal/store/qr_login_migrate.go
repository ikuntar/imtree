// qr_login_migrate.go:Phase 2.4 扫码临时登录迁移(v20):
//   - 新建 qr_login_requests 表及索引;
//   - issued_tokens 幂等补列 session_max_exp(支持短时会话硬上限,不可通过 refresh 越期)。
package store

import (
	"database/sql"
	"fmt"
	"strings"
)

const qrLoginDDL = `CREATE TABLE IF NOT EXISTS qr_login_requests (
  id               TEXT PRIMARY KEY,
  poll_secret_hash TEXT NOT NULL,
  device_id        TEXT NOT NULL,
  device_name      TEXT NOT NULL DEFAULT '',
  ua               TEXT NOT NULL DEFAULT '',
  ip               TEXT NOT NULL DEFAULT '',
  status           TEXT NOT NULL DEFAULT 'pending'
                   CHECK (status IN ('pending','approved','rejected','consumed','expired')),
  approved_by      TEXT,
  approved_device  TEXT,
  session_ttl_secs INTEGER NOT NULL DEFAULT 7200 CHECK (session_ttl_secs >= 60),
  created_at       INTEGER NOT NULL,
  expires_at       INTEGER NOT NULL,
  approved_at      INTEGER,
  consumed_at      INTEGER
);
CREATE INDEX IF NOT EXISTS ix_qr_login_expires ON qr_login_requests(expires_at);
CREATE INDEX IF NOT EXISTS ix_qr_login_status ON qr_login_requests(status, expires_at);`

func migrateQRLogin(w *sql.DB) error {
	for _, stmt := range strings.Split(qrLoginDDL, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if _, err := w.Exec(stmt); err != nil {
			return fmt.Errorf("store: 建 qr_login_requests: %w", err)
		}
	}
	cols, err := tableColumns(w, "issued_tokens")
	if err != nil {
		return fmt.Errorf("store: 探测 issued_tokens(session_max_exp): %w", err)
	}
	if len(cols) > 0 {
		has := false
		for _, c := range cols {
			if c == "session_max_exp" {
				has = true
				break
			}
		}
		if !has {
			if _, err := w.Exec(`ALTER TABLE issued_tokens ADD COLUMN session_max_exp INTEGER`); err != nil {
				return fmt.Errorf("store: 迁移 issued_tokens.session_max_exp: %w", err)
			}
		}
	}
	return nil
}
