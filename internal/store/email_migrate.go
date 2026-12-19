// email_migrate.go:users.email 与 email_codes 表的幂等迁移(v15)。
//
// 新库由 db/schema.sql 直接建好列/索引/表;存量库在此补齐:
//   - users 表不存在则早退(由 schema.sql 负责创建);
//   - users.email 缺少时 ALTER TABLE 补列;
//   - 幂等补建 ux_users_email 部分唯一索引(允许多个 NULL/空串);
//   - 幂等补建 email_codes 表及其 3 个索引(DDL 与 schema.sql 逐字一致)。
package store

import (
	"database/sql"
	"fmt"
	"strings"
)

// emailCodesDDL 与 db/schema.sql 的 email_codes 段逐字一致(分号切句执行)。
const emailCodesDDL = `CREATE TABLE IF NOT EXISTS email_codes (
  id           TEXT PRIMARY KEY,
  email        TEXT NOT NULL,
  user_id      TEXT,
  purpose      TEXT NOT NULL
               CHECK (purpose IN ('login','register','change_password','change_email_old','change_email_new','bind_email')),
  code_hash    TEXT NOT NULL,
  salt         TEXT NOT NULL,
  attempts     INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
  expires_at   INTEGER NOT NULL,
  consumed_at  INTEGER,
  created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_email_codes_lookup ON email_codes(email, purpose, consumed_at, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_email_codes_user ON email_codes(user_id, consumed_at) WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_email_codes_expires ON email_codes(expires_at);`

// migrateUserEmailAndCodes 幂等补齐 users.email 与 email_codes。
func migrateUserEmailAndCodes(w *sql.DB) error {
	cols, err := tableColumns(w, "users")
	if err != nil {
		return fmt.Errorf("store: 探测 users 表(email 迁移): %w", err)
	}
	if len(cols) == 0 {
		return nil // users 表不存在:交给 schema.sql 建表
	}
	hasEmail := false
	for _, c := range cols {
		if c == "email" {
			hasEmail = true
			break
		}
	}
	if !hasEmail {
		if _, err := w.Exec(`ALTER TABLE users ADD COLUMN email TEXT`); err != nil {
			return fmt.Errorf("store: 迁移 users.email: %w", err)
		}
	}
	if _, err := w.Exec(
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_users_email ON users(email) WHERE email IS NOT NULL AND email <> ''`); err != nil {
		return fmt.Errorf("store: 建 users.email 唯一索引: %w", err)
	}
	for _, stmt := range strings.Split(emailCodesDDL, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if _, err := w.Exec(stmt); err != nil {
			return fmt.Errorf("store: 建 email_codes: %w", err)
		}
	}
	return nil
}
