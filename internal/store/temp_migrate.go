// temp_migrate.go:临时服务转发相关迁移。
//
//   - migrateGrantsSvcForward(v13)：重建 grants 表，把 CHECK(perm) 扩到
//     svc:forward（SQLite 不能 ALTER CHECK）。
//   - migrateTempForwardTables(v14)：建 temp_shares/temp_sessions（新库 schema.sql
//     已建，存量库在此补齐）。
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

const grantsSvcForwardNewDDL = `CREATE TABLE grants__new (
  id         TEXT PRIMARY KEY,
  principal  TEXT NOT NULL,
  resource   TEXT NOT NULL,
  perm       TEXT NOT NULL
             CHECK (perm IN ('svc:connect','svc:forward','msg:send','file:read','file:write','dav:mount')),
  exp        INTEGER NOT NULL,
  jti        TEXT NOT NULL,
  issued_by  TEXT REFERENCES users(id),
  cnf_pubkey TEXT,
  kind       TEXT NOT NULL DEFAULT 'token'
             CHECK (kind IN ('token','acl')),
  revoked    INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
  revoked_at INTEGER,
  revoked_reason TEXT,
  issued_at  INTEGER NOT NULL,
  UNIQUE (jti)
)`

// migrateGrantsSvcForward 重建 grants 的 perm CHECK；已含 svc:forward 则早退。
func migrateGrantsSvcForward(w *sql.DB) error {
	var ddl string
	err := w.QueryRow(`SELECT COALESCE(sql,'') FROM sqlite_master WHERE type='table' AND name='grants'`).Scan(&ddl)
	if errors.Is(err, sql.ErrNoRows) || ddl == "" {
		return nil // 表还没建：交给 schema.sql 的新定义
	}
	if err != nil {
		return fmt.Errorf("store: 读 grants 建表语句: %w", err)
	}
	if strings.Contains(ddl, "'svc:forward'") {
		return nil
	}
	return rebuildTable(w, "grants", grantsSvcForwardNewDDL)
}

// grantsSvcForwardApplied 结构后置条件：grants DDL 已包含 svc:forward。
func grantsSvcForwardApplied(w *sql.DB) (bool, error) {
	var ddl string
	err := w.QueryRow(`SELECT COALESCE(sql,'') FROM sqlite_master WHERE type='table' AND name='grants'`).Scan(&ddl)
	if errors.Is(err, sql.ErrNoRows) || ddl == "" {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return strings.Contains(ddl, "'svc:forward'"), nil
}

const tempForwardTablesDDL = `
CREATE TABLE IF NOT EXISTS temp_shares (
  id                    TEXT PRIMARY KEY,
  issuer_user_id        TEXT NOT NULL,
  service_owner_user_id TEXT NOT NULL,
  service_id            TEXT NOT NULL,
  ticket_hash           TEXT NOT NULL UNIQUE,
  mode                  TEXT NOT NULL CHECK (mode IN ('browser','app','both')),
  forward_grant_id      TEXT,
  expires_at            INTEGER NOT NULL,
  max_uses              INTEGER NOT NULL DEFAULT 1,
  used_count            INTEGER NOT NULL DEFAULT 0,
  revoked               INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
  revoked_at            INTEGER,
  revoked_by            TEXT,
  revoked_reason        TEXT,
  created_at            INTEGER NOT NULL,
  last_used_at          INTEGER
);
CREATE INDEX IF NOT EXISTS ix_temp_shares_issuer ON temp_shares(issuer_user_id, expires_at);
CREATE INDEX IF NOT EXISTS ix_temp_shares_service ON temp_shares(service_id, expires_at);
CREATE INDEX IF NOT EXISTS ix_temp_shares_grant ON temp_shares(forward_grant_id);
CREATE TABLE IF NOT EXISTS temp_sessions (
  id           TEXT PRIMARY KEY,
  share_id     TEXT NOT NULL REFERENCES temp_shares(id) ON DELETE CASCADE,
  kind         TEXT NOT NULL CHECK (kind IN ('browser','app')),
  token_hash   TEXT UNIQUE,
  agent_id     TEXT UNIQUE,
  expires_at   INTEGER NOT NULL,
  revoked      INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
  revoked_at   INTEGER,
  created_at   INTEGER NOT NULL,
  last_seen_at INTEGER
);
CREATE INDEX IF NOT EXISTS ix_temp_sessions_share ON temp_sessions(share_id);
`

func migrateTempForwardTables(w *sql.DB) error {
	for _, stmt := range strings.Split(tempForwardTablesDDL, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if _, err := w.Exec(stmt); err != nil {
			return fmt.Errorf("store: 建临时转发表: %w", err)
		}
	}
	return nil
}
