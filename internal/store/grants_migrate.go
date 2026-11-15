// grants_migrate.go:grants 表增量列(2026-11-15 资源/授权/引用三层模型)。
//
//   - kind:token(短时凭证,现状)| acl(长期策略行,exp=0 表示不自动过期)
//   - revoked_reason:撤销原因('conv_dissolved' 等),审计/UI 用来回答"为什么没了"
//
// 只增列,不改既有语义:旧行 kind 一律落 'token',撤销记录 reason 为空。
package store

import (
	"database/sql"
	"fmt"
)

// migrateGrantsPolicyCols 幂等补列 + 索引(新旧库都跑)。
func migrateGrantsPolicyCols(w *sql.DB) error {
	cols := []struct{ name, ddl string }{
		{"kind", `ALTER TABLE grants ADD COLUMN kind TEXT NOT NULL DEFAULT 'token'`},
		{"revoked_reason", `ALTER TABLE grants ADD COLUMN revoked_reason TEXT`},
	}
	for _, c := range cols {
		ok, err := hasColumn(w, "grants", c.name)
		if err != nil {
			return err
		}
		if ok {
			continue
		}
		if _, err := w.Exec(c.ddl); err != nil {
			return fmt.Errorf("store: grants 补列 %s: %w", c.name, err)
		}
	}
	// shares.public:区分「从未挂载=公共」与「挂载过但已解绑/解散=只认授权」。
	// 存量行按旧语义一律置 1(公共),不做推断。
	ok, err := hasColumn(w, "shares", "public")
	if err != nil {
		return err
	}
	if !ok {
		if _, err := w.Exec(`ALTER TABLE shares ADD COLUMN public INTEGER NOT NULL DEFAULT 1`); err != nil {
			return fmt.Errorf("store: shares 补列 public: %w", err)
		}
	}
	// 解散批量撤销、按 principal 查的策略行:自用规模小,普通复合索引即可。
	if _, err := w.Exec(`CREATE INDEX IF NOT EXISTS ix_grants_principal_revoked
		ON grants(principal, revoked)`); err != nil {
		return fmt.Errorf("store: grants 建索引: %w", err)
	}
	return nil
}

// hasColumn PRAGMA table_info 判定列是否存在(补列迁移的幂等前置)。
func hasColumn(w *sql.DB, table, column string) (bool, error) {
	rows, err := w.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return false, fmt.Errorf("store: 读 %s 列: %w", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}
