// node_enroll_migrate.go:节点自助注册列与索引的幂等迁移(v18)。
//
// 背景:2026-12-24 应用自助节点。nodes 增 enrollment_source(默认 static)、
// enrolled_by、revoked_at、revoked_by、lan_cert_serial、lan_cert_expires_at,
// 以及配额/属主与证书序列号索引。存量库补列;新库由 db/schema.sql 直接建。
// 缺失 nodes 表时不报错(交给 schema.sql 建表)。
package store

import (
	"database/sql"
	"fmt"
)

// migrateNodeEnroll 幂等补 nodes 自助注册列与索引。
func migrateNodeEnroll(w *sql.DB) error {
	var n int
	if err := w.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='nodes'`).Scan(&n); err != nil {
		return fmt.Errorf("store: 探测 nodes 表: %w", err)
	}
	if n == 0 {
		return nil // 表还没建:交给 schema.sql 的新定义
	}

	cols := []struct{ name, ddl string }{
		{"enrollment_source", `ALTER TABLE nodes ADD COLUMN enrollment_source TEXT NOT NULL DEFAULT 'static'`},
		{"enrolled_by", `ALTER TABLE nodes ADD COLUMN enrolled_by TEXT REFERENCES users(id)`},
		{"revoked_at", `ALTER TABLE nodes ADD COLUMN revoked_at INTEGER`},
		{"revoked_by", `ALTER TABLE nodes ADD COLUMN revoked_by TEXT REFERENCES users(id)`},
		{"lan_cert_serial", `ALTER TABLE nodes ADD COLUMN lan_cert_serial TEXT`},
		{"lan_cert_expires_at", `ALTER TABLE nodes ADD COLUMN lan_cert_expires_at INTEGER`},
	}
	for _, col := range cols {
		has, err := tableHasColumn(w, "nodes", col.name)
		if err != nil {
			return fmt.Errorf("store: 探测 nodes.%s: %w", col.name, err)
		}
		if has {
			continue
		}
		if _, err := w.Exec(col.ddl); err != nil {
			return fmt.Errorf("store: 迁移 nodes.%s: %w", col.name, err)
		}
	}

	for _, ddl := range []string{
		`CREATE INDEX IF NOT EXISTS idx_nodes_owner_enroll ON nodes(enrolled_by, revoked_at)`,
		`CREATE INDEX IF NOT EXISTS idx_nodes_cert_serial ON nodes(cert_serial) WHERE cert_serial IS NOT NULL`,
	} {
		if _, err := w.Exec(ddl); err != nil {
			return fmt.Errorf("store: 迁移 nodes 索引: %w", err)
		}
	}
	return nil
}
