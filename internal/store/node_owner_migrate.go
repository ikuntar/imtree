// node_owner_migrate.go:节点属主列(nodes.owner_id)的幂等迁移(v17)。
//
// 背景:节点证书(AUTH method=node_cert)只证明"哪台机器在注册",资源归属
// 由 SVC_REG.owner 指向的真实账号决定(services.registered_by / shares.owner_id /
// nodes.owner_id),不再用"节点账号"当当影子用户。存量库补列;新库由
// db/schema.sql 直接建。
package store

import (
	"database/sql"
	"fmt"
)

// migrateNodeOwner 幂等补 nodes.owner_id;不存在的表交给 schema.sql 建表。
func migrateNodeOwner(w *sql.DB) error {
	has, err := tableHasColumn(w, "nodes", "owner_id")
	if err != nil {
		return fmt.Errorf("store: 查 nodes 列(owner_id): %w", err)
	}
	if has {
		return nil
	}
	if _, err := w.Exec(`ALTER TABLE nodes ADD COLUMN owner_id TEXT REFERENCES users(id)`); err != nil {
		return fmt.Errorf("store: 迁移 nodes.owner_id: %w", err)
	}
	return nil
}
