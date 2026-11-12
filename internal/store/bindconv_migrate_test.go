package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// 存量库迁移:bind_conv 的外键动作从 CASCADE 收口为 SET NULL。
// 验收:删会话不再连带删服务/共享行,且绑定被清空;迁移可重复执行。
func TestMigrateBindConvSetNull(t *testing.T) {
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "old.db")+"?_foreign_keys=on")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	oldDDL := []string{
		`CREATE TABLE users (id TEXT PRIMARY KEY)`,
		`CREATE TABLE nodes (id TEXT PRIMARY KEY)`,
		`CREATE TABLE conversations (id TEXT PRIMARY KEY)`,
		`CREATE TABLE services (
			id TEXT PRIMARY KEY,
			node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
			name TEXT,
			proto TEXT NOT NULL,
			local_addr TEXT NOT NULL,
			bind_conv TEXT REFERENCES conversations(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX idx_services_node ON services(node_id)`,
		`CREATE TABLE shares (
			id TEXT PRIMARY KEY,
			node_id TEXT REFERENCES nodes(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			path TEXT,
			mode TEXT NOT NULL,
			bind_conv TEXT REFERENCES conversations(id) ON DELETE CASCADE
		)`,
		`INSERT INTO nodes(id) VALUES ('n1')`,
		`INSERT INTO conversations(id) VALUES ('c1')`,
		`INSERT INTO services(id,node_id,name,proto,local_addr,bind_conv)
			VALUES ('n1:webdav','n1','webdav','tcp','127.0.0.1:8081','c1')`,
		`INSERT INTO shares(id,node_id,name,path,mode,bind_conv)
			VALUES ('s1','n1','share','/tmp','dir','c1')`,
	}
	for _, q := range oldDDL {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("准备旧库失败(%s): %v", q, err)
		}
	}

	if err := migrateBindConvSetNull(db); err != nil {
		t.Fatalf("迁移失败: %v", err)
	}
	// 幂等:再跑一次不应报错或改动
	if err := migrateBindConvSetNull(db); err != nil {
		t.Fatalf("重复迁移应幂等,实际: %v", err)
	}

	// 删会话:服务行与共享行必须留下,绑定置 NULL
	if _, err := db.Exec(`DELETE FROM conversations WHERE id='c1'`); err != nil {
		t.Fatalf("删会话失败: %v", err)
	}
	var svcBind sql.NullString
	if err := db.QueryRow(`SELECT bind_conv FROM services WHERE id='n1:webdav'`).Scan(&svcBind); err != nil {
		t.Fatalf("服务行被连带删除(迁移未生效): %v", err)
	}
	if svcBind.Valid {
		t.Fatalf("删除会话后服务绑定应被清空,实际 %q", svcBind.String)
	}
	var cnt int
	if err := db.QueryRow(`SELECT COUNT(*) FROM shares`).Scan(&cnt); err != nil || cnt != 1 {
		t.Fatalf("共享行应保留 1 条,实际 %d(err=%v)", cnt, err)
	}

	// 索引必须重建(否则后续按 node_id 的查询退化成全表扫)
	var idx string
	err = db.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name='idx_services_node'`).Scan(&idx)
	if err != nil {
		t.Fatalf("索引 idx_services_node 未重建: %v", err)
	}
}
