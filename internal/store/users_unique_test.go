// users_unique_test.go:users.name 唯一索引(G-17,2026-10-21 拍板)的迁移与落库行为。
//
// 覆盖:①新库 schema 自带唯一索引(同名人第二行被拒);②存量库无索引且有重名时
// migrateUsersNameUnique 拒绝并点名(不静默跳过);③改名后补建成功,约束生效。
package store

import (
	"context"
	"database/sql"
	"strings"
	"testing"
)

func TestUsersNameUniqueNewSchema(t *testing.T) {
	d := newTestDB(t)
	ctx := context.Background()
	ins := func(id, name string) error {
		return d.InTx(ctx, func(tx *sql.Tx) error {
			_, e := tx.Exec(`INSERT INTO users(id,name,pass_hash,role,created_at) VALUES(?,?, 'x','member',1)`, id, name)
			return e
		})
	}
	if err := ins("ux-1", "unique-am"); err != nil {
		t.Fatalf("首插应成功: %v", err)
	}
	err := ins("ux-2", "unique-am")
	if err == nil {
		t.Fatal("同名第二行应被唯一索引拒绝")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "unique") {
		t.Fatalf("应是唯一约束错误,实际: %v", err)
	}
}

func TestMigrateUsersNameUniqueRefusesDuplicatesThenSucceeds(t *testing.T) {
	d := newTestDB(t)
	ctx := context.Background()
	// 造「存量库」形态:先摘掉唯一索引,再插两条同名(旧库允许)。
	if _, err := d.writer.Exec(`DROP INDEX ux_users_name`); err != nil {
		t.Fatalf("DROP INDEX: %v", err)
	}
	if err := d.InTx(ctx, func(tx *sql.Tx) error {
		for _, u := range []struct{ id, name string }{{"ux-dup-1", "dup-name"}, {"ux-dup-2", "dup-name"}} {
			if _, e := tx.Exec(`INSERT INTO users(id,name,pass_hash,role,created_at) VALUES(?,?,'x','member',1)`,
				u.id, u.name); e != nil {
				return e
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("造重名: %v", err)
	}

	err := migrateUsersNameUnique(d.writer)
	if err == nil {
		t.Fatal("有重名时应拒绝(不能静默跳过建索引)")
	}
	if !strings.Contains(err.Error(), "重名") || !strings.Contains(err.Error(), "dup-name") {
		t.Fatalf("错误应点名重名用户,实际: %v", err)
	}

	// 改名后重跑迁移 → 成功,且唯一约束真的生效。
	if _, e := d.writer.Exec(`UPDATE users SET name='dup-renamed' WHERE id='ux-dup-2'`); e != nil {
		t.Fatalf("改名: %v", e)
	}
	if err := migrateUsersNameUnique(d.writer); err != nil {
		t.Fatalf("改名后迁移应成功: %v", err)
	}
	// 再跑一次应幂等(CREATE INDEX IF NOT EXISTS)。
	if err := migrateUsersNameUnique(d.writer); err != nil {
		t.Fatalf("迁移应幂等: %v", err)
	}
	if err := d.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO users(id,name,pass_hash,role,created_at) VALUES('ux-dup-3','dup-name','x','member',1)`)
		return e
	}); err == nil {
		t.Fatal("补建索引后同名插入应被拒")
	}
}
