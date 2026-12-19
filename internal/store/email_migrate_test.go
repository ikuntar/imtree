// email_migrate_test.go:users.email / email_codes 的 schema、v15 迁移、GC 与管理端查询验收。
package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func emailTableExists(t *testing.T, w *sql.DB, name string) bool {
	t.Helper()
	var n int
	if err := w.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n); err != nil {
		t.Fatalf("查表 %s: %v", name, err)
	}
	return n > 0
}

func TestEmailSchemaFreshDatabase(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	w := db.RawDB()

	has, err := tableHasColumn(w, "users", "email")
	if err != nil {
		t.Fatalf("查 users.email: %v", err)
	}
	if !has {
		t.Fatal("新库 users 表应包含 email 列")
	}
	if !indexExists(t, w, "ux_users_email") {
		t.Fatal("新库应存在 ux_users_email 索引")
	}
	if !emailTableExists(t, w, "email_codes") {
		t.Fatal("新库应存在 email_codes 表")
	}
	for _, idx := range []string{"ix_email_codes_lookup", "ix_email_codes_user", "ix_email_codes_expires"} {
		if !indexExists(t, w, idx) {
			t.Fatalf("新库应存在索引 %s", idx)
		}
	}

	insert := func(id, name string, email any) error {
		return db.InTx(ctx, func(tx *sql.Tx) error {
			_, e := tx.ExecContext(ctx,
				`INSERT INTO users(id,name,email,pass_hash,role,created_at) VALUES(?,?,?,'x','member',1)`,
				id, name, email)
			return e
		})
	}
	// 多个 NULL / 空串均不参与唯一约束。
	for _, u := range []struct {
		id, name string
		email    any
	}{
		{"em-null-1", "em-null-1", nil},
		{"em-null-2", "em-null-2", nil},
		{"em-empty-1", "em-empty-1", ""},
		{"em-empty-2", "em-empty-2", ""},
		{"em-a", "em-a", "a@example.com"},
		{"em-b", "em-b", "b@example.com"},
	} {
		if err := insert(u.id, u.name, u.email); err != nil {
			t.Fatalf("插入 %s 应成功: %v", u.id, err)
		}
	}
	err = insert("em-dup", "em-dup", "a@example.com")
	if err == nil {
		t.Fatal("重复非空 email 应被唯一索引拒绝")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "unique") {
		t.Fatalf("应是唯一约束错误,实际: %v", err)
	}
}

func TestEmailMigrationLegacyUpgrade(t *testing.T) {
	cfg := newMigrationTestConfig(t)
	ctx := context.Background()

	db, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("建新库: %v", err)
	}
	if _, err := db.RawDB().Exec(
		`INSERT INTO users(id,name,pass_hash,role,created_at) VALUES('u-old','old-user','x','member',100)`); err != nil {
		t.Fatalf("种用户: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	dbPath := filepath.Join(cfg.DataDir, cfg.DB.Filename)
	raw, err := sql.Open(driverName, fmtLegacyDSN(dbPath))
	if err != nil {
		t.Fatalf("打开底层库: %v", err)
	}
	raw.SetMaxOpenConns(1)
	mustExecAll(t, raw, []string{
		`PRAGMA foreign_keys = OFF`,
		`DROP TABLE email_codes`,
		`DROP INDEX ux_users_email`,
		`ALTER TABLE users DROP COLUMN email`,
		`DELETE FROM schema_migrations WHERE version = 15`,
		`PRAGMA foreign_keys = ON`,
	})
	if err := raw.Close(); err != nil {
		t.Fatalf("关闭底层库: %v", err)
	}

	// Open 走存量路径(user_version>0 跳过 schema.sql),applyMigrations 应补 v15。
	db2, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("旧库 Open 迁移: %v", err)
	}
	w := db2.RawDB()
	has, err := tableHasColumn(w, "users", "email")
	if err != nil || !has {
		t.Fatalf("迁移后 users.email 应存在: has=%v err=%v", has, err)
	}
	if !indexExists(t, w, "ux_users_email") {
		t.Fatal("迁移后 ux_users_email 应存在")
	}
	if !emailTableExists(t, w, "email_codes") {
		t.Fatal("迁移后 email_codes 应存在")
	}
	for _, idx := range []string{"ix_email_codes_lookup", "ix_email_codes_user", "ix_email_codes_expires"} {
		if !indexExists(t, w, idx) {
			t.Fatalf("迁移后应存在索引 %s", idx)
		}
	}
	var name string
	if err := w.QueryRow(`SELECT name FROM schema_migrations WHERE version = 15`).Scan(&name); err != nil {
		t.Fatalf("读 v15 记录: %v", err)
	}
	if name != "migrateUserEmailAndCodes" {
		t.Fatalf("v15 记录名=%q,期望 migrateUserEmailAndCodes", name)
	}
	var kept string
	if err := w.QueryRow(`SELECT name FROM users WHERE id='u-old'`).Scan(&kept); err != nil {
		t.Fatalf("读旧用户: %v", err)
	}
	if kept != "old-user" {
		t.Fatalf("迁移改动了旧数据: %q", kept)
	}
	if err := db2.Close(); err != nil {
		t.Fatalf("Close db2: %v", err)
	}

	// 删除 v15 记录后再 Open:Up 在列/表已存在时应幂等重跑成功。
	raw, err = sql.Open(driverName, fmtLegacyDSN(dbPath))
	if err != nil {
		t.Fatalf("重开底层库: %v", err)
	}
	raw.SetMaxOpenConns(1)
	mustExecAll(t, raw, []string{`DELETE FROM schema_migrations WHERE version = 15`})
	if err := raw.Close(); err != nil {
		t.Fatalf("关闭底层库: %v", err)
	}
	db3, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("幂等重跑 v15: %v", err)
	}
	defer db3.Close()
	if err := db3.RawDB().QueryRow(`SELECT name FROM schema_migrations WHERE version = 15`).Scan(&name); err != nil {
		t.Fatalf("幂等重跑后 v15 记录缺失: %v", err)
	}
	if name != "migrateUserEmailAndCodes" {
		t.Fatalf("幂等重跑后 v15 记录名=%q", name)
	}
	if !indexExists(t, db3.RawDB(), "ux_users_email") || !emailTableExists(t, db3.RawDB(), "email_codes") {
		t.Fatal("幂等重跑后结构缺失")
	}
}

func TestPruneExpiredEmailCodes(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	now := int64(1_800_000_000)

	err := db.InTx(ctx, func(tx *sql.Tx) error {
		for _, r := range []struct {
			id        string
			expiresAt int64
		}{
			{"ec-old", now - 8*86400},
			{"ec-just-old", now - emailCodeGCRetention - 1},
			{"ec-boundary", now - emailCodeGCRetention},
			{"ec-recent-expired", now - 6*86400},
			{"ec-fresh", now + 3600},
		} {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO email_codes(id,email,purpose,code_hash,salt,expires_at,created_at)
				 VALUES(?,?,?,?,?,?,?)`,
				r.id, "user@example.com", "login", "h", "s", r.expiresAt, now-10*86400); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("种 email_codes: %v", err)
	}

	tokDel, l1Del, err := db.PruneExpired(ctx, now)
	if err != nil {
		t.Fatalf("PruneExpired: %v", err)
	}
	if tokDel != 0 || l1Del != 0 {
		t.Fatalf("PruneExpired 返回 (%d,%d),期望 (0,0)", tokDel, l1Del)
	}

	rows, err := db.RawDB().Query(`SELECT id FROM email_codes ORDER BY id`)
	if err != nil {
		t.Fatalf("列 email_codes: %v", err)
	}
	defer rows.Close()
	got := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		got[id] = true
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ec-boundary", "ec-recent-expired", "ec-fresh"} {
		if !got[want] {
			t.Fatalf("未超 7 天保留窗的行 %s 被误删,剩余=%v", want, got)
		}
	}
	for _, gone := range []string{"ec-old", "ec-just-old"} {
		if got[gone] {
			t.Fatalf("过期超过 7 天的行 %s 未删除,剩余=%v", gone, got)
		}
	}
	if len(got) != 3 {
		t.Fatalf("剩余行数=%d,期望 3", len(got))
	}
}

func TestAdminUsersEmailFieldAndSearch(t *testing.T) {
	db := newTestDB(t)
	seedAdminFixture(t, db)
	ctx := context.Background()

	for _, u := range []struct{ id, email string }{
		{"u-alice", "alice@example.com"},
		{"u-bob", "bob@example.com"},
		{"u-admin", "admin@example.com"},
	} {
		if _, err := db.ExecRaw(ctx, `UPDATE users SET email=? WHERE id=?`, u.email, u.id); err != nil {
			t.Fatalf("设置 %s email: %v", u.id, err)
		}
	}

	rows, _, _, err := db.ListAdminUsers(ctx, "", "", "", 50, "")
	if err != nil {
		t.Fatalf("ListAdminUsers: %v", err)
	}
	byID := map[string]AdminUserRow{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	for id, want := range map[string]string{
		"u-alice": "alice@example.com",
		"u-bob":   "bob@example.com",
		"u-admin": "admin@example.com",
		"u1":      "",
	} {
		r, ok := byID[id]
		if !ok {
			t.Fatalf("列表缺少用户 %s", id)
		}
		if r.Email != want {
			t.Fatalf("%s Email=%q,期望 %q", id, r.Email, want)
		}
	}

	// 邮箱前缀搜索(含大写输入,邮箱存储为规范小写)。
	for _, q := range []string{"bob@", "BOB@"} {
		rows, _, _, err = db.ListAdminUsers(ctx, q, "", "", 50, "")
		if err != nil {
			t.Fatalf("邮箱搜索 %q: %v", q, err)
		}
		if len(rows) != 1 || rows[0].ID != "u-bob" || rows[0].Email != "bob@example.com" {
			t.Fatalf("邮箱搜索 %q 应只回 u-bob,实际 %+v", q, rows)
		}
		n, err := db.CountAdminUsers(ctx, q, "", "")
		if err != nil {
			t.Fatalf("CountAdminUsers(%q): %v", q, err)
		}
		if n != 1 {
			t.Fatalf("CountAdminUsers(%q)=%d,期望 1", q, n)
		}
	}

	// 名字前缀搜索保持可用。
	rows, _, _, err = db.ListAdminUsers(ctx, "u-ali", "", "", 50, "")
	if err != nil || len(rows) != 1 || rows[0].ID != "u-alice" {
		t.Fatalf("名字前缀应只回 u-alice,实际 %+v err=%v", rows, err)
	}

	// 详情返回 Email;NULL 归为空串。
	det, found, err := db.AdminUserDetail(ctx, "u-alice")
	if err != nil || !found {
		t.Fatalf("AdminUserDetail(u-alice): found=%v err=%v", found, err)
	}
	if det.Email != "alice@example.com" {
		t.Fatalf("详情 Email=%q,期望 alice@example.com", det.Email)
	}
	det, found, err = db.AdminUserDetail(ctx, "u1")
	if err != nil || !found {
		t.Fatalf("AdminUserDetail(u1): found=%v err=%v", found, err)
	}
	if det.Email != "" {
		t.Fatalf("无邮箱用户详情 Email=%q,期望空串", det.Email)
	}
}
