// migrations_test.go:显式版本迁移(schema_migrations)验收。
//
//	a. 全新库 Open:恰好 12 条记录、版本 1..12 连续、integrity_check=ok、
//	   foreign_key_check 无违规;重复 Open 不报错且版本行数不增。
//	b. 存量库升级:先建好库,再删版本表并手工降级(索引/列/单列主键 devices),
//	   Open 后结构恢复、数据保留、版本行齐全、外键健康。
//	c. 已记录版本不重复执行 Up(注入计数函数验证)。
package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"imtree/internal/config"
)

const wantMigrationCount = 21

// newMigrationTestConfig 临时数据目录 + 仓库 db/ 作为 DDL 源。
func newMigrationTestConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	abs, err := filepath.Abs(filepath.Join("..", "..", "db"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.SchemaDir = abs
	return cfg
}

func mustExecAll(t *testing.T, w *sql.DB, stmts []string) {
	t.Helper()
	for _, s := range stmts {
		if _, err := w.Exec(s); err != nil {
			t.Fatalf("执行 %q: %v", s, err)
		}
	}
}

// assertMigrationRows 校验恰好 wantMigrationCount 行、version 1..N 连续,
// 且每行 name 与 migrations 清单同版本一致。
func assertMigrationRows(t *testing.T, w *sql.DB) {
	t.Helper()
	if len(migrations) != wantMigrationCount {
		t.Fatalf("迁移清单应为 %d 条,实际 %d", wantMigrationCount, len(migrations))
	}
	rows, err := w.Query(`SELECT version, name FROM schema_migrations ORDER BY version`)
	if err != nil {
		t.Fatalf("读 schema_migrations: %v", err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var (
			v    int
			name string
		)
		if err := rows.Scan(&v, &name); err != nil {
			t.Fatal(err)
		}
		if v != n+1 {
			t.Fatalf("版本不连续:第 %d 行 version=%d", n+1, v)
		}
		if v > len(migrations) {
			t.Fatalf("未知版本 v%d(清单只有 %d 条)", v, len(migrations))
		}
		if migrations[v-1].Name != name {
			t.Fatalf("v%d 名字不符:记录 %q,清单 %q", v, name, migrations[v-1].Name)
		}
		n++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if n != wantMigrationCount {
		t.Fatalf("schema_migrations 应恰好 %d 行,实际 %d", wantMigrationCount, n)
	}
}

// assertSchemaHealthy:integrity_check=ok 且 foreign_key_check 无任何违规行。
func assertSchemaHealthy(t *testing.T, w *sql.DB) {
	t.Helper()
	var integrity string
	if err := w.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil {
		t.Fatalf("integrity_check: %v", err)
	}
	if integrity != "ok" {
		t.Fatalf("integrity_check=%q,期望 ok", integrity)
	}
	rows, err := w.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatalf("foreign_key_check: %v", err)
	}
	defer rows.Close()
	if rows.Next() {
		var (
			table  string
			rowid  sql.NullInt64
			parent string
			fkid   int64
		)
		_ = rows.Scan(&table, &rowid, &parent, &fkid)
		t.Fatalf("foreign_key_check 违规:表 %s 行 %v 指向 %s(fk#%d)", table, rowid, parent, fkid)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("foreign_key_check 遍历: %v", err)
	}
}

func indexExists(t *testing.T, w *sql.DB, name string) bool {
	t.Helper()
	var n int
	if err := w.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, name).Scan(&n); err != nil {
		t.Fatalf("查索引 %s: %v", name, err)
	}
	return n > 0
}

// TestMigrationsFreshDatabase —— a. 新库全量迁移 + 重复 Open 幂等。
func TestMigrationsFreshDatabase(t *testing.T) {
	cfg := newMigrationTestConfig(t)
	ctx := context.Background()

	db, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open 新库: %v", err)
	}
	assertMigrationRows(t, db.RawDB())
	assertSchemaHealthy(t, db.RawDB())
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// 重复 Open:全部版本已记录,跳过 Up,行数不增、结构不动。
	db2, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("二次 Open: %v", err)
	}
	defer db2.Close()
	assertMigrationRows(t, db2.RawDB())
	assertSchemaHealthy(t, db2.RawDB())
}

// TestMigrationsLegacyUpgrade —— b. 删版本表 + 手工降级后 Open 自愈。
func TestMigrationsLegacyUpgrade(t *testing.T) {
	cfg := newMigrationTestConfig(t)
	ctx := context.Background()

	// 先用当前 schema 建库(并记录全部迁移),再拆回存量形态。
	db, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("建新库: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	dbPath := filepath.Join(cfg.DataDir, cfg.DB.Filename)
	raw, err := sql.Open(driverName, fmtLegacyDSN(dbPath))
	if err != nil {
		t.Fatalf("打开底层库: %v", err)
	}
	defer func() { _ = raw.Close() }()
	raw.SetMaxOpenConns(1)

	// 种入要验证「迁移后仍在」的业务数据。
	mustExecAll(t, raw, []string{
		`INSERT INTO users(id,name,pass_hash,created_at) VALUES('u1','alice','x',100)`,
		`INSERT INTO conversations(id,type,seq,created_at) VALUES('c1','p2p',1,100)`,
		`INSERT INTO messages(conv_id,seq,sender_id,client_msg_id,kind,body,created_at)
			VALUES('c1',1,'u1','cm-legacy','text','旧消息',100)`,
		`INSERT INTO devices(id,user_id,token_hash,created_at) VALUES('d1','u1','tok-u1',100)`,
		`INSERT INTO nodes(id,name,type,pubkey,created_at) VALUES('n1','node','lan','pk',100)`,
		`INSERT INTO services(id,node_id,name,proto,local_addr,registered_at)
			VALUES('svc1','n1','svc','tcp','127.0.0.1:9000',100)`,
	})

	// 降级:删版本表,并还原数处旧结构(索引/列/devices 单列主键)。
	// 手工降级期间关闭外键,避免 ALTER TABLE 内部重建触发 CASCADE;结束时恢复。
	mustExecAll(t, raw, []string{
		`PRAGMA foreign_keys = OFF`,
		`DROP TABLE schema_migrations`,
		`DROP INDEX ux_users_name`,
		// messages 的 rev/updated_at 先删索引(索引引用 rev 时 DROP COLUMN 会被拒)。
		`DROP INDEX ix_messages_rev`,
		`ALTER TABLE messages DROP COLUMN rev`,
		`ALTER TABLE messages DROP COLUMN updated_at`,
		`ALTER TABLE conversations DROP COLUMN name`,
		`ALTER TABLE invites DROP COLUMN redeemed_at`,
		// 还原永久 UNIQUE cmid 索引(旧 Q12 行为)。
		`DROP INDEX ix_messages_client_msg`,
		`CREATE UNIQUE INDEX ux_messages_client_msg ON messages(conv_id, client_msg_id)`,
		// 还原未收窄的服务唯一索引(D-1 之前)。
		`DROP INDEX ux_services_node_addr`,
		`CREATE UNIQUE INDEX ux_services_node_addr ON services(node_id, proto, local_addr)
			WHERE removed_at IS NULL`,
		// devices 还原单列主键(H-1 之前),保留既有行。
		`DROP TABLE devices`,
		`CREATE TABLE devices (
			id                 TEXT PRIMARY KEY,
			user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			token_hash         TEXT,
			bound_pubkey       TEXT,
			bound_at           INTEGER,
			refresh_rotated_at INTEGER,
			revoked            INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
			last_seen          INTEGER,
			ua                 TEXT,
			created_at         INTEGER NOT NULL
		)`,
		`CREATE INDEX idx_devices_user ON devices(user_id)`,
		`CREATE INDEX idx_devices_token ON devices(token_hash)`,
		`INSERT INTO devices(id,user_id,token_hash,created_at) VALUES('d1','u1','tok-u1',100)`,
		`PRAGMA foreign_keys = ON`,
	})
	if err := raw.Close(); err != nil {
		t.Fatalf("关闭底层库: %v", err)
	}

	// Open 应补齐 12 个版本(含 devices 重建、列/索引恢复、版本表重建)。
	db2, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("存量库 Open 迁移: %v", err)
	}
	defer db2.Close()
	w := db2.RawDB()
	assertMigrationRows(t, w)
	assertSchemaHealthy(t, w)

	// 列恢复。
	for _, c := range []struct{ table, column string }{
		{"messages", "rev"},
		{"messages", "updated_at"},
		{"conversations", "name"},
		{"invites", "redeemed_at"},
	} {
		has, err := tableHasColumn(w, c.table, c.column)
		if err != nil {
			t.Fatalf("查 %s.%s: %v", c.table, c.column, err)
		}
		if !has {
			t.Fatalf("迁移后 %s.%s 应存在", c.table, c.column)
		}
	}

	// 索引恢复:users.name 唯一、cmid 幂等窗为普通索引、服务索引已收窄。
	if !indexExists(t, w, "ux_users_name") {
		t.Fatal("ux_users_name 未重建")
	}
	if indexExists(t, w, "ux_messages_client_msg") {
		t.Fatal("ux_messages_client_msg 应已被幂等窗迁移删除")
	}
	if !indexExists(t, w, "ix_messages_client_msg") {
		t.Fatal("ix_messages_client_msg 未重建")
	}
	if !indexExists(t, w, "ix_messages_rev") {
		t.Fatal("ix_messages_rev 未重建")
	}
	var svcIndexDDL string
	if err := w.QueryRow(
		`SELECT COALESCE(sql,'') FROM sqlite_master WHERE type='index' AND name='ux_services_node_addr'`).
		Scan(&svcIndexDDL); err != nil {
		t.Fatalf("读 ux_services_node_addr: %v", err)
	}
	if !strings.Contains(svcIndexDDL, "local_addr <> ''") {
		t.Fatalf("ux_services_node_addr 未收窄:%q", svcIndexDDL)
	}

	// devices 主键恢复为 (user_id, id)。
	pkCols, err := devicePKCols(w)
	if err != nil {
		t.Fatalf("读 devices 主键: %v", err)
	}
	if len(pkCols) != 2 || pkCols[1] != "user_id" || pkCols[2] != "id" {
		t.Fatalf("devices 主键期望 (1:user_id, 2:id),实际 %v", pkCols)
	}

	// 数据保留。
	var body string
	if err := w.QueryRow(`SELECT body FROM messages WHERE conv_id='c1' AND seq=1`).Scan(&body); err != nil {
		t.Fatalf("读迁移后消息: %v", err)
	}
	if body != "旧消息" {
		t.Fatalf("消息正文被改动:%q", body)
	}
	var devCnt, svcCnt int
	if err := w.QueryRow(`SELECT COUNT(*) FROM devices WHERE id='d1'`).Scan(&devCnt); err != nil {
		t.Fatal(err)
	}
	if err := w.QueryRow(`SELECT COUNT(*) FROM services WHERE id='svc1'`).Scan(&svcCnt); err != nil {
		t.Fatal(err)
	}
	if devCnt != 1 || svcCnt != 1 {
		t.Fatalf("数据丢失:devices=%d services=%d(期望各 1)", devCnt, svcCnt)
	}

	// 再次 Open 不新增版本行。
	if err := db2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	db3, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("迁移后二次 Open: %v", err)
	}
	defer db3.Close()
	assertMigrationRows(t, db3.RawDB())
}

// TestMigrationsRecordedNotRerun —— c. 已记录版本不重复执行 Up(注入计数)。
func TestMigrationsRecordedNotRerun(t *testing.T) {
	orig := migrations
	defer func() { migrations = orig }()
	instrumented := make([]migration, len(orig))
	copy(instrumented, orig)
	runs := 0
	firstUp := instrumented[0].Up
	instrumented[0].Up = func(w *sql.DB) error {
		runs++
		return firstUp(w)
	}
	migrations = instrumented

	cfg := newMigrationTestConfig(t)
	ctx := context.Background()

	db, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("首次 Open: %v", err)
	}
	if runs != 1 {
		t.Fatalf("首次 Open 应执行 v1 恰好一次,实际 %d 次", runs)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	db2, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("二次 Open: %v", err)
	}
	defer db2.Close()
	if runs != 1 {
		t.Fatalf("已记录版本被重复执行 Up:%d 次", runs)
	}
	assertMigrationRows(t, db2.RawDB())
}

// TestMigrateNodeOwner nodes.owner_id 列:新库直接存在;旧库幂等补列。
func TestMigrateNodeOwner(t *testing.T) {
	// 新库由 schema.sql 直接建列。
	cfg := newMigrationTestConfig(t)
	ctx := context.Background()
	fresh, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open 新库: %v", err)
	}
	has, err := tableHasColumn(fresh.RawDB(), "nodes", "owner_id")
	if err != nil || !has {
		t.Fatalf("新库 nodes.owner_id 应存在: has=%v err=%v", has, err)
	}
	_ = fresh.Close()

	// 旧库(无 owner_id)执行迁移函数 → 补列且可重复调用。
	w, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Exec(`CREATE TABLE users(id TEXT PRIMARY KEY); CREATE TABLE nodes(id TEXT PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	if has, err := tableHasColumn(w, "nodes", "owner_id"); err != nil || has {
		t.Fatalf("旧表不应有 owner_id: has=%v err=%v", has, err)
	}
	if err := migrateNodeOwner(w); err != nil {
		t.Fatalf("migrateNodeOwner: %v", err)
	}
	if has, err := tableHasColumn(w, "nodes", "owner_id"); err != nil || !has {
		t.Fatalf("迁移后应有 owner_id: has=%v err=%v", has, err)
	}
	if err := migrateNodeOwner(w); err != nil {
		t.Fatalf("二次 migrateNodeOwner 应幂等: %v", err)
	}
}

// TestMigrateNodeEnroll nodes 自助注册列/索引:新库直接存在;旧库幂等补列;
// 缺失表不报错。
func TestMigrateNodeEnroll(t *testing.T) {
	cfg := newMigrationTestConfig(t)
	ctx := context.Background()
	fresh, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open 新库: %v", err)
	}
	for _, col := range []string{
		"enrollment_source", "enrolled_by", "revoked_at", "revoked_by",
		"lan_cert_serial", "lan_cert_expires_at",
	} {
		has, err := tableHasColumn(fresh.RawDB(), "nodes", col)
		if err != nil || !has {
			t.Fatalf("新库 nodes.%s 应存在: has=%v err=%v", col, has, err)
		}
	}
	if !indexExists(t, fresh.RawDB(), "idx_nodes_owner_enroll") {
		t.Fatal("新库 idx_nodes_owner_enroll 应存在")
	}
	if !indexExists(t, fresh.RawDB(), "idx_nodes_cert_serial") {
		t.Fatal("新库 idx_nodes_cert_serial 应存在")
	}
	_ = fresh.Close()

	// 旧库(最小 nodes 表,无新列)迁移并二次调用幂等。
	w, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Exec(`CREATE TABLE users(id TEXT PRIMARY KEY);
		CREATE TABLE nodes(id TEXT PRIMARY KEY, name TEXT NOT NULL, cert_serial TEXT, created_at INTEGER NOT NULL);
		INSERT INTO nodes(id,name,created_at) VALUES('n1','old',1)`); err != nil {
		t.Fatal(err)
	}
	for _, col := range []string{"enrollment_source", "enrolled_by", "revoked_at",
		"revoked_by", "lan_cert_serial", "lan_cert_expires_at"} {
		if has, err := tableHasColumn(w, "nodes", col); err != nil || has {
			t.Fatalf("旧表不应有 %s: has=%v err=%v", col, has, err)
		}
	}
	if err := migrateNodeEnroll(w); err != nil {
		t.Fatalf("migrateNodeEnroll: %v", err)
	}
	for _, col := range []string{"enrollment_source", "enrolled_by", "revoked_at",
		"revoked_by", "lan_cert_serial", "lan_cert_expires_at"} {
		has, err := tableHasColumn(w, "nodes", col)
		if err != nil || !has {
			t.Fatalf("迁移后应有 %s: has=%v err=%v", col, has, err)
		}
	}
	if !indexExists(t, w, "idx_nodes_owner_enroll") || !indexExists(t, w, "idx_nodes_cert_serial") {
		t.Fatal("迁移后应建索引")
	}
	var src string
	if err := w.QueryRow(`SELECT enrollment_source FROM nodes WHERE id='n1'`).Scan(&src); err != nil || src != "static" {
		t.Fatalf("旧行 enrollment_source 应默认 static: got %q err=%v", src, err)
	}
	if err := migrateNodeEnroll(w); err != nil {
		t.Fatalf("二次 migrateNodeEnroll 应幂等: %v", err)
	}
	_ = w.Close()

	// 缺失 nodes 表:不报错。
	w2, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "empty.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer w2.Close()
	if err := migrateNodeEnroll(w2); err != nil {
		t.Fatalf("缺失 nodes 表不应报错: %v", err)
	}
}

// TestMigrateCloudPinAndResetPurpose v19:files.pinned 补列+索引、email_codes /
// mail_send_log purpose CHECK 重建(数据/索引保留)、Verify 自愈与幂等(D-4)。
func TestMigrateCloudPinAndResetPurpose(t *testing.T) {
	w, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "legacy-v19.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	mustExecAll(t, w, []string{
		`CREATE TABLE files(id TEXT PRIMARY KEY, owner_id TEXT, status TEXT, completed_at INTEGER, ref_count INTEGER, size INTEGER)`,
		`INSERT INTO files(id,owner_id,status,completed_at,ref_count,size) VALUES('f1','u1','ready',100,0,7)`,
		`CREATE TABLE email_codes (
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
)`,
		`CREATE INDEX ix_email_codes_user ON email_codes(user_id) WHERE user_id IS NOT NULL`,
		`INSERT INTO email_codes(id,email,user_id,purpose,code_hash,salt,expires_at,created_at)
		 VALUES('ec1','u@example.com','u1','login','h','s',999,1)`,
		`CREATE TABLE mail_send_log (
  id          TEXT PRIMARY KEY,
  day_utc     TEXT NOT NULL,
  email       TEXT NOT NULL,
  purpose     TEXT NOT NULL
              CHECK (purpose IN ('login','register','change_password','change_email_old','change_email_new','bind_email','admin_test')),
  invite_hash TEXT,
  status      TEXT NOT NULL DEFAULT 'pending'
              CHECK (status IN ('pending','sent','failed')),
  created_at  INTEGER NOT NULL
)`,
		`CREATE INDEX ix_mail_send_created ON mail_send_log(created_at)`,
		`INSERT INTO mail_send_log(id,day_utc,email,purpose,status,created_at)
		 VALUES('ms1','2026-12-26','u@example.com','login','sent',1)`,
	})
	if has, err := tableHasColumn(w, "files", "pinned"); err != nil || has {
		t.Fatalf("旧 files 表不应有 pinned: has=%v err=%v", has, err)
	}
	if applied, err := phase1MigrationApplied(w); err != nil || applied {
		t.Fatalf("迁移前 Verify 应为 false: applied=%v err=%v", applied, err)
	}
	if _, err := w.Exec(`INSERT INTO email_codes(id,email,user_id,purpose,code_hash,salt,expires_at,created_at)
		VALUES('ec-old','u@example.com','u1','reset_password','h','s',999,1)`); err == nil {
		t.Fatal("旧 CHECK 不应接受 reset_password")
	}

	if err := migrateCloudPinAndResetPurpose(w); err != nil {
		t.Fatalf("migrateCloudPinAndResetPurpose: %v", err)
	}
	if has, err := tableHasColumn(w, "files", "pinned"); err != nil || !has {
		t.Fatalf("迁移后 files.pinned 应存在: has=%v err=%v", has, err)
	}
	var pinned, size int64
	if err := w.QueryRow(`SELECT pinned, size FROM files WHERE id='f1'`).Scan(&pinned, &size); err != nil || pinned != 0 || size != 7 {
		t.Fatalf("旧 files 行应保留且 pinned=0: pinned=%d size=%d err=%v", pinned, size, err)
	}
	if !indexExists(t, w, "idx_files_gc_ready_pin") {
		t.Fatal("迁后应存在 idx_files_gc_ready_pin")
	}
	if applied, err := phase1MigrationApplied(w); err != nil || !applied {
		t.Fatalf("迁移后 Verify 应为 true: applied=%v err=%v", applied, err)
	}
	// 旧行保留
	var n int
	if err := w.QueryRow(`SELECT COUNT(*) FROM email_codes WHERE id='ec1' AND purpose='login'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("email_codes 旧行应保留: n=%d err=%v", n, err)
	}
	if err := w.QueryRow(`SELECT COUNT(*) FROM mail_send_log WHERE id='ms1' AND purpose='login'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("mail_send_log 旧行应保留: n=%d err=%v", n, err)
	}
	if !indexExists(t, w, "ix_email_codes_user") || !indexExists(t, w, "ix_mail_send_created") {
		t.Fatal("重建表后旧索引应保留")
	}
	// 新 purpose 可插入;非法 purpose 仍被 CHECK 拒绝
	if _, err := w.Exec(`INSERT INTO email_codes(id,email,user_id,purpose,code_hash,salt,expires_at,created_at)
		VALUES('ec2','u@example.com','u1','reset_password','h','s',999,1)`); err != nil {
		t.Fatalf("新 CHECK 应接受 reset_password: %v", err)
	}
	if _, err := w.Exec(`INSERT INTO mail_send_log(id,day_utc,email,purpose,status,created_at)
		VALUES('ms2','2026-12-26','u@example.com','reset_password','sent',1)`); err != nil {
		t.Fatalf("mail_send_log 新 CHECK 应接受 reset_password: %v", err)
	}
	if _, err := w.Exec(`INSERT INTO email_codes(id,email,user_id,purpose,code_hash,salt,expires_at,created_at)
		VALUES('ec3','u@example.com','u1','bogus','h','s',999,1)`); err == nil {
		t.Fatal("非法 purpose 应仍被 CHECK 拒绝")
	}
	// 二次迁移幂等
	if err := migrateCloudPinAndResetPurpose(w); err != nil {
		t.Fatalf("二次 migrateCloudPinAndResetPurpose 应幂等: %v", err)
	}
}
