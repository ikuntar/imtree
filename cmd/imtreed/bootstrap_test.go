// 审计 H-1 回归:离线自举首管理员。
//
// 断言三条(与拍板验收对齐):
//  1. 建号成功:users 行 role='admin'、argon2id 编码串(非旧 sha256);
//  2. 幂等:已有 admin 时再跑一次不建第二个 admin、不报错、返回同一 user_id;
//  3. 口令可登录:与 adapters.authPassword 同口径(name 定位 + VerifyPasswordHash);
//     另补拒绝路径:弱口令/重名不建号。
package main

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"imtree/internal/auth"
	"imtree/internal/config"
	"imtree/internal/store"
)

// newBootstrapTestDB 临时目录真库(与 internal/files、internal/auth 测试同款:
// 走 store.Open 真正执行 db/schema.sql 与迁移)。
func newBootstrapTestDB(t *testing.T) *store.DB {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	abs, err := filepath.Abs("../../db") // 测试 cwd = cmd/imtreed
	if err != nil {
		t.Fatalf("db 目录绝对路径: %v", err)
	}
	cfg.SchemaDir = abs
	db, err := store.Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// TestBootstrapAdminCreateIdempotentAndLogin —— 建号成功 / 幂等 / 口令可登录。
func TestBootstrapAdminCreateIdempotentAndLogin(t *testing.T) {
	db := newBootstrapTestDB(t)
	ctx := context.Background()
	const (
		user = "root"
		pass = "correct-horse-battery"
	)

	res, err := bootstrapAdmin(ctx, db, user, pass)
	if err != nil {
		t.Fatalf("首次 bootstrap 应成功: %v", err)
	}
	if !res.Created || res.UserID == "" {
		t.Fatalf("首次 bootstrap 应建号,实际 %+v", res)
	}

	// ① 库内形态:role=admin、quota NULL(=全局默认 Q14)、argon2id 串。
	var (
		name, role, hash string
		quota            sql.NullInt64
	)
	if err := db.QueryRow(ctx,
		`SELECT name, role, pass_hash, quota_bytes FROM users WHERE id=?`, res.UserID).
		Scan(&name, &role, &hash, &quota); err != nil {
		t.Fatalf("读 users 行: %v", err)
	}
	if name != user || role != "admin" {
		t.Fatalf("行形态期望 name=%q role=admin,实际 name=%q role=%q", user, name, role)
	}
	if quota.Valid {
		t.Fatalf("quota_bytes 期望 NULL(用全局默认),实际 %d", quota.Int64)
	}
	if auth.IsLegacySHA256Hash(hash) {
		t.Fatal("pass_hash 仍是旧 sha256 hex 形态,应写 argon2id")
	}
	if !auth.VerifyPasswordHash(hash, pass) {
		t.Fatal("argon2id 编码串无法用原口令校验通过")
	}
	if auth.VerifyPasswordHash(hash, "wrong-password") {
		t.Fatal("错误口令不应通过校验")
	}

	// ② 口令可登录:复刻 adapters.authPassword 的查询口径(按 name 定位 → 校验)。
	var loginID, loginHash string
	if err := db.QueryRow(ctx,
		`SELECT id, pass_hash FROM users WHERE name=? LIMIT 1`, user).
		Scan(&loginID, &loginHash); err != nil {
		t.Fatalf("登录口径查用户: %v", err)
	}
	if loginID != res.UserID || !auth.VerifyPasswordHash(loginHash, pass) {
		t.Fatal("登录口径(name→pass_hash)未能用 bootstrap 口令通过")
	}

	// ③ 幂等:已有 admin → 不重复建、不报错、返回既有 user_id。
	res2, err := bootstrapAdmin(ctx, db, "second-admin", "another-strong-pass")
	if err != nil {
		t.Fatalf("幂等再跑不应报错: %v", err)
	}
	if res2.Created {
		t.Fatal("已有 admin 时不得再建第二个管理员")
	}
	if res2.UserID != res.UserID {
		t.Fatalf("幂等分支应返回既有 admin,期望 %s 实际 %s", res.UserID, res2.UserID)
	}

	var admins, users int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role='admin'`).Scan(&admins); err != nil {
		t.Fatalf("数 admin: %v", err)
	}
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&users); err != nil {
		t.Fatalf("数 users: %v", err)
	}
	if admins != 1 || users != 1 {
		t.Fatalf("幂等后应恰 1 个用户/1 个 admin,实际 users=%d admins=%d", users, admins)
	}
}

// TestBootstrapAdminRejectsBadInput —— 弱口令/重名都必须拒绝且不落号。
func TestBootstrapAdminRejectsBadInput(t *testing.T) {
	db := newBootstrapTestDB(t)
	ctx := context.Background()

	if _, err := bootstrapAdmin(ctx, db, "root", "short"); err == nil {
		t.Fatal("口令少于 8 位应拒")
	}
	if _, err := bootstrapAdmin(ctx, db, "  ", "long-enough-pass"); err == nil {
		t.Fatal("空用户名应拒")
	}

	// 先造一个 member 占用用户名:登录按 name 查,重名会让口令登录产生歧义。
	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.Exec(
			`INSERT INTO users(id,name,pass_hash,role,created_at) VALUES('m1','alice','x','member',1)`)
		return e
	}); err != nil {
		t.Fatalf("种子 member: %v", err)
	}
	if _, err := bootstrapAdmin(ctx, db, "alice", "long-enough-pass"); err == nil {
		t.Fatal("用户名已被 member 占用时应拒(不得建同名 admin)")
	}

	var n int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role='admin'`).Scan(&n); err != nil {
		t.Fatalf("数 admin: %v", err)
	}
	if n != 0 {
		t.Fatalf("拒绝路径不得建 admin,实际 %d", n)
	}
}
