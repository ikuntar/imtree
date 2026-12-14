package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

// TestOpenReadOnlyCanVacuum 钉住冷备主路径:只读连接能执行 VACUUM INTO,
// 且不能写源库;这条路径用于避免 VACUUM 占用 writer 队列。
func TestOpenReadOnlyCanVacuum(t *testing.T) {
	db := newTestDB(t)
	ro, err := db.OpenReadOnly()
	if err != nil {
		t.Fatalf("OpenReadOnly: %v", err)
	}
	defer ro.Close()
	dst := filepath.Join(t.TempDir(), "snapshot.db")
	if _, err := ro.ExecContext(context.Background(), "VACUUM INTO ?", dst); err != nil {
		t.Fatalf("只读连接 VACUUM INTO: %v", err)
	}
	if fi, err := os.Stat(dst); err != nil || fi.Size() == 0 {
		t.Fatalf("冷备产物缺失/为空: %v", err)
	}
	// 只读连接不得改源库。
	if _, err := ro.ExecContext(context.Background(), "INSERT INTO users(id,name,pass_hash,created_at) VALUES('ro-write','x','x',1)"); err == nil {
		t.Fatal("只读连接不应允许写源库")
	}
	// 目标文件应能独立打开并读表。
	snap, err := sql.Open("sqlite3", "file:"+dst+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	var n int
	if err := snap.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil || n == 0 {
		t.Fatalf("备份不可读: n=%d err=%v", n, err)
	}
}
