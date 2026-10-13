// backup_test.go:真库快照(VACUUM INTO)+滚动保留。
package backup

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// newDB 真文件库(VACUUM INTO 对 :memory: 亦可,但走文件更贴近生产)。
func newDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := sql.Open("sqlite3", filepath.Join(dir, "src.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO t (v) VALUES ('a'),('b')`); err != nil {
		t.Fatal(err)
	}
	return db, dir
}

func TestDoSnapshot(t *testing.T) {
	db, dir := newDB(t)
	dest := filepath.Join(dir, "backups")
	exec := func(ctx context.Context, q string, args ...any) error {
		_, err := db.ExecContext(ctx, q, args...)
		return err
	}
	when := time.Date(2027, 4, 11, 10, 30, 0, 0, time.UTC)
	path, err := Do(context.Background(), exec, dest, when)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dest, "imtree-20270411-103000.db")
	if path != want {
		t.Fatalf("产物路径 %s != %s", path, want)
	}
	// 快照须能独立打开且数据完整
	snap, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer snap.Close()
	var n int
	if err := snap.QueryRow(`SELECT COUNT(*) FROM t`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("快照数据应完整(err=%v n=%d)", err, n)
	}
}

func TestPruneKeepsLatest(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{
		"imtree-20270401-000000.db", "imtree-20270402-000000.db",
		"imtree-20270403-000000.db", "imtree-20270404-000000.db",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	n, err := Prune(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("应删 2 份,得到 %d", n)
	}
	ents, _ := os.ReadDir(dir)
	var left []string
	for _, e := range ents {
		left = append(left, e.Name())
	}
	// 保留最新两份(字典序 = 时间序)
	if len(left) != 2 || left[0] != "imtree-20270403-000000.db" || left[1] != "imtree-20270404-000000.db" {
		t.Fatalf("保留错误: %v", left)
	}
}
