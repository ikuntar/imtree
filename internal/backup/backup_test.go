// backup_test.go:真库快照(VACUUM INTO)+滚动保留。
package backup

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

// TestBackupFilePerm ⑤备份文件/目录权限:快照含全库敏感数据,产物须 0600、
// 备份目录须 0700(仅属主可读写,杜绝同机其他用户读取)。
func TestBackupFilePerm(t *testing.T) {
	db, dir := newDB(t)
	dest := filepath.Join(dir, "backups")
	exec := func(ctx context.Context, q string, args ...any) error {
		_, err := db.ExecContext(ctx, q, args...)
		return err
	}
	path, err := Do(context.Background(), exec, dest, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("备份文件权限应仅属主可读写(0600),实际 %v", fi.Mode().Perm())
	}
	di, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm()&0o077 != 0 {
		t.Fatalf("备份目录权限应 0700,实际 %v", di.Mode().Perm())
	}
}

// TestDoRemovesPartialOnFailure 钉住:VACUUM INTO 失败留下的半截文件必须删除,
// 否则磁盘满→重启循环会不断累积 200~700MB 垃圾,进一步吃满磁盘。
func TestDoRemovesPartialOnFailure(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "backups")
	exec := func(ctx context.Context, q string, args ...any) error {
		// 模拟 VACUUM INTO 已写出半截目标后失败
		p := args[0].(string)
		if err := os.WriteFile(p, []byte("partial"), 0o600); err != nil {
			return err
		}
		return errors.New("simulated VACUUM INTO failure")
	}
	if _, err := Do(context.Background(), exec, dest, time.Now()); err == nil {
		t.Fatal("期望 Do 返回错误")
	}
	ents, err := os.ReadDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 0 {
		t.Fatalf("失败后备份目录应无残留,实际 %d 个文件", len(ents))
	}
}

func TestCleanupPartialsAndAtomicTarget(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "backups")
	db, _ := newDB(t)
	exec := func(ctx context.Context, q string, args ...any) error {
		// 断言 Do 只往隐藏临时名 VACUUM,绝不直接写最终 imtree-*.db。
		p := args[0].(string)
		base := filepath.Base(p)
		if !strings.HasPrefix(base, ".") || !strings.Contains(base, ".db.partial-") {
			t.Fatalf("VACUUM 目标应为隐藏 partial,实际 %q", base)
		}
		_, err := db.ExecContext(ctx, q, args...)
		return err
	}
	if _, err := Do(context.Background(), exec, dest, time.Date(2027, 4, 11, 10, 30, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	// 遗留半截临时文件应被清理,正式快照不动。
	stale := filepath.Join(dest, ".imtree-20270410-000000.db.partial-123")
	_ = os.WriteFile(stale, []byte("x"), 0o600)
	if n := CleanupPartials(dest); n != 1 {
		t.Fatalf("CleanupPartials=%d want 1", n)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("遗留 partial 应被删除: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "imtree-20270411-103000.db")); err != nil {
		t.Fatalf("正式快照应存在: %v", err)
	}
}
