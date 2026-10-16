// manifest_test.go:冷备清单对账的回归 —— 指纹、完整性、逐表行数三条闸。
// 三条闸分别对应:篡改(sha256 变)、计数漂移(行数变)、文件损坏(打不开)。
package backup

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

// newSnapDB 造一个可独立打开的"冷备"库(模拟 VACUUM INTO 产物):
// 两张普通表 + 一张名字含 _fts 的表(影子表规则,须被跳过)。
func newSnapDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "imtree-20270411-103000.db")
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)`,
		`CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT)`,
		// 名字含 _fts → 按 "影子表" 规则跳过,不计入对账
		`CREATE TABLE demo_fts_shadow (id INTEGER PRIMARY KEY)`,
		`INSERT INTO users (name) VALUES ('a'),('b'),('c')`,
		`INSERT INTO messages (body) VALUES ('x'),('y')`,
		`INSERT INTO demo_fts_shadow DEFAULT VALUES`,
		`INSERT INTO demo_fts_shadow DEFAULT VALUES`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBuildManifestAndVerify(t *testing.T) {
	path := newSnapDB(t)
	m, err := BuildManifest(path)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	if !m.IntegrityOK {
		t.Fatal("IntegrityOK 应为 true")
	}
	if len(m.SHA256) != 64 {
		t.Fatalf("sha256 应为 64 位 hex,得到 %q", m.SHA256)
	}
	if m.SizeBytes <= 0 {
		t.Fatalf("SizeBytes 应 > 0,得到 %d", m.SizeBytes)
	}
	if m.TableCounts["users"] != 3 || m.TableCounts["messages"] != 2 {
		t.Fatalf("行数统计错误: %v", m.TableCounts)
	}
	for _, skip := range []string{"demo_fts_shadow", "sqlite_sequence"} {
		if _, ok := m.TableCounts[skip]; ok {
			t.Fatalf("应跳过 %s: %v", skip, m.TableCounts)
		}
	}

	// JSON 往返不丢字段
	mp := filepath.Join(t.TempDir(), "imtree-20270411-103000.db.manifest.json")
	if err := WriteManifest(mp, m); err != nil {
		t.Fatalf("WriteManifest: %v", err)
	}
	got, err := LoadManifest(mp)
	if err != nil {
		t.Fatalf("LoadManifest: %v", err)
	}
	if got.SHA256 != m.SHA256 || got.TableCounts["users"] != 3 || got.SourceDB != path {
		t.Fatalf("manifest 往返丢字段: %+v", got)
	}

	// 未改动 → 对账全绿
	if err := VerifyAgainst(path, got); err != nil {
		t.Fatalf("原样文件应通过对账: %v", err)
	}
}

func TestVerifyDetectsTamper(t *testing.T) {
	path := newSnapDB(t)
	m, err := BuildManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff // 篡改末字节:长度不变、内容变了
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	err = VerifyAgainst(path, m)
	if err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("应报 sha256 不一致,实际 %v", err)
	}
}

func TestVerifyDetectsCountDrift(t *testing.T) {
	path := newSnapDB(t)
	m, err := BuildManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	// 删一行并 VACUUM:文件内容与行数都已变。为隔离验证"逐表行数对账"这一分支
	// (sha256 闸在前,必先命中),这里把清单副本的 SHA256 对齐到新文件,
	// 但保留原 TableCounts(users=3)——预期报"行数不一致"。
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM users WHERE name = 'a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`VACUUM`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	m2 := *m
	sum, _, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	m2.SHA256 = sum
	err = VerifyAgainst(path, &m2)
	if err == nil || !strings.Contains(err.Error(), "行数不一致") {
		t.Fatalf("应报行数不一致,实际 %v", err)
	}
}

// TestBuildManifestRejectsCorruptFile:破坏文件头魔数 → 非合法 SQLite 文件,
// 必须报错而非产出"看起来正常"的清单。
func TestBuildManifestRejectsCorruptFile(t *testing.T) {
	path := newSnapDB(t)
	f, err := os.OpenFile(path, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("NOT-A-SQLITE-HDR"), 0); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildManifest(path); err == nil {
		t.Fatal("损坏文件应返回错误")
	}
}
