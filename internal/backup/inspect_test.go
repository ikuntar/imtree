// inspect_test.go:冷备目录盘点、缺清单扫描与 manifest 原子写回归。
package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeManifest(db string) *Manifest {
	return &Manifest{
		CreatedAt:   "2026-12-17T00:00:00Z",
		SourceDB:    db,
		SHA256:      strings.Repeat("a", 64),
		SizeBytes:   123,
		IntegrityOK: true,
		TableCounts: map[string]int64{"users": 1},
	}
}

func TestInspectAndMissingManifests(t *testing.T) {
	dir := t.TempDir()
	oldDB := filepath.Join(dir, "imtree-20261215-000000.db")
	newDB := filepath.Join(dir, "imtree-20261216-000000.db")
	for _, p := range []string{oldDB, newDB} {
		if err := os.WriteFile(p, []byte("fake-db"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tOld := time.Unix(1700000000, 0)
	tNew := time.Unix(1700003600, 0)
	_ = os.Chtimes(oldDB, tOld, tOld)
	_ = os.Chtimes(newDB, tNew, tNew)
	// 旧快照有合法 manifest;最新一份缺失。另放一份无关文件与坏 manifest 干扰。
	if err := WriteManifest(oldDB+".manifest.json", fakeManifest(oldDB)); err != nil {
		t.Fatal(err)
	}
	badDB := filepath.Join(dir, "imtree-20261214-000000.db")
	_ = os.WriteFile(badDB, []byte("x"), 0o600)
	_ = os.WriteFile(badDB+".manifest.json", []byte("{bad json"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600)

	st := Inspect(dir)
	if st.Snapshots != 3 {
		t.Fatalf("Snapshots=%d want 3", st.Snapshots)
	}
	if st.MissingManifests != 2 {
		t.Fatalf("MissingManifests=%d want 2", st.MissingManifests)
	}
	if st.LatestSnapshotUnix != tNew.Unix() || st.LatestManifestUnix != 0 || st.LatestSizeBytes != int64(len("fake-db")) {
		t.Fatalf("latest stats = %+v", st)
	}
	missing := MissingManifests(dir)
	if len(missing) != 2 {
		t.Fatalf("missing=%v want 2", missing)
	}
	if missing[0] != newDB || missing[1] != badDB {
		t.Fatalf("missing 应最新在前且含坏 manifest: %v", missing)
	}
	// 补上最新 manifest 后回到 1 份缺失,且最新 manifest 时间被记上。
	if err := WriteManifest(newDB+".manifest.json", fakeManifest(newDB)); err != nil {
		t.Fatal(err)
	}
	st = Inspect(dir)
	if st.MissingManifests != 1 || st.LatestManifestUnix == 0 {
		t.Fatalf("after manifest: %+v", st)
	}
	if got := MissingManifests(dir); len(got) != 1 || got[0] != badDB {
		t.Fatalf("missing after = %v", got)
	}
}

func TestInspectMissingDir(t *testing.T) {
	st := Inspect(filepath.Join(t.TempDir(), "nope"))
	if st.Snapshots != 0 || st.MissingManifests != 0 {
		t.Fatalf("空目录 stats=%+v", st)
	}
	if got := MissingManifests(filepath.Join(t.TempDir(), "nope")); len(got) != 0 {
		t.Fatalf("missing=%v", got)
	}
}

func TestWriteManifestAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "imtree-20261217-000000.db.manifest.json")
	m := fakeManifest("x")
	if err := WriteManifest(p, m); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("perm=%o want 600", fi.Mode().Perm())
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != filepath.Base(p) {
		t.Fatalf("原子写不应残留临时文件: %v", ents)
	}
	got, err := LoadManifest(p)
	if err != nil || got.SHA256 != m.SHA256 || got.SizeBytes != m.SizeBytes {
		t.Fatalf("LoadManifest=%+v err=%v", got, err)
	}
	// 覆盖写必须可重复且不留旧 tmp。
	m.SizeBytes = 456
	if err := WriteManifest(p, m); err != nil {
		t.Fatal(err)
	}
	got, _ = LoadManifest(p)
	if got.SizeBytes != 456 {
		t.Fatalf("覆盖后 size=%d", got.SizeBytes)
	}
}
