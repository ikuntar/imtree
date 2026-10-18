// Checkpoint / IntegrityCheck 回归(审计 D2 #5):健康库正常、mode 回落、损坏库必报错。
package store

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"imtree/internal/config"
)

// TestCheckpointAndIntegrityCheck —— ①写若干事务后 Checkpoint() 无错;
// ②IntegrityCheck("integrity_check")/("quick_check")→nil;③非法 mode→回落默认仍 nil;
// ④人为破坏库(写坏页)后 IntegrityCheck 必须报非 nil 错(不静默)。
func TestCheckpointAndIntegrityCheck(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	abs, err := filepath.Abs(filepath.Join("..", "..", "db"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.SchemaDir = abs

	db, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// 种子用户(FK 要求)+ 若干写事务,产生 WAL 内容.
	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO users(id,name,pass_hash,created_at) VALUES('u1','alice','x',1)`)
		return e
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	for i := 0; i < 30; i++ {
		id := fmt.Sprintf("f%d", i)
		if err := db.InTx(ctx, func(tx *sql.Tx) error {
			_, e := tx.Exec(
				`INSERT INTO files(id,owner_id,name,size,sha256,path,status,initiated_at,created_at)
				 VALUES(?,?,?,?,?,?,?,?,?)`,
				id, "u1", id, 10, "deadbeef", "blobs/"+id, "uploading", 1, 1)
			return e
		}); err != nil {
			t.Fatalf("写事务 %d: %v", i, err)
		}
	}
	// 大 blob 垫尾:把溢出页堆到文件末尾,使「破坏最后一页」落在数据溢出页
	// 而非 schema 页(schema 页被破坏会在 Open 阶段就拒,测不到 IntegrityCheck)。
	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		if _, e := tx.Exec(`CREATE TABLE IF NOT EXISTS zz_blob(id INTEGER PRIMARY KEY, v BLOB)`); e != nil {
			return e
		}
		_, e := tx.Exec(`INSERT INTO zz_blob(v) VALUES(?)`, make([]byte, 256<<10))
		return e
	}); err != nil {
		t.Fatalf("blob 垫尾: %v", err)
	}

	// ① Checkpoint 无错
	if err := db.Checkpoint(); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	// ② 两种合法 mode 均 nil
	for _, mode := range []string{"integrity_check", "quick_check"} {
		if err := db.IntegrityCheck(mode); err != nil {
			t.Fatalf("健康库 IntegrityCheck(%q) 应 nil,实际 %v", mode, err)
		}
	}
	// ③ 非法 mode 回落默认(integrity_check)仍 nil
	if err := db.IntegrityCheck("bogus_mode"); err != nil {
		t.Fatalf("非法 mode 应回落默认且 nil,实际 %v", err)
	}

	// 关闭(触发退出 checkpoint,数据全部落到主库),再人为破坏库文件尾部页
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	path := filepath.Join(cfg.DataDir, cfg.DB.Filename)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat 库文件: %v", err)
	}
	if fi.Size() <= 4096 {
		t.Fatalf("库文件过小(%d),无法做破坏性校验", fi.Size())
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("打开库文件: %v", err)
	}
	// 只打坏最后一页(页型字节置非法 0x07 + 页身涂花):page1/早期页(含
	// sqlite_master 与 user_version)保持完好,重开可成功,由 IntegrityCheck
	// 抓到——避免整段涂黑导致 open 阶段就拒(那是另一层 fail-closed,非本用例目标)。
	last := fi.Size() - 4096
	if _, err := f.WriteAt([]byte{0x07}, last); err != nil {
		f.Close()
		t.Fatalf("写坏页型: %v", err)
	}
	junk := bytes.Repeat([]byte{0xFF}, 64)
	if _, err := f.WriteAt(junk, last+16); err != nil {
		f.Close()
		t.Fatalf("写坏页身: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("关闭库文件: %v", err)
	}

	// ④ 损坏后 IntegrityCheck 必须报非 nil(不静默放行)
	db2, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("重开损坏库失败(应能开、由 IntegrityCheck 报错): %v", err)
	}
	t.Cleanup(func() { _ = db2.Close() })
	if err := db2.IntegrityCheck("integrity_check"); err == nil {
		t.Fatal("损坏库 integrity_check 应报错,实际 nil(静默放行)")
	}
	if err := db2.IntegrityCheck("quick_check"); err == nil {
		t.Fatal("损坏库 quick_check 应报错,实际 nil(静默放行)")
	}
}
