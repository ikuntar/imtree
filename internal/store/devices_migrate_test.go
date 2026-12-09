package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"imtree/internal/config"
)

// TestMigrateDevicesCompositePK 验证存量库单列主键 devices(id PRIMARY KEY)
// 经 store.Open 自动迁移为复合主键 (user_id, id),保留既有行与索引,允许不同用户
// 共用同一 device_id,且 migrateDevicesCompositePK 可幂等重复执行。
func TestMigrateDevicesCompositePK(t *testing.T) {
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	abs, err := filepath.Abs(filepath.Join("..", "..", "db"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.SchemaDir = abs

	ctx := context.Background()
	// 先建出除 devices 外其余表结构(模拟完整存量库),再把 devices 还原为旧单列主键 DDL。
	initDB, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("初始化库: %v", err)
	}
	if err := initDB.Close(); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(cfg.DataDir, cfg.DB.Filename)
	raw, err := sql.Open(driverName, fmtLegacyDSN(dbPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{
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
		`INSERT INTO users(id,name,pass_hash,created_at) VALUES('u1','alice','x',1),('u2','bob','x',1)`,
		`INSERT INTO devices(id,user_id,token_hash,created_at) VALUES('shared-dev','u1','tok-u1',100)`,
	} {
		if _, err := raw.Exec(stmt); err != nil {
			_ = raw.Close()
			t.Fatalf("准备旧表 %q: %v", stmt, err)
		}
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	db, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("store.Open 迁移失败: %v", err)
	}
	defer db.Close()

	// 验证 PRAGMA table_info(devices) 现为双主键 (user_id, id)
	pkCols, err := devicePKCols(db.RawDB())
	if err != nil {
		t.Fatal(err)
	}
	if len(pkCols) != 2 || pkCols[1] != "user_id" || pkCols[2] != "id" {
		t.Fatalf("期望主键 (1:user_id, 2:id),实际 %v", pkCols)
	}

	// 验证已有数据保留,且 u2 可插入同 id='shared-dev'
	err = db.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO devices(id,user_id,token_hash,created_at) VALUES('shared-dev','u2','tok-u2',200)`)
		return e
	})
	if err != nil {
		t.Fatalf("不同用户插入相同 device_id 应成功: %v", err)
	}

	var cnt int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM devices WHERE id='shared-dev'`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 2 {
		t.Fatalf("期望 shared-dev 有 2 行(u1/u2),实际 %d", cnt)
	}

	// 验证 idx_devices_user / idx_devices_token 仍存在
	for _, idx := range []string{"idx_devices_user", "idx_devices_token"} {
		var name string
		if err := db.QueryRow(ctx, `SELECT name FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&name); err != nil {
			t.Fatalf("迁移后索引 %s 缺失: %v", idx, err)
		}
	}

	// 幂等性:再次调用 migrateDevicesCompositePK 不报错且数据不变
	if err := migrateDevicesCompositePK(db.RawDB()); err != nil {
		t.Fatalf("二次迁移应幂等成功: %v", err)
	}
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM devices WHERE id='shared-dev'`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 2 {
		t.Fatalf("二次迁移后行数变化: %d", cnt)
	}
}

func fmtLegacyDSN(dbPath string) string {
	return "file:" + dbPath + "?_journal_mode=WAL&_foreign_keys=on&_busy_timeout=5000"
}

func devicePKCols(db *sql.DB) (map[int]string, error) {
	rows, err := db.Query(`PRAGMA table_info(devices)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int]string)
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		if pk > 0 {
			out[pk] = name
		}
	}
	return out, rows.Err()
}
