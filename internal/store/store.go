// Package store:SQLite 数据层。
// 写路径 = 单写连接 + 写队列串行化(一条 writer goroutine),读走独立连接池
// ——PARAMS Q8「应用内单写连接+写队列串行化(单 writer goroutine);读连接池」。
// seq 在写事务内递增,串行化即保证 PROTOCOL §4.1「单写连接串行化保证无竞态」。
package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "github.com/mattn/go-sqlite3" // cgo 驱动,技术裁决(AGENTS.md:性能优先)

	"imtree/internal/config"
)

// DB 封装双句柄:writer(单连接,由 writer goroutine 独占事务调度)与 reader(连接池)。
type DB struct {
	writer *sql.DB       // MaxOpenConns=1,承载全部写事务
	reader *sql.DB       // 读连接池(PARAMS Q8)
	tasks  chan *task    // 写队列(带缓冲,满则提交侧阻塞=天然背压)
	done   chan struct{} // Close 时等待 writer goroutine 退出
	cfg    *config.Config
}

// Open 按 PARAMS Q8 建立连接、应用 PRAGMA、执行 DDL 建库,并启动单 writer goroutine。
// PRAGMA 钉死值:journal_mode=WAL; synchronous=NORMAL; busy_timeout=5000;
// journal_size_limit=64MB; page_size=4096(Q8);foreign_keys=ON(schema.sql 头约定 6)。
func Open(ctx context.Context, cfg *config.Config) (*DB, error) {
	dbPath := filepath.Join(cfg.DataDir, cfg.DB.Filename)
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return nil, fmt.Errorf("store: 创建数据目录: %w", err)
	}

	// 会话级 PRAGMA 交给 DSN 驱动参数在每次物理连接时重放(Q8);
	// journal_size_limit 是连接级 PRAGMA 且驱动不识别其 DSN 参数 → 走 ConnectHook(driver.go,本地实证)。
	// page_size 只在新库首次建文件时生效,已有库由 SQLite 忽略(不报错)。
	dsn := fmt.Sprintf("file:%s?_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=%d&_foreign_keys=on&_page_size=4096",
		dbPath, cfg.DB.BusyTimeoutMs)

	registerDriver()
	setJournalSizeLimit(cfg.DB.JournalSizeLimit)

	w, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("store: 打开写连接: %w", err)
	}
	w.SetMaxOpenConns(1) // 写侧恒一条连接(Q8 单写)

	r, err := sql.Open(driverName, dsn)
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("store: 打开读连接: %w", err)
	}
	r.SetMaxOpenConns(cfg.DB.ReadPoolSize) // 读连接池
	r.SetMaxIdleConns(cfg.DB.ReadPoolSize)

	if err := initSchema(w, cfg); err != nil { // 先建库,后放流量
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}

	d := &DB{writer: w, reader: r,
		tasks: make(chan *task, 256),
		done:  make(chan struct{}), cfg: cfg}
	go d.writeLoop() // 单 writer goroutine:串行领取事务任务(Q8)
	return d, nil
}

// Close 停写队列(排空在途任务)→ 收尾 checkpoint(TRUNCATE,Q8 凌晨策略的退出等效)→ 关连接。
func (d *DB) Close() error {
	close(d.tasks) // 不再接受新任务
	<-d.done       // 等 writer goroutine 退出
	if _, err := d.writer.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		return fmt.Errorf("store: 退出 checkpoint: %w", err)
	}
	if err := d.reader.Close(); err != nil {
		return err
	}
	return d.writer.Close()
}

// Checkpoint 暴露 wal_checkpoint(TRUNCATE) 给外部定时器(每日凌晨,Q8);
// P1 由主会话接调度,测试可直接调用。
func (d *DB) Checkpoint() error {
	_, err := d.writer.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return err
}

// IntegrityCheck 每周一次(PARAMS Q8「每周 integrity_check」);快速模式可传 "quick_check"。
func (d *DB) IntegrityCheck(mode string) error {
	if mode != "integrity_check" && mode != "quick_check" {
		mode = "integrity_check"
	}
	var result string
	if err := d.writer.QueryRow("PRAGMA " + mode).Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("store: %s 失败: %s", mode, result)
	}
	return nil
}

// ExecRaw 裸执行(非事务语句专用:VACUUM INTO 等;VACUUM 禁进事务)。
// 走单写连接(writer 独占),天然与业务写串行,不破坏单写队列语义。
func (d *DB) ExecRaw(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return d.writer.ExecContext(ctx, query, args...)
}

// RawDB 暴露底层单写连接池(审计等旁路面用;调用方仅限轻量写/只读,
// 业务写一律走 InTx 保单写队列语义)。
func (d *DB) RawDB() *sql.DB { return d.writer }

// initSchema 启动时执行 db/schema.sql + db/schema_fts5.sql(两文件必须配套,
// schema.sql 头约定 8:messages rowid 是 FTS external-content 的联接键)。
// 整文件一次性 Exec:驱动内部逐条 prepare,能正确处理 CREATE TRIGGER 里的
// BEGIN…END;分号(禁止在 Go 侧按 ';' 切句,会切碎触发器)。
func initSchema(w *sql.DB, cfg *config.Config) error {
	// 已有库(存在 user_version 标记)跳过建表;P1 无迁移器,只记版本供后续用。
	var uv int64
	if err := w.QueryRow("PRAGMA user_version").Scan(&uv); err != nil {
		return fmt.Errorf("store: 读 user_version: %w", err)
	}
	if uv > 0 {
		return nil
	}

	dir := cfg.SchemaDir
	if dir == "" {
		dir = "db"
	}
	for _, f := range []string{"schema.sql", "schema_fts5.sql"} {
		raw, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			return fmt.Errorf("store: 读 DDL %s/%s: %w", dir, f, err)
		}
		if _, err := w.Exec(string(raw)); err != nil {
			return fmt.Errorf("store: 执行 DDL %s(若报 no such module: fts5,构建需 -tags sqlite_fts5,见 Makefile): %w", f, err)
		}
	}
	if _, err := w.Exec("PRAGMA user_version = 1"); err != nil {
		return fmt.Errorf("store: 写 user_version: %w", err)
	}
	// WAL 落盘验证(Q8):新库首次设置后回读确认 journal_mode 生效
	var jm string
	if err := w.QueryRow("PRAGMA journal_mode").Scan(&jm); err != nil {
		return err
	}
	if jm != "wal" {
		return fmt.Errorf("store: journal_mode 期望 wal,实际 %s(Q8)", jm)
	}
	return nil
}
