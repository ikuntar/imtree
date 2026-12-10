// Package store:SQLite 数据层。
// 写路径 = 单写连接 + 写队列串行化(一条 writer goroutine),读走独立连接池
// ——PARAMS Q8「应用内单写连接+写队列串行化(单 writer goroutine);读连接池」。
// seq 在写事务内递增,串行化即保证 PROTOCOL §4.1「单写连接串行化保证无竞态」。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	_ "github.com/mattn/go-sqlite3" // cgo 驱动,技术裁决(AGENTS.md:性能优先)

	"imtree/internal/config"
)

// DB 封装双句柄:writer(单连接,由 writer goroutine 独占事务调度)与 reader(连接池)。
type DB struct {
	writer *sql.DB       // MaxOpenConns=1,承载全部写事务
	reader *sql.DB       // 读连接池(PARAMS Q8)
	tasks  chan *task    // 写队列(带缓冲,满则提交侧阻塞=天然背压)
	done   chan struct{} // writeLoop 退出时关闭(Close 以此作同步屏障等待排空)
	cfg    *config.Config

	// 关停竞争保护:sendMu 让「入队(RLock)」与「关闭(Lock)」互斥,
	// 保证 close(tasks) 与任何发送在时间上不重叠——消除 send-on-closed panic。
	sendMu    sync.RWMutex
	closed    atomic.Bool // 关闭标志:InTx 快路径 + 锁内复核
	closeOnce sync.Once   // Close 幂等(重复调用不重复关连接/checkpoint)
	closeErr  error       // 首次 Close 的结果,供重复调用复读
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

	w, err := sql.Open(driverName, dsn+"&_txlock=immediate")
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
	// 幂等窗迁移(Q12)必须对新库与存量库都执行:initSchema 对已有库(user_version>0)
	// 早退,而旧库仍带永久 UNIQUE 索引,窗口外同 cmid 的插入会被误拒。
	if err := migrateIdempotencyWindow(w); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	// files.chunk_size 列迁移(审计 H-2):同样对新库/存量库都执行——新库 schema.sql
	// 已带该列(此处为幂等空操作),存量库靠它补列,否则自定义片长上传永久越界。
	if err := migrateFilesChunkSize(w); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	// users.name 唯一索引(G-17,2026-10-21 拍板):新库在 schema.sql 建,存量库
	// 由此补建;存在重名账号时拒绝启动(登录按 name 查会有歧义,不能静默放过)。
	if err := migrateUsersNameUnique(w); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	// conversations.name 列(G-4,2026-10-21 拍板):群名。新库 schema 已带,存量库补列。
	if err := migrateConvName(w); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	// 会话级 rev 变更同步(第三批需求 #2 方案 A):conversations.rev /
	// messages.rev / messages.updated_at + ix_messages_rev。存量库必须补,
	// 否则按 rev 补拉的查询直接 no such column。
	if err := migrateConvGovernance(w); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	// grants 策略列(kind/revoked_reason,2026-11-15):只增列,旧行落 token。
	if err := migrateGrantsPolicyCols(w); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	// services/shares.bind_conv 外键动作 CASCADE→SET NULL(2026-11-12):删会话
	// 只清 ACL 绑定,不再连带删服务/共享行。
	if err := migrateBindConvSetNull(w); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	// services 唯一索引收窄(D-1):空 local_addr 表达「地址未知」,不参与
	// (node_id,proto,local_addr) 去重;否则同节点同协议的多条未知地址服务会
	// 在空串上互撞,整批 SVC_REG 落库回滚。
	if err := migrateServicesNodeAddrIndex(w); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	if err := migrateInviteRedeemedAt(w); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	if err := migrateUserDisabled(w); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	if err := migrateChangeRev(w); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	if err := migrateDevicesCompositePK(w); err != nil {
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

// Close 优雅停写:置关闭标志 → 排空在途任务并停 writer goroutine → 收尾
// checkpoint(TRUNCATE,Q8 凌晨策略的退出等效)→ 关连接。
//
// 竞态治理:Close 持 sendMu 独占锁执行 close(tasks),所有 InTx 均持 RLock 入队,
// 二者互斥 ⇒ 不存在「阻塞在队满背压时被 close」从而向已关闭通道发送的 panic 窗口。
// 幂等:sync.Once 保证重复调用只关一次,并复读首次结果。
func (d *DB) Close() error {
	d.closeOnce.Do(func() {
		// 独占锁:等待所有正在入队的 InTx 完成发送(它们持 RLock);此后新 InTx
		// 见 closed 标志即拒。此刻 close(tasks) 无发送者可竞争。
		d.sendMu.Lock()
		d.closed.Store(true) // 先置标志:拒绝后续入队
		close(d.tasks)       // 不再接受新任务;writeLoop range 排空后退出
		d.sendMu.Unlock()

		<-d.done // 同步屏障:等 writer goroutine 排空在途任务并退出

		if _, err := d.writer.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
			d.closeErr = fmt.Errorf("store: 退出 checkpoint: %w", err)
		} else if err := d.reader.Close(); err != nil {
			d.closeErr = err
		} else {
			d.closeErr = d.writer.Close()
		}
	})
	return d.closeErr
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

// ReadDB 暴露只读连接池(审计导出/全链校验等旁路面用;不承载业务写)。
// 写路径仍必须走 InTx,以保单写队列语义。
func (d *DB) ReadDB() *sql.DB { return d.reader }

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

// migrateIdempotencyWindow 把 messages 的 client_msg_id **永久唯一索引**放宽为
// 普通索引。
//
// 背景(Q12 拍板):幂等判定是「30 天窗口」——窗口内同 (conv_id,client_msg_id)
// 视为同一消息(回原 seq + duplicate),窗口外同 cmid 视为新消息(取新 seq)。
// db/schema.sql 的 ux_messages_client_msg 是永久 UNIQUE,窗口外的正常插入会被
// 约束误拒,故启动时统一放宽(存量库同样执行:initSchema 对已有库早退,旧索引
// 仍在)。去重职责移交给 InsertMessage/AttachFilesToMessage 在单写事务内
// 「先查窗内同 cmid 再插」——Q8 单 writer 串行化即无竞态。
//
// 只放宽「判定」,不动数据:幂等窗 ≠ 消息删除,messages 行永久保留
// (撤回/编辑仍走原地墓碑,不物理删行)。
//
// 幂等:两条语句均可重复执行(IF EXISTS / IF NOT EXISTS),每次启动安全。
func migrateIdempotencyWindow(w *sql.DB) error {
	stmts := []string{
		`DROP INDEX IF EXISTS ux_messages_client_msg`,
		`CREATE INDEX IF NOT EXISTS ix_messages_client_msg ON messages(conv_id, client_msg_id)`,
	}
	for _, s := range stmts {
		if _, err := w.Exec(s); err != nil {
			return fmt.Errorf("store: 迁移 client_msg_id 幂等窗索引: %w", err)
		}
	}
	return nil
}

// migrateFilesChunkSize 给 files 表补 chunk_size 列(审计 H-2)。
//
// 背景:POST /files 允许客户端请求更小片(≤8MiB,Q4),该片长是上传会话契约的
// 一部分——initiate 按它算 chunk_total,putChunk/complete 必须按同一值算上界与
// 片数。修复前片长只用于 initiate 响应、不落库,后续一律用配置 8MiB 重算 →
// 自定义片长(如 1024)的文件在 PUT idx=1 即被判「越界」,上传永久卡死。
//
// 语义:列值 0 = 用配置(默认,兼容既有行);>0 = 该会话钉死的片长。
//
// 幂等:SQLite 的 ALTER TABLE ADD COLUMN 不支持 IF NOT EXISTS,先查
// PRAGMA table_info 判列是否存在;新库 schema.sql 已带该列,此处为空操作。
func migrateFilesChunkSize(w *sql.DB) error {
	has, err := tableHasColumn(w, "files", "chunk_size")
	if err != nil {
		return fmt.Errorf("store: 查 files 列(chunk_size): %w", err)
	}
	if has {
		return nil
	}
	if _, err := w.Exec(
		`ALTER TABLE files ADD COLUMN chunk_size INTEGER NOT NULL DEFAULT 0 CHECK (chunk_size >= 0)`); err != nil {
		return fmt.Errorf("store: 迁移 files.chunk_size: %w", err)
	}
	return nil
}

// migrateConvName 给 conversations 表补 name 列(G-4,2026-10-21 拍板:群名)。
//
// 语义:NULL/空 = 未命名(p2p 会话永远为空,name 只对 grp 有意义)。新库 schema.sql
// 已带该列,存量库靠这里补;tableHasColumn 保证幂等。
func migrateConvName(w *sql.DB) error {
	has, err := tableHasColumn(w, "conversations", "name")
	if err != nil {
		return fmt.Errorf("store: 查 conversations 列(name): %w", err)
	}
	if has {
		return nil
	}
	if _, err := w.Exec(`ALTER TABLE conversations ADD COLUMN name TEXT`); err != nil {
		return fmt.Errorf("store: 迁移 conversations.name: %w", err)
	}
	return nil
}

// migrateChangeRev 给存量库补「会话级 rev 变更同步」所需的列与索引
// (第三批需求 #2 方案 A,2026-10-23 拍板)。
//
// 背景:产品没有推送、客户端离线是常态。PULL 只按 since_seq 返回**新增**消息,
// 而编辑/撤回是原地改写旧 seq(不产生新 seq)——离线期间别人改了/撤了你已拉过
// 的消息,重连补拉得到 0 条,本地永远留着原文。解法是会话级单调计数 rev:
//
//	conversations.rev   每次原地变更 +1(变更游标);
//	messages.rev        该行最近一次变更所处的会话 rev 代次(0=从未变更);
//	messages.updated_at 最近一次编辑/撤回时刻(毫秒,NULL=从未变更)。
//
// 仅补结构,不回填:既有行 rev=0/updated_at=NULL 的语义正是「从未变更」。
//
// 幂等:ALTER TABLE ADD COLUMN 不支持 IF NOT EXISTS,先 PRAGMA table_info 判列
// (tableHasColumn);索引用 CREATE INDEX IF NOT EXISTS。新库 schema.sql 已带全部
// 三项,此处为三连空操作。
func migrateChangeRev(w *sql.DB) error {
	cols := []struct{ table, column, ddl string }{
		{"conversations", "rev", `ALTER TABLE conversations ADD COLUMN rev INTEGER NOT NULL DEFAULT 0`},
		{"messages", "rev", `ALTER TABLE messages ADD COLUMN rev INTEGER NOT NULL DEFAULT 0`},
		{"messages", "updated_at", `ALTER TABLE messages ADD COLUMN updated_at INTEGER`},
	}
	for _, c := range cols {
		has, err := tableHasColumn(w, c.table, c.column)
		if err != nil {
			return fmt.Errorf("store: 查 %s 列(%s): %w", c.table, c.column, err)
		}
		if has {
			continue
		}
		if _, err := w.Exec(c.ddl); err != nil {
			return fmt.Errorf("store: 迁移 %s.%s: %w", c.table, c.column, err)
		}
	}
	// 补拉主查询:WHERE conv_id=? AND rev>? ORDER BY rev ASC
	if _, err := w.Exec(`CREATE INDEX IF NOT EXISTS ix_messages_rev ON messages(conv_id, rev)`); err != nil {
		return fmt.Errorf("store: 建 messages.rev 索引: %w", err)
	}
	return nil
}

// migrateUsersNameUnique 给 users.name 建唯一索引(G-17,2026-10-21 拍板)。
//
// 背景:登录按 name 查用户(SELECT ... WHERE name=?),无 UNIQUE 时管理员可建出
// 两个同名账号,登录落到哪一行取决于扫描顺序 —— 歧义登录。用户已拍板「不可重名」。
//
// 语义:新库由 schema.sql 直接建;存量库在此补建。若存量库已有重名,建索引会
// 失败:此时**不静默跳过**,列出前 5 个重名直接拒绝启动(管理员改名后重启即可)。
// 静默降级会让约束看起来存在、实际不生效,比启动失败更难查。
func migrateUsersNameUnique(w *sql.DB) error {
	var (
		name  string
		count int
	)
	err := w.QueryRow(`SELECT name, COUNT(*) c FROM users GROUP BY name HAVING c > 1 LIMIT 1`).
		Scan(&name, &count)
	if err == nil {
		return fmt.Errorf(
			"store: users.name 存在重名(例:%q ×%d),无法建唯一索引;请先改名再启动"+
				"(UPDATE users SET name='<新名>' WHERE id='<id>')", name, count)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("store: 查 users.name 重名: %w", err)
	}
	if _, err := w.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS ux_users_name ON users(name)`); err != nil {
		return fmt.Errorf("store: 建 users.name 唯一索引: %w", err)
	}
	return nil
}

// tableHasColumn 用 PRAGMA table_info 判定列是否存在(table/column 均为包内常量,
// 不接受外部输入,无注入面)。迁移幂等的唯一可靠手段:ALTER TABLE ADD COLUMN
// 重复执行会报 duplicate column name。
func tableHasColumn(w *sql.DB, table, column string) (bool, error) {
	rows, err := w.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid     int
			name    string
			ctype   string
			notNull int
			dflt    sql.NullString
			pk      int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

// migrateUserDisabled 存量库补 users.disabled/disabled_at(管理端停用能力,
// docs/ADMIN-DESIGN.md §4)。幂等:先探测列是否存在。
func migrateUserDisabled(w *sql.DB) error {
	for _, col := range []struct{ name, ddl string }{
		{"disabled", `ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0`},
		{"disabled_at", `ALTER TABLE users ADD COLUMN disabled_at INTEGER`},
	} {
		has, err := tableHasColumn(w, "users", col.name)
		if err != nil {
			return fmt.Errorf("store: 探测 users.%s: %w", col.name, err)
		}
		if has {
			continue
		}
		if _, err := w.Exec(col.ddl); err != nil {
			return fmt.Errorf("store: 迁移 users.%s: %w", col.name, err)
		}
	}
	return nil
}

// migrateInviteRedeemedAt 存量库补 invites.redeemed_at(管理端邀请列表要显示
// "什么时候被谁核销";旧库该列不存在时读出来就是 0=未知)。
func migrateInviteRedeemedAt(w *sql.DB) error {
	has, err := tableHasColumn(w, "invites", "redeemed_at")
	if err != nil {
		return fmt.Errorf("store: 探测 invites.redeemed_at: %w", err)
	}
	if has {
		return nil
	}
	if _, err := w.Exec(`ALTER TABLE invites ADD COLUMN redeemed_at INTEGER`); err != nil {
		return fmt.Errorf("store: 迁移 invites.redeemed_at: %w", err)
	}
	return nil
}

// migrateServicesNodeAddrIndex 收窄 ux_services_node_addr(D-1)。
//
// 背景:services.local_addr 允许空串表达「节点未上报地址」。旧索引
// (node_id, proto, local_addr) WHERE removed_at IS NULL 会让同节点同协议的
// 多个「地址未知」服务在空串上互撞 → 整批 SVC_REG 落库回滚(一条残缺条目
// 拖垮全部)。收窄为 local_addr <> ” 后空串行永不去重,已知地址仍按端口去重。
//
// 幂等:读 sqlite_master 判当前 DDL 是否已含谓词;已含则空操作,否则重建。
// 新库由 schema.sql 直接建新索引,此处为一次读 + 早退。
func migrateServicesNodeAddrIndex(w *sql.DB) error {
	var ddl sql.NullString
	err := w.QueryRow(
		`SELECT sql FROM sqlite_master WHERE type='index' AND name='ux_services_node_addr'`).Scan(&ddl)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("store: 查服务唯一索引: %w", err)
	}
	if err == nil && strings.Contains(ddl.String, "local_addr <> ''") {
		return nil
	}
	for _, s := range []string{
		`DROP INDEX IF EXISTS ux_services_node_addr`,
		`CREATE UNIQUE INDEX ux_services_node_addr ON services(node_id, proto, local_addr)
		   WHERE removed_at IS NULL AND local_addr <> ''`,
	} {
		if _, e := w.Exec(s); e != nil {
			return fmt.Errorf("store: 迁移服务唯一索引(ux_services_node_addr): %w", e)
		}
	}
	return nil
}

// migrateConvGovernance 存量库补会话治理列(冻结/解散,docs/ADMIN-DESIGN.md)。
func migrateConvGovernance(w *sql.DB) error {
	for _, col := range []struct{ name, ddl string }{
		{"frozen", `ALTER TABLE conversations ADD COLUMN frozen INTEGER NOT NULL DEFAULT 0`},
		{"frozen_at", `ALTER TABLE conversations ADD COLUMN frozen_at INTEGER`},
		{"frozen_by", `ALTER TABLE conversations ADD COLUMN frozen_by TEXT`},
		{"dissolved_at", `ALTER TABLE conversations ADD COLUMN dissolved_at INTEGER`},
		{"dissolved_by", `ALTER TABLE conversations ADD COLUMN dissolved_by TEXT`},
	} {
		has, err := tableHasColumn(w, "conversations", col.name)
		if err != nil {
			return fmt.Errorf("store: 探测 conversations.%s: %w", col.name, err)
		}
		if has {
			continue
		}
		if _, err := w.Exec(col.ddl); err != nil {
			return fmt.Errorf("store: 迁移 conversations.%s: %w", col.name, err)
		}
	}
	return nil
}
