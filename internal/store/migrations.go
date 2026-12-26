// migrations.go:显式版本化迁移(schema_migrations)。
//
// 背景:store.Open 曾按固定顺序串行调用 12 个 migrate*(实现散在 store.go /
// bindconv_migrate.go / devices_migrate.go / grants_migrate.go)。这些函数各自
// 幂等,但每次启动都全量重跑,库里也没有「哪些迁移已应用」的持久记录。本文件
// 把它们收口到有序版本表 schema_migrations(version 从 1 连续):
//
//   - 先 CREATE TABLE IF NOT EXISTS 建表(新库由 schema.sql 建,此处兜底存量库);
//   - 一次 SELECT 取回已记录版本,逐条 O(1) 判断;
//   - 未记录 → 按序执行 Up,成功后插入一行(version,name,applied_at unix 秒);
//   - 已记录 → 跳过。仅整表重建类迁移带 Verify(结构后置条件):当后置条件被
//     外部力量破坏(手工降级/旧备份恢复)时重跑 Up 自愈,见 migration.Verify。
//
// 串行安全:applyMigrations 在 Open 启动 writer goroutine 之前调用,writer 句柄
// 是 MaxOpenConns=1 的单连接,逐条顺序执行,不存在并发迁移者。
//
// 事务边界:Up 不改写原实现(各自幂等;rebuildTable 自带事务)。若进程在
// 「Up 成功、记录未落盘」之间崩溃,下次启动只会重跑该幂等步骤,不会留下半迁移。
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// schemaMigrationsDDL 版本表定义(与 db/schema.sql 的建表段保持一致)。
const schemaMigrationsDDL = `CREATE TABLE IF NOT EXISTS schema_migrations (
	version    INTEGER PRIMARY KEY,
	name       TEXT NOT NULL,
	applied_at INTEGER NOT NULL
)`

// migration 一条版本化迁移。Name 与 migrate* 函数同名,便于从记录反查实现。
type migration struct {
	Version int
	Name    string
	Up      func(*sql.DB) error

	// Verify 仅在版本已记录时求值:false = 该迁移的结构后置条件已被破坏
	// (如有人把 devices 改回单列主键、把 bind_conv 改回 CASCADE),需要重跑 Up。
	// 普通增列/建索引迁移留 nil(信任版本表,O(1) 早退);只有整表重建类需要,
	// 因为它们的幂等来自结构探测而非版本表,后置条件用一次 PRAGMA/sqlite_master
	// 读即可确认,成本与读一行版本记录同级。
	Verify func(*sql.DB) (bool, error)

	// DisableForeignKeys 为 true 时:Up 前 PRAGMA foreign_keys=OFF、Up 后恢复 ON,
	// 再跑 PRAGMA foreign_key_check,任何违规行即报错。用于 rebuildTable 整表重建
	// (DROP/RENAME 与外键约束的交互);PRAGMA 只能在事务外切换,故由本层包裹。
	DisableForeignKeys bool
}

// migrations 有序迁移清单:版本号从 1 连续,顺序与旧 Open 的串行调用完全一致。
var migrations = []migration{
	{Version: 1, Name: "migrateIdempotencyWindow", Up: migrateIdempotencyWindow},
	{Version: 2, Name: "migrateFilesChunkSize", Up: migrateFilesChunkSize},
	{Version: 3, Name: "migrateUsersNameUnique", Up: migrateUsersNameUnique},
	{Version: 4, Name: "migrateConvName", Up: migrateConvName},
	{Version: 5, Name: "migrateConvGovernance", Up: migrateConvGovernance},
	{Version: 6, Name: "migrateGrantsPolicyCols", Up: migrateGrantsPolicyCols},
	{Version: 7, Name: "migrateBindConvSetNull", Up: migrateBindConvSetNull,
		Verify: bindConvSetNullApplied, DisableForeignKeys: true},
	{Version: 8, Name: "migrateServicesNodeAddrIndex", Up: migrateServicesNodeAddrIndex},
	{Version: 9, Name: "migrateInviteRedeemedAt", Up: migrateInviteRedeemedAt},
	{Version: 10, Name: "migrateUserDisabled", Up: migrateUserDisabled},
	{Version: 11, Name: "migrateChangeRev", Up: migrateChangeRev},
	{Version: 12, Name: "migrateDevicesCompositePK", Up: migrateDevicesCompositePK,
		Verify: devicesCompositePKApplied, DisableForeignKeys: true},
	{Version: 13, Name: "migrateGrantsSvcForward", Up: migrateGrantsSvcForward,
		Verify: grantsSvcForwardApplied, DisableForeignKeys: true},
	{Version: 14, Name: "migrateTempForwardTables", Up: migrateTempForwardTables},
	{Version: 15, Name: "migrateUserEmailAndCodes", Up: migrateUserEmailAndCodes},
	{Version: 16, Name: "migrateMailAdminAndQuotas", Up: migrateMailAdminAndQuotas},
	{Version: 17, Name: "migrateNodeOwner", Up: migrateNodeOwner},
	{Version: 18, Name: "migrateNodeEnroll", Up: migrateNodeEnroll},
	{Version: 19, Name: "migrateCloudPinAndResetPurpose", Up: migrateCloudPinAndResetPurpose,
		Verify: phase1MigrationApplied, DisableForeignKeys: true},
	{Version: 20, Name: "migrateQRLogin", Up: migrateQRLogin},
	{Version: 21, Name: "migratePushSubscriptions", Up: migratePushSubscriptions},
}

// applyMigrations 建簿记表并按序补齐未记录版本(详见文件头)。
func applyMigrations(w *sql.DB) error {
	if _, err := w.Exec(schemaMigrationsDDL); err != nil {
		return fmt.Errorf("store: 建 schema_migrations 表: %w", err)
	}
	applied, err := appliedMigrationVersions(w)
	if err != nil {
		return err
	}
	for _, m := range migrations {
		if err := applyMigration(w, m, applied); err != nil {
			return err
		}
	}
	return nil
}

// applyMigration 执行并记录单条迁移;已记录且后置条件成立则 O(1) 跳过。
func applyMigration(w *sql.DB, m migration, applied map[int]struct{}) error {
	if _, ok := applied[m.Version]; ok {
		if m.Verify == nil {
			return nil // 已记录且无结构后置条件:信任版本表
		}
		ok, err := m.Verify(w)
		if err != nil {
			return fmt.Errorf("store: 校验迁移 v%d(%s): %w", m.Version, m.Name, err)
		}
		if ok {
			return nil
		}
	}
	if err := runMigration(w, m); err != nil {
		return err
	}
	// 重建类迁移可能在上次记录后被手工降级,这里用 UPSERT 覆盖旧记录(普通路径
	// 只是 INSERT)。applied_at 反映最近一次实际执行时刻。
	if _, err := w.Exec(
		`INSERT INTO schema_migrations(version, name, applied_at) VALUES(?, ?, ?)
		 ON CONFLICT(version) DO UPDATE SET name = excluded.name, applied_at = excluded.applied_at`,
		m.Version, m.Name, time.Now().Unix()); err != nil {
		return fmt.Errorf("store: 记录迁移 v%d(%s): %w", m.Version, m.Name, err)
	}
	return nil
}

// runMigration 执行一条 Up;重建类迁移在外键关闭下执行,恢复后统一校验。
func runMigration(w *sql.DB, m migration) error {
	if !m.DisableForeignKeys {
		if err := m.Up(w); err != nil {
			return fmt.Errorf("store: 迁移 v%d(%s): %w", m.Version, m.Name, err)
		}
		return nil
	}

	if err := setForeignKeys(w, false); err != nil {
		return fmt.Errorf("store: 迁移 v%d(%s)前关闭 foreign_keys: %w", m.Version, m.Name, err)
	}
	upErr := m.Up(w)
	restoreErr := setForeignKeys(w, true)
	if upErr != nil {
		if restoreErr != nil {
			return fmt.Errorf("store: 迁移 v%d(%s): %v(恢复 foreign_keys 亦失败: %w)",
				m.Version, m.Name, upErr, restoreErr)
		}
		return fmt.Errorf("store: 迁移 v%d(%s): %w", m.Version, m.Name, upErr)
	}
	if restoreErr != nil {
		return fmt.Errorf("store: 迁移 v%d(%s)后恢复 foreign_keys: %w", m.Version, m.Name, restoreErr)
	}
	if err := checkForeignKeys(w); err != nil {
		return fmt.Errorf("store: 迁移 v%d(%s)后外键校验: %w", m.Version, m.Name, err)
	}
	return nil
}

// appliedMigrationVersions 一次读全已记录版本(schema_migrations 行数 = 迁移数级)。
func appliedMigrationVersions(w *sql.DB) (map[int]struct{}, error) {
	rows, err := w.Query(`SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("store: 读 schema_migrations: %w", err)
	}
	defer rows.Close()
	applied := make(map[int]struct{}, len(migrations))
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("store: 扫 schema_migrations: %w", err)
		}
		applied[v] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历 schema_migrations: %w", err)
	}
	return applied, nil
}

// setForeignKeys 切换连接级 PRAGMA 并回读确认(必须在事务外调用,
// 事务内该 PRAGMA 是静默空操作)。
func setForeignKeys(w *sql.DB, on bool) error {
	val, wanted := "0", "OFF"
	if on {
		val, wanted = "1", "ON"
	}
	if _, err := w.Exec("PRAGMA foreign_keys = " + val); err != nil {
		return err
	}
	var got int
	if err := w.QueryRow("PRAGMA foreign_keys").Scan(&got); err != nil {
		return err
	}
	if (got != 0) != on {
		return fmt.Errorf("PRAGMA foreign_keys 期望 %s,实际 %d", wanted, got)
	}
	return nil
}

// checkForeignKeys 全库外键校验:有违规行即失败(恢复 foreign_keys=ON 后的闸门)。
func checkForeignKeys(w *sql.DB) error {
	rows, err := w.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		var (
			table  string
			rowid  sql.NullInt64
			parent string
			fkid   int64
		)
		if err := rows.Scan(&table, &rowid, &parent, &fkid); err != nil {
			return err
		}
		return fmt.Errorf("外键违规:表 %s 行 %v 指向 %s(fk#%d);请修复数据后重启", table, rowid, parent, fkid)
	}
	return rows.Err()
}

// bindConvSetNullApplied 检查 services/shares 的 bind_conv 外键动作是否已是 SET NULL。
// 表不存在/DDL 为空记为已应用(与 migrateBindConvSetNull 的早退一致)。
func bindConvSetNullApplied(w *sql.DB) (bool, error) {
	for _, table := range bindConvSetNullTables {
		var ddl string
		err := w.QueryRow(`SELECT COALESCE(sql,'') FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&ddl)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return false, fmt.Errorf("读 %s 建表语句: %w", table, err)
		}
		if ddl == "" {
			continue
		}
		if _, changed := rewriteBindConvAction(table, ddl); changed {
			return false, nil
		}
	}
	return true, nil
}

// devicesCompositePKApplied 检查 devices 主键是否已是复合 (user_id, id)。
// 表不存在/空表记为已应用(与 migrateDevicesCompositePK 的早退一致)。
func devicesCompositePKApplied(w *sql.DB) (bool, error) {
	rows, err := w.Query(`PRAGMA table_info(devices)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var rowCount, pkCount int
	for rows.Next() {
		var (
			cid     int
			name    string
			ctype   string
			notNull int
			dflt    any
			pk      int
		)
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		rowCount++
		if pk > 0 {
			pkCount++
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return rowCount == 0 || pkCount >= 2, nil
}
