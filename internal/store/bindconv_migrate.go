// bindconv_migrate.go:把存量库的 services/shares.bind_conv 外键动作从
// ON DELETE CASCADE 改为 ON DELETE SET NULL。
//
// 背景(2026-11-12,TASKS schema 评审项):CASCADE 语义是「删会话连带删服务行」,
// 而 bind_conv 的本意只是 ACL —— 会话没了应当只清绑定,服务本身还属于节点。
// 现在虽无删除会话的代码路径,但语义一旦被误用就是静默丢数据,故按 SET NULL 收口。
//
// SQLite 不能 ALTER 外键动作,只能整表重建。这里的 DDL 不手抄:从 sqlite_master
// 取出建表语句、只把 bind_conv 那一行的动作替换掉,再建新表→搬数据→换名→补索引,
// 避免列清单与 schema.sql 漂移。
package store

import (
	"database/sql"
	"fmt"
	"strings"
)

// bindConvSetNullTables 需要收口的表(两者的 bind_conv 都是会话 ACL)。
var bindConvSetNullTables = []string{"services", "shares"}

// migrateBindConvSetNull 幂等:已是 SET NULL(或表不存在)时直接返回。
func migrateBindConvSetNull(w *sql.DB) error {
	for _, table := range bindConvSetNullTables {
		var ddl string
		err := w.QueryRow(`SELECT COALESCE(sql,'') FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&ddl)
		if err == sql.ErrNoRows || ddl == "" {
			continue // 表还没建(极少见),交给 schema.sql 的新定义
		}
		if err != nil {
			return fmt.Errorf("store: 读 %s 建表语句: %w", table, err)
		}
		newDDL, changed := rewriteBindConvAction(table, ddl)
		if !changed {
			continue // 已是 SET NULL
		}
		if err := rebuildTable(w, table, newDDL); err != nil {
			return err
		}
	}
	return nil
}

// rewriteBindConvAction 只改「含 bind_conv 且指向 conversations」的那一行的动作。
func rewriteBindConvAction(table, ddl string) (string, bool) {
	lines := strings.Split(ddl, "\n")
	changed := false
	for i, ln := range lines {
		if !strings.Contains(ln, "bind_conv") || !strings.Contains(ln, "conversations") {
			continue
		}
		if strings.Contains(ln, "ON DELETE CASCADE") {
			lines[i] = strings.Replace(ln, "ON DELETE CASCADE", "ON DELETE SET NULL", 1)
			changed = true
		}
	}
	if !changed {
		return ddl, false
	}
	out := strings.Join(lines, "\n")
	// 建表语句里的表名换成临时名(替换首个出现处即可)。
	out = strings.Replace(out, "CREATE TABLE "+table, "CREATE TABLE "+table+"__new", 1)
	return out, true
}

// rebuildTable 新表 → 搬数据 → 删旧表 → 改名 → 重建索引,全程一个事务。
func rebuildTable(w *sql.DB, table, newDDL string) error {
	tmp := table + "__new"
	cols, err := tableColumns(w, table)
	if err != nil {
		return err
	}
	indexes, err := tableIndexDDL(w, table)
	if err != nil {
		return err
	}
	tx, err := w.Begin()
	if err != nil {
		return fmt.Errorf("store: %s 迁移开事务: %w", table, err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`DROP TABLE IF EXISTS ` + tmp); err != nil {
		return fmt.Errorf("store: 清理残留 %s: %w", tmp, err)
	}
	if _, err := tx.Exec(newDDL); err != nil {
		return fmt.Errorf("store: 建 %s 新表: %w", tmp, err)
	}
	colList := strings.Join(cols, ",")
	if _, err := tx.Exec(fmt.Sprintf(`INSERT INTO %s (%s) SELECT %s FROM %s`, tmp, colList, colList, table)); err != nil {
		return fmt.Errorf("store: 搬 %s 数据: %w", table, err)
	}
	if _, err := tx.Exec(`DROP TABLE ` + table); err != nil {
		return fmt.Errorf("store: 删旧表 %s: %w", table, err)
	}
	if _, err := tx.Exec(`ALTER TABLE ` + tmp + ` RENAME TO ` + table); err != nil {
		return fmt.Errorf("store: %s 改名: %w", table, err)
	}
	for _, ddl := range indexes {
		if _, err := tx.Exec(ddl); err != nil {
			return fmt.Errorf("store: 重建 %s 索引: %w", table, err)
		}
	}
	return tx.Commit()
}

// tableColumns 取列名(PRAGMA table_info 顺序即建表顺序,搬运用)。
func tableColumns(w *sql.DB, table string) ([]string, error) {
	rows, err := w.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return nil, fmt.Errorf("store: 读 %s 列: %w", table, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// tableIndexDDL 取该表的索引建表语句(不含自动索引)。
func tableIndexDDL(w *sql.DB, table string) ([]string, error) {
	rows, err := w.Query(`SELECT sql FROM sqlite_master WHERE type='index' AND tbl_name=? AND sql IS NOT NULL`, table)
	if err != nil {
		return nil, fmt.Errorf("store: 读 %s 索引: %w", table, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var ddl string
		if err := rows.Scan(&ddl); err != nil {
			return nil, err
		}
		out = append(out, ddl)
	}
	return out, rows.Err()
}
