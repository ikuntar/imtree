// devices_migrate.go:将存量库 devices 表从单列 PRIMARY KEY(id) 迁为复合主键 (user_id, id)。
//
// 背景(H-1):不同用户在共享终端/相同 device_id 登录时不应互相覆盖或抢占设备行,
// 主键必须按 (user_id, id) 隔离。SQLite 不支持 ALTER TABLE 修改主键,故沿用
// rebuildTable 从 sqlite_master 读原 DDL 重写后整表重建并补回索引。
package store

import (
	"database/sql"
	"fmt"
	"regexp"
	"strings"
)

var (
	reDevicesTablePK  = regexp.MustCompile(`(?i)\bPRIMARY\s+KEY\s*\(\s*["` + "`" + `]?id["` + "`" + `]?\s*\)`)
	reDevicesInlinePK = regexp.MustCompile(`(?i)(^|\(|,|\n)([ \t]*["` + "`" + `]?id["` + "`" + `]?\s+[^,)]*?)(\bPRIMARY\s+KEY\b)`)
	reHasNotNull      = regexp.MustCompile(`(?i)\bNOT\s+NULL\b`)
	reCreateDevices   = regexp.MustCompile(`(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(["` + "`" + `]?devices["` + "`" + `]?)`)
)

// migrateDevicesCompositePK 幂等:devices 表已含 >=2 个主键列(或表不存在)时直接返回 nil。
func migrateDevicesCompositePK(w *sql.DB) error {
	rows, err := w.Query(`PRAGMA table_info(devices)`)
	if err != nil {
		return fmt.Errorf("store: 查 devices 表结构: %w", err)
	}
	var rowCount, pkCount int
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("store: 扫 devices 表结构: %w", err)
		}
		rowCount++
		if pk > 0 {
			pkCount++
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("store: 遍历 devices 表结构: %w", err)
	}
	_ = rows.Close()
	if rowCount == 0 || pkCount >= 2 {
		return nil
	}

	var ddl string
	err = w.QueryRow(`SELECT COALESCE(sql,'') FROM sqlite_master WHERE type='table' AND name='devices'`).Scan(&ddl)
	if err == sql.ErrNoRows || ddl == "" {
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: 读 devices 建表语句: %w", err)
	}
	newDDL, ok := rewriteDevicesCompositePKDDL(ddl)
	if !ok {
		return fmt.Errorf("store: 无法重写 devices 建表语句为主键 (user_id, id)")
	}
	return rebuildTable(w, "devices", newDDL)
}

func rewriteDevicesCompositePKDDL(ddl string) (string, bool) {
	openIdx := strings.IndexByte(ddl, '(')
	if openIdx < 0 {
		return "", false
	}
	header := ddl[:openIdx]
	loc := reCreateDevices.FindStringSubmatchIndex(header)
	if loc == nil {
		return "", false
	}
	newHeader := header[:loc[2]] + "devices__new" + header[loc[3]:]
	body := ddl[openIdx:]

	changed := false
	if reDevicesTablePK.MatchString(body) {
		body = reDevicesTablePK.ReplaceAllString(body, "PRIMARY KEY (user_id, id)")
		changed = true
	} else if m := reDevicesInlinePK.FindStringSubmatchIndex(body); m != nil {
		colPrefix := body[m[4]:m[5]]
		repl := "NOT NULL"
		if reHasNotNull.MatchString(colPrefix) {
			repl = ""
		}
		body = body[:m[6]] + repl + body[m[7]:]
		lastClose := strings.LastIndexByte(body, ')')
		if lastClose < 0 {
			return "", false
		}
		beforeClose := strings.TrimRight(body[:lastClose], " \t\r\n")
		if strings.Contains(body, "\n") {
			body = beforeClose + ",\n  PRIMARY KEY (user_id, id)\n" + body[lastClose:]
		} else {
			body = beforeClose + ", PRIMARY KEY (user_id, id)" + body[lastClose:]
		}
		changed = true
	}
	if !changed {
		return "", false
	}
	return newHeader + body, true
}
