// manifest.go:冷备清单(manifest)对账 —— 对 VACUUM INTO 冷备文件做
// 内容指纹(sha256)、完整性自检(PRAGMA integrity_check)与逐普通表行数统计,
// 供离场备份(restic)携带、季度恢复演练(RTO)与事后篡改/损坏稽核比对(Q14)。
//
// 定位:backup.go 只负责"产出快照"这一物理动作;本文件负责回答
// "这一份快照到底是不是完好的、是不是我当初存的那一份"——即对账。
// 回归见 manifest_test.go(指纹/完整性/逐表行数三条闸)。
package backup

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3" // cgo 驱动;构建需 -tags sqlite_fts5(见 Makefile)
)

// Manifest 冷备文件的内容清单:一处记录"这一份备份是什么、多大、是否完整、
// 各普通表多少行"。跨机搬运 / 长期离场后,据此判断备份可恢复性与是否被篡改。
type Manifest struct {
	CreatedAt   string           `json:"created_at"`   // 生成时间(RFC3339,UTC)
	SourceDB    string           `json:"source_db"`    // 清单对应的冷备文件路径
	SHA256      string           `json:"sha256"`       // 冷备文件内容指纹(小写 hex)
	SizeBytes   int64            `json:"size_bytes"`   // 冷备文件字节数
	IntegrityOK bool             `json:"integrity_ok"` // PRAGMA integrity_check == "ok"
	TableCounts map[string]int64 `json:"table_counts"` // 普通表名 -> count(*)
}

// BuildManifest 对冷备文件构建清单:算 sha256、以只读方式打开并自检 + 逐表计数。
// 任一步失败(文件不可读 / integrity 非 ok / 计数查询失败)即返回错误,
// 绝不产出"半成品清单"——清单本身不可信比没有清单更危险。
//
// 大库优化(2026-12-17):文件 sha256 与 SQLite integrity_check 并行;
// integrity_check 与逐表 count(*) 使用两条独立只读连接并行。SQLite 只读
// 多连接并发安全;三条路径各自只读文件/独立页缓存,最终全部成功才产出清单。
func BuildManifest(dbCopyPath string) (*Manifest, error) {
	type shaResult struct {
		sum  string
		size int64
		err  error
	}
	shaCh := make(chan shaResult, 1)
	go func() {
		sum, size, err := fileSHA256(dbCopyPath)
		shaCh <- shaResult{sum: sum, size: size, err: err}
	}()

	db, err := openReadOnly(dbCopyPath)
	if err != nil {
		<-shaCh // 等后台 sha 结束,避免泄漏读文件的 goroutine
		return nil, err
	}
	defer db.Close()

	type countResult struct {
		counts map[string]int64
		err    error
	}
	countCh := make(chan countResult, 1)
	go func() {
		cdb, cerr := openReadOnly(dbCopyPath)
		if cerr != nil {
			countCh <- countResult{err: cerr}
			return
		}
		defer cdb.Close()
		counts, cerr := tableCounts(cdb)
		countCh <- countResult{counts: counts, err: cerr}
	}()

	integrityErr := integrityCheck(db)
	cr := <-countCh
	sr := <-shaCh
	if sr.err != nil {
		return nil, sr.err
	}
	if integrityErr != nil {
		return nil, fmt.Errorf("backup: 冷备完整性自检失败 %s: %w", dbCopyPath, integrityErr)
	}
	if cr.err != nil {
		return nil, cr.err
	}
	return &Manifest{
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
		SourceDB:    dbCopyPath,
		SHA256:      sr.sum,
		SizeBytes:   sr.size,
		IntegrityOK: true,
		TableCounts: cr.counts,
	}, nil
}

// WriteManifest 把清单序列化为 JSON 原子落盘(0600 只读属主):
// 同目录临时文件 → 写 → fsync → rename;崩溃只会「没有 manifest」,
// 不会留下半截 JSON 被 offsite/恢复演练误当成可用清单。
// 约定:路径与冷备同目录同前缀,即 <冷备文件名>.manifest.json。
func WriteManifest(path string, m *Manifest) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("backup: 序列化 manifest: %w", err)
	}
	raw = append(raw, '\n')
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	tmp, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return fmt.Errorf("backup: 创建 manifest 临时文件 %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("backup: 设置 manifest 权限 %s: %w", tmpName, err)
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("backup: 写 manifest %s: %w", tmpName, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("backup: fsync manifest %s: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("backup: 关 manifest 临时文件 %s: %w", tmpName, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("backup: 原子替换 manifest %s: %w", path, err)
	}
	// 目录项也尽量落盘;失败不影响已 rename 的可见结果(下次覆盖会重试)。
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// LoadManifest 读回清单(供恢复演练与事后稽核)。
func LoadManifest(path string) (*Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("backup: 读 manifest %s: %w", path, err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("backup: 解析 manifest %s: %w", path, err)
	}
	return &m, nil
}

// VerifyAgainst 用既有清单核对文件当前状态:重算 sha256 + 重新逐表计数,逐项比对。
// 不一致返回带明细的错误(哪些表缺/多/差多少),全绿返回 nil。
// 对账必须全绿才算是"可恢复的备份"(docs/BACKUP.md 验收标准)。
func VerifyAgainst(dbPath string, m *Manifest) error {
	if m == nil {
		return fmt.Errorf("backup: manifest 为空,无法对账")
	}
	sum, _, err := fileSHA256(dbPath)
	if err != nil {
		return err
	}
	if sum != m.SHA256 {
		return fmt.Errorf("backup: sha256 不一致(%s): 现算 %s,清单 %s", dbPath, sum, m.SHA256)
	}
	db, err := openReadOnly(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()

	got, err := tableCounts(db)
	if err != nil {
		return err
	}
	var diffs []string
	for name, want := range m.TableCounts {
		have, ok := got[name]
		switch {
		case !ok:
			diffs = append(diffs, fmt.Sprintf("表 %s 缺失(清单 %d 行)", name, want))
		case have != want:
			diffs = append(diffs, fmt.Sprintf("表 %s 行数不一致: 实际 %d,清单 %d", name, have, want))
		}
	}
	for name, have := range got {
		if _, ok := m.TableCounts[name]; !ok {
			diffs = append(diffs, fmt.Sprintf("表 %s 为清单外新增(实际 %d 行)", name, have))
		}
	}
	if len(diffs) > 0 {
		sort.Strings(diffs) // 稳定输出,便于日志比对
		return fmt.Errorf("backup: 清单对账失败(%d 项): %s", len(diffs), strings.Join(diffs, "; "))
	}
	return nil
}

// fileSHA256 流式计算文件指纹与字节数(大库不整读进内存)。
func fileSHA256(path string) (sum string, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("backup: 打开 %s: %w", path, err)
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 4<<20)
	n, err := io.CopyBuffer(h, f, buf)
	if err != nil {
		return "", 0, fmt.Errorf("backup: 计算 sha256 %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// openReadOnly 以只读 URI(mode=ro)打开冷备:绝不改动静置归档文件,
// 也不给冷备留下 -wal/-shm 副作用(冷备常放在只读归档目录,写会直接失败)。
func openReadOnly(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("backup: 只读打开 %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil { // 立即触发连接,损坏文件在此或 integrity_check 暴露
		_ = db.Close()
		return nil, fmt.Errorf("backup: 连通冷备 %s: %w", path, err)
	}
	return db, nil
}

// integrityCheck 执行 PRAGMA integrity_check,结果必须为 "ok"。
func integrityCheck(db *sql.DB) error {
	var res string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&res); err != nil {
		return fmt.Errorf("执行 integrity_check: %w", err)
	}
	if res != "ok" {
		return fmt.Errorf("integrity_check 非 ok: %s", res)
	}
	return nil
}

// tableCounts 枚举普通表(type='table',跳过 sqlite_ 内部表与 FTS5 影子表),
// 逐表 count(*)。影子表名一律含 "_fts"(messages_fts / messages_fts_data /
// messages_fts_idx / messages_fts_docsize / messages_fts_config),一并跳过。
func tableCounts(db *sql.DB) (map[string]int64, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("backup: 枚举表: %w", err)
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, fmt.Errorf("backup: 读表名: %w", err)
		}
		if skipTable(n) {
			continue
		}
		names = append(names, n)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("backup: 遍历表: %w", err)
	}
	rows.Close()

	counts := make(map[string]int64, len(names))
	for _, n := range names {
		var c int64
		if err := db.QueryRow("SELECT COUNT(*) FROM " + quoteIdent(n)).Scan(&c); err != nil {
			return nil, fmt.Errorf("backup: 统计表 %s: %w", n, err)
		}
		counts[n] = c
	}
	return counts, nil
}

// skipTable:sqlite_ 内部表(含 sqlite_sequence)与 FTS5 影子表均不计入对账
// ——影子表行数由 FTS 引擎内部维护,不构成业务事实,纳入会对账造成噪声。
func skipTable(name string) bool {
	return strings.HasPrefix(name, "sqlite_") || strings.Contains(name, "_fts")
}

// quoteIdent 表名双引号包裹(内部双引号翻倍),杜绝标识符注入面。
func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}
