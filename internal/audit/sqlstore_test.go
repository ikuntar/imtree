// sqlstore_test.go:audit.Store 的 *sql.DB 适配(sqlStore)端到端回归。
// 真 SQLite(file:…mode=memory&cache=shared,DDL 逐字取 db/schema.sql 的
// audit_log),覆盖:写入链→链尾/链首回读→直 SQL 篡改→VerifyChain 检出 →
// 软删位语义(安全事件拒绝、非安全置位)→ 空表边界(审计 D2 清单 #7)。
// 依赖 mattn/go-sqlite3(cgo)。
package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

// auditLogDDL 逐字对齐 db/schema.sql 的 audit_log(含 UNIQUE(seq) 与
// 「deleted=0 OR is_security_event=0」硬 CHECK——DDL 层兜底绝不静默删安全事件)。
const auditLogDDL = `
CREATE TABLE audit_log (
  id              TEXT PRIMARY KEY,
  seq             INTEGER NOT NULL UNIQUE CHECK (seq >= 1),
  ts              INTEGER NOT NULL,
  actor           TEXT NOT NULL,
  action          TEXT NOT NULL,
  target          TEXT,
  detail          TEXT,
  is_security_event INTEGER NOT NULL DEFAULT 0 CHECK (is_security_event IN (0,1)),
  prev_hash       TEXT,
  entry_hash      TEXT NOT NULL,
  deleted         INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0,1)),
  CHECK (deleted = 0 OR is_security_event = 0)
)`

// newAuditSQLDB 建内存共享缓存库并建 audit_log;单连接保活(内存库随连接存续)。
func newAuditSQLDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared&_busy_timeout=5000",
		filepath.Join(t.TempDir(), "audit.db"))
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	db.SetMaxOpenConns(1) // 内存库需常驻连接;串行访问足够
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(auditLogDDL); err != nil {
		t.Fatalf("建表 audit_log: %v", err)
	}
	return db
}

// seedChain 顺序追加 n 条链接正确的审计行(seq=1..n),返回写入的 Row 供逐字段比对。
// sec 决定第 seq 行是否安全事件。EntryHash 走包内 ComputeEntryHash(生产同款)。
func seedChain(t *testing.T, st Store, n int, sec func(seq int64) bool) []Row {
	t.Helper()
	ctx := context.Background()
	var prev string
	out := make([]Row, 0, n)
	for i := 1; i <= n; i++ {
		r := Row{
			ID: fmt.Sprintf("id-%d", i), Seq: int64(i), Ts: int64(1000 + i),
			Actor: "user:1", Action: ActionAdminOp,
			Target: fmt.Sprintf("t-%d", i), Detail: fmt.Sprintf("{\"i\":%d}", i),
			IsSecurity: sec(int64(i)), PrevHash: prev,
		}
		r.EntryHash = ComputeEntryHash(r)
		prev = r.EntryHash
		if err := st.Append(ctx, r); err != nil {
			t.Fatalf("Append seq=%d: %v", i, err)
		}
		out = append(out, r)
	}
	return out
}

// TestSQLStoreChainTamperDetect 覆盖 sqlStore 全路径(审计 D2 #7)。
func TestSQLStoreChainTamperDetect(t *testing.T) {
	ctx := context.Background()
	nonsec := func(int64) bool { return false }

	// ① Append 3 条(首条 prev 空)→ Latest 回链尾;首条 prev 空。
	t.Run("Append3_LatestTailAndFirstPrevEmpty", func(t *testing.T) {
		db := newAuditSQLDB(t)
		st := NewSQLStore(db)
		rows := seedChain(t, st, 3, nonsec)

		last, ok, err := st.Latest(ctx)
		if err != nil {
			t.Fatalf("Latest: %v", err)
		}
		if !ok {
			t.Fatal("非空表 Latest 应返回 ok=true")
		}
		if last.Seq != 3 {
			t.Fatalf("链尾 seq=%d,期望 3", last.Seq)
		}
		if last.EntryHash != rows[2].EntryHash {
			t.Fatalf("链尾 entry_hash 不符: %s != %s", last.EntryHash, rows[2].EntryHash)
		}
		if last.PrevHash != rows[1].EntryHash { // 回链尾:prev 指向倒数第二行
			t.Fatalf("链尾 prev_hash 未指向上行: %s != %s", last.PrevHash, rows[1].EntryHash)
		}
		chain, err := st.Chain(ctx)
		if err != nil {
			t.Fatalf("Chain: %v", err)
		}
		if len(chain) != 3 {
			t.Fatalf("链长 %d,期望 3", len(chain))
		}
		if chain[0].PrevHash != "" {
			t.Fatalf("首条 prev_hash 应为空,得到 %q", chain[0].PrevHash)
		}
	})

	// ② Chain 升序回读逐字段比对,并 VerifyChain 通过。
	t.Run("ChainAscendingFieldRoundTrip", func(t *testing.T) {
		db := newAuditSQLDB(t)
		st := NewSQLStore(db)
		rows := seedChain(t, st, 3, nonsec)

		chain, err := st.Chain(ctx)
		if err != nil {
			t.Fatalf("Chain: %v", err)
		}
		for i, want := range rows {
			if chain[i].Seq != want.Seq {
				t.Fatalf("第 %d 行 seq 不符", i)
			}
			got := chain[i]
			if got.Ts != want.Ts || got.Actor != want.Actor || got.Action != want.Action ||
				got.Target != want.Target || got.Detail != want.Detail ||
				got.IsSecurity != want.IsSecurity || got.PrevHash != want.PrevHash ||
				got.EntryHash != want.EntryHash || got.Deleted != want.Deleted {
				t.Fatalf("第 %d 行字段不符:\n got %+v\nwant %+v", i, got, want)
			}
		}
		if res := VerifyChain(chain); !res.OK {
			t.Fatalf("未篡改链应完好,得到 %+v", res)
		}
	})

	// ③ 直 SQL 篡改中间行 entry_hash → VerifyChain 必须报失败(hash_mismatch)。
	t.Run("TamperMiddleEntryHash", func(t *testing.T) {
		db := newAuditSQLDB(t)
		st := NewSQLStore(db)
		seedChain(t, st, 3, nonsec)
		if _, err := db.ExecContext(ctx,
			`UPDATE audit_log SET entry_hash=? WHERE seq=2`, strings.Repeat("ab", 32)); err != nil {
			t.Fatalf("篡改 UPDATE: %v", err)
		}
		chain, err := st.Chain(ctx)
		if err != nil {
			t.Fatalf("Chain: %v", err)
		}
		res := VerifyChain(chain)
		if res.OK {
			t.Fatalf("改 entry_hash 应被检出,却通过: %+v", res)
		}
		if res.Reason != "hash_mismatch" || res.BrokenAtSeq != 2 {
			t.Fatalf("断链原因/位置不符: %+v", res)
		}
	})

	// ④ 篡改中间行 prev_hash → 检出(prev_mismatch)。
	t.Run("TamperMiddlePrevHash", func(t *testing.T) {
		db := newAuditSQLDB(t)
		st := NewSQLStore(db)
		seedChain(t, st, 3, nonsec)
		if _, err := db.ExecContext(ctx,
			`UPDATE audit_log SET prev_hash=? WHERE seq=2`, strings.Repeat("cd", 32)); err != nil {
			t.Fatalf("篡改 UPDATE: %v", err)
		}
		chain, err := st.Chain(ctx)
		if err != nil {
			t.Fatalf("Chain: %v", err)
		}
		res := VerifyChain(chain)
		if res.OK {
			t.Fatalf("改 prev_hash 应被检出,却通过: %+v", res)
		}
		if res.Reason != "prev_mismatch" || res.BrokenAtSeq != 2 {
			t.Fatalf("断链原因/位置不符: %+v", res)
		}
	})

	// ⑤ MarkDeleted:安全事件 → ErrNotSecurity;非安全 → deleted=1 且回读 Deleted=true。
	t.Run("MarkDeletedSecurityVsNonSecurity", func(t *testing.T) {
		db := newAuditSQLDB(t)
		st := NewSQLStore(db)
		seedChain(t, st, 3, func(seq int64) bool { return seq == 2 }) // seq2 = 安全事件

		// 安全事件:应用层直接拒(参数 isSecurity=true)。
		if err := st.MarkDeleted(ctx, 2, true); !errors.Is(err, ErrNotSecurity) {
			t.Fatalf("安全事件 MarkDeleted 应 ErrNotSecurity,得到 %v", err)
		}
		// DDL 硬 CHECK 兜底:直 SQL 给安全事件置 deleted=1 也应报错。
		if _, err := db.ExecContext(ctx, `UPDATE audit_log SET deleted=1 WHERE seq=2`); err == nil {
			t.Fatal("DDL 硬 CHECK 应拒绝给安全事件置 deleted=1")
		}
		// 非安全事件:置位成功。
		if err := st.MarkDeleted(ctx, 3, false); err != nil {
			t.Fatalf("非安全事件 MarkDeleted: %v", err)
		}
		var del int
		if err := db.QueryRowContext(ctx, `SELECT deleted FROM audit_log WHERE seq=3`).Scan(&del); err != nil {
			t.Fatalf("回读 deleted: %v", err)
		}
		if del != 1 {
			t.Fatalf("非安全事件 deleted=%d,期望 1", del)
		}
		chain, err := st.Chain(ctx)
		if err != nil {
			t.Fatalf("Chain: %v", err)
		}
		if !chain[2].Deleted {
			t.Fatal("Chain 回读 seq3 应 Deleted=true")
		}
		if chain[1].Deleted {
			t.Fatal("安全事件 seq2 不应被置删")
		}
		// 墓碑保链:软删后 VerifyChain 仍应通过(删位不删行)。
		if res := VerifyChain(chain); !res.OK {
			t.Fatalf("软删后链应完好,得到 %+v", res)
		}
	})

	// ⑥ 空表 Latest → false, nil。
	t.Run("EmptyTableLatest", func(t *testing.T) {
		db := newAuditSQLDB(t)
		st := NewSQLStore(db)
		row, ok, err := st.Latest(ctx)
		if err != nil {
			t.Fatalf("空表 Latest 应 err=nil,得到 %v", err)
		}
		if ok {
			t.Fatalf("空表 Latest 应 ok=false,得到 ok=true row=%+v", row)
		}
	})

	// ⑦ D-2: NewSQLStoreWithReader + VerifyStream(正常链与篡改链)。
	t.Run("VerifyStreamWithReader", func(t *testing.T) {
		wdb := newAuditSQLDB(t)
		st := NewSQLStoreWithReader(wdb, wdb)
		seedChain(t, st, 5, func(int64) bool { return false })

		sv, ok := st.(StreamVerifier)
		if !ok {
			t.Fatal("sqlStore 应实现 StreamVerifier")
		}
		res, err := sv.VerifyStream(ctx)
		if err != nil {
			t.Fatalf("VerifyStream: %v", err)
		}
		if !res.OK || res.Checked != 5 {
			t.Fatalf("期望 OK=true Checked=5,得到 %+v", res)
		}
		if _, err := wdb.ExecContext(ctx, `UPDATE audit_log SET target='tampered' WHERE seq=3`); err != nil {
			t.Fatal(err)
		}
		res, err = sv.VerifyStream(ctx)
		if err != nil {
			t.Fatalf("VerifyStream(tampered): %v", err)
		}
		if res.OK || res.Reason != "hash_mismatch" || res.BrokenAtSeq != 3 {
			t.Fatalf("期望在 seq=3 检出 hash_mismatch,得到 %+v", res)
		}
	})
}
