// changes_test.go:会话级 rev 变更同步(第三批需求 #2 方案 A)的数据层正反例。
//
// 钉住四条不变量:
//
//	①编辑/撤回成功 → 会话 rev +1,且被改行 rev=新代次、updated_at=变更时刻;
//	②补拉游标语义:ListChangesSince(0) 能拿到该行,用返回的新 rev 再查必得 0 行;
//	③非作者编辑 / 目标不存在 → rev 与 updated_at 一律不动(否则所有客户端白拉);
//	④新消息插入**不** change rev(新增由 seq 覆盖,两游标互不追尾)。
//
// 读库校验走 db.RawDB()/db.QueryRow 直查,绕过 store 的读路径(口径不变)。
package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

// chgConvRev 直读会话当前 rev(不存在即 Fatal)。
func chgConvRev(t *testing.T, db *DB, convID string) int64 {
	t.Helper()
	var rev int64
	if err := db.QueryRow(context.Background(),
		`SELECT rev FROM conversations WHERE id=?`, convID).Scan(&rev); err != nil {
		t.Fatalf("读会话 rev(%s): %v", convID, err)
	}
	return rev
}

// chgMsgState 直读一行的变更标记与墓碑态(可空列折叠成零值)。
type chgMsgState struct {
	Rev       int64
	UpdatedAt int64
	EditedAt  int64
	EditCount int64
	Kind      string
	Body      string
}

func chgReadMsg(t *testing.T, db *DB, convID string, seq int64) chgMsgState {
	t.Helper()
	var (
		st      chgMsgState
		updated sql.NullInt64
		edited  sql.NullInt64
		body    sql.NullString
	)
	err := db.RawDB().QueryRow(
		`SELECT rev, updated_at, edited_at, edit_count, kind, body
		   FROM messages WHERE conv_id=? AND seq=?`, convID, seq).
		Scan(&st.Rev, &updated, &edited, &st.EditCount, &st.Kind, &body)
	if err != nil {
		t.Fatalf("读消息行(%s/%d): %v", convID, seq, err)
	}
	st.UpdatedAt, st.EditedAt, st.Body = updated.Int64, edited.Int64, body.String
	return st
}

// TestEditBumpsConvRev —— 编辑:会话 rev 0→1(再编辑 →2),行 rev 跟随,
// updated_at = 该次编辑时刻。
func TestEditBumpsConvRev(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	if err := db.CreateConv(ctx, "c-e1", "p2p", "u1", []string{"u1"}, 1000); err != nil {
		t.Fatalf("建会话: %v", err)
	}
	seq, _, err := db.InsertMessage(ctx, "c-e1", "u1", "cm-1", "text", "原文", "", "", 2000)
	if err != nil {
		t.Fatalf("插消息: %v", err)
	}
	if rev := chgConvRev(t, db, "c-e1"); rev != 0 {
		t.Fatalf("插入消息不得 bump rev,期望 0 实际 %d", rev)
	}

	found, author, count, err := db.EditMessage(ctx, "c-e1", "u1", seq, "改后", "", 3000)
	if err != nil || !found || !author || count != 1 {
		t.Fatalf("作者编辑应 (true,true,1): (%v,%v,%d) err=%v", found, author, count, err)
	}
	if rev := chgConvRev(t, db, "c-e1"); rev != 1 {
		t.Fatalf("编辑后会话 rev 应 0→1,实际 %d", rev)
	}
	st := chgReadMsg(t, db, "c-e1", seq)
	if st.Rev != 1 {
		t.Fatalf("行 rev 应 1(与本次变更代次一致),实际 %d", st.Rev)
	}
	if st.UpdatedAt != 3000 || st.EditedAt != 3000 {
		t.Fatalf("updated_at/edited_at 应为 3000/3000,实际 %d/%d", st.UpdatedAt, st.EditedAt)
	}
	if st.Body != "改后" || st.EditCount != 1 {
		t.Fatalf("body/edit_count 应「改后」/1,实际 %q/%d", st.Body, st.EditCount)
	}

	// 二次编辑:会话 rev → 2,行 rev → 2,updated_at 跟到最新一次。
	if _, _, _, err := db.EditMessage(ctx, "c-e1", "u1", seq, "再改", "", 4000); err != nil {
		t.Fatalf("二次编辑: %v", err)
	}
	if rev := chgConvRev(t, db, "c-e1"); rev != 2 {
		t.Fatalf("二次编辑后会话 rev 应 2,实际 %d", rev)
	}
	st = chgReadMsg(t, db, "c-e1", seq)
	if st.Rev != 2 || st.UpdatedAt != 4000 || st.EditCount != 2 || st.Body != "再改" {
		t.Fatalf("二次编辑后行状态应 rev=2/upd=4000/count=2/body=再改,实际 %+v", st)
	}
}

// TestRevokeBumpsConvRevAndTombstones —— 撤回:kind='revoke'、body 清空、
// rev 递增、updated_at=撤回时刻;重复撤回幂等且**不再** bump。
func TestRevokeBumpsConvRevAndTombstones(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	if err := db.CreateConv(ctx, "c-r1", "p2p", "u1", []string{"u1"}, 1000); err != nil {
		t.Fatalf("建会话: %v", err)
	}
	seq, _, err := db.InsertMessage(ctx, "c-r1", "u1", "cm-1", "text", "要撤的话", "", "", 2000)
	if err != nil {
		t.Fatalf("插消息: %v", err)
	}
	if err := db.RevokeMessage(ctx, "c-r1", seq, 5000); err != nil {
		t.Fatalf("撤回: %v", err)
	}
	if rev := chgConvRev(t, db, "c-r1"); rev != 1 {
		t.Fatalf("撤回后会话 rev 应 1,实际 %d", rev)
	}
	st := chgReadMsg(t, db, "c-r1", seq)
	if st.Kind != "revoke" {
		t.Fatalf("kind 应 revoke,实际 %q", st.Kind)
	}
	if st.Body != "" {
		t.Fatalf("墓碑 body 应清空,实际 %q", st.Body)
	}
	if st.Rev != 1 || st.UpdatedAt != 5000 {
		t.Fatalf("行 rev/updated_at 应 1/5000,实际 %d/%d", st.Rev, st.UpdatedAt)
	}
	if st.EditedAt != 0 {
		t.Fatalf("撤回不该写 edited_at(它只记编辑),实际 %d", st.EditedAt)
	}

	// 幂等:重复撤回直接 return nil,不制造虚假变更。
	if err := db.RevokeMessage(ctx, "c-r1", seq, 6000); err != nil {
		t.Fatalf("重复撤回应 nil: %v", err)
	}
	if rev := chgConvRev(t, db, "c-r1"); rev != 1 {
		t.Fatalf("重复撤回不得 bump rev,实际 %d", rev)
	}
	if st := chgReadMsg(t, db, "c-r1", seq); st.UpdatedAt != 5000 || st.Rev != 1 {
		t.Fatalf("重复撤回不得改动行标记,实际 rev=%d upd=%d", st.Rev, st.UpdatedAt)
	}
}

// TestListChangesSinceCursor —— 游标语义:sinceRev=0 返回全部变更行(按 rev 升序),
// 用返回的 convRev 再查必得 0 行;limit 生效且返回的 convRev 不随页变化。
func TestListChangesSinceCursor(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	if err := db.CreateConv(ctx, "c-l1", "p2p", "u1", []string{"u1"}, 1000); err != nil {
		t.Fatalf("建会话: %v", err)
	}
	seq1, _, err := db.InsertMessage(ctx, "c-l1", "u1", "cm-1", "text", "一", "", "", 2000)
	if err != nil {
		t.Fatalf("插消息 1: %v", err)
	}
	seq2, _, err := db.InsertMessage(ctx, "c-l1", "u1", "cm-2", "text", "二", "", "", 2100)
	if err != nil {
		t.Fatalf("插消息 2: %v", err)
	}
	// 未变更的新消息不得出现在变更流里
	rows, convRev, err := db.ListChangesSince(ctx, "c-l1", 0, 0)
	if err != nil {
		t.Fatalf("ListChangesSince(0): %v", err)
	}
	if len(rows) != 0 || convRev != 0 {
		t.Fatalf("零变更时应 0 行 + convRev=0,实际 %d 行 convRev=%d", len(rows), convRev)
	}

	if _, _, _, err := db.EditMessage(ctx, "c-l1", "u1", seq1, "一改", "", 3000); err != nil {
		t.Fatalf("编辑: %v", err)
	}
	if err := db.RevokeMessage(ctx, "c-l1", seq2, 3100); err != nil {
		t.Fatalf("撤回: %v", err)
	}

	rows, convRev, err = db.ListChangesSince(ctx, "c-l1", 0, 0)
	if err != nil {
		t.Fatalf("ListChangesSince 全量: %v", err)
	}
	if convRev != 2 {
		t.Fatalf("convRev 应 2,实际 %d", convRev)
	}
	if len(rows) != 2 {
		t.Fatalf("应 2 行变更,实际 %d: %+v", len(rows), rows)
	}
	// rev 升序:先编辑(rev=1, seq1)后撤回(rev=2, seq2)
	if rows[0].Seq != seq1 || rows[0].Rev != 1 || rows[0].Kind != "text" || rows[0].Body != "一改" {
		t.Fatalf("第 1 行应是 seq1 的编辑结果,实际 %+v", rows[0])
	}
	if rows[0].EditedAt != 3000 || rows[0].UpdatedAt != 3000 {
		t.Fatalf("第 1 行 edited_at/updated_at 应 3000/3000,实际 %d/%d",
			rows[0].EditedAt, rows[0].UpdatedAt)
	}
	if rows[0].SenderID != "u1" || rows[0].ClientMsgID != "cm-1" || rows[0].EditCount != 1 {
		t.Fatalf("第 1 行 sender/client_msg_id/edit_count 不符: %+v", rows[0])
	}
	if rows[1].Seq != seq2 || rows[1].Rev != 2 || rows[1].Kind != "revoke" || rows[1].Body != "" {
		t.Fatalf("第 2 行应是 seq2 的墓碑,实际 %+v", rows[1])
	}
	if rows[1].UpdatedAt != 3100 {
		t.Fatalf("第 2 行 updated_at 应 3100,实际 %d", rows[1].UpdatedAt)
	}

	// 游标推进:用返回的 convRev 再查 → 0 行,但 convRev 仍返回当前值
	rows, convRev2, err := db.ListChangesSince(ctx, "c-l1", convRev, 0)
	if err != nil {
		t.Fatalf("ListChangesSince(游标后): %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("游标追上后应 0 行,实际 %d", len(rows))
	}
	if convRev2 != 2 {
		t.Fatalf("空页也要返回当前 rev=2,实际 %d", convRev2)
	}

	// 中间游标:sinceRev=1 只回撤回那行
	rows, _, err = db.ListChangesSince(ctx, "c-l1", 1, 0)
	if err != nil {
		t.Fatalf("ListChangesSince(1): %v", err)
	}
	if len(rows) != 1 || rows[0].Seq != seq2 {
		t.Fatalf("sinceRev=1 应只回 seq2,实际 %+v", rows)
	}

	// limit 生效:limit=1 只回最老一条,convRev 不受页长影响
	rows, convRev, err = db.ListChangesSince(ctx, "c-l1", 0, 1)
	if err != nil {
		t.Fatalf("ListChangesSince(limit=1): %v", err)
	}
	if len(rows) != 1 || rows[0].Seq != seq1 || convRev != 2 {
		t.Fatalf("limit=1 应回 1 行(seq1)+convRev=2,实际 %+v convRev=%d", rows, convRev)
	}
}

// TestListChangesSinceMissingConv —— 会话不存在 → ErrNotFound(不返回空页伪装成功)。
func TestListChangesSinceMissingConv(t *testing.T) {
	db := newTestDB(t)
	if _, _, err := db.ListChangesSince(context.Background(), "no-such-conv", 0, 10); !errors.Is(err, ErrNotFound) {
		t.Fatalf("会话不存在应 ErrNotFound,实际 %v", err)
	}
}

// chgSeedUser 补一个用户行(FK 要求;newTestDB 只种子 u1)。自带定义,不依赖
// 其他测试文件的辅助函数(测试文件之间少一条隐式耦合)。
func chgSeedUser(t *testing.T, db *DB, id string) {
	t.Helper()
	if _, err := db.ExecRaw(context.Background(),
		`INSERT OR IGNORE INTO users(id,name,pass_hash,created_at) VALUES(?,?,?,?)`,
		id, id, "x", 1000); err != nil {
		t.Fatalf("seed user %s: %v", id, err)
	}
}

// TestNonAuthorEditKeepsRev —— 非作者编辑不得碰 rev / updated_at(反例:
// 若误 bump,所有客户端会为一次被拒的操作白拉)。
func TestNonAuthorEditKeepsRev(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	chgSeedUser(t, db, "u2")
	if err := db.CreateConv(ctx, "c-n1", "p2p", "u1", []string{"u1", "u2"}, 1000); err != nil {
		t.Fatalf("建会话: %v", err)
	}
	seq, _, err := db.InsertMessage(ctx, "c-n1", "u1", "cm-1", "text", "原文", "", "", 2000)
	if err != nil {
		t.Fatalf("插消息: %v", err)
	}

	found, author, count, err := db.EditMessage(ctx, "c-n1", "u2", seq, "被篡改", "", 3000)
	if err != nil || !found || author || count != 0 {
		t.Fatalf("非作者应 (true,false,0),实际 (%v,%v,%d) err=%v", found, author, count, err)
	}
	if rev := chgConvRev(t, db, "c-n1"); rev != 0 {
		t.Fatalf("非作者编辑不得 bump rev,实际 %d", rev)
	}
	st := chgReadMsg(t, db, "c-n1", seq)
	if st.Rev != 0 || st.UpdatedAt != 0 || st.Body != "原文" || st.EditCount != 0 {
		t.Fatalf("非作者编辑必须零副作用,实际 %+v", st)
	}

	// 目标不存在同样零副作用(rev 不动)
	if _, _, _, err := db.EditMessage(ctx, "c-n1", "u1", 99, "x", "", 4000); err != nil {
		t.Fatalf("目标不存在不应报错: %v", err)
	}
	if rev := chgConvRev(t, db, "c-n1"); rev != 0 {
		t.Fatalf("目标不存在不得 bump rev,实际 %d", rev)
	}
}

// TestInsertMessageKeepsRev —— 新消息插入不改变 rev(新增由 seq 覆盖),
// 变更流对此保持静默;插入后再编辑才产生第一条变更。
func TestInsertMessageKeepsRev(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	if err := db.CreateConv(ctx, "c-i1", "p2p", "u1", []string{"u1"}, 1000); err != nil {
		t.Fatalf("建会话: %v", err)
	}
	var last int64
	for i, cm := range []string{"cm-1", "cm-2", "cm-3"} {
		seq, dup, err := db.InsertMessage(ctx, "c-i1", "u1", cm, "text", "内容", "", "", int64(2000+i))
		if err != nil || dup {
			t.Fatalf("插消息 %s: seq=%d dup=%v err=%v", cm, seq, dup, err)
		}
		last = seq
	}
	if rev := chgConvRev(t, db, "c-i1"); rev != 0 {
		t.Fatalf("3 条新消息不得 bump rev,实际 %d", rev)
	}
	rows, convRev, err := db.ListChangesSince(ctx, "c-i1", 0, 0)
	if err != nil {
		t.Fatalf("ListChangesSince: %v", err)
	}
	if len(rows) != 0 || convRev != 0 {
		t.Fatalf("新消息不入变更流,实际 %d 行 convRev=%d", len(rows), convRev)
	}

	// 编辑最后一条 → 恰好一条变更
	if _, _, _, err := db.EditMessage(ctx, "c-i1", "u1", last, "改", "", 9000); err != nil {
		t.Fatalf("编辑: %v", err)
	}
	rows, convRev, err = db.ListChangesSince(ctx, "c-i1", 0, 0)
	if err != nil || len(rows) != 1 || convRev != 1 || rows[0].Seq != last {
		t.Fatalf("编辑后应 1 行(seq=%d)+convRev=1,实际 %+v convRev=%d err=%v",
			last, rows, convRev, err)
	}
}

// TestMigrateChangeRevLegacyDB —— 存量库(建库早于本批需求,无 rev/updated_at)
// 补列:三列到位、存量行语义 = 从未变更(rev=0 / updated_at NULL,**不回填**)、
// 重复执行幂等(ALTER 走 tableHasColumn 探测)。
//
// 用独立临时库模拟旧 schema,不靠 DROP COLUMN(SQLite 版本差异大)。
func TestMigrateChangeRevLegacyDB(t *testing.T) {
	registerDriver()
	dsn := "file:" + filepath.Join(t.TempDir(), "legacy.db") + "?_foreign_keys=on"
	w, err := sql.Open(driverName, dsn)
	if err != nil {
		t.Fatalf("打开旧库: %v", err)
	}
	defer func() { _ = w.Close() }()

	for _, s := range []string{
		`CREATE TABLE conversations (
		   id TEXT PRIMARY KEY, type TEXT NOT NULL, seq INTEGER NOT NULL DEFAULT 0,
		   name TEXT, created_by TEXT, created_at INTEGER NOT NULL)`,
		`CREATE TABLE messages (
		   conv_id TEXT NOT NULL, seq INTEGER NOT NULL, sender_id TEXT, client_msg_id TEXT,
		   kind TEXT NOT NULL DEFAULT 'text', body TEXT, attachments TEXT, head TEXT,
		   edited_at INTEGER, edit_count INTEGER NOT NULL DEFAULT 0,
		   created_at INTEGER NOT NULL, PRIMARY KEY (conv_id, seq))`,
		`INSERT INTO conversations(id,type,seq,created_at) VALUES('c1','p2p',2,1000)`,
		`INSERT INTO messages(conv_id,seq,sender_id,body,created_at) VALUES('c1',1,'u1','旧消息',1000)`,
	} {
		if _, err := w.Exec(s); err != nil {
			t.Fatalf("造旧库语句失败(%s): %v", s, err)
		}
	}

	// 跑两遍:第二遍必须是幂等空操作(否则 ALTER 会报 duplicate column)。
	for i := 0; i < 2; i++ {
		if err := migrateChangeRev(w); err != nil {
			t.Fatalf("第 %d 次迁移: %v", i+1, err)
		}
	}

	for _, c := range []struct{ table, column string }{
		{"conversations", "rev"}, {"messages", "rev"}, {"messages", "updated_at"},
	} {
		has, err := tableHasColumn(w, c.table, c.column)
		if err != nil || !has {
			t.Fatalf("迁移后 %s.%s 应存在: has=%v err=%v", c.table, c.column, has, err)
		}
	}
	var (
		rev  int64
		upd  sql.NullInt64
		body string
	)
	if err := w.QueryRow(`SELECT rev, updated_at, body FROM messages WHERE conv_id='c1' AND seq=1`).
		Scan(&rev, &upd, &body); err != nil {
		t.Fatalf("读迁移后的旧行: %v", err)
	}
	if rev != 0 || upd.Valid || body != "旧消息" {
		t.Fatalf("存量行应 rev=0/updated_at NULL/正文原样,实际 rev=%d upd.Valid=%v body=%q",
			rev, upd.Valid, body)
	}
	var convRev int64
	if err := w.QueryRow(`SELECT rev FROM conversations WHERE id='c1'`).Scan(&convRev); err != nil || convRev != 0 {
		t.Fatalf("存量会话 rev 应 0,实际 %d err=%v", convRev, err)
	}
	var idx int
	if err := w.QueryRow(`SELECT COUNT(*) FROM sqlite_master
		WHERE type='index' AND name='ix_messages_rev'`).Scan(&idx); err != nil || idx != 1 {
		t.Fatalf("ix_messages_rev 应已建,实际 count=%d err=%v", idx, err)
	}
}

// TestConvRevsAndListConvsRev —— 列表拼接面:ConvRevs 批量取 rev(缺失 id 跳过、
// 空入参返回空 map),ListConvs 的 Rev 与 members/members_read 共存不破。
func TestConvRevsAndListConvsRev(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	if err := db.CreateConv(ctx, "g1", "grp", "u1", []string{"u1"}, 1000); err != nil {
		t.Fatalf("建 g1: %v", err)
	}
	if err := db.CreateConv(ctx, "g2", "grp", "u1", []string{"u1"}, 1100); err != nil {
		t.Fatalf("建 g2: %v", err)
	}
	seq, _, err := db.InsertMessage(ctx, "g1", "u1", "cm-1", "text", "原文", "", "", 2000)
	if err != nil {
		t.Fatalf("插消息: %v", err)
	}
	if _, _, _, err := db.EditMessage(ctx, "g1", "u1", seq, "改后", "", 3000); err != nil {
		t.Fatalf("编辑: %v", err)
	}

	revs, err := db.ConvRevs(ctx, []string{"g1", "g2", "no-such"})
	if err != nil {
		t.Fatalf("ConvRevs: %v", err)
	}
	if len(revs) != 2 || revs["g1"] != 1 || revs["g2"] != 0 {
		t.Fatalf("ConvRevs 应 {g1:1,g2:0}(缺失 id 跳过),实际 %v", revs)
	}
	empty, err := db.ConvRevs(ctx, nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("空入参应空 map,实际 %v err=%v", empty, err)
	}

	cs, _, err := db.ListConvs(ctx, "u1", 10, 0)
	if err != nil {
		t.Fatalf("ListConvs: %v", err)
	}
	byID := map[string]ConvSummary{}
	for _, c := range cs {
		byID[c.ConvID] = c
	}
	if byID["g1"].Rev != 1 || byID["g2"].Rev != 0 {
		t.Fatalf("ListConvs Rev 应 g1=1/g2=0,实际 g1=%d g2=%d",
			byID["g1"].Rev, byID["g2"].Rev)
	}
	// 加列后 members 拼装不许破(批量查询 + membersByConv 路径)
	if len(byID["g1"].Members) != 1 || byID["g1"].Members[0] != "u1" {
		t.Fatalf("g1 members 应 [u1],实际 %v", byID["g1"].Members)
	}
	if byID["g1"].MembersRead["u1"] != 0 || byID["g1"].MaxSeq != 1 {
		t.Fatalf("g1 members_read/max_seq 不符: %+v", byID["g1"])
	}
}
