// edges_test.go —— store 边角语义补测(审计小项「store 边角补测」):
// ①InTx 失败不泄事务(回滚 + 写队列仍可用);②AttachFilesToMessage 的 30 天
// 幂等窗边界(InsertMessage 侧已有 store_test.go:128 覆盖);③RevokeMessage 对
// 不存在 seq 的行为;④MemberIDs 空会话的返回形状。
// 一律以**实现真实语义**为断言目标(不为对齐措辞而改语义)。
package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

// insertReadyFile 插入一个 ready 状态的合法文件行(owner=u1,ref_count=0)。
func insertReadyFile(t *testing.T, db *DB, id string, now int64) {
	t.Helper()
	err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		_, e := tx.Exec(
			`INSERT INTO files(id,owner_id,name,size,sha256,path,status,initiated_at,completed_at,ref_count,created_at)
			 VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			id, "u1", id, 10, "sha-"+id, "blobs/"+id, "ready", now, now, 0, now)
		return e
	})
	if err != nil {
		t.Fatalf("insert ready file %s: %v", id, err)
	}
}

// TestInTxErrorRollsBackAndKeepsWriterUsable —— 事务闭包返回 error 时:
// ①整体回滚(行不落库、conversations.seq 不推进,§4.1「分配失败不消耗号」);
// ②写队列/writer 未被占用或泄漏,后续 InTx 立即可用(不泄事务 = 不开悬空事务)。
//
// 注:fn 内**真 panic** 不入测。fn 在唯一 writer goroutine 内执行(runTx),
// 未捕获 panic 会直接终止进程,进程内无法断言;纵深防御由 goroutine 入口
// recover 承接(api 的 writeLoop/heartbeatLoop、noded 的泵),store 的 writeLoop
// 不在本小项范围。此处测「失败路径必回滚且不泄事务」这一可断言语义。
func TestInTxErrorRollsBackAndKeepsWriterUsable(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	sentinel := errors.New("boom")

	err := db.InTx(ctx, func(tx *sql.Tx) error {
		if _, e := tx.Exec(`UPDATE conversations SET seq = seq + 1 WHERE id='c1'`); e != nil {
			return e
		}
		if _, e := tx.Exec(`INSERT INTO messages(conv_id,seq,sender_id,kind,created_at)
			VALUES('c1',1,'u1','text',1)`); e != nil {
			return e
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("InTx 应原样返回闭包 error,实际 %v", err)
	}

	var cnt, seq int64
	if e := db.reader.QueryRow(`SELECT COUNT(*) FROM messages WHERE conv_id='c1'`).Scan(&cnt); e != nil {
		t.Fatal(e)
	}
	if e := db.reader.QueryRow(`SELECT seq FROM conversations WHERE id='c1'`).Scan(&seq); e != nil {
		t.Fatal(e)
	}
	if cnt != 0 || seq != 0 {
		t.Fatalf("回滚不彻底:行数=%d conv.seq=%d(应各为 0)", cnt, seq)
	}

	// 写队列未被毒化/占用:紧接着的事务必须成功且能取到 seq=1(号未被前次消耗)。
	got, dup, e := db.InsertMessage(ctx, "c1", "u1", "cm-after", "text", "ok", "", "", 1)
	if e != nil || dup || got != 1 {
		t.Fatalf("回滚后写队列应可用:seq=%d dup=%v err=%v", got, dup, e)
	}
}

// TestAttachFilesToMessageIdempotentWindow30d —— 挂接路径的幂等窗边界与
// InsertMessage 同口径(msg.CreatedAt-30d 为下界,>= 命中):
// ①窗内(恰 30 天)同 cmid → AttachDuplicate,回原 seq,不重复挂接(ref_count 不变);
// ②窗口外(31 天)同 cmid → 视为新消息(新 seq、新行,AttachOK)。
func TestAttachFilesToMessageIdempotentWindow30d(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	const day = int64(24 * 3600)
	t0 := int64(1_700_000_000)

	insertReadyFile(t, db, "f1", t0)
	insertReadyFile(t, db, "f2", t0)

	draft := func(cmid string, at int64) *MessageDraft {
		return &MessageDraft{
			ConvID: "c1", SenderID: "u1", ClientMsgID: cmid,
			Kind: "file", Body: "hi", Attachments: `[{"file_id":"f1"}]`, CreatedAt: at,
		}
	}

	// ① 首发:t0,挂接 f1。
	seq1, res1, err := db.AttachFilesToMessage(ctx, draft("cm-att", t0), []string{"f1"})
	if err != nil || res1 != AttachOK || seq1 != 1 {
		t.Fatalf("首发挂接:seq=%d res=%v err=%v", seq1, res1, err)
	}
	if s, ref := fileState(t, db, "f1"); s != "linked" || ref != 1 {
		t.Fatalf("f1 首发后 status=%s ref_count=%d(应 linked/1)", s, ref)
	}

	// ② 边界(恰 30 天)同 cmid:AttachDuplicate,零副作用。
	seqB, resB, err := db.AttachFilesToMessage(ctx, draft("cm-att", t0+30*day), []string{"f1"})
	if err != nil || resB != AttachDuplicate || seqB != seq1 {
		t.Fatalf("边界(30 天)应命中幂等:seq=%d res=%v err=%v(期望 seq=%d AttachDuplicate)",
			seqB, resB, err, seq1)
	}
	if s, ref := fileState(t, db, "f1"); s != "linked" || ref != 1 {
		t.Fatalf("幂等命中不得重复挂接:f1 status=%s ref_count=%d(应 linked/1)", s, ref)
	}

	// ③ 超窗(31 天)同 cmid:新消息、新 seq,挂接另一文件 f2。
	d2 := draft("cm-att", t0+31*day)
	d2.Attachments = `[{"file_id":"f2"}]`
	seq3, res3, err := db.AttachFilesToMessage(ctx, d2, []string{"f2"})
	if err != nil || res3 != AttachOK || seq3 != seq1+1 {
		t.Fatalf("超窗应为新消息:seq=%d res=%v err=%v(期望 seq=%d AttachOK)", seq3, res3, err, seq1+1)
	}
	if s, ref := fileState(t, db, "f2"); s != "linked" || ref != 1 {
		t.Fatalf("f2 超窗挂接后 status=%s ref_count=%d(应 linked/1)", s, ref)
	}

	// ④ 两行并存(cmid 相同、seq 不同),conv.seq 只推进到 2。
	var rows, cur int64
	if e := db.reader.QueryRow(`SELECT COUNT(*) FROM messages WHERE conv_id='c1' AND client_msg_id='cm-att'`).Scan(&rows); e != nil {
		t.Fatal(e)
	}
	if e := db.reader.QueryRow(`SELECT seq FROM conversations WHERE id='c1'`).Scan(&cur); e != nil {
		t.Fatal(e)
	}
	if rows != 2 || cur != 2 {
		t.Fatalf("超窗应留两行且 seq=2:行数=%d conv.seq=%d", rows, cur)
	}
}

// fileState 读文件行的 (status, ref_count) 供断言。
func fileState(t *testing.T, db *DB, id string) (string, int64) {
	t.Helper()
	var status string
	var ref int64
	if err := db.reader.QueryRow(`SELECT status, ref_count FROM files WHERE id=?`, id).
		Scan(&status, &ref); err != nil {
		t.Fatalf("读文件 %s 状态: %v", id, err)
	}
	return status, ref
}

// TestRevokeMessageMissingSeq —— 撤回不存在的 seq:返回 ErrNotFound(不静默成功),
// 且零副作用(不建墓碑行、conversations.seq 不变;墓碑只能原地改写既有行)。
func TestRevokeMessageMissingSeq(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	seq, _, err := db.InsertMessage(ctx, "c1", "u1", "cm-r", "text", "留着", "", "", 100)
	if err != nil {
		t.Fatalf("准备消息: %v", err)
	}
	if seq != 1 {
		t.Fatalf("准备消息 seq=%d(期望 1)", seq)
	}

	if err := db.RevokeMessage(ctx, "c1", 42, 200); !errors.Is(err, ErrNotFound) {
		t.Fatalf("撤回不存在 seq 期望 ErrNotFound,实际 %v", err)
	}
	if err := db.RevokeMessage(ctx, "no-such-conv", 1, 200); !errors.Is(err, ErrNotFound) {
		t.Fatalf("撤回不存在会话期望 ErrNotFound,实际 %v", err)
	}

	var cnt, cur int64
	if e := db.reader.QueryRow(`SELECT COUNT(*) FROM messages WHERE conv_id='c1'`).Scan(&cnt); e != nil {
		t.Fatal(e)
	}
	if e := db.reader.QueryRow(`SELECT seq FROM conversations WHERE id='c1'`).Scan(&cur); e != nil {
		t.Fatal(e)
	}
	if cnt != 1 || cur != 1 {
		t.Fatalf("撤回未命中不得有副作用:行数=%d conv.seq=%d(应各为 1)", cnt, cur)
	}
	// 原消息保持原样(未被误墓碑化)。
	var kind, body string
	if e := db.reader.QueryRow(`SELECT kind, body FROM messages WHERE conv_id='c1' AND seq=1`).
		Scan(&kind, &body); e != nil {
		t.Fatal(e)
	}
	if kind != "text" || body != "留着" {
		t.Fatalf("未命中撤回改动了原行:kind=%s body=%q", kind, body)
	}
}

// TestMemberIDsEmptyConv —— 空会话(无成员行)返回**空**切片且 err=nil:
// 当前实现返回 nil 切片(len=0),对调用方语义等价(`len()` 判空/range 安全),
// 序列化层自带 nil→[]/null 处理,故此处只钉「空 + 无错」而不钉 non-nil 身份。
func TestMemberIDsEmptyConv(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	ids, err := db.MemberIDs(ctx, "c1") // 种子会话无成员行
	if err != nil {
		t.Fatalf("MemberIDs(空会话): %v", err)
	}
	if len(ids) != 0 {
		t.Fatalf("空会话应返回空集合,实际 %v", ids)
	}

	// 不存在的会话同样「空 + 无错」(查询语义,不报 ErrNotFound)。
	missing, err := db.MemberIDs(ctx, "no-such-conv")
	if err != nil {
		t.Fatalf("MemberIDs(不存在会话): %v", err)
	}
	if len(missing) != 0 {
		t.Fatalf("不存在会话应返回空集合,实际 %v", missing)
	}

	// 有成员时会正常返回裸 user_id(对照,防实现退化为恒空)。
	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO conversation_members(conv_id,user_id,role,last_read_seq,joined_at)
			VALUES('c1','u1','owner',0,1)`)
		return e
	}); err != nil {
		t.Fatalf("插入成员: %v", err)
	}
	got, err := db.MemberIDs(ctx, "c1")
	if err != nil || len(got) != 1 || got[0] != "u1" {
		t.Fatalf("有成员时应返回 [u1]:got=%v err=%v", got, err)
	}
}
