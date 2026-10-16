// store 包测试:①并发 seq 唯一(PROTOCOL §4.1/TV-04);②client_msg_id 幂等
// (§4.2/TV-01);③事务回滚不耗号(§4.1「分配失败不消耗号」);④文件挂接同事务
// (Q13,ready→linked∧INSERT 原子);⑤挂接失败回滚不留孤儿消息。
// 依赖 mattn/go-sqlite3(cgo),由主会话本地 `go test ./internal/store/` 执行。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"imtree/internal/config"
)

// newTestDB 建临时库:SchemaDir 指仓库 db/(测试工作目录=包目录,P1 无迁移器)。
func newTestDB(t *testing.T) *DB {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	abs, err := filepath.Abs(filepath.Join("..", "..", "db"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.SchemaDir = abs

	db, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	// 种子:1 个会话 + 1 个用户(FK 要求,schema 约定 6:foreign_keys=ON)
	mustSeed(t, db)
	return db
}

func mustSeed(t *testing.T, db *DB) {
	t.Helper()
	err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO users(id,name,pass_hash,created_at)
			VALUES('u1','alice','x',?)`, time.Now().Unix()); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO conversations(id,type,created_by,created_at)
			VALUES('c1','p2p','u1',?)`, time.Now().Unix())
		return err
	})
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
}

// TestConcurrentSeqUnique —— TV-04「并发 seq 唯一」:N 个 goroutine 并发
// InsertMessage,单写队列串行化后 seq 必须恰为 1..N 无重复无跳号(§4.1)。
func TestConcurrentSeqUnique(t *testing.T) {
	db := newTestDB(t)
	const N = 64

	var wg sync.WaitGroup
	seqs := make([]int64, N)
	errs := make([]error, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			seq, _, err := db.InsertMessage(context.Background(),
				"c1", "u1", fmt.Sprintf("cm-%d", i), "text",
				fmt.Sprintf("hello %d", i), "", "", time.Now().Unix())
			seqs[i], errs[i] = seq, err
		}(i)
	}
	wg.Wait()

	seen := map[int64]bool{}
	for i, err := range errs {
		if err != nil {
			t.Fatalf("并发插入 %d: %v", i, err)
		}
		if seen[seqs[i]] {
			t.Fatalf("seq 重复:%d(两条消息 %v)——单写串行化失效", seqs[i], seqs)
		}
		seen[seqs[i]] = true
	}
	for s := int64(1); s <= N; s++ {
		if !seen[s] {
			t.Fatalf("seq 跳号:缺 %d(§4.1 不允许跳号)", s)
		}
	}
}

// TestClientMsgIDIdempotent —— TV-01:同 conv 重发同 client_msg_id,
// 第二次不新增行、返回原 seq、duplicate=true(§4.2)。
func TestClientMsgIDIdempotent(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	seq1, dup1, err := db.InsertMessage(ctx, "c1", "u1", "cm-dup", "text", "第一次", "", "", 1)
	if err != nil || dup1 || seq1 != 1 {
		t.Fatalf("首次插入: seq=%d dup=%v err=%v", seq1, dup1, err)
	}
	seq2, dup2, err := db.InsertMessage(ctx, "c1", "u1", "cm-dup", "text", "重发", "", "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if !dup2 || seq2 != seq1 {
		t.Fatalf("幂等失败:期望重复命中返回原 seq %d,实际 seq=%d dup=%v", seq1, seq2, dup2)
	}

	// 库中只应有 1 行,会话 seq 只推进到 1(重发不占号)
	var cnt int64
	var cur int64
	if err := db.reader.QueryRow(`SELECT COUNT(*) FROM messages WHERE conv_id='c1'`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if err := db.reader.QueryRow(`SELECT seq FROM conversations WHERE id='c1'`).Scan(&cur); err != nil {
		t.Fatal(err)
	}
	if cnt != 1 || cur != 1 {
		t.Fatalf("重发产生副作用:行数=%d conv.seq=%d(应各为 1)", cnt, cur)
	}
}

// TestRollbackDoesNotConsumeSeq —— §4.1「分配失败(事务回滚)不消耗号」:
// fn 报错→回滚→conv.seq 回退;下一次成功插入拿到的 seq 紧接上一个成功值。
func TestRollbackDoesNotConsumeSeq(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	seq1, _, err := db.InsertMessage(ctx, "c1", "u1", "cm-a", "text", "a", "", "", 1)
	if err != nil || seq1 != 1 {
		t.Fatalf("seq1=%d err=%v", seq1, err)
	}

	// 人为在 seq 递增后制造失败(会话不存在路径:直接对不存在的 conv 插入)
	_, _, err = db.InsertMessage(ctx, "no-such-conv", "u1", "cm-x", "text", "x", "", "", 2)
	if err == nil {
		t.Fatal("期望插入失败(会话不存在)")
	}

	// 关键断言:c1 的 seq 未因另一事务回滚被跳过——下一条仍是 2
	seq2, _, err := db.InsertMessage(ctx, "c1", "u1", "cm-b", "text", "b", "", "", 3)
	if err != nil || seq2 != 2 {
		t.Fatalf("回滚消耗了号:期望 seq=2,实际 seq=%d err=%v", seq2, err)
	}

	// 同事务内失败:fn 主动报错,递增的 seq 整体作废
	e := db.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE conversations SET seq=seq+1 WHERE id='c1'`); err != nil {
			return err
		}
		return errors.New("boom")
	})
	if e == nil {
		t.Fatal("期望事务错误")
	}
	var cur int64
	if err := db.reader.QueryRow(`SELECT seq FROM conversations WHERE id='c1'`).Scan(&cur); err != nil {
		t.Fatal(err)
	}
	if cur != 2 {
		t.Fatalf("回滚未还原 conv.seq:期望 2,实际 %d(§4.1 不耗号)", cur)
	}
}

// TestAttachFileSameTransaction —— Q13「ready→linked 置位与 messages INSERT
// 同一事务」:成功路径两效果同现;文件非 ready 时消息行也不得存在(原子性)。
func TestAttachFileSameTransaction(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	// 挂一个 ready 文件
	seedReady := func(t *testing.T, id string) {
		t.Helper()
		err := db.InTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.Exec(`INSERT INTO files(id,owner_id,name,size,sha256,path,status,initiated_at,completed_at,created_at)
				VALUES(?,'u1',?,?, 'deadbeef','blobs/','ready',?,?,?)`,
				id, id, 10, 100, 100, 100)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	seedReady(t, "f1")
	seq, _, err := db.AttachFileToMessage(ctx, "f1", &MessageDraft{
		ConvID: "c1", SenderID: "u1", ClientMsgID: "cm-f1", Kind: "file",
		Body: "", Attachments: `[{"file_id":"f1","kind":"file","name":"f1","mime":"application/octet-stream","size":10}]`,
		CreatedAt: 200,
	})
	if err != nil || seq != 1 {
		t.Fatalf("挂接失败: seq=%d err=%v", seq, err)
	}
	var status string
	var ref int
	if err := db.reader.QueryRow(`SELECT status, ref_count FROM files WHERE id='f1'`).Scan(&status, &ref); err != nil {
		t.Fatal(err)
	}
	if status != "linked" || ref != 1 {
		t.Fatalf("挂接后 status=%s ref=%d(期望 linked/1,Q13)", status, ref)
	}

	// 失败路径:非 ready 文件 → ErrNotFound,且 messages 行数不变(同事务回滚)
	seedReady(t, "f2")
	if err := db.InTx(ctx, func(tx *sql.Tx) error { // 把 f2 退回 uploading,模拟不可挂
		_, e := tx.Exec(`UPDATE files SET status='uploading' WHERE id='f2'`)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	_, _, err = db.AttachFileToMessage(ctx, "f2", &MessageDraft{
		ConvID: "c1", SenderID: "u1", ClientMsgID: "cm-f2", Kind: "file", CreatedAt: 300,
	})
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("非 ready 文件期望 ErrNotFound,实际 %v", err)
	}
	var cnt int64
	if err := db.reader.QueryRow(`SELECT COUNT(*) FROM messages WHERE client_msg_id='cm-f2'`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 0 {
		t.Fatal("挂接失败但消息行残留——同事务原子性破裂(§4.1/Q13)")
	}
}

// TestOpenPragmas 钉死 Q8 PRAGMA 实际生效(WAL/synchronous/busy_timeout/journal_size_limit)。
func TestOpenPragmas(t *testing.T) {
	db := newTestDB(t)
	checks := map[string]string{
		"PRAGMA journal_mode":       "wal",
		"PRAGMA synchronous":        "1",        // 1=NORMAL(Q8)
		"PRAGMA busy_timeout":       "5000",     // Q8
		"PRAGMA journal_size_limit": "67108864", // 64MB(Q8)
	}
	for pragma, want := range checks {
		var got string
		if err := db.reader.QueryRow(pragma).Scan(&got); err != nil {
			t.Fatalf("%s: %v", pragma, err)
		}
		if got != want {
			t.Errorf("%s=%s,期望 %s(PARAMS Q8)", pragma, got, want)
		}
	}
	// page_size 在首建时写入,重启保留(新库=4096,Q8)
	var ps int
	if err := db.reader.QueryRow(`PRAGMA page_size`).Scan(&ps); err != nil {
		t.Fatal(err)
	}
	if ps != 4096 {
		t.Errorf("page_size=%d,期望 4096(Q8)", ps)
	}
}
