// query_test.go:审计查询面(Q9)与链完整性结论的端到端回归。
// 覆盖:时间下界过滤 / action 过滤 / 新→旧排序 / limit 上限回落 /
// deleted=0 过滤(软删行不出现在查询面,但仍在链上)/ Verify 通过 /
// 篡改后 Verify 失败 / 内存 fake 不支持查询面时 ErrQueryUnsupported。
package audit

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// seedQueryRows 追加 n 条链正确的审计行(seq=1..n,ts=1000+seq),
// 第 i 行 action 由 act(i) 决定,security 由 sec(i) 决定。
func seedQueryRows(t *testing.T, st Store, n int, act func(seq int64) string, sec func(seq int64) bool) {
	t.Helper()
	ctx := context.Background()
	var prev string
	for i := 1; i <= n; i++ {
		r := Row{
			ID: fmt.Sprintf("id-%d", i), Seq: int64(i), Ts: int64(1000 + i),
			Actor: "user:1", Action: act(int64(i)), Target: fmt.Sprintf("t-%d", i),
			IsSecurity: sec(int64(i)), PrevHash: prev,
		}
		r.EntryHash = ComputeEntryHash(r)
		prev = r.EntryHash
		if err := st.Append(ctx, r); err != nil {
			t.Fatalf("Append seq=%d: %v", i, err)
		}
	}
}

func TestQueryEntries(t *testing.T) {
	ctx := context.Background()
	db := newAuditSQLDB(t)
	st := NewSQLStore(db)
	// seq 1..5:安全事件=seq 2/4;action 交替 admin_op / login_fail
	seedQueryRows(t, st, 5,
		func(seq int64) string {
			if seq%2 == 0 {
				return ActionLoginFail
			}
			return ActionAdminOp
		},
		func(seq int64) bool { return seq%2 == 0 })

	// ① 时间下界:ts=1000+seq,取 ts>=1003 → seq 3,4,5;新→旧排序。
	got, err := st.(Querier).QueryEntries(ctx, QueryFilter{SinceTs: 1003, Limit: 100})
	if err != nil {
		t.Fatalf("QueryEntries: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("时间下界过滤后 %d 行,期望 3:%+v", len(got), got)
	}
	for i, want := range []int64{5, 4, 3} {
		if got[i].Seq != want {
			t.Fatalf("第 %d 行 seq=%d,期望 %d(新→旧)", i, got[i].Seq, want)
		}
	}
	if got[0].Actor != "user:1" || got[0].Target != "t-5" || got[0].Action != ActionAdminOp {
		t.Fatalf("行字段不符: %+v", got[0])
	}
	if !got[1].IsSecurity { // seq 4 = login_fail = 安全事件
		t.Fatalf("seq 4 应为 is_security_event=true: %+v", got[1])
	}

	// ② action 过滤(与时间下界叠加):login_fail → seq 2,4。
	got, err = st.(Querier).QueryEntries(ctx, QueryFilter{SinceTs: 0, Action: ActionLoginFail, Limit: 100})
	if err != nil {
		t.Fatalf("QueryEntries(action): %v", err)
	}
	if len(got) != 2 || got[0].Seq != 4 || got[1].Seq != 2 {
		t.Fatalf("action 过滤结果不符: %+v", got)
	}

	// ③ limit:取前 2 行(新→旧)= seq 5,4;超上限(1000)按 MaxQueryLimit 回落不报错。
	got, err = st.(Querier).QueryEntries(ctx, QueryFilter{SinceTs: 0, Limit: 2})
	if err != nil {
		t.Fatalf("QueryEntries(limit=2): %v", err)
	}
	if len(got) != 2 || got[0].Seq != 5 || got[1].Seq != 4 {
		t.Fatalf("limit=2 结果不符: %+v", got)
	}
	if _, err := st.(Querier).QueryEntries(ctx, QueryFilter{SinceTs: 0, Limit: 1000}); err != nil {
		t.Fatalf("limit 超上限应回落而非报错: %v", err)
	}

	// ④ 软删位过滤:seq 1 非安全事件 → MarkDeleted 后查询面不再返回,
	//    但 Chain 仍含墓碑、VerifyChain 仍通过(删位不删行,保链不断,Q9)。
	if err := st.MarkDeleted(ctx, 1, false); err != nil {
		t.Fatalf("MarkDeleted: %v", err)
	}
	got, err = st.(Querier).QueryEntries(ctx, QueryFilter{SinceTs: 0, Limit: 100})
	if err != nil {
		t.Fatalf("QueryEntries(软删后): %v", err)
	}
	for _, e := range got {
		if e.Seq == 1 {
			t.Fatalf("软删行不应出现在查询面: %+v", e)
		}
	}
	if len(got) != 4 {
		t.Fatalf("软删后可见行 %d,期望 4", len(got))
	}
	chain, err := st.Chain(ctx)
	if err != nil {
		t.Fatalf("Chain: %v", err)
	}
	if len(chain) != 5 || !VerifyChain(chain).OK {
		t.Fatalf("软删应保留墓碑且不破链:链长=%d 校验=%+v", len(chain), VerifyChain(chain))
	}

	// ⑤ Logger.Verify:全链自洽 → OK。
	lg, err := New(st)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	vr, err := lg.VerifyDetail()
	if err != nil || !vr.OK {
		t.Fatalf("Verify 应通过:res=%+v err=%v", vr, err)
	}

	// ⑥ 直 SQL 篡改 → Verify 报 hash_mismatch(查询面之外的另一半语义)。
	if _, err := db.Exec(`UPDATE audit_log SET actor='user:evil' WHERE seq=3`); err != nil {
		t.Fatalf("篡改: %v", err)
	}
	vr, err = lg.VerifyDetail()
	if err != nil {
		t.Fatalf("Verify(篡改后): %v", err)
	}
	if vr.OK || vr.BrokenAtSeq != 3 || vr.Reason != "hash_mismatch" {
		t.Fatalf("篡改应被检出: %+v", vr)
	}
}

// TestQueryUnsupportedOnFake 内存 fake 无查询面 → 明确错误而非静默空结果。
func TestQueryUnsupportedOnFake(t *testing.T) {
	lg, _ := newFakeLogger(t)
	if _, err := lg.Query(context.Background(), QueryFilter{SinceTs: 0, Limit: 10}); !errors.Is(err, ErrQueryUnsupported) {
		t.Fatalf("期望 ErrQueryUnsupported,得到 %v", err)
	}
}
