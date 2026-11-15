// store_adapter_test.go:接线层(api.Store ↔ store.DB)的往返一致性。
//
// 为什么需要:cmd/imtreed 与 internal/adapters 的语句覆盖率只有个位数,而历史上
// 最贵的 bug 恰恰出在接线(漏注入 → 功能半瘫、适配器类型断言失败 → 落库静默跳过)。
// 这里不重复业务断言,只钉"适配器没有改变 store 的语义":原样透传、错误不被吞、
// 布尔/枚举不被反转、nil 集合不被当成空集合。
package adapters

import (
	"context"
	"testing"
	"time"

	"imtree/internal/config"
	"imtree/internal/store"
)

func newAdapterDB(t *testing.T) *store.DB {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.SchemaDir = "../../db"
	db, err := store.Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	for _, u := range []struct{ id, role string }{{"u-a", "member"}, {"u-b", "member"}, {"u-adm", "admin"}} {
		if _, err := db.ExecRaw(ctx,
			`INSERT INTO users(id,name,pass_hash,role,created_at) VALUES(?,?,?,?,?)`,
			u.id, u.id, "x", u.role, 1); err != nil {
			t.Fatalf("seed user: %v", err)
		}
	}
	if err := db.CreateConv(ctx, "c-rt", "grp", "u-a", []string{"u-a", "u-b"}, 1); err != nil {
		t.Fatalf("CreateConv: %v", err)
	}
	return db
}

// TestAdapterMessageRoundTrip 适配器不得改变消息语义(idempotent/seq/编辑授权/撤回)。
func TestAdapterMessageRoundTrip(t *testing.T) {
	db := newAdapterDB(t)
	a := NewStoreAdapter(db)

	seq, dup, err := a.InsertMessage("c-rt", "u-a", "cm-1", "text", "hi", "", "", time.Now().Unix())
	if err != nil || seq != 1 || dup {
		t.Fatalf("首插应 seq=1 dup=false,实际 %d/%v err=%v", seq, dup, err)
	}
	if seq2, dup2, _ := a.InsertMessage("c-rt", "u-a", "cm-1", "text", "hi", "", "", time.Now().Unix()); seq2 != seq || !dup2 {
		t.Fatalf("幂等重发应回原 seq 且 dup=true,实际 %d/%v", seq2, dup2)
	}

	found, author, cnt, err := a.EditMessage("c-rt", "u-a", seq, "改后", "", time.Now().UnixMilli())
	if err != nil || !found || !author || cnt != 1 {
		t.Fatalf("作者编辑应 (true,true,1),实际 (%v,%v,%d) err=%v", found, author, cnt, err)
	}
	// 适配器不得把非作者编辑变成"成功"
	if found, author, _, err := a.EditMessage("c-rt", "u-b", seq, "篡改", "", time.Now().UnixMilli()); err != nil || !found || author {
		t.Fatalf("非作者编辑应 (true,false),实际 (%v,%v) err=%v", found, author, err)
	}

	sender, _, ok, err := a.MessageMeta("c-rt", seq)
	if err != nil || !ok || sender != "u-a" {
		t.Fatalf("MessageMeta 应回 u-a,实际 %q ok=%v err=%v", sender, ok, err)
	}
	if _, err := a.RevokeTarget("c-rt", seq, time.Now().Unix()); err != nil {
		t.Fatalf("撤回: %v", err)
	}
	if sender, _, _, _ := a.MessageMeta("c-rt", seq); sender != "u-a" {
		// 墓碑行仍保留 sender_id(取证需要),撤回不该把它抹掉
		t.Fatalf("撤回后 sender_id 应保留(取证),实际 %q", sender)
	}
}

// TestAdapterConvStateAndMembership 冻结/解散状态必须原样透出,不能被适配器"优化"。
func TestAdapterConvStateAndMembership(t *testing.T) {
	db := newAdapterDB(t)
	a := NewStoreAdapter(db)

	if frozen, dissolved, found, err := a.ConvState("c-rt"); err != nil || !found || frozen || dissolved {
		t.Fatalf("初始应存在且正常,实际 frozen=%v dissolved=%v found=%v err=%v", frozen, dissolved, found, err)
	}
	if _, _, err := db.SetConvFrozen(context.Background(), "c-rt", true, "u-adm", 100); err != nil {
		t.Fatalf("冻结: %v", err)
	}
	if frozen, dissolved, found, _ := a.ConvState("c-rt"); !frozen || dissolved || !found {
		t.Fatalf("冻结后应为 frozen 且未解散,实际 %v/%v/%v", frozen, dissolved, found)
	}
	if ok, err := a.IsMember("c-rt", "u-b"); err != nil || !ok {
		t.Fatalf("u-b 应是成员,实际 ok=%v err=%v", ok, err)
	}
	if _, _, _, _, err := db.DissolveConv(context.Background(), "c-rt", "u-a", 200); err != nil {
		t.Fatalf("解散: %v", err)
	}
	if _, dissolved, found, _ := a.ConvState("c-rt"); !dissolved || !found {
		t.Fatalf("解散后 dissolved 应为 true,实际 %v/%v", dissolved, found)
	}
	if ok, _ := a.IsMember("c-rt", "u-b"); ok {
		t.Fatal("解散后不应再是成员")
	}
	if ok, _ := a.ConvExists("c-rt"); !ok {
		t.Fatal("会话行仍存在(墓碑),ConvExists 应为 true")
	}
	// 解散后成员关系已清:角色必须是空串(调用方按"非 owner/非成员"处理),
	// 绝不能还回 "owner"。
	if role, err := a.MemberRole("c-rt", "u-a"); err != nil || role != "" {
		t.Fatalf("解散后角色应为空串,实际 %q err=%v", role, err)
	}
}

// TestAdapterReadSeqMonotonic 已读水位只能前进,不能回退。
func TestAdapterReadSeqMonotonic(t *testing.T) {
	db := newAdapterDB(t)
	a := NewStoreAdapter(db)

	// 先造 3 条消息(会话 seq=3):已读水位受会话 max_seq 夹取(W5),
	// 空会话直接推到 5 会被夹成 0。
	for i := 1; i <= 3; i++ {
		if _, _, err := a.InsertMessage("c-rt", "u-a", "cm-rs-"+string(rune('0'+i)), "text", "x", "", "", 1); err != nil {
			t.Fatalf("插消息: %v", err)
		}
	}
	if err := a.AdvanceReadSeq("c-rt", "u-b", 3); err != nil {
		t.Fatalf("推进已读: %v", err)
	}
	if err := a.AdvanceReadSeq("c-rt", "u-b", 1); err != nil {
		t.Fatalf("回退已读不应报错(静默 no-op): %v", err)
	}
	if got, err := a.LastReadSeq("c-rt", "u-b"); err != nil || got != 3 {
		t.Fatalf("已读水位应保持 3,实际 %d err=%v", got, err)
	}
	// 越界自报:夹到 max_seq(3),不是 100
	if err := a.AdvanceReadSeq("c-rt", "u-b", 100); err != nil {
		t.Fatalf("越界推进不应报错: %v", err)
	}
	if got, _ := a.LastReadSeq("c-rt", "u-b"); got != 3 {
		t.Fatalf("越界水位应夹到 3,实际 %d", got)
	}
}

// TestAdapterErrorsNotSwallowed 存储层的"会话不存在"必须原样变成错误,不能被吞成成功。
func TestAdapterErrorsNotSwallowed(t *testing.T) {
	db := newAdapterDB(t)
	a := NewStoreAdapter(db)

	if _, err := a.ConvType("no-such"); err == nil {
		t.Fatal("不存在的会话 ConvType 应报错(上层据此回 404)")
	}
	if _, _, _, err := a.ConvState("no-such"); err != nil {
		t.Fatalf("ConvState 对不存在会话应 (found=false, err=nil),实际 err=%v", err)
	}
	if ok, err := a.ConvExists("no-such"); err != nil || ok {
		t.Fatalf("ConvExists 应 (false,nil),实际 %v/%v", ok, err)
	}
}
