// conv_gov_test.go:会话治理(冻结/解散)的 store 契约。
package store

import (
	"context"
	"testing"
)

func seedGovConv(t *testing.T, db *DB) {
	t.Helper()
	ctx := context.Background()
	for _, id := range []string{"u-owner", "u-member"} {
		if _, err := db.ExecRaw(ctx,
			`INSERT OR IGNORE INTO users(id,name,pass_hash,role,created_at) VALUES(?,?,?,?,?)`,
			id, id, "x", "member", 100); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	if err := db.CreateConv(ctx, "g-gov", "grp", "u-owner",
		[]string{"u-owner", "u-member"}, 1000); err != nil {
		t.Fatalf("建群: %v", err)
	}
}

func TestSetConvFrozenIdempotent(t *testing.T) {
	db := newTestDB(t)
	seedGovConv(t, db)
	ctx := context.Background()

	found, changed, err := db.SetConvFrozen(ctx, "g-gov", true, "u-admin", 2000)
	if err != nil || !found || !changed {
		t.Fatalf("首次冻结应 found&&changed,实际 %v/%v err=%v", found, changed, err)
	}
	if st, ok, err := db.ConvState(ctx, "g-gov"); err != nil || !ok || !st.Frozen || st.Dissolved {
		t.Fatalf("状态应为 frozen 且未解散: %+v ok=%v err=%v", st, ok, err)
	}
	// 幂等:重复冻结不改时间/不算变更
	if _, changed, err := db.SetConvFrozen(ctx, "g-gov", true, "u-admin", 3000); err != nil || changed {
		t.Fatalf("重复冻结应 changed=false,实际 %v err=%v", changed, err)
	}
	var at int64
	if err := db.RawDB().QueryRow(`SELECT frozen_at FROM conversations WHERE id='g-gov'`).Scan(&at); err != nil {
		t.Fatalf("读 frozen_at: %v", err)
	}
	if at != 2000 {
		t.Fatalf("重复冻结不应刷新 frozen_at(应 2000),实际 %d", at)
	}
	// 解冻
	if _, changed, err := db.SetConvFrozen(ctx, "g-gov", false, "u-admin", 4000); err != nil || !changed {
		t.Fatalf("解冻应 changed=true,实际 %v err=%v", changed, err)
	}
	if st, _, _ := db.ConvState(ctx, "g-gov"); st.Frozen {
		t.Fatal("解冻后 frozen 应为 false")
	}
	if _, _, err := db.SetConvFrozen(ctx, "nope", true, "u-admin", 1); err != nil {
		t.Fatalf("不存在会话不应报错: %v", err)
	}
}

func TestDissolveConvOwnerOnlyAndRemovesMembership(t *testing.T) {
	db := newTestDB(t)
	seedGovConv(t, db)
	ctx := context.Background()

	// 非群主:notOwner=true,不改任何数据
	found, already, notOwner, _, err := db.DissolveConv(ctx, "g-gov", "u-member", 3000)
	if err != nil || !found || already || !notOwner {
		t.Fatalf("非群主应 found&&notOwner,实际 %v/%v/%v err=%v", found, already, notOwner, err)
	}
	if st, _, _ := db.ConvState(ctx, "g-gov"); st.Dissolved {
		t.Fatal("非群主解散不得改状态")
	}
	if ok, _ := db.IsMember(ctx, "g-gov", "u-member"); !ok {
		t.Fatal("非群主解散不得清成员")
	}

	// 群主:解散成功 + 成员全清 + 列表消失
	found, already, notOwner, _, err = db.DissolveConv(ctx, "g-gov", "u-owner", 4000)
	if err != nil || !found || already || notOwner {
		t.Fatalf("群主解散应成功,实际 %v/%v/%v err=%v", found, already, notOwner, err)
	}
	if st, ok, _ := db.ConvState(ctx, "g-gov"); !ok || !st.Dissolved {
		t.Fatalf("解散后 dissolved 应为 true: %+v ok=%v", st, ok)
	}
	if ok, _ := db.IsMember(ctx, "g-gov", "u-owner"); ok {
		t.Fatal("解散后成员关系应清空(群主也不再是成员)")
	}
	if convs, _, err := db.ListConvs(ctx, "u-owner", 50, 0); err != nil {
		t.Fatalf("列会话: %v", err)
	} else {
		for _, c := range convs {
			if c.ConvID == "g-gov" {
				t.Fatal("已解散会话不应出现在列表里")
			}
		}
	}

	// 幂等:再解散 → already=true
	if _, already, _, _, err := db.DissolveConv(ctx, "g-gov", "u-owner", 5000); err != nil || !already {
		t.Fatalf("重复解散应 already=true,实际 %v err=%v", already, err)
	}
	// 不存在 → found=false
	if found, _, _, _, err := db.DissolveConv(ctx, "nope", "u-owner", 1); err != nil || found {
		t.Fatalf("不存在会话应 found=false,实际 %v err=%v", found, err)
	}
}

func TestDissolveKeepsMessagesForAudit(t *testing.T) {
	db := newTestDB(t)
	seedGovConv(t, db)
	ctx := context.Background()
	if _, _, err := db.InsertMessage(ctx, "g-gov", "u-owner", "cm-gov", "text", "留档", "", "", 1500); err != nil {
		t.Fatalf("插消息: %v", err)
	}
	if _, _, _, _, err := db.DissolveConv(ctx, "g-gov", "u-owner", 2000); err != nil {
		t.Fatalf("解散: %v", err)
	}
	var n int
	if err := db.RawDB().QueryRow(`SELECT COUNT(*) FROM messages WHERE conv_id='g-gov'`).Scan(&n); err != nil {
		t.Fatalf("数消息: %v", err)
	}
	if n != 1 {
		t.Fatalf("解散不得删历史消息(审计追溯),实际剩 %d 条", n)
	}
	var by string
	if err := db.RawDB().QueryRow(`SELECT COALESCE(dissolved_by,'') FROM conversations WHERE id='g-gov'`).Scan(&by); err != nil {
		t.Fatalf("读 dissolved_by: %v", err)
	}
	if by != "u-owner" {
		t.Fatalf("dissolved_by 应为 u-owner,实际 %q", by)
	}
}
