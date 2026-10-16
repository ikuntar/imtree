// grants_test.go:服务共享授权判定回归(拍板1:非属主需显式授权)。
package store

import (
	"context"
	"testing"
)

// TestGrantsCRUDAndCheck 插入/命中/过期/撤销(仅签发者)/perm 白名单。
func TestGrantsCRUDAndCheck(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u-alice", "u-bob")
	now := int64(1_700_000_000)

	// perm 白名单:未知 perm 拒。
	if err := db.InsertGrant(ctx, "g0", "user:u-bob", "svc:node:echo", "bogus", "j0", "u-alice", now+60); err == nil {
		t.Fatal("未知 perm 应拒")
	}
	// 插入+命中。
	if err := db.InsertGrant(ctx, "g1", "user:u-bob", "svc:node:echo", "svc:connect", "j1", "u-alice", now+60); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.CheckGrant(ctx, "u-bob", "svc:node:echo", "svc:connect", now); err != nil || !ok {
		t.Fatalf("应命中(principal 裸/前缀双候选):ok=%v err=%v", ok, err)
	}
	if ok, _ := db.CheckGrant(ctx, "u-carol", "svc:node:echo", "svc:connect", now); ok {
		t.Fatal("他人不应命中")
	}
	// 过期。
	if ok, _ := db.CheckGrant(ctx, "u-bob", "svc:node:echo", "svc:connect", now+61); ok {
		t.Fatal("过期授权不应命中")
	}
	// 撤销:非签发者拒,签发者成功,撤销后不命中。
	if done, err := db.RevokeGrant(ctx, "g1", "u-bob"); err != nil || done {
		t.Fatalf("非签发者撤销应 false:done=%v err=%v", done, err)
	}
	if done, err := db.RevokeGrant(ctx, "g1", "u-alice"); err != nil || !done {
		t.Fatalf("签发者撤销应 true:done=%v err=%v", done, err)
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", "svc:node:echo", "svc:connect", now); ok {
		t.Fatal("已撤授权不应命中")
	}
	// 列表(含已撤)。
	if list, err := db.ListGrantsByPrincipal(ctx, "u-bob"); err != nil || len(list) != 1 || !list[0].Revoked {
		t.Fatalf("列表应含 1 条已撤:%+v err=%v", list, err)
	}
}
