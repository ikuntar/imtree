// grants_test.go:服务共享授权判定回归(拍板1:非属主需显式授权;cnf 可选设备绑定)。
package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	if ok, err := db.CheckGrant(ctx, "u-bob", "svc:node:echo", "svc:connect", "", now); err != nil || !ok {
		t.Fatalf("应命中(principal 裸/前缀双候选):ok=%v err=%v", ok, err)
	}
	if ok, _ := db.CheckGrant(ctx, "u-carol", "svc:node:echo", "svc:connect", "", now); ok {
		t.Fatal("他人不应命中")
	}
	// 过期。
	if ok, _ := db.CheckGrant(ctx, "u-bob", "svc:node:echo", "svc:connect", "", now+61); ok {
		t.Fatal("过期授权不应命中")
	}
	// 撤销:非签发者拒,签发者成功,撤销后不命中。
	if done, err := db.RevokeGrant(ctx, "g1", "u-bob"); err != nil || done {
		t.Fatalf("非签发者撤销应 false:done=%v err=%v", done, err)
	}
	if done, err := db.RevokeGrant(ctx, "g1", "u-alice"); err != nil || !done {
		t.Fatalf("签发者撤销应 true:done=%v err=%v", done, err)
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", "svc:node:echo", "svc:connect", "", now); ok {
		t.Fatal("已撤授权不应命中")
	}
	// 列表(含已撤)。
	if list, err := db.ListGrantsByPrincipal(ctx, "u-bob"); err != nil || len(list) != 1 || !list[0].Revoked {
		t.Fatalf("列表应含 1 条已撤:%+v err=%v", list, err)
	}
}

// TestGrantCnfDeviceBinding cnf 设备绑定:未绑定=任何设备可用;绑定=仅同公钥
// 设备可用,且「裸公钥」与「kid 指纹」两种表示等价;devicePubkey 空=不匹配。
func TestGrantCnfDeviceBinding(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u-alice", "u-bob")
	now := int64(1_700_000_000)

	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = byte(i + 1)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	sum := sha256.Sum256(pub)
	kid := hex.EncodeToString(sum[:])

	// ① 显式绑定 base64url 公钥。
	if err := db.InsertGrantBound(ctx, "g-b", "user:u-bob", "svc:node:echo", "svc:connect", "jb", "u-alice", pubB64, now+60); err != nil {
		t.Fatalf("带 cnf 插入失败: %v", err)
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", "svc:node:echo", "svc:connect", pubB64, now); !ok {
		t.Fatal("绑定设备的原样公钥应命中")
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", "svc:node:echo", "svc:connect", kid, now); !ok {
		t.Fatal("同一设备的 kid 指纹(等价表示)应命中")
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", "svc:node:echo", "svc:connect", "", now); ok {
		t.Fatal("devicePubkey 为空不应命中绑定授权(安全方向)")
	}
	otherB64 := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if ok, _ := db.CheckGrant(ctx, "u-bob", "svc:node:echo", "svc:connect", otherB64, now); ok {
		t.Fatal("非绑定设备不应命中")
	}

	// ② 列表回读 cnf_pubkey(观测)。
	list, err := db.ListGrantsByPrincipal(ctx, "u-bob")
	if err != nil || len(list) != 1 || list[0].CnfPubkey != pubB64 {
		t.Fatalf("列表应回读 cnf_pubkey=%q:%+v err=%v", pubB64, list, err)
	}

	// ③ 反向:以 kid 指纹签发,裸公钥设备仍命中(双向等价)。
	if err := db.InsertGrantBound(ctx, "g-k", "user:u-bob", "svc:node:web", "svc:connect", "jk", "u-alice", kid, now+60); err != nil {
		t.Fatalf("带 kid 指纹插入失败: %v", err)
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", "svc:node:web", "svc:connect", pubB64, now); !ok {
		t.Fatal("指纹签发后裸公钥设备应命中")
	}
	// ④ 未绑定(空 cnf):任何设备可用(含 devicePubkey 空,向后兼容)。
	if err := db.InsertGrant(ctx, "g-a", "user:u-bob", "svc:node:any", "svc:connect", "ja", "u-alice", now+60); err != nil {
		t.Fatal(err)
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", "svc:node:any", "svc:connect", "", now); !ok {
		t.Fatal("未绑定 cnf 的授权应对任何设备放行")
	}
	// ⑤ 非法 device_pubkey 拒绝入库(不静默写垃圾值)。
	if err := db.InsertGrantBound(ctx, "g-x", "user:u-bob", "svc:node:echo", "svc:connect", "jx", "u-alice", "not-a-key", now+60); err == nil {
		t.Fatal("非法 device_pubkey 应拒")
	}
}
