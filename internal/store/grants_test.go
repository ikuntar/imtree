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
	if done, found, err := db.RevokeGrant(ctx, "g1", "u-bob"); err != nil || done || !found {
		t.Fatalf("非签发者撤销应 false:done=%v found=%v err=%v", done, found, err)
	}
	if done, found, err := db.RevokeGrant(ctx, "g1", "u-alice"); err != nil || !done || !found {
		t.Fatalf("签发者撤销应 true:done=%v found=%v err=%v", done, found, err)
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

// TestConvGrantSharing conv 型主体(服务分享到会话)判定:
//   - 会话成员命中、非成员不命中;
//   - 成员资格动态:入群即生效、退群/被踢即失效(授权行不改);
//   - cnf 设备绑定对 conv 行同样生效;
//   - 过期/撤销语义与直授行一致;conv: 空会话 id 拒入库。
func TestConvGrantSharing(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u-bob", "u-carol")
	now := int64(1_700_000_000)
	const svc = "svc:node:echo"

	if _, err := db.AddMembers(ctx, "c1", []string{"u-bob"}, now); err != nil {
		t.Fatalf("加成员: %v", err)
	}
	// conv: 空会话 id 拒(无法做成员判定)。
	if err := db.InsertGrant(ctx, "g-bad", "conv:", svc, "svc:connect", "j-bad", "u1", now+60); err == nil {
		t.Fatal("conv: 空会话 id 应拒")
	}
	if err := db.InsertGrant(ctx, "g-conv", "conv:c1", svc, "svc:connect", "j-conv", "u1", now+3600); err != nil {
		t.Fatalf("写 conv 授权: %v", err)
	}

	// ① 成员过(裸/前缀双候选),非成员拒。
	if ok, err := db.CheckGrant(ctx, "u-bob", svc, "svc:connect", "", now); err != nil || !ok {
		t.Fatalf("会话成员应命中:ok=%v err=%v", ok, err)
	}
	if ok, _ := db.CheckGrant(ctx, "user:u-bob", svc, "svc:connect", "", now); !ok {
		t.Fatal("user: 前缀形态的成员应命中")
	}
	if ok, _ := db.CheckGrant(ctx, "u-carol", svc, "svc:connect", "", now); ok {
		t.Fatal("非成员不应命中 conv 授权")
	}
	// ② 动态入群:立即生效(授权行未改)。
	if _, err := db.AddMembers(ctx, "c1", []string{"u-carol"}, now); err != nil {
		t.Fatalf("加成员: %v", err)
	}
	if ok, _ := db.CheckGrant(ctx, "u-carol", svc, "svc:connect", "", now); !ok {
		t.Fatal("入群后应立即命中 conv 授权")
	}
	// ③ 动态退群/被踢:立即失效。
	if err := db.RemoveMember(ctx, "c1", "u-bob"); err != nil {
		t.Fatalf("踢人: %v", err)
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", svc, "svc:connect", "", now); ok {
		t.Fatal("被踢后不应再命中 conv 授权")
	}
	if err := db.LeaveConv(ctx, "c1", "u-carol"); err != nil {
		t.Fatalf("退出: %v", err)
	}
	if ok, _ := db.CheckGrant(ctx, "u-carol", svc, "svc:connect", "", now); ok {
		t.Fatal("退群后不应再命中 conv 授权")
	}

	// ④ 过期(成员资格先恢复,隔离时间维度)。
	if _, err := db.AddMembers(ctx, "c1", []string{"u-bob"}, now); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertGrant(ctx, "g-conv-exp", "conv:c1", "svc:node:ttl", "svc:connect", "j-exp", "u1", now+5); err != nil {
		t.Fatal(err)
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", "svc:node:ttl", "svc:connect", "", now); !ok {
		t.Fatal("未过期的 conv 授权应命中")
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", "svc:node:ttl", "svc:connect", "", now+6); ok {
		t.Fatal("过期 conv 授权不应命中")
	}

	// ⑤ cnf 设备绑定:conv 行同样适用。
	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = byte(i + 7)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	boundSvc := "svc:node:bound"
	if err := db.InsertGrantBound(ctx, "g-conv-cnf", "conv:c1", boundSvc, "svc:connect", "j-cnf", "u1", pubB64, now+3600); err != nil {
		t.Fatal(err)
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", boundSvc, "svc:connect", "", now); ok {
		t.Fatal("devicePubkey 为空不应命中绑定设备的 conv 授权")
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", boundSvc, "svc:connect", pubB64, now); !ok {
		t.Fatal("绑定设备应命中 conv 授权")
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", boundSvc, "svc:connect",
		base64.RawURLEncoding.EncodeToString(make([]byte, 32)), now); ok {
		t.Fatal("非绑定设备不应命中 conv 授权")
	}

	// ⑥ 撤销:仅签发者,撤销后成员亦拒。
	if done, found, err := db.RevokeGrant(ctx, "g-conv", "u-carol"); err != nil || done || !found {
		t.Fatalf("非签发者撤销应 false:done=%v found=%v err=%v", done, found, err)
	}
	if done, found, err := db.RevokeGrant(ctx, "g-conv", "u1"); err != nil || !done || !found {
		t.Fatalf("签发者撤销应 true:done=%v found=%v err=%v", done, found, err)
	}
	if ok, _ := db.CheckGrant(ctx, "u-bob", svc, "svc:connect", "", now); ok {
		t.Fatal("已撤 conv 授权不应命中")
	}
	// ⑦ 「我签发的」视角(含 conv 行,供撤销)。
	list, err := db.ListGrantsIssuedBy(ctx, "u1")
	if err != nil || len(list) == 0 {
		t.Fatalf("签发列表应非空:%+v err=%v", list, err)
	}
	var sawConv bool
	for _, g := range list {
		if g.Principal == "conv:c1" {
			sawConv = true
		}
	}
	if !sawConv {
		t.Fatalf("签发列表应含 conv:c1 行:%+v", list)
	}
}
