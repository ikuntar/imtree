// node_cert_owner_test.go:节点证书鉴权(§3.3)与 SVC_REG.owner 资源归属回归。
package api

import (
	"context"
	"database/sql"
	"testing"

	"imtree/internal/frame"
	"imtree/internal/services"
)

// TestNodeCertAuthNodePortOnly 节点证书鉴权:
//   - 无 mTLS 客户端证书(非 :8445 节点口) → ERR_NOT_AUTHENTICATED;
//   - device_id 必须固定 node:<证书CN>,不符 → ERR_SCOPE_DENIED;
//   - 合法 mTLS CN + device_id=node:<CN> → AUTH_OK,user_id=node:<CN>,不依赖口令。
func TestNodeCertAuthNodePortOnly(t *testing.T) {
	srv := newStreamServer()

	// 普通连接(无 mTLS CN)不允许 node_cert。
	plain := start(t, srv)
	pv, m, dev := 1, "node_cert", "node:node-a"
	plain.send(t, frame.MustJSONFrame(frame.TypeAuth, 1, frame.AuthPayload{
		ProtoVersion: &pv, Method: &m, DeviceID: &dev,
	}))
	if code, rid := plain.nextErr(t); code != ErrNotAuthenticated || rid != 1 {
		t.Fatalf("非节点口 node_cert 应回 %s,实际 %s(rid=%d)", ErrNotAuthenticated, code, rid)
	}

	// 有 mTLS CN 但 device_id 不匹配 → 拒。
	bad := startNodeSide(t, srv, "node-b")
	wrongDev := "node:node-other"
	bad.send(t, frame.MustJSONFrame(frame.TypeAuth, 2, frame.AuthPayload{
		ProtoVersion: &pv, Method: &m, DeviceID: &wrongDev,
	}))
	if code, rid := bad.nextErr(t); code != ErrScopeDenied || rid != 2 {
		t.Fatalf("device_id 不匹配应回 %s,实际 %s(rid=%d)", ErrScopeDenied, code, rid)
	}

	// 合法证书 CN → node:<CN> 主体;AUTH_OK 不含口令依赖。
	good := startNodeSide(t, srv, "node-c")
	goodDev := "node:node-c"
	good.send(t, frame.MustJSONFrame(frame.TypeAuth, 3, frame.AuthPayload{
		ProtoVersion: &pv, Method: &m, DeviceID: &goodDev,
	}))
	f := good.next(t)
	if f.Type != frame.TypeAuthOK || f.RID != 3 {
		t.Fatalf("合法 node_cert 应 AUTH_OK,实际 0x%02X rid=%d payload=%s", f.Type, f.RID, f.Payload)
	}
	var ok frame.AuthOKPayload
	if err := f.DecodeJSON(&ok); err != nil {
		t.Fatalf("解 AUTH_OK: %v", err)
	}
	if ok.UserID == nil || *ok.UserID != "node:node-c" {
		t.Fatalf("node_cert 会话主体应为 node:node-c,实际 %v", ok.UserID)
	}
	if ok.ExpiresAt == nil || *ok.ExpiresAt == "" {
		t.Fatalf("AUTH_OK.expires_at 必填,实际 %v", ok.ExpiresAt)
	}
}

// TestSvcRegOwnerFollowsRealAccount 资源归属跟随真实账号:
//   - node_cert 节点必须显式 SVC_REG.owner,缺失/不存在/停用 → ERR_SCOPE_DENIED;
//   - owner 可按用户名或 user id 解析;services.registered_by / shares.owner_id /
//     nodes.owner_id / 内存注册表 Entry.Owner 全部落属主("user:<uid>")。
func TestSvcRegOwnerFollowsRealAccount(t *testing.T) {
	db := newSvcRegDB(t) // 已种子 u1/alice
	ctx := context.Background()
	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO users(id,name,pass_hash,role,disabled,created_at) VALUES
			('u-owner','owner','x','member',0,10),
			('u-off','off','x','member',1,11)`) // 停用账号不可作属主
		return e
	}); err != nil {
		t.Fatalf("种子属主账号: %v", err)
	}
	shim := &svcOwnerShim{svcRegShim: &svcRegShim{stubStore: newStubStore(), db: db}}
	srv := NewServer(shim, &stubAuth{})
	srv.SetServices(services.NewRegistry())
	srv.SetStreams(NewStreamRouter())
	srv.SetRequireNodeMTLS(true)

	s := startNodeSide(t, srv, "node-own")
	pv, method, dev := 1, "node_cert", "node:node-own"
	s.send(t, frame.MustJSONFrame(frame.TypeAuth, 1, frame.AuthPayload{
		ProtoVersion: &pv, Method: &method, DeviceID: &dev,
	}))
	if f := s.next(t); f.Type != frame.TypeAuthOK {
		t.Fatalf("node_cert AUTH 应成功,实际 0x%02X %s", f.Type, f.Payload)
	}

	nid := "node-own"
	svc := []frame.SvcEntry{{ID: "node-own:web", Name: "web", Proto: "tcp", Node: map[string]any{"addr": "127.0.0.1:8080"}}}
	shares := []frame.SvcShare{{Name: "docs", Path: "/srv/docs"}}

	// 1) 缺 owner → 拒(node_cert 不能回退“节点账号”)。
	s.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 2, frame.SvcRegPayload{
		NodeID: &nid, Services: svc, Shares: shares,
	}))
	if code, rid := s.nextErr(t); code != ErrScopeDenied || rid != 2 {
		t.Fatalf("缺 owner 应回 %s,实际 %s(rid=%d)", ErrScopeDenied, code, rid)
	}
	if _, ok := srv.services.Lookup("node-own:web"); ok {
		t.Fatal("被拒注册不应进内存注册表")
	}

	// 2) owner 不存在或其账号已停用 → 拒。
	for i, ident := range []string{"ghost", "u-off", "off"} {
		owner := ident
		s.send(t, frame.MustJSONFrame(frame.TypeSvcReg, uint32(10+i), frame.SvcRegPayload{
			NodeID: &nid, Owner: owner, Services: svc, Shares: shares,
		}))
		if code, _ := s.nextErr(t); code != ErrScopeDenied {
			t.Fatalf("owner=%q 应回 %s,实际 %s", ident, ErrScopeDenied, code)
		}
	}

	// 3) 合法 owner(用户名 owner → u-owner):ACK 且归属落真实账号。
	s.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 20, frame.SvcRegPayload{
		NodeID: &nid, Owner: "owner", Services: svc, Shares: shares,
	}))
	if f := s.next(t); f.Type != frame.TypeAck || f.RID != 20 {
		t.Fatalf("带合法 owner 的 SVC_REG 应 ACK,实际 0x%02X rid=%d payload=%s", f.Type, f.RID, f.Payload)
	}
	ent, ok := srv.services.Lookup("node-own:web")
	if !ok {
		t.Fatal("node-own:web 应已注册")
	}
	if ent.Owner != "user:u-owner" {
		t.Fatalf("内存注册表属主应 user:u-owner,实际 %q", ent.Owner)
	}
	var ownerID, regBy string
	if err := db.QueryRow(ctx, `SELECT COALESCE(owner_id,'') FROM nodes WHERE id=?`, nid).Scan(&ownerID); err != nil {
		t.Fatalf("读 nodes.owner_id: %v", err)
	}
	if ownerID != "u-owner" {
		t.Fatalf("nodes.owner_id 应 u-owner,实际 %q", ownerID)
	}
	if err := db.QueryRow(ctx, `SELECT COALESCE(registered_by,'') FROM services WHERE id='node-own:web'`).Scan(&regBy); err != nil {
		t.Fatalf("读 services.registered_by: %v", err)
	}
	if regBy != "u-owner" {
		t.Fatalf("services.registered_by 应 u-owner,实际 %q", regBy)
	}
	var shareOwner string
	if err := db.QueryRow(ctx, `SELECT COALESCE(owner_id,'') FROM shares WHERE id='share:node-own:docs'`).Scan(&shareOwner); err != nil {
		t.Fatalf("读 shares.owner_id: %v", err)
	}
	if shareOwner != "u-owner" {
		t.Fatalf("shares.owner_id 应 u-owner,实际 %q", shareOwner)
	}

	// 4) owner 也可写 user id;重复注册幂等保留归属。
	svc2 := []frame.SvcEntry{{ID: "node-own:web2", Name: "web2", Proto: "tcp", Node: map[string]any{"addr": "127.0.0.1:8081"}}}
	s.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 21, frame.SvcRegPayload{
		NodeID: &nid, Owner: "u-owner", Services: svc2, Shares: shares,
	}))
	if f := s.next(t); f.Type != frame.TypeAck || f.RID != 21 {
		t.Fatalf("按 user id 指定 owner 应 ACK,实际 0x%02X rid=%d", f.Type, f.RID)
	}
	if ent2, ok := srv.services.Lookup("node-own:web2"); !ok || ent2.Owner != "user:u-owner" {
		t.Fatalf("node-own:web2 属主不符: ok=%v ent=%+v", ok, ent2)
	}
	if err := db.QueryRow(ctx, `SELECT COALESCE(owner_id,'') FROM nodes WHERE id=?`, nid).Scan(&ownerID); err != nil || ownerID != "u-owner" {
		t.Fatalf("重复注册后 nodes.owner_id = %q / %v,期望 u-owner", ownerID, err)
	}
}
