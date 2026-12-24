package api

import (
	"context"
	"database/sql"
	"io"
	"testing"
	"time"

	"imtree/internal/frame"
	"imtree/internal/services"
)

func startNodeSide(t *testing.T, srv *Server, cn string) *side {
	t.Helper()
	client, server := newConnPair()
	wrapped := WithVerifiedNodeCN(server, cn)
	return startOn(t, srv, client, wrapped)
}

func startNodeCertSide(t *testing.T, srv *Server, cn, serial string) *side {
	t.Helper()
	client, server := newConnPair()
	wrapped := WithVerifiedNodeCert(server, cn, serial)
	return startOn(t, srv, client, wrapped)
}

func loginOn(t *testing.T, s *side, devID string) {
	t.Helper()
	pv, m := 1, "password"
	s.send(t, frame.MustJSONFrame(frame.TypeAuth, 1, frame.AuthPayload{
		ProtoVersion: &pv, Method: &m, Username: "alice", Password: "pw", DeviceID: &devID,
	}))
	f := s.next(t)
	if f.Type != frame.TypeAuthOK {
		t.Fatalf("AUTH 应成功,实际 0x%02X %s", f.Type, f.Payload)
	}
}

func TestSvcRegRequiresMTLSAndCNMatch(t *testing.T) {
	srv := newStreamServer()
	srv.SetRequireNodeMTLS(true)

	// 1) 无 mTLS 证书的连接(普通 /ws 或 :8444)发 SVC_REG → ERR_SCOPE_DENIED
	plain := login(t, srv, 1, "a-plain")
	nid := "node-a"
	plain.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 10, frame.SvcRegPayload{
		NodeID:   &nid,
		Services: []frame.SvcEntry{{ID: "node-a:web", Proto: "tcp"}},
	}))
	code, rid := plain.nextErr(t)
	if code != ErrScopeDenied || rid != 10 {
		t.Fatalf("非 mTLS SVC_REG 应回 %s(rid=10),实际 %s(rid=%d)", ErrScopeDenied, code, rid)
	}

	// 2) mTLS 节点口(:8445)连接用 password 登录 → AUTH 直接拒(仅允许 node_cert)。
	pw := startNodeSide(t, srv, "node-a")
	pv, pm := 1, "password"
	pwDev := "a-pw"
	pw.send(t, frame.MustJSONFrame(frame.TypeAuth, 1, frame.AuthPayload{
		ProtoVersion: &pv, Method: &pm, Username: "alice", Password: "pw", DeviceID: &pwDev,
	}))
	if code, rid := pw.nextErr(t); code != ErrScopeDenied || rid != 1 {
		t.Fatalf("节点口 password 登录应回 %s(rid=1),实际 %s(rid=%d)", ErrScopeDenied, code, rid)
	}

	// 3) 带 mTLS CN="node-a" 的 node_cert 会话却声明 node_id="node-b" → ERR_SCOPE_DENIED
	mism := loginNodeCert(t, srv, "node-a", 2)
	wrong := "node-b"
	mism.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 11, frame.SvcRegPayload{
		NodeID:   &wrong,
		Services: []frame.SvcEntry{{ID: "node-b:web", Proto: "tcp"}},
	}))
	code, rid = mism.nextErr(t)
	if code != ErrScopeDenied || rid != 11 {
		t.Fatalf("CN 不匹配应回 %s(rid=11),实际 %s(rid=%d)", ErrScopeDenied, code, rid)
	}

	// 4) CN="node-a" 且 node_id="node-a" + 显式合法 owner → ACK
	good := loginNodeCert(t, srv, "node-a", 3)
	good.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 12, frame.SvcRegPayload{
		NodeID:   &nid,
		Owner:    "u1",
		Services: []frame.SvcEntry{{ID: "node-a:web", Proto: "tcp"}},
	}))
	if f := good.next(t); f.Type != frame.TypeAck || f.RID != 12 {
		t.Fatalf("合法 mTLS SVC_REG 应 ACK,实际 0x%02X rid=%d payload=%s", f.Type, f.RID, f.Payload)
	}
}

func TestSvcRegBindConvRequiresActiveMembership(t *testing.T) {
	srv := newPocServer()
	st := srv.store.(*stubStore)
	st.mu.Lock()
	// c1 仅含 u1/u2,不含 alice;c-dis 已解散
	st.members["c-dis"] = []string{"alice"}
	st.convState["c-dis"] = [2]bool{false, true}
	st.mu.Unlock()

	prov := login(t, srv, 1, "a-prov") // alice
	nid := "n-bind"
	prov.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 20, frame.SvcRegPayload{
		NodeID: &nid,
		Services: []frame.SvcEntry{
			{ID: "svc:nonmember", Proto: "tcp", BindConv: "c1"},
			{ID: "svc:dissolved", Proto: "tcp", BindConv: "c-dis"},
		},
		Shares: []frame.SvcShare{
			{Name: "s-nonmember", Path: "/a", BindConv: "c1"},
			{Name: "s-dissolved", Path: "/b", BindConv: "c-dis"},
		},
	}))
	if f := prov.next(t); f.Type != frame.TypeAck {
		t.Fatalf("SVC_REG 应 ACK,实际 0x%02X", f.Type)
	}
	for _, id := range []string{"svc:nonmember", "svc:dissolved"} {
		ent, ok := srv.services.Lookup(id)
		if !ok {
			t.Fatalf("服务 %s 应已注册", id)
		}
		if ent.BindConv != "" {
			t.Fatalf("非成员或已解散会话的 bind_conv 应被剥离,实际 %s.BindConv=%q", id, ent.BindConv)
		}
	}
	st.mu.Lock()
	shares := append([]ShareDecl(nil), st.nodeShares[nid]...)
	st.mu.Unlock()
	for _, sh := range shares {
		if sh.BindConv != "" {
			t.Fatalf("共享目录 %s 不得绑定非成员/已解散会话,实际 %q", sh.Name, sh.BindConv)
		}
	}
}

// svcOwnerShim 在 svcRegShim 基础上补 CheckNodeServicesOwnership。
type svcOwnerShim struct {
	*svcRegShim
}

func (s *svcOwnerShim) CheckNodeServicesOwnership(ctx context.Context, nodeID, registeredBy string, serviceIDs []string) error {
	return s.db.CheckNodeServicesOwnership(ctx, nodeID, registeredBy, serviceIDs)
}

type multiUserAuth struct{}

func (multiUserAuth) Authenticate(_ string, p *frame.AuthPayload) (*AuthenticateResult, error) {
	uid := "u2"
	if p.Username == "u1" {
		uid = "u1"
	}
	return &AuthenticateResult{
		AuthResult: AuthResult{UserID: "user:" + uid, SessionID: "sess-" + *p.DeviceID,
			ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
		OK: &frame.AuthOKPayload{},
	}, nil
}

func TestSvcRegBlocksOfflineHijackByDifferentOwner(t *testing.T) {
	db := newSvcRegDB(t)
	if err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO users(id,name,pass_hash,created_at) VALUES('u2','bob','x',?)`, time.Now().Unix())
		return e
	}); err != nil {
		t.Fatalf("种子 u2: %v", err)
	}
	shim := &svcOwnerShim{svcRegShim: &svcRegShim{stubStore: newStubStore(), db: db}}
	srv := NewServer(shim, multiUserAuth{})
	srv.SetServices(services.NewRegistry())
	srv.SetStreams(NewStreamRouter())
	srv.SetRequireNodeMTLS(true)

	// 1) u1 的 node-a 节点注册 svc:shared-id,然后断开(内存注册表清空)
	s1 := loginNodeCert(t, srv, "node-a", 1)
	na := "node-a"
	s1.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 2, frame.SvcRegPayload{
		NodeID:   &na,
		Owner:    "u1",
		Services: []frame.SvcEntry{{ID: "svc:shared-id", Proto: "tcp"}},
	}))
	if f := s1.next(t); f.Type != frame.TypeAck {
		t.Fatalf("u1 SVC_REG 应 ACK,实际 0x%02X", f.Type)
	}
	_ = s1.c.Close()
	// 等待会话清理把内存表摘除
	deadline := time.Now().Add(2 * time.Second)
	for srv.services.HasAlive("node-a") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	// 2) 攻击者 u2(在 node-b)趁 node-a 离线抢注 svc:shared-id → 应被持久化归属校验拒绝
	s2 := loginNodeCert(t, srv, "node-b", 1)
	nb := "node-b"
	s2.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 3, frame.SvcRegPayload{
		NodeID:   &nb,
		Owner:    "u2",
		Services: []frame.SvcEntry{{ID: "svc:shared-id", Proto: "tcp"}},
	}))
	code, _ := s2.nextErr(t)
	if code != ErrSvcConflictCode {
		t.Fatalf("离线服务劫持应回 %s,实际 %s", ErrSvcConflictCode, code)
	}
	var regBy, nodeID string
	if err := db.QueryRow(context.Background(), `SELECT COALESCE(registered_by,''), node_id FROM services WHERE id='svc:shared-id'`).Scan(&regBy, &nodeID); err != nil {
		t.Fatal(err)
	}
	if regBy != "u1" || nodeID != "node-a" {
		t.Fatalf("DB 服务归属不得被覆盖:regBy=%q nodeID=%q", regBy, nodeID)
	}
	// silence io unused import warning if any
	_ = io.EOF
}
