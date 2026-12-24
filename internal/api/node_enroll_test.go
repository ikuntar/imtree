// node_enroll_test.go:节点自助注册强制校验(node_cert/SVC_REG/LAN_AUTH_REQ)、
// 节点口仅 node_cert 鉴权、证书序列号透传、KickNode 踢线与 LAN 票据清理。
// 桩 enrollTestStore 注入 NodeEnrollment 状态;其余复用 api_test/lanrelay_test helper。
package api

import (
	"context"
	"sync"
	"testing"
	"time"

	"imtree/internal/frame"
	"imtree/internal/services"
)

// enrollTestStore 在 stubStore 基础上注入节点自助注册状态(NodeEnrollment)。
type enrollTestStore struct {
	*stubStore
	emu    sync.Mutex
	states map[string]NodeEnrollState
}

func newEnrollStore() *enrollTestStore {
	return &enrollTestStore{stubStore: newStubStore(), states: map[string]NodeEnrollState{}}
}

func (s *enrollTestStore) NodeEnrollment(_ context.Context, nodeID string) (NodeEnrollState, error) {
	s.emu.Lock()
	defer s.emu.Unlock()
	st, ok := s.states[nodeID]
	if !ok {
		return NodeEnrollState{}, nil
	}
	return st, nil
}

func (s *enrollTestStore) setState(nodeID string, st NodeEnrollState) {
	s.emu.Lock()
	defer s.emu.Unlock()
	s.states[nodeID] = st
}

// sessionOfUser 取某用户当前在线会话(测试内直调 issueLanTicket 用)。
func sessionOfUser(t *testing.T, srv *Server, uid string) *Session {
	t.Helper()
	ss := srv.Registry().SessionsOf(uid)
	if len(ss) == 0 {
		t.Fatalf("用户 %q 无在线会话", uid)
	}
	return ss[0]
}

// loginNodeCertSerial 走真实 node_cert AUTH(带证书 CN+序列号的节点口会话)。
func loginNodeCertSerial(t *testing.T, srv *Server, cn, serial string, rid uint32) *side {
	t.Helper()
	s := startNodeCertSide(t, srv, cn, serial)
	pv, method, dev := 1, "node_cert", "node:"+cn
	s.send(t, frame.MustJSONFrame(frame.TypeAuth, rid, frame.AuthPayload{
		ProtoVersion: &pv, Method: &method, DeviceID: &dev,
	}))
	f := s.next(t)
	if f.Type != frame.TypeAuthOK || f.RID != rid {
		t.Fatalf("node_cert AUTH 应成功(rid=%d),实际 0x%02X rid=%d 载荷 %s", rid, f.Type, f.RID, f.Payload)
	}
	return s
}

// ① 自助注册节点 node_cert 鉴权:证书序列号不匹配/已吊销/属主停用/登记序列号
// 为空 → ERR_NOT_AUTHENTICATED;序列号匹配(大小写不敏感)→ AUTH_OK 且标记
// nodeCertAuthed。
func TestNodeCertAuthSelfEnrollmentChecks(t *testing.T) {
	st := newEnrollStore()
	srv := NewServer(st, &stubAuth{})

	base := NodeEnrollState{Source: "self", EnrolledBy: "u1", CertSerial: "AA11", Found: true}
	st.setState("n1", base)

	cases := []struct {
		name   string
		serial string
		mutate func(*NodeEnrollState)
	}{
		{"序列号不匹配", "BB22", nil},
		{"序列号为空", "", nil},
		{"已吊销", "AA11", func(s *NodeEnrollState) { s.Revoked = true }},
		{"属主停用", "AA11", func(s *NodeEnrollState) { s.OwnerDisabled = true }},
		{"登记序列号为空", "AA11", func(s *NodeEnrollState) { s.CertSerial = "" }},
	}
	for i, tc := range cases {
		state := base
		if tc.mutate != nil {
			tc.mutate(&state)
		}
		st.setState("n1", state)
		s := startNodeCertSide(t, srv, "n1", tc.serial)
		pv, method, dev := 1, "node_cert", "node:n1"
		s.send(t, frame.MustJSONFrame(frame.TypeAuth, 1, frame.AuthPayload{
			ProtoVersion: &pv, Method: &method, DeviceID: &dev,
		}))
		code, rid := s.nextErr(t)
		if code != ErrNotAuthenticated || rid != 1 {
			t.Fatalf("[%s/%d] 应回 %s,实际 %s(rid=%d)", tc.name, i, ErrNotAuthenticated, code, rid)
		}
	}

	// 匹配(大小写不敏感)→ 通过并打 nodeCertAuthed。
	st.setState("n1", NodeEnrollState{Source: "self", EnrolledBy: "u1", CertSerial: "aa11", Found: true})
	good := loginNodeCertSerial(t, srv, "n1", "AA11", 1)
	sessions := srv.Registry().SessionsOf("node:n1")
	if len(sessions) != 1 || !sessions[0].IsNodeCertAuth() {
		t.Fatalf("AUTH_OK 后节点会话应标记 IsNodeCertAuth=true,实际 %d 条", len(sessions))
	}
	_ = good
}

// ② legacy/静态节点(store 无状态、或 Source!="self")完全保持原行为。
func TestNodeCertAuthLegacyStaticUnchanged(t *testing.T) {
	st := newEnrollStore()
	srv := NewServer(st, &stubAuth{})

	// store 无状态(Found=false):无序列号也通过。
	loginNodeCertSerial(t, srv, "legacy-a", "", 1)

	// Source="static"(非 self):即便登记序列号与会话证书不同也不拦。
	st.setState("legacy-b", NodeEnrollState{Source: "static", CertSerial: "OTHER", Found: true})
	loginNodeCertSerial(t, srv, "legacy-b", "MYCERT", 1)
}

// ③ 节点口(:8445 mTLS 连接)用 password 登录 → ERR_SCOPE_DENIED。
func TestNodePortPasswordAuthRejected(t *testing.T) {
	srv := NewServer(newEnrollStore(), &stubAuth{})
	s := startNodeSide(t, srv, "n-pw")
	pv, method, dev := 1, "password", "d-pw"
	s.send(t, frame.MustJSONFrame(frame.TypeAuth, 1, frame.AuthPayload{
		ProtoVersion: &pv, Method: &method, Username: "alice", Password: "pw", DeviceID: &dev,
	}))
	if code, rid := s.nextErr(t); code != ErrScopeDenied || rid != 1 {
		t.Fatalf("节点口 password 登录应回 %s(rid=1),实际 %s(rid=%d)", ErrScopeDenied, code, rid)
	}
}

// ④ 自助注册节点 SVC_REG:owner 非绑定账号 → 拒;匹配 → ACK;换证后序列号
// 不匹配 → 拒;已吊销/属主停用 → 拒。
func TestSvcRegSelfNodeBindingEnforced(t *testing.T) {
	st := newEnrollStore()
	srv := NewServer(st, &stubAuth{})
	srv.SetServices(services.NewRegistry())
	srv.SetStreams(NewStreamRouter())
	srv.SetRequireNodeMTLS(true)

	st.setState("n1", NodeEnrollState{Source: "self", EnrolledBy: "u1", CertSerial: "AA11", Found: true})
	node := loginNodeCertSerial(t, srv, "n1", "AA11", 1)
	nid := "n1"
	svc := []frame.SvcEntry{{ID: "n1:web", Name: "web", Proto: "tcp"}}

	reg := func(rid uint32, owner string) {
		node.send(t, frame.MustJSONFrame(frame.TypeSvcReg, rid, frame.SvcRegPayload{
			NodeID: &nid, Owner: owner, Services: svc,
		}))
	}

	// owner 非绑定账号。
	reg(2, "u2")
	if code, rid := node.nextErr(t); code != ErrScopeDenied || rid != 2 {
		t.Fatalf("owner 非绑定账号应回 %s(rid=2),实际 %s(rid=%d)", ErrScopeDenied, code, rid)
	}
	if _, ok := srv.services.Lookup("n1:web"); ok {
		t.Fatal("被拒注册不应进内存注册表")
	}

	// 绑定账号匹配 → ACK。
	reg(3, "u1")
	if f := node.next(t); f.Type != frame.TypeAck || f.RID != 3 {
		t.Fatalf("匹配 owner 应 ACK,实际 0x%02X rid=%d 载荷 %s", f.Type, f.RID, f.Payload)
	}

	// 换证:登记序列号变更 → 拒。
	st.setState("n1", NodeEnrollState{Source: "self", EnrolledBy: "u1", CertSerial: "CC33", Found: true})
	reg(4, "u1")
	if code, _ := node.nextErr(t); code != ErrScopeDenied {
		t.Fatalf("证书序列号不匹配应回 %s,实际 %s", ErrScopeDenied, code)
	}

	// 已吊销 → 拒。
	st.setState("n1", NodeEnrollState{Source: "self", EnrolledBy: "u1", CertSerial: "AA11", Revoked: true, Found: true})
	reg(5, "u1")
	if code, _ := node.nextErr(t); code != ErrScopeDenied {
		t.Fatalf("已吊销节点 SVC_REG 应回 %s,实际 %s", ErrScopeDenied, code)
	}

	// 属主停用 → 拒。
	st.setState("n1", NodeEnrollState{Source: "self", EnrolledBy: "u1", CertSerial: "AA11", OwnerDisabled: true, Found: true})
	reg(6, "u1")
	if code, _ := node.nextErr(t); code != ErrScopeDenied {
		t.Fatalf("属主停用节点 SVC_REG 应回 %s,实际 %s", ErrScopeDenied, code)
	}
}

// ⑤ Server.KickNode:踢在线节点会话(ERR_NOT_AUTHENTICATED)、清内存注册表、
// 撤销该节点未消费 LAN 票据。
func TestServerKickNode(t *testing.T) {
	st := newEnrollStore()
	srv := NewServer(st, &stubAuth{})
	srv.SetServices(services.NewRegistry())
	srv.SetStreams(NewStreamRouter())
	srv.SetRequireNodeMTLS(true)

	st.setState("n1", NodeEnrollState{Source: "self", EnrolledBy: "u1", CertSerial: "AA11", Found: true})
	node := loginNodeCertSerial(t, srv, "n1", "AA11", 1)
	nid := "n1"
	node.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 2, frame.SvcRegPayload{
		NodeID: &nid, Owner: "u1", LanRelay: "10.0.0.1:9443",
		Services: []frame.SvcEntry{{ID: "n1:web", Proto: "tcp"}},
	}))
	if f := node.next(t); f.Type != frame.TypeAck || f.RID != 2 {
		t.Fatalf("SVC_REG 应 ACK,实际 0x%02X %s", f.Type, f.Payload)
	}
	ent, ok := srv.services.Lookup("n1:web")
	if !ok {
		t.Fatal("n1:web 应已注册")
	}
	cli := login(t, srv, 3, "cli-dev")
	_ = cli
	token, _, tokOK := srv.issueLanTicket(sessionOfUser(t, srv, "u1"), ent)
	if !tokOK || token == "" {
		t.Fatal("应签发 LAN 票据")
	}

	if n := srv.KickNode("n1", "证书已吊销"); n != 1 {
		t.Fatalf("应踢 1 条节点会话,实际 %d", n)
	}
	if code, _ := node.nextErr(t); code != ErrNotAuthenticated {
		t.Fatalf("被踢节点会话应回 %s,实际 %s", ErrNotAuthenticated, code)
	}
	if _, ok := srv.services.Lookup("n1:web"); ok {
		t.Fatal("KickNode 后内存注册表应清空该节点条目")
	}
	if _, ok := srv.consumeLanTicket(token, "n1", time.Now()); ok {
		t.Fatal("KickNode 后该节点 LAN 票据应失效")
	}
}

// ⑥ LAN 票据:lanTicketStore.revokeNode 只删指定节点票据,其他节点不受影响。
func TestLanTicketRevokeNode(t *testing.T) {
	srv := NewServer(newEnrollStore(), &stubAuth{})
	login(t, srv, 1, "cli-d")
	cli := sessionOfUser(t, srv, "u1")
	entA := &services.Entry{SvcEntry: frame.SvcEntry{ID: "na:web"}, NodeID: "na"}
	entB := &services.Entry{SvcEntry: frame.SvcEntry{ID: "nb:web"}, NodeID: "nb"}
	tokA, _, okA := srv.issueLanTicket(cli, entA)
	tokB, _, okB := srv.issueLanTicket(cli, entB)
	if !okA || !okB {
		t.Fatal("应签发两张 LAN 票据")
	}
	srv.lanTickets.revokeNode("na")
	if _, ok := srv.consumeLanTicket(tokA, "na", time.Now()); ok {
		t.Fatal("revokeNode 后 na 票据应失效")
	}
	if _, ok := srv.consumeLanTicket(tokB, "nb", time.Now()); !ok {
		t.Fatal("revokeNode 不应影响其他节点票据")
	}
}

// ⑦ LAN_AUTH_REQ:自助注册节点核验前被吊销 → LAN_AUTH_RESP ok=false
// ERR_SCOPE_DENIED(票据被消费但不放行)。
func TestLanAuthReqSelfNodeRevokedDenied(t *testing.T) {
	st := newEnrollStore()
	srv := NewServer(st, &stubAuth{})
	srv.SetServices(services.NewRegistry())
	srv.SetStreams(NewStreamRouter())

	st.setState("n1", NodeEnrollState{Source: "self", EnrolledBy: "u1", CertSerial: "AA11", Found: true})
	node := loginNodeCertSerial(t, srv, "n1", "AA11", 1)
	nid := "n1"
	node.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 2, frame.SvcRegPayload{
		NodeID: &nid, Owner: "u1", LanRelay: "10.0.0.1:9443",
		Services: []frame.SvcEntry{{ID: "n1:web", Proto: "tcp"}},
	}))
	if f := node.next(t); f.Type != frame.TypeAck {
		t.Fatalf("SVC_REG 应 ACK,实际 0x%02X %s", f.Type, f.Payload)
	}
	cli := login(t, srv, 3, "dc")
	detail := openLanRelay(t, cli, 4, "s1", "n1:web", true)
	ticket, _ := detail["ticket"].(string)
	if ticket == "" {
		t.Fatal("应返回 LAN ticket")
	}

	// 吊销后核验 → ok=false ERR_SCOPE_DENIED。
	st.setState("n1", NodeEnrollState{Source: "self", EnrolledBy: "u1", CertSerial: "AA11", Revoked: true, Found: true})
	resp := sendLanAuthReq(t, node, 5, ticket)
	if resp.OK == nil || *resp.OK {
		t.Fatalf("已吊销节点 LAN 核验应 ok=false,实际 %+v", resp)
	}
	if resp.Code != ErrScopeDenied {
		t.Fatalf("应回 %s,实际 %q", ErrScopeDenied, resp.Code)
	}
}
