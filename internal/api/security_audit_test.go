package api

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"imtree/internal/frame"
	"imtree/internal/ratelimit"
	"imtree/internal/services"
	"imtree/internal/store"
)

// H-1: 同源模式下 /proxy/ 必须强制 sandbox CSP、剔除危险响应头并拦截 Service Worker 请求。
func TestSecurityH1_ProxyHeadersAndSWBlock(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "evil=1")
		w.Header().Set("Service-Worker-Allowed", "/")
		w.Header().Set("Clear-Site-Data", `"cache"`)
		w.Header().Set("Link", `</evil.js>; rel=preload`)
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Content-Security-Policy", "default-src * 'unsafe-inline'")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<script>alert(1)</script>"))
	}))
	defer origin.Close()

	srv, gw := pxGateway(t, pxTokens)
	prov := pxStartSession(t, srv, 1, "a-prov")
	pxRegService(t, prov, 10, "alice-node", "node:web", "http")
	pxRunFakeNode(t, prov, origin.Listener.Addr().String())

	// ① 正常请求:强安全头与 sandbox CSP。
	req, _ := http.NewRequest(http.MethodGet, gw.URL+"/proxy/node:web/", nil)
	req.Header.Set("Authorization", "Bearer tok-alice")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	for _, stripped := range []string{
		"Set-Cookie",
		"Service-Worker-Allowed",
		"Clear-Site-Data",
		"Link",
		"Access-Control-Allow-Origin",
		"Access-Control-Allow-Credentials",
	} {
		if v := resp.Header.Get(stripped); v != "" {
			t.Fatalf("header %s should be stripped, got %q", stripped, v)
		}
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "sandbox") || !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("same-origin proxy must force sandbox CSP, got %q", csp)
	}
	if resp.Header.Get("Cross-Origin-Opener-Policy") != "same-origin" {
		t.Fatalf("expected COOP same-origin, got %q", resp.Header.Get("Cross-Origin-Opener-Policy"))
	}

	// ② 拦截 Service-Worker / Sec-Fetch-Dest worker 请求。
	for _, tc := range []struct {
		name, header, val string
	}{
		{"Service-Worker header", "Service-Worker", "script"},
		{"Sec-Fetch-Dest serviceworker", "Sec-Fetch-Dest", "serviceworker"},
		{"Sec-Fetch-Dest sharedworker", "Sec-Fetch-Dest", "sharedworker"},
	} {
		wreq, _ := http.NewRequest(http.MethodGet, gw.URL+"/proxy/node:web/sw.js", nil)
		wreq.Header.Set("Authorization", "Bearer tok-alice")
		wreq.Header.Set(tc.header, tc.val)
		wresp, err := http.DefaultClient.Do(wreq)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, wresp.Body)
		_ = wresp.Body.Close()
		if wresp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: expected 403, got %d", tc.name, wresp.StatusCode)
		}
	}
}

// H-3: 两不同用户使用完全相同的客户端 stream_id ("cli-3") 与相同 RID 并发开流互不干扰。
func TestSecurityH3_CrossUserSameStreamID(t *testing.T) {
	srv := newStreamServer()
	srv.auth = userAuth{}
	srv.SetStreamAuthorizer(allowAllAuthz{})
	prov := login(t, srv, 1, "a-prov")
	cliA := login(t, srv, 2, "a-cli")
	cliB := login(t, srv, 3, "b-cli")
	svcReg(t, prov, 10, "n1", "node:echo")

	const sameSID = "cli-3"
	const sameRID uint32 = 3
	svc := "node:echo"
	sid := sameSID

	cliA.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, sameRID, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc,
	}))
	if f := cliA.next(t); f.Type != frame.TypeAck {
		t.Fatalf("alice open failed: 0x%02X %s", f.Type, f.Payload)
	}
	openA := prov.next(t)
	var pA frame.StreamOpenPayload
	if err := openA.DecodeJSON(&pA); err != nil {
		t.Fatal(err)
	}

	cliB.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, sameRID, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc,
	}))
	if f := cliB.next(t); f.Type != frame.TypeAck {
		t.Fatalf("bob open failed with same stream_id: 0x%02X %s", f.Type, f.Payload)
	}
	openB := prov.next(t)
	var pB frame.StreamOpenPayload
	if err := openB.DecodeJSON(&pB); err != nil {
		t.Fatal(err)
	}
	if pA.StreamID == nil || pB.StreamID == nil || *pA.StreamID == *pB.StreamID {
		t.Fatalf("provider stream IDs must be distinct, got %v and %v", pA.StreamID, pB.StreamID)
	}

	cliA.send(t, dataFrame(sameRID, []byte("from-alice")))
	cliB.send(t, dataFrame(sameRID, []byte("from-bob")))
	for i := 0; i < 2; i++ {
		f := prov.next(t)
		if f.Type != frame.TypeData {
			t.Fatalf("expected DATA, got 0x%02X", f.Type)
		}
		prov.send(t, dataFrame(f.RID, f.Payload))
	}
	if got := cliA.next(t); !bytes.Equal(got.Payload, []byte("from-alice")) {
		t.Fatalf("alice got wrong data: %q", got.Payload)
	}
	if got := cliB.next(t); !bytes.Equal(got.Payload, []byte("from-bob")) {
		t.Fatalf("bob got wrong data: %q", got.Payload)
	}

	// Bob closes his cli-3; provider sees Bob's provStreamID and Alice's stream stays alive.
	cliB.send(t, frame.MustJSONFrame(frame.TypeClose, 50, frame.ClosePayload{StreamID: &sid}))
	if f := cliB.next(t); f.Type != frame.TypeAck {
		t.Fatalf("bob close ack expected, got 0x%02X", f.Type)
	}
	closeB := prov.next(t)
	var cpB frame.ClosePayload
	if err := closeB.DecodeJSON(&cpB); err != nil {
		t.Fatal(err)
	}
	if cpB.StreamID == nil || *cpB.StreamID != *pB.StreamID {
		t.Fatalf("provider CLOSE stream_id = %v, want %q", cpB.StreamID, *pB.StreamID)
	}
	// Alice's stream still works.
	cliA.send(t, dataFrame(sameRID, []byte("still-alice")))
	fwd := prov.next(t)
	prov.send(t, dataFrame(fwd.RID, fwd.Payload))
	if got := cliA.next(t); !bytes.Equal(got.Payload, []byte("still-alice")) {
		t.Fatalf("alice stream broken after bob closed cli-3: %q", got.Payload)
	}
}

type allowAllAuthz struct{}

func (allowAllAuthz) CanConnect(string, *services.Entry) bool { return true }

type revocableAuthz struct {
	allow atomic.Bool
}

func (a *revocableAuthz) CanConnect(userID string, ent *services.Entry) bool {
	if userID == "alice" {
		return true
	}
	return a.allow.Load()
}

// H-4: 排队中的 STREAM_OPEN 出队授槽时必须重新校验授权(防 TOCTOU)。
func TestSecurityH4_QueuedStreamOpenReauthorizes(t *testing.T) {
	srv := newStreamServer()
	srv.auth = userAuth{}
	az := &revocableAuthz{}
	az.allow.Store(true)
	srv.SetStreamAuthorizer(az)
	prov := login(t, srv, 1, "a-prov")
	bob := login(t, srv, 2, "b-cli")
	svcReg(t, prov, 10, "n1", "node:echo")

	// Fill Bob's 3 active slots.
	for i := 1; i <= 3; i++ {
		sendStreamOpen(t, bob, uint32(10+i), fmt.Sprintf("s%d", i))
		if f := bob.next(t); f.Type != frame.TypeAck {
			t.Fatalf("slot %d open failed: 0x%02X %s", i, f.Type, f.Payload)
		}
		prov.next(t)
	}
	// Queue 4th stream.
	sendStreamOpen(t, bob, 99, "s4-queued")
	bob.expectNone(t, 120*time.Millisecond)

	// Revoke Bob's access while s4 is queued.
	az.allow.Store(false)
	// Close s1 to trigger dequeue of s4.
	s1 := "s1"
	bob.send(t, frame.MustJSONFrame(frame.TypeClose, 50, frame.ClosePayload{StreamID: &s1}))
	// Bob should get CLOSE ACK and ERR_SVC_NOT_FOUND for s4 (in any order).
	gotErr := false
	for i := 0; i < 2; i++ {
		f := bob.next(t)
		if f.Type == frame.TypeErr && f.RID == 99 {
			var ep frame.ErrPayload
			_ = f.DecodeJSON(&ep)
			if ep.Code == nil || *ep.Code != ErrSvcNotFoundCode {
				t.Fatalf("expected ERR_SVC_NOT_FOUND for queued open, got %v", ep.Code)
			}
			gotErr = true
		}
	}
	if !gotErr {
		t.Fatal("expected ERR_SVC_NOT_FOUND for revoked queued STREAM_OPEN")
	}
	// Ensure slot was released (only 2 remain inflight).
	if got := srv.streams.inflightOf("bob"); got != 2 {
		t.Fatalf("expected inflight=2 after rejected dequeue, got %d", got)
	}
}

// H-5: 自注册节点(Source="self")不得通告 direct_hint="lan" 或 node.lan。
func TestSecurityH5_SelfNodeStripsPlaintextLanHint(t *testing.T) {
	srv := NewServer(&stubEnrollStore{
		stubStore: newStubStore(),
		st: NodeEnrollState{
			Found: true, Source: "self", EnrolledBy: "u1", OwnerID: "u1",
			CertSerial: "serial-1",
		},
	}, nodeTestAuth{})
	srv.SetServices(services.NewRegistry())
	srv.SetStreams(NewStreamRouter())
	srv.SetRequireNodeMTLS(true)

	cli, srvConn := newConnPair()
	go srv.ServeConn(WithVerifiedNodeCert(srvConn, "app-node1", "serial-1"))
	if _, err := cli.Write([]byte{frame.TransportID}); err != nil {
		t.Fatal(err)
	}
	var ack [1]byte
	if _, err := io.ReadFull(cli, ack[:]); err != nil {
		t.Fatal(err)
	}
	v1 := 1
	method, dev := "node_cert", "node:app-node1"
	if err := frame.WriteFrame(cli, frame.MustJSONFrame(frame.TypeAuth, 1, frame.AuthPayload{
		ProtoVersion: &v1, Method: &method, DeviceID: &dev,
	})); err != nil {
		t.Fatal(err)
	}
	if f, err := frame.ReadFrame(cli); err != nil || f.Type != frame.TypeAuthOK {
		t.Fatalf("node auth failed: %v %v", f, err)
	}
	nid := "app-node1"
	if err := frame.WriteFrame(cli, frame.MustJSONFrame(frame.TypeSvcReg, 2, frame.SvcRegPayload{
		NodeID: &nid,
		Owner:  "u1",
		Services: []frame.SvcEntry{{
			ID:         "app-node1:http",
			Proto:      "http",
			DirectHint: "lan",
			Node:       map[string]any{"lan": "192.168.1.1:80", "relay": "192.168.1.50:9443"},
		}},
	})); err != nil {
		t.Fatal(err)
	}
	if f, err := frame.ReadFrame(cli); err != nil || f.Type != frame.TypeAck {
		t.Fatalf("svc_reg failed: %v %v", f, err)
	}
	_ = cli.Close()

	ent, ok := srv.services.Lookup("app-node1:http")
	if !ok {
		t.Fatal("service not registered")
	}
	if ent.DirectHint != "relay" {
		t.Fatalf("DirectHint = %q, want relay", ent.DirectHint)
	}
	if _, hasLan := ent.Node["lan"]; hasLan {
		t.Fatalf("node.lan should be stripped for self-enrolled nodes, got %#v", ent.Node)
	}
	if ent.Node["relay"] != "192.168.1.50:9443" {
		t.Fatalf("TLS node.relay should be preserved, got %#v", ent.Node)
	}
}

type nodeTestAuth struct{}

func (nodeTestAuth) Authenticate(string, *frame.AuthPayload) (*AuthenticateResult, error) {
	return nil, nil
}

type stubEnrollStore struct {
	*stubStore
	st NodeEnrollState
}

func (s *stubEnrollStore) NodeEnrollment(context.Context, string) (NodeEnrollState, error) {
	return s.st, nil
}

func (s *stubEnrollStore) ResolveActiveUser(_ context.Context, ident string) (string, bool, error) {
	return ident, true, nil
}

// M-2: TempForwardAuthorizer 短 TTL 复验 forward grant 且有界淘汰。
func TestSecurityM2_TempForwardCacheRevalidateAndBound(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	calls := 0
	st := &revalidateStub{
		entry: store.TempAuthEntry{
			SessionID: "s1", ShareID: "sh1", ServiceID: "svc1",
			IssuerUserID: "bob", ServiceOwnerUserID: "alice",
			ForwardGrantID: "g1", SessionExpiresAt: now.Unix() + 600, ShareExpiresAt: now.Unix() + 600,
		},
		valid:  true,
		onCall: func() { calls++ },
	}
	authz := NewTempForwardAuthorizer(st)
	authz.SetClock(func() time.Time { return now })

	if _, ok := authz.lookupBrowser(context.Background(), "tok", "alice", "svc1"); !ok {
		t.Fatal("initial lookup should succeed")
	}
	if calls != 1 {
		t.Fatalf("expected 1 DB call, got %d", calls)
	}
	// Within TTL: cached.
	now = now.Add(5 * time.Second)
	if _, ok := authz.lookupBrowser(context.Background(), "tok", "alice", "svc1"); !ok || calls != 1 {
		t.Fatalf("expected cache hit within TTL, ok=%v calls=%d", ok, calls)
	}
	// Past TTL and grant invalidated: must re-check and deny.
	now = now.Add(10 * time.Second)
	st.valid = false
	if _, ok := authz.lookupBrowser(context.Background(), "tok", "alice", "svc1"); ok {
		t.Fatal("expected denial after forward grant invalidated and TTL elapsed")
	}

	// Verify bounded cache size.
	for i := 0; i < maxTempCacheEntries+50; i++ {
		authz.put(fmt.Sprintf("k-%d", i), store.TempAuthEntry{
			ShareID: fmt.Sprintf("sh-%d", i), SessionExpiresAt: now.Unix() + 600, ShareExpiresAt: now.Unix() + 600,
		})
	}
	authz.mu.RLock()
	size := len(authz.m)
	authz.mu.RUnlock()
	if size > maxTempCacheEntries {
		t.Fatalf("cache exceeded max bound: %d > %d", size, maxTempCacheEntries)
	}
}

type revalidateStub struct {
	entry  store.TempAuthEntry
	valid  bool
	onCall func()
}

func (r *revalidateStub) TempSessionByTokenHash(context.Context, string, int64) (store.TempAuthEntry, bool, error) {
	if r.onCall != nil {
		r.onCall()
	}
	return r.entry, r.valid, nil
}

func (r *revalidateStub) TempSessionByAgentID(context.Context, string, int64) (store.TempAuthEntry, bool, error) {
	return r.entry, r.valid, nil
}

func (r *revalidateStub) TempForwardGrantStillValid(context.Context, string, string, string, int64) (bool, error) {
	return r.valid, nil
}

// M-3: LAN 票据单用户上限、SVC_REG 条目上限、控制面限速、/proxy/ 并发槽限制。
func TestSecurityM3_LimitsAndQuotas(t *testing.T) {
	srv := newStreamServer()
	srv.SetLimiter(ratelimit.New(ratelimit.DefaultRules()))
	prov := login(t, srv, 1, "a-prov")

	// ① SVC_REG 条目超过 64 条应拒。
	nid := "n1"
	many := make([]frame.SvcEntry, maxSvcRegServices+1)
	for i := range many {
		many[i] = frame.SvcEntry{ID: fmt.Sprintf("s-%d", i), Proto: "tcp"}
	}
	prov.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 10, frame.SvcRegPayload{NodeID: &nid, Services: many}))
	if code, _ := prov.nextErr(t); code != ErrBadFrameCode {
		t.Fatalf("SVC_REG overflow expected ERR_BAD_FRAME, got %s", code)
	}

	// ② LAN 票据单用户上限(32)。
	var provSess *Session
	srv.registry.mu.RLock()
	for _, set := range srv.registry.users {
		for s := range set {
			provSess = s
			break
		}
		if provSess != nil {
			break
		}
	}
	srv.registry.mu.RUnlock()
	if provSess == nil {
		t.Fatal("expected logged-in session")
	}
	ent := &services.Entry{SvcEntry: frame.SvcEntry{ID: "svc1"}, NodeID: "n1"}
	for i := 0; i < maxLanTicketsPerUser; i++ {
		if _, _, ok := srv.issueLanTicket(provSess, ent); !ok {
			t.Fatalf("ticket %d should succeed", i)
		}
	}
	if _, _, ok := srv.issueLanTicket(provSess, ent); ok {
		t.Fatal("ticket beyond per-user cap must be rejected")
	}

	// ③ /proxy/ 并发槽上限(8)。
	for i := 0; i < MaxUserProxyStreams; i++ {
		if !srv.streams.acquireProxySlot("user:alice") {
			t.Fatalf("proxy slot %d should succeed", i)
		}
	}
	if srv.streams.acquireProxySlot("user:alice") {
		t.Fatal("proxy slot beyond MaxUserProxyStreams must be rejected")
	}
	srv.streams.releaseProxySlot("user:alice")
	if !srv.streams.acquireProxySlot("user:alice") {
		t.Fatal("proxy slot should succeed after release")
	}
}

// M-4: node_cert 会话帧类型白名单 + 过期会话强制断连。
func TestSecurityM4_NodeCertAllowlistAndSessionExpiry(t *testing.T) {
	// ① node_cert 白名单:禁 MSG/SVC_LIST/GRP_ADD。
	srv := newStreamServer()
	cli, srvConn := newConnPair()
	go srv.ServeConn(WithVerifiedNodeCert(srvConn, "n-cert", "ser-1"))
	_, _ = cli.Write([]byte{frame.TransportID})
	var b [1]byte
	_, _ = io.ReadFull(cli, b[:])
	v1 := 1
	method, dev := "node_cert", "node:n-cert"
	_ = frame.WriteFrame(cli, frame.MustJSONFrame(frame.TypeAuth, 1, frame.AuthPayload{
		ProtoVersion: &v1, Method: &method, DeviceID: &dev,
	}))
	if f, err := frame.ReadFrame(cli); err != nil || f.Type != frame.TypeAuthOK {
		t.Fatalf("node auth failed: %v %v", f, err)
	}
	for _, ft := range []uint8{frame.TypeMsg, frame.TypeSvcList, frame.TypeGrpAdd} {
		_ = frame.WriteFrame(cli, frame.MustJSONFrame(ft, 2, map[string]any{}))
		f, err := frame.ReadFrame(cli)
		if err != nil || f.Type != frame.TypeErr {
			t.Fatalf("node frame 0x%02X should be ERR, got %v err=%v", ft, f, err)
		}
		var ep frame.ErrPayload
		_ = f.DecodeJSON(&ep)
		if ep.Code == nil || *ep.Code != ErrScopeDenied {
			t.Fatalf("node frame 0x%02X expected ERR_SCOPE_DENIED, got %v", ft, ep.Code)
		}
	}
	_ = cli.Close()

	// ② 过期会话应收到 ERR_TOKEN_EXPIRED 并断开。
	srvExp := NewServer(newStubStore(), shortExpAuth{ttl: -1 * time.Second})
	c2, s2 := newConnPair()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srvExp.ServeConn(s2)
	}()
	_, _ = c2.Write([]byte{frame.TransportID})
	_, _ = io.ReadFull(c2, b[:])
	_ = frame.WriteFrame(c2, authFrame(1, "exp-dev"))
	// AUTH_OK then ERR_TOKEN_EXPIRED.
	f1, err := frame.ReadFrame(c2)
	if err != nil || f1.Type != frame.TypeAuthOK {
		t.Fatalf("expected AUTH_OK, got %v %v", f1, err)
	}
	f2, err := frame.ReadFrame(c2)
	if err != nil || f2.Type != frame.TypeErr {
		t.Fatalf("expected ERR_TOKEN_EXPIRED, got %v %v", f2, err)
	}
	var ep frame.ErrPayload
	_ = f2.DecodeJSON(&ep)
	if ep.Code == nil || *ep.Code != ErrTokenExpired {
		t.Fatalf("expected %s, got %v", ErrTokenExpired, ep.Code)
	}
	<-done
	_ = c2.Close()
}

type shortExpAuth struct{ ttl time.Duration }

func (a shortExpAuth) Authenticate(_ string, p *frame.AuthPayload) (*AuthenticateResult, error) {
	exp := time.Now().Add(a.ttl).UTC().Format(time.RFC3339)
	return &AuthenticateResult{
		AuthResult: AuthResult{UserID: "user:u1", DeviceID: *p.DeviceID, ExpiresAt: exp},
		OK:         &frame.AuthOKPayload{ExpiresAt: &exp},
	}, nil
}

type convTempRevokerStub struct {
	*stubStore
	mu     sync.Mutex
	calls  []string
	shares map[string][]string
}

func (s *convTempRevokerStub) RevokeTempSharesForConvMember(_ context.Context, convID, userID, reason string, _ int64) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := convID + "|" + userID + "|" + reason
	s.calls = append(s.calls, key)
	return s.shares[userID], nil
}

func (s *convTempRevokerStub) MemberIDs(convID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stubStore.MemberIDs(convID)
}

func (s *convTempRevokerStub) RemoveMember(convID, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stubStore.RemoveMember(convID, userID)
}

func (s *convTempRevokerStub) LeaveConv(convID, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stubStore.LeaveConv(convID, userID)
}

func (s *convTempRevokerStub) MemberRole(convID, userID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stubStore.MemberRole(convID, userID)
}

func (s *convTempRevokerStub) IsMember(convID, userID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stubStore.IsMember(convID, userID)
}

func (s *convTempRevokerStub) ConvType(convID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stubStore.ConvType(convID)
}

func (s *convTempRevokerStub) ConvState(convID string) (bool, bool, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stubStore.ConvState(convID)
}

// M-2: GRP_KICK / GRP_LEAVE 必须调用 RevokeTempSharesForConvMember 并清掉该成员的缓存。
func TestSecurityM2_GrpKickLeaveRevokesTempShares(t *testing.T) {
	base := grpStore()
	base.roles["c1/u3"] = "member"
	base.members["c1"] = []string{"u1", "u2", "u3"}
	st := &convTempRevokerStub{
		stubStore: base,
		shares: map[string][]string{
			"u2": {"sh-u2"},
			"u3": {"sh-u3"},
		},
	}
	srv := NewServer(st, exactUserAuth{
		"d-u1": "u1",
		"d-u3": "u3",
	})
	now := time.Now().Unix()
	tfStore := &revalidateStub{
		entry: store.TempAuthEntry{
			SessionID: "s-u2", ShareID: "sh-u2", ServiceID: "svc1",
			IssuerUserID: "u2", ServiceOwnerUserID: "u1",
			ForwardGrantID: "g-fwd", SessionExpiresAt: now + 600, ShareExpiresAt: now + 600,
		},
		valid: true,
	}
	srv.SetTempShares(tfStore)
	srv.temp.put("b:u2", tfStore.entry)
	srv.temp.put("b:u3", store.TempAuthEntry{
		SessionID: "s-u3", ShareID: "sh-u3", ServiceID: "svc1",
		IssuerUserID: "u3", ServiceOwnerUserID: "u1",
		ForwardGrantID: "g-fwd", SessionExpiresAt: now + 600, ShareExpiresAt: now + 600,
	})

	owner := login(t, srv, 1, "d-u1")
	leaver := login(t, srv, 2, "d-u3")

	// Kick u2 and wait for NOTE(kp) broadcast on leaver before sending GRP_LEAVE.
	owner.send(t, grpKickFrame(10, "c1", "u2"))
	if f := owner.next(t); f.Type != frame.TypeAck {
		t.Fatalf("GRP_KICK ack expected, got 0x%02X %s", f.Type, f.Payload)
	}
	if f := leaver.next(t); f.Type != frame.TypeNote {
		t.Fatalf("expected NOTE(kp) on leaver after kick, got 0x%02X %s", f.Type, f.Payload)
	}
	srv.temp.mu.RLock()
	_, u2Cached := srv.temp.m["b:u2"]
	_, u3Still := srv.temp.m["b:u3"]
	srv.temp.mu.RUnlock()
	if u2Cached || !u3Still {
		t.Fatalf("kick should invalidate only u2 cache: u2=%v u3=%v", u2Cached, u3Still)
	}

	// u3 leaves.
	leaver.send(t, grpLeaveFrame(11, "c1"))
	if f := leaver.next(t); f.Type != frame.TypeAck {
		t.Fatalf("GRP_LEAVE ack expected, got 0x%02X %s", f.Type, f.Payload)
	}
	srv.temp.mu.RLock()
	_, u3Cached := srv.temp.m["b:u3"]
	srv.temp.mu.RUnlock()
	if u3Cached {
		t.Fatal("leave should invalidate u3 cache")
	}

	st.mu.Lock()
	calls := append([]string(nil), st.calls...)
	st.mu.Unlock()
	wantKick := "c1|u2|conv_member_kicked"
	wantLeave := "c1|u3|conv_member_left"
	if len(calls) != 2 || calls[0] != wantKick || calls[1] != wantLeave {
		t.Fatalf("unexpected revoke calls: %#v (want %q, %q)", calls, wantKick, wantLeave)
	}
}

type exactUserAuth map[string]string

func (m exactUserAuth) Authenticate(_ string, p *frame.AuthPayload) (*AuthenticateResult, error) {
	uid, ok := m[*p.DeviceID]
	if !ok {
		uid = *p.DeviceID
	}
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	return &AuthenticateResult{
		AuthResult: AuthResult{UserID: uid, DeviceID: *p.DeviceID, ExpiresAt: exp},
		OK:         &frame.AuthOKPayload{ExpiresAt: &exp},
	}, nil
}
