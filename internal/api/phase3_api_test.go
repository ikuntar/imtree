package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"imtree/internal/bwlimit"
	"imtree/internal/frame"
	"imtree/internal/services"
)

type captureRevokeStore struct {
	*stubStore
	mu       sync.Mutex
	revokeAt int64
}

func (c *captureRevokeStore) MessageMeta(convID string, seq uint64) (string, int64, bool, error) {
	return "alice", time.Now().Unix(), true, nil
}
func (c *captureRevokeStore) RevokeTarget(convID string, targetSeq uint64, now int64) (uint64, error) {
	c.mu.Lock()
	c.revokeAt = now
	c.mu.Unlock()
	return targetSeq, nil
}

func TestPhase3_APIDefects(t *testing.T) {
	// M-4: GRP_KICK rejects self-kick & handleRevoke passes millisecond timestamp
	st := &captureRevokeStore{stubStore: newStubStore()}
	st.types["g1"] = "grp"
	st.members["g1"] = []string{"alice", "bob"}
	st.roles["g1/alice"] = "owner"
	srv := NewServer(st, &userAuth{})
	cli := start(t, srv)
	cli.send(t, authFrame(1, "alice-dev"))
	if f := cli.next(t); f.Type != frame.TypeAuthOK {
		t.Fatalf("AUTH_OK expected, got 0x%02X", f.Type)
	}

	kickID := "alice"
	cid := "g1"
	cli.send(t, frame.MustJSONFrame(frame.TypeGrpKick, 10, frame.GrpKickPayload{
		ConvID: &cid, UserID: &kickID,
	}))
	f := cli.next(t)
	if f.Type != frame.TypeErr {
		t.Fatalf("self-kick expected ERR, got 0x%02X", f.Type)
	}

	cmid := "cm-rev"
	kind := "revoke"
	cli.send(t, frame.MustJSONFrame(frame.TypeMsg, 11, frame.MsgPayload{
		ConvID: &cid, ClientMsgID: &cmid, Kind: &kind,
		Head: map[string]any{"reply": 1},
	}))
	if f := cli.next(t); f.Type != frame.TypeMsgAck {
		t.Fatalf("revoke expected MSG_ACK, got 0x%02X (%s)", f.Type, f.Payload)
	}
	st.mu.Lock()
	ts := st.revokeAt
	st.mu.Unlock()
	if ts < 1_000_000_000_000 {
		t.Fatalf("RevokeTarget timestamp = %d, want milliseconds", ts)
	}

	// M-4: closeAfterFlush stops read loop from processing pipelined frames
	srv2 := NewServer(newStubStore(), &userAuth{})
	c1, s1 := newConnPair()
	done := make(chan struct{})
	go func() {
		srv2.ServeConn(s1)
		close(done)
	}()
	_, _ = c1.Write([]byte{frame.TransportID})
	var ack [1]byte
	_, _ = c1.Read(ack[:])
	_ = frame.WriteFrame(c1, authFrame(1, "alice-d2"))
	_, _ = frame.ReadFrame(c1) // AUTH_OK
	// Write malformed frame followed by valid PING asynchronously (net.Pipe is unbuffered)
	go func() {
		_ = frame.WriteFrame(c1, &frame.Frame{Header: frame.Header{Ver: 1, Type: frame.TypeMsg}, Payload: []byte("{bad")})
		_ = frame.WriteFrame(c1, frame.MustJSONFrame(frame.TypePing, 99, frame.PingPayload{Nonce: "n"}))
	}()
	if f, err := frame.ReadFrame(c1); err != nil || f.Type != frame.TypeErr {
		t.Fatalf("expected ERR after bad frame, got (%v, %v)", f, err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ServeConn did not exit after closeAfterFlush")
	}
	_ = c1.Close()
}

func TestPhase3_ProxyAllowlistAndIsolation(t *testing.T) {
	srv := NewServer(newStubStore(), &userAuth{})
	reg := services.NewRegistry()
	srv.SetServices(reg)
	srv.SetStreams(NewStreamRouter())

	prov := pxStartSession(t, srv, 1, "alice-prov")
	pxRegService(t, prov, 10, "alice-node-tcp", "node:tcp", "tcp")
	pxRegService(t, prov, 11, "alice-node-web", "node:web", "http")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			t.Errorf("upstream received Cookie header: %q", r.Header.Get("Cookie"))
		}
		http.SetCookie(w, &http.Cookie{Name: "evil", Value: "1"})
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	pxRunFakeNode(t, prov, upstream.Listener.Addr().String())

	p := NewHTTPProxy(srv)
	p.SetTokenVerifier(func(tok string) (string, error) { return "alice", nil })

	// Non-http/ws (tcp) rejected with 502
	req := httptest.NewRequest(http.MethodGet, "/proxy/node:tcp/", nil)
	req.Header.Set("Authorization", "Bearer ok")
	rec := httptest.NewRecorder()
	p.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("tcp proxy status = %d, want 502", rec.Code)
	}

	// HTTP strips Cookie / Set-Cookie and sets security headers
	req = httptest.NewRequest(http.MethodGet, "/proxy/node:web/", nil)
	req.Header.Set("Authorization", "Bearer ok")
	req.Header.Set("Cookie", "sid=secret")
	rec = httptest.NewRecorder()
	p.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("http proxy status = %d, want 200", rec.Code)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("Set-Cookie leaked: %q", rec.Header().Get("Set-Cookie"))
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	_ = context.Background
	_ = bwlimit.New
}
