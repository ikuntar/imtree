package imtreeclient

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"imtree/internal/frame"
)

func TestUpstreamTypeCloseClosesLocalSink(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()

	u := newUpstream(ctx, &sess{conn: clientConn, deviceID: "d1"}, newPending())
	localA, localB := net.Pipe()
	defer localA.Close()

	const rid uint32 = 42
	if !u.addStreamSink(rid, "cli-42", localB) {
		t.Fatal("addStreamSink failed")
	}

	done := make(chan struct{})
	go u.readLoop(done)

	sid := "cli-42"
	if err := frame.WriteFrame(serverConn, frame.MustJSONFrame(frame.TypeClose, 0, frame.ClosePayload{
		StreamID: &sid,
	})); err != nil {
		t.Fatalf("WriteFrame TypeClose: %v", err)
	}

	buf := make([]byte, 1)
	_ = localA.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := localA.Read(buf); err == nil {
		t.Fatal("expected localA.Read to fail after TypeClose closed localB")
	}
	_ = serverConn.Close()
	<-done
}

func TestAccessTokenPersistenceAndReuse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store := FileStore{Path: path}
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if err := store.Save(State{
		DeviceID:        "eng-1234",
		Refresh:         "ref-tok",
		AccessToken:     "acc-tok",
		AccessExpiresAt: exp,
	}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	c := &Client{Store: store}
	if err := c.ensureKeys(); err != nil {
		t.Fatalf("ensureKeys: %v", err)
	}
	if c.accessToken != "acc-tok" || !c.accessTokenUsable() {
		t.Fatalf("expected usable access token, got token=%q exp=%q", c.accessToken, c.accessExpiresAt)
	}
}
