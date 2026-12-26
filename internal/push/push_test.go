package push

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"imtree/internal/store"
)

func TestVAPIDPersistAndJWT(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pki", "vapid.key")
	k1, err := LoadOrGenerateVAPID(path, "mailto:test@example.com")
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrGenerateVAPID(path, "mailto:test@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if k1.PublicKeyBase64() != k2.PublicKeyBase64() {
		t.Fatalf("persisted key mismatch")
	}
	hdr, err := k2.Authorization("https://push.example.com/sub/abc", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hdr, "vapid t=") || !strings.Contains(hdr, ", k="+k1.PublicKeyBase64()) {
		t.Fatalf("unexpected header: %s", hdr)
	}
}

func TestRFC8291RoundTrip(t *testing.T) {
	uaPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authSecret := make([]byte, 16)
	_, _ = rand.Read(authSecret)
	p256dhB64 := base64.RawURLEncoding.EncodeToString(uaPriv.PublicKey().Bytes())
	authB64 := base64.RawURLEncoding.EncodeToString(authSecret)

	want := []byte(`{"type":"wake","conv_id":"c-1","unread":3,"mention":true}`)
	ct, err := EncryptRFC8291(want, p256dhB64, authB64)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptRFC8291(ct, uaPriv, authSecret)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("round-trip mismatch: got %q want %q", got, want)
	}
}

func TestSSRFBlocksPrivateAndHTTP(t *testing.T) {
	opts := SSRFOptions{}
	for _, bad := range []string{
		"http://example.com/hook",
		"https://127.0.0.1/hook",
		"https://10.0.0.1/hook",
		"https://169.254.169.254/latest/meta-data",
		"https://192.168.1.5/hook",
		"https://localhost/hook",
	} {
		if _, err := ValidateEndpoint(bad, opts); err == nil {
			t.Fatalf("expected error for %s", bad)
		}
	}
}

type fakeSubStore struct {
	mu      sync.Mutex
	subs    map[string]store.PushSubscription
	deleted []string
	fails   map[string]int
	dis     map[string]bool
}

func (f *fakeSubStore) ListActivePushSubscriptions(_ context.Context, userID string) ([]store.PushSubscription, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []store.PushSubscription
	for _, s := range f.subs {
		if s.UserID == userID && !f.dis[s.ID] {
			out = append(out, s)
		}
	}
	return out, nil
}
func (f *fakeSubStore) DeletePushSubscriptionByID(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deleted = append(f.deleted, id)
	delete(f.subs, id)
	return nil
}
func (f *fakeSubStore) MarkPushSuccess(_ context.Context, id string, _ int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fails[id] = 0
	return nil
}
func (f *fakeSubStore) MarkPushFailure(_ context.Context, id string, _ int64, maxFails int) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fails[id]++
	if f.fails[id] >= maxFails {
		f.dis[id] = true
		return true, nil
	}
	return false, nil
}

func TestDispatcherCoalesce410AndDisable(t *testing.T) {
	var mu sync.Mutex
	var gotBodies []string
	var mode = "ok"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBodies = append(gotBodies, string(b))
		m := mode
		mu.Unlock()
		switch m {
		case "gone":
			w.WriteHeader(http.StatusGone)
		case "fail":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	st := &fakeSubStore{
		subs: map[string]store.PushSubscription{
			"s1": {ID: "s1", UserID: "u1", Kind: "webhook", Endpoint: srv.URL + "/h", SecretToken: "sec"},
		},
		fails: map[string]int{},
		dis:   map[string]bool{},
	}
	d := NewDispatcher(st, nil, Config{
		Coalesce: 40 * time.Millisecond,
		MaxFails: 2,
		SSRF:     SSRFOptions{AllowPrivateHosts: true, AllowInsecureHTTP: true},
	})
	defer d.Close()

	// Coalesce 3 events for same (user, conv) into 1 wake payload
	d.NotifyWake("u1", "c1", 1, false)
	d.NotifyWake("u1", "c1", 2, true)
	d.NotifyWake("u1", "c1", 3, false)
	time.Sleep(150 * time.Millisecond)

	mu.Lock()
	if len(gotBodies) != 1 {
		t.Fatalf("expected 1 coalesced push, got %d", len(gotBodies))
	}
	var wp WakePayload
	if err := json.Unmarshal([]byte(gotBodies[0]), &wp); err != nil {
		t.Fatal(err)
	}
	if wp.Type != "wake" || wp.ConvID != "c1" || wp.Unread != 3 || !wp.Mention {
		t.Fatalf("unexpected wake payload: %+v", wp)
	}
	if strings.Contains(gotBodies[0], "body") || strings.Contains(gotBodies[0], "text") {
		t.Fatalf("payload must be wake-only: %s", gotBodies[0])
	}
	mode = "fail"
	mu.Unlock()

	// 2 failures disable subscription
	d.NotifyWake("u1", "c2", 1, false)
	time.Sleep(100 * time.Millisecond)
	d.NotifyWake("u1", "c2", 2, false)
	time.Sleep(100 * time.Millisecond)
	st.mu.Lock()
	disabled := st.dis["s1"]
	st.mu.Unlock()
	if !disabled {
		t.Fatalf("expected s1 auto-disabled after 2 failures")
	}

	// Re-enable and trigger 410 delete
	st.mu.Lock()
	st.dis["s1"] = false
	st.mu.Unlock()
	mu.Lock()
	mode = "gone"
	mu.Unlock()
	d.NotifyWake("u1", "c3", 1, false)
	time.Sleep(100 * time.Millisecond)
	st.mu.Lock()
	delCount := len(st.deleted)
	st.mu.Unlock()
	if delCount != 1 {
		t.Fatalf("expected 410 to delete subscription, got %d", delCount)
	}
}
