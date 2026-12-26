package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"imtree/internal/config"
	"imtree/internal/store"
)

type fakePushDisp struct {
	pub    string
	status int
}

func (f *fakePushDisp) PublicKeyBase64() string { return f.pub }
func (f *fakePushDisp) SendNow(_ context.Context, _ store.PushSubscription, _ string) (int, error) {
	if f.status == 0 {
		return 201, nil
	}
	return f.status, nil
}

func TestPushEndpointsAndSSRF(t *testing.T) {
	env := newEmailTestEnv(t, false)
	env.h.pushDisp = &fakePushDisp{pub: "PUBKEY-TEST", status: 201}
	env.h.pushEnabled = true

	// Issue alice token
	tok := env.seedUserAndToken(t, "u-alice-push", "alice", "alice@example.com", "StrongPass#123", "member", "dev-alice")

	do := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		env.h.ServeHTTP(w, req)
		return w
	}

	// 1. vapid-key
	w := do("GET", "/v1/push/vapid-key", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "PUBKEY-TEST") {
		t.Fatalf("vapid-key: %d %s", w.Code, w.Body.String())
	}

	// 2. Reject SSRF private IP
	w = do("POST", "/v1/push/subscriptions", `{"kind":"webhook","endpoint":"https://127.0.0.1/hook"}`)
	if w.Code != 400 {
		t.Fatalf("expected 400 for loopback webhook, got %d %s", w.Code, w.Body.String())
	}

	// 3. Reject non-HTTPS
	w = do("POST", "/v1/push/subscriptions", `{"kind":"webhook","endpoint":"http://example.com/hook"}`)
	if w.Code != 400 {
		t.Fatalf("expected 400 for http webhook, got %d %s", w.Code, w.Body.String())
	}

	// 4. Upsert valid webhook
	w = do("POST", "/v1/push/subscriptions", `{"kind":"webhook","endpoint":"https://push.example.com/hook","secret_token":"topsecret"}`)
	if w.Code != 200 {
		t.Fatalf("upsert failed: %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(bytes.NewReader(w.Body.Bytes())).Decode(&created)
	if created.ID == "" {
		t.Fatalf("missing id: %s", w.Body.String())
	}

	// 5. List redacts secret_token
	w = do("GET", "/v1/push/subscriptions", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "topsecret") || !strings.Contains(w.Body.String(), `"has_secret":true`) {
		t.Fatalf("list redaction failed: %d %s", w.Code, w.Body.String())
	}

	// 6. Test ping
	w = do("POST", "/v1/push/test", `{}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("test push failed: %d %s", w.Code, w.Body.String())
	}

	// 7. Delete
	w = do("DELETE", "/v1/push/subscriptions/"+created.ID, "")
	if w.Code != 200 {
		t.Fatalf("delete failed: %d %s", w.Code, w.Body.String())
	}
	_ = config.Push{}
}
