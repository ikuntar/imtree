package api

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"imtree/internal/store"
)

type tempStub struct {
	mu         sync.Mutex
	entry      store.TempAuthEntry
	tokenCalls int
	valid      bool
}

func (s *tempStub) TempSessionByTokenHash(_ context.Context, _ string, _ int64) (store.TempAuthEntry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenCalls++
	if !s.valid {
		return store.TempAuthEntry{}, false, nil
	}
	return s.entry, true, nil
}

func (s *tempStub) TempSessionByAgentID(_ context.Context, agentID string, _ int64) (store.TempAuthEntry, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.valid || agentID != "tmp-agent" {
		return store.TempAuthEntry{}, false, nil
	}
	return s.entry, true, nil
}

func (s *tempStub) TempForwardGrantStillValid(_ context.Context, _, _, _ string, _ int64) (bool, error) {
	return true, nil
}

func TestSplitProxyPathStrict(t *testing.T) {
	valid := []string{"/proxy/node:web/", "/proxy/node:web/a/b?x=1", "/proxy/n1/a"}
	for _, p := range valid {
		if svc, rest, ok := splitProxyPath(p); !ok || svc == "" || !strings.HasPrefix(rest, "/") {
			t.Fatalf("应接受 %q，得到 svc=%q rest=%q ok=%v", p, svc, rest, ok)
		}
	}
	bad := []string{
		"/proxy/", "/proxy/node:web/../x", "/proxy/node:web/%2e%2e/x",
		"/proxy/node:web//x", "/proxy/node:web/a\\b", "/proxy/..:web/x", "/proxy/a..b/x",
	}
	for _, p := range bad {
		if _, _, ok := splitProxyPath(p); ok {
			t.Fatalf("应拒绝 %q", p)
		}
	}
	// RawPath 编码分隔符也要拒绝（模拟 URL.Path 已解码、EscapedPath 仍带 %2f）。
	req := httptest.NewRequest(http.MethodGet, "http://x/proxy/node:web/a%2fb", nil)
	if validProxyRawPath(req) {
		t.Fatal("编码斜杠应被拒绝")
	}
}

func TestTempProxyCookieAndCache(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(pxEcho))
	defer origin.Close()

	srv, gw := pxGateway(t, nil) // cookie 临时路径不需要 L2 verifier
	prov := pxStartSession(t, srv, 1, "a-prov")
	pxRegService(t, prov, 10, "alice-node", "node:web", "http")
	pxRunFakeNode(t, prov, origin.Listener.Addr().String())

	now := time.Now().Unix()
	st := &tempStub{valid: true, entry: store.TempAuthEntry{
		SessionID: "sess1", ShareID: "share1", Kind: "browser", ServiceID: "node:web",
		IssuerUserID: "alice", ServiceOwnerUserID: "alice", Mode: "both",
		SessionExpiresAt: now + 600, ShareExpiresAt: now + 600,
	}}
	srv.SetTempShares(st)

	req, _ := http.NewRequest(http.MethodGet, gw.URL+"/proxy/node:web/x", nil)
	req.Header.Set("Cookie", "__Secure-imtree-temp-share1=tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("临时 cookie 请求: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "GET /x" {
		t.Fatalf("临时 cookie 应 200 GET /x，实际 %d %q", resp.StatusCode, body)
	}
	if st.tokenCalls != 1 {
		t.Fatalf("首次应查一次 DB，实际 %d", st.tokenCalls)
	}
	// 第二次命中缓存，不再查 DB。
	req, _ = http.NewRequest(http.MethodGet, gw.URL+"/proxy/node:web/y", nil)
	req.Header.Set("Cookie", "__Secure-imtree-temp-share1=tok")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if st.tokenCalls != 1 {
		t.Fatalf("命中缓存不应再查 DB，实际 %d", st.tokenCalls)
	}
	// 撤销：清缓存后必须重新查库（stub 仍 valid 时能再命中，证明缓存确实被清）。
	srv.CloseByShare("share1")
	req, _ = http.NewRequest(http.MethodGet, gw.URL+"/proxy/node:web/z", nil)
	req.Header.Set("Cookie", "__Secure-imtree-temp-share1=tok")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if st.tokenCalls != 2 {
		t.Fatalf("撤销后应重新查库，实际 %d", st.tokenCalls)
	}
	// 无效 cookie 不得访问。
	st.valid = false
	req, _ = http.NewRequest(http.MethodGet, gw.URL+"/proxy/node:web/x", nil)
	req.Header.Set("Cookie", "__Secure-imtree-temp-share1=bad")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无效 cookie 应 401，实际 %d", resp.StatusCode)
	}
}
