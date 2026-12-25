package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"imtree/internal/services"
)

type tempCloserSpy struct {
	mu  sync.Mutex
	ids []string
}

func (c *tempCloserSpy) CloseByShare(id string) {
	c.mu.Lock()
	c.ids = append(c.ids, id)
	c.mu.Unlock()
}

func (c *tempCloserSpy) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.ids)
}

func newTempTestHandler(t *testing.T) (*Handler, *services.Registry, *tempCloserSpy, func(uid string) string) {
	t.Helper()
	_, db, svc := cpNewHandler(t)
	reg := services.NewRegistry()
	svcReg(t, reg, "alice-node", "user:u-alice", "node:web", "web", "http", "", true)
	closer := &tempCloserSpy{}
	h := NewHandler(svc, db,
		WithServiceRegistry(reg),
		WithGrants(db),
		WithTempShareStore(db),
		WithTempAgentIssuer(svc),
		WithTempShareCloser(closer),
		WithServiceOwnerLookup(func(resource string) (string, bool) {
			sid := strings.TrimPrefix(resource, "svc:")
			ent, ok := reg.Lookup(sid)
			if !ok {
				return "", false
			}
			return ent.Owner, true
		}),
	)
	tok := func(uid string) string {
		pair, err := svc.IssuePair(context.Background(), uid, "dev-"+uid)
		if err != nil {
			t.Fatalf("IssuePair: %v", err)
		}
		return pair.AccessToken
	}
	return h, reg, closer, tok
}

func TestTempShareOwnerFlowAndIsolation(t *testing.T) {
	h, _, closer, tok := newTempTestHandler(t)
	alice, bob := tok("u-alice"), tok("u-bob")

	// 属主签发。
	rec := cpDo(h, http.MethodPost, "/v1/temp-shares",
		`{"service_id":"node:web","ttl_secs":600}`, alice)
	if rec.Code != http.StatusOK {
		t.Fatalf("属主签发应 200，实际 %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID, Ticket, URL, Mode, ServiceID string
		ExpiresAt                        int64 `json:"expires_at"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.ID == "" || created.Ticket == "" || !strings.HasSuffix(created.URL, "/s#"+created.Ticket) || created.Mode != "both" {
		t.Fatalf("签发响应不完整: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "u-alice") {
		t.Fatal("签发响应不应包含用户 id/凭据")
	}

	// inspect 不消费。
	rec = cpDo(h, http.MethodPost, "/v1/temp-shares/inspect",
		`{"ticket":"`+created.Ticket+`"}`, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"browser_ok":true`) {
		t.Fatalf("inspect: %d %s", rec.Code, rec.Body.String())
	}

	// 非属主无转发权：签发 403；看不到属主记录。
	if rec := cpDo(h, http.MethodPost, "/v1/temp-shares",
		`{"service_id":"node:web"}`, bob); rec.Code != http.StatusForbidden {
		t.Fatalf("无 svc:forward 应 403，实际 %d", rec.Code)
	}
	rec = cpDo(h, http.MethodGet, "/v1/temp-shares?view=mine", "", bob)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), created.ID) {
		t.Fatalf("bob mine 不应看到 alice 的记录: %d %s", rec.Code, rec.Body.String())
	}
	if rec := cpDo(h, http.MethodGet, "/v1/temp-shares?view=managed&service_id=node:web", "", bob); rec.Code != http.StatusForbidden {
		t.Fatalf("非属主 managed 应 403，实际 %d", rec.Code)
	}

	// 浏览器 redeem：一次性；cookie 唯一名 + 路径。
	rec = cpDo(h, http.MethodPost, "/v1/temp-shares/redeem",
		`{"ticket":"`+created.Ticket+`","client":"browser"}`, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("browser redeem 应 200，实际 %d %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 2 {
		t.Fatalf("cookie 数量应为 2 (proxy + stop),实际 %+v", cookies)
	}
	var proxyCookie, stopCookie *http.Cookie
	for _, c := range cookies {
		switch c.Name {
		case "__Secure-imtree-temp-" + created.ID:
			proxyCookie = c
		case "__Secure-imtree-temp-stop-" + created.ID:
			stopCookie = c
		}
	}
	if proxyCookie == nil || proxyCookie.Path != "/proxy/node:web/" ||
		!proxyCookie.HttpOnly || !proxyCookie.Secure || proxyCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("proxy cookie 形态不符: %+v", proxyCookie)
	}
	if stopCookie == nil || stopCookie.Path != "/v1/temp-shares/"+created.ID+"/stop" ||
		!stopCookie.HttpOnly || !stopCookie.Secure || stopCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("stop cookie 形态不符: %+v", stopCookie)
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control 应为 no-store,实际 %q", got)
	}
	if rec := cpDo(h, http.MethodPost, "/v1/temp-shares/redeem",
		`{"ticket":"`+created.Ticket+`","client":"browser"}`, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("ticket 二次 redeem 应 404，实际 %d", rec.Code)
	}

	// 属主删除：关闭钩子被触发。
	rec = cpDo(h, http.MethodDelete, "/v1/temp-shares/"+created.ID, "", alice)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"revoked":true`) {
		t.Fatalf("撤销: %d %s", rec.Code, rec.Body.String())
	}
	if closer.count() == 0 {
		t.Fatal("撤销应调用 CloseByShare")
	}
}

func TestTempForwardGrantCascadeAndNonOwnerManagement(t *testing.T) {
	h, _, closer, tok := newTempTestHandler(t)
	alice, bob := tok("u-alice"), tok("u-bob")

	// 属主给 bob 发 svc:forward grant。
	rec := cpDo(h, http.MethodPost, "/v1/grants",
		`{"resource":"svc:node:web","principal":"user:u-bob","perm":"svc:forward","exp_seconds":3600}`, alice)
	if rec.Code != http.StatusOK {
		t.Fatalf("签发 svc:forward 应 200，实际 %d %s", rec.Code, rec.Body.String())
	}
	var grant struct{ ID string }
	_ = json.Unmarshal(rec.Body.Bytes(), &grant)
	if grant.ID == "" {
		t.Fatal("应返回 grant id")
	}

	// bob 以转发权签发；记录应归属 bob 且带 grant id。
	rec = cpDo(h, http.MethodPost, "/v1/temp-shares", `{"service_id":"node:web"}`, bob)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob 持 svc:forward 应可签发: %d %s", rec.Code, rec.Body.String())
	}
	var bobShare struct{ ID, Ticket string }
	_ = json.Unmarshal(rec.Body.Bytes(), &bobShare)

	// bob 的 mine 能看到自己；属主的 managed 能看到；bob 不能删属主的记录。
	rec = cpDo(h, http.MethodGet, "/v1/temp-shares?view=mine", "", bob)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), bobShare.ID) {
		t.Fatalf("bob mine 应含自己记录: %d %s", rec.Code, rec.Body.String())
	}
	rec = cpDo(h, http.MethodGet, "/v1/temp-shares?view=managed&service_id=node:web", "", alice)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), bobShare.ID) {
		t.Fatalf("属主 managed 应含 bob 记录: %d %s", rec.Code, rec.Body.String())
	}
	if rec := cpDo(h, http.MethodDelete, "/v1/temp-shares/"+bobShare.ID, "", alice); rec.Code != http.StatusOK {
		t.Fatalf("属主应可撤销 bob 的分享: %d", rec.Code)
	}
	// 重签一个给 grant 级联测试。
	rec = cpDo(h, http.MethodPost, "/v1/temp-shares", `{"service_id":"node:web"}`, bob)
	if rec.Code != http.StatusOK {
		t.Fatalf("bob 再次签发: %d %s", rec.Code, rec.Body.String())
	}
	var bobShare2 struct{ ID, Ticket string }
	_ = json.Unmarshal(rec.Body.Bytes(), &bobShare2)
	// redeem 后撤销 grant：必须级联撤销 share 并触发 CloseByShare。
	if rec := cpDo(h, http.MethodPost, "/v1/temp-shares/redeem",
		`{"ticket":"`+bobShare2.Ticket+`","client":"app"}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("app redeem: %d %s", rec.Code, rec.Body.String())
	}
	before := closer.count()
	rec = cpDo(h, http.MethodDelete, "/v1/grants/"+grant.ID, "", alice)
	if rec.Code != http.StatusOK {
		t.Fatalf("撤销 grant: %d %s", rec.Code, rec.Body.String())
	}
	if closer.count() <= before {
		t.Fatal("撤销 svc:forward 应级联触发 CloseByShare")
	}
	rec = cpDo(h, http.MethodGet, "/v1/temp-shares?view=mine", "", bob)
	if !strings.Contains(rec.Body.String(), bobShare2.ID) {
		t.Logf("mine after revoke: %s", rec.Body.String())
	}
}

func TestLandingPage(t *testing.T) {
	h, _, _, _ := newTempTestHandler(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/s", nil)
	h.LandingPage(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "在 imtree 中打开") ||
		!strings.Contains(rec.Body.String(), "temp-shares/inspect") {
		t.Fatalf("landing page 不完整: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("landing 应带 Referrer-Policy: no-referrer")
	}
}

func TestTempShareStopCookieAndProxyIsolation(t *testing.T) {
	h, _, closer, tok := newTempTestHandler(t)
	h.tempProxyURL = "https://proxy.example.com"
	alice := tok("u-alice")

	// Create share.
	rec := cpDo(h, http.MethodPost, "/v1/temp-shares", `{"service_id":"node:web"}`, alice)
	if rec.Code != http.StatusOK {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var created struct{ ID, Ticket string }
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	// inspect returns proxy_origin.
	rec = cpDo(h, http.MethodPost, "/v1/temp-shares/inspect", `{"ticket":"`+created.Ticket+`"}`, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"proxy_origin":"https://proxy.example.com"`) {
		t.Fatalf("inspect should expose proxy_origin: %d %s", rec.Code, rec.Body.String())
	}

	// Browser redeem on main host is rejected (403).
	badReq := httptest.NewRequest(http.MethodPost, "/v1/temp-shares/redeem",
		strings.NewReader(`{"ticket":"`+created.Ticket+`","client":"browser"}`))
	badReq.Host = "im.example.com"
	badReq.Header.Set("Content-Type", "application/json")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("browser redeem on main host should 403, got %d %s", badRec.Code, badRec.Body.String())
	}

	// Browser redeem on isolated proxy host succeeds and sets stop cookie.
	okReq := httptest.NewRequest(http.MethodPost, "/v1/temp-shares/redeem",
		strings.NewReader(`{"ticket":"`+created.Ticket+`","client":"browser"}`))
	okReq.Host = "proxy.example.com"
	okReq.Header.Set("Content-Type", "application/json")
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("browser redeem on proxy host should 200, got %d %s", okRec.Code, okRec.Body.String())
	}
	var stopCookie *http.Cookie
	for _, c := range okRec.Result().Cookies() {
		if c.Name == "__Secure-imtree-temp-stop-"+created.ID {
			stopCookie = c
		}
	}
	if stopCookie == nil {
		t.Fatal("missing stop cookie")
	}

	// Browser guest can stop the share using the stop cookie.
	stopReq := httptest.NewRequest(http.MethodPost, "/v1/temp-shares/"+created.ID+"/stop", nil)
	stopReq.Host = "proxy.example.com"
	stopReq.AddCookie(stopCookie)
	stopRec := httptest.NewRecorder()
	h.ServeHTTP(stopRec, stopReq)
	if stopRec.Code != http.StatusOK || !strings.Contains(stopRec.Body.String(), `"revoked":true`) {
		t.Fatalf("stop with stop cookie failed: %d %s", stopRec.Code, stopRec.Body.String())
	}
	if closer.count() == 0 {
		t.Fatal("stop should trigger CloseByShare")
	}

	// ProxyLandingPage rejects wrong Host with 421, accepts proxy Host.
	plBad := httptest.NewRecorder()
	rBad := httptest.NewRequest(http.MethodGet, "/s/proxy", nil)
	rBad.Host = "im.example.com"
	h.ProxyLandingPage(plBad, rBad)
	if plBad.Code != http.StatusMisdirectedRequest {
		t.Fatalf("ProxyLandingPage wrong host should 421, got %d", plBad.Code)
	}
	plOk := httptest.NewRecorder()
	rOk := httptest.NewRequest(http.MethodGet, "/s/proxy", nil)
	rOk.Host = "proxy.example.com"
	h.ProxyLandingPage(plOk, rOk)
	if plOk.Code != http.StatusOK {
		t.Fatalf("ProxyLandingPage proxy host should 200, got %d", plOk.Code)
	}
}
