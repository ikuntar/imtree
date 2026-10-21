package httpx

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// ① allowed 为空 → 直通,不发任何 CORS 头(零开销路径)。
func TestCORSDisabledNoHeaders(t *testing.T) {
	called := false
	h := CORS(nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	r := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	r.Header.Set("Origin", "https://app.example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if !called {
		t.Fatal("allowed 为空时应直通 next")
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("allowed 为空不应发 CORS 头,got %q", got)
	}
}

// ② 命中 origin 的实际请求:回显 + Expose-Headers + Vary: Origin。
func TestCORSActualRequestEcho(t *testing.T) {
	h := CORS([]string{"https://app.example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	r := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	r.Header.Set("Origin", "https://app.example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Fatalf("Allow-Origin 应回显 origin,got %q", got)
	}
	if got := w.Header().Get("Access-Control-Expose-Headers"); got != corsExposeHeaders {
		t.Fatalf("Expose-Headers = %q, want %q", got, corsExposeHeaders)
	}
	if got := w.Header().Values("Vary"); len(got) != 1 || got[0] != "Origin" {
		t.Fatalf("Vary 应为单个 Origin,got %v", got)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("状态码 = %d, want 200", w.Code)
	}
}

// ②' 未命中 origin 的实际请求:不补任何 CORS 头,业务照跑。
func TestCORSActualRequestMiss(t *testing.T) {
	called := false
	h := CORS([]string{"https://app.example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	r := httptest.NewRequest(http.MethodGet, "/v1/me", nil)
	r.Header.Set("Origin", "https://evil.example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if !called {
		t.Fatal("未命中的非预检请求仍应交给 next")
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("未命中不应回 Allow-Origin,got %q", got)
	}
	if got := w.Header().Get("Access-Control-Expose-Headers"); got != "" {
		t.Fatalf("未命中不应回 Expose-Headers,got %q", got)
	}
}

// ③ 预检命中:204 + 方法/头/缓存头,并且 next 不被调用。
func TestCORSPreflightHit(t *testing.T) {
	nextCalled := false
	h := CORS([]string{"https://app.example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
	}))
	r := httptest.NewRequest(http.MethodOptions, "/v1/me", nil)
	r.Header.Set("Origin", "https://app.example.com")
	r.Header.Set("Access-Control-Request-Method", "PUT")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if nextCalled {
		t.Fatal("预检必须就地 204,不得调用 next(须免鉴权、不落业务日志)")
	}
	if w.Code != http.StatusNoContent {
		t.Fatalf("预检状态码 = %d, want 204", w.Code)
	}
	hdr := w.Header()
	if got := hdr.Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Fatalf("Allow-Origin = %q", got)
	}
	if got := hdr.Get("Access-Control-Allow-Methods"); got != corsAllowMethods {
		t.Fatalf("Allow-Methods = %q, want %q", got, corsAllowMethods)
	}
	if got := hdr.Get("Access-Control-Allow-Headers"); got != corsAllowHeaders {
		t.Fatalf("Allow-Headers = %q, want %q", got, corsAllowHeaders)
	}
	if got := hdr.Get("Access-Control-Max-Age"); got != corsMaxAge {
		t.Fatalf("Max-Age = %q, want %q", got, corsMaxAge)
	}
	if got := hdr.Values("Vary"); len(got) != 1 || got[0] != "Origin" {
		t.Fatalf("预检 Vary 应为 Origin,got %v", got)
	}
}

// ④ 未命中 origin 的预检:仍 204,但不带 Allow-Origin(让浏览器自己拒)。
func TestCORSPreflightMiss(t *testing.T) {
	nextCalled := false
	h := CORS([]string{"https://app.example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
	}))
	r := httptest.NewRequest(http.MethodOptions, "/v1/me", nil)
	r.Header.Set("Origin", "https://evil.example.com")
	r.Header.Set("Access-Control-Request-Method", "GET")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if nextCalled {
		t.Fatal("预检不应调用 next")
	}
	if w.Code != http.StatusNoContent {
		t.Fatalf("状态码 = %d, want 204", w.Code)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("未命中不应发 Allow-Origin,got %q", got)
	}
	if got := w.Header().Get("Access-Control-Allow-Methods"); got != "" {
		t.Fatalf("未命中不应发 Allow-Methods,got %q", got)
	}
}

// ⑤ "*" → Allow-Origin 为 *,且不回显 origin、不加 Vary。
func TestCORSStar(t *testing.T) {
	h := CORS([]string{"*"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	r.Header.Set("Origin", "https://anything.example")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("Allow-Origin = %q, want *", got)
	}
	if got := w.Header().Values("Vary"); len(got) != 0 {
		t.Fatalf("全放分支不应加 Vary,got %v", got)
	}
}

// ⑥ Flusher 透传:包装后仍满足 http.Flusher(否则 /files、/proxy 流式挂死)。
func TestCORSFlusherPassthrough(t *testing.T) {
	flushed := false
	h := CORS([]string{"https://app.example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := w.(http.Flusher)
		if !ok {
			t.Error("包装后的 ResponseWriter 必须仍实现 http.Flusher")
			return
		}
		_, _ = w.Write([]byte("chunk"))
		f.Flush()
		flushed = true
	}))
	r := httptest.NewRequest(http.MethodGet, "/files/x", nil)
	r.Header.Set("Origin", "https://app.example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	if !flushed {
		t.Fatal("Flush 未被调用")
	}
	if !w.Flushed {
		t.Fatal("Flush 未透传到底层 ResponseWriter")
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Fatalf("Flush 路径也应写好 CORS 头,got %q", got)
	}
}

// 额外:Hijacker 透传(/ws 升级必需),底层不支持时给 ErrNotSupported。
func TestCORSHijackerPassthrough(t *testing.T) {
	h := CORS([]string{"*"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := w.(http.Hijacker); !ok {
			t.Error("包装后必须仍暴露 Hijacker")
			return
		}
		if _, _, err := w.(http.Hijacker).Hijack(); err != http.ErrNotSupported {
			t.Errorf("底层不支持 Hijack 时应回 ErrNotSupported,got %v", err)
		}
	}))
	r := httptest.NewRequest(http.MethodGet, "/ws", nil)
	r.Header.Set("Origin", "https://app.example.com")
	h.ServeHTTP(httptest.NewRecorder(), r)
}
