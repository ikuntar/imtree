// proxy_crosscut_test.go:/proxy/ 端点的横切补线回归——请求限速(按操作者)+
// 开流审计(stream_open,与帧面 STREAM_OPEN 同词表)。完整端点盘点表见
// internal/files/endpoint_audit_test.go 头注释。
//
// 拓扑复用 httpproxy_test.go:网关 HTTPProxy(/proxy/...)→ api.Server 帧会话 →
// fakeNode → httptest 本地服务。
package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"imtree/internal/audit"
	"imtree/internal/ratelimit"
)

// pxCrosscutGateway 起一个 /proxy/ 网关:同一 Server 承载限速器(可选)、审计器
// (可选)与节点会话,避免「限速器挂在 A 实例、节点会话在 B 实例」的假装配。
func pxCrosscutGateway(t *testing.T, lim *ratelimit.Limiter, auditor *audit.Logger) (*Server, *httptest.Server) {
	t.Helper()
	srv := newStreamServer()
	srv.auth = userAuth{}
	if auditor != nil {
		srv.SetAudit(auditor)
	}
	p := NewHTTPProxy(srv)
	p.SetTokenVerifier(pxTokens)
	if lim != nil {
		p.SetLimiter(lim)
	}
	gw := httptest.NewServer(p.Handler())
	t.Cleanup(gw.Close)
	return srv, gw
}

// TestHTTPProxyRateLimitEnforced 第 2 次请求被 429 拦在 DialStream 之前:
// 超配额回 429 + Retry-After,且不向上游开流。
func TestHTTPProxyRateLimitEnforced(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(pxEcho))
	defer origin.Close()

	srv, gw := pxCrosscutGateway(t, ratelimit.New(map[string]ratelimit.Rule{
		ratelimit.KindHTTP: {Cap: 1, Per: 1, Period: time.Minute},
	}), nil)
	prov := pxStartSession(t, srv, 1, "a-prov")
	pxRegService(t, prov, 10, "alice-node", "node:web", "http")
	node := pxRunFakeNode(t, prov, origin.Listener.Addr().String())

	if resp, body := pxDo(t, gw, "tok-alice", "GET", "/proxy/node:web/a", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("首次请求应 200,实际 %d(%s)", resp.StatusCode, body)
	}
	resp, body := pxDo(t, gw, "tok-alice", "GET", "/proxy/node:web/b", "")
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("超配额应 429,实际 %d(%s)", resp.StatusCode, body)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("429 应带 Retry-After(客户端退避依据)")
	}
	// 被限的请求不得开流:节点只应看到 1 条 STREAM_OPEN。
	if got := node.openedCount(); got != 1 {
		t.Fatalf("被限请求不应开流,节点应只接受 1 条流,实际 %d", got)
	}
	// 另一操作者(bob)的桶独立:即使无授权也应走到 404(而非 429)。
	if resp, _ := pxDo(t, gw, "tok-bob", "GET", "/proxy/node:web/b", ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("bob 应因无授权 404(而非被 alice 的配额连坐),实际 %d", resp.StatusCode)
	}
}

// TestHTTPProxyAuditsStreamOpen /proxy/ 每成功转发一个请求=开一条服务流,
// 必须落 stream_open 安全审计(detail 标注 via=http_proxy),actor=principal。
func TestHTTPProxyAuditsStreamOpen(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(pxEcho))
	defer origin.Close()

	mem := &memAudit{}
	lg, err := audit.New(mem)
	if err != nil {
		t.Fatal(err)
	}
	srv, gw := pxCrosscutGateway(t, nil, lg)
	prov := pxStartSession(t, srv, 1, "a-prov")
	pxRegService(t, prov, 10, "alice-node", "node:web", "http")
	pxRunFakeNode(t, prov, origin.Listener.Addr().String())

	if resp, body := pxDo(t, gw, "tok-alice", "GET", "/proxy/node:web/x", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("请求应 200,实际 %d(%s)", resp.StatusCode, body)
	}
	row, ok := mem.find(audit.ActionStreamOpen, "node:web")
	if !ok {
		t.Fatal("/proxy/ 成功开流应落 stream_open 审计")
	}
	if row.Actor != "user:alice" {
		t.Fatalf("审计 actor 应为 user:alice(schema 语义),实际 %q", row.Actor)
	}
	if !row.IsSecurity {
		t.Fatal("stream_open 属 Q9 必录安全事件(security=true)")
	}
	if !strings.Contains(row.Detail, "http_proxy") {
		t.Fatalf("detail 应标注来源 via=http_proxy,实际 %q", row.Detail)
	}
}
