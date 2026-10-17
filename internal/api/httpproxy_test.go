// httpproxy_test.go:§5.2 网关 HTTP 七层代理(反向代理 + 流式拨号)。
//
// 测试拓扑(真字节链路,不 mock 中间层):
//
//	httptest 客户端 → 网关 HTTPProxy(/proxy/...) → api.Server 帧会话
//	  → fakeNode(扮演隧道后的节点,与 internal/noded 同约定)
//	  → httptest 本地 HTTP 服务
//
// 复用 api_test.go 的 memConn/帧构造/newStreamServer,以及 poc_audit_test.go
// 的 userAuth(按 device_id 前缀分 alice/bob)。
package api

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"imtree/internal/frame"
	"imtree/internal/services"
)

// ---------------------------------------------------------------- 会话/节点桩

// pxStartSession 建一条已握手 + 已 AUTH 的会话连接,但**不起帧泵**:后续帧由
// 测试按节点语义自己读写(与 start() 的唯一区别)。
func pxStartSession(t *testing.T, srv *Server, rid uint32, device string) *memConn {
	t.Helper()
	client, server := newConnPair()
	go srv.ServeConn(server)
	if _, err := client.Write([]byte{frame.TransportID}); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := io.ReadFull(client, b[:]); err != nil {
		t.Fatalf("握手应答: %v", err)
	}
	if err := frame.WriteFrame(client, authFrame(rid, device)); err != nil {
		t.Fatal(err)
	}
	f, err := frame.ReadFrame(client)
	if err != nil {
		t.Fatalf("读 AUTH_OK: %v", err)
	}
	if f.Type != frame.TypeAuthOK {
		t.Fatalf("期望 AUTH_OK,实际 0x%02X", f.Type)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// pxRegService 以节点身份注册一条服务并断言 ACK(必须在起 fakeNode 之前调用,
// 否则 ACK 会被节点循环读走)。
func pxRegService(t *testing.T, c *memConn, rid uint32, node, svc, proto string) {
	t.Helper()
	n := node
	if err := frame.WriteFrame(c, frame.MustJSONFrame(frame.TypeSvcReg, rid, frame.SvcRegPayload{
		NodeID:   &n,
		Services: []frame.SvcEntry{{ID: svc, Proto: proto}},
	})); err != nil {
		t.Fatal(err)
	}
	f, err := frame.ReadFrame(c)
	if err != nil {
		t.Fatalf("读 SVC_REG 应答: %v", err)
	}
	if f.Type != frame.TypeAck {
		t.Fatalf("SVC_REG 应 ACK,实际 0x%02X 载荷 %s", f.Type, f.Payload)
	}
}

// fakeNode 扮演隧道后的节点(core_bridge.go 同约定):STREAM_OPEN 帧头 RID=prid
// → 拨本地 TCP → ACK → 双向搬 DATA;CLOSE 按 stream_id 反查关本地连接并 ACK。
type fakeNode struct {
	conn  *memConn
	local string
	wmu   sync.Mutex // 控制流写串行化(循环与各泵并发写)

	mu       sync.Mutex
	byRID    map[uint32]net.Conn
	byStream map[string]net.Conn
	opened   int // 收到的 STREAM_OPEN 数(= 网关开的服务流数)
}

func pxRunFakeNode(t *testing.T, c *memConn, localAddr string) *fakeNode {
	t.Helper()
	n := &fakeNode{
		conn: c, local: localAddr,
		byRID: map[uint32]net.Conn{}, byStream: map[string]net.Conn{},
	}
	go n.loop()
	t.Cleanup(func() {
		n.mu.Lock()
		conns := make([]net.Conn, 0, len(n.byRID))
		for _, cn := range n.byRID {
			conns = append(conns, cn)
		}
		n.mu.Unlock()
		for _, cn := range conns {
			_ = cn.Close()
		}
	})
	return n
}

func (n *fakeNode) send(f *frame.Frame) {
	n.wmu.Lock()
	defer n.wmu.Unlock()
	_ = frame.WriteFrame(n.conn, f)
}

func (n *fakeNode) loop() {
	for {
		f, err := frame.ReadFrame(n.conn)
		if err != nil {
			return // 会话终止
		}
		switch f.Type {
		case frame.TypeStreamOpen:
			var p frame.StreamOpenPayload
			if err := f.DecodeJSON(&p); err != nil || p.StreamID == nil {
				continue
			}
			local, derr := net.Dial("tcp", n.local)
			if derr != nil {
				n.send(frame.NewErrFrame("ERR_INTERNAL", derr.Error(), f.RID, false, 0))
				continue
			}
			n.mu.Lock()
			n.byRID[f.RID] = local
			n.byStream[*p.StreamID] = local
			n.opened++
			n.mu.Unlock()
			go n.pump(f.RID, local)
			ref, ok := uint64(f.RID), true
			n.send(frame.MustJSONFrame(frame.TypeAck, f.RID, frame.AckPayload{RIDRef: &ref, OK: &ok}))
		case frame.TypeData:
			n.mu.Lock()
			cn := n.byRID[f.RID]
			n.mu.Unlock()
			if cn != nil {
				_, _ = cn.Write(f.Payload)
			}
		case frame.TypeClose:
			var p frame.ClosePayload
			if err := f.DecodeJSON(&p); err != nil || p.StreamID == nil {
				continue
			}
			n.mu.Lock()
			cn := n.byStream[*p.StreamID]
			delete(n.byStream, *p.StreamID)
			if cn != nil {
				for rid, c2 := range n.byRID {
					if c2 == cn {
						delete(n.byRID, rid)
					}
				}
			}
			n.mu.Unlock()
			if cn != nil {
				_ = cn.Close()
			}
			ref, ok := uint64(f.RID), true
			n.send(frame.MustJSONFrame(frame.TypeAck, f.RID, frame.AckPayload{RIDRef: &ref, OK: &ok}))
		}
	}
}

// openedCount 已接受的服务流数(= 网关为本测试开过的流数,断言「每请求一条流」)。
func (n *fakeNode) openedCount() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.opened
}

func (n *fakeNode) pump(rid uint32, cn net.Conn) {
	buf := make([]byte, 16<<10)
	for {
		m, err := cn.Read(buf)
		if m > 0 {
			chunk := make([]byte, m)
			copy(chunk, buf[:m])
			n.send(frame.NewDataFrame(rid, chunk)) // 帧头 RID=prid
		}
		if err != nil {
			return
		}
	}
}

// pxEcho 上游本地服务:回 "METHOD RequestURI" + 请求体;记录是否看到
// Authorization(网关凭证绝不能被透传给服务)。/stream 分块写,验证流式。
func pxEcho(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	w.Header().Set("X-Saw-Auth", r.Header.Get("Authorization"))
	if r.URL.Path == "/stream" {
		fl, _ := w.(http.Flusher)
		for i := 0; i < 3; i++ {
			fmt.Fprintf(w, "chunk-%d;", i)
			if fl != nil {
				fl.Flush()
			}
		}
		return
	}
	out := r.Method + " " + r.URL.RequestURI()
	if len(body) > 0 {
		out += " " + string(body)
	}
	_, _ = io.WriteString(w, out)
}

// ---------------------------------------------------------------- 装配(网关)

// pxGateway 起一个只挂 /proxy/ 的网关 httptest 服务。
func pxGateway(t *testing.T, verify func(string) (string, error)) (*Server, *httptest.Server) {
	t.Helper()
	srv := newStreamServer()
	srv.auth = userAuth{} // alice/bob 按 device 前缀区分
	p := NewHTTPProxy(srv)
	p.SetTokenVerifier(verify)
	gw := httptest.NewServer(p.Handler())
	t.Cleanup(gw.Close)
	return srv, gw
}

// pxTokens 令牌桩:tok-alice→alice、tok-bob→bob,其余无效。
func pxTokens(tok string) (string, error) {
	switch tok {
	case "tok-alice":
		return "alice", nil
	case "tok-bob":
		return "bob", nil
	}
	return "", errors.New("httpproxy_test: invalid token")
}

// pxDo 发一个经网关的请求(带 Bearer token)。
func pxDo(t *testing.T, gw *httptest.Server, tok, method, path, body string) (*http.Response, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, gw.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	return resp, string(got)
}

// ---------------------------------------------------------------- 用例

// TestHTTPProxyRoundTrip GET/POST 经网关往返:前缀剥离、query/body 透传、
// 网关凭证不下行到服务、响应结束回收流(每请求一条流)。
func TestHTTPProxyRoundTrip(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(pxEcho))
	defer origin.Close()

	srv, gw := pxGateway(t, pxTokens)
	prov := pxStartSession(t, srv, 1, "a-prov") // alice 的节点
	pxRegService(t, prov, 10, "alice-node", "node:web", "http")
	node := pxRunFakeNode(t, prov, origin.Listener.Addr().String())

	resp, body := pxDo(t, gw, "tok-alice", "GET", "/proxy/node:web/api/x?a=1", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET 应 200,得到 %d(%s)", resp.StatusCode, body)
	}
	if body != "GET /api/x?a=1" {
		t.Fatalf("GET 往返不符(前缀剥离/query 透传):得到 %q", body)
	}
	if got := resp.Header.Get("X-Saw-Auth"); got != "" {
		t.Fatalf("网关 Bearer 凭证不得透传给上游服务,实际收到 %q", got)
	}

	resp, body = pxDo(t, gw, "tok-alice", "POST", "/proxy/node:web/echo", "payload-123")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST 应 200,得到 %d(%s)", resp.StatusCode, body)
	}
	if body != "POST /echo payload-123" {
		t.Fatalf("POST 往返不符(体透传):得到 %q", body)
	}

	// 每请求一条流(拍板不池化):两次请求 = 两条独立服务流。
	if got := node.openedCount(); got != 2 {
		t.Fatalf("两次请求应各开一条服务流(共 2 条),实际 %d 条", got)
	}
	// 收尾后绑定表应为空(流已回收,无泄漏)。
	deadline := time.Now().Add(2 * time.Second)
	for {
		srv.streams.mu.Lock()
		left := len(srv.streams.byStream)
		srv.streams.mu.Unlock()
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("绑定表残留 %d 条(流泄漏)", left)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestHTTPProxyStreamsResponse 分块响应边收边转(FlushInterval=-1):内容完整,
// 且不经整体缓冲。
func TestHTTPProxyStreamsResponse(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(pxEcho))
	defer origin.Close()

	srv, gw := pxGateway(t, pxTokens)
	prov := pxStartSession(t, srv, 1, "a-prov")
	pxRegService(t, prov, 10, "alice-node", "node:web", "http")
	pxRunFakeNode(t, prov, origin.Listener.Addr().String())

	resp, body := pxDo(t, gw, "tok-alice", "GET", "/proxy/node:web/stream", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("流式响应应 200,得到 %d(%s)", resp.StatusCode, body)
	}
	if body != "chunk-0;chunk-1;chunk-2;" {
		t.Fatalf("流式响应内容失真:得到 %q", body)
	}
}

// TestHTTPProxyAuthAndNotFound 鉴权失败 401;无授权与「服务不存在」必须同码
// 同体 404(不泄露服务存在性)。
func TestHTTPProxyAuthAndNotFound(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(pxEcho))
	defer origin.Close()

	srv, gw := pxGateway(t, pxTokens)
	prov := pxStartSession(t, srv, 1, "a-prov")
	pxRegService(t, prov, 10, "alice-node", "node:web", "http")
	pxRunFakeNode(t, prov, origin.Listener.Addr().String())

	if resp, _ := pxDo(t, gw, "", "GET", "/proxy/node:web/x", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("缺凭证应 401,得到 %d", resp.StatusCode)
	}
	if resp, _ := pxDo(t, gw, "tok-bogus", "GET", "/proxy/node:web/x", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("坏凭证应 401,得到 %d", resp.StatusCode)
	}

	// bob 是合法用户但非属主、无 grant → 404。
	respBob, bodyBob := pxDo(t, gw, "tok-bob", "GET", "/proxy/node:web/x", "")
	if respBob.StatusCode != http.StatusNotFound {
		t.Fatalf("无授权应 404,得到 %d(%s)", respBob.StatusCode, bodyBob)
	}
	// 服务不存在 → 404,且响应体与无授权完全一致(不可区分)。
	respMiss, bodyMiss := pxDo(t, gw, "tok-alice", "GET", "/proxy/node:nope/x", "")
	if respMiss.StatusCode != http.StatusNotFound {
		t.Fatalf("服务不存在应 404,得到 %d(%s)", respMiss.StatusCode, bodyMiss)
	}
	if bodyBob != bodyMiss {
		t.Fatalf("授权拒绝与不存在必须同体(否则泄露服务存在性):%q vs %q", bodyBob, bodyMiss)
	}

	// 属主可访问(证明上面的 404 是授权判定而非路径/装配问题)。
	if resp, body := pxDo(t, gw, "tok-alice", "GET", "/proxy/node:web/ok", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("属主应 200,得到 %d(%s)", resp.StatusCode, body)
	}
}

// TestHTTPProxyOfflineIs502 提供方离线(条目仍在、Alive=false)→ 502。
func TestHTTPProxyOfflineIs502(t *testing.T) {
	srv, gw := pxGateway(t, pxTokens)
	// 直接登记一条「节点已掉线」的条目:服务表保留条目、提供方句柄不可用。
	if err := srv.services.Register("dead-node", "alice",
		[]frame.SvcEntry{{ID: "node:off", Proto: "http"}},
		services.Provider{Alive: func() bool { return false }, Send: func(*frame.Frame) {}}); err != nil {
		t.Fatal(err)
	}
	st, body := pxDo(t, gw, "tok-alice", "GET", "/proxy/node:off/x", "")
	if st.StatusCode != http.StatusBadGateway {
		t.Fatalf("离线服务应 502,得到 %d(%s)", st.StatusCode, body)
	}
}

// TestHTTPProxyRejectsUDP UDP 服务流是伪连接桥,不是 HTTP 传输 → 502(快速失败)。
func TestHTTPProxyRejectsUDP(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(pxEcho))
	defer origin.Close()

	srv, gw := pxGateway(t, pxTokens)
	prov := pxStartSession(t, srv, 1, "a-prov")
	pxRegService(t, prov, 10, "alice-node", "node:dns", "udp")
	st, body := pxDo(t, gw, "tok-alice", "GET", "/proxy/node:dns/x", "")
	if st.StatusCode != http.StatusBadGateway {
		t.Fatalf("UDP 服务应 502,得到 %d(%s)", st.StatusCode, body)
	}
}
