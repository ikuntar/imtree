// lanrelay_test.go:节点 LAN 转发入口(§6.4)回归:配置/证书/握手/云端核验
// (LAN_AUTH_REQ→LAN_AUTH_RESP)/本地服务白名单(非 UDP)/无活跃隧道/双向回显。
// 复用 noded_test.go 的 fakeCloud(裸 TCP 假云端)与 echoServer。
package noded

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"imtree/internal/config"
	"imtree/internal/frame"
	"imtree/internal/pki"
)

// newLanTestCert 生成临时 CA 并签一张 LAN 入口服务端叶(ServerAuth-only,
// CN=DNS SAN=nodeID),返回证书/私钥文件与根池(客户端按 ServerName=nodeID 校验)。
func newLanTestCert(t *testing.T, nodeID string) (certPath, keyPath string, roots *x509.CertPool) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	ca, err := pki.LoadOrInit(cfg)
	if err != nil {
		t.Fatalf("pki.LoadOrInit: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := ca.IssueLeaf(pki.LeafRequest{
		CommonName: nodeID,
		DNSNames:   []string{nodeID},
		PublicKey:  pub,
		ServerOnly: true,
	})
	if err != nil {
		t.Fatalf("IssueLeaf: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	dir := t.TempDir()
	certPath = filepath.Join(dir, "lan-relay.crt")
	keyPath = filepath.Join(dir, "lan-relay.key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, ca.RootCertPool()
}

// startLanRelayTestNode 以裸 TCP 假云端起 NodeCore(带 LAN 入口监听 :0),
// 等待 listener 就绪并返回实际监听地址;t.Cleanup 保证 Run 收敛。
func startLanRelayTestNode(t *testing.T, cloudAddr string, services map[string]string,
	proto map[string]string, certPath, keyPath string) (*NodeCore, string) {
	t.Helper()
	node := newTestNode(cloudAddr, services)
	node.SvcProto = proto
	node.LanRelayListen = "127.0.0.1:0"
	node.LanRelayAdvertise = "192.168.1.10:9443"
	node.LanRelayCertPath = certPath
	node.LanRelayKeyPath = keyPath
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var runErr error
	go func() {
		runErr = node.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("NodeCore.Run 未在取消后退出")
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	for {
		if addr := node.lanRelayAddr(); addr != "" {
			return node, addr
		}
		select {
		case <-done:
			t.Fatalf("NodeCore.Run 提前退出: %v", runErr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("LAN 转发入口监听未就绪")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type lanCloudAuthResp struct {
	ok        bool
	serviceID string
	code      string
	message   string
}

// serveCloudLanAuth 假云端 LAN_AUTH_REQ 应答器:持续读节点控制流帧,收到
// LAN_AUTH_REQ 后记录 ticket(不打印)并按 reply 回 LAN_AUTH_RESP(rid 回填)。
func serveCloudLanAuth(t *testing.T, ctrl net.Conn, tickets chan<- string,
	reply func(ticket string) lanCloudAuthResp) {
	t.Helper()
	go func() {
		for {
			f, err := frame.ReadFrame(ctrl)
			if err != nil {
				return
			}
			if f.Type != frame.TypeLanAuthReq {
				continue
			}
			var p frame.LanAuthReqPayload
			if err := f.DecodeJSON(&p); err != nil || p.Ticket == nil {
				t.Errorf("LAN_AUTH_REQ 载荷非法: err=%v", err)
				return
			}
			select {
			case tickets <- *p.Ticket:
			default:
			}
			r := reply(*p.Ticket)
			ok := r.ok
			resp := frame.LanAuthRespPayload{
				OK: &ok, ServiceID: r.serviceID, Code: r.code, Message: r.message,
			}
			if err := frame.WriteFrame(ctrl,
				frame.MustJSONFrame(frame.TypeLanAuthResp, f.RID, resp)); err != nil {
				return
			}
		}
	}()
}

func dialLanRelay(t *testing.T, addr, serverName string, roots *x509.CertPool) (*tls.Conn, *bufio.Reader) {
	t.Helper()
	d := &net.Dialer{Timeout: 3 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
		RootCAs:    roots,
		ServerName: serverName,
		MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("TLS 连接 LAN 入口失败: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn, bufio.NewReader(conn)
}

func writeLanHelloLine(t *testing.T, c net.Conn, ticket string) {
	t.Helper()
	line := fmt.Sprintf("{\"v\":1,\"ticket\":%q}\n", ticket)
	if len(line) > 1024 {
		t.Fatalf("测试 hello 行超 1024B: %d", len(line))
	}
	_ = c.SetWriteDeadline(time.Now().Add(3 * time.Second))
	defer func() { _ = c.SetWriteDeadline(time.Time{}) }()
	if _, err := c.Write([]byte(line)); err != nil {
		t.Fatalf("写 hello: %v", err)
	}
}

func readLanHelloResp(t *testing.T, c net.Conn, br *bufio.Reader) lanHelloResp {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	line, err := br.ReadBytes('\n')
	if err != nil {
		t.Fatalf("读 hello 应答: %v", err)
	}
	if len(line) > 1024 {
		t.Fatalf("hello 应答超 1024B: %d", len(line))
	}
	var out lanHelloResp
	if err := json.Unmarshal(line, &out); err != nil {
		t.Fatalf("解析 hello 应答 %q: %v", line, err)
	}
	return out
}

// countingTCPListener 计数型本地服务:接受连接即 +1 并立即关闭(用于断言
// 被拒请求绝不拨本地)。
func countingTCPListener(t *testing.T) (addr string, accepted *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String(), &n
}

// TestLanRelayValidTicketEcho 有效 ticket → 云端收到 LAN_AUTH_REQ(票据一致)
// → 回 ok+service_id → 客户端收到 {"ok":true} 且双向回显成功;证书 DNS 校验:
// ServerName=node_id 通过、错误 ServerName 被拒。
func TestLanRelayValidTicketEcho(t *testing.T) {
	echoAddr, stopEcho := echoServer(t)
	defer stopEcho()
	cloud := newFakeCloud(t)
	certPath, keyPath, roots := newLanTestCert(t, "node-lan")
	_, lanAddr := startLanRelayTestNode(t, cloud.addr(),
		map[string]string{"node:echo": echoAddr}, nil, certPath, keyPath)
	s := cloud.nextSession(t)
	defer close(s.done)

	tickets := make(chan string, 4)
	serveCloudLanAuth(t, s.ctrl, tickets, func(ticket string) lanCloudAuthResp {
		if ticket != "ticket-ok-1" {
			return lanCloudAuthResp{ok: false, code: "ERR_SCOPE_DENIED", message: "wrong ticket"}
		}
		return lanCloudAuthResp{ok: true, serviceID: "node:echo"}
	})

	// 证书 DNS SAN/CN 校验:ServerName 错误必须握手失败。
	badDialer := &net.Dialer{Timeout: 2 * time.Second}
	if c, err := tls.DialWithDialer(badDialer, "tcp", lanAddr, &tls.Config{
		RootCAs: roots, ServerName: "wrong-node", MinVersion: tls.VersionTLS13,
	}); err == nil {
		_ = c.Close()
		t.Fatal("ServerName 不匹配应 TLS 校验失败")
	}

	conn, br := dialLanRelay(t, lanAddr, "node-lan", roots)
	writeLanHelloLine(t, conn, "ticket-ok-1")
	resp := readLanHelloResp(t, conn, br)
	if !resp.OK {
		t.Fatalf("有效 ticket 应回 ok:true,实际 %+v", resp)
	}
	if resp.ServiceID != "" || resp.Code != "" {
		t.Fatalf("成功应答应为裸 {\"ok\":true},实际 %+v", resp)
	}
	select {
	case got := <-tickets:
		if got != "ticket-ok-1" {
			t.Fatalf("云端收到 ticket=%q,期望 ticket-ok-1", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("云端未收到 LAN_AUTH_REQ")
	}

	// 隧道建立后裸字节双向回显。
	payload := []byte("hello-lan-relay-echo")
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("写数据失败: %v", err)
	}
	_ = conn.SetWriteDeadline(time.Time{})
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("读回显失败: %v", err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	if string(got) != string(payload) {
		t.Fatalf("回显失真: 发 %q 收 %q", payload, got)
	}
}

// TestLanRelayDeniedNoLocalDial 云端拒绝 ticket → 客户端收 ok:false+code/message,
// 且绝不拨本地服务。
func TestLanRelayDeniedNoLocalDial(t *testing.T) {
	localAddr, accepted := countingTCPListener(t)
	cloud := newFakeCloud(t)
	certPath, keyPath, roots := newLanTestCert(t, "node-lan")
	_, lanAddr := startLanRelayTestNode(t, cloud.addr(),
		map[string]string{"node:echo": localAddr}, nil, certPath, keyPath)
	s := cloud.nextSession(t)
	defer close(s.done)
	tickets := make(chan string, 4)
	serveCloudLanAuth(t, s.ctrl, tickets, func(string) lanCloudAuthResp {
		return lanCloudAuthResp{ok: false, code: "ERR_SCOPE_DENIED", message: "ticket expired"}
	})
	conn, br := dialLanRelay(t, lanAddr, "node-lan", roots)
	writeLanHelloLine(t, conn, "ticket-expired")
	resp := readLanHelloResp(t, conn, br)
	if resp.OK || resp.Code != "ERR_SCOPE_DENIED" || resp.Message != "ticket expired" {
		t.Fatalf("期望 ok:false ERR_SCOPE_DENIED/ticket expired,实际 %+v", resp)
	}
	select {
	case <-tickets:
	case <-time.After(3 * time.Second):
		t.Fatal("云端未收到 LAN_AUTH_REQ")
	}
	time.Sleep(50 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Fatalf("被拒 ticket 不应拨本地服务,实际 accept %d 次", n)
	}
}

// TestLanRelayRejectsUndeclaredAndUDP 云端 ok=true 但 service 未声明或是 UDP
// → 节点拒绝且不拨本地。
func TestLanRelayRejectsUndeclaredAndUDP(t *testing.T) {
	cases := []struct {
		name      string
		proto     map[string]string
		serviceID string
		wantCode  string
	}{
		{"未声明服务", nil, "node:other", "ERR_SVC_NOT_FOUND"},
		{"UDP 服务", map[string]string{"node:echo": "udp"}, "node:echo", "ERR_BAD_REQUEST"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			localAddr, accepted := countingTCPListener(t)
			cloud := newFakeCloud(t)
			certPath, keyPath, roots := newLanTestCert(t, "node-lan")
			_, lanAddr := startLanRelayTestNode(t, cloud.addr(),
				map[string]string{"node:echo": localAddr}, tc.proto, certPath, keyPath)
			s := cloud.nextSession(t)
			defer close(s.done)
			tickets := make(chan string, 4)
			serveCloudLanAuth(t, s.ctrl, tickets, func(string) lanCloudAuthResp {
				return lanCloudAuthResp{ok: true, serviceID: tc.serviceID}
			})
			conn, br := dialLanRelay(t, lanAddr, "node-lan", roots)
			writeLanHelloLine(t, conn, "ticket-any")
			resp := readLanHelloResp(t, conn, br)
			if resp.OK {
				t.Fatalf("%s 应被拒绝,实际 %+v", tc.name, resp)
			}
			if resp.Code != tc.wantCode {
				t.Fatalf("%s code=%q,期望 %q", tc.name, resp.Code, tc.wantCode)
			}
			time.Sleep(50 * time.Millisecond)
			if n := accepted.Load(); n != 0 {
				t.Fatalf("%s 不应拨本地服务,实际 accept %d 次", tc.name, n)
			}
		})
	}
}

// TestLanRelayNoActiveTunnel 无活跃云隧道 → ok:false ERR_NODE_OFFLINE。
func TestLanRelayNoActiveTunnel(t *testing.T) {
	certPath, keyPath, roots := newLanTestCert(t, "node-lan")
	node := newTestNode("127.0.0.1:1", map[string]string{"node:echo": "127.0.0.1:1"})
	node.LanRelayListen = "127.0.0.1:0"
	node.LanRelayAdvertise = "192.168.1.10:9443"
	node.LanRelayCertPath = certPath
	node.LanRelayKeyPath = keyPath
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = node.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Errorf("NodeCore.Run 未在取消后退出")
		}
	})
	deadline := time.Now().Add(3 * time.Second)
	lanAddr := ""
	for lanAddr == "" {
		lanAddr = node.lanRelayAddr()
		if lanAddr != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("LAN 转发入口监听未就绪")
		}
		time.Sleep(10 * time.Millisecond)
	}
	conn, br := dialLanRelay(t, lanAddr, "node-lan", roots)
	writeLanHelloLine(t, conn, "ticket-any")
	resp := readLanHelloResp(t, conn, br)
	if resp.OK || resp.Code != "ERR_NODE_OFFLINE" {
		t.Fatalf("无活跃隧道应回 ok:false ERR_NODE_OFFLINE,实际 %+v", resp)
	}
}

// TestLanRelayRejectsBadHello 非法 v/ticket 与超长 hello 行 → ok:false
// ERR_BAD_REQUEST(在联系云端/拨本地前即拒)。
func TestLanRelayRejectsBadHello(t *testing.T) {
	certPath, keyPath, roots := newLanTestCert(t, "node-lan")
	node := newTestNode("127.0.0.1:1", map[string]string{"node:echo": "127.0.0.1:1"})
	node.LanRelayListen = "127.0.0.1:0"
	node.LanRelayAdvertise = "192.168.1.10:9443"
	node.LanRelayCertPath = certPath
	node.LanRelayKeyPath = keyPath
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = node.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	deadline := time.Now().Add(3 * time.Second)
	var lanAddr string
	for lanAddr == "" {
		lanAddr = node.lanRelayAddr()
		if lanAddr == "" {
			if time.Now().After(deadline) {
				t.Fatal("LAN 转发入口监听未就绪")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	badLines := []string{
		"{\"v\":2,\"ticket\":\"t\"}\n",
		"{\"v\":1,\"ticket\":\"\"}\n",
		"not-json\n",
		"{\"v\":1,\"ticket\":\"" + strings.Repeat("a", 1100) + "\"}\n",
	}
	for i, line := range badLines {
		conn, br := dialLanRelay(t, lanAddr, "node-lan", roots)
		_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Write([]byte(line)); err != nil {
			t.Fatalf("case %d 写 hello: %v", i, err)
		}
		_ = conn.SetWriteDeadline(time.Time{})
		resp := readLanHelloResp(t, conn, br)
		if resp.OK || resp.Code != "ERR_BAD_REQUEST" {
			t.Fatalf("case %d 期望 ok:false ERR_BAD_REQUEST,实际 %+v", i, resp)
		}
		_ = conn.Close()
	}
}

// TestSvcRegCarriesLanRelay SVC_REG 带 lan_relay 通告;未启用/空则字段省略。
func TestSvcRegCarriesLanRelay(t *testing.T) {
	cases := []struct {
		name     string
		advert   string
		wantRaw  bool
		wantResp string
	}{
		{"启用通告", "192.168.1.10:9443", true, "192.168.1.10:9443"},
		{"未启用省略", "", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := &NodeCore{
				NodeID: "n-test", Owner: "svc-node",
				Services:          map[string]string{"node:echo": "127.0.0.1:1"},
				LanRelayListen:    "0.0.0.0:9443",
				LanRelayAdvertise: tc.advert,
				Logger:            discardLogger(),
			}
			p, raw := captureSvcReg(t, n)
			if p.LanRelay != tc.wantResp {
				t.Fatalf("SVC_REG.lan_relay = %q,期望 %q", p.LanRelay, tc.wantResp)
			}
			if got := strings.Contains(raw, `"lan_relay"`); got != tc.wantRaw {
				t.Fatalf("原始载荷含 lan_relay=%v,期望 %v(raw=%s)", got, tc.wantRaw, raw)
			}
		})
	}
}
