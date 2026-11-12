// clid_test.go:小客户端假云端测试(L1 登录/口映射回显/关流收敛)。
package imtreeclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"imtree/internal/frame"
	"imtree/internal/pki"
)

// lockedBuf 并发安全输出缓冲:客户端多连接 goroutine 并发写 stdout,测试侧只读。
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// fakeCloud 假云端:手写帧层回 AUTH_OK/SVC_LIST/ACK,DATA 原样回显。
type fakeCloud struct {
	ln net.Listener

	mu      sync.Mutex
	authOK  int
	opened  []string
	closed  []string
	svc     []frame.SvcEntry    // SVC_LIST 下发条目;nil=缺省 relay 回显(node:echo)
	pongs   []frame.PongPayload // 客户端回的 PONG(心跳回归用)
	pongRID []uint32
	conn    net.Conn // 当前连接(心跳测试用它主动发 PING)
}

func newFakeCloud(t *testing.T) *fakeCloud {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fc := &fakeCloud{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go fc.serve(conn)
		}
	}()
	return fc
}

func (f *fakeCloud) addr() string { return f.ln.Addr().String() }

// setSvc 指定 SVC_LIST 下发条目(须在 Run 前调用;锁保护防数据竞争)。
func (f *fakeCloud) setSvc(e []frame.SvcEntry) {
	f.mu.Lock()
	f.svc = e
	f.mu.Unlock()
}

func (f *fakeCloud) serve(conn net.Conn) {
	defer conn.Close()
	f.mu.Lock()
	f.conn = conn
	f.mu.Unlock()
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		return
	}
	_, _ = conn.Write([]byte{frame.TransportID})
	for {
		fm, err := frame.ReadFrame(conn)
		if err != nil {
			return
		}
		switch fm.Type {
		case frame.TypeAuth:
			f.mu.Lock()
			f.authOK++
			f.mu.Unlock()
			ok := map[string]any{
				"user_id": "user:t", "expires_at": "2030-01-01T00:00:00Z",
				"refresh_token": "refresh-1",
			}
			_ = frame.WriteFrame(conn, frame.MustJSONFrame(frame.TypeAuthOK, fm.RID, ok))
		case frame.TypeSvcList:
			schema := 1
			f.mu.Lock()
			svcs := f.svc
			f.mu.Unlock()
			if svcs == nil { // 缺省:relay 回显(node:echo),现有用例语义不变
				svcs = []frame.SvcEntry{{ID: "node:echo", Proto: "tcp", DirectHint: "relay"}}
			}
			_ = frame.WriteFrame(conn, frame.MustJSONFrame(frame.TypeSvcList, fm.RID, frame.SvcListPayload{
				SvcSchema: &schema,
				Services:  svcs,
			}))
		case frame.TypeStreamOpen:
			var p frame.StreamOpenPayload
			_ = json.Unmarshal(fm.Payload, &p)
			f.mu.Lock()
			f.opened = append(f.opened, *p.ServiceID)
			f.mu.Unlock()
			ref, okv := uint64(fm.RID), true
			_ = frame.WriteFrame(conn, frame.MustJSONFrame(frame.TypeAck, fm.RID,
				frame.AckPayload{RIDRef: &ref, OK: &okv}))
		case frame.TypeData:
			// 哑管道回显
			echo := &frame.Frame{
				Header:  frame.Header{Ver: 1, Type: frame.TypeData, RID: fm.RID},
				Payload: fm.Payload,
			}
			_ = frame.WriteFrame(conn, echo)
		case frame.TypePing:
			// 客户端主动 PING:回 PONG(协议要求双向)
			var p frame.PingPayload
			_ = json.Unmarshal(fm.Payload, &p)
			_ = frame.WriteFrame(conn, frame.MustJSONFrame(frame.TypePong, fm.RID,
				frame.PongPayload{Nonce: p.Nonce}))
		case frame.TypePong:
			var p frame.PongPayload
			_ = json.Unmarshal(fm.Payload, &p)
			f.mu.Lock()
			f.pongs = append(f.pongs, p)
			f.pongRID = append(f.pongRID, fm.RID)
			f.mu.Unlock()
		case frame.TypeClose:
			var p frame.ClosePayload
			_ = json.Unmarshal(fm.Payload, &p)
			f.mu.Lock()
			f.closed = append(f.closed, *p.StreamID)
			f.mu.Unlock()
			ref, okv := uint64(fm.RID), true
			_ = frame.WriteFrame(conn, frame.MustJSONFrame(frame.TypeAck, fm.RID,
				frame.AckPayload{RIDRef: &ref, OK: &okv}))
		}
	}
}

// newTestClient 组装走假云端的客户端(stdout 丢弃)。
func newTestClient(fc *fakeCloud, mappings map[string]string) *Client {
	return newTestClientOut(fc, mappings, io.Discard)
}

// newTestClientOut 组装客户端并指定 stdout(直传/回落行为可在测试中断言)。
func newTestClientOut(fc *fakeCloud, mappings map[string]string, out io.Writer) *Client {
	return &Client{
		CloudAddr: fc.addr(),
		CAPath:    "unused", // testDial 直连,不经 TLS
		L1Code:    "L1-TEST",
		DeviceID:  "cli-test",
		Mappings:  mappings,
		Logger:    nil,
		stdout:    out,
		testDial: func(ctx context.Context) (net.Conn, error) {
			d := &net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "tcp", fc.addr())
		},
	}
}

// TestL1Login:AUTH 载荷带 Proof.Pubkey(kid 首用绑定)且换回 refresh。
func TestL1Login(t *testing.T) {
	fc := newFakeCloud(t)
	c := newTestClient(fc, nil)
	c.ListOnly = true
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if fc.authOK != 1 {
		t.Fatalf("应登录 1 次,得到 %d", fc.authOK)
	}
	if c.refresh != "refresh-1" {
		t.Fatalf("应保存 refresh_token,得到 %q", c.refresh)
	}
	if c.pubB64 == "" {
		t.Fatal("Proof.Pubkey 应非空(kid 首用绑定)")
	}
}

// TestMapEcho:本地口映射端到端(开流→回显→内容一致)。
func TestMapEcho(t *testing.T) {
	fc := newFakeCloud(t)
	// 找空闲端口
	tmp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := tmp.Addr().(*net.TCPAddr).Port
	_ = tmp.Close()

	c := newTestClient(fc, map[string]string{"node:echo": strconv.Itoa(port)})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Run(ctx) }()

	// 等映射就绪后拨本地
	var conn net.Conn
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 500*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if conn == nil {
		t.Fatalf("本地映射未就绪: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping-e2e")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("读回显: %v", err)
	}
	if string(buf[:n]) != "ping-e2e" {
		t.Fatalf("回显失真: %q", buf[:n])
	}
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if len(fc.opened) != 1 || fc.opened[0] != "node:echo" {
		t.Fatalf("STREAM_OPEN 记录不符: %v", fc.opened)
	}
}

// TestCloseConvergence:本地连接断 → 云端收 CLOSE。
func TestCloseConvergence(t *testing.T) {
	fc := newFakeCloud(t)
	tmp, _ := net.Listen("tcp", "127.0.0.1:0")
	port := tmp.Addr().(*net.TCPAddr).Port
	_ = tmp.Close()

	c := newTestClient(fc, map[string]string{"node:echo": strconv.Itoa(port)})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Run(ctx) }()

	var conn net.Conn
	var err error
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 500*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if conn == nil {
		t.Fatalf("本地映射未就绪: %v", err)
	}
	_ = conn.Close() // 本地断线 → 应触发 CLOSE

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		fc.mu.Lock()
		n := len(fc.closed)
		fc.mu.Unlock()
		if n >= 1 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("云端未收到 CLOSE")
}

// ---------------------------------------------------------------- 直传短路用例

// freePort 取一个当前空闲的 TCP 端口(监听后立即关闭;窗口内由后续监听复用)。
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// lanEchoServer 假 LAN 回显服务(直传对端):逐连接字节级回显。
func lanEchoServer(t *testing.T) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return // 监听关闭=退出
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

// waitLocalDial 等映射就绪后拨本地端口(3s 轮询,超时即测试失败)。
func waitLocalDial(t *testing.T, port int) net.Conn {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 500*time.Millisecond)
		if err == nil {
			return conn
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("本地映射未就绪: %v", lastErr)
	return nil
}

// roundTripLocal 本地连接写 payload 并读回同长度,返回回显字节(3s 读超时)。
func roundTripLocal(t *testing.T, conn net.Conn, payload string) string {
	t.Helper()
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("写本地连接: %v", err)
	}
	buf := make([]byte, len(payload))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("读回显: %v", err)
	}
	return string(buf)
}

// TestDirectShortcut 直传生效:SVC_LIST 按服务通告 lan(指向本地假 LAN 回显服务)
// → 本地连接与假 LAN 直接对拷,收发一致;假云端不应收到任何 STREAM_OPEN(直传不进云)。
func TestDirectShortcut(t *testing.T) {
	fc := newFakeCloud(t)
	lanAddr, stopLAN := lanEchoServer(t)
	defer stopLAN()
	fc.setSvc([]frame.SvcEntry{{
		ID: "node:echo", Proto: "tcp", DirectHint: "lan",
		Node: map[string]any{"lan": lanAddr},
	}})

	port := freePort(t)
	var buf lockedBuf
	c := newTestClientOut(fc, map[string]string{"node:echo": strconv.Itoa(port)}, &buf)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Run(ctx) }()

	conn := waitLocalDial(t, port)
	defer conn.Close()
	if got := roundTripLocal(t, conn, "direct-ping"); got != "direct-ping" {
		t.Fatalf("直传回显失真: %q", got)
	}
	// 直传不进云:给任何误发 STREAM_OPEN 留到达时间后断言为零
	time.Sleep(300 * time.Millisecond)
	fc.mu.Lock()
	opened := append([]string(nil), fc.opened...)
	fc.mu.Unlock()
	if len(opened) != 0 {
		t.Fatalf("直传不应开云端流,假云端收到 STREAM_OPEN: %v", opened)
	}
	if !strings.Contains(buf.String(), "直传 node:echo → "+lanAddr) {
		t.Fatalf("stdout 应含直传行,实际 %q", buf.String())
	}
}

// TestDirectFallbackRelay 回落生效:SVCLan 通告 lan 但地址为死端口 → 探测失败
// 立即回落 relay,本地连接仍经云端流回显,且假云端收到 STREAM_OPEN(旧路径生效)。
func TestDirectFallbackRelay(t *testing.T) {
	fc := newFakeCloud(t)
	deadPort := freePort(t)
	port := freePort(t)
	for port == deadPort { // 防端口复用致探测误连到映射监听自身
		port = freePort(t)
	}
	deadAddr := "127.0.0.1:" + strconv.Itoa(deadPort)
	fc.setSvc([]frame.SvcEntry{{
		ID: "node:echo", Proto: "tcp", DirectHint: "lan",
		Node: map[string]any{"lan": deadAddr},
	}})

	var buf lockedBuf
	c := newTestClientOut(fc, map[string]string{"node:echo": strconv.Itoa(port)}, &buf)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Run(ctx) }()

	conn := waitLocalDial(t, port)
	defer conn.Close()
	if got := roundTripLocal(t, conn, "relay-ping"); got != "relay-ping" {
		t.Fatalf("回落 relay 回显失真: %q", got)
	}
	// 云端应收到 STREAM_OPEN(回落必然走旧路径)
	deadline := time.Now().Add(3 * time.Second)
	for {
		fc.mu.Lock()
		opened := append([]string(nil), fc.opened...)
		fc.mu.Unlock()
		if len(opened) >= 1 {
			if opened[0] != "node:echo" {
				t.Fatalf("STREAM_OPEN 服务应为 node:echo,实际 %v", opened)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("假云端未收到 STREAM_OPEN(回落失败)")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(buf.String(), "回落 relay node:echo") {
		t.Fatalf("stdout 应含回落行,实际 %q", buf.String())
	}
	// ERR_DIRECT_FAILED 可观测(§7 502):提示行带码、降级原因可查、候选已摘除。
	if !strings.Contains(buf.String(), "ERR_DIRECT_FAILED") {
		t.Fatalf("回落提示应带 ERR_DIRECT_FAILED 码,实际 %q", buf.String())
	}
	if reason, ok := c.DirectFailure("node:echo"); !ok || reason == "" {
		t.Fatalf("应记录直传降级原因:ok=%v reason=%q", ok, reason)
	}
	if _, ok := c.directLANGet("node:echo"); ok {
		t.Fatal("降级后该服务应摘出直传候选表(后续连接直接 relay)")
	}
}

// TestMultiStreamConcurrent:同一映射口上同时开 6 条本地连接,各发带唯一标签的
// 字节;假云端按帧头 RID 回显(与收到相同的流标签)。断言每条连接只收到自己的
// 回显、无串流,且 6 条流均已在云端开流(去掉全局单流闸后应并行)。
func TestMultiStreamConcurrent(t *testing.T) {
	fc := newFakeCloud(t)
	port := freePort(t)
	c := newTestClient(fc, map[string]string{"node:echo": strconv.Itoa(port)})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Run(ctx) }()

	// 先探一次拿就绪(随即关闭),再并发开 6 条。
	waitLocalDial(t, port).Close()

	const n = 6
	conns := make([]net.Conn, n)
	for i := range conns {
		conns[i] = waitLocalDial(t, port)
		defer conns[i].Close()
	}

	// 汇聚同一时刻一起收发,尽最大可能交叠 6 条流的上行/下行帧。
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int, conn net.Conn) {
			defer wg.Done()
			<-start
			tag := fmt.Sprintf("stream-%d-%s", i, strings.Repeat("z", i))
			if _, err := conn.Write([]byte(tag)); err != nil {
				errs <- fmt.Errorf("流 %d 写: %w", i, err)
				return
			}
			buf := make([]byte, len(tag))
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.ReadFull(conn, buf); err != nil {
				errs <- fmt.Errorf("流 %d 读: %w", i, err)
				return
			}
			if string(buf) != tag {
				errs <- fmt.Errorf("流 %d 串流: 期望 %q 得到 %q", i, tag, buf)
			}
		}(i, conns[i])
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	fc.mu.Lock()
	opened := len(fc.opened)
	fc.mu.Unlock()
	// 就绪探测连接本身也会开一条流(随即关闭),故为 n+1;下限 n 才是并发证据
	if opened < n {
		t.Fatalf("应并行开至少 %d 条流,实际 %d", n, opened)
	}
}

// --------------------------------------- C2-F8 服务端叶 EKU / 根 SPKI pin 断言

// mkLeaf 自签一张叶证书(仅用于 EKU 断言单测;不涉链校验)。
func mkLeaf(t *testing.T, eku []x509.ExtKeyUsage) *x509.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "imtree-test-server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestVerifyServerChainEKU —— 审计 C2-F8:服务端叶必须 ServerAuth-only(纯
// ClientAuth 或 ServerAuth+ClientAuth 双用均拒);配置根 pin 时链根 SPKI 须命中。
func TestVerifyServerChainEKU(t *testing.T) {
	srv := mkLeaf(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	dual := mkLeaf(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	cli := mkLeaf(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	if err := verifyServerChain([][]*x509.Certificate{{srv}}, ""); err != nil {
		t.Fatalf("纯 ServerAuth 叶应放行: %v", err)
	}
	if err := verifyServerChain([][]*x509.Certificate{{dual}}, ""); err == nil {
		t.Fatal("双用叶应拒(纵深削弱)")
	}
	if err := verifyServerChain([][]*x509.Certificate{{cli}}, ""); err == nil {
		t.Fatal("纯 ClientAuth 叶应拒(不能当服务端叶)")
	}
	if err := verifyServerChain(nil, ""); err == nil {
		t.Fatal("空链应拒")
	}

	// 根 SPKI pin:命中放行,不符拒(单元素链根==叶,取叶指纹当 pin)
	pin := pki.SpkiFingerprint(srv)
	if err := verifyServerChain([][]*x509.Certificate{{srv}}, pin); err != nil {
		t.Fatalf("根 pin 命中应放行: %v", err)
	}
	if err := verifyServerChain([][]*x509.Certificate{{srv}}, strings.Repeat("0", 64)); err == nil {
		t.Fatal("根 pin 不符应拒")
	}
}
