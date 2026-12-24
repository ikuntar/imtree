// lanrelay_test.go:客户端 LAN 节点转发模式测试。覆盖:
//
//	① 命中 transport=lan_relay 后 TLS1.3 连接节点 + hello 票据握手 + 本地↔节点
//	   双向透传,且假云端未收到该流 DATA/CLOSE(不占云端流);
//	② 节点不可达/TLS 证书与 node_id 不符/节点回 ok=false 时,在未读本地业务
//	   字节前以全新 rid/stream_id 重开普通 STREAM_OPEN 并正常收发;
//	③ 云端直接回 transport=relay 时只发一次 STREAM_OPEN,沿用原 DATA 路径;
//	④ ticket/relay_addr 非法/过期/生产模式回环在拨号前拒绝并回落。
//
// 全部走包内假云端(裸 TCP + 测试自签 CA),不依赖外部网络与长超时。
package imtreeclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"imtree/internal/frame"
)

// ---------------------------------------------------------------- 测试 CA / 节点

// lanTestCA 自签测试根 CA(Ed25519,CA=true):根 PEM 经 Client.CAPEM 注入,
// 节点叶证书用同一根签发(ServerAuth-only、DNSNames=[node_id])。
type lanTestCA struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
	pem  []byte
}

func newLanTestCA(t *testing.T) *lanTestCA {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "imtree test root CA", Organization: []string{"imtree"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &lanTestCA{
		cert: cert,
		key:  priv,
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

// issueServer 签发 ServerAuth-only 节点叶(CN=nodeID,DNS SAN=[nodeID])。
func (ca *lanTestCA) issueServer(t *testing.T, nodeID string) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: nodeID, Organization: []string{"imtree"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{nodeID},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// lanTestHello 节点收到的 hello JSON 行。
type lanTestHello struct {
	V      int    `json:"v"`
	Ticket string `json:"ticket"`
}

// lanTestNode 假 LAN 节点:TLS1.3 监听,读一行 hello JSON,校验 v=1 与期望
// ticket;replyOK=true 回 {"ok":true} 后字节回显(echo),否则回 {"ok":false}。
type lanTestNode struct {
	ln           net.Listener
	addr         string
	expectTicket string
	replyOK      bool
	echo         bool

	mu      sync.Mutex
	accepts int
	hellos  []lanTestHello
}

func startLanTestNode(t *testing.T, cert tls.Certificate, expectTicket string, replyOK, echo bool) *lanTestNode {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatal(err)
	}
	n := &lanTestNode{ln: ln, addr: ln.Addr().String(), expectTicket: expectTicket, replyOK: replyOK, echo: echo}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			n.mu.Lock()
			n.accepts++
			n.mu.Unlock()
			go n.serve(conn)
		}
	}()
	return n
}

func (n *lanTestNode) serve(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	line, err := readTestLine(conn, 1024)
	if err != nil {
		return // 含客户端 TLS 校验失败导致的握手错误
	}
	var hello lanTestHello
	parseOK := json.Unmarshal(bytes.TrimSpace(line), &hello) == nil
	if parseOK {
		n.mu.Lock()
		n.hellos = append(n.hellos, hello)
		n.mu.Unlock()
	}
	if !n.replyOK || !parseOK || hello.V != 1 || hello.Ticket != n.expectTicket {
		_, _ = conn.Write([]byte("{\"ok\":false}\n"))
		return
	}
	if _, err := conn.Write([]byte("{\"ok\":true}\n")); err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if n.echo {
		_, _ = io.Copy(conn, conn)
		return
	}
	_, _ = io.Copy(io.Discard, conn)
}

func (n *lanTestNode) stats() (int, []lanTestHello) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.accepts, append([]lanTestHello(nil), n.hellos...)
}

// readTestLine 逐字节读到换行(上限 max 字节),不预读后续字节。
func readTestLine(conn net.Conn, max int) ([]byte, error) {
	line := make([]byte, 0, 64)
	var one [1]byte
	for {
		if len(line) >= max {
			return nil, errors.New("line too long")
		}
		n, err := conn.Read(one[:])
		if n > 0 {
			line = append(line, one[0])
			if one[0] == '\n' {
				return line, nil
			}
		}
		if err != nil {
			return line, err
		}
	}
}

// ---------------------------------------------------------------- 假云端

// lanOpenReq 假云端收到的一次 STREAM_OPEN(含新增可选 lan_relay 字段)。
type lanOpenReq struct {
	RID       uint32
	StreamID  string
	ServiceID string
	ProtoHint string
	LanRelay  bool
}

type lanDataRec struct {
	RID     uint32
	Payload string
}

type lanCloseRec struct {
	RID      uint32
	StreamID string
}

// lanFakeCloud 假云端:完成 transport 握手/AUTH/SVC_LIST,按 reply 返回
// STREAM_OPEN 的 ACK detail(可带 transport=lan_relay 票据),DATA 按 RID 回显,
// 记录 OPEN/DATA/CLOSE 供断言。
type lanFakeCloud struct {
	ln    net.Listener
	mu    sync.Mutex
	echo  bool
	svc   []frame.SvcEntry
	reply func(lanOpenReq) map[string]any

	opens  []lanOpenReq
	data   []lanDataRec
	closes []lanCloseRec
	authOK int
}

func newLanFakeCloud(t *testing.T, reply func(lanOpenReq) map[string]any) *lanFakeCloud {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fc := &lanFakeCloud{
		ln:    ln,
		echo:  true,
		svc:   []frame.SvcEntry{{ID: "node:echo", Proto: "tcp", DirectHint: "relay"}},
		reply: reply,
	}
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

func (f *lanFakeCloud) addr() string { return f.ln.Addr().String() }

func (f *lanFakeCloud) setReply(fn func(lanOpenReq) map[string]any) {
	f.mu.Lock()
	f.reply = fn
	f.mu.Unlock()
}

func (f *lanFakeCloud) serve(conn net.Conn) {
	defer conn.Close()
	var b [1]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil {
		return
	}
	if _, err := conn.Write([]byte{frame.TransportID}); err != nil {
		return
	}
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
			_ = frame.WriteFrame(conn, frame.MustJSONFrame(frame.TypeAuthOK, fm.RID, map[string]any{
				"user_id":    "user:t",
				"expires_at": "2030-01-01T00:00:00Z",
			}))
		case frame.TypeSvcList:
			schema := 1
			f.mu.Lock()
			svcs := append([]frame.SvcEntry(nil), f.svc...)
			f.mu.Unlock()
			_ = frame.WriteFrame(conn, frame.MustJSONFrame(frame.TypeSvcList, fm.RID,
				frame.SvcListPayload{SvcSchema: &schema, Services: svcs}))
		case frame.TypeStreamOpen:
			var wire struct {
				StreamID  string `json:"stream_id"`
				ServiceID string `json:"service_id"`
				ProtoHint string `json:"proto_hint"`
				LanRelay  bool   `json:"lan_relay"`
			}
			_ = json.Unmarshal(fm.Payload, &wire)
			req := lanOpenReq{
				RID: fm.RID, StreamID: wire.StreamID, ServiceID: wire.ServiceID,
				ProtoHint: wire.ProtoHint, LanRelay: wire.LanRelay,
			}
			f.mu.Lock()
			f.opens = append(f.opens, req)
			reply := f.reply
			f.mu.Unlock()
			var detail map[string]any
			if reply != nil {
				detail = reply(req)
			}
			ref, okv := uint64(fm.RID), true
			_ = frame.WriteFrame(conn, frame.MustJSONFrame(frame.TypeAck, fm.RID,
				frame.AckPayload{RIDRef: &ref, OK: &okv, Detail: detail}))
		case frame.TypeData:
			f.mu.Lock()
			f.data = append(f.data, lanDataRec{RID: fm.RID, Payload: string(fm.Payload)})
			echo := f.echo
			f.mu.Unlock()
			if echo {
				payload := append([]byte(nil), fm.Payload...)
				_ = frame.WriteFrame(conn, &frame.Frame{
					Header:  frame.Header{Ver: 1, Type: frame.TypeData, RID: fm.RID},
					Payload: payload,
				})
			}
		case frame.TypeClose:
			var p frame.ClosePayload
			_ = json.Unmarshal(fm.Payload, &p)
			sid := ""
			if p.StreamID != nil {
				sid = *p.StreamID
			}
			f.mu.Lock()
			f.closes = append(f.closes, lanCloseRec{RID: fm.RID, StreamID: sid})
			f.mu.Unlock()
			ref, okv := uint64(fm.RID), true
			_ = frame.WriteFrame(conn, frame.MustJSONFrame(frame.TypeAck, fm.RID,
				frame.AckPayload{RIDRef: &ref, OK: &okv}))
		case frame.TypePing:
			var p frame.PingPayload
			_ = json.Unmarshal(fm.Payload, &p)
			_ = frame.WriteFrame(conn, frame.MustJSONFrame(frame.TypePong, fm.RID,
				frame.PongPayload{Nonce: p.Nonce}))
		}
	}
}

func (f *lanFakeCloud) snapshot() ([]lanOpenReq, []lanDataRec, []lanCloseRec) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]lanOpenReq(nil), f.opens...),
		append([]lanDataRec(nil), f.data...),
		append([]lanCloseRec(nil), f.closes...)
}

func (f *lanFakeCloud) waitOpens(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		f.mu.Lock()
		got := len(f.opens)
		f.mu.Unlock()
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待 %d 次 STREAM_OPEN 超时,实际 %d", n, got)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (f *lanFakeCloud) waitCloses(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		f.mu.Lock()
		got := len(f.closes)
		f.mu.Unlock()
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待 %d 次 CLOSE 超时,实际 %d", n, got)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// newLanRelayTestClient 组装走假云端(testDial 裸 TCP)、CAPEM 为测试根 CA 的客户端。
func newLanRelayTestClient(cloudAddr string, ca *lanTestCA, mappings map[string]string, out io.Writer) *Client {
	if out == nil {
		out = io.Discard
	}
	return &Client{
		CloudAddr: cloudAddr,
		CAPath:    "unused",
		CAPEM:     ca.pem,
		L1Code:    "L1-TEST",
		DeviceID:  "cli-test",
		Mappings:  mappings,
		stdout:    out,
		testDial: func(ctx context.Context) (net.Conn, error) {
			d := &net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "tcp", cloudAddr)
		},
	}
}

// assertLanFallback 回落断言:本地收发正常(经云端 DATA 回显),且云端恰好收到
// 两次 STREAM_OPEN(第一次 lan_relay=true,第二次 lan_relay=false 且新 rid/新
// stream_id);DATA/CLOSE 只落在回落后的第二条流上。
func assertLanFallback(t *testing.T, fc *lanFakeCloud, port int, payload string) {
	t.Helper()
	conn := waitLocalDial(t, port)
	if got := roundTripLocal(t, conn, payload); got != payload {
		t.Fatalf("回落云端 relay 回显失真: 期望 %q 得到 %q", payload, got)
	}
	_ = conn.Close()
	fc.waitOpens(t, 2)
	fc.waitCloses(t, 1)
	time.Sleep(80 * time.Millisecond)

	opens, data, closes := fc.snapshot()
	if len(opens) != 2 {
		t.Fatalf("回落后应恰好发 2 次 STREAM_OPEN,实际 %d: %+v", len(opens), opens)
	}
	first, second := opens[0], opens[1]
	if !first.LanRelay {
		t.Fatalf("首次 STREAM_OPEN 应带 lan_relay=true: %+v", first)
	}
	if second.LanRelay {
		t.Fatalf("回落 STREAM_OPEN 不应再带 lan_relay=true: %+v", second)
	}
	if first.RID == second.RID || first.StreamID == second.StreamID {
		t.Fatalf("回落必须使用新 rid/新 stream_id(不复用已发起的流): first=%+v second=%+v", first, second)
	}
	if second.ServiceID != "node:echo" {
		t.Fatalf("回落流量服务应为 node:echo,实际 %q", second.ServiceID)
	}
	if len(data) == 0 {
		t.Fatal("回落后的云端流应发送 DATA(本地字节经云端转发)")
	}
	for _, d := range data {
		if d.RID != second.RID {
			t.Fatalf("DATA 应只发到回落流 RID=%d,实际 RID=%d", second.RID, d.RID)
		}
	}
	if len(closes) != 1 || closes[0].StreamID != second.StreamID {
		t.Fatalf("CLOSE 应只针对回落流 stream_id=%s,实际 %+v", second.StreamID, closes)
	}
}

// ---------------------------------------------------------------- 用例(测试断言)

// TestLanRelaySuccess ① 命中 transport=lan_relay:TLS1.3 连接节点 + hello +
// 本地↔节点双向回显;假云端未收到该流 DATA/CLOSE,且只发一次 STREAM_OPEN。
func TestLanRelaySuccess(t *testing.T) {
	ca := newLanTestCA(t)
	const (
		nodeID = "node-lan.test"
		ticket = "t-lan-1"
	)
	node := startLanTestNode(t, ca.issueServer(t, nodeID), ticket, true, true)
	exp := time.Now().Add(time.Minute).UnixMilli()
	fc := newLanFakeCloud(t, func(req lanOpenReq) map[string]any {
		if req.LanRelay {
			return map[string]any{
				"service_id": req.ServiceID,
				"transport":  "lan_relay",
				"node_id":    nodeID,
				"relay_addr": node.addr,
				"ticket":     ticket,
				"expires_at": exp,
			}
		}
		return map[string]any{"service_id": req.ServiceID, "transport": "relay"}
	})
	port := freePort(t)
	var buf lockedBuf
	c := newLanRelayTestClient(fc.addr(), ca, map[string]string{"node:echo": strconv.Itoa(port)}, &buf)
	c.testAllowLoopbackDirect = true // 测试节点在 127.0.0.1;生产默认拒绝回环
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Run(ctx) }()

	conn := waitLocalDial(t, port)
	if got := roundTripLocal(t, conn, "lan-ping-1"); got != "lan-ping-1" {
		t.Fatalf("LAN 转发首次回显失真: %q", got)
	}
	if got := roundTripLocal(t, conn, "lan-ping-2"); got != "lan-ping-2" {
		t.Fatalf("LAN 转发第二次回显失真: %q", got)
	}
	_ = conn.Close()
	time.Sleep(150 * time.Millisecond)

	opens, data, closes := fc.snapshot()
	if len(opens) != 1 {
		t.Fatalf("LAN 转发命中应只发 1 次 STREAM_OPEN,实际 %d: %+v", len(opens), opens)
	}
	if !opens[0].LanRelay || opens[0].ServiceID != "node:echo" {
		t.Fatalf("STREAM_OPEN 应带 lan_relay=true 且 service=node:echo: %+v", opens[0])
	}
	if len(data) != 0 {
		t.Fatalf("LAN 流转发不应向云端发送 DATA,实际 %+v", data)
	}
	if len(closes) != 0 {
		t.Fatalf("LAN 转发不应向云端发送 CLOSE,实际 %+v", closes)
	}
	accepts, hellos := node.stats()
	if accepts != 1 || len(hellos) != 1 {
		t.Fatalf("节点应恰好收到 1 次连接+1 条 hello: accepts=%d hellos=%+v", accepts, hellos)
	}
	if hellos[0].V != 1 || hellos[0].Ticket != ticket {
		t.Fatalf("hello 载荷不符: %+v", hellos[0])
	}
	out := buf.String()
	if !strings.Contains(out, "LAN 转发 node:echo → "+node.addr) {
		t.Fatalf("stdout 应含 LAN 转发命中行,实际 %q", out)
	}
	if strings.Contains(out, ticket) {
		t.Fatalf("stdout 不应泄露 ticket 明文: %q", out)
	}
}

// TestLanRelayFallback ② 节点不可达/TLS 证书 node_id 不符/节点回 ok=false:
// 回落重新发普通 STREAM_OPEN(新 rid/新 stream_id)并经云端 DATA 正常收发。
func TestLanRelayFallback(t *testing.T) {
	t.Run("dead_port", func(t *testing.T) {
		ca := newLanTestCA(t)
		fc := newLanFakeCloud(t, nil)
		port := freePort(t)
		deadPort := freePort(t)
		for deadPort == port || deadPort == fc.ln.Addr().(*net.TCPAddr).Port {
			deadPort = freePort(t)
		}
		deadAddr := "127.0.0.1:" + strconv.Itoa(deadPort)
		const ticket = "t-dead"
		fc.setReply(func(req lanOpenReq) map[string]any {
			if req.LanRelay {
				return map[string]any{
					"service_id": req.ServiceID,
					"transport":  "lan_relay",
					"node_id":    "node-dead.test",
					"relay_addr": deadAddr,
					"ticket":     ticket,
					"expires_at": time.Now().Add(time.Minute).UnixMilli(),
				}
			}
			return map[string]any{"service_id": req.ServiceID, "transport": "relay"}
		})
		var buf lockedBuf
		c := newLanRelayTestClient(fc.addr(), ca, map[string]string{"node:echo": strconv.Itoa(port)}, &buf)
		c.testAllowLoopbackDirect = true
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() { _ = c.Run(ctx) }()

		assertLanFallback(t, fc, port, "dead-port-echo")
		out := buf.String()
		if !strings.Contains(out, "回落 relay node:echo") {
			t.Fatalf("stdout 应含回落行,实际 %q", out)
		}
		if strings.Contains(out, ticket) {
			t.Fatalf("stdout 不应泄露 ticket 明文: %q", out)
		}
	})

	t.Run("cert_node_id_mismatch", func(t *testing.T) {
		ca := newLanTestCA(t)
		const (
			nodeID = "node-expected.test"
			ticket = "t-cert"
		)
		// 节点证书 DNS SAN 是 wrong-node.test,与 ACK node_id 不符 → TLS 校验失败
		node := startLanTestNode(t, ca.issueServer(t, "node-wrong.test"), ticket, true, true)
		fc := newLanFakeCloud(t, nil)
		port := freePort(t)
		fc.setReply(func(req lanOpenReq) map[string]any {
			if req.LanRelay {
				return map[string]any{
					"service_id": req.ServiceID,
					"transport":  "lan_relay",
					"node_id":    nodeID,
					"relay_addr": node.addr,
					"ticket":     ticket,
					"expires_at": time.Now().Add(time.Minute).UnixMilli(),
				}
			}
			return map[string]any{"service_id": req.ServiceID, "transport": "relay"}
		})
		var buf lockedBuf
		c := newLanRelayTestClient(fc.addr(), ca, map[string]string{"node:echo": strconv.Itoa(port)}, &buf)
		c.testAllowLoopbackDirect = true
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() { _ = c.Run(ctx) }()

		assertLanFallback(t, fc, port, "cert-mismatch-echo")
		accepts, hellos := node.stats()
		if accepts != 1 || len(hellos) != 0 {
			t.Fatalf("证书 node_id 不符应在 hello 前失败: accepts=%d hellos=%+v", accepts, hellos)
		}
		if strings.Contains(buf.String(), ticket) {
			t.Fatalf("stdout 不应泄露 ticket 明文: %q", buf.String())
		}
	})

	t.Run("node_ok_false", func(t *testing.T) {
		ca := newLanTestCA(t)
		const (
			nodeID = "node-deny.test"
			ticket = "t-deny"
		)
		node := startLanTestNode(t, ca.issueServer(t, nodeID), ticket, false, true)
		fc := newLanFakeCloud(t, nil)
		port := freePort(t)
		fc.setReply(func(req lanOpenReq) map[string]any {
			if req.LanRelay {
				return map[string]any{
					"service_id": req.ServiceID,
					"transport":  "lan_relay",
					"node_id":    nodeID,
					"relay_addr": node.addr,
					"ticket":     ticket,
					"expires_at": time.Now().Add(time.Minute).UnixMilli(),
				}
			}
			return map[string]any{"service_id": req.ServiceID, "transport": "relay"}
		})
		var buf lockedBuf
		c := newLanRelayTestClient(fc.addr(), ca, map[string]string{"node:echo": strconv.Itoa(port)}, &buf)
		c.testAllowLoopbackDirect = true
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() { _ = c.Run(ctx) }()

		assertLanFallback(t, fc, port, "deny-echo")
		accepts, hellos := node.stats()
		if accepts != 1 || len(hellos) != 1 || hellos[0].Ticket != ticket {
			t.Fatalf("节点应收到带票据 hello 并回 ok=false: accepts=%d hellos=%+v", accepts, hellos)
		}
		if strings.Contains(buf.String(), ticket) {
			t.Fatalf("stdout 不应泄露 ticket 明文: %q", buf.String())
		}
	})
}

// TestLanRelayCloudDirectRelay ③ 云端直接回 transport=relay:只发一次
// STREAM_OPEN,直接沿用该流 rid/sid 走原 DATA/CLOSE 路径。
func TestLanRelayCloudDirectRelay(t *testing.T) {
	ca := newLanTestCA(t)
	fc := newLanFakeCloud(t, func(req lanOpenReq) map[string]any {
		return map[string]any{"service_id": req.ServiceID, "transport": "relay"}
	})
	port := freePort(t)
	var buf lockedBuf
	c := newLanRelayTestClient(fc.addr(), ca, map[string]string{"node:echo": strconv.Itoa(port)}, &buf)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Run(ctx) }()

	conn := waitLocalDial(t, port)
	if got := roundTripLocal(t, conn, "relay-direct"); got != "relay-direct" {
		t.Fatalf("普通 relay 回显失真: %q", got)
	}
	_ = conn.Close()
	fc.waitCloses(t, 1)
	time.Sleep(100 * time.Millisecond)

	opens, data, closes := fc.snapshot()
	if len(opens) != 1 {
		t.Fatalf("云端回 transport=relay 时应只发 1 次 STREAM_OPEN,实际 %d: %+v", len(opens), opens)
	}
	if !opens[0].LanRelay {
		t.Fatalf("首次 STREAM_OPEN 应携带 lan_relay=true 试探: %+v", opens[0])
	}
	if len(data) == 0 {
		t.Fatal("应经原 DATA 路径发送本地字节")
	}
	for _, d := range data {
		if d.RID != opens[0].RID {
			t.Fatalf("DATA 应复用首条流 RID=%d,实际 RID=%d", opens[0].RID, d.RID)
		}
	}
	if len(closes) != 1 || closes[0].StreamID != opens[0].StreamID {
		t.Fatalf("CLOSE 应复用首条流 stream_id=%s,实际 %+v", opens[0].StreamID, closes)
	}
	if strings.Contains(buf.String(), "LAN 转发") {
		t.Fatalf("transport=relay 不应产生 LAN 转发事件: %q", buf.String())
	}
}

// TestLanRelayInvalidDetailFallback ④ 非法 ticket/service_id/过期 expires_at/
// 公网 relay_addr/生产模式回环地址:在拨节点前拒绝并回落云端 relay,不消耗连接。
func TestLanRelayInvalidDetailFallback(t *testing.T) {
	const invTicket = "t-inv-secret"
	cases := []struct {
		name          string
		allowLoopback bool
		detail        func(nodeAddr, svcID string) map[string]any
	}{
		{
			name:          "empty_ticket",
			allowLoopback: true,
			detail: func(nodeAddr, svcID string) map[string]any {
				return map[string]any{
					"service_id": svcID, "transport": "lan_relay",
					"node_id": "node-inv.test", "relay_addr": nodeAddr,
					"ticket": "", "expires_at": time.Now().Add(time.Minute).UnixMilli(),
				}
			},
		},
		{
			name:          "service_id_mismatch",
			allowLoopback: true,
			detail: func(nodeAddr, _ string) map[string]any {
				return map[string]any{
					"service_id": "node:other", "transport": "lan_relay",
					"node_id": "node-inv.test", "relay_addr": nodeAddr,
					"ticket": invTicket, "expires_at": time.Now().Add(time.Minute).UnixMilli(),
				}
			},
		},
		{
			name:          "expired_expires_at",
			allowLoopback: true,
			detail: func(nodeAddr, svcID string) map[string]any {
				return map[string]any{
					"service_id": svcID, "transport": "lan_relay",
					"node_id": "node-inv.test", "relay_addr": nodeAddr,
					"ticket": invTicket, "expires_at": time.Now().Add(-time.Second).UnixMilli(),
				}
			},
		},
		{
			name: "public_relay_addr",
			detail: func(_, svcID string) map[string]any {
				return map[string]any{
					"service_id": svcID, "transport": "lan_relay",
					"node_id": "node-inv.test", "relay_addr": "8.8.8.8:443",
					"ticket": invTicket, "expires_at": time.Now().Add(time.Minute).UnixMilli(),
				}
			},
		},
		{
			name: "loopback_rejected_in_prod",
			detail: func(nodeAddr, svcID string) map[string]any {
				return map[string]any{
					"service_id": svcID, "transport": "lan_relay",
					"node_id": "node-inv.test", "relay_addr": nodeAddr,
					"ticket": invTicket, "expires_at": time.Now().Add(time.Minute).UnixMilli(),
				}
			},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ca := newLanTestCA(t)
			const nodeID = "node-inv.test"
			node := startLanTestNode(t, ca.issueServer(t, nodeID), invTicket, true, true)
			fc := newLanFakeCloud(t, nil)
			port := freePort(t)
			fc.setReply(func(req lanOpenReq) map[string]any {
				if req.LanRelay {
					return tc.detail(node.addr, req.ServiceID)
				}
				return map[string]any{"service_id": req.ServiceID, "transport": "relay"}
			})
			var buf lockedBuf
			c := newLanRelayTestClient(fc.addr(), ca, map[string]string{"node:echo": strconv.Itoa(port)}, &buf)
			c.testAllowLoopbackDirect = tc.allowLoopback
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { _ = c.Run(ctx) }()

			assertLanFallback(t, fc, port, "invalid-detail-echo")
			accepts, hellos := node.stats()
			if accepts != 0 || len(hellos) != 0 {
				t.Fatalf("非法详情应在拨节点前拒绝: accepts=%d hellos=%+v", accepts, hellos)
			}
			if strings.Contains(buf.String(), invTicket) {
				t.Fatalf("stdout 不应泄露 ticket 明文: %q", buf.String())
			}
		})
	}
}
