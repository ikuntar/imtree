// clid_test.go:小客户端假云端测试(L1 登录/口映射回显/关流收敛)。
package clid

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"imtree/internal/frame"
)

// fakeCloud 假云端:手写帧层回 AUTH_OK/SVC_LIST/ACK,DATA 原样回显。
type fakeCloud struct {
	ln net.Listener

	mu     sync.Mutex
	authOK int
	opened []string
	closed []string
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

func (f *fakeCloud) serve(conn net.Conn) {
	defer conn.Close()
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
			_ = frame.WriteFrame(conn, frame.MustJSONFrame(frame.TypeSvcList, fm.RID, frame.SvcListPayload{
				SvcSchema: &schema,
				Services:  []frame.SvcEntry{{ID: "node:echo", Proto: "tcp", DirectHint: "relay"}},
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
	return &Client{
		CloudAddr: fc.addr(),
		CAPath:    "unused", // testDial 直连,不经 TLS
		L1Code:    "L1-TEST",
		DeviceID:  "cli-test",
		Mappings:  mappings,
		Logger:    nil,
		stdout:    io.Discard,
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
