// noded_test.go:假云端(TCP + tunnel.NewServer + 手写帧层)驱动 NodeCore 全链路。
// 覆盖:注册成功、开流桥接回显一致、CLOSE 收敛、踢断一次后重连重新握手成功。
package noded

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"imtree/internal/frame"
	"imtree/internal/tunnel"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// cloudSession 一条被假云端接管的隧道会话:控制流 + 会话关闭信号。
type cloudSession struct {
	ctrl net.Conn
	done chan struct{} // handler 返回时 close(测试据此等会话结束)
}

// fakeCloud 本地 TCP 假云端:Accept → yamux.Server → 首条流=控制流 →
// transport 握手 → AUTH/AUTH_OK → SVC_REG(上抛给测试)。之后控制流归测试写读。
type fakeCloud struct {
	ln       net.Listener
	sessions chan cloudSession // 每个完成握手的会话投递到此
	regRids  atomic.Int64      // 累计收到的 SVC_REG 数(重连用例观测)
	closed   atomic.Bool
}

func newFakeCloud(t *testing.T) *fakeCloud {
	t.Helper()
	f := &fakeCloud{sessions: make(chan cloudSession, 8)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.ln = ln
	go f.acceptLoop()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeCloud) addr() string { return f.ln.Addr().String() }

// acceptLoop:每连接一个 handler(线性握手后把会话交给测试)。
func (f *fakeCloud) acceptLoop() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return // 监听关闭 = 测试结束
		}
		go f.handleConn(c)
	}
}

func (f *fakeCloud) handleConn(c net.Conn) {
	ts, err := tunnel.NewServer(c, tunnel.DefaultConfig())
	if err != nil {
		_ = c.Close()
		return
	}
	ctrl, err := ts.Control()
	if err != nil {
		_ = ts.Close()
		return
	}
	// transport 握手:读节点写的 0x49,回写 0x49(§2.1)
	var b [1]byte
	if _, err := io.ReadFull(ctrl, b[:]); err != nil || b[0] != frame.TransportID {
		_ = ts.Close()
		return
	}
	if _, err := ctrl.Write([]byte{frame.TransportID}); err != nil {
		_ = ts.Close()
		return
	}
	// AUTH → AUTH_OK(必填字段给全,载荷语义本测试不深挖)
	af, err := frame.ReadFrame(ctrl)
	if err != nil || af.Type != frame.TypeAuth {
		_ = ts.Close()
		return
	}
	sid, uid, exp := "test-session", "agent:test", "2099-01-01T00:00:00Z"
	mfb, hb := int64(1<<24), 25
	if err := frame.WriteFrame(ctrl, frame.MustJSONFrame(frame.TypeAuthOK, af.RID,
		frame.AuthOKPayload{SessionID: &sid, UserID: &uid, ExpiresAt: &exp,
			MaxFrameBytes: &mfb, HeartbeatInterval: &hb})); err != nil {
		_ = ts.Close()
		return
	}
	// SVC_REG → ACK(rid 对齐);计数供重连用例观测
	rf, err := frame.ReadFrame(ctrl)
	if err != nil || rf.Type != frame.TypeSvcReg {
		_ = ts.Close()
		return
	}
	ref := uint64(rf.RID)
	ok := true
	if err := frame.WriteFrame(ctrl, frame.MustJSONFrame(frame.TypeAck, rf.RID,
		frame.AckPayload{RIDRef: &ref, OK: &ok})); err != nil {
		_ = ts.Close()
		return
	}
	f.regRids.Add(1)
	s := cloudSession{ctrl: ctrl, done: make(chan struct{})}
	f.sessions <- s
	<-s.done // handler 交还控制权;会话生命周期由测试决定
	_ = ts.Close()
}

// nextSession 取一条完成握手并注册成功的会话(带超时,防测试挂死)。
func (f *fakeCloud) nextSession(t *testing.T) cloudSession {
	t.Helper()
	select {
	case s := <-f.sessions:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("等待假云端会话超时")
		return cloudSession{}
	}
}

// readFrameTo 带超时读帧(net.Conn deadline 驱动)。
func readFrameTo(t *testing.T, c net.Conn, d time.Duration) *frame.Frame {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(d)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	f, err := frame.ReadFrame(c)
	if err != nil {
		t.Fatalf("读帧失败: %v", err)
	}
	return f
}

// writeFrame 写帧,失败即测试失败。
func writeFrame(t *testing.T, c net.Conn, f *frame.Frame) {
	t.Helper()
	if err := frame.WriteFrame(c, f); err != nil {
		t.Fatalf("写帧失败: %v", err)
	}
}

// newTestNode 组装走裸 TCP 的 NodeCore(testDial 钩子跳过 TLS;生产路径由
// tlsDial 覆盖,证书链校验有独立集成测试)。
func newTestNode(cloudAddr string, services map[string]string) *NodeCore {
	return &NodeCore{
		CloudAddr: cloudAddr,
		NodeID:    "n-test",
		Username:  "svc-node",
		Password:  "pw",
		Services:  services,
		Logger:    discardLogger(),
		testDial: func(ctx context.Context) (net.Conn, error) {
			d := &net.Dialer{}
			return d.DialContext(ctx, "tcp", cloudAddr)
		},
	}
}

// echoServer 假本地 TCP 服务:逐行读,原样写回(回显比对即桥接正确性判定)。
func echoServer(t *testing.T) (addr string, closeAll func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c) // 字节级回显(不解析协议,与哑管道同构)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

// ---------------------------------------------------------------- 用例

// TestRegisterSuccess:拨号→握手→AUTH→SVC_REG 全链路成功,节点进入帧循环。
func TestRegisterSuccess(t *testing.T) {
	cloud := newFakeCloud(t)
	node := newTestNode(cloud.addr(), map[string]string{"node:echo": "127.0.0.1:1"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- node.Run(ctx) }()
	// 假云端观测到一条完成握手与注册的会话
	cloud.nextSession(t)
	if got := cloud.regRids.Load(); got != 1 {
		t.Fatalf("SVC_REG 应收到 1 次,实际 %d", got)
	}
	cancel()
	select {
	case err := <-runErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run 应随 ctx 取消返回 context.Canceled,实际 %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run 未在取消后退出")
	}
}

// TestBridgeEcho:云端发 STREAM_OPEN → 桥接本地回显服务 → 双向 DATA 回显一致。
func TestBridgeEcho(t *testing.T) {
	echoAddr, stopEcho := echoServer(t)
	defer stopEcho()
	cloud := newFakeCloud(t)
	node := newTestNode(cloud.addr(), map[string]string{"node:echo": echoAddr})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = node.Run(ctx) }()
	s := cloud.nextSession(t)

	// 云端下发 STREAM_OPEN(rid=100)→ 期望 ACK(rid 对齐)
	sid, svc := "s1", "node:echo"
	writeFrame(t, s.ctrl, frame.MustJSONFrame(frame.TypeStreamOpen, 100,
		frame.StreamOpenPayload{StreamID: &sid, ServiceID: &svc}))
	ack := readFrameTo(t, s.ctrl, 5*time.Second)
	if ack.Type != frame.TypeAck || ack.RID != 100 {
		t.Fatalf("STREAM_OPEN 应回 ACK rid=100,实际 0x%02X rid=%d", ack.Type, ack.RID)
	}

	// 云→本地→云 回显:发 DATA,应收到内容一致的 DATA。
	// 注:DATA 头 RID=101 ≠ 该流 prid(=STREAM_OPEN rid=100),此处刻意走
	// 『未升级网关』回退路径(未命中 prid → 归属最近打开的桥)。
	payload := []byte("hello-imtree-p1")
	writeFrame(t, s.ctrl, frame.NewDataFrame(101, payload))
	echo := readFrameTo(t, s.ctrl, 5*time.Second)
	if echo.Type != frame.TypeData {
		t.Fatalf("期望 DATA 回显,实际 0x%02X", echo.Type)
	}
	if string(echo.Payload) != string(payload) {
		t.Fatalf("回显失真: 发 %q 收 %q", payload, echo.Payload)
	}

	// 未知服务 → ERR(不断会话:后续 CLOSE 仍被正常处理)
	bad := "node:不存在"
	writeFrame(t, s.ctrl, frame.MustJSONFrame(frame.TypeStreamOpen, 102,
		frame.StreamOpenPayload{StreamID: &sid, ServiceID: &bad}))
	ef := readFrameTo(t, s.ctrl, 5*time.Second)
	if ef.Type != frame.TypeErr {
		t.Fatalf("未知服务应回 ERR,实际 0x%02X", ef.Type)
	}
}

// TestCloseConvergence:云端 CLOSE → 节点回 ACK 且桥收敛(本地连接被关闭,
// 再发 DATA 无回显=桥已摘)。
func TestCloseConvergence(t *testing.T) {
	echoAddr, stopEcho := echoServer(t)
	defer stopEcho()
	cloud := newFakeCloud(t)
	node := newTestNode(cloud.addr(), map[string]string{"node:echo": echoAddr})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = node.Run(ctx) }()
	s := cloud.nextSession(t)

	sid, svc := "s9", "node:echo"
	writeFrame(t, s.ctrl, frame.MustJSONFrame(frame.TypeStreamOpen, 200,
		frame.StreamOpenPayload{StreamID: &sid, ServiceID: &svc}))
	if f := readFrameTo(t, s.ctrl, 5*time.Second); f.Type != frame.TypeAck {
		t.Fatalf("期望 ACK,实际 0x%02X", f.Type)
	}
	// CLOSE(rid=201)→ ACK(rid 对齐)
	writeFrame(t, s.ctrl, frame.MustJSONFrame(frame.TypeClose, 201,
		frame.ClosePayload{StreamID: &sid}))
	ack := readFrameTo(t, s.ctrl, 5*time.Second)
	if ack.Type != frame.TypeAck || ack.RID != 201 {
		t.Fatalf("CLOSE 应回 ACK rid=201,实际 0x%02X rid=%d", ack.Type, ack.RID)
	}
	// 桥已摘:再发 DATA → 节点无归属丢弃,且不应再有 DATA 回显
	writeFrame(t, s.ctrl, frame.NewDataFrame(202, []byte("ghost")))
	if err := s.ctrl.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if f, err := frame.ReadFrame(s.ctrl); err == nil {
		t.Fatalf("CLOSE 后不应有帧回流,实际 0x%02X %q", f.Type, f.Payload)
	}
}

// TestReconnectAfterKick:假云端踢断会话一次 → 节点退避(≥1s)重连并
// 重新完成握手 + SVC_REG(regRids==2)。
func TestReconnectAfterKick(t *testing.T) {
	cloud := newFakeCloud(t)
	node := newTestNode(cloud.addr(), map[string]string{"node:echo": "127.0.0.1:1"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = node.Run(ctx) }()

	s1 := cloud.nextSession(t)
	// 踢断:关控制流 + 结束 handler → 隧道关闭 → 节点感知断线
	close(s1.done)
	if cloud.regRids.Load() != 1 {
		t.Fatal("首轮注册计数应为 1")
	}
	// 退避 ≥1s:等第二会话(5s 内应完成重新握手+注册)
	s2 := cloud.nextSession(t)
	defer close(s2.done)
	if got := cloud.regRids.Load(); got != 2 {
		t.Fatalf("重连后 SVC_REG 累计应为 2,实际 %d", got)
	}
}

// TestSvcRegLANAnnouncement:SVC_REG 载荷的局域网通告按服务粒度断言——每服务
// Node 子键 id=NodeID、online=true 恒有;SVCLan[service_id] 非空 → 该条带 lan
// 键且 DirectHint=lan(可每服务不同地址),否则不含 lan 键且 DirectHint=relay;
// LANAddr 兼容字段置非空也不再进 Node.lan(服务粒度以 SVCLan 为唯一来源)。
// 走 net.Pipe 直调 svcReg。
func TestSvcRegLANAnnouncement(t *testing.T) {
	cases := []struct {
		name   string
		svcLan map[string]string // 直传 opt-in 表(缺失服务=relay)
		want   map[string]string // 每服务期望 lan 地址(""=应无 lan 键且 relay)
	}{
		{"按服务不同地址",
			map[string]string{"node:a": "192.168.1.5:8445", "node:b": "192.168.1.5:8446"},
			map[string]string{"node:a": "192.168.1.5:8445", "node:b": "192.168.1.5:8446"}},
		{"仅部分服务 opt-in",
			map[string]string{"node:a": "10.0.0.9:8445"},
			map[string]string{"node:a": "10.0.0.9:8445", "node:b": ""}},
		{"SVCLan 缺失全 relay",
			nil,
			map[string]string{"node:a": "", "node:b": ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := &NodeCore{
				NodeID:   "n-test",
				Username: "svc-node", Password: "pw",
				Services: map[string]string{"node:a": "127.0.0.1:1", "node:b": "127.0.0.1:2"},
				SVCLan:   tc.svcLan,
				LANAddr:  "192.168.9.9:9999", // 兼容字段:不应再直接进 Node.lan
				Logger:   discardLogger(),
			}
			ctrl, peer := net.Pipe()
			defer ctrl.Close()
			type result struct {
				p   frame.SvcRegPayload
				err error
			}
			ch := make(chan result, 1)
			go func() { // 假云端:收 SVC_REG → 解载荷 → 回 ACK(rid 对齐)
				f, err := frame.ReadFrame(peer)
				if err != nil {
					ch <- result{err: err}
					return
				}
				if f.Type != frame.TypeSvcReg {
					ch <- result{err: errors.New("期望 SVC_REG 帧")}
					return
				}
				var p frame.SvcRegPayload
				if err := f.DecodeJSON(&p); err != nil {
					ch <- result{err: err}
					return
				}
				ref, ok := uint64(f.RID), true
				if werr := frame.WriteFrame(peer, frame.MustJSONFrame(frame.TypeAck, f.RID,
					frame.AckPayload{RIDRef: &ref, OK: &ok})); werr != nil {
					ch <- result{err: werr}
					return
				}
				ch <- result{p: p}
			}()
			if err := node.svcReg(ctrl, &ridRef{}); err != nil {
				t.Fatalf("svcReg 失败: %v", err)
			}
			var res result
			select {
			case res = <-ch:
			case <-time.After(5 * time.Second):
				t.Fatal("等待 SVC_REG 载荷超时")
			}
			if res.err != nil {
				t.Fatal(res.err)
			}
			if len(res.p.Services) != 2 {
				t.Fatalf("应注册 2 条服务,实际 %d", len(res.p.Services))
			}
			for _, e := range res.p.Services {
				wantLan, known := tc.want[e.ID]
				if !known {
					t.Errorf("出现意外服务 %s", e.ID)
					continue
				}
				wantHint := "relay"
				if wantLan != "" {
					wantHint = "lan"
				}
				if e.DirectHint != wantHint {
					t.Errorf("%s DirectHint 应为 %q,实际 %q", e.ID, wantHint, e.DirectHint)
				}
				if e.Node == nil {
					t.Fatalf("%s Node 子键缺失", e.ID)
				}
				if id, _ := e.Node["id"].(string); id != "n-test" {
					t.Errorf("%s Node.id 应为 NodeID n-test,实际 %v", e.ID, e.Node["id"])
				}
				if on, _ := e.Node["online"].(bool); !on {
					t.Errorf("%s Node.online 应为 true,实际 %v", e.ID, e.Node["online"])
				}
				lan, hasLan := e.Node["lan"]
				if wantLan == "" {
					if hasLan {
						t.Errorf("%s opt-out 不应含 lan 键,实际 %v", e.ID, lan)
					}
					continue
				}
				if !hasLan {
					t.Errorf("%s 应含 lan 键", e.ID)
					continue
				}
				if l, _ := lan.(string); l != wantLan {
					t.Errorf("%s Node.lan 应为 %q,实际 %q", e.ID, wantLan, l)
				}
			}
		})
	}
}

// TestBridgeMultiStream:同一会话内并发多桥——以 STREAM_OPEN 帧头 RID 为流标签
// (prid),各流 DATA 回包必须带自己的 prid 且字节内容一一对应、互不串流;
// CLOSE 只收敛对应流,其余流照常收发。(协议约定:某流双向 DATA 头 RID 恒等于
// 该流 STREAM_OPEN 的 RID。)
func TestBridgeMultiStream(t *testing.T) {
	echoAddr, stopEcho := echoServer(t)
	defer stopEcho()
	cloud := newFakeCloud(t)
	node := newTestNode(cloud.addr(), map[string]string{"node:echo": echoAddr})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = node.Run(ctx) }()
	s := cloud.nextSession(t)

	prids := []uint32{101, 102, 103, 104}

	// 同时对同一回显本地服务开 4 条流:STREAM_OPEN 头 RID 即该流 prid
	for _, prid := range prids {
		sid, svc := fmt.Sprintf("s%d", prid), "node:echo"
		writeFrame(t, s.ctrl, frame.MustJSONFrame(frame.TypeStreamOpen, prid,
			frame.StreamOpenPayload{StreamID: &sid, ServiceID: &svc}))
	}
	// ACK 必须逐条回填 STREAM_OPEN 的 RID(=prid)
	for _, prid := range prids {
		ack := readFrameTo(t, s.ctrl, 5*time.Second)
		if ack.Type != frame.TypeAck || ack.RID != prid {
			t.Fatalf("STREAM_OPEN(prid=%d)应回 ACK rid=%d,实际 0x%02X rid=%d",
				prid, prid, ack.Type, ack.RID)
		}
	}

	// echoRound 对指定各流各发一块 DATA 并立即读回:回包头 RID 与内容必须同属本流
	echoRound := func(want []uint32, tag string) {
		t.Helper()
		for _, prid := range want {
			payload := []byte(fmt.Sprintf("%s-prid-%d", tag, prid))
			writeFrame(t, s.ctrl, frame.NewDataFrame(prid, payload))
			e := readFrameTo(t, s.ctrl, 5*time.Second)
			if e.Type != frame.TypeData {
				t.Fatalf("prid=%d 期望 DATA 回显,实际 0x%02X", prid, e.Type)
			}
			if e.RID != prid {
				t.Fatalf("prid=%d 回包 RID 应为 %d,实际 %d(流标签串流)", prid, prid, e.RID)
			}
			if string(e.Payload) != string(payload) {
				t.Fatalf("prid=%d 回显失真: 发 %q 收 %q", prid, payload, e.Payload)
			}
		}
	}

	// 多轮多块:并发多桥下每条流独立回显
	for r := 0; r < 3; r++ {
		echoRound(prids, fmt.Sprintf("r%d", r))
	}

	// CLOSE 仅收敛 s102:其余三条(101/103/104)必须仍可收发
	sid102 := "s102"
	writeFrame(t, s.ctrl, frame.MustJSONFrame(frame.TypeClose, 900,
		frame.ClosePayload{StreamID: &sid102}))
	if ack := readFrameTo(t, s.ctrl, 5*time.Second); ack.Type != frame.TypeAck || ack.RID != 900 {
		t.Fatalf("CLOSE 应回 ACK rid=900,实际 0x%02X rid=%d", ack.Type, ack.RID)
	}
	echoRound([]uint32{101, 103, 104}, "post-close")
}
