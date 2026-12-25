// events_test.go:E-4 结构化事件回调(Event + OnEvent)包内测试。
//
// 覆盖:state 序列(connecting→online)、services 整表、回调 panic 不影响引擎、
// OnEvent==nil 的 stdout 兼容回归、persistRefresh 失败的 error 事件、mapping 的
// 真实监听地址(端口 0 自动分配)。全部走包内假云端(见 clid_test.go)与 net.Pipe。
package imtreeclient

import (
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"imtree/internal/frame"
)

// eventRec 事件采集器:线程安全列表 + 供「等某个事件」用的通道。
type eventRec struct {
	mu  sync.Mutex
	evs []Event
	ch  chan Event
}

func newEventRec() *eventRec { return &eventRec{ch: make(chan Event, 128)} }

// on 直接挂到 Client.OnEvent;只做入表入队,保证回调本身够快。
func (r *eventRec) on(ev Event) {
	r.mu.Lock()
	r.evs = append(r.evs, ev)
	r.mu.Unlock()
	select {
	case r.ch <- ev:
	default: // 队列满只影响 wait 语义,evs 全量仍在
	}
}

func (r *eventRec) all() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.evs...)
}

// wait 等第一个满足 pred 的事件(超时即测试失败)。
func (r *eventRec) wait(t *testing.T, pred func(Event) bool) Event {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev := <-r.ch:
			if pred(ev) {
				return ev
			}
		case <-deadline:
			t.Fatalf("等待事件超时,已收: %+v", r.all())
		}
	}
}

// TestEventStateSequence 正常 AUTH_OK 会话应依次收到 connecting → online → services,
// 且每条事件都带 TS(unix 毫秒)。
func TestEventStateSequence(t *testing.T) {
	fc := newFakeCloud(t)
	c := newTestClient(fc, nil)
	c.AllowPlaintextDirect = true
	c.ListOnly = true
	rec := newEventRec()
	c.OnEvent = rec.on

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("ListOnly 会话应正常结束: %v", err)
	}

	evs := rec.all()
	var states []string
	idxConn, idxOnline, idxServices := -1, -1, -1
	for i, ev := range evs {
		if ev.TS <= 0 {
			t.Fatalf("事件必须带 TS(unix 毫秒): %+v", ev)
		}
		switch ev.Kind {
		case KindState:
			states = append(states, ev.State)
			if ev.State == StateConnecting && idxConn < 0 {
				idxConn = i
			}
			if ev.State == StateOnline && idxOnline < 0 {
				idxOnline = i
			}
		case KindServices:
			if idxServices < 0 {
				idxServices = i
			}
		}
	}
	if len(states) < 2 || states[0] != StateConnecting || states[1] != StateOnline {
		t.Fatalf("state 序列应为 connecting→online,实际 %v", states)
	}
	if idxConn < 0 || idxOnline < 0 || idxServices < 0 ||
		!(idxConn < idxOnline && idxOnline < idxServices) {
		t.Fatalf("事件顺序应为 connecting<online<services,实际下标 %d/%d/%d",
			idxConn, idxOnline, idxServices)
	}
}

// TestEventServicesPayload SVC_LIST 整表应原样进 services 事件的 ServiceIDs。
func TestEventServicesPayload(t *testing.T) {
	fc := newFakeCloud(t)
	fc.setSvc([]frame.SvcEntry{
		{ID: "node:echo", Proto: "tcp", DirectHint: "relay"},
		{ID: "node:webdav", Proto: "http", DirectHint: "lan",
			Node: map[string]any{"lan": "192.0.2.10:8080"}},
	})
	c := newTestClient(fc, nil)
	c.AllowPlaintextDirect = true
	c.ListOnly = true
	rec := newEventRec()
	c.OnEvent = rec.on

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	ev := rec.wait(t, func(e Event) bool { return e.Kind == KindServices })
	want := []string{"node:echo", "node:webdav"}
	if !reflect.DeepEqual(ev.ServiceIDs, want) {
		t.Fatalf("ServiceIDs 应与载荷一致 %v,实际 %v", want, ev.ServiceIDs)
	}
	// 事件不影响既有直传候选表刷新(业务逻辑零改动)。
	if addr, ok := c.directLANGet("node:webdav"); !ok || addr != "192.0.2.10:8080" {
		t.Fatalf("直传候选表应照旧刷新: ok=%v addr=%q", ok, addr)
	}
}

// TestEventCallbackPanicIgnored 宿主回调 panic 不得弄死引擎:后续事件照常投递,
// Run 仍正常结束。
func TestEventCallbackPanicIgnored(t *testing.T) {
	fc := newFakeCloud(t)
	c := newTestClient(fc, nil)
	c.AllowPlaintextDirect = true
	c.ListOnly = true
	var calls atomic.Int32
	var mu sync.Mutex
	var got []Event
	c.OnEvent = func(ev Event) {
		if calls.Add(1) == 1 { // 第一条(connecting)就炸
			panic("宿主回调炸了")
		}
		mu.Lock()
		got = append(got, ev)
		mu.Unlock()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatalf("回调 panic 不应影响 Run: %v", err)
	}
	if n := calls.Load(); n < 3 {
		t.Fatalf("panic 后应继续投递后续事件,实际只调用 %d 次", n)
	}
	mu.Lock()
	defer mu.Unlock()
	var online, services bool
	for _, ev := range got {
		if ev.Kind == KindState && ev.State == StateOnline {
			online = true
		}
		if ev.Kind == KindServices {
			services = true
		}
	}
	if !online || !services {
		t.Fatalf("panic 后的 online/services 事件缺失: %+v", got)
	}
}

// TestEventNilCallbackKeepsStdout OnEvent==nil 时退回旧人读打印(兼容回归)。
// 直传/回落两条文案由 clid_test.go 的 TestDirectShortcut / TestDirectFallbackRelay
// 在 OnEvent==nil 下继续断言(同样走 emit 的兼容分支)。
func TestEventNilCallbackKeepsStdout(t *testing.T) {
	fc := newFakeCloud(t)
	var buf lockedBuf
	c := newTestClientOut(fc, nil, &buf) // OnEvent 保持 nil
	c.ListOnly = true

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Run(ctx); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"登录成功 user=user:t 到期=2030-01-01T00:00:00Z",
		"服务表(1 条):",
		"  node:echo",
		"proto=tcp",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout 应含 %q,实际 %q", want, out)
		}
	}
}

// TestEventMappingRealPort mapping 事件必须给真实监听地址:映射配 0 端口时
// LocalAddr 是内核分配的实际端口,兼容打印同源。
func TestEventMappingRealPort(t *testing.T) {
	fc := newFakeCloud(t)
	c := newTestClient(fc, map[string]string{"node:echo": "0"}) // 0=自动分配
	rec := newEventRec()
	c.OnEvent = rec.on

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = c.Run(ctx) }()

	ev := rec.wait(t, func(e Event) bool { return e.Kind == KindMapping })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ctx 取消后 Run 未退出")
	}
	if ev.ServiceID != "node:echo" {
		t.Fatalf("mapping.ServiceID 应为 node:echo,实际 %q", ev.ServiceID)
	}
	host, port, err := net.SplitHostPort(ev.LocalAddr)
	if err != nil {
		t.Fatalf("LocalAddr 应为 host:port,实际 %q(%v)", ev.LocalAddr, err)
	}
	if host != "127.0.0.1" || port == "" || port == "0" {
		t.Fatalf("LocalAddr 应为分配到的真实回环地址,实际 %q", ev.LocalAddr)
	}
}

// TestEventPersistFailureIsError refresh 持久化失败(不可恢复)应发出 Kind=error,
// 且 auth 仍按原语义返回错误(业务控制流不改)。
func TestEventPersistFailureIsError(t *testing.T) {
	ms := &memStore{saveErr: errors.New("磁盘只读")}
	c := &Client{L1Code: "L1-TEST", DeviceID: "eng-0123456789abcdef", Store: ms, stdout: io.Discard}
	rec := newEventRec()
	c.OnEvent = rec.on

	fc := &fakeCloud{} // 复用假云端 AUTH_OK(带 refresh_token)
	srv, cli := net.Pipe()
	defer cli.Close()
	go fc.serve(srv)

	s := &sess{conn: cli, deviceID: c.DeviceID}
	if err := s.handshake(); err != nil {
		t.Fatal(err)
	}
	if err := c.auth(s); err == nil {
		t.Fatal("refresh 落盘失败时 auth 必须返回错误")
	}

	var errEv *Event
	for _, ev := range rec.all() {
		if ev.Kind == KindError {
			e := ev
			errEv = &e
		}
	}
	if errEv == nil {
		t.Fatalf("应收到 Kind=error 事件,实际 %+v", rec.all())
	}
	if !strings.Contains(errEv.Reason, "引擎状态持久化失败") {
		t.Fatalf("error 事件 Reason 应说明持久化失败,实际 %q", errEv.Reason)
	}
}
