// runtime_test.go:运行期映射 API(Map/Unmap/Status)用例。
//
// 复用 clid_test.go 的假云端(fakeCloud:回 AUTH_OK/SVC_LIST/ACK,DATA 原样回显);
// 重连用例再加一层可掐断的 TCP 前置代理,模拟「云端掉线 → 退避重连」。
package imtreeclient

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// probeProxy 可掐断的 TCP 前置代理:客户端连它,它再连假云端。drop() 关掉全部
// 现存连接(模拟云端掉线),监听仍在(模拟重连可达)。
type probeProxy struct {
	ln net.Listener

	mu    sync.Mutex
	conns []net.Conn
}

func newProbeProxy(t *testing.T, upstream string) *probeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &probeProxy{ln: ln}
	t.Cleanup(func() {
		_ = ln.Close()
		p.drop()
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", upstream)
			if err != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, c, u)
			p.mu.Unlock()
			go func() { _, _ = io.Copy(u, c); _ = u.Close() }()
			go func() { _, _ = io.Copy(c, u); _ = c.Close() }()
		}
	}()
	return p
}

func (p *probeProxy) addr() string { return p.ln.Addr().String() }

// drop 掐断全部现存连接(丢包=会话断开);后续新连接照常放行。
func (p *probeProxy) drop() {
	p.mu.Lock()
	cs := p.conns
	p.conns = nil
	p.mu.Unlock()
	for _, c := range cs {
		_ = c.Close()
	}
}

// newProxiedClient 经代理连假云端的客户端(设备号固定,stdout 丢弃)。
func newProxiedClient(t *testing.T, p *probeProxy) *Client {
	t.Helper()
	return &Client{
		CloudAddr: p.addr(),
		CAPath:    "unused", // testDial 直连,不经 TLS
		L1Code:    "L1-TEST",
		DeviceID:  "cli-test",
		stdout:    io.Discard,
		testDial: func(ctx context.Context) (net.Conn, error) {
			d := &net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "tcp", p.addr())
		},
	}
}

// eventRec 复用 events_test.go 的采集器(newEventRec/on/all/wait)。

// mappingEvents 从采集器里过滤 mapping 事件(按发生顺序)。
func mappingEvents(rec *eventRec) []Event {
	out := make([]Event, 0, 4)
	for _, ev := range rec.all() {
		if ev.Kind == KindMapping {
			out = append(out, ev)
		}
	}
	return out
}

// waitState 轮询 Status().State 直到等于 want(超时即失败),返回该次快照。
func waitState(t *testing.T, c *Client, want string, timeout time.Duration) Status {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last Status
	for {
		last = c.Status()
		if last.State == want {
			return last
		}
		if time.Now().After(deadline) {
			t.Fatalf("状态未到 %q(当前 %q)", want, last.State)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// mappingOf 在快照里查某服务的映射地址。
func mappingOf(st Status, svcID string) (string, bool) {
	for _, m := range st.Mappings {
		if m.ServiceID == svcID {
			return m.LocalAddr, true
		}
	}
	return "", false
}

// mustMap Map 并要求成功,返回地址。
func mustMap(t *testing.T, c *Client, svcID string) string {
	t.Helper()
	addr, err := c.Map(svcID, 0)
	if err != nil {
		t.Fatalf("Map %s: %v", svcID, err)
	}
	return addr
}

// runClient 后台跑 Run,测试结束取消。
func runClient(t *testing.T, c *Client) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = c.Run(ctx) }()
}

// waitReady 等到「online + 服务表已落地 + 上游句柄已挂上」,此后 Map/拨号才无竞态。
func waitReady(t *testing.T, c *Client) Status {
	t.Helper()
	waitState(t, c, StateOnline, 3*time.Second)
	deadline := time.Now().Add(3 * time.Second)
	for {
		st := c.Status()
		if len(st.Services) > 0 && c.upstream() != nil {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("会话未就绪: services=%v upstream=%v", st.Services, c.upstream() != nil)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestRuntimeMapAndStatus 运行期 Map:回真实回环地址、进 Status、重复 Map 幂等、
// 每条 Map 发一条 mapping 事件(LocalAddr=实际地址)。
// TestRuntimeMapBindLAN 验证显式局域网绑定的 opt-in 语义:0.0.0.0 可经回环访问,
// 之后改回默认绑定必须显式 Unmap,非法 host 被拒。
func TestRuntimeMapBindLAN(t *testing.T) {
	fc := newFakeCloud(t)
	c := newTestClient(fc, nil)
	runClient(t, c)
	waitReady(t, c)

	addr, err := c.MapBind("node:echo", 0, BindLAN)
	if err != nil {
		t.Fatalf("MapBind LAN: %v", err)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host != BindLAN || port == "" || port == "0" {
		t.Fatalf("LAN 地址应为 0.0.0.0:<非0端口>,实际 %q(%v)", addr, err)
	}
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+port, 2*time.Second)
	if err != nil {
		t.Fatalf("LAN 监听应能经回环访问: %v", err)
	}
	conn.Close()

	if _, err := c.Map("node:echo", 0); err == nil {
		t.Fatal("LAN 映射后改用默认回环绑定应要求先 Unmap")
	}
	if _, err := c.MapBind("node:echo", 0, "192.168.1.1"); err == nil {
		t.Fatal("非 loopback/0.0.0.0 的绑定应被拒绝")
	}
}

func TestRuntimeMapAndStatus(t *testing.T) {
	fc := newFakeCloud(t)
	c := newTestClient(fc, nil) // 无启动期映射:只走运行期 API
	rec := newEventRec()
	c.OnEvent = rec.on
	runClient(t, c)

	st := waitReady(t, c)
	if st.DeviceID != "cli-test" {
		t.Fatalf("Status.DeviceID 应为 cli-test,实际 %q", st.DeviceID)
	}
	if len(st.Services) != 1 || st.Services[0] != "node:echo" {
		t.Fatalf("Status.Services 应为 [node:echo],实际 %v", st.Services)
	}
	if len(st.Mappings) != 0 {
		t.Fatalf("Map 之前不应有映射,实际 %v", st.Mappings)
	}

	addr := mustMap(t, c, "node:echo")
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("Map 地址应为 host:port,实际 %q(%v)", addr, err)
	}
	if host != "127.0.0.1" || port == "" || port == "0" {
		t.Fatalf("Map 应回 127.0.0.1:<非0端口>,实际 %q", addr)
	}
	if got, ok := mappingOf(c.Status(), "node:echo"); !ok || got != addr {
		t.Fatalf("Status.Mappings 应含 %s → %s,实际 %v", "node:echo", addr, c.Status().Mappings)
	}

	// 幂等:回同一地址、不新建监听(映射表仍 1 条)
	again, err := c.Map("node:echo", 0)
	if err != nil {
		t.Fatalf("重复 Map 不应报错: %v", err)
	}
	if again != addr {
		t.Fatalf("重复 Map 应回既有地址 %q,实际 %q", addr, again)
	}
	if n := len(c.Status().Mappings); n != 1 {
		t.Fatalf("重复 Map 不应新增映射,实际 %d 条", n)
	}

	evs := mappingEvents(rec)
	if len(evs) != 1 || evs[0].ServiceID != "node:echo" || evs[0].LocalAddr != addr {
		t.Fatalf("应恰有 1 条 mapping 事件(LocalAddr=%s),实际 %+v", addr, evs)
	}
}

// TestRuntimeUnmap Unmap:摘表 + 关监听(端口不可再连)+ 重复 Unmap 报「未映射」+
// 发一条 LocalAddr 为空的 mapping 事件。
func TestRuntimeUnmap(t *testing.T) {
	fc := newFakeCloud(t)
	c := newTestClient(fc, nil)
	rec := newEventRec()
	c.OnEvent = rec.on
	runClient(t, c)
	waitReady(t, c)
	addr := mustMap(t, c, "node:echo")

	if err := c.Unmap("node:echo"); err != nil {
		t.Fatalf("Unmap: %v", err)
	}
	if _, ok := mappingOf(c.Status(), "node:echo"); ok {
		t.Fatal("Unmap 后 Status 不应再含该映射")
	}
	if n := len(c.Status().Mappings); n != 0 {
		t.Fatalf("Unmap 后映射表应为空,实际 %d 条", n)
	}
	if conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
		_ = conn.Close()
		t.Fatalf("Unmap 后 %s 不应再接受连接", addr)
	}
	if err := c.Unmap("node:echo"); err == nil || !strings.Contains(err.Error(), "未映射") {
		t.Fatalf("重复 Unmap 应报「未映射」,实际 %v", err)
	}
	evs := mappingEvents(rec)
	if len(evs) != 2 || evs[1].ServiceID != "node:echo" || evs[1].LocalAddr != "" {
		t.Fatalf("Unmap 应发一条 LocalAddr 为空的 mapping 事件,实际 %+v", evs)
	}
}

// TestRuntimeMapUnknownService 不在最近 SVC_LIST 的服务 → 报错含「服务不可用」且不建监听。
func TestRuntimeMapUnknownService(t *testing.T) {
	fc := newFakeCloud(t)
	c := newTestClient(fc, nil)
	runClient(t, c)
	waitReady(t, c)

	if _, err := c.Map("node:nope", 0); err == nil || !strings.Contains(err.Error(), "服务不可用") {
		t.Fatalf("Map 未知服务应报「服务不可用」,实际 %v", err)
	}
	if n := len(c.Status().Mappings); n != 0 {
		t.Fatalf("失败 Map 不应留下映射,实际 %d 条", n)
	}
}

// TestRuntimeMapDataFlow 数据贯通:Map 后拨本地口,经假云端回显往返一致,且确实是
// 该服务的云端流(直传候选为空 → 走 relay)。
func TestRuntimeMapDataFlow(t *testing.T) {
	fc := newFakeCloud(t)
	c := newTestClient(fc, nil)
	runClient(t, c)
	waitReady(t, c)
	addr := mustMap(t, c, "node:echo")

	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("拨映射口 %s: %v", addr, err)
	}
	defer conn.Close()
	if got := roundTripLocal(t, conn, "runtime-ping"); got != "runtime-ping" {
		t.Fatalf("运行期映射回显失真: %q", got)
	}
	fc.mu.Lock()
	opened := append([]string(nil), fc.opened...)
	fc.mu.Unlock()
	if len(opened) != 1 || opened[0] != "node:echo" {
		t.Fatalf("应恰开 1 条 node:echo 云端流,实际 %v", opened)
	}
}

// TestRuntimeStartupMappingsStillAuto 启动期兼容:Client.Mappings 仍在首次 online 后
// 自动建立(且 Status 可见),随后可再运行期增删。
func TestRuntimeStartupMappingsStillAuto(t *testing.T) {
	fc := newFakeCloud(t)
	port := freePort(t)
	c := newTestClient(fc, map[string]string{"node:echo": strconv.Itoa(port)})
	runClient(t, c)
	waitReady(t, c)

	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, ok := mappingOf(c.Status(), "node:echo"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("启动期配置映射未自动建立: %v", c.Status().Mappings)
		}
		time.Sleep(20 * time.Millisecond)
	}
	addr, ok := mappingOf(c.Status(), "node:echo")
	if !ok || addr != "127.0.0.1:"+strconv.Itoa(port) {
		t.Fatalf("启动期映射应是配置端口,实际 %q ok=%v", addr, ok)
	}
	// 配置映射之后仍可运行期加一个(同一服务幂等回配置地址)
	if again := mustMap(t, c, "node:echo"); again != addr {
		t.Fatalf("对已配置服务 Map 应回配置地址 %q,实际 %q", addr, again)
	}
	if err := c.Unmap("node:echo"); err != nil {
		t.Fatalf("配置映射应可运行期 Unmap: %v", err)
	}
}

// TestRuntimeMappingSurvivesReconnect 会话断开→退避重连:映射监听不随会话丢,
// 地址不变,重连后同一端口照旧收发(客户端多流/直传路径也验一遍常规 relay)。
func TestRuntimeMappingSurvivesReconnect(t *testing.T) {
	fc := newFakeCloud(t)
	p := newProbeProxy(t, fc.addr())
	c := newProxiedClient(t, p)
	runClient(t, c)
	waitReady(t, c)
	addr := mustMap(t, c, "node:echo")

	// 断线前先验一次数据面
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("拨映射口 %s: %v", addr, err)
	}
	if got := roundTripLocal(t, conn, "before-drop"); got != "before-drop" {
		t.Fatalf("断线前回显失真: %q", got)
	}
	_ = conn.Close()

	p.drop() // 云端掉线(掐断帧连接)

	// 断线窗口:offline 且映射仍在(监听属于宿主)
	st := waitState(t, c, StateOffline, 3*time.Second)
	if got, ok := mappingOf(st, "node:echo"); !ok || got != addr {
		t.Fatalf("断线后映射不应丢: got=%q ok=%v mappings=%v", got, ok, st.Mappings)
	}

	// 退避 1s 后重连:同一地址仍在,数据面恢复
	waitState(t, c, StateOnline, 6*time.Second)
	deadline := time.Now().Add(3 * time.Second)
	for c.upstream() == nil {
		if time.Now().After(deadline) {
			t.Fatal("重连后上游句柄未就绪")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got, ok := mappingOf(c.Status(), "node:echo"); !ok || got != addr {
		t.Fatalf("重连后映射应仍在 %q,实际 %v", addr, c.Status().Mappings)
	}
	conn2, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("重连后拨映射口 %s: %v", addr, err)
	}
	defer conn2.Close()
	if got := roundTripLocal(t, conn2, "after-drop"); got != "after-drop" {
		t.Fatalf("重连后回显失真: %q", got)
	}
	fc.mu.Lock()
	n := fc.authOK
	fc.mu.Unlock()
	if n < 2 {
		t.Fatalf("应至少认证 2 次(首连+重连),实际 %d", n)
	}
}

// TestRuntimeMapFixedPort 指定端口(G-2 第二批需求):Map(svc, port) 得到该端口;
// 同一服务改端口必须明确报错(不静默返回旧地址);port=0 仍自动分配。
func TestRuntimeMapFixedPort(t *testing.T) {
	fc := newFakeCloud(t)
	c := newTestClient(fc, nil)
	runClient(t, c)
	waitReady(t, c)

	port := freePort(t)
	addr, err := c.Map("node:echo", port)
	if err != nil {
		t.Fatalf("指定端口 Map: %v", err)
	}
	if want := "127.0.0.1:" + strconv.Itoa(port); addr != want {
		t.Fatalf("应得到 %s,实际 %s", want, addr)
	}

	// 改端口:明确报错且不动已有映射。
	other := freePort(t)
	if _, err := c.Map("node:echo", other); err == nil || !strings.Contains(err.Error(), "已映射") {
		t.Fatalf("换端口应报「已映射」,实际 err=%v", err)
	}
	if got, ok := mappingOf(c.Status(), "node:echo"); !ok || got != addr {
		t.Fatalf("报错后映射应保持 %s,实际 %s(存在=%v)", addr, got, ok)
	}

	// 同服务同端口:幂等成功。
	if again, err := c.Map("node:echo", port); err != nil || again != addr {
		t.Fatalf("同端口重复 Map 应幂等,%s / %v", again, err)
	}
}

// TestRuntimeMapPortBusy 端口被外部占用:返回监听错误,不留半个映射。
func TestRuntimeMapPortBusy(t *testing.T) {
	fc := newFakeCloud(t)
	c := newTestClient(fc, nil)
	runClient(t, c)
	waitReady(t, c)

	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("占端口: %v", err)
	}
	defer busy.Close()
	port := busy.Addr().(*net.TCPAddr).Port

	if _, err := c.Map("node:echo", port); err == nil || !strings.Contains(err.Error(), "监听") {
		t.Fatalf("占用端口应报监听失败,实际 err=%v", err)
	}
	if _, ok := mappingOf(c.Status(), "node:echo"); ok {
		t.Fatal("监听失败不应留下映射")
	}
}

// TestRuntimeMapInvalidPort 越界端口直接拒绝(不落到 net.Listen)。
func TestRuntimeMapInvalidPort(t *testing.T) {
	fc := newFakeCloud(t)
	c := newTestClient(fc, nil)
	runClient(t, c)
	waitReady(t, c)
	if _, err := c.Map("node:echo", 70000); err == nil || !strings.Contains(err.Error(), "非法") {
		t.Fatalf("越界端口应报非法,实际 err=%v", err)
	}
	if _, err := c.Map("node:echo", -1); err == nil {
		t.Fatal("负端口应报错")
	}
}
