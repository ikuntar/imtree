//go:build !windows

// daemon_test.go:守护模式控制面用例(unix socket)。
//
// 复用 clid_test.go 的假云端(fakeCloud:回 AUTH_OK/SVC_LIST/ACK,DATA 原样回显),
// 引擎侧通过 Config.testDial 直连裸 TCP(不经 TLS),与其它用例同一套基建。
// Windows 上控制面退化为 TCP 会合文件(daemon_windows.go),本文件按 build tag 跳过:
// 契约要求的 unix socket 路径与 0600 语义只存在于 unix。

package imtreeclient

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// daemonHarness 一台跑起来的守护进程(退出结果存在字段里,便于多次等待)。
type daemonHarness struct {
	d      *Daemon
	sock   string
	cancel context.CancelFunc

	exited chan struct{}
	mu     sync.Mutex
	err    error
}

// startDaemon 起守护进程:控制面 socket 落在 t.TempDir() 下,测试结束取消 ctx。
func startDaemon(t *testing.T, fc *fakeCloud) *daemonHarness {
	t.Helper()
	return startDaemonAt(t, fc, filepath.Join(t.TempDir(), "engine.sock"))
}

// startDaemonAt 指定控制面地址(unix 路径或 "tcp:host:port")。
func startDaemonAt(t *testing.T, fc *fakeCloud, sock string) *daemonHarness {
	t.Helper()
	d, err := NewDaemon(Config{
		CloudAddr: fc.addr(),
		CAPath:    "unused", // testDial 直连,不经 TLS
		L1Code:    "L1-TEST",
		DeviceID:  "daemon-test",
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnEvent:   func(Event) {}, // 事件不落 stdout:测试输出保持干净
		testDial: func(ctx context.Context) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "tcp", fc.addr())
		},
	}, sock)
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &daemonHarness{d: d, sock: sock, cancel: cancel, exited: make(chan struct{})}
	go func() {
		err := d.Run(ctx)
		h.mu.Lock()
		h.err = err
		h.mu.Unlock()
		close(h.exited)
	}()
	t.Cleanup(func() {
		cancel()
		h.waitExit(t, 5*time.Second)
	})
	// Run 在独立 goroutine 里绑定监听:等 Addr 就绪再交给用例(否则 TCP 模式
	// 读到的还是空串;unix 模式路径已知,这里同样一并收口)。
	for i := 0; i < 100 && h.d.Addr() == ""; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	return h
}

// waitExit 等 Run 返回并给出其错误值。
func (h *daemonHarness) waitExit(t *testing.T, d time.Duration) error {
	t.Helper()
	select {
	case <-h.exited:
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.err
	case <-time.After(d):
		t.Fatalf("daemon 未在 %s 内退出", d)
		return nil
	}
}

// daemonConn 一条控制面连接(逐行请求/响应)。
type daemonConn struct {
	c net.Conn
	r *bufio.Reader
}

// dialDaemon 拨控制面 socket(最多等 3s:Run 先绑监听再起引擎,窗口很短)。
func dialDaemon(t *testing.T, sock string) *daemonConn {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("unix", sock, 200*time.Millisecond)
		if err == nil {
			t.Cleanup(func() { _ = c.Close() })
			return &daemonConn{c: c, r: bufio.NewReader(c)}
		}
		lastErr = err
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("控制面 socket 未就绪: %v", lastErr)
	return nil
}

// rpcResult 一条响应。测试侧独立定义(不复用服务端结构):顺带校验线格式,
// 服务端若把字段名改错,这里会立刻发现。
type rpcResult struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error string          `json:"error"`
}

// do 发一行请求并读回一行响应。
func (dc *daemonConn) do(t *testing.T, line string) rpcResult {
	t.Helper()
	if _, err := io.WriteString(dc.c, line+"\n"); err != nil {
		t.Fatalf("写请求: %v", err)
	}
	return dc.read(t)
}

// read 读一行响应(3s 超时);非 JSON 直接判失败。
func (dc *daemonConn) read(t *testing.T) rpcResult {
	t.Helper()
	_ = dc.c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, err := dc.r.ReadBytes('\n')
	if err != nil {
		t.Fatalf("读响应: %v(已收到 %q)", err, b)
	}
	var res rpcResult
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatalf("响应不是 JSON: %q", b)
	}
	return res
}

// status 取一次 status 快照(失败即 fatal)。
func (dc *daemonConn) status(t *testing.T) daemonStatus {
	t.Helper()
	res := dc.do(t, `{"cmd":"status"}`)
	if !res.OK {
		t.Fatalf("status 应 ok,得到 %+v", res)
	}
	var st daemonStatus
	if err := json.Unmarshal(res.Data, &st); err != nil {
		t.Fatalf("status data 非法: %v(原始 %q)", err, res.Data)
	}
	return st
}

// waitStatus 轮询 status 直到 cond 成立(3s 上限),返回最后一次快照。
func (dc *daemonConn) waitStatus(t *testing.T, what string, cond func(daemonStatus) bool) daemonStatus {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var last daemonStatus
	for time.Now().Before(deadline) {
		last = dc.status(t)
		if cond(last) {
			return last
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("等 %s 超时,最后快照 %+v", what, last)
	return last
}

// waitOnline 等引擎登录完成(假云端回 AUTH_OK → state=online)。
func (dc *daemonConn) waitOnline(t *testing.T) {
	t.Helper()
	dc.waitStatus(t, "state=online", func(st daemonStatus) bool { return st.State == StateOnline })
}

// waitService 等 SVC_LIST 里出现该服务(引擎会话就绪后才允许 map)。
func (dc *daemonConn) waitService(t *testing.T, id string) {
	t.Helper()
	dc.waitStatus(t, "services 含 "+id, func(st daemonStatus) bool {
		for _, s := range st.Services {
			if s == id {
				return true
			}
		}
		return false
	})
}

// mappingAddr 在快照里找某服务的映射地址;未映射返回 ("", false)。
func mappingAddr(st daemonStatus, id string) (string, bool) {
	for _, m := range st.Mappings {
		if m.ServiceID == id {
			return m.LocalAddr, true
		}
	}
	return "", false
}

// tcpPort 解 "127.0.0.1:<port>" 的端口号(顺带断言 host 是回环)。
func tcpPort(t *testing.T, addr string) int {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("映射地址 %q 非法: %v", addr, err)
	}
	if host != "127.0.0.1" {
		t.Fatalf("映射应绑回环,得到 %q", addr)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 {
		t.Fatalf("映射端口应为非 0,得到 %q", addr)
	}
	return n
}

// dialClosed 断言连接已被服务端关闭(读到 EOF/重置;1s 内不关即失败)。
func dialClosed(t *testing.T, dc *daemonConn) {
	t.Helper()
	_ = dc.c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := dc.r.ReadBytes('\n'); err == nil {
		t.Fatal("连接应被关闭,但仍读到数据")
	}
}

// TestDaemonStatus 守护进程起来后 status 回 ok:true,data 是引擎快照
// (state 必填,登录成功后为 online);同一连接可连续发多条请求。
func TestDaemonStatus(t *testing.T) {
	fc := newFakeCloud(t)
	h := startDaemon(t, fc)
	dc := dialDaemon(t, h.sock)

	res := dc.do(t, `{"cmd":"status"}`)
	if !res.OK {
		t.Fatalf("status 应 ok,得到 %+v", res)
	}
	var st daemonStatus
	if err := json.Unmarshal(res.Data, &st); err != nil {
		t.Fatalf("status data 非法: %v(原始 %q)", err, res.Data)
	}
	if st.State == "" {
		t.Fatal("data 应含非空 state")
	}

	// 会话建立后应转为 online,且设备号/服务表来自引擎真实状态。
	// 等「online 且服务表就绪」:auth 成功先置 online,SVC_LIST 紧随其后,
	// 只等 online 会在两步之间读到空服务表。
	st = dc.waitStatus(t, "online 且 services 就绪", func(s daemonStatus) bool {
		return s.State == StateOnline && len(s.Services) > 0
	})
	if st.DeviceID != "daemon-test" {
		t.Fatalf("device_id 应为 daemon-test,得到 %q", st.DeviceID)
	}
	if len(st.Services) == 0 || st.Services[0] != "node:echo" {
		t.Fatalf("services 应含 node:echo,得到 %v", st.Services)
	}

	// services 命令:同一条连接上的第二次请求(逐行协议的核心用法)。
	res = dc.do(t, `{"cmd":"services"}`)
	if !res.OK {
		t.Fatalf("services 应 ok,得到 %+v", res)
	}
	var sv struct {
		Services []string `json:"services"`
	}
	if err := json.Unmarshal(res.Data, &sv); err != nil {
		t.Fatalf("services data 非法: %v(原始 %q)", err, res.Data)
	}
	if len(sv.Services) != 1 || sv.Services[0] != "node:echo" {
		t.Fatalf("services 应为 [node:echo],得到 %v", sv.Services)
	}
}

// TestDaemonMapUnmap map 拿到回环地址 → status 看得到映射 → unmap 后消失;
// 未通告的服务 map 失败(ok:false)且连接仍可用。
func TestDaemonMapUnmap(t *testing.T) {
	fc := newFakeCloud(t)
	h := startDaemon(t, fc)
	dc := dialDaemon(t, h.sock)
	dc.waitService(t, "node:echo")

	res := dc.do(t, `{"cmd":"map","service_id":"node:echo"}`)
	if !res.OK {
		t.Fatalf("map 应 ok,得到 %+v", res)
	}
	var mp struct {
		ServiceID string `json:"service_id"`
		LocalAddr string `json:"local_addr"`
	}
	if err := json.Unmarshal(res.Data, &mp); err != nil {
		t.Fatalf("map data 非法: %v(原始 %q)", err, res.Data)
	}
	if mp.ServiceID != "node:echo" {
		t.Fatalf("map 应回显 service_id,得到 %q", mp.ServiceID)
	}
	tcpPort(t, mp.LocalAddr) // 断言 127.0.0.1:<非 0 端口>

	// status 能看到这条映射
	st := dc.status(t)
	addr, ok := mappingAddr(st, "node:echo")
	if !ok || addr != mp.LocalAddr {
		t.Fatalf("status 应含 %s → %s,得到 %+v", "node:echo", mp.LocalAddr, st.Mappings)
	}

	// 幂等:重复 map 回同一地址,不新建监听
	res = dc.do(t, `{"cmd":"map","service_id":"node:echo"}`)
	if !res.OK {
		t.Fatalf("重复 map 应 ok(幂等),得到 %+v", res)
	}
	var mp2 struct {
		LocalAddr string `json:"local_addr"`
	}
	_ = json.Unmarshal(res.Data, &mp2)
	if mp2.LocalAddr != mp.LocalAddr {
		t.Fatalf("重复 map 应回同一地址: %q vs %q", mp.LocalAddr, mp2.LocalAddr)
	}

	// 未通告的服务:ok:false,且不影响后续请求
	if res = dc.do(t, `{"cmd":"map","service_id":"node:nope"}`); res.OK {
		t.Fatal("未通告服务 map 应失败")
	}
	if res = dc.do(t, `{"cmd":"unmap","service_id":"node:echo"}`); !res.OK {
		t.Fatalf("unmap 应 ok,得到 %+v", res)
	}
	var um struct {
		Unmapped bool `json:"unmapped"`
	}
	if err := json.Unmarshal(res.Data, &um); err != nil || !um.Unmapped {
		t.Fatalf("unmap data 应为 unmapped:true,得到 %q(%v)", res.Data, err)
	}
	if st = dc.status(t); len(st.Mappings) != 0 {
		t.Fatalf("unmap 后 status 不应再有映射,得到 %+v", st.Mappings)
	}
}

// TestDaemonUnknownCmd 未知 cmd / 缺 service_id:ok:false(未知 cmd 的 error 含
// "unknown cmd"),且连接保持可用(宿主可继续问 status 探活)。
func TestDaemonUnknownCmd(t *testing.T) {
	fc := newFakeCloud(t)
	h := startDaemon(t, fc)
	dc := dialDaemon(t, h.sock)

	res := dc.do(t, `{"cmd":"frobnicate"}`)
	if res.OK {
		t.Fatal("未知 cmd 应 ok:false")
	}
	if !strings.Contains(res.Error, "unknown cmd") {
		t.Fatalf("error 应含 unknown cmd,得到 %q", res.Error)
	}
	if len(res.Data) != 0 {
		t.Fatalf("失败响应不应带 data: %q", res.Data)
	}

	if res = dc.do(t, `{"cmd":"map"}`); res.OK || !strings.Contains(res.Error, "service_id") {
		t.Fatalf("缺 service_id 应 ok:false 且提示 service_id,得到 %+v", res)
	}
	if res = dc.do(t, `{"cmd":"status"}`); !res.OK {
		t.Fatalf("前一次错误不应影响后续请求: %+v", res)
	}
}

// TestDaemonStop stop:先回 ok,随后 Run 返回 nil,socket 文件被清理。
func TestDaemonStop(t *testing.T) {
	fc := newFakeCloud(t)
	h := startDaemon(t, fc)
	dc := dialDaemon(t, h.sock)
	dc.waitOnline(t)

	res := dc.do(t, `{"cmd":"stop"}`)
	if !res.OK {
		t.Fatalf("stop 应回 ok,得到 %+v", res)
	}
	if err := h.waitExit(t, 3*time.Second); err != nil {
		t.Fatalf("stop 后 Run 应返回 nil,得到 %v", err)
	}
	if _, err := os.Stat(h.sock); !os.IsNotExist(err) {
		t.Fatalf("socket 文件应被清理,stat 得到 err=%v", err)
	}
	if got := h.d.Addr(); got != "" {
		t.Fatalf("停机后 Addr 应为空,得到 %q", got)
	}
}

// TestDaemonBadInput 非法 JSON / 超长行:回 ok:false 后关连接,进程不崩
// (后续新连接照常可用)。
func TestDaemonBadInput(t *testing.T) {
	fc := newFakeCloud(t)
	h := startDaemon(t, fc)

	bad := dialDaemon(t, h.sock)
	res := bad.do(t, `{"cmd":`)
	if res.OK || res.Error == "" {
		t.Fatalf("非法 JSON 应 ok:false 且带 error,得到 %+v", res)
	}
	dialClosed(t, bad)

	long := dialDaemon(t, h.sock)
	res = long.do(t, `{"cmd":"status","service_id":"`+strings.Repeat("x", daemonMaxLine)+`"}`)
	if res.OK || res.Error == "" {
		t.Fatalf("超长行应 ok:false 且带 error,得到 %+v", res)
	}
	dialClosed(t, long)

	// 进程仍活着:新连接照常工作
	if res = dialDaemon(t, h.sock).do(t, `{"cmd":"status"}`); !res.OK {
		t.Fatalf("坏输入后守护进程应继续服务,得到 %+v", res)
	}
}

// TestDaemonTCPMode sockPath 用 tcp:127.0.0.1:0:Addr() 回读内核分配的真实端口,
// 控制面照常服务(桌面壳/无 unix socket 语义的环境走这条);非回环地址必须在
// listenTCP 处被拒——控制面无鉴权,绑对外地址等于把 map/unmap/stop 交给全网。
func TestDaemonTCPMode(t *testing.T) {
	fc := newFakeCloud(t)
	h := startDaemonAt(t, fc, "tcp:127.0.0.1:0")

	addr := h.d.Addr()
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("Addr 应为回环 host:port,得到 %q", addr)
	}
	if port := tcpPort(t, addr); port == 0 {
		t.Fatalf("端口应由内核分配且非 0,得到 %d", port)
	}
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("拨 TCP 控制面: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	dc := &daemonConn{c: c, r: bufio.NewReader(c)}
	if res := dc.do(t, `{"cmd":"status"}`); !res.OK {
		t.Fatalf("TCP 模式 status 应 ok,得到 %+v", res)
	}

	for _, bad := range []string{"0.0.0.0:0", ":0", "192.168.1.10:0"} {
		if _, err := listenTCP(bad); err == nil {
			t.Fatalf("非回环地址 %q 必须被拒", bad)
		}
	}
	if _, err := NewDaemon(Config{}, "tcp:not-a-port"); err == nil {
		t.Fatal("非法 TCP 地址应在 NewDaemon 被拒")
	}
}

// TestDaemonMapFixedPort 控制面 map 带 port:指定即得该端口,占用时明确失败。
func TestDaemonMapFixedPort(t *testing.T) {
	fc := newFakeCloud(t)
	h := startDaemonAt(t, fc, "tcp:127.0.0.1:0")
	// tcp: 模式:按 Addr() 直接拨回环
	deadline := time.Now().Add(3 * time.Second)
	var conn net.Conn
	var derr error
	for time.Now().Before(deadline) {
		conn, derr = net.DialTimeout("tcp", h.d.Addr(), 200*time.Millisecond)
		if derr == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if derr != nil {
		t.Fatalf("拨控制面 TCP: %v", derr)
	}
	t.Cleanup(func() { _ = conn.Close() })
	dc := &daemonConn{c: conn, r: bufio.NewReader(conn)}
	dc.waitService(t, "node:echo")

	port := freePort(t)
	res := dc.do(t, fmt.Sprintf(`{"cmd":"map","service_id":"node:echo","port":%d}`, port))
	if !res.OK {
		t.Fatalf("map 指定端口应 ok,得到 %+v", res)
	}
	var mp struct {
		LocalAddr string `json:"local_addr"`
	}
	if err := json.Unmarshal(res.Data, &mp); err != nil {
		t.Fatalf("map data 非法: %v", err)
	}
	if want := fmt.Sprintf("127.0.0.1:%d", port); mp.LocalAddr != want {
		t.Fatalf("应得到 %s,实际 %s", want, mp.LocalAddr)
	}
}
