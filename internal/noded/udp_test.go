// udp_test.go:UDP 服务转发(Q6 伪连接方案)端到端与边界。
// 覆盖:回环 UDP echo 端到端(本地发→桥→mock 云→回来)、空闲回收(注入短超时)、
// 丢包不阻塞(小队列)、禁拨/敏感地址拒绝(helper + 0.0.0.0 绑定形态),以及
// 伪连接表复用/惰性回收的单元断言。
package noded

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"imtree/internal/frame"
)

// ---------------------------------------------------------- 测试脚手架

// newUDPTestSession 直连 UDP 桥的最小会话(ctrl 走 net.Pipe,不依赖假云端)。
func newUDPTestSession(t *testing.T) (*session, net.Conn) {
	t.Helper()
	ctrl, peer := net.Pipe()
	t.Cleanup(func() { _ = ctrl.Close(); _ = peer.Close() })
	return &session{ctx: context.Background(), ctrl: ctrl}, peer
}

// dialTestUDP 连到桥的监听地址(unspecified 目标改写为 127.0.0.1)。
func dialTestUDP(t *testing.T, local string) *net.UDPConn {
	t.Helper()
	la, err := net.ResolveUDPAddr("udp", local)
	if err != nil {
		t.Fatalf("解析本地地址失败: %v", err)
	}
	host := la.IP.String()
	if la.IP.IsUnspecified() {
		host = "127.0.0.1"
	}
	c, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(host), Port: la.Port})
	if err != nil {
		t.Fatalf("拨 UDP 失败: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func udpTestNode(idle time.Duration, queue int) *NodeCore {
	return &NodeCore{NodeID: "n-udp", Logger: discardLogger(), UDPIdleTimeout: idle, UDPSendQueue: queue}
}

// ---------------------------------------------------------- 用例

// TestUDPForwardDenied 回程/转发目标黑名单:敏感地址一律拒,回环按 allowLoopback 开关。
func TestUDPForwardDenied(t *testing.T) {
	must := func(s string) *net.UDPAddr {
		a, err := net.ResolveUDPAddr("udp", s)
		if err != nil {
			t.Fatalf("解析 %s: %v", s, err)
		}
		return a
	}
	cases := []struct {
		addr   string
		allow  bool
		denied bool
	}{
		{"0.0.0.0:9", false, true},         // unspecified
		{"255.255.255.255:9", false, true}, // 广播
		{"224.0.0.1:9", false, true},       // 多播
		{"239.1.2.3:9", false, true},       // 管理域多播
		{"169.254.1.1:9", false, true},     // link-local
		{"127.0.0.1:9", false, true},       // 回环:未放行 → 拒
		{"127.0.0.1:9", true, false},       // 回环:放行(服务自身绑回环)
		{"192.168.1.9:9", false, false},    // 常规 LAN 源:放行
		{"10.0.0.9:9", false, false},       // 私网源:放行
	}
	for _, tc := range cases {
		if got := udpForwardDenied(must(tc.addr), tc.allow); got != tc.denied {
			t.Errorf("udpForwardDenied(%s, allowLoopback=%v)=%v, 期望 %v",
				tc.addr, tc.allow, got, tc.denied)
		}
	}
	if !udpForwardDenied(nil, true) {
		t.Error("nil 地址应被拒")
	}
}

// TestUDPBridgeEchoEndToEnd 端到端:本地 UDP 发→节点桥封 DATA 上云→mock 云回显→
// 节点按伪连接回程地址发回本机,内容一致。
func TestUDPBridgeEchoEndToEnd(t *testing.T) {
	cloud := newFakeCloud(t)
	node := newTestNode(cloud.addr(), map[string]string{"node:dns": "127.0.0.1:0"})
	node.SvcProto = map[string]string{"node:dns": "udp"} // 节点侧 proto 同向校验所需
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = node.Run(ctx) }()
	s := cloud.nextSession(t)

	// 云端按 UDP 建流(proto_hint=udp)→ 期望 ACK 且载荷带 udp_local。
	sid, svc, hint := "u1", "node:dns", "udp"
	writeFrame(t, s.ctrl, frame.MustJSONFrame(frame.TypeStreamOpen, 300,
		frame.StreamOpenPayload{StreamID: &sid, ServiceID: &svc, ProtoHint: hint}))
	ack := readFrameTo(t, s.ctrl, 5*time.Second)
	if ack.Type != frame.TypeAck || ack.RID != 300 {
		t.Fatalf("UDP STREAM_OPEN 应回 ACK rid=300,实际 0x%02X rid=%d", ack.Type, ack.RID)
	}
	var ap frame.AckPayload
	if err := ack.DecodeJSON(&ap); err != nil {
		t.Fatalf("解 ACK 失败: %v", err)
	}
	local, _ := ap.Detail["udp_local"].(string)
	if local == "" {
		t.Fatalf("ACK 缺 udp_local(实际 detail=%v)", ap.Detail)
	}

	// 本地发一个包 → 桥上云(载荷 = 4B 伪连接标签 + 原包)。
	cli := dialTestUDP(t, local)
	if _, err := cli.Write([]byte("ping-udp")); err != nil {
		t.Fatalf("本地写 UDP 失败: %v", err)
	}
	d := readFrameTo(t, s.ctrl, 5*time.Second)
	if d.Type != frame.TypeData || d.RID != 300 {
		t.Fatalf("上云应为 DATA rid=300,实际 0x%02X rid=%d", d.Type, d.RID)
	}
	if len(d.Payload) <= udpTagSize || string(d.Payload[udpTagSize:]) != "ping-udp" {
		t.Fatalf("上云载荷失真: %q", d.Payload)
	}
	if binary.BigEndian.Uint32(d.Payload[:udpTagSize]) != 1 {
		t.Fatalf("首个伪连接标签应为 1,实际 %d", binary.BigEndian.Uint32(d.Payload[:udpTagSize]))
	}

	// mock 云回显(原样回同一 DATA 帧)→ 节点按标签发回本机。
	writeFrame(t, s.ctrl, frame.NewDataFrame(d.RID, d.Payload))
	if err := cli.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	n, err := cli.Read(buf)
	if err != nil {
		t.Fatalf("本地未收到回程包: %v", err)
	}
	if string(buf[:n]) != "ping-udp" {
		t.Fatalf("回程内容失真: 期望 %q 实际 %q", "ping-udp", buf[:n])
	}
}

// TestUDPIdleReclaim 空闲回收:注入短超时,伪连接建立后经定时清扫被回收,
// 且伪连接表 lookup 对过期项惰性摘除。
func TestUDPIdleReclaim(t *testing.T) {
	// 单元:表的惰性回收。
	tbl := newPconnTable(20 * time.Millisecond)
	src := &net.UDPAddr{IP: net.ParseIP("192.168.1.5"), Port: 4000}
	dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5000}
	pc := tbl.getOrCreate(src, dst, time.Now())
	if again := tbl.getOrCreate(src, dst, time.Now()); again != pc {
		t.Fatal("同 4-tuple 应复用同一伪连接")
	}
	if tbl.count() != 1 {
		t.Fatalf("应 1 条伪连接,实际 %d", tbl.count())
	}
	if got := tbl.lookup(pc.id, time.Now().Add(time.Second)); got != nil {
		t.Fatal("过期伪连接 lookup 应惰性摘除并返回 nil")
	}
	if tbl.count() != 0 {
		t.Fatalf("惰性回收后应为 0,实际 %d", tbl.count())
	}

	// 桥级:定时清扫须在短超时下收敛。
	n := udpTestNode(40*time.Millisecond, 8)
	b, _, _ := startUDPTestBridge(t, n, "127.0.0.1:0")
	cli := dialTestUDP(t, b.local.String())
	if _, err := cli.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for b.tbl.count() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if b.tbl.count() != 1 {
		t.Fatalf("伪连接应建立,实际 %d", b.tbl.count())
	}
	for b.tbl.count() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := b.tbl.count(); got != 0 {
		t.Fatalf("空转超时后伪连接应被清扫,实际 %d", got)
	}
}

// TestUDPSendQueueDropNonBlocking 小队列:写侧阻塞时读泵仍非阻塞入队,满即丢
// (dropped 增长),绝不背压卡死本地收包。
func TestUDPSendQueueDropNonBlocking(t *testing.T) {
	n := udpTestNode(time.Second, 1) // 队列仅 1
	b, _, peer := startUDPTestBridge(t, n, "127.0.0.1:0")
	_ = peer // 故意不读 ctrl:写泵首个包即阻塞在 sendFrame
	cli := dialTestUDP(t, b.local.String())
	for i := 0; i < 200; i++ {
		if _, err := cli.Write([]byte("burst")); err != nil {
			t.Fatalf("本地写 %d 失败: %v", i, err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for b.dropped.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if b.dropped.Load() == 0 {
		t.Fatal("队列满应产生丢包(dropped>0),却无一丢包")
	}
	// 读泵未被阻塞:能迅速再灌一批而不挂死(deadline 内多次写成功即证)。
	for i := 0; i < 50; i++ {
		if _, err := cli.Write([]byte("again")); err != nil {
			t.Fatalf("阻塞后续写 %d 失败: %v", i, err)
		}
	}
}

// TestUDPDeniedTargetRejected 回程目标校验:服务绑 0.0.0.0(非回环)→ 本机回环源
// 落入黑名单,读泵直接丢包,不产生任何上云 DATA(禁转发 localhost 语义)。
func TestUDPDeniedTargetRejected(t *testing.T) {
	n := udpTestNode(time.Second, 8)
	b, _, peer := startUDPTestBridge(t, n, "0.0.0.0:0") // 非回环绑定 → loopbackOK=false
	cli := dialTestUDP(t, b.local.String())
	if _, err := cli.Write([]byte("should-be-dropped")); err != nil {
		t.Fatal(err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	if f, err := frame.ReadFrame(peer); err == nil {
		t.Fatalf("回环源应被拒(无上云帧),却收到 0x%02X", f.Type)
	}
	if b.tbl.count() != 0 {
		t.Fatalf("被拒源不应建立伪连接,实际 %d", b.tbl.count())
	}
}

// startUDPTestBridge 直连起一条 UDP 桥(net.Pipe ctrl),用于边界用例。
func startUDPTestBridge(t *testing.T, n *NodeCore, local string) (*udpBridge, *session, net.Conn) {
	t.Helper()
	s, peer := newUDPTestSession(t)
	b, err := n.startUDPBridge(s, 1, "u-test", "node:udp", local)
	if err != nil {
		t.Fatalf("起 UDP 桥失败: %v", err)
	}
	t.Cleanup(b.shutdown)
	return b, s, peer
}
