// udp_bridge.go:单个 UDP 服务的哑管道桥(Q6 数据路径)。
//
// 方向①(本地→云,上行):本地 UDP 监听(local_addr)收到包 → 查/建伪连接 →
// 载荷 = [4B 伪连接标签][原包] → 封 DATA 帧上云(prid=该服务流标签,RID 语义
// 与 TCP 桥一致:哑管道不解析载荷)。
// 方向②(云→本地,回程):DATA 帧载荷 → 解标签定位伪连接 → 发回其回程地址
// (源=服务本地监听 addr,即本桥 socket)。
// 背压:上行经有界队列(udpSendQueue)非阻塞入队,满即丢包(UDP 语义,不学 TCP
// 背压/不建流)。回收:伪连接空闲由 udp_pconn.go 的惰性 lookup + 定时 sweep 兜底。
package noded

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"imtree/internal/frame"
)

// udpBridge 一条 UDP 服务桥:本地监听 socket + 伪连接表 + 有界发送队列。
type udpBridge struct {
	prid      uint32
	streamID  string
	serviceID string
	conn      *net.UDPConn
	local     *net.UDPAddr
	s         *session
	n         *NodeCore
	stop      chan struct{}
	once      sync.Once
	out       chan []byte // 有界上行队列;满即丢
	tbl       *pconnTable
	dropped   atomic.Uint64 // 丢包计数(超限/队列满/无归属/敏感目标;观测+测试)
}

// startUDPBridge 绑定 local_addr 并起三条泵(写/读/清扫)。
func (n *NodeCore) startUDPBridge(s *session, prid uint32, streamID, serviceID, localAddr string) (*udpBridge, error) {
	la, err := net.ResolveUDPAddr("udp", localAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", la)
	if err != nil {
		return nil, err
	}
	idle := n.UDPIdleTimeout
	if idle <= 0 {
		idle = udpIdleDefault
	}
	q := n.UDPSendQueue
	if q <= 0 {
		q = udpSendQueue
	}
	b := &udpBridge{
		prid: prid, streamID: streamID, serviceID: serviceID,
		conn: conn, local: conn.LocalAddr().(*net.UDPAddr),
		s: s, n: n, stop: make(chan struct{}),
		out: make(chan []byte, q), tbl: newPconnTable(idle),
	}
	go b.writeLoop()
	go b.readLoop()
	go b.sweepLoop()
	return b, nil
}

// loopbackOK 服务自身绑回环 → 放行回环回程目标(纯本机部署/测试形态);
// 否则回环命中黑名单(见 udpForwardDenied)。
func (b *udpBridge) loopbackOK() bool { return b.local.IP.IsLoopback() }

// readLoop 上行:收本地包 → 回程安全校验 → 查/建伪连接 → 非阻塞入队(满即丢)。
func (b *udpBridge) readLoop() {
	buf := make([]byte, udpReadBuf)
	for {
		select {
		case <-b.stop:
			return
		default:
		}
		m, src, err := b.conn.ReadFromUDP(buf)
		if err != nil {
			return // socket 关闭/读错 → 泵收摊
		}
		if m <= 0 || m > maxUDPDatagram {
			b.dropped.Add(1)
			continue
		}
		// 安全:回程目标校验(禁 unspecified/多播/广播/link-local;回环按需)。
		if udpForwardDenied(src, b.loopbackOK()) {
			b.dropped.Add(1)
			continue
		}
		pc := b.tbl.getOrCreate(src, b.local, time.Now())
		if pc == nil { // 伪连接表满(maxUDPPConns):丢包,不建立无界状态
			b.dropped.Add(1)
			continue
		}
		payload := make([]byte, udpTagSize+m)
		binary.BigEndian.PutUint32(payload[:udpTagSize], pc.id)
		copy(payload[udpTagSize:], buf[:m])
		select {
		case b.out <- payload:
		default:
			b.dropped.Add(1) // 队列满:丢包不阻塞(UDP 语义)
		}
	}
}

// writeLoop 上行落帧:串行把队列里的包封 DATA 帧上云。
func (b *udpBridge) writeLoop() {
	for {
		select {
		case <-b.stop:
			return
		case payload := <-b.out:
			if err := b.s.sendFrame(frame.NewDataFrame(b.prid, payload)); err != nil {
				b.n.logger().Warn("noded: UDP DATA 上云失败,桥收敛", "prid", b.prid, "err", err)
				b.s.removeUDPBridge(b)
				b.shutdown()
				return
			}
		}
	}
}

// sweepLoop 定时清扫空闲伪连接(清扫周期 = idle/2,上限 5s;极小超时下亦收敛)。
func (b *udpBridge) sweepLoop() {
	iv := b.tbl.idle / 2
	if iv <= 0 {
		iv = time.Millisecond
	}
	if iv > 5*time.Second {
		iv = 5 * time.Second
	}
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-b.stop:
			return
		case now := <-t.C:
			if n := b.tbl.sweep(now); n > 0 {
				b.n.logger().Debug("noded: UDP 伪连接空闲回收", "prid", b.prid, "reclaimed", n)
			}
		}
	}
}

// deliver 回程:解标签 → 定位伪连接 → 发回回程地址(源=本桥 local)。
func (b *udpBridge) deliver(payload []byte) {
	if len(payload) <= udpTagSize || len(payload)-udpTagSize > maxUDPDatagram {
		b.dropped.Add(1)
		return
	}
	id := binary.BigEndian.Uint32(payload[:udpTagSize])
	dgram := payload[udpTagSize:]
	now := time.Now()
	pc := b.tbl.lookup(id, now)
	if pc == nil {
		b.dropped.Add(1) // 无归属/已回收:RFC 9298 不回(不学 TCP 建流)
		return
	}
	// 二次校验:仅曾作为源发过包且非敏感/非自身地址才回发。
	if udpForwardDenied(pc.returnTo, b.loopbackOK()) || sameUDPAddr(pc.returnTo, b.local) {
		b.dropped.Add(1)
		return
	}
	if _, err := b.conn.WriteToUDP(dgram, pc.returnTo); err != nil {
		b.dropped.Add(1)
		return
	}
	b.tbl.touch(pc, now)
}

// shutdown 幂等收敛:停泵、关 socket、清表。
func (b *udpBridge) shutdown() {
	b.once.Do(func() {
		close(b.stop)
		_ = b.conn.Close()
		b.tbl.clear()
	})
}

// sameUDPAddr 判定两地址是否同一(端口 + IP;自身回发兜底)。
func sameUDPAddr(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.Port == b.Port && a.IP.Equal(b.IP)
}
