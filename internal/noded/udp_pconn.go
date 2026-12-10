// udp_pconn.go:UDP 伪连接表与回程地址安全校验(Q6 拍板)。
//
// 4-tuple 键 = 客户端源地址 + 本地目标(服务 local_addr);同一 4-tuple 复用同一
// 伪连接(刷新活跃时间),空闲超时(默认 30s)惰性回收 + 定时清扫。回程安全
// (RFC 9298 语义):伪连接表天然只含「曾作为源发包过来的地址」,故只可能发回
// 这些地址;此外对敏感地址(unspecified/多播/广播/link-local/回环)做二次拒绝
// (udpForwardDenied)。注意:回程迁移(mosh 语义)——同一客户端换源地址即 4-tuple
// 变更 → 新伪连接,旧项 30s 后回收;允许同服务多伪连接并存(取舍:回程不复用旧
// 地址,换来的是漫游客户端无需节点侧状态迁移,代价是短暂双份状态)。
package noded

import (
	"net"
	"sync"
	"time"
)

// UDP 数据路径常量(拍板值,实现内冻结)。
const (
	udpTagSize     = 4     // DATA 载荷前缀:4B 大端伪连接 id(上线路由标签)
	maxUDPDatagram = 65535 // 单包上限,超限即丢(UDP 语义,不学 TCP 背压)
	udpReadBuf     = 65536 // 读缓冲:容一个最大包
	udpIdleDefault = 30 * time.Second
	udpSendQueue   = 64 // 每 UDP 服务发送队列上限(满即丢,永不阻塞读泵)
	// maxUDPPConns 每服务伪连接表硬上限:源地址泛洪不得无界吃内存。达到上限
	// 后新 4-tuple 一律拒绝(返回 nil,读泵丢包),已有伪连接照常刷新/回程。
	maxUDPPConns = 4096
)

// pconnKey 4-tuple(源地址 + 本地目标;字符串规整,免 IPv4/IPv6 形态差异)。
type pconnKey struct {
	src string // 客户端源 "ip:port"
	dst string // 本地目标(服务 local_addr)
}

// pseudoConn 一条伪连接:线上标签 id + 回程地址 + 最近活跃时间。
type pseudoConn struct {
	id         uint32
	returnTo   *net.UDPAddr
	lastActive time.Time
}

// pconnTable 每服务一张伪连接表(并发安全;byKey 复用判定,byID 回程定位)。
type pconnTable struct {
	mu    sync.Mutex
	byKey map[pconnKey]*pseudoConn
	byID  map[uint32]*pseudoConn
	seq   uint32 // 单调递增标签(0 保留=未分配)
	idle  time.Duration
}

func newPconnTable(idle time.Duration) *pconnTable {
	if idle <= 0 {
		idle = udpIdleDefault
	}
	return &pconnTable{byKey: map[pconnKey]*pseudoConn{}, byID: map[uint32]*pseudoConn{}, idle: idle}
}

// getOrCreate 查/建伪连接:命中则刷新活跃时间(同 4-tuple 复用);未命中即建新
// (标签 = seq 递增)。dst 仅参与键(本地目标,同服务不变)。表满(maxUDPPConns)
// 时拒绝新项并返回 nil(已有项仍可刷新;读泵据此丢包)。
func (t *pconnTable) getOrCreate(src, dst *net.UDPAddr, now time.Time) *pseudoConn {
	k := pconnKey{src: src.String(), dst: dst.String()}
	t.mu.Lock()
	defer t.mu.Unlock()
	if pc, ok := t.byKey[k]; ok {
		pc.lastActive = now
		return pc
	}
	if len(t.byKey) >= maxUDPPConns {
		return nil
	}
	t.seq++
	pc := &pseudoConn{id: t.seq, returnTo: src, lastActive: now}
	t.byKey[k] = pc
	t.byID[pc.id] = pc
	return pc
}

// lookup 按标签定位伪连接(仅回程路径用):已过期的就地惰性摘除并返回 nil
// (RFC 9298:过期来源不再接受回发)。
func (t *pconnTable) lookup(id uint32, now time.Time) *pseudoConn {
	t.mu.Lock()
	defer t.mu.Unlock()
	pc, ok := t.byID[id]
	if !ok {
		return nil
	}
	if now.Sub(pc.lastActive) > t.idle {
		t.removeLocked(pc)
		return nil
	}
	return pc
}

// touch 刷新活跃时间(回程成功发回即续命)。
func (t *pconnTable) touch(pc *pseudoConn, now time.Time) {
	t.mu.Lock()
	pc.lastActive = now
	t.mu.Unlock()
}

// sweep 定时清扫:摘除全部空闲超时项,返回摘除数(与 lookup 惰性回收互补)。
func (t *pconnTable) sweep(now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for k, pc := range t.byKey {
		if now.Sub(pc.lastActive) > t.idle {
			delete(t.byKey, k)
			delete(t.byID, pc.id)
			n++
		}
	}
	return n
}

// removeLocked 摘除单条(调用方须持锁;byKey/byID 双删,幂等)。
func (t *pconnTable) removeLocked(pc *pseudoConn) {
	for k, cur := range t.byKey {
		if cur == pc {
			delete(t.byKey, k)
			break
		}
	}
	delete(t.byID, pc.id)
}

// count 当前伪连接数(观测/测试)。
func (t *pconnTable) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.byKey)
}

// clear 清空(桥收敛时调用)。
func (t *pconnTable) clear() {
	t.mu.Lock()
	t.byKey = map[pconnKey]*pseudoConn{}
	t.byID = map[uint32]*pseudoConn{}
	t.mu.Unlock()
}

// udpForwardDenied 回程/转发目标黑名单(RFC 9298 语义的二次加固):禁 unspecified /
// 多播 / 广播 / link-local;回环仅在 allowLoopback(服务自身即绑回环)时放行。
// nil 地址一律拒绝。这不是回程授权本身——授权由伪连接表(只含曾作为源发包过来的
// 地址)天然保证,此处只做敏感地址兜底。
func udpForwardDenied(a *net.UDPAddr, allowLoopback bool) bool {
	if a == nil || a.IP == nil {
		return true
	}
	ip := a.IP
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip.IsLoopback() && !allowLoopback {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && ip4.Equal(net.IPv4bcast) {
		return true
	}
	return false
}
