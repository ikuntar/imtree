// conns.go:并发连接上限(新增 config 字段 MaxConns/PerIPConns,需同步 PARAMS.md;
// 拍板:默认全局 1024 / 每远端 IP 64,0=不限)。accept/upgrade 处 acquire,
// 超限直接关连接不进会话循环;连接退出 defer release。
package transport

import (
	"sync"
)

// connLimiter 并发连接名额计数(全局 + 每远端 IP 两级)。
type connLimiter struct {
	mu       sync.Mutex
	max      int // 全局上限(0=不限)
	maxPerIP int // 每 IP 上限(0=不限)
	cur      int
	perIP    map[string]int
}

func newConnLimiter(max, perIP int) *connLimiter {
	return &connLimiter{max: max, maxPerIP: perIP, perIP: map[string]int{}}
}

// acquire 占一个连接名额;false=超限(调用方直接关连接/拒升级)。
func (l *connLimiter) acquire(ip string) bool {
	if l == nil || (l.max <= 0 && l.maxPerIP <= 0) {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.max > 0 && l.cur >= l.max {
		return false
	}
	if l.maxPerIP > 0 && l.perIP[ip] >= l.maxPerIP {
		return false
	}
	l.cur++
	l.perIP[ip]++
	return true
}

// release 归还名额(调用方 defer 保证恰好一次;计数不为负)。
func (l *connLimiter) release(ip string) {
	if l == nil || (l.max <= 0 && l.maxPerIP <= 0) {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cur > 0 {
		l.cur--
	}
	if n := l.perIP[ip] - 1; n <= 0 {
		delete(l.perIP, ip)
	} else {
		l.perIP[ip] = n
	}
}
