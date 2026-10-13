// bwlimit.go:Q15 传输治理——三层字节令牌桶(L1 单流 / L2 单用户聚合 / L3 全节点)。
//
// 整形语义:流式字节不可丢,令牌不足时阻塞等待补给(而非拒绝);但调用方在
// 帧循环同步路径上,阻塞必须可经 ctx 取消防死锁。实现为纯内存:全局互斥 +
// 惰性补给(读时按时间差回填),不引第三方;L1/L2 各一张桶表(键惰性建),
// L3 全局单桶;桶表按闲置周期惰性清理防无界增长。
package bwlimit

import (
	"context"
	"sync"
	"time"
)

// DefaultQ15 输出 Q15 默认三档速率(字节/秒):单流 1MB/s、用户 2MB/s、
// 节点 10MB/s。申报:L3 节点档按本机出口标称带宽 × 80% 可配(此处 10MB/s
// 是 100Mbps 出口下的示例值),上线接线应以 New 按实际出口重算。
func DefaultQ15() (perStream, perUser, perNode int64) {
	return 1 << 20, 2 << 20, 10 << 20
}

// bigRate 表示「该档不限速」的哨兵速率(避免引入 math.Inf)。
const bigRate = 1e18

// bucket 令牌桶:惰性按时间差以 rate 补给、封顶 burst。仅在 Limiter.mu 下访问。
type bucket struct {
	rate   float64   // 补给速率(字节/秒)
	burst  float64   // 突发上限(字节)
	tokens float64   // 当前令牌
	last   time.Time // 上次回填时刻(单调时钟)
}

// need 回填后返回「本桶可为 n 字节付款」还需等待的时长(0=可付)。
// n 超过 burst 时按攒满 burst 即付、扣成负余额(债务)——避免单帧大于
// 突发上限时的永久等待(活锁);债务会在后续补给中自动摊平(整形语义)。
func (b *bucket) need(n float64, now time.Time) time.Duration {
	if d := now.Sub(b.last); d > 0 {
		b.tokens += d.Seconds() * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	if b.tokens >= n {
		return 0
	}
	cap := b.burst // 付款目标:够 n 则等 n,超 burst 则攒满即付
	if n < cap {
		cap = n
	}
	if b.tokens >= cap {
		return 0
	}
	return time.Duration((cap - b.tokens) / b.rate * float64(time.Second))
}

// Limiter 三层字节令牌桶(并发安全;零值不可用,以 New 构造)。
type Limiter struct {
	mu          sync.Mutex
	streamRate  float64 // 档位速率(字节/秒,bigRate=不限)
	userRate    float64
	streamBurst float64 // 各档突发上限(统一 burst 参数展开)
	userBurst   float64
	nodeBurst   float64
	streams     map[string]*bucket // L1:streamKey → 桶
	users       map[string]*bucket // L2:userKey → 桶
	node        *bucket            // L3:全节点单桶
	lastGC      time.Time          // 上次惰性清理时刻
}

// New 构造三层限速器:perStream/perUser/perNode 为各档速率(字节/秒,<=0=该档
// 不限);burst 为统一突发上限(字节),<=0 时取各档自身速率值。
func New(perStream, perUser, perNode int64, burst int64) *Limiter {
	// 各档速率与上限:burst>0 统一覆盖;burst<=0 默认=该档速率。
	sb, ub, nb := float64(perStream), float64(perUser), float64(perNode)
	if perStream <= 0 {
		sb = bigRate
	}
	if perUser <= 0 {
		ub = bigRate
	}
	if perNode <= 0 {
		nb = bigRate
	}
	bs, bu, bn := sb, ub, nb
	if burst > 0 {
		bs, bu, bn = float64(burst), float64(burst), float64(burst)
	}
	return &Limiter{
		streamRate: sb, userRate: ub,
		streamBurst: bs, userBurst: bu, nodeBurst: bn,
		streams: map[string]*bucket{}, users: map[string]*bucket{},
		node: &bucket{rate: nb, burst: bn, tokens: bn, last: time.Now()},
	}
}

// get 取/建桶表里的键桶(新桶满令牌起步;调用方持锁)。
func get(m map[string]*bucket, key string, rate, burst float64, now time.Time) *bucket {
	if b, ok := m[key]; ok {
		return b
	}
	b := &bucket{rate: rate, burst: burst, tokens: burst, last: now}
	m[key] = b
	return b
}

// idleTTL 桶闲置多久后可被惰性清理(此时必已回满,删除不改变可观测语义)。
const idleTTL = 2 * time.Minute

// gcInterval 惰性清理的最小间隔(在 Wait 路径顺带执行,不另起 goroutine)。
const gcInterval = time.Minute

// Wait 申请 n 字节配额:三层(L1 streamKey / L2 userKey / L3 节点)都够扣则
// 立扣返回 nil;否则按最早补给时刻阻塞等待后续取重试,扣满三层才返回。
// ctx 取消/超时则返回 ctx.Err() 且不扣减任何令牌。n<=0 视为无需配额直接放行。
func (l *Limiter) Wait(ctx context.Context, streamKey, userKey string, n int64) error {
	if n <= 0 {
		return nil
	}
	want := float64(n)
	for {
		// 快路径闸前先验 ctx:取消则不扣减(整形不可丢字节,但等待方已撤)。
		if err := ctx.Err(); err != nil {
			return err
		}
		l.mu.Lock()
		now := time.Now()
		sb := get(l.streams, streamKey, l.streamRate, l.streamBurst, now)
		ub := get(l.users, userKey, l.userRate, l.userBurst, now)
		wait := sb.need(want, now)
		if d := ub.need(want, now); d > wait {
			wait = d
		}
		if d := l.node.need(want, now); d > wait {
			wait = d
		}
		if wait == 0 {
			// 三层同时够:立扣(need 已回填,last 刷新到 now)。
			sb.tokens -= want
			ub.tokens -= want
			l.node.tokens -= want
			l.maybeGC(now)
			l.mu.Unlock()
			return nil
		}
		l.maybeGC(now)
		l.mu.Unlock()
		// 按最早补给时刻阻塞;醒来重算(可能被别的流先扣,循环收敛)。
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// maybeGC 惰性清理闲置桶:每 gcInterval 至多跑一次,删 last 早于 now-idleTTL
// 的键(该桶此刻已满额,删除仅回收 map 空间)。调用方持锁。
func (l *Limiter) maybeGC(now time.Time) {
	if now.Sub(l.lastGC) < gcInterval {
		return
	}
	l.lastGC = now
	cutoff := now.Add(-idleTTL)
	for k, b := range l.streams {
		if b.last.Before(cutoff) {
			delete(l.streams, k)
		}
	}
	for k, b := range l.users {
		if b.last.Before(cutoff) {
			delete(l.users, k)
		}
	}
}
