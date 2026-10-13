package ratelimit

import (
	"sync"
	"time"
)

// bucket 是单个 (kind,key) 的运行时状态。
type bucket struct {
	tokens  float64   // 当前令牌数
	last    time.Time // 上次补充时间(补充基准)
	strikes int       // 连续失败次数(成功即清零)
	coolEnd time.Time // 冷却截止时刻(零值 = 未冷却)
}

// expired 判断空桶是否可回收:冷却中、或仍有 >=1 可用令牌,均不回收;
// 否则闲置超过 IdleTTL 即回收。
func (b *bucket) expired(now time.Time, r Rule) bool {
	if now.Before(b.coolEnd) {
		return false
	}
	if b.tokens >= 1 {
		return false
	}
	return now.Sub(b.last) > r.idleTTL()
}

// Limiter 是并发安全的分项限速器:内部 map + 互斥锁 + 惰性回收。
type Limiter struct {
	mu      sync.Mutex
	rules   map[string]Rule    // kind -> 配额(创建后只读)
	buckets map[string]*bucket // 复合键 kind+"\x00"+key -> 桶
	now     func() time.Time   // 可注入时钟(测试用)
}

// New 以给定配额表构造限速器;rules 传 nil 时使用 DefaultRules()。
func New(rules map[string]Rule) *Limiter {
	if rules == nil {
		rules = DefaultRules()
	}
	return &Limiter{
		rules:   rules,
		buckets: make(map[string]*bucket),
		now:     time.Now,
	}
}

// SetClock 注入假时钟(仅测试:推进时间验证退避、冷却窗口与回收)。
func (l *Limiter) SetClock(f func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = f
}

// RuleOf 查询某 kind 的生效配额,供上层展示或做严格校验。
func (l *Limiter) RuleOf(kind string) (Rule, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.rules[kind]
	return r, ok
}

// compositeKey 内部键:\x00 分隔,避免 kind/key 拼接歧义。
func compositeKey(kind, key string) string { return kind + "\x00" + key }

// kindOf 从复合键还原 kind。
func kindOf(ck string) string {
	for i := 0; i < len(ck); i++ {
		if ck[i] == 0 {
			return ck[:i]
		}
	}
	return ck
}

// msUntil 返回 t 相对 now 的剩余毫秒(下限 1ms;t 已过回 0)。
func msUntil(t, now time.Time) int64 {
	d := t.Sub(now)
	if d <= 0 {
		return 0
	}
	if ms := d.Milliseconds(); ms > 0 {
		return ms
	}
	return 1
}
