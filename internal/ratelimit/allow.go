package ratelimit

import (
	"math"
	"time"
)

// Allow 尝试消费一个令牌。ok=false 表示限流命中,afterMs 为退避建议毫秒数
// (§7 ERR_RATE_LIMITED 的 after_ms:调用方等待后重试,retryable)。
// 判定顺序:冷却窗口优先 -> 连续补充令牌 -> 桶空则回退避。
// 未知 kind 不拦截(返回 true),由上层保证词表收敛;严格校验可用 RuleOf。
// 注意:Allow 只回答"是否放行";失败计数走 ReportFailure,成功清零走 ReportSuccess。
func (l *Limiter) Allow(kind string, key string) (ok bool, afterMs int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, exists := l.rules[kind]
	if !exists {
		return true, 0
	}
	now := l.now()
	ck := compositeKey(kind, key)
	b, okB := l.buckets[ck]
	if !okB {
		b = &bucket{tokens: r.Cap, last: now}
		l.buckets[ck] = b
	}
	// 1) 冷却窗口:直接拒绝,afterMs = 冷却剩余时间。
	if now.Before(b.coolEnd) {
		return false, msUntil(b.coolEnd, now)
	}
	// 2) 连续补充:tokens += rate*dt,封顶 Cap(令牌桶标准语义)。
	if dt := now.Sub(b.last); dt > 0 {
		b.tokens = math.Min(r.Cap, b.tokens+r.ratePerSec()*dt.Seconds())
		b.last = now
	}
	// 3) 桶空拒绝:退避 = 攒够 1 个令牌所需时间(不足 1ms 按 1ms 给)。
	if b.tokens < 1 {
		if rate := r.ratePerSec(); rate > 0 {
			wait := time.Duration(float64(time.Second) * (1 - b.tokens) / rate)
			if wait < time.Millisecond {
				wait = time.Millisecond
			}
			return false, wait.Milliseconds()
		}
		// 速率被配成 0(不补充):保守退避一个周期。
		return false, r.Period.Milliseconds()
	}
	b.tokens--
	return true, 0
}

// ReportFailure 记录一次业务失败(如登录密码错误),仅对配置了 MaxFails 的
// kind 生效(典型:login)。连续失败达阈值 -> 进入 CoolDown 冷却并清零计数,
// 返回 true 表示本次触发冷却。
func (l *Limiter) ReportFailure(kind string, key string) (cooled bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, exists := l.rules[kind]
	if !exists || r.MaxFails <= 0 {
		return false
	}
	now := l.now()
	ck := compositeKey(kind, key)
	b, ok := l.buckets[ck]
	if !ok {
		b = &bucket{tokens: r.Cap, last: now}
		l.buckets[ck] = b
	} else {
		// 记录失败时刷新活跃时间,避免活跃失败计数在到达 MaxFails 前被回收
		b.last = now
	}
	b.strikes++
	if b.strikes >= r.MaxFails {
		b.coolEnd = now.Add(r.CoolDown)
		b.strikes = 0
		return true
	}
	return false
}

// ReportSuccess 清零连续失败计数(不解除已进入的冷却窗口——冷却是对
// 爆破的时间惩罚,与后续单次成功无关,Q10 语义)。
func (l *Limiter) ReportSuccess(kind string, key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b, ok := l.buckets[compositeKey(kind, key)]; ok {
		b.strikes = 0
	}
}

// Recycle 惰性回收:删除空且闲置超时的桶,返回删除个数。
// 上层低频定时调用(如每分钟),防内部 map 随 key 基数无界增长。
func (l *Limiter) Recycle() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var n int
	for ck, b := range l.buckets {
		r, ok := l.rules[kindOf(ck)]
		if !ok || b.expired(now, r) {
			delete(l.buckets, ck)
			n++
		}
	}
	return n
}

// 冷却剩余与退避换算见 msUntil(limiter.go)。
