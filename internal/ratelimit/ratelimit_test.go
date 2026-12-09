package ratelimit

import (
	"sync"
	"testing"
	"time"
)

// fakeClock 假时钟:测试推进时间验证补充/冷却/回收。
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestLimiter(rules map[string]Rule) (*Limiter, *fakeClock) {
	fc := &fakeClock{t: time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)}
	l := New(rules)
	l.SetClock(fc.now)
	return l, fc
}

// TestHitLimitAndRefill:限速命中(桶耗尽拒绝)与按速率回补、退避值。
func TestHitLimitAndRefill(t *testing.T) {
	l, fc := newTestLimiter(map[string]Rule{
		KindConn: {Cap: 5, Per: 5, Period: time.Minute},
	})
	// 前 5 次放行(满桶突发)。
	for i := 0; i < 5; i++ {
		if ok, _ := l.Allow(KindConn, "1.2.3.4"); !ok {
			t.Fatalf("第 %d 次应放行", i+1)
		}
	}
	// 第 6 次命中限流,afterMs = 攒 1 个令牌 = 60s/5 = 12000ms。
	ok, after := l.Allow(KindConn, "1.2.3.4")
	if ok || after != 12000 {
		t.Fatalf("期望拒绝+12000ms,得到 ok=%v after=%d", ok, after)
	}
	// 推进 12s:补回 1 个令牌,放行。
	fc.advance(12 * time.Second)
	if ok, _ := l.Allow(KindConn, "1.2.3.4"); !ok {
		t.Fatal("12s 后应补回 1 令牌并放行")
	}
	// 不同 key 独立计数。
	if ok, _ := l.Allow(KindConn, "5.6.7.8"); !ok {
		t.Fatal("不同 IP 应独立桶")
	}
}

// TestBackoffValue:部分令牌耗尽时退避值随剩余令牌线性变化。
func TestBackoffValue(t *testing.T) {
	l, _ := newTestLimiter(map[string]Rule{
		KindMsg: {Cap: 30, Per: 30, Period: time.Minute}, // 2 令牌/秒
	})
	for i := 0; i < 30; i++ {
		l.Allow(KindMsg, "u1")
	}
	ok, after := l.Allow(KindMsg, "u1")
	if ok {
		t.Fatal("30/分钟后应限流")
	}
	if after != 2000 { // 30/分 = 0.5 令牌/秒,攒 1 令牌 = 2000ms
		t.Fatalf("退避期望 2000ms,得到 %d", after)
	}
}

// TestLoginCooldown:连续失败 5 次 -> 冷却 15 分钟;窗口内 Allow 拒绝且
// afterMs=剩余时间;冷却期满恢复;成功清零失败计数。
func TestLoginCooldown(t *testing.T) {
	l, fc := newTestLimiter(DefaultRules())
	ip := "9.9.9.9"
	for i := 0; i < 4; i++ {
		if cooled := l.ReportFailure(KindLogin, ip); cooled {
			t.Fatalf("第 %d 次失败不应触发冷却", i+1)
		}
	}
	// 失败前先成功一次应清零计数:换个 IP 验证清零语义。
	l.ReportFailure(KindLogin, "8.8.8.8")
	l.ReportSuccess(KindLogin, "8.8.8.8")
	if cooled := l.ReportFailure(KindLogin, "8.8.8.8"); cooled {
		t.Fatal("成功清零后单次失败不应触发冷却")
	}
	if cooled := l.ReportFailure(KindLogin, ip); !cooled {
		t.Fatal("第 5 次连续失败应触发冷却")
	}
	// 冷却窗口:Allow 拒绝,afterMs≈15min。
	ok, after := l.Allow(KindLogin, ip)
	if ok || after != 15*60*1000 {
		t.Fatalf("冷却中期望拒绝+900000ms,得到 ok=%v after=%d", ok, after)
	}
	// 窗口过半:afterMs 同步缩短。
	fc.advance(5 * time.Minute)
	if _, after := l.Allow(KindLogin, ip); after != 10*60*1000 {
		t.Fatalf("冷却剩余期望 600000ms,得到 %d", after)
	}
	// 期满恢复。
	fc.advance(10 * time.Minute)
	if ok, _ := l.Allow(KindLogin, ip); !ok {
		t.Fatal("冷却期满应恢复放行")
	}
}

// TestRecycle:闲置超 IdleTTL 的桶(含仍有剩余令牌的桶)被惰性回收;活跃桶与冷却桶不回收。
func TestRecycle(t *testing.T) {
	l, fc := newTestLimiter(map[string]Rule{
		KindMsg:  {Cap: 2, Per: 2, Period: time.Minute, IdleTTL: 10 * time.Minute},
		KindConn: {Cap: 1, Per: 1, Period: time.Minute, MaxFails: 1, CoolDown: time.Hour, IdleTTL: time.Minute},
	})
	l.Allow(KindMsg, "idle")        // tokens=1 >= 1,仍应随 IdleTTL 回收
	l.Allow(KindMsg, "drained")     // tokens=1
	l.Allow(KindMsg, "drained")     // tokens=0
	l.Allow(KindConn, "blocked")    // tokens=0
	l.ReportFailure(KindConn, "b2") // 触发冷却(bucket 创建满桶)
	fc.advance(15 * time.Minute)
	l.Allow(KindMsg, "active") // t=15m 活跃一次
	fc.advance(5 * time.Minute)
	// t=20m:idle/drained/blocked 均闲置 20m > IdleTTL -> 回收;
	// active 仅闲置 5m <= 10m -> 保留;b2 仍在 1h 冷却窗 -> 保留。
	n := l.Recycle()
	if n != 3 {
		t.Fatalf("期望回收 3 个闲置桶(idle/drained/blocked),实际 %d", n)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, exists := l.buckets[compositeKey(KindMsg, "idle")]; exists {
		t.Error("闲置桶(即使 tokens>=1)超过 IdleTTL 后应被回收")
	}
	if _, exists := l.buckets[compositeKey(KindMsg, "drained")]; exists {
		t.Error("闲置空桶超过 IdleTTL 后应被回收")
	}
	if _, exists := l.buckets[compositeKey(KindMsg, "active")]; !exists {
		t.Error("近期活跃的桶不应被回收")
	}
	if _, exists := l.buckets[compositeKey(KindConn, "b2")]; !exists {
		t.Error("冷却中的桶不应被回收")
	}
}

// TestConcurrentSafety:-race 下的并发安全(多 goroutine 同 key/异 key)。
func TestConcurrentSafety(t *testing.T) {
	l := New(DefaultRules()) // 真实时钟
	var wg sync.WaitGroup
	allowed := make([]int64, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				ok, _ := l.Allow(KindMsg, "shared")
				if ok {
					allowed[g]++
				}
				l.ReportFailure(KindMsg, "x")
				l.ReportSuccess(KindMsg, "shared")
				l.Recycle()
			}
		}(g)
	}
	wg.Wait()
	var sum int64
	for _, n := range allowed {
		sum += n
	}
	// Cap=30,400 次请求中放行应 >0 且 <= 30+补充(时间真实流逝极短,近似 30)。
	if sum == 0 || sum > 40 {
		t.Fatalf("并发放行数异常: %d(期望约 30)", sum)
	}
}

// TestUnknownKind:未登记 kind 默认放行(上层保证词表收敛)。
func TestUnknownKind(t *testing.T) {
	l, _ := newTestLimiter(nil)
	if ok, after := l.Allow("bogus", "k"); !ok || after != 0 {
		t.Fatalf("未知 kind 应放行,得到 ok=%v after=%d", ok, after)
	}
	if _, ok := l.RuleOf(KindLogin); !ok {
		t.Fatal("DefaultRules 应含 login")
	}
}
