// bwlimit_test.go:三层字节令牌桶(Q15)——突发/整形、取消不挂、并发总帽。
package bwlimit

import (
	"context"
	"sync"
	"testing"
	"time"
)

// TestBurstThenShape:突发放行后按速率整形(时间容差放宽防 flake)。
func TestBurstThenShape(t *testing.T) {
	l := New(1000, 1000, 1000, 1000) // 1KB/s,突发 1KB
	start := time.Now()
	if err := l.Wait(context.Background(), "s1", "u1", 800); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("突发内应立放,耗时 %v", d)
	}
	// 剩余 200B,再要 600B → 需等 ~400ms 补给
	start = time.Now()
	if err := l.Wait(context.Background(), "s1", "u1", 600); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Fatalf("应被整形 ≥200ms,实际 %v", d)
	}
}

// TestCtxCancel:阻塞等待中取消立即退出且不挂死。
// 注:n>burst 按债务放行(防活锁,见 need 注释)——故先掏空桶再造等待。
func TestCtxCancel(t *testing.T) {
	l := New(1, 1, 1, 1) // 1B/s:掏空后任何等待都近乎永久
	if err := l.Wait(context.Background(), "s1", "u1", 1); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := l.Wait(ctx, "s1", "u1", 1)
	if err == nil {
		t.Fatal("应随 ctx 取消返回错误")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("取消后应速退,实际 %v", d)
	}
}

// TestConcurrentCap:并发多流总量不破速率帽(粗断言)。
func TestConcurrentCap(t *testing.T) {
	l := New(10000, 10000, 10000, 10000) // 10KB/s,突发 10KB
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			key := string(rune('a' + i%5))
			if err := l.Wait(context.Background(), key, "u1", 1000); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	// 20KB 总量,10KB 突发 + 10KB/s → 至少 ~1s;粗断言 ≥0.5s
	if d := time.Since(start); d < 500*time.Millisecond {
		t.Fatalf("并发总帽未生效,20KB 只花 %v", d)
	}
}

// TestDefaultQ15:默认档位形态(Q15:1MB/s 单流、2MB/s 用户、节点档可配)。
func TestDefaultQ15(t *testing.T) {
	ps, pu, pn := DefaultQ15()
	if ps != 1<<20 || pu != 2<<20 {
		t.Fatalf("单流/用户档应 1MB/s、2MB/s,得到 %d/%d", ps, pu)
	}
	if pn < pu {
		t.Fatalf("节点档不应低于用户档,得到 %d", pn)
	}
}
