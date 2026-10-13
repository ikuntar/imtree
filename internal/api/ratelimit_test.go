// ratelimit_test.go:限速横切接线小测试(SetLimiter 注入后超配额 → ERR_RATE_LIMITED)。
package api

import (
	"testing"
	"time"

	"imtree/internal/frame"
	"imtree/internal/ratelimit"
)

// TestMSGRateLimit:KindMsg 超配额的 MSG 应回 ERR_RATE_LIMITED(rid 对齐,§7)。
func TestMSGRateLimit(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	srv.SetLimiter(ratelimit.New(map[string]ratelimit.Rule{
		ratelimit.KindMsg: {Cap: 2, Per: 1, Period: time.Minute}, // 突发仅 2
	}))
	s := login(t, srv, 1, "d1")
	// 前两条放行(MSG_ACK 或任意非 ERR 帧)
	s.send(t, msgFrame(2, "m1", "a"))
	if f := s.next(t); f.Type == frame.TypeErr {
		t.Fatalf("第 1 条不应被限: 0x%02X", f.Type)
	}
	s.send(t, msgFrame(3, "m2", "b"))
	if f := s.next(t); f.Type == frame.TypeErr {
		t.Fatalf("第 2 条不应被限: 0x%02X", f.Type)
	}
	// 第三条超配额
	s.send(t, msgFrame(4, "m3", "c"))
	code, rid := s.nextErr(t)
	if code != "ERR_RATE_LIMITED" {
		t.Fatalf("应 ERR_RATE_LIMITED,得到 %s", code)
	}
	if rid != 4 {
		t.Fatalf("rid 应对齐 4,得到 %d", rid)
	}
}

// TestLoginRateLimit:KindLogin 超配额的 AUTH 直接拒(同 key=同用户名/设备)。
func TestLoginRateLimit(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	srv.SetLimiter(ratelimit.New(map[string]ratelimit.Rule{
		ratelimit.KindLogin: {Cap: 1, Per: 1, Period: time.Hour},
	}))
	// 第一次登录放行
	_ = login(t, srv, 1, "d1")
	// 新连接再登同 key → 限速
	s2 := start(t, srv)
	s2.send(t, authFrame(2, "d1"))
	code, rid := s2.nextErr(t)
	if code != "ERR_RATE_LIMITED" {
		t.Fatalf("应 ERR_RATE_LIMITED,得到 %s", code)
	}
	if rid != 2 {
		t.Fatalf("rid 应对齐 2,得到 %d", rid)
	}
}
