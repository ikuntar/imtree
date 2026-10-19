// ratelimit_test.go:限速横切接线小测试(SetLimiter 注入后超配额 → ERR_RATE_LIMITED)。
package api

import (
	"testing"
	"time"

	"imtree/internal/audit"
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

// TestLoginRateLimit:KindLogin 超配额的 AUTH 直接拒(同 device 键)。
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

// TestLoginRateLimitByIP 验证 M-2:同一远端 IP、换 device_id 连登录仍被 429。
// 只按 device_id 计时的话攻击者换 id 即可无限重试,这里断言 IP 主键生效。
func TestLoginRateLimitByIP(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	srv.SetLimiter(ratelimit.New(map[string]ratelimit.Rule{
		ratelimit.KindLogin: {Cap: 1, Per: 1, Period: time.Hour},
	}))
	// 第一次登录:IP 192.0.2.7 + device d1,各自桶消耗 1(容量 1 → 均空)。
	c1, s1 := newConnPair()
	side1 := startOn(t, srv, c1, &ipConn{memConn: s1, ip: "192.0.2.7"})
	side1.send(t, authFrame(1, "d1"))
	if f := side1.next(t); f.Type != frame.TypeAuthOK {
		t.Fatalf("首次登录应 AUTH_OK,实际 0x%02X", f.Type)
	}
	// 同 IP、换 device_id(d2):IP 桶已空,必须 429——证明不能靠换设备绕过。
	c2, s2 := newConnPair()
	side2 := startOn(t, srv, c2, &ipConn{memConn: s2, ip: "192.0.2.7"})
	side2.send(t, authFrame(2, "d2"))
	code, rid := side2.nextErr(t)
	if code != ErrRateLimitedCode {
		t.Fatalf("同 IP 换 device_id 应仍 ERR_RATE_LIMITED,得到 %s", code)
	}
	if rid != 2 {
		t.Fatalf("rid 应对齐 2,得到 %d", rid)
	}
}

// TestLoginAuditActorSchema 验证 M-9:登录成功审计 actor 统一为 user:<uid>。
func TestLoginAuditActorSchema(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	mem := &memAudit{}
	lg, err := audit.New(mem)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetAudit(lg)
	c, s := newConnPair()
	side := startOn(t, srv, c, &ipConn{memConn: s, ip: "198.51.100.9"})
	side.send(t, authFrame(1, "d1"))
	if f := side.next(t); f.Type != frame.TypeAuthOK {
		t.Fatalf("登录应 AUTH_OK,实际 0x%02X", f.Type)
	}
	row, ok := mem.find(ActionLoginOk, "user")
	if !ok {
		t.Fatal("登录成功应落 login_ok 审计")
	}
	if row.Actor != "user:u1" {
		t.Fatalf("审计 actor 应为 user:u1(schema 语义),实际 %q", row.Actor)
	}
}
