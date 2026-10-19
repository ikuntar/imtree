// pingpong_test.go:心跳 PONG 回填 nonce/rid 的正式回归(审计 M-4 转正自红色探针)。
package api

import (
	"testing"

	"imtree/internal/frame"
)

// TestPingPongNonceEcho PING(nonce=x, rid=7)→ PONG:载荷回填 nonce=x、帧头 rid=7。
// 根因守卫:0xF0/0xF1 必须在 frame.IsJSONType 白名单内,否则 DecodeJSON 以
// 「非 JSON 帧」拒绝、nonce 永久丢失(PONG 回 {})。
func TestPingPongNonceEcho(t *testing.T) {
	srv := NewServer(newStubStore(), &stubAuth{})
	s := login(t, srv, 1, "d1")

	s.send(t, frame.MustJSONFrame(frame.TypePing, 7, frame.PingPayload{Nonce: "x"}))
	f := s.next(t)
	if f.Type != frame.TypePong {
		t.Fatalf("期望 PONG(0x%02X),实际 0x%02X", frame.TypePong, f.Type)
	}
	if f.RID != 7 {
		t.Fatalf("PONG 应回填 PING 的 rid=7,实际 %d", f.RID)
	}
	var p frame.PongPayload
	if err := f.DecodeJSON(&p); err != nil {
		t.Fatalf("PONG 载荷应可解码: %v(raw=%q)", err, string(f.Payload))
	}
	if p.Nonce != "x" {
		t.Fatalf("PONG nonce 应回填为 x,实际 %q(raw=%q)", p.Nonce, string(f.Payload))
	}
}
