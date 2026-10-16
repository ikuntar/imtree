// grant_stream_test.go:STREAM_OPEN 显式授权放行路径(拍板1:属主恒可连,
// 非属主需显式授权;grant 命中=放行,撤销/过期=拒)。
package api

import (
	"testing"

	"imtree/internal/frame"
)

// TestStreamOpenGrantAllowsNonOwner:bob 无 grant 拒;有 grant 放行;
// grant 撤销(桩置 false)后再拒。
func TestStreamOpenGrantAllowsNonOwner(t *testing.T) {
	srv := newPocServer()
	prov := login(t, srv, 1, "a-prov")
	svcReg(t, prov, 10, "alice-node", "alice:private")
	bob := login(t, srv, 2, "b-cli")

	st := srv.store.(*stubStore)
	sid, svc := "s-g1", "alice:private"
	open := func(rid uint32) {
		bob.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, rid, frame.StreamOpenPayload{
			StreamID: &sid, ServiceID: &svc,
		}))
	}
	// ① 无 grant:拒(非 ACK,无绑定)。
	open(20)
	if f := bob.next(t); f.Type == frame.TypeAck {
		t.Fatal("无 grant 的非属主 STREAM_OPEN 不应 ACK")
	}
	// ② 有 grant:ACK+绑定。
	st.grants["bob|svc:alice:private|svc:connect"] = true
	sid = "s-g2"
	open(21)
	if f := bob.next(t); f.Type != frame.TypeAck {
		t.Fatalf("持 grant 应 ACK,实际 0x%02X", f.Type)
	}
	// ③ 撤销后:拒。
	delete(st.grants, "bob|svc:alice:private|svc:connect")
	sid = "s-g3"
	open(22)
	if f := bob.next(t); f.Type == frame.TypeAck {
		t.Fatal("grant 撤销后不应再 ACK")
	}
}
