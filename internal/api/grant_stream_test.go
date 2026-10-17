// grant_stream_test.go:STREAM_OPEN 显式授权放行路径(拍板1:属主恒可连,
// 非属主需显式授权;grant 命中=放行,撤销/过期=拒)。
package api

import (
	"testing"

	"imtree/internal/frame"
)

// TestStreamOpenGrantCnfBindsDevice:grant 带 cnf 设备绑定时,仅绑定设备放行;
// 同用户的其他设备(不同会话设备公钥)一律拒(cnf 语义,§6)。
func TestStreamOpenGrantCnfBindsDevice(t *testing.T) {
	srv := newPocServer()
	prov := login(t, srv, 1, "a-prov")
	svcReg(t, prov, 10, "alice-node", "alice:private")
	bound := login(t, srv, 2, "b-cli")   // 桩设备公钥 devpub-b-cli
	other := login(t, srv, 3, "b-other") // 同用户 bob,不同设备公钥

	st := srv.store.(*stubStore)
	st.mu.Lock()
	st.grantCnf["bob|svc:alice:private|svc:connect"] = "devpub-b-cli"
	st.mu.Unlock()

	open := func(s *side, sid string, rid uint32) *frame.Frame {
		svc := "alice:private"
		s.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, rid, frame.StreamOpenPayload{
			StreamID: &sid, ServiceID: &svc,
		}))
		return s.next(t)
	}
	// ① 非绑定设备:拒(不 ACK,回 ERR_SVC_NOT_FOUND 掩码,不泄露存在性)。
	if f := open(other, "s-cnf-1", 30); f.Type == frame.TypeAck {
		t.Fatal("非绑定设备的 STREAM_OPEN 不应 ACK(cnf 绑定未命中)")
	}
	// ② 绑定设备:放行(ACK+绑定)。
	if f := open(bound, "s-cnf-2", 31); f.Type != frame.TypeAck {
		t.Fatalf("绑定设备的 STREAM_OPEN 应 ACK,实际 0x%02X", f.Type)
	}
}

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
