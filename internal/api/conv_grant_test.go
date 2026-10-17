// conv_grant_test.go:服务分享到会话(grants.principal='conv:<conv_id>')的
// STREAM_OPEN 回归。语义:conv 授权行本身持久不变,成员资格在判定时动态求值——
//   - 群成员经 conv 分享可用(即便非属主、无直授);
//   - 非成员即便授权行在也拒(不 ACK,回掩码错误码);
//   - 退群后同一条授权行立即失效,重新入群立即恢复(无需改授权行)。
package api

import (
	"testing"

	"imtree/internal/frame"
)

// TestStreamOpenConvGrantDynamicMembership 覆盖 conv 分享的放行/拒绝/退群/再入群。
func TestStreamOpenConvGrantDynamicMembership(t *testing.T) {
	srv := newStreamServer()
	srv.auth = roleAuth{} // "u1*"→u1、"u2*"→u2、其余→u9(见 api_authz_test.go)

	// u9:服务属主/提供方;u1:会话 c1 成员;u2:非成员(见 roleAuth)。
	prov := login(t, srv, 1, "u9-prov")
	member := login(t, srv, 2, "u1-cli")
	outsider := login(t, srv, 3, "u2-cli")
	svc := "u9:shared"
	svcReg(t, prov, 10, "u9-node", svc)

	st := srv.store.(*stubStore)
	st.mu.Lock()
	st.members["c1"] = []string{"u1"} // c1 当前成员:仅 u1
	// conv 型授权行:resource|perm → 会话 id(等价生产 grants.principal='conv:c1')。
	st.convGrants["svc:"+svc+"|svc:connect"] = "c1"
	st.mu.Unlock()

	// ① 非成员:授权行指向会话 c1,但 u2 不在群 → 拒(非 ACK)。
	outsider.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 20, frame.StreamOpenPayload{
		StreamID: strPtr("s-conv-neg"), ServiceID: &svc,
	}))
	if f := outsider.next(t); f.Type == frame.TypeAck {
		t.Fatal("非会话成员不应经 conv 分享打开服务流(越权放行)")
	}

	// ② 成员:ACK + 提供方收透传 STREAM_OPEN。
	openStream(t, member, prov, "s-conv-1", svc, 21)

	// ③ 退群:同一条 conv 授权行不变,成员资格判定即时失效 → 拒。
	st.mu.Lock()
	st.members["c1"] = nil
	st.mu.Unlock()
	member.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 22, frame.StreamOpenPayload{
		StreamID: strPtr("s-conv-2"), ServiceID: &svc,
	}))
	if f := member.next(t); f.Type == frame.TypeAck {
		t.Fatal("退群后 conv 分享不应再放行(成员资格应动态失效)")
	}

	// ④ 重新入群:同一授权行立即恢复生效(入群即生效,无需改行)。
	st.mu.Lock()
	st.members["c1"] = []string{"u1"}
	st.mu.Unlock()
	openStream(t, member, prov, "s-conv-3", svc, 23)
}

// strPtr 取字符串地址(帧载荷字段为 *string)。
func strPtr(s string) *string { return &s }
