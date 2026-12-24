// lanrelay_test.go:云端 LAN 转发票据与 LAN_AUTH_REQ 核验的核心回归(§6.4)。
// 复用 api_test.go/stream_test.go 的帧泵、stubAuth/stubStore/login,以及
// svcreg_security_test.go 的 startNodeSide(带 NodeCN 的节点口假连接)。
package api

import (
	"testing"
	"time"

	"imtree/internal/audit"
	"imtree/internal/frame"
	"imtree/internal/services"
)

// ---------------------------------------------------------------- 测试辅助

// ackDetail 断言 frame 是 ACK 并解出 detail map。
func ackDetail(t *testing.T, f *frame.Frame) map[string]any {
	t.Helper()
	if f.Type != frame.TypeAck {
		t.Fatalf("期望 ACK,实际 0x%02X 载荷 %s", f.Type, f.Payload)
	}
	var p frame.AckPayload
	if err := f.DecodeJSON(&p); err != nil {
		t.Fatalf("解码 ACK: %v", err)
	}
	if p.Detail == nil {
		t.Fatal("ACK.detail 为空")
	}
	return p.Detail
}

// detailInt64 从 detail map 取整数(JSON 解码后通常是 float64)。
func detailInt64(t *testing.T, m map[string]any, key string) int64 {
	t.Helper()
	v, ok := m[key]
	if !ok {
		t.Fatalf("ACK.detail 缺字段 %s: %v", key, m)
	}
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	default:
		t.Fatalf("ACK.detail.%s 类型非数值: %T(%v)", key, v, v)
		return 0
	}
}

// regLanSvcs 发 SVC_REG(可带 LanRelay 通告)并断言 ACK。
func regLanSvcs(t *testing.T, prov *side, rid uint32, nodeID, lanRelay string, svcs []frame.SvcEntry) {
	t.Helper()
	n := nodeID
	prov.send(t, frame.MustJSONFrame(frame.TypeSvcReg, rid, frame.SvcRegPayload{
		NodeID: &n, LanRelay: lanRelay, Services: svcs,
	}))
	f := prov.next(t)
	if f.Type != frame.TypeAck || f.RID != rid {
		t.Fatalf("SVC_REG 应 ACK(rid=%d),实际 0x%02X rid=%d 载荷 %s", rid, f.Type, f.RID, f.Payload)
	}
}

// openLanRelay 发 STREAM_OPEN(len 含 lan_relay)并返回 ACK.detail。
func openLanRelay(t *testing.T, cli *side, rid uint32, sid, svcID string, lanRelay bool) map[string]any {
	t.Helper()
	cli.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, rid, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svcID, LanRelay: lanRelay,
	}))
	return ackDetail(t, cli.next(t))
}

// loginNodeCert 走真实 node_cert AUTH(带 mTLS CN 的节点口会话),返回已鉴权 side。
func loginNodeCert(t *testing.T, srv *Server, cn string, rid uint32) *side {
	t.Helper()
	s := startNodeSide(t, srv, cn)
	pv, method, dev := 1, "node_cert", "node:"+cn
	s.send(t, frame.MustJSONFrame(frame.TypeAuth, rid, frame.AuthPayload{
		ProtoVersion: &pv, Method: &method, DeviceID: &dev,
	}))
	f := s.next(t)
	if f.Type != frame.TypeAuthOK || f.RID != rid {
		t.Fatalf("node_cert AUTH 应成功(rid=%d),实际 0x%02X rid=%d 载荷 %s", rid, f.Type, f.RID, f.Payload)
	}
	return s
}

// sendLanAuthReq 发 LAN_AUTH_REQ 并解出 LAN_AUTH_RESP。
func sendLanAuthReq(t *testing.T, s *side, rid uint32, ticket string) frame.LanAuthRespPayload {
	t.Helper()
	s.send(t, frame.MustJSONFrame(frame.TypeLanAuthReq, rid, frame.LanAuthReqPayload{Ticket: &ticket}))
	f := s.next(t)
	if f.Type != frame.TypeLanAuthResp || f.RID != rid {
		t.Fatalf("期望 LAN_AUTH_RESP(rid=%d),实际 0x%02X rid=%d 载荷 %s", rid, f.Type, f.RID, f.Payload)
	}
	var p frame.LanAuthRespPayload
	if err := f.DecodeJSON(&p); err != nil {
		t.Fatalf("解码 LAN_AUTH_RESP: %v", err)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("LAN_AUTH_RESP Validate: %v", err)
	}
	return p
}

// lanDeviceAuth 按 device_id 分用户:dp→user:u1(服务属主)、dc→user:u2(客户端)。
type lanDeviceAuth struct{}

func (lanDeviceAuth) Authenticate(_ string, p *frame.AuthPayload) (*AuthenticateResult, error) {
	uid := "u2"
	if p.DeviceID != nil && *p.DeviceID == "dp" {
		uid = "u1"
	}
	return &AuthenticateResult{
		AuthResult: AuthResult{
			UserID:       "user:" + uid,
			SessionID:    "sess-" + *p.DeviceID,
			ExpiresAt:    time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			DevicePubkey: "devpub-" + *p.DeviceID,
		},
		OK: &frame.AuthOKPayload{},
	}, nil
}

// ---------------------------------------------------------------- 用例

// ① 带 relay 的服务 + lan_relay=true:ACK transport=lan_relay,含 ticket/relay_addr/
// expires_at;不占并发槽、不 bind stream、不向提供方发 STREAM_OPEN;服务条目的
// node.relay 由 SVC_REG.lan_relay 写入(含 Node nil 条目)。
func TestStreamOpenLanRelayIssuesTicket(t *testing.T) {
	srv := newStreamServer()
	mem := &memAudit{}
	lg, err := audit.New(mem)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetAudit(lg)

	prov := login(t, srv, 1, "dp")
	cli := login(t, srv, 2, "dc")
	svcID, nodeID, relay := "node:echo", "n1", "192.168.1.5:9443"
	regLanSvcs(t, prov, 10, nodeID, relay, []frame.SvcEntry{
		{ID: svcID, Proto: "tcp"}, // Node nil → 应被创建并写入 relay
		{ID: "node:web", Proto: "tcp", Node: map[string]any{"addr": "10.0.0.2:80"}},
	})

	ent, ok := srv.services.Lookup(svcID)
	if !ok {
		t.Fatal("服务应已注册")
	}
	if got, _ := ent.Node["relay"].(string); got != relay {
		t.Fatalf("node.relay 应=%q,实际 %v", relay, ent.Node["relay"])
	}
	ent2, ok := srv.services.Lookup("node:web")
	if !ok {
		t.Fatal("node:web 应已注册")
	}
	if got, _ := ent2.Node["relay"].(string); got != relay {
		t.Fatalf("node:web relay 应=%q,实际 %v", relay, ent2.Node["relay"])
	}
	if got, _ := ent2.Node["addr"].(string); got != "10.0.0.2:80" {
		t.Fatalf("既有 Node 字段被破坏: %v", ent2.Node)
	}

	detail := openLanRelay(t, cli, 20, "s1", svcID, true)
	if detail["service_id"] != svcID || detail["transport"] != "lan_relay" ||
		detail["node_id"] != nodeID || detail["relay_addr"] != relay {
		t.Fatalf("ACK.detail 字段不符: %v", detail)
	}
	ticket, _ := detail["ticket"].(string)
	if len(ticket) != 43 { // 32B base64.RawURLEncoding
		t.Fatalf("ticket 应为 32B base64url 裸串(43 字符),实际长度 %d", len(ticket))
	}
	exp := detailInt64(t, detail, "expires_at")
	now := time.Now()
	if exp <= now.UnixMilli() || exp > now.Add(lanTicketTTL+2*time.Second).UnixMilli() {
		t.Fatalf("expires_at 应为未来 15s 左右(unix ms),实际 %d (now=%d)", exp, now.UnixMilli())
	}

	// 不向提供方转发 STREAM_OPEN(窗口内无帧),不 bind stream,不占并发槽。
	prov.expectNone(t, 200*time.Millisecond)
	if _, ok := srv.streams.binding("s1"); ok {
		t.Fatal("LAN 转发不应绑定云端 stream")
	}
	if n := srv.streams.inflightOf("u1"); n != 0 {
		t.Fatalf("LAN 转发不应占用并发槽,实际 in-flight=%d", n)
	}

	// 审计:ActionLanRelay, actor=user:<uid>, target=服务 id, detail=issue, security=true。
	row, ok := mem.find(audit.ActionLanRelay, svcID)
	if !ok {
		t.Fatal("应记 lan_relay 审计事件")
	}
	if row.Actor != "user:u1" || row.Detail != "issue" || !row.IsSecurity {
		t.Fatalf("审计字段不符: %+v", row)
	}
}

// ② 无 relay / lan_relay=false / UDP / relay 形状非法:均照旧走云端 relay,
// 提供方收到 STREAM_OPEN。
func TestStreamOpenLanRelayFallbackRelay(t *testing.T) {
	t.Run("无 relay 通告", func(t *testing.T) {
		srv := newStreamServer()
		prov := login(t, srv, 1, "dp")
		cli := login(t, srv, 2, "dc")
		svcID := "node:echo"
		svcReg(t, prov, 10, "n1", svcID)
		detail := openLanRelay(t, cli, 20, "s1", svcID, true)
		if detail["transport"] != "relay" {
			t.Fatalf("无 relay 应走 relay,实际 %v", detail["transport"])
		}
		if _, has := detail["ticket"]; has {
			t.Fatal("relay 形态不应带 ticket")
		}
		if f := prov.next(t); f.Type != frame.TypeStreamOpen {
			t.Fatalf("提供方应收透传 STREAM_OPEN,实际 0x%02X", f.Type)
		}
	})

	t.Run("lan_relay=false", func(t *testing.T) {
		srv := newStreamServer()
		prov := login(t, srv, 1, "dp")
		cli := login(t, srv, 2, "dc")
		svcID := "node:echo"
		regLanSvcs(t, prov, 10, "n1", "192.168.1.5:9443", []frame.SvcEntry{{ID: svcID, Proto: "tcp"}})
		detail := openLanRelay(t, cli, 20, "s1", svcID, false)
		if detail["transport"] != "relay" {
			t.Fatalf("lan_relay=false 应走 relay,实际 %v", detail["transport"])
		}
		if f := prov.next(t); f.Type != frame.TypeStreamOpen {
			t.Fatalf("提供方应收透传 STREAM_OPEN,实际 0x%02X", f.Type)
		}
	})

	t.Run("UDP 服务", func(t *testing.T) {
		srv := newStreamServer()
		prov := login(t, srv, 1, "dp")
		cli := login(t, srv, 2, "dc")
		svcID := "node:dns"
		regLanSvcs(t, prov, 10, "n1", "192.168.1.5:9443", []frame.SvcEntry{{ID: svcID, Proto: "udp"}})
		detail := openLanRelay(t, cli, 20, "s1", svcID, true)
		if detail["transport"] != "relay" {
			t.Fatalf("UDP 服务应走 relay,实际 %v", detail["transport"])
		}
		if f := prov.next(t); f.Type != frame.TypeStreamOpen {
			t.Fatalf("提供方应收透传 STREAM_OPEN,实际 0x%02X", f.Type)
		}
	})

	t.Run("relay 形状非法", func(t *testing.T) {
		srv := newStreamServer()
		prov := login(t, srv, 1, "dp")
		cli := login(t, srv, 2, "dc")
		svcID := "node:echo"
		regLanSvcs(t, prov, 10, "n1", "not-a-hostport", []frame.SvcEntry{{ID: svcID, Proto: "tcp"}})
		detail := openLanRelay(t, cli, 20, "s1", svcID, true)
		if detail["transport"] != "relay" {
			t.Fatalf("relay 非 host:port 应回落 relay,实际 %v", detail["transport"])
		}
		if f := prov.next(t); f.Type != frame.TypeStreamOpen {
			t.Fatalf("提供方应收透传 STREAM_OPEN,实际 0x%02X", f.Type)
		}
	})
}

// ③ 票据一次性:错节点不消耗正确票据、正确节点首次成功、重放失败;过期票据失败;
// 非节点证书会话不能核验且不消费票据。
func TestLanAuthTicketLifecycle(t *testing.T) {
	srv := newStreamServer()
	prov := login(t, srv, 1, "dp")
	cli := login(t, srv, 2, "dc")
	svcID := "node:echo"
	regLanSvcs(t, prov, 10, "n1", "192.168.1.5:9443", []frame.SvcEntry{{ID: svcID, Proto: "tcp"}})

	d1 := openLanRelay(t, cli, 20, "s1", svcID, true)
	ticket1, _ := d1["ticket"].(string)
	if ticket1 == "" {
		t.Fatal("未签发票据")
	}

	// 非节点证书会话不能核验,且不消费票据(随后正确节点仍可用)。
	nonNode := sendLanAuthReq(t, cli, 40, ticket1)
	if nonNode.OK == nil || *nonNode.OK {
		t.Fatalf("非节点证书会话应失败: %+v", nonNode)
	}
	if nonNode.Code != ErrScopeDenied {
		t.Fatalf("非节点会话 code 应 %s,实际 %q", ErrScopeDenied, nonNode.Code)
	}

	// 错节点尝试:失败且不得消耗正确票据。
	wrong := loginNodeCert(t, srv, "n2", 1)
	if resp := sendLanAuthReq(t, wrong, 10, ticket1); resp.OK == nil || *resp.OK {
		t.Fatalf("错节点核验应失败: %+v", resp)
	}
	// 正确节点首次:成功并带 service_id。
	right := loginNodeCert(t, srv, "n1", 1)
	okResp := sendLanAuthReq(t, right, 30, ticket1)
	if okResp.OK == nil || !*okResp.OK || okResp.ServiceID != svcID {
		t.Fatalf("正确节点首次核验应成功且带 service_id=%s: %+v", svcID, okResp)
	}
	// 重放同一票据:一次性已消费 → 失败。
	replay := sendLanAuthReq(t, right, 31, ticket1)
	if replay.OK == nil || *replay.OK || replay.Code == "" {
		t.Fatalf("票据重放应失败并带 code: %+v", replay)
	}

	// 过期票据直接消费失败(可控时钟推进,避免测试等 15s)。
	d2 := openLanRelay(t, cli, 21, "s2", svcID, true)
	ticket2, _ := d2["ticket"].(string)
	if ticket2 == "" {
		t.Fatal("未签发第 2 张票据")
	}
	if _, ok := srv.consumeLanTicket(ticket2, "n1", time.Now().Add(lanTicketTTL+time.Second)); ok {
		t.Fatal("过期票据不应通过核验")
	}
}

// ④ handleLanAuthReq 重新 canConnect:票据签发后撤掉授权 → 核验失败;恢复授权后
// 新票据核验成功并带 service_id;服务被摘除后核验失败。
func TestLanAuthRechecksCanConnect(t *testing.T) {
	st := newStubStore()
	srv := NewServer(st, lanDeviceAuth{})
	srv.SetServices(services.NewRegistry())
	srv.SetStreams(NewStreamRouter())

	prov := login(t, srv, 1, "dp") // user:u1 属主
	cli := login(t, srv, 2, "dc")  // user:u2 非属主(靠 grant 放行)
	svcID := "node:echo"
	grantKey := "user:u2|svc:" + svcID + "|svc:connect"
	st.mu.Lock()
	st.grants[grantKey] = true
	st.mu.Unlock()
	regLanSvcs(t, prov, 10, "n1", "192.168.1.5:9443", []frame.SvcEntry{{ID: svcID, Proto: "tcp"}})

	node := loginNodeCert(t, srv, "n1", 1)
	d1 := openLanRelay(t, cli, 20, "s1", svcID, true)
	ticket1, _ := d1["ticket"].(string)
	if ticket1 == "" {
		t.Fatal("未签发第 1 张票据")
	}

	// 签发后撤销授权:核验时必须重新 canConnect → 拒。
	st.mu.Lock()
	delete(st.grants, grantKey)
	st.mu.Unlock()
	denied := sendLanAuthReq(t, node, 30, ticket1)
	if denied.OK == nil || *denied.OK || denied.Code != ErrScopeDenied {
		t.Fatalf("撤授权后核验应失败(%s): %+v", ErrScopeDenied, denied)
	}

	// 恢复授权后重新签票据:成功且带 service_id。
	st.mu.Lock()
	st.grants[grantKey] = true
	st.mu.Unlock()
	d2 := openLanRelay(t, cli, 21, "s2", svcID, true)
	ticket2, _ := d2["ticket"].(string)
	if ticket2 == "" {
		t.Fatal("未签发第 2 张票据")
	}
	okResp := sendLanAuthReq(t, node, 31, ticket2)
	if okResp.OK == nil || !*okResp.OK || okResp.ServiceID != svcID {
		t.Fatalf("重查 canConnect 成功后应带 service_id=%s: %+v", svcID, okResp)
	}

	// 服务被摘除后再核验:重新 Lookup 失败 → ok=false + ERR_SVC_NOT_FOUND。
	d3 := openLanRelay(t, cli, 22, "s3", svcID, true)
	ticket3, _ := d3["ticket"].(string)
	if ticket3 == "" {
		t.Fatal("未签发第 3 张票据")
	}
	srv.services.Unregister("n1")
	gone := sendLanAuthReq(t, node, 32, ticket3)
	if gone.OK == nil || *gone.OK || gone.Code != ErrSvcNotFoundCode {
		t.Fatalf("服务不存在应失败(%s): %+v", ErrSvcNotFoundCode, gone)
	}
}
