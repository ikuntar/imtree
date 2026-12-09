// shares_acl_test.go:共享目录 ACL=会话(STREAM_OPEN 第三条放行)+ nodes/shares
// 两表消费 + 两个审计事件(node_register/stream_open)。
package api

import (
	"context"
	"sync"
	"testing"
	"time"

	"imtree/internal/audit"
	"imtree/internal/frame"
)

// memAudit audit.Store 内存桩(断言事件;哈希链细节由 audit 包自测)。
type memAudit struct {
	mu   sync.Mutex
	rows []audit.Row
}

func (m *memAudit) Append(_ context.Context, r audit.Row) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows = append(m.rows, r)
	return nil
}

func (m *memAudit) Latest(_ context.Context) (audit.Row, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.rows) == 0 {
		return audit.Row{}, false, nil
	}
	return m.rows[len(m.rows)-1], true, nil
}

func (m *memAudit) Chain(_ context.Context) ([]audit.ChainRow, error) { return nil, nil }

func (m *memAudit) MarkDeleted(_ context.Context, _ int64, _ bool) error { return nil }

// find 返回首个 action 命中且有 target 命中(空 target 表示不约束)的事件。
func (m *memAudit) find(action, target string) (audit.Row, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.rows {
		if r.Action == action && (target == "" || r.Target == target) {
			return r, true
		}
	}
	return audit.Row{}, false
}

// TestStreamOpenShareACL 非成员对 bind_conv 共享拒;成员过;解除挂载后非成员仍拒。
func TestStreamOpenShareACL(t *testing.T) {
	srv := newPocServer()
	prov := login(t, srv, 1, "a-prov") // alice:服务属主
	svcReg(t, prov, 10, "n1", "node:webdav")
	bob := login(t, srv, 2, "b-cli")

	st := srv.store.(*stubStore)
	// 共享行:挂到 c1(alice/bob 都不是成员)。
	st.shares["n1/webdav"] = ShareInfo{ID: "share:n1:webdav", NodeID: "n1",
		Name: "webdav", Path: "/srv/dav", BindConv: "c1", Online: true}

	sid, svc := "s-acl1", "node:webdav"
	open := func() *frame.Frame {
		bob.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 20, frame.StreamOpenPayload{
			StreamID: &sid, ServiceID: &svc,
		}))
		return bob.next(t)
	}

	// ① 非成员:拒(授权拒绝与「服务不存在」同码,不泄露存在性)。
	if f := open(); f.Type == frame.TypeAck {
		t.Fatal("非成员对 bind_conv 共享不应 ACK")
	}
	// ② 加入 c1(成员)→ 放行。
	st.mu.Lock()
	st.members["c1"] = append(st.members["c1"], "bob")
	st.mu.Unlock()
	sid = "s-acl2"
	if f := open(); f.Type != frame.TypeAck {
		t.Fatalf("bind_conv 会话成员应 ACK,实际 0x%02X", f.Type)
	}
	// ③ 解除挂载(bind_conv 清空)→ ACL 不再成立 → 拒。
	st.mu.Lock()
	sh := st.shares["n1/webdav"]
	sh.BindConv = ""
	st.shares["n1/webdav"] = sh
	st.mu.Unlock()
	sid = "s-acl3"
	if f := open(); f.Type == frame.TypeAck {
		t.Fatal("解除挂载后非属主不应再 ACK")
	}
}

// TestSvcRegPersistsNodeSharesAndAudit SVC_REG → nodes/shares 落库 + node_register
// 审计;节点会话断连 → nodes 置 offline。
func TestSvcRegPersistsNodeSharesAndAudit(t *testing.T) {
	srv := newPocServer()
	mem := &memAudit{}
	lg, err := audit.New(mem)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetAudit(lg)

	prov := login(t, srv, 1, "a-prov")
	st := srv.store.(*stubStore)
	st.mu.Lock()
	st.members["c1"] = append(st.members["c1"], "alice")
	st.mu.Unlock()
	n := "n1"
	prov.send(t, frame.MustJSONFrame(frame.TypeSvcReg, 10, frame.SvcRegPayload{
		NodeID:   &n,
		Services: []frame.SvcEntry{{ID: "node:webdav", Proto: "tcp"}},
		Shares: []frame.SvcShare{
			{Name: "webdav", Path: "/srv/dav", BindConv: "c1"},
			{Name: ""}, // 无名共享:跳过,不落行
		},
	}))
	if f := prov.next(t); f.Type != frame.TypeAck {
		t.Fatalf("SVC_REG 应 ACK,实际 0x%02X", f.Type)
	}
	st.mu.Lock()
	status := st.nodes["n1"]
	decls := append([]ShareDecl(nil), st.nodeShares["n1"]...)
	st.mu.Unlock()
	if status != "up" {
		t.Fatalf("注册后节点应 up,实际 %q", status)
	}
	if len(decls) != 1 || decls[0].Name != "webdav" || decls[0].BindConv != "c1" {
		t.Fatalf("共享目录应落 1 行(无名跳过),实际 %+v", decls)
	}

	row, ok := mem.find(audit.ActionNodeRegister, "node:n1")
	if !ok {
		t.Fatal("应落 node_register 审计")
	}
	if row.Actor != "user:alice" || !row.IsSecurity {
		t.Fatalf("node_register 应 actor=user:alice security=true,实际 %+v", row)
	}

	// 断连清理:节点置 offline(异步读循环退出路径,轮询等待)。
	_ = prov.c.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		st.mu.Lock()
		status = st.nodes["n1"]
		st.mu.Unlock()
		if status == "down" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("断连后节点应 down,实际 %q", status)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestStreamOpenAudit STREAM_OPEN 成功落 stream_open(actor=请求者,target=服务 id)。
func TestStreamOpenAudit(t *testing.T) {
	srv := newPocServer()
	mem := &memAudit{}
	lg, err := audit.New(mem)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetAudit(lg)

	prov := login(t, srv, 1, "a-prov")
	svcReg(t, prov, 10, "n1", "node:echo")
	aliceCli := login(t, srv, 2, "a-cli") // 属主本人可连

	sid, svc := "s-aud", "node:echo"
	aliceCli.send(t, frame.MustJSONFrame(frame.TypeStreamOpen, 30, frame.StreamOpenPayload{
		StreamID: &sid, ServiceID: &svc,
	}))
	if f := aliceCli.next(t); f.Type != frame.TypeAck {
		t.Fatalf("属主应 ACK,实际 0x%02X", f.Type)
	}
	if f := prov.next(t); f.Type != frame.TypeStreamOpen {
		t.Fatalf("提供方应收到转发的 STREAM_OPEN,实际 0x%02X", f.Type)
	}
	// stream_open 审计在 ACK 入队之后写(同一 handler 串行);轮询等待避免竞态。
	var row audit.Row
	var ok bool
	deadline := time.Now().Add(2 * time.Second)
	for {
		if row, ok = mem.find(audit.ActionStreamOpen, "node:echo"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("应落 stream_open 审计")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if row.Actor != "user:alice" || !row.IsSecurity {
		t.Fatalf("stream_open 应 actor=user:alice 且 security=true(Q9 必录),实际 %+v", row)
	}
}
