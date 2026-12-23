// svc_bind_conv_test.go:服务绑群(v1.1 bind_conv)的 api 侧回归 ——
//  1. 绑定会话的成员可连(canConnect,与 STREAM_OPEN/SVC_LIST 共用同一判定),
//     非成员不可连;
//  2. 成员退群后**立即**不可连(成员资格每次现查,不缓存);
//  3. 绑定到不存在的会话:注册照常成功,services.bind_conv 落 NULL。
package api

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"imtree/internal/frame"
	"imtree/internal/services"
)

// ---------------------------------------------------------------- 桩:绑定读面

// svcBindStore stubStore + 服务绑定会话读面(内存 map;成员表仍用 stubStore.members,
// 便于模拟退群:改 members 即生效,不必重建 store)。
type svcBindStore struct {
	*stubStore
	bind map[string]string // service_id → conv_id
	// absent 声明「这些会话不存在」(stubStore.ConvExists 恒 true,单测需要反例)。
	absent map[string]bool
}

// ConvExists 覆写:absent 命中即「不存在」。
func (s *svcBindStore) ConvExists(convID string) (bool, error) {
	if s.absent[convID] {
		return false, nil
	}
	return s.stubStore.ConvExists(convID)
}

// ServiceBindConv 绑定读面桩(与 adapters.StoreAdapter.ServiceBindConv 同义)。
func (s *svcBindStore) ServiceBindConv(_ context.Context, serviceID string) (string, error) {
	return s.bind[serviceID], nil
}

// newBindEnt 造一条注册表条目(Owner 刻意不是被判定用户,避免属主分支掩盖结论)。
func newBindEnt(id, owner string) *services.Entry {
	return &services.Entry{
		SvcEntry: frame.SvcEntry{ID: id, Name: id, Proto: "tcp"},
		NodeID:   "n1",
		Owner:    owner,
	}
}

// TestCanConnectConvShare 绑定会话成员可连、非成员不可连;未绑定的服务不受影响。
func TestCanConnectConvShare(t *testing.T) {
	st := &svcBindStore{stubStore: newStubStore(), bind: map[string]string{"node:webdav": "c1"}}
	srv := NewServer(st, &stubAuth{})
	ent := newBindEnt("node:webdav", "u9") // 属主另有其人

	if !srv.canConnect("u1", "", ent) { // c1 成员(种子 {"c1": {"u1","u2"}})
		t.Fatal("绑定会话 c1 的成员 u1 应可连接")
	}
	if srv.canConnect("u3", "", ent) {
		t.Fatal("非成员 u3 不应可连接")
	}

	// 绑定为空(未绑会话)的服务:成员关系不构成放行(不会凭空放宽)。
	plain := newBindEnt("node:ssh", "u9")
	if srv.canConnect("u1", "", plain) {
		t.Fatal("未绑定会话的服务不应因『碰巧是某会话成员』而放行")
	}
	// 属主路径不受影响(默认模型仍在)。
	if !srv.canConnect("u9", "", ent) {
		t.Fatal("属主应恒可连接")
	}
}

// TestCanConnectConvShareAfterLeave 退群立即失效:成员资格每次授权现查。
func TestCanConnectConvShareAfterLeave(t *testing.T) {
	st := &svcBindStore{stubStore: newStubStore(), bind: map[string]string{"node:webdav": "c1"}}
	srv := NewServer(st, &stubAuth{})
	ent := newBindEnt("node:webdav", "u9")

	if !srv.canConnect("u1", "", ent) {
		t.Fatal("退群前 u1 应可连接")
	}
	// 模拟 GRP_LEAVE / GRP_KICK:只删成员行,服务绑定与服务行都不动。
	st.mu.Lock()
	st.members["c1"] = []string{"u2"}
	st.mu.Unlock()

	if srv.canConnect("u1", "", ent) {
		t.Fatal("退群后 u1 应立即不可连接(成员资格不得缓存)")
	}
	if !srv.canConnect("u2", "", ent) {
		t.Fatal("仍在群的 u2 应继续可连接")
	}
}

// ---------------------------------------------------------------- 真实库:落库

// svcBindShim svcRegShim + 真实库的存在性/绑定读面(services.bind_conv 有外键,
// 校验与读取都必须走 conversations/services 真表才有意义)。
type svcBindShim struct {
	*svcRegShim
}

// ConvExists 走真实 conversations 表(api 侧 bind_conv 存在性校验的数据源)。
func (s *svcBindShim) ConvExists(convID string) (bool, error) {
	var one int
	err := s.db.QueryRow(context.Background(),
		`SELECT 1 FROM conversations WHERE id=?`, convID).Scan(&one)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	default:
		return false, err
	}
}

// ServiceBindConv 走真实 services 表。
func (s *svcBindShim) ServiceBindConv(ctx context.Context, serviceID string) (string, error) {
	return s.db.ServiceBindConv(ctx, serviceID)
}

// mustSeedConv 建一条会话行(外键目标)。
func mustSeedConv(t *testing.T, s *svcBindShim, id string) {
	t.Helper()
	if err := s.db.InTx(context.Background(), func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO conversations(id,type,seq,created_at) VALUES(?,'grp',0,1000)`, id)
		return e
	}); err != nil {
		t.Fatalf("会话落库 %s: %v", id, err)
	}
}

// TestPersistNodeRegistrationBindConv 一次 SVC_REG 带两条绑定(一个存在、一个不存在):
// 存在的落列,不存在的落 NULL 且**注册不失败**;同批其余服务照常落库。
func TestPersistNodeRegistrationBindConv(t *testing.T) {
	db := newSvcRegDB(t)
	shim := &svcBindShim{svcRegShim: &svcRegShim{stubStore: newStubStore(), db: db}}
	mustSeedConv(t, shim, "c1")
	srv := NewServer(shim, &stubAuth{})
	ctx := context.Background()

	nodeID := "n1"
	p := &frame.SvcRegPayload{NodeID: &nodeID, Services: []frame.SvcEntry{
		{ID: "node:webdav", Name: "webdav", Proto: "tcp",
			Node: map[string]any{"lan": "10.0.0.5:8081"}, BindConv: "c1"},
		{ID: "node:ghost", Name: "ghost", Proto: "tcp",
			Node: map[string]any{"lan": "10.0.0.5:8082"}, BindConv: "c-missing"},
		{ID: "node:ssh", Name: "ssh", Proto: "tcp", Node: map[string]any{"lan": "10.0.0.5:22"}},
	}}
	srv.persistNodeRegistration(p, "user:u1", "u1")

	// 存在的会话:落列(读面也能取到 → 授权分支有据可依)。
	if got, err := db.ServiceBindConv(ctx, "node:webdav"); err != nil || got != "c1" {
		t.Fatalf("node:webdav 应绑定 c1,实际 %q / %v", got, err)
	}
	// 不存在的会话:NULL,注册与同批落库都不受影响。
	var v sql.NullString
	if err := db.QueryRow(ctx, `SELECT bind_conv FROM services WHERE id='node:ghost'`).
		Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v.Valid {
		t.Fatalf("不存在的会话应落 NULL,实际 %q", v.String)
	}
	var n int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM services WHERE node_id='n1'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("坏绑定不应拖垮整批:应落 3 行,实际 %d", n)
	}
	if got, _ := db.ServiceBindConv(ctx, "node:ssh"); got != "" {
		t.Fatalf("未绑定服务应为空,实际 %q", got)
	}
}

// TestCleanSvcEntriesDropsMissingConv 注册表快照与 DB 口径一致:绑定到不存在会话
// 的条目在进注册表前被摘掉,否则 SVC_LIST 会回一个谁都连不上的 bind_conv。
func TestCleanSvcEntriesDropsMissingConv(t *testing.T) {
	st := &svcBindStore{stubStore: newStubStore(), bind: map[string]string{},
		absent: map[string]bool{"c-missing": true}}
	srv := NewServer(st, &stubAuth{})
	ents := []frame.SvcEntry{
		{ID: "node:a", Proto: "tcp", BindConv: "c1"},        // 存在
		{ID: "node:b", Proto: "tcp", BindConv: "c-missing"}, // 不存在 → 摘掉
		{ID: "node:c", Proto: "tcp"},                        // 未绑定 → 不动
	}
	if dropped := srv.cleanSvcEntries("n1", "u1", ents); dropped != 1 {
		t.Fatalf("应摘除 1 条坏绑定,实际 %d", dropped)
	}
	if ents[0].BindConv != "c1" {
		t.Fatalf("存在会话的绑定应保留,实际 %q", ents[0].BindConv)
	}
	if ents[1].BindConv != "" {
		t.Fatalf("不存在会话的绑定应被摘掉,实际 %q", ents[1].BindConv)
	}
	if ents[2].BindConv != "" {
		t.Fatalf("未绑定条目不应被动,实际 %q", ents[2].BindConv)
	}
}

// TestSvcRegDeclsCarriesBindConv SVC_REG → 落库声明的搬运层真的带上了 bind_conv
// (含首尾空白归一;旧节点不带该字段时为空)。
func TestSvcRegDeclsCarriesBindConv(t *testing.T) {
	nodeID := "n1"
	p := &frame.SvcRegPayload{NodeID: &nodeID, Services: []frame.SvcEntry{
		{ID: "node:webdav", Proto: "tcp", BindConv: " c1 "},
		{ID: "node:ssh", Proto: "tcp"},
	}}
	decls := svcRegDecls(p)
	if len(decls) != 2 {
		t.Fatalf("应映射 2 条,实际 %d", len(decls))
	}
	if decls[0].BindConv != "c1" {
		t.Fatalf("bind_conv 应去空白后搬运,实际 %q", decls[0].BindConv)
	}
	if decls[1].BindConv != "" {
		t.Fatalf("旧节点(无该字段)应为空,实际 %q", decls[1].BindConv)
	}
}
