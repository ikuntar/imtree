// services_reg_test.go:api 侧 SVC_REG 落库接线回归 —— persistNodeRegistration
// 是否真的把服务声明写进 services 表(含 local_addr 兜底与 registered_by 归一)。
//
// 既有测试桩 *stubStore(api_test.go)只做内存记录,这里两件事:
//  1. 给 *stubStore 补 UpsertNodeServices 方法(nodeRegStore 已含该方法的断言);
//  2. 用 svcRegShim(桩 + 真实 store.DB)跑一遍端到端,断言 services 表有行。
package api

import (
	"context"
	"database/sql"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"imtree/internal/config"
	"imtree/internal/frame"
	"imtree/internal/store"
)

// ---------------------------------------------------------------- 桩补面

// stubSvcMu/stubSvcDecls 桩收到的服务声明(api_test.go 的 stubStore 无该字段,
// 故用包级 map 承载,避免改动既有测试文件;本包测试串行执行)。
var (
	stubSvcMu    sync.Mutex
	stubSvcDecls = map[*stubStore]stubSvcRec{}
)

type stubSvcRec struct {
	nodeID     string
	registered string
	decls      []SvcRegDecl
}

// UpsertNodeServices 服务声明落桩(nodeRegStore 接口补位;仅记录不落库)。
func (s *stubStore) UpsertNodeServices(_ context.Context, nodeID, registeredBy string,
	decls []SvcRegDecl, _ int64) error {
	stubSvcMu.Lock()
	defer stubSvcMu.Unlock()
	stubSvcDecls[s] = stubSvcRec{nodeID: nodeID, registered: registeredBy,
		decls: append([]SvcRegDecl(nil), decls...)}
	return nil
}

// ---------------------------------------------------------------- 真实库 shim

// svcRegShim 桩(api.Store 全方法)+ 真实 services/nodes 表写面(仅本测试用)。
// api 包内测试不能 import adapters(adapters→api 会成环),故转接写在测试里。
type svcRegShim struct {
	*stubStore
	db *store.DB
}

func (s *svcRegShim) UpsertNode(ctx context.Context, id, name, addr string) error {
	return s.db.UpsertNode(ctx, id, name, addr) // services.node_id 外键要求 nodes 行
}

func (s *svcRegShim) UpsertNodeServices(ctx context.Context, nodeID, registeredBy string,
	decls []SvcRegDecl, now int64) error {
	specs := make([]store.SvcDecl, 0, len(decls))
	for _, d := range decls {
		specs = append(specs, store.SvcDecl{
			ID: d.ID, Name: d.Name, Proto: d.Proto, LocalAddr: d.LocalAddr,
			BindConv: d.BindConv, RequiredScope: d.RequiredScope,
			Access: d.Access, DirectHint: d.DirectHint, Desc: d.Desc,
		})
	}
	return s.db.UpsertNodeServices(ctx, nodeID, registeredBy, specs, now)
}

// ResolveActiveUser 属主标识解析转发(节点注册 owner → 活跃真实账号)。
func (s *svcRegShim) ResolveActiveUser(ctx context.Context, ident string) (string, bool, error) {
	return s.db.ResolveActiveUser(ctx, ident)
}

// SetNodeOwner 节点属主落库转发(nodes.owner_id)。
func (s *svcRegShim) SetNodeOwner(ctx context.Context, nodeID, ownerID string) error {
	return s.db.SetNodeOwner(ctx, nodeID, ownerID)
}

// UpsertNodeShares 共享目录声明确实落库(owner_id 归真实属主)。
func (s *svcRegShim) UpsertNodeShares(ctx context.Context, nodeID, ownerID string, shares []ShareDecl) error {
	specs := make([]store.ShareSpec, 0, len(shares))
	for _, sh := range shares {
		specs = append(specs, store.ShareSpec{Name: sh.Name, Path: sh.Path, BindConv: sh.BindConv})
	}
	return s.db.UpsertNodeShares(ctx, nodeID, ownerID, specs)
}

// newSvcRegDB 临时库 + 种子用户(services.registered_by 外键)。
func newSvcRegDB(t *testing.T) *store.DB {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	abs, err := filepath.Abs(filepath.Join("..", "..", "db"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.SchemaDir = abs
	db, err := store.Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("打开库: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO users(id,name,pass_hash,created_at) VALUES('u1','alice','x',?)`,
			time.Now().Unix())
		return e
	}); err != nil {
		t.Fatalf("种子用户: %v", err)
	}
	return db
}

// TestPersistNodeRegistrationWritesServices 一次 SVC_REG 落库后 services 表有行:
// local_addr 取 Node["lan"] 否则 Node["addr"],registered_by 归一为裸 uid。
func TestPersistNodeRegistrationWritesServices(t *testing.T) {
	db := newSvcRegDB(t)
	srv := NewServer(&svcRegShim{stubStore: newStubStore(), db: db}, &stubAuth{})
	ctx := context.Background()

	nodeID := "n1"
	p := &frame.SvcRegPayload{NodeID: &nodeID, Services: []frame.SvcEntry{
		{ID: "node:web", Name: "web", Proto: "http",
			Node:          map[string]any{"lan": "10.0.0.5:8080", "addr": "1.2.3.4:8080"},
			RequiredScope: "svc:connect", Access: "auth", DirectHint: "lan", Desc: "网页"},
		{ID: "node:dns", Name: "dns", Proto: "udp", Node: map[string]any{"addr": "10.0.0.5:53"}},
	}}
	srv.persistNodeRegistration(p, "user:u1", "u1")

	var n int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM services WHERE node_id='n1'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("应落 2 行服务,实际 %d", n)
	}
	var addr, regBy, proto string
	if err := db.QueryRow(ctx, `SELECT local_addr, COALESCE(registered_by,''), proto
			FROM services WHERE id='node:web'`).Scan(&addr, &regBy, &proto); err != nil {
		t.Fatalf("读 node:web: %v", err)
	}
	if addr != "10.0.0.5:8080" {
		t.Fatalf("local_addr 应优先取 Node[lan],实际 %q", addr)
	}
	if regBy != "u1" {
		t.Fatalf("registered_by 应归一为裸 uid,实际 %q", regBy)
	}
	if proto != "http" {
		t.Fatalf("proto 映射错: %q", proto)
	}
	var dnsAddr string
	if err := db.QueryRow(ctx, `SELECT local_addr FROM services WHERE id='node:dns'`).Scan(&dnsAddr); err != nil {
		t.Fatal(err)
	}
	if dnsAddr != "10.0.0.5:53" {
		t.Fatalf("无 lan 时应回落 Node[addr],实际 %q", dnsAddr)
	}

	// 再次注册只声明 1 条:另一条在表内被软摘除(注册路径不物理删行)。
	p2 := &frame.SvcRegPayload{NodeID: &nodeID, Services: []frame.SvcEntry{
		{ID: "node:web", Name: "web", Proto: "http", Node: map[string]any{"lan": "10.0.0.5:8080"}},
	}}
	srv.persistNodeRegistration(p2, "user:u1", "u1")
	var removed sql.NullInt64
	if err := db.QueryRow(ctx, `SELECT removed_at FROM services WHERE id='node:dns'`).Scan(&removed); err != nil {
		t.Fatal(err)
	}
	if !removed.Valid {
		t.Fatal("未再声明的 node:dns 应被软摘除")
	}
}
