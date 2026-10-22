// services_reg_test.go:services 表写路径回归 —— SVC_REG 服务声明 upsert、
// 全量覆盖式的软摘除(removed_at)、重注册复活(不动 registered_at)、
// 空声明=全部摘除、跨节点隔离。
package store

import (
	"context"
	"database/sql"
	"testing"
)

// svcRow services 表一行的读形态(测试断言用)。
type svcRow struct {
	Name          string
	Proto         string
	LocalAddr     string
	RequiredScope string
	Access        string
	DirectHint    string
	Desc          string
	RegisteredBy  string
	RegisteredAt  int64
	RemovedAt     sql.NullInt64
}

// readSvc 读某服务行;ok=false 表示行不存在。
func readSvc(t *testing.T, db *DB, id string) (svcRow, bool) {
	t.Helper()
	var r svcRow
	err := db.QueryRow(context.Background(), `SELECT COALESCE(name,''), proto, local_addr,
			required_scope, access, direct_hint, COALESCE(desc,''),
			COALESCE(registered_by,''), registered_at, removed_at
		FROM services WHERE id=?`, id).
		Scan(&r.Name, &r.Proto, &r.LocalAddr, &r.RequiredScope, &r.Access,
			&r.DirectHint, &r.Desc, &r.RegisteredBy, &r.RegisteredAt, &r.RemovedAt)
	if err == sql.ErrNoRows {
		return svcRow{}, false
	}
	if err != nil {
		t.Fatalf("读服务 %s: %v", id, err)
	}
	return r, true
}

// mustNode 先落 nodes 行(services.node_id 外键)。
func mustNode(t *testing.T, db *DB, id string) {
	t.Helper()
	if err := db.UpsertNode(context.Background(), id, id, "10.0.0.9:8445"); err != nil {
		t.Fatalf("节点落库 %s: %v", id, err)
	}
}

// TestUpsertNodeServicesInsert 首次写入:3 行、removed_at NULL、字段映射正确、
// registered_by 去 "user:" 前缀。
func TestUpsertNodeServicesInsert(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	mustNode(t, db, "n1")

	decls := []SvcDecl{
		{ID: "node:web", Name: "web", Proto: "http", LocalAddr: "10.0.0.5:8080",
			RequiredScope: "svc:connect", Access: "auth", DirectHint: "lan", Desc: "网页"},
		{ID: "node:dns", Name: "dns", Proto: "udp", LocalAddr: "10.0.0.5:53"},
		{ID: "node:tcp", Name: "tcp", Proto: "tcp", LocalAddr: "10.0.0.5:9000",
			Access: "public", DirectHint: "relay"},
	}
	if err := db.UpsertNodeServices(ctx, "n1", "user:u1", decls, 1000); err != nil {
		t.Fatalf("首次落库: %v", err)
	}

	var n int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM services WHERE node_id='n1'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("应落 3 行,实际 %d", n)
	}

	r, ok := readSvc(t, db, "node:web")
	if !ok {
		t.Fatal("node:web 未落库")
	}
	if r.Name != "web" || r.Proto != "http" || r.LocalAddr != "10.0.0.5:8080" ||
		r.RequiredScope != "svc:connect" || r.Access != "auth" || r.DirectHint != "lan" ||
		r.Desc != "网页" || r.RegisteredBy != "u1" || r.RegisteredAt != 1000 {
		t.Fatalf("字段映射不符: %+v", r)
	}
	if r.RemovedAt.Valid {
		t.Fatalf("首次写入应活跃,removed_at=%v", r.RemovedAt.Int64)
	}

	// 缺省归一:required_scope 落 'svc:connect'、access 落 'auth'、direct_hint 落 'auto'
	// (DDL 白名单缺省=最安全)。
	d, _ := readSvc(t, db, "node:dns")
	if d.RequiredScope != "svc:connect" || d.Access != "auth" || d.DirectHint != "auto" {
		t.Fatalf("缺省归一不符: %+v", d)
	}
	if p, _ := readSvc(t, db, "node:tcp"); p.Access != "public" || p.DirectHint != "relay" {
		t.Fatalf("显式取值未保留: %+v", p)
	}
}

// TestUpsertNodeServicesOverwriteAndRevive 全量覆盖:本次未声明的行软摘除,
// 其余行字段刷新且 registered_at 不动;再写回被摘除的行 → 复活。
func TestUpsertNodeServicesOverwriteAndRevive(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	mustNode(t, db, "n1")

	first := []SvcDecl{
		{ID: "s1", Name: "旧名", Proto: "tcp", LocalAddr: "10.0.0.5:1"},
		{ID: "s2", Name: "二", Proto: "tcp", LocalAddr: "10.0.0.5:2"},
		{ID: "s3", Name: "三", Proto: "tcp", LocalAddr: "10.0.0.5:3"},
	}
	if err := db.UpsertNodeServices(ctx, "n1", "u1", first, 1000); err != nil {
		t.Fatalf("首次落库: %v", err)
	}

	second := []SvcDecl{
		{ID: "s1", Name: "新名", Proto: "http", LocalAddr: "10.0.0.5:11", Access: "public"},
		{ID: "s2", Name: "二", Proto: "tcp", LocalAddr: "10.0.0.5:2"},
	}
	if err := db.UpsertNodeServices(ctx, "n1", "u1", second, 2000); err != nil {
		t.Fatalf("第二次落库: %v", err)
	}
	if r, _ := readSvc(t, db, "s1"); r.Name != "新名" || r.Proto != "http" ||
		r.LocalAddr != "10.0.0.5:11" || r.Access != "public" || r.RegisteredAt != 1000 {
		t.Fatalf("冲突更新应刷新声明字段且不动 registered_at: %+v", r)
	}
	s3, ok := readSvc(t, db, "s3")
	if !ok {
		t.Fatal("软摘除不应物理删行:s3 行丢失")
	}
	if !s3.RemovedAt.Valid || s3.RemovedAt.Int64 != 2000 {
		t.Fatalf("s3 应被软摘除(removed_at=2000),实际 %+v", s3.RemovedAt)
	}
	if r, _ := readSvc(t, db, "s2"); r.RemovedAt.Valid {
		t.Fatal("s2 仍被声明,不应被摘除")
	}

	// 复活:重写被摘除的 id → removed_at 回 NULL,registered_at 仍是首次注册时刻。
	if err := db.UpsertNodeServices(ctx, "n1", "u1", first, 3000); err != nil {
		t.Fatalf("复活落库: %v", err)
	}
	rev, _ := readSvc(t, db, "s3")
	if rev.RemovedAt.Valid {
		t.Fatalf("重注册应复活 removed_at,实际 %v", rev.RemovedAt.Int64)
	}
	if rev.RegisteredAt != 1000 {
		t.Fatalf("复活不得改 registered_at,实际 %d", rev.RegisteredAt)
	}
	if r, _ := readSvc(t, db, "s1"); r.Name != "旧名" || r.RegisteredAt != 1000 {
		t.Fatalf("复活批次应把 s1 刷新回声明值: %+v", r)
	}
}

// TestUpsertNodeServicesEmptyDecls 空声明=节点「我现在没有服务」→ 本节点全部
// 活跃行软摘除;再次空写入不刷新已摘除行的 removed_at。
func TestUpsertNodeServicesEmptyDecls(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	mustNode(t, db, "n1")

	decls := []SvcDecl{
		{ID: "e1", Proto: "tcp", LocalAddr: "10.0.0.5:1"},
		{ID: "e2", Proto: "udp", LocalAddr: "10.0.0.5:2"},
	}
	if err := db.UpsertNodeServices(ctx, "n1", "u1", decls, 1000); err != nil {
		t.Fatalf("落库: %v", err)
	}
	if err := db.UpsertNodeServices(ctx, "n1", "u1", nil, 2000); err != nil {
		t.Fatalf("空声明落库: %v", err)
	}
	for _, id := range []string{"e1", "e2"} {
		r, ok := readSvc(t, db, id)
		if !ok {
			t.Fatalf("%s 行被物理删除(应软摘除)", id)
		}
		if !r.RemovedAt.Valid || r.RemovedAt.Int64 != 2000 {
			t.Fatalf("%s 应软摘除于 2000,实际 %+v", id, r.RemovedAt)
		}
	}
	// 幂等:再空写一次,已摘除行的 removed_at 保持首次摘除时刻(不反复刷新)。
	if err := db.UpsertNodeServices(ctx, "n1", "u1", nil, 3000); err != nil {
		t.Fatalf("二次空声明: %v", err)
	}
	if r, _ := readSvc(t, db, "e1"); r.RemovedAt.Int64 != 2000 {
		t.Fatalf("已摘除行的 removed_at 不应被刷新,实际 %d", r.RemovedAt.Int64)
	}
}

// TestUpsertNodeServicesNodeIsolation 软摘除按 node_id 收窄:另一节点的行不被
// 误摘,同 id 不同节点互不影响(DDL 主键稳定 id,跨节点同 id 属调用方违约)。
func TestUpsertNodeServicesNodeIsolation(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	mustNode(t, db, "n1")
	mustNode(t, db, "n2")

	if err := db.UpsertNodeServices(ctx, "n1", "u1",
		[]SvcDecl{{ID: "a1", Proto: "tcp", LocalAddr: "10.0.0.5:1"}}, 1000); err != nil {
		t.Fatalf("n1 落库: %v", err)
	}
	if err := db.UpsertNodeServices(ctx, "n2", "u1",
		[]SvcDecl{{ID: "b1", Proto: "tcp", LocalAddr: "10.0.0.6:1"}}, 1000); err != nil {
		t.Fatalf("n2 落库: %v", err)
	}
	// n1 声明清空:n2 的行必须保持活跃。
	if err := db.UpsertNodeServices(ctx, "n1", "u1", nil, 2000); err != nil {
		t.Fatalf("n1 清空: %v", err)
	}
	if r, _ := readSvc(t, db, "a1"); !r.RemovedAt.Valid {
		t.Fatal("a1 属 n1,应被软摘除")
	}
	b, ok := readSvc(t, db, "b1")
	if !ok {
		t.Fatal("b1 行丢失")
	}
	if b.RemovedAt.Valid {
		t.Fatalf("b1 属 n2,不应被摘除(removed_at=%v)", b.RemovedAt.Int64)
	}
}

// TestUpsertNodeServicesRejectsEmptyNodeID node_id 空 = 无法确定归属(且会误伤
// 全表),必须报错而非静默执行。
func TestUpsertNodeServicesRejectsEmptyNodeID(t *testing.T) {
	db := newTestDB(t)
	err := db.UpsertNodeServices(context.Background(), "", "u1",
		[]SvcDecl{{ID: "x1", Proto: "tcp"}}, 1000)
	if err == nil {
		t.Fatal("node_id 空应返回错误")
	}
}
