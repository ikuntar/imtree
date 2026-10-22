// services_reg_bind_test.go:services.bind_conv 写/读路径回归(v1.1 可选字段)——
// 有绑定落列、再注册空值清成 NULL、绑定不存在的会话落 NULL(不拖垮整批)、
// ServiceBindConv 只读活跃行。
package store

import (
	"context"
	"database/sql"
	"testing"
)

// mustConv 落一条 conversations 行(services.bind_conv 外键要求存在)。
func mustConv(t *testing.T, db *DB, id string) {
	t.Helper()
	if err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO conversations(id,type,seq,created_at) VALUES(?,'grp',0,1000)`, id)
		return e
	}); err != nil {
		t.Fatalf("会话落库 %s: %v", id, err)
	}
}

// readBindConv 读某服务行的 bind_conv(NULL 与空串都归一为空串)。
func readBindConv(t *testing.T, db *DB, id string) string {
	t.Helper()
	var v sql.NullString
	if err := db.QueryRow(context.Background(),
		`SELECT bind_conv FROM services WHERE id=?`, id).Scan(&v); err != nil {
		t.Fatalf("读 %s.bind_conv: %v", id, err)
	}
	return v.String
}

// TestUpsertNodeServicesBindConv 绑定落列 → 再注册空值清成 NULL → 读面同步。
func TestUpsertNodeServicesBindConv(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	mustNode(t, db, "n1")
	mustConv(t, db, "c-bind")

	decls := []SvcDecl{
		{ID: "node:webdav", Proto: "tcp", LocalAddr: "10.0.0.5:8081", BindConv: "c-bind"},
		{ID: "node:ssh", Proto: "tcp", LocalAddr: "10.0.0.5:22"},
	}
	if err := db.UpsertNodeServices(ctx, "n1", "u1", decls, 1000); err != nil {
		t.Fatalf("首次落库: %v", err)
	}
	if got := readBindConv(t, db, "node:webdav"); got != "c-bind" {
		t.Fatalf("bind_conv 应落 c-bind,实际 %q", got)
	}
	if got := readBindConv(t, db, "node:ssh"); got != "" {
		t.Fatalf("未绑定服务 bind_conv 应为 NULL,实际 %q", got)
	}
	if conv, err := db.ServiceBindConv(ctx, "node:webdav"); err != nil || conv != "c-bind" {
		t.Fatalf("ServiceBindConv 应返回 c-bind,实际 %q / %v", conv, err)
	}

	// 再注册同 id 但不再绑定(bind_conv 空)→ 列被清成 NULL(覆盖式语义)。
	decls[0].BindConv = ""
	if err := db.UpsertNodeServices(ctx, "n1", "u1", decls, 2000); err != nil {
		t.Fatalf("再注册: %v", err)
	}
	var v sql.NullString
	if err := db.QueryRow(ctx, `SELECT bind_conv FROM services WHERE id='node:webdav'`).
		Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v.Valid {
		t.Fatalf("空 bind_conv 应写 NULL,实际 %q", v.String)
	}
	if conv, err := db.ServiceBindConv(ctx, "node:webdav"); err != nil || conv != "" {
		t.Fatalf("清空后 ServiceBindConv 应为空,实际 %q / %v", conv, err)
	}
}

// TestUpsertNodeServicesBindConvMissingConv 绑定到不存在的会话:落 NULL 且**不报错**
// (否则一条坏绑定会让整批落库回滚,把同批服务全拖下水)。
func TestUpsertNodeServicesBindConvMissingConv(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	mustNode(t, db, "n1")

	decls := []SvcDecl{
		{ID: "s1", Proto: "tcp", LocalAddr: "10.0.0.5:1", BindConv: "c-missing"},
		{ID: "s2", Proto: "tcp", LocalAddr: "10.0.0.5:2"},
	}
	if err := db.UpsertNodeServices(ctx, "n1", "u1", decls, 1000); err != nil {
		t.Fatalf("坏绑定不应使落库失败: %v", err)
	}
	if got := readBindConv(t, db, "s1"); got != "" {
		t.Fatalf("不存在的会话应落 NULL,实际 %q", got)
	}
	// 同批其它服务照常落库(没有被坏绑定连带回滚)。
	if r, ok := readSvc(t, db, "s2"); !ok || r.RemovedAt.Valid {
		t.Fatalf("同批服务应正常落库: %+v ok=%v", r, ok)
	}
	if conv, err := db.ServiceBindConv(ctx, "s1"); err != nil || conv != "" {
		t.Fatalf("空绑定读面应为空,实际 %q / %v", conv, err)
	}
}

// TestServiceBindConvSkipsRemoved 软摘除的行不再作为绑定来源(读面只认活跃行),
// 不存在的 id 返回 ("", nil) 而非错误。
func TestServiceBindConvSkipsRemoved(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	mustNode(t, db, "n1")
	mustConv(t, db, "c-bind")

	if err := db.UpsertNodeServices(ctx, "n1", "u1",
		[]SvcDecl{{ID: "s1", Proto: "tcp", LocalAddr: "10.0.0.5:1", BindConv: "c-bind"}}, 1000); err != nil {
		t.Fatalf("落库: %v", err)
	}
	if conv, _ := db.ServiceBindConv(ctx, "s1"); conv != "c-bind" {
		t.Fatalf("摘除前应读到 c-bind,实际 %q", conv)
	}
	if err := db.UpsertNodeServices(ctx, "n1", "u1", nil, 2000); err != nil {
		t.Fatalf("空声明: %v", err)
	}
	if conv, err := db.ServiceBindConv(ctx, "s1"); err != nil || conv != "" {
		t.Fatalf("软摘除后不应再给出绑定,实际 %q / %v", conv, err)
	}
	if conv, err := db.ServiceBindConv(ctx, "nope"); err != nil || conv != "" {
		t.Fatalf("不存在的服务应返回空且无错,实际 %q / %v", conv, err)
	}
}
