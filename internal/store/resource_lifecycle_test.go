package store

import (
	"context"
	"testing"
	"time"
)

// 2026-11-15 三层模型:可见性认授权行、解散显式撤销、绑定写路径。
// 这组用例都走真 SQL(不 mock),因为要验证的正是 WHERE/事务语义。
func TestSharesVisibleViaGrant(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u-a", "u-b", "u-c")
	if _, err := db.ExecRaw(ctx, `INSERT INTO nodes(id,name,type,tunnel_status,pubkey,created_at)
		VALUES('n1','n1','lan','up','',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO conversations(id,type,created_at) VALUES('g9','grp',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO shares(id,node_id,name,path,mode,bind_conv,owner_id,created_at)
		VALUES('share:n1:docs','n1','docs','/srv/docs','dir','g9','u-a',1)`); err != nil {
		t.Fatal(err)
	}
	// 给 u-b 一条 acl 授权;u-c 什么都没有。
	if err := db.InsertGrantKind(ctx, "g1", "user:u-b", "share:share:n1:docs",
		"dav:mount", "g1", "u-a", "", "acl", 0); err != nil {
		t.Fatal(err)
	}

	rows, err := db.ListSharesForUser(ctx, "u-b")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("拿到授权的人应看见 1 条,实际 %d", len(rows))
	}
	if rows[0].VisibleReason != "grant" || rows[0].Via != "grant:g1" {
		t.Fatalf("可见来源应为 grant/grant:g1,实际 %q/%q", rows[0].VisibleReason, rows[0].Via)
	}
	if rows, err = db.ListSharesForUser(ctx, "u-c"); err != nil || len(rows) != 0 {
		t.Fatalf("无授权的人不应看见,实际 %d(err=%v)", len(rows), err)
	}
}

func TestSharesVisibleViaConvGrantAndLeave(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u-a", "u-b")
	if _, err := db.ExecRaw(ctx, `INSERT INTO nodes(id,name,type,tunnel_status,pubkey,created_at)
		VALUES('n1','n1','lan','up','',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO conversations(id,type,created_at) VALUES('g9','grp',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO shares(id,node_id,name,path,mode,bind_conv,owner_id,created_at)
		VALUES('share:n1:docs','n1','docs','/srv/docs','dir','g9','u-a',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO conversations(id,type,created_at) VALUES('g1','grp',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO conversation_members(conv_id,user_id,role,joined_at)
		VALUES('g1','u-b','member',1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertGrantKind(ctx, "g2", "conv:g1", "share:share:n1:docs",
		"dav:mount", "g2", "u-a", "", "acl", 0); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListSharesForUser(ctx, "u-b")
	if err != nil || len(rows) != 1 {
		t.Fatalf("群成员应看见,实际 %d(err=%v)", len(rows), err)
	}
	// 退群后立即不可见(成员资格动态判定)
	if _, err := db.ExecRaw(ctx, `DELETE FROM conversation_members WHERE conv_id='g1' AND user_id='u-b'`); err != nil {
		t.Fatal(err)
	}
	if rows, err = db.ListSharesForUser(ctx, "u-b"); err != nil || len(rows) != 0 {
		t.Fatalf("退群后不应看见,实际 %d(err=%v)", len(rows), err)
	}
}

func TestDissolveRevokesConvGrantsAndUnbinds(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u-a")
	if _, err := db.ExecRaw(ctx, `INSERT INTO conversations(id,type,created_at) VALUES('g1','grp',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO conversation_members(conv_id,user_id,role,joined_at)
		VALUES('g1','u-a','owner',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO nodes(id,name,type,tunnel_status,pubkey,created_at)
		VALUES('n1','n1','lan','up','',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO shares(id,node_id,name,path,mode,bind_conv,owner_id,created_at)
		VALUES('share:n1:docs','n1','docs','/srv/docs','dir','g1','u-a',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO services(id,node_id,name,proto,local_addr,bind_conv,registered_at)
		VALUES('node:webdav','n1','webdav','http','127.0.0.1:8080','g1',1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.InsertGrantKind(ctx, "g3", "conv:g1", "svc:node:webdav",
		"svc:connect", "g3", "u-a", "", "acl", 0); err != nil {
		t.Fatal(err)
	}

	found, already, notOwner, revoked, err := db.DissolveConv(ctx, "g1", "u-a", time.Now().Unix())
	if err != nil || !found || already || notOwner {
		t.Fatalf("解散失败: found=%v already=%v notOwner=%v err=%v", found, already, notOwner, err)
	}
	if revoked != 1 {
		t.Fatalf("应撤销 1 条 conv 授权,实际 %d", revoked)
	}
	var revokedAt int64
	var reason string
	if err := db.QueryRow(ctx, `SELECT revoked, COALESCE(revoked_at,0), COALESCE(revoked_reason,'')
		FROM grants WHERE id='g3'`).Scan(new(int), &revokedAt, &reason); err != nil {
		t.Fatal(err)
	}
	if revokedAt == 0 || reason != "conv_dissolved" {
		t.Fatalf("撤销应留痕,实际 at=%d reason=%q", revokedAt, reason)
	}
	var bind *string
	if err := db.QueryRow(ctx, `SELECT bind_conv FROM shares WHERE id='share:n1:docs'`).Scan(&bind); err != nil {
		t.Fatalf("目录行不应被删除: %v", err)
	}
	if bind != nil {
		t.Fatalf("解散后绑定应清空,实际 %q", *bind)
	}
	var svcBind *string
	if err := db.QueryRow(ctx, `SELECT bind_conv FROM services WHERE id='node:webdav'`).Scan(&svcBind); err != nil {
		t.Fatalf("服务行不应被删除: %v", err)
	}
	if svcBind != nil {
		t.Fatalf("解散后 services.bind_conv 应清空,实际 %q", *svcBind)
	}

	// 已解散会话不能再绑定
	if _, badConv, err := db.BindShare(ctx, "share:n1:docs", "g1", false); err != nil || !badConv {
		t.Fatalf("绑定到已解散会话应 badConv,实际 badConv=%v err=%v", badConv, err)
	}
	// 绑定到存活会话再解绑
	if _, err := db.ExecRaw(ctx, `INSERT INTO conversations(id,type,created_at) VALUES('g2','grp',1)`); err != nil {
		t.Fatal(err)
	}
	if found, badConv, err := db.BindShare(ctx, "share:n1:docs", "g2", false); err != nil || !found || badConv {
		t.Fatalf("绑定失败: found=%v badConv=%v err=%v", found, badConv, err)
	}
	if _, _, err := db.BindShare(ctx, "share:n1:docs", "", true); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `SELECT bind_conv FROM shares WHERE id='share:n1:docs'`).Scan(&bind); err != nil {
		t.Fatal(err)
	}
	if bind != nil {
		t.Fatalf("解绑后应为 NULL,实际 %q", *bind)
	}
}

// CheckGrant 的 acl 语义:exp=0 的策略行必须放行;token 行仍按过期判定。
func TestCheckGrantACLNeverExpires(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u-a")
	if err := db.InsertGrantKind(ctx, "g4", "user:u-a", "svc:node:webdav",
		"svc:connect", "g4", "u-a", "", "acl", 0); err != nil {
		t.Fatal(err)
	}
	ok, err := db.CheckGrant(ctx, "user:u-a", "svc:node:webdav", "svc:connect", "", time.Now().Unix())
	if err != nil || !ok {
		t.Fatalf("acl 行应放行,实际 ok=%v err=%v", ok, err)
	}
	// token 行过期后拒绝
	if err := db.InsertGrantKind(ctx, "g5", "user:u-a", "svc:node:other",
		"svc:connect", "g5", "u-a", "", "token", time.Now().Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.CheckGrant(ctx, "user:u-a", "svc:node:other", "svc:connect", "", time.Now().Unix()); err != nil || ok {
		t.Fatalf("过期 token 行不应放行,实际 ok=%v err=%v", ok, err)
	}
}

// 属主可见性(2026-11-15 前端实测缺口 #17):解绑后属主仍应看到自己的目录,
// 否则「我的 → 共享目录」里这一行消失,想挂回去没有入口。
func TestShareOwnerSeesOwnAfterUnbind(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u-owner", "u-other")
	if _, err := db.ExecRaw(ctx, `INSERT INTO nodes(id,name,type,tunnel_status,pubkey,created_at)
		VALUES('n1','n1','lan','up','',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO conversations(id,type,created_at) VALUES('g1','grp',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO shares(id,node_id,name,path,mode,bind_conv,owner_id,created_at)
		VALUES('share:n1:docs','n1','docs','/srv/docs','dir','g1','u-owner',1)`); err != nil {
		t.Fatal(err)
	}
	// 解绑:bind_conv 清空且 public=0 → 只有属主分支能看见
	if _, _, err := db.BindShare(ctx, "share:n1:docs", "", true); err != nil {
		t.Fatal(err)
	}
	rows, err := db.ListSharesForUser(ctx, "u-owner")
	if err != nil || len(rows) != 1 {
		t.Fatalf("属主应看见自己的目录,实际 %d(err=%v)", len(rows), err)
	}
	if rows[0].VisibleReason != "owner" || rows[0].Via != "" {
		t.Fatalf("来源应为 owner/空,实际 %q/%q", rows[0].VisibleReason, rows[0].Via)
	}
	if rows, err = db.ListSharesForUser(ctx, "u-other"); err != nil || len(rows) != 0 {
		t.Fatalf("非属主不应看见,实际 %d(err=%v)", len(rows), err)
	}
}
