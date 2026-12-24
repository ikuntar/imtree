// shares_test.go:nodes/shares 两表消费回归 —— 节点 upsert/离线、
// 共享目录批量 upsert(幂等 + bind_conv 覆盖)、挂载发现的成员过滤、
// 服务条目→共享行的对应规则。
package store

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

// seedMember 给会话补一名成员(FK/成员判定所需)。
func seedMember(t *testing.T, db *DB, convID, userID string) {
	t.Helper()
	err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT OR IGNORE INTO conversation_members
			(conv_id,user_id,role,last_read_seq,joined_at) VALUES (?,?,'member',0,?)`,
			convID, userID, time.Now().Unix())
		return e
	})
	if err != nil {
		t.Fatalf("seed member: %v", err)
	}
}

// TestNodesUpsertAndOffline 节点注册 upsert(幂等、addr 刷新)+ 断连置离线。
func TestNodesUpsertAndOffline(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	if err := db.UpsertNode(ctx, "n1", "资源节点一", "10.0.0.9:8445"); err != nil {
		t.Fatal(err)
	}
	read := func() (name, addr, status, pubkey string) {
		t.Helper()
		err := db.QueryRow(ctx,
			`SELECT name, COALESCE(addr,''), tunnel_status, pubkey FROM nodes WHERE id='n1'`).
			Scan(&name, &addr, &status, &pubkey)
		if err != nil {
			t.Fatalf("读节点: %v", err)
		}
		return
	}
	name, addr, status, _ := read()
	if name != "资源节点一" || addr != "10.0.0.9:8445" || status != NodeStatusUp {
		t.Fatalf("首次注册应 up 且带 name/addr,实际 %q/%q/%q", name, addr, status)
	}

	// 幂等:重复注册不新增行,addr 刷新。
	if err := db.UpsertNode(ctx, "n1", "资源节点一", "10.0.0.10:8445"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM nodes WHERE id='n1'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("重复注册应 UPSERT 单行,实际 %d 行", n)
	}
	if _, addr, _, _ = read(); addr != "10.0.0.10:8445" {
		t.Fatalf("addr 应刷新,实际 %q", addr)
	}

	// 断连清理:置 down;未知节点幂等不报错。
	if err := db.SetNodeOffline(ctx, "n1"); err != nil {
		t.Fatal(err)
	}
	if _, _, status, _ = read(); status != NodeStatusDown {
		t.Fatalf("断连后应 down,实际 %q", status)
	}
	if err := db.SetNodeOffline(ctx, "n-unknown"); err != nil {
		t.Fatalf("未知节点置离线应幂等:nil? %v", err)
	}
}

// TestSharesUpsertAndMemberFilter 共享目录 upsert(幂等 + bind_conv 覆盖)
// 与挂载发现的「bind_conv 为空或请求者是该会话成员」过滤。
func TestSharesUpsertAndMemberFilter(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u-alice", "u-bob")
	seedMember(t, db, "c1", "u-alice") // alice 是 c1 成员;bob 不是

	if err := db.UpsertNode(ctx, "n1", "n1", "10.0.0.9:8445"); err != nil {
		t.Fatal(err)
	}
	// 未挂载共享(对所有人可见)+ 挂到 c1 的共享(仅成员可见)。
	if err := db.UpsertShare(ctx, "", "n1", "public", "/srv/public", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertShare(ctx, "", "n1", "team", "/srv/team", "c1"); err != nil {
		t.Fatal(err)
	}
	// 幂等:同名再 upsert 仍单行,path 刷新。
	if err := db.UpsertShare(ctx, "", "n1", "team", "/srv/team2", "c1"); err != nil {
		t.Fatal(err)
	}
	if rows, err := db.ListSharesByNode(ctx, "n1"); err != nil || len(rows) != 2 {
		t.Fatalf("节点共享应 2 行(%+v,%v)", rows, err)
	} else {
		for _, r := range rows {
			if r.Name == "team" && r.Path != "/srv/team2" {
				t.Fatalf("同名 upsert 应刷新 path,实际 %q", r.Path)
			}
			if !r.Online {
				t.Fatalf("节点 up 时共享应 online:%+v", r)
			}
		}
	}

	// alice(成员):看到 2 条;bob(非成员):只看到未挂载的 public。
	got, err := db.ListSharesForUser(ctx, "u-alice")
	if err != nil || len(got) != 2 {
		t.Fatalf("成员应见 2 条:%+v err=%v", got, err)
	}
	got, err = db.ListSharesForUser(ctx, "u-bob")
	if err != nil || len(got) != 1 || got[0].Name != "public" {
		t.Fatalf("非成员应只见 public:%+v err=%v", got, err)
	}

	// bind_conv 从有到无 = 解除挂载(覆盖为 NULL → 对所有人可见);
	// 全量声明语义(2026-12-24):本次未声明的旧共享 public 会被摘除。
	if err := db.UpsertNodeShares(ctx, "n1", "u-alice", []ShareSpec{
		{Name: "team", Path: "/srv/team2"},
	}); err != nil {
		t.Fatal(err)
	}
	if got, _ = db.ListSharesForUser(ctx, "u-bob"); len(got) != 1 || got[0].Name != "team" {
		t.Fatalf("解除挂载后全量声明应只剩 team 且非成员可见:%+v", got)
	}
	// owner_id 应写入且节点重注册不得覆盖控制面 bind_conv / public=0。
	var owner string
	if err := db.QueryRow(ctx, `SELECT COALESCE(owner_id,'') FROM shares WHERE id='share:n1:team'`).Scan(&owner); err != nil || owner != "u-alice" {
		t.Fatalf("owner_id 应为 u-alice,实际 %q err=%v", owner, err)
	}
	if _, _, err := db.BindShare(ctx, "share:n1:team", "c1", false); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertNodeShares(ctx, "n1", "u-bob", []ShareSpec{
		{Name: "team", Path: "/srv/team3", BindConv: ""},
	}); err != nil {
		t.Fatal(err)
	}
	var bindAfter string
	var pubAfter int
	if err := db.QueryRow(ctx, `SELECT COALESCE(bind_conv,''), public FROM shares WHERE id='share:n1:team'`).Scan(&bindAfter, &pubAfter); err != nil {
		t.Fatal(err)
	}
	if bindAfter != "c1" || pubAfter != 0 {
		t.Fatalf("控制面绑定应不被节点重注册覆盖,实际 bind=%q public=%d", bindAfter, pubAfter)
	}
	if err := db.QueryRow(ctx, `SELECT COALESCE(owner_id,'') FROM shares WHERE id='share:n1:team'`).Scan(&owner); err != nil || owner != "u-alice" {
		t.Fatalf("既有 owner_id 不得被覆盖,实际 %q err=%v", owner, err)
	}

	// 节点离线 → Online=false(挂载发现据此展示不可达)。
	if err := db.SetNodeOffline(ctx, "n1"); err != nil {
		t.Fatal(err)
	}
	if got, _ = db.ListSharesForUser(ctx, "u-alice"); len(got) != 1 || got[0].Name != "team" || got[0].Online {
		t.Fatalf("节点离线后仅剩 team 且 online=false:%+v", got)
	}
}

// TestShareByServiceMatch 服务条目→共享行对应:短名("node:webdav"→"webdav")、
// 全等 name/id、跨节点不误配、优先已挂载行。
func TestShareByServiceMatch(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	for _, n := range []string{"n1", "n2"} {
		if err := db.UpsertNode(ctx, n, n, ""); err != nil {
			t.Fatal(err)
		}
	}
	// n1: webdav 未挂载;n2: 同名 webdav 挂到 c1。
	if err := db.UpsertShare(ctx, "", "n1", "webdav", "/srv/dav", ""); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertShare(ctx, "", "n2", "webdav", "/srv/dav2", "c1"); err != nil {
		t.Fatal(err)
	}

	sh, ok, err := db.ShareByService(ctx, "n1", "node:webdav", "")
	if err != nil || !ok {
		t.Fatalf("短名匹配应命中:%+v ok=%v err=%v", sh, ok, err)
	}
	if sh.NodeID != "n1" || sh.BindConv != "" {
		t.Fatalf("应命中 n1 的未挂载行,实际 %+v", sh)
	}

	sh, ok, err = db.ShareByService(ctx, "n2", "node:webdav", "")
	if err != nil || !ok || sh.BindConv != "c1" || !sh.Online {
		t.Fatalf("应命中 n2 的已挂载行:%+v ok=%v err=%v", sh, ok, err)
	}

	// 服务展示名全等也命中。
	if _, ok, _ = db.ShareByService(ctx, "n1", "svc-xyz", "webdav"); !ok {
		t.Fatal("服务 name 全等应命中")
	}
	// 不存在的服务:未命中且无错。
	if _, ok, err = db.ShareByService(ctx, "n1", "node:ftp", ""); ok || err != nil {
		t.Fatalf("无关服务不应命中:ok=%v err=%v", ok, err)
	}
}
