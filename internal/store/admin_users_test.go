// admin_users_test.go:管理端数据面(docs/ADMIN-DESIGN.md §3 A/B)的 store 层契约。
package store

import (
	"context"
	"testing"
)

// seedAdminFixture 建 3 个用户(1 admin)+ 2 张邀请 + 1 个群 + 1 台设备。
func seedAdminFixture(t *testing.T, db *DB) {
	t.Helper()
	ctx := context.Background()
	// 名字用 id 本身:newTestDB 已种了 name='alice' 的 u1,而 users.name 有唯一索引
	// (G-17),再插一个 name='alice' 会被 INSERT OR IGNORE 静默吃掉。
	for _, u := range []struct{ id, name, role string }{
		{"u-alice", "u-alice", "member"},
		{"u-bob", "u-bob", "member"},
		{"u-admin", "u-admin", "admin"},
	} {
		if _, err := db.ExecRaw(ctx,
			`INSERT OR IGNORE INTO users(id,name,pass_hash,role,created_at) VALUES(?,?,?,?,?)`,
			u.id, u.name, "x", u.role, 100); err != nil {
			t.Fatalf("seed user %s: %v", u.id, err)
		}
	}
	if err := db.CreateConv(ctx, "g-admin", "grp", "u-alice", []string{"u-alice", "u-bob", "u-admin"}, 1000); err != nil {
		t.Fatalf("建群: %v", err)
	}
	if _, err := db.ExecRaw(ctx,
		`INSERT INTO invites(id,code_hash,issuer,max_uses,use_count,expires_at,status,created_at,note)
		 VALUES('inv-old','h1','u-admin',1,0,?, 'pending', 100, '过期码')`, 500); err != nil {
		t.Fatalf("seed 过期邀请: %v", err)
	}
	if _, err := db.ExecRaw(ctx,
		`INSERT INTO invites(id,code_hash,issuer,max_uses,use_count,expires_at,status,created_at,note,redeemed_by)
		 VALUES('inv-new','h2','u-admin',1,1,?, 'redeemed', 900, '已用', 'u-bob')`,
		nowSeconds()+86400); err != nil {
		t.Fatalf("seed 已核销邀请: %v", err)
	}
	if _, err := db.ExecRaw(ctx,
		`INSERT INTO devices(id,user_id,token_hash,revoked,last_seen,ua,created_at)
		 VALUES('dev-1','u-alice','',0,700,'Web · Chrome · Linux',100)`); err != nil {
		t.Fatalf("seed 设备: %v", err)
	}
}

func TestListAdminUsersFiltersAndMeta(t *testing.T) {
	db := newTestDB(t)
	seedAdminFixture(t, db)
	ctx := context.Background()

	rows, next, adminCount, err := db.ListAdminUsers(ctx, "", "", "", 50, "")
	if err != nil {
		t.Fatalf("列用户: %v", err)
	}
	if len(rows) < 3 {
		t.Fatalf("应至少 3 个用户(含种子 u1),实际 %d", len(rows))
	}
	if next != "" {
		t.Fatalf("不足一页时 next_cursor 应为空,实际 %q", next)
	}
	if adminCount != 1 {
		t.Fatalf("未停用管理员应为 1,实际 %d", adminCount)
	}
	// 设备与 last_seen 聚合
	var alice *AdminUserRow
	for i := range rows {
		if rows[i].ID == "u-alice" {
			alice = &rows[i]
		}
	}
	if alice == nil || alice.DeviceCount != 1 || alice.LastSeen != 700 {
		t.Fatalf("alice 设备聚合错: %+v", alice)
	}

	// 前缀过滤
	rows, _, _, err = db.ListAdminUsers(ctx, "u-ali", "", "", 50, "")
	if err != nil || len(rows) != 1 || rows[0].ID != "u-alice" {
		t.Fatalf("前缀过滤应只回 alice,实际 %+v err=%v", rows, err)
	}
	// 通配符必须被转义:q=% 不得返回全站
	rows, _, _, err = db.ListAdminUsers(ctx, "%", "", "", 50, "")
	if err != nil || len(rows) != 0 {
		t.Fatalf("q=%% 应被转义为字面量(0 行),实际 %d 行 err=%v", len(rows), err)
	}
	// role/status 过滤
	rows, _, _, err = db.ListAdminUsers(ctx, "", "admin", "active", 50, "")
	if err != nil || len(rows) != 1 || rows[0].Role != "admin" {
		t.Fatalf("admin+active 应只回 u-admin,实际 %+v", rows)
	}
}

func TestListAdminUsersCursor(t *testing.T) {
	db := newTestDB(t)
	seedAdminFixture(t, db)
	ctx := context.Background()
	// 同一 created_at 造 3 行,靠 id DESC 决胜
	for _, id := range []string{"u-x1", "u-x2", "u-x3"} {
		if _, err := db.ExecRaw(ctx,
			`INSERT OR IGNORE INTO users(id,name,pass_hash,role,created_at) VALUES(?,?,?,?,?)`,
			id, id, "x", "member", 900); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	page1, cur, _, err := db.ListAdminUsers(ctx, "u-x", "", "", 2, "")
	if err != nil || len(page1) != 2 || cur == "" {
		t.Fatalf("第 1 页应 2 行+游标,实际 %d/%q err=%v", len(page1), cur, err)
	}
	page2, _, _, err := db.ListAdminUsers(ctx, "u-x", "", "", 2, cur)
	if err != nil {
		t.Fatalf("第 2 页: %v", err)
	}
	seen := map[string]bool{}
	for _, r := range append(page1, page2...) {
		if seen[r.ID] {
			t.Fatalf("翻页出现重复行 %s", r.ID)
		}
		seen[r.ID] = true
	}
	if len(seen) != 3 {
		t.Fatalf("两页合计应覆盖 3 行,实际 %d", len(seen))
	}
	// 无效游标 → 从头(重放安全)
	again, _, _, err := db.ListAdminUsers(ctx, "u-x", "", "", 2, "no-such-id")
	if err != nil || len(again) != 2 || again[0].ID != page1[0].ID {
		t.Fatalf("无效游标应从头发,实际 %+v err=%v", again, err)
	}
}

func TestAdminUserDetail(t *testing.T) {
	db := newTestDB(t)
	seedAdminFixture(t, db)
	ctx := context.Background()

	d, found, err := db.AdminUserDetail(ctx, "u-alice")
	if err != nil || !found {
		t.Fatalf("详情应存在: found=%v err=%v", found, err)
	}
	if d.Name != "u-alice" || len(d.Devices) != 1 || d.Devices[0].ID != "dev-1" {
		t.Fatalf("详情字段错: %+v", d)
	}
	if d.ConvCount < 1 {
		t.Fatalf("会话数应 ≥1,实际 %d", d.ConvCount)
	}
	if _, found, err := db.AdminUserDetail(ctx, "nope"); err != nil || found {
		t.Fatalf("不存在的用户应 found=false,实际 found=%v err=%v", found, err)
	}
}

func TestListAdminInvitesStatusDerivation(t *testing.T) {
	db := newTestDB(t)
	seedAdminFixture(t, db)
	ctx := context.Background()

	rows, _, err := db.ListAdminInvites(ctx, "", 50, "")
	if err != nil || len(rows) != 2 {
		t.Fatalf("应有 2 张邀请,实际 %d err=%v", len(rows), err)
	}
	byID := map[string]AdminInviteRow{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	if byID["inv-old"].Status != "expired" {
		t.Fatalf("过期但库里仍 pending 的码应读作 expired,实际 %q", byID["inv-old"].Status)
	}
	if byID["inv-new"].RedeemedBy != "u-bob" {
		t.Fatalf("已核销码应带 redeemed_by,实际 %q", byID["inv-new"].RedeemedBy)
	}
	only, _, err := db.ListAdminInvites(ctx, "redeemed", 50, "")
	if err != nil || len(only) != 1 || only[0].ID != "inv-new" {
		t.Fatalf("redeemed 过滤错: %+v err=%v", only, err)
	}
}

func TestListAdminConvs(t *testing.T) {
	db := newTestDB(t)
	seedAdminFixture(t, db)
	ctx := context.Background()

	rows, _, err := db.ListAdminConvs(ctx, "grp", 50, "")
	if err != nil {
		t.Fatalf("列群: %v", err)
	}
	var g *AdminConvRow
	for i := range rows {
		if rows[i].ConvID == "g-admin" {
			g = &rows[i]
		}
	}
	if g == nil || g.MemberCount != 3 || g.Owner != "u-alice" {
		t.Fatalf("群聚合错: %+v", g)
	}
	// newTestDB 种子自带一个 p2p(c1):过滤应只回它,不回群。
	p2p, _, err := db.ListAdminConvs(ctx, "p2p", 50, "")
	if err != nil || len(p2p) != 1 || p2p[0].ConvID != "c1" {
		t.Fatalf("p2p 过滤应只回 c1,实际 %+v err=%v", p2p, err)
	}
}

func TestSetUserDisabledAndRevokeAll(t *testing.T) {
	db := newTestDB(t)
	seedAdminFixture(t, db)
	ctx := context.Background()

	found, changed, err := db.SetUserDisabled(ctx, "u-alice", true, 5000)
	if err != nil || !found || !changed {
		t.Fatalf("首次停用应 found&&changed,实际 %v/%v err=%v", found, changed, err)
	}
	found, changed, err = db.SetUserDisabled(ctx, "u-alice", true, 6000)
	if err != nil || !found || changed {
		t.Fatalf("重复停用应幂等(changed=false),实际 %v/%v err=%v", found, changed, err)
	}
	if _, found, _ := db.SetUserDisabled(ctx, "nobody", true, 1); found {
		t.Fatal("不存在的用户应 found=false")
	}
	// 管理员计数应随停用变化
	if n, err := db.CountActiveAdmins(ctx); err != nil || n != 1 {
		t.Fatalf("管理员计数应 1,实际 %d err=%v", n, err)
	}
	if _, _, err := db.SetUserDisabled(ctx, "u-admin", true, 7000); err != nil {
		t.Fatalf("停用 admin: %v", err)
	}
	if n, _ := db.CountActiveAdmins(ctx); n != 0 {
		t.Fatalf("停用后管理员计数应 0,实际 %d", n)
	}

	// 凭证/设备一刀切
	devices, tokens, err := db.RevokeAllUserCredentials(ctx, "u-alice")
	if err != nil {
		t.Fatalf("吊销凭证: %v", err)
	}
	if devices != 1 {
		t.Fatalf("应撤销 1 台设备,实际 %d", devices)
	}
	_ = tokens // 种子没造 issued_tokens,这里只验设备侧不报错
	var revoked int
	var hash string
	if err := db.RawDB().QueryRow(
		`SELECT revoked, COALESCE(token_hash,'') FROM devices WHERE id='dev-1'`).Scan(&revoked, &hash); err != nil {
		t.Fatalf("读设备: %v", err)
	}
	if revoked != 1 || hash != "" {
		t.Fatalf("设备应 revoked=1 且 token_hash 清空,实际 %d/%q", revoked, hash)
	}
}

func TestSetUserRoleIdempotent(t *testing.T) {
	db := newTestDB(t)
	seedAdminFixture(t, db)
	ctx := context.Background()

	found, err := db.SetUserRole(ctx, "u-bob", "admin")
	if err != nil || !found {
		t.Fatalf("升管理员应成功: found=%v err=%v", found, err)
	}
	if role, _, _, _ := db.UserAdminMeta(ctx, "u-bob"); role != "admin" {
		t.Fatalf("角色应为 admin,实际 %q", role)
	}
	if _, err := db.SetUserRole(ctx, "u-bob", "admin"); err != nil {
		t.Fatalf("同角色重复设置应幂等: %v", err)
	}
	if found, err := db.SetUserRole(ctx, "nobody", "admin"); err != nil || found {
		t.Fatalf("不存在用户应 found=false,实际 %v err=%v", found, err)
	}
}
