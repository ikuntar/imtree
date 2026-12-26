// group_gov_test.go:群治理事务授权(AddMembersAs/RemoveMemberAs/LeaveConvAs/
// SetMemberRole/TransferOwnership)的 store 契约回归(M-14/L-24/L-25/L-28)。
package store

import (
	"context"
	"testing"
)

func seedGroupGov(t *testing.T, db *DB) {
	t.Helper()
	ctx := context.Background()
	for _, id := range []string{"u-owner", "u-admin", "u-member", "u-disabled"} {
		disabled := 0
		if id == "u-disabled" {
			disabled = 1
		}
		if _, err := db.ExecRaw(ctx,
			`INSERT OR IGNORE INTO users(id,name,pass_hash,role,disabled,created_at) VALUES(?,?,?,?,?,?)`,
			id, id, "x", "member", disabled, 100); err != nil {
			t.Fatalf("seed %s: %v", id, err)
		}
	}
	if err := db.CreateConv(ctx, "g-gov", "grp", "u-owner",
		[]string{"u-owner", "u-admin", "u-member"}, 1000); err != nil {
		t.Fatalf("建群: %v", err)
	}
	if st, err := db.SetMemberRole(ctx, "g-gov", "u-owner", "u-admin", "admin"); err != nil || st != "ok" {
		t.Fatalf("设管理员失败: status=%q err=%v", st, err)
	}
}

func TestGroupMemberAuthTx(t *testing.T) {
	db := newTestDB(t)
	seedGroupGov(t, db)
	ctx := context.Background()

	// 普通 member 不能加人/踢人(denied)
	if st, _, err := db.AddMembersAs(ctx, "g-gov", "u-member", []string{"u-disabled"}, 1); err != nil || st != "denied" {
		t.Fatalf("member 加人应 denied: status=%q err=%v", st, err)
	}
	if st, err := db.RemoveMemberAs(ctx, "g-gov", "u-member", "u-admin"); err != nil || st != "denied" {
		t.Fatalf("member 踢人应 denied: status=%q err=%v", st, err)
	}
	// 非成员/不存在会话
	if st, err := db.RemoveMemberAs(ctx, "g-gov", "nobody", "u-admin"); err != nil || st != "not_member" {
		t.Fatalf("非成员踢人应 not_member: status=%q err=%v", st, err)
	}
	if st, err := db.RemoveMemberAs(ctx, "missing", "u-owner", "u-admin"); err != nil || st != "not_found" {
		t.Fatalf("不存在会话应 not_found: status=%q err=%v", st, err)
	}
	// admin 可加人
	if st, n, err := db.AddMembersAs(ctx, "g-gov", "u-admin", []string{"u-disabled"}, 2); err != nil || st != "ok" || n != 1 {
		t.Fatalf("admin 加人应 ok/1: status=%q n=%d err=%v", st, n, err)
	}
	// admin 不可踢 owner,可踢 member
	if st, err := db.RemoveMemberAs(ctx, "g-gov", "u-admin", "u-owner"); err != nil || st != "denied" {
		t.Fatalf("admin 踢 owner 应 denied: status=%q err=%v", st, err)
	}
	// 自己踢自己 → self
	if st, err := db.RemoveMemberAs(ctx, "g-gov", "u-admin", "u-admin"); err != nil || st != "self" {
		t.Fatalf("踢自己应 self: status=%q err=%v", st, err)
	}
	// 目标非成员:admin → target_missing;owner → target_missing
	if st, err := db.RemoveMemberAs(ctx, "g-gov", "u-admin", "ghost"); err != nil || st != "target_missing" {
		t.Fatalf("admin 踢非成员应 target_missing: status=%q err=%v", st, err)
	}
	// owner 可踢 admin
	if st, err := db.RemoveMemberAs(ctx, "g-gov", "u-owner", "u-admin"); err != nil || st != "ok" {
		t.Fatalf("owner 踢 admin 应 ok: status=%q err=%v", st, err)
	}
	// admin 踢 member 生效
	if st, _, err := db.AddMembersAs(ctx, "g-gov", "u-owner", []string{"u-admin"}, 3); err != nil || st != "ok" {
		t.Fatalf("owner 重新加人应 ok: status=%q err=%v", st, err)
	}
	if st, err := db.RemoveMemberAs(ctx, "g-gov", "u-owner", "u-member"); err != nil || st != "ok" {
		t.Fatalf("owner 踢 member 应 ok: status=%q err=%v", st, err)
	}

	// 群主退群被拒(owner);普通成员可退(ok)
	if st, err := db.LeaveConvAs(ctx, "g-gov", "u-owner"); err != nil || st != "owner" {
		t.Fatalf("owner 退群应 owner: status=%q err=%v", st, err)
	}
	if st, _, err := db.AddMembersAs(ctx, "g-gov", "u-owner", []string{"u-member"}, 4); err != nil || st != "ok" {
		t.Fatalf("重新加 member: status=%q err=%v", st, err)
	}
	if st, err := db.LeaveConvAs(ctx, "g-gov", "u-member"); err != nil || st != "ok" {
		t.Fatalf("member 退群应 ok: status=%q err=%v", st, err)
	}
}

func TestGroupRoleTransferEdgeStatuses(t *testing.T) {
	db := newTestDB(t)
	seedGroupGov(t, db)
	ctx := context.Background()

	if st, _, err := db.AddMembersAs(ctx, "g-gov", "u-owner", []string{"u-disabled"}, 1); err != nil || st != "ok" {
		t.Fatalf("加 disabled 成员: status=%q err=%v", st, err)
	}
	// 转让给停用账号 → target_disabled
	if st, err := db.TransferOwnership(ctx, "g-gov", "u-owner", "u-disabled"); err != nil || st != "target_disabled" {
		t.Fatalf("转让给停用账号应 target_disabled: status=%q err=%v", st, err)
	}
	// 转让给普通成员 → ok 且旧群主降为 member
	if st, err := db.TransferOwnership(ctx, "g-gov", "u-owner", "u-member"); err != nil || st != "ok" {
		t.Fatalf("转让应 ok: status=%q err=%v", st, err)
	}
	if r, _ := db.MemberRole(ctx, "g-gov", "u-owner"); r != "member" {
		t.Fatalf("旧群主应降为 member,实际 %q", r)
	}
	if r, _ := db.MemberRole(ctx, "g-gov", "u-member"); r != "owner" {
		t.Fatalf("新群主应 owner,实际 %q", r)
	}
	// 目标为群主时 SetMemberRole → target_is_owner(不误报 404)
	if st, err := db.SetMemberRole(ctx, "g-gov", "u-member", "u-member", "member"); err != nil || st != "self" {
		t.Fatalf("自改应 self: status=%q err=%v", st, err)
	}
	if _, err := db.ExecRaw(ctx, `UPDATE conversation_members SET role='owner' WHERE conv_id='g-gov' AND user_id='u-admin'`); err != nil {
		t.Fatal(err)
	}
	if st, err := db.SetMemberRole(ctx, "g-gov", "u-member", "u-admin", "member"); err != nil || st != "target_is_owner" {
		t.Fatalf("改群主角色应 target_is_owner: status=%q err=%v", st, err)
	}
	// 冻结后成员写被拒
	if _, _, err := db.SetConvFrozen(ctx, "g-gov", true, "sys", 9); err != nil {
		t.Fatal(err)
	}
	if st, err := db.RemoveMemberAs(ctx, "g-gov", "u-member", "u-admin"); err != nil || st != "frozen" {
		t.Fatalf("冻结后踢人应 frozen: status=%q err=%v", st, err)
	}
	if st, _, err := db.AddMembersAs(ctx, "g-gov", "u-member", []string{"u-disabled"}, 10); err != nil || st != "frozen" {
		t.Fatalf("冻结后加人应 frozen: status=%q err=%v", st, err)
	}
}
