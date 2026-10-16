// grp_test.go(store):群组成员管理(AddMembers/RemoveMember/LeaveConv/群上限)
// 与附件挂接(AttachFilesToMessage:属主+ready 校验、linked 置位、ref_count+1、
// 同事务原子回滚)的真库回归。复用 store_test.go 的 newTestDB(u1 + p2p 会话 c1)。
package store

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

// seedUsers 静默补齐用户(FK 需要)。
func seedUsers(t *testing.T, db *DB, ids ...string) {
	t.Helper()
	err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, e := tx.Exec(`INSERT OR IGNORE INTO users(id,name,pass_hash,created_at)
				VALUES(?,?,'x',?)`, id, id, time.Now().Unix()); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seedUsers: %v", err)
	}
}

// seedFile 插一个指定属主/状态的文件(ref_count 默认 0)。
func seedFile(t *testing.T, db *DB, id, owner, status string) {
	t.Helper()
	err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO files(id,owner_id,name,size,sha256,path,status,initiated_at,completed_at,created_at)
			VALUES(?,?,?,10,'deadbeef','blobs/',?,100,100,100)`, id, owner, id, status)
		return e
	})
	if err != nil {
		t.Fatalf("seedFile %s: %v", id, err)
	}
}

func mkGrp(t *testing.T, db *DB, convID string, members ...string) {
	t.Helper()
	if err := db.CreateConv(context.Background(), convID, "grp", members[0], members, time.Now().Unix()); err != nil {
		t.Fatalf("CreateConv %s: %v", convID, err)
	}
}

// TestStoreGroupMemberLifecycle 加人/踢人/退出 + 角色/类型/计数。
func TestStoreGroupMemberLifecycle(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u2", "u3")
	mkGrp(t, db, "g1", "u1", "u2")

	if typ, err := db.ConvType(ctx, "g1"); err != nil || typ != "grp" {
		t.Fatalf("ConvType(g1)=%q err=%v(期望 grp)", typ, err)
	}
	if typ, err := db.ConvType(ctx, "c1"); err != nil || typ != "p2p" {
		t.Fatalf("ConvType(c1)=%q err=%v(期望 p2p)", typ, err)
	}
	if r, _ := db.MemberRole(ctx, "g1", "u1"); r != "owner" {
		t.Fatalf("u1 应 owner,实际 %q", r)
	}
	if r, _ := db.MemberRole(ctx, "g1", "u2"); r != "member" {
		t.Fatalf("u2 应 member,实际 %q", r)
	}
	if r, _ := db.MemberRole(ctx, "g1", "u3"); r != "" {
		t.Fatalf("u3 非成员应空串,实际 %q", r)
	}
	if n, _ := db.MemberCount(ctx, "g1"); n != 2 {
		t.Fatalf("初始成员数应 2,实际 %d", n)
	}

	// 加人
	if added, err := db.AddMembers(ctx, "g1", []string{"u3"}, time.Now().Unix()); err != nil || added != 1 {
		t.Fatalf("AddMembers: added=%d err=%v", added, err)
	}
	if n, _ := db.MemberCount(ctx, "g1"); n != 3 {
		t.Fatalf("加人后成员数应 3,实际 %d", n)
	}
	ids, _ := db.MemberIDs(ctx, "g1")
	if !containsStr(ids, "u3") {
		t.Fatalf("MemberIDs 应含 u3,实际 %v", ids)
	}
	// 重复加人幂等(不新增)
	if added, _ := db.AddMembers(ctx, "g1", []string{"u3"}, time.Now().Unix()); added != 0 {
		t.Fatalf("重复加人应 0 新增,实际 %d", added)
	}

	// 踢人
	if err := db.RemoveMember(ctx, "g1", "u2"); err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	if ok, _ := db.IsMember(ctx, "g1", "u2"); ok {
		t.Fatal("u2 应已被踢出")
	}
	// 踢非成员 → ErrNotFound
	if err := db.RemoveMember(ctx, "g1", "u2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("踢非成员应 ErrNotFound,实际 %v", err)
	}

	// 退出
	if err := db.LeaveConv(ctx, "g1", "u3"); err != nil {
		t.Fatalf("LeaveConv: %v", err)
	}
	if n, _ := db.MemberCount(ctx, "g1"); n != 1 {
		t.Fatalf("退出后成员数应 1,实际 %d", n)
	}
}

// TestStoreGroupMemberCap 群成员数上限 50:达上限再加一人 → ErrGroupFull 且回滚。
func TestStoreGroupMemberCap(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	ids := make([]string, 0, 51)
	for i := 0; i < 51; i++ {
		ids = append(ids, "u"+itoa(i))
	}
	seedUsers(t, db, ids...)
	// 满 50 人群
	mkGrp(t, db, "g50", ids[:50]...)
	if n, _ := db.MemberCount(ctx, "g50"); n != 50 {
		t.Fatalf("群应 50 人,实际 %d", n)
	}
	if _, err := db.AddMembers(ctx, "g50", []string{ids[50]}, time.Now().Unix()); !errors.Is(err, ErrGroupFull) {
		t.Fatalf("超上限加人应 ErrGroupFull,实际 %v", err)
	}
	if n, _ := db.MemberCount(ctx, "g50"); n != 50 {
		t.Fatalf("超限应回滚,成员数应仍 50,实际 %d", n)
	}
}

// TestStoreAttachFiles 附件挂接:ready→linked+ref_count+1(同事务);非 ready/非
// 属主按 AttachResult 区分;失败零副作用;幂等命中 Duplicate。
func TestStoreAttachFiles(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u2")
	seedFile(t, db, "fa", "u1", "ready")     // 属 u1、ready → 可挂
	seedFile(t, db, "fb", "u1", "uploading") // 属 u1、非 ready
	seedFile(t, db, "fc", "u2", "ready")     // 属 u2、ready(非发送者)

	draft := func(cmid string) *MessageDraft {
		return &MessageDraft{ConvID: "c1", SenderID: "u1", ClientMsgID: cmid,
			Kind: "file", Attachments: `[{"file_id":"fa"}]`, CreatedAt: 500}
	}

	// 成功:ready 挂接 → linked + ref_count+1 + conv_id 落列
	seq, res, err := db.AttachFilesToMessage(ctx, draft("cm-ok"), []string{"fa"})
	if err != nil || res != AttachOK || seq != 1 {
		t.Fatalf("挂接 fa: seq=%d res=%d err=%v", seq, res, err)
	}
	var status, convID string
	var ref int
	if err := db.reader.QueryRow(`SELECT status, ref_count, IFNULL(conv_id,'') FROM files WHERE id='fa'`).
		Scan(&status, &ref, &convID); err != nil {
		t.Fatal(err)
	}
	if status != "linked" || ref != 1 || convID != "c1" {
		t.Fatalf("挂接后应 linked/ref=1/conv=c1,实际 %s/%d/%s", status, ref, convID)
	}

	// 幂等同 cmid → AttachDuplicate,零副作用
	if _, res, _ := db.AttachFilesToMessage(ctx, draft("cm-ok"), []string{"fa"}); res != AttachDuplicate {
		t.Fatalf("同 cmid 应 AttachDuplicate,实际 %d", res)
	}

	// 非 ready → AttachNotReady,不落消息
	if _, res, _ := db.AttachFilesToMessage(ctx, draft("cm-nr"), []string{"fb"}); res != AttachNotReady {
		t.Fatalf("非 ready 应 AttachNotReady,实际 %d", res)
	}
	// 非属主 → AttachNotFound
	if _, res, _ := db.AttachFilesToMessage(ctx, draft("cm-no"), []string{"fc"}); res != AttachNotFound {
		t.Fatalf("非属主应 AttachNotFound,实际 %d", res)
	}
	// 失败零副作用:仅成功那条落库
	var cnt int
	if err := db.reader.QueryRow(`SELECT COUNT(*) FROM messages WHERE conv_id='c1'`).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 1 {
		t.Fatalf("失败路径不得落库,消息数应 1,实际 %d", cnt)
	}
}

// containsStr / itoa 小工具(避免额外依赖)。
func containsStr(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
