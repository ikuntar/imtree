// convs_test.go(store):控制面会话列举(排序/updated_ts/成员序/has_more)、
// p2p 复用幂等、用户检索与批量取用户。复用 store_test.go 的 newTestDB 与
// grp_test.go 的 seedUsers(不重复定义)。
package store

import (
	"context"
	"database/sql"
	"testing"
)

func TestListConvsOrderMembersAndUpdatedTs(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u2", "u3")

	// g1 创建于 1000,g2 创建于 2000;c1(种子)无成员 → 不应出现在 u1 列表里。
	if err := db.CreateConv(ctx, "g1", "grp", "u1", []string{"u1", "u2"}, 1000); err != nil {
		t.Fatalf("CreateConv g1: %v", err)
	}
	if err := db.CreateConv(ctx, "g2", "grp", "u1", []string{"u1", "u3", "u2"}, 2000); err != nil {
		t.Fatalf("CreateConv g2: %v", err)
	}
	if err := db.CreateConv(ctx, "g3", "grp", "u2", []string{"u2", "u3"}, 3000); err != nil {
		t.Fatalf("CreateConv g3: %v", err)
	}

	// 无消息:updated_ts = created_at*1000,排序 g2(2000) > g1(1000)。
	cs, hasMore, err := db.ListConvs(ctx, "u1", 10, 0)
	if err != nil {
		t.Fatalf("ListConvs: %v", err)
	}
	if hasMore {
		t.Fatal("has_more 应为 false")
	}
	if len(cs) != 2 || cs[0].ConvID != "g2" || cs[1].ConvID != "g1" {
		t.Fatalf("排序应 [g2 g1](g3 非成员须排除),得到 %+v", cs)
	}
	if cs[0].UpdatedTs != 2000*1000 {
		t.Fatalf("g2 updated_ts 应 2000000,得 %d", cs[0].UpdatedTs)
	}
	// 成员序:owner 在前,同级 user_id 升序。
	if got := cs[0].Members; len(got) != 3 || got[0] != "u1" || got[1] != "u2" || got[2] != "u3" {
		t.Fatalf("g2 成员序应 [u1 u2 u3],得到 %v", got)
	}

	// g1 发一条消息 → updated_ts 变大并跃居首位。
	if _, _, err := db.InsertMessage(ctx, "g1", "u2", "cm-1", "text", "hi", "", "", 5000); err != nil {
		t.Fatalf("InsertMessage: %v", err)
	}
	if _, err := db.ExecRaw(ctx, `UPDATE conversation_members SET last_read_seq=1
		WHERE conv_id='g1' AND user_id='u1'`); err != nil {
		t.Fatalf("置 last_read_seq: %v", err)
	}
	cs, _, err = db.ListConvs(ctx, "u1", 10, 0)
	if err != nil {
		t.Fatalf("ListConvs 2: %v", err)
	}
	if cs[0].ConvID != "g1" || cs[0].UpdatedTs != 5000*1000 {
		t.Fatalf("g1 应居首且 updated_ts=5000000,得到 %+v", cs[0])
	}
	if cs[0].MaxSeq != 1 || cs[0].LastReadSeq != 1 {
		t.Fatalf("g1 max_seq/last_read_seq 应 1/1,得到 %d/%d", cs[0].MaxSeq, cs[0].LastReadSeq)
	}

	// 墓碑(kind=revoke)不抬高 updated_ts:g2 插墓碑后仍应排第二、值不变。
	if _, _, err := db.InsertMessage(ctx, "g2", "u3", "cm-2", "revoke", "", "", "", 9000); err != nil {
		t.Fatalf("InsertMessage revoke: %v", err)
	}
	cs, _, err = db.ListConvs(ctx, "u1", 10, 0)
	if err != nil {
		t.Fatalf("ListConvs 3: %v", err)
	}
	if cs[1].ConvID != "g2" || cs[1].UpdatedTs != 2000*1000 {
		t.Fatalf("墓碑不应抬高 updated_ts:得到 %+v", cs[1])
	}
}

func TestListConvsHasMore(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u2")
	for _, id := range []string{"m1", "m2", "m3"} {
		if err := db.CreateConv(ctx, id, "grp", "u1", []string{"u1", "u2"}, 10); err != nil {
			t.Fatalf("CreateConv %s: %v", id, err)
		}
	}
	cs, hasMore, err := db.ListConvs(ctx, "u1", 2, 0)
	if err != nil || !hasMore || len(cs) != 2 {
		t.Fatalf("limit=2 应 has_more=true 且 2 条,得到 n=%d hasMore=%v err=%v", len(cs), hasMore, err)
	}
	cs, hasMore, err = db.ListConvs(ctx, "u1", 2, 2)
	if err != nil || hasMore || len(cs) != 1 {
		t.Fatalf("offset=2 应 1 条且 has_more=false,得到 n=%d hasMore=%v err=%v", len(cs), hasMore, err)
	}
}

func TestCreateP2PConvIdempotent(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u2")
	id1, created, err := db.CreateP2PConv(ctx, "p-1", "u1", "u2", 100)
	if err != nil || !created || id1 != "p-1" {
		t.Fatalf("首建应 (p-1,true):得到 (%q,%v,%v)", id1, created, err)
	}
	// 反向入参(先 u2 后 u1)也应命中同一会话(无向复用)。
	id2, created, err := db.CreateP2PConv(ctx, "p-2", "u2", "u1", 200)
	if err != nil || created || id2 != "p-1" {
		t.Fatalf("二次应复用 (p-1,false):得到 (%q,%v,%v)", id2, created, err)
	}
	if n, err := db.MemberCount(ctx, "p-1"); err != nil || n != 2 {
		t.Fatalf("p-1 成员应 2,得到 %d err=%v", n, err)
	}
	if role, _ := db.MemberRole(ctx, "p-1", "u1"); role != "owner" {
		t.Fatalf("首成员 u1 应 owner,得到 %q", role)
	}
	if typ, _ := db.ConvType(ctx, "p-1"); typ != "p2p" {
		t.Fatalf("类型应 p2p,得到 %q", typ)
	}
}

func TestSearchUsersAndUserBriefs(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	err := db.InTx(ctx, func(tx *sql.Tx) error {
		seed := []struct{ id, name string }{
			{"ua", "Alice"}, {"ub", "Bob"}, {"uc", "bobby"}, {"ud", "Carol"},
		}
		for _, s := range seed {
			if _, e := tx.Exec(`INSERT INTO users(id,name,pass_hash,created_at) VALUES(?,?,'x',?)`,
				s.id, s.name, 1); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed 用户: %v", err)
	}
	got, err := db.SearchUsers(ctx, "bob", 10)
	if err != nil {
		t.Fatalf("SearchUsers: %v", err)
	}
	if len(got) != 2 || got[0].UserID != "ub" || got[1].UserID != "uc" {
		t.Fatalf("搜索 bob 应 [ub uc](name ASC),得到 %+v", got)
	}
	got, err = db.SearchUsers(ctx, "bob", 1)
	if err != nil || len(got) != 1 || got[0].UserID != "ub" {
		t.Fatalf("limit=1 应只 [ub],得到 %+v err=%v", got, err)
	}
	// 批量取用户:按入参顺序,缺失静默跳过。
	briefs, err := db.UserBriefs(ctx, []string{"uc", "nope", "ua"})
	if err != nil {
		t.Fatalf("UserBriefs: %v", err)
	}
	if len(briefs) != 2 || briefs[0].UserID != "uc" || briefs[1].UserID != "ua" {
		t.Fatalf("UserBriefs 应按入参序且跳过缺失:%+v", briefs)
	}
	if briefs[0].Name != "bobby" || briefs[1].Name != "Alice" {
		t.Fatalf("name 不符:%+v", briefs)
	}
	if empty, err := db.UserBriefs(ctx, nil); err != nil || len(empty) != 0 {
		t.Fatalf("空入参应空切片:%v err=%v", empty, err)
	}
}
