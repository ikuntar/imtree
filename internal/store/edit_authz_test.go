// edit_authz_test.go:编辑授权(BUG-EDIT-AUTHZ,第三批 P0)的 store 层正反例。
//
// 背景:EditMessage 是命名返回值 (found, author bool, ...),此前作者比对通过后
// 漏置 author=true,导致 UPDATE 已落库、上层却回 ERR_SCOPE_DENIED 且不重投。
// 这里从真实 SQL 层钉住三元组语义,防止再次回归(api 层用桩,测不到这条)。
package store

import (
	"context"
	"database/sql"
	"testing"
)

func TestEditMessageAuthorSucceeds(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUser(t, db, "u2")
	if err := db.CreateConv(ctx, "c-edit", "p2p", "u1", []string{"u1", "u2"}, 1000); err != nil {
		t.Fatalf("建会话: %v", err)
	}
	seq, _, err := db.InsertMessage(ctx, "c-edit", "u1", "cm-1", "text", "原文", "", "", 2000)
	if err != nil {
		t.Fatalf("插消息: %v", err)
	}

	found, author, count, err := db.EditMessage(ctx, "c-edit", "u1", seq, "改后", "", 3000)
	if err != nil {
		t.Fatalf("作者编辑应无错: %v", err)
	}
	if !found || !author {
		t.Fatalf("作者编辑应返回 found=true author=true,实际 found=%v author=%v", found, author)
	}
	if count != 1 {
		t.Fatalf("edit_count 应为 1,实际 %d", count)
	}

	// 二次编辑:计数累加,正文覆盖。
	found, author, count, err = db.EditMessage(ctx, "c-edit", "u1", seq, "再改", "", 4000)
	if err != nil || !found || !author || count != 2 {
		t.Fatalf("二次编辑应 (true,true,2),实际 (%v,%v,%d) err=%v", found, author, count, err)
	}

	body, count2, editedAt := readMsgRow(t, db, "c-edit", seq)
	if body != "再改" || count2 != 2 || editedAt == 0 {
		t.Fatalf("库内应为「再改」/count=2/有 edited_at,实际 body=%q count=%d edited_at=%d",
			body, count2, editedAt)
	}
}

func TestEditMessageNonAuthorRejectedAndUnchanged(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUser(t, db, "u2")
	if err := db.CreateConv(ctx, "c-edit2", "p2p", "u1", []string{"u1", "u2"}, 1000); err != nil {
		t.Fatalf("建会话: %v", err)
	}
	seq, _, err := db.InsertMessage(ctx, "c-edit2", "u1", "cm-1", "text", "原文", "", "", 2000)
	if err != nil {
		t.Fatalf("插消息: %v", err)
	}

	found, author, count, err := db.EditMessage(ctx, "c-edit2", "u2", seq, "被篡改", "", 3000)
	if err != nil {
		t.Fatalf("非作者编辑不应报错(由调用方回 403): %v", err)
	}
	if !found || author || count != 0 {
		t.Fatalf("非作者应 (true,false,0),实际 (%v,%v,%d)", found, author, count)
	}

	body, count2, editedAt := readMsgRow(t, db, "c-edit2", seq)
	if body != "原文" || count2 != 0 || editedAt != 0 {
		t.Fatalf("非作者的编辑必须零副作用,实际 body=%q count=%d edited_at=%d",
			body, count2, editedAt)
	}
}

func TestEditMessageMissingTarget(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUser(t, db, "u2")
	if err := db.CreateConv(ctx, "c-edit3", "p2p", "u1", []string{"u1", "u2"}, 1000); err != nil {
		t.Fatalf("建会话: %v", err)
	}
	found, author, count, err := db.EditMessage(ctx, "c-edit3", "u1", 99, "x", "", 2000)
	if err != nil {
		t.Fatalf("目标不存在不应报错: %v", err)
	}
	if found || author || count != 0 {
		t.Fatalf("目标不存在应 (false,false,0),实际 (%v,%v,%d)", found, author, count)
	}
}

// readMsgRow 直接读库,绕过 store 的读写路径(FK/触发器仍在,口径不变)。
// 返回 body/edit_count/edited_at(edited_at 空值为 0)。
func readMsgRow(t *testing.T, db *DB, convID string, seq int64) (string, int64, int64) {
	t.Helper()
	var body sql.NullString
	var cnt int64
	var edited sql.NullInt64
	err := db.RawDB().QueryRow(
		`SELECT body, edit_count, edited_at FROM messages WHERE conv_id=? AND seq=?`,
		convID, seq).Scan(&body, &cnt, &edited)
	if err != nil {
		t.Fatalf("读消息行: %v", err)
	}
	return body.String, cnt, edited.Int64
}

// seedUser 补一个用户行(FK 要求;newTestDB 只种子 u1)。
func seedUser(t *testing.T, db *DB, id string) {
	t.Helper()
	if _, err := db.ExecRaw(context.Background(),
		`INSERT OR IGNORE INTO users(id,name,pass_hash,created_at) VALUES(?,?,?,?)`,
		id, id, "x", 1000); err != nil {
		t.Fatalf("seed user %s: %v", id, err)
	}
}
