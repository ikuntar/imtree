// edit_authz_test.go:消息编辑已移除(2026-12-24 拍板)。
//
// 原 EditMessage 写路径与授权回归随功能一并删除;这里钉住剩余不变量:
// 新消息与撤回都不会写 edited_at/edit_count(列/字段仅保留历史兼容,恒 NULL/0)。
package store

import (
	"context"
	"database/sql"
	"testing"
)

func TestMessagesNeverGainEditMeta(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	if err := db.CreateConv(ctx, "c-noedit", "p2p", "u1", []string{"u1"}, 1000); err != nil {
		t.Fatalf("建会话: %v", err)
	}
	seq, _, err := db.InsertMessage(ctx, "c-noedit", "u1", "cm-noedit", "text", "原文", "", "", 2000)
	if err != nil {
		t.Fatalf("插消息: %v", err)
	}
	check := func(phase string) {
		t.Helper()
		var (
			edited sql.NullInt64
			count  int64
			body   sql.NullString
			kind   string
		)
		if err := db.RawDB().QueryRow(
			`SELECT edited_at, edit_count, body, kind FROM messages WHERE conv_id=? AND seq=?`,
			"c-noedit", seq).Scan(&edited, &count, &body, &kind); err != nil {
			t.Fatalf("%s 读消息: %v", phase, err)
		}
		if edited.Valid || count != 0 {
			t.Fatalf("%s: 不应出现编辑元数据,edited_at.Valid=%v edit_count=%d", phase, edited.Valid, count)
		}
		if phase == "insert" && (kind != "text" || body.String != "原文") {
			t.Fatalf("插入后应为 text/原文,实际 %q/%q", kind, body.String)
		}
		if phase == "revoke" && (kind != "revoke" || body.String != "") {
			t.Fatalf("撤回后应为墓碑,实际 %q/%q", kind, body.String)
		}
	}
	check("insert")
	if err := db.RevokeMessage(ctx, "c-noedit", seq, 3000); err != nil {
		t.Fatalf("撤回: %v", err)
	}
	check("revoke")
}
