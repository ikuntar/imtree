// 下载鉴权=会话成员资格(§5.4)行为测试:属主永远可下;文件已挂接(linked)且
// conv_id 非空时,该会话成员亦可下;非成员 / 未挂接文件对非属主一律 404(不泄露
// 存在性,IDOR 防护不回退)。同包测试,复用 files_test.go 脚手架。
package files

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"testing"
	"time"

	"imtree/internal/store"
)

// seedUser 追加一个用户(files.owner_id / conversation_members.user_id 外键)。
func seedUser(t *testing.T, db *store.DB, id string) {
	t.Helper()
	if err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO users(id,name,pass_hash,created_at) VALUES(?,?,?,1)`, id, id, "x")
		return e
	}); err != nil {
		t.Fatalf("种子用户 %s: %v", id, err)
	}
}

// uploadReadyInit 走 initiate→PUT(idx0)→complete 得 ready 文件,返回 file_id。
func uploadReadyInit(t *testing.T, h *Handler, user, mime string, data []byte) string {
	t.Helper()
	id := mustInitiate(t, h, user, map[string]any{
		"name": "f.bin", "size": len(data), "sha256": shaHex(data),
		"chunk_size": 1 << 20, "mime": mime,
	})
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", user, bytes.NewReader(data)); code != http.StatusOK {
		t.Fatalf("分片: %d %s", code, body)
	}
	if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", user, nil); code != http.StatusOK {
		t.Fatalf("complete: %d %s", code, body)
	}
	return id
}

// TestDownloadAuthSessionMember 属主/会话成员/非成员三态:linked 文件对成员放行。
func TestDownloadAuthSessionMember(t *testing.T) {
	h, db := newHandler(t, nil)
	ctx := context.Background()
	seedUser(t, db, "u2") // 会话成员
	seedUser(t, db, "u3") // 非成员

	// 会话 c1:成员 u1(owner)+u2;u3 非成员
	if err := db.CreateConv(ctx, "c1", "grp", "u1", []string{"u1", "u2"}, time.Now().Unix()); err != nil {
		t.Fatalf("CreateConv: %v", err)
	}

	data := []byte("linked file payload")
	id := uploadReadyInit(t, h, "u1", "application/octet-stream", data)

	// 挂接到 c1 的消息(同事务:ready→linked + 置 conv_id + ref_count+1)
	if _, _, err := db.AttachFileToMessage(ctx, id, &store.MessageDraft{
		ConvID: "c1", SenderID: "u1", Kind: "file", CreatedAt: time.Now().Unix(),
	}); err != nil {
		t.Fatalf("AttachFileToMessage: %v", err)
	}

	// ① 属主永远可下
	if code, body := do(t, h, http.MethodGet, "/files/"+id, "u1", nil); code != http.StatusOK || !bytes.Equal(body, data) {
		t.Fatalf("属主下载应 200+字节一致,实际 %d %q", code, body)
	}
	// ② 会话成员可下(linked + conv_id 非空 + IsMember)
	if code, body := do(t, h, http.MethodGet, "/files/"+id, "u2", nil); code != http.StatusOK || !bytes.Equal(body, data) {
		t.Fatalf("会话成员下载应 200+字节一致,实际 %d %q", code, body)
	}
	// ③ 非成员 404 + ERR_FILE_NOT_FOUND(IDOR 不泄露存在性)
	if code, body := do(t, h, http.MethodGet, "/files/"+id, "u3", nil); code != http.StatusNotFound || errCode(t, body) != ErrFileNotFound {
		t.Fatalf("非成员下载应 404+ERR_FILE_NOT_FOUND,实际 %d %s", code, body)
	}
}

// TestDownloadAuthUnlinkedOwnerOnly 未挂接文件(conv_id NULL)对非属主维持 404,
// 即便请求者是某会话成员——成员资格只在文件已挂接到该会话时才生效。
func TestDownloadAuthUnlinkedOwnerOnly(t *testing.T) {
	h, db := newHandler(t, nil)
	ctx := context.Background()
	seedUser(t, db, "u2")
	if err := db.CreateConv(ctx, "c1", "grp", "u1", []string{"u1", "u2"}, time.Now().Unix()); err != nil {
		t.Fatalf("CreateConv: %v", err)
	}

	data := []byte("private payload")
	id := uploadReadyInit(t, h, "u1", "application/octet-stream", data)

	if code, body := do(t, h, http.MethodGet, "/files/"+id, "u2", nil); code != http.StatusNotFound || errCode(t, body) != ErrFileNotFound {
		t.Fatalf("未挂接文件对非属主应 404,实际 %d %s", code, body)
	}
	if code, body := do(t, h, http.MethodGet, "/files/"+id, "u1", nil); code != http.StatusOK || !bytes.Equal(body, data) {
		t.Fatalf("属主下载未挂接文件应 200,实际 %d %q", code, body)
	}
}

// TestDownloadAuthMemberRemovedFromConv 成员被移出会话后不可再下(成员判定即席查,
// 非缓存):删除 c1 中 u2 的成员行 → u2 下载 linked 文件回 404。
func TestDownloadAuthMemberRemovedFromConv(t *testing.T) {
	h, db := newHandler(t, nil)
	ctx := context.Background()
	seedUser(t, db, "u2")
	if err := db.CreateConv(ctx, "c1", "grp", "u1", []string{"u1", "u2"}, time.Now().Unix()); err != nil {
		t.Fatalf("CreateConv: %v", err)
	}
	data := []byte("member then removed")
	id := uploadReadyInit(t, h, "u1", "application/octet-stream", data)
	if _, _, err := db.AttachFileToMessage(ctx, id, &store.MessageDraft{
		ConvID: "c1", SenderID: "u1", Kind: "file", CreatedAt: time.Now().Unix(),
	}); err != nil {
		t.Fatalf("AttachFileToMessage: %v", err)
	}
	if code, _ := do(t, h, http.MethodGet, "/files/"+id, "u2", nil); code != http.StatusOK {
		t.Fatalf("移除前成员下载应 200,实际 %d", code)
	}
	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.Exec(`DELETE FROM conversation_members WHERE conv_id='c1' AND user_id='u2'`)
		return e
	}); err != nil {
		t.Fatalf("移除成员: %v", err)
	}
	if code, body := do(t, h, http.MethodGet, "/files/"+id, "u2", nil); code != http.StatusNotFound || errCode(t, body) != ErrFileNotFound {
		t.Fatalf("移除成员后下载应 404,实际 %d %s", code, body)
	}
}
