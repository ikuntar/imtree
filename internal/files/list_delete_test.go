// 「我的文件」列表 + 删除(前端第三批 #4)的行为测试。
// 覆盖:只列本人/不含 uploading、status 过滤、keyset 游标翻页(含 initiated_at
// 并列时的 id 次序)、属主删除立即释放磁盘与配额、墓碑保留、非属主 403、
// 已删重删幂等、墓碑读取一律 410 + name/size(且不读盘)。
//
// 数据构造:直接 INSERT files 行(可控 initiated_at/status,免走完整上传流程),
// 需要"盘上有主对象"的用例再按 blobs/<id>/main 布局写一份真实文件。
package files

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"imtree/internal/store"
)

// seededFile 一行待落库的 files(测试构造器参数)。
type seededFile struct {
	ID     string // 必须只含 [0-9a-f](validFileID)
	Owner  string
	Name   string
	Status string // ready|linked|deleted|uploading
	Size   int64
	At     int64  // initiated_at(排序键)
	ConvID string // 空=未挂接
	MIME   string
	OnDisk bool // 是否写 blobs/<id>/main 真实字节
}

// seedRow 落一行 files(completed_at 对 ready/linked 置位,uploading 留 NULL)。
func seedRow(t *testing.T, h *Handler, db *store.DB, f seededFile) {
	t.Helper()
	mime := f.MIME
	if mime == "" {
		mime = "application/octet-stream"
	}
	var conv, completed any
	if f.ConvID != "" {
		conv = f.ConvID
	}
	if f.Status == "ready" || f.Status == "linked" {
		completed = f.At
	}
	if _, err := db.ExecRaw(context.Background(),
		`INSERT INTO files(id,owner_id,conv_id,name,size,sha256,path,mime,chunk_size,
		                   status,initiated_at,completed_at,created_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		f.ID, f.Owner, conv, f.Name, f.Size, strings.Repeat("a", 64),
		"blobs/"+f.ID, mime, 1<<20, f.Status, f.At, completed, f.At); err != nil {
		t.Fatalf("seed files %s: %v", f.ID, err)
	}
	if f.OnDisk {
		if err := os.MkdirAll(filepath.Dir(h.blobs.mainPath(f.ID)), 0o750); err != nil {
			t.Fatalf("建 blob 目录 %s: %v", f.ID, err)
		}
		if err := os.WriteFile(h.blobs.mainPath(f.ID),
			bytes.Repeat([]byte("x"), int(f.Size)), 0o600); err != nil {
			t.Fatalf("写主对象 %s: %v", f.ID, err)
		}
	}
}

// listIDs 取 GET /files 应答里的 id 序列与 next_cursor。
func listIDs(t *testing.T, body []byte) (ids []string, next string) {
	t.Helper()
	m := decodeJSON(t, body)
	arr, ok := m["files"].([]any)
	if !ok {
		t.Fatalf("应答缺 files 数组: %s", body)
	}
	for _, it := range arr {
		obj, _ := it.(map[string]any)
		id, _ := obj["id"].(string)
		ids = append(ids, id)
	}
	next, _ = m["next_cursor"].(string)
	return ids, next
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestListFilesOnlyMineExcludesUploading ①只列本人、不含 uploading、字段齐备。
func TestListFilesOnlyMineExcludesUploading(t *testing.T) {
	h, db := newHandler(t, nil)
	seedUser(t, db, "u2")
	seedRow(t, h, db, seededFile{ID: "aa01", Owner: "u1", Name: "a.txt", Status: "ready", Size: 11, At: 1000})
	seedRow(t, h, db, seededFile{ID: "aa02", Owner: "u1", Name: "b.txt", Status: "linked", Size: 22, At: 2000, ConvID: "c1"})
	seedRow(t, h, db, seededFile{ID: "aa03", Owner: "u1", Name: "up.bin", Status: "uploading", Size: 33, At: 3000})
	seedRow(t, h, db, seededFile{ID: "bb01", Owner: "u2", Name: "other.txt", Status: "ready", Size: 44, At: 1500})

	code, body := do(t, h, http.MethodGet, "/files", "u1", nil)
	if code != http.StatusOK {
		t.Fatalf("列表应 200,实际 %d: %s", code, body)
	}
	ids, next := listIDs(t, body)
	if want := []string{"aa02", "aa01"}; !equalStrings(ids, want) {
		t.Fatalf("应只列本人非 uploading 文件且 initiated_at DESC,实际 %v", ids)
	}
	if next != "" {
		t.Fatalf("不足一页时 next_cursor 应为空,实际 %q", next)
	}
	// 字段契约:id,name,size,mime,status,conv_id,created_at,hold_until,thumb_status
	item := decodeJSON(t, body)["files"].([]any)[0].(map[string]any)
	for _, k := range []string{"id", "name", "size", "mime", "status", "conv_id",
		"created_at", "hold_until", "thumb_status"} {
		if _, ok := item[k]; !ok {
			t.Fatalf("列表项缺字段 %q: %s", k, body)
		}
	}
	if item["conv_id"] != "c1" {
		t.Fatalf("已挂接文件 conv_id 应为会话 id,实际 %v", item["conv_id"])
	}
	if item["hold_until"] != nil {
		t.Fatalf("无 hold 时 hold_until 应为 null,实际 %v", item["hold_until"])
	}
	if got, _ := item["created_at"].(float64); int64(got) != 2000000 {
		t.Fatalf("created_at 应为 initiated_at(2000)×1000=2000000 毫秒,实际 %v", item["created_at"])
	}
	// 未鉴权 → 401(fail closed)
	if code, body := do(t, h, http.MethodGet, "/files", "", nil); code != http.StatusUnauthorized || errCode(t, body) != ErrNotAuthenticated {
		t.Fatalf("未鉴权列表应 401+ERR_NOT_AUTHENTICATED,实际 %d %s", code, body)
	}
}

// TestListFilesStatusFilter ②status 过滤:三个合法值生效,非法值/uploading 退化为不限。
func TestListFilesStatusFilter(t *testing.T) {
	h, db := newHandler(t, nil)
	seedRow(t, h, db, seededFile{ID: "aa01", Owner: "u1", Name: "r.txt", Status: "ready", Size: 1, At: 1000})
	seedRow(t, h, db, seededFile{ID: "aa02", Owner: "u1", Name: "l.txt", Status: "linked", Size: 2, At: 2000, ConvID: "c1"})
	seedRow(t, h, db, seededFile{ID: "aa03", Owner: "u1", Name: "d.txt", Status: "deleted", Size: 3, At: 3000})
	seedRow(t, h, db, seededFile{ID: "aa04", Owner: "u1", Name: "u.bin", Status: "uploading", Size: 4, At: 4000})

	// status=uploading 不是可列状态 → 退化为「不限」;bogus 同理(非法过滤值不报错)
	cases := []struct {
		query string
		want  []string
	}{
		{"?status=ready", []string{"aa01"}},
		{"?status=linked", []string{"aa02"}},
		{"?status=deleted", []string{"aa03"}}, // 墓碑仍可列(前端展示「已删除」)
		{"?status=uploading", []string{"aa03", "aa02", "aa01"}},
		{"?status=bogus", []string{"aa03", "aa02", "aa01"}},
		{"", []string{"aa03", "aa02", "aa01"}},
	}
	for _, tc := range cases {
		code, body := do(t, h, http.MethodGet, "/files"+tc.query, "u1", nil)
		if code != http.StatusOK {
			t.Fatalf("%q 应 200,实际 %d: %s", tc.query, code, body)
		}
		if ids, _ := listIDs(t, body); !equalStrings(ids, tc.want) {
			t.Fatalf("%q 期望 %v,实际 %v", tc.query, tc.want, ids)
		}
	}
	// limit 非整数 → 400(参数错不静默)
	if code, body := do(t, h, http.MethodGet, "/files?limit=abc", "u1", nil); code != http.StatusBadRequest || errCode(t, body) != ErrBadRequest {
		t.Fatalf("limit 非法应 400+ERR_BAD_REQUEST,实际 %d %s", code, body)
	}
}

// TestListFilesCursorPagination ③keyset 翻页:顺序稳定、并列 initiated_at 按 id DESC、
// 最后一页 next_cursor 为空、游标不存在则从头发。
func TestListFilesCursorPagination(t *testing.T) {
	h, db := newHandler(t, nil)
	for i, at := range []int64{100, 200, 300, 400, 500} {
		id := []string{"aa01", "aa02", "aa03", "aa04", "aa05"}[i]
		seedRow(t, h, db, seededFile{ID: id, Owner: "u1", Name: id + ".txt", Status: "ready", Size: 1, At: at})
	}
	// 与 aa03 同一 initiated_at:次序由 id DESC 定(aa06 > aa03)
	seedRow(t, h, db, seededFile{ID: "aa06", Owner: "u1", Name: "tie.txt", Status: "ready", Size: 1, At: 300})

	// 全序:initiated_at DESC 为主键(aa05=500,aa04=400,aa06/aa03=300,aa02=200,aa01=100),
	// 同 initiated_at 由 id DESC 决胜(aa06 在 aa03 前)。
	want := []string{"aa05", "aa04", "aa06", "aa03", "aa02", "aa01"}
	code, body := do(t, h, http.MethodGet, "/files?limit=2", "u1", nil)
	if code != http.StatusOK {
		t.Fatalf("首页应 200,实际 %d: %s", code, body)
	}
	ids, next := listIDs(t, body)
	if !equalStrings(ids, want[:2]) || next != "aa04" {
		t.Fatalf("第 1 页期望 %v/游标 aa04,实际 %v/%q", want[:2], ids, next)
	}
	code, body = do(t, h, http.MethodGet, "/files?limit=2&cursor="+next, "u1", nil)
	if code != http.StatusOK {
		t.Fatalf("第 2 页应 200,实际 %d: %s", code, body)
	}
	ids, next = listIDs(t, body)
	if !equalStrings(ids, want[2:4]) || next != "aa03" {
		t.Fatalf("第 2 页期望 %v/游标 aa03,实际 %v/%q", want[2:4], ids, next)
	}
	code, body = do(t, h, http.MethodGet, "/files?limit=2&cursor="+next, "u1", nil)
	ids, next = listIDs(t, body)
	if !equalStrings(ids, want[4:]) || next != "" {
		t.Fatalf("末页期望 %v/空游标,实际 %v/%q(%d %s)", want[4:], ids, next, code, body)
	}
	// 游标不存在 → 从头发(客户端重放安全)
	code, body = do(t, h, http.MethodGet, "/files?limit=2&cursor=aa99", "u1", nil)
	if ids, _ := listIDs(t, body); code != http.StatusOK || !equalStrings(ids, want[:2]) {
		t.Fatalf("无效游标应从头发,实际 %d %v", code, ids)
	}
}

// TestDeleteOwnerFreesDiskAndQuota ④属主删除:freed_bytes=size、主对象与目录消失、
// 配额立即归还、行留墓碑。
func TestDeleteOwnerFreesDiskAndQuota(t *testing.T) {
	h, db := newHandler(t, nil)
	seedRow(t, h, db, seededFile{ID: "aa01", Owner: "u1", Name: "gone.bin", Status: "ready", Size: 4096, At: 1000, OnDisk: true})
	main := h.blobs.mainPath("aa01")
	if _, err := os.Stat(main); err != nil {
		t.Fatalf("前置:主对象应存在: %v", err)
	}
	if used, err := usedBytes(context.Background(), db, "u1"); err != nil || used != 4096 {
		t.Fatalf("前置配额应 4096,实际 %d/%v", used, err)
	}

	code, body := do(t, h, http.MethodDelete, "/files/aa01", "u1", nil)
	if code != http.StatusOK {
		t.Fatalf("属主删除应 200,实际 %d: %s", code, body)
	}
	m := decodeJSON(t, body)
	if m["status"] != "deleted" {
		t.Fatalf("应答 status 应 deleted: %s", body)
	}
	if freed, _ := m["freed_bytes"].(float64); int64(freed) != 4096 {
		t.Fatalf("freed_bytes 应 4096,实际 %v", m["freed_bytes"])
	}
	// 磁盘立即释放:主对象与空目录都不在
	if _, err := os.Stat(main); !os.IsNotExist(err) {
		t.Fatalf("主对象应已删除,stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Dir(main)); !os.IsNotExist(err) {
		t.Fatalf("blob 目录应已移除,stat err=%v", err)
	}
	// 配额立即归还(usedBytes 只算非 deleted)
	if used, err := usedBytes(context.Background(), db, "u1"); err != nil || used != 0 {
		t.Fatalf("删除后配额应 0,实际 %d/%v", used, err)
	}
	// 行留墓碑(历史消息附件据此显示「文件名 · 已删除」)
	var status, name string
	var size int64
	if err := db.QueryRow(context.Background(),
		`SELECT status, name, size FROM files WHERE id='aa01'`).Scan(&status, &name, &size); err != nil {
		t.Fatalf("墓碑行应保留: %v", err)
	}
	if status != "deleted" || name != "gone.bin" || size != 4096 {
		t.Fatalf("墓碑应 deleted/name/size 保留,实际 %q/%q/%d", status, name, size)
	}
	_, body = do(t, h, http.MethodGet, "/files?status=deleted", "u1", nil)
	if ids, _ := listIDs(t, body); !equalStrings(ids, []string{"aa01"}) {
		t.Fatalf("墓碑应出现在 status=deleted 列表,实际 %v", ids)
	}
	_, body = do(t, h, http.MethodGet, "/files?status=ready", "u1", nil)
	if ids, _ := listIDs(t, body); len(ids) != 0 {
		t.Fatalf("已删文件不应再出现在 ready 列表: %s", body)
	}
}

// TestDeleteLinkedFileAllowed ⑤已被消息引用(linked)的文件照样删(产品拍板:不 409)。
func TestDeleteLinkedFileAllowed(t *testing.T) {
	h, db := newHandler(t, nil)
	seedRow(t, h, db, seededFile{ID: "aa01", Owner: "u1", Name: "sent.bin", Status: "linked",
		Size: 100, At: 1000, ConvID: "c1", OnDisk: true})
	code, body := do(t, h, http.MethodDelete, "/files/aa01", "u1", nil)
	if code != http.StatusOK {
		t.Fatalf("linked 文件删除应 200(不拒绝引用),实际 %d: %s", code, body)
	}
	if freed, _ := decodeJSON(t, body)["freed_bytes"].(float64); int64(freed) != 100 {
		t.Fatalf("freed_bytes 应 100,实际 %s", body)
	}
	if _, err := os.Stat(h.blobs.mainPath("aa01")); !os.IsNotExist(err) {
		t.Fatalf("主对象应已删除,stat err=%v", err)
	}
}

// TestDeletedFileReads410 ⑥删后所有读内容路径 410 + name/size(且不读盘)。
func TestDeletedFileReads410(t *testing.T) {
	h, db := newHandler(t, nil)
	seedRow(t, h, db, seededFile{ID: "aa01", Owner: "u1", Name: "pic.png", Status: "ready",
		Size: 1234, At: 1000, OnDisk: true, MIME: "image/png"})
	if code, body := do(t, h, http.MethodDelete, "/files/aa01", "u1", nil); code != http.StatusOK {
		t.Fatalf("删除: %d %s", code, body)
	}
	reads := []struct{ method, path string }{
		{http.MethodGet, "/files/aa01"},
		{http.MethodGet, "/files/aa01/thumb?size=256"},
		{http.MethodPut, "/files/aa01/chunks/0"},
		{http.MethodPost, "/files/aa01/complete"},
		{http.MethodPost, "/files/aa01/hold"},
		{http.MethodPost, "/files/aa01/release"},
	}
	for _, rc := range reads {
		code, body := do(t, h, rc.method, rc.path, "u1", nil)
		if code != http.StatusGone {
			t.Fatalf("%s %s 应 410,实际 %d: %s", rc.method, rc.path, code, body)
		}
		m := decodeJSON(t, body)
		e, ok := m["error"].(map[string]any)
		if !ok {
			t.Fatalf("%s %s 应答应为 error 包装: %s", rc.method, rc.path, body)
		}
		if e["code"] != ErrFileDeleted {
			t.Fatalf("%s %s 应 ERR_FILE_DELETED,实际 %v", rc.method, rc.path, e["code"])
		}
		if e["name"] != "pic.png" {
			t.Fatalf("%s %s 应带 name=pic.png,实际 %v", rc.method, rc.path, e["name"])
		}
		if sz, _ := e["size"].(float64); int64(sz) != 1234 {
			t.Fatalf("%s %s 应带 size=1234,实际 %v", rc.method, rc.path, e["size"])
		}
	}
}

// TestDeleteNotOwner403 ⑦非属主删 403 且不改数据;不存在 404;非法 id 404。
func TestDeleteNotOwner403(t *testing.T) {
	h, db := newHandler(t, nil)
	seedUser(t, db, "u2")
	seedRow(t, h, db, seededFile{ID: "aa01", Owner: "u1", Name: "mine.bin", Status: "ready",
		Size: 10, At: 1000, OnDisk: true})

	code, body := do(t, h, http.MethodDelete, "/files/aa01", "u2", nil)
	if code != http.StatusForbidden || errCode(t, body) != ErrScopeDenied {
		t.Fatalf("非属主删除应 403+ERR_SCOPE_DENIED,实际 %d %s", code, body)
	}
	var status string
	if err := db.QueryRow(context.Background(),
		`SELECT status FROM files WHERE id='aa01'`).Scan(&status); err != nil {
		t.Fatalf("查状态: %v", err)
	}
	if status != "ready" {
		t.Fatalf("越权删除不得改状态,实际 %q", status)
	}
	if _, err := os.Stat(h.blobs.mainPath("aa01")); err != nil {
		t.Fatalf("越权删除不得动盘: %v", err)
	}
	if code, body := do(t, h, http.MethodDelete, "/files/aa99", "u1", nil); code != http.StatusNotFound || errCode(t, body) != ErrFileNotFound {
		t.Fatalf("不存在应 404+ERR_FILE_NOT_FOUND,实际 %d %s", code, body)
	}
	if code, body := do(t, h, http.MethodDelete, "/files/ZZZ", "u1", nil); code != http.StatusNotFound || errCode(t, body) != ErrFileNotFound {
		t.Fatalf("非法 id 应 404+ERR_FILE_NOT_FOUND,实际 %d %s", code, body)
	}
	if code, body := do(t, h, http.MethodDelete, "/files", "u1", nil); code != http.StatusBadRequest || errCode(t, body) != ErrBadRequest {
		t.Fatalf("DELETE /files 缺 id 应 400+ERR_BAD_REQUEST,实际 %d %s", code, body)
	}
}

// TestDeletedAttachmentMemberGets410 ⑨历史消息接收者(会话成员)读被删附件:
// 410 + name/size(渲染「文件名 · 已删除」);群外用户仍 404(不泄露存在性)。
func TestDeletedAttachmentMemberGets410(t *testing.T) {
	h, db := newHandler(t, nil)
	ctx := context.Background()
	seedUser(t, db, "u2") // 会话成员
	seedUser(t, db, "u3") // 非成员
	if err := db.CreateConv(ctx, "c1", "grp", "u1", []string{"u1", "u2"}, time.Now().Unix()); err != nil {
		t.Fatalf("CreateConv: %v", err)
	}
	data := []byte("attachment payload")
	id := uploadReadyInit(t, h, "u1", "application/octet-stream", data)
	if _, _, err := db.AttachFileToMessage(ctx, id, &store.MessageDraft{
		ConvID: "c1", SenderID: "u1", Kind: "file", CreatedAt: time.Now().Unix(),
	}); err != nil {
		t.Fatalf("AttachFileToMessage: %v", err)
	}
	// 已挂接(linked)也照删,不 409(产品拍板)
	if code, body := do(t, h, http.MethodDelete, "/files/"+id, "u1", nil); code != http.StatusOK {
		t.Fatalf("属主删除已挂接文件应 200,实际 %d: %s", code, body)
	}
	// 会话成员:410 + name/size(历史消息附件显示「文件名 · 已删除」)
	code, body := do(t, h, http.MethodGet, "/files/"+id, "u2", nil)
	if code != http.StatusGone {
		t.Fatalf("会话成员读已删附件应 410,实际 %d: %s", code, body)
	}
	e, _ := decodeJSON(t, body)["error"].(map[string]any)
	if e["code"] != ErrFileDeleted || e["name"] != "f.bin" {
		t.Fatalf("成员应得 ERR_FILE_DELETED + name=f.bin,实际 %s", body)
	}
	// 群外用户:404(IDOR 不泄露墓碑存在性)
	if code, body := do(t, h, http.MethodGet, "/files/"+id, "u3", nil); code != http.StatusNotFound || errCode(t, body) != ErrFileNotFound {
		t.Fatalf("群外用户应 404+ERR_FILE_NOT_FOUND,实际 %d %s", code, body)
	}
}

// TestDeleteAlreadyDeletedIdempotent ⑧已删再删:200 且 freed_bytes=0。
func TestDeleteAlreadyDeletedIdempotent(t *testing.T) {
	h, db := newHandler(t, nil)
	seedRow(t, h, db, seededFile{ID: "aa01", Owner: "u1", Name: "twice.bin", Status: "ready",
		Size: 512, At: 1000, OnDisk: true})
	if code, body := do(t, h, http.MethodDelete, "/files/aa01", "u1", nil); code != http.StatusOK {
		t.Fatalf("首次删除应 200,实际 %d: %s", code, body)
	}
	code, body := do(t, h, http.MethodDelete, "/files/aa01", "u1", nil)
	if code != http.StatusOK {
		t.Fatalf("重复删除应 200(幂等),实际 %d: %s", code, body)
	}
	m := decodeJSON(t, body)
	if m["status"] != "deleted" {
		t.Fatalf("重复删除 status 应 deleted: %s", body)
	}
	if freed, _ := m["freed_bytes"].(float64); int64(freed) != 0 {
		t.Fatalf("重复删除 freed_bytes 应 0(无二次释放),实际 %v", m["freed_bytes"])
	}
	var status string
	var deletedAt any
	if err := db.QueryRow(context.Background(),
		`SELECT status, deleted_at FROM files WHERE id='aa01'`).Scan(&status, &deletedAt); err != nil {
		t.Fatalf("查状态: %v", err)
	}
	if status != "deleted" || deletedAt == nil {
		t.Fatalf("墓碑应 deleted 且 deleted_at 非空,实际 %q/%v", status, deletedAt)
	}
}
