// conv_files_test.go:GET /v1/convs/{id}/files 端到端行为(真 *store.DB 内存库 +
// 真 *auth.Service)。覆盖:seq 倒序、同消息附件不拆页的游标分页、kind/q 过滤、
// 非成员 404、已解散群 404、已删文件/已撤回消息/悬空引用不返回、参数校验。
package adminapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"imtree/internal/store"
)

// cfEnv 一次测试的装配(alice=群主,bob=成员,admin=非成员管理员)。
type cfEnv struct {
	h     *Handler
	db    *store.DB
	conv  string
	alice string
	bob   string
	admin string
}

func cfNewEnv(t *testing.T) *cfEnv {
	t.Helper()
	h, db, svc := cpNewHandler(t)
	e := &cfEnv{
		h:     h,
		db:    db,
		alice: cpToken(t, svc, "u-alice", "dev-cf-a").AccessToken,
		bob:   cpToken(t, svc, "u-bob", "dev-cf-b").AccessToken,
		admin: cpToken(t, svc, "u-admin", "dev-cf-x").AccessToken,
	}
	rec := cpDo(h, http.MethodPost, "/v1/convs", `{"type":"grp","members":["u-bob"]}`, e.alice)
	if rec.Code != http.StatusOK {
		t.Fatalf("建群: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ConvID string `json:"conv_id"`
	}
	cpJSON(t, rec, &created)
	e.conv = created.ConvID
	return e
}

// cfInsertFile 直接落一行 files(附件列表只读 name/mime/size/status/thumb_status)。
func cfInsertFile(t *testing.T, db *store.DB, id, name, mime, status string, size int64) {
	t.Helper()
	err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO files(id,owner_id,name,size,sha256,path,mime,status,initiated_at,created_at)
			VALUES(?, 'u-alice', ?, ?, 'deadbeef', ?, ?, ?, 1, 1)`,
			id, name, size, "blobs/"+id, mime, status)
		return e
	})
	if err != nil {
		t.Fatalf("insert file %s: %v", id, err)
	}
}

// cfAtt 构造 attachments JSON 数组(Q12 schema:[{file_id,kind,...}])。
func cfAtt(t *testing.T, items ...[2]string) string {
	t.Helper()
	type att struct {
		FileID string `json:"file_id"`
		Kind   string `json:"kind"`
	}
	arr := make([]att, 0, len(items))
	for _, it := range items {
		arr = append(arr, att{FileID: it[0], Kind: it[1]})
	}
	b, err := json.Marshal(arr)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// cfSeed 造消息(seq 由 InsertMessage 顺序分配):
//
//	seq1 text(无附件)
//	seq2 file  [f-report]                    ← q/kind 过滤目标
//	seq3 image [f-cat(image), f-notes(file)]  ← 同消息双附件(分页边界)
//	seq4 file  [f-gone](files.status=deleted) ← 已删文件
//	seq5 image [f-revoked] 后撤回             ← 已撤回消息
//	seq6 file  [f-dangling](files 无此行)     ← 悬空引用
func cfSeed(t *testing.T, e *cfEnv) (seq2, seq3, seq5 int64) {
	t.Helper()
	cfInsertFile(t, e.db, "f-report", "Report.PDF", "application/pdf", "linked", 111)
	cfInsertFile(t, e.db, "f-cat", "cat.jpg", "image/jpeg", "linked", 222)
	cfInsertFile(t, e.db, "f-notes", "notes.txt", "text/plain", "linked", 333)
	cfInsertFile(t, e.db, "f-gone", "gone.bin", "application/octet-stream", "deleted", 444)
	cfInsertFile(t, e.db, "f-revoked", "secret.png", "image/png", "linked", 555)

	ctx := context.Background()
	ins := func(kind, atts string, ts int64) int64 {
		seq, dup, err := e.db.InsertMessage(ctx, e.conv, "u-alice", "", kind, "", atts, "", ts)
		if err != nil || dup {
			t.Fatalf("insert message kind=%s: seq=%d dup=%v err=%v", kind, seq, dup, err)
		}
		return seq
	}
	ins("text", "", 1001)
	seq2 = ins("file", cfAtt(t, [2]string{"f-report", "file"}), 1002)
	seq3 = ins("image", cfAtt(t, [2]string{"f-cat", "image"}, [2]string{"f-notes", "file"}), 1003)
	ins("file", cfAtt(t, [2]string{"f-gone", "file"}), 1004)
	seq5 = ins("image", cfAtt(t, [2]string{"f-revoked", "image"}), 1005)
	ins("file", cfAtt(t, [2]string{"f-dangling", "file"}), 1006)
	if err := e.db.RevokeMessage(ctx, e.conv, seq5, 2000); err != nil {
		t.Fatalf("撤回 seq=%d: %v", seq5, err)
	}
	return seq2, seq3, seq5
}

// cfFile 响应里的附件行(字段与 store.ConvFileRow 对齐)。
type cfFile struct {
	FileID      string `json:"file_id"`
	Name        string `json:"name"`
	Mime        string `json:"mime"`
	Size        int64  `json:"size"`
	Kind        string `json:"kind"`
	ThumbStatus string `json:"thumb_status"`
	Seq         int64  `json:"seq"`
	SenderID    string `json:"sender_id"`
	MsgTs       int64  `json:"msg_ts"`
}

type cfResp struct {
	Files      []cfFile `json:"files"`
	NextCursor string   `json:"next_cursor"`
}

func cfGet(t *testing.T, e *cfEnv, query, token string) cfResp {
	t.Helper()
	rec := cpDo(e.h, http.MethodGet, "/v1/convs/"+e.conv+"/files"+query, "", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET files%s: %d %s", query, rec.Code, rec.Body.String())
	}
	var out cfResp
	cpJSON(t, rec, &out)
	return out
}

func cfIDs(rows []cfFile) []string {
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = r.FileID
	}
	return ids
}

// TestConvFilesListFilterAndPaging 正常成员:seq 倒序 + 分页 + kind/q 过滤。
func TestConvFilesListFilterAndPaging(t *testing.T) {
	e := cfNewEnv(t)
	seq2, seq3, _ := cfSeed(t, e)

	// ① 全量:seq 倒序,同消息两附件相邻;已删/已撤回/悬空全部不出现。
	all := cfGet(t, e, "", e.alice)
	if got, want := cfIDs(all.Files), []string{"f-cat", "f-notes", "f-report"}; !equalStrings(got, want) {
		t.Fatalf("附件顺序/过滤不符: got %v want %v (body=%+v)", got, want, all.Files)
	}
	if all.NextCursor != "" {
		t.Fatalf("末页 next_cursor 应为空串,实际 %q", all.NextCursor)
	}
	if all.Files[0].Seq != seq3 || all.Files[1].Seq != seq3 || all.Files[2].Seq != seq2 {
		t.Fatalf("seq 应为 [%d %d %d],实际 [%d %d %d]",
			seq3, seq3, seq2, all.Files[0].Seq, all.Files[1].Seq, all.Files[2].Seq)
	}
	f := all.Files[0]
	if f.Name != "cat.jpg" || f.Mime != "image/jpeg" || f.Size != 222 || f.Kind != "image" ||
		f.SenderID != "u-alice" || f.MsgTs != 1003*1000 {
		t.Fatalf("附件字段不符: %+v", f)
	}

	// ② kind 过滤。
	if got, want := cfIDs(cfGet(t, e, "?kind=image", e.alice).Files), []string{"f-cat"}; !equalStrings(got, want) {
		t.Fatalf("kind=image: got %v want %v", got, want)
	}
	if got, want := cfIDs(cfGet(t, e, "?kind=file", e.alice).Files), []string{"f-notes", "f-report"}; !equalStrings(got, want) {
		t.Fatalf("kind=file: got %v want %v", got, want)
	}

	// ③ q 大小写不敏感子串;无命中 → 空数组。
	if got, want := cfIDs(cfGet(t, e, "?q=REPORT", e.alice).Files), []string{"f-report"}; !equalStrings(got, want) {
		t.Fatalf("q=REPORT: got %v want %v", got, want)
	}
	if got, want := cfIDs(cfGet(t, e, "?q=.pdf", e.alice).Files), []string{"f-report"}; !equalStrings(got, want) {
		t.Fatalf("q=.pdf: got %v want %v", got, want)
	}
	if empty := cfGet(t, e, "?q=zzz", e.alice); len(empty.Files) != 0 || empty.NextCursor != "" {
		t.Fatalf("q=zzz 应为空页,实际 %+v", empty)
	}

	// ④ 分页:limit=2 时 seq3 的两附件同页返回,游标=seq3;下一页拿 seq2。
	p1 := cfGet(t, e, "?limit=2", e.alice)
	if got, want := cfIDs(p1.Files), []string{"f-cat", "f-notes"}; !equalStrings(got, want) {
		t.Fatalf("第 1 页: got %v want %v", got, want)
	}
	if p1.NextCursor != strconv.FormatInt(seq3, 10) {
		t.Fatalf("第 1 页 next_cursor 应为 %d,实际 %q", seq3, p1.NextCursor)
	}
	p2 := cfGet(t, e, "?limit=2&cursor="+p1.NextCursor, e.alice)
	if got, want := cfIDs(p2.Files), []string{"f-report"}; !equalStrings(got, want) {
		t.Fatalf("第 2 页: got %v want %v", got, want)
	}
	if p2.Files[0].Seq != seq2 || p2.NextCursor != "" {
		t.Fatalf("第 2 页应为末页 seq=%d: %+v", seq2, p2)
	}

	// ⑤ kind 与 q 组合过滤。
	if got, want := cfIDs(cfGet(t, e, "?kind=file&q=NOTES", e.alice).Files), []string{"f-notes"}; !equalStrings(got, want) {
		t.Fatalf("kind=file&q=NOTES: got %v want %v", got, want)
	}
}

// TestConvFilesExcludesDeletedAndRevoked 显式断言墓碑与已删文件不出现在任何页。
func TestConvFilesExcludesDeletedAndRevoked(t *testing.T) {
	e := cfNewEnv(t)
	cfSeed(t, e)
	for _, q := range []string{"", "?kind=all"} {
		for _, f := range cfGet(t, e, q, e.alice).Files {
			switch f.FileID {
			case "f-gone", "f-revoked", "f-dangling":
				t.Fatalf("墓碑/已删/悬空文件不应返回: %+v", f)
			}
		}
	}
}

// TestConvFilesNonMember404 非成员(即便是 admin)不泄露会话存在性。
func TestConvFilesNonMember404(t *testing.T) {
	e := cfNewEnv(t)
	cfSeed(t, e)
	rec := cpDo(e.h, http.MethodGet, "/v1/convs/"+e.conv+"/files", "", e.admin)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "ERR_NOT_FOUND") {
		t.Fatalf("非成员应 404 ERR_NOT_FOUND,实际 %d %s", rec.Code, rec.Body.String())
	}
	// 成员 bob 可正常读。
	if got := cfGet(t, e, "", e.bob); len(got.Files) != 3 {
		t.Fatalf("成员 bob 应见 3 条附件,实际 %d", len(got.Files))
	}
}

// TestConvFilesDissolved404 解散清空成员关系后,原群主同样 404。
func TestConvFilesDissolved404(t *testing.T) {
	e := cfNewEnv(t)
	cfSeed(t, e)
	if rec := cpDo(e.h, http.MethodPost, "/v1/convs/"+e.conv+"/dissolve", "", e.alice); rec.Code != http.StatusOK {
		t.Fatalf("解散: %d %s", rec.Code, rec.Body.String())
	}
	rec := cpDo(e.h, http.MethodGet, "/v1/convs/"+e.conv+"/files", "", e.alice)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "ERR_NOT_FOUND") {
		t.Fatalf("已解散会话应 404 ERR_NOT_FOUND,实际 %d %s", rec.Code, rec.Body.String())
	}
}

// TestConvFilesParamValidation 参数/方法闸。
func TestConvFilesParamValidation(t *testing.T) {
	e := cfNewEnv(t)
	cfSeed(t, e)
	for _, q := range []string{
		"?limit=0", "?limit=201", "?limit=abc",
		"?cursor=0", "?cursor=-1", "?cursor=abc",
		"?kind=audio", "?kind=bogus",
	} {
		rec := cpDo(e.h, http.MethodGet, "/v1/convs/"+e.conv+"/files"+q, "", e.alice)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "ERR_BAD_REQUEST") {
			t.Fatalf("%s 应 400 ERR_BAD_REQUEST,实际 %d %s", q, rec.Code, rec.Body.String())
		}
	}
	if rec := cpDo(e.h, http.MethodPost, "/v1/convs/"+e.conv+"/files", "", e.alice); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST 应 405,实际 %d %s", rec.Code, rec.Body.String())
	}
	if rec := cpDo(e.h, http.MethodGet, "/v1/convs/"+e.conv+"/files", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("无凭证应 401,实际 %d", rec.Code)
	}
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
