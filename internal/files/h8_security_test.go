// H-8 安全/并发回归:原子配额、缩略图池与关停、GC 缩略图清扫、撤回后的文件释放。
// 同包测试,复用 files_test.go 的 newHandler/do/doJSON/errCode 脚手架。
package files

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"imtree/internal/config"
)

// h8Initiate 并发安全的 initiate 请求(goroutine 内不能用 t.Fatalf)。
func h8Initiate(h *Handler, name string, size int64) int {
	body, _ := json.Marshal(map[string]any{
		"name": name, "size": size, "sha256": strings.Repeat("a", 64),
	})
	req := httptest.NewRequest(http.MethodPost, "/files", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok-u1")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// TestConcurrentInitiateQuotaAtomic 并发 POST /files 不得突破配额:
// 配额校验与 uploading 行写入必须同事务;users.quota_bytes 覆盖默认值,
// 且恰好等于配额大小的请求必须放行(边界不误拒)。
func TestConcurrentInitiateQuotaAtomic(t *testing.T) {
	t.Run("concurrent exact quota", func(t *testing.T) {
		h, db := newHandler(t, func(c *config.Config) { c.Files.UserQuotaBytes = 1000 })

		const n = 10
		start := make(chan struct{})
		codes := make(chan int, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				codes <- h8Initiate(h, fmt.Sprintf("q-%d", i), 400)
			}(i)
		}
		close(start)
		wg.Wait()
		close(codes)

		created, rejected := 0, 0
		for code := range codes {
			switch code {
			case http.StatusCreated:
				created++
			case http.StatusInsufficientStorage:
				rejected++
			default:
				t.Errorf("未预期状态码 %d", code)
			}
		}
		if created != 2 || rejected != 8 {
			t.Fatalf("配额 1000/请求 400:期望 2 成功 8 拒绝,实际 %d/%d", created, rejected)
		}
		var used int64
		if err := db.QueryRow(context.Background(),
			`SELECT COALESCE(SUM(size),0) FROM files WHERE owner_id='u1' AND status!='deleted'`).Scan(&used); err != nil {
			t.Fatalf("查询已用配额: %v", err)
		}
		if used != 800 {
			t.Fatalf("已用配额 = %d,期望 800(不得突破)", used)
		}
	})

	t.Run("user override and exact boundary", func(t *testing.T) {
		h, db := newHandler(t, func(c *config.Config) { c.Files.UserQuotaBytes = 100000 })
		if err := db.InTx(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE users SET quota_bytes=100 WHERE id='u1'`)
			return err
		}); err != nil {
			t.Fatalf("设用户配额: %v", err)
		}

		if code, body := doJSON(t, h, http.MethodPost, "/files", "u1", map[string]any{
			"name": "exact", "size": 100, "sha256": strings.Repeat("b", 64),
		}); code != http.StatusCreated {
			t.Fatalf("恰好等于配额应放行,实际 %d: %s", code, body)
		}
		if code, body := doJSON(t, h, http.MethodPost, "/files", "u1", map[string]any{
			"name": "over", "size": 1, "sha256": strings.Repeat("c", 64),
		}); code != http.StatusInsufficientStorage || errCode(t, body) != ErrQuotaExceeded {
			t.Fatalf("超额应 507+ERR_QUOTA_EXCEEDED,实际 %d: %s", code, body)
		}
		var used int64
		if err := db.QueryRow(context.Background(),
			`SELECT COALESCE(SUM(size),0) FROM files WHERE owner_id='u1' AND status!='deleted'`).Scan(&used); err != nil {
			t.Fatalf("查询已用配额: %v", err)
		}
		if used != 100 {
			t.Fatalf("已用配额 = %d,期望 100(users.quota_bytes 生效)", used)
		}
	})
}

// TestThumbPoolBoundedAndClose 缩略图池固定 2 worker/队列 64;Close 幂等且等待
// worker 退出,关闭后入队不 panic/不阻塞,队列任务不得为已缺失主对象落 failed 标记。
func TestThumbPoolBoundedAndClose(t *testing.T) {
	h, _ := newHandler(t, nil)
	if defaultThumbWorkers != 2 || defaultThumbQueue != 64 {
		t.Fatalf("池参数 = %d/%d,期望 2/64", defaultThumbWorkers, defaultThumbQueue)
	}
	if cap(h.thumbJobs) != defaultThumbQueue {
		t.Fatalf("队列容量 = %d,期望 %d", cap(h.thumbJobs), defaultThumbQueue)
	}

	missing := filepath.Join(t.TempDir(), "missing-main")
	for i := 0; i < 8; i++ {
		h.enqueueThumb("a1", missing)
	}
	done := make(chan struct{})
	go func() {
		h.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Handler.Close 未在 3s 内返回(worker 泄漏)")
	}
	h.Close()                     // 幂等
	h.enqueueThumb("a1", missing) // 关闭后入队:不 panic、不阻塞
	if got := thumbTerminal(h.cfg.DataDir, "a1"); got != "" {
		t.Fatalf("主对象缺失不应落终态标记,得到 %q", got)
	}
}

// TestGCSweepsThumbsAndOrphans GC:
//   - 回收候选的缩略图/标记/tmp 全部删除;
//   - 无 files 行的孤儿缩略图与 deleted 行的残留缩略图被清扫;
//   - 超 24h 的 .tmp 清理,新鲜 .tmp 保留。
func TestGCSweepsThumbsAndOrphans(t *testing.T) {
	h, db := newHandler(t, nil)
	now := time.Now()
	h.clock = func() time.Time { return now }
	ctx := context.Background()
	dataDir := h.cfg.DataDir

	old := now.Add(-72 * time.Hour).Unix()
	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO files(id,owner_id,name,size,sha256,path,mime,status,initiated_at,completed_at,created_at)
			VALUES('a1','u1','pic',10,?,'blobs/a1','image/jpeg','ready',?,?,?)`,
			strings.Repeat("a", 64), old, old, old); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO files(id,owner_id,name,size,sha256,path,mime,status,initiated_at,created_at,deleted_at)
			VALUES('c3','u1','gone',10,?,'blobs/c3','image/jpeg','deleted',?,?,?)`,
			strings.Repeat("b", 64), old, old, old)
		return err
	}); err != nil {
		t.Fatalf("种子文件行: %v", err)
	}

	mainPath := h.blobs.mainPath("a1")
	if err := os.MkdirAll(filepath.Dir(mainPath), 0o750); err != nil {
		t.Fatalf("建 blobs 目录: %v", err)
	}
	if err := os.WriteFile(mainPath, []byte("0123456789"), 0o600); err != nil {
		t.Fatalf("写主对象: %v", err)
	}
	if err := os.MkdirAll(thumbDir(dataDir), 0o750); err != nil {
		t.Fatalf("建 thumbs 目录: %v", err)
	}

	// a1:GC 候选自身的派生档(含 tmp/标记)应随主对象一起清掉。
	a1Paths := []string{
		thumbPath(dataDir, "a1", thumbSizeSmall),
		thumbPath(dataDir, "a1", thumbSizeLarge),
		thumbPath(dataDir, "a1", thumbSizeSmall) + ".tmp",
		thumbPath(dataDir, "a1", thumbSizeLarge) + ".tmp",
		thumbMarkerPath(dataDir, "a1", thumbStatusNone),
		thumbMarkerPath(dataDir, "a1", thumbStatusFailed),
		thumbMarkerPath(dataDir, "a1", thumbStatusNone) + ".tmp",
		thumbMarkerPath(dataDir, "a1", thumbStatusFailed) + ".tmp",
	}
	// b2:无 files 行的孤儿;c3:已 deleted 行的残留;d4:超龄 tmp;e5:新鲜 tmp。
	orphanPaths := []string{
		thumbPath(dataDir, "b2", thumbSizeSmall),
		thumbMarkerPath(dataDir, "b2", thumbStatusFailed),
		thumbPath(dataDir, "c3", thumbSizeLarge),
		thumbMarkerPath(dataDir, "c3", thumbStatusNone),
	}
	oldTmp := thumbPath(dataDir, "d4", thumbSizeSmall) + ".tmp"
	freshTmp := thumbPath(dataDir, "e5", thumbSizeSmall) + ".tmp"
	for _, p := range append(append(append([]string{}, a1Paths...), orphanPaths...), oldTmp, freshTmp) {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatalf("写缩略图产物 %s: %v", p, err)
		}
	}
	if err := os.Chtimes(oldTmp, now.Add(-25*time.Hour), now.Add(-25*time.Hour)); err != nil {
		t.Fatalf("拨旧 tmp 时间: %v", err)
	}

	g := NewGCer(h, time.Hour)
	g.logf = func(string, ...any) {}
	if n := g.Once(ctx); n < 1 {
		t.Fatalf("GC 应回收至少 1 个文件,实际 %d", n)
	}

	for _, p := range a1Paths {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("候选文件的缩略图产物未清除: %s(err=%v)", p, err)
		}
	}
	for _, p := range orphanPaths {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("孤儿/deleted 缩略图未清扫: %s(err=%v)", p, err)
		}
	}
	if _, err := os.Stat(oldTmp); !os.IsNotExist(err) {
		t.Errorf("超龄 .tmp 未清理: %s(err=%v)", oldTmp, err)
	}
	if _, err := os.Stat(freshTmp); err != nil {
		t.Errorf("新鲜 .tmp 不应被清理: %s(err=%v)", freshTmp, err)
	}
	if _, err := os.Stat(mainPath); !os.IsNotExist(err) {
		t.Errorf("主对象未回收: %s(err=%v)", mainPath, err)
	}
	var status string
	if err := db.QueryRow(ctx, `SELECT status FROM files WHERE id='a1'`).Scan(&status); err != nil {
		t.Fatalf("读 GC 后状态: %v", err)
	}
	if status != "deleted" {
		t.Fatalf("GC 后 status = %q,期望 deleted", status)
	}
}

// TestRevokeMessageReleasesFileAndBlocksNonOwner 撤回清 head,最后一个引用撤销后
// 文件回 ready(ref_count=0/conv_id=NULL/linked_at=NULL);原会话成员不再能读下载
// 或缩略图(404),证明授权随挂接关系一起失效。
func TestRevokeMessageReleasesFileAndBlocksNonOwner(t *testing.T) {
	h, db := newHandler(t, nil)
	ctx := context.Background()
	dataDir := h.cfg.DataDir

	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO users(id,name,pass_hash,created_at) VALUES('u2','t2','x',1)`); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO conversations(id,type,seq,rev,created_at) VALUES('c1','grp',1,0,1)`); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO conversation_members(conv_id,user_id,role,joined_at) VALUES
			('c1','u1','owner',1),('c1','u2','member',1)`); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO files(id,owner_id,conv_id,name,size,sha256,path,mime,status,initiated_at,completed_at,linked_at,ref_count,created_at)
			VALUES('ab','u1','c1','pic',10,?,'blobs/ab','image/jpeg','linked',1,1,1,1,1)`,
			strings.Repeat("c", 64)); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO messages(conv_id,seq,sender_id,kind,body,attachments,head,created_at)
			VALUES('c1',1,'u1','image','hi',?,?,1)`,
			`[{"file_id":"ab","name":"pic"}]`,
			`{"reply":{"seq":0},"attachments":[{"file_id":"ab"}]}`)
		return err
	}); err != nil {
		t.Fatalf("种子会话/文件/消息: %v", err)
	}
	// 主对象与一档缩略图就位:撤回前成员 u2 应有读权限(200),撤回后必须 404。
	if err := os.MkdirAll(filepath.Dir(h.blobs.mainPath("ab")), 0o750); err != nil {
		t.Fatalf("建 blobs 目录: %v", err)
	}
	if err := os.WriteFile(h.blobs.mainPath("ab"), []byte("0123456789"), 0o600); err != nil {
		t.Fatalf("写主对象: %v", err)
	}
	if err := os.MkdirAll(thumbDir(dataDir), 0o750); err != nil {
		t.Fatalf("建 thumbs 目录: %v", err)
	}
	if err := os.WriteFile(thumbPath(dataDir, "ab", thumbSizeSmall), []byte("jpeg"), 0o600); err != nil {
		t.Fatalf("写缩略图: %v", err)
	}
	if code, body := do(t, h, http.MethodGet, "/files/ab", "u2", nil); code != http.StatusOK {
		t.Fatalf("撤回前成员下载应 200,实际 %d: %s", code, body)
	}
	if code, body := do(t, h, http.MethodGet, "/files/ab/thumb?size=256", "u2", nil); code != http.StatusOK {
		t.Fatalf("撤回前成员缩略图应 200,实际 %d: %s", code, body)
	}

	if err := db.RevokeMessage(ctx, "c1", 1, time.Now().UnixMilli()); err != nil {
		t.Fatalf("RevokeMessage: %v", err)
	}

	var kind string
	var body, att, head sql.NullString
	if err := db.QueryRow(ctx,
		`SELECT kind, body, attachments, head FROM messages WHERE conv_id='c1' AND seq=1`).
		Scan(&kind, &body, &att, &head); err != nil {
		t.Fatalf("读墓碑行: %v", err)
	}
	if kind != "revoke" || body.Valid || att.Valid || head.Valid {
		t.Fatalf("墓碑应清空 body/attachments/head 且 kind=revoke,实际 kind=%q body=%v att=%v head=%v",
			kind, body, att, head)
	}

	var status string
	var refCount int64
	var convID sql.NullString
	var linkedAt sql.NullInt64
	if err := db.QueryRow(ctx,
		`SELECT status, ref_count, conv_id, linked_at FROM files WHERE id='ab'`).
		Scan(&status, &refCount, &convID, &linkedAt); err != nil {
		t.Fatalf("读文件行: %v", err)
	}
	if status != "ready" || refCount != 0 || convID.Valid || linkedAt.Valid {
		t.Fatalf("撤回最后一个引用后应 ready/ref_count=0/conv_id=NULL/linked_at=NULL,实际 %q/%d/%v/%v",
			status, refCount, convID, linkedAt)
	}

	if code, resp := do(t, h, http.MethodGet, "/files/ab", "u2", nil); code != http.StatusNotFound ||
		errCode(t, resp) != ErrFileNotFound {
		t.Fatalf("撤回后非属主下载应 404+ERR_FILE_NOT_FOUND,实际 %d: %s", code, resp)
	}
	if code, resp := do(t, h, http.MethodGet, "/files/ab/thumb?size=256", "u2", nil); code != http.StatusNotFound ||
		errCode(t, resp) != ErrFileNotFound {
		t.Fatalf("撤回后非属主缩略图应 404+ERR_FILE_NOT_FOUND,实际 %d: %s", code, resp)
	}
}

// TestFilesResponsesNoSniff M-5:/files 下所有响应(成功/鉴权失败/参数错误)都必须
// 带 X-Content-Type-Options: nosniff,否则浏览器可把用户上传的 text/plain 附件
// 按内容嗅探成 HTML 执行。头必须在 ServeHTTP 入口统一设置,不能只覆盖下载分支。
func TestFilesResponsesNoSniff(t *testing.T) {
	h, _ := newHandler(t, nil)
	cases := []struct {
		name, method, path, user string
	}{
		{"列表成功", http.MethodGet, "/files", "u1"},
		{"列表未鉴权", http.MethodGet, "/files", ""},
		{"下载不存在", http.MethodGet, "/files/abcdef", "u1"},
		{"非法 id", http.MethodGet, "/files/xyz", "u1"},
		{"未知端点", http.MethodGet, "/files/abcdef/unknown", "u1"},
		{"DELETE 无目标", http.MethodDelete, "/files", "u1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.user != "" {
				req.Header.Set("Authorization", "Bearer tok-"+tc.user)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("%s %s: X-Content-Type-Options = %q,期望 nosniff",
					tc.method, tc.path, got)
			}
		})
	}
}
