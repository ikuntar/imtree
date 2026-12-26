// Package files 行为测试:接收拒绝、分片覆盖、hash 校验、GC(TV-09)、下载状态机。
// 同包测试,直接注入 Handler/GCer 未导出字段(diskStat/clock/identify/logf)。
//
// 假设申报(以 go build 编译通过为准):
//   - config.Default() 返回 *config.Config;字段 cfg.Files.UserQuotaBytes /
//     cfg.DataDir(已在本仓 internal/config 确认存在)。
//   - GC 就绪宽限 GCReadyGrace 默认 48h(TV-09 拨钟 49h 触发回收,与任务书一致)。
//   - gc.logf 签名 func(format string, args ...any);gc.Once(ctx) 返回回收数 int。
//   - GET /files/{id}:uploading→409,deleted→410,ready→200 体;
//     故 status=ready/deleted 分别以 200/410+ERR_FILE_DELETED 观测(墓碑统一码)。
package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"imtree/internal/config"
	"imtree/internal/store"
)

// ---------------------------------------------------------------------------
// 脚手架(建库照 internal/auth/auth_test.go:临时目录 + store.Open 真库)
// ---------------------------------------------------------------------------

// newHandler 建临时目录真库 + handler;adjust 在 NewHandler 前改 cfg(可 nil)。
func newHandler(t *testing.T, adjust func(*config.Config)) (*Handler, *store.DB) {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	abs, err := filepath.Abs("../../db") // DDL 目录(测试 cwd=包目录,store_test 同款)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SchemaDir = abs
	if adjust != nil {
		adjust(cfg)
	}
	db, err := store.Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	// 种子用户(files.owner_id 外键,schema 约定 6:foreign_keys=ON)
	if err := db.InTx(context.Background(), func(tx *sql.Tx) error {
		_, e := tx.Exec(`INSERT INTO users(id,name,pass_hash,created_at) VALUES('u1','tester','x',1)`)
		return e
	}); err != nil {
		t.Fatalf("种子用户: %v", err)
	}
	h, err := NewHandler(cfg, db)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	// 红线①后默认 identify=Bearer fail-closed;测试注入 stub 验证器
	h.SetTokenVerifier(func(tok string) (string, error) {
		if strings.HasPrefix(tok, "tok-") {
			return strings.TrimPrefix(tok, "tok-"), nil
		}
		return "", errors.New("无效 token")
	})
	t.Cleanup(func() { h.Close(); _ = db.Close() })
	return h, db
}

// do 发任意方法请求(user 非空则设 Authorization: Bearer tok-<user>)。
func do(t *testing.T, h *Handler, method, path, user string, body io.Reader) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, path, body)
	if user != "" {
		req.Header.Set("Authorization", "Bearer tok-"+user)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// doJSON 发 JSON 体请求(payload==nil 时等价 do 无体)。
func doJSON(t *testing.T, h *Handler, method, path, user string, payload any) (int, []byte) {
	t.Helper()
	if payload == nil {
		return do(t, h, method, path, user, nil)
	}
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if user != "" {
		req.Header.Set("Authorization", "Bearer tok-"+user)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func decodeJSON(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("decode json %q: %v", body, err)
	}
	return m
}

// errCode 取错误 JSON 的 code 字段(响应形如 {"error":{"code":...}},兼容顶层)。
func errCode(t *testing.T, body []byte) string {
	t.Helper()
	m := decodeJSON(t, body)
	if e, ok := m["error"].(map[string]any); ok {
		c, _ := e["code"].(string)
		if c != "" {
			return c
		}
	}
	c, _ := m["code"].(string)
	return c
}

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// SEG-2 用例(五组:接收拒绝/续传/hash 校验/TV-09 GC/下载状态机)

// clockOf 可拨时钟注入(闭包变量驱动;TV-09 拨钟用)。
func clockOf(t *testing.T, h *Handler) *time.Time {
	t.Helper()
	now := time.Now()
	h.clock = func() time.Time { return now }
	return &now
}

// mustInitiate 走完 initiate 并返回 file_id(断言 200)。
func mustInitiate(t *testing.T, h *Handler, user string, payload map[string]any) string {
	t.Helper()
	code, body := doJSON(t, h, http.MethodPost, "/files", user, payload)
	if code != http.StatusCreated {
		t.Fatalf("initiate 应 201,实际 %d: %s", code, body)
	}
	id, _ := decodeJSON(t, body)["file_id"].(string)
	if id == "" {
		t.Fatalf("initiate 响应缺 file_id: %s", body)
	}
	return id
}

// TestInitiateRejects ①接收拒绝三连:超单文件上限/超硬顶/配额/水位。
func TestInitiateRejects(t *testing.T) {
	// 超单文件上限(默认 100MB)与超硬顶(4GB)同走 ERR_FILE_TOO_LARGE(413)
	h, _ := newHandler(t, nil)
	for name, size := range map[string]int64{"超单文件上限": 200 << 20, "超硬顶": 5 << 30} {
		code, body := doJSON(t, h, http.MethodPost, "/files", "u1", map[string]any{
			"name": name, "size": size, "sha256": strings.Repeat("a", 64),
		})
		if code != http.StatusRequestEntityTooLarge || errCode(t, body) != ErrFileTooLarge {
			t.Fatalf("%s:期望 413+ERR_FILE_TOO_LARGE,实际 %d %s", name, code, body)
		}
	}
	// 用户配额(压到 10B,任何正常 size 都超)→ 507+ERR_QUOTA_EXCEEDED
	hq, _ := newHandler(t, func(c *config.Config) { c.Files.UserQuotaBytes = 10 })
	code, body := doJSON(t, hq, http.MethodPost, "/files", "u1", map[string]any{
		"name": "q", "size": 100, "sha256": strings.Repeat("b", 64),
	})
	if code != http.StatusInsufficientStorage || errCode(t, body) != ErrQuotaExceeded {
		t.Fatalf("配额:期望 507+ERR_QUOTA_EXCEEDED,实际 %d %s", code, body)
	}
	// 水位预检(diskStat 注入 free≈0)→ 507+ERR_STORAGE_FULL
	hd, _ := newHandler(t, nil)
	hd.diskStat = func(string) (int64, int64, error) { return 100, 1, nil }
	code, body = doJSON(t, hd, http.MethodPost, "/files", "u1", map[string]any{
		"name": "d", "size": 100, "sha256": strings.Repeat("c", 64),
	})
	if code != http.StatusInsufficientStorage || errCode(t, body) != ErrStorageFull {
		t.Fatalf("水位:期望 507+ERR_STORAGE_FULL,实际 %d %s", code, body)
	}
}

// TestChunkOverwriteResume ②分片同 idx 重传覆盖=续传,随后 complete 成功。
func TestChunkOverwriteResume(t *testing.T) {
	h, _ := newHandler(t, nil)
	data := []byte("hello imtree")
	id := mustInitiate(t, h, "u1", map[string]any{
		"name": "a.bin", "size": len(data), "sha256": shaHex(data), "chunk_size": 1 << 20,
	})
	// 先传坏片,再同 idx 覆盖为好片(断点续传语义)
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1", bytes.NewReader([]byte("BADBADBAD!!"))); code != http.StatusOK {
		t.Fatalf("坏片应可暂存(校验在 complete): %d %s", code, body)
	}
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1", bytes.NewReader(data)); code != http.StatusOK {
		t.Fatalf("同 idx 覆盖应 200: %d %s", code, body)
	}
	code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", "u1", nil)
	if code != http.StatusOK {
		t.Fatalf("complete 应 200: %d %s", code, body)
	}
	if st, _ := decodeJSON(t, body)["status"].(string); st != "ready" {
		t.Fatalf("complete 后应 ready,实际 %q", st)
	}
}

// TestCompleteHashMismatch ③整体 sha 不符 → 422 + bad_chunks 精确定位。
func TestCompleteHashMismatch(t *testing.T) {
	h, _ := newHandler(t, nil)
	data := []byte("the real content")
	id := mustInitiate(t, h, "u1", map[string]any{
		"name": "b.bin", "size": len(data), "sha256": strings.Repeat("0", 64), "chunk_size": 1 << 20,
	})
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1", bytes.NewReader(data)); code != http.StatusOK {
		t.Fatalf("分片: %d %s", code, body)
	}
	code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", "u1", nil)
	if code != http.StatusUnprocessableEntity || errCode(t, body) != ErrHashMismatch {
		t.Fatalf("期望 422+ERR_HASH_MISMATCH,实际 %d %s", code, body)
	}
	root := decodeJSON(t, body)
	if e, ok := root["error"].(map[string]any); ok {
		root = e
	}
	bc, _ := root["bad_chunks"].([]any) // 平铺于错误对象
	if len(bc) == 0 {
		if extra, ok := root["extra"].(map[string]any); ok { // 兼容 extra 嵌套
			bc, _ = extra["bad_chunks"].([]any)
		}
	}
	if len(bc) == 0 {
		t.Fatalf("bad_chunks 应非空: %s", body)
	}
}

// TestTV09HoldGCImmune ④TV-09:hold 中的文件免疫 GC,未 hold 超 48h 被回收。
func TestTV09HoldGCImmune(t *testing.T) {
	h, _ := newHandler(t, nil)
	now := clockOf(t, h)
	data := []byte("payload")
	// F1: expect_message=true → 自动 hold 30 天
	f1 := mustInitiate(t, h, "u1", map[string]any{
		"name": "f1", "size": len(data), "sha256": shaHex(data), "chunk_size": 1 << 20,
		"expect_message": true,
	})
	// F2: 普通 ready
	f2 := mustInitiate(t, h, "u1", map[string]any{
		"name": "f2", "size": len(data), "sha256": shaHex(data), "chunk_size": 1 << 20,
	})
	for _, id := range []string{f1, f2} {
		if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1", bytes.NewReader(data)); code != http.StatusOK {
			t.Fatalf("分片 %s: %d %s", id, code, body)
		}
		if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", "u1", nil); code != http.StatusOK {
			t.Fatalf("complete %s: %d %s", id, code, body)
		}
	}
	// 拨钟 49h(超 48h 宽限)后跑一轮 GC
	*now = now.Add(49 * time.Hour)
	gc := NewGCer(h, 0) // tick=0 → 兜底 1h(测试只调 Once,不用 ticker)
	gc.logf = func(string, ...any) {}
	if n := gc.Once(context.Background()); n != 1 {
		t.Fatalf("GC 应回收恰 1 个(F2),实际 %d", n)
	}
	if code, _ := do(t, h, http.MethodGet, "/files/"+f1, "u1", nil); code != http.StatusOK {
		t.Fatalf("F1 hold 中应存活(TV-09),实际 %d", code)
	}
	if code, body := do(t, h, http.MethodGet, "/files/"+f2, "u1", nil); code != http.StatusGone || errCode(t, body) != ErrFileDeleted {
		t.Fatalf("F2 应 410+ERR_FILE_DELETED,实际 %d %s", code, body)
	}
}

// TestDownloadStateGuards ⑤下载状态机:uploading→409,deleted→410。
func TestDownloadStateGuards(t *testing.T) {
	h, _ := newHandler(t, nil)
	data := []byte("x")
	id := mustInitiate(t, h, "u1", map[string]any{
		"name": "c.bin", "size": len(data), "sha256": shaHex(data), "chunk_size": 1 << 20,
	})
	// 未 complete = uploading → 409
	code, body := do(t, h, http.MethodGet, "/files/"+id, "u1", nil)
	if code != http.StatusConflict || errCode(t, body) != ErrFileNotReady {
		t.Fatalf("uploading 下载:期望 409+ERR_FILE_NOT_READY,实际 %d %s", code, body)
	}
	// complete 后拨钟+GC → deleted → 410
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1", bytes.NewReader(data)); code != http.StatusOK {
		t.Fatalf("分片: %d %s", code, body)
	}
	if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", "u1", nil); code != http.StatusOK {
		t.Fatalf("complete: %d %s", code, body)
	}
	// L-3: ready 下载必须携带防执行/防嗅探安全响应头。
	dlReq := httptest.NewRequest(http.MethodGet, "/files/"+id, nil)
	dlReq.Header.Set("Authorization", "Bearer tok-u1")
	dlRec := httptest.NewRecorder()
	h.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("ready 下载应 200,实际 %d %s", dlRec.Code, dlRec.Body.String())
	}
	if dlRec.Header().Get("Content-Disposition") != "attachment" {
		t.Fatalf("Content-Disposition 应 attachment,实际 %q", dlRec.Header().Get("Content-Disposition"))
	}
	if dlRec.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" {
		t.Fatalf("CSP 应 default-src 'none'; sandbox,实际 %q", dlRec.Header().Get("Content-Security-Policy"))
	}
	if dlRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("X-Content-Type-Options 应 nosniff,实际 %q", dlRec.Header().Get("X-Content-Type-Options"))
	}
	now := clockOf(t, h)
	*now = now.Add(49 * time.Hour)
	gc := NewGCer(h, 0) // tick=0 → 兜底 1h(测试只调 Once,不用 ticker)
	gc.logf = func(string, ...any) {}
	gc.Once(context.Background())
	code, body = do(t, h, http.MethodGet, "/files/"+id, "u1", nil)
	if code != http.StatusGone || errCode(t, body) != ErrFileDeleted {
		t.Fatalf("deleted 下载:期望 410+ERR_FILE_DELETED,实际 %d %s", code, body)
	}
}

// TestHoldReleaseRoundTrip ③hold 端点 reason 修复:initiate+上传+complete 得
// ready 文件后 POST hold 应 200 且 hold_until>now;POST release 应 200 清空。
// (原实现传 reason="outbox" 不在 store.HoldFile 枚举 manual|expect_message,
//
//	HoldFile 恒返错 → hold 端点恒 500。)
func TestHoldReleaseRoundTrip(t *testing.T) {
	h, _ := newHandler(t, nil)
	now := clockOf(t, h)
	data := []byte("hold me")
	id := mustInitiate(t, h, "u1", map[string]any{
		"name": "h.bin", "size": len(data), "sha256": shaHex(data), "chunk_size": 1 << 20,
	})
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1", bytes.NewReader(data)); code != http.StatusOK {
		t.Fatalf("分片: %d %s", code, body)
	}
	if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", "u1", nil); code != http.StatusOK {
		t.Fatalf("complete: %d %s", code, body)
	}
	// L-3: ready 下载必须携带防执行/防嗅探安全响应头。
	dlReq := httptest.NewRequest(http.MethodGet, "/files/"+id, nil)
	dlReq.Header.Set("Authorization", "Bearer tok-u1")
	dlRec := httptest.NewRecorder()
	h.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("ready 下载应 200,实际 %d %s", dlRec.Code, dlRec.Body.String())
	}
	if dlRec.Header().Get("Content-Disposition") != "attachment" {
		t.Fatalf("Content-Disposition 应 attachment,实际 %q", dlRec.Header().Get("Content-Disposition"))
	}
	if dlRec.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" {
		t.Fatalf("CSP 应 default-src 'none'; sandbox,实际 %q", dlRec.Header().Get("Content-Security-Policy"))
	}
	if dlRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("X-Content-Type-Options 应 nosniff,实际 %q", dlRec.Header().Get("X-Content-Type-Options"))
	}
	code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/hold", "u1", nil)
	if code != http.StatusOK {
		t.Fatalf("hold 应 200,实际 %d %s", code, body)
	}
	hu, ok := decodeJSON(t, body)["hold_until"].(float64)
	if !ok || int64(hu) <= now.Unix() {
		t.Fatalf("hold_until 应 > now,实际 %v: %s", decodeJSON(t, body)["hold_until"], body)
	}
	if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/release", "u1", nil); code != http.StatusOK {
		t.Fatalf("release 应 200,实际 %d %s", code, body)
	}
}

// TestChunkIndexOutOfRange ④分片 idx 上界:chunk_total 由声明 size 与 chunk_size
// (默认 8MiB)算出,idx>=chunk_total 一律拒(400),不接受任意稀疏 idx。
func TestChunkIndexOutOfRange(t *testing.T) {
	h, _ := newHandler(t, nil)
	size := h.cfg.Files.ChunkSizeBytes + 1 // 2 片,合法 idx∈{0,1}
	id := mustInitiate(t, h, "u1", map[string]any{
		"name": "big.bin", "size": size, "sha256": strings.Repeat("a", 64),
	})
	for _, suffix := range []string{"/chunks/2", "/chunks/999"} {
		code, body := do(t, h, http.MethodPut, "/files/"+id+suffix, "u1", bytes.NewReader([]byte("x")))
		if code != http.StatusBadRequest || errCode(t, body) != ErrBadRequest {
			t.Fatalf("idx 越界 %s 应 400+ERR_BAD_REQUEST,实际 %d %s", suffix, code, body)
		}
	}
}

// TestChunkOversizeRejected ④分片字节数对账:末片实收字节 > 声明剩余即拒(413),
// 且超限分片不落盘(file_chunks 无记录),随后合法分片可正常接收。
func TestChunkOversizeRejected(t *testing.T) {
	h, db := newHandler(t, nil)
	data := []byte("tiny") // size=4,单片,声明上界=4
	id := mustInitiate(t, h, "u1", map[string]any{
		"name": "small.bin", "size": len(data), "sha256": shaHex(data), "chunk_size": 1 << 20,
	})
	oversize := bytes.Repeat([]byte("z"), len(data)+1)
	code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1", bytes.NewReader(oversize))
	if code != http.StatusRequestEntityTooLarge || errCode(t, body) != ErrFileTooLarge {
		t.Fatalf("超声明分片应 413+ERR_FILE_TOO_LARGE,实际 %d %s", code, body)
	}
	var n int
	if err := db.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM file_chunks WHERE file_id=?`, id).Scan(&n); err != nil {
		t.Fatalf("查 file_chunks: %v", err)
	}
	if n != 0 {
		t.Fatalf("超限分片不应落盘/记账,实际 file_chunks=%d 行", n)
	}
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1", bytes.NewReader(data)); code != http.StatusOK {
		t.Fatalf("合法分片应 200,实际 %d %s", code, body)
	}
}

// TestGCCompleteRaceKeepsMain GC×complete 竞争(C3 数据丢失修复):候选快照列出后、
// GC 抢占/物理删除前,complete 抢先完成(状态→ready)。GC 的条件抢占必须落空、
// 绝不物理删主对象——否则会出现「盘上主对象已删、DB 行仍 ready」→ 下载 500、内容
// 永久丢失。本用例经 GCer.beforeDelete 钩子在「列候选之后、删盘之前」注入 complete。
func TestGCCompleteRaceKeepsMain(t *testing.T) {
	h, db := newHandler(t, nil)
	now := clockOf(t, h)
	data := []byte("race payload")
	id := mustInitiate(t, h, "u1", map[string]any{
		"name": "race.bin", "size": len(data), "sha256": shaHex(data), "chunk_size": 1 << 20,
	})
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1", bytes.NewReader(data)); code != http.StatusOK {
		t.Fatalf("分片: %d %s", code, body)
	}
	*now = now.Add(25 * time.Hour) // 造龄:令其成为 uploading 超 24h 的 GC 候选
	gc := NewGCer(h, 0)            // tick=0 → 兜底 1h(测试只调 Once,不用 ticker)
	gc.logf = func(string, ...any) {}
	// 候选快照后、抢占前,complete 抢先完成(模拟并发会话恰在 GC 本轮完成合并)。
	gc.beforeDelete = func(gid string) {
		if gid != id {
			return
		}
		if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", "u1", nil); code != http.StatusOK {
			t.Fatalf("竞态 complete: %d %s", code, body)
		}
	}
	if n := gc.Once(context.Background()); n != 0 {
		t.Fatalf("complete 抢先时 GC 不应回收任何文件,实际 %d", n)
	}
	// 主对象须仍在:下载 200 且字节一致
	code, body := do(t, h, http.MethodGet, "/files/"+id, "u1", nil)
	if code != http.StatusOK {
		t.Fatalf("主对象应存活(GC 不删),下载实际 %d %s", code, body)
	}
	if !bytes.Equal(body, data) {
		t.Fatalf("下载字节不符: %q", body)
	}
	var st string
	if err := db.QueryRow(context.Background(), `SELECT status FROM files WHERE id=?`, id).Scan(&st); err != nil {
		t.Fatalf("查 status: %v", err)
	}
	if st != "ready" {
		t.Fatalf("DB 状态应仍 ready(未被 GC 误删),实际 %q", st)
	}
}

// TestGCReapsExpiredUploading GC 对超 24h 未完成的 uploading 仍应正常回收(抢占成功),
// 且回收后行=deleted、下载 410+ERR_FILE_DELETED——防止抢占过度拦截正常回收。
func TestGCReapsExpiredUploading(t *testing.T) {
	h, db := newHandler(t, nil)
	now := clockOf(t, h)
	data := []byte("abandoned")
	id := mustInitiate(t, h, "u1", map[string]any{
		"name": "gone.bin", "size": len(data), "sha256": shaHex(data), "chunk_size": 1 << 20,
	})
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1", bytes.NewReader(data)); code != http.StatusOK {
		t.Fatalf("分片: %d %s", code, body)
	}
	*now = now.Add(25 * time.Hour)
	gc := NewGCer(h, 0) // tick=0 → 兜底 1h(测试只调 Once,不用 ticker)
	gc.logf = func(string, ...any) {}
	if n := gc.Once(context.Background()); n != 1 {
		t.Fatalf("超 24h 未完成的 uploading 应被回收 1 个,实际 %d", n)
	}
	var st string
	if err := db.QueryRow(context.Background(), `SELECT status FROM files WHERE id=?`, id).Scan(&st); err != nil {
		t.Fatalf("查 status: %v", err)
	}
	if st != "deleted" {
		t.Fatalf("回收后应 deleted,实际 %q", st)
	}
	if code, body := do(t, h, http.MethodGet, "/files/"+id, "u1", nil); code != http.StatusGone || errCode(t, body) != ErrFileDeleted {
		t.Fatalf("回收后下载应 410+ERR_FILE_DELETED,实际 %d %s", code, body)
	}
}

func TestCloudPinAndCopyEndpoints(t *testing.T) {
	h, db := newHandler(t, nil)
	now := clockOf(t, h)
	data := []byte("cloud pinned doc")
	id := mustInitiate(t, h, "u1", map[string]any{
		"name": "doc.txt", "size": len(data), "sha256": shaHex(data), "pinned": true,
	})
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1", bytes.NewReader(data)); code != http.StatusOK {
		t.Fatalf("分片: %d %s", code, body)
	}
	if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", "u1", nil); code != http.StatusOK {
		t.Fatalf("complete: %d %s", code, body)
	}
	code, body := doJSON(t, h, http.MethodGet, "/files", "u1", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"pinned":true`) {
		t.Fatalf("GET /files 应带 pinned:true, 实际 %d %s", code, body)
	}
	*now = now.Add(49 * time.Hour)
	gc := NewGCer(h, 0)
	gc.logf = func(string, ...any) {}
	if n := gc.Once(context.Background()); n != 0 {
		t.Fatalf("pinned 文件不应被 GC 回收, 实际回收 %d", n)
	}
	code, body = doJSON(t, h, http.MethodPost, "/files/"+id+"/copy", "u1", nil)
	if code != http.StatusCreated {
		t.Fatalf("POST /files/{id}/copy 应 201, 实际 %d %s", code, body)
	}
	copied := decodeJSON(t, body)
	copyID, _ := copied["file_id"].(string)
	if copyID == "" || copyID == id || copied["status"] != "ready" {
		t.Fatalf("copy 返回异常: %v", copied)
	}
	code, dl := do(t, h, http.MethodGet, "/files/"+copyID, "u1", nil)
	if code != http.StatusOK || !bytes.Equal(dl, data) {
		t.Fatalf("副本下载异常: %d %q", code, dl)
	}
	if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/pin", "u1", map[string]any{"pinned": false}); code != http.StatusOK {
		t.Fatalf("unpin 应 200, 实际 %d %s", code, body)
	}
	if n := gc.Once(context.Background()); n != 1 {
		t.Fatalf("unpin 后应回收 1 个, 实际 %d", n)
	}
	var st string
	if err := db.QueryRow(context.Background(), `SELECT status FROM files WHERE id=?`, id).Scan(&st); err != nil {
		t.Fatal(err)
	}
	if st != "deleted" {
		t.Fatalf("原文件应被 GC 为 deleted, 实际 %q", st)
	}
}
