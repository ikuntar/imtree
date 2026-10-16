// hold/release 端点全路径回归(审计 D2 #3,hold reason 修复后语义)。
// 复用 files_test.go 脚手架(newHandler/do/doJSON/decodeJSON/errCode/mustInitiate/clockOf)。
package files

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"testing"
	"time"
)

// TestHoldReleaseEndpoint —— POST /files/{id}/hold 与 /release 全路径:
// ready 文件 hold→回读 DB hold_until≈now+30d、hold_reason∈{manual,expect_message};
// release 后 hold_until 回 NULL;重复 hold 幂等顺延;非属主 404;deleted 态 410;非法 id 拒。
func TestHoldReleaseEndpoint(t *testing.T) {
	h, db := newHandler(t, nil)
	now := clockOf(t, h)
	ctx := context.Background()
	const hold30d = 30 * 24 * time.Hour

	data := []byte("hold endpoint payload")
	id := mustInitiate(t, h, "u1", map[string]any{
		"name": "h.bin", "size": len(data), "sha256": shaHex(data), "chunk_size": 1 << 20,
	})
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1", bytes.NewReader(data)); code != http.StatusOK {
		t.Fatalf("分片: %d %s", code, body)
	}
	if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", "u1", nil); code != http.StatusOK {
		t.Fatalf("complete: %d %s", code, body)
	}

	readHold := func() (sql.NullInt64, sql.NullString) {
		var u sql.NullInt64
		var r sql.NullString
		if err := db.QueryRow(ctx, `SELECT hold_until, hold_reason FROM files WHERE id=?`, id).Scan(&u, &r); err != nil {
			t.Fatalf("回读 files: %v", err)
		}
		return u, r
	}

	// --- hold:200,DB hold_until=now+30d、hold_reason 为枚举内值 ---
	code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/hold", "u1", nil)
	if code != http.StatusOK {
		t.Fatalf("hold 应 200,实际 %d %s", code, body)
	}
	want1 := now.Add(hold30d).Unix()
	hu, hr := readHold()
	if !hu.Valid || hu.Int64 != want1 {
		t.Fatalf("hold_until 期望 %d(=now+30d),实际 %+v", want1, hu)
	}
	if !hr.Valid || (hr.String != "manual" && hr.String != "expect_message") {
		t.Fatalf("hold_reason 须 ∈{manual,expect_message},实际 %+v", hr)
	}

	// --- 重复 hold:拨钟后应幂等顺延到新的 now+30d,status 保持 ready ---
	*now = now.Add(time.Hour)
	if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/hold", "u1", nil); code != http.StatusOK {
		t.Fatalf("重复 hold 应 200,实际 %d %s", code, body)
	}
	want2 := now.Add(hold30d).Unix()
	hu, hr = readHold()
	if !hu.Valid || hu.Int64 != want2 || want2 <= want1 {
		t.Fatalf("重复 hold 应顺延:first=%d second=%+v(want %d)", want1, hu, want2)
	}
	var st string
	if err := db.QueryRow(ctx, `SELECT status FROM files WHERE id=?`, id).Scan(&st); err != nil {
		t.Fatalf("查 status: %v", err)
	}
	if st != "ready" {
		t.Fatalf("hold 不应改 status,实际 %q", st)
	}

	// --- release:200,hold_until/hold_reason 回 NULL ---
	if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/release", "u1", nil); code != http.StatusOK {
		t.Fatalf("release 应 200,实际 %d %s", code, body)
	}
	hu, hr = readHold()
	if hu.Valid {
		t.Fatalf("release 后 hold_until 应 NULL,实际 %+v", hu)
	}
	if hr.Valid {
		t.Fatalf("release 后 hold_reason 应 NULL,实际 %+v", hr)
	}

	// --- 非属主:404(§7 不泄露存在性) ---
	if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/hold", "u2", nil); code != http.StatusNotFound || errCode(t, body) != ErrFileNotFound {
		t.Fatalf("非属主 hold 应 404+ERR_FILE_NOT_FOUND,实际 %d %s", code, body)
	}
	if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/release", "u2", nil); code != http.StatusNotFound || errCode(t, body) != ErrFileNotFound {
		t.Fatalf("非属主 release 应 404+ERR_FILE_NOT_FOUND,实际 %d %s", code, body)
	}

	// --- deleted 态:410(completed_at 保留 → ERR_FILE_RECYCLED) ---
	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.Exec(`UPDATE files SET status='deleted' WHERE id=?`, id)
		return e
	}); err != nil {
		t.Fatalf("置 deleted: %v", err)
	}
	if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/hold", "u1", nil); code != http.StatusGone || errCode(t, body) != ErrFileRecycled {
		t.Fatalf("deleted 态 hold 应 410+ERR_FILE_RECYCLED,实际 %d %s", code, body)
	}
	if code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/release", "u1", nil); code != http.StatusGone || errCode(t, body) != ErrFileRecycled {
		t.Fatalf("deleted 态 release 应 410+ERR_FILE_RECYCLED,实际 %d %s", code, body)
	}

	// --- 非法 file_id:非 [0-9a-f] → 404 ---
	for _, bad := range []string{"ZZZZ", "not-hex", "0G"} {
		if code, body := doJSON(t, h, http.MethodPost, "/files/"+bad+"/hold", "u1", nil); code != http.StatusNotFound || errCode(t, body) != ErrFileNotFound {
			t.Fatalf("非法 file_id %q hold 应 404+ERR_FILE_NOT_FOUND,实际 %d %s", bad, code, body)
		}
		if code, body := doJSON(t, h, http.MethodPost, "/files/"+bad+"/release", "u1", nil); code != http.StatusNotFound || errCode(t, body) != ErrFileNotFound {
			t.Fatalf("非法 file_id %q release 应 404+ERR_FILE_NOT_FOUND,实际 %d %s", bad, code, body)
		}
	}
}
