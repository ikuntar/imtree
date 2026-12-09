package files

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestChunkCountOOMProtection(t *testing.T) {
	h, db := newHandler(t, nil)

	// 1) 100MiB + chunk_size=1 → 400 ERR_BAD_REQUEST 且不落库
	code, body := doJSON(t, h, http.MethodPost, "/files", "u1", map[string]any{
		"name":       "oom.bin",
		"size":       100 * 1024 * 1024,
		"sha256":     strings.Repeat("a", 64),
		"chunk_size": 1,
	})
	if code != http.StatusBadRequest || errCode(t, body) != ErrBadRequest {
		t.Fatalf("chunk_size=1 100MiB 应 400 ERR_BAD_REQUEST,实际 %d %s", code, body)
	}
	var cnt int
	if err := db.QueryRow(context.Background(), `SELECT COUNT(*) FROM files`).Scan(&cnt); err != nil || cnt != 0 {
		t.Fatalf("被拒上传不应落库,cnt=%d err=%v", cnt, err)
	}

	// 2) 边界:恰 4096 片 (4096*1024 / 1024) → 201 Created
	code, body = doJSON(t, h, http.MethodPost, "/files", "u1", map[string]any{
		"name":       "ok4096.bin",
		"size":       4096 * 1024,
		"sha256":     strings.Repeat("b", 64),
		"chunk_size": 1024,
	})
	if code != http.StatusCreated {
		t.Fatalf("4096 片边界应 201,实际 %d %s", code, body)
	}

	// 3) 越界:4097 片 → 400 ERR_BAD_REQUEST
	code, body = doJSON(t, h, http.MethodPost, "/files", "u1", map[string]any{
		"name":       "over4097.bin",
		"size":       4097 * 1024,
		"sha256":     strings.Repeat("c", 64),
		"chunk_size": 1024,
	})
	if code != http.StatusBadRequest || errCode(t, body) != ErrBadRequest {
		t.Fatalf("4097 片应 400 ERR_BAD_REQUEST,实际 %d %s", code, body)
	}
}
