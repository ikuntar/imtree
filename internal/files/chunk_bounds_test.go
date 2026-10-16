// 分片 PUT 索引上界/字节对账回归(审计 D2 #4;idx 上界校验已修,断言拒绝)。
// 复用 files_test.go 脚手架。为构造小体量多片文件,把 cfg 分片大小降到 1KiB。
package files

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"

	"imtree/internal/config"
)

// TestPutChunkIndexBoundsAndQuotaBypass —— ①声明 size=1 片却 PUT idx=999999 → 拒且不落盘;
// ②累计分片字节超声明 size → 拒;③idx=-1/非数字 → 拒;④正常边界 idx=chunk_total-1 成功。
func TestPutChunkIndexBoundsAndQuotaBypass(t *testing.T) {
	const cs = 1 << 10 // 1KiB/片,便于用小体量构造多片
	adjust := func(c *config.Config) { c.Files.ChunkSizeBytes = cs }

	t.Run("idx 远超 chunk_total 拒且不落盘", func(t *testing.T) {
		h, db := newHandler(t, adjust)
		data := []byte("only-one-chunk") // size≤cs → chunk_total=1,合法 idx 仅 0
		id := mustInitiate(t, h, "u1", map[string]any{
			"name": "one.bin", "size": len(data), "sha256": shaHex(data),
		})
		code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/999999", "u1", bytes.NewReader(data))
		if code != http.StatusBadRequest || errCode(t, body) != ErrBadRequest {
			t.Fatalf("idx=999999 应 400+ERR_BAD_REQUEST,实际 %d %s", code, body)
		}
		var n int
		if err := db.QueryRow(context.Background(),
			`SELECT COUNT(*) FROM file_chunks WHERE file_id=?`, id).Scan(&n); err != nil {
			t.Fatalf("查 file_chunks: %v", err)
		}
		if n != 0 {
			t.Fatalf("越界分片不得落盘/记账,实际 file_chunks=%d 行", n)
		}
	})

	t.Run("累计分片字节超声明 size 拒(末片超界)", func(t *testing.T) {
		h, db := newHandler(t, adjust)
		size := cs + 10 // chunk_total=2:idx0 满片=cs,idx1 余 10
		id := mustInitiate(t, h, "u1", map[string]any{
			"name": "two.bin", "size": size, "sha256": strings.Repeat("a", 64),
		})
		if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1",
			bytes.NewReader(bytes.Repeat([]byte("x"), cs))); code != http.StatusOK {
			t.Fatalf("idx0 合法满片应 200,实际 %d %s", code, body)
		}
		// 末片声明剩余=10,发 11 字节 → 累计(cs+11)>声明 size → 413 且不记账
		code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/1", "u1",
			bytes.NewReader(bytes.Repeat([]byte("y"), 11)))
		if code != http.StatusRequestEntityTooLarge || errCode(t, body) != ErrFileTooLarge {
			t.Fatalf("末片超声明剩余应 413+ERR_FILE_TOO_LARGE,实际 %d %s", code, body)
		}
		var n int
		if err := db.QueryRow(context.Background(),
			`SELECT COUNT(*) FROM file_chunks WHERE file_id=?`, id).Scan(&n); err != nil {
			t.Fatalf("查 file_chunks: %v", err)
		}
		if n != 1 {
			t.Fatalf("超界末片不得记账,实际 file_chunks=%d(期望 1=仅 idx0)", n)
		}
		// 合法末片(恰 10 字节)应 200
		if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/1", "u1",
			bytes.NewReader(bytes.Repeat([]byte("z"), 10))); code != http.StatusOK {
			t.Fatalf("合法末片应 200,实际 %d %s", code, body)
		}
	})

	t.Run("idx 负数/非数字拒", func(t *testing.T) {
		h, _ := newHandler(t, adjust)
		data := []byte("abc")
		id := mustInitiate(t, h, "u1", map[string]any{
			"name": "neg.bin", "size": len(data), "sha256": shaHex(data),
		})
		for _, suffix := range []string{"-1", "abc", "1.5"} {
			code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/"+suffix, "u1", bytes.NewReader(data))
			if code != http.StatusBadRequest || errCode(t, body) != ErrBadRequest {
				t.Fatalf("idx=%q 应 400+ERR_BAD_REQUEST,实际 %d %s", suffix, code, body)
			}
		}
	})

	t.Run("正常边界 idx=chunk_total-1 成功", func(t *testing.T) {
		h, _ := newHandler(t, adjust)
		size := cs + 176 // chunk_total=2,最后合法 idx=1
		id := mustInitiate(t, h, "u1", map[string]any{
			"name": "edge.bin", "size": size, "sha256": strings.Repeat("b", 64),
		})
		if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1",
			bytes.NewReader(bytes.Repeat([]byte("a"), cs))); code != http.StatusOK {
			t.Fatalf("idx0 应 200,实际 %d %s", code, body)
		}
		code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/1", "u1",
			bytes.NewReader(bytes.Repeat([]byte("c"), 176)))
		if code != http.StatusOK {
			t.Fatalf("边界 idx=chunk_total-1 应 200,实际 %d %s", code, body)
		}
		if got, _ := decodeJSON(t, body)["size"].(float64); int(got) != 176 {
			t.Fatalf("末片 size 期望 176,实际 %v", decodeJSON(t, body)["size"])
		}
	})
}
