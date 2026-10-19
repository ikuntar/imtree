// 审计 H-2 回归:自定义分片大小必须端到端可用。
//
// 缺陷形态:POST /files 接受 chunk_size(≤8MiB)并按它算 chunk_total,但该值
// 不落库;putChunk 仍用配置 8MiB 重算 chunk_total → 自定义 1KiB 片的文件在
// PUT idx=1 即被判「越界」,上传永久卡死(契约违约)。
//
// 修复断言:
//   - initiate 把请求片长落库(files.chunk_size),响应 chunk_total 与之一致;
//   - 跨片上传(3 片)全部 200,complete 成功 ready,下载字节与原文一致;
//   - idx 越界仍拒(安全边界不因放行自定义片长而丢失);
//   - 未指定 chunk_size 时落 0,putChunk/complete 回配置默认(回归)。
package files

import (
	"bytes"
	"context"
	"net/http"
	"testing"
)

// TestCustomChunkSizeUploadCompletes 自定义 1024 片长跨片上传 → complete 成功。
func TestCustomChunkSizeUploadCompletes(t *testing.T) {
	const cs = 1024
	h, db := newHandler(t, nil) // 配置保持默认 8MiB:片长必须来自行内值才可能通过

	data := bytes.Repeat([]byte("imtree-chunk-"), 200) // 2600B → 1024/1024/552 三片
	id := mustInitiate(t, h, "u1", map[string]any{
		"name": "custom.bin", "size": len(data), "sha256": shaHex(data), "chunk_size": cs,
	})

	// ① 片长已落库,且 initiate 响应的 chunk_total 用的是请求片长。
	var stored int64
	if err := db.QueryRow(context.Background(),
		`SELECT chunk_size FROM files WHERE id=?`, id).Scan(&stored); err != nil {
		t.Fatalf("查 files.chunk_size: %v", err)
	}
	if stored != cs {
		t.Fatalf("chunk_size 未落库:期望 %d,实际 %d", cs, stored)
	}

	// ② 三片按自定义边界逐个上传。
	offsets := []int{0, cs, 2 * cs}
	ends := []int{cs, 2 * cs, len(data)}
	for i := range offsets {
		part := data[offsets[i]:ends[i]]
		code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/"+itoa(i), "u1", bytes.NewReader(part))
		if code != http.StatusOK {
			t.Fatalf("idx=%d(片长 %d)应 200,实际 %d %s", i, cs, code, body)
		}
	}

	// ③ idx 越界仍拒:chunk_total=3,idx=3 必须 400 且不记账。
	code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/3", "u1", bytes.NewReader([]byte("x")))
	if code != http.StatusBadRequest || errCode(t, body) != ErrBadRequest {
		t.Fatalf("idx=3 越界应 400+ERR_BAD_REQUEST,实际 %d %s", code, body)
	}

	// ④ complete:片数/片长对账按行内 chunk_size,应一次成功。
	code, body = doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", "u1", nil)
	if code != http.StatusOK {
		t.Fatalf("自定义片长 complete 应 200,实际 %d %s", code, body)
	}
	if st, _ := decodeJSON(t, body)["status"].(string); st != "ready" {
		t.Fatalf("complete 后应 ready,实际 %q", st)
	}

	// ⑤ 下载内容必须与原文逐字节一致(合并顺序仍按 idx)。
	code, got := do(t, h, http.MethodGet, "/files/"+id, "u1", nil)
	if code != http.StatusOK {
		t.Fatalf("下载应 200,实际 %d %s", code, got)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("下载内容与原文不一致:期望 %d 字节,实际 %d 字节", len(data), len(got))
	}
}

// TestDefaultChunkSizeFallback 未指定 chunk_size → 落 0,回配置默认片长(回归)。
func TestDefaultChunkSizeFallback(t *testing.T) {
	h, db := newHandler(t, nil)
	data := bytes.Repeat([]byte("z"), 64)
	id := mustInitiate(t, h, "u1", map[string]any{
		"name": "default.bin", "size": len(data), "sha256": shaHex(data),
	})

	var stored int64
	if err := db.QueryRow(context.Background(),
		`SELECT chunk_size FROM files WHERE id=?`, id).Scan(&stored); err != nil {
		t.Fatalf("查 files.chunk_size: %v", err)
	}
	if stored != 0 {
		t.Fatalf("未指定片长应落 0(=用配置),实际 %d", stored)
	}

	// 单片小文件:putChunk/complete 走配置默认 8MiB 分支,行为不变。
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", "u1",
		bytes.NewReader(data)); code != http.StatusOK {
		t.Fatalf("默认片长 idx0 应 200,实际 %d %s", code, body)
	}
	// 越界:默认片长下 chunk_total=1,idx=1 拒(必须在 complete 前测,
	// 否则 400 会来自「status=ready 不收片」而非片号上界)。
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/1", "u1",
		bytes.NewReader(data)); code != http.StatusBadRequest || errCode(t, body) != ErrBadRequest {
		t.Fatalf("默认片长 idx=1 应 400+ERR_BAD_REQUEST,实际 %d %s", code, body)
	}
	code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", "u1", nil)
	if code != http.StatusOK {
		t.Fatalf("默认片长 complete 应 200,实际 %d %s", code, body)
	}
}

// itoa 小工具(避免为一个用例引入 strconv 噪音)。
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
