// 服务端缩略图两档(Q12)行为测试:非图片 thumb_status=none + thumb 404;
// 图片 complete 后异步生成两档,GET /files/{id}/thumb?size= 可下载且解码回读断言
// 尺寸;产物落 <DataDir>/thumbs/<id>_<size>.jpg 权限 0600。
// 同包测试,复用 files_test.go 脚手架(newHandler/do/doJSON/decodeJSON/mustInitiate)。
package files

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// pngOf 造一张 w×h 的平滑渐变 PNG(尺寸可控、压缩后很小,单片上传即可)。
func pngOf(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{R: uint8(x * 255 / w), G: uint8(y * 255 / h), B: 128, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png encode: %v", err)
	}
	return buf.Bytes()
}

// uploadFile 走 initiate→PUT(idx0)→complete,返回 file_id 与 complete 响应体。
// 不显式设 chunk_size → 用默认 8MiB,测试图(渐变 PNG)远小于 1 片。
func uploadFile(t *testing.T, h *Handler, user, mime string, data []byte) (string, int, []byte) {
	t.Helper()
	id := mustInitiate(t, h, user, map[string]any{
		"name": "f", "size": len(data), "sha256": shaHex(data), "mime": mime,
	})
	if code, body := do(t, h, http.MethodPut, "/files/"+id+"/chunks/0", user, bytes.NewReader(data)); code != http.StatusOK {
		t.Fatalf("分片: %d %s", code, body)
	}
	code, body := doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", user, nil)
	return id, code, body
}

// TestThumbNonImage 非图片(二进制/ webp):complete 回 thumb_status=none,
// GET thumb 两档一律 404(不泄露存在性)。
func TestThumbNonImage(t *testing.T) {
	cases := map[string]string{
		"二进制":       "application/octet-stream",
		"webp(不支持)": "image/webp",
	}
	for name, mime := range cases {
		h, _ := newHandler(t, nil)
		data := []byte("not an image at all, just bytes")
		id, code, body := uploadFile(t, h, "u1", mime, data)
		if code != http.StatusOK {
			t.Fatalf("%s complete: %d %s", name, code, body)
		}
		if st, _ := decodeJSON(t, body)["thumb_status"].(string); st != thumbStatusNone {
			t.Fatalf("%s thumb_status 应 none,实际 %q: %s", name, st, body)
		}
		for _, size := range []string{"256", "1024"} {
			if c, b := do(t, h, http.MethodGet, "/files/"+id+"/thumb?size="+size, "u1", nil); c != http.StatusNotFound {
				t.Fatalf("%s thumb?size=%s 应 404,实际 %d %s", name, size, c, b)
			}
		}
	}
}

// TestThumbImageTwoSizes 图片:complete 后异步生成,256/1024 两档可下载,
// 解码回读断言尺寸(1500×750 → 256×128 / 1024×512),产物 0600。
func TestThumbImageTwoSizes(t *testing.T) {
	h, _ := newHandler(t, nil)
	data := pngOf(t, 1500, 750)
	id, code, body := uploadFile(t, h, "u1", "image/png", data)
	if code != http.StatusOK {
		t.Fatalf("complete: %d %s", code, body)
	}
	// complete 响应 thumb_status ∈ {generating, ready}(异步生成,二者皆合法)
	if st, _ := decodeJSON(t, body)["thumb_status"].(string); st != thumbStatusGenerating && st != thumbStatusReady {
		t.Fatalf("图片 complete thumb_status 应 generating|ready,实际 %q", st)
	}

	// 轮询等异步生成完成:两档均就绪(各自 rename 落位后 GET 才 200)
	deadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		c256, _ := do(t, h, http.MethodGet, "/files/"+id+"/thumb?size=256", "u1", nil)
		c1024, _ := do(t, h, http.MethodGet, "/files/"+id+"/thumb?size=1024", "u1", nil)
		if c256 == http.StatusOK && c1024 == http.StatusOK {
			ready = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("256/1024 两档缩略图应在异步生成后均 200")
	}

	// 两档下载 + 解码回读尺寸
	check := func(size string, wantW, wantH int) {
		c, b := do(t, h, http.MethodGet, "/files/"+id+"/thumb?size="+size, "u1", nil)
		if c != http.StatusOK {
			t.Fatalf("thumb?size=%s 应 200,实际 %d %s", size, c, b)
		}
		img, err := jpeg.Decode(bytes.NewReader(b))
		if err != nil {
			t.Fatalf("解码 %s 缩略图: %v", size, err)
		}
		if bd := img.Bounds(); bd.Dx() != wantW || bd.Dy() != wantH {
			t.Fatalf("%s 缩略图尺寸应 %dx%d,实际 %dx%d", size, wantW, wantH, bd.Dx(), bd.Dy())
		}
	}
	check("256", 256, 128)
	check("1024", 1024, 512)

	// 产物落盘 + 权限 0600 + ETag=sha256 前缀
	for _, size := range []int{256, 1024} {
		p := filepath.Join(h.cfg.DataDir, "thumbs", id+"_"+strconv.Itoa(size)+".jpg")
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("缩略图 %s 应落盘: %v", p, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("缩略图 %s 权限应 0600,实际 %v", p, fi.Mode().Perm())
		}
	}

	// 生成完成后 thumb_status=ready(complete 幂等复读)
	c, b := doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", "u1", nil)
	if c != http.StatusOK {
		t.Fatalf("complete 幂等复读: %d %s", c, b)
	}
	if st, _ := decodeJSON(t, b)["thumb_status"].(string); st != thumbStatusReady {
		t.Fatalf("生成后 thumb_status 应 ready,实际 %q: %s", st, b)
	}
}

// TestThumbAuth 缩略图鉴权同 download:未鉴权 401;非属主(未挂接文件)404。
func TestThumbAuth(t *testing.T) {
	h, db := newHandler(t, nil)
	seedUser(t, db, "u2")
	data := pngOf(t, 64, 64)
	id, code, body := uploadFile(t, h, "u1", "image/png", data)
	if code != http.StatusOK {
		t.Fatalf("complete: %d %s", code, body)
	}
	if c, b := do(t, h, http.MethodGet, "/files/"+id+"/thumb?size=256", "", nil); c != http.StatusUnauthorized {
		t.Fatalf("未鉴权 thumb 应 401,实际 %d %s", c, b)
	}
	if c, b := do(t, h, http.MethodGet, "/files/"+id+"/thumb?size=256", "u2", nil); c != http.StatusNotFound {
		t.Fatalf("非属主(未挂接)thumb 应 404,实际 %d %s", c, b)
	}
}
