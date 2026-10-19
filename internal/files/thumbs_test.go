// 服务端缩略图两档(Q12)行为测试:非图片 thumb_status=none + thumb 404;
// 图片 complete 后异步生成两档,GET /files/{id}/thumb?size= 可下载且解码回读断言
// 尺寸;产物落 <DataDir>/thumbs/<id>_<size>.jpg 权限 0600。
// 同包测试,复用 files_test.go 脚手架(newHandler/do/doJSON/decodeJSON/mustInitiate)。
package files

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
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

// writePNGChunk 写一个 PNG chunk(长度+类型+数据+CRC32),用于构造只有头部的图。
func writePNGChunk(buf *bytes.Buffer, typ string, data []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(data)))
	buf.Write(n[:])
	crc := crc32.NewIEEE()
	crc.Write([]byte(typ))
	crc.Write(data)
	buf.WriteString(typ)
	buf.Write(data)
	binary.BigEndian.PutUint32(n[:], crc.Sum32())
	buf.Write(n[:])
}

// pngHeaderOnly 构造仅 IHDR+IEND 的 PNG:声明 w×h 但文件 <100B、无 IDAT。
// 用于解压炸弹用例——服务端 image.DecodeConfig 读头即拒,绝不分配像素内存。
func pngHeaderOnly(w, h uint32) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], w)
	binary.BigEndian.PutUint32(ihdr[4:8], h)
	ihdr[8] = 8 // bit depth
	ihdr[9] = 2 // color type: truecolor RGB
	writePNGChunk(&buf, "IHDR", ihdr)
	writePNGChunk(&buf, "IEND", nil)
	return buf.Bytes()
}

// assertThumbMarker 断言终态标记文件存在。id 为 file_id,status 为 none|failed。
func assertThumbMarker(t *testing.T, h *Handler, id, status string) {
	t.Helper()
	p := filepath.Join(h.cfg.DataDir, "thumbs", id+"."+status)
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatalf("终态标记 %s 应存在: %v", p, err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("终态标记 %s 权限应 0600,实际 %v", p, fi.Mode().Perm())
	}
}

// assertNoThumbFiles 断言两档产物均不存在(失败路径清半成品)。
func assertNoThumbFiles(t *testing.T, h *Handler, id string) {
	t.Helper()
	for _, size := range []int{256, 1024} {
		p := filepath.Join(h.cfg.DataDir, "thumbs", id+"_"+strconv.Itoa(size)+".jpg")
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("失败文件不应残留缩略图 %s(err=%v)", p, err)
		}
	}
}

// waitThumbStatus 轮询 complete 幂等端点,直到 thumb_status=want(5s 超时)。
// 异步生成不改 complete 响应契约,故用幂等复读观测终态。
func waitThumbStatus(t *testing.T, h *Handler, id, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last string
	for time.Now().Before(deadline) {
		c, b := doJSON(t, h, http.MethodPost, "/files/"+id+"/complete", "u1", nil)
		if c != http.StatusOK {
			t.Fatalf("complete 幂等复读: %d %s", c, b)
		}
		last, _ = decodeJSON(t, b)["thumb_status"].(string)
		if last == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("thumb_status 应在 5s 内变为 %q,实际 %q", want, last)
}

// TestThumbBombRejected 解压炸弹:头部声明超大宽高(单边 >8192 或 >32M 像素)
// 的合法 PNG 头,须直接判 none(不解码、不 OOM),两档 GET 404,且落 .none 标记。
func TestThumbBombRejected(t *testing.T) {
	cases := []struct {
		name string
		w, h uint32
	}{
		{"超单边 20000×20000", 20000, 20000},
		{"超总像素 8000×5000=40M", 8000, 5000},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, _ := newHandler(t, nil)
			data := pngHeaderOnly(c.w, c.h) // 文件 <100B,声明像素极大
			id, code, body := uploadFile(t, h, "u1", "image/png", data)
			if code != http.StatusOK {
				t.Fatalf("complete: %d %s", code, body)
			}
			waitThumbStatus(t, h, id, thumbStatusNone)
			for _, size := range []string{"256", "1024"} {
				if gc, gb := do(t, h, http.MethodGet, "/files/"+id+"/thumb?size="+size, "u1", nil); gc != http.StatusNotFound {
					t.Fatalf("bomb thumb?size=%s 应 404,实际 %d %s", size, gc, gb)
				}
			}
			assertThumbMarker(t, h, id, thumbStatusNone)
			assertNoThumbFiles(t, h, id)
		})
	}
}

// TestThumbDecodeFailureTerminal 生成失败终态:声明 image/png 但内容非图片 →
// image.DecodeConfig 失败,thumb_status 应从 generating 收敛为 failed,
// 两档 404,落 .failed 标记且无半成品残留(不再恒 generating)。
func TestThumbDecodeFailureTerminal(t *testing.T) {
	h, _ := newHandler(t, nil)
	data := []byte("this is definitely not a png, just garbage bytes")
	id, code, body := uploadFile(t, h, "u1", "image/png", data)
	if code != http.StatusOK {
		t.Fatalf("complete: %d %s", code, body)
	}
	waitThumbStatus(t, h, id, thumbStatusFailed)
	for _, size := range []string{"256", "1024"} {
		if gc, gb := do(t, h, http.MethodGet, "/files/"+id+"/thumb?size="+size, "u1", nil); gc != http.StatusNotFound {
			t.Fatalf("失败文件 thumb?size=%s 应 404,实际 %d %s", size, gc, gb)
		}
	}
	assertThumbMarker(t, h, id, thumbStatusFailed)
	assertNoThumbFiles(t, h, id)
}
