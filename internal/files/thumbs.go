// 服务端缩略图两档(Q12):complete 成功后异步生成 256px / 1024px 两档,仅
// image/jpeg|png|gif(Go 标准库可解码);webp 等标准库无解码器 → thumb_status=none。
// 缩放用近邻(性能优先);产物落 <DataDir>/thumbs/<id>_<size>.jpg(0600),
// 经 GET /files/{id}/thumb?size= 下发(鉴权同 download,§5.4)。
// 采用「存在性 + mime 推导 thumb_status(ready/none/generating)」而非落库列,
// 不改 schema(done/failed/skipped 枚举不存在 → 只用三态推导)。
package files

import (
	"fmt"
	"image"
	_ "image/gif" // 注册 gif 解码器(image.Decode)
	"image/jpeg"
	_ "image/png" // 注册 png 解码器(image.Decode)
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// 缩略图档位(Q12:256/1024 两档)与 thumb_status 三态推导值。
const (
	thumbSizeSmall = 256
	thumbSizeLarge = 1024

	thumbStatusReady      = "ready"      // 图片且两档物理文件齐备
	thumbStatusNone       = "none"       // 非图片(含 webp,标准库不支持)
	thumbStatusGenerating = "generating" // 图片但缩略图尚未落盘(异步生成中)
)

// thumbableMIME 是否可服务端生成缩略图:仅标准库可解码的 image/jpeg|png|gif。
// webp 标准库无解码器 → 明确排除(thumb_status=none,不浪费解码尝试)。
func thumbableMIME(mime string) bool {
	switch strings.ToLower(strings.TrimSpace(mime)) {
	case "image/jpeg", "image/jpg", "image/png", "image/gif":
		return true
	}
	return false
}

// thumbDir 缩略图根目录(<DataDir>/thumbs/,与 blobs/ 平级,config 注释已锚)。
func thumbDir(dataDir string) string { return filepath.Join(dataDir, "thumbs") }

// thumbPath <DataDir>/thumbs/<id>_<size>.jpg。
func thumbPath(dataDir, fileID string, size int) string {
	return filepath.Join(thumbDir(dataDir), fileID+"_"+strconv.Itoa(size)+".jpg")
}

// thumbsReady 两档缩略图是否均已生成(thumb_status=ready 判据)。
func (h *Handler) thumbsReady(fileID string) bool {
	for _, s := range []int{thumbSizeSmall, thumbSizeLarge} {
		if _, err := os.Stat(thumbPath(h.cfg.DataDir, fileID, s)); err != nil {
			return false
		}
	}
	return true
}

// thumbStatusOf 由 mime + 物理缩略图存在性推导 thumb_status(Q12,不动 schema):
// 非图片 → none;图片且两档齐备 → ready;图片尚在异步生成中 → generating。
func (h *Handler) thumbStatusOf(r fileRow) string {
	if !thumbableMIME(r.MIME.String) {
		return thumbStatusNone
	}
	if h.thumbsReady(r.ID) {
		return thumbStatusReady
	}
	return thumbStatusGenerating
}

// openThumb 打开已生成的缩略图供 ServeContent 下发(Range/条件请求原生支持)。
func openThumb(dataDir, fileID, size string) (*os.File, error) {
	n, err := strconv.Atoi(size)
	if err != nil {
		return nil, err
	}
	return os.Open(thumbPath(dataDir, fileID, n))
}

// thumbETag 缩略图 ETag=内容 sha256 前缀(取前 16 hex;长度不足则原样)。
func thumbETag(sha string) string {
	if len(sha) > 16 {
		return sha[:16]
	}
	return sha
}

// generateThumbs 解码主对象并生成两档等比缩略图(近邻缩放,JPEG 质量 85)。
// 仅 jpeg/png/gif(image.Decode);其它格式(含 webp)报错,调用方记日志。
// 产物 <DataDir>/thumbs/<id>_<size>.jpg 权限 0600。幂等:重复调用覆盖。
func generateThumbs(fileID, mainPath, dataDir string) error {
	f, err := os.Open(mainPath)
	if err != nil {
		return fmt.Errorf("打开主对象: %w", err)
	}
	defer f.Close()
	src, _, err := image.Decode(f)
	if err != nil {
		return fmt.Errorf("解码图片: %w", err)
	}
	if err := os.MkdirAll(thumbDir(dataDir), 0o750); err != nil {
		return fmt.Errorf("建 thumbs 目录: %w", err)
	}
	for _, size := range []int{thumbSizeSmall, thumbSizeLarge} {
		if err := writeJPEG(thumbPath(dataDir, fileID, size), scaleNearest(src, size)); err != nil {
			return err
		}
	}
	return nil
}

// scaleNearest 等比近邻缩放:长边缩到 box,短边按比例取整;原图长边 < box 时不
// 放大(保持原尺寸)。每目标像素一次 src.At 采样,性能优先(Q12)。
func scaleNearest(src image.Image, box int) *image.RGBA {
	b := src.Bounds()
	sw, sh := b.Dx(), b.Dy()
	if sw <= 0 || sh <= 0 {
		return image.NewRGBA(image.Rect(0, 0, 1, 1))
	}
	tw, th := box, box
	if sw >= sh {
		th = sh * box / sw
	} else {
		tw = sw * box / sh
	}
	long := sw
	if sh > long {
		long = sh
	}
	if long < box { // 不放大
		tw, th = sw, sh
	}
	if tw < 1 {
		tw = 1
	}
	if th < 1 {
		th = 1
	}
	dst := image.NewRGBA(image.Rect(0, 0, tw, th))
	for y := 0; y < th; y++ {
		sy := b.Min.Y + y*sh/th
		for x := 0; x < tw; x++ {
			sx := b.Min.X + x*sw/tw
			dst.Set(x, y, src.At(sx, sy))
		}
	}
	return dst
}

// writeJPEG JPEG 编码落盘(tmp+rename 原子,0600,task 要求)。失败清理 tmp。
func writeJPEG(path string, img image.Image) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("建缩略图: %w", err)
	}
	if err := jpeg.Encode(f, img, &jpeg.Options{Quality: 85}); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("编码 JPEG: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Chmod(path, 0o600) // 显式 0600(不受 umask 影响)
}

// thumb GET /files/{id}/thumb?size=256|1024:鉴权同 download(§5.4,属主或已挂接
// 文件的会话成员);非图片 / 未生成 / 越权一律 404(不泄露存在性,IDOR 防护)。
// 存在则 ServeContent(ETag=内容 sha256 前缀)。
func (h *Handler) thumb(w http.ResponseWriter, r *http.Request, id string) {
	uid, e := h.user(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	// 限速闸(补线):与 download 同一 KindHTTP 档(缩略图常被列表页大批拉取,
	// 但仍是逐请求端点;审计不重复记——权限同 download,派生读由下载事件覆盖)。
	if !h.gate(w, uid, h.allowIn) {
		return
	}
	if !validFileID(id) {
		writeErr(w, newErr(ErrFileNotFound, "file_id 非法"))
		return
	}
	size := r.URL.Query().Get("size")
	switch size {
	case "", "256":
		size = "256"
	case "1024":
	default:
		writeErr(w, newErr(ErrBadRequest, "size 须为 256 或 1024"))
		return
	}
	row, e := h.loadOwnFile(r.Context(), id, uid) // 同 download 鉴权(§5.4)
	if e != nil {
		writeErr(w, e)
		return
	}
	switch row.Status {
	case "deleted":
		writeErr(w, newErr(ErrFileRecycled, "文件已回收(§5.2)"))
		return
	case "uploading":
		writeErr(w, newErr(ErrFileNotReady, "文件未 complete(§5.1)"))
		return
	}
	if !thumbableMIME(row.MIME.String) {
		writeErr(w, newErr(ErrFileNotFound, "非图片无缩略图(仅 image/jpeg|png|gif,Q12)"))
		return
	}
	f, err := openThumb(h.cfg.DataDir, id, size)
	if err != nil {
		writeErr(w, newErr(ErrFileNotFound, "缩略图未生成或生成中(Q12)"))
		return
	}
	defer f.Close()
	w.Header().Set("ETag", `"`+thumbETag(row.SHA256)+`"`)
	http.ServeContent(w, r, id, time.Time{}, f) // ModTime 置零跳过日期条件
}
