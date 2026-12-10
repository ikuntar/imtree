// 服务端缩略图两档(Q12):complete 成功后异步生成 256px / 1024px 两档,仅
// image/jpeg|png|gif(Go 标准库可解码);webp 等标准库无解码器 → thumb_status=none。
// 缩放用近邻(性能优先);产物落 <DataDir>/thumbs/<id>_<size>.jpg(0600),
// 经 GET /files/{id}/thumb?size= 下发(鉴权同 download,§5.4)。
// 状态由「物理文件 + 终态标记」推导(不落库,schema 的 thumb_status 列仅预留):
//
//	ready=两档齐备;none=非图片/超像素上限(策略拒绝);failed=解码/IO/水位失败;
//	generating=无产物且无标记(异步生成中;超过 thumbStaleAfter 未落则兜底 failed)。
//
// 失败终态落 <DataDir>/thumbs/<id>.none|.failed 空标记(0600),避免恒 generating。
// 解码资源有界:image.DecodeConfig 先校验宽高(单边 ≤8192 且总像素 ≤32M),
// 超限不进入 image.Decode,防解压炸弹/大图 OOM。
package files

import (
	"errors"
	"fmt"
	"image"
	_ "image/gif" // 注册 gif 解码器(image.Decode)
	"image/jpeg"
	_ "image/png" // 注册 png 解码器(image.Decode)
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// 缩略图档位(Q12:256/1024 两档)、thumb_status 推导值、解码上限与终态标记。
const (
	thumbSizeSmall = 256
	thumbSizeLarge = 1024

	thumbStatusReady      = "ready"      // 图片且两档物理文件齐备
	thumbStatusNone       = "none"       // 非图片 / 超像素上限(策略拒绝,终态)
	thumbStatusFailed     = "failed"     // 解码/IO/磁盘水位失败(终态)
	thumbStatusGenerating = "generating" // 图片但缩略图尚未落盘(异步生成中)

	// 解码前头部上限(解压炸弹防护):单边 ≤8192 且宽×高 ≤32M 像素。
	// 32M 像素 RGBA 约 128MiB,是单次生成的内存上界;超限一律 none、不解码。
	thumbMaxEdge   = 8192
	thumbMaxPixels = int64(32 << 20)

	// 终态标记后缀:<DataDir>/thumbs/<id>.none|.failed(0 字节标记文件)。
	thumbMarkNone   = ".none"
	thumbMarkFailed = ".failed"

	// 无产物且无标记超过该时长 → 兜底 failed(协程崩溃/进程退出时无标记)。
	thumbStaleAfter = 10 * time.Minute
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

// thumbMarkerPath 终态标记路径 <DataDir>/thumbs/<id>.none|.failed。
func thumbMarkerPath(dataDir, fileID, status string) string {
	suffix := thumbMarkNone
	if status == thumbStatusFailed {
		suffix = thumbMarkFailed
	}
	return filepath.Join(thumbDir(dataDir), fileID+suffix)
}

// thumbTerminal 读终态标记:failed 优先于 none(单真相,写标记时互斥清理)。
// 无标记返回 ""。标记只由 generateThumbs 写,成功生成后清除。
func thumbTerminal(dataDir, fileID string) string {
	for _, s := range []string{thumbStatusFailed, thumbStatusNone} {
		if _, err := os.Stat(thumbMarkerPath(dataDir, fileID, s)); err == nil {
			return s
		}
	}
	return ""
}

// writeThumbMarker 落终态标记(0 字节,0600;tmp+rename 原子)。
// 先清另一终态,保证同一文件至多一个标记;best-effort:磁盘满时可能失败,
// 此时状态退回 generating(thumbStatusOf 另有超时兜底)。
func writeThumbMarker(dataDir, fileID, status string) {
	if err := os.MkdirAll(thumbDir(dataDir), 0o750); err != nil {
		return
	}
	for _, s := range []string{thumbStatusNone, thumbStatusFailed} {
		if s != status {
			_ = os.Remove(thumbMarkerPath(dataDir, fileID, s))
		}
	}
	p := thumbMarkerPath(dataDir, fileID, status)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(status+"\n"), 0o600); err != nil {
		return
	}
	if err := os.Chmod(tmp, 0o600); err != nil { // 显式 0600(不受 umask 影响)
		_ = os.Remove(tmp)
		return
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
	}
}

// clearThumbs 删除两档半成品(含 .tmp),失败终态前调用,避免残留档被下发。
func clearThumbs(dataDir, fileID string) {
	for _, s := range []int{thumbSizeSmall, thumbSizeLarge} {
		p := thumbPath(dataDir, fileID, s)
		_ = os.Remove(p)
		_ = os.Remove(p + ".tmp")
	}
}

// removeAllThumbs 彻底清除一个文件的缩略图派生产物(H-8):两档 jpg 及 .tmp、
// .none/.failed 终态标记及 .tmp。删除/GC/队列丢弃统一走此入口,避免残留档被
// 下发或误判为 ready。全部 best-effort(ENOENT 视为已清除)。
func removeAllThumbs(dataDir, fileID string) {
	clearThumbs(dataDir, fileID)
	for _, st := range []string{thumbStatusNone, thumbStatusFailed} {
		p := thumbMarkerPath(dataDir, fileID, st)
		_ = os.Remove(p)
		_ = os.Remove(p + ".tmp")
	}
}

// thumbFail 收敛失败路径:清半成品 → 落终态标记(none|failed)→ 返回原错误。
func thumbFail(dataDir, fileID, status string, err error) error {
	clearThumbs(dataDir, fileID)
	writeThumbMarker(dataDir, fileID, status)
	return err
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

// thumbStatusOf 由 mime + 物理文件 + 终态标记推导 thumb_status(Q12,不落库):
// 非图片 → none;两档齐备 → ready;有终态标记 → 该标记(none/failed);
// 否则 → generating,但 complete 超过 thumbStaleAfter 仍无产物/标记则兜底 failed
// (协程崩溃/进程退出时不会永远停在 generating)。
func (h *Handler) thumbStatusOf(r fileRow) string {
	if !thumbableMIME(r.MIME.String) {
		return thumbStatusNone
	}
	if h.thumbsReady(r.ID) {
		return thumbStatusReady
	}
	if s := thumbTerminal(h.cfg.DataDir, r.ID); s != "" {
		return s
	}
	if r.CompletedAt.Valid && h.clock().Unix()-r.CompletedAt.Int64 > int64(thumbStaleAfter/time.Second) {
		return thumbStatusFailed
	}
	return thumbStatusGenerating
}

// openThumb 打开已生成的缩略图供 ServeContent 下发(Range/条件请求原生支持)。
// 终态标记存在时一律视为无缩略图,拒绝下发失败文件的半成品残留档。
func openThumb(dataDir, fileID, size string) (*os.File, error) {
	n, err := strconv.Atoi(size)
	if err != nil {
		return nil, err
	}
	if thumbTerminal(dataDir, fileID) != "" {
		return nil, os.ErrNotExist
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

// errThumbTooLarge 解码前像素/边长超限(解压炸弹防护):终态 none,不重试。
var errThumbTooLarge = errors.New("图片像素超限(解压炸弹防护)")

// generateThumbs 解码主对象并生成两档等比缩略图(近邻缩放,JPEG 质量 85)。
// 资源有界:先用 image.DecodeConfig 只读头部校验宽高(单边 ≤8192 且总像素
// ≤32M),超限直接拒绝,绝不进入 image.Decode 的内存分配,防解压炸弹/大图 OOM。
// 终态:策略拒绝(头部宽高超限)落 .none;解码/IO/水位/头部不可解落 .failed;
// 成功清标记(幂等:重复调用覆盖)。失败路径统一走 thumbFail,不再恒 generating。
// 例外:主对象已不存在(删除/GC 后队列残留任务)直接返回 wrapped ErrNotExist,
// 不落任何标记——已无主对象的文件不该留下终态标记孤儿,且不得掩盖真实原因。
// 配额:缩略图是派生产物,不计入用户 2G 配额(配额只结算主对象 size),但生成前
// 做一次 storageCheck(0) 受磁盘水位保护(Q14:≥90% 写保护/剩余 <2G 即放弃)。
func (h *Handler) generateThumbs(fileID, mainPath string) error {
	dataDir := h.cfg.DataDir
	// ① 先确认主对象可读:文件已被删除/从未落盘时直接返回,绝不为已不存在的
	// 文件落终态标记(否则 tombstone/GC 后仍留 .failed 孤儿,且掩盖真实原因)。
	// 注意顺序:此步必须在水位预检之前,磁盘满也不能把「不存在」误记成 failed。
	f, err := os.Open(mainPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("打开主对象(已不存在): %w", err)
		}
		return thumbFail(dataDir, fileID, thumbStatusFailed, fmt.Errorf("打开主对象: %w", err))
	}
	defer f.Close()
	// ② 水位预检一次(Q14):失败不写盘,落 failed 终态
	if e := h.storageCheck(0); e != nil {
		return thumbFail(dataDir, fileID, thumbStatusFailed,
			fmt.Errorf("水位预检: %s", e.Message))
	}
	// ③ 解码前头部校验:宽高上限(单边 8192 / 总像素 32M),超限不解码
	cfg, _, err := image.DecodeConfig(f)
	if err != nil {
		return thumbFail(dataDir, fileID, thumbStatusFailed, fmt.Errorf("读图片头: %w", err))
	}
	if cfg.Width <= 0 || cfg.Height <= 0 ||
		cfg.Width > thumbMaxEdge || cfg.Height > thumbMaxEdge ||
		int64(cfg.Width)*int64(cfg.Height) > thumbMaxPixels {
		return thumbFail(dataDir, fileID, thumbStatusNone,
			fmt.Errorf("%w: %dx%d", errThumbTooLarge, cfg.Width, cfg.Height))
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return thumbFail(dataDir, fileID, thumbStatusFailed, fmt.Errorf("回绕主对象: %w", err))
	}
	src, _, err := image.Decode(f)
	if err != nil {
		return thumbFail(dataDir, fileID, thumbStatusFailed, fmt.Errorf("解码图片: %w", err))
	}
	if err := os.MkdirAll(thumbDir(dataDir), 0o750); err != nil {
		return thumbFail(dataDir, fileID, thumbStatusFailed, fmt.Errorf("建 thumbs 目录: %w", err))
	}
	for _, size := range []int{thumbSizeSmall, thumbSizeLarge} {
		if err := writeJPEG(thumbPath(dataDir, fileID, size), scaleNearest(src, size)); err != nil {
			return thumbFail(dataDir, fileID, thumbStatusFailed, err)
		}
	}
	// ④ 成功:清终态标记(重试/覆盖场景保持单真相)
	_ = os.Remove(thumbMarkerPath(dataDir, fileID, thumbStatusNone))
	_ = os.Remove(thumbMarkerPath(dataDir, fileID, thumbStatusFailed))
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
	case "deleted": // 防御:loadOwnFile 已拦截墓碑(410 + name/size,不读盘)
		writeErr(w, errFileDeleted(row.Name, row.Size))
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
