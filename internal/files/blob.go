// 分片物理存储:<DataDir>/blobs/<file_id>/chunk_<idx>,complete 校验通过后合并
// 主对象 blobs/<file_id>(路径写进 files.path,主对象建成后分片目录即删——
// 「分片先删,主对象后删」的物理侧对应,Q13/§5.2)。
// 写入采用 临时文件+rename 原子替换(同目录,同盘 rename 原子),
// 覆盖重传=断点续传(§5.1);并发同 idx 重传 last-writer-wins(v1 允许)。
package files

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// blobStore 物理层句柄,baseDir=<DataDir>/blobs。
type blobStore struct{ baseDir string }

func newBlobStore(dataDir string) (*blobStore, error) {
	base := filepath.Join(dataDir, "blobs")
	if err := os.MkdirAll(base, 0o750); err != nil {
		return nil, fmt.Errorf("files: 建 blobs 目录: %w", err)
	}
	return &blobStore{baseDir: base}, nil
}

// newFileID 生成随机文件 id(hex 24B);id 即物理目录名,天然防路径注入
// (handler 侧仍校验只含 [0-9a-f])。
func newFileID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// chunkPath 分片落盘路径。
func (b *blobStore) chunkPath(fileID string, idx int) string {
	return filepath.Join(b.baseDir, fileID, "chunk_"+strconv.Itoa(idx))
}

// mainPath 主对象路径:<id>/main(与分片目录 <id>/ 共处一目录,防与目录撞名;
// files.path 记相对 blobs/ 的路径)。
func (b *blobStore) mainPath(fileID string) string {
	return filepath.Join(b.baseDir, fileID, "main")
}

// writeChunk 原子写一片:tmp→rename 覆盖(同 idx 重传即覆盖,§5.1 续传)。
func (b *blobStore) writeChunk(fileID string, idx int, r io.Reader) (int64, error) {
	dir := filepath.Join(b.baseDir, fileID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(dir, ".tmp_chunk_*")
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // rename 成功后为 no-op
	n, err := io.Copy(tmp, r)
	if err != nil {
		tmp.Close()
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(tmpName, b.chunkPath(fileID, idx)); err != nil {
		return 0, err
	}
	return n, nil
}

// readChunkStream 打开分片供 complete 重算整体 sha256。
func (b *blobStore) readChunkStream(fileID string, idx int) (*os.File, error) {
	return os.Open(b.chunkPath(fileID, idx))
}

// chunkCount 目录下实有分片数(对账用:DB 行数 vs 物理文件数)。
func (b *blobStore) chunkCount(fileID string) int {
	entries, err := os.ReadDir(filepath.Join(b.baseDir, fileID))
	if err != nil {
		return -1
	}
	n := 0
	for _, e := range entries {
		if !e.IsDir() && len(e.Name()) > 6 && e.Name()[:6] == "chunk_" {
			n++
		}
	}
	return n
}

// mergeMain 按 idx 升序把分片流式合并成主对象(tmp+rename 原子落位)。
// 返回合并总字节。前置:调用方已确认缺口/哈希(在 DB 层校验 idx 连续性)。
func (b *blobStore) mergeMain(fileID string, chunkTotal int) (int64, error) {
	dir := filepath.Join(b.baseDir, fileID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return 0, err
	}
	// tmp 落在 <id>/ 目录内(与 writeChunk 同处一目录):崩溃残留的 .tmp_main_*
	// 随 dropChunks 一并回收,不再落到 blobs/ 根成为永不回收的孤儿(C3)。
	tmp, err := os.CreateTemp(dir, ".tmp_main_*")
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	var total int64
	for i := 0; i < chunkTotal; i++ {
		f, err := os.Open(filepath.Join(dir, "chunk_"+strconv.Itoa(i)))
		if err != nil {
			tmp.Close()
			return 0, fmt.Errorf("files: 合并缺分片 idx=%d: %w", i, err)
		}
		n, err := io.Copy(tmp, f)
		f.Close()
		if err != nil {
			tmp.Close()
			return 0, err
		}
		total += n
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(tmpName, b.mainPath(fileID)); err != nil {
		return 0, err
	}
	return total, nil
}

// dropChunks 删分片目录内容(合并成功或 GC 回收;GC 语义=分片先删)。
// 只删非 main 的条目(分片/tmp/complete 状态 sidecar),主对象保留。
func (b *blobStore) dropChunks(fileID string) error {
	dir := filepath.Join(b.baseDir, fileID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // 幂等
		}
		return err
	}
	for _, e := range entries {
		if e.Name() == "main" {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// dropMain 删主对象(GC:分片删完才删主对象,顺序不可反,Q13);目录空则一并移除。
func (b *blobStore) dropMain(fileID string) error {
	err := os.Remove(b.mainPath(fileID))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	_ = os.Remove(filepath.Join(b.baseDir, fileID)) // 空目录才成功,忽略
	return nil
}

// openMain 打开主对象供下载 handler。
func (b *blobStore) openMain(fileID string) (*os.File, error) {
	return os.Open(b.mainPath(fileID))
}

// cloneMain 复制主对象到新 fileID(优先同盘硬链接,不支持时回落 tmp+rename 拷贝)。
// checkBeforeCopy 在回退到真实拷贝前调用(水位检查:硬链接不新增磁盘占用,
// 写保护档也允许 copy);失败时清理刚建的空目录(避免 inode 泄漏)。
func (b *blobStore) cloneMain(srcID, dstID string, checkBeforeCopy func() error) error {
	src := b.mainPath(srcID)
	dst := b.mainPath(dstID)
	dir := filepath.Join(b.baseDir, dstID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(dir) // 仅空目录才成功
		}
	}()
	if err := os.Link(src, dst); err == nil {
		ok = true
		return nil
	}
	if checkBeforeCopy != nil {
		if err := checkBeforeCopy(); err != nil {
			return err
		}
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(dir, ".tmp_copy_*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	ok = true
	return nil
}

// uploadState complete 失败时缓存的每片实测哈希(bad_chunks 定位用);
// 落 sidecar JSON 于分片目录,重启不丢,随分片目录一并回收。
func (b *blobStore) writeState(fileID string, perChunkHashes []string) error {
	data, err := json.Marshal(perChunkHashes)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(b.baseDir, fileID, "state.json"), data, 0o640)
}

// orphanTmpGraceS 崩溃残留 .tmp_* 的保留宽限(超此龄才清,避免误删进行中的 rename)。
const orphanTmpGraceS = 24 * 3600

// sweepOrphanTmp 清理崩溃残留的临时文件(C3):blobs/ 根(旧版 mergeMain 落点)与
// 各 <id>/ 目录内超 24h 的 .tmp_*(writeChunk/mergeMain 的 tmp+rename 中间态,崩溃时
// 未 rename 即孤儿);dropChunks 只清 <id>/ 内条目,覆盖不到 blobs/ 根的残留。由 GC
// tick 调用。返回清理数。
func (b *blobStore) sweepOrphanTmp(now time.Time) int {
	cutoff := now.Add(-orphanTmpGraceS * time.Second)
	entries, err := os.ReadDir(b.baseDir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		full := filepath.Join(b.baseDir, e.Name())
		if e.IsDir() {
			n += sweepDirTmp(full, cutoff)
			continue
		}
		if isOldTmp(e.Name(), full, cutoff) && os.Remove(full) == nil {
			n++
		}
	}
	return n
}

// sweepDirTmp 清 <id>/ 内超龄 .tmp_*(不动 chunk_/main/state.json)。
func sweepDirTmp(dir string, cutoff time.Time) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		full := filepath.Join(dir, e.Name())
		if isOldTmp(e.Name(), full, cutoff) && os.Remove(full) == nil {
			n++
		}
	}
	return n
}

// isOldTmp 名以 .tmp_ 开头且 modtime 早于 cutoff(ReadDir 的 DirEntry 不含 mtime,补 stat)。
func isOldTmp(name, full string, cutoff time.Time) bool {
	if !strings.HasPrefix(name, ".tmp_") {
		return false
	}
	fi, err := os.Stat(full)
	return err == nil && fi.ModTime().Before(cutoff)
}
