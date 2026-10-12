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
	tmp, err := os.CreateTemp(b.baseDir, ".tmp_main_*")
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

// uploadState complete 失败时缓存的每片实测哈希(bad_chunks 定位用);
// 落 sidecar JSON 于分片目录,重启不丢,随分片目录一并回收。
func (b *blobStore) writeState(fileID string, perChunkHashes []string) error {
	data, err := json.Marshal(perChunkHashes)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(b.baseDir, fileID, "state.json"), data, 0o640)
}
