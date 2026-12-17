// inspect.go:冷备目录盘点(供运维指标与 manifest 自愈补扫)。
package backup

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Stats 冷备目录快照态(只读 stat,不算指纹/不打开 SQLite)。
type Stats struct {
	Snapshots          int   // imtree-*.db 份数
	MissingManifests   int   // 缺清单或清单不可解析的份数
	LatestSnapshotUnix int64 // 最新一份快照的 mtime
	LatestManifestUnix int64 // 最新一份快照的 manifest mtime(缺失/不可用=0)
	LatestSizeBytes    int64 // 最新一份快照字节数
}

func isSnapshotName(name string) bool {
	return strings.HasPrefix(name, "imtree-") && strings.HasSuffix(name, ".db")
}

// manifestUsable 判断伴随清单是否存在且关键字段完整(不重算大文件指纹)。
func manifestUsable(path string) bool {
	m, err := LoadManifest(path)
	if err != nil || m == nil {
		return false
	}
	if len(m.SHA256) != 64 || m.SizeBytes <= 0 || !m.IntegrityOK || len(m.TableCounts) == 0 {
		return false
	}
	return true
}

// manifestUsable 供主流程跳过已可用清单(薄导出,语义见 inspect.go)。
func ManifestUsable(dbPath string) bool { return manifestUsable(dbPath + ".manifest.json") }

// Inspect 盘点备份目录;目录不存在视为空。
func Inspect(destDir string) Stats {
	var st Stats
	ents, err := os.ReadDir(destDir)
	if err != nil {
		return st
	}
	var latest string
	for _, e := range ents {
		if e.IsDir() || !isSnapshotName(e.Name()) {
			continue
		}
		st.Snapshots++
		p := filepath.Join(destDir, e.Name())
		if e.Name() > latest {
			latest = e.Name()
		}
		if !manifestUsable(p + ".manifest.json") {
			st.MissingManifests++
		}
	}
	if latest == "" {
		return st
	}
	lp := filepath.Join(destDir, latest)
	if info, ierr := os.Stat(lp); ierr == nil {
		st.LatestSnapshotUnix = info.ModTime().Unix()
		st.LatestSizeBytes = info.Size()
	}
	if manifestUsable(lp + ".manifest.json") {
		if mi, merr := os.Stat(lp + ".manifest.json"); merr == nil {
			st.LatestManifestUnix = mi.ModTime().Unix()
		}
	}
	return st
}

// MissingManifests 返回需要补 manifest 的快照路径(最新在前)。
// 判定与 Inspect 一致:清单缺失/不可解析/关键字段不全。
func MissingManifests(destDir string) []string {
	ents, err := os.ReadDir(destDir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range ents {
		if e.IsDir() || !isSnapshotName(e.Name()) {
			continue
		}
		p := filepath.Join(destDir, e.Name())
		if !manifestUsable(p + ".manifest.json") {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, filepath.Join(destDir, n))
	}
	return out
}
