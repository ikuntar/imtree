// Package backup:定时冷备(VACUUM INTO 一致性快照,PARAMS/运维节)。
// VACUUM INTO 在线执行不阻塞 WAL 读、产出完整独立库文件;
// 保留 keep 份滚动,过旧自动清理;文件名带时间戳防覆盖。
package backup

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Do 快照一次:VACUUM INTO filepath.Join(destDir, name)。
// exec 为执行面(生产=store.DB.ExecContext 的薄闭包;测试=真库同形);
// 返回产物路径;时间取 now(测试拨表)。
func Do(ctx context.Context, exec func(context.Context, string, ...any) error, destDir string, now time.Time) (string, error) {
	// 备份目录 0700:冷备含全库敏感数据(用户表/凭证哈希),仅属主可进入。
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", fmt.Errorf("backup: 建目录: %w", err)
	}
	name := fmt.Sprintf("imtree-%s.db", now.Format("20060102-150405"))
	path := filepath.Join(destDir, name)
	// VACUUM INTO 参数化路径(sqlite 支持 ? 占位)
	if err := exec(ctx, "VACUUM INTO ?", path); err != nil {
		// 失败会留下半截目标文件(尤其磁盘满),不清理会随每次启动/重启
		// 累积并把磁盘吃满;失败即删,保持「备份目录只有完整快照」。
		_ = os.Remove(path)
		return "", fmt.Errorf("backup: VACUUM INTO: %w", err)
	}
	// VACUUM INTO 产物权限受进程 umask 影响(默认可能 0644);冷备是全库明文,
	// 显式收紧到 0600(仅属主可读写),杜绝同机其他用户读取快照。
	if err := os.Chmod(path, 0o600); err != nil {
		return path, fmt.Errorf("backup: 收紧备份权限 0600: %w", err)
	}
	return path, nil
}

// Prune 滚动保留:destDir 下 imtree-*.db 按文件名(时间戳序)排序,
// 只保留最新 keep 份,其余删除。返回删除数。
func Prune(destDir string, keep int) (int, error) {
	if keep < 1 {
		keep = 1
	}
	ents, err := os.ReadDir(destDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	var names []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "imtree-") && strings.HasSuffix(e.Name(), ".db") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // 时间戳文件名字典序 = 时间序
	var n int
	for len(names) > keep {
		victim := names[0]
		names = names[1:]
		if err := os.Remove(filepath.Join(destDir, victim)); err != nil {
			return n, err
		}
		_ = os.Remove(filepath.Join(destDir, victim+".manifest.json")) // 伴随对账件同删(缺失无妨)
		n++
	}
	return n, nil
}
