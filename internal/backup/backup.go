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
	// 先 VACUUM INTO 同目录隐藏临时名,成功后再 chmod+rename 原子发布:
	// 1) 失败/崩溃不会在备份目录留下看起来像正式快照的半截 imtree-*.db
	//    (manifest 扫描/offsite 只看 .db,曾在大库启动时把正在写的半成品当快照);
	// 2) 失败/中断同样删除临时目标,不累积磁盘垃圾。
	tmpFile, err := os.CreateTemp(destDir, "."+name+".partial-*")
	if err != nil {
		return "", fmt.Errorf("backup: 创建临时目标: %w", err)
	}
	tmp := tmpFile.Name()
	_ = tmpFile.Close()
	_ = os.Remove(tmp) // VACUUM INTO 要求目标不存在;保留唯一临时名
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	// VACUUM INTO 参数化路径(sqlite 支持 ? 占位)
	if err := exec(ctx, "VACUUM INTO ?", tmp); err != nil {
		return "", fmt.Errorf("backup: VACUUM INTO: %w", err)
	}
	// VACUUM INTO 产物权限受进程 umask 影响(默认可能 0644);冷备是全库明文,
	// 显式收紧到 0600(仅属主可读写),杜绝同机其他用户读取快照。
	if err := os.Chmod(tmp, 0o600); err != nil {
		return "", fmt.Errorf("backup: 收紧备份权限 0600: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", fmt.Errorf("backup: 发布快照 %s: %w", path, err)
	}
	cleanup = false
	return path, nil
}

// CleanupPartials 清理上次异常退出遗留的隐藏临时快照文件(只删
// ".<imtree-...>.db.partial-*";返回删除数)。启动时调用,人工文件不受影响。
func CleanupPartials(destDir string) int {
	ents, err := os.ReadDir(destDir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") && strings.Contains(name, ".db.partial-") {
			if os.Remove(filepath.Join(destDir, name)) == nil {
				n++
			}
		}
	}
	return n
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
