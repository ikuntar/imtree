// GC 循环(§5.2/Q13):判据 (ready∧引用 0∧completed_at 超 ready 宽限) ∨
// (uploading∧initiated_at 超 upload 宽限);hold 免疫(TV-09)——store.ListGCCandidates
// 已按 hold_until 豁免预筛;物理删除前以 store.ClaimGCFile 条件抢占(与 complete
// 互斥,C3),成功才继续;顺序:分片先删、主对象后删(Q13)。每轮顺带清理 .tmp_* 孤儿。
// deleted=tombstone 30 天后物理删的 janitor 为 TODO(与备份/磁盘水位(Q14)一并接线)。
//
// 参数来源(E-5C:原 readyGraceS/gcTickS 硬编码,与 config 双源、改配置对 GC 无效):
// ready 宽限 = config.Files.GCReadyGrace(主,时长写法)> Files.ReadyGraceHours;
// upload 宽限 = Files.UploadGraceHours;扫描周期 = 构造参数(装配处传
// cfg.Files.GCTickSeconds)。三者 0 时回落 PARAMS 拍板值,见 default* 常量(需同步 PARAMS.md)。
package files

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 兜底默认值:仅当 config 字段为 0(未配置)时生效,与 PARAMS 拍板逐字一致
// (ready 48h / uploading 24h / 扫描 1h)。改值先改 PARAMS.md。
const (
	defaultReadyGraceS  = 48 * 3600
	defaultUploadGraceS = 24 * 3600
	defaultGCTickS      = 3600
)

// GCer 周期清扫器;tick 由装配处传入(NewGCer 第二参),logf 可注入(测试静默)。
type GCer struct {
	h    *Handler
	logf func(format string, args ...any)
	tick time.Duration
	// beforeDelete 测试钩子:列出候选后、抢占/物理删除前对每个候选调用一次
	// (用于复现 GC×complete 竞争);生产恒 nil。
	beforeDelete func(id string)
}

// NewGCer 组装清扫器;tick=扫描周期(cmd/imtreed 传 cfg.Files.GCTickSeconds 秒),
// tick<=0 回落 defaultGCTickS(1h,与 PARAMS 一致)。
func NewGCer(h *Handler, tick time.Duration) *GCer {
	if tick <= 0 {
		tick = defaultGCTickS * time.Second
	}
	return &GCer{h: h, logf: log.Printf, tick: tick}
}

// graces 取两侧宽限秒数(读 config;0=默认)。ready 优先时长写法 gc_ready_grace
// (Validate 已要求 >0,老配置文件语义不变),其次整数小时 ready_grace_hours。
func (g *GCer) graces() (ready, upload int64) {
	f := g.h.cfg.Files
	ready = int64(f.GCReadyGrace.Duration / time.Second)
	if ready <= 0 {
		ready = int64(f.ReadyGraceHours) * 3600
	}
	if ready <= 0 {
		ready = defaultReadyGraceS
	}
	upload = int64(f.UploadGraceHours) * 3600
	if upload <= 0 {
		upload = defaultUploadGraceS
	}
	return ready, upload
}

// Run 阻塞循环直至 ctx 取消(供 main 的 goroutine 调用)。
func (g *GCer) Run(ctx context.Context) {
	t := time.NewTicker(g.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.Once(ctx)
		}
	}
}

// Once 跑一轮,返回回收条数(测试直接调;时钟走 h.clock 便于回拨造龄)。
func (g *GCer) Once(ctx context.Context) int {
	now := g.h.clock()
	readyGraceS, uploadGraceS := g.graces()
	// 每轮顺带清理崩溃残留的 .tmp_* 孤儿(blobs/ 根 + 各 <id>/ 内超 24h;C3)。
	if swept := g.h.blobs.sweepOrphanTmp(now); swept > 0 {
		g.logf("files GC: 清理孤儿临时文件 %d 个", swept)
	}
	// 缩略图派生产物同样是孤儿来源(用户删除/GC 后残留、.tmp 半成品),
	// 每轮顺带清理(H-8),避免 thumbs/ 目录无界增长。
	if swept := g.sweepOrphanThumbs(ctx, now); swept > 0 {
		g.logf("files GC: 清理孤儿缩略图 %d 个", swept)
	}
	ids, err := g.h.db.ListGCCandidates(ctx, now.Unix(), readyGraceS, uploadGraceS)
	if err != nil {
		g.logf("files GC: 列候选失败: %v", err)
		return 0
	}
	n := 0
	for _, id := range ids {
		if g.beforeDelete != nil {
			g.beforeDelete(id)
		}
		// 抢占(C3 竞态修复):物理删除前以条件 UPDATE 原子地把行置 deleted,
		// 与 complete 的 uploading→ready 互斥。0 行=状态已被 complete(置 ready)
		// /hold 等改变 → 跳过,绝不删盘(否则盘已删、DB 仍 ready → 下载 500、丢数据)。
		claimed, err := g.h.db.ClaimGCFile(ctx, id, now.Unix(), readyGraceS, uploadGraceS)
		if err != nil {
			g.logf("files GC: %s 抢占失败: %v", id, err)
			continue
		}
		if !claimed {
			g.logf("files GC: %s 状态已变(complete/hold 抢先),跳过不删", id)
			continue
		}
		// 顺序铁律(Q13):分片先删,主对象后删
		if err := g.h.blobs.dropChunks(id); err != nil {
			g.logf("files GC: %s 清分片失败: %v", id, err)
			continue
		}
		if err := g.h.blobs.dropMain(id); err != nil {
			g.logf("files GC: %s 清主对象失败: %v", id, err)
			continue
		}
		// 主对象已是墓碑:缩略图派生产物一并清除(H-8),不留可下发的孤儿档。
		removeAllThumbs(g.h.cfg.DataDir, id)
		if err := markDeleted(ctx, g.h.db, id, now); err != nil {
			g.logf("files GC: %s 置 deleted 失败: %v", id, err)
			continue
		}
		n++
	}
	if n > 0 {
		g.logf("files GC: 本轮回收 %d 个文件(候选 %d)", n, len(ids))
	}
	return n
}

// sweepOrphanThumbs 清理缩略图目录中的孤儿派生产物(H-8),返回清理个数:
//   - *.tmp 半成品:超 orphanTmpGraceS(24h)才删,避免误删进行中的 rename;
//   - <fid>_256.jpg / <fid>_1024.jpg / <fid>.none / <fid>.failed:
//     files 行已不存在(sql.ErrNoRows)或已 deleted → 整个文件的缩略图产物
//     (含标记与 .tmp)一并清除。
//
// 目录不存在或任何读取错误一律返回 0(GC 不因缩略图侧失败而中断)。
func (g *GCer) sweepOrphanThumbs(ctx context.Context, now time.Time) int {
	dir := thumbDir(g.h.cfg.DataDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	cutoff := now.Add(-time.Duration(orphanTmpGraceS) * time.Second)
	swept := 0
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		info, err := ent.Info()
		if err != nil || info.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasSuffix(name, ".tmp") {
			if info.ModTime().Before(cutoff) && os.Remove(filepath.Join(dir, name)) == nil {
				swept++
			}
			continue
		}
		fid, ok := thumbFileID(name)
		if !ok {
			continue
		}
		var status string
		err = g.h.db.QueryRow(ctx, `SELECT status FROM files WHERE id=?`, fid).Scan(&status)
		switch {
		case errors.Is(err, sql.ErrNoRows): // 行已物理删除 → 孤儿
		case err == nil && status == "deleted":
		default: // 查询失败:本轮跳过,下轮重试
			continue
		}
		removeAllThumbs(g.h.cfg.DataDir, fid)
		swept++
	}
	return swept
}

// thumbFileID 从缩略图产物/标记文件名反解 file_id:
// <fid>_256.jpg / <fid>_1024.jpg / <fid>.none / <fid>.failed。
// 非本包命名或 fid 非法(路径注入防护)返回 ok=false。
func thumbFileID(name string) (string, bool) {
	var fid string
	switch {
	case strings.HasSuffix(name, "_256.jpg"):
		fid = strings.TrimSuffix(name, "_256.jpg")
	case strings.HasSuffix(name, "_1024.jpg"):
		fid = strings.TrimSuffix(name, "_1024.jpg")
	case strings.HasSuffix(name, thumbMarkNone):
		fid = strings.TrimSuffix(name, thumbMarkNone)
	case strings.HasSuffix(name, thumbMarkFailed):
		fid = strings.TrimSuffix(name, thumbMarkFailed)
	default:
		return "", false
	}
	if !validFileID(fid) {
		return "", false
	}
	return fid, true
}
