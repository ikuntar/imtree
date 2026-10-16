// GC 循环(§5.2/Q13):判据 (ready∧引用 0∧completed_at 超 48h) ∨
// (uploading∧initiated_at 超 24h);hold 免疫(TV-09)——store.ListGCCandidates
// 已按 hold_until 豁免预筛;物理删除前以 store.ClaimGCFile 条件抢占(与 complete
// 互斥,C3),成功才继续;顺序:分片先删、主对象后删(Q13)。每轮顺带清理 .tmp_* 孤儿。
// deleted=tombstone 30 天后物理删的 janitor 为 TODO(与备份/磁盘水位(Q14)一并接线)。
package files

import (
	"context"
	"log"
	"time"
)

// 参数锚点:ready 宽限 48h、uploading 宽限 24h(Q13);扫描周期 1h(未进 config)。
const (
	readyGraceS = 48 * 3600
	gcTickS     = 3600
)

// GCer 周期清扫器;logf 可注入(测试静默)。
type GCer struct {
	h    *Handler
	logf func(format string, args ...any)
	// beforeDelete 测试钩子:列出候选后、抢占/物理删除前对每个候选调用一次
	// (用于复现 GC×complete 竞争);生产恒 nil。
	beforeDelete func(id string)
}

// NewGCer 组装清扫器。
func NewGCer(h *Handler) *GCer {
	return &GCer{h: h, logf: log.Printf}
}

// Run 阻塞循环直至 ctx 取消(供 main 的 goroutine 调用)。
func (g *GCer) Run(ctx context.Context) {
	t := time.NewTicker(gcTickS * time.Second)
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
	// 每轮顺带清理崩溃残留的 .tmp_* 孤儿(blobs/ 根 + 各 <id>/ 内超 24h;C3)。
	if swept := g.h.blobs.sweepOrphanTmp(now); swept > 0 {
		g.logf("files GC: 清理孤儿临时文件 %d 个", swept)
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
