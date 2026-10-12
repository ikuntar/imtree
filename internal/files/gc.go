// GC 循环(§5.2/Q13):判据 (ready∧引用 0∧completed_at 超 48h) ∨
// (uploading∧initiated_at 超 24h);hold 免疫(TV-09)——store.ListGCCandidates
// 已按 hold_until 豁免预筛;顺序:分片先删、主对象后删(Q13)。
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
	ids, err := g.h.db.ListGCCandidates(ctx, now.Unix(), readyGraceS, uploadGraceS)
	if err != nil {
		g.logf("files GC: 列候选失败: %v", err)
		return 0
	}
	n := 0
	for _, id := range ids {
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
