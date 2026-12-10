package audit

import (
	"context"
	"fmt"
	"time"
)

// Verify 读取全链并按 seq 升序校验哈希链,返回是否完好与断链位置。
// 语义(Q9 tamper-evident):检出=改行/换序/物理删行/接尾篡改;
// 不宣称 tamper-proof(链头周期签名存独立文件,属二期)。
func (l *Logger) Verify() (ok bool, brokenAtSeq int64) {
	res, err := l.VerifyDetail()
	if err != nil {
		return false, -1 // 读取失败按不完好处理,具体看 err
	}
	return res.OK, res.BrokenAtSeq
}

// StreamVerifier 可选流式全链校验接口(D-2:O(1) 内存扫只读池)。
type StreamVerifier interface {
	VerifyStream(ctx context.Context) (VerifyResult, error)
}

// VerifyDetail 同 Verify 但返回完整结论(原因/已校验行数)与读取错误。
func (l *Logger) VerifyDetail() (VerifyResult, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if sv, ok := l.st.(StreamVerifier); ok {
		res, err := sv.VerifyStream(context.Background())
		if err != nil {
			return VerifyResult{}, fmt.Errorf("audit: 流式校验: %w", err)
		}
		return res, nil
	}
	rows, err := l.st.Chain(context.Background())
	if err != nil {
		return VerifyResult{}, fmt.Errorf("audit: 读链: %w", err)
	}
	return VerifyChain(rows), nil
}

// Rotate 轮转钩子(应用自管,不依赖 logrotate——Q9):
// 删除热层中超过保留天数(cutoff = now-retentionDays)的最旧**非安全**事件:
// 置软删位而非物理删行,保 seq 连续与链完整(墓碑行,同 Q12 消息墓碑哲学)。
// 返回处理行数;删除动作本身入审计(action=rotate,记 actor="system")。
// 归档(按月 gzip JSONL 1 年)与磁盘触顶"删最旧归档"为占位:本期仅建
// archiveDir 供二期落文件,逻辑在 RotateDir() 说明。
func (l *Logger) Rotate() (int, error) {
	l.mu.Lock()
	rows, err := l.st.Chain(context.Background())
	cutoff := l.now().Add(-time.Duration(l.retentionDays) * 24 * time.Hour).Unix()
	l.mu.Unlock()
	if err != nil {
		return 0, fmt.Errorf("audit: 轮转读链: %w", err)
	}
	var n int
	for _, r := range rows {
		if r.IsSecurity || r.Deleted || r.Ts >= cutoff {
			continue // 安全事件绝不删(Q9);已墓碑跳过;未过期保留
		}
		if err := l.st.MarkDeleted(context.Background(), r.Seq, r.IsSecurity); err != nil {
			return n, fmt.Errorf("audit: 轮转置删 seq=%d: %w", r.Seq, err)
		}
		n++
	}
	if n > 0 {
		// 轮转动作本身入审计(非安全事件,自身不受轮转删除影响可配)。
		if err := l.LogDetail("system", ActionRotate, fmt.Sprintf("cutoff=%d", cutoff),
			fmt.Sprintf("{\"removed\":%d}", n), false); err != nil {
			return n, err
		}
	}
	return n, nil
}

// RetentionDays 返回当前保留天数配置(测试/展示用)。
func (l *Logger) RetentionDays() int { return l.retentionDays }

// ArchiveDir 返回归档目录占位(二期:热层过期行按月导出 gzip JSONL)。
func (l *Logger) ArchiveDir() string { return l.archiveDir }
