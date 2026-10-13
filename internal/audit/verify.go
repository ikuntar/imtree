package audit

import (
	"errors"
	"strings"
)

// VerifyResult 是链校验结论。
type VerifyResult struct {
	OK          bool
	BrokenAtSeq int64  // 首个断链位置(0 = 无断链)
	Reason      string // hash_mismatch / prev_mismatch / seq_gap
	Checked     int64  // 已校验行数
}

// ChainRow 是校验所需的最小行视图(Verify 的输入)。
type ChainRow struct {
	Seq         int64
	Ts          int64
	Actor       string
	Action      string
	Target      string
	Detail      string
	IsSecurity  bool
	PrevHash    string
	EntryHash   string
	Deleted     bool // 软删行参与链校验(墓碑,防删行断链)
}

// VerifyChain 纯函数:按 seq 升序校验哈希链。
// 每行验两件事:1) entry_hash == 重算(prev_hash||规范行);
// 2) prev_hash == 上一存活行的 entry_hash(首存活行 prev_hash 必须为空)。
// 返回首个断链位置与原因;软删行(tombstone)仍参与链接力——Q9"删除置位不删行"
// 正是为保链不断;物理删行会体现为 seq_gap/hash_mismatch,即篡改检出。
func VerifyChain(rows []ChainRow) VerifyResult {
	var prevEntry string // 上一行的 entry_hash
	var prevSeq int64
	res := VerifyResult{Checked: int64(len(rows))}
	for _, r := range rows {
		// seq 连续性:允许软删占位(行还在),但序必须严格 +1 递增。
		if prevSeq != 0 && r.Seq != prevSeq+1 {
			res.BrokenAtSeq = r.Seq
			res.Reason = "seq_gap"
			return res
		}
		if prevSeq == 0 && r.Seq < 1 {
			res.BrokenAtSeq = r.Seq
			res.Reason = "seq_gap"
			return res
		}
		// 链接:prev_hash 指向上行 entry_hash(首行为空)。
		if r.PrevHash != prevEntry {
			res.BrokenAtSeq = r.Seq
			res.Reason = "prev_mismatch"
			return res
		}
		// 行完整性:重算 entry_hash。
		want := ComputeEntryHash(Row{
			Seq: r.Seq, Ts: r.Ts, Actor: r.Actor, Action: r.Action,
			Target: r.Target, Detail: r.Detail, IsSecurity: r.IsSecurity,
			PrevHash: r.PrevHash,
		})
		if !strings.EqualFold(want, r.EntryHash) {
			res.BrokenAtSeq = r.Seq
			res.Reason = "hash_mismatch"
			return res
		}
		prevEntry = r.EntryHash
		prevSeq = r.Seq
	}
	res.OK = true
	return res
}

// ErrDeletedSecurity 冗余导出(schema CHECK 兜底前的应用层拦截)。
var ErrDeletedSecurity = errors.New("audit: 安全事件不允许置删除位")
