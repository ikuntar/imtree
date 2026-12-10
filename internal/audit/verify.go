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
	Seq        int64
	Ts         int64
	Actor      string
	Action     string
	Target     string
	Detail     string
	IsSecurity bool
	PrevHash   string
	EntryHash  string
	Deleted    bool // 软删行参与链校验(墓碑,防删行断链)
}

// ChainVerifier 流式哈希链校验器:逐行 Feed 并在 O(1) 内存内完成断链检测。
type ChainVerifier struct {
	prevEntry string
	prevSeq   int64
	res       VerifyResult
	broken    bool
}

// NewChainVerifier 创建流式校验器。
func NewChainVerifier() *ChainVerifier {
	return &ChainVerifier{res: VerifyResult{OK: true}}
}

// Feed 校验下一条按 seq 升序的行;若已断链返回 false(后续调用忽略)。
func (v *ChainVerifier) Feed(r ChainRow) bool {
	if v.broken {
		return false
	}
	v.res.Checked++
	if v.prevSeq != 0 && r.Seq != v.prevSeq+1 {
		v.fail(r.Seq, "seq_gap")
		return false
	}
	if v.prevSeq == 0 && r.Seq < 1 {
		v.fail(r.Seq, "seq_gap")
		return false
	}
	if r.PrevHash != v.prevEntry {
		v.fail(r.Seq, "prev_mismatch")
		return false
	}
	want := ComputeEntryHash(Row{
		Seq: r.Seq, Ts: r.Ts, Actor: r.Actor, Action: r.Action,
		Target: r.Target, Detail: r.Detail, IsSecurity: r.IsSecurity,
		PrevHash: r.PrevHash,
	})
	if !strings.EqualFold(want, r.EntryHash) {
		v.fail(r.Seq, "hash_mismatch")
		return false
	}
	v.prevEntry = r.EntryHash
	v.prevSeq = r.Seq
	return true
}

func (v *ChainVerifier) fail(seq int64, reason string) {
	v.broken = true
	v.res.OK = false
	v.res.BrokenAtSeq = seq
	v.res.Reason = reason
}

// Result 返回当前校验结果。
func (v *ChainVerifier) Result() VerifyResult { return v.res }

// VerifyChain 纯函数:按 seq 升序校验哈希链。
// 每行验两件事:1) entry_hash == 重算(prev_hash||规范行);
// 2) prev_hash == 上一存活行的 entry_hash(首存活行 prev_hash 必须为空)。
// 返回首个断链位置与原因;软删行(tombstone)仍参与链接力——Q9"删除置位不删行"
// 正是为保链不断;物理删行会体现为 seq_gap/hash_mismatch,即篡改检出。
func VerifyChain(rows []ChainRow) VerifyResult {
	v := NewChainVerifier()
	for _, r := range rows {
		if !v.Feed(r) {
			break
		}
	}
	return v.Result()
}

// ErrDeletedSecurity 冗余导出(schema CHECK 兜底前的应用层拦截)。
var ErrDeletedSecurity = errors.New("audit: 安全事件不允许置删除位")
