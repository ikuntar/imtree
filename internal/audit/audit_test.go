package audit

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeStore 内存实现 Store(测试用;模拟 schema CHECK:安全事件不可置删)。
type fakeStore struct {
	mu   sync.Mutex
	rows []Row
}

func (f *fakeStore) Append(_ context.Context, r Row) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.rows {
		if x.Seq == r.Seq {
			return fmt.Errorf("seq 冲突: %d", r.Seq) // UNIQUE(seq) 语义
		}
	}
	f.rows = append(f.rows, r)
	return nil
}

func (f *fakeStore) Latest(_ context.Context) (Row, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.rows) == 0 {
		return Row{}, false, nil
	}
	best := f.rows[0]
	for _, r := range f.rows {
		if r.Seq > best.Seq {
			best = r
		}
	}
	return best, true, nil
}

func (f *fakeStore) Chain(_ context.Context) ([]ChainRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sorted := make([]Row, len(f.rows))
	copy(sorted, f.rows)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Seq < sorted[j].Seq })
	out := make([]ChainRow, 0, len(sorted))
	for _, r := range sorted {
		out = append(out, ChainRow{
			Seq: r.Seq, Ts: r.Ts, Actor: r.Actor, Action: r.Action,
			Target: r.Target, Detail: r.Detail, IsSecurity: r.IsSecurity,
			PrevHash: r.PrevHash, EntryHash: r.EntryHash, Deleted: r.Deleted,
		})
	}
	return out, nil
}

func (f *fakeStore) MarkDeleted(_ context.Context, seq int64, isSecurity bool) error {
	if isSecurity {
		return ErrNotSecurity
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.rows {
		if f.rows[i].Seq == seq {
			if f.rows[i].IsSecurity {
				return ErrNotSecurity // CHECK 兜底
			}
			f.rows[i].Deleted = true
			return nil
		}
	}
	return fmt.Errorf("seq 不存在: %d", seq)
}

// mutate 篡改第 i 行(检出测试入口)。
func (f *fakeStore) mutate(i int, fn func(*Row)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sort.Slice(f.rows, func(a, b int) bool { return f.rows[a].Seq < f.rows[b].Seq })
	fn(&f.rows[i])
}

func newFakeLogger(t *testing.T, opts ...Option) (*Logger, *fakeStore) {
	t.Helper()
	fs := &fakeStore{}
	l, err := New(fs, append([]Option{WithClock(func() time.Time {
		return time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	})}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return l, fs
}

// TestChainIntegrity:正常写入链完好,seq 连续从 1 起。
func TestChainIntegrity(t *testing.T) {
	l, fs := newFakeLogger(t)
	for i := 0; i < 10; i++ {
		if err := l.Log("user:1", ActionGrantIssue, fmt.Sprintf("grant:%d", i), i%2 == 0); err != nil {
			t.Fatal(err)
		}
	}
	ok, broken := l.Verify()
	if !ok || broken != 0 {
		t.Fatalf("链应完好,得到 ok=%v broken=%d", ok, broken)
	}
	fs.mu.Lock()
	defer fs.mu.Unlock()
	for i, r := range fs.rows { // 写入顺序即 seq 序(串行测试)
		if r.Seq != int64(i+1) {
			t.Fatalf("seq 不连续: 第 %d 行 seq=%d", i, r.Seq)
		}
		if i > 0 && r.PrevHash != fs.rows[i-1].EntryHash {
			t.Fatalf("第 %d 行 prev_hash 未指向上行", i)
		}
		if i == 0 && r.PrevHash != "" {
			t.Fatal("首行 prev_hash 应为空")
		}
	}
}

// TestTamperDetection:改中间行(actor)或换 entry_hash/物理删行,Verify 报错。
func TestTamperDetection(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*fakeStore)
		reason string
	}{
		{"改actor", func(f *fakeStore) { f.mutate(4, func(r *Row) { r.Actor = "evil" }) }, "hash_mismatch"},
		{"换hash", func(f *fakeStore) { f.mutate(3, func(r *Row) { r.EntryHash = strings.Repeat("ab", 32) }) }, "hash_mismatch"}, // 自身重算不符
		{"删行", func(f *fakeStore) {
			f.mu.Lock()
			defer f.mu.Unlock()
			sort.Slice(f.rows, func(a, b int) bool { return f.rows[a].Seq < f.rows[b].Seq })
			f.rows = append(f.rows[:2], f.rows[3:]...)
		}, "seq_gap"}, // 物理删 seq=3:序跳号最先检出(优先级 seq>prev>hash)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, fs := newFakeLogger(t)
			for i := 0; i < 6; i++ {
				if err := l.Log("user:1", ActionAdminOp, "t", false); err != nil {
					t.Fatal(err)
				}
			}
			if ok, _ := l.Verify(); !ok {
				t.Fatal("篡改前应完好")
			}
			tc.mutate(fs)
			res, err := l.VerifyDetail()
			if err != nil {
				t.Fatal(err)
			}
			if res.OK {
				t.Fatalf("篡改应被检出,却通过: %+v", res)
			}
			if res.Reason != tc.reason {
				t.Fatalf("断链原因期望 %s,得到 %s(at=%d)", tc.reason, res.Reason, res.BrokenAtSeq)
			}
		})
	}
}

// TestSecurityTiering:security 必录;非 security 开关关闭时不留痕。
func TestSecurityTiering(t *testing.T) {
	l, fs := newFakeLogger(t, WithNonSecurityDisabled())
	if err := l.Log("ip:1.2.3.4", ActionLoginFail, "", true); err != nil {
		t.Fatal(err)
	}
	if err := l.Log("user:1", ActionStreamOpen, "node:7", false); err != nil {
		t.Fatal(err) // 开关关闭:非安全事件静默跳过
	}
	fs.mu.Lock()
	n := len(fs.rows)
	fs.mu.Unlock()
	if n != 1 {
		t.Fatalf("应只记录安全事件,得到 %d 行", n)
	}
}

// TestRotate:超期非安全事件置墓碑,安全事件不可删,删除动作入审计,链仍完好。
func TestRotate(t *testing.T) {
	fs := &fakeStore{}
	l, err := New(fs,
		WithClock(func() time.Time { return time.Date(2027, 4, 11, 0, 0, 0, 0, time.UTC) }),
		WithRetentionDays(180))
	if err != nil {
		t.Fatal(err)
	}
	old := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC) // 超 180 天
	recent := time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
	// 预置正确链接的混合事件:旧非安全 x2、旧安全 x1、近期非安全 x1。
	seeds := []Row{
		{Seq: 1, Ts: old.Unix(), Actor: "user:1", Action: ActionStreamOpen, IsSecurity: false},
		{Seq: 2, Ts: old.Unix(), Actor: "user:1", Action: ActionLoginFail, IsSecurity: true},
		{Seq: 3, Ts: old.Unix(), Actor: "user:1", Action: ActionStreamOpen, IsSecurity: false},
		{Seq: 4, Ts: recent.Unix(), Actor: "user:1", Action: ActionAdminOp, IsSecurity: false},
	}
	var prev string
	for i := range seeds {
		r := &seeds[i]
		r.ID = fmt.Sprintf("id%d", r.Seq)
		r.PrevHash = prev
		r.EntryHash = ComputeEntryHash(*r)
		prev = r.EntryHash
		if err := fs.Append(context.Background(), *r); err != nil {
			t.Fatal(err)
		}
	}
	if ok, _ := l.Verify(); !ok {
		t.Fatal("预置链应完好")
	}
	n, err := l.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 { // seq1、seq3 两条旧非安全事件
		t.Fatalf("应墓碑 2 行,得到 %d", n)
	}
	fs.mu.Lock()
	for _, r := range fs.rows {
		if r.Seq == 2 && !r.IsSecurity {
			t.Fatal("安全事件丢失标记")
		}
		if r.Seq == 2 && r.Deleted {
			t.Fatal("安全事件被删位,违反 Q9")
		}
	}
	fs.mu.Unlock() // 释锁后再进 Verify(fakeStore.Chain 同锁,持锁调用即自锁)
	// 墓碑行保链:Verify 仍应通过(seq 连续、哈希链未断)。
	if ok, broken := l.Verify(); !ok {
		t.Fatalf("轮转后链应完好,断在 %d", broken)
	}
	// 轮转动作本身入审计。
	found := false
	for _, r := range fs.rows {
		if r.Action == ActionRotate {
			found = true
		}
	}
	if !found {
		t.Fatal("轮转动作未入审计")
	}
}

// TestConcurrentLog:并发 Log 不破坏链(seq 连续 + Verify 通过)。
func TestConcurrentLog(t *testing.T) {
	l, _ := newFakeLogger(t)
	var wg sync.WaitGroup
	for g := 0; g < 20; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 5; i++ {
				if err := l.Log(fmt.Sprintf("user:%d", g), ActionStreamOpen, "t", false); err != nil {
					t.Error(err)
				}
			}
		}(g)
	}
	wg.Wait()
	res, err := l.VerifyDetail()
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.Checked != 100 {
		t.Fatalf("并发写 100 条链应完好,得到 %+v", res)
	}
}
