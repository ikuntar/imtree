// ListGCCandidates 查询层判据矩阵回归(审计 D2 #5)。
// 专注 (status/ref_count/窗口/hold) 组合的精确候选集,不掺物理删除路径。
package store

import (
	"context"
	"database/sql"
	"sort"
	"testing"
)

// TestListGCCandidatesHoldImmuneAndWindow —— 构造 6 行,候选集精确={①③⑥}:
// ①ready+ref0+超窗+无 hold→候选;②同①但 hold_until>now→豁免;③hold_until<now→候选;
// ④ref_count>0→不候选;⑤未超窗→不候选;⑥uploading 超 24h→候选。
func TestListGCCandidatesHoldImmuneAndWindow(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()

	now := int64(1_700_000_000)
	const readyGrace = int64(48 * 3600)
	const uploadGrace = int64(24 * 3600)

	// completed/hold 可空列:any 传 int64 或 nil。
	insert := func(id, status string, ref int, initiated int64, completed, hold any) {
		t.Helper()
		if err := db.InTx(ctx, func(tx *sql.Tx) error {
			_, e := tx.Exec(
				`INSERT INTO files(id,owner_id,name,size,sha256,path,status,initiated_at,completed_at,hold_until,ref_count,created_at)
				 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
				id, "u1", id, 10, "deadbeef", "blobs/"+id, status, initiated, completed, hold, ref, 1)
			return e
		}); err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
	}

	pastReady := now - readyGrace - 1   // 已超 48h 窗
	recentReady := now - readyGrace + 1 // 未超窗

	insert("a1", "ready", 0, now-1000, pastReady, nil)        // ①候选
	insert("a2", "ready", 0, now-1000, pastReady, now+1000)   // ②hold 未到期→豁免
	insert("a3", "ready", 0, now-1000, pastReady, now-1)      // ③hold 已到期→候选
	insert("a4", "ready", 1, now-1000, pastReady, nil)        // ④ref_count>0→不候选
	insert("a5", "ready", 0, now-1000, recentReady, nil)      // ⑤未超窗→不候选
	insert("a6", "uploading", 0, now-uploadGrace-1, nil, nil) // ⑥uploading 超 24h→候选

	got, err := db.ListGCCandidates(ctx, now, readyGrace, uploadGrace)
	if err != nil {
		t.Fatalf("ListGCCandidates: %v", err)
	}
	sort.Strings(got)
	want := []string{"a1", "a3", "a6"}
	if len(got) != len(want) {
		t.Fatalf("候选集数量不符:got=%v want=%v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("候选集不符:got=%v want=%v", got, want)
		}
	}
}

func TestPinnedFilesExemptFromReadyGC(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	now := int64(1_700_000_000)
	const readyGrace = int64(48 * 3600)
	const uploadGrace = int64(24 * 3600)

	if err := db.InitiateFileWithQuotaPinned(ctx, "f-pin-ready", "u1", "doc.pdf", "aaa", "blobs/f-pin-ready",
		"application/pdf", 10, 0, now-readyGrace-10, false, true, 0, 1<<20); err != nil {
		t.Fatalf("init pin ready: %v", err)
	}
	if err := db.CompleteFile(ctx, "f-pin-ready", "aaa", now-readyGrace-1); err != nil {
		t.Fatalf("complete pin ready: %v", err)
	}
	if err := db.InitiateFileWithQuotaPinned(ctx, "f-pin-up", "u1", "half.bin", "bbb", "blobs/f-pin-up",
		"application/octet-stream", 10, 0, now-uploadGrace-1, false, true, 0, 1<<20); err != nil {
		t.Fatalf("init pin uploading: %v", err)
	}

	got, err := db.ListGCCandidates(ctx, now, readyGrace, uploadGrace)
	if err != nil {
		t.Fatalf("ListGCCandidates: %v", err)
	}
	if len(got) != 1 || got[0] != "f-pin-up" {
		t.Fatalf("pinned ready 应豁免 48h GC, pinned uploading 仍应回收; got=%v", got)
	}
	claimed, err := db.ClaimGCFile(ctx, "f-pin-ready", now, readyGrace, uploadGrace)
	if err != nil || claimed {
		t.Fatalf("ClaimGCFile 不应抢占 pinned ready: claimed=%v err=%v", claimed, err)
	}

	// 取消 pin 后应进入 GC 候选
	found, isOwner, status, err := db.SetFilePinned(ctx, "f-pin-ready", "u1", false)
	if err != nil || !found || !isOwner || status != "ready" {
		t.Fatalf("unpin: found=%v isOwner=%v status=%s err=%v", found, isOwner, status, err)
	}
	got, err = db.ListGCCandidates(ctx, now, readyGrace, uploadGrace)
	if err != nil {
		t.Fatalf("ListGCCandidates after unpin: %v", err)
	}
	sort.Strings(got)
	if len(got) != 2 || got[0] != "f-pin-ready" || got[1] != "f-pin-up" {
		t.Fatalf("unpin 后应回到 GC 候选: got=%v", got)
	}
}
