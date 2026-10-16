// 磁盘水位监控(Q14)行为测试:分档状态迁移 + storageCheck 读共享写保护/只读标志。
package files

import "testing"

// TestDiskWaterLevels 覆盖 Q14 四档状态迁移:74/75/85/90/96 依次置位,回落时清除
// (档位每次重算,置位与清除同入口),并断言只读观测函数与 Level() 同步。
func TestDiskWaterLevels(t *testing.T) {
	h, _ := newHandler(t, nil)
	h.SetDiskLogf(func(string, ...any) {}) // 静默
	const GiB = 1 << 30
	var free int64
	h.diskStat = func(string) (int64, int64, error) { return 1000 * GiB, free, nil }

	steps := []struct {
		usedPct int
		want    DiskLevel
	}{
		{74, DiskLevelOK},
		{75, DiskLevelWarn},
		{85, DiskLevelPredict},
		{90, DiskLevelProtect},
		{96, DiskLevelEmergency},
		{80, DiskLevelWarn}, // 回落:清除高档标志
		{0, DiskLevelOK},
	}
	for _, s := range steps {
		free = 1000 * GiB * int64(100-s.usedPct) / 100
		if lvl := h.CheckDiskWater(); lvl != s.want {
			t.Fatalf("水位 %d%%:期望 %v,得到 %v", s.usedPct, s.want, lvl)
		}
		if got := h.DiskState().Level(); got != s.want {
			t.Fatalf("水位 %d%%:观测档 %v != %v", s.usedPct, got, s.want)
		}
	}
	// 观测函数与档位一致(尾态 OK)
	st := h.DiskState()
	if st.Warn() || st.PredictAlert() || st.WriteProtected() || st.ReadOnly() {
		t.Fatalf("回落 OK 后所有危险标志应清零: %+v", st.Level())
	}
}

// TestStorageCheckReadsSharedFlag storageCheck 判定来自共享磁盘水位标志而非每次直算:
// 大余量(直算不会触发 90%)下,仅凭标志置位即拒(507),清除后恢复放行。
func TestStorageCheckReadsSharedFlag(t *testing.T) {
	h, _ := newHandler(t, nil)
	h.SetDiskLogf(func(string, ...any) {})
	const GiB = 1 << 30
	h.diskStat = func(string) (int64, int64, error) { return 1000 * GiB, 900 * GiB, nil }

	if e := h.storageCheck(1 << 20); e != nil {
		t.Fatalf("标志 OK 时 storageCheck 应放行,得到 %v", e)
	}
	h.DiskState().SetLevel(DiskLevelProtect) // 模拟监控置写保护
	if e := h.storageCheck(1 << 20); e == nil || e.Code != ErrStorageFull {
		t.Fatalf("写保护标志置位后应 ERR_STORAGE_FULL,得到 %v", e)
	}
	h.DiskState().SetLevel(DiskLevelEmergency) // 模拟监控置只读
	if e := h.storageCheck(1 << 20); e == nil || e.Code != ErrStorageFull {
		t.Fatalf("只读标志置位后应 ERR_STORAGE_FULL,得到 %v", e)
	}
	h.DiskState().SetLevel(DiskLevelOK) // 监控清除标志
	if e := h.storageCheck(1 << 20); e != nil {
		t.Fatalf("标志清除后应放行,得到 %v", e)
	}
}
