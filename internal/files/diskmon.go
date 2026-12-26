// 磁盘水位监控(Q14):75 提示 / 85 预测告警 / 90 云盘写保护 / 96 紧急只读。
// 独立 goroutine 每 5min 采样 statfs,把水位档写入共享原子状态(DiskState);
// initiate/putChunk 的 storageCheck 读该共享标志(fail 507),不再每次直算。
// 红线:本档只约束云盘写路径;「消息写入永不拒」不在本路径(app 消息侧无水位判)。
package files

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"time"

	"imtree/internal/config"
)

// diskMonitorInterval 水位采样周期(5min;Q14 未钉死,取保守值)。
const diskMonitorInterval = 5 * time.Minute

// DiskLevel 水位档(单调;越大越危险)。
type DiskLevel int32

const (
	DiskLevelOK        DiskLevel = iota // <75%
	DiskLevelWarn                       // ≥75%(提示)
	DiskLevelPredict                    // ≥85%(预测告警)
	DiskLevelProtect                    // ≥90%(云盘写保护)
	DiskLevelEmergency                  // ≥96%(只读+紧急回收)
)

// String 档位名(日志/测试可读)。
func (l DiskLevel) String() string {
	switch l {
	case DiskLevelOK:
		return "ok"
	case DiskLevelWarn:
		return "warn"
	case DiskLevelPredict:
		return "predict_alert"
	case DiskLevelProtect:
		return "write_protect"
	case DiskLevelEmergency:
		return "emergency"
	default:
		return "unknown"
	}
}

// DiskState 水位监控共享状态(原子读写:监控 goroutine 置位/清除,写路径只读)。
type DiskState struct {
	level atomic.Int32 // DiskLevel
}

// MarshalJSON 让管理台概览能序列化水位档(F-01:未导出字段默认输出 {})。
func (d *DiskState) MarshalJSON() ([]byte, error) {
	if d == nil {
		return []byte(`{"level":"unknown"}`), nil
	}
	return json.Marshal(map[string]any{"level": d.Level().String()})
}

func newDiskState() *DiskState { return &DiskState{} }

// Level 当前水位档(只读观测)。
func (d *DiskState) Level() DiskLevel { return DiskLevel(d.level.Load()) }

// Warn ≥75%(只读观测,测试断言状态迁移用)。
func (d *DiskState) Warn() bool { return d.Level() >= DiskLevelWarn }

// PredictAlert ≥85%(只读观测)。
func (d *DiskState) PredictAlert() bool { return d.Level() >= DiskLevelPredict }

// WriteProtected ≥90%:云盘写保护(initiate/putChunk 读此标志,fail 507)。
func (d *DiskState) WriteProtected() bool { return d.Level() >= DiskLevelProtect }

// ReadOnly ≥96%:紧急只读(紧急回收见 CheckDiskWater 内 TODO)。
func (d *DiskState) ReadOnly() bool { return d.Level() >= DiskLevelEmergency }

// SetLevel 直接置档(监控内部与测试用;档位每次重算即置位/清除同入口)。
func (d *DiskState) SetLevel(l DiskLevel) { d.level.Store(int32(l)) }

// classify 按 Q14 四档定级:百分比主判,并联剩余空间阈值(与 config 注释一致)。
func classify(total, free int64, d config.Disk) DiskLevel {
	if total <= 0 {
		return DiskLevelOK
	}
	usedPct := (total - free) * 100 / total
	switch {
	case usedPct >= int64(d.EmergencyPct) || free < d.FreeEmergencyByte:
		return DiskLevelEmergency
	case usedPct >= int64(d.WriteProtectPct) || free < d.FreeProtectBytes:
		return DiskLevelProtect
	case usedPct >= int64(d.PredictAlertPct) || free < d.FreeWarnBytes:
		return DiskLevelPredict
	case usedPct >= int64(d.WarnPercent):
		return DiskLevelWarn
	default:
		return DiskLevelOK
	}
}

// dlog 记一行水位日志(diskLogf 可注入;nil 静默)。
func (h *Handler) dlog(format string, args ...any) {
	if h.diskLogf != nil {
		h.diskLogf(format, args...)
	}
}

// CheckDiskWater 采样一次磁盘水位并更新共享状态、按档落日志(返回本次档位)。
// 供监控 goroutine 与测试直调(状态迁移可断言)。查询失败只记日志,不改状态。
func (h *Handler) CheckDiskWater() DiskLevel {
	total, free, err := h.diskStat(h.cfg.DataDir)
	if err != nil {
		h.dlog("files: 磁盘水位查询失败: %v", err)
		return h.diskState.Level()
	}
	lvl := classify(total, free, h.cfg.Disk)
	h.diskState.SetLevel(lvl)
	switch lvl {
	case DiskLevelWarn:
		h.dlog("files: 磁盘水位提示 ≥%d%%(Q14 WARN)", h.cfg.Disk.WarnPercent)
	case DiskLevelPredict:
		h.dlog("files: 磁盘水位预测告警 ≥%d%%(Q14 ERROR)", h.cfg.Disk.PredictAlertPct)
	case DiskLevelProtect:
		h.dlog("files: 磁盘水位 ≥%d%%,云盘进入写保护(initiate/putChunk 拒收 ERR_STORAGE_FULL;Q14)",
			h.cfg.Disk.WriteProtectPct)
	case DiskLevelEmergency:
		h.dlog("[CRITICAL] files: 磁盘水位 ≥%d%%,云盘只读,需紧急回收(Q14)", h.cfg.Disk.EmergencyPct)
		// TODO(Q14 紧急回收):触发最旧可回收对象/分片清理与运维告警;本里程碑仅置只读档。
	}
	return lvl
}

// RunDiskMonitor 阻塞循环:每 5min 采样一次水位直至 ctx 取消(供 main 的 goroutine)。
// 启动即首采(不等首个 tick);与 GC/冷备同经 WaitGroup 纳管。
func (h *Handler) RunDiskMonitor(ctx context.Context) {
	t := time.NewTicker(diskMonitorInterval)
	defer t.Stop()
	h.CheckDiskWater()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			h.CheckDiskWater()
		}
	}
}

// DiskState 只读访问器(测试断言水位状态迁移用)。
func (h *Handler) DiskState() *DiskState { return h.diskState }

// SetDiskLogf 注入水位日志函数(测试静默;生产默认 log.Printf,见 NewHandler)。
func (h *Handler) SetDiskLogf(f func(format string, args ...any)) { h.diskLogf = f }
