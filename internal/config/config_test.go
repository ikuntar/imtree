// config 默认值测试:逐条钉死 PARAMS.md(2026-10-12 拍板版)关键默认值,
// 防止实现期私改(AGENTS/PROTOCOL「文档先行」)。字段名以 internal/config 源码为准。
package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestDefault_ParamValues 对 Default() 的拍板值逐项断言。
// 清单内任务项:access 2h / refresh 7d / L1 15min~2h / agent 1h /
// 单文件 100MB / 硬顶 4GB / 用户配额 2G / 水位 75/85/90/96。
func TestDefault_ParamValues(t *testing.T) {
	c := Default()

	// ---- 凭证 TTL(PARAMS 凭证与 PKI 节 / PROTOCOL §3.1/§3.2、Q11) ----
	if c.Tokens.AccessTTL.Duration != 2*time.Hour {
		t.Errorf("access TTL = %v,期望 2h(§3.1)", c.Tokens.AccessTTL.Duration)
	}
	if c.Tokens.RefreshTTL.Duration != 7*24*time.Hour {
		t.Errorf("refresh TTL = %v,期望 7d(§3.1)", c.Tokens.RefreshTTL.Duration)
	}
	if c.Tokens.L1MinTTL.Duration != 15*time.Minute {
		t.Errorf("L1 下限 = %v,期望 15min(§3.2)", c.Tokens.L1MinTTL.Duration)
	}
	if c.Tokens.L1MaxTTL.Duration != 2*time.Hour {
		t.Errorf("L1 上限 = %v,期望 2h(§3.2)", c.Tokens.L1MaxTTL.Duration)
	}
	if c.Tokens.AgentMaxTTL.Duration != 1*time.Hour {
		t.Errorf("agent TTL = %v,期望 1h(Q11)", c.Tokens.AgentMaxTTL.Duration)
	}

	// ---- 文件大小(Q4 / DESIGN §4、§8;MiB/GiB 取源码常量口径) ----
	if c.Files.MaxFileSizeBytes != 100*MiB {
		t.Errorf("单文件上限 = %d,期望 100MB(Q4)", c.Files.MaxFileSizeBytes)
	}
	if c.Files.HardCapBytes != 4*GiB {
		t.Errorf("硬顶 = %d,期望 4GB(Q4 显式落盘引导线)", c.Files.HardCapBytes)
	}
	if c.Files.UserQuotaBytes != 2*GiB {
		t.Errorf("用户配额 = %d,期望 2G/人(Q14)", c.Files.UserQuotaBytes)
	}

	// ---- Q14 磁盘水位:75 提示 / 85 预测告警 / 90 写满保护 / 96 紧急回收 ----
	if c.Disk.WarnPercent != 75 {
		t.Errorf("水位提示 = %d,期望 75(Q14)", c.Disk.WarnPercent)
	}
	if c.Disk.PredictAlertPct != 85 {
		t.Errorf("预测告警 = %d,期望 85(Q14)", c.Disk.PredictAlertPct)
	}
	if c.Disk.WriteProtectPct != 90 {
		t.Errorf("写满保护 = %d,期望 90(Q14)", c.Disk.WriteProtectPct)
	}
	if c.Disk.EmergencyPct != 96 {
		t.Errorf("紧急回收 = %d,期望 96(Q14)", c.Disk.EmergencyPct)
	}
}

// TestDefault_ExtraFields 申报:以下断言不在任务清单内,但同属 Default()
// 拍板值,顺手钉死防漂移(源码注释已锚 PARAMS 条目)。
func TestDefault_ExtraFields(t *testing.T) {
	c := Default()

	// 水位并联剩余空间阈值 4G/2G/1G(Q14,源码字段 FreeWarnBytes 等)
	if c.Disk.FreeWarnBytes != 4*GiB || c.Disk.FreeProtectBytes != 2*GiB ||
		c.Disk.FreeEmergencyByte != 1*GiB {
		t.Errorf("水位并联阈值 = %d/%d/%d,期望 4G/2G/1G(Q14)",
			c.Disk.FreeWarnBytes, c.Disk.FreeProtectBytes, c.Disk.FreeEmergencyByte)
	}
	// 分片 8MiB(Q4)
	if c.Files.ChunkSizeBytes != 8*MiB {
		t.Errorf("分片 = %d,期望 8MiB(Q4)", c.Files.ChunkSizeBytes)
	}
	// refresh 累计 30d 强制重登(§3.1)、邀请 7d(Q10)、幂等窗 30d(§4.2)
	if c.Tokens.RefreshForceRelogin.Duration != 30*24*time.Hour ||
		c.Tokens.InviteTTL.Duration != 7*24*time.Hour ||
		c.Tokens.IdempotencyWindow.Duration != 30*24*time.Hour {
		t.Errorf("refresh 重登窗/邀请/幂等窗偏离拍板值(§3.1/Q10/§4.2)")
	}
	// PKI:根 10 年、叶 397 天、到期前 30 天换发(§3.3)
	if c.PKI.RootValidity.Duration != 10*365*24*time.Hour ||
		c.PKI.LeafValidityDays != 397 ||
		c.PKI.RenewBefore.Duration != 30*24*time.Hour {
		t.Errorf("PKI 默认值偏离(§3.3): root=%v leaf=%d renew=%v",
			c.PKI.RootValidity.Duration, c.PKI.LeafValidityDays, c.PKI.RenewBefore.Duration)
	}
	// Q12 消息:4000 rune / 8 附件 / 64KB
	if c.Messages.BodyMaxRunes != 4000 || c.Messages.AttachmentsMax != 8 ||
		c.Messages.TotalMaxBytes != 64*1024 {
		t.Errorf("消息上限偏离(Q12)")
	}
}

// TestDefault_PassesValidate 默认值必须天然通过自身 Validate 门(不变量)。
func TestDefault_PassesValidate(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatalf("默认配置未过 Validate: %v", err)
	}
}

// TestLoad_NoFileFallsBackToDefaults 无配置文件路径时 Load("") 应回落默认值
// (隔离环境变量,保证 hermetic)。
func TestLoad_NoFileFallsBackToDefaults(t *testing.T) {
	t.Setenv("IMTREE_DATA_DIR", t.TempDir()) // 空目录 → 无 config.json
	t.Setenv("IMTREE_LISTEN_ADDR", "")
	t.Setenv("IMTREE_FRAME_ADDR", "")
	t.Setenv("IMTREE_NODE_ADDR", "")
	t.Setenv("IMTREE_TLS_CERT_FILE", "") // 前端第三批 #10:防宿主环境残留导致非 hermetic
	t.Setenv("IMTREE_TLS_KEY_FILE", "")
	c, err := Load("")
	if err != nil {
		t.Fatalf("Load(\"\") 无文件: %v", err)
	}
	if c.FrameAddr != "127.0.0.1:8444" || c.NodeAddr != "127.0.0.1:8445" {
		t.Errorf("默认监听绑定偏离: frame=%q node=%q", c.FrameAddr, c.NodeAddr)
	}
	if c.Tokens.AccessTTL.Duration != 2*time.Hour || c.Disk.EmergencyPct != 96 {
		t.Errorf("Load 结果偏离默认拍板值(access=%v, emergency=%d%%)",
			c.Tokens.AccessTTL.Duration, c.Disk.EmergencyPct)
	}
}

// TestConfigValidateLowerBounds 负向表驱动用例(P2 修复):每个用例只违反一条
// 约束(其余取默认合法),Validate 必须拒绝。重点覆盖此前完全缺失的
// chunk_size_bytes 下界(=0 会在 files 分片计算处整数除零 panic)与
// 单文件上限/配额/GC 窗口的 >0 下界。
func TestConfigValidateLowerBounds(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(c *Config)
	}{
		{"ListenAddr 空", func(c *Config) { c.ListenAddr = "" }},
		{"FrameAddr 空", func(c *Config) { c.FrameAddr = "" }},
		{"NodeAddr 空", func(c *Config) { c.NodeAddr = "" }},
		{"DataDir 空", func(c *Config) { c.DataDir = "" }},
		{"水位非严格单调", func(c *Config) { c.Disk.PredictAlertPct = c.Disk.WarnPercent }},
		{"水位超 100", func(c *Config) { c.Disk.EmergencyPct = 101 }},
		{"chunk_size=0(除零)", func(c *Config) { c.Files.ChunkSizeBytes = 0 }},
		{"chunk_size 负数", func(c *Config) { c.Files.ChunkSizeBytes = -1 }},
		{"chunk_size 低于 1MiB", func(c *Config) { c.Files.ChunkSizeBytes = MiB - 1 }},
		{"chunk_size 超 64MiB", func(c *Config) { c.Files.ChunkSizeBytes = 64*MiB + 1 }},
		{"单文件上限 0", func(c *Config) { c.Files.MaxFileSizeBytes = 0 }},
		{"硬顶 0", func(c *Config) { c.Files.HardCapBytes = 0 }},
		{"用户配额 0", func(c *Config) { c.Files.UserQuotaBytes = 0 }},
		{"单文件上限超硬顶", func(c *Config) { c.Files.MaxFileSizeBytes = c.Files.HardCapBytes + 1 }},
		{"GC 窗口 0", func(c *Config) { c.Files.GCReadyGrace = Duration{0} }},
		{"hold 窗口 0", func(c *Config) { c.Files.GCHoldDuration = Duration{0} }},
		{"墓碑窗口负", func(c *Config) { c.Files.TombstoneRetention = Duration{-time.Hour} }},
		{"L1 窗倒置", func(c *Config) { c.Tokens.L1MinTTL = Duration{3 * time.Hour} }},
		{"agent TTL 超 24h", func(c *Config) { c.Tokens.AgentMaxTTL = Duration{25 * time.Hour} }},
		{"叶证书 0 天", func(c *Config) { c.PKI.LeafValidityDays = 0 }},
		{"叶证书 398 天", func(c *Config) { c.PKI.LeafValidityDays = 398 }},
		{"BusyTimeout 0", func(c *Config) { c.DB.BusyTimeoutMs = 0 }},
		{"ReadPoolSize 0", func(c *Config) { c.DB.ReadPoolSize = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			tc.mutate(c)
			if err := c.Validate(); err == nil {
				t.Fatalf("%s: 期望 Validate 拒绝,实际通过(下界校验缺失)", tc.name)
			}
		})
	}
	// 正例:默认值天然合法(P2 改动的下界不得误伤合法配置)。
	if err := Default().Validate(); err != nil {
		t.Fatalf("默认配置应通过 Validate: %v", err)
	}
}

// TestLoad_RejectsUnknownField E-6B:配置文件含拼错/未知字段名必须报错退出,
// 而非静默忽略(旧 json.Unmarshal 会丢弃 → 默认值悄悄生效,极隐蔽)。
func TestLoad_RejectsUnknownField(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("IMTREE_DATA_DIR", dir)
	path := filepath.Join(dir, "config.json")
	// tokens.access_ttll(拼错)→ 未知字段
	if err := os.WriteFile(path, []byte(`{"tokens":{"access_ttll":"2h"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("未知字段应报错,实际静默通过(E-6B)")
	}
}

// TestLoad_PartialOverrideStillWorks 防回归:合法部分覆盖仍须合并进默认值,
// 未覆盖字段保留 Default()(确认 DisallowUnknownFields 未破坏合并语义)。
func TestLoad_PartialOverrideStillWorks(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("IMTREE_DATA_DIR", dir)
	t.Setenv("IMTREE_LISTEN_ADDR", "")
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"tokens":{"access_ttl":"3h"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("合法配置应加载成功: %v", err)
	}
	if c.Tokens.AccessTTL.Duration != 3*time.Hour {
		t.Errorf("覆盖未生效:access_ttl=%v,期望 3h", c.Tokens.AccessTTL.Duration)
	}
	if c.Disk.EmergencyPct != 96 {
		t.Errorf("未覆盖字段应保留默认:emergency=%d,期望 96", c.Disk.EmergencyPct)
	}
}

// TestConfigValidateLowerBoundsMatrix 审计 D2 #13/#14 表驱动逐条钉死下界:
// 每个用例只改一个字段(其余取 Default 合法值),Validate 必须拒绝;再把该字段还原
// 为合法值后必须通过——证明「恰好这一条约束」被触发(下界确实存在,而非旁路误伤)。
// 覆盖:ListenAddr/DataDir 空、水位非单调、MaxFileSize>HardCap、L1MinTTL>L1MaxTTL、
// AgentMaxTTL>24h、LeafValidityDays=0 与 >397、BusyTimeoutMs<=0、ReadPoolSize<1、
// ChunkSizeBytes=0 与负数、UserQuotaBytes=0。
func TestConfigValidateLowerBoundsMatrix(t *testing.T) {
	type tc struct {
		name    string
		bad     func(*Config) // 只违反一条约束
		restore func(*Config) // 该字段的合法值(跳过这条约束)
	}
	cases := []tc{
		{"ListenAddr 空", func(c *Config) { c.ListenAddr = "" },
			func(c *Config) { c.ListenAddr = ":8443" }},
		{"FrameAddr 空", func(c *Config) { c.FrameAddr = "" },
			func(c *Config) { c.FrameAddr = "127.0.0.1:8444" }},
		{"NodeAddr 空", func(c *Config) { c.NodeAddr = "" },
			func(c *Config) { c.NodeAddr = "127.0.0.1:8445" }},
		{"DataDir 空", func(c *Config) { c.DataDir = "" },
			func(c *Config) { c.DataDir = "/var/lib/imtree" }},
		{"水位非严格单调", func(c *Config) { c.Disk.PredictAlertPct = c.Disk.WarnPercent },
			func(c *Config) { c.Disk.PredictAlertPct = 85 }},
		{"MaxFileSize>HardCap", func(c *Config) { c.Files.MaxFileSizeBytes = c.Files.HardCapBytes + 1 },
			func(c *Config) { c.Files.MaxFileSizeBytes = 100 * MiB }},
		{"L1MinTTL>L1MaxTTL", func(c *Config) { c.Tokens.L1MinTTL = Duration{3 * time.Hour} },
			func(c *Config) { c.Tokens.L1MinTTL = Duration{15 * time.Minute} }},
		{"AgentMaxTTL>24h", func(c *Config) { c.Tokens.AgentMaxTTL = Duration{25 * time.Hour} },
			func(c *Config) { c.Tokens.AgentMaxTTL = Duration{1 * time.Hour} }},
		{"LeafValidityDays=0", func(c *Config) { c.PKI.LeafValidityDays = 0 },
			func(c *Config) { c.PKI.LeafValidityDays = 397 }},
		{"LeafValidityDays>397", func(c *Config) { c.PKI.LeafValidityDays = 398 },
			func(c *Config) { c.PKI.LeafValidityDays = 397 }},
		{"BusyTimeoutMs=0", func(c *Config) { c.DB.BusyTimeoutMs = 0 },
			func(c *Config) { c.DB.BusyTimeoutMs = 5000 }},
		{"BusyTimeoutMs<0", func(c *Config) { c.DB.BusyTimeoutMs = -1 },
			func(c *Config) { c.DB.BusyTimeoutMs = 5000 }},
		{"ReadPoolSize<1", func(c *Config) { c.DB.ReadPoolSize = 0 },
			func(c *Config) { c.DB.ReadPoolSize = 8 }},
		{"ReadPoolSize 负数", func(c *Config) { c.DB.ReadPoolSize = -1 },
			func(c *Config) { c.DB.ReadPoolSize = 8 }},
		{"ChunkSizeBytes=0", func(c *Config) { c.Files.ChunkSizeBytes = 0 },
			func(c *Config) { c.Files.ChunkSizeBytes = 8 * MiB }},
		{"ChunkSizeBytes 负数", func(c *Config) { c.Files.ChunkSizeBytes = -1 },
			func(c *Config) { c.Files.ChunkSizeBytes = 8 * MiB }},
		{"UserQuotaBytes=0", func(c *Config) { c.Files.UserQuotaBytes = 0 },
			func(c *Config) { c.Files.UserQuotaBytes = 2 * GiB }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := Default()
			tc.bad(bad)
			if err := bad.Validate(); err == nil {
				t.Fatalf("%s: 期望 Validate 拒绝(下界缺失),实际通过", tc.name)
			}
			ok := Default()
			tc.bad(ok)
			tc.restore(ok)
			if err := ok.Validate(); err != nil {
				t.Fatalf("%s: 还原该字段后应通过(证明仅此一条约束),实际 %v", tc.name, err)
			}
		})
	}
}

// TestE5CParamsDefaults 审计 E-5C:从代码硬编码收敛进 config 的参数,默认值必须
// 与收敛前逐字一致(24h uploading / 48h ready / 1h tick / 24h 备份 / 7 份),
// 且 0=用默认(合法)、负数被拒(与 node_bulk_bps 同风格)。
func TestE5CParamsDefaults(t *testing.T) {
	c := Default()
	if c.Files.UploadGraceHours != 24 {
		t.Errorf("upload_grace_hours = %d,期望 24(E-5C 原 uploadGraceS=24*3600)", c.Files.UploadGraceHours)
	}
	if c.Files.ReadyGraceHours != 48 || c.Files.GCReadyGrace.Duration != 48*time.Hour {
		t.Errorf("ready 宽限 = %dh / %v,期望 48(原 readyGraceS=48*3600)",
			c.Files.ReadyGraceHours, c.Files.GCReadyGrace.Duration)
	}
	if c.Files.GCTickSeconds != 3600 {
		t.Errorf("gc_tick_seconds = %d,期望 3600(原 gcTickS)", c.Files.GCTickSeconds)
	}
	if c.Backup.EveryHours != 24 || c.Backup.KeepCopies != 7 {
		t.Errorf("backup = %dh/%d 份,期望 24/7(原 main.go 硬编码)", c.Backup.EveryHours, c.Backup.KeepCopies)
	}

	// 0=用默认:合法(使用点回落)。
	zero := Default()
	zero.Files.UploadGraceHours, zero.Files.ReadyGraceHours, zero.Files.GCTickSeconds = 0, 0, 0
	zero.Backup.EveryHours, zero.Backup.KeepCopies = 0, 0
	if err := zero.Validate(); err != nil {
		t.Errorf("0 应表示「用默认」而非非法: %v", err)
	}

	// 负值:笔误,必须拒。
	for name, mutate := range map[string]func(*Config){
		"upload_grace_hours 负": func(c *Config) { c.Files.UploadGraceHours = -1 },
		"ready_grace_hours 负":  func(c *Config) { c.Files.ReadyGraceHours = -1 },
		"gc_tick_seconds 负":    func(c *Config) { c.Files.GCTickSeconds = -1 },
		"backup.every_hours 负": func(c *Config) { c.Backup.EveryHours = -1 },
		"backup.keep_copies 负": func(c *Config) { c.Backup.KeepCopies = -1 },
	} {
		bad := Default()
		mutate(bad)
		if err := bad.Validate(); err == nil {
			t.Errorf("%s: 期望 Validate 拒绝负值,实际通过", name)
		}
	}
}
