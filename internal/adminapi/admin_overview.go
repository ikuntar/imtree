// admin_overview.go:管理台系统概览与按用户存储配额调整端点。
package adminapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"imtree/internal/audit"
	"imtree/internal/backup"
	"imtree/internal/store"
)

// maxAdminQuotaBytes 管理员设置用户配额的上限(1 PiB,防误填天文数字)。
const maxAdminQuotaBytes = int64(1) << 50

// OverviewStore 管理台概览/配额扩展存储接口(*store.DB 天然满足)。
type OverviewStore interface {
	SystemOverviewCounts(ctx context.Context, now int64) (store.OverviewCounts, error)
	SetUserQuota(ctx context.Context, userID string, quotaBytes *int64) (bool, error)
}

// WithOverviewProviders 注入在线统计/磁盘状态/备份目录/启动时间。
func WithOverviewProviders(
	online func() (users, agents, nodes int),
	disk func() any,
	backupDir string,
	startedAt time.Time,
) Option {
	return func(h *Handler) {
		h.onlineStatsFn = online
		h.diskStateFn = disk
		h.backupDir = backupDir
		h.startedAt = startedAt
	}
}

func (h *Handler) overviewStore() (OverviewStore, bool) {
	s, ok := h.users.(OverviewStore)
	return s, ok
}

func (h *Handler) effectiveQuota(custom bool, quotaBytes int64) (defaultQuota, effective int64) {
	if h.storage != nil {
		defaultQuota = h.storage.DefaultQuota
	}
	if custom {
		return defaultQuota, quotaBytes
	}
	return defaultQuota, defaultQuota
}

// adminOverview GET /v1/admin/overview(管理员)。
func (h *Handler) adminOverview(w http.ResponseWriter, r *http.Request) {
	if !checkGET(w, r) {
		return
	}
	os, ok := h.overviewStore()
	if !ok {
		writeErr(w, newErr(ErrInternal, "概览存储面未装配"))
		return
	}
	now := h.now()
	// F-02:统计聚合走 5s 短 TTL 缓存,管理台轮询不再每次触发全表 COUNT/SUM;
	// 统计失败由 store 显式返回(不再静默当 0)。
	var counts store.OverviewCounts
	h.ovMu.Lock()
	cached := h.ovValid && now.Sub(h.ovAt) < 5*time.Second
	if cached {
		counts = h.ovCounts
	}
	h.ovMu.Unlock()
	if !cached {
		var err error
		counts, err = os.SystemOverviewCounts(r.Context(), now.Unix())
		if err != nil {
			writeErr(w, newErr(ErrInternal, "读取系统概览失败: %v", err))
			return
		}
		h.ovMu.Lock()
		h.ovCounts, h.ovAt, h.ovValid = counts, now, true
		h.ovMu.Unlock()
	}
	var usersOnline, agentsOnline, nodesOnline int
	if h.onlineStatsFn != nil {
		usersOnline, agentsOnline, nodesOnline = h.onlineStatsFn()
	}
	var diskState any
	if h.diskStateFn != nil {
		diskState = h.diskStateFn()
	}
	var backupState any
	if h.backupDir != "" {
		info := backup.Inspect(h.backupDir)
		backupState = map[string]any{
			"snapshots":            info.Snapshots,
			"missing_manifests":    info.MissingManifests,
			"latest_snapshot_unix": info.LatestSnapshotUnix,
			"latest_manifest_unix": info.LatestManifestUnix,
			"latest_size_bytes":    info.LatestSizeBytes,
		}
	}
	var mailUsage any
	if h.mailLog != nil && h.mailMgr != nil {
		pol := h.mailMgr.QuotaPolicy()
		if sentToday, failedToday, serr := h.mailLog.MailDailyCounts(r.Context(), h.mailDayUTC(), now.Unix()); serr == nil {
			rem := int64(-1)
			if pol.DailyLimit > 0 {
				rem = int64(pol.DailyLimit) - sentToday
				if rem < 0 {
					rem = 0
				}
			}
			sender, _ := h.activeMailer()
			mailUsage = map[string]any{
				"enabled":         sender != nil,
				"sent_today":      sentToday,
				"failed_today":    failedToday,
				"daily_limit":     pol.DailyLimit,
				"remaining_today": rem,
			}
		}
	}
	var uptimeSecs int64
	if !h.startedAt.IsZero() && now.After(h.startedAt) {
		uptimeSecs = int64(now.Sub(h.startedAt).Seconds())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"counts": counts,
		"online": map[string]int{
			"users":  usersOnline,
			"agents": agentsOnline,
			"nodes":  nodesOnline,
		},
		"disk":   diskState,
		"backup": backupState,
		"mail":   mailUsage,
		"push": map[string]any{
			"enabled":              h.pushEnabled && h.pushDisp != nil,
			"active_subscriptions": counts.PushSubsActive,
		},
		"uptime_secs":    uptimeSecs,
		"schema_version": counts.SchemaVersion,
	})
}

// setAdminUserQuota PUT /v1/admin/users/{id}/quota(管理员)。
// 请求体 `{ "quota_bytes": number | null }`；null 表示恢复系统默认配额。
func (h *Handler) setAdminUserQuota(w http.ResponseWriter, r *http.Request, adminUID, targetUID string) {
	if r.Method != http.MethodPut {
		writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
			Error: newErr(ErrMethodNotAllowed, "method must be PUT, got %s", r.Method),
		})
		return
	}
	os, ok := h.overviewStore()
	if !ok {
		writeErr(w, newErr(ErrInternal, "配额存储面未装配"))
		return
	}
	// F-03:用 json.RawMessage 区分「字段缺失/{}」与「显式 null」:缺失→400,
	// 只有显式 null 才恢复默认配额;负值/超限 400。
	var req struct {
		QuotaBytes json.RawMessage `json:"quota_bytes"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, newErr(CodeBadRequest, "无效 JSON: %v", err))
		return
	}
	raw := strings.TrimSpace(string(req.QuotaBytes))
	if raw == "" {
		writeErr(w, newErr(CodeBadRequest, "缺少 quota_bytes 字段(须为 null 或非负整数)"))
		return
	}
	var quotaPtr *int64
	if raw != "null" {
		var v int64
		if err := json.Unmarshal(req.QuotaBytes, &v); err != nil {
			writeErr(w, newErr(CodeBadRequest, "quota_bytes 必须为 null 或非负整数"))
			return
		}
		if v < 0 {
			writeErr(w, newErr(CodeBadRequest, "quota_bytes 必须为 null 或非负整数"))
			return
		}
		if v > maxAdminQuotaBytes {
			writeErr(w, newErr(CodeBadRequest, "quota_bytes 超过上限(%d)", maxAdminQuotaBytes))
			return
		}
		quotaPtr = &v
	}
	// 记录变更前旧值(审计可追溯被替换/清除的配额)。
	var oldRaw sql.NullString
	_ = h.users.QueryRow(r.Context(), `SELECT quota_bytes FROM users WHERE id=?`, targetUID).Scan(&oldRaw)
	found, err := os.SetUserQuota(r.Context(), targetUID, quotaPtr)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "设置用户配额失败: %v", err))
		return
	}
	if !found {
		writeErr(w, newErr(ErrNotFound, "用户 %q 不存在", targetUID))
		return
	}
	custom := quotaPtr != nil
	var rawQuota int64
	if custom {
		rawQuota = *quotaPtr
	}
	defQuota, effQuota := h.effectiveQuota(custom, rawQuota)
	detail := map[string]any{"quota_is_custom": custom, "effective_quota_bytes": effQuota}
	if custom {
		detail["quota_bytes"] = rawQuota
	}
	if oldRaw.Valid && strings.TrimSpace(oldRaw.String) != "" {
		detail["old_quota_bytes"] = oldRaw.String
	}
	h.auditOpDetail(adminUID, audit.ActionUserQuota, "user:"+targetUID, detail, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":               targetUID,
		"quota_bytes":           rawQuota,
		"quota_is_custom":       custom,
		"default_quota_bytes":   defQuota,
		"effective_quota_bytes": effQuota,
	})
}
