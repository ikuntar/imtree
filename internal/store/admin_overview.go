// admin_overview.go:管理台系统概览只读聚合查询。
package store

import (
	"context"
	"fmt"
)

// OverviewCounts 管理台系统概览统计项。
type OverviewCounts struct {
	UsersTotal       int   `json:"users_total"`
	UsersDisabled    int   `json:"users_disabled"`
	ConvsTotal       int   `json:"convs_total"`
	MessagesTotal    int   `json:"messages_total"`
	FilesReady       int   `json:"files_ready"`
	FilesPinned      int   `json:"files_pinned"`
	BlobBytes        int64 `json:"blob_bytes"`
	PushSubsActive   int   `json:"push_subs_active"`
	TempSharesActive int   `json:"temp_shares_active"`
	AuditLast24h     int   `json:"audit_last_24h"`
	SchemaVersion    int   `json:"schema_version"`
}

// SystemOverviewCounts 一次聚合查询系统级统计(单条 SQL:一次往返、同一快照;
// 任一子查询出错一律返回 error,不再静默显示 0)。
func (d *DB) SystemOverviewCounts(ctx context.Context, now int64) (OverviewCounts, error) {
	var c OverviewCounts
	err := d.QueryRow(ctx, `SELECT
		(SELECT COUNT(*) FROM users),
		(SELECT COALESCE(SUM(CASE WHEN disabled=1 THEN 1 ELSE 0 END),0) FROM users),
		(SELECT COUNT(*) FROM conversations WHERE dissolved_at IS NULL OR dissolved_at=0),
		(SELECT COUNT(*) FROM messages WHERE kind<>'revoke'),
		(SELECT COUNT(*) FROM files WHERE status IN ('ready','linked')),
		(SELECT COALESCE(SUM(CASE WHEN pinned=1 THEN 1 ELSE 0 END),0) FROM files WHERE status IN ('ready','linked')),
		(SELECT COALESCE(SUM(size),0) FROM files WHERE status IN ('ready','linked')),
		(SELECT COUNT(*) FROM push_subscriptions WHERE disabled=0),
		(SELECT COUNT(*) FROM temp_shares WHERE revoked=0 AND expires_at>? AND used_count<max_uses),
		(SELECT COUNT(*) FROM audit_log WHERE ts>=?),
		(SELECT COALESCE(MAX(version),0) FROM schema_migrations)`,
		now, now-86400).
		Scan(&c.UsersTotal, &c.UsersDisabled, &c.ConvsTotal, &c.MessagesTotal,
			&c.FilesReady, &c.FilesPinned, &c.BlobBytes, &c.PushSubsActive,
			&c.TempSharesActive, &c.AuditLast24h, &c.SchemaVersion)
	if err != nil {
		return c, fmt.Errorf("store: overview counts: %w", err)
	}
	return c, nil
}
