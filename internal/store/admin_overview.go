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

// SystemOverviewCounts 一次聚合查询系统级统计。
func (d *DB) SystemOverviewCounts(ctx context.Context, now int64) (OverviewCounts, error) {
	var c OverviewCounts
	if err := d.QueryRow(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN disabled=1 THEN 1 ELSE 0 END),0) FROM users`).
		Scan(&c.UsersTotal, &c.UsersDisabled); err != nil {
		return c, fmt.Errorf("store: overview users: %w", err)
	}
	if err := d.QueryRow(ctx, `SELECT COUNT(*) FROM conversations WHERE dissolved_at IS NULL OR dissolved_at=0`).
		Scan(&c.ConvsTotal); err != nil {
		return c, fmt.Errorf("store: overview convs: %w", err)
	}
	if err := d.QueryRow(ctx, `SELECT COUNT(*) FROM messages WHERE kind<>'revoke'`).
		Scan(&c.MessagesTotal); err != nil {
		return c, fmt.Errorf("store: overview messages: %w", err)
	}
	if err := d.QueryRow(ctx, `SELECT COUNT(*), COALESCE(SUM(CASE WHEN pinned=1 THEN 1 ELSE 0 END),0), COALESCE(SUM(size),0) FROM files WHERE status IN ('ready','linked')`).
		Scan(&c.FilesReady, &c.FilesPinned, &c.BlobBytes); err != nil {
		return c, fmt.Errorf("store: overview files: %w", err)
	}
	_ = d.QueryRow(ctx, `SELECT COUNT(*) FROM push_subscriptions WHERE disabled=0`).Scan(&c.PushSubsActive)
	_ = d.QueryRow(ctx, `SELECT COUNT(*) FROM temp_shares WHERE revoked=0 AND expires_at>? AND used_count<max_uses`, now).Scan(&c.TempSharesActive)
	_ = d.QueryRow(ctx, `SELECT COUNT(*) FROM audit_log WHERE ts>=?`, now-86400).Scan(&c.AuditLast24h)
	_ = d.QueryRow(ctx, `SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&c.SchemaVersion)
	return c, nil
}
