// push_migrate.go:迁移 v21 —— 离线唤醒推送订阅表(push_subscriptions)。
package store

import (
	"database/sql"
	"fmt"
)

const pushSubscriptionsDDL = `CREATE TABLE IF NOT EXISTS push_subscriptions (
  id           TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL,
  device_id    TEXT NOT NULL,
  kind         TEXT NOT NULL CHECK (kind IN ('webpush','unifiedpush','webhook')),
  endpoint     TEXT NOT NULL,
  p256dh       TEXT NOT NULL DEFAULT '',
  auth_secret  TEXT NOT NULL DEFAULT '',
  secret_token TEXT NOT NULL DEFAULT '',
  fail_count   INTEGER NOT NULL DEFAULT 0,
  disabled     INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0,1)),
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL,
  last_ok_at   INTEGER NOT NULL DEFAULT 0,
  UNIQUE (user_id, device_id, endpoint)
);`

func migratePushSubscriptions(w *sql.DB) error {
	for _, stmt := range []string{
		pushSubscriptionsDDL,
		`CREATE INDEX IF NOT EXISTS idx_push_sub_user ON push_subscriptions(user_id, disabled);`,
	} {
		if _, err := w.Exec(stmt); err != nil {
			return fmt.Errorf("建 push_subscriptions: %w", err)
		}
	}
	return nil
}
