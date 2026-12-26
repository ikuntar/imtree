// mail_send_log.go:邮件发送预占/完成与配额判定(单写事务内原子检查)。
package store

import (
	"context"
	"database/sql"
	"fmt"
)

const (
	mailPendingStaleSecs int64 = 120

	QuotaOK        = ""
	QuotaDailyHard = "daily_hard"
	QuotaDailySoft = "daily_soft"
	QuotaPerEmail  = "per_email_daily"
	QuotaPerInvite = "per_invite"
)

// SoftThreshold 计算每日邮件软降级阈值:limit<=0 或 ratioPct<=0 返回 0(不启用);
// 否则向上取整且至少为 1,避免 limit 很小时截断为 0 导致恒软降级。
func SoftThreshold(limit, ratioPct int) int {
	if limit <= 0 || ratioPct <= 0 {
		return 0
	}
	t := (limit*ratioPct + 99) / 100
	if t < 1 {
		t = 1
	}
	return t
}

// ReserveMailReq 一次邮件发送预占请求;Limit 字段 ≤0 表示不限。
type ReserveMailReq struct {
	ID                 string
	DayUTC             string
	Email              string
	Purpose            string
	InviteHash         string
	Now                int64
	DailyLimit         int
	DailySoftRatioPct  int
	PerEmailDailyLimit int
	PerInviteSendLimit int
	BypassQuotas       bool
}

// ReserveMailSend 在单写事务内校验配额并预占一行 pending。
// 被配额拦截时不插行,返回对应 Quota* 原因与 nil 错误。
func (d *DB) ReserveMailSend(ctx context.Context, req ReserveMailReq) (reason string, err error) {
	if req.ID == "" || req.DayUTC == "" || req.Email == "" || req.Purpose == "" {
		return "", fmt.Errorf("store: 预留邮件发送: id/day_utc/email/purpose 不能为空")
	}
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		staleBefore := req.Now - mailPendingStaleSecs
		if !req.BypassQuotas {
			if req.DailyLimit > 0 {
				var globalCount int64
				if e := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM mail_send_log WHERE day_utc=? AND (status='sent' OR (status='pending' AND created_at>?))`,
					req.DayUTC, staleBefore).Scan(&globalCount); e != nil {
					return e
				}
				if globalCount >= int64(req.DailyLimit) {
					reason = QuotaDailyHard
					return nil
				}
				if req.Purpose == "login" && req.DailySoftRatioPct > 0 {
					// 软降级只统计 login 用途自身用量:reset_password 等虽占全局
					// 日硬顶,但不应该把登录验证码提前推过 80% 软阈值(A-02)。
					var loginCount int64
					if e := tx.QueryRowContext(ctx,
						`SELECT COUNT(*) FROM mail_send_log WHERE day_utc=? AND purpose='login' AND (status='sent' OR (status='pending' AND created_at>?))`,
						req.DayUTC, staleBefore).Scan(&loginCount); e != nil {
						return e
					}
					softThreshold := int64(SoftThreshold(req.DailyLimit, req.DailySoftRatioPct))
					if loginCount >= softThreshold {
						reason = QuotaDailySoft
						return nil
					}
				}
			}
			if req.PerEmailDailyLimit > 0 {
				var emailCount int64
				if e := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM mail_send_log WHERE day_utc=? AND email=? AND (status='sent' OR (status='pending' AND created_at>?))`,
					req.DayUTC, req.Email, staleBefore).Scan(&emailCount); e != nil {
					return e
				}
				if emailCount >= int64(req.PerEmailDailyLimit) {
					reason = QuotaPerEmail
					return nil
				}
			}
			if req.Purpose == "register" && req.InviteHash != "" && req.PerInviteSendLimit > 0 {
				var invCount int64
				if e := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM mail_send_log WHERE invite_hash=? AND (status='sent' OR (status='pending' AND created_at>?))`,
					req.InviteHash, staleBefore).Scan(&invCount); e != nil {
					return e
				}
				if invCount >= int64(req.PerInviteSendLimit) {
					reason = QuotaPerInvite
					return nil
				}
			}
		}
		var invite any
		if req.InviteHash != "" {
			invite = req.InviteHash
		}
		if _, e := tx.ExecContext(ctx,
			`INSERT INTO mail_send_log(id,day_utc,email,purpose,invite_hash,status,created_at) VALUES(?,?,?,?,?,'pending',?)`,
			req.ID, req.DayUTC, req.Email, req.Purpose, invite, req.Now); e != nil {
			return e
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("store: 预留邮件发送: %w", err)
	}
	return reason, nil
}

// FinishMailSend 将预占行标记为 sent 或 failed。
func (d *DB) FinishMailSend(ctx context.Context, id, status string) error {
	if status != "sent" && status != "failed" {
		return fmt.Errorf("store: 完成邮件发送: 非法状态 %q(仅允许 sent|failed)", status)
	}
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx, `UPDATE mail_send_log SET status=? WHERE id=?`, status, id)
		return e
	})
	if err != nil {
		return fmt.Errorf("store: 完成邮件发送 %q: %w", id, err)
	}
	return nil
}

// CancelMailSend 删除尚未真正发信的 pending 预占行(如冷却拦截),避免污染 failed_today。
func (d *DB) CancelMailSend(ctx context.Context, id string) error {
	if id == "" {
		return nil
	}
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx, `DELETE FROM mail_send_log WHERE id=? AND status='pending'`, id)
		return e
	})
	if err != nil {
		return fmt.Errorf("store: 取消邮件发送预占 %q: %w", id, err)
	}
	return nil
}

// MailDailyCounts 统计当日已占用量(sent + 未超时的 pending)与失败量。
func (d *DB) MailDailyCounts(ctx context.Context, dayUTC string, now int64) (sentToday, failedToday int64, err error) {
	staleBefore := now - mailPendingStaleSecs
	err = d.QueryRow(ctx,
		`SELECT
		   COALESCE(SUM(CASE WHEN status='sent' OR (status='pending' AND created_at>?) THEN 1 ELSE 0 END), 0),
		   COALESCE(SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END), 0)
		 FROM mail_send_log WHERE day_utc=?`,
		staleBefore, dayUTC).Scan(&sentToday, &failedToday)
	if err != nil {
		return 0, 0, fmt.Errorf("store: 统计当日邮件发送: %w", err)
	}
	return sentToday, failedToday, nil
}

// MailDailyCountsByPurpose 按 purpose 统计当日已占用量与失败量(login 软降级
// 阈值只看 login 自身用量,避免 reset_password 等用途把它提前推过阈值)。
func (d *DB) MailDailyCountsByPurpose(ctx context.Context, dayUTC string, now int64, purpose string) (sentToday, failedToday int64, err error) {
	staleBefore := now - mailPendingStaleSecs
	err = d.QueryRow(ctx,
		`SELECT
		   COALESCE(SUM(CASE WHEN status='sent' OR (status='pending' AND created_at>?) THEN 1 ELSE 0 END), 0),
		   COALESCE(SUM(CASE WHEN status='failed' THEN 1 ELSE 0 END), 0)
		 FROM mail_send_log WHERE day_utc=? AND purpose=?`,
		staleBefore, dayUTC, purpose).Scan(&sentToday, &failedToday)
	if err != nil {
		return 0, 0, fmt.Errorf("store: 统计当日邮件发送(%s): %w", purpose, err)
	}
	return sentToday, failedToday, nil
}
