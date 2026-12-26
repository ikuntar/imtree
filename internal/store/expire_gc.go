// expire_gc.go:过期行定时 GC(D-3)。
//
// 凭证与发送日志簿记表按「过期后再留一段取证窗口」物理删除,避免无限增长:
//   - issued_tokens:保留 30 天(吊销/轮转审计与事故回溯窗口);
//   - l1_codes:保留 7 天(一次性码短生命周期,过期即无业务价值);
//   - email_codes:保留 7 天(一次性邮箱验证码,过期后同样只需短取证窗口);
//   - mail_send_log:保留 30 天(发送审计/配额回溯窗口,按 created_at 清理)。
//
// 只删「已过期且超过取证窗口」的行;仍在有效期内、或 expires_at=0(历史行/
// 未设期限)的凭证绝不在此处删除。调用方负责定时调度(每日一次即可)。
package store

import (
	"context"
	"database/sql"
	"fmt"
)

const (
	// tokenGCRetention 过期 token 的取证保留窗口(30 天)。
	tokenGCRetention = 30 * 86400
	// l1GCRetention 过期 L1 码的取证保留窗口(7 天)。
	l1GCRetention = 7 * 86400
	// emailCodeGCRetention 过期邮箱验证码的取证保留窗口(7 天)。
	emailCodeGCRetention = 7 * 86400
	// mailSendLogGCRetention 邮件发送日志的保留窗口(30 天)。
	mailSendLogGCRetention = 30 * 86400
)

// PruneExpired 物理清理超过取证窗口的过期凭证行(单写事务,与业务写串行)。
// now 为 unix 秒;返回 token 与 L1 码两条删除语句各自影响的行数(email_codes
// 与 mail_send_log 的清理计入同一事务,不改变返回值签名)。
func (d *DB) PruneExpired(ctx context.Context, now int64) (tokensDeleted, l1Deleted int64, err error) {
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		res, e := tx.ExecContext(ctx,
			`DELETE FROM issued_tokens WHERE expires_at > 0 AND expires_at < ?`, now-tokenGCRetention)
		if e != nil {
			return fmt.Errorf("删过期 token: %w", e)
		}
		if tokensDeleted, e = res.RowsAffected(); e != nil {
			return fmt.Errorf("统计过期 token: %w", e)
		}
		res, e = tx.ExecContext(ctx,
			`DELETE FROM l1_codes WHERE expires_at < ?`, now-l1GCRetention)
		if e != nil {
			return fmt.Errorf("删过期 L1 码: %w", e)
		}
		if l1Deleted, e = res.RowsAffected(); e != nil {
			return fmt.Errorf("统计过期 L1 码: %w", e)
		}
		if _, e := tx.ExecContext(ctx,
			`DELETE FROM email_codes WHERE expires_at < ?`, now-emailCodeGCRetention); e != nil {
			return fmt.Errorf("删过期邮箱验证码: %w", e)
		}
		if _, e := tx.ExecContext(ctx,
			`DELETE FROM mail_send_log WHERE created_at < ?`, now-mailSendLogGCRetention); e != nil {
			return fmt.Errorf("删过期邮件发送日志: %w", e)
		}
		if _, e := tx.ExecContext(ctx,
			`DELETE FROM qr_login_requests WHERE expires_at < ?`, now-l1GCRetention); e != nil {
			return fmt.Errorf("删过期扫码登录请求: %w", e)
		}
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("store: 清理过期凭证: %w", err)
	}
	return tokensDeleted, l1Deleted, nil
}
