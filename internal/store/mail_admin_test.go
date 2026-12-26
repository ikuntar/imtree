// mail_admin_test.go:system_settings / mail_send_log 的 v16 schema/迁移、设置读写、
// 邮件配额预占与 GC 验收。
package store

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
)

func mailTableExists(t *testing.T, w *sql.DB, name string) bool {
	t.Helper()
	var n int
	if err := w.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n); err != nil {
		t.Fatalf("查表 %s: %v", name, err)
	}
	return n > 0
}

func openMailAdminTestDB(t *testing.T) *DB {
	t.Helper()
	cfg := newMigrationTestConfig(t)
	db, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func seedMailSendRow(t *testing.T, db *DB, id, day, email, purpose, inviteHash, status string, createdAt int64) {
	t.Helper()
	ctx := context.Background()
	err := db.InTx(ctx, func(tx *sql.Tx) error {
		var inv any
		if inviteHash != "" {
			inv = inviteHash
		}
		_, e := tx.ExecContext(ctx,
			`INSERT INTO mail_send_log(id,day_utc,email,purpose,invite_hash,status,created_at) VALUES(?,?,?,?,?,?,?)`,
			id, day, email, purpose, inv, status, createdAt)
		return e
	})
	if err != nil {
		t.Fatalf("seed mail_send_log %s: %v", id, err)
	}
}

func countMailSendRows(t *testing.T, db *DB, where string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := db.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM mail_send_log`+where, args...).Scan(&n); err != nil {
		t.Fatalf("统计 mail_send_log: %v", err)
	}
	return n
}

func TestMailAdminSchemaAndMigration(t *testing.T) {
	cfg := newMigrationTestConfig(t)
	ctx := context.Background()

	db, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("Open 新库: %v", err)
	}
	w := db.RawDB()
	for _, tbl := range []string{"system_settings", "mail_send_log"} {
		if !mailTableExists(t, w, tbl) {
			t.Fatalf("新库应存在表 %s", tbl)
		}
	}
	indexes := []string{
		"ix_mail_send_day_status",
		"ix_mail_send_day_email",
		"ix_mail_send_invite",
		"ix_mail_send_created",
	}
	for _, idx := range indexes {
		if !indexExists(t, w, idx) {
			t.Fatalf("新库应存在索引 %s", idx)
		}
	}
	var name string
	if err := w.QueryRow(`SELECT name FROM schema_migrations WHERE version=16`).Scan(&name); err != nil {
		t.Fatalf("读 v16 迁移记录: %v", err)
	}
	if name != "migrateMailAdminAndQuotas" {
		t.Fatalf("v16 迁移记录名=%q,期望 migrateMailAdminAndQuotas", name)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// 存量库形态:删版本表与两张新表,重开应经 v16 迁移自愈。
	dbPath := filepath.Join(cfg.DataDir, cfg.DB.Filename)
	raw, err := sql.Open(driverName, fmtLegacyDSN(dbPath))
	if err != nil {
		t.Fatalf("打开底层库: %v", err)
	}
	raw.SetMaxOpenConns(1)
	mustExecAll(t, raw, []string{
		`DROP TABLE schema_migrations`,
		`DROP TABLE system_settings`,
		`DROP TABLE mail_send_log`,
	})
	if err := raw.Close(); err != nil {
		t.Fatalf("关闭底层库: %v", err)
	}

	db2, err := Open(ctx, cfg)
	if err != nil {
		t.Fatalf("存量库 Open 自愈: %v", err)
	}
	defer db2.Close()
	w2 := db2.RawDB()
	assertMigrationRows(t, w2)
	assertSchemaHealthy(t, w2)
	for _, tbl := range []string{"system_settings", "mail_send_log"} {
		if !mailTableExists(t, w2, tbl) {
			t.Fatalf("迁移后应存在表 %s", tbl)
		}
	}
	for _, idx := range indexes {
		if !indexExists(t, w2, idx) {
			t.Fatalf("迁移后应存在索引 %s", idx)
		}
	}
}

func TestMailSettingsCRUD(t *testing.T) {
	db := openMailAdminTestDB(t)
	ctx := context.Background()

	v, by, at, found, err := db.GetSetting(ctx, "mail.enabled")
	if err != nil {
		t.Fatalf("GetSetting 不存在键: %v", err)
	}
	if found || v != "" || by != "" || at != 0 {
		t.Fatalf("不存在键应返回零值+found=false,实际 v=%q by=%q at=%d found=%v", v, by, at, found)
	}

	if err := db.SetSetting(ctx, "mail.enabled", `{"enabled":true}`, "admin-1", 1000); err != nil {
		t.Fatalf("SetSetting 插入: %v", err)
	}
	v, by, at, found, err = db.GetSetting(ctx, "mail.enabled")
	if err != nil || !found {
		t.Fatalf("GetSetting 插入后: found=%v err=%v", found, err)
	}
	if v != `{"enabled":true}` || by != "admin-1" || at != 1000 {
		t.Fatalf("插入后读到 (%q,%q,%d),期望 (%q,%q,%d)", v, by, at, `{"enabled":true}`, "admin-1", 1000)
	}

	// 覆盖更新;空 updatedBy 写 NULL → 读回空串。
	if err := db.SetSetting(ctx, "mail.enabled", `{"enabled":false}`, "", 2000); err != nil {
		t.Fatalf("SetSetting 覆盖: %v", err)
	}
	v, by, at, found, err = db.GetSetting(ctx, "mail.enabled")
	if err != nil || !found || v != `{"enabled":false}` || by != "" || at != 2000 {
		t.Fatalf("覆盖后读到 (%q,%q,%d,found=%v,err=%v)", v, by, at, found, err)
	}
	var rawBy sql.NullString
	if err := db.RawDB().QueryRow(`SELECT updated_by FROM system_settings WHERE key=?`, "mail.enabled").Scan(&rawBy); err != nil {
		t.Fatalf("查 updated_by 原始值: %v", err)
	}
	if rawBy.Valid {
		t.Fatalf("空 updatedBy 应写 NULL,实际 %q", rawBy.String)
	}

	deleted, err := db.DeleteSetting(ctx, "mail.enabled")
	if err != nil || !deleted {
		t.Fatalf("DeleteSetting 存在键: deleted=%v err=%v", deleted, err)
	}
	deleted, err = db.DeleteSetting(ctx, "mail.enabled")
	if err != nil || deleted {
		t.Fatalf("DeleteSetting 不存在键: deleted=%v err=%v", deleted, err)
	}
	_, _, _, found, err = db.GetSetting(ctx, "mail.enabled")
	if err != nil || found {
		t.Fatalf("删除后应 found=false,实际 found=%v err=%v", found, err)
	}
}

func TestReserveMailSendHardAndSoftLimits(t *testing.T) {
	ctx := context.Background()

	// 全局硬顶:达到 daily limit 后拦截,且不插入行。
	db := openMailAdminTestDB(t)
	base := ReserveMailReq{
		DayUTC:     "2026-12-21",
		Email:      "user@example.com",
		Purpose:    "register",
		Now:        1000,
		DailyLimit: 2,
	}
	for i := 1; i <= 2; i++ {
		req := base
		req.ID = fmt.Sprintf("hard-%d", i)
		reason, err := db.ReserveMailSend(ctx, req)
		if err != nil || reason != QuotaOK {
			t.Fatalf("第 %d 次预约应放行,reason=%q err=%v", i, reason, err)
		}
		if err := db.FinishMailSend(ctx, req.ID, "sent"); err != nil {
			t.Fatalf("FinishMailSend(%d): %v", i, err)
		}
	}
	blocked := base
	blocked.ID = "hard-3"
	reason, err := db.ReserveMailSend(ctx, blocked)
	if err != nil || reason != QuotaDailyHard {
		t.Fatalf("超全局日限应 %q,实际 reason=%q err=%v", QuotaDailyHard, reason, err)
	}
	if n := countMailSendRows(t, db, ` WHERE id=?`, "hard-3"); n != 0 {
		t.Fatalf("被拦截请求不应插入行,实际 %d 行", n)
	}

	// 软阈值只统计 login 用途自身用量:8 条 register 只占全局硬顶,
	// 不应把 login 推过 80% 软阈值(A-02)。
	db2 := openMailAdminTestDB(t)
	for i := range 8 {
		seedMailSendRow(t, db2, fmt.Sprintf("seed-%d", i), "2026-12-22",
			"seed@example.com", "register", "", "sent", 1000)
	}
	softBase := ReserveMailReq{
		ID:                "soft-login",
		DayUTC:            "2026-12-22",
		Email:             "login@example.com",
		Purpose:           "login",
		Now:               1000,
		DailyLimit:        10,
		DailySoftRatioPct: 80,
	}
	reason, err = db2.ReserveMailSend(ctx, softBase)
	if err != nil || reason != QuotaOK {
		t.Fatalf("非 login 用量不应触发 login 软阈值,实际 reason=%q err=%v", reason, err)
	}
	// 8 条 login 行才触发 login 软阈值;register/change_password 仍放行。
	db3 := openMailAdminTestDB(t)
	for i := range 8 {
		seedMailSendRow(t, db3, fmt.Sprintf("seed-login-%d", i), "2026-12-22",
			"seed@example.com", "login", "", "sent", 1000)
	}
	reason, err = db3.ReserveMailSend(ctx, softBase)
	if err != nil || reason != QuotaDailySoft {
		t.Fatalf("login 自身达软阈值应 %q,实际 reason=%q err=%v", QuotaDailySoft, reason, err)
	}
	if n := countMailSendRows(t, db3, ` WHERE id=?`, "soft-login"); n != 0 {
		t.Fatalf("软阈值拦截不应插入行,实际 %d 行", n)
	}
	for _, purpose := range []string{"register", "change_password"} {
		req := softBase
		req.ID = "soft-" + purpose
		req.Purpose = purpose
		reason, err = db3.ReserveMailSend(ctx, req)
		if err != nil || reason != QuotaOK {
			t.Fatalf("软阈值不应拦 %s,实际 reason=%q err=%v", purpose, reason, err)
		}
	}
	secondLogin := softBase
	secondLogin.ID = "soft-login-2"
	reason, err = db2.ReserveMailSend(ctx, secondLogin)
	if err != nil || reason != QuotaOK {
		t.Fatalf("db2 第二条 login 仍应放行,实际 reason=%q err=%v", reason, err)
	}
	// 8 sent + 2 fresh pending = 10 达硬顶,login 被 daily_hard。
	hardAfter := softBase
	hardAfter.ID = "hard-after-soft"
	reason, err = db2.ReserveMailSend(ctx, hardAfter)
	if err != nil || reason != QuotaDailyHard {
		t.Fatalf("达硬顶后应 %q,实际 reason=%q err=%v", QuotaDailyHard, reason, err)
	}
}

func TestReserveMailSendPerEmailAndPerInvite(t *testing.T) {
	ctx := context.Background()
	db := openMailAdminTestDB(t)

	// 单邮箱日限。
	for i := 1; i <= 2; i++ {
		req := ReserveMailReq{
			ID:                 fmt.Sprintf("mail-%d", i),
			DayUTC:             "2026-12-21",
			Email:              "alice@example.com",
			Purpose:            "login",
			Now:                1000,
			PerEmailDailyLimit: 2,
		}
		reason, err := db.ReserveMailSend(ctx, req)
		if err != nil || reason != QuotaOK {
			t.Fatalf("单邮箱第 %d 次预约应放行,reason=%q err=%v", i, reason, err)
		}
		if err := db.FinishMailSend(ctx, req.ID, "sent"); err != nil {
			t.Fatalf("FinishMailSend(%d): %v", i, err)
		}
	}
	blocked := ReserveMailReq{
		ID:                 "mail-3",
		DayUTC:             "2026-12-21",
		Email:              "alice@example.com",
		Purpose:            "login",
		Now:                1000,
		PerEmailDailyLimit: 2,
	}
	reason, err := db.ReserveMailSend(ctx, blocked)
	if err != nil || reason != QuotaPerEmail {
		t.Fatalf("超单邮箱日限应 %q,实际 reason=%q err=%v", QuotaPerEmail, reason, err)
	}
	if n := countMailSendRows(t, db, ` WHERE id=?`, "mail-3"); n != 0 {
		t.Fatalf("单邮箱拦截不应插入行,实际 %d 行", n)
	}

	otherEmail := blocked
	otherEmail.ID = "mail-bob"
	otherEmail.Email = "bob@example.com"
	reason, err = db.ReserveMailSend(ctx, otherEmail)
	if err != nil || reason != QuotaOK {
		t.Fatalf("其它邮箱不受影响,reason=%q err=%v", reason, err)
	}

	// 单邀请码上限跨天累计(不按 day_utc 过滤)。
	invBase := ReserveMailReq{
		Email:              "invitee@example.com",
		Purpose:            "register",
		InviteHash:         "invite-hash-1",
		Now:                2000,
		PerInviteSendLimit: 2,
	}
	for i, day := range []string{"2026-12-20", "2026-12-21"} {
		req := invBase
		req.ID = fmt.Sprintf("inv-%d", i+1)
		req.DayUTC = day
		reason, err := db.ReserveMailSend(ctx, req)
		if err != nil || reason != QuotaOK {
			t.Fatalf("邀请码第 %d 次发送(%s)应放行,reason=%q err=%v", i+1, day, reason, err)
		}
		if err := db.FinishMailSend(ctx, req.ID, "sent"); err != nil {
			t.Fatalf("FinishMailSend(%s): %v", req.ID, err)
		}
	}
	invBlocked := invBase
	invBlocked.ID = "inv-3"
	invBlocked.DayUTC = "2026-12-22"
	reason, err = db.ReserveMailSend(ctx, invBlocked)
	if err != nil || reason != QuotaPerInvite {
		t.Fatalf("邀请码跨天累计超限应 %q,实际 reason=%q err=%v", QuotaPerInvite, reason, err)
	}
	if n := countMailSendRows(t, db, ` WHERE id=?`, "inv-3"); n != 0 {
		t.Fatalf("邀请码拦截不应插入行,实际 %d 行", n)
	}
	otherInvite := invBlocked
	otherInvite.ID = "inv-other"
	otherInvite.InviteHash = "invite-hash-2"
	reason, err = db.ReserveMailSend(ctx, otherInvite)
	if err != nil || reason != QuotaOK {
		t.Fatalf("其它邀请码不受影响,reason=%q err=%v", reason, err)
	}
}

func TestReserveMailSendBypassFailedAndStale(t *testing.T) {
	ctx := context.Background()
	db := openMailAdminTestDB(t)

	// 必填字段校验。
	for _, bad := range []ReserveMailReq{
		{DayUTC: "2026-12-21", Email: "e@example.com", Purpose: "login"},
		{ID: "i1", Email: "e@example.com", Purpose: "login"},
		{ID: "i2", DayUTC: "2026-12-21", Purpose: "login"},
		{ID: "i3", DayUTC: "2026-12-21", Email: "e@example.com"},
	} {
		if _, err := db.ReserveMailSend(ctx, bad); err == nil {
			t.Fatalf("缺必填字段应报错: %+v", bad)
		}
	}

	// BypassQuotas 无视全部上限。
	seedMailSendRow(t, db, "seed-sent", "2026-12-21", "x@example.com", "register", "inv-bypass", "sent", 1000)
	bypass := ReserveMailReq{
		ID:                 "bypass-1",
		DayUTC:             "2026-12-21",
		Email:              "x@example.com",
		Purpose:            "register",
		InviteHash:         "inv-bypass",
		Now:                1000,
		DailyLimit:         1,
		DailySoftRatioPct:  50,
		PerEmailDailyLimit: 1,
		PerInviteSendLimit: 1,
		BypassQuotas:       true,
	}
	reason, err := db.ReserveMailSend(ctx, bypass)
	if err != nil || reason != QuotaOK {
		t.Fatalf("BypassQuotas 应放行,reason=%q err=%v", reason, err)
	}
	if n := countMailSendRows(t, db, ` WHERE id=?`, "bypass-1"); n != 1 {
		t.Fatalf("BypassQuotas 应插入行,实际 %d 行", n)
	}

	// failed 不计配额。
	reqFailed := ReserveMailReq{
		ID:                 "failed-1",
		DayUTC:             "2026-12-22",
		Email:              "f@example.com",
		Purpose:            "login",
		Now:                1000,
		DailyLimit:         1,
		PerEmailDailyLimit: 1,
	}
	reason, err = db.ReserveMailSend(ctx, reqFailed)
	if err != nil || reason != QuotaOK {
		t.Fatalf("failed 场景首次预约应放行,reason=%q err=%v", reason, err)
	}
	if err := db.FinishMailSend(ctx, "failed-1", "failed"); err != nil {
		t.Fatalf("FinishMailSend(failed): %v", err)
	}
	afterFailed := reqFailed
	afterFailed.ID = "after-failed"
	reason, err = db.ReserveMailSend(ctx, afterFailed)
	if err != nil || reason != QuotaOK {
		t.Fatalf("failed 不应计入配额,reason=%q err=%v", reason, err)
	}
	if err := db.FinishMailSend(ctx, "after-failed", "sent"); err != nil {
		t.Fatalf("FinishMailSend(sent): %v", err)
	}
	third := reqFailed
	third.ID = "after-sent"
	reason, err = db.ReserveMailSend(ctx, third)
	if err != nil || reason != QuotaDailyHard {
		t.Fatalf("sent 达上限应 %q,实际 reason=%q err=%v", QuotaDailyHard, reason, err)
	}

	// FinishMailSend 只接受 sent/failed。
	if err := db.FinishMailSend(ctx, "after-failed", "pending"); err == nil {
		t.Fatal("FinishMailSend 非法状态 pending 应报错")
	}
	if err := db.FinishMailSend(ctx, "after-failed", "bogus"); err == nil {
		t.Fatal("FinishMailSend 非法状态 bogus 应报错")
	}
	var st string
	if err := db.QueryRow(ctx, `SELECT status FROM mail_send_log WHERE id=?`, "after-failed").Scan(&st); err != nil {
		t.Fatalf("查 after-failed 状态: %v", err)
	}
	if st != "sent" {
		t.Fatalf("非法 FinishMailSend 不应改状态,实际 %q", st)
	}

	// 超过 120s 的 pending 不计配额;120s 内的 pending 计入。
	now := int64(10000)
	seedMailSendRow(t, db, "stale-old", "2026-12-23", "stale@example.com",
		"login", "", "pending", now-mailPendingStaleSecs-1)
	staleReq := ReserveMailReq{
		ID:                 "stale-ok",
		DayUTC:             "2026-12-23",
		Email:              "stale@example.com",
		Purpose:            "login",
		Now:                now,
		DailyLimit:         1,
		PerEmailDailyLimit: 1,
	}
	reason, err = db.ReserveMailSend(ctx, staleReq)
	if err != nil || reason != QuotaOK {
		t.Fatalf("超 120s pending 不应计配额,reason=%q err=%v", reason, err)
	}
	staleAgain := staleReq
	staleAgain.ID = "stale-blocked"
	reason, err = db.ReserveMailSend(ctx, staleAgain)
	if err != nil || reason != QuotaDailyHard {
		t.Fatalf("本次 fresh pending 应计入配额并拦下一次,reason=%q err=%v", reason, err)
	}

	seedMailSendRow(t, db, "fresh-pending", "2026-12-24", "fresh@example.com",
		"login", "", "pending", now-mailPendingStaleSecs+1)
	freshReq := ReserveMailReq{
		ID:                 "fresh-blocked",
		DayUTC:             "2026-12-24",
		Email:              "fresh@example.com",
		Purpose:            "login",
		Now:                now,
		PerEmailDailyLimit: 1,
	}
	reason, err = db.ReserveMailSend(ctx, freshReq)
	if err != nil || reason != QuotaPerEmail {
		t.Fatalf("120s 内 pending 应计入单邮箱配额,实际 reason=%q err=%v", reason, err)
	}
}

func TestMailDailyCounts(t *testing.T) {
	db := openMailAdminTestDB(t)
	ctx := context.Background()
	now := int64(100000)
	day := "2026-12-21"

	rows := []struct {
		id, day, status string
		createdAt       int64
	}{
		{"s1", day, "sent", now - 1000},
		{"s2", day, "sent", now - 5000},
		{"f1", day, "failed", now - 1000},
		{"f2", day, "failed", now - 1000},
		{"f3", day, "failed", now - 1000},
		{"pf1", day, "pending", now - mailPendingStaleSecs + 1},
		{"pf2", day, "pending", now},
		{"ps1", day, "pending", now - mailPendingStaleSecs},
		{"ps2", day, "pending", now - mailPendingStaleSecs - 10},
		{"other", "2026-12-20", "sent", now - 1000},
	}
	for _, r := range rows {
		seedMailSendRow(t, db, r.id, r.day, "count@example.com", "login", "", r.status, r.createdAt)
	}

	sentToday, failedToday, err := db.MailDailyCounts(ctx, day, now)
	if err != nil {
		t.Fatalf("MailDailyCounts: %v", err)
	}
	if sentToday != 4 || failedToday != 3 {
		t.Fatalf("MailDailyCounts=(%d,%d),期望 (4,3)", sentToday, failedToday)
	}

	sent, failed, err := db.MailDailyCounts(ctx, "2026-12-25", now)
	if err != nil || sent != 0 || failed != 0 {
		t.Fatalf("空日 MailDailyCounts=(%d,%d,err=%v),期望 (0,0,nil)", sent, failed, err)
	}
}

func TestPruneExpiredMailSendLog(t *testing.T) {
	db := openMailAdminTestDB(t)
	ctx := context.Background()
	now := int64(1_800_000_000)

	rows := []struct {
		id        string
		status    string
		createdAt int64
	}{
		{"mail-old", "sent", now - mailSendLogGCRetention - 1},
		{"mail-old-pending", "pending", now - mailSendLogGCRetention - 100},
		{"mail-boundary", "sent", now - mailSendLogGCRetention},
		{"mail-recent", "sent", now - mailSendLogGCRetention + 1},
		{"mail-new", "pending", now},
	}
	for _, r := range rows {
		seedMailSendRow(t, db, r.id, "2026-12-01", "gc@example.com", "login", "", r.status, r.createdAt)
	}

	tokDel, l1Del, err := db.PruneExpired(ctx, now)
	if err != nil {
		t.Fatalf("PruneExpired: %v", err)
	}
	if tokDel != 0 || l1Del != 0 {
		t.Fatalf("PruneExpired 返回 (%d,%d),期望 (0,0)", tokDel, l1Del)
	}

	rowsQ, err := db.Query(ctx, `SELECT id FROM mail_send_log ORDER BY id`)
	if err != nil {
		t.Fatalf("列 mail_send_log: %v", err)
	}
	defer rowsQ.Close()
	kept := map[string]bool{}
	for rowsQ.Next() {
		var id string
		if err := rowsQ.Scan(&id); err != nil {
			t.Fatal(err)
		}
		kept[id] = true
	}
	if err := rowsQ.Err(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mail-boundary", "mail-recent", "mail-new"} {
		if !kept[want] {
			t.Fatalf("未超 30 天保留窗的行 %s 被误删,剩余=%v", want, kept)
		}
	}
	for _, gone := range []string{"mail-old", "mail-old-pending"} {
		if kept[gone] {
			t.Fatalf("超 30 天的行 %s 未删除,剩余=%v", gone, kept)
		}
	}
	if len(kept) != 3 {
		t.Fatalf("剩余行数=%d,期望 3", len(kept))
	}
}

func TestCancelMailSend(t *testing.T) {
	ctx := context.Background()
	db := openMailAdminTestDB(t)

	// 取消空 ID 幂等。
	if err := db.CancelMailSend(ctx, ""); err != nil {
		t.Fatalf("CancelMailSend(\"\"): %v", err)
	}
	// 预约一条 pending 后取消:应物理删除且不计入 sent_today/failed_today。
	reason, err := db.ReserveMailSend(ctx, ReserveMailReq{
		ID: "cancel-pending", DayUTC: "2026-12-21", Email: "a@example.com",
		Purpose: "login", Now: 1000, DailyLimit: 10,
	})
	if err != nil || reason != QuotaOK {
		t.Fatalf("Reserve pending: reason=%q err=%v", reason, err)
	}
	if err := db.CancelMailSend(ctx, "cancel-pending"); err != nil {
		t.Fatalf("CancelMailSend: %v", err)
	}
	if n := countMailSendRows(t, db, ` WHERE id=?`, "cancel-pending"); n != 0 {
		t.Fatalf("pending 行应已删除,实际 %d 行", n)
	}
	sent, failed, err := db.MailDailyCounts(ctx, "2026-12-21", 1000)
	if err != nil || sent != 0 || failed != 0 {
		t.Fatalf("取消后计数应为 0/0,实际 sent=%d failed=%d err=%v", sent, failed, err)
	}
	// 已 sent 的行不受 CancelMailSend 影响。
	reason, err = db.ReserveMailSend(ctx, ReserveMailReq{
		ID: "keep-sent", DayUTC: "2026-12-21", Email: "a@example.com",
		Purpose: "login", Now: 1000, DailyLimit: 10,
	})
	if err != nil || reason != QuotaOK {
		t.Fatalf("Reserve sent: reason=%q err=%v", reason, err)
	}
	if err := db.FinishMailSend(ctx, "keep-sent", "sent"); err != nil {
		t.Fatalf("FinishMailSend: %v", err)
	}
	if err := db.CancelMailSend(ctx, "keep-sent"); err != nil {
		t.Fatalf("CancelMailSend(sent): %v", err)
	}
	if n := countMailSendRows(t, db, ` WHERE id=? AND status='sent'`, "keep-sent"); n != 1 {
		t.Fatalf("已 sent 的行不应被 CancelMailSend 删除,实际 %d 行", n)
	}
}

func TestSoftThreshold(t *testing.T) {
	cases := []struct {
		limit, ratioPct, want int
	}{
		{1, 80, 1},
		{200, 80, 160},
		{0, 80, 0},
		{100, 0, 0},
	}
	for _, tc := range cases {
		if got := SoftThreshold(tc.limit, tc.ratioPct); got != tc.want {
			t.Errorf("SoftThreshold(%d, %d)=%d, want %d", tc.limit, tc.ratioPct, got, tc.want)
		}
	}
}
