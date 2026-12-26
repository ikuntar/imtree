// admin_users.go:管理端数据面(docs/ADMIN-DESIGN.md §3 A/B 批)。
//
// 只放"管理员视角"的查询与治理写入;群/消息/文件仍走各自模块,避免管理端
// 长出第二套业务语义。所有列表用 keyset 游标(不用 offset):管理页翻页时
// 数据在变,offset 会漏行/重行。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// adminListDefaultLimit / adminListMaxLimit 管理端列表分页上限。
const (
	adminListDefaultLimit = 50
	adminListMaxLimit     = 200
)

var (
	// ErrLastAdmin 尝试停用或降级最后一个未停用管理员时返回。
	ErrLastAdmin = errors.New("store: 不能停用或降级最后一个管理员")
	// ErrUserDisabled 尝试修改已停用账号角色时返回。
	ErrUserDisabled = errors.New("store: 账号已停用")
)

// AdminUserRow 用户列表项。
type AdminUserRow struct {
	ID          string
	Name        string
	Email       string
	Role        string
	Disabled    bool
	CreatedAt   int64 // 秒
	LastSeen    int64 // 秒;0=从未登录
	DeviceCount int
}

// AdminDeviceRow 用户详情里的设备行。
type AdminDeviceRow struct {
	ID       string
	UA       string
	LastSeen int64
	Revoked  bool
}

// AdminUserDetail 用户详情。
type AdminUserDetail struct {
	AdminUserRow
	DisabledAt    int64
	Devices       []AdminDeviceRow
	ConvCount     int
	UsedBytes     int64
	QuotaBytes    int64 // 0=未单独配置或显式 0(结合 QuotaIsCustom 判断)
	QuotaIsCustom bool
}

// ListAdminUsers 用户列表(q=名字或邮箱前缀,role/status 过滤)。返回下一页游标与
// 未停用管理员数(meta.admin_count:前端据此禁用"降级最后一个管理员"按钮)。
func (d *DB) ListAdminUsers(ctx context.Context, q, role, status string,
	limit int, cursor string) (rows []AdminUserRow, nextCursor string, adminCount int, err error) {

	limit = clampAdminLimit(limit)
	where := []string{"1=1"}
	args := []any{}
	if q = strings.TrimSpace(q); q != "" {
		where = append(where, `(name LIKE ? ESCAPE '\' OR email LIKE ? ESCAPE '\')`)
		args = append(args, escapeLike(q)+"%", strings.ToLower(escapeLike(q))+"%") // 前缀匹配,不给全站模糊搜索留口子
	}
	switch role {
	case "admin", "member":
		where = append(where, "role = ?")
		args = append(args, role)
	}
	switch status {
	case "active":
		where = append(where, "disabled = 0")
	case "disabled":
		where = append(where, "disabled = 1")
	}
	if cursor != "" {
		var at int64
		e := d.QueryRow(ctx, `SELECT created_at FROM users WHERE id=?`, cursor).Scan(&at)
		switch {
		case e == nil:
			where = append(where, "(created_at < ? OR (created_at = ? AND id < ?))")
			args = append(args, at, at, cursor)
		case errors.Is(e, sql.ErrNoRows):
			// 游标不存在:从头发(客户端重放安全)
		default:
			return nil, "", 0, fmt.Errorf("store: 读用户列表游标: %w", e)
		}
	}

	q2 := `SELECT u.id, COALESCE(u.name,''), COALESCE(u.email,''), u.role, u.disabled, u.created_at,
	              COALESCE((SELECT MAX(d.last_seen) FROM devices d WHERE d.user_id=u.id), 0),
	              (SELECT COUNT(*) FROM devices d WHERE d.user_id=u.id)
	         FROM users u
	        WHERE ` + strings.Join(where, " AND ") + `
	        ORDER BY u.created_at DESC, u.id DESC
	        LIMIT ?`
	args = append(args, limit+1)
	res, err := d.Query(ctx, q2, args...)
	if err != nil {
		return nil, "", 0, fmt.Errorf("store: 列用户: %w", err)
	}
	defer res.Close()
	for res.Next() {
		var r AdminUserRow
		var dis int
		if err := res.Scan(&r.ID, &r.Name, &r.Email, &r.Role, &dis, &r.CreatedAt, &r.LastSeen, &r.DeviceCount); err != nil {
			return nil, "", 0, err
		}
		r.Disabled = dis == 1
		rows = append(rows, r)
	}
	if err := res.Err(); err != nil {
		return nil, "", 0, err
	}
	if len(rows) > limit {
		rows = rows[:limit]
		nextCursor = rows[len(rows)-1].ID
	}
	if adminCount, err = d.CountActiveAdmins(ctx); err != nil {
		return nil, "", 0, err
	}
	return rows, nextCursor, adminCount, nil
}

// CountAdminUsers 与 ListAdminUsers 同过滤条件的总人数(meta.total)。
func (d *DB) CountAdminUsers(ctx context.Context, q, role, status string) (int, error) {
	where := []string{"1=1"}
	args := []any{}
	if q = strings.TrimSpace(q); q != "" {
		where = append(where, `(name LIKE ? ESCAPE '\' OR email LIKE ? ESCAPE '\')`)
		args = append(args, escapeLike(q)+"%", strings.ToLower(escapeLike(q))+"%")
	}
	if role == "admin" || role == "member" {
		where = append(where, "role = ?")
		args = append(args, role)
	}
	switch status {
	case "active":
		where = append(where, "disabled = 0")
	case "disabled":
		where = append(where, "disabled = 1")
	}
	var n int
	if err := d.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE `+strings.Join(where, " AND "), args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: 数用户: %w", err)
	}
	return n, nil
}

// CountActiveAdmins 未停用的管理员数(防自锁护栏、meta.admin_count 共用)。
func (d *DB) CountActiveAdmins(ctx context.Context) (int, error) {
	var n int
	err := d.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("store: 数管理员: %w", err)
	}
	return n, nil
}

// AdminUserDetail 单用户详情;found=false 表示不存在。
func (d *DB) AdminUserDetail(ctx context.Context, id string) (AdminUserDetail, bool, error) {
	var out AdminUserDetail
	var dis int
	var disAt sql.NullInt64
	var quota sql.NullString
	e := d.QueryRow(ctx, `SELECT id, COALESCE(name,''), COALESCE(email,''), role, disabled, disabled_at, created_at,
	                             quota_bytes
	                        FROM users WHERE id=?`, id).
		Scan(&out.ID, &out.Name, &out.Email, &out.Role, &dis, &disAt, &out.CreatedAt, &quota)
	if errors.Is(e, sql.ErrNoRows) {
		return AdminUserDetail{}, false, nil
	}
	if e != nil {
		return AdminUserDetail{}, false, fmt.Errorf("store: 读用户详情: %w", e)
	}
	out.Disabled = dis == 1
	out.DisabledAt = disAt.Int64
	// quota_bytes 在 SQLite 动态类型下可能是空串(历史库);按文本解析,空/NULL=未配置。
	if quota.Valid {
		if v := strings.TrimSpace(quota.String); v != "" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
				out.QuotaBytes = n
				out.QuotaIsCustom = true
			}
		}
	}

	devRows, err := d.Query(ctx, `SELECT id, COALESCE(ua,''), COALESCE(last_seen,0), revoked
	                                FROM devices WHERE user_id=? ORDER BY COALESCE(last_seen,0) DESC, id ASC`, id)
	if err != nil {
		return AdminUserDetail{}, false, fmt.Errorf("store: 列设备: %w", err)
	}
	defer devRows.Close()
	for devRows.Next() {
		var dv AdminDeviceRow
		var rev int
		if err := devRows.Scan(&dv.ID, &dv.UA, &dv.LastSeen, &rev); err != nil {
			return AdminUserDetail{}, false, err
		}
		dv.Revoked = rev == 1
		out.Devices = append(out.Devices, dv)
	}
	if err := devRows.Err(); err != nil {
		return AdminUserDetail{}, false, err
	}

	if e := d.QueryRow(ctx, `SELECT COUNT(*) FROM conversation_members WHERE user_id=?`, id).
		Scan(&out.ConvCount); e != nil {
		return AdminUserDetail{}, false, fmt.Errorf("store: 数会话: %w", e)
	}
	if e := d.QueryRow(ctx, `SELECT COALESCE(SUM(size),0) FROM files WHERE owner_id=? AND status<>'deleted'`, id).
		Scan(&out.UsedBytes); e != nil {
		return AdminUserDetail{}, false, fmt.Errorf("store: 统计已用空间: %w", e)
	}
	return out, true, nil
}

// SetUserQuota 设置用户独立云盘配额(quotaBytes==nil 恢复为 NULL=系统默认)。
func (d *DB) SetUserQuota(ctx context.Context, userID string, quotaBytes *int64) (bool, error) {
	var found bool
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		var res sql.Result
		var e error
		if quotaBytes == nil {
			res, e = tx.ExecContext(ctx, `UPDATE users SET quota_bytes=NULL WHERE id=?`, userID)
		} else {
			res, e = tx.ExecContext(ctx, `UPDATE users SET quota_bytes=? WHERE id=?`, *quotaBytes, userID)
		}
		if e != nil {
			return e
		}
		n, e := res.RowsAffected()
		if e != nil {
			return e
		}
		found = n > 0
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("store: 设置用户配额: %w", err)
	}
	return found, nil
}

// AdminInviteRow 邀请列表项(status 的 expired 是**读时判定**,不靠后台回写)。
type AdminInviteRow struct {
	ID         string
	Note       string
	Status     string
	Issuer     string
	CreatedAt  int64
	ExpiresAt  int64
	RedeemedBy string
	RedeemedAt int64
}

// ListAdminInvites 邀请列表。status: pending|redeemed|expired|revoked|空(全部)。
func (d *DB) ListAdminInvites(ctx context.Context, status string, limit int, cursor string) (
	rows []AdminInviteRow, nextCursor string, err error) {

	limit = clampAdminLimit(limit)
	now := nowSeconds() // 同一请求内判定口径一致(过滤与读时回写同刻)
	where := []string{"1=1"}
	args := []any{}
	switch status {
	case "expired":
		where = append(where, "status='pending' AND expires_at > 0 AND expires_at < ?")
		args = append(args, now)
	case "pending":
		// 未过期 = 无期限(expires_at=0)或尚未到期。已过期行即使库内仍是
		// pending 也不能混进「待核销」列表。
		where = append(where, "status='pending' AND (expires_at = 0 OR expires_at >= ?)")
		args = append(args, now)
	case "redeemed", "revoked":
		where = append(where, "status = ?")
		args = append(args, status)
	}
	if cursor != "" {
		var at int64
		e := d.QueryRow(ctx, `SELECT created_at FROM invites WHERE id=?`, cursor).Scan(&at)
		switch {
		case e == nil:
			where = append(where, "(created_at < ? OR (created_at = ? AND id < ?))")
			args = append(args, at, at, cursor)
		case errors.Is(e, sql.ErrNoRows):
		default:
			return nil, "", fmt.Errorf("store: 读邀请游标: %w", e)
		}
	}
	q := `SELECT id, COALESCE(note,''), status, issuer, created_at, expires_at,
	             COALESCE(redeemed_by,''), COALESCE(redeemed_at,0)
	        FROM invites WHERE ` + strings.Join(where, " AND ") + `
	       ORDER BY created_at DESC, id DESC LIMIT ?`
	args = append(args, limit+1)
	res, err := d.Query(ctx, q, args...)
	if err != nil {
		return nil, "", fmt.Errorf("store: 列邀请: %w", err)
	}
	defer res.Close()
	for res.Next() {
		var r AdminInviteRow
		if err := res.Scan(&r.ID, &r.Note, &r.Status, &r.Issuer, &r.CreatedAt,
			&r.ExpiresAt, &r.RedeemedBy, &r.RedeemedAt); err != nil {
			return nil, "", err
		}
		// 读时判定过期:库里仍是 pending,但对客户端语义已经是 expired。
		if r.Status == "pending" && r.ExpiresAt > 0 && r.ExpiresAt < now {
			r.Status = "expired"
		}
		rows = append(rows, r)
	}
	if err := res.Err(); err != nil {
		return nil, "", err
	}
	if len(rows) > limit {
		rows = rows[:limit]
		nextCursor = rows[len(rows)-1].ID
	}
	return rows, nextCursor, nil
}

// AdminConvRow 管理端会话列表项(只读;群治理仍走群内角色)。
type AdminConvRow struct {
	ConvID      string
	Type        string
	Name        string
	Owner       string
	MemberCount int
	MaxSeq      int64
	UpdatedTs   int64 // 秒
	// Frozen/DissolvedAt 会话治理状态(管理员要能看到"哪些群被冻结/已解散")。
	Frozen      bool
	DissolvedAt int64 // 秒;0=未解散
}

// ListAdminConvs 全会话列表(按 id 稳定排序;管理端只读场景,不需要 updated 排序)。
func (d *DB) ListAdminConvs(ctx context.Context, typ string, limit int, cursor string) (
	rows []AdminConvRow, nextCursor string, err error) {

	limit = clampAdminLimit(limit)
	where := []string{"1=1"}
	args := []any{}
	if typ == "p2p" || typ == "grp" {
		where = append(where, "c.type = ?")
		args = append(args, typ)
	}
	if cursor != "" {
		where = append(where, "c.id > ?")
		args = append(args, cursor)
	}
	// Owner 取**群主**(conversation_members.role='owner'),而不是 created_by:
	// 管理员代建群时 created_by=管理员,群主却是首成员,展示"谁是群主"才有意义。
	q := `SELECT c.id, c.type, COALESCE(c.name,''),
	             COALESCE((SELECT m.user_id FROM conversation_members m
	                        WHERE m.conv_id=c.id AND m.role='owner' LIMIT 1),
	                      COALESCE(c.created_by,'')),
	             c.seq,
	             COALESCE((SELECT MAX(ms.created_at) FROM messages ms
	                        WHERE ms.conv_id=c.id AND ms.kind<>'revoke'), c.created_at),
	             c.frozen, COALESCE(c.dissolved_at,0),
	             (SELECT COUNT(*) FROM conversation_members m WHERE m.conv_id=c.id)
	        FROM conversations c WHERE ` + strings.Join(where, " AND ") + `
	       ORDER BY c.id ASC LIMIT ?`
	args = append(args, limit+1)
	res, err := d.Query(ctx, q, args...)
	if err != nil {
		return nil, "", fmt.Errorf("store: 列会话(管理端): %w", err)
	}
	defer res.Close()
	for res.Next() {
		var r AdminConvRow
		var frozen int
		if err := res.Scan(&r.ConvID, &r.Type, &r.Name, &r.Owner, &r.MaxSeq, &r.UpdatedTs,
			&frozen, &r.DissolvedAt, &r.MemberCount); err != nil {
			return nil, "", err
		}
		r.Frozen = frozen == 1
		rows = append(rows, r)
	}
	if err := res.Err(); err != nil {
		return nil, "", err
	}
	if len(rows) > limit {
		rows = rows[:limit]
		nextCursor = rows[len(rows)-1].ConvID
	}
	return rows, nextCursor, nil
}

// SetUserDisabled 停用/恢复。found=用户是否存在;changed=是否真的改了(幂等)。
func (d *DB) SetUserDisabled(ctx context.Context, id string, disabled bool, now int64) (found, changed bool, err error) {
	flag := 0
	var at any
	if disabled {
		flag, at = 1, now
	}
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var cur int
		e := tx.QueryRow(`SELECT disabled FROM users WHERE id=?`, id).Scan(&cur)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		found = true
		if (cur == 1) == disabled {
			return nil // 幂等:状态未变,不重复写
		}
		if _, e := tx.Exec(`UPDATE users SET disabled=?, disabled_at=? WHERE id=?`, flag, at, id); e != nil {
			return e
		}
		changed = true
		return nil
	})
	if err != nil {
		return false, false, fmt.Errorf("store: 停用/恢复用户: %w", err)
	}
	return found, changed, nil
}

// SetUserRole 改角色(护栏在 api 层:不能改自己、不能动最后一个管理员)。
func (d *DB) SetUserRole(ctx context.Context, id, role string) (found bool, err error) {
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var cur string
		e := tx.QueryRow(`SELECT role FROM users WHERE id=?`, id).Scan(&cur)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		found = true
		if cur == role {
			return nil // 幂等
		}
		_, e = tx.Exec(`UPDATE users SET role=? WHERE id=?`, role, id)
		return e
	})
	if err != nil {
		return false, fmt.Errorf("store: 改角色: %w", err)
	}
	return found, nil
}

// DisableUserAtomic 单事务原子停用:存在性校验 + 最后管理员护栏 + 置 disabled +
// 吊销全部 active/rotated 凭证 + 撤销全部设备。
func (d *DB) DisableUserAtomic(ctx context.Context, id string, now int64) (found, changed bool, devices, tokens int, err error) {
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var role string
		var disabled int
		e := tx.QueryRowContext(ctx, `SELECT role, disabled FROM users WHERE id=?`, id).Scan(&role, &disabled)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		found = true
		if disabled != 0 {
			return nil
		}
		if role == "admin" {
			var n int
			if e := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&n); e != nil {
				return e
			}
			if n <= 1 {
				return ErrLastAdmin
			}
		}
		if _, e := tx.ExecContext(ctx, `UPDATE users SET disabled=1, disabled_at=? WHERE id=?`, now, id); e != nil {
			return e
		}
		changed = true
		res, e := tx.ExecContext(ctx, `UPDATE issued_tokens SET status='revoked' WHERE user_id=? AND status IN ('active','rotated')`, id)
		if e != nil {
			return e
		}
		if n, _ := res.RowsAffected(); n > 0 {
			tokens = int(n)
		}
		res, e = tx.ExecContext(ctx, `UPDATE devices SET revoked=1, token_hash='', last_seen=COALESCE(last_seen,?) WHERE user_id=?`, now, id)
		if e != nil {
			return e
		}
		if n, _ := res.RowsAffected(); n > 0 {
			devices = int(n)
		}
		if _, e := tx.ExecContext(ctx, `UPDATE email_codes SET consumed_at=? WHERE user_id=? AND consumed_at IS NULL`, now, id); e != nil {
			return e
		}
		if _, e := tx.ExecContext(ctx, `UPDATE l1_codes SET status='revoked' WHERE user_id=? AND status IN ('pending','bound')`, id); e != nil {
			return e
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrLastAdmin) {
			return found, false, 0, 0, err
		}
		return false, false, 0, 0, fmt.Errorf("store: 停用账号: %w", err)
	}
	return found, changed, devices, tokens, nil
}

// SetUserRoleAtomic 单事务原子改角色:存在性校验 + 停用拒改 + 最后管理员护栏 + UPDATE。
func (d *DB) SetUserRoleAtomic(ctx context.Context, id, role string) (found, changed bool, err error) {
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var cur string
		var disabled int
		e := tx.QueryRowContext(ctx, `SELECT role, disabled FROM users WHERE id=?`, id).Scan(&cur, &disabled)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		found = true
		if disabled != 0 {
			return ErrUserDisabled
		}
		if cur == role {
			return nil
		}
		if cur == "admin" && role == "member" {
			var n int
			if e := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&n); e != nil {
				return e
			}
			if n <= 1 {
				return ErrLastAdmin
			}
		}
		if _, e := tx.ExecContext(ctx, `UPDATE users SET role=? WHERE id=?`, role, id); e != nil {
			return e
		}
		changed = true
		return nil
	})
	if err != nil {
		if errors.Is(err, ErrUserDisabled) || errors.Is(err, ErrLastAdmin) {
			return found, false, err
		}
		return false, false, fmt.Errorf("store: 改角色: %w", err)
	}
	return found, changed, nil
}

// UserAdminMeta 停用/角色护栏需要的现状。
func (d *DB) UserAdminMeta(ctx context.Context, id string) (role string, disabled, found bool, err error) {
	var dis int
	e := d.QueryRow(ctx, `SELECT role, disabled FROM users WHERE id=?`, id).Scan(&role, &dis)
	if errors.Is(e, sql.ErrNoRows) {
		return "", false, false, nil
	}
	if e != nil {
		return "", false, false, fmt.Errorf("store: 读用户状态: %w", e)
	}
	return role, dis == 1, true, nil
}

// RevokeAllUserCredentials 停用/重置口令的止损动作:该用户全部凭证置 revoked、
// 全部设备撤销(devices.token_hash 清空)。返回被影响的设备数与凭证数。
func (d *DB) RevokeAllUserCredentials(ctx context.Context, id string) (devices int, tokens int, err error) {
	now := nowSeconds()
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		res, e := tx.Exec(`UPDATE issued_tokens SET status='revoked' WHERE user_id=? AND status='active'`, id)
		if e != nil {
			return e
		}
		if n, _ := res.RowsAffected(); n > 0 {
			tokens = int(n)
		}
		res, e = tx.Exec(`UPDATE devices SET revoked=1, token_hash='', last_seen=COALESCE(last_seen,?) WHERE user_id=?`, now, id)
		if e != nil {
			return e
		}
		if n, _ := res.RowsAffected(); n > 0 {
			devices = int(n)
		}
		return nil
	})
	if err != nil {
		return 0, 0, fmt.Errorf("store: 吊销用户凭证: %w", err)
	}
	return devices, tokens, nil
}

// clampAdminLimit 管理端列表 limit 归一(默认 50,上限 200)。
func clampAdminLimit(limit int) int {
	if limit <= 0 {
		return adminListDefaultLimit
	}
	if limit > adminListMaxLimit {
		return adminListMaxLimit
	}
	return limit
}

// nowSeconds 当前 unix 秒(管理端的"过期判定/停用时刻"用;单测可用
// SetNowForTest 覆盖的场景不涉及这些查询,保持简单)。
func nowSeconds() int64 { return time.Now().Unix() }
