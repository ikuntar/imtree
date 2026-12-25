// temp_shares.go:临时服务转发（一次性分享 + 短时访客会话）。
//
// 独立于普通 grants：访客不写 grants 行，temp_shares/temp_sessions 是唯一授权
// 记录；agent 凭证只作为 App 侧身份载体，实际放行由 TempForwardAuthorizer 校验
// 这里的会话与分享。
package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// TempShareRow temp_shares 一行（API 输出/管理视图用；不返回 ticket_hash）。
type TempShareRow struct {
	ID                 string `json:"id"`
	IssuerUserID       string `json:"issuer_user_id"`
	ServiceOwnerUserID string `json:"service_owner_user_id"`
	ServiceID          string `json:"service_id"`
	Mode               string `json:"mode"`
	ForwardGrantID     string `json:"forward_grant_id,omitempty"`
	ExpiresAt          int64  `json:"expires_at"`
	MaxUses            int    `json:"max_uses"`
	UsedCount          int    `json:"used_count"`
	Revoked            bool   `json:"revoked"`
	RevokedBy          string `json:"revoked_by,omitempty"`
	RevokedReason      string `json:"revoked_reason,omitempty"`
	CreatedAt          int64  `json:"created_at"`
	LastUsedAt         int64  `json:"last_used_at,omitempty"`
}

// TempSessionRow temp_sessions 一行（不返回 token_hash）。
type TempSessionRow struct {
	ID         string `json:"id"`
	ShareID    string `json:"share_id"`
	Kind       string `json:"kind"`
	AgentID    string `json:"agent_id,omitempty"`
	ExpiresAt  int64  `json:"expires_at"`
	Revoked    bool   `json:"revoked"`
	RevokedAt  int64  `json:"revoked_at,omitempty"`
	CreatedAt  int64  `json:"created_at"`
	LastSeenAt int64  `json:"last_seen_at,omitempty"`
	TokenHash  string `json:"-"`
}

// TempAuthEntry temp session join share 的最小鉴权快照（缓存/授权判定用）。
type TempAuthEntry struct {
	SessionID          string
	ShareID            string
	Kind               string
	AgentID            string
	ServiceID          string
	IssuerUserID       string
	ServiceOwnerUserID string
	Mode               string
	ForwardGrantID     string
	SessionExpiresAt   int64
	ShareExpiresAt     int64
}

// CreateTempShare 写一条分享（ticketHash 为 ticket 的 SHA-256 hex）。
func (d *DB) CreateTempShare(ctx context.Context, s TempShareRow, ticketHash string) error {
	if s.ID == "" || s.IssuerUserID == "" || s.ServiceOwnerUserID == "" ||
		s.ServiceID == "" || s.Mode == "" || ticketHash == "" {
		return errors.New("store: temp_share 缺必填字段")
	}
	return d.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO temp_shares
			(id,issuer_user_id,service_owner_user_id,service_id,ticket_hash,mode,forward_grant_id,
			 expires_at,max_uses,used_count,revoked,created_at)
			VALUES (?,?,?,?,?,?,?,?,?,0,0,?)`,
			s.ID, s.IssuerUserID, s.ServiceOwnerUserID, s.ServiceID, ticketHash, s.Mode,
			nullableText(s.ForwardGrantID), s.ExpiresAt, maxInt(s.MaxUses, 1), s.CreatedAt)
		return err
	})
}

func nullableText(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func maxInt(v, floor int) int {
	if v < floor {
		return floor
	}
	return v
}

// GetTempShareByTicketHash 按 ticket hash 查分享（含已撤销/过期，调用方判定）。
func (d *DB) GetTempShareByTicketHash(ctx context.Context, ticketHash string) (TempShareRow, bool, error) {
	row := d.QueryRow(ctx, tempShareSelect+` WHERE ticket_hash=?`, ticketHash)
	s, err := scanTempShare(row)
	if errors.Is(err, sql.ErrNoRows) {
		return TempShareRow{}, false, nil
	}
	if err != nil {
		return TempShareRow{}, false, err
	}
	return s, true, nil
}

// GetTempShare 按 id 查分享（撤销/管理视图用）。
func (d *DB) GetTempShare(ctx context.Context, id string) (TempShareRow, bool, error) {
	row := d.QueryRow(ctx, tempShareSelect+` WHERE id=?`, id)
	s, err := scanTempShare(row)
	if errors.Is(err, sql.ErrNoRows) {
		return TempShareRow{}, false, nil
	}
	if err != nil {
		return TempShareRow{}, false, err
	}
	return s, true, nil
}

const tempShareSelect = `SELECT id,issuer_user_id,service_owner_user_id,service_id,mode,
	COALESCE(forward_grant_id,''),expires_at,max_uses,used_count,revoked,
	COALESCE(revoked_by,''),COALESCE(revoked_reason,''),created_at,COALESCE(last_used_at,0)
	FROM temp_shares`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanTempShare(sc rowScanner) (TempShareRow, error) {
	var s TempShareRow
	var rev int
	err := sc.Scan(&s.ID, &s.IssuerUserID, &s.ServiceOwnerUserID, &s.ServiceID, &s.Mode,
		&s.ForwardGrantID, &s.ExpiresAt, &s.MaxUses, &s.UsedCount, &rev,
		&s.RevokedBy, &s.RevokedReason, &s.CreatedAt, &s.LastUsedAt)
	s.Revoked = rev != 0
	return s, err
}

// RedeemTempShare 原子核销一次性 ticket 并创建会话。返回成功时 share/session
// 均为最新状态；ticket 无效/已用/过期/被撤统一 ok=false（不泄露原因）。
func (d *DB) RedeemTempShare(ctx context.Context, ticketHash, kind, sessionID, tokenHash, agentID string, sessionExpiresAt, now int64) (TempShareRow, TempSessionRow, bool, error) {
	var (
		share   TempShareRow
		session TempSessionRow
		ok      bool
	)
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		sc := tx.QueryRowContext(ctx, `SELECT id,issuer_user_id,service_owner_user_id,service_id,mode,
			COALESCE(forward_grant_id,''),expires_at,max_uses,used_count,revoked,
			COALESCE(revoked_by,''),COALESCE(revoked_reason,''),created_at,COALESCE(last_used_at,0)
			FROM temp_shares WHERE ticket_hash=?`, ticketHash)
		s, err := scanTempShare(sc)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if s.Revoked || s.ExpiresAt <= now || s.UsedCount >= s.MaxUses {
			return nil
		}
		if kind == "browser" && s.Mode != "browser" && s.Mode != "both" {
			return nil
		}
		if kind == "app" && s.Mode != "app" && s.Mode != "both" {
			return nil
		}
		if sessionExpiresAt <= now {
			return nil
		}
		if sessionExpiresAt > s.ExpiresAt {
			sessionExpiresAt = s.ExpiresAt
		}
		res, err := tx.ExecContext(ctx, `UPDATE temp_shares
			SET used_count=used_count+1, last_used_at=?
			WHERE id=? AND revoked=0 AND used_count < max_uses AND expires_at > ?`,
			now, s.ID, now)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n != 1 {
			return err
		}
		s.UsedCount++
		s.LastUsedAt = now
		if _, err := tx.ExecContext(ctx, `INSERT INTO temp_sessions
			(id,share_id,kind,token_hash,agent_id,expires_at,revoked,created_at)
			VALUES (?,?,?,?,?,?,0,?)`,
			sessionID, s.ID, kind, nullableText(tokenHash), nullableText(agentID), sessionExpiresAt, now); err != nil {
			return err
		}
		share = s
		session = TempSessionRow{ID: sessionID, ShareID: s.ID, Kind: kind, AgentID: agentID,
			ExpiresAt: sessionExpiresAt, CreatedAt: now, TokenHash: tokenHash}
		ok = true
		return nil
	})
	return share, session, ok, err
}

// TempSessionByTokenHash 按浏览器 cookie opaque token hash 查活跃临时会话。
func (d *DB) TempSessionByTokenHash(ctx context.Context, tokenHash string, now int64) (TempAuthEntry, bool, error) {
	return d.tempSessionLookup(ctx, `ts.token_hash=?`, tokenHash, now)
}

// TempSessionByAgentID 按 App 临时 agent id 查活跃临时会话。
func (d *DB) TempSessionByAgentID(ctx context.Context, agentID string, now int64) (TempAuthEntry, bool, error) {
	return d.tempSessionLookup(ctx, `ts.agent_id=?`, agentID, now)
}

func (d *DB) tempSessionLookup(ctx context.Context, where, arg string, now int64) (TempAuthEntry, bool, error) {
	row := d.QueryRow(ctx, `SELECT ts.id,ts.share_id,ts.kind,COALESCE(ts.agent_id,''),s.service_id,
		s.issuer_user_id,s.service_owner_user_id,s.mode,COALESCE(s.forward_grant_id,''),
		ts.expires_at,s.expires_at
		FROM temp_sessions ts JOIN temp_shares s ON s.id=ts.share_id
		WHERE `+where+` AND ts.revoked=0 AND s.revoked=0 AND ts.expires_at>? AND s.expires_at>?
		LIMIT 1`, arg, now, now)
	var e TempAuthEntry
	err := row.Scan(&e.SessionID, &e.ShareID, &e.Kind, &e.AgentID, &e.ServiceID,
		&e.IssuerUserID, &e.ServiceOwnerUserID, &e.Mode, &e.ForwardGrantID,
		&e.SessionExpiresAt, &e.ShareExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return TempAuthEntry{}, false, nil
	}
	if err != nil {
		return TempAuthEntry{}, false, err
	}
	return e, true, nil
}

// ListTempSharesByIssuer 返回某用户自己发出的全部分享（含已撤/已过期，供 mine 视图）。
func (d *DB) ListTempSharesByIssuer(ctx context.Context, issuer string) ([]TempShareRow, error) {
	return d.listTempShares(ctx, tempShareSelect+` WHERE issuer_user_id=? ORDER BY created_at DESC`, issuer)
}

// ListTempSharesByService 返回某服务全部临时分享（仅服务属主可调用 managed 视图）。
func (d *DB) ListTempSharesByService(ctx context.Context, serviceID string) ([]TempShareRow, error) {
	return d.listTempShares(ctx, tempShareSelect+` WHERE service_id=? ORDER BY created_at DESC`, serviceID)
}

func (d *DB) listTempShares(ctx context.Context, q string, arg string) ([]TempShareRow, error) {
	rows, err := d.Query(ctx, q, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TempShareRow
	for rows.Next() {
		s, err := scanTempShare(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// RevokeTempShare 撤销一条分享及其全部会话；返回是否本次真正撤销与存在性。
// revokedBy 记录 owner/issuer/admin/system，reason 如 owner_revoke/issuer_stop/expired。
func (d *DB) RevokeTempShare(ctx context.Context, id, revokedBy, reason string, now int64) (revoked, found bool, err error) {
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var one int
		e := tx.QueryRowContext(ctx, `SELECT 1 FROM temp_shares WHERE id=?`, id).Scan(&one)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		found = true
		res, e := tx.ExecContext(ctx, `UPDATE temp_shares
			SET revoked=1, revoked_at=?, revoked_by=?, revoked_reason=?
			WHERE id=? AND revoked=0`, now, revokedBy, reason, id)
		if e != nil {
			return e
		}
		n, e := res.RowsAffected()
		if e != nil {
			return e
		}
		revoked = n == 1
		if revoked {
			if _, e := tx.ExecContext(ctx, `UPDATE temp_sessions
				SET revoked=1, revoked_at=? WHERE share_id=? AND revoked=0`, now, id); e != nil {
				return e
			}
		}
		return nil
	})
	return revoked, found, err
}

// RevokeTempSharesByGrant 级联撤销引用某 svc:forward grant 的全部分享/会话；
// 返回本次新增撤销的 share id 列表（调用方须逐个 CloseByShare）。
func (d *DB) RevokeTempSharesByGrant(ctx context.Context, grantID, reason string, now int64) ([]string, error) {
	var ids []string
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM temp_shares
			WHERE forward_grant_id=? AND revoked=0`, grantID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `UPDATE temp_shares
				SET revoked=1, revoked_at=?, revoked_by='system', revoked_reason=?
				WHERE id=? AND revoked=0`, now, reason, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE temp_sessions
				SET revoked=1, revoked_at=? WHERE share_id=? AND revoked=0`, now, id); err != nil {
				return err
			}
		}
		return nil
	})
	return ids, err
}

// RevokeGrantCascade 撤销 grant 并在同一事务内对 svc:forward 做 temp_shares/
// temp_sessions 级联；返回被撤的 share id（调用方逐个 CloseByShare）。
func (d *DB) RevokeGrantCascade(ctx context.Context, id, issuedBy string, now int64) (revoked, found bool, shareIDs []string, err error) {
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var perm, resource string
		e := tx.QueryRowContext(ctx, `SELECT perm, resource FROM grants WHERE id=?`, id).Scan(&perm, &resource)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		found = true
		res, e := tx.ExecContext(ctx, `UPDATE grants
			SET revoked=1, revoked_reason=COALESCE(revoked_reason,'owner_revoke'), revoked_at=?
			WHERE id=? AND issued_by=? AND revoked=0`, now, id, issuedBy)
		if e != nil {
			return e
		}
		n, e := res.RowsAffected()
		if e != nil {
			return e
		}
		revoked = n == 1
		if !revoked || perm != "svc:forward" {
			return nil
		}
		rows, e := tx.QueryContext(ctx, `SELECT id FROM temp_shares
			WHERE forward_grant_id=? AND revoked=0`, id)
		if e != nil {
			return e
		}
		for rows.Next() {
			var sid string
			if e := rows.Scan(&sid); e != nil {
				_ = rows.Close()
				return e
			}
			shareIDs = append(shareIDs, sid)
		}
		if e := rows.Close(); e != nil {
			return e
		}
		if e := rows.Err(); e != nil {
			return e
		}
		for _, sid := range shareIDs {
			if _, e := tx.ExecContext(ctx, `UPDATE temp_shares
				SET revoked=1, revoked_at=?, revoked_by='system', revoked_reason='forward_grant_revoked'
				WHERE id=? AND revoked=0`, now, sid); e != nil {
				return e
			}
			if _, e := tx.ExecContext(ctx, `UPDATE temp_sessions
				SET revoked=1, revoked_at=? WHERE share_id=? AND revoked=0`, now, sid); e != nil {
				return e
			}
		}
		return nil
	})
	return revoked, found, shareIDs, err
}

// RevokeTempSharesForUser 停用用户时级联撤销其作为 issuer 或服务属主的全部
// 活跃临时分享；返回 share id 列表供调用方 CloseByShare。
func (d *DB) RevokeTempSharesForUser(ctx context.Context, uid, reason string, now int64) ([]string, error) {
	var ids []string
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM temp_shares
			WHERE revoked=0 AND (issuer_user_id=? OR service_owner_user_id=?)`, uid, uid)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `UPDATE temp_shares
				SET revoked=1, revoked_at=?, revoked_by='admin', revoked_reason=?
				WHERE id=? AND revoked=0`, now, reason, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE temp_sessions
				SET revoked=1, revoked_at=? WHERE share_id=? AND revoked=0`, now, id); err != nil {
				return err
			}
		}
		return nil
	})
	return ids, err
}

// RevokeTempSharesForConv 群解散时级联撤销引用该群 svc:forward 授权的临时分享。
func (d *DB) RevokeTempSharesForConv(ctx context.Context, convID, reason string, now int64) ([]string, error) {
	var ids []string
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT ts.id FROM temp_shares ts
			JOIN grants g ON g.id=ts.forward_grant_id
			WHERE ts.revoked=0 AND g.principal=? AND g.perm='svc:forward'`,
			"conv:"+convID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `UPDATE temp_shares
				SET revoked=1, revoked_at=?, revoked_by='system', revoked_reason=?
				WHERE id=? AND revoked=0`, now, reason, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE temp_sessions
				SET revoked=1, revoked_at=? WHERE share_id=? AND revoked=0`, now, id); err != nil {
				return err
			}
		}
		return nil
	})
	return ids, err
}

// RevokeTempSharesForConvMember 成员被踢或退群时级联撤销其通过该群 svc:forward
// 授权签发的全部活跃临时分享与会话,返回被撤销 share id 列表。
func (d *DB) RevokeTempSharesForConvMember(ctx context.Context, convID, userID, reason string, now int64) ([]string, error) {
	uid := strings.TrimPrefix(strings.TrimSpace(userID), "user:")
	if convID == "" || uid == "" {
		return nil, nil
	}
	var ids []string
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT ts.id FROM temp_shares ts
			JOIN grants g ON g.id=ts.forward_grant_id
			WHERE ts.revoked=0 AND ts.issuer_user_id=? AND g.principal=? AND g.perm='svc:forward'`,
			uid, "conv:"+convID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := tx.ExecContext(ctx, `UPDATE temp_shares
				SET revoked=1, revoked_at=?, revoked_by='system', revoked_reason=?
				WHERE id=? AND revoked=0`, now, reason, id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE temp_sessions
				SET revoked=1, revoked_at=? WHERE share_id=? AND revoked=0`, now, id); err != nil {
				return err
			}
		}
		return nil
	})
	return ids, err
}

// FindForwardGrant 查找用户当前可用的 svc:forward 授权 id（直接 user 行或
// 其所在 conv 行；最新到期的优先）；没有返回 ok=false。
func (d *DB) FindForwardGrant(ctx context.Context, uid, serviceID string, now int64) (string, bool, error) {
	resource := "svc:" + strings.TrimPrefix(serviceID, "svc:")
	pr, err := parseUserPrincipalLoose(uid)
	if err != nil {
		return "", false, nil
	}
	var id string
	err = d.QueryRow(ctx, `SELECT g.id FROM grants g
		WHERE g.resource=? AND g.perm='svc:forward' AND g.revoked=0 AND (g.kind='acl' OR g.exp>?)
		  AND (g.principal IN (?,?)
		       OR (g.principal LIKE 'conv:%' AND EXISTS (
		            SELECT 1 FROM conversation_members m
		            WHERE m.conv_id=substr(g.principal,6) AND m.user_id=?)))
		ORDER BY g.exp DESC LIMIT 1`, resource, now, uid, "user:"+pr, uid).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return id, true, nil
}

func parseUserPrincipalLoose(s string) (string, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "user:")
	if s == "" {
		return "", errors.New("empty user")
	}
	return s, nil
}

// TempForwardGrantStillValid 校验某 temp_share 记录的 svc:forward grant 仍有效：
// 未撤/未过期、资源匹配，且 conv 型时 issuer 仍是成员。
func (d *DB) TempForwardGrantStillValid(ctx context.Context, grantID, issuer, serviceID string, now int64) (bool, error) {
	if grantID == "" {
		return false, nil
	}
	resource := "svc:" + strings.TrimPrefix(serviceID, "svc:")
	uid, err := parseUserPrincipalLoose(issuer)
	if err != nil {
		return false, nil
	}
	var principal, kind string
	var exp int64
	err = d.QueryRow(ctx, `SELECT principal, kind, exp FROM grants
		WHERE id=? AND resource=? AND perm='svc:forward' AND revoked=0`, grantID, resource).
		Scan(&principal, &kind, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if kind != "acl" && exp <= now {
		return false, nil
	}
	if strings.HasPrefix(principal, "conv:") {
		convID := strings.TrimPrefix(principal, "conv:")
		var one int
		err = d.QueryRow(ctx, `SELECT 1 FROM conversation_members WHERE conv_id=? AND user_id=?`,
			convID, uid).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return true, nil
	}
	// 直授行：主体须等于 issuer（user:<uid> 或历史裸 uid）。
	return principal == issuer || principal == "user:"+uid || principal == uid, nil
}
