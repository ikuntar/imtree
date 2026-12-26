// 群组成员管理(§群成员管理,DESIGN §7 conversation_members)。加人/踢人/退出
// 全部走单写事务(条件 UPDATE/DELETE + RowsAffected);群上限 50 为应用层校验
// (schema 头约定 7:业务数值上限 DDL 不背)。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// MaxGroupMembers 群成员数上限(DESIGN §8「群 ≤50 人」)。与 frame.MaxGroupMembers
// 同值,两包各自独立声明以解耦(store 不依赖 frame)。
const MaxGroupMembers = 50

// ErrGroupFull 群成员数超上限(api 层映射 ERR_QUOTA_EXCEEDED,§7)。
var ErrGroupFull = errors.New("store: 群成员数超上限")

// ConvType 会话类型(p2p|grp);会话不存在 → ErrNotFound。
func (d *DB) ConvType(ctx context.Context, convID string) (string, error) {
	var t string
	e := d.QueryRow(ctx, `SELECT type FROM conversations WHERE id=?`, convID).Scan(&t)
	if errors.Is(e, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if e != nil {
		return "", fmt.Errorf("store: 读会话类型: %w", e)
	}
	return t, nil
}

// MemberRole 成员角色(owner/admin/member);非成员 → ""(空串,nil 错误)。
func (d *DB) MemberRole(ctx context.Context, convID, userID string) (string, error) {
	var role string
	e := d.QueryRow(ctx,
		`SELECT role FROM conversation_members WHERE conv_id=? AND user_id=?`,
		convID, userID).Scan(&role)
	if errors.Is(e, sql.ErrNoRows) {
		return "", nil
	}
	if e != nil {
		return "", fmt.Errorf("store: 读成员角色: %w", e)
	}
	return role, nil
}

// MemberCount 会话当前成员数(群上限判定)。
func (d *DB) MemberCount(ctx context.Context, convID string) (int, error) {
	var n int
	e := d.QueryRow(ctx, `SELECT COUNT(*) FROM conversation_members WHERE conv_id=?`, convID).Scan(&n)
	if e != nil {
		return 0, fmt.Errorf("store: 成员计数: %w", e)
	}
	return n, nil
}

// ErrUnknownMember 待加入的 user_id 不存在或长度非法(客户端输入错误 → 4xx,
// 不是 500)。W4:此前靠 FK 报错兜底,非法输入被当成服务端内部错误。
var ErrUnknownMember = errors.New("store: 待加入成员不存在或 id 非法")

// AddMembers 加人(单事务):逐个 INSERT OR 已在群中跳过;累计超过 MaxGroupMembers
// → ErrGroupFull 回滚。会话不存在 → ErrNotFound。newCount 为实际新增数。
func (d *DB) AddMembers(ctx context.Context, convID string, userIDs []string, now int64) (newCount int, err error) {
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var seq int64
		if e := tx.QueryRow(`SELECT seq FROM conversations WHERE id=?`, convID).Scan(&seq); e != nil {
			if errors.Is(e, sql.ErrNoRows) {
				return ErrNotFound
			}
			return fmt.Errorf("store: 加人探测会话: %w", e)
		}
		var cur int
		if e := tx.QueryRow(`SELECT COUNT(*) FROM conversation_members WHERE conv_id=?`, convID).Scan(&cur); e != nil {
			return fmt.Errorf("store: 加人计数: %w", e)
		}
		for _, uid := range userIDs {
			if uid == "" {
				continue
			}
			// W4:先校验 id 形态与存在性,别让 FK 报错变成 ERR_INTERNAL。
			if len(uid) > 64 || strings.ContainsAny(uid, " \t\r\n") {
				return ErrUnknownMember
			}
			var exists int
			if e := tx.QueryRow(`SELECT 1 FROM users WHERE id=?`, uid).Scan(&exists); e != nil {
				if errors.Is(e, sql.ErrNoRows) {
					return ErrUnknownMember
				}
				return fmt.Errorf("store: 加人探测用户: %w", e)
			}
			var one int
			e := tx.QueryRow(`SELECT 1 FROM conversation_members WHERE conv_id=? AND user_id=?`,
				convID, uid).Scan(&one)
			switch {
			case e == nil:
				continue // 已在群中:幂等跳过,不重复计
			case !errors.Is(e, sql.ErrNoRows):
				return fmt.Errorf("store: 加人探测成员: %w", e)
			}
			if cur+newCount+1 > MaxGroupMembers {
				return ErrGroupFull
			}
			if _, e := tx.Exec(
				`INSERT INTO conversation_members (conv_id, user_id, role, last_read_seq, joined_at)
				 VALUES (?, ?, 'member', 0, ?)`, convID, uid, now); e != nil {
				return fmt.Errorf("store: 加人插入: %w", e)
			}
			newCount++
		}
		if newCount > 0 {
			if _, e := tx.Exec(`UPDATE conversations SET rev=rev+1 WHERE id=?`, convID); e != nil {
				return fmt.Errorf("store: 加人后 bump rev: %w", e)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return newCount, nil
}

// RemoveMember 踢人(条件 DELETE + RowsAffected;非成员 → ErrNotFound)。
func (d *DB) RemoveMember(ctx context.Context, convID, userID string) error {
	return d.deleteMember(ctx, convID, userID, "踢人")
}

// LeaveConv 退出(任何成员可退出=删除本人成员行);非成员 → ErrNotFound。
func (d *DB) LeaveConv(ctx context.Context, convID, userID string) error {
	return d.deleteMember(ctx, convID, userID, "退出")
}

// deleteMember 成员行删除的统一实现(踢出/退出后成员行删除即可)。
func (d *DB) deleteMember(ctx context.Context, convID, userID, action string) error {
	return d.InTx(ctx, func(tx *sql.Tx) error {
		res, e := tx.Exec(`DELETE FROM conversation_members WHERE conv_id=? AND user_id=?`,
			convID, userID)
		if e != nil {
			return fmt.Errorf("store: %s删除: %w", action, e)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		// 成员变动也是会话可见变更(成员数组/members_read 都变了)→ bump rev。
		if _, e := tx.Exec(`UPDATE conversations SET rev=rev+1 WHERE id=?`, convID); e != nil {
			return fmt.Errorf("store: %s后 bump rev: %w", action, e)
		}
		return nil
	})
}

// SetMemberRole 群主设置/取消群管理员(admin|member),单事务校验并 bump rev。
// 返回 status: "ok" | "not_found" | "frozen" | "not_grp" | "not_owner" | "bad_role" | "self" | "target_missing"。
func (d *DB) SetMemberRole(ctx context.Context, convID, actorID, targetID, newRole string) (string, error) {
	if newRole != "admin" && newRole != "member" {
		return "bad_role", nil
	}
	if actorID == targetID {
		return "self", nil
	}
	status := "ok"
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		var (
			typ         string
			frozen      int
			dissolvedAt sql.NullInt64
		)
		e := tx.QueryRow(`SELECT type, frozen, dissolved_at FROM conversations WHERE id=?`, convID).
			Scan(&typ, &frozen, &dissolvedAt)
		if errors.Is(e, sql.ErrNoRows) || (e == nil && dissolvedAt.Valid) {
			status = "not_found"
			return nil
		}
		if e != nil {
			return e
		}
		var actorRole string
		e = tx.QueryRow(`SELECT role FROM conversation_members WHERE conv_id=? AND user_id=?`, convID, actorID).
			Scan(&actorRole)
		if errors.Is(e, sql.ErrNoRows) {
			status = "not_found"
			return nil
		}
		if e != nil {
			return e
		}
		if typ != "grp" {
			status = "not_grp"
			return nil
		}
		if frozen == 1 {
			status = "frozen"
			return nil
		}
		if actorRole != "owner" {
			status = "not_owner"
			return nil
		}
		res, e := tx.Exec(`UPDATE conversation_members SET role=? WHERE conv_id=? AND user_id=? AND role<>'owner'`,
			newRole, convID, targetID)
		if e != nil {
			return e
		}
		if n, _ := res.RowsAffected(); n == 0 {
			status = "target_missing"
			return nil
		}
		if _, e := tx.Exec(`UPDATE conversations SET rev=rev+1 WHERE id=?`, convID); e != nil {
			return e
		}
		return nil
	})
	return status, err
}

// TransferOwnership 群主转让群主给另一位群成员,单事务原群主降为 member、目标升为 owner 并 bump rev。
// 返回 status: "ok" | "not_found" | "frozen" | "not_grp" | "not_owner" | "self" | "target_missing"。
func (d *DB) TransferOwnership(ctx context.Context, convID, currentOwnerID, targetID string) (string, error) {
	if currentOwnerID == targetID {
		return "self", nil
	}
	status := "ok"
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		var (
			typ         string
			frozen      int
			dissolvedAt sql.NullInt64
		)
		e := tx.QueryRow(`SELECT type, frozen, dissolved_at FROM conversations WHERE id=?`, convID).
			Scan(&typ, &frozen, &dissolvedAt)
		if errors.Is(e, sql.ErrNoRows) || (e == nil && dissolvedAt.Valid) {
			status = "not_found"
			return nil
		}
		if e != nil {
			return e
		}
		var actorRole string
		e = tx.QueryRow(`SELECT role FROM conversation_members WHERE conv_id=? AND user_id=?`, convID, currentOwnerID).
			Scan(&actorRole)
		if errors.Is(e, sql.ErrNoRows) {
			status = "not_found"
			return nil
		}
		if e != nil {
			return e
		}
		if typ != "grp" {
			status = "not_grp"
			return nil
		}
		if frozen == 1 {
			status = "frozen"
			return nil
		}
		if actorRole != "owner" {
			status = "not_owner"
			return nil
		}
		var targetRole string
		e = tx.QueryRow(`SELECT role FROM conversation_members WHERE conv_id=? AND user_id=?`, convID, targetID).
			Scan(&targetRole)
		if errors.Is(e, sql.ErrNoRows) {
			status = "target_missing"
			return nil
		}
		if e != nil {
			return e
		}
		if _, e := tx.Exec(`UPDATE conversation_members SET role='member' WHERE conv_id=? AND user_id=?`,
			convID, currentOwnerID); e != nil {
			return e
		}
		if _, e := tx.Exec(`UPDATE conversation_members SET role='owner' WHERE conv_id=? AND user_id=?`,
			convID, targetID); e != nil {
			return e
		}
		if _, e := tx.Exec(`UPDATE conversations SET rev=rev+1 WHERE id=?`, convID); e != nil {
			return e
		}
		return nil
	})
	return status, err
}

// MemberIDs 会话全部成员裸 user_id 数组(PULL_RESP.members;与适配器层加
// "user:" 前缀的广播集区分——此处返回库内裸 id)。
func (d *DB) MemberIDs(ctx context.Context, convID string) ([]string, error) {
	rows, err := d.Query(ctx, `SELECT user_id FROM conversation_members WHERE conv_id=?`, convID)
	if err != nil {
		return nil, fmt.Errorf("store: 查成员 id: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
