// grants.go:服务共享授权写路径与判定(grants 表,DDL 见 db/schema.sql)。
// 授权模型拍板1:服务属主永远可连自己的服务;非属主需显式授权(本文件)。
// principal/资源格式与 DDL 注释一致(principal='user:<id>'/'agent:<id>',
// resource='svc:<service_id>');判定侧接受裸 uid 并自动补 user: 前缀双候选。
package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// GrantRow grants 表行(API 列表/回读)。
type GrantRow struct {
	ID        string `json:"id"`
	Principal string `json:"principal"`
	Resource  string `json:"resource"`
	Perm      string `json:"perm"`
	Exp       int64  `json:"exp"`
	JTI       string `json:"jti"`
	Revoked   bool   `json:"revoked"`
}

// grantPerms grants.perm 白名单(与 DDL CHECK 一致)。
var grantPerms = map[string]bool{
	"svc:connect": true, "msg:send": true,
	"file:read": true, "file:write": true, "dav:mount": true,
}

// principalCandidates 判定候选:裸身份与规范 user: 前缀各一(调用方两种形态都可能出现)。
func principalCandidates(p string) (string, string) {
	norm := "user:" + strings.TrimPrefix(p, "user:")
	return p, norm
}

// InsertGrant 写授权(exp=过期 unix 秒;jti 撤销键;issuedBy 可空)。
// perm 不在白名单直接拒(与 DDL CHECK 双保险)。
func (d *DB) InsertGrant(ctx context.Context, id, principal, resource, perm, jti, issuedBy string, exp int64) error {
	if !grantPerms[perm] {
		return errors.New("store: grant perm 不在白名单: " + perm)
	}
	if principal == "" || resource == "" || id == "" {
		return errors.New("store: grant 主键/主体/资源不能为空")
	}
	return d.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO grants
			(id,principal,resource,perm,exp,jti,issued_by,issued_at,revoked)
			VALUES (?,?,?,?,?,?,?,strftime('%s','now'),0)`,
			id, principal, resource, perm, exp, jti, issuedBy)
		return err
	})
}

// RevokeGrant 撤销(仅签发者 issued_by 可撤,条件下沉 SQL;幂等:已撤/不存在/
// 非签发者回 false)。
func (d *DB) RevokeGrant(ctx context.Context, id, issuedBy string) (bool, error) {
	var done bool
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE grants SET revoked=1, revoked_at=strftime('%s','now')
			 WHERE id=? AND issued_by=? AND revoked=0`, id, issuedBy)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		done = n == 1
		return err
	})
	return done, err
}

// ListGrantsByPrincipal 列某主体的授权(含已撤,供 UI 展示)。
func (d *DB) ListGrantsByPrincipal(ctx context.Context, principal string) ([]GrantRow, error) {
	p, norm := principalCandidates(principal)
	rows, err := d.Query(ctx, `SELECT id,principal,resource,perm,exp,jti,revoked
		FROM grants WHERE principal IN (?,?) ORDER BY exp DESC`, p, norm)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanGrantRows(rows)
}

// ListGrantsByResource 列某资源上的授权(属主管理面)。
func (d *DB) ListGrantsByResource(ctx context.Context, resource string) ([]GrantRow, error) {
	rows, err := d.Query(ctx, `SELECT id,principal,resource,perm,exp,jti,revoked
		FROM grants WHERE resource=? ORDER BY exp DESC`, resource)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanGrantRows(rows)
}

func scanGrantRows(rows *sql.Rows) ([]GrantRow, error) {
	var out []GrantRow
	for rows.Next() {
		var g GrantRow
		var rev int
		if err := rows.Scan(&g.ID, &g.Principal, &g.Resource, &g.Perm, &g.Exp, &g.JTI, &rev); err != nil {
			return nil, err
		}
		g.Revoked = rev != 0
		out = append(out, g)
	}
	return out, rows.Err()
}

// CheckGrant 判定:未撤销且未过期的授权存在即 true(principal 裸/前缀双候选)。
func (d *DB) CheckGrant(ctx context.Context, principal, resource, perm string, now int64) (bool, error) {
	p, norm := principalCandidates(principal)
	var one int
	err := d.QueryRow(ctx, `SELECT 1 FROM grants
		WHERE principal IN (?,?) AND resource=? AND perm=? AND revoked=0 AND exp>?
		LIMIT 1`, p, norm, resource, perm, now).Scan(&one)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	default:
		return false, err
	}
}
