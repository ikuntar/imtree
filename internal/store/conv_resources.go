// conv_resources.go:会话「资源」聚合(2026-11-15 三层模型 P1-3/P1-4 数据面)。
//
// 会话里可见的资源有两类来源,这里一次查全:
//   - 绑定:services.bind_conv / shares.bind_conv 直接指向该会话(旧的单会话语义);
//   - 授权:grants 里 principal='conv:<id>' 的策略行(acl 不过期,token 按 exp)。
//
// 只做数据聚合,鉴权(成员资格/是否解散/是否属主)在 HTTP 层判定。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ConvServiceRow 会话资源里的服务行(只读展示所需字段)。
type ConvServiceRow struct {
	ID         string `json:"service_id"`
	NodeID     string `json:"node_id"`
	Name       string `json:"name"`
	Proto      string `json:"proto"`
	DirectHint string `json:"direct_hint"`
	BindConv   string `json:"bind_conv,omitempty"`
	Via        string `json:"via"` // "bind" | "grant:<id>"
}

// ConvResources 会话资源聚合结果。
type ConvResources struct {
	Services []ConvServiceRow `json:"services"`
	Shares   []ShareRow       `json:"shares"`
}

// ListConvResources 列会话可见的服务与共享目录(bind_conv 或 conv: 授权)。
func (d *DB) ListConvResources(ctx context.Context, convID string) (ConvResources, error) {
	var out ConvResources
	now := time.Now().Unix()

	svcRows, err := d.Query(ctx, `SELECT s.id, s.node_id, COALESCE(s.name,''), s.proto,
			s.direct_hint, COALESCE(s.bind_conv,''),
			CASE WHEN COALESCE(s.bind_conv,'')=? THEN 'bind'
			     ELSE COALESCE((SELECT 'grant:'||g.id FROM grants g
			        WHERE g.revoked=0 AND (g.kind='acl' OR g.exp>?)
			          AND g.principal='conv:'||? AND g.perm='svc:connect'
			          AND g.resource IN ('svc:'||s.id, s.id)
			        ORDER BY g.issued_at DESC, g.id DESC LIMIT 1), '') END
		FROM services s
		WHERE s.removed_at IS NULL
		  AND (COALESCE(s.bind_conv,'')=?
		       OR EXISTS (SELECT 1 FROM grants g
		            WHERE g.revoked=0 AND (g.kind='acl' OR g.exp>?)
		              AND g.principal='conv:'||? AND g.perm='svc:connect'
		              AND g.resource IN ('svc:'||s.id, s.id)))
		ORDER BY s.id ASC`, convID, now, convID, convID, now, convID)
	if err != nil {
		return out, fmt.Errorf("store: 列会话服务: %w", err)
	}
	for svcRows.Next() {
		var r ConvServiceRow
		if err := svcRows.Scan(&r.ID, &r.NodeID, &r.Name, &r.Proto, &r.DirectHint, &r.BindConv, &r.Via); err != nil {
			svcRows.Close()
			return out, err
		}
		out.Services = append(out.Services, r)
	}
	if err := svcRows.Err(); err != nil {
		svcRows.Close()
		return out, err
	}
	svcRows.Close()

	shareRows, err := d.Query(ctx, `SELECT s.id, COALESCE(s.node_id,''), COALESCE(n.name,''), s.name,
			COALESCE(s.path,''), s.mode, COALESCE(s.bind_conv,''),
			CASE WHEN COALESCE(n.tunnel_status,'')=? THEN 1 ELSE 0 END,
			CASE WHEN COALESCE(s.bind_conv,'')=? THEN 'bind_conv' ELSE 'grant' END,
			CASE WHEN COALESCE(s.bind_conv,'')=? THEN 'conv:'||s.bind_conv
			     ELSE COALESCE((SELECT 'grant:'||g.id FROM grants g
			        WHERE g.revoked=0 AND (g.kind='acl' OR g.exp>?)
			          AND g.principal='conv:'||? AND g.perm IN ('dav:mount','file:read')
			          AND g.resource IN ('share:'||s.id, s.id)
			        ORDER BY g.issued_at DESC, g.id DESC LIMIT 1), '') END
		FROM shares s LEFT JOIN nodes n ON n.id=s.node_id
		WHERE s.mode='dir'
		  AND (COALESCE(s.bind_conv,'')=?
		       OR EXISTS (SELECT 1 FROM grants g
		            WHERE g.revoked=0 AND (g.kind='acl' OR g.exp>?)
		              AND g.principal='conv:'||? AND g.perm IN ('dav:mount','file:read')
		              AND g.resource IN ('share:'||s.id, s.id)))
		ORDER BY s.name ASC, s.id ASC`, NodeStatusUp, convID, convID, now, convID, convID, now, convID)
	if err != nil {
		return out, fmt.Errorf("store: 列会话目录: %w", err)
	}
	defer shareRows.Close()
	for shareRows.Next() {
		var r ShareRow
		var online int
		if err := shareRows.Scan(&r.ID, &r.NodeID, &r.NodeName, &r.Name, &r.Path, &r.Mode,
			&r.BindConv, &online, &r.VisibleReason, &r.Via); err != nil {
			return out, err
		}
		r.Online = online != 0
		out.Shares = append(out.Shares, r)
	}
	return out, shareRows.Err()
}

// BindShare 把共享目录挂到会话(bind_conv),clear=true 表示解绑。
// 返回 found=目录是否存在、badConv=目标会话不存在或已解散(仅绑定方向检查)。
// 属主/管理员判定在调用方完成(先取 ShareOwner)。
func (d *DB) BindShare(ctx context.Context, shareID, convID string, clear bool) (found, badConv bool, err error) {
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var one int
		e := tx.QueryRowContext(ctx, `SELECT 1 FROM shares WHERE id=?`, shareID).Scan(&one)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		found = true
		if clear {
			_, e := tx.ExecContext(ctx, `UPDATE shares SET bind_conv=NULL, public=0 WHERE id=?`, shareID)
			return e
		}
		var dis sql.NullInt64
		e = tx.QueryRowContext(ctx, `SELECT dissolved_at FROM conversations WHERE id=?`, convID).Scan(&dis)
		if errors.Is(e, sql.ErrNoRows) || (e == nil && dis.Valid) {
			badConv = true
			return nil
		}
		if e != nil {
			return e
		}
		_, e = tx.ExecContext(ctx, `UPDATE shares SET bind_conv=?, public=0 WHERE id=?`, convID, shareID)
		return e
	})
	if err != nil {
		return false, false, fmt.Errorf("store: 绑定共享目录: %w", err)
	}
	return found, badConv, nil
}
