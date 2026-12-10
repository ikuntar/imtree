// service_acl.go:GET /v1/services 的服务可达性数据面(只读;不改动既有表结构)。
//
// 三份原料(全部参数化查询,不做鉴权裁决——裁决在 adminapi 层):
//  1. ListActiveServices:services 活行(removed_at IS NULL)+ 节点在线位 +
//     bind_conv 是否属于我(conv_share 来源的判定原料);
//  2. ListUserServiceGrants:我生效中的 svc:connect 授权(user:/conv: 两形态,
//     revoked=0 且 exp>now);
//  3. ListShareACLForUser:按会话 ACL(或 share 级 file:read/dav:mount 授权)
//     对我开放的共享目录(share_acl 来源的判定原料)。
//
// services 表没有 per-service 的 LAN 地址列(schema.sql 申报区 A12),故 LAN
// 提示只从服务注册表活表取(adminapi 侧合并),本文件不返回假地址。
package store

import (
	"context"
	"fmt"
)

// ServiceACLRow 一条活跃服务行(services 活表 + 节点在线位 + bind_conv 成员判定)。
type ServiceACLRow struct {
	ID       string
	NodeID   string
	Name     string
	Proto    string
	BindConv string // 空=未绑定会话
	// BindConvMine=bind_conv 非空且我是该会话成员(conv_share 来源成立)。
	BindConvMine bool
	DirectHint   string // DB 声明值:auto|lan|relay(仍有 LAN 候选地址才对外报 lan)
	NodeOnline   bool   // nodes.tunnel_status='up'
	// RegisteredBy 注册者 user_id(裸 uid;空=未知)。作为属主判定在注册表无条目
	// 时的回退证据(节点离线后活表条目消失,DB 仍记得谁注册的)。
	RegisteredBy string
}

// ShareACLRow 一条按 ACL 对我开放的共享目录(share_acl 来源原料)。
type ShareACLRow struct {
	ID       string
	NodeID   string
	Name     string
	BindConv string
}

const activeServiceSelect = `SELECT s.id, s.node_id, COALESCE(s.name,''), s.proto,
		COALESCE(s.bind_conv,''), s.direct_hint, COALESCE(s.registered_by,''),
		CASE WHEN COALESCE(n.tunnel_status,'')=? THEN 1 ELSE 0 END,
		CASE WHEN COALESCE(s.bind_conv,'')<>'' AND EXISTS (
			SELECT 1 FROM conversation_members m
			 WHERE m.conv_id=s.bind_conv AND m.user_id=?) THEN 1 ELSE 0 END
	FROM services s LEFT JOIN nodes n ON n.id=s.node_id
	WHERE s.removed_at IS NULL
	ORDER BY s.node_id ASC, s.id ASC`

// ListActiveServices 列全部活跃服务行并就地判定「bind_conv 是否我的会话」。
// 只按 userID 求成员资格,不按用户过滤服务行——是否可见由调用方按来源优先级裁决。
func (d *DB) ListActiveServices(ctx context.Context, userID string) ([]ServiceACLRow, error) {
	rows, err := d.Query(ctx, activeServiceSelect, NodeStatusUp, userID)
	if err != nil {
		return nil, fmt.Errorf("store: 列活跃服务: %w", err)
	}
	defer rows.Close()
	var out []ServiceACLRow
	for rows.Next() {
		var r ServiceACLRow
		var online, mine int
		if err := rows.Scan(&r.ID, &r.NodeID, &r.Name, &r.Proto, &r.BindConv,
			&r.DirectHint, &r.RegisteredBy, &online, &mine); err != nil {
			return nil, err
		}
		r.NodeOnline = online != 0
		r.BindConvMine = mine != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

const userServiceGrantSelect = `SELECT g.id, g.principal, g.resource, g.perm, g.exp,
		g.jti, g.revoked, COALESCE(g.cnf_pubkey,'')
	FROM grants g
	WHERE g.perm='svc:connect' AND g.revoked=0 AND (g.kind='acl' OR g.exp>?)
	  AND (g.principal IN (?,?) OR (g.principal LIKE 'conv:%' AND EXISTS (
			SELECT 1 FROM conversation_members m
			 WHERE m.user_id=? AND g.principal='conv:'||m.conv_id)))
	ORDER BY g.exp DESC, g.id ASC`

// ListUserServiceGrants 列我生效中的服务连接授权:user:<我> 直授 ∪ conv:<我会话> 型
// (成员资格在判定时动态求值,与 store.CheckGrant 口径一致)。cnf 设备绑定不在本面
// 过滤(清单只回答「有没有授权」,首用绑定校验仍由 STREAM_OPEN 路径把关)。
func (d *DB) ListUserServiceGrants(ctx context.Context, userID string, now int64) ([]GrantRow, error) {
	rows, err := d.Query(ctx, userServiceGrantSelect, now, "user:"+userID, userID, userID)
	if err != nil {
		return nil, fmt.Errorf("store: 列我的服务授权: %w", err)
	}
	defer rows.Close()
	var out []GrantRow
	for rows.Next() {
		var r GrantRow
		var revoked int
		if err := rows.Scan(&r.ID, &r.Principal, &r.Resource, &r.Perm, &r.Exp,
			&r.JTI, &revoked, &r.CnfPubkey); err != nil {
			return nil, err
		}
		r.Revoked = revoked != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListShareACLForUser 列按 ACL 对我开放的共享目录(mode='dir'):
//   - 属主(owner_id=我)始终可见(解绑/解散后仍能在自己的列表里找到);
//   - 从未挂载(bind_conv 空且 public=1)= 对全体登录用户开放;
//   - bind_conv 非空 = 仅该会话成员;
//   - share 级授权(resource='share:<id>' 或裸 <id>)perm=file:read|dav:mount,
//     未撤销未过期,principal=user:<我> 或 conv:<我会话>。
//
// public=0(挂载过又解绑/会话解散)且无绑定/授权的行**不**对非属主开放——
// 否则「解绑」会静默变成「公开」,与 grants_migrate 的 public 语义相反。
//
// 与 ListSharesForUser 的差异:多认 share 级授权,供 /v1/services 的 share_acl 来源。
func (d *DB) ListShareACLForUser(ctx context.Context, userID string, now int64) ([]ShareACLRow, error) {
	rows, err := d.Query(ctx, `SELECT s.id, COALESCE(s.node_id,''), s.name, COALESCE(s.bind_conv,'')
		FROM shares s
		WHERE s.mode='dir' AND s.node_id IS NOT NULL
		  AND (s.owner_id=?
		    OR (COALESCE(s.bind_conv,'')='' AND s.public=1)
		    OR EXISTS (SELECT 1 FROM conversation_members m
				WHERE m.conv_id=s.bind_conv AND m.user_id=?)
		    OR EXISTS (SELECT 1 FROM grants g
				WHERE g.perm IN ('file:read','dav:mount') AND g.revoked=0 AND (g.kind='acl' OR g.exp>?)
				  AND (g.resource='share:'||s.id OR g.resource=s.id)
				  AND (g.principal IN (?,?) OR (g.principal LIKE 'conv:%' AND EXISTS (
						SELECT 1 FROM conversation_members m2
						 WHERE m2.user_id=? AND g.principal='conv:'||m2.conv_id)))))
		ORDER BY s.id ASC`, userID, userID, now, "user:"+userID, userID, userID)
	if err != nil {
		return nil, fmt.Errorf("store: 列 ACL 可挂载共享: %w", err)
	}
	defer rows.Close()
	var out []ShareACLRow
	for rows.Next() {
		var r ShareACLRow
		if err := rows.Scan(&r.ID, &r.NodeID, &r.Name, &r.BindConv); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
