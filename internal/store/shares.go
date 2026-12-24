// shares.go:节点/共享目录两表的消费面(nodes、shares;DDL 见 db/schema.sql)。
//
// 消费路径(本文件只做持久化,不做鉴权裁决):
//  1. 节点 SVC_REG 注册 → UpsertNode(nodes.tunnel_status='up');
//     节点会话断连清理 → SetNodeOffline(tunnel_status='down')。
//  2. SVC_REG 载荷可选 shares 数组 → UpsertNodeShares(全量覆盖式,upsert 逐行);
//     挂载发现 → ListSharesForUser(bind_conv 为空或请求者是其会话成员);
//     ACL=会话 → ShareByService(STREAM_OPEN 授权放行第三条的取数面)。
//
// 与设计稿的偏差申报:DDL 的 nodes.tunnel_status 白名单是 ('up','down')
// (CHECK 约束),任务书的 'online'/'offline' 落库会被 CHECK 拒绝 ——
// 落库统一用 up/down,对外 JSON 的 online 布尔由 ShareRow.Online 表达。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// nodes.tunnel_status 白名单(与 db/schema.sql CHECK 一致)。
const (
	NodeStatusUp   = "up"
	NodeStatusDown = "down"
)

// NodeRow nodes 表行(观测/测试用)。
type NodeRow struct {
	ID           string
	Name         string
	Addr         string
	TunnelStatus string
}

// ShareRow shares 表行(mode='dir' 的共享目录;挂载发现与 ACL 判定共用)。
// Online 由 nodes.tunnel_status='up' 派生(查询时计算,不落列)。
type ShareRow struct {
	ID       string `json:"id"`
	NodeID   string `json:"node_id"`
	NodeName string `json:"node,omitempty"`
	Name     string `json:"name"`
	Path     string `json:"path"`
	Mode     string `json:"mode"`
	BindConv string `json:"bind_conv,omitempty"`
	Online   bool   `json:"online"`
	// Via 可见来源:""(公共)| "conv:<id>"(绑定会话)| "grant:<id>"(显式授权)。
	Via string `json:"via"`
	// VisibleReason 便于前端直接展示「为什么我能看见」:public|bind_conv|grant。
	VisibleReason string `json:"visible_reason"`
}

// ShareSpec 一次节点注册里声明的共享目录(name/path/bind_conv;来自 SVC_REG)。
type ShareSpec struct {
	Name     string
	Path     string
	BindConv string
}

// ShareID 共享目录的确定性 id:"share:<node_id>:<name>"。
// 确定性 id 让 UPSERT 天然幂等(DDL 未给 (node_id,name) 唯一索引,且不新增 DDL)。
func ShareID(nodeID, name string) string { return "share:" + nodeID + ":" + name }

// UpsertNode 节点注册落库(幂等):id/name/addr 刷新,tunnel_status 置 up。
//
// pubkey 在 DDL 是 NOT NULL,而 SVC_REG 不带证书公钥 → 首次插入写空串占位,
// 冲突更新时不动 pubkey(已由 PKI 侧写入的真实公钥不被覆盖)。
func (d *DB) UpsertNode(ctx context.Context, id, name, addr string) error {
	if id == "" {
		return errors.New("store: node id 不能为空")
	}
	if name == "" {
		name = id // 展示名兜底:节点注册未带 name 时用 id
	}
	now := time.Now().Unix()
	return d.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO nodes
			(id,name,addr,type,tunnel_status,pubkey,last_seen,created_at)
			VALUES (?,?,?,'lan',?,'',?,?)
			ON CONFLICT(id) DO UPDATE SET
				name=CASE WHEN COALESCE(nodes.name,'')='' THEN excluded.name ELSE nodes.name END,
				addr=COALESCE(NULLIF(excluded.addr,''), nodes.addr),
				tunnel_status=?,
				last_seen=excluded.last_seen`,
			id, name, addr, NodeStatusUp, now, now, NodeStatusUp)
		if err != nil {
			return fmt.Errorf("store: 节点注册落库: %w", err)
		}
		return nil
	})
}

// SetNodeOffline 节点会话断连清理:置 tunnel_status='down'(幂等;无行不报错)。
func (d *DB) SetNodeOffline(ctx context.Context, id string) error {
	if id == "" {
		return nil
	}
	now := time.Now().Unix()
	return d.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`UPDATE nodes SET tunnel_status=?, last_seen=? WHERE id=?`,
			NodeStatusDown, now, id); err != nil {
			return fmt.Errorf("store: 节点置离线: %w", err)
		}
		return nil // 无行=节点从未落库,清理语义幂等
	})
}

// UpsertShare 单条共享目录 upsert(mode 恒 'dir'):id 空时用 ShareID 确定性生成。
//
// 全量覆盖式语义:SVC_REG 每次带完整 shares 数组,bind_conv 从有到无意味着
// 节点侧解除了挂载 → 冲突更新把 bind_conv 写成 NULL(而非保留旧会话)。
func (d *DB) UpsertShare(ctx context.Context, id, nodeID, name, path, bindConv string) error {
	if nodeID == "" || name == "" {
		return errors.New("store: share 的 node_id/name 不能为空")
	}
	if id == "" {
		id = ShareID(nodeID, name)
	}
	now := time.Now().Unix()
	return d.InTx(ctx, func(tx *sql.Tx) error {
		var bind any // 空串=未挂载(NULL)
		if bindConv != "" {
			bind = bindConv
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO shares
			(id,node_id,name,path,mode,bind_conv,created_at)
			VALUES (?,?,?,?,'dir',?,?)
			ON CONFLICT(id) DO UPDATE SET
				node_id=excluded.node_id,
				name=excluded.name,
				path=excluded.path,
				mode='dir',
				bind_conv=excluded.bind_conv`,
			id, nodeID, name, path, bind, now)
		if err != nil {
			return fmt.Errorf("store: 共享目录落库: %w", err)
		}
		return nil
	})
}

// UpsertNodeShares 一次节点注册的共享目录批量 upsert(单事务,逐行幂等)。
// 空 name 的行跳过(=节点侧该服务未声明共享,不落行);不删旧行(见最终答复
// 申报:摘除语义未裁决,保守保留,避免误删他人已挂载的共享)。
//
// ownerID 是注册主体("user:<uid>"/裸 uid;"agent:"/空 → NULL),首次插入即
// 落 owner_id,供属主可见性/审计回收;冲突更新用 COALESCE 保留既有属主。
//
// 三层模型写边界:
//   - bind_conv 只在 public=1(节点从未挂载)时随注册刷新;public=0 是控制面
//     已显式绑定/解绑/解散的行,节点注册不得覆盖(否则解绑被注册悄悄挂回);
//   - public 列永不被本函数改写(控制面/迁移独占);
//   - INSERT 的 bind_conv 用子查询校验外键:不存在的会话落 NULL,整批不失败。
func (d *DB) UpsertNodeShares(ctx context.Context, nodeID, ownerID string, specs []ShareSpec) error {
	if nodeID == "" {
		return errors.New("store: 共享目录落库的 node_id 不能为空")
	}
	owner := registeredUser(ownerID)
	now := time.Now().Unix()
	// 全量声明语义:空 specs 也执行,摘掉本节点本次未声明的旧共享目录行
	// (App 用户删光全部共享目录后 /v1/shares 不再残留;2026-12-24)。
	kept := make([]string, 0, len(specs))
	return d.InTx(ctx, func(tx *sql.Tx) error {
		for _, sp := range specs {
			if sp.Name == "" {
				continue
			}
			id := ShareID(nodeID, sp.Name)
			kept = append(kept, id)
			if _, err := tx.ExecContext(ctx, `INSERT INTO shares
				(id,node_id,name,path,mode,bind_conv,owner_id,created_at)
				VALUES (?,?,?,?,'dir',
					CASE WHEN ?='' THEN NULL ELSE (SELECT id FROM conversations WHERE id=?) END,
					?,?)
				ON CONFLICT(id) DO UPDATE SET
					node_id=excluded.node_id,
					name=excluded.name,
					path=excluded.path,
					mode='dir',
					bind_conv=CASE WHEN shares.public=0 THEN shares.bind_conv ELSE excluded.bind_conv END,
					owner_id=COALESCE(shares.owner_id, excluded.owner_id)`,
				id, nodeID, sp.Name, sp.Path,
				sp.BindConv, sp.BindConv, owner, now); err != nil {
				return fmt.Errorf("store: 共享目录批量落库(%s): %w", sp.Name, err)
			}
		}
		q := `DELETE FROM shares WHERE node_id=? AND mode='dir'`
		args := []any{nodeID}
		if len(kept) > 0 {
			q += ` AND id NOT IN (?` + strings.Repeat(",?", len(kept)-1) + `)`
			for _, id := range kept {
				args = append(args, id)
			}
		}
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return fmt.Errorf("store: 摘除节点旧共享目录(%s): %w", nodeID, err)
		}
		return nil
	})
}

const shareSelect = `SELECT s.id, COALESCE(s.node_id,''), COALESCE(n.name,''),
		s.name, COALESCE(s.path,''), s.mode, COALESCE(s.bind_conv,''),
		CASE WHEN COALESCE(n.tunnel_status,'')=? THEN 1 ELSE 0 END
	FROM shares s LEFT JOIN nodes n ON n.id = s.node_id`

func scanShareRows(rows *sql.Rows) ([]ShareRow, error) {
	var out []ShareRow
	for rows.Next() {
		var r ShareRow
		var online int
		if err := rows.Scan(&r.ID, &r.NodeID, &r.NodeName, &r.Name, &r.Path,
			&r.Mode, &r.BindConv, &online); err != nil {
			return nil, err
		}
		r.Online = online != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// ShareOwner 取共享目录属主(授权签发前的归属校验;不存在返回 false)。
func (d *DB) ShareOwner(ctx context.Context, shareID string) (string, bool, error) {
	var owner string
	err := d.QueryRow(ctx, `SELECT COALESCE(owner_id,'') FROM shares WHERE id=?`, shareID).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: 查共享属主: %w", err)
	}
	return owner, true, nil
}

// ListSharesForUser 可挂载共享列表(挂载发现端点数据面):
//   - 只列 mode='dir' 的共享目录(云盘共享 mode='cloud' 不在本面);
//   - bind_conv 为空 = 未挂载(对全体可见);非空 = 仅该会话成员可见(ACL=会话)。
//
// userID 为裸 user_id(adminapi requireUser 已剥 "user:" 前缀)。
//
// 2026-11-15 三层模型:可见性不再只由 bind_conv 决定,显式授权行同样生效
// (一个目录可以同时给个人与多个会话,撤销其中一条不影响其余)。三类来源互斥,
// 依次为 公共(bind_conv 空) > 绑定会话 > 授权行;响应带 via/visible_reason,
// 任一行都能回答「为什么我能看见」。
func (d *DB) ListSharesForUser(ctx context.Context, userID string) ([]ShareRow, error) {
	const grantMatch = `EXISTS (SELECT 1 FROM grants g
		 WHERE g.revoked=0 AND (g.kind='acl' OR g.exp>?)
		   AND g.resource IN ('share:'||s.id, s.id)
		   AND g.perm IN ('dav:mount','file:read')
		   AND (g.principal IN ('user:'||?, ?)
		        OR (g.principal LIKE 'conv:%' AND EXISTS (
		              SELECT 1 FROM conversation_members m2
		              WHERE m2.conv_id=substr(g.principal,6) AND m2.user_id=?))))`
	now := time.Now().Unix()
	q := `SELECT s.id, COALESCE(s.node_id,''), COALESCE(n.name,''), s.name,
			COALESCE(s.path,''), s.mode, COALESCE(s.bind_conv,''),
			CASE WHEN COALESCE(n.tunnel_status,'')=? THEN 1 ELSE 0 END,
			CASE WHEN s.owner_id=? THEN 'owner'
			     WHEN COALESCE(s.bind_conv,'')='' AND s.public=1 THEN 'public'
			     WHEN EXISTS (SELECT 1 FROM conversation_members m
			                  WHERE m.conv_id=s.bind_conv AND m.user_id=?) THEN 'bind_conv'
			     ELSE 'grant' END,
			CASE WHEN s.owner_id=? THEN ''
			     WHEN COALESCE(s.bind_conv,'')='' AND s.public=1 THEN ''
			     WHEN EXISTS (SELECT 1 FROM conversation_members m
			                  WHERE m.conv_id=s.bind_conv AND m.user_id=?) THEN 'conv:'||s.bind_conv
			     ELSE COALESCE((SELECT 'grant:'||g.id FROM grants g
			        WHERE g.revoked=0 AND (g.kind='acl' OR g.exp>?)
			          AND g.resource IN ('share:'||s.id, s.id)
			          AND g.perm IN ('dav:mount','file:read')
			          AND (g.principal IN ('user:'||?, ?)
			               OR (g.principal LIKE 'conv:%' AND EXISTS (
			                     SELECT 1 FROM conversation_members m2
			                     WHERE m2.conv_id=substr(g.principal,6) AND m2.user_id=?)))
			        ORDER BY g.issued_at DESC, g.id DESC LIMIT 1), '')
			END
		FROM shares s LEFT JOIN nodes n ON n.id = s.node_id
		WHERE s.mode='dir'
		  AND (s.owner_id=?
		       OR (COALESCE(s.bind_conv,'')='' AND s.public=1)
		       OR EXISTS (SELECT 1 FROM conversation_members m
		                  WHERE m.conv_id=s.bind_conv AND m.user_id=?)
		       OR ` + grantMatch + `)
		ORDER BY s.name ASC, s.id ASC`
	rows, err := d.Query(ctx, q,
		NodeStatusUp,
		userID, userID, // reason: owner / bind_conv 成员
		userID, userID, // via: owner / 成员
		now, userID, userID, userID, // via 授权子查询
		userID,                      // WHERE: 属主
		userID,                      // WHERE: 成员
		now, userID, userID, userID) // WHERE 授权分支
	if err != nil {
		return nil, fmt.Errorf("store: 列可挂载共享: %w", err)
	}
	defer rows.Close()
	var out []ShareRow
	for rows.Next() {
		var r ShareRow
		var online int
		if err := rows.Scan(&r.ID, &r.NodeID, &r.NodeName, &r.Name, &r.Path, &r.Mode,
			&r.BindConv, &online, &r.VisibleReason, &r.Via); err != nil {
			return nil, err
		}
		r.Online = online != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListSharesByNode 列某节点的共享目录(观测/对账用,不做会话过滤)。
func (d *DB) ListSharesByNode(ctx context.Context, nodeID string) ([]ShareRow, error) {
	rows, err := d.Query(ctx, shareSelect+` WHERE s.node_id=? ORDER BY s.name ASC, s.id ASC`,
		NodeStatusUp, nodeID)
	if err != nil {
		return nil, fmt.Errorf("store: 列节点共享: %w", err)
	}
	defer rows.Close()
	return scanShareRows(rows)
}

// ShareByService 按服务条目定位其共享目录行(STREAM_OPEN ACL=会话的取数面)。
//
// 对应规则(拍板,简单可靠者):
//  1. shares 与 service 在**同一节点**内匹配(传 nodeID 收窄,避免同名跨节点误配);
//  2. shares.id == service_id,或 shares.name 命中以下任一候选:
//     服务 name、服务 id、服务 id 去掉 "<kind>:" 前缀后的短名(如
//     "node:webdav" → "webdav")。本仓库节点侧服务 id 恰是 "node:<名字>",
//     shares.name 是节点声明的目录展示名,故短名匹配是主路径;
//  3. 多条命中时优先 bind_conv 非空(已挂载)的行 —— ACL 只在挂载后成立。
func (d *DB) ShareByService(ctx context.Context, nodeID, serviceID, serviceName string) (ShareRow, bool, error) {
	cands := shareMatchCandidates(serviceID, serviceName)
	var (
		r    ShareRow
		onln int
	)
	args := make([]any, 0, 10)
	args = append(args, NodeStatusUp) // shareSelect 的 CASE 参数
	for i := 0; i < 2; i++ {          // 先 3 个 id 候选,再 3 个 name 候选
		for _, c := range cands {
			args = append(args, c)
		}
	}
	if nodeID != "" {
		args = append(args, nodeID)
	}
	q := shareSelect + `
		WHERE s.mode='dir' AND s.node_id IS NOT NULL
		  AND (s.id IN (?,?,?) OR s.name IN (?,?,?))`
	if nodeID != "" {
		q += ` AND s.node_id=?`
	}
	q += ` ORDER BY (s.bind_conv IS NULL OR s.bind_conv='') ASC, s.created_at DESC LIMIT 1`

	err := d.QueryRow(ctx, q, args...).Scan(&r.ID, &r.NodeID, &r.NodeName, &r.Name,
		&r.Path, &r.Mode, &r.BindConv, &onln)
	if errors.Is(err, sql.ErrNoRows) {
		return ShareRow{}, false, nil
	}
	if err != nil {
		return ShareRow{}, false, fmt.Errorf("store: 查服务对应共享: %w", err)
	}
	r.Online = onln != 0
	return r, true, nil
}

// shareMatchCandidates 服务条目的匹配候选(固定 3 项,不足补空串):
// [service_id, service_name, 去 "<kind>:" 前缀的短名]。
func shareMatchCandidates(serviceID, serviceName string) []string {
	out := []string{serviceID, serviceName, ""}
	if i := strings.IndexByte(serviceID, ':'); i > 0 && i+1 < len(serviceID) {
		out[2] = serviceID[i+1:]
	}
	return out
}
