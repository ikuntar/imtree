// node_enroll.go:应用自助节点(2026-12-24)的持久化面。
//
// 生命周期:
//   - EnrollNode:用户提交 CSR 经 PKI 签叶后落 nodes(enrollment_source='self'),
//     同事务校验每用户活跃自助节点上限与 ID 唯一(含 static/已吊销行);
//   - ListEnrolledNodes:本人(或 admin)列活跃自助节点;
//   - NodeEnrollState/NodeEnrollmentBinding:鉴权与续期读取登记状态;
//   - RenewEnrolledNode:换发证书(替换 cert_serial/pubkey,可选 LAN 叶);
//   - RevokeEnrolledNode:软吊销(保留墓碑行),同事务软摘服务/删共享/撤
//     grants 与 temp_shares;幂等;
//   - RevokeEnrolledNodesByOwner:停用用户时级联吊销其全部活跃自助节点。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 自助节点存储层哨兵错误(adminapi 按此映射 HTTP 响应)。
var (
	ErrNodeExists   = errors.New("store: 节点已存在")
	ErrNodeLimit    = errors.New("store: 节点数已达上限")
	ErrNodeNotFound = errors.New("store: 节点不存在")
	ErrNodeNotOwned = errors.New("store: 节点不属于当前用户")
	ErrNodeRevoked  = errors.New("store: 节点已吊销")
)

// NodeEnrollRecord 一次自助注册落库记录。
type NodeEnrollRecord struct {
	ID               string
	Name             string
	OwnerID          string
	EnrolledBy       string
	PubKey           string
	CertSerial       string
	CertExpiresAt    int64
	LanCertSerial    string
	LanCertExpiresAt int64
	Now              int64
}

// NodeInfo 自助节点列表行。
type NodeInfo struct {
	ID               string
	Name             string
	OwnerID          string
	TunnelStatus     string
	Online           bool
	LastSeen         int64
	CertExpiresAt    int64
	LanCertExpiresAt int64
	CreatedAt        int64
}

// NodeEnrollState 节点自助登记/吊销状态(鉴权/续期共用)。
type NodeEnrollState struct {
	ID               string
	EnrollmentSource string
	EnrolledBy       string
	OwnerID          string
	CertSerial       string
	LanCertSerial    string
	CertExpiresAt    int64
	LanCertExpiresAt int64
	RevokedAt        int64
	Revoked          bool
	OwnerDisabled    bool
	Found            bool
}

// NodeRevokeResult 吊销结果(已吊销幂等与清理对象列表)。
type NodeRevokeResult struct {
	AlreadyRevoked bool
	ServiceIDs     []string
	ShareIDs       []string
	TempShareIDs   []string
}

// EnrollNode 落库一台自助节点。
// 同事务:每用户活跃 self 节点数 >= maxPerUser → ErrNodeLimit;ID 任意行已存在
// (含 static/已吊销)→ ErrNodeExists。
func (d *DB) EnrollNode(ctx context.Context, rec NodeEnrollRecord, maxPerUser int) error {
	if rec.ID == "" || rec.EnrolledBy == "" {
		return errors.New("store: 自助节点 id/enrolled_by 不能为空")
	}
	now := rec.Now
	if now == 0 {
		now = time.Now().Unix()
	}
	return d.InTx(ctx, func(tx *sql.Tx) error {
		if maxPerUser > 0 {
			var n int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM nodes
				 WHERE enrollment_source='self' AND enrolled_by=? AND revoked_at IS NULL`,
				rec.EnrolledBy).Scan(&n); err != nil {
				return fmt.Errorf("store: 统计自助节点数: %w", err)
			}
			if n >= maxPerUser {
				return ErrNodeLimit
			}
		}
		var one int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM nodes WHERE id=?`, rec.ID).Scan(&one)
		if err == nil {
			return ErrNodeExists
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: 查节点 id 冲突: %w", err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO nodes
			(id,name,addr,type,tunnel_status,pubkey,cert_serial,cert_expires_at,owner_id,
			 enrollment_source,enrolled_by,lan_cert_serial,lan_cert_expires_at,created_at)
			VALUES (?,?,'','lan',?,?,?,?,?,'self',?,?,?,?)`,
			rec.ID, rec.Name, NodeStatusDown, rec.PubKey,
			nullStr(rec.CertSerial), nullInt64(rec.CertExpiresAt),
			nullStr(rec.OwnerID), rec.EnrolledBy,
			nullStr(rec.LanCertSerial), nullInt64(rec.LanCertExpiresAt), now)
		if err != nil {
			if isUniqueViolation(err) {
				return ErrNodeExists
			}
			return fmt.Errorf("store: 自助节点落库(%s): %w", rec.ID, err)
		}
		return nil
	})
}

// ListEnrolledNodes 列活跃自助节点;all=false 仅 enrolled_by=ownerID。
func (d *DB) ListEnrolledNodes(ctx context.Context, ownerID string, all bool) ([]NodeInfo, error) {
	q := `SELECT id, name, COALESCE(owner_id,''), COALESCE(tunnel_status,''),
			COALESCE(last_seen,0), COALESCE(cert_expires_at,0),
			COALESCE(lan_cert_expires_at,0), created_at
		FROM nodes
		WHERE enrollment_source='self' AND revoked_at IS NULL`
	args := []any{}
	if !all {
		q += ` AND enrolled_by=?`
		args = append(args, ownerID)
	}
	q += ` ORDER BY created_at DESC, id ASC`
	rows, err := d.Query(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 列自助节点: %w", err)
	}
	defer rows.Close()
	out := make([]NodeInfo, 0)
	for rows.Next() {
		var n NodeInfo
		if err := rows.Scan(&n.ID, &n.Name, &n.OwnerID, &n.TunnelStatus,
			&n.LastSeen, &n.CertExpiresAt, &n.LanCertExpiresAt, &n.CreatedAt); err != nil {
			return nil, err
		}
		n.Online = n.TunnelStatus == NodeStatusUp
		out = append(out, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历自助节点: %w", err)
	}
	return out, nil
}

// nodeEnrollStateSelect 节点登记状态查询(LEFT JOIN users 取属主 disabled)。
const nodeEnrollStateSelect = `SELECT n.id,
		COALESCE(n.enrollment_source,'static'), COALESCE(n.enrolled_by,''),
		COALESCE(n.owner_id,''), COALESCE(n.cert_serial,''),
		COALESCE(n.lan_cert_serial,''), COALESCE(n.cert_expires_at,0),
		COALESCE(n.lan_cert_expires_at,0), COALESCE(n.revoked_at,0),
		COALESCE(u.disabled,0)
	FROM nodes n LEFT JOIN users u ON u.id = n.owner_id
	WHERE n.id=?`

func scanNodeEnrollState(row *sql.Row) (NodeEnrollState, error) {
	var st NodeEnrollState
	var disabled int
	err := row.Scan(&st.ID, &st.EnrollmentSource, &st.EnrolledBy, &st.OwnerID,
		&st.CertSerial, &st.LanCertSerial, &st.CertExpiresAt, &st.LanCertExpiresAt,
		&st.RevokedAt, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return NodeEnrollState{}, ErrNodeNotFound
	}
	if err != nil {
		return NodeEnrollState{}, fmt.Errorf("store: 查节点登记状态: %w", err)
	}
	st.Revoked = st.RevokedAt != 0
	st.OwnerDisabled = disabled != 0
	st.Found = true
	return st, nil
}

// NodeEnrollState 查询节点登记状态;无行 → ErrNodeNotFound。
func (d *DB) NodeEnrollState(ctx context.Context, nodeID string) (NodeEnrollState, error) {
	return scanNodeEnrollState(d.QueryRow(ctx, nodeEnrollStateSelect, nodeID))
}

// NodeEnrollmentBinding 轻量读取节点绑定状态;无行 found=false 且 err=nil。
func (d *DB) NodeEnrollmentBinding(ctx context.Context, nodeID string) (source, enrolledBy string, revoked, ownerDisabled, found bool, err error) {
	var rev, disabled int
	err = d.QueryRow(ctx, `SELECT COALESCE(n.enrollment_source,'static'),
			COALESCE(n.enrolled_by,''),
			CASE WHEN n.revoked_at IS NOT NULL THEN 1 ELSE 0 END,
			COALESCE(u.disabled,0)
		FROM nodes n LEFT JOIN users u ON u.id = n.owner_id
		WHERE n.id=?`, nodeID).Scan(&source, &enrolledBy, &rev, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, false, false, nil
	}
	if err != nil {
		return "", "", false, false, false, fmt.Errorf("store: 查节点绑定: %w", err)
	}
	return source, enrolledBy, rev != 0, disabled != 0, true, nil
}

// RenewEnrolledNode 续期自助节点证书。仅 source='self' 可见;已吊销 → ErrNodeRevoked;
// 非 admin 且 enrolled_by != requesterUID → ErrNodeNotOwned。updateLan=true 时
// 一并更新 LAN 叶证书列。
func (d *DB) RenewEnrolledNode(ctx context.Context, nodeID, requesterUID string, admin bool,
	pubkey, certSerial string, certExpiresAt int64,
	lanSerial string, lanExpiresAt int64, updateLan bool, now int64) (NodeEnrollState, error) {
	_ = now
	var out NodeEnrollState
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		var enrolledBy string
		var revokedAt int64
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(enrolled_by,''), COALESCE(revoked_at,0)
			FROM nodes WHERE id=? AND enrollment_source='self'`, nodeID).Scan(&enrolledBy, &revokedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNodeNotFound
		}
		if err != nil {
			return fmt.Errorf("store: 续期查节点(%s): %w", nodeID, err)
		}
		if revokedAt != 0 {
			return ErrNodeRevoked
		}
		if !admin && enrolledBy != requesterUID {
			return ErrNodeNotOwned
		}
		if updateLan {
			_, err = tx.ExecContext(ctx, `UPDATE nodes SET pubkey=?, cert_serial=?, cert_expires_at=?,
				lan_cert_serial=?, lan_cert_expires_at=? WHERE id=?`,
				pubkey, certSerial, certExpiresAt, nullStr(lanSerial), nullInt64(lanExpiresAt), nodeID)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE nodes SET pubkey=?, cert_serial=?, cert_expires_at=?
				WHERE id=?`, pubkey, certSerial, certExpiresAt, nodeID)
		}
		if err != nil {
			return fmt.Errorf("store: 续期更新节点(%s): %w", nodeID, err)
		}
		st, err := scanNodeEnrollState(tx.QueryRowContext(ctx, nodeEnrollStateSelect, nodeID))
		if err != nil {
			return err
		}
		out = st
		return nil
	})
	if err != nil {
		return NodeEnrollState{}, err
	}
	return out, nil
}

// nodePlaceholders 生成 n 个逗号分隔的 SQL 占位符(n>0)。
func nodePlaceholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

// revokeNodeCleanupTx 单事务内软吊销节点并级联清理:
//   - nodes: revoked_at=now, revoked_by=actor, tunnel_status='down';
//   - services: removed_at=now(仅活跃行);
//   - shares: 物理删除该节点共享目录行(收集 id 供 grants 撤销);
//   - grants: 资源为 svc:<sid> 或 share:<shid> 的未撤销行置 revoked=1;
//   - temp_shares: service_id 属于该节点的未撤销行置 revoked=1。
//
// 调用方负责权限/已吊销判定。
func revokeNodeCleanupTx(ctx context.Context, tx *sql.Tx, nodeID, actorUID string, now int64) (NodeRevokeResult, error) {
	var res NodeRevokeResult
	if _, err := tx.ExecContext(ctx, `UPDATE nodes SET revoked_at=?, revoked_by=?,
			tunnel_status=? WHERE id=?`,
		now, nullStr(actorUID), NodeStatusDown, nodeID); err != nil {
		return res, fmt.Errorf("store: 吊销节点(%s): %w", nodeID, err)
	}

	// 服务:软摘除并收集活跃 service id。
	rows, err := tx.QueryContext(ctx,
		`SELECT id FROM services WHERE node_id=? AND removed_at IS NULL`, nodeID)
	if err != nil {
		return res, fmt.Errorf("store: 列节点服务(%s): %w", nodeID, err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return res, err
		}
		res.ServiceIDs = append(res.ServiceIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return res, fmt.Errorf("store: 遍历节点服务(%s): %w", nodeID, err)
	}
	rows.Close()
	if _, err := tx.ExecContext(ctx,
		`UPDATE services SET removed_at=? WHERE node_id=? AND removed_at IS NULL`,
		now, nodeID); err != nil {
		return res, fmt.Errorf("store: 软摘节点服务(%s): %w", nodeID, err)
	}

	// 共享目录:收集 id 后删除(墓碑口径=节点行保留、共享行清掉)。
	rows, err = tx.QueryContext(ctx, `SELECT id FROM shares WHERE node_id=?`, nodeID)
	if err != nil {
		return res, fmt.Errorf("store: 列节点共享(%s): %w", nodeID, err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return res, err
		}
		res.ShareIDs = append(res.ShareIDs, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return res, fmt.Errorf("store: 遍历节点共享(%s): %w", nodeID, err)
	}
	rows.Close()
	if _, err := tx.ExecContext(ctx, `DELETE FROM shares WHERE node_id=?`, nodeID); err != nil {
		return res, fmt.Errorf("store: 删节点共享(%s): %w", nodeID, err)
	}

	// grants:撤销资源指向该节点服务/共享的未撤销授权。
	// shares.id 已包含 "share:" 前缀(ShareID),避免双拼 "share:share:..."。
	resources := make([]string, 0, len(res.ServiceIDs)+len(res.ShareIDs))
	seenRes := make(map[string]bool, len(res.ServiceIDs)+len(res.ShareIDs))
	addRes := func(r string) {
		if r != "" && !seenRes[r] {
			seenRes[r] = true
			resources = append(resources, r)
		}
	}
	for _, sid := range res.ServiceIDs {
		addRes("svc:" + sid)
	}
	for _, shid := range res.ShareIDs {
		addRes(shid)
		if !strings.HasPrefix(shid, "share:") {
			addRes("share:" + shid)
		}
	}
	if len(resources) > 0 {
		args := make([]any, 0, len(resources)+1)
		args = append(args, now)
		for _, r := range resources {
			args = append(args, r)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE grants SET revoked=1, revoked_at=?, revoked_reason='node_revoked'
			 WHERE revoked=0 AND resource IN (`+nodePlaceholders(len(resources))+`)`,
			args...); err != nil {
			return res, fmt.Errorf("store: 撤销节点 grants(%s): %w", nodeID, err)
		}
	}

	// temp_shares & temp_sessions:按 service_id 收集并级联撤销。
	if len(res.ServiceIDs) > 0 {
		selArgs := make([]any, 0, len(res.ServiceIDs))
		for _, sid := range res.ServiceIDs {
			selArgs = append(selArgs, sid)
		}
		trows, err := tx.QueryContext(ctx,
			`SELECT id FROM temp_shares WHERE revoked=0 AND service_id IN (`+nodePlaceholders(len(res.ServiceIDs))+`)`,
			selArgs...)
		if err != nil {
			return res, fmt.Errorf("store: 列节点临时分享(%s): %w", nodeID, err)
		}
		for trows.Next() {
			var tid string
			if err := trows.Scan(&tid); err != nil {
				trows.Close()
				return res, err
			}
			res.TempShareIDs = append(res.TempShareIDs, tid)
		}
		if err := trows.Err(); err != nil {
			trows.Close()
			return res, fmt.Errorf("store: 遍历节点临时分享(%s): %w", nodeID, err)
		}
		trows.Close()
		if len(res.TempShareIDs) > 0 {
			tsArgs := make([]any, 0, len(res.TempShareIDs)+2)
			tsArgs = append(tsArgs, now, nullStr(actorUID))
			for _, tid := range res.TempShareIDs {
				tsArgs = append(tsArgs, tid)
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE temp_shares SET revoked=1, revoked_at=?, revoked_by=?, revoked_reason='node_revoked'
				 WHERE revoked=0 AND id IN (`+nodePlaceholders(len(res.TempShareIDs))+`)`,
				tsArgs...); err != nil {
				return res, fmt.Errorf("store: 撤销节点临时分享(%s): %w", nodeID, err)
			}
			sessArgs := make([]any, 0, len(res.TempShareIDs)+1)
			sessArgs = append(sessArgs, now)
			for _, tid := range res.TempShareIDs {
				sessArgs = append(sessArgs, tid)
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE temp_sessions SET revoked=1, revoked_at=?
				 WHERE revoked=0 AND share_id IN (`+nodePlaceholders(len(res.TempShareIDs))+`)`,
				sessArgs...); err != nil {
				return res, fmt.Errorf("store: 撤销节点临时会话(%s): %w", nodeID, err)
			}
		}
	}
	return res, nil
}

// RevokeEnrolledNode 软吊销一台自助节点(非 self → ErrNodeNotFound,不物理删)。
func (d *DB) RevokeEnrolledNode(ctx context.Context, nodeID, actorUID string, admin bool, now int64) (NodeRevokeResult, error) {
	if now == 0 {
		now = time.Now().Unix()
	}
	var out NodeRevokeResult
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		var enrolledBy string
		var revokedAt int64
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(enrolled_by,''), COALESCE(revoked_at,0)
			FROM nodes WHERE id=? AND enrollment_source='self'`, nodeID).Scan(&enrolledBy, &revokedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNodeNotFound
		}
		if err != nil {
			return fmt.Errorf("store: 查待吊销节点(%s): %w", nodeID, err)
		}
		if !admin && enrolledBy != actorUID {
			return ErrNodeNotOwned
		}
		if revokedAt != 0 {
			out = NodeRevokeResult{AlreadyRevoked: true}
			return nil
		}
		res, err := revokeNodeCleanupTx(ctx, tx, nodeID, actorUID, now)
		if err != nil {
			return err
		}
		out = res
		return nil
	})
	if err != nil {
		return NodeRevokeResult{}, err
	}
	return out, nil
}

// RevokeEnrolledNodesByOwner 停用用户级联:单事务内软吊销该 owner 的全部活跃
// 自助节点,返回被吊销 node id 列表。静态/内置节点不触碰。
func (d *DB) RevokeEnrolledNodesByOwner(ctx context.Context, ownerID, actorUID string, now int64) ([]string, error) {
	if now == 0 {
		now = time.Now().Unix()
	}
	var ids []string
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM nodes
			WHERE owner_id=? AND enrollment_source='self' AND revoked_at IS NULL
			ORDER BY created_at ASC, id ASC`, ownerID)
		if err != nil {
			return fmt.Errorf("store: 列属主自助节点(%s): %w", ownerID, err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("store: 遍历属主自助节点(%s): %w", ownerID, err)
		}
		rows.Close()
		for _, id := range ids {
			if _, err := revokeNodeCleanupTx(ctx, tx, id, actorUID, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ids, nil
}
