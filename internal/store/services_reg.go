// services_reg.go:services 表的写路径 —— SVC_REG 服务声明落库(补 schema 申报区
// A13「services 表无 store 写/读路径」的写半边;读半边见 service_acl.go)。
//
// 语义(与 nodes/shares 落库同级:观测/持久化面,不做鉴权裁决):
//  1. 每个声明 UPSERT 一行;冲突时刷新声明字段并**复活**(removed_at=NULL)。
//     registered_at 不动(首次注册时间 = 该 id 的稳定位起点;protocol 稳定 id
//     语义,见 db/schema.sql services 表注释)。
//  2. 本节点名下「本次未声明」的活跃行置 removed_at=now(软摘除,不删行):
//     保留 id 位,节点下次重注册同一 id 即复活,不给同 id 造第二次生命周期。
//  3. decls 为空 = 节点声明「我现在没有服务」→ 只做软摘除;nodeID 空 → 错误。
//
// 已知边界(不在本文件修复,属协议/DDL 缺口):
//   - bind_conv(v1.1 只增字段)已可写入:非空值经 conversations 表校验后落列,
//     会话不存在 → 落 NULL(不因单条坏绑定拖垮整批)。读半边见 ServiceBindConv。
//     旧节点(v1 载荷)不发该字段 → 恒 NULL,与原行为一致。
//   - 载荷也未单列 local_addr:调用方用 Node["lan"] / Node["addr"] 兜底(见
//     internal/api/shares.go 的 decls 构造);两者皆空时写空串以满足 NOT NULL,
//     「地址未知」由空串表达,不拒整批(否则一条残缺条目会拖垮全部服务落库)。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SvcDecl 一条服务声明(store 侧形态;api 侧 api.SvcRegDecl 由 adapters 转换,
// 与 ShareSpec/ShareDecl 同构,保持 api 包不 import store)。
type SvcDecl struct {
	ID            string
	Name          string
	Proto         string // tcp|udp|http|ws(白名单外不落行)
	LocalAddr     string // 节点局域网监听地址:port;空=未知(写空串)
	BindConv      string // 绑定会话 id(空=NULL=不绑会话;不存在→NULL,见 UpsertNodeServices)
	RequiredScope string
	Access        string
	DirectHint    string
	Desc          string
}

// svcProtoOK services.proto 的 DDL 白名单(与 db/schema.sql CHECK 一致)。
func svcProtoOK(p string) bool {
	switch p {
	case "tcp", "udp", "http", "ws":
		return true
	}
	return false
}

// ErrSvcOwnerConflict 服务 ID 已被其他节点或用户持有,拒绝离线劫持/覆盖。
var ErrSvcOwnerConflict = errors.New("store: 服务归属冲突")

func checkSvcRowOwner(row *sql.Row, nodeID, regUID, serviceID string) error {
	var oldReg, oldNode string
	err := row.Scan(&oldReg, &oldNode)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("store: 校验服务归属(%s): %w", serviceID, err)
	}
	if oldNode != "" && oldNode != nodeID {
		return fmt.Errorf("%w: %s 已归属节点 %s", ErrSvcOwnerConflict, serviceID, oldNode)
	}
	if oldReg != "" && oldReg != regUID {
		return fmt.Errorf("%w: %s 已归属用户 %s", ErrSvcOwnerConflict, serviceID, oldReg)
	}
	return nil
}

// CheckNodeServicesOwnership 校验将要注册的服务 ID 是否允许由 (nodeID, registeredBy) 持有。
// 防止原节点离线后被他人以同 service_id 劫持服务归属与存量 grants。
func (d *DB) CheckNodeServicesOwnership(ctx context.Context, nodeID, registeredBy string, serviceIDs []string) error {
	if nodeID == "" {
		return errors.New("store: node_id 不能为空")
	}
	regUID, _ := registeredUser(registeredBy).(string)
	for _, sid := range serviceIDs {
		if sid == "" {
			continue
		}
		row := d.QueryRow(ctx, `SELECT COALESCE(registered_by,''), COALESCE(node_id,'') FROM services WHERE id=?`, sid)
		if err := checkSvcRowOwner(row, nodeID, regUID, sid); err != nil {
			return err
		}
	}
	return nil
}

// UpsertNodeServices 一次 SVC_REG 的服务声明全量落库(单事务):
// 逐条 UPSERT + 软摘除本节点未声明的活跃行。
//
// registeredBy 接受裸 uid 或 "user:<uid>"(节点会话主体形式);非 user 主体
// (agent:/空)写 NULL —— services.registered_by 外键指向 users(id),写错形态
// 在 foreign_keys=ON 下会被拒,进而拖垮整批落库。
//
// 注意 DDL 的 ux_services_node_addr(node_id,proto,local_addr WHERE removed_at
// IS NULL):同节点同协议同端口的两个不同 id 会撞唯一索引 → 整批回滚(不在
// 本层合并/改名,那属调用方违约;日志由 api 侧记「服务声明落库失败」)。
//
// bind_conv:空 → NULL(不绑会话);非空用标量子查询落到 conversations 行,
// 会话不存在则表达式得 NULL —— 单条坏绑定只丢绑定,不触发 FK 失败、不拖垮
// 整批(注册可用性优先;api 侧另有存在性校验 + 日志)。
func (d *DB) UpsertNodeServices(ctx context.Context, nodeID, registeredBy string,
	decls []SvcDecl, now int64) error {
	if nodeID == "" {
		return errors.New("store: 服务声明落库的 node_id 不能为空")
	}
	if now <= 0 {
		now = time.Now().Unix()
	}
	regBy := registeredUser(registeredBy)
	regUID, _ := regBy.(string)

	kept := make([]string, 0, len(decls)) // 本次声明成功落行的 id(软摘除的排除集)
	return d.InTx(ctx, func(tx *sql.Tx) error {
		for _, dc := range decls {
			if dc.ID == "" {
				continue // 无稳定 id 即无法定位行(protocol id 是主键)
			}
			if !svcProtoOK(dc.Proto) {
				continue // 白名单外 proto 会被 CHECK 拒;跳过而非拖垮整批
			}
			row := tx.QueryRowContext(ctx, `SELECT COALESCE(registered_by,''), COALESCE(node_id,'') FROM services WHERE id=?`, dc.ID)
			if err := checkSvcRowOwner(row, nodeID, regUID, dc.ID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO services
				(id,node_id,name,proto,local_addr,bind_conv,required_scope,access,
				 direct_hint,desc,registered_by,registered_at,removed_at)
				VALUES (?,?,?,?,?,
				 CASE WHEN ?='' THEN NULL ELSE (SELECT id FROM conversations WHERE id=?) END,
				 ?,?,?,?,?,?,NULL)
				ON CONFLICT(id) DO UPDATE SET
					node_id=excluded.node_id,
					name=excluded.name,
					proto=excluded.proto,
					local_addr=excluded.local_addr,
					bind_conv=excluded.bind_conv,
					required_scope=excluded.required_scope,
					access=excluded.access,
					direct_hint=excluded.direct_hint,
					desc=excluded.desc,
					registered_by=excluded.registered_by,
					removed_at=NULL`,
				dc.ID, nodeID, nullStr(dc.Name), dc.Proto, dc.LocalAddr,
				dc.BindConv, dc.BindConv,
				svcScope(dc.RequiredScope), svcAccess(dc.Access),
				svcDirectHint(dc.DirectHint), nullStr(dc.Desc), regBy, now); err != nil {
				return fmt.Errorf("store: 服务声明落库(%s): %w", dc.ID, err)
			}
			kept = append(kept, dc.ID)
		}
		return d.softRemoveServices(ctx, tx, nodeID, kept, now)
	})
}

// softRemoveServices 把本节点名下「本次未声明」的活跃服务行软摘除(removed_at
// 置 now;已摘除的行保持原 removed_at,不被反复刷新)。
func (d *DB) softRemoveServices(ctx context.Context, tx *sql.Tx, nodeID string,
	kept []string, now int64) error {
	q := `UPDATE services SET removed_at=? WHERE node_id=? AND removed_at IS NULL`
	args := make([]any, 0, len(kept)+3)
	args = append(args, now, nodeID)
	if len(kept) > 0 {
		q += ` AND id NOT IN (?` + strings.Repeat(",?", len(kept)-1) + `)`
		for _, id := range kept {
			args = append(args, id)
		}
	}
	if _, err := tx.ExecContext(ctx, q, args...); err != nil {
		return fmt.Errorf("store: 服务软摘除(%s): %w", nodeID, err)
	}
	return nil
}

// registeredUser 归一化注册者形态:裸 uid 直通;"user:<uid>" 去前缀;其余(agent:/
// 空/未知前缀)= NULL(外键只认 users 行)。
func registeredUser(principal string) any {
	if principal == "" {
		return nil
	}
	uid := principal
	if i := strings.IndexByte(principal, ':'); i >= 0 {
		if principal[:i] != "user" {
			return nil
		}
		uid = principal[i+1:]
	}
	if uid == "" {
		return nil
	}
	return uid
}

// ServiceBindConv 读一条活跃服务的 bind_conv(空串=未绑会话或无从属行)。
// 这是 STREAM_OPEN/SVC_LIST 授权路径的取数面(api.canConnect 的 conv_share 分支):
// 成员资格不在此判定(调用方按 conversation_members 动态求,退群立即失效)。
// 只读,不产生错误语义:行不存在/已软摘除 → ("", nil)。
func (d *DB) ServiceBindConv(ctx context.Context, serviceID string) (string, error) {
	var conv string
	err := d.QueryRow(ctx, `SELECT COALESCE(bind_conv,'') FROM services
		WHERE id=? AND removed_at IS NULL`, serviceID).Scan(&conv)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("store: 读服务绑定会话(%s): %w", serviceID, err)
	}
	return conv, nil
}

// ServiceOwner 读一条活跃服务的注册者 uid(空串=历史行未登记注册者)。
// 离线属主判定穿透 DB 的取数面(D-1):节点/会话不在线时,grants 仍要能判
// 「该服务是否属于此人」。found=false 仅表示服务不存在或已软摘除。
func (d *DB) ServiceOwner(ctx context.Context, serviceID string) (owner string, found bool, err error) {
	e := d.QueryRow(ctx, `SELECT COALESCE(registered_by,'') FROM services
		WHERE id=? AND removed_at IS NULL`, serviceID).Scan(&owner)
	if errors.Is(e, sql.ErrNoRows) {
		return "", false, nil
	}
	if e != nil {
		return "", false, fmt.Errorf("store: 读服务属主(%s): %w", serviceID, e)
	}
	return owner, true, nil
}

// svcScope required_scope 归一:白名单只有 'svc:connect'(Q11 禁 admin:*),
// 空/未知一律落缺省最安全值。
func svcScope(s string) string {
	switch s {
	case "svc:connect":
		return s
	}
	return "svc:connect" // 白名单唯一值;空/未知一律落缺省
}

// svcAccess access 归一:空/未知→'auth'(缺省=最安全)。
func svcAccess(s string) string {
	if s == "public" {
		return s
	}
	return "auth"
}

// svcDirectHint direct_hint 归一:空/未知→'auto'(与 DDL DEFAULT 一致)。
func svcDirectHint(s string) string {
	switch s {
	case "lan", "relay":
		return s
	}
	return "auto"
}
