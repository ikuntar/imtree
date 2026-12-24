// node_owner.go:节点属主解析与落库(资源跟随真实账号,节点不建影子账号)。
//
// 语义:节点经 node_cert 鉴权后,SVC_REG.owner 声明资源所属的真实账号;
// 这里只做"标识 → 活跃用户 id"解析与 nodes.owner_id 持久化,鉴权裁决在 api 层。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// ResolveActiveUser 按用户 id 或用户名(也接受 "user:<id>")解析活跃账号,
// 返回裸 user_id。disabled=1 视为不可用(found=false);不存在同 found=false。
func (d *DB) ResolveActiveUser(ctx context.Context, ident string) (uid string, found bool, err error) {
	ident = strings.TrimSpace(ident)
	if strings.HasPrefix(ident, "user:") {
		ident = strings.TrimSpace(strings.TrimPrefix(ident, "user:"))
	}
	if ident == "" {
		return "", false, nil
	}
	var disabled int
	err = d.QueryRow(ctx,
		`SELECT id, COALESCE(disabled,0) FROM users WHERE id=? LIMIT 1`, ident).
		Scan(&uid, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		err = d.QueryRow(ctx,
			`SELECT id, COALESCE(disabled,0) FROM users WHERE name=? LIMIT 1`, ident).
			Scan(&uid, &disabled)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: 解析活跃用户 %q: %w", ident, err)
	}
	if disabled != 0 {
		return "", false, nil
	}
	return uid, true, nil
}

// SetNodeOwner 刷新节点资源属主(nodes.owner_id)。nodeID 为空报错;
// 空 ownerID 写 NULL;用户外键由 DDL 保证(无效属主在 api 解析期已拒)。
// 自助注册节点(enrollment_source='self')的属主由注册者绑定,禁止被 SVC_REG
// 改写(WHERE enrollment_source<>'self' 静默跳过)。
func (d *DB) SetNodeOwner(ctx context.Context, nodeID, ownerID string) error {
	if strings.TrimSpace(nodeID) == "" {
		return errors.New("store: 节点 id 不能为空")
	}
	return d.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`UPDATE nodes SET owner_id=? WHERE id=? AND enrollment_source<>'self'`,
			nullStr(ownerID), nodeID); err != nil {
			return fmt.Errorf("store: 更新节点属主(%s): %w", nodeID, err)
		}
		return nil
	})
}
