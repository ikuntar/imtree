// 文件生命周期辅助(PARAMS Q13 状态机:uploading→ready→linked,deleted)。
// 挂接(ready→linked∧INSERT)在 messages.go AttachFileToMessage;本文件补
// 状态机其余迁移边与 GC/hold 判据查询。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// InitiateFile 写入 uploading 行(initiated_at 起算,超 24h 未 complete 归 GC,B 判据)。
// 配额/大小预检在调用方(水位 90% 写满保护:不足一律 507,Q14;
// 单文件 ≤100MB 默认/4GB 硬顶,config.Files 承载)。
// chunkSize 是本次上传会话的片长(字节,0=用配置):审计 H-2 要求落库,putChunk/
// complete 按同一值算上界与片数,否则自定义片长上传会与 initiate 的 chunk_total 脱钩。
func (d *DB) InitiateFile(ctx context.Context, id, ownerID, name, sha256, path, mime string,
	size, chunkSize, now int64, expectMessage bool, holdUntil int64) error {

	reason := sql.NullString{}
	if expectMessage {
		reason = sql.NullString{String: "expect_message", Valid: true} // Q13:hold 触发之一
	}
	return d.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(
			`INSERT INTO files(id,owner_id,name,size,sha256,path,mime,chunk_size,status,initiated_at,hold_until,hold_reason,created_at)
			 VALUES(?,?,?,?,?,?,?,?, 'uploading', ?,?,?,?)`,
			id, ownerID, name, size, sha256, path, mime, chunkSize, now,
			nullInt64(holdUntil), reason, now)
		if err != nil {
			return fmt.Errorf("store: initiate 文件: %w", err)
		}
		return nil
	})
}

// CompleteFile sha256 实测校验通过后 uploading→ready(completed_at 起算,
// ready∧引用0 超 48h 归 GC,A 判据;Q13),并把 files.sha256 覆盖为服务端对已落盘
// 字节重算的值(C3:请求体 sha256 可覆盖 initiate 声明,若不回写则 files.sha256
// 永远停在声明值,任何以它做去重/完整性判定的下游拿到错值;拍板=服务端重算值为准,
// 客户端提交值仅作校验)。status 不符即拒(幂等重传可安全忽略「已 ready」回包,
// 由上层处理)。
func (d *DB) CompleteFile(ctx context.Context, id, sha256 string, now int64) error {
	return d.InTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE files SET status='ready', completed_at=?, sha256=?
			WHERE id=? AND status='uploading'`, now, sha256, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// HoldFile outbox 续命:POST /files/{id}/hold(Q13),hold=30 天(对齐幂等窗);
// 到期由应用置回 ready(GC 扫描顺带做)。manual=用户主动,expect_message=initiate 联动。
func (d *DB) HoldFile(ctx context.Context, id string, until int64, reason string) error {
	if reason != "manual" && reason != "expect_message" {
		return fmt.Errorf("store: hold_reason 非法 %q(Q13 枚举)", reason)
	}
	return d.InTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE files SET hold_until=?, hold_reason=?
			WHERE id=? AND status IN ('ready','linked')`, until, reason, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ListGCCandidates 返回应回收的文件 id——GC 判据(Q13):
// (ready ∧ 引用 0 ∧ completed_at 超 48h) ∨ (uploading ∧ initiated_at 超 24h);
// hold_until 未到期者豁免(TV-09「GC 不误删 hold 文件」)。分片(session)先删属
// 物理清理侧,本查询只出行集;idx_files_gc_* 两索引支撑(Q13)。
func (d *DB) ListGCCandidates(ctx context.Context, now int64, readyGrace, uploadGrace int64) ([]string, error) {
	rows, err := d.reader.QueryContext(ctx,
		`SELECT id FROM files WHERE
		   (status='ready' AND ref_count=0 AND completed_at IS NOT NULL
		      AND completed_at < ?
		      AND (hold_until IS NULL OR hold_until < ?))
		 OR (status='uploading' AND initiated_at < ?
		      AND (hold_until IS NULL OR hold_until < ?))`,
		now-readyGrace, now, now-uploadGrace, now)
	if err != nil {
		return nil, err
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
	return ids, errors.Join(rows.Err())
}

// ClaimGCFile GC 物理删除前的原子抢占(C3 竞态修复)。把仍满足 GC 判据的行——
// (uploading ∧ initiated_at 超 24h) ∨ (ready ∧ ref_count=0 ∧ completed_at 超 48h),
// 且 hold 未到期——条件置为 deleted。单写连接串行化保证该 UPDATE 与 complete 的
// uploading→ready 迁移(CompleteFile)互斥:抢占成功(返回 true)才允许后续物理删除;
// 返回 false 表示状态已被 complete/hold 等改变,调用方必须跳过、绝不删盘——否则
// 会出现「主对象已从盘上删除、DB 行仍 ready」→ 下载 500、用户内容永久丢失。
// 顺序裁决:采用「先翻 DB 状态、后物理删」;崩溃/失败最坏留下可回收的孤儿磁盘
// 文件(安全方向),而不是 ready 行指向已删数据(数据丢失方向)。
func (d *DB) ClaimGCFile(ctx context.Context, id string, now, readyGrace, uploadGrace int64) (bool, error) {
	claimed := false
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec(
			`UPDATE files SET status='deleted', deleted_at=?
			   WHERE id=? AND (status='uploading' OR status='ready')
			     AND (hold_until IS NULL OR hold_until < ?)
			     AND ((status='uploading' AND initiated_at < ?)
			       OR (status='ready' AND ref_count=0 AND completed_at IS NOT NULL AND completed_at < ?))`,
			now, id, now, now-uploadGrace, now-readyGrace)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		claimed = n == 1
		return nil
	})
	if err != nil {
		return false, err
	}
	return claimed, nil
}

// nullInt64 0 → NULL(可选时间列:initiated/hold_until 等;schema 头约定 1:
// 时间列统一 unixepoch 秒 INTEGER,可空位用 NULL 而非 0)。
func nullInt64(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}
