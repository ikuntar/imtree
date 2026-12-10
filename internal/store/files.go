// 文件生命周期辅助(PARAMS Q13 状态机:uploading→ready→linked,deleted)。
// 挂接(ready→linked∧INSERT)在 messages.go AttachFileToMessage;本文件补
// 状态机其余迁移边与 GC/hold 判据查询。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ErrQuotaExceeded 用户云盘配额不足(单事务配额校验与落库原子返回)。
var ErrQuotaExceeded = errors.New("store: 超出用户配额")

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

// InitiateFileWithQuota 在单写事务内完成配额校验与 uploading 行写入(H-8 原子配额):
// 优先读 users.quota_bytes(NULL/空/非法/负值回落 defaultQuota);quota>=0 时按
// 非 deleted 文件 size 求和校验,防并发 POST /files 突破配额。
func (d *DB) InitiateFileWithQuota(ctx context.Context, id, ownerID, name, sha256, path, mime string,
	size, chunkSize, now int64, expectMessage bool, holdUntil, defaultQuota int64) error {

	reason := sql.NullString{}
	if expectMessage {
		reason = sql.NullString{String: "expect_message", Valid: true}
	}
	return d.InTx(ctx, func(tx *sql.Tx) error {
		quota := defaultQuota
		var rawQuota sql.NullString
		err := tx.QueryRow(`SELECT quota_bytes FROM users WHERE id=?`, ownerID).Scan(&rawQuota)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: 查询用户配额: %w", err)
		}
		if err == nil && rawQuota.Valid {
			if s := strings.TrimSpace(rawQuota.String); s != "" {
				if q, perr := strconv.ParseInt(s, 10, 64); perr == nil && q >= 0 {
					quota = q
				}
			}
		}

		var used int64
		if err := tx.QueryRow(
			`SELECT COALESCE(SUM(size), 0) FROM files WHERE owner_id=? AND status != 'deleted'`,
			ownerID).Scan(&used); err != nil {
			return fmt.Errorf("store: 查询已用配额: %w", err)
		}
		if quota >= 0 {
			if used >= quota || size > quota-used {
				return ErrQuotaExceeded
			}
		}

		_, err = tx.Exec(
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

// ---------------------------------------------------- 我的文件(列表 / 用户删除)

// 列表分页默认值与上限(前端列表页一屏 20-50,取 50;上限 200 防一次拉全库)。
const (
	defaultFileListLimit = 50
	maxFileListLimit     = 200
)

// FileRow 「我的文件」列表视图(store 只出纯数据,JSON 绑定在 files 包)。
// 时间列一律 unixepoch 秒(schema 头约定 1)。ThumbStatus 恒为空串:
// files.thumb_status 是 schema 的**预留列**(无写路径),运行期缩略图状态由
// files 包按「产物 + 终态标记」推导(internal/files/thumbs.go),故此处不读该列
// ——既不臆造列,也不让存量库(可能未迁移该列)在列表查询上报错。
type FileRow struct {
	ID          string
	Name        string
	Mime        string
	Status      string
	ConvID      string
	Size        int64
	CreatedAt   int64 // = initiated_at(建行时刻)
	HoldUntil   int64 // 0 = 无 hold
	ThumbStatus string
}

// ListFilesByOwner 列某用户的文件(「我的文件」页,前端第三批 #4):
//   - 只含本人行;uploading **永不出现**(未完成的上传是会话,不是用户资产);
//   - status 仅接受 ready|linked|deleted,其它值(含 "uploading")按空串=不限,
//     即非法过滤值退化为「全部可列状态」而不是报错;
//   - 排序 initiated_at DESC, id DESC;游标是 keyset(先取 cursorID 的
//     (initiated_at,id) 作上界,返回严格小于它的行),不用 OFFSET——列表在翻页
//     期间有新增/删除时不会跳行/重复。cursorID 不存在(含属主不符/已被物理删)
//     = 从头一页开始,客户端可安全重放;
//   - nextCursor = 本页最后一行的 id;已无更多行时为空串(内部多取一行探测,
//     故「恰好 limit 条且无后续」也返回空串,不会多给一页空列表)。
func (d *DB) ListFilesByOwner(ctx context.Context, ownerID, status string, limit int,
	cursorID string) (rows []FileRow, nextCursor string, err error) {

	switch status { // 只认三个可列状态;uploading 与任何非法值一律按「不限」处理
	case "ready", "linked", "deleted":
	default:
		status = ""
	}
	if limit <= 0 {
		limit = defaultFileListLimit
	}
	if limit > maxFileListLimit {
		limit = maxFileListLimit
	}

	where := []string{"owner_id = ?", "status <> 'uploading'"}
	args := []any{ownerID}
	if status != "" {
		where = append(where, "status = ?")
		args = append(args, status)
	}
	if cursorID != "" {
		var at int64
		// 游标上界必须落在同一属主内:跨属主/不存在的 id 一律当「无游标」,
		// 既防跨用户游标探测,也保证客户端拿着别人的 id 不会 500。
		errCur := d.QueryRow(ctx,
			`SELECT initiated_at FROM files WHERE id=? AND owner_id=?`, cursorID, ownerID).Scan(&at)
		switch {
		case errCur == nil:
			where = append(where, "(initiated_at < ? OR (initiated_at = ? AND id < ?))")
			args = append(args, at, at, cursorID)
		case errors.Is(errCur, sql.ErrNoRows):
			// 游标不存在:从头一页
		default:
			return nil, "", fmt.Errorf("store: 读列表游标: %w", errCur)
		}
	}

	// 多取一行探测「是否还有下一页」:避免最后一页多给一个空游标。
	q := `SELECT id, name, mime, status, conv_id, size, initiated_at, hold_until FROM files
	       WHERE ` + strings.Join(where, " AND ") + `
	       ORDER BY initiated_at DESC, id DESC LIMIT ?`
	args = append(args, limit+1)
	res, err := d.Query(ctx, q, args...)
	if err != nil {
		return nil, "", fmt.Errorf("store: 列我的文件: %w", err)
	}
	defer res.Close()
	for res.Next() {
		var (
			r      FileRow
			mime   sql.NullString
			convID sql.NullString
			hold   sql.NullInt64
		)
		if err := res.Scan(&r.ID, &r.Name, &mime, &r.Status, &convID,
			&r.Size, &r.CreatedAt, &hold); err != nil {
			return nil, "", err
		}
		r.Mime = mime.String
		r.ConvID = convID.String
		r.HoldUntil = hold.Int64
		rows = append(rows, r)
	}
	if err := errors.Join(res.Err()); err != nil {
		return nil, "", err
	}
	if len(rows) > limit {
		rows = rows[:limit]
		nextCursor = rows[len(rows)-1].ID
	}
	return rows, nextCursor, nil
}

// MarkFileDeleted 用户主动删除(软删墓碑 + 立即释放):单事务内清 file_chunks
// 记账(Q13「分片先删」)、把 status 置 deleted、清 hold_until、落 deleted_at
// (tombstone 起点),**不做引用判定**——
// 即使文件已被消息挂接(linked)也照删(产品拍板):历史消息里的附件保留
// name/size 展示为「文件名 · 已删除」,内容不再可读。
// 立即释放的落点是:配额按 status != 'deleted' 结算(usedBytes),故状态一翻
// 即归还配额;磁盘由调用方在本函数成功后物理删除(顺序:先翻状态后删盘,与 GC
// 同一裁决——崩溃最坏留可回收孤儿,而不是 ready 行指向已删数据)。
// 返回值:
//   - found=false       行不存在(调用方 404)
//   - isOwner=false     非属主,**未改任何数据**(调用方 403)
//   - alreadyDeleted    已是墓碑,**未改任何数据**(幂等:调用方回 200/freed=0)
//   - path/size         物理删除用(files.path 相对 DataDir;size=声明字节)
func (d *DB) MarkFileDeleted(ctx context.Context, id, ownerID string, now int64) (
	found, isOwner, alreadyDeleted bool, path string, size int64, err error) {

	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var (
			owner, st, p string
			sz           int64
		)
		errRow := tx.QueryRow(
			`SELECT owner_id, status, path, size FROM files WHERE id=?`, id).
			Scan(&owner, &st, &p, &sz)
		if errors.Is(errRow, sql.ErrNoRows) {
			return nil // found=false
		}
		if errRow != nil {
			return errRow
		}
		found, path, size = true, p, sz
		if owner != ownerID {
			return nil // isOwner=false:越权不动数据
		}
		isOwner = true
		if st == "deleted" {
			alreadyDeleted = true
			return nil
		}
		// 顺序同 GC(Q13「分片先删」):清分片记账再翻状态。ready/linked 的文件
		// 在 complete 时已清过(空操作);uploading 中被删的文件靠这里收尾,
		// 否则 file_chunks 行会永远挂在墓碑下。
		if _, errDel := tx.Exec(`DELETE FROM file_chunks WHERE file_id=?`, id); errDel != nil {
			return errDel
		}
		_, errUp := tx.Exec(
			`UPDATE files SET status='deleted', hold_until=NULL, deleted_at=?
			   WHERE id=?`, now, id)
		return errUp
	})
	if err != nil {
		return false, false, false, "", 0, err
	}
	return found, isOwner, alreadyDeleted, path, size, nil
}

// GetFileStatus 读文件的访问判据(状态/名/路径/大小),供读路径在碰磁盘之前
// 拦截墓碑(已删 → 410,且能给出 name/size 供前端渲染「已删除」占位)。
func (d *DB) GetFileStatus(ctx context.Context, id string) (
	status, name, path string, size int64, found bool, err error) {

	errRow := d.QueryRow(ctx,
		`SELECT status, name, path, size FROM files WHERE id=?`, id).
		Scan(&status, &name, &path, &size)
	if errors.Is(errRow, sql.ErrNoRows) {
		return "", "", "", 0, false, nil
	}
	if errRow != nil {
		return "", "", "", 0, false, errRow
	}
	return status, name, path, size, true, nil
}

// nullInt64 0 → NULL(可选时间列:initiated/hold_until 等;schema 头约定 1:
// 时间列统一 unixepoch 秒 INTEGER,可空位用 NULL 而非 0)。
func nullInt64(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}
