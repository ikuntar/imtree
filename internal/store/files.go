// 文件生命周期辅助(PARAMS Q13 状态机:uploading→ready→linked,deleted)。
// 挂接(ready→linked∧INSERT)在 messages.go AttachFileToMessage;本文件补
// 状态机其余迁移边与 GC/hold 判据查询。
package store

import (
	"context"
	"database/sql"
	"encoding/json"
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
// 保持向后兼容(pinned=false);云盘常驻上传请用 InitiateFileWithQuotaPinned。
func (d *DB) InitiateFileWithQuota(ctx context.Context, id, ownerID, name, sha256, path, mime string,
	size, chunkSize, now int64, expectMessage bool, holdUntil, defaultQuota int64) error {
	return d.InitiateFileWithQuotaPinned(ctx, id, ownerID, name, sha256, path, mime,
		size, chunkSize, now, expectMessage, false, holdUntil, defaultQuota)
}

// InitiateFileWithQuotaPinned 同 InitiateFileWithQuota,支持设置 pinned=true(个人云盘常驻,
// 豁免 ready∧ref_count=0 的 48h GC;uploading 残片仍受 24h GC 清理)。
func (d *DB) InitiateFileWithQuotaPinned(ctx context.Context, id, ownerID, name, sha256, path, mime string,
	size, chunkSize, now int64, expectMessage, pinned bool, holdUntil, defaultQuota int64) error {

	reason := sql.NullString{}
	if expectMessage {
		reason = sql.NullString{String: "expect_message", Valid: true}
	}
	pinVal := 0
	if pinned {
		pinVal = 1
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
			if used > quota || size > quota-used {
				return ErrQuotaExceeded
			}
		}

		_, err = tx.Exec(
			`INSERT INTO files(id,owner_id,name,size,sha256,path,mime,chunk_size,status,initiated_at,hold_until,hold_reason,pinned,created_at)
			 VALUES(?,?,?,?,?,?,?,?, 'uploading', ?,?,?,?,?)`,
			id, ownerID, name, size, sha256, path, mime, chunkSize, now,
			nullInt64(holdUntil), reason, pinVal, now)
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

// ListGCCandidates 返回应回收的文件 id——GC 判据(Q13 + 云盘常驻豁免):
// (ready ∧ pinned=0 ∧ 引用 0 ∧ completed_at 超 48h) ∨ (uploading ∧ initiated_at 超 24h);
// hold_until 未到期者豁免(TV-09「GC 不误删 hold 文件」)。分片(session)先删属
// 物理清理侧,本查询只出行集;idx_files_gc_* 索引支撑(Q13)。
func (d *DB) ListGCCandidates(ctx context.Context, now int64, readyGrace, uploadGrace int64) ([]string, error) {
	rows, err := d.reader.QueryContext(ctx,
		`SELECT id FROM files WHERE
		   (status='ready' AND pinned=0 AND ref_count=0 AND completed_at IS NOT NULL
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
// (uploading ∧ initiated_at 超 24h) ∨ (ready ∧ pinned=0 ∧ ref_count=0 ∧ completed_at 超 48h),
// 且 hold 未到期——条件置为 deleted。单写连接串行化保证该 UPDATE 与 complete 的
// uploading→ready 互斥。
func (d *DB) ClaimGCFile(ctx context.Context, id string, now, readyGrace, uploadGrace int64) (bool, error) {
	claimed := false
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec(
			`UPDATE files SET status='deleted', deleted_at=?
			   WHERE id=? AND (status='uploading' OR status='ready')
			     AND (hold_until IS NULL OR hold_until < ?)
			     AND ((status='uploading' AND initiated_at < ?)
			       OR (status='ready' AND pinned=0 AND ref_count=0 AND completed_at IS NOT NULL AND completed_at < ?))`,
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
	Pinned      bool  // true = 个人云盘常驻(豁免 48h GC)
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
	q := `SELECT id, name, mime, status, conv_id, size, initiated_at, hold_until, pinned FROM files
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
			pinned int
		)
		if err := res.Scan(&r.ID, &r.Name, &mime, &r.Status, &convID,
			&r.Size, &r.CreatedAt, &hold, &pinned); err != nil {
			return nil, "", err
		}
		r.Mime = mime.String
		r.ConvID = convID.String
		r.HoldUntil = hold.Int64
		r.Pinned = pinned != 0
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

// SetFilePinned 设置/取消云盘常驻标记(仅属主且非 deleted 行)。
func (d *DB) SetFilePinned(ctx context.Context, id, ownerID string, pinned bool) (found, isOwner bool, status string, err error) {
	pinVal := 0
	if pinned {
		pinVal = 1
	}
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var owner string
		e := tx.QueryRow(`SELECT owner_id, status FROM files WHERE id=?`, id).Scan(&owner, &status)
		if errors.Is(e, sql.ErrNoRows) {
			return nil
		}
		if e != nil {
			return e
		}
		found = true
		if owner != ownerID {
			return nil
		}
		isOwner = true
		// pinned 只对 ready/linked 行有意义(uploading 未就绪、deleted 墓碑)。
		if status != "ready" && status != "linked" {
			return nil
		}
		_, e = tx.Exec(`UPDATE files SET pinned=? WHERE id=?`, pinVal, id)
		return e
	})
	return found, isOwner, status, err
}

// CopyFileReadyWithQuota 将本人已有 ready/linked 文件复制出一条独立的 ready 副本行
// (用于云盘文件零上传再次发到会话),单事务校验属主/状态与配额并落库。
func (d *DB) CopyFileReadyWithQuota(ctx context.Context, srcID, newID, ownerID, newPath string,
	now, holdUntil, defaultQuota int64) (srcPath, name, mime, sha256 string, size int64, err error) {
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var (
			owner, st string
			mimeNull  sql.NullString
		)
		e := tx.QueryRow(
			`SELECT owner_id, status, path, name, mime, sha256, size FROM files WHERE id=?`, srcID).
			Scan(&owner, &st, &srcPath, &name, &mimeNull, &sha256, &size)
		if errors.Is(e, sql.ErrNoRows) || owner != ownerID {
			return ErrNotFound
		}
		if e != nil {
			return e
		}
		if st != "ready" && st != "linked" {
			return ErrNotFound
		}
		mime = mimeNull.String
		if mime == "" {
			mime = "application/octet-stream"
		}
		quota := defaultQuota
		var rawQuota sql.NullString
		qerr := tx.QueryRow(`SELECT quota_bytes FROM users WHERE id=?`, ownerID).Scan(&rawQuota)
		if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
			return fmt.Errorf("store: 查询用户配额: %w", qerr)
		}
		if qerr == nil && rawQuota.Valid {
			if s := strings.TrimSpace(rawQuota.String); s != "" {
				if q, perr := strconv.ParseInt(s, 10, 64); perr == nil && q >= 0 {
					quota = q
				}
			}
		}
		var used int64
		if e := tx.QueryRow(
			`SELECT COALESCE(SUM(size), 0) FROM files WHERE owner_id=? AND status != 'deleted'`,
			ownerID).Scan(&used); e != nil {
			return fmt.Errorf("store: 查询已用配额: %w", e)
		}
		if quota >= 0 && (used > quota || size > quota-used) {
			return ErrQuotaExceeded
		}
		_, e = tx.Exec(
			`INSERT INTO files(id,owner_id,name,size,sha256,path,mime,chunk_size,status,initiated_at,completed_at,hold_until,hold_reason,pinned,created_at)
			 VALUES(?,?,?,?,?,?,?,0,'ready',?,?,?,'expect_message',0,?)`,
			newID, ownerID, name, size, sha256, newPath, mime, now, now, nullInt64(holdUntil), now)
		return e
	})
	return srcPath, name, mime, sha256, size, err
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

// ---------------------------------------------------- 会话附件(GET /v1/convs/{id}/files)

// ConvFileRow 会话附件列表行;JSON 字段与 GET /v1/convs/{id}/files 响应逐字一致。
// MsgTs 是消息时间的 epoch 毫秒(库内 messages.created_at 为秒,出口换算)。
type ConvFileRow struct {
	FileID      string `json:"file_id"`
	Name        string `json:"name"`
	Mime        string `json:"mime"`
	Size        int64  `json:"size"`
	Kind        string `json:"kind"`
	ThumbStatus string `json:"thumb_status"`
	Seq         int64  `json:"seq"`
	SenderID    string `json:"sender_id"`
	MsgTs       int64  `json:"msg_ts"`
}

// convFilesMsgBatch 每批扫描的消息数:已删文件/kind/q 过滤可能丢弃大量消息,
// 固定小批多轮比一次全量扫更省内存(查询走 messages 主键 (conv_id,seq) 倒序)。
const convFilesMsgBatch = 200

// convMsgRow 扫描 attachments 所需的 messages 列。
type convMsgRow struct {
	seq         int64
	senderID    string
	kind        string
	attachments string
	createdAt   int64
}

// ListConvFiles 按消息 seq 倒序列出会话附件,游标为消息 seq(只返回 seq <
// beforeSeq 的行;beforeSeq<=0 表示从头)。
//
// 过滤口径(全部在 Go 侧完成,不把用户输入拼进 SQL):
//   - 所属消息 kind='revoke'(墓碑,attachments 已清空)不返回;
//   - files.status='deleted' 或 files 行不存在(悬空 file_id)不返回;
//   - kind=image|file 按附件元素的 kind 过滤(元素缺 kind 时回退消息 kind);
//   - q 为 files.name 的大小写不敏感子串(空串不过滤)。
//
// 分页:同一消息的附件作为整体返回,绝不拆到两页(否则 next_cursor 是消息 seq、
// 下一页 seq<cursor 会永久跳过同消息剩余附件)。页长通常恰为 limit;仅当单条
// 消息的附件数本身超过 limit 且它是本页第一条时才超出(消息附件上限 8)。
// nextCursor=0 表示没有更多;否则为已返回最后一条的 seq。
//
// 读快照:消息扫描与逐消息 files 查询共用一个只读事务(与 ListChangesSince
// 同口径),避免翻页时引用与文件状态跨快照错配。
func (d *DB) ListConvFiles(ctx context.Context, convID, kind, q string, limit int, beforeSeq int64) (rows []ConvFileRow, nextCursor int64, err error) {
	// kind 只认 image|file;all/空/非法值一律不过滤(与 ListFilesByOwner 的
	// status 过滤同口径:store 不制造额外错误面,参数校验在 HTTP 层)。
	switch kind {
	case "image", "file":
	default:
		kind = ""
	}
	if limit <= 0 {
		limit = defaultFileListLimit
	}
	if limit > maxFileListLimit {
		limit = maxFileListLimit
	}
	if beforeSeq < 0 {
		beforeSeq = 0
	}
	qFold := strings.ToLower(strings.TrimSpace(q))

	conn, err := d.reader.Conn(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("store: 取读连接: %w", err)
	}
	defer func() { _ = conn.Close() }()
	// SQLite 驱动不支持 ReadOnly TxOptions(changes.go 已注明),用普通事务
	// 只读使用并必回滚。
	rtx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("store: 开会话附件读快照: %w", err)
	}
	defer func() { _ = rtx.Rollback() }()

	out := make([]ConvFileRow, 0, limit)
	scanBefore := beforeSeq
	for {
		msgs, err := convMessagesBatch(ctx, rtx, convID, scanBefore)
		if err != nil {
			return nil, 0, err
		}
		if len(msgs) == 0 {
			break
		}
		for i, m := range msgs {
			got, err := convFileRowsForMessage(ctx, rtx, m, kind, qFold)
			if err != nil {
				return nil, 0, err
			}
			if len(got) == 0 {
				continue
			}
			if len(out) > 0 && len(out)+len(got) > limit {
				// 当前消息整体留给下一页(同消息附件不拆页);游标 = 已返回的
				// 最后一条消息 seq,下一页 seq<cursor 会重新读到这条消息。
				return out, out[len(out)-1].Seq, nil
			}
			out = append(out, got...)
			if len(out) >= limit {
				// 本批还有后续消息,或本批已满(可能还有下一批)→ 有下一页;
				// 否则就是最后一批的最后一页,next_cursor 必须为空。
				if i < len(msgs)-1 || len(msgs) == convFilesMsgBatch {
					return out, out[len(out)-1].Seq, nil
				}
				return out, 0, nil
			}
		}
		if len(msgs) < convFilesMsgBatch {
			break
		}
		scanBefore = msgs[len(msgs)-1].seq
	}
	return out, 0, nil
}

// convMessagesBatch 倒序取一批带 attachments 的非墓碑消息(seq < before;
// before<=0 无上界)。条件字符串只由常量拼接,用户输入全部走绑定参数。
func convMessagesBatch(ctx context.Context, tx *sql.Tx, convID string, before int64) ([]convMsgRow, error) {
	where := "conv_id=? AND kind<>'revoke' AND attachments IS NOT NULL AND attachments<>'[]'"
	args := []any{convID}
	if before > 0 {
		where += " AND seq<?"
		args = append(args, before)
	}
	args = append(args, convFilesMsgBatch)
	rs, err := tx.QueryContext(ctx,
		`SELECT seq, COALESCE(sender_id,''), kind, attachments, created_at
		   FROM messages WHERE `+where+` ORDER BY seq DESC LIMIT ?`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 扫描会话消息附件: %w", err)
	}
	defer rs.Close()
	var out []convMsgRow
	for rs.Next() {
		var m convMsgRow
		var att sql.NullString
		if err := rs.Scan(&m.seq, &m.senderID, &m.kind, &att, &m.createdAt); err != nil {
			return nil, fmt.Errorf("store: 读消息附件行: %w", err)
		}
		m.attachments = att.String
		out = append(out, m)
	}
	if err := rs.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历消息附件行: %w", err)
	}
	return out, nil
}

// convFileRowsForMessage 解析一条消息的 attachments,批量查 files(deleted/悬空
// 跳过),再按附件 kind 与文件名子串过滤。qFold 已转小写(空=不过滤)。
func convFileRowsForMessage(ctx context.Context, tx *sql.Tx, m convMsgRow, kind, qFold string) ([]ConvFileRow, error) {
	var atts []struct {
		FileID string `json:"file_id"`
		Kind   string `json:"kind"`
	}
	if err := json.Unmarshal([]byte(m.attachments), &atts); err != nil || len(atts) == 0 {
		// 脏 JSON 不阻断整页:该消息没有可用附件,跳过(引用维护同样降级)。
		return nil, nil
	}
	ids := make([]string, 0, len(atts))
	seen := make(map[string]struct{}, len(atts))
	for _, a := range atts {
		if a.FileID == "" {
			continue
		}
		if _, dup := seen[a.FileID]; dup {
			continue
		}
		seen[a.FileID] = struct{}{}
		ids = append(ids, a.FileID)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	// 占位符由 ids 长度生成(只有 '?'),值全部绑定;无注入面。
	rs, err := tx.QueryContext(ctx,
		`SELECT id, status, name, COALESCE(mime,''), size, COALESCE(thumb_status,'')
		   FROM files WHERE id IN (`+ph+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 查会话附件文件行: %w", err)
	}
	type fileMeta struct {
		status, name, mime, thumb string
		size                      int64
	}
	metas := make(map[string]fileMeta, len(ids))
	for rs.Next() {
		var id string
		var fm fileMeta
		if err := rs.Scan(&id, &fm.status, &fm.name, &fm.mime, &fm.size, &fm.thumb); err != nil {
			rs.Close()
			return nil, fmt.Errorf("store: 读会话附件文件行: %w", err)
		}
		metas[id] = fm
	}
	if err := rs.Err(); err != nil {
		rs.Close()
		return nil, fmt.Errorf("store: 遍历会话附件文件行: %w", err)
	}
	rs.Close()

	out := make([]ConvFileRow, 0, len(atts))
	for _, a := range atts {
		fm, ok := metas[a.FileID]
		if !ok || fm.status == "deleted" {
			continue // 已删墓碑 / 悬空 file_id:严格不返回
		}
		attKind := a.Kind
		if attKind == "" {
			attKind = m.kind // Q12 元素应带 kind;缺省回退消息 kind(不臆造 image/file)
		}
		if kind != "" && attKind != kind {
			continue
		}
		if qFold != "" && !strings.Contains(strings.ToLower(fm.name), qFold) {
			continue
		}
		out = append(out, ConvFileRow{
			FileID: a.FileID, Name: fm.name, Mime: fm.mime, Size: fm.size,
			Kind: attKind, ThumbStatus: fm.thumb, Seq: m.seq,
			SenderID: m.senderID, MsgTs: m.createdAt * 1000,
		})
	}
	return out, nil
}
