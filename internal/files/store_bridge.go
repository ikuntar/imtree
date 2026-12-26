// 数据面所需的增量存储操作(分片记录/配额求和/状态读取/GC 落删)。
// 决策:状态机迁移边(initiate/complete/hold/GC 候选查询/GC 抢占)复用
// internal/store/files.go 的 API(含本任务新增的原子抢占 ClaimGCFile);本文件
// 用 store.DB 已导出的 InTx/Query/QueryRow 承载 files 包自有的增量 SQL。
package files

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"imtree/internal/store"
)

// fileRow files 表读视图(GC/complete/handler 共享)。
// ConvID/LinkedAt:下载鉴权=会话成员资格(§5.4)判据——非属主但 conv_id 非空
// 且 status=linked 时按会话成员放行。
type fileRow struct {
	ID          string
	OwnerID     string
	ConvID      sql.NullString
	Name        string
	SHA256      string
	Path        string
	MIME        sql.NullString
	Status      string
	Size        int64
	ChunkSize   int64 // 上传会话片长(字节);0=用配置(审计 H-2)
	InitiatedAt int64
	CompletedAt sql.NullInt64
	LinkedAt    sql.NullInt64
	HoldUntil   sql.NullInt64
	RefCount    int64
	Pinned      bool
}

// getFile 按 id 取文件行;不存在 → sql.ErrNoRows(调用方映射 ERR_FILE_NOT_FOUND)。
func getFile(ctx context.Context, db *store.DB, id string) (fileRow, error) {
	var r fileRow
	var pinned int
	err := db.QueryRow(ctx,
		`SELECT id, owner_id, conv_id, name, sha256, path, mime, status, size, chunk_size,
		        initiated_at, completed_at, linked_at, hold_until, ref_count, pinned
		   FROM files WHERE id=?`, id).
		Scan(&r.ID, &r.OwnerID, &r.ConvID, &r.Name, &r.SHA256, &r.Path, &r.MIME, &r.Status,
			&r.Size, &r.ChunkSize, &r.InitiatedAt, &r.CompletedAt, &r.LinkedAt, &r.HoldUntil, &r.RefCount, &pinned)
	if err != nil {
		return fileRow{}, err
	}
	r.Pinned = pinned != 0
	return r, nil
}

// usedBytes 用户已占配额:非 deleted 文件 size 求和(idx_files_owner 走索引,Q14)。
// 已 initiate 未 complete 的 uploading 也计入(防并发多开白嫖配额)。
func usedBytes(ctx context.Context, db *store.DB, ownerID string) (int64, error) {
	var n sql.NullInt64
	err := db.QueryRow(ctx,
		`SELECT SUM(size) FROM files WHERE owner_id=? AND status != 'deleted'`, ownerID).Scan(&n)
	if err != nil {
		return 0, err
	}
	return n.Int64, nil
}

// recordChunk 分片落盘成功后的 file_chunks 记账:同 idx 重传覆盖(received_at
// 刷新)= 断点续传语义(§5.1)。UPSERT 依赖 SQLite 3.24+(驱动 1.14.24 满足)。
func recordChunk(ctx context.Context, db *store.DB, fileID string, idx int,
	size int64, hash string, now time.Time) error {
	return db.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec(
			`INSERT INTO file_chunks(file_id, idx, size, hash, received_at)
			 VALUES(?,?,?,?,?)
			 ON CONFLICT(file_id, idx) DO UPDATE
			    SET size=excluded.size, hash=excluded.hash, received_at=excluded.received_at`,
			fileID, idx, size, hash, now.Unix())
		return err
	})
}

// chunkDigests 汇总全部已收分片的 per-chunk sha256(升序 idx)。
// 返回:idx 列表、hash 列表(与 idx 同序)、每片字节数列表、实际分片字节总和。
// idx 必须随行返回:complete 的对账要按「idx 是否恰好覆盖 0..chunk_total-1」判定,
// 只按下标位置比对会把稀疏落库(缺片)误当成连续(审计 H-2 同批修复)。
func chunkDigests(ctx context.Context, db *store.DB, fileID string) (
	idxs []int, hashes []string, sizes []int64, sum int64, err error) {
	rows, err := db.Query(ctx,
		`SELECT idx, hash, size FROM file_chunks WHERE file_id=? AND received_at IS NOT NULL
		 ORDER BY idx ASC`, fileID)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			idx int
			h   string
			s   int64
		)
		if err := rows.Scan(&idx, &h, &s); err != nil {
			return nil, nil, nil, 0, err
		}
		idxs = append(idxs, idx)
		hashes = append(hashes, h)
		sizes = append(sizes, s)
		sum += s
	}
	return idxs, hashes, sizes, sum, errors.Join(rows.Err())
}

// markDeleted GC 判定后的 DB 侧终态:status=deleted + deleted_at(tombstone 30 天
// 起点,Q13;物理删行由后续 tombstone 扫描器做,本包只翻状态)。同事务先删
// file_chunks 行——「分片(session)先删,主对象后删」(Q13)的 DB 侧顺序。
// 注:status 已被 ClaimGCFile 抢占置 deleted,故此处对 0 行不再报错(抢占的
// 原子性由条件 UPDATE 保证),本函数退化为幂等兜底 + file_chunks 清理。
func markDeleted(ctx context.Context, db *store.DB, fileID string, now time.Time) error {
	return db.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM file_chunks WHERE file_id=?`, fileID); err != nil {
			return err
		}
		if _, err := tx.Exec(
			`UPDATE files SET status='deleted', deleted_at=COALESCE(deleted_at,?) WHERE id=?`,
			now.Unix(), fileID); err != nil {
			return err
		}
		return nil
	})
}

// releaseHold 主动解除 hold(HOLD→ready 的「用户可主动 release」路径,Q13):
// hold_until/hold_reason 清空,GC 判据立即恢复生效。
func releaseHold(ctx context.Context, db *store.DB, fileID string) error {
	return db.InTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE files SET hold_until=NULL, hold_reason=NULL WHERE id=?`, fileID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		return nil
	})
}
