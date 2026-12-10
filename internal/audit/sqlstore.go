package audit

import (
	"context"
	"database/sql"
	"fmt"
)

// sqlStore 是 Store 的 *sql.DB 适配(生产路径;表 = db/schema.sql audit_log)。
// 列序:id,seq,ts,actor,action,target,detail,is_security_event,
// prev_hash,entry_hash,deleted。prev_hash 空串 <-> SQL NULL 互转(首条)。
type sqlStore struct {
	db     *sql.DB
	readDB *sql.DB
}

// NewSQLStore 以 *sql.DB 构造 Store(单库读写共用;生产建议用 NewSQLStoreWithReader 分离只读池)。
func NewSQLStore(db *sql.DB) Store { return NewSQLStoreWithReader(db, db) }

// NewSQLStoreWithReader 以分离的写连接与只读连接池构造 Store(D-2:导出/全链校验走只读池)。
func NewSQLStoreWithReader(writeDB, readDB *sql.DB) Store {
	if readDB == nil {
		readDB = writeDB
	}
	return &sqlStore{db: writeDB, readDB: readDB}
}

// 编译期断言:SQL 后端同时满足写入链(Store)与查询面(Querier)。
var _ Querier = (*sqlStore)(nil)

func (s *sqlStore) Append(ctx context.Context, r Row) error {
	var prev any
	if r.PrevHash != "" {
		prev = r.PrevHash
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_log(id,seq,ts,actor,action,target,detail,is_security_event,prev_hash,entry_hash,deleted)
		 VALUES(?,?,?,?,?,?,?,?,?,?,0)`,
		r.ID, r.Seq, r.Ts, r.Actor, r.Action, nullable(r.Target), nullable(r.Detail),
		b2i(r.IsSecurity), prev, r.EntryHash)
	if err != nil {
		return fmt.Errorf("audit/sql: 插入: %w", err)
	}
	if _, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("audit/sql: 插入回执: %w", err)
	}
	return nil
}

func (s *sqlStore) Latest(ctx context.Context) (Row, bool, error) {
	row := s.db.QueryRowContext(ctx, latestQuery)
	var r Row
	var prev, target, detail sql.NullString
	err := row.Scan(&r.ID, &r.Seq, &r.Ts, &r.Actor, &r.Action, &target, &detail,
		&r.IsSecurity, &prev, &r.EntryHash, &r.Deleted)
	if err == sql.ErrNoRows {
		return Row{}, false, nil
	}
	if err != nil {
		return Row{}, false, fmt.Errorf("audit/sql: 读链尾: %w", err)
	}
	r.Target, r.Detail, r.PrevHash = target.String, detail.String, prev.String
	return r, true, nil
}

// latestQuery 单行读链尾(seq 最大)。
const latestQuery = `SELECT id,seq,ts,actor,action,target,detail,is_security_event,prev_hash,entry_hash,deleted
 FROM audit_log ORDER BY seq DESC LIMIT 1`

// chainQuery 全链升序(热表体量受 1GB 预算约束,Q14;二期可分页校验)。
const chainQuery = `SELECT seq,ts,actor,action,target,detail,is_security_event,prev_hash,entry_hash,deleted
 FROM audit_log ORDER BY seq ASC`

func (s *sqlStore) Chain(ctx context.Context) ([]ChainRow, error) {
	rows, err := s.readDB.QueryContext(ctx, chainQuery)
	if err != nil {
		return nil, fmt.Errorf("audit/sql: 读链: %w", err)
	}
	defer rows.Close()
	var out []ChainRow
	for rows.Next() {
		var r ChainRow
		var target, detail, prev sql.NullString
		var sec, del int
		if err := rows.Scan(&r.Seq, &r.Ts, &r.Actor, &r.Action, &target, &detail,
			&sec, &prev, &r.EntryHash, &del); err != nil {
			return nil, fmt.Errorf("audit/sql: 扫描: %w", err)
		}
		r.Target, r.Detail, r.PrevHash = target.String, detail.String, prev.String
		r.IsSecurity, r.Deleted = sec != 0, del != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

// VerifyStream 在只读连接池上流式扫描并校验全链(D-2:O(1) 内存,不阻塞写事务)。
func (s *sqlStore) VerifyStream(ctx context.Context) (VerifyResult, error) {
	rows, err := s.readDB.QueryContext(ctx, chainQuery)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("audit/sql: 流式读链: %w", err)
	}
	defer rows.Close()
	v := NewChainVerifier()
	for rows.Next() {
		var r ChainRow
		var target, detail, prev sql.NullString
		var sec, del int
		if err := rows.Scan(&r.Seq, &r.Ts, &r.Actor, &r.Action, &target, &detail,
			&sec, &prev, &r.EntryHash, &del); err != nil {
			return VerifyResult{}, fmt.Errorf("audit/sql: 流式扫描: %w", err)
		}
		r.Target, r.Detail, r.PrevHash = target.String, detail.String, prev.String
		r.IsSecurity, r.Deleted = sec != 0, del != 0
		if !v.Feed(r) {
			return v.Result(), nil
		}
	}
	if err := rows.Err(); err != nil {
		return VerifyResult{}, fmt.Errorf("audit/sql: 流式迭代: %w", err)
	}
	return v.Result(), nil
}

// queryEntriesQuery 查询面 SQL(deleted=0 过滤:软删行是轮转后的墓碑,只参与链
// 校验、不再出现在「发生过什么」的查询结果里;链完整性由 Chain 全量读校验)。
const queryEntriesBase = `SELECT seq,ts,actor,action,COALESCE(target,''),is_security_event
 FROM audit_log WHERE deleted=0 AND ts>=?`

// QueryEntries 按 since_ts/action 过滤取审计行,新→旧(seq DESC)取前 limit 行。
// action 走参数绑定(非拼串),注入面为零;索引 idx_audit_action / idx_audit_ts 支撑。
func (s *sqlStore) QueryEntries(ctx context.Context, f QueryFilter) ([]Entry, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultQueryLimit
	}
	if limit > MaxQueryLimit {
		limit = MaxQueryLimit
	}
	q := queryEntriesBase
	args := []any{f.SinceTs}
	if f.Action != "" {
		q += ` AND action=?`
		args = append(args, f.Action)
	}
	q += ` ORDER BY seq DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.readDB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("audit/sql: 查询: %w", err)
	}
	defer rows.Close()
	out := make([]Entry, 0, limit)
	for rows.Next() {
		var e Entry
		var sec int
		if err := rows.Scan(&e.Seq, &e.Ts, &e.Actor, &e.Action, &e.Target, &sec); err != nil {
			return nil, fmt.Errorf("audit/sql: 查询扫描: %w", err)
		}
		e.IsSecurity = sec != 0
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit/sql: 查询迭代: %w", err)
	}
	return out, nil
}

// MarkDeleted 置软删位;安全事件直接应用层拒绝(schema 另有硬 CHECK)。
func (s *sqlStore) MarkDeleted(ctx context.Context, seq int64, isSecurity bool) error {
	if isSecurity {
		return ErrNotSecurity
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE audit_log SET deleted=1 WHERE seq=? AND is_security_event=0`, seq)
	if err != nil {
		return fmt.Errorf("audit/sql: 置删 seq=%d: %w", seq, err)
	}
	return nil
}

// b2i bool -> SQLite 整数。
func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// nullable 空串 -> NULL(列语义:target/detail 可空)。
func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
