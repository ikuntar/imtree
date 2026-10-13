package audit

import (
	"context"
	"database/sql"
	"fmt"
)

// sqlStore 是 Store 的 *sql.DB 适配(生产路径;表 = db/schema.sql audit_log)。
// 列序:id,seq,ts,actor,action,target,detail,is_security_event,
// prev_hash,entry_hash,deleted。prev_hash 空串 <-> SQL NULL 互转(首条)。
type sqlStore struct{ db *sql.DB }

// NewSQLStore 以 *sql.DB 构造 Store(依赖注入:main 传 store.DB 的底层句柄或
// 独立句柄;审计写入建议经 store 单写队列串行化,待主会话接线时裁决)。
func NewSQLStore(db *sql.DB) Store { return &sqlStore{db: db} }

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
	rows, err := s.db.QueryContext(ctx, chainQuery)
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
