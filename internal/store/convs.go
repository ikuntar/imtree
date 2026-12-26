// convs.go:控制面会话列举与 p2p 复用(§4.1)。只读走读连接池,写走 InTx
// (单写队列串行化,无需额外锁)。
//
// 列举口径:以「我是成员」为唯一可见性条件;updated_ts 取消息最大 created_at
// (墓碑 kind='revoke' 不计),无消息回落到会话 created_at;排序 updated_ts DESC,
// 同值按 conv_id ASC 稳定。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// UserBrief 控制面展示用的用户最小信息(仅 id/name)。
type UserBrief struct {
	UserID string
	Name   string
}

// ConvSummary 控制面会话摘要(不含消息体)。
type ConvSummary struct {
	ConvID      string
	Type        string
	Name        string // 群名(G-4);空=未命名
	Members      []string
	MembersRead  map[string]int64  // 对端已读水位(G-6):user_id → last_read_seq
	MembersRoles map[string]string // 成员角色(owner|admin|member):user_id → role
	MaxSeq       int64
	Rev         int64 // 会话级变更计数(第三批 #2 方案 A):客户端据此判「本地游标落后多少」
	LastReadSeq int64
	UpdatedTs   int64 // 毫秒
	// MyRole 调用者在该会话的角色(owner|admin|member;第三批 #5):前端据此决定
	// 「改名/加人/踢人」按钮显隐,不必先点一次吃 403。
	MyRole string
	// Frozen 会话被管理员冻结(只读):前端据此显示「已冻结」并禁掉输入框。
	Frozen bool
}

// memberOrderExpr 成员展示顺序:owner > admin > member,同级 user_id 升序。
const memberOrderExpr = `CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, user_id ASC`

// rowQueryer 同一读连接的查询面(*sql.Tx / *sql.DB 皆满足)。
type rowQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// ListConvs 列该用户所属会话(limit>0;上层负责夹取)。返回 hasMore 供分页。
// 先取会话页(limit+1 判 hasMore),再用 IN(...) 批量取成员,避免 N+1;
// 两查固定在同一条读连接上,页与成员不会跨快照错配。
func (d *DB) ListConvs(ctx context.Context, userID string, limit, offset int) ([]ConvSummary, bool, error) {
	if limit <= 0 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	// 用单条读连接串起两查(同一连接 → 同一读快照,避免页与成员错配)。
	conn, err := d.reader.Conn(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("store: 取读连接: %w", err)
	}
	defer func() { _ = conn.Close() }()
	const q = `
SELECT c.id, c.type, COALESCE(c.name,''), c.seq, c.rev, c.frozen, m.last_read_seq, m.role,
       COALESCE((SELECT MAX(ms.created_at) FROM messages ms
                  WHERE ms.conv_id=c.id AND ms.kind<>'revoke'), c.created_at) AS updated_s
  FROM conversations c
  JOIN conversation_members m ON m.conv_id=c.id AND m.user_id=?
 WHERE c.dissolved_at IS NULL
 ORDER BY updated_s DESC, c.id ASC
 LIMIT ? OFFSET ?`
	rows, err := conn.QueryContext(ctx, q, userID, limit+1, offset)
	if err != nil {
		return nil, false, fmt.Errorf("store: 列会话: %w", err)
	}
	var (
		out   []ConvSummary
		meta  []int64 // 与 out 同序的 updated 秒
		order []string
	)
	for rows.Next() {
		var c ConvSummary
		var updSec int64
		var frozen int
		if err := rows.Scan(&c.ConvID, &c.Type, &c.Name, &c.MaxSeq, &c.Rev, &frozen,
			&c.LastReadSeq, &c.MyRole, &updSec); err != nil {
			rows.Close()
			return nil, false, fmt.Errorf("store: 读会话行: %w", err)
		}
		c.Frozen = frozen == 1
		out = append(out, c)
		meta = append(meta, updSec)
		order = append(order, c.ConvID)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, false, fmt.Errorf("store: 遍历会话行: %w", err)
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
		meta = meta[:limit]
		order = order[:limit]
	}
	if len(out) == 0 {
		return []ConvSummary{}, false, nil
	}
	members, err := membersByConv(ctx, conn, order)
	if err != nil {
		return nil, false, err
	}
	for i := range out {
		out[i].UpdatedTs = meta[i] * 1000
		ms := members[out[i].ConvID]
		ids := make([]string, 0, len(ms))
		reads := make(map[string]int64, len(ms))
		roles := make(map[string]string, len(ms))
		for _, m := range ms {
			ids = append(ids, m.UserID)
			reads[m.UserID] = m.LastReadSeq
			roles[m.UserID] = m.Role
		}
		out[i].Members = ids
		out[i].MembersRead = reads
		out[i].MembersRoles = roles
	}
	return out, hasMore, nil
}

// convMember 成员展示序 + 已读水位(G-6) + 角色。
type convMember struct {
	UserID      string
	LastReadSeq int64
	Role        string
}

// membersByConv 批量取成员(按展示序)与各自已读水位,返回 conv_id → 成员列表。
func membersByConv(ctx context.Context, qr rowQueryer, convIDs []string) (map[string][]convMember, error) {
	if len(convIDs) == 0 {
		return map[string][]convMember{}, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(convIDs)), ",")
	args := make([]any, len(convIDs))
	for i, id := range convIDs {
		args[i] = id
	}
	q := `SELECT conv_id, user_id, last_read_seq, role FROM conversation_members WHERE conv_id IN (` + ph + `)
	      ORDER BY conv_id ASC, ` + memberOrderExpr
	rows, err := qr.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 列会话成员: %w", err)
	}
	defer rows.Close()
	m := make(map[string][]convMember, len(convIDs))
	for rows.Next() {
		var convID string
		var mem convMember
		if err := rows.Scan(&convID, &mem.UserID, &mem.LastReadSeq, &mem.Role); err != nil {
			return nil, fmt.Errorf("store: 读会话成员: %w", err)
		}
		m[convID] = append(m[convID], mem)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历会话成员: %w", err)
	}
	return m, nil
}

// SetConvName 改群名(G-4);授权由调用方判(owner/conv-admin)。不存在 → sql.ErrNoRows。
func (d *DB) SetConvName(ctx context.Context, convID, name string) error {
	var n int64
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		// 改名也是"会话可见变更":同一事务 bump rev,否则客户端以 rev 为游标
		// 判断有无变更时会漏掉改名(A§1.13 ↔ A§1.24 的口径统一)。
		res, e := tx.ExecContext(ctx,
			`UPDATE conversations SET name=?, rev=rev+1 WHERE id=?`, name, convID)
		if e != nil {
			return e
		}
		n, e = res.RowsAffected()
		return e
	})
	if err != nil {
		return fmt.Errorf("store: 改群名: %w", err)
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// CreateP2PConv 建 p2p 会话;若两人已有 2 人 p2p 会话则复用(幂等)。
// 返回 (会话 id, 是否新建, err)。成员序 [userA, userB],首成员 owner。
// 探测与插入同在一个写事务内,单写队列串行化保证不并发重复建。
func (d *DB) CreateP2PConv(ctx context.Context, convID, userA, userB string, now int64) (string, bool, error) {
	if convID == "" || userA == "" || userB == "" {
		return "", false, fmt.Errorf("store: 建 p2p 会话缺 id 或成员")
	}
	var (
		existing string
		created  bool
	)
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		e := tx.QueryRowContext(ctx, `
SELECT c.id FROM conversations c
  JOIN conversation_members m1 ON m1.conv_id=c.id AND m1.user_id=?
  JOIN conversation_members m2 ON m2.conv_id=c.id AND m2.user_id=?
 WHERE c.type='p2p'
   AND (SELECT COUNT(*) FROM conversation_members x WHERE x.conv_id=c.id)=2
 LIMIT 1`, userA, userB).Scan(&existing)
		switch {
		case e == nil:
			return nil // 复用既有会话
		case !errors.Is(e, sql.ErrNoRows):
			return fmt.Errorf("store: 探测 p2p 会话: %w", e)
		}
		if _, e := tx.ExecContext(ctx,
			`INSERT INTO conversations (id, type, seq, created_by, created_at) VALUES (?, 'p2p', 0, ?, ?)`,
			convID, userA, now); e != nil {
			return fmt.Errorf("store: 建 p2p 会话: %w", e)
		}
		for i, uid := range []string{userA, userB} {
			role := "member"
			if i == 0 {
				role = "owner"
			}
			if _, e := tx.ExecContext(ctx,
				`INSERT INTO conversation_members (conv_id, user_id, role, last_read_seq, joined_at)
				 VALUES (?, ?, ?, 0, ?)`, convID, uid, role, now); e != nil {
				return fmt.Errorf("store: 建 p2p 成员: %w", e)
			}
		}
		created = true
		return nil
	})
	if err != nil {
		return "", false, err
	}
	if !created {
		return existing, false, nil
	}
	return convID, true, nil
}

// escapeLike 转义 LIKE 模式里的通配符与转义符本身(配合 ESCAPE '\')。
func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// UserBrief 单用户最小信息;不存在 → sql.ErrNoRows(调用方判 401/400)。
func (d *DB) UserBrief(ctx context.Context, userID string) (UserBrief, error) {
	var b UserBrief
	e := d.QueryRow(ctx, `SELECT id, COALESCE(name,'') FROM users WHERE id=?`, userID).
		Scan(&b.UserID, &b.Name)
	if e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return UserBrief{}, sql.ErrNoRows
		}
		return UserBrief{}, fmt.Errorf("store: 读用户: %w", e)
	}
	return b, nil
}

// UserBriefs 批量取用户;空入参 → 空切片;缺失 id 静默跳过;结果按入参顺序。
func (d *DB) UserBriefs(ctx context.Context, ids []string) ([]UserBrief, error) {
	if len(ids) == 0 {
		return []UserBrief{}, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := d.Query(ctx, `SELECT id, COALESCE(name,'') FROM users WHERE id IN (`+ph+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 批量读用户: %w", err)
	}
	defer rows.Close()
	found := make(map[string]string, len(ids))
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, fmt.Errorf("store: 读用户行: %w", err)
		}
		found[id] = name
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历用户行: %w", err)
	}
	out := make([]UserBrief, 0, len(ids))
	for _, id := range ids {
		if name, ok := found[id]; ok {
			out = append(out, UserBrief{UserID: id, Name: name})
		}
	}
	return out, nil
}

// SearchUsers 按 name 子串匹配(SQLite LIKE 对 ASCII 大小写不敏感),
// 排序 name ASC, id ASC;limit 生效(<=0 时回落 20)。
// 用户输入里的 LIKE 通配符(% _)与转义符(\)一律转义:否则一个 "%%" 就能
// 枚举全部用户名(控制面侦察面),见 escapeLike。
func (d *DB) SearchUsers(ctx context.Context, q string, limit int) ([]UserBrief, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := d.Query(ctx,
		`SELECT id, COALESCE(name,'') FROM users WHERE name LIKE '%'||?||'%' ESCAPE '\'
		 ORDER BY name ASC, id ASC LIMIT ?`, escapeLike(q), limit)
	if err != nil {
		return nil, fmt.Errorf("store: 搜索用户: %w", err)
	}
	defer rows.Close()
	var out []UserBrief
	for rows.Next() {
		var b UserBrief
		if err := rows.Scan(&b.UserID, &b.Name); err != nil {
			return nil, fmt.Errorf("store: 读搜索结果: %w", err)
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历搜索结果: %w", err)
	}
	if out == nil {
		out = []UserBrief{}
	}
	return out, nil
}
