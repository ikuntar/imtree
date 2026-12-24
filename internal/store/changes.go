// changes.go:会话级 rev 变更同步(第三批需求 #2 方案 A,2026-10-23 拍板)的读面。
//
// 问题:产品没有推送、客户端离线是常态。PULL 只按 since_seq 返回**新增**消息,
// 而撤回是原地改写旧 seq、不产生新 seq —— 离线期间别人撤回了你已拉过的消息,
// 重连补拉得到 0 条,本地永远保留原文。且时间戳由调用方传入
// (created_at 是秒、撤回时刻是毫秒,口径不齐且可回拨),不能当时钟游标用。
//
// 方案:会话级单调计数 conversations.rev。每次原地变更(撤回)在同一写事务
// 内 rev+1,并把新 rev 与该次变更时刻写回被改的那一行(messages.rev /
// messages.updated_at)。客户端上报 since_rev,服务端回：
//
//	· rev > since_rev 的变更行(按 rev 升序分页,见 ListChangesSince);
//	· 该会话**当前** rev(即使本次没有变更行 —— 客户端据此推进游标/判断追赶进度);
//	· 会话列表里每个会话的 rev(ConvRevs,供列表拼接时判「这个会话有本地未知变更」)。
//
// 新消息插入**不** bump rev:新增由 seq 覆盖,两个游标各管一段,互不追尾。
//
// 一致性口径:ListChangesSince 的两条查询跑在同一个只读事务里(同一 SQLite 读
// 快照),页内行与返回的 convRev 严格对应——不会出现「返回的 rev 比行新,导致
// 客户端把游标跳过去、下次永远补不到那一代」。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

const (
	// ChangesDefaultLimit 是 ListChangesSince 的默认页长(调用方未给或给负数时)。
	ChangesDefaultLimit = 200
	// ChangesMaxLimit 是单次补拉的硬上限:超过一律夹到该值,防止一次拉爆内存
	// (离线很久 + 大量撤回时的重复行也受此约束,客户端按 rev 游标多次翻页)。
	ChangesMaxLimit = 500
)

// ChangeRow 是一条**被原地改写过**的消息的快照(撤回),不含未变更的行。
//
// 字段与消息协议对齐:可空列在这里一律折叠成零值 —— 空串(sender_id 系统消息、
// body 墓碑、attachments/head 空)与 0(edited_at/updated_at 从未设置),调用方
// 不需要再区分 NULL 与非 NULL(与 schema 约定「NULL 与空同义」一致)。
//
// 时间单位不统一(现状如此,不在本层纠偏):CreatedAt 原样透传 messages.created_at
// ——api 落库为 epoch **秒**(api/handlers.go:71);UpdatedAt 是撤回时刻,
// 为 epoch **毫秒**(handlers.go:193)。换算责任在 HTTP 数据面。
// EditedAt/EditCount 为历史兼容列(消息编辑已于 2026-12-24 移除,新行恒 0)。
type ChangeRow struct {
	Seq         int64  // 消息 seq(原地未变)
	Rev         int64  // 该行最近一次变更所处的会话 rev 代次(>0)
	CreatedAt   int64  // 原样透传 messages.created_at(单位随列:见上)
	EditedAt    int64  // 历史兼容:编辑已移除,新行恒 0
	UpdatedAt   int64  // 最近一次撤回时刻(毫秒);0=从未变更(理论不出现)
	EditCount   int64  // 历史兼容:编辑已移除,新行恒 0
	Kind        string // 当前 kind(text/image/.../revoke)
	SenderID    string // 空=系统消息
	ClientMsgID string // 客户端幂等键(可空)
	Body        string // 撤回后为空
	Attachments string // JSON 数组字符串;撤回后为空
	Head        string // JSON 字符串
}

// bumpConvRev 在**调用方事务内**把会话 rev 加 1 并回读新值。
//
// 只允许在「变更确实落库」的同一事务里调用:rev 是客户端发现原地变更的唯一线索,
// 误 bump 会让所有客户端白拉一次(噪音但不丢数据),漏 bump 则客户端永远看不到
// 这次撤回(丢数据)。因此调用点都在 UPDATE 成功之后,migrateChangeRev 保证
// 列存在。会话行不存在 → ErrNotFound(随调用方事务整体回滚,不留下半个 rev)。
func bumpConvRev(tx *sql.Tx, convID string) (int64, error) {
	if _, err := tx.Exec(`UPDATE conversations SET rev = rev + 1 WHERE id=?`, convID); err != nil {
		return 0, fmt.Errorf("store: 会话 rev 递增(%s): %w", convID, err)
	}
	var rev int64
	if err := tx.QueryRow(`SELECT rev FROM conversations WHERE id=?`, convID).Scan(&rev); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, fmt.Errorf("store: 会话 rev 回读(%s): %w", convID, err)
	}
	return rev, nil
}

// ListChangesSince 返回该会话 rev > sinceRev 的消息行(按 rev 升序),以及该会话
// **当前** rev(即使本次零行也照返)。limit ≤0 → ChangesDefaultLimit,> 上限 →
// ChangesMaxLimit(硬夹,调用方不必自己限幅)。
//
// 语义边界:
//   - sinceRev ≤ 0 等价于「从头补」,返回所有曾被改过的行(rev=0 的未变更行不返回);
//   - 一个行在 sinceRev..now 之间被改过多次时,只返回**最终状态**一行(其 rev 是
//     最后一次变更的代次)——原地改写是单真相,中间态无需回放;
//   - 因此 len(rows) == limit 说明「可能还有」:客户端用返回的 convRev 作为下一次
//     sinceRev 继续拉,直到 rows 变空(rev 单调且行数有限,必然收敛)。
//   - 读快照:两条查询共用一个只读事务(同一 SQLite 读快照)。
//
// 会话不存在 → ErrNotFound(调用方按 404 处理,不泄露存在性细节)。成员校验属
// 上层职责(store 不掺授权策略,与 MessageMeta/LastReadSeq 同口径)。
func (d *DB) ListChangesSince(ctx context.Context, convID string, sinceRev int64, limit int) ([]ChangeRow, int64, error) {
	if limit <= 0 {
		limit = ChangesDefaultLimit
	}
	if limit > ChangesMaxLimit {
		limit = ChangesMaxLimit
	}
	if sinceRev < 0 {
		sinceRev = 0
	}

	// 单条读连接 + 只读事务串起两查:同一读快照,页内行与 convRev 不会跨快照错配。
	conn, err := d.reader.Conn(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("store: 取读连接: %w", err)
	}
	defer func() { _ = conn.Close() }()

	// 注意:mattn/go-sqlite3 未实现 driver.ConnBeginTx,Go 标准库对
	// TxOptions{ReadOnly:true} 会直接报「driver does not support read-only
	// transactions」,故这里用 BeginTx(ctx, nil) 开普通事务,仅以只读方式使用
	// 且必回滚(它落在 reader 连接池上,不经单写连接/写队列)。
	rtx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("store: 开只读快照: %w", err)
	}
	defer func() { _ = rtx.Rollback() }() // 只读:必回滚,失败无副作用

	var convRev int64
	if e := rtx.QueryRowContext(ctx,
		`SELECT rev FROM conversations WHERE id=?`, convID).Scan(&convRev); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return nil, 0, ErrNotFound
		}
		return nil, 0, fmt.Errorf("store: 读会话 rev(%s): %w", convID, e)
	}

	// 走 ix_messages_rev(conv_id, rev):rev>? 范围扫 + 天然按 rev 升序。
	// 可空列用 Null 类型接收后折叠成零值,避免驱动把 NULL 直接灌进 string/int64。
	rs, err := rtx.QueryContext(ctx, `
SELECT seq, rev, created_at, edited_at, updated_at, edit_count,
       kind, sender_id, client_msg_id, body, attachments, head
  FROM messages
 WHERE conv_id=? AND rev>?
 ORDER BY rev ASC
 LIMIT ?`, convID, sinceRev, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("store: 列会话变更(%s): %w", convID, err)
	}
	defer rs.Close()

	out := make([]ChangeRow, 0, 16)
	for rs.Next() {
		var (
			c        ChangeRow
			editedAt sql.NullInt64
			updated  sql.NullInt64
			sender   sql.NullString
			clientID sql.NullString
			body     sql.NullString
			atts     sql.NullString
			head     sql.NullString
		)
		if e := rs.Scan(&c.Seq, &c.Rev, &c.CreatedAt, &editedAt, &updated, &c.EditCount,
			&c.Kind, &sender, &clientID, &body, &atts, &head); e != nil {
			return nil, 0, fmt.Errorf("store: 读变更行(%s): %w", convID, e)
		}
		c.EditedAt = editedAt.Int64 // NULL → 0
		c.UpdatedAt = updated.Int64
		c.SenderID = sender.String
		c.ClientMsgID = clientID.String
		c.Body = body.String
		c.Attachments = atts.String
		c.Head = head.String
		out = append(out, c)
	}
	if e := rs.Err(); e != nil {
		return nil, 0, fmt.Errorf("store: 遍历变更行(%s): %w", convID, e)
	}
	return out, convRev, nil
}

// ConvRevs 批量取会话当前 rev(列表拼接用,避免 N+1;与 membersByConv 同法)。
// 入参空 → 空 map;缺失的 id 静默跳过(调用方按 0 处理即可:0 = 从未变更)。
func (d *DB) ConvRevs(ctx context.Context, convIDs []string) (map[string]int64, error) {
	if len(convIDs) == 0 {
		return map[string]int64{}, nil
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(convIDs)), ",")
	args := make([]any, len(convIDs))
	for i, id := range convIDs {
		args[i] = id
	}
	rows, err := d.Query(ctx, `SELECT id, rev FROM conversations WHERE id IN (`+ph+`)`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 批量读会话 rev: %w", err)
	}
	defer rows.Close()
	out := make(map[string]int64, len(convIDs))
	for rows.Next() {
		var id string
		var rev int64
		if err := rows.Scan(&id, &rev); err != nil {
			return nil, fmt.Errorf("store: 读会话 rev 行: %w", err)
		}
		out[id] = rev
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 遍历会话 rev: %w", err)
	}
	return out, nil
}
