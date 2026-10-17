// query.go:审计查询面(Q9「审计可查」:who/what/when 可查 + 链完整性结论)。
//
// 分工:本文件的 Query 只读业务列(ts/actor/action/target/is_security_event),
// 不暴露哈希列——链是否被篡改由 Verify 给出布尔结论(VerifyChain),两者互不
// 替代:查询面回答「发生过什么」,Verify 回答「记录是否被动过」。
package audit

import (
	"context"
	"errors"
)

// Entry 是查询面的对外行视图(JSON 键即管理面响应字段,前端可直接消费)。
// 不含 prev_hash/entry_hash/detail:detail 属精简 JSON 明细,查询端点 v1 不投影
// (需要时按 seq 单独取,避免把 DATA 面数据批量带出,Q9 哑管道)。
type Entry struct {
	Seq        int64  `json:"seq"`
	Ts         int64  `json:"ts"` // unix 秒
	Actor      string `json:"actor"`
	Action     string `json:"action"`
	Target     string `json:"target"` // 可空 → 空串
	IsSecurity bool   `json:"is_security_event"`
}

// QueryFilter 查询条件。零值语义:SinceTs=0 → 不设时间下界(全量);
// Action="" → 不过滤;Limit<=0 → 由存储层回落到 DefaultQueryLimit。
type QueryFilter struct {
	SinceTs int64  // ts >= SinceTs(unix 秒)
	Action  string // 空=不过滤(词表见 audit.go 的 Action* 常量)
	Limit   int    // 行数上限(新→旧取前 N 行)
}

// 查询面边界(端点缺省/上限的单一来源,adminapi 直接引用,避免两处漂移)。
const (
	DefaultQueryLimit      = 100
	MaxQueryLimit          = 500
	DefaultQueryWindowDays = 7 // since_ts 缺省 = now-7d
)

// ErrQueryUnsupported 存储实现无查询面(内存 fake;接线错误按 500 暴露)。
var ErrQueryUnsupported = errors.New("audit: 存储实现不支持查询")

// Querier 查询面(sqlStore 实现)。独立于 Store:内存 fake 只需实现写入链,
// 不必为了跑旧测试补查询桩;Logger.Query 内部做类型断言。
type Querier interface {
	QueryEntries(ctx context.Context, f QueryFilter) ([]Entry, error)
}

// Query 读审计行(新→旧)。存储不支持查询面 → ErrQueryUnsupported。
func (l *Logger) Query(ctx context.Context, f QueryFilter) ([]Entry, error) {
	q, ok := l.st.(Querier)
	if !ok {
		return nil, ErrQueryUnsupported
	}
	return q.QueryEntries(ctx, f)
}

// Verify 全链校验复用 rotate.go 的 Verify/VerifyDetail(避免同名重复声明);
// 查询面所需「断链位置+原因」由 VerifyDetail 直接给出(Q9)。
