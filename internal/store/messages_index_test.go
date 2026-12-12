package store

import (
	"strings"
	"testing"
)

// TestIdempotencyDedupeUsesClientMsgIndex 钉住幂等探测的查询计划:
// 必须走 (conv_id, client_msg_id) 索引,不能退化为按 conv_id 的主键扫描。
// 长会话(7 万行)下后者实测单条消息 ~45k 页读、2.5s,是 48h soak p95
// 从毫秒涨到秒级的根因;这里用 EXPLAIN QUERY PLAN 做回归。
func TestIdempotencyDedupeUsesClientMsgIndex(t *testing.T) {
	db := newTestDB(t)
	rows, err := db.RawDB().Query(
		`EXPLAIN QUERY PLAN SELECT seq FROM messages INDEXED BY ix_messages_client_msg
		 WHERE conv_id=? AND client_msg_id=? AND created_at>=?
		 ORDER BY seq DESC LIMIT 1`, "c1", "cm-probe", 0)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	defer rows.Close()
	var details []string
	for rows.Next() {
		var id, parent, notUsed int
		var detail string
		if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		details = append(details, detail)
	}
	plan := strings.Join(details, " | ")
	if !strings.Contains(plan, "ix_messages_client_msg") {
		t.Fatalf("幂等探测未走 client_msg_id 索引: %s", plan)
	}
	if strings.Contains(plan, "SCAN messages") {
		t.Fatalf("幂等探测仍全扫 messages: %s", plan)
	}
}
