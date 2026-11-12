package services

import (
	"testing"

	"imtree/internal/frame"
)

// 节点重连换代:旧会话迟到的清理不得删掉新会话登记的条目。
// 对应 BACKEND-HANDOFF-20261112 P1 第二半(映射静默失效)/P3(node_online 不一致)。
func TestUnregisterProviderKeepsNewSessionEntries(t *testing.T) {
	r := NewRegistry()
	aliveA, aliveB := true, true
	refA, refB := new(int), new(int)
	provA := Provider{Ref: refA, Alive: func() bool { return aliveA }}
	provB := Provider{Ref: refB, Alive: func() bool { return aliveB }}
	svcs := []frame.SvcEntry{{ID: "node-dev:webdav", Proto: "tcp", Node: map[string]any{"id": "node-dev"}}}

	if err := r.Register("node-dev", "user:u-alice", svcs, provA); err != nil {
		t.Fatalf("首次注册失败: %v", err)
	}
	// 会话 A 掉线:提供方不再存活,但清理尚未执行
	aliveA = false
	// 新会话 B 用同一 nodeID 重新登记(整体顶替)
	if err := r.Register("node-dev", "user:u-alice", svcs, provB); err != nil {
		t.Fatalf("重连注册失败: %v", err)
	}

	// 旧会话 A 的迟到清理
	r.UnregisterProvider("node-dev", refA)

	ent, ok := r.Lookup("node-dev:webdav")
	if !ok {
		t.Fatal("旧会话清理把新会话登记的条目删掉了(重连后映射会一直不可用)")
	}
	if !ent.Provider.Alive() {
		t.Fatal("存活条目应指向新会话的提供方")
	}
	if !r.HasAlive("node-dev") {
		t.Fatal("HasAlive 应为 true(否则 nodes.tunnel_status 会被误置为 down)")
	}

	// 新会话自己退出时,条目才应被摘除
	aliveB = false
	r.UnregisterProvider("node-dev", refB)
	if _, ok := r.Lookup("node-dev:webdav"); ok {
		t.Fatal("会话自身退出后条目应被摘除")
	}
	if r.HasAlive("node-dev") {
		t.Fatal("无条目时 HasAlive 应为 false")
	}
}
