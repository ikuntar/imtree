// registry_test.go:服务注册表(§6.1 全量覆盖/冲突/按唯一 ID 查询/并发)。
package services

import (
	"sync"
	"testing"

	"imtree/internal/frame"
)

func ent(id string) frame.SvcEntry { return frame.SvcEntry{ID: id, Proto: "tcp"} }

func TestRegisterLookupList(t *testing.T) {
	r := NewRegistry()
	prov := Provider{Ref: "p1"}
	if err := r.Register("n1", "user:u1", []frame.SvcEntry{ent("node:a"), ent("node:b")}, prov); err != nil {
		t.Fatal(err)
	}
	if e, ok := r.Lookup("node:a"); !ok || e.Owner != "user:u1" || e.NodeID != "n1" {
		t.Fatalf("Lookup 失配: %+v ok=%v", e, ok)
	}
	if got := len(r.List()); got != 2 {
		t.Fatalf("应 2 条,得到 %d", got)
	}
	// 全量覆盖:再注册只剩一条
	if err := r.Register("n1", "user:u1", []frame.SvcEntry{ent("node:a")}, prov); err != nil {
		t.Fatal(err)
	}
	if got := len(r.List()); got != 1 {
		t.Fatalf("覆盖式注册后应 1 条,得到 %d", got)
	}
	// 摘除
	r.Unregister("n1")
	if _, ok := r.Lookup("node:a"); ok {
		t.Fatal("Unregister 后不应查到")
	}
}

// TestSameDisplayNameDifferentIDsAllowed 展示名 name 不唯一:不同节点/不同 ID
// 同名可同时注册;Lookup 只按唯一 ID;同 ID 异节点仍冲突。
func TestSameDisplayNameDifferentIDsAllowed(t *testing.T) {
	r := NewRegistry()
	e1 := frame.SvcEntry{ID: "n1:web", Name: "web", Proto: "http"}
	e2 := frame.SvcEntry{ID: "n2:web", Name: "web", Proto: "http"}
	if err := r.Register("n1", "user:u1", []frame.SvcEntry{e1}, Provider{Ref: "p1"}); err != nil {
		t.Fatalf("注册 n1:web: %v", err)
	}
	if err := r.Register("n2", "user:u2", []frame.SvcEntry{e2}, Provider{Ref: "p2"}); err != nil {
		t.Fatalf("不同节点不同 ID 同名应允许,实际: %v", err)
	}
	if got := len(r.List()); got != 2 {
		t.Fatalf("应同时保留 2 条同名服务,实际 %d", got)
	}
	if _, ok := r.Lookup("web"); ok {
		t.Fatal("Lookup 不应按展示名 name 命中")
	}
	if ent, ok := r.Lookup("n2:web"); !ok || ent.NodeID != "n2" {
		t.Fatalf("Lookup(n2:web) 应命中 n2: %+v ok=%v", ent, ok)
	}
	// 摘除 n1 不得连带删除 n2 的同名条目。
	r.Unregister("n1")
	if _, ok := r.Lookup("n2:web"); !ok {
		t.Fatal("删 n1 后 n2:web 应保留")
	}
	// 同 ID 异节点冲突仍在。
	if err := r.Register("n3", "user:u3", []frame.SvcEntry{e2}, Provider{}); err != ErrSvcConflict {
		t.Fatalf("同 ID 异节点应 ErrSvcConflict,得到 %v", err)
	}
}

func TestConflict(t *testing.T) {
	r := NewRegistry()
	if err := r.Register("n1", "user:u1", []frame.SvcEntry{ent("node:a")}, Provider{}); err != nil {
		t.Fatal(err)
	}
	// 他节点抢同 id → 冲突且旧状态不动
	if err := r.Register("n2", "user:u2", []frame.SvcEntry{ent("node:a")}, Provider{}); err != ErrSvcConflict {
		t.Fatalf("应 ErrSvcConflict,得到 %v", err)
	}
	if e, ok := r.Lookup("node:a"); !ok || e.NodeID != "n1" {
		t.Fatalf("冲突后旧条目应保留: %+v", e)
	}
	// 本节点同 id 重登记(幂等)不冲突
	if err := r.Register("n1", "user:u1", []frame.SvcEntry{ent("node:a")}, Provider{}); err != nil {
		t.Fatalf("同节点幂等重登记不应冲突: %v", err)
	}
}

// TestRegisterHijackRejected 劫持防护:不同 owner 传同一 nodeID(顶替整节点)
// 或同一服务项(顶替单条)都必须被拒,且原条目仍可 Lookup(旧状态不动)。
func TestRegisterHijackRejected(t *testing.T) {
	r := NewRegistry()
	if err := r.Register("n1", "user:u1", []frame.SvcEntry{ent("node:a")}, Provider{Ref: "p1"}); err != nil {
		t.Fatal(err)
	}
	// ① 异主传同一 nodeID → 拒(否则可整体顶替 alice 的节点服务)
	if err := r.Register("n1", "user:u2", []frame.SvcEntry{ent("node:a")}, Provider{Ref: "p2"}); err != ErrSvcConflict {
		t.Fatalf("异主同 nodeID 应 ErrSvcConflict,得到 %v", err)
	}
	// ② 异主换 nodeID 但抢同一条目名 → 拒
	if err := r.Register("n2", "user:u2", []frame.SvcEntry{ent("node:a")}, Provider{Ref: "p2"}); err != ErrSvcConflict {
		t.Fatalf("异主抢同条目应 ErrSvcConflict,得到 %v", err)
	}
	// 原条目未被改动、属主/节点仍为原注册者
	if e, ok := r.Lookup("node:a"); !ok || e.Owner != "user:u1" || e.NodeID != "n1" {
		t.Fatalf("劫持后原条目应保留: %+v ok=%v", e, ok)
	}
	// 属主自身重登记(同节点同 owner)仍允许覆盖
	if err := r.Register("n1", "user:u1", []frame.SvcEntry{ent("node:a")}, Provider{Ref: "p1"}); err != nil {
		t.Fatalf("属主自身重登记不应冲突: %v", err)
	}
}

// TestListForFilters 服务发现鉴权:ListFor 只回 canConnect 允许的条目。
func TestListForFilters(t *testing.T) {
	r := NewRegistry()
	_ = r.Register("n1", "user:u1", []frame.SvcEntry{ent("node:a"), ent("node:b")}, Provider{})
	_ = r.Register("n2", "user:u2", []frame.SvcEntry{ent("node:c")}, Provider{})
	only := func(wantOwner string) func(*Entry) bool {
		return func(e *Entry) bool { return e.Owner == wantOwner }
	}
	if got := len(r.ListFor(only("user:u1"))); got != 2 {
		t.Fatalf("u1 应见 2 条,得到 %d", got)
	}
	if got := len(r.ListFor(only("user:u2"))); got != 1 {
		t.Fatalf("u2 应见 1 条,得到 %d", got)
	}
	if got := len(r.ListFor(nil)); got != 3 { // nil=不过滤(等价 List)
		t.Fatalf("nil 判定应见全量 3 条,得到 %d", got)
	}
}

func TestConcurrentRegister(t *testing.T) {
	r := NewRegistry()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			node := string(rune('a' + i))
			if err := r.Register(node, "user:u", []frame.SvcEntry{ent("node:" + node)}, Provider{}); err != nil {
				t.Error(err)
			}
			r.Lookup("node:" + node)
			r.List()
		}(i)
	}
	wg.Wait()
	if got := len(r.List()); got != 16 {
		t.Fatalf("并发登记应 16 条,得到 %d", got)
	}
}
