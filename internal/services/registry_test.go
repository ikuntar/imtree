// registry_test.go:服务注册表(§6.1 全量覆盖/冲突/双键/并发)。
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
