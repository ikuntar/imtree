package nodeid

import (
	"strings"
	"testing"
)

func TestValid(t *testing.T) {
	cases := []struct {
		s  string
		ok bool
	}{
		{"a", true},
		{"0", true},
		{"app-0123456789abcdef", true},
		{"a-b-c", true},
		{strings.Repeat("a", MaxLen), true},
		{strings.Repeat("a", MaxLen+1), false},
		{"", false},
		{"-a", false},
		{"A", false},
		{"a_b", false},
		{"a.b", false},
		{"a b", false},
		{"节点", false},
	}
	for _, c := range cases {
		if got := Valid(c.s); got != c.ok {
			t.Errorf("Valid(%q)=%v,期望 %v", c.s, got, c.ok)
		}
	}
}

func TestNewAppID(t *testing.T) {
	seen := make(map[string]struct{}, 32)
	for i := 0; i < 32; i++ {
		id, err := NewAppID()
		if err != nil {
			t.Fatalf("NewAppID: %v", err)
		}
		if len(id) != len("app-")+16 {
			t.Fatalf("NewAppID 长度=%d(%q),期望 20", len(id), id)
		}
		if !strings.HasPrefix(id, "app-") {
			t.Fatalf("NewAppID 前缀不符:%q", id)
		}
		for _, c := range id[len("app-"):] {
			if !(c >= 'a' && c <= 'f' || c >= '0' && c <= '9') {
				t.Fatalf("NewAppID 非小写 hex:%q", id)
			}
		}
		if !Valid(id) {
			t.Fatalf("NewAppID 结果不应非法:%q", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("NewAppID 重复:%q", id)
		}
		seen[id] = struct{}{}
	}
}

func TestReserved(t *testing.T) {
	for _, s := range []string{"embedded", "cloud", "enroll"} {
		if !Reserved(s) {
			t.Errorf("Reserved(%q) 应为 true", s)
		}
	}
	if Reserved("app-0123456789abcdef") {
		t.Error("普通 app id 不应为保留字")
	}
}
