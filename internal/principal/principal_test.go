package principal

import (
	"reflect"
	"strings"
	"testing"
)

// TestParseValid 显式形态解析 + String 往返。
func TestParseValid(t *testing.T) {
	cases := []struct {
		raw  string
		kind Kind
		id   string
	}{
		{"user:alice", KindUser, "alice"},
		{"agent:a-1", KindAgent, "a-1"},
		{"conv:c9", KindConv, "c9"},
		{"user:Alice", KindUser, "Alice"}, // 大小写敏感:id 原样保留
		{"user:a.b_c-9", KindUser, "a.b_c-9"},
	}
	for _, c := range cases {
		p, err := Parse(c.raw)
		if err != nil {
			t.Fatalf("Parse(%q) 应成功,实际 %v", c.raw, err)
		}
		if p.Kind != c.kind || p.ID != c.id {
			t.Fatalf("Parse(%q) = {%q,%q},期望 {%q,%q}", c.raw, p.Kind, p.ID, c.kind, c.id)
		}
		if p.String() != c.raw {
			t.Fatalf("String() = %q,期望 %q", p.String(), c.raw)
		}
	}
}

// TestParseInvalid 空串 / 多冒号 / 大小写 / 未知前缀 / 空 id 一律报错。
func TestParseInvalid(t *testing.T) {
	for _, raw := range []string{
		"",
		"alice", // 显式 Parse 不接受裸 id(只有 ParseOrUser 兼容)
		"user:",
		"agent:",
		"conv:",
		"conv:   ",         // 纯空白 id 等同空
		"User:alice",       // 前缀大小写敏感
		"USER:alice",       // 前缀大小写敏感
		"root:alice",       // 未知前缀
		":alice",           // 空前缀
		"user:alice:extra", // 多冒号:id 必须是裸 id
		"user:agent:alice", // 禁止 user:agent:* 混形
		"agent:user:alice", // 跨类别前缀不得嵌套
	} {
		if p, err := Parse(raw); err == nil {
			t.Fatalf("Parse(%q) 应报错,实际得到 %+v", raw, p)
		}
	}
}

// TestParseOrUser 裸 id 兼容 + 含 ':' 时严格走前缀解析。
func TestParseOrUser(t *testing.T) {
	valid := []struct {
		raw  string
		kind Kind
		id   string
	}{
		{"alice", KindUser, "alice"},
		{"user:alice", KindUser, "alice"},
		{"agent:alice", KindAgent, "alice"},
		{"conv:c9", KindConv, "c9"},
	}
	for _, c := range valid {
		p, err := ParseOrUser(c.raw)
		if err != nil {
			t.Fatalf("ParseOrUser(%q) 应成功,实际 %v", c.raw, err)
		}
		if p.Kind != c.kind || p.ID != c.id {
			t.Fatalf("ParseOrUser(%q) = {%q,%q},期望 {%q,%q}", c.raw, p.Kind, p.ID, c.kind, c.id)
		}
	}

	for _, raw := range []string{
		"",
		"   ",
		"user:",
		"agent:",
		"conv:   ",
		"alice:bob",        // 含 ':' 但前缀未知 → 不得回落为 user
		"user:alice:bob",   // 多冒号仍非法
		"User:alice",       // 前缀大小写敏感
		"user:agent:alice", // 禁止混形
	} {
		if p, err := ParseOrUser(raw); err == nil {
			t.Fatalf("ParseOrUser(%q) 应报错,实际得到 %+v", raw, p)
		}
	}
}

// TestSame 身份归一:user 裸/前缀等价,agent 与 user 恒不等,非法输入不得相等。
func TestSame(t *testing.T) {
	yes := [][2]string{
		{"alice", "user:alice"},
		{"user:alice", "alice"},
		{"user:alice", "user:alice"},
		{"agent:a1", "agent:a1"},
		{"conv:c9", "conv:c9"},
	}
	for _, c := range yes {
		if !Same(c[0], c[1]) {
			t.Fatalf("Same(%q,%q) 应为 true", c[0], c[1])
		}
	}

	no := [][2]string{
		{"agent:alice", "user:alice"}, // H-7:禁止 agent 冒充 user
		{"agent:alice", "alice"},      // agent 也不得与裸用户 id 混同
		{"user:alice", "agent:alice"},
		{"user:alice", "user:Alice"}, // id 大小写敏感
		{"conv:c9", "user:c9"},       // 类别不同不等
		{"conv:c9", "c9"},
		{"", ""},
		{"", "user:"},
		{"user:agent:alice", "user:agent:alice"}, // 非法输入不得表现为相等
		{"alice:bob", "alice:bob"},
	}
	for _, c := range no {
		if Same(c[0], c[1]) {
			t.Fatalf("Same(%q,%q) 应为 false", c[0], c[1])
		}
	}
}

// TestRegistryKeys user 双键 / agent 仅前缀键 / conv 仅前缀键,且 agent 不派生 user:agent:*。
func TestRegistryKeys(t *testing.T) {
	if got, want := User("alice").RegistryKeys(), []string{"alice", "user:alice"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("User.RegistryKeys = %v,期望 %v", got, want)
	}

	agentKeys := Agent("alice").RegistryKeys()
	if want := []string{"agent:alice"}; !reflect.DeepEqual(agentKeys, want) {
		t.Fatalf("Agent.RegistryKeys = %v,期望 %v", agentKeys, want)
	}
	for _, k := range agentKeys {
		if strings.HasPrefix(k, "user:") {
			t.Fatalf("agent 键不得派生 user:*: %q", k)
		}
	}

	if got, want := Conv("c9").RegistryKeys(), []string{"conv:c9"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Conv.RegistryKeys = %v,期望 %v", got, want)
	}

	if got := User("").RegistryKeys(); got != nil {
		t.Fatalf("空 id 应返回 nil,实际 %v", got)
	}
	if got := (Principal{}).RegistryKeys(); got != nil {
		t.Fatalf("零值应返回 nil,实际 %v", got)
	}
}

// TestAccessorsAndEqual 构造器 / 类别判定 / Equal 语义。
func TestAccessorsAndEqual(t *testing.T) {
	u, a, c := User("alice"), Agent("alice"), Conv("alice")
	if !u.IsUser() || a.IsUser() || c.IsUser() {
		t.Fatalf("仅 User 应 IsUser: %+v %+v %+v", u, a, c)
	}
	if !a.IsAgent() || u.IsAgent() || c.IsAgent() {
		t.Fatalf("仅 Agent 应 IsAgent")
	}
	if !c.IsConv() || u.IsConv() || a.IsConv() {
		t.Fatalf("仅 Conv 应 IsConv")
	}
	if u.String() != "user:alice" || a.String() != "agent:alice" || c.String() != "conv:alice" {
		t.Fatalf("String 形态错误: %q %q %q", u, a, c)
	}
	if !u.Equal(User("alice")) {
		t.Fatal("同类同 id 应 Equal")
	}
	if u.Equal(a) || u.Equal(c) || u.Equal(User("Alice")) {
		t.Fatal("跨类 / 不同 id 不应 Equal")
	}
}
