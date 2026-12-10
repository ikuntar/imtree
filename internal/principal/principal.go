// Package principal 主体(user:<id>/agent:<id>/conv:<id>)的强类型解析与比较。
//
// 线协议与库表仍以字符串承载 principal(字段冻结),本包是该字符串形态的
// 唯一解析入口:跨 api/store/adminapi 的「加前缀 / 剥前缀 / 判同 / 派生注册表
// 键」一律走这里,禁止再手写 HasPrefix/TrimPrefix 组合。零外部依赖(仅标准库),
// 任意层可引用而不引入环。
package principal

import (
	"errors"
	"strings"
)

// Kind 主体类别。
type Kind string

const (
	KindUser  Kind = "user"
	KindAgent Kind = "agent"
	KindConv  Kind = "conv"
)

// ErrInvalid 非法 principal 串(空、缺前缀、未知前缀、id 为空或 id 内含 ':')。
var ErrInvalid = errors.New("principal: 非法主体串")

// Principal 强类型主体:ID 为裸 id(不含 "kind:" 前缀)。
type Principal struct {
	Kind Kind
	ID   string
}

// User 构造用户主体(id 须为裸 id)。
func User(id string) Principal { return Principal{Kind: KindUser, ID: id} }

// Agent 构造 agent 主体(id 须为裸 id)。
func Agent(id string) Principal { return Principal{Kind: KindAgent, ID: id} }

// Conv 构造会话主体(id 须为裸 id)。
func Conv(id string) Principal { return Principal{Kind: KindConv, ID: id} }

// Parse 显式解析 "user:<id>" / "agent:<id>" / "conv:<id>"。
// 未知前缀、空 id、id 内再含 ':' 一律 ErrInvalid(杜绝 user:agent:x 之类混形)。
func Parse(raw string) (Principal, error) {
	i := strings.IndexByte(raw, ':')
	if i < 0 {
		return Principal{}, ErrInvalid
	}
	kind := Kind(raw[:i])
	switch kind {
	case KindUser, KindAgent, KindConv:
	default:
		return Principal{}, ErrInvalid
	}
	id := raw[i+1:]
	if strings.TrimSpace(id) == "" || strings.IndexByte(id, ':') >= 0 {
		return Principal{}, ErrInvalid
	}
	return Principal{Kind: kind, ID: id}, nil
}

// ParseOrUser 解析 principal,兼容历史裸用户 id:
//   - 含 ':' → 严格按前缀解析(agent:alice 绝不当成用户 alice);
//   - 不含 ':' → 视为 user:<id>(空串仍非法)。
func ParseOrUser(raw string) (Principal, error) {
	if !strings.Contains(raw, ":") {
		if strings.TrimSpace(raw) == "" {
			return Principal{}, ErrInvalid
		}
		return Principal{Kind: KindUser, ID: raw}, nil
	}
	return Parse(raw)
}

// String 返回线协议形态 "kind:id"。
func (p Principal) String() string { return string(p.Kind) + ":" + p.ID }

// Equal 类别与裸 id 均相同才相等。
func (p Principal) Equal(o Principal) bool { return p.Kind == o.Kind && p.ID == o.ID }

// IsUser 是否用户主体。
func (p Principal) IsUser() bool { return p.Kind == KindUser }

// IsAgent 是否 agent 主体。
func (p Principal) IsAgent() bool { return p.Kind == KindAgent }

// IsConv 是否会话主体。
func (p Principal) IsConv() bool { return p.Kind == KindConv }

// Same 身份归一比较:裸 user id 与 user:<id> 等价,跨类别恒不等
// (Same("agent:alice","user:alice")==false);任一输入非法一律 false。
func Same(a, b string) bool {
	pa, ea := ParseOrUser(a)
	pb, eb := ParseOrUser(b)
	if ea != nil || eb != nil {
		return false
	}
	return pa.Equal(pb)
}

// RegistryKeys 在线会话注册表查找键(裸键与 principal 键的历史双写口径):
//   - user → [<id>, user:<id>];
//   - agent → 仅 [agent:<id>](绝不生成 user:agent:*);
//   - conv → 仅 [conv:<id>]。
//
// 零值 / 空 id 返回 nil。
func (p Principal) RegistryKeys() []string {
	if p.ID == "" {
		return nil
	}
	switch p.Kind {
	case KindUser:
		return []string{p.ID, string(KindUser) + ":" + p.ID}
	case KindAgent:
		return []string{string(KindAgent) + ":" + p.ID}
	case KindConv:
		return []string{string(KindConv) + ":" + p.ID}
	default:
		return nil
	}
}
