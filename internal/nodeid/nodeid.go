// package nodeid:节点标识校验与自助节点 ID 生成。
//
// 规则(2026-12-24 应用自助节点):
//   - 节点 ID 长度 1..59 字节,仅允许小写 [a-z0-9-],首字符必须是 [a-z0-9];
//   - 自助注册由服务端统一生成 "app-" + 8 字节随机数的 16 位小写 hex;
//   - 内置/静态保留字不得被客户端抢注。
package nodeid

import (
	"crypto/rand"
	"encoding/hex"
)

// MaxLen 节点 ID 最大长度(字节)。
const MaxLen = 59

// Valid 判断节点 ID 是否合法:长度 1..MaxLen,仅小写 [a-z0-9-],首字符 [a-z0-9]。
func Valid(s string) bool {
	if len(s) == 0 || len(s) > MaxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// NewAppID 生成自助节点 ID:"app-" + 16 位小写 hex(8 字节 crypto/rand)。
func NewAppID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "app-" + hex.EncodeToString(b[:]), nil
}

// reserved 保留节点标识(内置/系统语义),客户端不得指定。
var reserved = map[string]struct{}{
	"embedded": {},
	"cloud":    {},
	"enroll":   {},
	"admin":    {},
	"root":     {},
	"node":     {},
	"static":   {},
	"local":    {},
	"default":  {},
}

// Reserved 判断节点标识是否为保留字。
func Reserved(s string) bool {
	_, ok := reserved[s]
	return ok
}
