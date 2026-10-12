// 包内小工具:JSON 解析与错误匹配(避免 messages.go 手写字符串扫描)。
package store

import (
	"encoding/json"
	"strings"
)

// jsonUnmarshalBytes 容错解析 attachments JSON(Q12 schema)。
func jsonUnmarshalBytes(b []byte, v any) error { return json.Unmarshal(b, v) }

// errStrContains 错误串包含判断(isUniqueViolation 的驱动无关兜底)。
func errStrContains(err error, sub string) bool {
	return err != nil && strings.Contains(err.Error(), sub)
}
