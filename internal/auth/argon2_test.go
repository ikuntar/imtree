// argon2_test.go:口令哈希(安全红线②)回归(审计 D2 #2)。
// 覆盖编码串格式钉死、随机盐、正/误口令、逐段篡改、旧 sha256 串兼容升级、
// parseParams 畸形参数拒收。纯函数,无需 DB 基座。
package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// tamperFirstB64 把 base64 段首字符换成一个不同的合法 base64 字符(保持可解码、
// 长度不变,但解码字节必变)——用于盐/哈希段篡改。
func tamperFirstB64(s string) string {
	if s == "" {
		return s
	}
	b := []byte(s)
	if b[0] == 'A' {
		b[0] = 'B'
	} else {
		b[0] = 'A'
	}
	return string(b)
}

func TestPasswordHashUpgradeAndVerifyNegative(t *testing.T) {
	const pwd = "correct horse battery staple"

	// ① 编码串格式钉死:5 段、前缀 argon2id、v=19、m=65536,t=3,p=2
	enc, err := HashPassword(pwd)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	parts := strings.Split(enc, "$")
	if len(parts) != 5 {
		t.Fatalf("编码串应 5 段,实际 %d 段:%q", len(parts), enc)
	}
	if parts[0] != argonPrefix {
		t.Fatalf("前缀应 %q,实际 %q", argonPrefix, parts[0])
	}
	if parts[1] != "v=19" {
		t.Fatalf("版本应 v=19,实际 %q", parts[1])
	}
	if parts[2] != "m=65536,t=3,p=2" {
		t.Fatalf("参数段应 m=65536,t=3,p=2,实际 %q", parts[2])
	}
	if salt, e := base64.StdEncoding.DecodeString(parts[3]); e != nil || len(salt) != argonSaltLen {
		t.Fatalf("盐段应 base64 StdEncoding %d 字节,实际 len=%d err=%v", argonSaltLen, len(salt), e)
	}
	if h, e := base64.StdEncoding.DecodeString(parts[4]); e != nil || len(h) != argonKeyLen {
		t.Fatalf("哈希段应 base64 StdEncoding %d 字节,实际 len=%d err=%v", argonKeyLen, len(h), e)
	}

	// ① 同口令两次盐随机 → 整串不同、盐段不同
	enc2, err := HashPassword(pwd)
	if err != nil {
		t.Fatalf("HashPassword#2: %v", err)
	}
	if enc == enc2 {
		t.Fatal("同口令两次哈希应因随机盐而不同(防彩虹表)")
	}
	if strings.Split(enc2, "$")[3] == parts[3] {
		t.Fatal("两次盐段应不同(随机盐)")
	}

	// ② 正确口令验过 / 错口令拒
	if !VerifyPasswordHash(enc, pwd) {
		t.Fatal("正确口令应通过")
	}
	if VerifyPasswordHash(enc, "wrong-password") {
		t.Fatal("错误口令应拒")
	}

	// ③ 篡改任一段一律拒(段数/版本/参数/盐/哈希)
	tampered := map[string]string{
		"segments_missing": strings.Join(parts[:4], "$"),
		"segments_extra":   enc + "$extra",
		"version":          strings.Replace(enc, "v=19", "v=20", 1),
		"params":           strings.Replace(enc, "m=65536,t=3,p=2", "m=32768,t=3,p=2", 1),
		"salt": strings.Join([]string{
			parts[0], parts[1], parts[2], tamperFirstB64(parts[3]), parts[4]}, "$"),
		"hash": strings.Join([]string{
			parts[0], parts[1], parts[2], parts[3], tamperFirstB64(parts[4])}, "$"),
	}
	for name, bad := range tampered {
		if VerifyPasswordHash(bad, pwd) {
			t.Fatalf("篡改[%s]应拒,实际通过:%q", name, bad)
		}
	}

	// ④ IsLegacySHA256Hash 判定
	if !IsLegacySHA256Hash(strings.Repeat("a", 64)) {
		t.Fatal("64 位小写 hex 应判为旧串")
	}
	if IsLegacySHA256Hash(enc) {
		t.Fatal("argon2id 串不应判为旧串")
	}
	if IsLegacySHA256Hash(strings.Repeat("a", 63) + "A") {
		t.Fatal("含大写字符不应判为旧串")
	}
	if IsLegacySHA256Hash(strings.Repeat("a", 65)) {
		t.Fatal("65 字符不应判为旧串")
	}
	if IsLegacySHA256Hash(strings.Repeat("a", 63) + "$") {
		t.Fatal("含 '$' 不应判为旧串")
	}

	// ⑤ 旧 sha256 串升级路径:sha256(pwd) hex 旧串,正确口令验过、错口令拒
	sum := sha256.Sum256([]byte(pwd))
	legacy := hex.EncodeToString(sum[:])
	if !IsLegacySHA256Hash(legacy) {
		t.Fatalf("生成的旧串应被识别:%q", legacy)
	}
	if !VerifyPasswordHash(legacy, pwd) {
		t.Fatal("旧串正确口令应通过(过渡期兼容)")
	}
	if VerifyPasswordHash(legacy, "wrong-password") {
		t.Fatal("旧串错误口令应拒")
	}

	// ⑥ parseParams 畸形参数拒
	if m, it, p, ok := parseParams("m=65536,t=3,p=2"); !ok || m != 65536 || it != 3 || p != 2 {
		t.Fatalf("合法参数应解析成功:m=%d t=%d p=%d ok=%v", m, it, p, ok)
	}
	for name, bad := range map[string]string{
		"missing_seg": "m=65536,t=3",
		"extra_seg":   "m=65536,t=3,p=2,x=1",
		"key_order":   "t=3,m=65536,p=2",
		"non_numeric": "m=abc,t=3,p=2",
		"over_uint32": "m=4294967296,t=3,p=2",
		"missing_eq":  "m65536,t=3,p=2",
	} {
		if _, _, _, ok := parseParams(bad); ok {
			t.Fatalf("畸形参数[%s]=%q 应拒,实际 ok=true", name, bad)
		}
	}
}
