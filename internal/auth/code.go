// L1 一次性核销码与邀请码:生成、哈希、格式校验。
// PROTOCOL §3.2/PARAMS:码=Crockford base32 ≈130bit、只存 code_hash、明文不落库。
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"strings"
)

// Crockford base32 全字母表(32 字符,大写),显式剔除易混字符 I/L/O/U
// (§3.2「Crockford base32 去易混字符」;与 RFC4648 base32hex 集不同)。
const crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// L1 码位预算:26 字符 base32hex = 130bit(§3.2「Crockford base32 ≈130bit」)。
// 26*5=130 位恰好整除,无尾位浪费;熵=130bit,暴破空间 2^130。
const l1CodeChars = 26

// inviteCodeChars 邀请码同用 Crockford 但 20 字符=100bit(文档未钉死邀请码位数,
// Q10 只钉「码只存哈希」;100bit 对齐常见邀请制实践,申报待拍板)。
const inviteCodeChars = 20

// GenerateCode 生成 n 个 Crockford base32 字符(字母表无 I/L/O/U)的密码学随机码。
// 从随机字节流按 5bit 一组顺序取字符(组间不相交→无模偏置),熵=5n bit;
// l1CodeChars 调用即 130bit(§3.2「Crockford base32 ≈130bit」)。
func GenerateCode(n int) (string, error) {
	if n <= 0 || n > 64 {
		return "", fmt.Errorf("auth: 码长非法 %d", n)
	}
	out := make([]byte, n)
	var buf uint64 // 位缓冲(消费后即移除)
	bits := 0
	for i := 0; i < n; {
		if bits < 5 {
			var chunk [1]byte
			if _, err := rand.Read(chunk[:]); err != nil {
				return "", fmt.Errorf("auth: 随机源: %w", err)
			}
			buf = (buf << 8) | uint64(chunk[0])
			bits += 8
		}
		bits -= 5
		out[i] = crockfordAlphabet[(buf>>bits)&0x1F]
		buf &= (1 << bits) - 1 // 丢弃已消费低位
		i++
	}
	return string(out), nil
}

// GenerateL1Code L1 一次性核销码(≈130bit,§3.2)。
func GenerateL1Code() (string, error) { return GenerateCode(l1CodeChars) }

// GenerateInviteCode 邀请码(100bit,Q10)。
func GenerateInviteCode() (string, error) { return GenerateCode(inviteCodeChars) }

// NormalizeCode 客户端提交码归一化:大写、剥连字符/空格(Crockford 校验位/分隔符容忍);
// 仅保留字母表内字符,出现非法字符返回错误(拒 L/I/O/U 等易混字符误输)。
func NormalizeCode(s string) (string, error) {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(s)) {
		switch {
		case r == '-' || r == ' ' || r == '_':
			continue // 分隔符直接剥离(二维码/文本排版容忍)
		case (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z'):
			if r == 'I' || r == 'L' || r == 'O' || r == 'U' {
				return "", newErr(ErrCodeNotAuthenticated, "码含易混字符 %c(Crockford 字母表外)", r)
			}
			b.WriteRune(r)
		default:
			return "", newErr(ErrCodeNotAuthenticated, "码含非法字符 %q", r)
		}
	}
	return b.String(), nil
}

// HashCode code_hash = SHA-256(归一化码) 十六进制小写。
// 只存哈希(§3.2/Q10「码只存哈希,明文只出现在二维码/文本」)。
// 码熵 100~130bit 远超任何字典,SHA-256 无需加盐(单事务核销兜并发)。
func HashCode(code string) string {
	sum := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(code))))
	return fmt.Sprintf("%x", sum)
}

// hashToken token/access/refresh 的存储哈希(jti 黑名单与 token_hash 列用)。
func hashToken(tok string) string {
	sum := sha256.Sum256([]byte("imtree-token-v1|" + tok))
	return fmt.Sprintf("%x", sum)
}

// constantTimeEqHex 十六进制哈希恒定时间比较(防按响应时间侧信道枚举码)。
func constantTimeEqHex(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
