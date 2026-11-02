// argon2.go:口令哈希(安全红线②)。旧占位是 sha256(password) 快散列,不抗
// GPU 暴破;本文件换成 argon2id(golang.org/x/crypto/argon2,IDKey)。
//
// 编码串格式(应用约定,schema.sql 注「argon2id/bcrypt 编码串,格式由应用约定」,
// 仿 PHC string format,字段以 $ 分隔,共 5 段):
//
//	argon2id$v=19$m=65536,t=3,p=2$<盐 base64(StdEncoding)>$<哈希 base64(StdEncoding)>
//
// 参数钉死:内存 64MiB(m=65536 KiB)、迭代 t=3、并行 p=2、盐 16 字节
// (crypto/rand)、哈希 32 字节。
//
// 旧串兼容(过渡期,申报升级路径):编码串若是纯 64 位小写 hex,判定为旧
// sha256(password) hex 形态,按 sha256 口径常量时间比对;登录成功后由
// adapters.AuthAdapter.authPassword 重算 argon2id 并 UPDATE users.pass_hash
// (登录即升级),存量旧串随用户登录自然清零,无需离线迁移脚本。
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// argon2id 钉死参数(见文件头;改动需同步评审,不做成配置项)。
const (
	argonVersion  = 19 // argon2 版本(v=19 = RFC 9106 定稿版)
	argonMemoryKB = 64 // 单位 MiB;编码串写 KiB:65536 KiB = 64 MiB
	argonIters    = 3  // t:时间成本(迭代)
	argonParall   = 2  // p:并行度
	argonSaltLen  = 16 // 盐字节数(crypto/rand)
	argonKeyLen   = 32 // 派生哈希字节数
	argonPrefix   = "argon2id"
)

// argon2 并发闸:每次派生要 64 MiB 内存(p=2 还会再乘并行度)。并发 50 次登录
// 最坏瞬时 3.2 GiB —— 2026-11-02 压测实测把 1.6 GiB 的目标规格直接打爆。
// 这里限制**同时进行**的派生数量:4 路 = 峰值 ~256 MiB,其余排队(登录本身是
// 低频操作,排队几十毫秒无感)。超时/取消由上层 HTTP 超时兜底。
var argonSlots = make(chan struct{}, 4)

func withArgonSlot(fn func()) {
	argonSlots <- struct{}{}
	defer func() { <-argonSlots }()
	fn()
}

// HashPassword 对明文口令做 argon2id 派生,返回编码串。
// 盐每次随机(同口令两次哈希结果不同,防彩虹表/跨用户比对)。
func HashPassword(password string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: 生成 argon2 盐: %w", err)
	}
	var hash []byte
	withArgonSlot(func() {
		hash = argon2.IDKey([]byte(password), salt, argonIters,
			argonMemoryKB*1024, argonParall, argonKeyLen)
	})
	return fmt.Sprintf("%s$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argonPrefix, argonVersion, argonMemoryKB*1024, argonIters, argonParall,
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(hash)), nil
}

// IsLegacySHA256Hash 判定编码串是否旧 sha256(password) hex 形态:恰 64 字符
// 且全为小写 hex 数字(0-9a-f)。新 argon2id 串含 '$'/大写 base64,不会误判。
// adapters 登录升级路径用它决定要不要重算回写。
func IsLegacySHA256Hash(encoded string) bool {
	if len(encoded) != 64 {
		return false
	}
	for i := 0; i < len(encoded); i++ {
		c := encoded[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// VerifyPasswordHash 校验口令与编码串;全路径常量时间比对。
// 兼容旧串:IsLegacySHA256Hash 为真时按 sha256(password) hex 比对(过渡期,
// 升级由登录路径完成,见文件头申报)。格式非法/参数段不识别一律拒(false)。
func VerifyPasswordHash(encoded, password string) bool {
	if IsLegacySHA256Hash(encoded) {
		sum := sha256.Sum256([]byte(password))
		return subtle.ConstantTimeCompare(
			[]byte(strings.ToLower(encoded)),
			[]byte(hex.EncodeToString(sum[:]))) == 1
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != argonPrefix || parts[1] != "v=19" {
		return false
	}
	m, t, p, ok := parseParams(parts[2])
	if !ok {
		return false
	}
	salt, err1 := base64.StdEncoding.DecodeString(parts[3])
	want, err2 := base64.StdEncoding.DecodeString(parts[4])
	if err1 != nil || err2 != nil || len(salt) == 0 || len(want) == 0 {
		return false
	}
	var got []byte
	withArgonSlot(func() {
		got = argon2.IDKey([]byte(password), salt, t, m, uint8(p), uint32(len(want)))
	})
	return subtle.ConstantTimeCompare(want, got) == 1
}

// dummyEncoded 固定假口令哈希:登录路径对「不存在的用户」也跑一次等价成本的
// argon2id 校验,抹平「用户存在性」的时序侧信道(审计 C2)。其明文口令在生成后
// 即丢弃,真实口令不可能命中之——且命中与否均被忽略,只用其成本。
var dummyEncoded = func() string {
	if h, err := HashPassword("imtree-timing-equalizer"); err == nil {
		return h
	}
	// 熵源异常极端情形退化为固定合法编码串(仍走完整 argon2id KDF 路径)。
	return "argon2id$v=19$m=65536,t=3,p=2$MDEyMzQ1Njc4OWFiY2RlZg==$YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU="
}()

// DummyVerifyPassword 供登录路径在「用户不存在」分支调用:执行一次与真实口令校验
// 等价成本的 argon2id 派生(同参数、常量时间比对),再统一返回认证失败,使「存在 /
// 不存在」两种情形的耗时可忽略不计(审计 C2 防用户枚举)。
// 返回值恒作废——调用方只借其成本,不得据此放行。
func DummyVerifyPassword(password string) bool {
	return VerifyPasswordHash(dummyEncoded, password)
}

// parseParams 解 "m=65536,t=3,p=2" 成本参数段;键序固定 m,t,p,严格校验。
func parseParams(s string) (m, t, p uint32, ok bool) {
	fields := strings.Split(s, ",")
	if len(fields) != 3 {
		return 0, 0, 0, false
	}
	vals := make([]uint64, 3)
	keys := [3]string{"m", "t", "p"}
	for i, f := range fields {
		kv := strings.SplitN(f, "=", 2)
		if len(kv) != 2 || kv[0] != keys[i] {
			return 0, 0, 0, false
		}
		v, err := strconv.ParseUint(kv[1], 10, 32)
		if err != nil {
			return 0, 0, 0, false
		}
		vals[i] = v
	}
	return uint32(vals[0]), uint32(vals[1]), uint32(vals[2]), true
}
