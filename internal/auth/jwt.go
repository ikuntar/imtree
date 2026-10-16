// JWT 钉死 EdDSA(PROTOCOL §3.1:「alg 非 EdDSA 一律拒」)。
// stdlib 自实现(JWS 紧凑序 + RFC 8037 EdDSA 头 alg="EdDSA"),不引第三方库:
// ① go.mod 保持无 go.sum 联网依赖;② 杜绝 golang-jwt 历史 alg 混淆攻击面
// ——解析侧只接受白名单 {alg:"EdDSA"},kid 头必须命中 KeyRing 活跃密钥。
package auth

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// jwtB64 URL-safe 无填充(§JWS 紧凑序)。
var jwtB64 = base64.RawURLEncoding

// Issuer 本服务 JWT 签发者标识(§3.1 iss 声明)。签发侧统一写入、验签侧强断言
// 相等——防跨服务/跨环境 token 混用(审计 C2)。签发侧若显式设置 iss,须用本值。
const Issuer = "imtree"

// Claims L2/L1/agent 通用声明集(字段命名对齐 §3/Q11:
// sub=user:<id>|agent 主体、aud=access|refresh、jti、cnf、scope、agent_id)。
type Claims struct {
	Iss      string   `json:"iss,omitempty"`
	Sub      string   `json:"sub"`               // "user:<id>"(§3.2 principal 语义)
	Aud      string   `json:"aud"`               // "access" | "refresh"
	Exp      int64    `json:"exp"`               // unix 秒
	Iat      int64    `json:"iat"`               // unix 秒
	Nbf      int64    `json:"nbf,omitempty"`     // 生效时刻(unix 秒);0=未设,存在且 now<nbf 则拒(C2)
	Jti      string   `json:"jti"`               // 凭证唯一 id(黑名单键,Q11)
	CnfKty   string   `json:"cnf_kty,omitempty"` // "OKP"|"ed25519"(首用绑定,§3.2 DPoP 式)
	CnfX     string   `json:"cnf_x,omitempty"`   // 绑定公钥 base64url 裸 32 字节
	DeviceID string   `json:"did,omitempty"`     // 绑定设备(§3.2「此后凭证只认该设备」)
	AgentID  string   `json:"agent,omitempty"`   // Q11 agent_id(agent 凭证才有)
	Scope    []string `json:"scope,omitempty"`   // Q11 白名单 scope(agent 凭证才有)
	Kind     string   `json:"kind,omitempty"`    // 主体类别:user|agent(Q11 agent 凭证才有;只增不改)
}

// header JWS 头:只允许 {"alg":"EdDSA","typ":"JWT","kid":...}。
type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// SignToken 用 KeyRing 当前密钥(pki.KeyRing 的接口化抽象=signFn)签 JWS。
// kid 由调用方注入(签名函数返回),alg 恒 "EdDSA"。
func SignToken(sign func(payload []byte) (kid string, sig []byte, err error), claims *Claims) (string, error) {
	// 统一注入 iss:调用方未显式设置时补本服务签发者标识(§3.1;验签侧强断言)。
	// 复制后写入,不改动调用方持有的 claims。
	if claims.Iss == "" {
		cp := *claims
		cp.Iss = Issuer
		claims = &cp
	}
	hb, err := json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "JWT", Kid: ""})
	if err != nil {
		return "", err
	}
	// 先签 signing-input 拿 kid 再回填头——两遍:先占位签一次拿 kid,
	// 头含 kid 后重签(头进签名输入,不能事后改)。
	kid, _, err := sign(append([]byte(nil), hb...))
	if err != nil {
		return "", err
	}
	hb, err = json.Marshal(jwtHeader{Alg: "EdDSA", Typ: "JWT", Kid: kid})
	if err != nil {
		return "", err
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := jwtB64.EncodeToString(hb) + "." + jwtB64.EncodeToString(cb)
	kid2, sig, err := sign([]byte(signingInput))
	if err != nil {
		return "", err
	}
	if kid2 != kid {
		return "", fmt.Errorf("auth: kid 不稳定(%s≠%s),密钥环异常", kid, kid2)
	}
	return signingInput + "." + jwtB64.EncodeToString(sig), nil
}

// verifyFn 验签抽象:按 kid 取公钥验 Ed25519 签名(pki.KeyRing.Verify 适配)。
type verifyFn func(kid string, msg, sig []byte) error

// ParseToken 拆 JWS 并返回未验签部分;任何一步非法返回 ErrBadToken
// (§3.1「alg 非 EdDSA 一律拒」在头校验处执行,含 none/HS256/ES256 等)。
func ParseToken(token string, verify verifyFn, now int64) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, ErrBadToken
	}
	hb, err := jwtB64.DecodeString(parts[0])
	if err != nil {
		return nil, ErrBadToken
	}
	var h jwtHeader
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, ErrBadToken
	}
	// 钉死点:alg 必须恰为 "EdDSA"(ES256/HS256/none/混合大小写全拒,§3.1)
	if h.Alg != "EdDSA" {
		return nil, newErr(ErrCodeNotAuthenticated, "token alg=%q 非 EdDSA,拒收(§3.1 钉死)", h.Alg)
	}
	if h.Kid == "" {
		return nil, ErrBadToken
	}
	sig, err := jwtB64.DecodeString(parts[2])
	if err != nil {
		return nil, ErrBadToken
	}
	msg := parts[0] + "." + parts[1]
	if err := verify(h.Kid, []byte(msg), sig); err != nil {
		return nil, newErr(ErrCodeTokenRevoked, "验签失败(kid=%s):签名无效或密钥已退役", h.Kid)
	}
	cb, err := jwtB64.DecodeString(parts[1])
	if err != nil {
		return nil, ErrBadToken
	}
	var c Claims
	// 不开 DisallowUnknownFields:JWS 载荷遵守 PROTOCOL 头「字段只增不删」向前
	// 兼容原则——未知 claim 字段忽略而非拒收(钉死的是 alg,不是载荷宽度)。
	if err := json.Unmarshal(cb, &c); err != nil {
		return nil, ErrBadToken
	}
	if c.Jti == "" || c.Sub == "" || c.Aud == "" || c.Exp <= 0 {
		return nil, ErrBadToken
	}
	// iss 必须恰为本服务签发常量(§3.1;审计 C2:跨服务/跨环境 token 一律拒)
	if c.Iss != Issuer {
		return nil, newErr(ErrCodeNotAuthenticated, "token iss=%q 非本服务签发者 %q,拒收", c.Iss, Issuer)
	}
	// nbf:存在(>0)且 now < nbf → 尚未生效,拒(审计 C2)
	if c.Nbf > 0 && now < c.Nbf {
		return nil, newErr(ErrCodeNotAuthenticated, "token 尚未生效(nbf=%d > now=%d),拒收", c.Nbf, now)
	}
	if c.Exp <= now {
		return nil, ErrTokenExpired // TV-06:过期归 ERR_TOKEN_EXPIRED(401)
	}
	return &c, nil
}
