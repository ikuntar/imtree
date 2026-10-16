// agent.go:agent 凭证(Q11:agent=L2 principal+scope 白名单)。
// agent_token 是一张由本服务 KeyRing 签发的 JWS(EdDSA),claims 复用 L2 形态:
// sub="agent:<id>"、aud="access"、agent=agent_id、scope=白名单子集、kind="agent"。
// 校验入口供 adapters.Authenticate(method="agent") 调用,成功即建立 L2 principal
// (与用户 access token 同构,仅主体前缀与 scope 语义不同;TTL ≤ 1h,Q11)。
package auth

import (
	"context"
	"strings"
	"time"
)

// agentPrefix agent 主体前缀(§2.3/Q11 principal 'agent:<id>')。
const agentPrefix = "agent:"

// 主体类别常量(Claims.Kind;Q11)。
const (
	KindUser  = "user"
	KindAgent = "agent"
)

// agentMaxTTL Q11:agent 凭证 TTL 上界 1h(超界收敛到上界,不做配置项)。
const agentMaxTTL = time.Hour

// agentScopeWhitelist Q11 scope 白名单,与 grants.perm DDL CHECK 同集,禁 admin:*。
var agentScopeWhitelist = map[string]bool{
	"svc:connect": true,
	"msg:send":    true,
	"file:read":   true,
	"file:write":  true,
	"dav:mount":   true,
}

// normalizeScope 校验并复制 scope 子集(空集/含白名单外元素 → ERR_SCOPE_DENIED)。
func normalizeScope(scope []string) ([]string, error) {
	if len(scope) == 0 {
		return nil, newErr(ErrCodeScopeDenied, "agent scope 不能为空(Q11 白名单)")
	}
	out := make([]string, 0, len(scope))
	for _, sc := range scope {
		if !agentScopeWhitelist[sc] {
			return nil, newErr(ErrCodeScopeDenied, "scope %q 不在白名单(§Q11 禁 admin:*)", sc)
		}
		out = append(out, sc)
	}
	return out, nil
}

// IssueAgentToken 签发 agent 凭证(Q11):TTL 收敛到 (0,1h];scope ⊆ 白名单。
// 仅签发+签名(不落 issued_tokens——agent jti 黑名单登记为后续里程碑,申报)。
func (s *Service) IssueAgentToken(ctx context.Context, agentID string, scope []string, ttl time.Duration) (string, error) {
	if agentID == "" {
		return "", newErr(ErrCodeNotAuthenticated, "agent_id 必填")
	}
	if ttl <= 0 || ttl > agentMaxTTL {
		ttl = agentMaxTTL
	}
	norm, err := normalizeScope(scope)
	if err != nil {
		return "", err
	}
	jti, err := newID()
	if err != nil {
		return "", err
	}
	now := s.Now().Unix()
	claims := &Claims{
		Sub: agentPrefix + agentID, Aud: "access", Exp: now + int64(ttl/time.Second),
		Iat: now, Nbf: now, Jti: jti, AgentID: agentID, Scope: norm, Kind: KindAgent,
	}
	return SignToken(s.Sign, claims)
}

// VerifyAgentToken 校验 agent 凭证(Q11):验签/alg 钉死/exp → sub="agent:<id>" →
// 非空 agent_id → scope 全落白名单。任一步失败回 *Error(§7 码,由调用方映射)。
// 成功返回 claims(kind=agent、scope 白名单子集),调用方据此建 L2 principal。
func (s *Service) VerifyAgentToken(ctx context.Context, token string) (*Claims, error) {
	claims, err := ParseToken(token, s.verify, s.Now().Unix())
	if err != nil {
		return nil, err
	}
	if claims.Aud != "access" {
		return nil, newErr(ErrCodeNotAuthenticated, "非 access 凭证")
	}
	if !strings.HasPrefix(claims.Sub, agentPrefix) || len(claims.Sub) <= len(agentPrefix) {
		return nil, newErr(ErrCodeNotAuthenticated, "principal 非 agent:<id> 形态")
	}
	if claims.AgentID == "" {
		return nil, newErr(ErrCodeNotAuthenticated, "agent 凭证缺 agent_id")
	}
	if _, err := normalizeScope(claims.Scope); err != nil {
		return nil, err // scope 越白名单 → ERR_SCOPE_DENIED
	}
	return claims, nil
}
