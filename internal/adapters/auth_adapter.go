// auth_adapter.go:*auth.Service → api.Authenticator 分派薄适配。
// Authenticate(method,p) 按 §2.3 method 词表分派:
//   - password:     按 identifier(缺省 username)查 users(name/id/email)→ 校验 pass_hash → IssuePair;
//   - email_code:   邮箱+验证码登录(一次性消费 login 码)→ IssuePair;
//   - access_token: VerifyAccess;过期(TV-06)回退 Rotate 换新对(§3.1 滑动续期);
//   - l1_token:     proof 指纹 BindL1 首用绑定(TV-12)→ RedeemL1 消耗 → IssuePair;
//   - agent(agent_token): VerifyAgentToken(Q11 L2 principal+scope 白名单)→ 复用现凭证;
//   - node_cert:    由 api 节点口按 mTLS 客户端证书 CN 直接鉴权(§3.3),不经本适配器;
//     误入本入口一律拒(不发放用户/agent 凭证);
//   - 其余未知 method → ERR_NOT_AUTHENTICATED。
//
// 失败错误一律 *auth.Error 或其派生("ERR_XXX: …" 串形态,api.authErrToCode
// 前缀解析,§7);UserID 统一主凭证串 "user:<id>"(§2.3 AUTH_OK.user_id)。
package adapters

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"imtree/internal/api"
	"imtree/internal/auth"
	"imtree/internal/frame"
	"imtree/internal/store"
)

// AuthAdapter 鉴权面适配:凭证服务 + 裸库句柄(users 直查用)。
type AuthAdapter struct {
	Svc *auth.Service
	DB  *store.DB
	// VerifyPassword pass_hash 校验策略注入位。默认 auth.VerifyPasswordHash:
	// argon2id 编码串校验(兼容旧 sha256 hex 串,过渡期口径见 internal/auth/
	// argon2.go 文件头)。测试可注入桩替换本字段。
	VerifyPassword func(passHash, password string) bool
	// AllowEmailLogin 邮箱验证码登录开关(nil 默认允许,向后兼容);生产注入
	// mail Manager.LoginCodeEnabled,动态配置关闭后立即拒登。
	AllowEmailLogin func() bool
}

var _ api.Authenticator = (*AuthAdapter)(nil)

// NewAuthAdapter 组装;svc/db 必须非 nil(auth.NewService 已强检查 Sign/Verify)。
func NewAuthAdapter(svc *auth.Service, db *store.DB) *AuthAdapter {
	return &AuthAdapter{Svc: svc, DB: db, VerifyPassword: auth.VerifyPasswordHash}
}

// Authenticate api 前置闸已做 Validate(proto_version/method/device_id 必填)。
func (a *AuthAdapter) Authenticate(method string, p *frame.AuthPayload) (*api.AuthenticateResult, error) {
	ctx := context.Background()
	deviceID := *p.DeviceID

	switch method {
	case "password":
		return a.authPassword(ctx, p, deviceID)
	case "email_code":
		return a.authEmailCode(ctx, p, deviceID)
	case "access_token":
		return a.authAccessToken(ctx, p, deviceID)
	case "l1_token":
		return a.authL1(ctx, p, deviceID)
	case "node_cert":
		// 节点证书鉴权在 api 层按节点口 mTLS 客户端证书 CN 处理(§3.3),
		// 不使用 users 账号/口令;此处仅兜底拒陌生调用路径。
		return nil, &auth.Error{Code: auth.ErrCodeNotAuthenticated,
			Message: "node_cert 仅接受节点口 mTLS 证书鉴权"}
	case "agent", "agent_token":
		// Q11:agent 凭证=L2 principal(scope 白名单)。帧层 method 词表写 agent_token,
		// 产品口径简写 agent;两者同入口(侵入最小:复用 p.Token 承载 agent_token)。
		return a.authAgent(ctx, p)
	default: // 未知 method(§2.3 词表外一律拒)
		return nil, &auth.Error{Code: auth.ErrCodeNotAuthenticated,
			Message: fmt.Sprintf("不支持的 method %q(§2.3)", method)}
	}
}

// authAgent agent 登录(§Q11):验签发的 agent_token(EdDSA)→ 成功建 L2 principal,
// 主体形如 "agent:<id>"(§2.3 AUTH_OK.user_id),claims 带 kind=agent/scope 白名单。
// 无效/坏 token → *auth.Error(ERR_NOT_AUTHENTICATED/ERR_TOKEN_EXPIRED/ERR_SCOPE_DENIED)。
// agent 不落 devices(无设备绑定语义),故不做 UpsertDevice。
func (a *AuthAdapter) authAgent(ctx context.Context, p *frame.AuthPayload) (*api.AuthenticateResult, error) {
	if p.Token == "" {
		return nil, auth.ErrNotAuthenticated
	}
	claims, err := a.Svc.VerifyAgentToken(ctx, p.Token)
	if err != nil {
		return nil, err
	}
	exp := time.Unix(claims.Exp, 0).UTC().Format(time.RFC3339)
	return &api.AuthenticateResult{
		AuthResult: api.AuthResult{
			UserID:    claims.Sub,
			ExpiresAt: exp,
			IsAgent:   true,
			Scopes:    append([]string(nil), claims.Scope...),
		}, // agent:<id>
		OK: &frame.AuthOKPayload{ExpiresAt: &exp}, // 复用现 agent 凭证,不换新
	}, nil
}

// authPassword 查 users 身份标识 → pass_hash 校验 → UpsertDevice(元数据登记)
// → IssuePair(access+refresh,§3.1)。
// 标识路由(2026-12-19):identifier 优先、缺省回落 username;含 @ 按规范化邮箱
// 查 users.email,不含 @ 先查 users.name 未命中再查 users.id。未命中统一跑一次
// DummyVerifyPassword 后返回 ErrUserNotFound(防枚举/抹平时序)。
func (a *AuthAdapter) authPassword(ctx context.Context, p *frame.AuthPayload, deviceID string) (*api.AuthenticateResult, error) {
	ident := strings.TrimSpace(p.Identifier)
	if ident == "" {
		ident = strings.TrimSpace(p.Username)
	}
	if ident == "" || p.Password == "" {
		return nil, auth.ErrNotAuthenticated
	}
	var uid, passHash string
	var err error
	if strings.Contains(ident, "@") {
		var normEmail string
		if normEmail, err = auth.NormalizeEmail(ident); err != nil {
			auth.DummyVerifyPassword(p.Password)
			return nil, auth.ErrUserNotFound
		}
		err = a.DB.QueryRow(ctx,
			`SELECT id, pass_hash FROM users WHERE email=? LIMIT 1`, normEmail).
			Scan(&uid, &passHash)
		if errors.Is(err, sql.ErrNoRows) {
			auth.DummyVerifyPassword(p.Password)
			return nil, auth.ErrUserNotFound
		}
	} else {
		err = a.DB.QueryRow(ctx,
			`SELECT id, pass_hash FROM users WHERE name=? LIMIT 1`, ident).
			Scan(&uid, &passHash)
		if errors.Is(err, sql.ErrNoRows) {
			err = a.DB.QueryRow(ctx,
				`SELECT id, pass_hash FROM users WHERE id=? LIMIT 1`, ident).
				Scan(&uid, &passHash)
			if errors.Is(err, sql.ErrNoRows) {
				// 不区分「无此人/口令错」(防枚举,同 auth 码口径);审计 C2:对不存在的
				// 用户也跑一次等价成本的 argon2id 校验,抹平「账号存在性」的时序侧信道,
				// 与下方口令错路径返回同一错误。
				auth.DummyVerifyPassword(p.Password)
				return nil, auth.ErrUserNotFound
			}
		}
	}
	if err != nil {
		return nil, &auth.Error{Code: auth.ErrCodeInternal, Message: fmt.Sprintf("查用户: %v", err)}
	}
	if !a.VerifyPassword(passHash, p.Password) {
		return nil, auth.ErrUserNotFound
	}
	// 登录即升级(过渡期口径,见 internal/auth/argon2.go 文件头):原串是旧
	// sha256 hex 形态时,口令已验对,重算 argon2id 回写 users.pass_hash,
	// 存量旧串随登录自然清零。回写失败不影响本次登录(下次登录再试)。
	if auth.IsLegacySHA256Hash(passHash) {
		a.upgradePassHash(ctx, uid, p.Password)
	}
	return a.issuePair(ctx, uid, deviceID, deviceUA(p), "")
}

// authEmailCode 邮箱+验证码登录(2026-12-19 拍板):规范化邮箱 → 查绑定用户
// (不存在/未绑定统一 ErrEmailCodeInvalid 防枚举)→ 校验并一次性消费 login 码
// → issuePair(停用拦截/设备登记/签发双凭证)。
func (a *AuthAdapter) authEmailCode(ctx context.Context, p *frame.AuthPayload, deviceID string) (*api.AuthenticateResult, error) {
	if a.AllowEmailLogin != nil && !a.AllowEmailLogin() {
		return nil, auth.ErrMailUnavailable
	}
	if strings.TrimSpace(p.Email) == "" || strings.TrimSpace(p.Code) == "" {
		return nil, auth.ErrNotAuthenticated
	}
	normEmail, err := auth.NormalizeEmail(p.Email)
	if err != nil {
		return nil, auth.ErrEmailCodeInvalid
	}
	var uid string
	err = a.DB.QueryRow(ctx,
		`SELECT id FROM users WHERE email=? LIMIT 1`, normEmail).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, auth.ErrEmailCodeInvalid
	}
	if err != nil {
		return nil, &auth.Error{Code: auth.ErrCodeInternal, Message: fmt.Sprintf("查邮箱用户: %v", err)}
	}
	if err := a.Svc.VerifyAndConsumeEmailCode(ctx, normEmail, uid,
		auth.EmailPurposeLogin, strings.TrimSpace(p.Code)); err != nil {
		return nil, err
	}
	return a.issuePair(ctx, uid, deviceID, deviceUA(p), "")
}

// upgradePassHash 登录升级回写:argon2id 重算 + UPDATE users.pass_hash。
func (a *AuthAdapter) upgradePassHash(ctx context.Context, uid, password string) {
	encoded, err := auth.HashPassword(password)
	if err != nil {
		return
	}
	_ = a.DB.InTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx,
			`UPDATE users SET pass_hash=? WHERE id=?`, encoded, uid)
		return err
	})
}

// resultWithPair 以新签发双凭证组装 AUTH_OK(§2.3 access/refresh/expires_at)。
func (a *AuthAdapter) resultWithPair(uid, deviceID, devicePubkey string, pair *auth.TokenPair) *api.AuthenticateResult {
	exp := time.Unix(pair.ExpiresAt, 0).UTC().Format(time.RFC3339)
	ok := &frame.AuthOKPayload{
		AccessToken:  pair.AccessToken,
		RefreshToken: pair.RefreshToken,
		ExpiresAt:    &exp,
	}
	return &api.AuthenticateResult{
		AuthResult: api.AuthResult{
			UserID:       "user:" + uid,
			DeviceID:     deviceID,
			ExpiresAt:    exp,
			DevicePubkey: devicePubkey,
		},
		OK: ok,
	}
}

// authAccessToken 双义(§3.1):token 为有效 access→断线重连免密复用;
// 否则按 refresh 轮换换新对(过期/吊销语义由 Rotate 精确返回,含 TV-07 重用检测)。
// 安全绑定:强制校验 token 内 claims.DeviceID 与 AUTH 请求 device_id 一致,
// 并以 claims.DeviceID 作为权威会话设备号,防幽灵会话与吊销绕过。
func (a *AuthAdapter) authAccessToken(ctx context.Context, p *frame.AuthPayload, deviceID string) (*api.AuthenticateResult, error) {
	if p.Token == "" {
		return nil, auth.ErrNotAuthenticated
	}
	if claims, err := a.Svc.VerifyAccess(ctx, p.Token); err == nil {
		if claims.DeviceID != "" && claims.DeviceID != deviceID {
			return nil, &auth.Error{Code: auth.ErrCodeDeviceMismatch, Message: "device_id 与访问令牌绑定设备不一致"}
		}
		uid, uerr := uidFromSub(claims.Sub)
		if uerr != nil {
			return nil, uerr
		}
		canonicalDev := deviceID
		if claims.DeviceID != "" {
			canonicalDev = claims.DeviceID
		}
		devPub, _ := a.Svc.GetDevicePubkey(ctx, uid, canonicalDev)
		exp := time.Unix(claims.Exp, 0).UTC().Format(time.RFC3339)
		return &api.AuthenticateResult{
			AuthResult: api.AuthResult{
				UserID:       "user:" + uid,
				DeviceID:     canonicalDev,
				ExpiresAt:    exp,
				DevicePubkey: devPub,
			},
			OK: &frame.AuthOKPayload{ExpiresAt: &exp}, // 复用现 access,不换新对
		}, nil
	} else if auth.CodeOf(err) == auth.ErrCodeAccountDisabled {
		return nil, err
	}
	pair, err := a.Svc.RotateForDevice(ctx, p.Token, deviceID) // refresh 续期(§3.1 滑动+设备绑定)
	if err != nil {
		return nil, err // Rotate 的错已含 expired/revoked/重用/设备不符语义
	}
	canonicalDev := deviceID
	var uid string
	var uerr error
	if c, e := a.Svc.VerifyAccess(ctx, pair.AccessToken); e == nil {
		uid, uerr = uidFromSub(c.Sub)
		if c.DeviceID != "" {
			canonicalDev = c.DeviceID
		}
	} else {
		uid, uerr = uidFromSub(mustSub(a.Svc, ctx, pair.AccessToken))
	}
	if uerr != nil {
		return nil, uerr
	}
	devPub, _ := a.Svc.GetDevicePubkey(ctx, uid, canonicalDev)
	return a.resultWithPair(uid, canonicalDev, devPub, pair), nil
}

// authL1 一次性核销码登录(§3.2 两段式):proof 公钥指纹首用绑定(TV-12,换 kid
// 再绑=ERR_DEVICE_MISMATCH)→ RedeemL1 消耗(单事务防双花)→ IssuePair。
func (a *AuthAdapter) authL1(ctx context.Context, p *frame.AuthPayload, deviceID string) (*api.AuthenticateResult, error) {
	if p.Token == "" || p.Proof == nil {
		return nil, auth.ErrNotAuthenticated // L1 首用必须携带 proof(§3.2)
	}
	// 真校验 proof 签名(§3.2):以「经验签公钥」的指纹 kid 首用绑定,证明提交者
	// 实际持有该公钥私钥。原实现直接用未验签的 Pubkey 指纹当 kid → 填他人公钥即可
	// 抢绑(P1 缺口);现失败即 ErrBadProof(ERR_DEVICE_MISMATCH),不再落入 BindL1。
	kid, err := auth.VerifyProof(auth.HashCode(p.Token), deviceID,
		&auth.Proof{PubkeyB64: p.Proof.Pubkey, SigB64: p.Proof.Sig})
	if err != nil {
		return nil, err
	}
	if err := a.Svc.BindL1(ctx, p.Token, kid); err != nil {
		return nil, err // 过期/换 kid(TV-12)语义在 BindL1
	}
	uid, err := a.Svc.RedeemL1(ctx, p.Token)
	if err != nil {
		return nil, err
	}
	return a.issuePair(ctx, uid, deviceID, deviceUA(p), kid)
}

// deviceUA 从 AUTH.client_caps 取可读设备名(第三批 #7):优先 device_name,
// 兼容 ua;都没有则空串(不回退 HTTP User-Agent —— 帧面 TCP 连接没有该头,
// 两条路径口径会不一致,宁可空着由前端补)。长度按 120 rune 截断防灌库。
func deviceUA(p *frame.AuthPayload) string {
	if p == nil {
		return ""
	}
	for _, k := range []string{"device_name", "ua"} {
		if v, ok := p.ClientCaps[k].(string); ok {
			if v = strings.TrimSpace(v); v != "" {
				r := []rune(v)
				if len(r) > 120 {
					v = string(r[:120])
				}
				return v
			}
		}
	}
	return ""
}

// issuePair 登录收尾:设备登记(同 device_id 顶号由 api 注册表踢线,§3.4)→
// 签发 L2 双凭证(§3.1)→ 更新设备 cnf 公钥绑定(L1 写入经验签 kid,口令/邮箱清空)。
func (a *AuthAdapter) issuePair(ctx context.Context, uid, deviceID, ua, devicePubkey string) (*api.AuthenticateResult, error) {
	// 停用拦截必须在设备登记**之前**:UpsertDevice 会把 devices.revoked 复位成
	// 0(重新登录=设备恢复可用),先登记再拒绝会留下一个"已解封"的设备行。
	if err := a.Svc.EnsureActive(ctx, uid); err != nil {
		return nil, err
	}
	if _, err := a.Svc.UpsertDevice(ctx, uid, deviceID, "", ua); err != nil {
		return nil, err
	}
	_ = a.Svc.BindDevicePubkey(ctx, uid, deviceID, devicePubkey)
	pair, err := a.Svc.IssuePair(ctx, uid, deviceID)
	if err != nil {
		return nil, err
	}
	return a.resultWithPair(uid, deviceID, devicePubkey, pair), nil
}

// uidFromSub "user:<id>" → <id>(§2.3 principal 语义)。
func uidFromSub(sub string) (string, error) {
	if len(sub) > 5 && sub[:5] == "user:" {
		return sub[5:], nil
	}
	return "", &auth.Error{Code: auth.ErrCodeNotAuthenticated, Message: "principal 形态非法"}
}

// mustSub 从 access 反查 sub(轮换路径兜底用;失败回空串)。
func mustSub(svc *auth.Service, ctx context.Context, token string) string {
	if c, err := svc.VerifyAccess(ctx, token); err == nil {
		return c.Sub
	}
	return ""
}
