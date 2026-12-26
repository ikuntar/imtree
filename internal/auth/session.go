// L2 长会话凭证生命周期(§3.1/TV-07):access 2h + refresh 7d 滑动续期;
// 轮换即旧失效;**旧 refresh 重用=泄露信号→吊销该用户全部会话**。
// 簿记在 issued_tokens(auth.go Init 建):active→rotated|superseded|revoked。
package auth

import (
	"context"
	"database/sql"
	"time"
)

// TTL 参数(PARAMS「凭证与 PKI」拍板值);默认值与 config.Default() 一致,
// 运行期由 Service 从配置覆盖(cfg.Tokens.*)——2026-10-29 接线:此前是硬编码
// 常量,config.tokens.access_ttl 改了不生效(时序验证脚本抓到)。
const (
	defaultAccessTTL     = 2 * time.Hour       // access 2h(§3.1)
	defaultRefreshTTL    = 7 * 24 * time.Hour  // refresh 7d 滑动(§3.1)
	defaultSessionMaxAge = 30 * 24 * time.Hour // 累计 30 天强制重登(§3.1)
)

// TokenPair L2 双凭证(§3.1)。
type TokenPair struct {
	AccessToken   string
	RefreshToken  string
	ExpiresAt     int64 // access 过期(unix 秒)
	SessionMaxExp int64 // 临时会话硬上限(unix 秒;0=无独立上限)
}

// issueOneTx 单事务内签发一张 JWT 并登记 issued_tokens(禁嵌套 InTx:
// 单写队列下嵌套会死锁,Q8;外层事务统一提交)。
// sessionMaxExp > 0 时将 exp 夹取到 <= sessionMaxExp 并落库,refresh 轮换时继承该硬上限。
func (s *Service) issueOneTx(ctx context.Context, tx *sql.Tx, userID, deviceID,
	aud, familyJti string, sessionSince, sessionMaxExp int64, ttl time.Duration) (token, jti string, exp int64, err error) {
	jti, err = newID()
	if err != nil {
		return "", "", 0, err
	}
	now := s.Now().Unix()
	exp = now + int64(ttl/time.Second)
	if sessionMaxExp > 0 && exp > sessionMaxExp {
		exp = sessionMaxExp
	}
	if exp <= now {
		return "", "", 0, newErr(ErrCodeTokenExpired, "临时会话已达到最长有效期")
	}
	claims := &Claims{
		Sub: serviceID(userID), Aud: aud, Exp: exp, Iat: now, Nbf: now,
		Jti: jti, DeviceID: deviceID,
	}
	if aud == "access" {
		claims.Jti = jti
	}
	token, err = SignToken(s.Sign, claims)
	if err != nil {
		return "", "", 0, err
	}
	var maxExpArg any
	if sessionMaxExp > 0 {
		maxExpArg = sessionMaxExp
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO issued_tokens
		(jti,user_id,device_id,aud,token_hash,status,family_jti,session_since,issued_at,expires_at,session_max_exp)
		VALUES (?,?,?,?,?,'active',?,?,?,?,?)`,
		jti, userID, deviceID, aud, hashToken(token), familyJti, sessionSince, now, exp, maxExpArg); err != nil {
		return "", "", 0, newErr(ErrCodeInternal, "登记凭证: %v", err)
	}
	return token, jti, exp, nil
}

// IssuePair 登录成功签发 access+refresh(family=refresh 链根 jti,§3.1)。
func (s *Service) IssuePair(ctx context.Context, userID, deviceID string) (*TokenPair, error) {
	return s.IssuePairWithSessionTTL(ctx, userID, deviceID, 0)
}

// IssuePairWithSessionTTL 签发带绝对寿命硬上限的会话凭证(maxAge<=0 表示走默认 30 天策略)。
// 用于扫码临时登录等短时会话:后续 /v1/token/refresh 与重连均不可突破 session_max_exp。
func (s *Service) IssuePairWithSessionTTL(ctx context.Context, userID, deviceID string, maxAge time.Duration) (*TokenPair, error) {
	now := s.Now().Unix()
	var sessionMaxExp int64
	if maxAge > 0 {
		sessionMaxExp = now + int64(maxAge/time.Second)
	}
	var pair *TokenPair
	err := s.store.InTx(ctx, func(tx *sql.Tx) error {
		refresh, rjti, _, err := s.issueOneTx(ctx, tx, userID, deviceID, "refresh", "", now, sessionMaxExp, s.refreshTTL())
		if err != nil {
			return err
		}
		access, _, aexp, err := s.issueOneTx(ctx, tx, userID, deviceID, "access", rjti, now, sessionMaxExp, s.accessTTL())
		if err != nil {
			return err
		}
		pair = &TokenPair{AccessToken: access, RefreshToken: refresh, ExpiresAt: aexp, SessionMaxExp: sessionMaxExp}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return pair, nil
}

// Rotate refresh 轮换(§3.1):旧 refresh 一次性;**发现已轮换/已吊销的旧值再
// 被提交=重用(泄露信号)→ 吊销该用户全部会话**(TV-07)。
func (s *Service) Rotate(ctx context.Context, refreshToken string) (*TokenPair, error) {
	return s.RotateForDevice(ctx, refreshToken, "")
}

// RotateForDevice 同 Rotate,并在消费/轮换 refresh 之前校验 claims.DeviceID 与
// expectedDeviceID 一致(expectedDeviceID 非空且 claims.DeviceID 非空时生效)。
// 不匹配立即返回 ERR_DEVICE_MISMATCH 且不触碰 issued_tokens。
func (s *Service) RotateForDevice(ctx context.Context, refreshToken, expectedDeviceID string) (*TokenPair, error) {
	claims, err := ParseToken(refreshToken, s.verify, s.Now().Unix())
	if err != nil {
		return nil, err // ErrCodeTokenExpired / NotAuthenticated(jwt.go 语义)
	}
	if claims.Aud != "refresh" {
		return nil, newErr(ErrCodeNotAuthenticated, "非 refresh 凭证不可续期(§3.1)")
	}
	if expectedDeviceID != "" && claims.DeviceID != "" && claims.DeviceID != expectedDeviceID {
		return nil, newErr(ErrCodeDeviceMismatch, "device_id 与刷新令牌绑定设备不一致")
	}
	uid, err := userIDFrom(claims.Sub)
	if err != nil {
		return nil, err
	}
	// 停用账号不得续期(管理端停用会同时吊销凭证,这里是第二道闸:即便有人
	// 拿着吊销前的 refresh,也不能把会话续回来)。
	if err := s.EnsureActive(ctx, uid); err != nil {
		return nil, err
	}
	var pair *TokenPair
	var authErr error // 吊销类裁决:须**随事务提交**后再返回(回滚会撤销吊销写)
	kickCode, kickMsg := "", ""
	err = s.store.InTx(ctx, func(tx *sql.Tx) error {
		var status, family string
		var sessionSince int64
		var sessionMaxExp sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT status, COALESCE(family_jti,''), session_since, session_max_exp
			FROM issued_tokens WHERE jti=?`, claims.Jti).Scan(&status, &family, &sessionSince, &sessionMaxExp)
		if err == sql.ErrNoRows {
			// 未知 jti 按吊销处理(黑名单语义,§3.1)
			return newErr(ErrCodeTokenRevoked, "凭证不存在或已吊销")
		}
		if err != nil {
			return newErr(ErrCodeInternal, "查凭证: %v", err)
		}
		switch status {
		case "rotated":
			// ★ 重用检测(TV-07):旧值再用=泄露 → 全会话吊销(提交后回错)
			if err := s.revokeAllTx(ctx, tx, uid); err != nil {
				return err
			}
			kickCode = string(ErrCodeTokenRevoked)
			kickMsg = "refresh 重用(泄露信号),会话已吊销(TV-07)"
			authErr = newErr(ErrCodeTokenRevoked, "refresh 重用(泄露信号),已吊销该用户全部会话(TV-07)")
			return nil
		case "revoked", "superseded":
			return newErr(ErrCodeTokenRevoked, "凭证已吊销")
		}
		nowUnix := s.Now().Unix()
		// 临时会话硬上限(如扫码登录 2h):只吊销已到期的受限凭证,绝不误伤同
		// device_id 上的普通会话;仅当该设备没有剩余可用会话时才撤销设备。
		if sessionMaxExp.Valid && sessionMaxExp.Int64 > 0 && nowUnix >= sessionMaxExp.Int64 {
			if _, err := tx.ExecContext(ctx, `UPDATE issued_tokens SET status='revoked'
				WHERE user_id=? AND device_id=? AND status IN ('active','rotated')
				  AND session_max_exp IS NOT NULL AND session_max_exp <= ?`,
				uid, claims.DeviceID, sessionMaxExp.Int64); err != nil {
				return newErr(ErrCodeInternal, "吊销到期临时会话: %v", err)
			}
			var remaining int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM issued_tokens
				WHERE user_id=? AND device_id=? AND status='active'
				  AND (session_max_exp IS NULL OR session_max_exp > ?)`,
				uid, claims.DeviceID, nowUnix).Scan(&remaining); err != nil {
				return newErr(ErrCodeInternal, "查剩余设备会话: %v", err)
			}
			if remaining == 0 {
				if _, err := tx.ExecContext(ctx,
					`UPDATE devices SET token_hash='', revoked=1 WHERE user_id=? AND id=?`, uid, claims.DeviceID); err != nil {
					return newErr(ErrCodeInternal, "清到期临时设备凭证: %v", err)
				}
			}
			authErr = newErr(ErrCodeTokenExpired, "临时会话已到期,请重新登录")
			return nil
		}
		// active:累计 30 天强制重登(§3.1;吊销同样随事务提交)
		if nowUnix-sessionSince > int64(s.sessionMaxAge()/time.Second) {
			if err := s.revokeAllTx(ctx, tx, uid); err != nil {
				return err
			}
			kickCode = string(ErrCodeTokenExpired)
			kickMsg = "会话超 30 天,已强制重新登录"
			authErr = newErr(ErrCodeTokenExpired, "会话累计超 30 天,强制重新登录(§3.1)")
			return nil
		}
		// 轮换:旧置 rotated,签新对(继承 family、session_since 与 session_max_exp)
		if _, err := tx.ExecContext(ctx,
			`UPDATE issued_tokens SET status='rotated', last_used_at=? WHERE jti=?`,
			nowUnix, claims.Jti); err != nil {
			return newErr(ErrCodeInternal, "置 rotated: %v", err)
		}
		if family == "" {
			family = claims.Jti // 链根自指(容旧数据)
		}
		var carryMaxExp int64
		if sessionMaxExp.Valid {
			carryMaxExp = sessionMaxExp.Int64
		}
		refresh, _, _, err := s.issueOneTx(ctx, tx, uid, claims.DeviceID, "refresh", family, sessionSince, carryMaxExp, s.refreshTTL())
		if err != nil {
			return err
		}
		access, _, aexp, err := s.issueOneTx(ctx, tx, uid, claims.DeviceID, "access", family, sessionSince, carryMaxExp, s.accessTTL())
		if err != nil {
			return err
		}
		pair = &TokenPair{AccessToken: access, RefreshToken: refresh, ExpiresAt: aexp, SessionMaxExp: carryMaxExp}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if authErr != nil {
		if kickCode != "" {
			s.cleanPushUser(ctx, uid)
			if s.ukicker != nil {
				s.ukicker.KickUser(uid, kickCode, kickMsg)
			}
		} else if claims != nil && claims.DeviceID != "" {
			s.cleanPushDevice(ctx, uid, claims.DeviceID)
		}
		return nil, authErr // 吊销已随事务提交(TV-07/30 天路径)
	}
	return pair, nil
}

// revokeAllTx 吊销用户全部活凭证 + 清设备 token_hash(TV-07/登出/改密共用)。
func (s *Service) revokeAllTx(ctx context.Context, tx *sql.Tx, userID string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE issued_tokens SET status='revoked'
		WHERE user_id=? AND status IN ('active','rotated')`, userID); err != nil {
		return newErr(ErrCodeInternal, "吊销会话: %v", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE devices SET token_hash='' WHERE user_id=?`, userID); err != nil {
		return newErr(ErrCodeInternal, "清设备凭证: %v", err)
	}
	return nil
}

// RevokeAll 吊销该用户全部会话(改密/管理员吊销,§3.1)。
func (s *Service) RevokeAll(ctx context.Context, userID string) error {
	if err := s.store.InTx(ctx, func(tx *sql.Tx) error { return s.revokeAllTx(ctx, tx, userID) }); err != nil {
		return err
	}
	s.cleanPushUser(ctx, userID)
	return nil
}

// Logout 单设备登出:吊销该设备全部凭证并清其 token_hash(§3.1)。
func (s *Service) Logout(ctx context.Context, userID, deviceID string) error {
	err := s.store.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE issued_tokens SET status='revoked'
			WHERE user_id=? AND device_id=? AND status IN ('active','rotated')`, userID, deviceID); err != nil {
			return newErr(ErrCodeInternal, "吊销设备会话: %v", err)
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE devices SET token_hash='' WHERE user_id=? AND id=?`, userID, deviceID); err != nil {
			return newErr(ErrCodeInternal, "清设备凭证: %v", err)
		}
		return nil
	})
	if err == nil {
		s.cleanPushDevice(ctx, userID, deviceID)
	}
	return err
}

// DeviceSessionCapped 报告 (userID, deviceID) 当前是否处于带 session_max_exp
// 的受限会话(如扫码临时登录)。受限会话不得再自助签发 L1 码或批准新的扫码
// 登录,否则可借此换出无上限的普通会话,绕过临时会话硬上限(H-1)。
func (s *Service) DeviceSessionCapped(ctx context.Context, userID, deviceID string) (bool, error) {
	if deviceID == "" {
		return false, nil
	}
	var one int
	err := s.store.QueryRow(ctx, `SELECT 1 FROM issued_tokens
		WHERE user_id=? AND device_id=? AND status='active' AND session_max_exp IS NOT NULL
		LIMIT 1`, userID, deviceID).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, newErr(ErrCodeInternal, "查受限会话: %v", err)
	}
	return true, nil
}

// VerifyAccess access 校验(供 api/HTTP 数据面):验签+exp+jti 状态(§3.1)。
func (s *Service) VerifyAccess(ctx context.Context, token string) (*Claims, error) {
	claims, err := ParseToken(token, s.verify, s.Now().Unix())
	if err != nil {
		return nil, err
	}
	if claims.Aud != "access" {
		return nil, newErr(ErrCodeNotAuthenticated, "非 access 凭证")
	}
	var status string
	var disabled int
	err = s.store.QueryRow(ctx, `SELECT t.status, u.disabled
		FROM issued_tokens t
		JOIN users u ON u.id = t.user_id
		WHERE t.jti = ?`, claims.Jti).Scan(&status, &disabled)
	if err == sql.ErrNoRows {
		return nil, newErr(ErrCodeTokenRevoked, "凭证不存在或已吊销")
	}
	if err != nil {
		return nil, newErr(ErrCodeInternal, "查凭证: %v", err)
	}
	if disabled != 0 {
		return nil, ErrAccountDisabled
	}
	if status != "active" {
		return nil, newErr(ErrCodeTokenRevoked, "凭证状态 %s", status)
	}
	return claims, nil
}

// accessTTL/refreshTTL/sessionMaxAge 生效值(配置缺失或 ≤0 回落到协议默认)。
func (s *Service) accessTTL() time.Duration {
	if s.cfg != nil && s.cfg.Tokens.AccessTTL.Duration > 0 {
		return s.cfg.Tokens.AccessTTL.Duration
	}
	return defaultAccessTTL
}

func (s *Service) refreshTTL() time.Duration {
	if s.cfg != nil && s.cfg.Tokens.RefreshTTL.Duration > 0 {
		return s.cfg.Tokens.RefreshTTL.Duration
	}
	return defaultRefreshTTL
}

func (s *Service) sessionMaxAge() time.Duration {
	if s.cfg != nil && s.cfg.Tokens.RefreshForceRelogin.Duration > 0 {
		return s.cfg.Tokens.RefreshForceRelogin.Duration
	}
	return defaultSessionMaxAge
}
