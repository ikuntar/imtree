// Service:auth 包统一入口——持有 store 后端、签名密钥环、配置与时钟注入位。
// 后端经 stdlib 接口抽象(*store.DB 天然满足:InTx/QueryRow/Query),
// 本包不 import store 包,测试可用真实 SQLite 也可换 stub。
package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"

	"imtree/internal/config"
)

// Store 是 auth 依赖的最小写/读面(*store.DB 的方法子集)。
type Store interface {
	InTx(ctx context.Context, fn func(tx *sql.Tx) error) error
	QueryRow(ctx context.Context, query string, args ...any) *sql.Row
	Query(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// PushCleaner 吊销设备/用户时清理对应推送订阅的可选钩子(*store.DB 天然满足)。
// devices 为软吊销(revoked=1),外键级联不会触发,故在 auth 吊销路径显式调用。
type PushCleaner interface {
	DeletePushSubscriptionsByDevice(ctx context.Context, userID, deviceID string) error
	DeletePushSubscriptionsByUser(ctx context.Context, userID string) error
	DeletePushSubscriptionsByUserExcept(ctx context.Context, userID, keepDeviceID string) error
}

// Service 凭证服务(L1/L2/邀请/设备四条路径共用一个实例)。
type Service struct {
	store       Store
	cfg         *config.Config
	Sign        func(payload []byte) (kid string, sig []byte, err error) // 密钥环当前签发密钥(pki.KeyRing.Sign 适配)
	Now         func() time.Time                                         // 时钟注入位(测试拨时钟;生产=time.Now)
	verify      verifyFn                                                 // 验签抽象(kid→Ed25519 公钥)
	ukicker     interface {
		KickUser(userID, code, message string) int
	} // 可选:重用/超期吊销时即时踢线
	pushCleaner PushCleaner
}

// SetPushCleaner 注入推送订阅清理器(nil=跳过,兼容独立 auth 单测)。
func (s *Service) SetPushCleaner(c PushCleaner) { s.pushCleaner = c }

func (s *Service) cleanPushDevice(ctx context.Context, userID, deviceID string) {
	if s.pushCleaner != nil {
		_ = s.pushCleaner.DeletePushSubscriptionsByDevice(ctx, userID, deviceID)
	}
}

func (s *Service) cleanPushUser(ctx context.Context, userID string) {
	if s.pushCleaner != nil {
		_ = s.pushCleaner.DeletePushSubscriptionsByUser(ctx, userID)
	}
}

func (s *Service) cleanPushUserExcept(ctx context.Context, userID, keepDeviceID string) {
	if s.pushCleaner != nil {
		_ = s.pushCleaner.DeletePushSubscriptionsByUserExcept(ctx, userID, keepDeviceID)
	}
}

// SetUserKicker 注入按用户踢线面(可选;生产=api.Registry)。
func (s *Service) SetUserKicker(k interface {
	KickUser(userID, code, message string) int
}) {
	s.ukicker = k
}

// NewService 装配;verify 传 pki.KeyRing.Verify。cfg 为 nil 时用 Default()。
func NewService(st Store, cfg *config.Config, sign func([]byte) (string, []byte, error),
	verify func(kid string, msg, sig []byte) error) *Service {
	if cfg == nil {
		cfg = config.Default()
	}
	if sign == nil || verify == nil {
		panic("auth: NewService 需要非 nil 的 Sign/Verify(密钥环未装配?)")
	}
	return &Service{store: st, cfg: cfg, Sign: sign, verify: verify, Now: time.Now}
}

// userPrefix users/devices 行主键是裸 id,Claims.Sub 是 "user:<id>"(§3.2
// principal 语义),两种形态在此唯一转换。
const userPrefix = "user:"

func serviceID(userID string) string  { return userPrefix + userID }
func principalUser(sub string) string { return sub[len(userPrefix):] }

// userIDFrom 取 "user:<id>" 的 id;非 user: 前缀(agent 主体走独立路径)报错。
func userIDFrom(sub string) (string, error) {
	if len(sub) <= len(userPrefix) || sub[:len(userPrefix)] != userPrefix {
		return "", newErr(ErrCodeNotAuthenticated, "principal %q 非 user:<id> 形态", sub)
	}
	return sub[len(userPrefix):], nil
}

// newID 应用生成主键(UUIDv4;schema 头约定 2:TEXT 主键不用自增)。
func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("auth: 随机源: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return hex.EncodeToString(b[:8]) + hex.EncodeToString(b[8:]), nil
}

// Init 建两张辅助表(doc.go 申报:schema.sql 未给 L1 码与 jti 黑名单落位面,
// 此处 CREATE IF NOT EXISTS,主会话验收后可决定是否并回 DDL)。
// 经 InTx 走单写连接(Q8),DDL 幂等可重复执行。
func (s *Service) Init(ctx context.Context) error {
	return s.store.InTx(ctx, func(tx *sql.Tx) error {
		for _, ddl := range []string{
			// l1_codes:L1 一次性核销码。状态机 pending→bound(首用绑设备,
			// 多用途码配额未尽)→consumed(use_count 达 max_uses);revoked=作废。
			`CREATE TABLE IF NOT EXISTS l1_codes (
				id          TEXT PRIMARY KEY,
				code_hash   TEXT NOT NULL UNIQUE,
				user_id     TEXT NOT NULL,
				max_uses    INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1),
				use_count   INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),
				status      TEXT NOT NULL DEFAULT 'pending'
				            CHECK (status IN ('pending','bound','consumed','revoked')),
				device_id   TEXT,                -- 首用绑定的设备(TV-12)
				cnf_pubkey  TEXT,                -- 首用绑定的临时公钥(base64url 裸32B)
				created_at  INTEGER NOT NULL,
				expires_at  INTEGER NOT NULL,
				bound_at    INTEGER
			)`,
			// issued_tokens:L2/agent 凭证簿 + jti 黑名单(§3.1/Q11「黑名单共用」)。
			// status:active→rotated(轮换即旧失效)/superseded(同设备顶号,§3.4)/
			// revoked(登出/改密/管理员/TV-07 泄露吊销)。
			// family_jti+session_since:同一登录链起点,承载「累计 30 天强制重登」(§3.1)。
			`CREATE TABLE IF NOT EXISTS issued_tokens (
				jti            TEXT PRIMARY KEY,
				user_id        TEXT NOT NULL,
				device_id      TEXT NOT NULL,
				aud            TEXT NOT NULL CHECK (aud IN ('access','refresh')),
				token_hash     TEXT NOT NULL,
				status         TEXT NOT NULL DEFAULT 'active'
				               CHECK (status IN ('active','rotated','superseded','revoked')),
				family_jti     TEXT,             -- 链条根 refresh 的 jti(access 指向所属链)
				session_since  INTEGER NOT NULL,  -- 链条起点时刻(30d 强制重登锚,§3.1)
				issued_at       INTEGER NOT NULL,
				expires_at      INTEGER NOT NULL,
				last_used_at    INTEGER,
				session_max_exp INTEGER
			)`,
			`CREATE INDEX IF NOT EXISTS idx_issued_ud ON issued_tokens(user_id, device_id, status)`,
			`CREATE INDEX IF NOT EXISTS idx_issued_hash ON issued_tokens(token_hash, status)`,
			`CREATE TABLE IF NOT EXISTS email_codes (
  id           TEXT PRIMARY KEY,
  email        TEXT NOT NULL,
  user_id      TEXT,
  purpose      TEXT NOT NULL
               CHECK (purpose IN ('login','register','change_password','change_email_old','change_email_new','bind_email','reset_password')),
  code_hash    TEXT NOT NULL,
  salt         TEXT NOT NULL,
  attempts     INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
  expires_at   INTEGER NOT NULL,
  consumed_at  INTEGER,
  created_at   INTEGER NOT NULL
);`,
			`CREATE INDEX IF NOT EXISTS ix_email_codes_lookup ON email_codes(email, purpose, consumed_at, created_at DESC);`,
			`CREATE INDEX IF NOT EXISTS ix_email_codes_user ON email_codes(user_id, consumed_at) WHERE user_id IS NOT NULL;`,
			`CREATE INDEX IF NOT EXISTS ix_email_codes_expires ON email_codes(expires_at);`,
		} {
			if _, err := tx.Exec(ddl); err != nil {
				return fmt.Errorf("auth: 建辅助表: %w", err)
			}
		}
		// 幂等补列:若 devices 表已存在但缺少 cnf_pubkey 列,补齐以持久化设备公钥指纹(§6 cnf)。
		if err := ensureColumnIfTableExists(ctx, tx, "devices", "cnf_pubkey", "TEXT"); err != nil {
			return fmt.Errorf("auth: 迁移 devices.cnf_pubkey: %w", err)
		}
		if err := ensureColumnIfTableExists(ctx, tx, "issued_tokens", "session_max_exp", "INTEGER"); err != nil {
			return fmt.Errorf("auth: 迁移 issued_tokens.session_max_exp: %w", err)
		}
		return nil
	})
}

func ensureColumnIfTableExists(ctx context.Context, tx *sql.Tx, table, column, colType string) error {
	rows, err := tx.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return err
	}
	defer rows.Close()
	exists := false
	hasCol := false
	for rows.Next() {
		exists = true
		var cid int
		var name, typ string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if name == column {
			hasCol = true
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !exists || hasCol {
		return nil
	}
	_, err = tx.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN "+column+" "+colType)
	return err
}

// Proof §3.2 首用绑定自证(DPoP 式):{pubkey, sig}——
// sig = Ed25519(私钥, "imtree-proof-v1|" + codeHash + "|" + deviceID),
// 证明提交者真正持有绑定公钥对应私钥,而非仅转发他人绑定过的码。
type Proof struct {
	PubkeyB64 string `json:"pubkey"` // base64url 裸 32 字节 Ed25519 公钥
	SigB64    string `json:"sig"`    // base64url 64 字节签名
}

// verifyProof 校验 proof 并返回公钥的 base64url 规范形态;失败=ErrBadProof。
func verifyProof(codeHash, deviceID string, p *Proof) (cnfX string, err error) {
	if p == nil {
		return "", newErr(ErrCodeNotAuthenticated, "L1/agent 首用必须携带 proof(§3.2)")
	}
	pub, err := jwtB64.DecodeString(p.PubkeyB64)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return "", newErr(ErrCodeNotAuthenticated, "proof.pubkey 非法(期望 base64url 32B Ed25519)")
	}
	sig, err := jwtB64.DecodeString(p.SigB64)
	if err != nil {
		return "", newErr(ErrCodeNotAuthenticated, "proof.sig 非法 base64url")
	}
	msg := "imtree-proof-v1|" + codeHash + "|" + deviceID
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte(msg), sig) {
		return "", ErrBadProof
	}
	return jwtB64.EncodeToString(pub), nil
}

// VerifyProof L1/agent 首用绑定 proof 真校验的对外入口(§3.2 DPoP 式自证)。
// 签名主题与 verifyProof 一致:"imtree-proof-v1|" + codeHash + "|" + deviceID,
// 其中 codeHash 与 BindL1/RedeemL1 同口径(=auth.HashCode(明文码)),
// deviceID 同 AUTH 载荷;proof.sig 须由 proof.pubkey 对应私钥签出。
// 校验通过返回「经验签公钥」的指纹 kid(供调用方以此 kid 继续 BindL1);
// 缺 proof/公钥非法 → ERR_NOT_AUTHENTICATED;签名不符 → ErrBadProof。
// 缺口修复:此前直接以未验签的 KidFingerprint(Proof.Pubkey) 当 kid 绑定,
// 攻击者仅需填他人公钥即可抢绑(无持有证明)。
func VerifyProof(codeHash, deviceID string, p *Proof) (kid string, err error) {
	cnfX, err := verifyProof(codeHash, deviceID, p)
	if err != nil {
		return "", err
	}
	return KidFingerprint(cnfX)
}
