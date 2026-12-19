// auth 包测试:真 SQLite(临时目录建库,借鉴 store_test.go 模式)+ Service 自签
// Ed25519 密钥对覆盖协议测试向量:
//
//	TV-05 L1 核销双花(两次 RedeemL1 只成一次,并发窗口亦然)
//	TV-12 首用绑定后换 kid 再绑拒(ERR_DEVICE_MISMATCH)
//	TV-07 refresh 轮换后旧值重用 → 全会话吊销(ERR_TOKEN_REVOKED,新 access 也失效)
//	Q10  邀请防双花(并发 RedeemInvite 只成一次)
//	TV-06 过期拒(拨 Service.Now,过期不消耗状态)
//
// 建表顺序钉死:先 EnsureL1Table(任务书列面 bound_kid/exp)再 Init——Init 的
// 同名 CREATE IF NOT EXISTS 变 no-op(两版 DDL 不一致已申报主会话,见 redeem.go 头注)。
// 依赖 mattn/go-sqlite3(cgo):go test -tags sqlite_fts5 ./internal/auth/
package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"imtree/internal/config"
)

// ---------------------------------------------------------------- 测试基座

// newTestDB 临时目录共享缓存内存库(多连接+busy_timeout,便于并发核销双花测试;
// 不走 store.Open——避免 import store 与 db/ DDL 目录耦合)。
// users/devices/invites 取 schema.sql 的必要子集(auth 路径实际用到的列)。
func newTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:%s?mode=memory&cache=shared&_busy_timeout=5000&_foreign_keys=on",
		filepath.Join(t.TempDir(), "auth.db"))
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(4) // 并发窗口测试需要多物理连接
	t.Cleanup(func() { _ = db.Close() })

	for _, ddl := range []string{
		`CREATE TABLE users (id TEXT PRIMARY KEY, name TEXT NOT NULL,
			email TEXT,
			pass_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member',
			quota_bytes INTEGER, disabled INTEGER NOT NULL DEFAULT 0,
			disabled_at INTEGER, created_at INTEGER NOT NULL)`,
		`CREATE TABLE devices (id TEXT NOT NULL,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			token_hash TEXT, bound_pubkey TEXT, bound_at INTEGER,
			refresh_rotated_at INTEGER, revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0,1)),
			last_seen INTEGER, ua TEXT, created_at INTEGER NOT NULL,
			PRIMARY KEY (user_id, id))`,
		`CREATE TABLE invites (id TEXT PRIMARY KEY,
			code_hash TEXT NOT NULL UNIQUE, issuer TEXT NOT NULL,
			max_uses INTEGER NOT NULL DEFAULT 1 CHECK (max_uses >= 1),
			use_count INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),
			expires_at INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
			redeemed_by TEXT, redeemed_at INTEGER,
			created_at INTEGER NOT NULL, note TEXT)`,
	} {
		if _, err := db.Exec(ddl); err != nil {
			t.Fatalf("建表: %v", err)
		}
	}
	if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS ux_users_name ON users(name)`); err != nil {
		t.Fatalf("建用户名唯一索引: %v", err)
	}
	if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS ux_users_email ON users(email) WHERE email IS NOT NULL AND email <> ''`); err != nil {
		t.Fatalf("建邮箱唯一索引: %v", err)
	}
	if _, err := db.Exec(
		`INSERT INTO users(id,name,pass_hash,created_at) VALUES('u1','alice','x',1)`); err != nil {
		t.Fatal(err)
	}
	return db
}

// sqlStore 把 *sql.DB 适配成 auth.Store。InTx 以互斥串行化——对齐 store.DB
// 的单写队列契约(Q8:写事务全程串行);否则并发测试撞的是 SQLite 共享缓存锁
// 而非业务层双花防护。mu 取指针,保持值接收者可满足 Store 接口。
type sqlStore struct {
	db *sql.DB
	mu *sync.Mutex
}

func (s sqlStore) InTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}
func (s sqlStore) QueryRow(ctx context.Context, q string, args ...any) *sql.Row {
	return s.db.QueryRowContext(ctx, q, args...)
}
func (s sqlStore) Query(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	return s.db.QueryContext(ctx, q, args...)
}

// fakeClock 可拨时钟(TV-06 过期向量核心手法)。
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// newService 组装被测 Service:真库 + 自签 Ed25519 + 可拨时钟(生产=time.Now)。
func newService(t *testing.T) (*Service, *sql.DB, *fakeClock) {
	t.Helper()
	db := newTestDB(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	kid := "test-kid-1"
	sign := func(msg []byte) (string, []byte, error) { return kid, ed25519.Sign(priv, msg), nil }
	verify := func(k string, msg, sig []byte) error {
		if k != kid {
			return fmt.Errorf("未知 kid %q", k)
		}
		if !ed25519.Verify(pub, msg, sig) {
			return fmt.Errorf("验签失败")
		}
		return nil
	}
	s := NewService(sqlStore{db: db, mu: &sync.Mutex{}}, config.Default(), sign, verify)
	s.Now = clock.Now
	ctx := context.Background()
	// 顺序钉死:先 EnsureL1Table(任务书列面),Init 的同名建表成 no-op
	if err := s.EnsureL1Table(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Init(ctx); err != nil {
		t.Fatal(err)
	}
	return s, db, clock
}

// selfKid 客户端自签密钥对的指纹形态 kid(§3.2 首用绑定提交的就是公钥指纹)。
func selfKid(t *testing.T) (kid string, priv ed25519.PrivateKey) {
	t.Helper()
	pub, p, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := KidFingerprint(base64.RawURLEncoding.EncodeToString(pub))
	if err != nil {
		t.Fatal(err)
	}
	return k, p
}

// errCode 取错误的 §7 码(errors.As *Error;非类型化归 ERR_INTERNAL)。
func errCode(err error) Code { return CodeOf(err) }

// ---------------------------------------------------------- TV-05 L1 防双花

// TestL1RedeemDoubleSpend —— TV-05:同一 L1 码两次串行核销只成一次;
// 8 路并发窗口也只成一次(单事务原子 UPDATE,affected=0 即败)。
func TestL1RedeemDoubleSpend(t *testing.T) {
	s, _, _ := newService(t)
	ctx := context.Background()
	code, _, err := s.CreateL1Code(ctx, "u1", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := s.RedeemL1(ctx, code)
	if err != nil || uid != "u1" {
		t.Fatalf("首次核销应成功: uid=%q err=%v", uid, err)
	}
	if _, err := s.RedeemL1(ctx, code); !errors.Is(err, ErrL1Invalid) {
		t.Fatalf("二次核销应 ErrL1Invalid,实际 %v", err)
	}
}

func TestL1RedeemConcurrent(t *testing.T) {
	s, _, _ := newService(t)
	ctx := context.Background()
	code, _, err := s.CreateL1Code(ctx, "u1", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var ok, other int64
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.RedeemL1(ctx, code); err == nil {
				atomic.AddInt64(&ok, 1)
			} else if !errors.Is(err, ErrL1Invalid) {
				atomic.AddInt64(&other, 1)
			}
		}()
	}
	wg.Wait()
	if other != 0 {
		t.Fatalf("出现非 ErrL1Invalid 的失败(库层竞态?):%d 例", other)
	}
	if ok != 1 {
		t.Fatalf("双花!成功核销 %d 次,期望恰 1(TV-05)", ok)
	}
}

// ------------------------------------------------- TV-12 首用绑定:换 kid 拒

// TestBindL1DeviceMismatch —— TV-12:pending 码首用绑 kidA 成功;同 kid 重绑
// 幂等成功;换 kidB 再绑 → ERR_DEVICE_MISMATCH(§3.2 首用绑定不可转移)。
func TestBindL1DeviceMismatch(t *testing.T) {
	s, _, _ := newService(t)
	ctx := context.Background()
	kidA, _ := selfKid(t)
	kidB, _ := selfKid(t)
	code, _, err := s.CreateL1Code(ctx, "u1", 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BindL1(ctx, code, kidA); err != nil {
		t.Fatalf("首绑 kidA 应成功: %v", err)
	}
	if err := s.BindL1(ctx, code, kidA); err != nil {
		t.Fatalf("同 kid 重绑应幂等成功: %v", err)
	}
	err = s.BindL1(ctx, code, kidB)
	if errCode(err) != ErrCodeDeviceMismatch {
		t.Fatalf("换 kid 再绑应 ERR_DEVICE_MISMATCH(TV-12),实际 %v [%s]", err, errCode(err))
	}
	// 绑定关系不因拒绝而改变:仍可用原 kid 走完核销
	if _, err := s.RedeemL1(ctx, code); err != nil {
		t.Fatalf("绑定后原设备核销应成功: %v", err)
	}
}

// -------------------------------------------------- TV-07 refresh 重用吊销

// TestRefreshReuseRevokesAll —— TV-07:轮换后旧 refresh 再被提交=泄露信号 →
// 吊销该用户全部会话;断言三件套:①重用调用回 ERR_TOKEN_REVOKED,②新 access
// 立即 VerifyAccess 失败(ERR_TOKEN_REVOKED),③新 refresh 也不可用。
func TestRefreshReuseRevokesAll(t *testing.T) {
	s, _, _ := newService(t)
	ctx := context.Background()
	pair, err := s.IssuePair(ctx, "u1", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := s.Rotate(ctx, pair.RefreshToken)
	if err != nil {
		t.Fatalf("首次轮换应成功: %v", err)
	}
	// 泄露的旧 refresh 重用 → TV-07
	_, err = s.Rotate(ctx, pair.RefreshToken)
	if errCode(err) != ErrCodeTokenRevoked {
		t.Fatalf("旧值重用应 ERR_TOKEN_REVOKED(TV-07),实际 %v [%s]", err, errCode(err))
	}
	// 新 access 也失效(全会话吊销,而非仅链条)
	if _, err := s.VerifyAccess(ctx, rotated.AccessToken); errCode(err) != ErrCodeTokenRevoked {
		t.Fatalf("吊销后新 access 应 ERR_TOKEN_REVOKED,实际 %v [%s]", err, errCode(err))
	}
	// 新 refresh 同样不可再续期
	if _, err := s.Rotate(ctx, rotated.RefreshToken); errCode(err) != ErrCodeTokenRevoked {
		t.Fatalf("吊销后新 refresh 应 ERR_TOKEN_REVOKED,实际 %v", err)
	}
}

// TestVerifyAccessExpired —— TV-06:拨过期后 access 归 ERR_TOKEN_EXPIRED。
func TestVerifyAccessExpired(t *testing.T) {
	s, _, clock := newService(t)
	ctx := context.Background()
	pair, err := s.IssuePair(ctx, "u1", "dev-2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyAccess(ctx, pair.AccessToken); err != nil {
		t.Fatalf("新鲜 access 应可验: %v", err)
	}
	clock.Advance(defaultAccessTTL + time.Minute) // access 2h 过窗
	if _, err := s.VerifyAccess(ctx, pair.AccessToken); !IsExpired(err) {
		t.Fatalf("过期 access 应 ERR_TOKEN_EXPIRED(TV-06),实际 %v", err)
	}
}

// --------------------------------------------- TV-06 L1/绑定:过期不消耗

// TestL1ExpiredNoConsume —— TV-06:码过期 → RedeemL1/BindL1 均回 ERR_TOKEN_EXPIRED,
// 且行状态不被消耗(仍 pending,过期归错误口径而非双花口径)。
func TestL1ExpiredNoConsume(t *testing.T) {
	s, db, clock := newService(t)
	ctx := context.Background()
	code, _, err := s.CreateL1Code(ctx, "u1", 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(2 * time.Hour) // 越过 L1MaxTTL(2h)+窗口
	if _, err := s.RedeemL1(ctx, code); !IsExpired(err) {
		t.Fatalf("过期核销应 ERR_TOKEN_EXPIRED(TV-06),实际 %v", err)
	}
	kid, _ := selfKid(t)
	if err := s.BindL1(ctx, code, kid); !IsExpired(err) {
		t.Fatalf("过期绑定应 ERR_TOKEN_EXPIRED,实际 %v", err)
	}
	var status string
	if err := db.QueryRow(`SELECT status FROM l1_codes WHERE code_hash=?`, HashCode(code)).
		Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "pending" {
		t.Fatalf("过期不得消耗状态(TV-06):status=%q,期望 pending", status)
	}
}

// ------------------------------------------- Q10 邀请防双花(并发核销)

// TestRedeemInviteConcurrent —— Q10:同一邀请码并发核销只成一次
// (单事务 UPDATE ... status='pending',affected=0 即败)。
func TestRedeemInviteConcurrent(t *testing.T) {
	s, _, _ := newService(t)
	ctx := context.Background()
	code, _, err := s.CreateInvite(ctx, "u1", "test")
	if err != nil {
		t.Fatal(err)
	}
	var ok, other int64
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.RedeemInvite(ctx, code, fmt.Sprintf("u%d", i))
			if err == nil {
				atomic.AddInt64(&ok, 1)
			} else if !authErrGeneric(err) {
				atomic.AddInt64(&other, 1)
			}
		}(i)
	}
	wg.Wait()
	if other != 0 {
		t.Fatalf("出现非 §7 鉴权类失败:%d 例", other)
	}
	if ok != 1 {
		t.Fatalf("邀请双花!成功 %d 次,期望恰 1(Q10)", ok)
	}
}

// authErrGeneric 判定「预期内的失败细分」(NotAuthenticated/Revoked/Expired)。
func authErrGeneric(err error) bool {
	switch errCode(err) {
	case ErrCodeNotAuthenticated, ErrCodeTokenRevoked, ErrCodeTokenExpired:
		return true
	}
	return false
}

// ----------------------------------------------------- §3.1 alg 钉死(附赠)

// TestAlgPinning —— §3.1「alg 非 EdDSA 一律拒」:手工拼 HS256/none 头均被拒。
func TestAlgPinning(t *testing.T) {
	s, _, _ := newService(t)
	for _, alg := range []string{"none", "HS256", "ES256"} {
		hdr := base64.RawURLEncoding.EncodeToString(
			[]byte(`{"alg":"` + alg + `","typ":"JWT","kid":"test-kid-1"}`))
		payload := base64.RawURLEncoding.EncodeToString(
			[]byte(`{"sub":"user:u1","aud":"access","exp":9999999999,"iat":1,"jti":"x"}`))
		_, err := s.VerifyAccess(context.Background(), hdr+"."+payload+".c2ln")
		if err == nil {
			t.Fatalf("alg=%s 应拒收(§3.1 钉死)", alg)
		}
	}
}

// ----------------------------------------- P1 L1 首用绑定 proof 真校验(验签)

// TestL1RedeemRejectsForgedProof —— P1:首用绑定必须真验 proof 签名。攻击者提交
// 「他人公钥 + 自己私钥的伪造签名」不得通过(ErrBadProof=ERR_DEVICE_MISMATCH);
// 只有持对应私钥的正当签名才放行,且返回的 kid 恰为该公钥指纹。
func TestL1RedeemRejectsForgedProof(t *testing.T) {
	code := "0123456789ABCDEFGHJKMNPQRS" // 26 字符合法 L1 码形态(Crockford 字母表内)
	deviceID := "device-D1"
	codeHash := HashCode(code)
	msg := "imtree-proof-v1|" + codeHash + "|" + deviceID

	victimPub, _, err := ed25519.GenerateKey(rand.Reader) // 他人(受害)公钥
	if err != nil {
		t.Fatal(err)
	}
	_, attackerPriv, err := ed25519.GenerateKey(rand.Reader) // 攻击者私钥
	if err != nil {
		t.Fatal(err)
	}
	forged := ed25519.Sign(attackerPriv, []byte(msg))
	fp := &Proof{
		PubkeyB64: base64.RawURLEncoding.EncodeToString(victimPub),
		SigB64:    base64.RawURLEncoding.EncodeToString(forged),
	}
	if _, err := VerifyProof(codeHash, deviceID, fp); errCode(err) != ErrCodeDeviceMismatch {
		t.Fatalf("伪造签名(他人公钥+己方私钥)应 ErrBadProof=ERR_DEVICE_MISMATCH,实际 %v [%s]",
			err, errCode(err))
	}
	// 空签名同样须被拒(仅填公钥=旧缺口利用方式)
	if _, err := VerifyProof(codeHash, deviceID, &Proof{
		PubkeyB64: base64.RawURLEncoding.EncodeToString(victimPub)}); errCode(err) != ErrCodeDeviceMismatch {
		t.Fatalf("空签名应 ErrBadProof,实际 %v", err)
	}

	goodPub, goodPriv, err := ed25519.GenerateKey(rand.Reader) // 正当方自持密钥对
	if err != nil {
		t.Fatal(err)
	}
	good := &Proof{
		PubkeyB64: base64.RawURLEncoding.EncodeToString(goodPub),
		SigB64:    base64.RawURLEncoding.EncodeToString(ed25519.Sign(goodPriv, []byte(msg))),
	}
	kid, err := VerifyProof(codeHash, deviceID, good)
	if err != nil {
		t.Fatalf("持有私钥的正当签名应通过: %v", err)
	}
	want, _ := KidFingerprint(base64.RawURLEncoding.EncodeToString(goodPub))
	if kid != want {
		t.Fatalf("返回 kid=%q,期望公钥指纹 %q", kid, want)
	}
}

// ----------------------------------- C2 JWT:nbf / iss 校验(审计修复)

// TestJWTRejectsFutureNbf —— 审计 C2:nbf 存在且 now<nbf → 拒;到点后可验。
func TestJWTRejectsFutureNbf(t *testing.T) {
	s, _, _ := newService(t)
	now := s.Now().Unix()
	claims := &Claims{Sub: "user:u1", Aud: "access", Exp: now + 3600,
		Iat: now, Nbf: now + 600, Jti: "jti-nbf"}
	tok, err := SignToken(s.Sign, claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseToken(tok, s.verify, now); err == nil ||
		errCode(err) != ErrCodeNotAuthenticated {
		t.Fatalf("nbf 未到应拒(ERR_NOT_AUTHENTICATED),实际 %v [%s]", err, errCode(err))
	}
	// 到点(now>=nbf)应可验
	if _, err := ParseToken(tok, s.verify, now+600); err != nil {
		t.Fatalf("nbf 到点后应可验,实际 %v", err)
	}
}

// TestJWTRejectsWrongIssuer —— 审计 C2:iss 不符签发常量 → 拒;缺 iss 由签发侧
// 统一补 "imtree",故缺省签发仍可验且 iss==Issuer。
func TestJWTRejectsWrongIssuer(t *testing.T) {
	s, _, _ := newService(t)
	now := s.Now().Unix()
	bad := &Claims{Iss: "evil", Sub: "user:u1", Aud: "access", Exp: now + 3600,
		Iat: now, Jti: "jti-iss-bad"}
	tok, err := SignToken(s.Sign, bad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseToken(tok, s.verify, now); err == nil ||
		errCode(err) != ErrCodeNotAuthenticated {
		t.Fatalf("iss 不符应拒,实际 %v [%s]", err, errCode(err))
	}
	// 未显式设 iss:SignToken 补本服务签发者,应可验
	okc := &Claims{Sub: "user:u1", Aud: "access", Exp: now + 3600,
		Iat: now, Jti: "jti-iss-ok"}
	tok2, err := SignToken(s.Sign, okc)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseToken(tok2, s.verify, now)
	if err != nil || c.Iss != Issuer {
		t.Fatalf("默认 iss 应=%q 且可验,实际 iss=%q err=%v", Issuer, c.Iss, err)
	}
}

// TestDummyVerifyPasswordCost —— 审计 C2:假校验(DummyVerifyPassword)与真实
// argon2id 校验同量级耗时(不存在的用户也付 KDF 成本,抹平时序侧信道),且两者
// 对错误口令均返回 false。
func TestDummyVerifyPasswordCost(t *testing.T) {
	real, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if VerifyPasswordHash(real, "wrong-pw") {
		t.Fatal("错误口令不应通过")
	}
	if DummyVerifyPassword("wrong-pw") {
		t.Fatal("假校验恒为 false")
	}
	elapsed := func(f func()) time.Duration {
		start := time.Now()
		f()
		return time.Since(start)
	}
	t1 := elapsed(func() { VerifyPasswordHash(real, "wrong-pw") })
	t2 := elapsed(func() { DummyVerifyPassword("wrong-pw") })
	if t1 <= 0 {
		t1 = time.Nanosecond
	}
	ratio := float64(t2) / float64(t1)
	// 粗测:同量级即可(精确时序非测试目标)。若假校验根本没跑 KDF,t2 会快千百倍,
	// ratio 远小于 0.1,测试即失败。
	if ratio < 0.1 || ratio > 10 {
		t.Fatalf("假校验耗时与真实校验不在同量级(ratio=%.3f,t1=%v,t2=%v)", ratio, t1, t2)
	}
}

// TestSharedDeviceIDIsolation —— H-1:devices 复合主键 (user_id, id) 后,不同用户
// 可使用相同 device_id="shared-dev",彼此登记/吊销/登出互不影响。
func TestSharedDeviceIDIsolation(t *testing.T) {
	s, db, _ := newService(t)
	ctx := context.Background()
	if _, err := db.Exec(`INSERT INTO users(id,name,pass_hash,created_at) VALUES('u2','bob','x',1)`); err != nil {
		t.Fatal(err)
	}

	const devID = "shared-dev"
	if _, err := s.UpsertDevice(ctx, "u1", devID, "tok-u1", "ua1"); err != nil {
		t.Fatalf("u1 UpsertDevice: %v", err)
	}
	pair1, err := s.IssuePair(ctx, "u1", devID)
	if err != nil {
		t.Fatal(err)
	}

	// u2 用同一 device_id 登录不应顶掉/吊销 u1 的活跃凭证
	kicked, err := s.UpsertDevice(ctx, "u2", devID, "tok-u2", "ua2")
	if err != nil {
		t.Fatalf("u2 UpsertDevice: %v", err)
	}
	if len(kicked) != 0 {
		t.Fatalf("u2 登录不应踢出任何 jti,实际 %v", kicked)
	}
	pair2, err := s.IssuePair(ctx, "u2", devID)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.VerifyAccess(ctx, pair1.AccessToken); err != nil {
		t.Fatalf("u2 登记同 device_id 后 u1 access 应仍有效: %v", err)
	}
	if tok, err := s.GetDeviceToken(ctx, "u1", devID); err != nil || tok != "tok-u1" {
		t.Fatalf("u1 GetDeviceToken=%q err=%v,期望 tok-u1", tok, err)
	}
	if tok, err := s.GetDeviceToken(ctx, "u2", devID); err != nil || tok != "tok-u2" {
		t.Fatalf("u2 GetDeviceToken=%q err=%v,期望 tok-u2", tok, err)
	}

	// RevokeDevice("u1", devID) 不得影响 u2
	if err := s.RevokeDevice(ctx, "u1", devID); err != nil {
		t.Fatalf("u1 RevokeDevice: %v", err)
	}
	if _, err := s.VerifyAccess(ctx, pair1.AccessToken); errCode(err) != ErrCodeTokenRevoked {
		t.Fatalf("u1 access 应被吊销,实际 %v", err)
	}
	if _, err := s.VerifyAccess(ctx, pair2.AccessToken); err != nil {
		t.Fatalf("u1 RevokeDevice 不得影响 u2 access: %v", err)
	}
	if tok, err := s.GetDeviceToken(ctx, "u2", devID); err != nil || tok != "tok-u2" {
		t.Fatalf("u1 RevokeDevice 不得清空 u2 device token,实际 %q err=%v", tok, err)
	}

	// Logout("u1", devID) 同样不得影响 u2
	if _, err := s.UpsertDevice(ctx, "u1", devID, "tok-u1b", "ua1"); err != nil {
		t.Fatal(err)
	}
	pair1b, err := s.IssuePair(ctx, "u1", devID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Logout(ctx, "u1", devID); err != nil {
		t.Fatalf("u1 Logout: %v", err)
	}
	if _, err := s.VerifyAccess(ctx, pair1b.AccessToken); errCode(err) != ErrCodeTokenRevoked {
		t.Fatalf("u1 Logout 后新 access 应失效,实际 %v", err)
	}
	if _, err := s.VerifyAccess(ctx, pair2.AccessToken); err != nil {
		t.Fatalf("u1 Logout 不得影响 u2 access: %v", err)
	}
	if tok, err := s.GetDeviceToken(ctx, "u2", devID); err != nil || tok != "tok-u2" {
		t.Fatalf("u1 Logout 不得清空 u2 device token,实际 %q err=%v", tok, err)
	}
}
