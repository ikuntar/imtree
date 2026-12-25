// nodes_test.go:自助节点端点集成测试(真临时 store.DB + 真 pki CA + 真凭证服务)。
package adminapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"imtree/internal/audit"
	"imtree/internal/auth"
	"imtree/internal/config"
	"imtree/internal/nodeid"
	"imtree/internal/pki"
	"imtree/internal/ratelimit"
	"imtree/internal/store"
)

// nodeTestKicker 记录 KickNode 调用并回 1(表示踢掉 1 条连接)。
type nodeTestKicker struct {
	calls []string // nodeID + ":" + reason
}

func (k *nodeTestKicker) KickNode(nodeID, reason string) int {
	k.calls = append(k.calls, nodeID+":"+reason)
	return 1
}

func (k *nodeTestKicker) last(t *testing.T) string {
	t.Helper()
	if len(k.calls) == 0 {
		t.Fatal("KickNode 未被调用")
	}
	return k.calls[len(k.calls)-1]
}

func (k *nodeTestKicker) has(call string) bool {
	for _, c := range k.calls {
		if c == call {
			return true
		}
	}
	return false
}

type nodesTestEnv struct {
	t       *testing.T
	h       *Handler
	db      *store.DB
	svc     *auth.Service
	ca      *pki.CA
	kicker  *nodeTestKicker
	auditor *audit.Logger
	now     time.Time
}

// newNodesTestEnv 建真库 + 真 CA + 宽限速(用于常规功能测试)。
func newNodesTestEnv(t *testing.T) *nodesTestEnv {
	return newNodesTestEnvRules(t, nil)
}

func newNodesTestEnvRules(t *testing.T, mutate func(map[string]ratelimit.Rule)) *nodesTestEnv {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	abs, err := filepath.Abs(filepath.Join("..", "..", "db"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.SchemaDir = abs
	db, err := store.Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ca, err := pki.LoadOrInit(cfg)
	if err != nil {
		t.Fatalf("pki.LoadOrInit: %v", err)
	}
	ring := pki.NewKeyRing(24 * time.Hour)
	if err := ring.Rotate("k-test"); err != nil {
		t.Fatalf("KeyRing.Rotate: %v", err)
	}
	svc := auth.NewService(db, cfg, ring.Sign, ring.Verify)
	if err := svc.Init(context.Background()); err != nil {
		t.Fatalf("auth.Init: %v", err)
	}
	if _, err := db.ExecRaw(context.Background(), `
		INSERT INTO users(id,name,pass_hash,role,created_at) VALUES
		('u-alice','Alice','x','member',1),
		('u-bob','Bob','x','member',1),
		('u-admin','Admin','x','admin',1)`); err != nil {
		t.Fatalf("seed users: %v", err)
	}
	auditor, err := audit.New(audit.NewSQLStoreWithReader(db.RawDB(), db.ReadDB()))
	if err != nil {
		t.Fatalf("audit.New: %v", err)
	}
	rules := ratelimit.DefaultRules()
	rules[ratelimit.KindLogin] = ratelimit.Rule{Cap: 100, Per: 100, Period: time.Hour}
	rules[ratelimit.KindHTTP] = ratelimit.Rule{Cap: 1000, Per: 1000, Period: time.Minute}
	if mutate != nil {
		mutate(rules)
	}
	lim := ratelimit.New(rules)
	kicker := &nodeTestKicker{}
	now := time.Unix(1_760_000_000, 0).UTC()
	svc.Now = func() time.Time { return now }
	h := NewHandler(svc, db, WithAudit(auditor), WithLimiter(lim), WithNodeEnroll(db, ca, kicker))
	h.Now = func() time.Time { return now }
	return &nodesTestEnv{t: t, h: h, db: db, svc: svc, ca: ca,
		kicker: kicker, auditor: auditor, now: now}
}

func (e *nodesTestEnv) token(uid string) string {
	return cpToken(e.t, e.svc, uid, "dev-"+uid).AccessToken
}

type testCSR struct {
	pem string
	pub ed25519.PublicKey
}

func nodesMakeCSR(t *testing.T, cn string, dns []string) testCSR {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn, Organization: []string{"attacker"}},
		DNSNames: dns,
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, priv)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	return testCSR{
		pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
		pub: pub,
	}
}

type nodeCertOut struct {
	NodeID           string `json:"node_id"`
	Name             string `json:"name"`
	Owner            string `json:"owner"`
	CertPEM          string `json:"cert_pem"`
	CAPEM            string `json:"ca_pem"`
	CertSerial       string `json:"cert_serial"`
	CertExpiresAt    string `json:"cert_expires_at"`
	LanCertPEM       string `json:"lan_cert_pem"`
	LanCertSerial    string `json:"lan_cert_serial"`
	LanCertExpiresAt string `json:"lan_cert_expires_at"`
}

func (e *nodesTestEnv) postJSON(method, path string, body map[string]any, tok string) *httptest.ResponseRecorder {
	var raw string
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		raw = string(b)
	}
	return cpDo(e.h, method, path, raw, tok)
}

func (e *nodesTestEnv) enroll(t *testing.T, tok, name string, csr testCSR, extra map[string]any) nodeCertOut {
	t.Helper()
	body := map[string]any{"csr_pem": csr.pem}
	if name != "" {
		body["name"] = name
	}
	for k, v := range extra {
		body[k] = v
	}
	rec := e.postJSON(http.MethodPost, "/v1/nodes/enroll", body, tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll 应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var out nodeCertOut
	cpJSON(t, rec, &out)
	return out
}

func errCodeOf(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var env struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	cpJSON(t, rec, &env)
	return env.Error.Code
}

func (e *nodesTestEnv) lastAudit(t *testing.T, action string) (actor, target, detail string, sec int) {
	t.Helper()
	err := e.db.RawDB().QueryRow(
		`SELECT actor, COALESCE(target,''), COALESCE(detail,''), is_security_event
		 FROM audit_log WHERE action=? ORDER BY seq DESC LIMIT 1`, action).
		Scan(&actor, &target, &detail, &sec)
	if err != nil {
		t.Fatalf("查审计 action=%s: %v", action, err)
	}
	return
}

func TestNodeEnrollSuccessAndAudit(t *testing.T) {
	e := newNodesTestEnv(t)
	tok := e.token("u-alice")
	csr := nodesMakeCSR(t, "attacker-cn", []string{"evil.example"})
	lan := nodesMakeCSR(t, "attacker-lan", []string{"evil.example"})
	out := e.enroll(t, tok, "  Alice Phone  ", csr, map[string]any{
		"lan_csr_pem": lan.pem,
		"node_id":     "embedded", // 客户端指定应被忽略
	})
	if !nodeid.Valid(out.NodeID) || !strings.HasPrefix(out.NodeID, "app-") ||
		len(out.NodeID) != 20 || nodeid.Reserved(out.NodeID) {
		t.Fatalf("node_id 格式不符: %q", out.NodeID)
	}
	if out.Name != "Alice Phone" || out.Owner != "user:u-alice" {
		t.Fatalf("name/owner 不符: %+v", out)
	}
	if out.CAPEM != string(e.ca.RootPEM()) {
		t.Fatal("ca_pem 应为根证书 PEM")
	}
	// 客户端叶:CN=node_id、ClientAuth-only、公钥来自 CSR、序列号小写 hex。
	leaf, err := pki.ParseLeafPEM([]byte(out.CertPEM))
	if err != nil {
		t.Fatalf("解析客户端叶: %v", err)
	}
	if leaf.Subject.CommonName != out.NodeID {
		t.Fatalf("客户端叶 CN=%q,期望 %q", leaf.Subject.CommonName, out.NodeID)
	}
	if len(leaf.DNSNames) != 0 {
		t.Fatalf("客户端叶不应带 DNS SAN: %v", leaf.DNSNames)
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("客户端叶应 ClientAuth-only,实际 %v", leaf.ExtKeyUsage)
	}
	if pub, ok := leaf.PublicKey.(ed25519.PublicKey); !ok || !pub.Equal(csr.pub) {
		t.Fatal("客户端叶公钥应来自 CSR")
	}
	if out.CertSerial != strings.ToLower(leaf.SerialNumber.Text(16)) || out.CertSerial == "" {
		t.Fatalf("cert_serial=%q 与证书不符(%q)", out.CertSerial, leaf.SerialNumber.Text(16))
	}
	if _, err := time.Parse(time.RFC3339, out.CertExpiresAt); err != nil {
		t.Fatalf("cert_expires_at 应 RFC3339: %q (%v)", out.CertExpiresAt, err)
	}
	if !leaf.NotAfter.Equal(mustRFC3339(t, out.CertExpiresAt)) {
		t.Fatalf("cert_expires_at 与证书 NotAfter 不符: %q vs %v", out.CertExpiresAt, leaf.NotAfter)
	}
	// LAN 叶:CN/DNS=node_id、ServerAuth-only。
	lanLeaf, err := pki.ParseLeafPEM([]byte(out.LanCertPEM))
	if err != nil {
		t.Fatalf("解析 LAN 叶: %v", err)
	}
	if lanLeaf.Subject.CommonName != out.NodeID {
		t.Fatalf("LAN 叶 CN=%q,期望 %q", lanLeaf.Subject.CommonName, out.NodeID)
	}
	if len(lanLeaf.DNSNames) != 1 || lanLeaf.DNSNames[0] != out.NodeID {
		t.Fatalf("LAN 叶 DNS=%v,期望 [%s]", lanLeaf.DNSNames, out.NodeID)
	}
	if len(lanLeaf.ExtKeyUsage) != 1 || lanLeaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("LAN 叶应 ServerAuth-only,实际 %v", lanLeaf.ExtKeyUsage)
	}
	if pub, ok := lanLeaf.PublicKey.(ed25519.PublicKey); !ok || !pub.Equal(lan.pub) {
		t.Fatal("LAN 叶公钥应来自 LAN CSR")
	}
	if out.LanCertSerial != strings.ToLower(lanLeaf.SerialNumber.Text(16)) || out.LanCertPEM == "" {
		t.Fatalf("lan_cert_serial/pem 不符: %+v", out)
	}
	if _, err := time.Parse(time.RFC3339, out.LanCertExpiresAt); err != nil {
		t.Fatalf("lan_cert_expires_at 应 RFC3339: %q", out.LanCertExpiresAt)
	}

	// DB 行。
	var src, by, owner, serial, pubHex, lanSerial string
	var revokedAt *int64
	if err := e.db.RawDB().QueryRow(`SELECT enrollment_source, enrolled_by, owner_id,
		cert_serial, pubkey, COALESCE(lan_cert_serial,''), revoked_at FROM nodes WHERE id=?`,
		out.NodeID).Scan(&src, &by, &owner, &serial, &pubHex, &lanSerial, &revokedAt); err != nil {
		t.Fatalf("读 nodes 行: %v", err)
	}
	if src != "self" || by != "u-alice" || owner != "u-alice" || serial != out.CertSerial ||
		pubHex != hex.EncodeToString(csr.pub) || lanSerial != out.LanCertSerial || revokedAt != nil {
		t.Fatalf("nodes 行不符: src=%q by=%q owner=%q serial=%q pub=%q lan=%q revokedAt=%v",
			src, by, owner, serial, pubHex, lanSerial, revokedAt)
	}
	// 审计。
	actor, target, _, sec := e.lastAudit(t, audit.ActionNodeEnroll)
	if actor != "user:u-alice" || target != "node:"+out.NodeID || sec != 1 {
		t.Fatalf("审计不符: actor=%q target=%q sec=%d", actor, target, sec)
	}
}

func mustRFC3339(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("时间非 RFC3339: %q (%v)", s, err)
	}
	return tm
}

func TestNodeEnrollLimitAndIgnoreClientID(t *testing.T) {
	e := newNodesTestEnv(t)
	tok := e.token("u-alice")
	csr := nodesMakeCSR(t, "x", nil)
	seen := make(map[string]struct{}, 8)
	var first string
	for i := 0; i < 8; i++ {
		out := e.enroll(t, tok, "", csr, map[string]any{"node_id": "cloud"})
		if _, dup := seen[out.NodeID]; dup {
			t.Fatalf("node_id 重复: %q", out.NodeID)
		}
		seen[out.NodeID] = struct{}{}
		if out.Name != out.NodeID {
			t.Fatalf("未给 name 时应默认 node_id,实际 %q vs %q", out.Name, out.NodeID)
		}
		if first == "" {
			first = out.NodeID
		}
	}
	rec := e.postJSON(http.MethodPost, "/v1/nodes/enroll", map[string]any{"csr_pem": csr.pem}, tok)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("第 9 个应 400,实际 %d %s", rec.Code, rec.Body.String())
	}
	if code := errCodeOf(t, rec); code != CodeBadRequest {
		t.Fatalf("超限错误码应 %s,实际 %s", CodeBadRequest, code)
	}
	if !strings.Contains(rec.Body.String(), "上限") {
		t.Fatalf("超限响应应提示上限: %s", rec.Body.String())
	}
	var n int
	if err := e.db.RawDB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE enrolled_by='u-alice'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 8 {
		t.Fatalf("超限后应恰 8 行,实际 %d", n)
	}
	_ = first
}

func TestNodeListPermissions(t *testing.T) {
	e := newNodesTestEnv(t)
	tokA := e.token("u-alice")
	tokB := e.token("u-bob")
	tokAdmin := e.token("u-admin")
	csr := nodesMakeCSR(t, "x", nil)
	lan := nodesMakeCSR(t, "x", nil)
	nA1 := e.enroll(t, tokA, "Alice-1", csr, map[string]any{"lan_csr_pem": lan.pem})
	nA2 := e.enroll(t, tokA, "Alice-2", csr, nil)
	nB1 := e.enroll(t, tokB, "Bob-1", csr, nil)
	// 让 Alice-1 上线。
	if _, err := e.db.ExecRaw(context.Background(),
		`UPDATE nodes SET tunnel_status='up', last_seen=1760000123 WHERE id=?`, nA1.NodeID); err != nil {
		t.Fatal(err)
	}
	type listOut struct {
		Nodes []struct {
			ID               string `json:"id"`
			Name             string `json:"name"`
			Owner            string `json:"owner"`
			Online           bool   `json:"online"`
			TunnelStatus     string `json:"tunnel_status"`
			LastSeen         int64  `json:"last_seen"`
			CertExpiresAt    string `json:"cert_expires_at"`
			LanCertExpiresAt string `json:"lan_cert_expires_at"`
			CreatedAt        int64  `json:"created_at"`
		} `json:"nodes"`
	}
	get := func(path, tok string) listOut {
		t.Helper()
		rec := cpDo(e.h, http.MethodGet, path, "", tok)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s 应 200,实际 %d %s", path, rec.Code, rec.Body.String())
		}
		var out listOut
		cpJSON(t, rec, &out)
		return out
	}
	alist := get("/v1/nodes", tokA)
	if len(alist.Nodes) != 2 {
		t.Fatalf("alice 应列 2 个,实际 %d", len(alist.Nodes))
	}
	foundOnline := false
	for _, n := range alist.Nodes {
		if n.Owner != "user:u-alice" || n.ID == nB1.NodeID {
			t.Fatalf("alice 列表不应含他人/owner 不符: %+v", n)
		}
		if n.CreatedAt <= 0 {
			t.Fatalf("created_at 应 unix 秒: %+v", n)
		}
		if _, err := time.Parse(time.RFC3339, n.CertExpiresAt); err != nil {
			t.Fatalf("cert_expires_at 应 RFC3339: %q", n.CertExpiresAt)
		}
		if n.ID == nA1.NodeID {
			if !n.Online || n.TunnelStatus != "up" || n.LastSeen != 1760000123 {
				t.Fatalf("Alice-1 在线字段不符: %+v", n)
			}
			if _, err := time.Parse(time.RFC3339, n.LanCertExpiresAt); err != nil {
				t.Fatalf("lan_cert_expires_at 应 RFC3339: %q", n.LanCertExpiresAt)
			}
			foundOnline = true
		}
	}
	if !foundOnline {
		t.Fatal("未找到 Alice-1")
	}
	_ = nA2
	// 非 admin 传 all=1 仍只看本人。
	alistAll := get("/v1/nodes?all=1", tokA)
	if len(alistAll.Nodes) != 2 {
		t.Fatalf("非 admin all=1 应仍只列本人 2 个,实际 %d", len(alistAll.Nodes))
	}
	blist := get("/v1/nodes", tokB)
	if len(blist.Nodes) != 1 || blist.Nodes[0].ID != nB1.NodeID {
		t.Fatalf("bob 应只列自己 1 个: %+v", blist.Nodes)
	}
	adminAll := get("/v1/nodes?all=1", tokAdmin)
	if len(adminAll.Nodes) != 3 {
		t.Fatalf("admin all=1 应列全部 3 个,实际 %d", len(adminAll.Nodes))
	}
	adminOwn := get("/v1/nodes", tokAdmin)
	if len(adminOwn.Nodes) != 0 {
		t.Fatalf("admin 不带 all 应只列本人(0 个),实际 %d", len(adminOwn.Nodes))
	}
}

func TestNodeRenewReplacesSerialAndKicks(t *testing.T) {
	e := newNodesTestEnv(t)
	tok := e.token("u-alice")
	oldCSR := nodesMakeCSR(t, "x", nil)
	lanCSR := nodesMakeCSR(t, "x", nil)
	enrolled := e.enroll(t, tok, "Alice Node", oldCSR, map[string]any{"lan_csr_pem": lanCSR.pem})
	newCSR := nodesMakeCSR(t, "new-key", []string{"evil.example"})
	rec := e.postJSON(http.MethodPost, "/v1/nodes/"+enrolled.NodeID+"/renew",
		map[string]any{"csr_pem": newCSR.pem}, tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("renew 应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var out nodeCertOut
	cpJSON(t, rec, &out)
	if out.NodeID != enrolled.NodeID || out.Owner != "user:u-alice" {
		t.Fatalf("renew 响应身份不符: %+v", out)
	}
	if out.CertSerial == enrolled.CertSerial || out.CertSerial == "" {
		t.Fatalf("续期应换新序列号: old=%q new=%q", enrolled.CertSerial, out.CertSerial)
	}
	leaf, err := pki.ParseLeafPEM([]byte(out.CertPEM))
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != enrolled.NodeID {
		t.Fatalf("续期叶 CN=%q,期望 %q", leaf.Subject.CommonName, enrolled.NodeID)
	}
	if pub, ok := leaf.PublicKey.(ed25519.PublicKey); !ok || !pub.Equal(newCSR.pub) {
		t.Fatal("续期叶公钥应来自新 CSR")
	}
	if out.CertSerial != strings.ToLower(leaf.SerialNumber.Text(16)) {
		t.Fatalf("续期 cert_serial 与证书不符: %q vs %q", out.CertSerial, leaf.SerialNumber.Text(16))
	}
	// 未提供 lan_csr_pem → 保留旧 LAN 序列号,响应不带 LAN 字段。
	var dbSerial, dbPub, dbLan string
	if err := e.db.RawDB().QueryRow(`SELECT cert_serial, pubkey, COALESCE(lan_cert_serial,'')
		FROM nodes WHERE id=?`, enrolled.NodeID).Scan(&dbSerial, &dbPub, &dbLan); err != nil {
		t.Fatal(err)
	}
	if dbSerial != out.CertSerial || dbPub != hex.EncodeToString(newCSR.pub) {
		t.Fatalf("DB 未更新为新证书: serial=%q pub=%q", dbSerial, dbPub)
	}
	if dbLan != enrolled.LanCertSerial {
		t.Fatalf("未提供 lan_csr_pem 时 LAN 序列号应保留: %q vs %q", dbLan, enrolled.LanCertSerial)
	}
	if out.LanCertPEM != "" || out.LanCertSerial != "" {
		t.Fatalf("未提供 lan_csr_pem 响应不应带 LAN 字段: %+v", out)
	}
	if got := e.kicker.last(t); got != enrolled.NodeID+":renewed" {
		t.Fatalf("KickNode 应 (id, renewed),实际 %q", got)
	}
	actor, target, _, sec := e.lastAudit(t, audit.ActionNodeRenew)
	if actor != "user:u-alice" || target != "node:"+enrolled.NodeID || sec != 1 {
		t.Fatalf("续期审计不符: actor=%q target=%q sec=%d", actor, target, sec)
	}

	// 带新 LAN CSR 续期:LAN 序列号也应替换。
	newLan := nodesMakeCSR(t, "new-lan", nil)
	newCSR2 := nodesMakeCSR(t, "new-key2", nil)
	rec = e.postJSON(http.MethodPost, "/v1/nodes/"+enrolled.NodeID+"/renew",
		map[string]any{"csr_pem": newCSR2.pem, "lan_csr_pem": newLan.pem}, tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("带 LAN renew 应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var out2 nodeCertOut
	cpJSON(t, rec, &out2)
	if out2.LanCertSerial == "" || out2.LanCertSerial == enrolled.LanCertSerial || out2.LanCertPEM == "" {
		t.Fatalf("LAN 续期应换新序列号并返回 PEM: %+v", out2)
	}
	var dbLan2 string
	_ = e.db.RawDB().QueryRow(`SELECT COALESCE(lan_cert_serial,'') FROM nodes WHERE id=?`,
		enrolled.NodeID).Scan(&dbLan2)
	if dbLan2 != out2.LanCertSerial {
		t.Fatalf("DB LAN 序列号未更新: %q vs %q", dbLan2, out2.LanCertSerial)
	}
}

func TestNodeRevokeSoftDeleteCleanup(t *testing.T) {
	e := newNodesTestEnv(t)
	closer := &tempCloserSpy{}
	e.h.tempCloser = closer
	ctx := context.Background()
	tokA := e.token("u-alice")
	tokB := e.token("u-bob")
	csr := nodesMakeCSR(t, "x", nil)
	out := e.enroll(t, tokA, "Alice Node", csr, nil)
	id := out.NodeID

	// 造该节点的依赖数据。
	stmts := []string{
		`INSERT INTO services(id,node_id,name,proto,local_addr,registered_at)
			VALUES('svc-node','` + id + `','webdav','http','127.0.0.1:8080',1)`,
		`INSERT INTO shares(id,node_id,name,path,mode,owner_id,created_at)
			VALUES('share:` + id + `:docs','` + id + `','docs','/srv/docs','dir','u-alice',1)`,
		`INSERT INTO grants(id,principal,resource,perm,exp,jti,kind,revoked,issued_at)
			VALUES('g-svc','user:u-bob','svc:svc-node','svc:connect',0,'j-svc','acl',0,1),
			       ('g-share','user:u-bob','share:` + id + `:docs','dav:mount',0,'j-share','acl',0,1),
			       ('g-other','user:u-bob','svc:unrelated','svc:connect',0,'j-other','acl',0,1)`,
		`INSERT INTO temp_shares(id,issuer_user_id,service_owner_user_id,service_id,
			ticket_hash,mode,expires_at,created_at)
			VALUES('ts-node','u-alice','u-alice','svc-node','th1','browser',100,1),
			       ('ts-other','u-alice','u-alice','other','th2','browser',100,1)`,
		`INSERT INTO temp_sessions(id,share_id,kind,token_hash,expires_at,revoked,created_at)
			VALUES('sess-node','ts-node','browser','tk1',100,0,1),
			       ('sess-other','ts-other','browser','tk2',100,0,1)`,
	}
	for _, s := range stmts {
		if _, err := e.db.ExecRaw(ctx, s); err != nil {
			t.Fatalf("seed %q: %v", s, err)
		}
	}

	// bob 不能删 alice 的节点。
	rec := cpDo(e.h, http.MethodDelete, "/v1/nodes/"+id, "", tokB)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("越权 DELETE 应 403,实际 %d %s", rec.Code, rec.Body.String())
	}
	if code := errCodeOf(t, rec); code != ErrScopeDenied {
		t.Fatalf("越权错误码应 %s,实际 %s", ErrScopeDenied, code)
	}
	var stillAlive int
	_ = e.db.RawDB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE id=? AND revoked_at IS NULL`, id).Scan(&stillAlive)
	if stillAlive != 1 {
		t.Fatal("越权删除后节点不应被吊销")
	}

	// alice 自己删 → 200 + kicked=true。
	rec = cpDo(e.h, http.MethodDelete, "/v1/nodes/"+id, "", tokA)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE 应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var del struct {
		ID      string `json:"id"`
		Revoked bool   `json:"revoked"`
		Kicked  bool   `json:"kicked"`
	}
	cpJSON(t, rec, &del)
	if del.ID != id || !del.Revoked || !del.Kicked {
		t.Fatalf("DELETE 响应不符: %+v", del)
	}
	if !e.kicker.has(id + ":revoked") {
		t.Fatalf("KickNode 未收到 (id, revoked): %v", e.kicker.calls)
	}
	// 墓碑行仍在。
	var revAt int64
	var revBy, tunnel string
	if err := e.db.RawDB().QueryRow(`SELECT COALESCE(revoked_at,0), COALESCE(revoked_by,''), tunnel_status
		FROM nodes WHERE id=?`, id).Scan(&revAt, &revBy, &tunnel); err != nil {
		t.Fatalf("节点墓碑行应保留: %v", err)
	}
	if revAt != e.now.Unix() || revBy != "u-alice" || tunnel != "down" {
		t.Fatalf("吊销列不符: at=%d by=%q tunnel=%q", revAt, revBy, tunnel)
	}
	// services 软摘除、shares 删除。
	var removed int64
	_ = e.db.RawDB().QueryRow(`SELECT COALESCE(removed_at,0) FROM services WHERE id='svc-node'`).Scan(&removed)
	if removed != e.now.Unix() {
		t.Fatalf("services.removed_at=%d,期望 %d", removed, e.now.Unix())
	}
	var shareCnt int
	_ = e.db.RawDB().QueryRow(`SELECT COUNT(*) FROM shares WHERE node_id=?`, id).Scan(&shareCnt)
	if shareCnt != 0 {
		t.Fatalf("shares 应删除,剩 %d", shareCnt)
	}
	// grants/temp_shares 撤销。
	for _, c := range []struct {
		id, reason string
		rev        int
	}{
		{"g-svc", "node_revoked", 1},
		{"g-share", "node_revoked", 1},
		{"g-other", "", 0},
	} {
		var rev int
		var reason string
		if err := e.db.RawDB().QueryRow(`SELECT revoked, COALESCE(revoked_reason,'') FROM grants WHERE id=?`,
			c.id).Scan(&rev, &reason); err != nil {
			t.Fatal(err)
		}
		if rev != c.rev || reason != c.reason {
			t.Fatalf("grant %s 应为 rev=%d reason=%q,实际 %d/%q", c.id, c.rev, c.reason, rev, reason)
		}
	}
	for _, c := range []struct {
		id  string
		rev int
	}{{"ts-node", 1}, {"ts-other", 0}} {
		var rev int
		if err := e.db.RawDB().QueryRow(`SELECT revoked FROM temp_shares WHERE id=?`, c.id).Scan(&rev); err != nil {
			t.Fatal(err)
		}
		if rev != c.rev {
			t.Fatalf("temp_shares %s revoked=%d,期望 %d", c.id, rev, c.rev)
		}
	}
	for _, c := range []struct {
		id  string
		rev int
	}{{"sess-node", 1}, {"sess-other", 0}} {
		var rev int
		if err := e.db.RawDB().QueryRow(`SELECT revoked FROM temp_sessions WHERE id=?`, c.id).Scan(&rev); err != nil {
			t.Fatal(err)
		}
		if rev != c.rev {
			t.Fatalf("temp_sessions %s revoked=%d,期望 %d", c.id, rev, c.rev)
		}
	}
	closer.mu.Lock()
	closedIDs := append([]string(nil), closer.ids...)
	closer.mu.Unlock()
	if len(closedIDs) != 1 || closedIDs[0] != "ts-node" {
		t.Fatalf("CloseByShare 应收到 [ts-node],实际 %v", closedIDs)
	}
	actor, target, _, sec := e.lastAudit(t, audit.ActionNodeRevoke)
	if actor != "user:u-alice" || target != "node:"+id || sec != 1 {
		t.Fatalf("吊销审计不符: actor=%q target=%q sec=%d", actor, target, sec)
	}

	// 非 self(static)节点不可删(404),行保持未吊销。
	if _, err := e.db.ExecRaw(ctx, `INSERT INTO nodes(id,name,type,pubkey,owner_id,created_at)
		VALUES('static-one','static','lan','pk','u-alice',1)`); err != nil {
		t.Fatal(err)
	}
	rec = cpDo(e.h, http.MethodDelete, "/v1/nodes/static-one", "", tokA)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("删 static 节点应 404,实际 %d %s", rec.Code, rec.Body.String())
	}
	var staticAlive int
	_ = e.db.RawDB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE id='static-one' AND revoked_at IS NULL`).Scan(&staticAlive)
	if staticAlive != 1 {
		t.Fatal("static 节点不应被吊销")
	}
}

func TestNodeCrossUserAndAdmin(t *testing.T) {
	e := newNodesTestEnv(t)
	tokA := e.token("u-alice")
	tokB := e.token("u-bob")
	tokAdmin := e.token("u-admin")
	csr := nodesMakeCSR(t, "x", nil)
	out := e.enroll(t, tokA, "Alice Node", csr, nil)
	id := out.NodeID

	// bob 续期 alice 的节点 → 403。
	newCSR := nodesMakeCSR(t, "bob-key", nil)
	rec := e.postJSON(http.MethodPost, "/v1/nodes/"+id+"/renew",
		map[string]any{"csr_pem": newCSR.pem}, tokB)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("越权 renew 应 403,实际 %d %s", rec.Code, rec.Body.String())
	}
	if code := errCodeOf(t, rec); code != ErrScopeDenied {
		t.Fatalf("越权 renew 码应 %s,实际 %s", ErrScopeDenied, code)
	}
	var serial string
	_ = e.db.RawDB().QueryRow(`SELECT COALESCE(cert_serial,'') FROM nodes WHERE id=?`, id).Scan(&serial)
	if serial != out.CertSerial {
		t.Fatalf("越权续期后序列号不应变化: %q vs %q", serial, out.CertSerial)
	}

	// 不存在节点:续期/删除均 404。
	// 注意:需经合法 nodeid 校验。
	rec = e.postJSON(http.MethodPost, "/v1/nodes/app-0000000000000000/renew",
		map[string]any{"csr_pem": newCSR.pem}, tokA)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在节点 renew 应 404,实际 %d %s", rec.Code, rec.Body.String())
	}
	rec = cpDo(e.h, http.MethodDelete, "/v1/nodes/app-0000000000000000", "", tokA)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在节点 delete 应 404,实际 %d %s", rec.Code, rec.Body.String())
	}

	// admin 可代续期与删除。
	adminCSR := nodesMakeCSR(t, "admin-key", nil)
	rec = e.postJSON(http.MethodPost, "/v1/nodes/"+id+"/renew",
		map[string]any{"csr_pem": adminCSR.pem}, tokAdmin)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin renew 应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var renewed nodeCertOut
	cpJSON(t, rec, &renewed)
	if renewed.Owner != "user:u-alice" {
		t.Fatalf("admin 代续期响应 owner 应取更新后状态(属主仍是 alice): %q", renewed.Owner)
	}
	if renewed.CertSerial == out.CertSerial {
		t.Fatal("admin 代续期应换新序列号")
	}
	rec = cpDo(e.h, http.MethodDelete, "/v1/nodes/"+id, "", tokAdmin)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin delete 应 200,实际 %d %s", rec.Code, rec.Body.String())
	}

	// 非法路径 id 拒绝(路径注入/字符非法)。
	rec = cpDo(e.h, http.MethodDelete, "/v1/nodes/BAD_ID!", "", tokA)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 node id 应 400,实际 %d %s", rec.Code, rec.Body.String())
	}
	rec = cpDo(e.h, http.MethodPost, "/v1/nodes/enroll/extra", `{}`, tokA)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("nodes/enroll/extra 应 404,实际 %d %s", rec.Code, rec.Body.String())
	}
	rec = cpDo(e.h, http.MethodGet, "/v1/nodes", "", tokA)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET nodes 应 200,实际 %d", rec.Code)
	}
}

func TestNodeEnrollRateLimited(t *testing.T) {
	e := newNodesTestEnvRules(t, func(rules map[string]ratelimit.Rule) {
		rules[ratelimit.KindLogin] = ratelimit.Rule{Cap: 2, Per: 2, Period: time.Hour}
	})
	tok := e.token("u-alice")
	csr := nodesMakeCSR(t, "x", nil)
	for i := 0; i < 2; i++ {
		e.enroll(t, tok, "n", csr, nil)
	}
	rec := e.postJSON(http.MethodPost, "/v1/nodes/enroll",
		map[string]any{"csr_pem": csr.pem}, tok)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("第 3 次 enroll 应 429,实际 %d %s", rec.Code, rec.Body.String())
	}
	if code := errCodeOf(t, rec); code != ErrRateLimited {
		t.Fatalf("限速错误码应 %s,实际 %s", ErrRateLimited, code)
	}
}

func TestAdminDisableUserCascadesSelfNodes(t *testing.T) {
	e := newNodesTestEnv(t)
	ctx := context.Background()
	tokA := e.token("u-alice")
	tokAdmin := e.token("u-admin")
	csr := nodesMakeCSR(t, "x", nil)
	selfOut := e.enroll(t, tokA, "Alice Self", csr, nil)
	if _, err := e.db.ExecRaw(ctx, `INSERT INTO nodes(id,name,type,pubkey,owner_id,created_at)
		VALUES('static-alice','Static','lan','pk','u-alice',1)`); err != nil {
		t.Fatal(err)
	}
	rec := cpDo(e.h, http.MethodPost, "/v1/admin/users/u-alice/disable", `{}`, tokAdmin)
	if rec.Code != http.StatusOK {
		t.Fatalf("停用应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		ID           string   `json:"id"`
		Disabled     bool     `json:"disabled"`
		RevokedNodes []string `json:"revoked_nodes"`
	}
	cpJSON(t, rec, &resp)
	if resp.ID != "u-alice" || !resp.Disabled {
		t.Fatalf("停用回执不符: %+v", resp)
	}
	if len(resp.RevokedNodes) != 1 || resp.RevokedNodes[0] != selfOut.NodeID {
		t.Fatalf("revoked_nodes=%v,期望 [%s]", resp.RevokedNodes, selfOut.NodeID)
	}
	var selfRevAt, staticRevAt *int64
	var selfRevBy string
	if err := e.db.RawDB().QueryRow(`SELECT revoked_at, COALESCE(revoked_by,'') FROM nodes WHERE id=?`,
		selfOut.NodeID).Scan(&selfRevAt, &selfRevBy); err != nil {
		t.Fatal(err)
	}
	if err := e.db.RawDB().QueryRow(`SELECT revoked_at FROM nodes WHERE id='static-alice'`).Scan(&staticRevAt); err != nil {
		t.Fatal(err)
	}
	if selfRevAt == nil {
		t.Fatal("自助节点应被级联吊销")
	}
	if staticRevAt != nil {
		t.Fatal("static 节点不应被级联吊销")
	}
	if selfRevBy != "u-admin" {
		t.Fatalf("revoked_by=%q,期望 u-admin", selfRevBy)
	}
	if !e.kicker.has(selfOut.NodeID + ":user_disabled") {
		t.Fatalf("KickNode 未收到 (id, user_disabled): %v", e.kicker.calls)
	}
	actor, target, detail, sec := e.lastAudit(t, audit.ActionNodeRevoke)
	if actor != "user:u-admin" || target != "node:"+selfOut.NodeID || sec != 1 ||
		!strings.Contains(detail, "user_disabled") {
		t.Fatalf("级联吊销审计不符: actor=%q target=%q detail=%q sec=%d", actor, target, detail, sec)
	}
}

func TestNodeEndpointsFailClosedWithoutWiring(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	tok := cpToken(t, svc, "u-alice", "dev-nf").AccessToken
	rec := cpDo(h, http.MethodGet, "/v1/nodes", "", tok)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("未装配 GET nodes 应 500,实际 %d %s", rec.Code, rec.Body.String())
	}
	if code := errCodeOf(t, rec); code != ErrInternal {
		t.Fatalf("未装配错误码应 %s,实际 %s", ErrInternal, code)
	}
	rec = cpDo(h, http.MethodPost, "/v1/nodes/enroll", `{}`, tok)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("未装配 enroll 应 500,实际 %d %s", rec.Code, rec.Body.String())
	}
}

type nodeEnrollStub struct {
	conflictCount int
	calls         int
}

func (s *nodeEnrollStub) EnrollNode(context.Context, store.NodeEnrollRecord, int) error {
	s.calls++
	if s.calls <= s.conflictCount {
		return store.ErrNodeExists
	}
	return nil
}

func (s *nodeEnrollStub) ListEnrolledNodes(context.Context, string, bool) ([]store.NodeInfo, error) {
	return nil, nil
}

func (s *nodeEnrollStub) NodeEnrollState(context.Context, string) (store.NodeEnrollState, error) {
	return store.NodeEnrollState{}, store.ErrNodeNotFound
}

func (s *nodeEnrollStub) RenewEnrolledNode(context.Context, string, string, bool,
	string, string, int64, string, int64, bool, int64) (store.NodeEnrollState, error) {
	return store.NodeEnrollState{}, store.ErrNodeNotFound
}

func (s *nodeEnrollStub) RevokeEnrolledNode(context.Context, string, string, bool, int64) (store.NodeRevokeResult, error) {
	return store.NodeRevokeResult{}, store.ErrNodeNotFound
}

func (s *nodeEnrollStub) RevokeEnrolledNodesByOwner(context.Context, string, string, int64) ([]string, error) {
	return nil, nil
}

func TestNodeEnrollRetriesOnConflictAndCaps(t *testing.T) {
	e := newNodesTestEnv(t)
	tok := e.token("u-alice")
	csr := nodesMakeCSR(t, "x", nil)
	bodyBytes, _ := json.Marshal(map[string]any{"csr_pem": csr.pem})

	// 前 2 次冲突,第 3 次成功(最多 3 次重生)。
	stub := &nodeEnrollStub{conflictCount: 2}
	h := NewHandler(e.svc, e.db, WithNodeEnroll(stub, e.ca, nil))
	rec := cpDo(h, http.MethodPost, "/v1/nodes/enroll", string(bodyBytes), tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("冲突重试后应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	if stub.calls != 3 {
		t.Fatalf("应在第 3 次尝试成功,实际 calls=%d", stub.calls)
	}
	var out nodeCertOut
	cpJSON(t, rec, &out)
	if !nodeid.Valid(out.NodeID) || !strings.HasPrefix(out.NodeID, "app-") {
		t.Fatalf("重试后 node_id 非法: %q", out.NodeID)
	}

	// 连续冲突 4 次(初始 + 3 次重生)→ 409 ERR_CONFLICT。
	stub2 := &nodeEnrollStub{conflictCount: 99}
	h2 := NewHandler(e.svc, e.db, WithNodeEnroll(stub2, e.ca, nil))
	rec = cpDo(h2, http.MethodPost, "/v1/nodes/enroll", string(bodyBytes), tok)
	if rec.Code != http.StatusConflict {
		t.Fatalf("持续冲突应 409,实际 %d %s", rec.Code, rec.Body.String())
	}
	if code := errCodeOf(t, rec); code != ErrConflict {
		t.Fatalf("冲突错误码应 %s,实际 %s", ErrConflict, code)
	}
	if stub2.calls != nodeEnrollMaxRetries+1 {
		t.Fatalf("持续冲突应尝试 %d 次,实际 %d", nodeEnrollMaxRetries+1, stub2.calls)
	}
}
