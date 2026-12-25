package store

import (
	"context"
	"errors"
	"testing"
)

func enrollRec(id, uid, serial string) NodeEnrollRecord {
	return NodeEnrollRecord{
		ID: id, Name: "node-" + id, OwnerID: uid, EnrolledBy: uid,
		PubKey: "pk-" + id, CertSerial: serial, CertExpiresAt: 2000, Now: 100,
	}
}

func TestEnrollNodeLimitDuplicateAndList(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u1", "u2")

	// 静态节点占位(默认 enrollment_source='static')。
	if _, err := db.ExecRaw(ctx, `INSERT INTO nodes(id,name,type,pubkey,created_at)
		VALUES('static1','static','lan','pk',1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.EnrollNode(ctx, enrollRec("a1", "u1", "s1"), 2); err != nil {
		t.Fatalf("enroll a1: %v", err)
	}
	if err := db.EnrollNode(ctx, enrollRec("a2", "u1", "s2"), 2); err != nil {
		t.Fatalf("enroll a2: %v", err)
	}
	if err := db.EnrollNode(ctx, enrollRec("a3", "u1", "s3"), 2); !errors.Is(err, ErrNodeLimit) {
		t.Fatalf("第 3 个应 ErrNodeLimit,实际 %v", err)
	}
	// 与 static 节点同 ID(任意行存在)→ ErrNodeExists。
	if err := db.EnrollNode(ctx, enrollRec("static1", "u2", "s4"), 2); !errors.Is(err, ErrNodeExists) {
		t.Fatalf("撞 static 应 ErrNodeExists,实际 %v", err)
	}
	// 其他用户不受 u1 配额影响。
	if err := db.EnrollNode(ctx, enrollRec("b1", "u2", "s5"), 2); err != nil {
		t.Fatalf("enroll b1: %v", err)
	}

	// 列表:仅本人 vs all。
	got, err := db.ListEnrolledNodes(ctx, "u1", false)
	if err != nil || len(got) != 2 {
		t.Fatalf("u1 应列 2 个,实际 %d err=%v", len(got), err)
	}
	all, err := db.ListEnrolledNodes(ctx, "u1", true)
	if err != nil || len(all) != 3 {
		t.Fatalf("all 应列 3 个,实际 %d err=%v", len(all), err)
	}
	// 吊销 a1 后配额释放,可再注册 a3。
	if _, err := db.RevokeEnrolledNode(ctx, "a1", "u1", false, 300); err != nil {
		t.Fatalf("revoke a1: %v", err)
	}
	if err := db.EnrollNode(ctx, enrollRec("a3", "u1", "s3"), 2); err != nil {
		t.Fatalf("吊销后应可再注册: %v", err)
	}
	got, _ = db.ListEnrolledNodes(ctx, "u1", false)
	if len(got) != 2 {
		t.Fatalf("吊销行不应出现在列表,实际 %d", len(got))
	}
	for _, n := range got {
		if n.ID == "a1" {
			t.Fatal("已吊销 a1 不应在列表")
		}
		if n.Online {
			t.Fatal("新注册节点应为离线")
		}
	}
}

func TestNodeEnrollStateAndBinding(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u1", "u2")
	if _, err := db.ExecRaw(ctx, `UPDATE users SET disabled=1 WHERE id='u1'`); err != nil {
		t.Fatal(err)
	}
	if err := db.EnrollNode(ctx, enrollRec("a1", "u1", "s1"), 8); err != nil {
		t.Fatal(err)
	}
	st, err := db.NodeEnrollState(ctx, "a1")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Found || st.EnrollmentSource != "self" || st.EnrolledBy != "u1" || st.OwnerID != "u1" ||
		st.CertSerial != "s1" || st.Revoked || !st.OwnerDisabled || st.CertExpiresAt != 2000 {
		t.Fatalf("状态不符: %+v", st)
	}
	if _, err := db.NodeEnrollState(ctx, "nope"); !errors.Is(err, ErrNodeNotFound) {
		t.Fatalf("不存在应 ErrNodeNotFound,实际 %v", err)
	}
	src, by, revoked, ownerDisabled, found, err := db.NodeEnrollmentBinding(ctx, "a1")
	if err != nil || !found || src != "self" || by != "u1" || revoked || !ownerDisabled {
		t.Fatalf("binding 不符: src=%q by=%q rev=%v od=%v found=%v err=%v",
			src, by, revoked, ownerDisabled, found, err)
	}
	src, _, _, _, found, err = db.NodeEnrollmentBinding(ctx, "nope")
	if err != nil || found || src != "" {
		t.Fatalf("无行 binding 应 found=false err=nil,实际 found=%v src=%q err=%v", found, src, err)
	}
}

func TestRenewEnrolledNode(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u1", "u2")
	if _, err := db.ExecRaw(ctx, `INSERT INTO nodes(id,name,type,pubkey,created_at)
		VALUES('static1','static','lan','pk',1)`); err != nil {
		t.Fatal(err)
	}
	rec := enrollRec("a1", "u1", "s1")
	rec.LanCertSerial = "l1"
	rec.LanCertExpiresAt = 3000
	if err := db.EnrollNode(ctx, rec, 8); err != nil {
		t.Fatal(err)
	}
	// 非本人且非 admin → ErrNodeNotOwned。
	if _, err := db.RenewEnrolledNode(ctx, "a1", "u2", false, "pk2", "s2", 4000, "", 0, false, 200); !errors.Is(err, ErrNodeNotOwned) {
		t.Fatalf("越权续期应 ErrNodeNotOwned,实际 %v", err)
	}
	// 本人续期(不更新 LAN):LAN 列保留。
	st, err := db.RenewEnrolledNode(ctx, "a1", "u1", false, "pk2", "s2", 4000, "", 0, false, 200)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if st.CertSerial != "s2" || st.CertExpiresAt != 4000 || st.LanCertSerial != "l1" {
		t.Fatalf("续期状态不符: %+v", st)
	}
	// admin 可代续期并更新 LAN。
	st, err = db.RenewEnrolledNode(ctx, "a1", "u2", true, "pk3", "s3", 5000, "l3", 6000, true, 300)
	if err != nil {
		t.Fatalf("admin renew: %v", err)
	}
	if st.CertSerial != "s3" || st.LanCertSerial != "l3" || st.LanCertExpiresAt != 6000 {
		t.Fatalf("admin 续期状态不符: %+v", st)
	}
	// 非 self 不可续期。
	if _, err := db.RenewEnrolledNode(ctx, "static1", "u1", true, "pk", "s", 1, "", 0, false, 1); !errors.Is(err, ErrNodeNotFound) {
		t.Fatalf("静态节点续期应 ErrNodeNotFound,实际 %v", err)
	}
	// 吊销后不可续期。
	if _, err := db.RevokeEnrolledNode(ctx, "a1", "u1", false, 400); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RenewEnrolledNode(ctx, "a1", "u1", false, "pk4", "s4", 1, "", 0, false, 500); !errors.Is(err, ErrNodeRevoked) {
		t.Fatalf("已吊销续期应 ErrNodeRevoked,实际 %v", err)
	}
}

func TestRevokeEnrolledNodeCleanup(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u1", "u2")
	if _, err := db.ExecRaw(ctx, `INSERT INTO nodes(id,name,type,pubkey,created_at)
		VALUES('static1','static','lan','pk',1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.EnrollNode(ctx, enrollRec("a1", "u1", "s1"), 8); err != nil {
		t.Fatal(err)
	}
	stmts := []string{
		`INSERT INTO services(id,node_id,name,proto,local_addr,registered_at)
			VALUES('svc1','a1','svc','tcp','127.0.0.1:9000',1)`,
		`INSERT INTO shares(id,node_id,name,path,mode,owner_id,created_at)
			VALUES('share:a1:docs','a1','docs','/srv/docs','dir','u1',1)`,
		`INSERT INTO grants(id,principal,resource,perm,exp,jti,kind,revoked,issued_at)
			VALUES('g1','user:u2','svc:svc1','svc:connect',0,'j1','acl',0,1),
			       ('g2','user:u2','share:a1:docs','dav:mount',0,'j2','acl',0,1),
			       ('g3','user:u2','svc:other','svc:connect',0,'j3','acl',0,1)`,
		`INSERT INTO temp_shares(id,issuer_user_id,service_owner_user_id,service_id,
			ticket_hash,mode,expires_at,created_at)
			VALUES('ts1','u1','u1','svc1','hash1','browser',100,1),
			       ('ts2','u1','u1','other','hash2','browser',100,1)`,
		`INSERT INTO temp_sessions(id,share_id,kind,token_hash,expires_at,revoked,created_at)
			VALUES('sess1','ts1','browser','tok1',100,0,1),
			       ('sess2','ts2','browser','tok2',100,0,1)`,
	}
	for _, s := range stmts {
		if _, err := db.ExecRaw(ctx, s); err != nil {
			t.Fatalf("seed %q: %v", s, err)
		}
	}
	// 越权吊销。
	if _, err := db.RevokeEnrolledNode(ctx, "a1", "u2", false, 200); !errors.Is(err, ErrNodeNotOwned) {
		t.Fatalf("越权吊销应 ErrNodeNotOwned,实际 %v", err)
	}
	// 非 self 不可吊销且不物理删。
	if _, err := db.RevokeEnrolledNode(ctx, "static1", "u1", false, 200); !errors.Is(err, ErrNodeNotFound) {
		t.Fatalf("静态节点应 ErrNodeNotFound,实际 %v", err)
	}
	res, err := db.RevokeEnrolledNode(ctx, "a1", "u1", false, 200)
	if err != nil {
		t.Fatalf("revoke a1: %v", err)
	}
	if res.AlreadyRevoked || len(res.ServiceIDs) != 1 || res.ServiceIDs[0] != "svc1" ||
		len(res.ShareIDs) != 1 || res.ShareIDs[0] != "share:a1:docs" ||
		len(res.TempShareIDs) != 1 || res.TempShareIDs[0] != "ts1" {
		t.Fatalf("吊销结果不符: %+v", res)
	}
	// 墓碑行仍在且登记吊销信息。
	var revokedAt int64
	var revokedBy, tunnel string
	if err := db.QueryRow(ctx, `SELECT COALESCE(revoked_at,0), COALESCE(revoked_by,''), tunnel_status
		FROM nodes WHERE id='a1'`).Scan(&revokedAt, &revokedBy, &tunnel); err != nil {
		t.Fatalf("节点墓碑行应保留: %v", err)
	}
	if revokedAt != 200 || revokedBy != "u1" || tunnel != "down" {
		t.Fatalf("节点吊销列不符: at=%d by=%q tunnel=%q", revokedAt, revokedBy, tunnel)
	}
	var removedAt int64
	if err := db.QueryRow(ctx, `SELECT COALESCE(removed_at,0) FROM services WHERE id='svc1'`).Scan(&removedAt); err != nil || removedAt != 200 {
		t.Fatalf("service 应软摘除: removedAt=%d err=%v", removedAt, err)
	}
	var shareCnt int
	if err := db.QueryRow(ctx, `SELECT COUNT(*) FROM shares WHERE node_id='a1'`).Scan(&shareCnt); err != nil || shareCnt != 0 {
		t.Fatalf("shares 应删除: cnt=%d err=%v", shareCnt, err)
	}
	type gRow struct {
		rev int
		rsn string
		at  int64
	}
	for _, c := range []struct {
		id      string
		revoked int
		reason  string
	}{
		{"g1", 1, "node_revoked"}, {"g2", 1, "node_revoked"}, {"g3", 0, ""},
	} {
		var g gRow
		if err := db.QueryRow(ctx, `SELECT revoked, COALESCE(revoked_reason,''), COALESCE(revoked_at,0)
			FROM grants WHERE id=?`, c.id).Scan(&g.rev, &g.rsn, &g.at); err != nil {
			t.Fatal(err)
		}
		if g.rev != c.revoked || g.rsn != c.reason {
			t.Fatalf("grant %s 应为 revoked=%d reason=%q,实际 %+v", c.id, c.revoked, c.reason, g)
		}
	}
	for _, c := range []struct {
		id      string
		revoked int
	}{{"ts1", 1}, {"ts2", 0}} {
		var rev int
		if err := db.QueryRow(ctx, `SELECT revoked FROM temp_shares WHERE id=?`, c.id).Scan(&rev); err != nil {
			t.Fatal(err)
		}
		if rev != c.revoked {
			t.Fatalf("temp_shares %s revoked=%d,期望 %d", c.id, rev, c.revoked)
		}
	}
	for _, c := range []struct {
		id      string
		revoked int
	}{{"sess1", 1}, {"sess2", 0}} {
		var rev int
		if err := db.QueryRow(ctx, `SELECT revoked FROM temp_sessions WHERE id=?`, c.id).Scan(&rev); err != nil {
			t.Fatal(err)
		}
		if rev != c.revoked {
			t.Fatalf("temp_sessions %s revoked=%d,期望 %d", c.id, rev, c.revoked)
		}
	}
	// 幂等:二次吊销返回 AlreadyRevoked。
	res2, err := db.RevokeEnrolledNode(ctx, "a1", "u1", false, 300)
	if err != nil || !res2.AlreadyRevoked {
		t.Fatalf("二次吊销应 AlreadyRevoked,实际 %+v err=%v", res2, err)
	}
}

func TestRevokeEnrolledNodesByOwner(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u1", "u2", "admin")
	// u1 的两台 self + 一台 static(static 不应被级联);u2 的 self 也不应被误伤。
	for _, id := range []string{"a1", "a2"} {
		if err := db.EnrollNode(ctx, enrollRec(id, "u1", "s-"+id), 8); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO nodes(id,name,type,pubkey,owner_id,created_at)
		VALUES('static1','static','lan','pk','u1',1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.EnrollNode(ctx, enrollRec("b1", "u2", "sb1"), 8); err != nil {
		t.Fatal(err)
	}
	ids, err := db.RevokeEnrolledNodesByOwner(ctx, "u1", "admin", 500)
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 {
		t.Fatalf("应吊销 2 台 self 节点,实际 %v", ids)
	}
	var staticRev, b1Rev, a1Rev int
	_ = db.QueryRow(ctx, `SELECT COUNT(*) FROM nodes WHERE id='static1' AND revoked_at IS NULL`).Scan(&staticRev)
	_ = db.QueryRow(ctx, `SELECT COUNT(*) FROM nodes WHERE id='b1' AND revoked_at IS NULL`).Scan(&b1Rev)
	_ = db.QueryRow(ctx, `SELECT COUNT(*) FROM nodes WHERE id='a1' AND revoked_at IS NOT NULL`).Scan(&a1Rev)
	if staticRev != 1 || b1Rev != 1 || a1Rev != 1 {
		t.Fatalf("级联范围不符: staticAlive=%d b1Alive=%d a1Revoked=%d", staticRev, b1Rev, a1Rev)
	}
}

func TestUpsertNodeAndSetNodeOwnerRespectSelf(t *testing.T) {
	db := newTestDB(t)
	ctx := context.Background()
	seedUsers(t, db, "u1", "u2")
	rec := enrollRec("a1", "u1", "s1")
	rec.Name = "App Phone"
	if err := db.EnrollNode(ctx, rec, 8); err != nil {
		t.Fatal(err)
	}
	// SVC_REG 的 UpsertNode 不得覆盖非空 name、enrollment_source/owner/revoked。
	if err := db.UpsertNode(ctx, "a1", "SVC Name", "10.0.0.9:8445"); err != nil {
		t.Fatal(err)
	}
	var name, src, owner, status, addr string
	if err := db.QueryRow(ctx, `SELECT name, enrollment_source, COALESCE(owner_id,''),
		tunnel_status, COALESCE(addr,'') FROM nodes WHERE id='a1'`).
		Scan(&name, &src, &owner, &status, &addr); err != nil {
		t.Fatal(err)
	}
	if name != "App Phone" || src != "self" || owner != "u1" || status != "up" || addr != "10.0.0.9:8445" {
		t.Fatalf("UpsertNode 覆盖了自助节点字段: name=%q src=%q owner=%q status=%q addr=%q",
			name, src, owner, status, addr)
	}
	// SetNodeOwner 对 self 节点静默跳过。
	if err := db.SetNodeOwner(ctx, "a1", "u2"); err != nil {
		t.Fatal(err)
	}
	var ownerAfter string
	_ = db.QueryRow(ctx, `SELECT COALESCE(owner_id,'') FROM nodes WHERE id='a1'`).Scan(&ownerAfter)
	if ownerAfter != "u1" {
		t.Fatalf("self 节点 owner 不应被改写,实际 %q", ownerAfter)
	}
	// static 节点仍可设置属主;UpsertNode 首次插入名称兜底保留。
	if _, err := db.ExecRaw(ctx, `INSERT INTO nodes(id,name,type,pubkey,created_at)
		VALUES('static1','old','lan','pk',1)`); err != nil {
		t.Fatal(err)
	}
	if err := db.SetNodeOwner(ctx, "static1", "u2"); err != nil {
		t.Fatal(err)
	}
	var staticOwner string
	_ = db.QueryRow(ctx, `SELECT COALESCE(owner_id,'') FROM nodes WHERE id='static1'`).Scan(&staticOwner)
	if staticOwner != "u2" {
		t.Fatalf("static 节点应可设属主,实际 %q", staticOwner)
	}
	if err := db.UpsertNode(ctx, "static1", "new", ""); err != nil {
		t.Fatal(err)
	}
	var staticName string
	_ = db.QueryRow(ctx, `SELECT name FROM nodes WHERE id='static1'`).Scan(&staticName)
	if staticName != "old" {
		t.Fatalf("UpsertNode 应保留已有非空 name,实际 %q", staticName)
	}
}
