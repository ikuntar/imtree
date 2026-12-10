package store

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

func TestPhase3_StoreDefects(t *testing.T) {
	ctx := context.Background()
	db := newTestDB(t)

	// Seed users & node
	now := time.Now().Unix()
	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		for _, u := range []string{"u-p3-1", "u-p3-2"} {
			if _, err := tx.ExecContext(ctx, `INSERT INTO users(id,name,pass_hash,role,created_at) VALUES(?,?,?,?,?)`, u, u, "h", "member", now); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO nodes(id,name,type,pubkey,created_at) VALUES('n1','node1','lan','pk1',?)`, now)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// D-1: Multiple services with empty local_addr on same node/proto succeed; ServiceOwner returns registered owner.
	err := db.UpsertNodeServices(ctx, "n1", "user:u-p3-1", []SvcDecl{
		{ID: "svc:1", Name: "s1", Proto: "http", LocalAddr: ""},
		{ID: "svc:2", Name: "s2", Proto: "http", LocalAddr: ""},
	}, now)
	if err != nil {
		t.Fatalf("UpsertNodeServices empty local_addr: %v", err)
	}
	owner, found, err := db.ServiceOwner(ctx, "svc:1")
	if err != nil || !found || owner != "u-p3-1" {
		t.Fatalf("ServiceOwner(svc:1) = (%q, %v, %v), want (u-p3-1, true, nil)", owner, found, err)
	}

	// M-1: DissolveConv returns found=false for non-member and for non-owner on already-dissolved conv.
	if err := db.CreateConv(ctx, "c-p3", "grp", "u-p3-1", []string{"u-p3-1"}, now); err != nil {
		t.Fatal(err)
	}
	if f, _, _, _, err := db.DissolveConv(ctx, "c-p3", "u-p3-2", now); err != nil || f {
		t.Fatalf("DissolveConv non-member = (found=%v, err=%v), want found=false", f, err)
	}
	if f, a, no, _, err := db.DissolveConv(ctx, "c-p3", "u-p3-1", now); err != nil || !f || a || no {
		t.Fatalf("DissolveConv owner = (%v,%v,%v,%v), want true,false,false,nil", f, a, no, err)
	}
	if f, _, _, _, err := db.DissolveConv(ctx, "c-p3", "u-p3-2", now); err != nil || f {
		t.Fatalf("DissolveConv already-dissolved non-owner = (found=%v, err=%v), want found=false", f, err)
	}

	// D-3: ListAdminInvites("pending") excludes expired invites; PruneExpired deletes old tokens/l1_codes.
	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO invites(id,code_hash,issuer,status,created_at,expires_at) VALUES('inv-exp','h1','u-p3-1','pending',?,?)`, now-200, now-10); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO invites(id,code_hash,issuer,status,created_at,expires_at) VALUES('inv-ok','h2','u-p3-1','pending',?,?)`, now-100, now+3600); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO issued_tokens(jti,user_id,device_id,aud,token_hash,status,session_since,issued_at,expires_at) VALUES('t-old','u-p3-1','d1','refresh','h1','revoked',?,?,?)`, now-40*86400, now-40*86400, now-31*86400); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO issued_tokens(jti,user_id,device_id,aud,token_hash,status,session_since,issued_at,expires_at) VALUES('t-keep','u-p3-1','d1','refresh','h2','revoked',?,?,?)`, now-10*86400, now-10*86400, now-5*86400); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO l1_codes(id,code_hash,user_id,created_at,expires_at) VALUES('l-old','lh1','u-p3-1',?,?)`, now-9*86400, now-8*86400); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO l1_codes(id,code_hash,user_id,created_at,expires_at) VALUES('l-keep','lh2','u-p3-1',?,?)`, now-86400, now+3600)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	pending, _, err := db.ListAdminInvites(ctx, "pending", 50, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range pending {
		if r.ID == "inv-exp" {
			t.Fatal("ListAdminInvites(pending) must exclude expired invite")
		}
	}

	tokDel, l1Del, err := db.PruneExpired(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if tokDel != 1 || l1Del != 1 {
		t.Fatalf("PruneExpired = (%d, %d), want (1, 1)", tokDel, l1Del)
	}
}
