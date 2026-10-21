// conv_extras_test.go:G-4 群名 / G-6 对端已读 / G-8 设备 current 的落库与 HTTP 行为。
package adminapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"
)

func TestConvNameAndMembersRead(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	ctx := context.Background()
	ownerTok := cpToken(t, svc, "u-alice", "dev-g4a").AccessToken
	memberTok := cpToken(t, svc, "u-bob", "dev-g4b").AccessToken

	rec := cpDo(h, http.MethodPost, "/v1/convs",
		`{"type":"grp","members":["u-bob"]}`, ownerTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("建群: %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ConvID string `json:"conv_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	// 群名:owner 可改。
	rec = cpDo(h, http.MethodPost, "/v1/convs/"+created.ConvID+"/name", `{"name":"研发群"}`, ownerTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner 改群名应 200,实际 %d %s", rec.Code, rec.Body.String())
	}
	// 普通成员不可改。
	rec = cpDo(h, http.MethodPost, "/v1/convs/"+created.ConvID+"/name", `{"name":"x"}`, memberTok)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("member 改群名应 403,实际 %d %s", rec.Code, rec.Body.String())
	}
	// 非成员 → 404(不泄露存在性)。
	nonMemberTok := cpToken(t, svc, "u-admin", "dev-g4c").AccessToken
	rec = cpDo(h, http.MethodPost, "/v1/convs/"+created.ConvID+"/name", `{"name":"x"}`, nonMemberTok)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("非成员改群名应 404,实际 %d %s", rec.Code, rec.Body.String())
	}
	// 空名/超长 → 400。
	rec = cpDo(h, http.MethodPost, "/v1/convs/"+created.ConvID+"/name", `{"name":"   "}`, ownerTok)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("空群名应 400,实际 %d", rec.Code)
	}

	// 列表带 name 与 members_read(bob 与 alice 都在,水位 0)。
	rec = cpDo(h, http.MethodGet, "/v1/convs", "", memberTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("列会话: %d %s", rec.Code, rec.Body.String())
	}
	var lv struct {
		Convs []struct {
			ConvID      string           `json:"conv_id"`
			Name        string           `json:"name"`
			MembersRead map[string]int64 `json:"members_read"`
		} `json:"convs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &lv); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, c := range lv.Convs {
		if c.ConvID != created.ConvID {
			continue
		}
		found = true
		if c.Name != "研发群" {
			t.Fatalf("列表群名应为 研发群,实际 %q", c.Name)
		}
		if len(c.MembersRead) != 2 {
			t.Fatalf("members_read 应含 2 人,实际 %v", c.MembersRead)
		}
		if _, ok := c.MembersRead["u-bob"]; !ok {
			t.Fatalf("members_read 应含 u-bob: %v", c.MembersRead)
		}
	}
	if !found {
		t.Fatalf("列表未包含新建群: %s", rec.Body.String())
	}
	_ = ctx
}

func TestDeviceListMarksCurrent(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	// 设备行由 AUTH 建档;a 直接测 HTTP 面,这里手插两台设备。
	if err := db.InTx(ctx, func(tx *sql.Tx) error {
		for _, d := range []string{"dev-a1", "dev-a2"} {
			if _, e := tx.Exec(`INSERT INTO devices(id,user_id,last_seen,ua,created_at)
				VALUES(?, 'u-alice', 1, 'test', 1)`, d); e != nil {
				return e
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("造设备: %v", err)
	}
	tokA := cpToken(t, svc, "u-alice", "dev-a1").AccessToken

	rec := cpDo(h, http.MethodGet, "/v1/devices", "", tokA)
	if rec.Code != http.StatusOK {
		t.Fatalf("列设备: %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Devices []struct {
			ID      string `json:"id"`
			Current bool   `json:"current"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	var cur int
	for _, d := range out.Devices {
		if d.Current {
			cur++
			if d.ID != "dev-a1" {
				t.Fatalf("current 应标在 dev-a1,实际 %s", d.ID)
			}
		}
	}
	if cur != 1 {
		t.Fatalf("应恰有 1 台 current,实际 %d(%s)", cur, rec.Body.String())
	}
}
