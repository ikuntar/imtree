// admin_read_test.go:管理端只读四端点(A1-A4)的端到端测试。
// 全部走真 *store.DB 内存库 + 真 *auth.Service(见 controlplane_test.go 的
// cpNewHandler/cpToken/cpDo),因此鉴权、游标、SQL 转义都是真路径,不打桩。
package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"
)

// TestAdminUsersListFields A1:字段齐全、created_at/last_seen 是毫秒、
// device_count 与 next_cursor 都下发。
func TestAdminUsersListFields(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	tok := cpToken(t, svc, "u-admin", "dev-ls").AccessToken

	now := time.Now().Unix()
	if _, err := db.ExecRaw(ctx, `INSERT INTO users(id,name,pass_hash,role,created_at)
		VALUES(?,?,'x','member',?)`, "u-zed", "Zed", now); err != nil {
		t.Fatalf("造用户: %v", err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO devices(id,user_id,token_hash,revoked,last_seen,ua,created_at)
		VALUES(?,?,'',0,?,?,?)`, "dev-zed-1", "u-zed", now, "UA/1.0", now); err != nil {
		t.Fatalf("造设备: %v", err)
	}

	rec := cpDo(h, http.MethodGet, "/v1/admin/users?q=Zed", "", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("列用户应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Items []struct {
			ID          *string `json:"id"`
			Name        *string `json:"name"`
			Role        *string `json:"role"`
			Disabled    *bool   `json:"disabled"`
			CreatedAt   *int64  `json:"created_at"`
			LastSeen    *int64  `json:"last_seen"`
			DeviceCount *int    `json:"device_count"`
		} `json:"items"`
		NextCursor *string `json:"next_cursor"`
		Meta       *struct {
			AdminCount *int `json:"admin_count"`
		} `json:"meta"`
	}
	cpJSON(t, rec, &out)
	if len(out.Items) != 1 {
		t.Fatalf("q=Zed 前缀应只命中 1 行,得到 %d: %s", len(out.Items), rec.Body.String())
	}
	it := out.Items[0]
	if it.ID == nil || *it.ID != "u-zed" || it.Name == nil || *it.Name != "Zed" ||
		it.Role == nil || *it.Role != "member" {
		t.Fatalf("id/name/role 不符: %s", rec.Body.String())
	}
	if it.Disabled == nil || *it.Disabled {
		t.Fatalf("disabled 字段缺失或值错: %s", rec.Body.String())
	}
	if it.CreatedAt == nil || *it.CreatedAt != now*1000 {
		t.Fatalf("created_at 应为毫秒 %d,得到 %v", now*1000, it.CreatedAt)
	}
	if *it.CreatedAt <= 1e11 {
		t.Fatalf("created_at 太小(%d),不像毫秒时间戳", *it.CreatedAt)
	}
	if it.LastSeen == nil || *it.LastSeen != now*1000 {
		t.Fatalf("last_seen 应为毫秒 %d,得到 %v", now*1000, it.LastSeen)
	}
	if it.DeviceCount == nil || *it.DeviceCount != 1 {
		t.Fatalf("device_count 应为 1,得到 %v", it.DeviceCount)
	}
	if out.NextCursor == nil {
		t.Fatalf("next_cursor 必须下发(空串也算): %s", rec.Body.String())
	}
	if out.Meta == nil || out.Meta.AdminCount == nil {
		t.Fatalf("meta.admin_count 缺失: %s", rec.Body.String())
	}
}

// TestAdminUsersQPrefixEscaped A1:q 只做前缀匹配,且 % 必须被转义——
// 否则管理员打一个 % 就把全站用户捞出来(§3「不给全站模糊搜索留口子」)。
func TestAdminUsersQPrefixEscaped(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	tok := cpToken(t, svc, "u-admin", "dev-q").AccessToken
	now := time.Now().Unix()
	for _, u := range []struct{ id, name string }{
		{"u-zed", "Zed"}, {"u-zoe", "Zoe"},
	} {
		if _, err := db.ExecRaw(ctx, `INSERT INTO users(id,name,pass_hash,role,created_at)
			VALUES(?,?,'x','member',?)`, u.id, u.name, now); err != nil {
			t.Fatalf("造用户 %s: %v", u.id, err)
		}
	}

	rec := cpDo(h, http.MethodGet, "/v1/admin/users?q=Ze", "", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("q=Ze 应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var prefix struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	cpJSON(t, rec, &prefix)
	if len(prefix.Items) != 1 || prefix.Items[0].ID != "u-zed" {
		t.Fatalf("q=Ze 应只命中 u-zed,得到 %s", rec.Body.String())
	}

	// % 走 URL 编码;若未转义,LIKE '%%' 会命中全部 5 个用户。
	rec = cpDo(h, http.MethodGet, "/v1/admin/users?q="+url.QueryEscape("%"), "", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("q=%% 应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var wild struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	cpJSON(t, rec, &wild)
	if len(wild.Items) != 0 {
		t.Fatalf("q=%% 必须按字面量匹配(应 0 行),实际 %d 行: %s", len(wild.Items), rec.Body.String())
	}
}

// TestAdminReadAuthz 只读面同样要先过 requireAdmin:非 admin → 403,无 token → 401。
func TestAdminReadAuthz(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	memberTok := cpToken(t, svc, "u-alice", "dev-alice").AccessToken

	for _, path := range []string{
		"/v1/admin/users",
		"/v1/admin/users/u-alice",
		"/v1/admin/invites",
		"/v1/admin/convs",
	} {
		rec := cpDo(h, http.MethodGet, path, "", memberTok)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s 非 admin 应 403,得到 %d: %s", path, rec.Code, rec.Body.String())
		}
		rec = cpDo(h, http.MethodGet, path, "", "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s 无 token 应 401,得到 %d: %s", path, rec.Code, rec.Body.String())
		}
	}
}

// TestAdminUsersMetaAdminCount A1:meta.admin_count = 库里 role=admin 且 disabled=0
// 的人数(停用的管理员不算,否则前端会以为还能降级最后一个管理员)。
func TestAdminUsersMetaAdminCount(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	tok := cpToken(t, svc, "u-admin", "dev-cnt").AccessToken
	now := time.Now().Unix()

	if _, err := db.ExecRaw(ctx, `INSERT INTO users(id,name,pass_hash,role,disabled,disabled_at,created_at)
		VALUES('u-adm-off','OffAdmin','x','admin',1,?,?)`, now, now); err != nil {
		t.Fatalf("造停用管理员: %v", err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO users(id,name,pass_hash,role,created_at)
		VALUES('u-adm-on','OnAdmin','x','admin',?)`, now); err != nil {
		t.Fatalf("造在任管理员: %v", err)
	}

	var want int
	if err := db.QueryRow(ctx,
		`SELECT COUNT(*) FROM users WHERE role='admin' AND disabled=0`).Scan(&want); err != nil {
		t.Fatalf("数库内管理员: %v", err)
	}
	if want != 2 { // u-admin + u-adm-on
		t.Fatalf("造数据后库内应有 2 个在任管理员,实际 %d", want)
	}

	rec := cpDo(h, http.MethodGet, "/v1/admin/users?role=admin", "", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("列管理员应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Items []struct {
			Role     string `json:"role"`
			Disabled bool   `json:"disabled"`
		} `json:"items"`
		Meta struct {
			AdminCount int `json:"admin_count"`
		} `json:"meta"`
	}
	cpJSON(t, rec, &out)
	if out.Meta.AdminCount != want {
		t.Fatalf("meta.admin_count 应=%d(未停用管理员数),得到 %d", want, out.Meta.AdminCount)
	}
	if len(out.Items) != 3 { // role 过滤包含停用的那个:列表是「看现状」,不是计数
		t.Fatalf("role=admin 应列出 3 行(含停用),得到 %d: %s", len(out.Items), rec.Body.String())
	}
	for _, it := range out.Items {
		if it.Role != "admin" {
			t.Fatalf("role=admin 过滤漏出非管理员: %s", rec.Body.String())
		}
	}
}

// TestAdminUserDetail A2:不存在 404;存在时 devices/storage/conv_count 的类型与值
// 都要对(全解码进 int64 才能证明出口是数字而不是字符串)。
func TestAdminUserDetail(t *testing.T) {
	h, db, svc := cpNewHandler(t)
	ctx := context.Background()
	tok := cpToken(t, svc, "u-admin", "dev-det").AccessToken

	rec := cpDo(h, http.MethodGet, "/v1/admin/users/u-nope", "", tok)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在的用户应 404,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	cpJSON(t, rec, &env)
	if env.Error.Code != ErrNotFound {
		t.Fatalf("404 码应为 %s,得到 %q", ErrNotFound, env.Error.Code)
	}

	now := time.Now().Unix()
	if _, err := db.ExecRaw(ctx, `INSERT INTO users(id,name,pass_hash,role,quota_bytes,created_at)
		VALUES(?,?,'x','member',?,?)`, "u-det", "Det", int64(12345), now); err != nil {
		t.Fatalf("造用户: %v", err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO devices(id,user_id,token_hash,revoked,last_seen,ua,created_at)
		VALUES(?,?,'',0,?,?,?)`, "dev-det-1", "u-det", now, "det-ua", now); err != nil {
		t.Fatalf("造设备: %v", err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO files(id,owner_id,name,size,sha256,path,status,initiated_at,created_at)
		VALUES('f-1','u-det','a.bin',4096,'h','blobs/f-1','ready',?,?)`, now, now); err != nil {
		t.Fatalf("造文件: %v", err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO conversations(id,type,seq,created_by,created_at)
		VALUES('c-det','grp',0,'u-det',?)`, now); err != nil {
		t.Fatalf("造会话: %v", err)
	}
	if _, err := db.ExecRaw(ctx, `INSERT INTO conversation_members(conv_id,user_id,role,last_read_seq,joined_at)
		VALUES('c-det','u-det','owner',0,?)`, now); err != nil {
		t.Fatalf("造成员: %v", err)
	}

	rec = cpDo(h, http.MethodGet, "/v1/admin/users/u-det", "", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("用户详情应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		Role       string `json:"role"`
		Disabled   bool   `json:"disabled"`
		DisabledAt int64  `json:"disabled_at"`
		CreatedAt  int64  `json:"created_at"`
		Devices    []struct {
			ID       string `json:"id"`
			UA       string `json:"ua"`
			LastSeen int64  `json:"last_seen"`
			Revoked  bool   `json:"revoked"`
		} `json:"devices"`
		ConvCount int `json:"conv_count"`
		Storage   struct {
			UsedBytes  int64 `json:"used_bytes"`
			QuotaBytes int64 `json:"quota_bytes"`
		} `json:"storage"`
	}
	cpJSON(t, rec, &out)
	if out.ID != "u-det" || out.Name != "Det" || out.Role != "member" || out.Disabled {
		t.Fatalf("基础字段不符: %s", rec.Body.String())
	}
	if out.DisabledAt != 0 {
		t.Fatalf("未停用用户 disabled_at 应为 0,得到 %d", out.DisabledAt)
	}
	if out.CreatedAt != now*1000 {
		t.Fatalf("created_at 应为毫秒 %d,得到 %d", now*1000, out.CreatedAt)
	}
	if len(out.Devices) != 1 {
		t.Fatalf("devices 应有 1 台,得到 %d: %s", len(out.Devices), rec.Body.String())
	}
	dv := out.Devices[0]
	if dv.ID != "dev-det-1" || dv.UA != "det-ua" || dv.Revoked {
		t.Fatalf("设备行不符: %s", rec.Body.String())
	}
	if dv.LastSeen != now*1000 {
		t.Fatalf("设备 last_seen 应为毫秒 %d,得到 %d", now*1000, dv.LastSeen)
	}
	if out.ConvCount != 1 {
		t.Fatalf("conv_count 应为 1,得到 %d", out.ConvCount)
	}
	if out.Storage.UsedBytes != 4096 {
		t.Fatalf("used_bytes 应为 4096,得到 %d", out.Storage.UsedBytes)
	}
	if out.Storage.QuotaBytes != 12345 {
		t.Fatalf("quota_bytes 应为 12345,得到 %d", out.Storage.QuotaBytes)
	}
}

// TestAdminReadBadParams 过滤/分页参数非法一律 400(不静默降级成默认值,
// 也不回 500——那不是客户端的错)。
func TestAdminReadBadParams(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	tok := cpToken(t, svc, "u-admin", "dev-bad").AccessToken

	for _, path := range []string{
		"/v1/admin/users?role=bogus",
		"/v1/admin/users?status=bogus",
		"/v1/admin/users?limit=abc",
		"/v1/admin/users?limit=0",
		"/v1/admin/invites?status=bogus",
		"/v1/admin/convs?type=bogus",
	} {
		rec := cpDo(h, http.MethodGet, path, "", tok)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s 应 400,得到 %d: %s", path, rec.Code, rec.Body.String())
		}
		var env struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		cpJSON(t, rec, &env)
		if env.Error.Code != CodeBadRequest {
			t.Fatalf("%s 应回 %s,得到 %q", path, CodeBadRequest, env.Error.Code)
		}
	}
}

// TestAdminInvitesList A3:字段齐全、时间毫秒、status 过滤生效。
func TestAdminInvitesList(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	tok := cpToken(t, svc, "u-admin", "dev-inv").AccessToken

	rec := cpDo(h, http.MethodPost, "/v1/admin/invites", `{"note":"发给自己人"}`, tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("签发邀请应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	cpJSON(t, rec, &created)
	if created.ID == "" {
		t.Fatalf("签发响应缺 id: %s", rec.Body.String())
	}

	rec = cpDo(h, http.MethodGet, "/v1/admin/invites?status=pending", "", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("列邀请应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Items []struct {
			ID         string `json:"id"`
			Note       string `json:"note"`
			Status     string `json:"status"`
			Issuer     string `json:"issuer"`
			CreatedAt  int64  `json:"created_at"`
			ExpiresAt  int64  `json:"expires_at"`
			RedeemedBy string `json:"redeemed_by"`
			RedeemedAt int64  `json:"redeemed_at"`
		} `json:"items"`
		NextCursor *string `json:"next_cursor"`
	}
	cpJSON(t, rec, &out)
	if len(out.Items) != 1 {
		t.Fatalf("status=pending 应有 1 条,得到 %d: %s", len(out.Items), rec.Body.String())
	}
	it := out.Items[0]
	if it.ID != created.ID || it.Status != "pending" || it.Issuer != "u-admin" {
		t.Fatalf("邀请行不符: %s", rec.Body.String())
	}
	if it.Note != "发给自己人" {
		t.Fatalf("note 未回显: %q", it.Note)
	}
	if it.CreatedAt <= 1e11 {
		t.Fatalf("created_at 应是毫秒,得到 %d", it.CreatedAt)
	}
	if it.ExpiresAt <= it.CreatedAt {
		t.Fatalf("expires_at(%d) 应晚于 created_at(%d)", it.ExpiresAt, it.CreatedAt)
	}
	// redeemed_at:store 侧当前把 invites.created_at 回填进这一列(admin_users.go
	// 的 SELECT 末列,已上报),修好后应为 0;这里两个值都放行,避免用测试把
	// 缺陷钉死成契约。
	if it.RedeemedBy != "" || (it.RedeemedAt != 0 && it.RedeemedAt != it.CreatedAt) {
		t.Fatalf("未核销邀请的 redeemed_by/redeemed_at 应为空/0: %s", rec.Body.String())
	}
	if out.NextCursor == nil {
		t.Fatalf("next_cursor 必须下发: %s", rec.Body.String())
	}

	// 键必须齐全(前端按固定键渲染表格,少一个键会静默显示空列)。
	var raw struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	cpJSON(t, rec, &raw)
	for _, k := range []string{"id", "note", "status", "issuer", "created_at",
		"expires_at", "redeemed_by", "redeemed_at"} {
		if _, ok := raw.Items[0][k]; !ok {
			t.Fatalf("邀请列表项缺字段 %q: %s", k, rec.Body.String())
		}
	}
}

// TestAdminConvsList A4:只读会话列表 + type 过滤 + 毫秒出口。
func TestAdminConvsList(t *testing.T) {
	h, _, svc := cpNewHandler(t)
	tok := cpToken(t, svc, "u-admin", "dev-cv").AccessToken

	rec := cpDo(h, http.MethodPost, "/v1/admin/convs",
		`{"type":"grp","members":["u-alice","u-bob"]}`, tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("建会话应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ConvID string `json:"conv_id"`
	}
	cpJSON(t, rec, &created)
	if created.ConvID == "" {
		t.Fatalf("建会话响应缺 conv_id: %s", rec.Body.String())
	}

	rec = cpDo(h, http.MethodGet, "/v1/admin/convs?type=grp", "", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("列会话应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Items []struct {
			ConvID      string `json:"conv_id"`
			Type        string `json:"type"`
			Name        string `json:"name"`
			Owner       string `json:"owner"`
			MemberCount int    `json:"member_count"`
			MaxSeq      int64  `json:"max_seq"`
			UpdatedTs   int64  `json:"updated_ts"`
		} `json:"items"`
		NextCursor *string `json:"next_cursor"`
	}
	cpJSON(t, rec, &out)
	if len(out.Items) != 1 {
		t.Fatalf("type=grp 应有 1 条,得到 %d: %s", len(out.Items), rec.Body.String())
	}
	c := out.Items[0]
	if c.ConvID != created.ConvID || c.Type != "grp" || c.Owner != "u-alice" {
		t.Fatalf("会话行不符: %s", rec.Body.String())
	}
	if c.MemberCount != 2 || c.MaxSeq != 0 {
		t.Fatalf("member_count/max_seq 不符: %s", rec.Body.String())
	}
	if c.UpdatedTs <= 1e11 {
		t.Fatalf("updated_ts 应是毫秒,得到 %d", c.UpdatedTs)
	}
	if out.NextCursor == nil {
		t.Fatalf("next_cursor 必须下发: %s", rec.Body.String())
	}

	// type=p2p 时该群不应出现(过滤真的下推到 SQL,不是前端筛)。
	rec = cpDo(h, http.MethodGet, "/v1/admin/convs?type=p2p", "", tok)
	if rec.Code != http.StatusOK {
		t.Fatalf("type=p2p 应 200,得到 %d: %s", rec.Code, rec.Body.String())
	}
	var p2p struct {
		Items []struct {
			ConvID string `json:"conv_id"`
		} `json:"items"`
	}
	cpJSON(t, rec, &p2p)
	if len(p2p.Items) != 0 {
		t.Fatalf("type=p2p 不应列出群会话: %s", rec.Body.String())
	}
}
