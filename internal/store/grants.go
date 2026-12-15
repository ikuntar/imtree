// grants.go:服务共享授权写路径与判定(grants 表,DDL 见 db/schema.sql)。
// 授权模型拍板1:服务属主永远可连自己的服务;非属主需显式授权(本文件)。
// principal/资源格式与 DDL 注释一致(principal='user:<id>'/'agent:<id>',
// resource='svc:<service_id>');判定侧接受裸 uid 并自动补 user: 前缀双候选。
//
// conv 型主体(2026-10-17 拍板「服务分享到会话」):principal='conv:<conv_id>' 表示
// 该会话全体成员可用该授权。成员资格在**判定时**动态解析(conversation_members
// 命中即成员):入群即生效、退群即失效,授权行本身不随成员变动改写;行持久直到
// 签发者撤销。故检查路径 = 直授行 ∪ conv 行(调用者是该会话成员)。
//
// cnf 设备绑定(可选):grants.cnf_pubkey 为空=任何设备可用;非空=仅绑定设备
// 可用(委托凭证 §6 的 cnf 语义在授权行的落地)。比对口径见 deviceKeyMatch:
// 同时接受 base64url 裸 32B 公钥与 kid 指纹(sha256 hex)两种表示,便于授权侧
// 填公钥、会话侧拿指纹时仍能匹配。
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"

	prin "imtree/internal/principal"
)

// GrantRow grants 表行(API 列表/回读)。
type GrantRow struct {
	ID        string `json:"id"`
	Principal string `json:"principal"`
	Resource  string `json:"resource"`
	Perm      string `json:"perm"`
	Exp       int64  `json:"exp"`
	JTI       string `json:"jti"`
	Revoked   bool   `json:"revoked"`
	// CnfPubkey 设备绑定公钥(空=未绑定任何设备,任何设备可用)。
	CnfPubkey string `json:"cnf_pubkey,omitempty"`
	// Kind token(短时凭证)| acl(长期策略行,exp=0 不自动过期)。
	Kind string `json:"kind"`
	// RevokedReason 撤销原因(conv_dissolved / owner_revoke / 空)。
	RevokedReason string `json:"revoked_reason,omitempty"`
}

// grantPerms grants.perm 白名单(与 DDL CHECK 一致)。
var grantPerms = map[string]bool{
	"svc:connect": true, "svc:forward": true, "msg:send": true,
	"file:read": true, "file:write": true, "dav:mount": true,
}

// principalCandidates 判定候选(经 principal 型解析):agent:<id> / conv:<id>
// 保持原样(绝不合成 user:agent:...);user 主体给「调用方原形态 + 规范
// user:<id>」各一,兼容历史裸 uid 与已带前缀两种写法。
func principalCandidates(p string) (string, string) {
	pr, err := prin.ParseOrUser(p)
	if err != nil || !pr.IsUser() {
		return p, p
	}
	return p, pr.String()
}

// ------------------------------------------------------------ cnf 设备密钥口径

// NormalizeCnfPubkey 校验并归一设备公钥文本(授权签发入口用)。
// 接受两种等价表示(§6 cnf):
//   - base64url 裸 32B Ed25519 公钥(客户端临时公钥原样;带不带填充均可);
//   - 64 位 hex(SHA-256(裸公钥)=auth.KidFingerprint 口径;大小写不限)。
//
// 返回规范形(公钥→无填充 base64url;指纹→小写 hex),其余形态一律报错
// (不静默写入不可比对的垃圾值)。
func NormalizeCnfPubkey(s string) (string, error) {
	k := strings.TrimSpace(s)
	if k == "" {
		return "", nil // 空=不绑定设备
	}
	raw, err := base64.RawURLEncoding.DecodeString(k)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(k) // 容忍带 '=' 填充的写法
	}
	if err == nil && len(raw) == 32 {
		return base64.RawURLEncoding.EncodeToString(raw), nil
	}
	if len(k) == 64 {
		if _, err := hex.DecodeString(k); err == nil {
			return strings.ToLower(k), nil
		}
	}
	return "", errors.New("store: device_pubkey 须为 base64url 32B 公钥或 64 位 hex 指纹")
}

// deviceKeyFingerprint 把任意合法表示归一为 kid 指纹(sha256 hex);非法返回 ""。
func deviceKeyFingerprint(s string) string {
	k := strings.TrimSpace(s)
	if k == "" {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(k)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(k)
	}
	if err == nil && len(raw) == 32 {
		sum := sha256.Sum256(raw)
		return hex.EncodeToString(sum[:])
	}
	if len(k) == 64 {
		if _, err := hex.DecodeString(k); err == nil {
			return strings.ToLower(k)
		}
	}
	return ""
}

// deviceKeyMatch 判定授权绑定值 cnf 与会话设备公钥 device 是否同一设备。
// 两侧都接受「裸公钥 / 指纹」,按指纹比对(等价表示可互通);任一侧无法解析即不匹配
// (安全方向:宁拒不放)。
func deviceKeyMatch(cnf, device string) bool {
	fp := deviceKeyFingerprint(cnf)
	if fp == "" {
		return false
	}
	return fp == deviceKeyFingerprint(device)
}

// InsertGrant 写授权(exp=过期 unix 秒;jti 撤销键;issuedBy 可空;不绑定设备)。
// perm 不在白名单直接拒(与 DDL CHECK 双保险)。
func (d *DB) InsertGrant(ctx context.Context, id, principal, resource, perm, jti, issuedBy string, exp int64) error {
	return d.InsertGrantBound(ctx, id, principal, resource, perm, jti, issuedBy, "", exp)
}

// InsertGrantBound 写授权并可选绑定设备公钥(cnfPubkey 空=不绑定,任何设备可用)。
// 非空时先归一/校验(见 NormalizeCnfPubkey),不可比对的值不入库。
func (d *DB) InsertGrantBound(ctx context.Context, id, principal, resource, perm, jti, issuedBy, cnfPubkey string, exp int64) error {
	return d.InsertGrantKind(ctx, id, principal, resource, perm, jti, issuedBy, cnfPubkey, "token", exp)
}

// InsertGrantKind 同 InsertGrantBound,额外指定 kind('token'|'acl')。
// acl = 长期策略行(目录挂载/服务分享),exp 允许 0(不自动过期),并不参与 JWT 验签。
func (d *DB) InsertGrantKind(ctx context.Context, id, principal, resource, perm, jti, issuedBy, cnfPubkey, kind string, exp int64) error {
	if kind != "acl" {
		kind = "token"
	}
	if !grantPerms[perm] {
		return errors.New("store: grant perm 不在白名单: " + perm)
	}
	if principal == "" || resource == "" || id == "" {
		return errors.New("store: grant 主键/主体/资源不能为空")
	}
	// 主体形态一次型解析:conv/agent 型缺 id 拒绝入库;agent 禁止永久 acl(H-7)。
	// 其他历史形态(裸 id / 未知前缀)保持旧口径,仅对 agent/conv 做缺 id 报错。
	pr, perr := prin.ParseOrUser(principal)
	if perr != nil {
		switch {
		case strings.HasPrefix(principal, "conv:"):
			return errors.New("store: conv 型 principal 缺会话 id")
		case strings.HasPrefix(principal, "agent:"):
			return errors.New("store: agent 型 principal 缺 agent id")
		}
	} else if pr.IsAgent() && kind == "acl" {
		return errors.New("store: agent 主体禁止写入 acl 永久授权")
	}
	cnf, err := NormalizeCnfPubkey(cnfPubkey)
	if err != nil {
		return err
	}
	return d.InTx(ctx, func(tx *sql.Tx) error {
		var bound any // 空=写 NULL(DDL 语义:NULL/空=未绑定)
		if cnf != "" {
			bound = cnf
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO grants
			(id,principal,resource,perm,exp,jti,issued_by,issued_at,revoked,cnf_pubkey,kind)
			VALUES (?,?,?,?,?,?,?,strftime('%s','now'),0,?,?)`,
			id, principal, resource, perm, exp, jti, issuedBy, bound, kind)
		return err
	})
}

// RevokeGrant 撤销(仅签发者 issued_by 可撤;found=目标行存在与否——不存在/非签发者
// 不泄露差异,found 仅区分「404 不存在」与「200 幂等已撤」L-3 语义)。
// 返回(revoked=本次真正撤销, found=该 id 存在)。
func (d *DB) RevokeGrant(ctx context.Context, id, issuedBy string) (revoked, found bool, err error) {
	err = d.InTx(ctx, func(tx *sql.Tx) error {
		var one int
		e := tx.QueryRowContext(ctx, `SELECT 1 FROM grants WHERE id=?`, id).Scan(&one)
		if errors.Is(e, sql.ErrNoRows) {
			found = false
			return nil
		}
		if e != nil {
			return e
		}
		found = true
		res, e := tx.ExecContext(ctx,
			`UPDATE grants SET revoked=1, revoked_reason=COALESCE(revoked_reason,'owner_revoke'), revoked_at=strftime('%s','now')
			 WHERE id=? AND issued_by=? AND revoked=0`, id, issuedBy)
		if e != nil {
			return e
		}
		n, e := res.RowsAffected()
		revoked = n == 1
		return e
	})
	return revoked, found, err
}

// ListGrantsByPrincipal 列某主体的授权(含已撤,供 UI 展示)。
func (d *DB) ListGrantsByPrincipal(ctx context.Context, principal string) ([]GrantRow, error) {
	p, norm := principalCandidates(principal)
	rows, err := d.Query(ctx, `SELECT id,principal,resource,perm,exp,jti,revoked,
		COALESCE(cnf_pubkey,''),COALESCE(kind,'token'),COALESCE(revoked_reason,'')
		FROM grants WHERE principal IN (?,?) ORDER BY exp DESC`, p, norm)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanGrantRows(rows)
}

// ListGrantsByResource 列某资源上的授权(属主管理面)。
func (d *DB) ListGrantsByResource(ctx context.Context, resource string) ([]GrantRow, error) {
	rows, err := d.Query(ctx, `SELECT id,principal,resource,perm,exp,jti,revoked,
		COALESCE(cnf_pubkey,''),COALESCE(kind,'token'),COALESCE(revoked_reason,'')
		FROM grants WHERE resource=? ORDER BY exp DESC`, resource)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanGrantRows(rows)
}

// ListGrantsIssuedBy 列某用户签发的授权(含已撤;GET /v1/grants 的「我签发的」视角,
// 含分享到会话的 conv: 行——签发者据此撤销,成员变动无需改行)。
func (d *DB) ListGrantsIssuedBy(ctx context.Context, issuedBy string) ([]GrantRow, error) {
	rows, err := d.Query(ctx, `SELECT id,principal,resource,perm,exp,jti,revoked,
		COALESCE(cnf_pubkey,''),COALESCE(kind,'token'),COALESCE(revoked_reason,'')
		FROM grants WHERE issued_by=? ORDER BY exp DESC`, issuedBy)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanGrantRows(rows)
}

func scanGrantRows(rows *sql.Rows) ([]GrantRow, error) {
	var out []GrantRow
	for rows.Next() {
		var g GrantRow
		var rev int
		if err := rows.Scan(&g.ID, &g.Principal, &g.Resource, &g.Perm, &g.Exp, &g.JTI, &rev,
			&g.CnfPubkey, &g.Kind, &g.RevokedReason); err != nil {
			return nil, err
		}
		g.Revoked = rev != 0
		out = append(out, g)
	}
	return out, rows.Err()
}

// CheckGrant 判定:存在一条「未撤销且未过期」且**设备相符**的授权即 true
// (principal 裸/前缀双候选)。放行来源两类,同一查询逐行判定:
//   - 直授行:principal 命中调用者(user/agent 形态,裸/前缀双候选);
//   - conv 行:principal='conv:<conv_id>' 且调用者当前是该会话成员
//     (EXISTS conversation_members;入群即生效/退群即失效,判定时动态求值)。
//
// 设备语义(拍板):
//   - cnf_pubkey 为空 → 任何设备可用(旧行为,向后兼容);
//   - cnf_pubkey 非空 → 仅绑定设备可用:devicePubkey 须与绑定值同一公钥
//     (裸公钥/指纹两种表示互通,见 deviceKeyMatch);devicePubkey 为空
//     (会话设备公钥未接通)一律不匹配 → 拒(安全方向)。
//
// cnf 与时间语义对两类行一致。同一 (principal,resource,perm) 可有多行(如一条
// 不绑定 + 一条绑定),逐行判定,任一行放行即 true。
func (d *DB) CheckGrant(ctx context.Context, principal, resource, perm, devicePubkey string, now int64) (bool, error) {
	var (
		rows *sql.Rows
		err  error
	)
	pr, perr := prin.ParseOrUser(principal)
	if perr == nil && pr.IsAgent() {
		// agent 仅匹配直授非 acl 未过期行(不走 conv:% 成员匹配,也不吃 acl)。
		rows, err = d.Query(ctx, `SELECT COALESCE(g.cnf_pubkey,'') FROM grants g
			WHERE g.resource=? AND g.perm=? AND g.revoked=0 AND g.kind!='acl' AND g.exp>?
			  AND g.principal=?`,
			resource, perm, now, principal)
	} else {
		p, norm := principalCandidates(principal)
		// 成员判定的候选 uid:user 主体取裸 id(conversation_members 存裸 uid);
		// 非 user 形态保持原样(与历史 TrimPrefix 口径一致)。
		uid := p
		if up, uerr := prin.ParseOrUser(p); uerr == nil && up.IsUser() {
			uid = up.ID
		}
		rows, err = d.Query(ctx, `SELECT COALESCE(g.cnf_pubkey,'') FROM grants g
			WHERE g.resource=? AND g.perm=? AND g.revoked=0 AND (g.kind='acl' OR g.exp>?)
			  AND (g.principal IN (?,?)
			       OR (g.principal LIKE 'conv:%' AND EXISTS (
			            SELECT 1 FROM conversation_members m
			            WHERE m.conv_id=substr(g.principal,6) AND m.user_id=?)))`,
			resource, perm, now, p, norm, uid)
	}
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cnf string
		if err := rows.Scan(&cnf); err != nil {
			return false, err
		}
		if cnf == "" {
			return true, nil // 未绑定设备:任何设备可用
		}
		if devicePubkey != "" && deviceKeyMatch(cnf, devicePubkey) {
			return true, nil // 绑定设备命中
		}
	}
	return false, rows.Err()
}
