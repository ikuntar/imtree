// endpoints.go:四个业务端点的处理器(审计查询见 audit.go)。
//
//	POST   /v1/auth/l1           {user_id, ttl_secs} → {code, expires_at}
//	POST   /v1/admin/users       {name, password, role} → {user_id}
//	POST   /v1/admin/invites     {note} → {code, id}
//	DELETE /v1/admin/invites/{id} → {id, status:"revoked"}
//	GET    /v1/admin/audit       ?since_ts&limit&action → {entries, chain_ok}
package adminapi

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"imtree/internal/audit"
	"imtree/internal/auth"
	"imtree/internal/config"
)

// newID 应用生成主键(UUIDv4 hex;schema.sql 头约定 2:TEXT 主键不用自增,
// 同 internal/auth newID 手法,auth 版私有不可复用)。
func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return hex.EncodeToString(b[:8]) + hex.EncodeToString(b[8:]), nil
}

// decode 读 JSON 体(限长 + 禁未知字段,防脏参数静默生效)。
func decode(r *http.Request, v any) *APIError {
	dec := json.NewDecoder(io.LimitReader(r.Body, bodyLimit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return newErr(CodeBadRequest, "请求体 JSON 非法: %v", err)
	}
	return nil
}

// userExists 校验 users 表内确实存在该 id(C3-10:拒绝为不存在的用户签码/拉人,
// 防产生悬空引用)。users 表仅有 role(admin|member)无禁用列,故只做存在性判定。
// 返回 (存在?, 库面故障 err)。
func (h *Handler) userExists(ctx context.Context, id string) (bool, error) {
	var one int
	err := h.users.QueryRow(ctx, `SELECT 1 FROM users WHERE id=?`, id).Scan(&one)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	default:
		return false, err
	}
}

// createConv 管理员建会话(§4.1;v1 管理面直建,会话邀请语义后续里程碑)。
// 请求字段:conv_id 可空(空则生成)、type 可空(缺省 grp,p2p|grp)、members 必填
// (首成员=owner,须已存在的 user id)。响应字段:conv_id。
func (h *Handler) createConv(w http.ResponseWriter, r *http.Request, uid string) {
	if !checkPOST(w, r) {
		return
	}
	var req struct {
		ConvID  string   `json:"conv_id"`
		Type    string   `json:"type"`
		Members []string `json:"members"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if len(req.Members) == 0 {
		writeErr(w, newErr(CodeBadRequest, "members 必填"))
		return
	}
	if req.Type == "" {
		req.Type = "grp"
	}
	if req.Type != "p2p" && req.Type != "grp" {
		writeErr(w, newErr(CodeBadRequest, "type 必须为 p2p|grp"))
		return
	}
	// C3-10:members 内每个 uid 必须真实存在,否则拒绝(防拉入不存在的用户)。
	for _, m := range req.Members {
		ok, err := h.userExists(r.Context(), m)
		if err != nil {
			writeErr(w, newErr(ErrInternal, "查成员 %q 存在性: %v", m, err))
			return
		}
		if !ok {
			writeErr(w, newErr(CodeBadRequest, "成员 %q 不存在", m))
			return
		}
	}
	if req.ConvID == "" {
		id, err := newID()
		if err != nil {
			writeErr(w, newErr(ErrInternal, "生成会话 id: %v", err))
			return
		}
		req.ConvID = "c-" + id
	}
	now := h.now().Unix()
	err := h.users.InTx(r.Context(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(r.Context(),
			`INSERT INTO conversations (id, type, seq, created_by, created_at) VALUES (?, ?, 0, ?, ?)`,
			req.ConvID, req.Type, uid, now); err != nil {
			return err
		}
		for i, m := range req.Members {
			role := "member"
			if i == 0 {
				role = "owner"
			}
			if _, err := tx.ExecContext(r.Context(),
				`INSERT INTO conversation_members (conv_id, user_id, role, last_read_seq, joined_at)
				 VALUES (?, ?, ?, 0, ?)`, req.ConvID, m, role, now); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		// M-3④:重复 conv_id(主键/UNIQUE 冲突)→ 409 + 通用文案;SQL 原始串
		// (含 "UNIQUE constraint failed")只进日志,绝不进 response。
		if isUniqueViolation(err) {
			log.Printf("adminapi: 建会话 %q 冲突: %v", req.ConvID, err)
			writeErr(w, newErr(ErrConflict, "会话创建冲突(conv_id 或成员重复)"))
			return
		}
		log.Printf("adminapi: 建会话 %q 落库失败: %v", req.ConvID, err)
		writeErr(w, newErr(ErrInternal, "建会话失败"))
		return
	}
	h.auditOp(uid, audit.ActionAdminOp, "conv:"+req.ConvID, false)
	writeJSON(w, http.StatusOK, map[string]any{"conv_id": req.ConvID})
}

// createL1 临时口令签发(§3.2;管理员为用户生成 L1 一次性核销码,前端对接用)。
// ttl_secs 在本层先夹进 §3.2 边界 [15min, 2h] 再传 Service(Service 同界幂等再夹);
// expires_at = now + 夹后 ttl,RFC3339 UTC。响应不含 id(前端只需码与到期)。
func (h *Handler) createL1(w http.ResponseWriter, r *http.Request, uid string) {
	if !checkPOST(w, r) {
		return
	}
	var req struct {
		UserID  string `json:"user_id"`
		TTLSecs int64  `json:"ttl_secs"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if req.UserID == "" {
		writeErr(w, newErr(CodeBadRequest, "user_id 必填"))
		return
	}
	// C3-10:user_id 必须真实存在,否则拒绝(防为不存在用户签孤码)。
	if ok, err := h.userExists(r.Context(), req.UserID); err != nil {
		writeErr(w, newErr(ErrInternal, "查用户 %q 存在性: %v", req.UserID, err))
		return
	} else if !ok {
		writeErr(w, newErr(CodeBadRequest, "user_id %q 不存在", req.UserID))
		return
	}
	cfg := config.Default()
	minT, maxT := cfg.Tokens.L1MinTTL.Duration, cfg.Tokens.L1MaxTTL.Duration
	ttl := time.Duration(req.TTLSecs) * time.Second
	switch {
	case req.TTLSecs <= 0, ttl < minT:
		ttl = minT // 缺省/过短 → 15min(§3.2 下限)
	case ttl > maxT:
		ttl = maxT // 过长 → 2h(§3.2 上限)
	}
	code, _, err := h.cred.CreateL1Code(r.Context(), req.UserID, ttl)
	if err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	h.auditOp(uid, audit.ActionAdminOp, "l1:"+req.UserID, true) // 发码=安全事件(Q9)
	writeJSON(w, http.StatusOK, map[string]any{
		"code":       code,
		"expires_at": h.now().Add(ttl).UTC().Format(time.RFC3339),
	})
}

// newUserReq 建号请求。role 白名单照 schema.sql CHECK(admin|member),缺省 member。
type newUserReq struct {
	Name     string `json:"name"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

// createUser 管理员建号(§8 邀请制补充路径)。
// 口令存储:auth.HashPassword 的 argon2id 编码串(安全红线②修复;旧 sha256
// 快散列占位已删,存量旧串经登录路径升级,见 internal/auth/argon2.go)。
func (h *Handler) createUser(w http.ResponseWriter, r *http.Request, uid string) {
	// uid=操作管理员;审计动作(who-did-what)留待 audit 接线里程碑补录。
	if !checkPOST(w, r) {
		return
	}
	var req newUserReq
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if req.Name == "" || req.Password == "" {
		writeErr(w, newErr(CodeBadRequest, "name/password 必填"))
		return
	}
	if req.Role == "" {
		req.Role = "member"
	}
	if req.Role != "admin" && req.Role != "member" {
		writeErr(w, newErr(CodeBadRequest, "role 必须为 admin|member"))
		return
	}
	encoded, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "口令哈希: %v", err))
		return
	}
	passHash := encoded
	id, err := newID()
	if err != nil {
		writeErr(w, newErr(ErrInternal, "生成用户 id: %v", err))
		return
	}
	err = h.users.InTx(r.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(r.Context(),
			`INSERT INTO users (id, name, pass_hash, role, quota_bytes, created_at)
			 VALUES (?, ?, ?, ?, NULL, ?)`,
			id, req.Name, passHash, req.Role, h.now().Unix())
		return err
	})
	if err != nil {
		writeErr(w, newErr(ErrInternal, "建号落库: %v", err))
		return
	}
	h.auditOp(uid, audit.ActionAdminOp, "user:"+id, false)
	writeJSON(w, http.StatusOK, map[string]any{"user_id": id})
}
