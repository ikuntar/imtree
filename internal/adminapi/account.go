// account.go:用户自助端点与邀请核销入口。
//
//	GET    /v1/devices           → {devices:[{id,last_seen,ua}]}(§3.4 设备面板)
//	DELETE /v1/devices/{id}      → 吊销设备凭证(§3.1:清 token_hash+jti 黑名单+踢线)
//	POST   /v1/password          → 改密 {old_password,new_password}(§3.1)
//	POST   /v1/invites/redeem    → 邀请核销 {invite_code,username?,password?}(§8/Q10)
//
// 前三个走 requireUser(自己的 L2 token);redeem 无需登录(邀请码即凭证)。
package adminapi

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"imtree/internal/audit"
	"imtree/internal/auth"
)

// inviteRegistrar 原子邀请注册面(*auth.Service 实现;测试 stub 可选)。
type inviteRegistrar interface {
	CheckInvitePending(ctx context.Context, code string) error
	RegisterWithInvite(ctx context.Context, code, userID, username, passHash, role string, createdAt int64) (string, error)
}

// listDevices GET /v1/devices → 当前用户设备面板(§3.4)。
func (h *Handler) listDevices(w http.ResponseWriter, r *http.Request, uid, currentDevice string) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed,
			errEnvelope{Error: newErr(CodeBadRequest, "method must be GET, got %s", r.Method)})
		return
	}
	devs, err := h.cred.ListDevices(r.Context(), uid)
	if err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	if devs == nil {
		devs = []auth.DeviceInfo{} // 空列表序列化为 [] 而非 null
	}
	// G-8:标注本次请求所用凭证的设备,前端据此禁用「吊销自己」。
	for i := range devs {
		devs[i].Current = devs[i].ID == currentDevice
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devs})
}

// revokeDevice DELETE /v1/devices/{id}(§3.1/§3.4):清该设备 token_hash + 其全部
// 活凭证置 revoked(jti 黑名单)+ 尽力踢线(注入 SessionKicker 时)。
//
// 拍板(不能删当前会话设备):拒绝吊销当前会话所在设备(curDevice 来自 L2 claims.did)。
// 理由:删后当前连接即失去凭证,用户随即被踢、无法用本连接做后续操作;改由
// 「登出(前端本地清 token)或改密」处置当前设备,语义更清晰、实现更简单。
func (h *Handler) revokeDevice(w http.ResponseWriter, r *http.Request, uid, curDevice, target string) {
	if r.Method != http.MethodDelete {
		writeJSON(w, http.StatusMethodNotAllowed,
			errEnvelope{Error: newErr(CodeBadRequest, "method must be DELETE, got %s", r.Method)})
		return
	}
	if target == curDevice {
		writeErr(w, newErr(CodeBadRequest, "不能吊销当前会话所在设备(请用登出或改密)"))
		return
	}
	if err := h.cred.RevokeDevice(r.Context(), uid, target); err != nil {
		// M-3⑤:「设备不存在/非本人」语义=404,不再错报 401(凭证失效)。
		// auth 层对「不存在」与「他人设备」统一回 NOT_AUTHENTICATED(防枚举),
		// 管理面在这里翻译成资源不存在。
		if auth.CodeOf(err) == auth.ErrCodeNotAuthenticated {
			writeErr(w, newErr(ErrNotFound, "设备不存在"))
			return
		}
		writeErr(w, mapAuthErr(err))
		return
	}
	if h.kicker != nil { // 尽力即时踢线;未注入则靠 jti 黑名单在下次校验时失效
		h.kicker.KickDevice(uid, target)
	}
	h.auditOp(uid, audit.ActionAdminOp, "device:"+target+":revoke", true)
	writeJSON(w, http.StatusOK, map[string]any{"id": target, "status": "revoked"})
}

// changePassword POST /v1/password(§3.1):验旧(argon2id)→ 写新 → 吊销除当前设备
// 外全部设备凭证(拍板:改密即全端下线,仅保留发起设备;详见 auth.ChangePassword)。
func (h *Handler) changePassword(w http.ResponseWriter, r *http.Request, uid, curDevice string) {
	if !checkPOST(w, r) {
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		EmailCode   string `json:"email_code"`
		NewPassword string `json:"new_password"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if req.NewPassword == "" {
		writeErr(w, newErr(CodeBadRequest, "new_password 必填"))
		return
	}
	// M-2:新口令强度统一走 auth.ValidatePassword(min 8;与 SetPassword 同口径)。
	if err := auth.ValidatePassword(req.NewPassword); err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	hasOld, hasCode := req.OldPassword != "", req.EmailCode != ""
	if hasOld == hasCode {
		writeErr(w, newErr(CodeBadRequest, "old_password 与 email_code 必须恰好填一个"))
		return
	}
	method := "password"
	if hasOld {
		if err := h.cred.ChangePassword(r.Context(), uid, curDevice, req.OldPassword, req.NewPassword); err != nil {
			writeErr(w, mapAuthErr(err)) // 旧口令错 → auth.ErrUserNotFound → 401(§7 同登录口径)
			return
		}
	} else {
		if h.emailAuth == nil {
			writeErr(w, newErr(ErrInternal, "邮箱验证码服务未装配"))
			return
		}
		method = "email_code"
		if err := h.emailAuth.ChangePasswordByEmailCode(r.Context(), uid, curDevice,
			req.EmailCode, req.NewPassword); err != nil {
			writeErr(w, mapAuthErr(err))
			return
		}
	}
	if h.uekicker != nil {
		h.uekicker.KickUserExcept(uid, curDevice, ErrTokenRevoked, "密码已修改,请重新登录")
	}
	h.auditOpDetail(uid, audit.ActionPasswordChange, "user:"+uid,
		map[string]any{"method": method}, true)
	writeJSON(w, http.StatusOK, map[string]any{"user_id": uid, "status": "changed"})
}

// redeemInvite POST /v1/invites/redeem(§8/Q10;无需登录——邀请码即一次性凭证)。
// 流程:若带 username+password → 先建号(必要:invites.redeemed_by FK→users.id),
// 再 auth.RedeemInvite(单事务核销,防双花);核销失败 → 回补删号。
// 统一 400:不存在/过期/用完/吊销一律同一响应(codeRedeemErr),信息泄露面最小。
func (h *Handler) redeemInvite(w http.ResponseWriter, r *http.Request) {
	if !checkPOST(w, r) {
		return
	}
	var req struct {
		InviteCode string `json:"invite_code"`
		Username   string `json:"username"`
		Password   string `json:"password"`
		Email      string `json:"email"`
		EmailCode  string `json:"email_code"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if req.InviteCode == "" {
		writeErr(w, newErr(CodeBadRequest, "invite_code 必填"))
		return
	}
	code, err := auth.NormalizeCode(req.InviteCode) // 归一化(Crockford 大小写/分隔符容忍)
	if err != nil {
		writeErr(w, codeRedeemErr()) // 非法字符同样归统一 400
		return
	}
	if req.Username == "" || req.Password == "" {
		// 注册只经邀请码(G-16 拍板 2026-10-21):凭据必填。
		// 「只核销不建号」已移除——核销记录必须有主体(invites.redeemed_by FK),
		// 纯核销写空串在生产库必然失败,且该模式没有任何真实用途。
		writeErr(w, newErr(CodeBadRequest, "注册需凭邀请码建号:username/password 必填"))
		return
	}
	if err := auth.ValidateUsername(req.Username); err != nil {
		writeErr(w, mapAuthErr(err)) // 禁止 @/首尾空白/非法字符/超长
		return
	}
	// M-2:建号口令强度前置校验(两条注册路径共用;不再等 argon2id/核销才拒)。
	if err := auth.ValidatePassword(req.Password); err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	hasEmail := strings.TrimSpace(req.Email) != ""
	hasEmailCode := strings.TrimSpace(req.EmailCode) != ""
	if hasEmail != hasEmailCode {
		writeErr(w, newErr(CodeBadRequest, "email 与 email_code 必须成对提供"))
		return
	}
	var normEmail string
	if hasEmail {
		normEmail, err = auth.NormalizeEmail(req.Email)
		if err != nil {
			writeErr(w, mapAuthErr(err))
			return
		}
	}

	var newUID, inviteID string
	if reg, ok := h.cred.(inviteRegistrar); ok {
		// 先只读检验邀请码有效:无效直接统一 400(不跑 argon2id、不暴露重名)。
		if err := reg.CheckInvitePending(r.Context(), code); err != nil {
			if auth.CodeOf(err) == auth.ErrCodeInternal {
				writeErr(w, mapAuthErr(err))
				return
			}
			h.auditOp(audit.IPActor(peerHost(r.RemoteAddr)), audit.ActionInviteDenied,
				"invite:unknown", true)
			writeErr(w, codeRedeemErr())
			return
		}
		if hasEmail {
			occupied, oerr := h.emailOccupied(r.Context(), "", normEmail)
			if oerr != nil {
				writeErr(w, oerr)
				return
			}
			if occupied {
				writeErr(w, newErr(ErrConflict, "邮箱已被占用"))
				return
			}
		}
		encoded, herr := auth.HashPassword(req.Password)
		if herr != nil {
			writeErr(w, newErr(ErrInternal, "口令哈希: %v", herr))
			return
		}
		uid, idErr := newID()
		if idErr != nil {
			writeErr(w, newErr(ErrInternal, "生成用户 id: %v", idErr))
			return
		}
		newUID = uid
		var regErr error
		if hasEmail {
			er, ok := h.cred.(emailRegisterRegistrar)
			if !ok {
				writeErr(w, newErr(ErrInternal, "凭证服务不支持邮箱注册"))
				return
			}
			inviteID, regErr = er.RegisterWithInviteEmail(r.Context(), code, newUID,
				req.Username, normEmail, req.EmailCode, encoded, "member", h.now().Unix())
			if regErr != nil {
				if errors.Is(regErr, auth.ErrEmailConflict) ||
					(isUniqueViolation(regErr) && strings.Contains(strings.ToLower(regErr.Error()), "email")) {
					writeErr(w, newErr(ErrConflict, "邮箱已被占用"))
					return
				}
				if errors.Is(regErr, auth.ErrUserConflict) || isUniqueViolation(regErr) {
					writeErr(w, newErr(ErrConflict, "用户名 %q 已存在", req.Username))
					return
				}
				if regErr == auth.ErrEmailCodeInvalid {
					writeErr(w, mapAuthErr(regErr)) // 验证码无效/过期/超尝试次数 → 401
					return
				}
				if auth.CodeOf(regErr) == auth.ErrCodeInternal ||
					auth.CodeOf(regErr) == auth.ErrCodeBadRequest {
					writeErr(w, mapAuthErr(regErr))
					return
				}
				h.auditOp(audit.IPActor(peerHost(r.RemoteAddr)), audit.ActionInviteDenied,
					"invite:unknown", true)
				writeErr(w, codeRedeemErr())
				return
			}
		} else {
			inviteID, regErr = reg.RegisterWithInvite(r.Context(), code, newUID,
				req.Username, encoded, "member", h.now().Unix())
			if regErr != nil {
				if errors.Is(regErr, auth.ErrUserConflict) || isUniqueViolation(regErr) {
					writeErr(w, newErr(ErrConflict, "用户名 %q 已存在", req.Username))
					return
				}
				if auth.CodeOf(regErr) == auth.ErrCodeInternal {
					writeErr(w, mapAuthErr(regErr))
					return
				}
				h.auditOp(audit.IPActor(peerHost(r.RemoteAddr)), audit.ActionInviteDenied,
					"invite:unknown", true)
				writeErr(w, codeRedeemErr())
				return
			}
		}
	} else {
		if hasEmail {
			writeErr(w, newErr(ErrInternal, "凭证服务不支持邮箱注册"))
			return
		}
		id, e := h.insertUser(r.Context(), req.Username, req.Password, "member")
		if e != nil {
			writeErr(w, e)
			return
		}
		newUID = id
		invID, err := h.cred.RedeemInvite(r.Context(), code, newUID)
		if err != nil {
			h.deleteUser(newUID)
			h.auditOp(audit.IPActor(peerHost(r.RemoteAddr)), audit.ActionInviteDenied,
				"invite:unknown", true)
			writeErr(w, codeRedeemErr())
			return
		}
		inviteID = invID
	}
	// 审计(Q9:邀请核销=账号创建入口,安全事件必录)。actor = 本次新建账号。
	h.auditOp(audit.UserActor(newUID), audit.ActionInviteRedeem, "invite:"+inviteID, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "redeemed",
		"login_hint": "使用 method=password 以 username/password 登录(§2.3)",
		"user_id":    newUID,
	})
}

// codeRedeemErr 邀请核销失败统一回 400 ERR_BAD_REQUEST(不存在/过期/用完/吊销
// 一视同仁,不暴露邀请曾是否存在,Q10 信息泄露面最小)。
func codeRedeemErr() *APIError {
	return newErr(CodeBadRequest, "邀请码无效或不可用")
}

// insertUser 建号(argon2id 口令哈希;role 已由调用方校验)。返回新用户 id。
func (h *Handler) insertUser(ctx context.Context, name, password, role string) (string, *APIError) {
	encoded, err := auth.HashPassword(password)
	if err != nil {
		return "", newErr(ErrInternal, "口令哈希: %v", err)
	}
	id, err := newID()
	if err != nil {
		return "", newErr(ErrInternal, "生成用户 id: %v", err)
	}
	err = h.users.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx,
			`INSERT INTO users (id, name, pass_hash, role, quota_bytes, created_at)
			 VALUES (?, ?, ?, ?, NULL, ?)`,
			id, name, encoded, role, h.now().Unix())
		return e
	})
	if err != nil {
		if isUniqueViolation(err) {
			return "", newErr(ErrConflict, "用户名 %q 已存在", name)
		}
		return "", newErr(ErrInternal, "建号落库: %v", err)
	}
	return id, nil
}

// deleteUser 回补删号(仅用于 stub 非原子回退路径;脱离请求 ctx 以免客户端断连阻断删除)。
func (h *Handler) deleteUser(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = h.users.InTx(ctx, func(tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx, `DELETE FROM users WHERE id=?`, id)
		return e
	})
}
