// email.go:邮箱验证码相关 HTTP 端点(POST /v1/auth/email-code 公开登录/注册,
// POST /v1/account/email-code 自助发码,POST /v1/email 绑定/换绑邮箱)与
// GET /v1/auth/capabilities 能力探测。
//
// 安全口径:
//   - 登录发码防枚举:不存在/未绑定/停用账号与真实账号统一 200 同形态响应,
//     且仅真实活跃账号走异步发信(避免发信耗时构成存在性侧信道);
//   - 注册发码必须先校验邀请码有效且邮箱未被占用;
//   - 自助发码只允许四种白名单 purpose,服务端按当前绑定邮箱决定旧邮箱码目标;
//   - 绑定/换绑校验互斥二选一(当前口令或原邮箱验证码)+ 新邮箱验证码。
package adminapi

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"imtree/internal/audit"
	"imtree/internal/auth"
	"imtree/internal/mail"
	"imtree/internal/ratelimit"
)

const (
	emailCodeSendTimeout       = 10 * time.Second
	emailCodeDefaultTTL        = 10 * time.Minute
	emailCodeDefaultCooldown   = 60
	emailCodeRegisterLoginCode = "purpose 必须为 login|register"
)

// emailCodeTTL 从 expiresAt 反推邮件展示时长(服务端真实 TTL);异常时回落默认 10m。
func emailCodeTTL(expiresAt int64, now time.Time) time.Duration {
	if d := time.Duration(expiresAt-now.Unix()) * time.Second; d > 0 {
		return d
	}
	return emailCodeDefaultTTL
}

// allowEmailCode 双键限速:先来源 IP(KindEmailCodeIP),再目标邮箱(KindEmailCode)。
// nil 限速器=全部放行(向后兼容)。
func (h *Handler) allowEmailCode(r *http.Request, targetEmail string) (bool, int64) {
	if h.limiter == nil {
		return true, 0
	}
	if ok, afterMs := h.limiter.Allow(ratelimit.KindEmailCodeIP, "ecip:"+peerHost(r.RemoteAddr)); !ok {
		return false, afterMs
	}
	return h.limiter.Allow(ratelimit.KindEmailCode, "ec:"+targetEmail)
}

// sendEmailCodeSync 同步发信(注册/自助发码失败必须回 503)。
func (h *Handler) sendEmailCodeSync(ctx context.Context, to, purpose, code string, ttl time.Duration) *APIError {
	sendCtx, cancel := context.WithTimeout(ctx, emailCodeSendTimeout)
	defer cancel()
	if err := h.mailer.Send(sendCtx, mail.BuildCodeMessage(to, purpose, code, ttl)); err != nil {
		log.Printf("adminapi: 发送邮箱验证码失败(purpose=%s): %v", purpose, err)
		return newErr(ErrMailUnavailable, "邮件服务暂不可用,请稍后重试或联系管理员")
	}
	return nil
}

// sendEmailCodeAsync 登录发码异步投递(独立 10s 超时 + recover;mailWG 供优雅退出等待)。
func (h *Handler) sendEmailCodeAsync(to, purpose, code string, ttl time.Duration) {
	h.mailWG.Add(1)
	go func() {
		defer h.mailWG.Done()
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("adminapi: 异步发信 panic: %v", rec)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), emailCodeSendTimeout)
		defer cancel()
		if err := h.mailer.Send(ctx, mail.BuildCodeMessage(to, purpose, code, ttl)); err != nil {
			log.Printf("adminapi: 异步发送邮箱验证码失败(purpose=%s): %v", purpose, err)
		}
	}()
}

// emailOccupied 邮箱是否已被其他用户占用(id<>excludeUID)。
func (h *Handler) emailOccupied(ctx context.Context, excludeUID, email string) (bool, *APIError) {
	var one int
	err := h.users.QueryRow(ctx, `SELECT 1 FROM users WHERE email=? AND id<>?`, email, excludeUID).Scan(&one)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	default:
		return false, newErr(ErrInternal, "查邮箱占用: %v", err)
	}
}

// loadAccountEmail 读当前用户绑定邮箱(空串=未绑定)。
func (h *Handler) loadAccountEmail(ctx context.Context, uid string) (string, *APIError) {
	var email string
	err := h.users.QueryRow(ctx, `SELECT COALESCE(email,'') FROM users WHERE id=?`, uid).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return "", newErr(ErrNotAuthenticated, "用户 %q 不存在", uid)
	}
	if err != nil {
		return "", newErr(ErrInternal, "查用户邮箱: %v", err)
	}
	return email, nil
}

// authCapabilities GET /v1/auth/capabilities(无需登录):前端据此决定是否展示
// 邮箱验证码入口。非 GET → 405。
func (h *Handler) authCapabilities(w http.ResponseWriter, r *http.Request) {
	if !checkGET(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"email_code_enabled": h.mailer != nil})
}

// authEmailCode POST /v1/auth/email-code(无需登录):登录/注册邮箱验证码发码。
// login 路径防枚举:不存在/停用账号静默不发信且与成功同响应;真实活跃账号异步发信。
// register 路径先校验邀请码有效,再拒绝已占用邮箱后同步发信。
func (h *Handler) authEmailCode(w http.ResponseWriter, r *http.Request) {
	if !checkPOST(w, r) {
		return
	}
	if h.mailer == nil {
		writeErr(w, newErr(ErrMailUnavailable, "邮件服务未配置或不可用"))
		return
	}
	if h.emailAuth == nil {
		writeErr(w, newErr(ErrInternal, "邮箱验证码服务未装配"))
		return
	}
	var req struct {
		Email      string `json:"email"`
		Purpose    string `json:"purpose"`
		InviteCode string `json:"invite_code"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	normEmail, err := auth.NormalizeEmail(req.Email)
	if err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	if ok, afterMs := h.allowEmailCode(r, normEmail); !ok {
		writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
		return
	}

	switch req.Purpose {
	case auth.EmailPurposeLogin:
		cooldownSecs := emailCodeDefaultCooldown
		var uid string
		var disabled int
		qerr := h.users.QueryRow(r.Context(),
			`SELECT id, disabled FROM users WHERE email=?`, normEmail).Scan(&uid, &disabled)
		if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
			writeErr(w, newErr(ErrInternal, "查用户: %v", qerr))
			return
		}
		if qerr == nil && disabled == 0 {
			code, expiresAt, cd, cerr := h.emailAuth.CreateEmailCode(
				r.Context(), normEmail, uid, auth.EmailPurposeLogin)
			if cerr != nil {
				// 防枚举:同邮箱 DB 冷却期只影响真实活跃账号,若回 429 会泄露账号存在性;
				// 外层 allowEmailCode 已按 IP/邮箱统一限速。冷却期内静默不重发,仍回 200。
				if auth.CodeOf(cerr) != auth.ErrCodeRateLimited {
					writeErr(w, mapAuthErr(cerr))
					return
				}
			} else {
				if cd > 0 {
					cooldownSecs = cd
				}
				h.sendEmailCodeAsync(normEmail, auth.EmailPurposeLogin, code,
					emailCodeTTL(expiresAt, h.now()))
			}
		}
		// 防枚举:无论邮箱是否存在/停用/真实投递,统一 200 同形态。
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "sent",
			"cooldown_secs": cooldownSecs,
		})

	case auth.EmailPurposeRegister:
		if strings.TrimSpace(req.InviteCode) == "" {
			writeErr(w, newErr(CodeBadRequest, "register 需提供 invite_code"))
			return
		}
		invCode, nerr := auth.NormalizeCode(req.InviteCode)
		if nerr != nil {
			writeErr(w, codeRedeemErr())
			return
		}
		reg, ok := h.cred.(inviteRegistrar)
		if !ok {
			writeErr(w, newErr(ErrInternal, "凭证服务不支持邀请校验"))
			return
		}
		if e := reg.CheckInvitePending(r.Context(), invCode); e != nil {
			if auth.CodeOf(e) == auth.ErrCodeInternal {
				writeErr(w, mapAuthErr(e))
				return
			}
			writeErr(w, codeRedeemErr())
			return
		}
		occupied, oerr := h.emailOccupied(r.Context(), "", normEmail)
		if oerr != nil {
			writeErr(w, oerr)
			return
		}
		if occupied {
			writeErr(w, newErr(ErrConflict, "邮箱已被占用"))
			return
		}
		code, expiresAt, cooldownSecs, cerr := h.emailAuth.CreateEmailCode(
			r.Context(), normEmail, "", auth.EmailPurposeRegister)
		if cerr != nil {
			writeErr(w, mapAuthErr(cerr))
			return
		}
		if e := h.sendEmailCodeSync(r.Context(), normEmail, auth.EmailPurposeRegister,
			code, emailCodeTTL(expiresAt, h.now())); e != nil {
			writeErr(w, e)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "sent",
			"cooldown_secs": cooldownSecs,
		})

	default:
		writeErr(w, newErr(CodeBadRequest, emailCodeRegisterLoginCode))
	}
}

// accountEmailCode POST /v1/account/email-code(需 L2 Bearer):给当前用户
// 绑定邮箱(change_password/change_email_old)或目标新邮箱(bind_email/
// change_email_new)发送自助验证码。
func (h *Handler) accountEmailCode(w http.ResponseWriter, r *http.Request, uid string) {
	if !checkPOST(w, r) {
		return
	}
	if h.mailer == nil {
		writeErr(w, newErr(ErrMailUnavailable, "邮件服务未配置或不可用"))
		return
	}
	if h.emailAuth == nil {
		writeErr(w, newErr(ErrInternal, "邮箱验证码服务未装配"))
		return
	}
	var req struct {
		Purpose  string `json:"purpose"`
		NewEmail string `json:"new_email"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	curEmail, e := h.loadAccountEmail(r.Context(), uid)
	if e != nil {
		writeErr(w, e)
		return
	}

	var target string
	switch req.Purpose {
	case auth.EmailPurposeChangePassword, auth.EmailPurposeChangeEmailOld:
		if strings.TrimSpace(req.NewEmail) != "" {
			writeErr(w, newErr(CodeBadRequest, "%s 不接受 new_email", req.Purpose))
			return
		}
		if curEmail == "" {
			writeErr(w, newErr(CodeBadRequest, "账号尚未绑定邮箱"))
			return
		}
		target = curEmail

	case auth.EmailPurposeBindEmail:
		if curEmail != "" {
			writeErr(w, newErr(CodeBadRequest, "账号已绑定邮箱,请使用 change_email_new"))
			return
		}
		ne, nerr := auth.NormalizeEmail(req.NewEmail)
		if nerr != nil {
			writeErr(w, mapAuthErr(nerr))
			return
		}
		occupied, oerr := h.emailOccupied(r.Context(), uid, ne)
		if oerr != nil {
			writeErr(w, oerr)
			return
		}
		if occupied {
			writeErr(w, newErr(ErrConflict, "邮箱已被占用"))
			return
		}
		target = ne

	case auth.EmailPurposeChangeEmailNew:
		if curEmail == "" {
			writeErr(w, newErr(CodeBadRequest, "账号尚未绑定邮箱,请使用 bind_email"))
			return
		}
		ne, nerr := auth.NormalizeEmail(req.NewEmail)
		if nerr != nil {
			writeErr(w, mapAuthErr(nerr))
			return
		}
		if ne == curEmail {
			writeErr(w, newErr(CodeBadRequest, "新邮箱与当前邮箱相同"))
			return
		}
		occupied, oerr := h.emailOccupied(r.Context(), uid, ne)
		if oerr != nil {
			writeErr(w, oerr)
			return
		}
		if occupied {
			writeErr(w, newErr(ErrConflict, "邮箱已被占用"))
			return
		}
		target = ne

	default:
		writeErr(w, newErr(CodeBadRequest, "purpose 非法"))
		return
	}

	if ok, afterMs := h.allowEmailCode(r, target); !ok {
		writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
		return
	}
	code, expiresAt, cooldownSecs, cerr := h.emailAuth.CreateEmailCode(
		r.Context(), target, uid, req.Purpose)
	if cerr != nil {
		writeErr(w, mapAuthErr(cerr))
		return
	}
	if e := h.sendEmailCodeSync(r.Context(), target, req.Purpose, code,
		emailCodeTTL(expiresAt, h.now())); e != nil {
		writeErr(w, e)
		return
	}
	h.auditOpDetail(uid, audit.ActionEmailCodeSend, "user:"+uid,
		map[string]any{"purpose": req.Purpose}, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "sent",
		"cooldown_secs": cooldownSecs,
	})
}

// changeEmail POST /v1/email(需 L2 Bearer):首次绑定/换绑邮箱。
// 当前口令与原邮箱验证码互斥二选一 + 必验新邮箱验证码;成功后清理未用验证码、
// 除当前设备外全端下线(仅在已有旧邮箱=换绑时触发即时踢线)。
func (h *Handler) changeEmail(w http.ResponseWriter, r *http.Request, uid, curDevice string) {
	if !checkPOST(w, r) {
		return
	}
	if h.emailAuth == nil {
		writeErr(w, newErr(ErrInternal, "邮箱验证码服务未装配"))
		return
	}
	var req struct {
		NewEmail     string `json:"new_email"`
		NewEmailCode string `json:"new_email_code"`
		Password     string `json:"password"`
		OldEmailCode string `json:"old_email_code"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if strings.TrimSpace(req.NewEmail) == "" || strings.TrimSpace(req.NewEmailCode) == "" {
		writeErr(w, newErr(CodeBadRequest, "new_email/new_email_code 必填"))
		return
	}
	hasPass := req.Password != ""
	hasOldCode := req.OldEmailCode != ""
	if hasPass == hasOldCode {
		writeErr(w, newErr(CodeBadRequest, "password 与 old_email_code 必须恰好填一个"))
		return
	}
	normNew, nerr := auth.NormalizeEmail(req.NewEmail)
	if nerr != nil {
		writeErr(w, mapAuthErr(nerr))
		return
	}

	var (
		oldEmail string
		err      error
		method   string
	)
	if hasPass {
		method = "password"
		oldEmail, err = h.emailAuth.ChangeEmailByPassword(r.Context(), uid, curDevice,
			req.Password, normNew, req.NewEmailCode)
	} else {
		method = "email_code"
		oldEmail, err = h.emailAuth.ChangeEmailByEmailCode(r.Context(), uid, curDevice,
			req.OldEmailCode, normNew, req.NewEmailCode)
	}
	if err != nil {
		if errors.Is(err, auth.ErrEmailConflict) {
			writeErr(w, newErr(ErrConflict, "邮箱已被占用"))
			return
		}
		writeErr(w, mapAuthErr(err))
		return
	}
	if oldEmail != "" && h.uekicker != nil {
		h.uekicker.KickUserExcept(uid, curDevice, ErrTokenRevoked, "邮箱已修改,请重新登录")
	}
	status := "bound"
	if oldEmail != "" {
		status = "changed"
	}
	h.auditOpDetail(uid, audit.ActionEmailChange, "user:"+uid,
		map[string]any{"method": method, "status": status}, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"user_id":        uid,
		"email":          normNew,
		"status":         status,
		"revoked_others": oldEmail != "",
	})
}
