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
	"imtree/internal/store"
)

const (
	emailCodeSendTimeout       = 10 * time.Second
	emailCodeDefaultTTL        = 10 * time.Minute
	emailCodeDefaultCooldown   = 60
	emailCodeRegisterLoginCode = "purpose 必须为 login|register|reset_password"
)

// emailCodeTTL 从 expiresAt 反推邮件展示时长(服务端真实 TTL);异常时回落默认 10m。
func emailCodeTTL(expiresAt int64, now time.Time) time.Duration {
	if d := time.Duration(expiresAt-now.Unix()) * time.Second; d > 0 {
		return d
	}
	return emailCodeDefaultTTL
}

// emailCodeCooldownSecs 配置的验证码冷却秒数(登录发码响应恒定取配置值,防枚举)。
func (h *Handler) emailCodeCooldownSecs() int {
	if c, ok := h.emailAuth.(interface{ EmailCodeCooldownSecs() int }); ok {
		if secs := c.EmailCodeCooldownSecs(); secs > 0 {
			return secs
		}
	}
	return emailCodeDefaultCooldown
}

// allowEmailCode 双键限速:先来源 IP(KindEmailCodeIP),再目标邮箱(KindEmailCode)。
// nil 限速器=全部放行(向后兼容)。
func (h *Handler) allowEmailCode(r *http.Request, targetEmail string) (bool, int64) {
	if h.limiter == nil {
		return true, 0
	}
	if ok, afterMs := h.limiter.Allow(ratelimit.KindEmailCodeIP, "ecip:"+h.clientIP(r)); !ok {
		return false, afterMs
	}
	return h.limiter.Allow(ratelimit.KindEmailCode, "ec:"+targetEmail)
}

// activeMailer 返回当前生效的发信通道与 provider:优先动态邮件管理器
// (热切换),否则回落静态 WithMailer 注入(向后兼容旧装配与测试)。
func (h *Handler) activeMailer() (mail.Sender, string) {
	if h.mailMgr != nil {
		return h.mailMgr.CurrentSender()
	}
	if h.mailer != nil {
		return h.mailer, ""
	}
	return nil, ""
}

// mailEnabled 当前是否有可用发信通道。
func (h *Handler) mailEnabled() bool {
	s, _ := h.activeMailer()
	return s != nil
}

// emailLoginEnabled 是否允许邮箱验证码登录(动态配置可单独关闭登录通道)。
func (h *Handler) emailLoginEnabled() bool {
	if h.mailMgr != nil {
		return h.mailMgr.LoginCodeEnabled()
	}
	return h.mailer != nil
}

// mailDayUTC 当前时钟对应的 UTC 日键(与 mail_send_log.day_utc 对齐)。
func (h *Handler) mailDayUTC() string {
	return h.now().UTC().Format("2006-01-02")
}

// recordSendOK/recordSendFail/recordQuotaBlocked 管理邮件指标(nil 安全)。
func (h *Handler) recordSendOK() {
	if h.mailMgr != nil {
		h.mailMgr.RecordSendOK()
	}
}

func (h *Handler) recordSendFail() {
	if h.mailMgr != nil {
		h.mailMgr.RecordSendFail()
	}
}

func (h *Handler) recordQuotaBlocked(reason string) {
	if h.mailMgr != nil {
		h.mailMgr.RecordQuotaBlocked(reason)
	}
}

// createEmailCodeWithID 生成验证码并尽量拿到数据库行 id(发送失败可回滚);
// 优先可追踪服务面,未装配时回落旧 EmailAuthService(返回空 id)。
func (h *Handler) createEmailCodeWithID(ctx context.Context, email, userID, purpose string) (
	id, code string, expiresAt int64, cooldownSecs int, err error) {
	if h.emailCodeTracked != nil {
		return h.emailCodeTracked.CreateEmailCodeTracked(ctx, email, userID, purpose)
	}
	if h.emailAuth == nil {
		return "", "", 0, 0, newErr(ErrInternal, "邮箱验证码服务未装配")
	}
	code, expiresAt, cooldownSecs, err = h.emailAuth.CreateEmailCode(ctx, email, userID, purpose)
	return "", code, expiresAt, cooldownSecs, err
}

// rollbackEmailCode 发送失败时删除验证码行(nil 安全;同时释放同邮箱同用途冷却)。
func (h *Handler) rollbackEmailCode(ctx context.Context, codeID string) {
	if codeID == "" || h.emailCodeTracked == nil {
		return
	}
	if err := h.emailCodeTracked.DeleteEmailCode(ctx, codeID); err != nil {
		log.Printf("adminapi: 回滚邮箱验证码失败(id=%s): %v", codeID, err)
	}
}

// mailSendTimeout 返回当前生效的发信超时(动态配置 timeout_secs,否则默认 10s)。
func (h *Handler) mailSendTimeout() time.Duration {
	if h.mailMgr != nil {
		if secs := h.mailMgr.View().TimeoutSecs; secs > 0 {
			return time.Duration(secs) * time.Second
		}
	}
	return emailCodeSendTimeout
}

// finishMailLog 落邮件发送最终状态 sent|failed(nil/空 id 安全)。
func (h *Handler) finishMailLog(ctx context.Context, logID, status string) {
	if logID == "" || h.mailLog == nil {
		return
	}
	if err := h.mailLog.FinishMailSend(ctx, logID, status); err != nil {
		log.Printf("adminapi: 完成邮件发送日志失败(id=%s,status=%s): %v", logID, status, err)
	}
}

// cancelMailLog 删除尚未真正发信的 pending 预占行(避免冷却拦截污染 failed_today)。
func (h *Handler) cancelMailLog(ctx context.Context, logID string) {
	if logID == "" || h.mailLog == nil {
		return
	}
	if err := h.mailLog.CancelMailSend(ctx, logID); err != nil {
		log.Printf("adminapi: 取消邮件发送预占失败(id=%s): %v", logID, err)
	}
}

// reserveMailQuota 预占一次发信配额(未装配管理器/日志面时直通,不做配额控制)。
// 非空 reason 表示被配额拦截(已记指标);apiErr 非空表示内部错误。
func (h *Handler) reserveMailQuota(ctx context.Context, email, purpose, inviteHash string, bypass bool) (logID, reason string, apiErr *APIError) {
	if h.mailMgr == nil || h.mailLog == nil {
		return "", "", nil
	}
	logID, err := newID()
	if err != nil {
		return "", "", newErr(ErrInternal, "生成邮件日志 id: %v", err)
	}
	pol := h.mailMgr.QuotaPolicy()
	reason, err = h.mailLog.ReserveMailSend(ctx, store.ReserveMailReq{
		ID:                 logID,
		DayUTC:             h.mailDayUTC(),
		Email:              email,
		Purpose:            purpose,
		InviteHash:         inviteHash,
		Now:                h.now().Unix(),
		DailyLimit:         pol.DailyLimit,
		DailySoftRatioPct:  pol.DailySoftRatioPct,
		PerEmailDailyLimit: pol.PerEmailDailyLimit,
		PerInviteSendLimit: pol.PerInviteSendLimit,
		BypassQuotas:       bypass,
	})
	if err != nil {
		return "", "", newErr(ErrInternal, "预留邮件发送配额: %v", err)
	}
	if reason != store.QuotaOK {
		h.recordQuotaBlocked(reason)
		return "", reason, nil
	}
	return logID, "", nil
}

// checkRecipientMX 收件域名 MX 预检(仅动态管理器装配时启用;域名无效回 400)。
func (h *Handler) checkRecipientMX(ctx context.Context, email string) *APIError {
	if h.mailMgr == nil {
		return nil
	}
	if _, err := h.mailMgr.CheckRecipientDomain(ctx, email); errors.Is(err, mail.ErrDomainInvalid) {
		return newErr(CodeBadRequest, "收件邮箱域名无效或未配置邮件服务器")
	}
	return nil
}

// sendEmailCodeSync 同步发信(注册/自助发码失败必须回 503)。sender 由调用方在
// 发送前从 activeMailer 取快照,避免热切换瞬间取到 nil。
func (h *Handler) sendEmailCodeSync(ctx context.Context, sender mail.Sender, to, purpose, code string, ttl time.Duration) *APIError {
	if sender == nil {
		return newErr(ErrMailUnavailable, "邮件服务未配置或不可用")
	}
	sendCtx, cancel := context.WithTimeout(ctx, h.mailSendTimeout())
	defer cancel()
	if err := sender.Send(sendCtx, mail.BuildCodeMessage(to, purpose, code, ttl)); err != nil {
		h.recordSendFail()
		log.Printf("adminapi: 发送邮箱验证码失败(purpose=%s): %v", purpose, err)
		return newErr(ErrMailUnavailable, "邮件服务暂不可用,请稍后重试或联系管理员")
	}
	h.recordSendOK()
	return nil
}

// sendEmailCodeAsync 登录发码异步投递(独立 timeout_secs 超时 + recover;mailWG 供优雅退出等待)。
// sender 为调用方投递前取的快照;失败或 panic 时回滚验证码行并释放日志预占,供后续重试。
func (h *Handler) sendEmailCodeAsync(sender mail.Sender, to, purpose, code string, ttl time.Duration, codeID, logID string) {
	timeout := h.mailSendTimeout()
	h.mailWG.Add(1)
	go func() {
		defer h.mailWG.Done()
		done := false
		defer func() {
			if rec := recover(); rec != nil {
				if !done {
					h.finishMailLog(context.Background(), logID, "failed")
					h.rollbackEmailCode(context.Background(), codeID)
					h.recordSendFail()
				}
				log.Printf("adminapi: 异步发信 panic: %v", rec)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		if sender == nil {
			h.finishMailLog(context.Background(), logID, "failed")
			h.rollbackEmailCode(context.Background(), codeID)
			h.recordSendFail()
			done = true
			log.Printf("adminapi: 异步发送邮箱验证码失败(purpose=%s): 发信通道不可用", purpose)
			return
		}
		if err := sender.Send(ctx, mail.BuildCodeMessage(to, purpose, code, ttl)); err != nil {
			h.finishMailLog(context.Background(), logID, "failed")
			h.rollbackEmailCode(context.Background(), codeID)
			h.recordSendFail()
			done = true
			log.Printf("adminapi: 异步发送邮箱验证码失败(purpose=%s): %v", purpose, err)
			return
		}
		h.finishMailLog(context.Background(), logID, "sent")
		h.recordSendOK()
		done = true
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
	writeJSON(w, http.StatusOK, map[string]any{
		"email_code_enabled":  h.mailEnabled(),
		"email_login_enabled": h.emailLoginEnabled(),
	})
}

// authEmailCode POST /v1/auth/email-code(无需登录):登录/注册邮箱验证码发码。
// login 路径防枚举:不存在/停用账号静默不发信且与成功同响应;真实活跃账号异步发信。
// register 路径先校验邀请码有效,再拒绝已占用邮箱后同步发信。
func (h *Handler) authEmailCode(w http.ResponseWriter, r *http.Request) {
	if !checkPOST(w, r) {
		return
	}
	sender, _ := h.activeMailer()
	if sender == nil {
		writeErr(w, newErr(ErrMailUnavailable, "邮件服务未配置或不可用"))
		return
	}
	if h.emailAuth == nil && h.emailCodeTracked == nil {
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
	if req.Purpose == auth.EmailPurposeLogin && !h.emailLoginEnabled() {
		writeErr(w, newErr(ErrMailUnavailable, "邮箱验证码登录已关闭，请使用密码登录"))
		return
	}
	if ok, afterMs := h.allowEmailCode(r, normEmail); !ok {
		writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
		return
	}

	switch req.Purpose {
	case auth.EmailPurposeLogin:
		cooldownSecs := h.emailCodeCooldownSecs()
		// 全局日用量检查必须在查 users 之前:无论账号是否存在统一按配额拒绝,
		// 避免通过配额状态差异枚举账号存在性。
		if h.mailMgr != nil && h.mailLog != nil {
			pol := h.mailMgr.QuotaPolicy()
			sentToday, _, qerr := h.mailLog.MailDailyCounts(r.Context(), h.mailDayUTC(), h.now().Unix())
			if qerr != nil {
				writeErr(w, newErr(ErrInternal, "查今日邮件用量: %v", qerr))
				return
			}
			if pol.DailyLimit > 0 && sentToday >= int64(pol.DailyLimit) {
				h.recordQuotaBlocked(store.QuotaDailyHard)
				writeErr(w, newErr(ErrMailUnavailable, "今日邮件发送已达上限，请明日再试或使用密码登录"))
				return
			}
			if pol.DailyLimit > 0 && pol.DailySoftRatioPct > 0 {
				softSent := sentToday
				if pc, ok := h.mailLog.(mailPurposeCounter); ok {
					ls, _, lerr := pc.MailDailyCountsByPurpose(r.Context(), h.mailDayUTC(), h.now().Unix(), auth.EmailPurposeLogin)
					if lerr != nil {
						writeErr(w, newErr(ErrInternal, "查今日登录邮件用量: %v", lerr))
						return
					}
					softSent = ls
				}
				if softSent >= int64(store.SoftThreshold(pol.DailyLimit, pol.DailySoftRatioPct)) {
					h.recordQuotaBlocked(store.QuotaDailySoft)
					writeErr(w, newErr(ErrMailUnavailable, "今日邮件额度紧张，已暂停验证码登录，请使用密码登录"))
					return
				}
			}
		}
		var uid string
		var disabled int
		qerr := h.users.QueryRow(r.Context(),
			`SELECT id, disabled FROM users WHERE email=?`, normEmail).Scan(&uid, &disabled)
		if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
			writeErr(w, newErr(ErrInternal, "查用户: %v", qerr))
			return
		}
		if qerr == nil && disabled == 0 {
			logID, reason, rerr := h.reserveMailQuota(r.Context(), normEmail,
				auth.EmailPurposeLogin, "", false)
			if rerr != nil {
				writeErr(w, rerr)
				return
			}
			if reason == "" {
				codeID, code, expiresAt, _, cerr := h.createEmailCodeWithID(
					r.Context(), normEmail, uid, auth.EmailPurposeLogin)
				if cerr != nil {
					h.cancelMailLog(r.Context(), logID)
					// 防枚举:同邮箱 DB 冷却期只影响真实活跃账号,若回 429 会泄露账号存在性;
					// 外层 allowEmailCode 已按 IP/邮箱统一限速。冷却期内静默不重发,仍回 200。
					if auth.CodeOf(cerr) != auth.ErrCodeRateLimited {
						writeErr(w, mapAuthErr(cerr))
						return
					}
				} else {
					h.sendEmailCodeAsync(sender, normEmail, auth.EmailPurposeLogin, code,
						emailCodeTTL(expiresAt, h.now()), codeID, logID)
				}
			}
			// reason != "" 时静默不发信(配额拦截),仍走下方统一 200 防枚举响应。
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
		if me := h.checkRecipientMX(r.Context(), normEmail); me != nil {
			writeErr(w, me)
			return
		}
		logID, reason, rerr := h.reserveMailQuota(r.Context(), normEmail,
			auth.EmailPurposeRegister, auth.HashCode(invCode), false)
		if rerr != nil {
			writeErr(w, rerr)
			return
		}
		if reason != "" {
			switch reason {
			case store.QuotaDailyHard:
				writeErr(w, newErr(ErrMailUnavailable, "今日邮件发送已达上限，请明日再试"))
			case store.QuotaPerEmail:
				writeErr(w, newErr(ErrRateLimited, "该邮箱今日验证码发送已达上限，请明日再试"))
			case store.QuotaPerInvite:
				writeErr(w, newErr(ErrRateLimited, "该邀请码验证码发送已达上限"))
			default:
				writeErr(w, newErr(ErrRateLimited, "验证码发送过于频繁，请稍后重试"))
			}
			return
		}
		codeID, code, expiresAt, cooldownSecs, cerr := h.createEmailCodeWithID(
			r.Context(), normEmail, "", auth.EmailPurposeRegister)
		if cerr != nil {
			h.cancelMailLog(r.Context(), logID)
			writeErr(w, mapAuthErr(cerr))
			return
		}
		if e := h.sendEmailCodeSync(r.Context(), sender, normEmail, auth.EmailPurposeRegister,
			code, emailCodeTTL(expiresAt, h.now())); e != nil {
			h.finishMailLog(r.Context(), logID, "failed")
			h.rollbackEmailCode(r.Context(), codeID)
			writeErr(w, e)
			return
		}
		h.finishMailLog(r.Context(), logID, "sent")
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "sent",
			"cooldown_secs": cooldownSecs,
		})

	case auth.EmailPurposeResetPassword:
		cooldownSecs := h.emailCodeCooldownSecs()
		// 忘记密码不受 login_code_enabled 与 80% 软降级影响,仅受全局日硬顶约束。
		// 硬顶检查必须在查 users 之前,防止配额差异泄露邮箱存在性。
		if h.mailMgr != nil && h.mailLog != nil {
			pol := h.mailMgr.QuotaPolicy()
			sentToday, _, qerr := h.mailLog.MailDailyCounts(r.Context(), h.mailDayUTC(), h.now().Unix())
			if qerr != nil {
				writeErr(w, newErr(ErrInternal, "查今日邮件用量: %v", qerr))
				return
			}
			if pol.DailyLimit > 0 && sentToday >= int64(pol.DailyLimit) {
				h.recordQuotaBlocked(store.QuotaDailyHard)
				writeErr(w, newErr(ErrMailUnavailable, "今日邮件发送已达上限，请明日再试或联系管理员"))
				return
			}
		}
		var uid string
		var disabled int
		qerr := h.users.QueryRow(r.Context(),
			`SELECT id, disabled FROM users WHERE email=?`, normEmail).Scan(&uid, &disabled)
		if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
			writeErr(w, newErr(ErrInternal, "查用户: %v", qerr))
			return
		}
		if qerr == nil && disabled == 0 {
			logID, reason, rerr := h.reserveMailQuota(r.Context(), normEmail,
				auth.EmailPurposeResetPassword, "", false)
			if rerr != nil {
				writeErr(w, rerr)
				return
			}
			if reason == "" {
				codeID, code, expiresAt, _, cerr := h.createEmailCodeWithID(
					r.Context(), normEmail, uid, auth.EmailPurposeResetPassword)
				if cerr != nil {
					h.cancelMailLog(r.Context(), logID)
					if auth.CodeOf(cerr) != auth.ErrCodeRateLimited {
						writeErr(w, mapAuthErr(cerr))
						return
					}
				} else {
					h.sendEmailCodeAsync(sender, normEmail, auth.EmailPurposeResetPassword, code,
						emailCodeTTL(expiresAt, h.now()), codeID, logID)
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "sent",
			"cooldown_secs": cooldownSecs,
		})

	default:
		writeErr(w, newErr(CodeBadRequest, emailCodeRegisterLoginCode))
	}
}

// authPasswordReset POST /v1/auth/password-reset(无需登录):凭邮箱验证码重设口令,
// 成功后全端吊销凭证并踢线,记录 user_password_reset_self 安全审计。
func (h *Handler) authPasswordReset(w http.ResponseWriter, r *http.Request) {
	if !checkPOST(w, r) {
		return
	}
	var req struct {
		Email       string `json:"email"`
		Code        string `json:"code"`
		NewPassword string `json:"new_password"`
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
	if strings.TrimSpace(req.Code) == "" || req.NewPassword == "" {
		writeErr(w, newErr(CodeBadRequest, "email/code/new_password 必填"))
		return
	}
	if err := auth.ValidatePassword(req.NewPassword); err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	if h.limiter != nil {
		ok, afterMs := h.limiter.Allow(ratelimit.KindLogin, "pr:"+normEmail)
		if ok {
			ok, afterMs = h.limiter.Allow(ratelimit.KindLogin, "prip:"+h.clientIP(r))
		}
		if !ok {
			writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
			return
		}
	}
	rs, ok := h.cred.(interface {
		ResetPasswordByEmailCode(ctx context.Context, email, code, newPassword string) (string, error)
	})
	if !ok {
		writeErr(w, newErr(ErrInternal, "密码重置服务未装配"))
		return
	}
	uid, err := rs.ResetPasswordByEmailCode(r.Context(), normEmail, req.Code, req.NewPassword)
	if err != nil {
		writeErr(w, mapAuthErr(err))
		return
	}
	if h.ukicker != nil {
		h.ukicker.KickUser(uid, ErrTokenRevoked, "密码已重置,请重新登录")
	}
	h.auditOp(uid, audit.ActionPasswordResetSelf, "user:"+uid, true)
	writeJSON(w, http.StatusOK, map[string]any{"status": "reset"})
}

// accountEmailCode POST /v1/account/email-code(需 L2 Bearer):给当前用户
// 绑定邮箱(change_password/change_email_old)或目标新邮箱(bind_email/
// change_email_new)发送自助验证码。
func (h *Handler) accountEmailCode(w http.ResponseWriter, r *http.Request, uid string) {
	if !checkPOST(w, r) {
		return
	}
	sender, _ := h.activeMailer()
	if sender == nil {
		writeErr(w, newErr(ErrMailUnavailable, "邮件服务未配置或不可用"))
		return
	}
	if h.emailAuth == nil && h.emailCodeTracked == nil {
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
	// 目标为新邮箱的用途在发码前做 MX 预检(旧邮箱目标已知可用,不重复预检)。
	if req.Purpose == auth.EmailPurposeBindEmail || req.Purpose == auth.EmailPurposeChangeEmailNew {
		if me := h.checkRecipientMX(r.Context(), target); me != nil {
			writeErr(w, me)
			return
		}
	}
	logID, reason, rerr := h.reserveMailQuota(r.Context(), target, req.Purpose, "", false)
	if rerr != nil {
		writeErr(w, rerr)
		return
	}
	if reason != "" {
		switch reason {
		case store.QuotaDailyHard:
			writeErr(w, newErr(ErrMailUnavailable, "今日邮件发送已达上限，请明日再试"))
		case store.QuotaPerEmail:
			writeErr(w, newErr(ErrRateLimited, "该邮箱今日验证码发送已达上限，请明日再试"))
		default:
			writeErr(w, newErr(ErrRateLimited, "验证码发送过于频繁，请稍后重试"))
		}
		return
	}
	codeID, code, expiresAt, cooldownSecs, cerr := h.createEmailCodeWithID(
		r.Context(), target, uid, req.Purpose)
	if cerr != nil {
		h.cancelMailLog(r.Context(), logID)
		writeErr(w, mapAuthErr(cerr))
		return
	}
	if e := h.sendEmailCodeSync(r.Context(), sender, target, req.Purpose, code,
		emailCodeTTL(expiresAt, h.now())); e != nil {
		h.finishMailLog(r.Context(), logID, "failed")
		h.rollbackEmailCode(r.Context(), codeID)
		writeErr(w, e)
		return
	}
	h.finishMailLog(r.Context(), logID, "sent")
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
