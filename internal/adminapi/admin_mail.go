// admin_mail.go:管理面邮件配置与测试端点
//
//	GET    /v1/admin/mail      查看当前配置 + 今日用量
//	PUT    /v1/admin/mail      更新配置(热切换,落安全审计)
//	DELETE /v1/admin/mail      重置为启动配置(落安全审计)
//	POST   /v1/admin/mail/test 发测试邮件(允许空 body 或 {to},落安全审计)
package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"imtree/internal/audit"
	"imtree/internal/auth"
	"imtree/internal/mail"
	"imtree/internal/store"
)

// adminMailUsage 今日发信用量视图(day_utc 对齐 mail_send_log 日键)。
type adminMailUsage struct {
	DayUTC         string `json:"day_utc"`
	SentToday      int64  `json:"sent_today"`
	FailedToday    int64  `json:"failed_today"`
	DailyLimit     int    `json:"daily_limit"`
	RemainingToday int64  `json:"remaining_today"`
	SoftDegraded   bool   `json:"soft_degraded"`
}

// adminMailView 配置只读视图 + 今日用量;嵌入 ConfigView 平铺全部配置字段。
type adminMailView struct {
	mail.ConfigView
	Usage adminMailUsage `json:"usage"`
}

// buildAdminMailResponse 组装配置与用量响应(统计失败归 500,避免假装 0 用量)。
func (h *Handler) buildAdminMailResponse(ctx context.Context, view mail.ConfigView) (adminMailView, *APIError) {
	day := h.mailDayUTC()
	var sentToday, failedToday int64
	if h.mailLog != nil {
		var err error
		sentToday, failedToday, err = h.mailLog.MailDailyCounts(ctx, day, h.now().Unix())
		if err != nil {
			return adminMailView{}, newErr(ErrInternal, "查今日邮件用量: %v", err)
		}
	}
	var remaining int64 = -1
	if view.DailyLimit > 0 {
		remaining = int64(view.DailyLimit) - sentToday
		if remaining < 0 {
			remaining = 0
		}
	}
	softDegraded := view.DailyLimit > 0 && view.DailySoftRatioPct > 0 &&
		sentToday >= int64(store.SoftThreshold(view.DailyLimit, view.DailySoftRatioPct))
	return adminMailView{
		ConfigView: view,
		Usage: adminMailUsage{
			DayUTC:         day,
			SentToday:      sentToday,
			FailedToday:    failedToday,
			DailyLimit:     view.DailyLimit,
			RemainingToday: remaining,
			SoftDegraded:   softDegraded,
		},
	}, nil
}

// getAdminMail GET /v1/admin/mail:当前邮件配置 + 今日用量。
func (h *Handler) getAdminMail(w http.ResponseWriter, r *http.Request) {
	if !checkGET(w, r) {
		return
	}
	if h.mailMgr == nil {
		writeErr(w, newErr(ErrMailUnavailable, "邮件管理器未装配"))
		return
	}
	resp, e := h.buildAdminMailResponse(r.Context(), h.mailMgr.View())
	if e != nil {
		writeErr(w, e)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// putAdminMail PUT /v1/admin/mail:校验并热切换邮件配置,落安全审计。
func (h *Handler) putAdminMail(w http.ResponseWriter, r *http.Request, uid string) {
	if r.Method != http.MethodPut {
		writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
			Error: newErr(ErrMethodNotAllowed, "method must be PUT, got %s", r.Method)})
		return
	}
	if h.mailMgr == nil {
		writeErr(w, newErr(ErrMailUnavailable, "邮件管理器未装配"))
		return
	}
	var req mail.UpdateConfigRequest
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	view, err := h.mailMgr.Update(r.Context(), req, uid)
	if err != nil {
		if mail.IsValidationError(err) {
			writeErr(w, newErr(CodeBadRequest, "%s", err.Error()))
			return
		}
		writeErr(w, newErr(ErrInternal, "更新邮件配置: %v", err))
		return
	}
	// 安全审计:仅记录配置元数据,严禁写入密码/密文。
	h.auditOpDetail(uid, audit.ActionMailConfigUpdate, "mail", map[string]any{
		"action":                "update",
		"provider":              view.Provider,
		"host":                  view.Host,
		"port":                  view.Port,
		"tls_mode":              view.TLSMode,
		"daily_limit":           view.DailyLimit,
		"daily_soft_ratio_pct":  view.DailySoftRatioPct,
		"per_email_daily_limit": view.PerEmailDailyLimit,
		"per_invite_send_limit": view.PerInviteSendLimit,
		"mx_check":              view.MXCheck,
		"login_code_enabled":    view.LoginCodeEnabled,
	}, true)
	resp, e := h.buildAdminMailResponse(r.Context(), view)
	if e != nil {
		writeErr(w, e)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// deleteAdminMail DELETE /v1/admin/mail:删除动态配置并热切回启动配置,落安全审计。
func (h *Handler) deleteAdminMail(w http.ResponseWriter, r *http.Request, uid string) {
	if r.Method != http.MethodDelete {
		writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
			Error: newErr(ErrMethodNotAllowed, "method must be DELETE, got %s", r.Method)})
		return
	}
	if h.mailMgr == nil {
		writeErr(w, newErr(ErrMailUnavailable, "邮件管理器未装配"))
		return
	}
	view, err := h.mailMgr.Reset(r.Context())
	if err != nil {
		writeErr(w, newErr(ErrInternal, "重置邮件配置: %v", err))
		return
	}
	h.auditOpDetail(uid, audit.ActionMailConfigUpdate, "mail", map[string]any{
		"action":   "reset",
		"provider": view.Provider,
	}, true)
	resp, e := h.buildAdminMailResponse(r.Context(), view)
	if e != nil {
		writeErr(w, e)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// testAdminMail POST /v1/admin/mail/test:发测试邮件并返回分类后的结果(业务失败仍 200)。
func (h *Handler) testAdminMail(w http.ResponseWriter, r *http.Request, uid string) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
			Error: newErr(ErrMethodNotAllowed, "method must be POST, got %s", r.Method)})
		return
	}
	if h.mailMgr == nil {
		writeErr(w, newErr(ErrMailUnavailable, "邮件管理器未装配"))
		return
	}
	// 可选 JSON body:允许空 body 或 {};空 body 的 io.EOF 视为缺省空 to。
	var req struct {
		To string `json:"to"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, bodyLimit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, newErr(CodeBadRequest, "请求体 JSON 非法: %v", err))
		return
	}
	to := strings.TrimSpace(req.To)
	if to == "" {
		cur, e := h.loadAccountEmail(r.Context(), uid)
		if e != nil {
			writeErr(w, e)
			return
		}
		to = strings.TrimSpace(cur)
	}
	if to == "" {
		writeErr(w, newErr(CodeBadRequest, "请提供测试收件邮箱或先为当前管理员绑定邮箱"))
		return
	}
	normTo, nerr := auth.NormalizeEmail(to)
	if nerr != nil {
		writeErr(w, mapAuthErr(nerr))
		return
	}
	sender, provider := h.mailMgr.CurrentSender()
	if sender == nil {
		writeErr(w, newErr(ErrMailUnavailable, "邮件服务未配置或不可用"))
		return
	}
	logID, _, _ := h.reserveMailQuota(r.Context(), normTo, "admin_test", "", true)
	start := time.Now()
	sendCtx, cancel := context.WithTimeout(r.Context(), h.mailSendTimeout())
	defer cancel()
	sendErr := sender.Send(sendCtx, mail.BuildTestMessage(normTo, h.now()))
	elapsedMs := time.Since(start).Milliseconds()
	if sendErr != nil {
		stage, msg := mail.ClassifyError(sendErr)
		h.finishMailLog(r.Context(), logID, "failed")
		h.recordSendFail()
		h.auditOpDetail(uid, audit.ActionMailTest, "mail", map[string]any{
			"ok":         false,
			"provider":   provider,
			"stage":      stage,
			"elapsed_ms": elapsedMs,
		}, true)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         false,
			"to":         normTo,
			"provider":   provider,
			"elapsed_ms": elapsedMs,
			"stage":      stage,
			"error":      msg,
		})
		return
	}
	h.finishMailLog(r.Context(), logID, "sent")
	h.recordSendOK()
	h.auditOpDetail(uid, audit.ActionMailTest, "mail", map[string]any{
		"ok":         true,
		"provider":   provider,
		"elapsed_ms": elapsedMs,
	}, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"to":         normTo,
		"provider":   provider,
		"elapsed_ms": elapsedMs,
	})
}
