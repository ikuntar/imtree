// push.go:离线唤醒推送订阅 API(/v1/push/*)。
// 所有订阅归属当前登录用户与设备，严禁回传 auth_secret / secret_token。
package adminapi

import (
	"context"
	"net/http"
	"strings"
	"time"

	"imtree/internal/config"
	"imtree/internal/push"
	"imtree/internal/ratelimit"
	"imtree/internal/store"
)

const maxPushSubscriptionsPerUser = 20

// PushDispatcher 推送调度器最小接口(*push.Dispatcher 天然满足)。
type PushDispatcher interface {
	PublicKeyBase64() string
	SendNow(ctx context.Context, sub store.PushSubscription, convID string) (int, error)
}

// PushStore 推送订阅存储最小接口(*store.DB 天然满足)。
type PushStore interface {
	UpsertPushSubscription(ctx context.Context, s store.PushSubscription) (string, error)
	CountUserPushSubscriptions(ctx context.Context, userID string) (int, error)
	ListUserPushSubscriptions(ctx context.Context, userID string) ([]store.PushSubscription, error)
	DeletePushSubscription(ctx context.Context, userID, id string) (bool, error)
	ActivePushSubscriptionCount(ctx context.Context) (int, error)
}

// pushLimitStore 可选面:把订阅数上限与 upsert 放进同一事务(测试 stub 可
// 不实现,回落 handler 侧预检)。
type pushLimitStore interface {
	UpsertPushSubscriptionWithLimit(ctx context.Context, s store.PushSubscription, limit int) (id string, limitHit bool, err error)
}

// WithPush 注入推送调度器与配置(disp 可为 nil 表示未启用)。
func WithPush(disp PushDispatcher, cfg config.Push) Option {
	return func(h *Handler) {
		h.pushEnabled = cfg.Enabled && disp != nil
		if h.pushEnabled {
			h.pushDisp = disp
		} else {
			h.pushDisp = nil
		}
		h.pushSSRF = push.SSRFOptions{
			Timeout:           time.Duration(max(1, cfg.TimeoutSeconds)) * time.Second,
			AllowedHosts:      cfg.AllowedHosts,
			AllowPrivateHosts: cfg.AllowPrivateWebhookHosts,
		}
	}
}

func (h *Handler) pushStore() (PushStore, bool) {
	if h.pushDB != nil {
		return h.pushDB, true
	}
	ps, ok := h.users.(PushStore)
	return ps, ok
}

func (h *Handler) handlePush(w http.ResponseWriter, r *http.Request, uid, deviceID, sub string) {
	switch {
	case sub == "vapid-key":
		h.pushVapidKey(w, r)
	case sub == "subscriptions":
		switch r.Method {
		case http.MethodGet:
			h.pushListSubscriptions(w, r, uid)
		case http.MethodPost:
			h.pushUpsertSubscription(w, r, uid, deviceID)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
				Error: newErr(ErrMethodNotAllowed, "method must be GET|POST, got %s", r.Method),
			})
		}
	case strings.HasPrefix(sub, "subscriptions/"):
		id := strings.TrimPrefix(sub, "subscriptions/")
		if !validID(id) || strings.Contains(id, "/") {
			writeErr(w, newErr(CodeBadRequest, "subscription id 非法"))
			return
		}
		h.pushDeleteSubscription(w, r, uid, id)
	case sub == "test":
		h.pushTest(w, r, uid, deviceID)
	default:
		writeJSON(w, http.StatusNotFound, errEnvelope{
			Error: newErr(CodeBadRequest, "unknown route %q", r.URL.Path),
		})
	}
}

func (h *Handler) pushVapidKey(w http.ResponseWriter, r *http.Request) {
	if !checkGET(w, r) {
		return
	}
	pub := ""
	if h.pushEnabled && h.pushDisp != nil {
		pub = h.pushDisp.PublicKeyBase64()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":    h.pushEnabled && h.pushDisp != nil,
		"public_key": pub,
	})
}

func (h *Handler) pushListSubscriptions(w http.ResponseWriter, r *http.Request, uid string) {
	ps, ok := h.pushStore()
	if !ok {
		writeErr(w, newErr(ErrInternal, "推送存储面未装配"))
		return
	}
	rows, err := ps.ListUserPushSubscriptions(r.Context(), uid)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "查询推送订阅失败: %v", err))
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, s := range rows {
		items = append(items, map[string]any{
			"id":         s.ID,
			"device_id":  s.DeviceID,
			"kind":       s.Kind,
			"endpoint":   s.Endpoint,
			"fail_count": s.FailCount,
			"disabled":   s.Disabled,
			"has_secret": s.SecretToken != "" || s.AuthSecret != "",
			"created_at": s.CreatedAt,
			"updated_at": s.UpdatedAt,
			"last_ok_at": s.LastOKAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"subscriptions": items})
}

func (h *Handler) pushUpsertSubscription(w http.ResponseWriter, r *http.Request, uid, deviceID string) {
	if !h.pushEnabled || h.pushDisp == nil {
		writeErr(w, newErr(CodeBadRequest, "服务端未启用离线推送"))
		return
	}
	ps, ok := h.pushStore()
	if !ok {
		writeErr(w, newErr(ErrInternal, "推送存储面未装配"))
		return
	}
	var req struct {
		Kind        string `json:"kind"`
		Endpoint    string `json:"endpoint"`
		P256DH      string `json:"p256dh"`
		AuthSecret  string `json:"auth_secret"`
		SecretToken string `json:"secret_token"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, newErr(CodeBadRequest, "无效 JSON: %v", err))
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != "webpush" && kind != "unifiedpush" && kind != "webhook" {
		writeErr(w, newErr(CodeBadRequest, "kind 仅支持 webpush/unifiedpush/webhook"))
		return
	}
	endpoint := strings.TrimSpace(req.Endpoint)
	if _, err := push.ValidateEndpoint(endpoint, h.pushSSRF); err != nil {
		writeErr(w, newErr(CodeBadRequest, "推送地址非法: %v", err))
		return
	}
	if kind == "webpush" && (strings.TrimSpace(req.P256DH) == "" || strings.TrimSpace(req.AuthSecret) == "") {
		writeErr(w, newErr(CodeBadRequest, "webpush 订阅必须提供 p256dh 与 auth_secret"))
		return
	}
	if len(endpoint) > 2048 || len(req.P256DH) > 512 || len(req.AuthSecret) > 256 || len(req.SecretToken) > 256 {
		writeErr(w, newErr(CodeBadRequest, "订阅参数超长"))
		return
	}
	id, err := newID()
	if err != nil {
		writeErr(w, newErr(ErrInternal, "生成订阅 ID: %v", err))
		return
	}
	now := h.now().Unix()
	sub := store.PushSubscription{
		ID:          id,
		UserID:      uid,
		DeviceID:    deviceID,
		Kind:        kind,
		Endpoint:    endpoint,
		P256DH:      strings.TrimSpace(req.P256DH),
		AuthSecret:  strings.TrimSpace(req.AuthSecret),
		SecretToken: strings.TrimSpace(req.SecretToken),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	var savedID string
	if ls, ok := ps.(pushLimitStore); ok {
		// C-04:上限检查与写入同一事务,并发请求无法突破 20 条上限。
		var limitHit bool
		savedID, limitHit, err = ls.UpsertPushSubscriptionWithLimit(r.Context(), sub, maxPushSubscriptionsPerUser)
		if err != nil {
			writeErr(w, newErr(ErrInternal, "保存推送订阅失败: %v", err))
			return
		}
		if limitHit {
			writeErr(w, newErr(CodeBadRequest, "推送订阅数已达上限(%d)，请先删除旧订阅", maxPushSubscriptionsPerUser))
			return
		}
	} else {
		cnt, cerr := ps.CountUserPushSubscriptions(r.Context(), uid)
		if cerr != nil {
			writeErr(w, newErr(ErrInternal, "统计推送订阅失败: %v", cerr))
			return
		}
		if cnt >= maxPushSubscriptionsPerUser {
			// 若是更新同一 endpoint 仍允许放行
			existing, _ := ps.ListUserPushSubscriptions(r.Context(), uid)
			found := false
			for _, s := range existing {
				if s.DeviceID == deviceID && s.Endpoint == endpoint {
					found = true
					break
				}
			}
			if !found {
				writeErr(w, newErr(CodeBadRequest, "推送订阅数已达上限(%d)，请先删除旧订阅", maxPushSubscriptionsPerUser))
				return
			}
		}
		savedID, err = ps.UpsertPushSubscription(r.Context(), sub)
		if err != nil {
			writeErr(w, newErr(ErrInternal, "保存推送订阅失败: %v", err))
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":        savedID,
		"device_id": deviceID,
		"kind":      kind,
		"endpoint":  endpoint,
	})
}

func (h *Handler) pushDeleteSubscription(w http.ResponseWriter, r *http.Request, uid, id string) {
	if r.Method != http.MethodDelete {
		writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
			Error: newErr(ErrMethodNotAllowed, "method must be DELETE, got %s", r.Method),
		})
		return
	}
	ps, ok := h.pushStore()
	if !ok {
		writeErr(w, newErr(ErrInternal, "推送存储面未装配"))
		return
	}
	deleted, err := ps.DeletePushSubscription(r.Context(), uid, id)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "删除推送订阅失败: %v", err))
		return
	}
	if !deleted {
		writeErr(w, newErr(ErrNotFound, "推送订阅不存在"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
}

func (h *Handler) pushTest(w http.ResponseWriter, r *http.Request, uid, deviceID string) {
	if !checkPOST(w, r) {
		return
	}
	if h.limiter != nil {
		if ok, afterMs := h.limiter.Allow(ratelimit.KindPushTest, "push-test:"+uid); !ok {
			writeErr(w, newErr(ErrRateLimited, "测试推送过于频繁,请稍后重试(%dms)", afterMs))
			return
		}
	}
	if !h.pushEnabled || h.pushDisp == nil {
		writeErr(w, newErr(CodeBadRequest, "服务端未启用离线推送"))
		return
	}
	ps, ok := h.pushStore()
	if !ok {
		writeErr(w, newErr(ErrInternal, "推送存储面未装配"))
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if e := decodeOptional(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	rows, err := ps.ListUserPushSubscriptions(r.Context(), uid)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "查询推送订阅失败: %v", err))
		return
	}
	var target *store.PushSubscription
	for i := range rows {
		if req.ID != "" && rows[i].ID == req.ID {
			target = &rows[i]
			break
		}
		if req.ID == "" && rows[i].DeviceID == deviceID && !rows[i].Disabled {
			target = &rows[i]
			break
		}
	}
	if target == nil && req.ID == "" && len(rows) > 0 {
		target = &rows[0]
	}
	if target == nil {
		writeErr(w, newErr(ErrNotFound, "没有可测试的推送订阅"))
		return
	}
	status, sendErr := h.pushDisp.SendNow(r.Context(), *target, "")
	if sendErr != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "status": status, "error": sendErr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": status >= 200 && status < 300, "status": status})
}
