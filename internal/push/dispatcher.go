// dispatcher.go:零成本 wake-only 离线推送调度器。
// 特点:
//   - 非阻塞有界队列,永不拖慢handleMsg;
//   - 按 (user_id, conv_id) 在 coalesce 窗口内(默认 5s)合并抖动;
//   - 载荷严格为 {"type":"wake","conv_id":"...","unread":N,"mention":bool},永不包含正文/附件名;
//   - 支持 webpush / unifiedpush / webhook 三种适配器;
//   - 404/410 立即删订阅;其余错误累增 fail_count,达 maxFails 自动禁用。
package push

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

	"imtree/internal/store"
)

// SubStore 是 Dispatcher 依赖的订阅存储最小接口(*store.DB 天然满足)。
type SubStore interface {
	ListActivePushSubscriptions(ctx context.Context, userID string) ([]store.PushSubscription, error)
	DeletePushSubscriptionByID(ctx context.Context, id string) error
	MarkPushSuccess(ctx context.Context, id string, now int64) error
	MarkPushFailure(ctx context.Context, id string, now int64, maxFails int) (bool, error)
}

// WakeEvent 一次待合并的唤醒事件(严禁含正文/发送者/文件名)。
type WakeEvent struct {
	UserID  string
	ConvID  string
	Unread  int
	Mention bool
}

// WakePayload 实际发往推送通道的唯一载荷结构。
type WakePayload struct {
	Type    string `json:"type"`
	ConvID  string `json:"conv_id"`
	Unread  int    `json:"unread"`
	Mention bool   `json:"mention"`
}

// Config 调度器参数。
type Config struct {
	Coalesce time.Duration
	MaxFails int
	SSRF     SSRFOptions
	Workers  int
}

type coalesceKey struct {
	userID string
	convID string
}

type coalesceEntry struct {
	ev    WakeEvent
	timer *time.Timer
}

// Dispatcher 异步唤醒推送调度器。
type Dispatcher struct {
	store  SubStore
	vapid  *VAPIDKeys
	client *http.Client
	cfg    Config
	now    func() time.Time

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	pending map[coalesceKey]*coalesceEntry
	closed  bool

	queue chan WakeEvent
	wg    sync.WaitGroup
}

// NewDispatcher 创建并启动异步推送调度器。
func NewDispatcher(st SubStore, vapid *VAPIDKeys, cfg Config) *Dispatcher {
	if cfg.Coalesce <= 0 {
		cfg.Coalesce = 5 * time.Second
	}
	if cfg.MaxFails <= 0 {
		cfg.MaxFails = 10
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Dispatcher{
		store:   st,
		vapid:   vapid,
		client:  NewSafeHTTPClient(cfg.SSRF),
		cfg:     cfg,
		now:     time.Now,
		ctx:     ctx,
		cancel:  cancel,
		pending: make(map[coalesceKey]*coalesceEntry),
		queue:   make(chan WakeEvent, 512),
	}
	for i := 0; i < cfg.Workers; i++ {
		d.wg.Add(1)
		go d.worker()
	}
	return d
}

// PublicKeyBase64 暴露 VAPID 公钥给客户端订阅。
func (d *Dispatcher) PublicKeyBase64() string {
	if d == nil || d.vapid == nil {
		return ""
	}
	return d.vapid.PublicKeyBase64()
}

// NotifyWake 实现 api.PushNotifier:非阻塞入合并窗口。
func (d *Dispatcher) NotifyWake(userID, convID string, unread int, mention bool) {
	if d == nil || userID == "" {
		return
	}
	d.Enqueue(WakeEvent{UserID: userID, ConvID: convID, Unread: unread, Mention: mention})
}

// Enqueue 将唤醒事件投入 per-(user_id, conv_id) 合并窗口。
func (d *Dispatcher) Enqueue(ev WakeEvent) {
	if d == nil || ev.UserID == "" {
		return
	}
	key := coalesceKey{userID: ev.UserID, convID: ev.ConvID}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	if entry, ok := d.pending[key]; ok {
		entry.ev.Mention = entry.ev.Mention || ev.Mention
		if ev.Unread > entry.ev.Unread {
			entry.ev.Unread = ev.Unread
		}
		return
	}
	entry := &coalesceEntry{ev: ev}
	entry.timer = time.AfterFunc(d.cfg.Coalesce, func() {
		d.flushKey(key)
	})
	d.pending[key] = entry
}

func (d *Dispatcher) flushKey(key coalesceKey) {
	// 持锁完成「取条目 + 入队」:Close 在同一把锁内 close(queue),避免
	// 取锁后解锁发送与 close 交错导致 send on closed channel panic(C-01)。
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	entry, ok := d.pending[key]
	if ok {
		delete(d.pending, key)
	}
	if !ok {
		return
	}
	select {
	case d.queue <- entry.ev:
	default:
		// 队列满则丢弃唤醒 ping(零阻塞,不拖慢主业务)
	}
}

// SendNow 立即发送一条唤醒(仅用于 /v1/push/test)。
func (d *Dispatcher) SendNow(ctx context.Context, sub store.PushSubscription, convID string) (int, error) {
	payload, _ := json.Marshal(WakePayload{
		Type:    "wake",
		ConvID:  convID,
		Unread:  1,
		Mention: false,
	})
	return d.deliverOne(ctx, sub, payload)
}

// Close 停止定时器并关闭队列:取消共享 ctx 让在途投递立刻中止,不排空队列
// (C-02:原先 close 后 worker 会逐条处理最多 512 条 ×15s,关停可挂起数十分钟)。
func (d *Dispatcher) Close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	for k, e := range d.pending {
		e.timer.Stop()
		delete(d.pending, k)
	}
	close(d.queue)
	d.mu.Unlock()
	d.cancel()
	d.wg.Wait()
}

func (d *Dispatcher) worker() {
	defer d.wg.Done()
	for {
		// 关停后直接退出,不再消费队列中剩余事件。
		if d.ctx.Err() != nil {
			return
		}
		select {
		case <-d.ctx.Done():
			return
		case ev, ok := <-d.queue:
			if !ok {
				return
			}
			if d.ctx.Err() != nil {
				return
			}
			d.processEvent(ev)
		}
	}
}

func (d *Dispatcher) processEvent(ev WakeEvent) {
	lctx, lcancel := context.WithTimeout(d.ctx, 10*time.Second)
	subs, err := d.store.ListActivePushSubscriptions(lctx, ev.UserID)
	lcancel()
	if err != nil || len(subs) == 0 {
		return
	}
	payload, _ := json.Marshal(WakePayload{
		Type:    "wake",
		ConvID:  ev.ConvID,
		Unread:  ev.Unread,
		Mention: ev.Mention,
	})
	// C-03:每条订阅独立 15s ctx + 有界并发,慢端点不再耗尽同事件其他订阅的
	// 预算,也不会把健康订阅连带计失败/禁用。
	const maxParallelSubs = 4
	sem := make(chan struct{}, maxParallelSubs)
	var wg sync.WaitGroup
	for _, sub := range subs {
		if d.ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(sub store.PushSubscription) {
			defer wg.Done()
			defer func() { <-sem }()
			d.deliverSub(sub, payload)
		}(sub)
	}
	wg.Wait()
}

func (d *Dispatcher) deliverSub(sub store.PushSubscription, payload []byte) {
	ctx, cancel := context.WithTimeout(d.ctx, 15*time.Second)
	defer cancel()
	status, err := d.deliverOne(ctx, sub, payload)
	if d.ctx.Err() != nil {
		return // 关停取消不算订阅失败
	}
	now := d.now().Unix()
	// 记账用独立短超时 ctx:即使当前请求 ctx 已超时也能落失败计数。
	mctx, mcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer mcancel()
	if err == nil && status >= 200 && status < 300 {
		_ = d.store.MarkPushSuccess(mctx, sub.ID, now)
		return
	}
	if status == http.StatusNotFound || status == http.StatusGone {
		_ = d.store.DeletePushSubscriptionByID(mctx, sub.ID)
		return
	}
	dis, _ := d.store.MarkPushFailure(mctx, sub.ID, now, d.cfg.MaxFails)
	if dis {
		log.Printf("push: 订阅 %s 连续失败已达上限(%d)，已自动禁用", sub.ID, d.cfg.MaxFails)
	}
}

func (d *Dispatcher) deliverOne(ctx context.Context, sub store.PushSubscription, payload []byte) (int, error) {
	if _, err := ValidateEndpoint(sub.Endpoint, d.cfg.SSRF); err != nil {
		return 0, err
	}
	var body []byte
	var req *http.Request
	var err error

	switch sub.Kind {
	case "webpush":
		body, err = EncryptRFC8291(payload, sub.P256DH, sub.AuthSecret)
		if err != nil {
			return 0, err
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, sub.Endpoint, bytes.NewReader(body))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Content-Encoding", "aes128gcm")
		req.Header.Set("TTL", "300")
		req.Header.Set("Urgency", "high")
		if d.vapid != nil {
			authHdr, err := d.vapid.Authorization(sub.Endpoint, d.now())
			if err != nil {
				return 0, err
			}
			req.Header.Set("Authorization", authHdr)
		}
	case "unifiedpush":
		if sub.P256DH != "" && sub.AuthSecret != "" {
			body, err = EncryptRFC8291(payload, sub.P256DH, sub.AuthSecret)
			if err != nil {
				return 0, err
			}
			req, err = http.NewRequestWithContext(ctx, http.MethodPost, sub.Endpoint, bytes.NewReader(body))
			if err != nil {
				return 0, err
			}
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set("Content-Encoding", "aes128gcm")
			req.Header.Set("TTL", "300")
		} else {
			req, err = http.NewRequestWithContext(ctx, http.MethodPost, sub.Endpoint, bytes.NewReader(payload))
			if err != nil {
				return 0, err
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("TTL", "300")
		}
	default: // webhook
		req, err = http.NewRequestWithContext(ctx, http.MethodPost, sub.Endpoint, bytes.NewReader(payload))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Content-Type", "application/json")
		if sub.SecretToken != "" {
			req.Header.Set("X-Imtree-Token", sub.SecretToken)
			mac := hmac.New(sha256.New, []byte(sub.SecretToken))
			mac.Write(payload)
			req.Header.Set("X-Imtree-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}
