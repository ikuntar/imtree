// temp_forward.go:临时访客会话授权缓存、/proxy cookie 解析与按 share 关闭流。
//
// 访客不写 grants：临时 agent/cookie 只对应 temp_sessions/temp_shares；缓存负责
// /proxy 热路径 O(1) 判定，撤销通过 CloseByShare → InvalidateShare 同步失效。
package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"imtree/internal/store"
)

// TempForwardStore 临时转发只读面（生产=*store.DB；测试可注入桩）。
type TempForwardStore interface {
	TempSessionByTokenHash(ctx context.Context, tokenHash string, now int64) (store.TempAuthEntry, bool, error)
	TempSessionByAgentID(ctx context.Context, agentID string, now int64) (store.TempAuthEntry, bool, error)
	TempForwardGrantStillValid(ctx context.Context, grantID, issuer, serviceID string, now int64) (bool, error)
}

const (
	// maxTempCacheEntries 临时授权缓存条目上限(防无界增长)。
	maxTempCacheEntries = 4096
	// tempForwardRevalidateSecs 通过 forward grant 签发的临时分享缓存短 TTL 复验间隔(秒)。
	tempForwardRevalidateSecs int64 = 10
)

type tempCacheEntry struct {
	auth     store.TempAuthEntry
	key      string
	cachedAt int64
}

// TempForwardAuthorizer 进程内授权缓存（读多写少；撤销事件同步失效）。
type TempForwardAuthorizer struct {
	db  TempForwardStore
	now func() time.Time
	mu  sync.RWMutex
	m   map[string]tempCacheEntry
}

func NewTempForwardAuthorizer(db TempForwardStore) *TempForwardAuthorizer {
	return &TempForwardAuthorizer{db: db, now: time.Now, m: map[string]tempCacheEntry{}}
}

func (a *TempForwardAuthorizer) SetClock(f func() time.Time) {
	if f != nil {
		a.now = f
	}
}

func tokenHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func ownerBare(owner string) string {
	return strings.TrimPrefix(strings.TrimSpace(owner), "user:")
}

// lookupBrowser 返回有效浏览器临时会话；ownerFor 给出当前服务属主。
func (a *TempForwardAuthorizer) lookupBrowser(ctx context.Context, token, owner string, serviceID string) (store.TempAuthEntry, bool) {
	if a == nil || a.db == nil || token == "" {
		return store.TempAuthEntry{}, false
	}
	key := "b:" + tokenHash(token)
	if e, ok := a.get(key, owner, serviceID); ok {
		return e, true
	}
	now := a.now().Unix()
	e, found, err := a.db.TempSessionByTokenHash(ctx, tokenHash(token), now)
	if err != nil || !found {
		return store.TempAuthEntry{}, false
	}
	if !a.validateForward(ctx, e, owner, serviceID, now) {
		return store.TempAuthEntry{}, false
	}
	a.put(key, e)
	return e, true
}

// allowAgent 判定 App 临时 agent 主体是否能连服务；命中缓存不查 SQLite。
func (a *TempForwardAuthorizer) allowAgent(ctx context.Context, principal, serviceID, owner string) bool {
	if a == nil || a.db == nil || !strings.HasPrefix(principal, "agent:") {
		return false
	}
	agentID := strings.TrimPrefix(principal, "agent:")
	if agentID == "" {
		return false
	}
	key := "a:" + agentID
	if _, ok := a.get(key, owner, serviceID); ok {
		return true
	}
	now := a.now().Unix()
	e, found, err := a.db.TempSessionByAgentID(ctx, agentID, now)
	if err != nil || !found {
		return false
	}
	if !a.validateForward(ctx, e, owner, serviceID, now) {
		return false
	}
	a.put(key, e)
	return true
}

func (a *TempForwardAuthorizer) validateForward(ctx context.Context, e store.TempAuthEntry, owner, serviceID string, now int64) bool {
	if e.ServiceID != serviceID {
		return false
	}
	if e.SessionExpiresAt <= now || e.ShareExpiresAt <= now {
		return false
	}
	if e.ForwardGrantID == "" {
		return ownerBare(owner) == e.IssuerUserID
	}
	ok, err := a.db.TempForwardGrantStillValid(ctx, e.ForwardGrantID, e.IssuerUserID, e.ServiceID, now)
	return err == nil && ok
}

func (a *TempForwardAuthorizer) get(key, owner, serviceID string) (store.TempAuthEntry, bool) {
	now := a.now().Unix()
	a.mu.RLock()
	ce, ok := a.m[key]
	a.mu.RUnlock()
	if !ok {
		return store.TempAuthEntry{}, false
	}
	if ce.auth.SessionExpiresAt <= now || ce.auth.ShareExpiresAt <= now {
		a.mu.Lock()
		delete(a.m, key)
		a.mu.Unlock()
		return store.TempAuthEntry{}, false
	}
	// 通过 forward grant(含 conv: 群转发权)签发的临时分享按短 TTL 回源复验,
	// 确保退群/撤销即使绕过缓存钩子也能在几秒内生效。
	if ce.auth.ForwardGrantID != "" && now-ce.cachedAt > tempForwardRevalidateSecs {
		a.mu.Lock()
		delete(a.m, key)
		a.mu.Unlock()
		return store.TempAuthEntry{}, false
	}
	if ce.auth.ServiceID != serviceID || ownerBare(owner) != ce.auth.IssuerUserID &&
		!(ce.auth.ForwardGrantID != "" && ce.auth.ServiceOwnerUserID == ownerBare(owner)) {
		return store.TempAuthEntry{}, false
	}
	return ce.auth, true
}

func (a *TempForwardAuthorizer) put(key string, e store.TempAuthEntry) {
	now := a.now().Unix()
	a.mu.Lock()
	if len(a.m) >= maxTempCacheEntries {
		// 先清理过期项;若仍满则淘汰最老 cachedAt 的条目。
		var oldestKey string
		var oldestAt int64
		for k, ce := range a.m {
			if ce.auth.SessionExpiresAt <= now || ce.auth.ShareExpiresAt <= now {
				delete(a.m, k)
				continue
			}
			if oldestKey == "" || ce.cachedAt < oldestAt {
				oldestKey, oldestAt = k, ce.cachedAt
			}
		}
		if len(a.m) >= maxTempCacheEntries && oldestKey != "" {
			delete(a.m, oldestKey)
		}
	}
	a.m[key] = tempCacheEntry{auth: e, key: key, cachedAt: now}
	a.mu.Unlock()
}

// InvalidateIssuer 删除某签发者用户(剥离 user: 前缀)的全部缓存条目。
func (a *TempForwardAuthorizer) InvalidateIssuer(userID string) {
	if a == nil || userID == "" {
		return
	}
	bare := ownerBare(userID)
	a.mu.Lock()
	for k, e := range a.m {
		if e.auth.IssuerUserID == bare {
			delete(a.m, k)
		}
	}
	a.mu.Unlock()
}

// InvalidateShare 删除某 share 的全部缓存（撤销/过期/关闭流时调用）。
func (a *TempForwardAuthorizer) InvalidateShare(shareID string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	for k, e := range a.m {
		if e.auth.ShareID == shareID {
			delete(a.m, k)
		}
	}
	a.mu.Unlock()
}

// InvalidateGrant 删除引用某 forward grant 的全部缓存。
func (a *TempForwardAuthorizer) InvalidateGrant(grantID string) {
	if a == nil {
		return
	}
	a.mu.Lock()
	for k, e := range a.m {
		if e.auth.ForwardGrantID == grantID {
			delete(a.m, k)
		}
	}
	a.mu.Unlock()
}

// shareForAgent 取已缓存临时 agent 对应的 share_id（只读缓存，不再查库）。
func (a *TempForwardAuthorizer) shareForAgent(principal, serviceID string) string {
	if a == nil || !strings.HasPrefix(principal, "agent:") {
		return ""
	}
	key := "a:" + strings.TrimPrefix(principal, "agent:")
	a.mu.RLock()
	e, ok := a.m[key]
	a.mu.RUnlock()
	if !ok || e.auth.ServiceID != serviceID {
		return ""
	}
	return e.auth.ShareID
}

// SetTempShares 注入临时转发持久面（启动装配期调用；nil=不启用临时转发）。
func (s *Server) SetTempShares(db TempForwardStore) {
	if db == nil {
		s.temp = nil
		return
	}
	s.temp = NewTempForwardAuthorizer(db)
}

func (s *Server) tempOwner(serviceID string) (string, bool) {
	if s == nil || s.services == nil {
		return "", false
	}
	ent, ok := s.services.Lookup(serviceID)
	if !ok || ent == nil {
		return "", false
	}
	return ownerBare(ent.Owner), true
}

// LookupBrowserSession 供 HTTPProxy cookie 分支使用。
func (s *Server) LookupBrowserSession(ctx context.Context, token, serviceID string) (store.TempAuthEntry, bool) {
	if s == nil || s.temp == nil {
		return store.TempAuthEntry{}, false
	}
	owner, ok := s.tempOwner(serviceID)
	if !ok {
		return store.TempAuthEntry{}, false
	}
	return s.temp.lookupBrowser(ctx, token, owner, serviceID)
}

// CloseByShare 关闭某 share 的全部活跃流并清缓存（adminapi/撤销钩子调用）。
func (s *Server) tempShareFor(principal, serviceID string) string {
	if s == nil || s.temp == nil {
		return ""
	}
	return s.temp.shareForAgent(principal, serviceID)
}

// closeByShare 关闭绑定到某临时 share 的客户端流与网关 HTTP 流；向对端发
// CLOSE（reason=temp share revoked）并释放并发槽。锁外投递 sink/释放槽。
func (r *streamRouter) closeByShare(shareID string) {
	if r == nil || shareID == "" {
		return
	}
	r.mu.Lock()
	var (
		released      []string
		releasedProxy []string
		internal      []sinkNote
	)
	for id, b := range r.byStream {
		if b.shareID != shareID {
			continue
		}
		provSID := b.provStreamID
		if provSID == "" {
			provSID = id
		}
		switch {
		case b.client == nil:
			if b.sink != nil {
				internal = append(internal, sinkNote{streamID: provSID, sink: b.sink})
			}
		default:
			b.client.Enqueue(closeFrameFor(b.streamID, ErrScopeDenied, "temp share revoked"))
			if b.provider.Send != nil {
				b.provider.Send(closeFrameFor(provSID, ErrScopeDenied, "temp share revoked"))
			}
			released = append(released, b.client.UserID())
		}
		if b.proxySlotOwner != "" {
			releasedProxy = append(releasedProxy, b.proxySlotOwner)
		}
		r.unbindLocked(id)
	}
	r.mu.Unlock()
	for _, n := range internal {
		n.sink(closeFrameFor(n.streamID, ErrScopeDenied, "temp share revoked"))
	}
	for _, po := range releasedProxy {
		r.releaseProxySlot(po)
	}
	for _, uid := range released {
		r.releaseSlot(uid)
	}
}

// CloseByShare 关闭某 share 的全部活跃流并清缓存（adminapi/撤销钩子调用）。
func (s *Server) CloseByShare(shareID string) {
	if s == nil || shareID == "" {
		return
	}
	if s.temp != nil {
		s.temp.InvalidateShare(shareID)
	}
	if s.streams != nil {
		s.streams.closeByShare(shareID)
	}
}

// tempCookiePrefix 每个 share 唯一 cookie 名前缀（防多 share/多服务 Cookie 碰撞）。
const tempCookiePrefix = "__Secure-imtree-temp-"

func tempCookieShareID(name string) (string, bool) {
	if !strings.HasPrefix(name, tempCookiePrefix) {
		return "", false
	}
	id := strings.TrimPrefix(name, tempCookiePrefix)
	if id == "" {
		return "", false
	}
	return id, true
}

var errTempNoCookie = errors.New("temp: no valid cookie")
