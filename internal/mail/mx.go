package mail

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
	"unicode"
)

// ErrDomainInvalid 表示收件邮箱域名格式非法或无 MX/A/AAAA 记录(含 RFC 7505 Null MX)。
var ErrDomainInvalid = errors.New("mail: 收件邮箱域名无效或未配置邮件服务器")

// DomainChecker 校验收件邮箱域名是否可收信(smtp 模式的 DNS MX 预检抽象)。
type DomainChecker interface {
	CheckDomain(ctx context.Context, domain string) error
}

const (
	defaultMXCheckTimeout = 2 * time.Second
	mxValidCacheTTL       = 5 * time.Minute
	mxInvalidCacheTTL     = 2 * time.Minute
	mxCacheMaxEntries     = 1024
)

type mxCacheEntry struct {
	valid     bool
	expiresAt time.Time
}

// DNSChecker 通过 MX + A/AAAA 回落校验域名可收信性,并带并发安全 TTL 缓存。
// 瞬时 DNS 错误不缓存,由调用方 fail-open。
type DNSChecker struct {
	LookupMX     func(ctx context.Context, domain string) ([]*net.MX, error)
	LookupIPAddr func(ctx context.Context, domain string) ([]net.IPAddr, error)
	Timeout      time.Duration
	Now          func() time.Time

	mu    sync.Mutex
	cache map[string]mxCacheEntry
}

func (c *DNSChecker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *DNSChecker) timeout() time.Duration {
	if c.Timeout <= 0 {
		return defaultMXCheckTimeout
	}
	return c.Timeout
}

func (c *DNSChecker) lookupMX() func(context.Context, string) ([]*net.MX, error) {
	if c.LookupMX != nil {
		return c.LookupMX
	}
	return net.DefaultResolver.LookupMX
}

func (c *DNSChecker) lookupIPAddr() func(context.Context, string) ([]net.IPAddr, error) {
	if c.LookupIPAddr != nil {
		return c.LookupIPAddr
	}
	return net.DefaultResolver.LookupIPAddr
}

func (c *DNSChecker) cacheGet(domain string, now time.Time) (valid, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		return false, false
	}
	entry, found := c.cache[domain]
	if !found {
		return false, false
	}
	if !now.Before(entry.expiresAt) {
		delete(c.cache, domain)
		return false, false
	}
	return entry.valid, true
}

func (c *DNSChecker) cachePut(domain string, valid bool, now time.Time) {
	ttl := mxInvalidCacheTTL
	if valid {
		ttl = mxValidCacheTTL
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = make(map[string]mxCacheEntry)
	}
	if _, exists := c.cache[domain]; !exists && len(c.cache) >= mxCacheMaxEntries {
		for k, e := range c.cache {
			if !now.Before(e.expiresAt) {
				delete(c.cache, k)
			}
		}
		if len(c.cache) >= mxCacheMaxEntries {
			c.cache = make(map[string]mxCacheEntry)
		}
	}
	c.cache[domain] = mxCacheEntry{valid: valid, expiresAt: now.Add(ttl)}
}

// CheckDomain 规范化域名并校验 MX;无 MX 时回落 A/AAAA。
// 形如 "." 的 Null MX(RFC 7505)视为不可收信。
func (c *DNSChecker) CheckDomain(ctx context.Context, domain string) error {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" || !strings.Contains(d, ".") {
		return ErrDomainInvalid
	}
	for _, r := range d {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return ErrDomainInvalid
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	now := c.now()
	if valid, ok := c.cacheGet(d, now); ok {
		if valid {
			return nil
		}
		return ErrDomainInvalid
	}

	qctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()

	mxs, mxErr := c.lookupMX()(qctx, d)
	if mxErr == nil && len(mxs) > 0 {
		hasHost := false
		for _, mx := range mxs {
			if mx == nil {
				continue
			}
			host := strings.TrimSpace(mx.Host)
			if host != "" && host != "." {
				hasHost = true
				break
			}
		}
		if !hasHost {
			c.cachePut(d, false, c.now())
			return ErrDomainInvalid
		}
		c.cachePut(d, true, c.now())
		return nil
	}
	if mxErr != nil {
		var dnsErr *net.DNSError
		if !(errors.As(mxErr, &dnsErr) && dnsErr.IsNotFound) {
			return mxErr
		}
	}

	ips, ipErr := c.lookupIPAddr()(qctx, d)
	if ipErr == nil {
		for _, ip := range ips {
			if ip.IP != nil && !ip.IP.IsUnspecified() {
				c.cachePut(d, true, c.now())
				return nil
			}
		}
		c.cachePut(d, false, c.now())
		return ErrDomainInvalid
	}
	var dnsErr *net.DNSError
	if errors.As(ipErr, &dnsErr) && dnsErr.IsNotFound {
		c.cachePut(d, false, c.now())
		return ErrDomainInvalid
	}
	return ipErr
}

// domainFromEmail 提取邮箱 @ 后的域名;无 @ 返回空串。
func domainFromEmail(email string) string {
	_, d, ok := strings.Cut(strings.TrimSpace(email), "@")
	if !ok {
		return ""
	}
	return d
}
