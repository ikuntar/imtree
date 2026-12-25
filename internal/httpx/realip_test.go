package httpx

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseTrustedProxies(t *testing.T) {
	tp, err := ParseTrustedProxies(nil)
	if err != nil || tp != nil {
		t.Fatalf("empty entries should return (nil, nil), got (%v, %v)", tp, err)
	}
	tp, err = ParseTrustedProxies([]string{"127.0.0.1", "10.0.0.0/8", "::1"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !tp.Contains("127.0.0.1:4321") || !tp.Contains("10.2.3.4") || !tp.Contains("[::1]:8080") {
		t.Fatal("expected trusted addresses to match")
	}
	if !tp.Contains("[::ffff:127.0.0.1]:9000") {
		t.Fatal("expected IPv4-mapped IPv6 loopback to match")
	}
	if tp.Contains("203.0.113.5:443") {
		t.Fatal("expected public IP not to match")
	}
	if _, err := ParseTrustedProxies([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected error for invalid IP")
	}
	if _, err := ParseTrustedProxies([]string{"10.0.0.0/99"}); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}

func TestClientIPAndTrustedScheme(t *testing.T) {
	tp, err := ParseTrustedProxies([]string{"127.0.0.1", "10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}

	// nil TrustedProxies ignores forwarding headers.
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = "127.0.0.1:5000"
	req.Header.Set("X-Forwarded-For", "198.51.100.9")
	req.Header.Set("X-Forwarded-Proto", "https")
	var nilTP *TrustedProxies
	if got := nilTP.ClientIP(req); got != "127.0.0.1" {
		t.Fatalf("nilTP ClientIP = %q, want 127.0.0.1", got)
	}
	if got := nilTP.TrustedScheme(req); got != "http" {
		t.Fatalf("nilTP TrustedScheme = %q, want http", got)
	}

	// Untrusted direct peer cannot spoof XFF/X-Real-IP/X-Forwarded-Proto.
	reqUntrusted := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqUntrusted.RemoteAddr = "203.0.113.7:1234"
	reqUntrusted.Header.Set("X-Forwarded-For", "198.51.100.1")
	reqUntrusted.Header.Set("X-Real-IP", "198.51.100.2")
	reqUntrusted.Header.Set("X-Forwarded-Proto", "https")
	if got := tp.ClientIP(reqUntrusted); got != "203.0.113.7" {
		t.Fatalf("untrusted ClientIP = %q, want 203.0.113.7", got)
	}
	if got := tp.TrustedScheme(reqUntrusted); got != "http" {
		t.Fatalf("untrusted TrustedScheme = %q, want http", got)
	}

	// Trusted multi-hop proxy: pick rightmost untrusted IP, ignoring spoofed left entry.
	reqMulti := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqMulti.RemoteAddr = "127.0.0.1:5555"
	reqMulti.Header.Add("X-Forwarded-For", "1.1.1.1, 198.51.100.42")
	reqMulti.Header.Add("X-Forwarded-For", "10.1.2.3")
	reqMulti.Header.Set("X-Forwarded-Proto", "https")
	if got := tp.ClientIP(reqMulti); got != "198.51.100.42" {
		t.Fatalf("multi-hop ClientIP = %q, want 198.51.100.42", got)
	}
	if got := tp.TrustedScheme(reqMulti); got != "https" {
		t.Fatalf("trusted TrustedScheme = %q, want https", got)
	}

	// Malformed rightmost untrusted token stops XFF walk and falls back to X-Real-IP.
	reqBad := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqBad.RemoteAddr = "127.0.0.1:5555"
	reqBad.Header.Set("X-Forwarded-For", "198.51.100.1, bad-ip, 10.0.0.2")
	reqBad.Header.Set("X-Real-IP", "198.51.100.88")
	if got := tp.ClientIP(reqBad); got != "198.51.100.88" {
		t.Fatalf("malformed XFF fallback ClientIP = %q, want 198.51.100.88", got)
	}

	// X-Real-IP fallback when no XFF.
	reqXRI := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqXRI.RemoteAddr = "127.0.0.1:5555"
	reqXRI.Header.Set("X-Real-IP", "198.51.100.77")
	if got := tp.ClientIP(reqXRI); got != "198.51.100.77" {
		t.Fatalf("X-Real-IP ClientIP = %q, want 198.51.100.77", got)
	}

	// Active TLS overrides X-Forwarded-Proto.
	reqTLS := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	reqTLS.RemoteAddr = "127.0.0.1:5555"
	reqTLS.TLS = &tls.ConnectionState{}
	reqTLS.Header.Set("X-Forwarded-Proto", "http")
	if got := tp.TrustedScheme(reqTLS); got != "https" {
		t.Fatalf("TLS TrustedScheme = %q, want https", got)
	}
}
