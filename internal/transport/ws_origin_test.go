package transport

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// wsOriginReq 造一个带/不带 Origin 的升级请求。
func wsOriginReq(origin string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/ws", nil)
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Connection", "Upgrade")
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	return r
}

// 无 Origin(非浏览器客户端:clid/节点/脚本)→ 永远放行,与白名单配置无关。
func TestWSOriginEmptyAlwaysAllowed(t *testing.T) {
	for _, allowed := range [][]string{nil, {"https://app.example.com"}} {
		w := &WSServer{origins: allowed}
		if !w.originAllowed(wsOriginReq("")) {
			t.Fatalf("无 Origin 必须放行(白名单=%v)", allowed)
		}
	}
}

// 有 Origin 且未配置白名单 → 拒绝(安全默认,防跨站 WS 劫持)。
func TestWSOriginDefaultDeny(t *testing.T) {
	w := &WSServer{}
	if w.originAllowed(wsOriginReq("https://app.example.com")) {
		t.Fatal("未配置白名单时应拒绝带 Origin 的升级")
	}
}

// 配置精确命中 → 放行。
func TestWSOriginMatch(t *testing.T) {
	w := &WSServer{}
	w.SetOrigins([]string{"http://wails.localhost", "https://app.example.com"})
	if !w.originAllowed(wsOriginReq("https://app.example.com")) {
		t.Fatal("白名单命中应放行")
	}
	// 精确比较:大小写/结尾斜杠/端口差异都不算命中。
	if w.originAllowed(wsOriginReq("https://app.example.com:8443")) {
		t.Fatal("端口不同不应命中")
	}
	if w.originAllowed(wsOriginReq("https://APP.example.com")) {
		t.Fatal("大小写不同不应命中")
	}
}

// 配置 "*" → 全放。
func TestWSOriginStar(t *testing.T) {
	w := &WSServer{}
	w.SetOrigins([]string{"*"})
	if !w.originAllowed(wsOriginReq("https://anything.example")) {
		t.Fatal("* 应放行任意 Origin")
	}
}

// 配置不命中 → 拒绝。
func TestWSOriginMiss(t *testing.T) {
	w := &WSServer{}
	w.SetOrigins([]string{"https://app.example.com"})
	if w.originAllowed(wsOriginReq("https://evil.example.com")) {
		t.Fatal("白名单外 Origin 应拒绝")
	}
}

// NewWSServer 必须把判定接到 Upgrader.CheckOrigin 上(而不是恒 true),
// 且 SetOrigins 装配后生效。
func TestWSUpgraderCheckOriginWired(t *testing.T) {
	w := NewWSServer(nil)
	if w.upgrader.CheckOrigin == nil {
		t.Fatal("CheckOrigin 不应为 nil")
	}
	if w.upgrader.CheckOrigin(wsOriginReq("https://evil.example.com")) {
		t.Fatal("默认(未配置白名单)应拒绝带 Origin 的升级")
	}
	if !w.upgrader.CheckOrigin(wsOriginReq("")) {
		t.Fatal("无 Origin 应放行")
	}
	w.SetOrigins([]string{"https://app.example.com"})
	if !w.upgrader.CheckOrigin(wsOriginReq("https://app.example.com")) {
		t.Fatal("配置命中后 Upgrader 应放行")
	}
}

func TestWSOriginSameOriginAndPublicURL(t *testing.T) {
	w := &WSServer{}
	req := httptest.NewRequest(http.MethodGet, "https://self.example.com/ws", nil)
	req.Host = "self.example.com"
	req.TLS = &tls.ConnectionState{}
	req.Header.Set("Origin", "https://self.example.com")
	if !w.originAllowed(req) {
		t.Fatal("严格同源(https)应放行")
	}
	reqCross := httptest.NewRequest(http.MethodGet, "https://self.example.com/ws", nil)
	reqCross.Host = "self.example.com"
	reqCross.TLS = &tls.ConnectionState{}
	reqCross.Header.Set("Origin", "https://evil.example.com")
	if w.originAllowed(reqCross) {
		t.Fatal("跨站 Origin 应拒绝")
	}
	w.SetPublicURL("https://pub.example.com/sub")
	reqPub := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8443/ws", nil)
	reqPub.Host = "127.0.0.1:8443"
	reqPub.Header.Set("Origin", "https://pub.example.com")
	if !w.originAllowed(reqPub) {
		t.Fatal("匹配 public_url Origin 应放行")
	}
}
