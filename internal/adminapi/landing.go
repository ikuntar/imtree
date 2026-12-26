// landing.go:临时转发落地页 GET /s（服务器地址形式 https://host/s#ticket）。
//
// ticket 只在 URL fragment 中（不进访问日志）；页面不自动检测 App，只给两个固定
// 按钮：「在 imtree 中打开」和（proto=http 时）「在浏览器打开」。
package adminapi

import (
	"net/http"
	"strings"
)

func (h *Handler) LandingPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
	_, _ = w.Write([]byte(landingHTML))
}

// QRLoginLandingPage 扫码临时登录落地页 GET /qr（#request_id 仅在 fragment）。
func (h *Handler) QRLoginLandingPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	_, _ = w.Write([]byte(qrLandingHTML))
}

// ProxyLandingPage 隔离代理域落地页 GET /s/proxy（从 #ticket 同源核销后跳转 /proxy/<service_id>/）。
func (h *Handler) ProxyLandingPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if ph := h.tempProxyHost(); ph != "" && !strings.EqualFold(r.Host, ph) {
		http.Error(w, http.StatusText(http.StatusMisdirectedRequest), http.StatusMisdirectedRequest)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
	_, _ = w.Write([]byte(proxyLandingHTML))
}

const landingHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>imtree 临时分享</title>
<style>
  :root { color-scheme: light dark; font-family: system-ui, -apple-system, sans-serif; }
  body { margin: 0; padding: 24px; max-width: 520px; margin-inline: auto; line-height: 1.6; }
  h1 { font-size: 20px; margin: 0 0 12px; }
  .card { border: 1px solid #8884; border-radius: 12px; padding: 16px; margin: 16px 0; }
  .muted { opacity: .72; font-size: 14px; }
  button { display: block; width: 100%; padding: 12px; margin: 10px 0; border: 1px solid #8886;
           border-radius: 10px; font-size: 16px; cursor: pointer; }
  button.primary { background: #2563eb; color: #fff; border-color: #2563eb; }
  button[hidden] { display: none; }
  .meta { font-size: 14px; opacity: .8; }
  .err { color: #b91c1c; }
</style>
</head>
<body>
<h1>imtree 临时分享</h1>
<div id="app"></div>
<div class="card">
  <div id="meta" class="meta">正在读取分享信息…</div>
  <button id="openApp" class="primary" hidden>在 imtree 中打开</button>
  <button id="openBrowser" hidden>在浏览器打开</button>
  <div id="hint" class="muted"></div>
  <div id="err" class="err" role="alert"></div>
</div>
<div class="muted">这是 imtree 的临时访问链接。ticket 只保存在地址栏 # 后，不会发送给日志；到期或撤销后自动失效。</div>
<script>
(function () {
  var ticket = decodeURIComponent(location.hash.slice(1) || '');
  var meta = document.getElementById('meta');
  var openApp = document.getElementById('openApp');
  var openBrowser = document.getElementById('openBrowser');
  var hint = document.getElementById('hint');
  var err = document.getElementById('err');
  function fail(msg) { meta.textContent = '分享不可用'; err.textContent = msg; }
  if (!ticket) { fail('地址缺少 ticket。'); return; }
  function post(path, body) {
    return fetch(path, {method: 'POST', credentials: 'same-origin',
      headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)})
      .then(function (r) { return r.json().then(function (j) {
        if (!r.ok) { throw new Error((j.error && j.error.message) || '请求失败'); }
        return j;
      }); });
  }
  post('/v1/temp-shares/inspect', {ticket: ticket}).then(function (info) {
    var remain = Math.max(0, info.expires_at - Math.floor(Date.now() / 1000));
    meta.textContent = '服务：' + (info.service_name || info.service_id) +
      ' · 协议：' + info.proto + ' · 剩余约 ' + Math.ceil(remain / 60) + ' 分钟';
    if (info.app_ok) {
      openApp.hidden = false;
      openApp.onclick = function () {
        var link = 'imtree://share?server=' + encodeURIComponent(location.origin) +
          '&ticket=' + encodeURIComponent(ticket);
        location.href = link;
        hint.textContent = '如果 imtree 没有打开，请确认已安装 App。';
      };
    }
    if (info.browser_ok) {
      openBrowser.hidden = false;
      openBrowser.onclick = function () {
        if (info.proxy_origin && info.proxy_origin !== location.origin) {
          location.href = info.proxy_origin + '/s/proxy#' + encodeURIComponent(ticket);
          return;
        }
        openBrowser.disabled = true;
        post('/v1/temp-shares/redeem', {ticket: ticket, client: 'browser'}).then(function (res) {
          location.href = res.redirect;
        }).catch(function (e) { openBrowser.disabled = false; err.textContent = e.message; });
      };
    }
    if (!info.app_ok && !info.browser_ok) {
      hint.textContent = '当前分享没有可用入口。';
    }
  }).catch(function (e) { fail(e.message); });
})();
</script>
</body>
</html>
`

const qrLandingHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>imtree 扫码登录</title>
<style>
  :root { color-scheme: light dark; font-family: system-ui, -apple-system, sans-serif; }
  body { margin: 0; padding: 24px; max-width: 520px; margin-inline: auto; line-height: 1.6; }
  .card { border: 1px solid #8884; border-radius: 12px; padding: 16px; margin: 16px 0; }
  button { display: block; width: 100%; padding: 12px; margin: 10px 0; border-radius: 10px;
           border: 1px solid #2563eb; background: #2563eb; color: #fff; font-size: 16px; cursor: pointer; }
  .muted { opacity: .72; font-size: 14px; }
</style>
</head>
<body>
<h1>imtree 扫码登录</h1>
<div class="card">
  <p id="msg">请用已登录的 imtree 手机客户端扫描此二维码，或点下方按钮打开 App 确认登录。</p>
  <button id="openApp" hidden>在 imtree App 中确认登录</button>
</div>
<div class="muted">二维码只包含一次性请求 ID，不包含账号或登录凭证。</div>
<script>
(function () {
  var id = '';
  try { id = decodeURIComponent(location.hash.slice(1) || ''); } catch (e) { id = ''; }
  var btn = document.getElementById('openApp');
  var msg = document.getElementById('msg');
  if (!/^[0-9a-f]{32}$/.test(id)) { msg.textContent = '二维码链接无效或缺少请求 ID。'; return; }
  btn.hidden = false;
  btn.onclick = function () {
    location.href = 'imtree://qr?server=' + encodeURIComponent(location.origin) + '&id=' + encodeURIComponent(id);
  };
})();
</script>
</body>
</html>
`

const proxyLandingHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>imtree 临时代理</title>
<style>
  :root { color-scheme: light dark; font-family: system-ui, -apple-system, sans-serif; }
  body { margin: 0; padding: 24px; max-width: 520px; margin-inline: auto; line-height: 1.6; }
  .err { color: #b91c1c; }
</style>
</head>
<body>
<div id="msg">正在打开临时分享…</div>
<div id="err" class="err" role="alert"></div>
<script>
(function () {
  var ticket = decodeURIComponent(location.hash.slice(1) || '');
  var msg = document.getElementById('msg');
  var err = document.getElementById('err');
  function fail(m) { msg.textContent = '分享不可用'; err.textContent = m; }
  if (!ticket) { fail('地址缺少 ticket。'); return; }
  fetch('/v1/temp-shares/redeem', {
    method: 'POST', credentials: 'same-origin',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ticket: ticket, client: 'browser'})
  }).then(function (r) {
    return r.json().then(function (j) {
      if (!r.ok) { throw new Error((j.error && j.error.message) || '请求失败'); }
      location.replace(j.redirect);
    });
  }).catch(function (e) { fail(e.message); });
})();
</script>
</body>
</html>
`
