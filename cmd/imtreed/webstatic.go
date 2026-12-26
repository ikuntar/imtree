// webstatic.go:可选 SPA 静态前端产物托管(仅挂主 mux,绝不挂 proxyMux)。
package main

import (
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const webCSP = "default-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'"

func isReservedWebPrefix(p string) bool {
	return p == "/ws" || strings.HasPrefix(p, "/ws/") ||
		p == "/healthz" || strings.HasPrefix(p, "/healthz/") ||
		p == "/s" || strings.HasPrefix(p, "/s/") ||
		p == "/qr" || strings.HasPrefix(p, "/qr/") ||
		strings.HasPrefix(p, "/v1/") ||
		strings.HasPrefix(p, "/files/") ||
		strings.HasPrefix(p, "/proxy/")
}

func setWebSecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", webCSP)
}

func newWebStaticHandler(webDir string) http.Handler {
	absRoot, _ := filepath.Abs(webDir)
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved // 根目录自身若为符号链接,以真实路径为界
	}
	indexPath := filepath.Join(absRoot, "index.html")
	sep := string(filepath.Separator)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		if isReservedWebPrefix(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		cleaned := path.Clean("/" + r.URL.Path)
		setWebSecurityHeaders(w)
		rel := strings.TrimPrefix(cleaned, "/")
		if rel != "" {
			// 拒绝点文件/点目录(如 /.git/config、/.env)。
			for _, seg := range strings.Split(rel, "/") {
				if seg != "" && strings.HasPrefix(seg, ".") {
					http.NotFound(w, r)
					return
				}
			}
			full := filepath.Join(absRoot, filepath.FromSlash(rel))
			if strings.HasPrefix(full, absRoot+sep) {
				// 符号链接必须仍落在 web 根内(EvalSymlinks 解析后复核)。
				if real, err := filepath.EvalSymlinks(full); err == nil &&
					(real == absRoot || strings.HasPrefix(real, absRoot+sep)) {
					if info, err := os.Stat(real); err == nil && !info.IsDir() {
						if strings.HasPrefix(cleaned, "/assets/") {
							w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
						} else if cleaned == "/sw.js" || cleaned == "/manifest.webmanifest" || cleaned == "/index.html" {
							w.Header().Set("Cache-Control", "no-cache")
						}
						http.ServeFile(w, r, real)
						return
					}
				}
			}
		}
		// 缺失的 /assets/* 必须 404,不能回落 index.html 200(会把资源缺失伪装成
		// 正常页面并被浏览器按 nosniff 拒绝执行,F-05)。
		if strings.HasPrefix(cleaned, "/assets/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, indexPath)
	})
}
