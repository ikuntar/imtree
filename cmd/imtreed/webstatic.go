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
	return p == "/ws" ||
		p == "/healthz" ||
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
	indexPath := filepath.Join(absRoot, "index.html")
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
		if strings.Contains(cleaned, "..") {
			http.NotFound(w, r)
			return
		}
		setWebSecurityHeaders(w)
		rel := strings.TrimPrefix(cleaned, "/")
		if rel != "" {
			full := filepath.Join(absRoot, filepath.FromSlash(rel))
			if strings.HasPrefix(full, absRoot+string(filepath.Separator)) {
				if info, err := os.Stat(full); err == nil && !info.IsDir() {
					if strings.HasPrefix(cleaned, "/assets/") {
						w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
					} else if cleaned == "/sw.js" || cleaned == "/manifest.webmanifest" || cleaned == "/index.html" {
						w.Header().Set("Cache-Control", "no-cache")
					}
					http.ServeFile(w, r, full)
					return
				}
			}
		}
		w.Header().Set("Cache-Control", "no-cache")
		http.ServeFile(w, r, indexPath)
	})
}
