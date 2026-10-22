module imtree

go 1.26.0

// SQLite 驱动:cgo 实现,性能优先(技术裁决,见 AGENTS.md)
require github.com/mattn/go-sqlite3 v1.14.24

require (
	// Windows 控制面用命名管道(go-winio,纯 Go 无 cgo)。只在 //go:build windows
	// 文件里 import,Linux 构建不链接它;go.sum 需 `go mod tidy` 补齐。
	github.com/Microsoft/go-winio v0.6.2
	github.com/gorilla/websocket v1.5.3
	github.com/hashicorp/yamux v0.1.2
)

require golang.org/x/net v0.61.0

require (
	golang.org/x/crypto v0.58.0
	golang.org/x/sys v0.49.0 // indirect
)
