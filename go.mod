module imtree

go 1.26.0

// SQLite 驱动:cgo 实现,性能优先(技术裁决,见 AGENTS.md)
require github.com/mattn/go-sqlite3 v1.14.24

require (
	github.com/gorilla/websocket v1.5.3
	github.com/hashicorp/yamux v0.1.2
)

require golang.org/x/net v0.61.0
