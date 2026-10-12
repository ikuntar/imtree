// SQLite 驱动注册(带 ConnectHook)。
// 背景(本地实证 2026-10-12):journal_size_limit 是**连接级** PRAGMA——第二条连接读回 -1,
// 且 mattn/go-sqlite3 不识别 _journal_size_limit DSN 参数(静默忽略)。故必须用
// ConnectHook 在每条物理连接建立时执行该 PRAGMA(PARAMS Q8:64MB)。
package store

import (
	"database/sql"
	"strconv"
	"sync"

	sqlite3 "github.com/mattn/go-sqlite3"
)

// driverName 自定义驱动名,内部包装 mattn(其余会话级 PRAGMA 仍走 DSN 参数)。
const driverName = "sqlite3_imtree"

var (
	hookOnce     sync.Once
	hookLimitMu  sync.Mutex
	hookJSizeLim int64 = 64 << 20 // 默认 64MiB(Q8);Open 按配置覆盖
)

// registerDriver 幂等注册;多次 Open(测试)安全。
func registerDriver() {
	hookOnce.Do(func() {
		sql.Register(driverName, &sqlite3.SQLiteDriver{
			ConnectHook: func(conn *sqlite3.SQLiteConn) error {
				hookLimitMu.Lock()
				n := hookJSizeLim
				hookLimitMu.Unlock()
				// PRAGMA 不接受绑定参数,数值由 strconv 生成(无注入面)
				_, err := conn.Exec("PRAGMA journal_size_limit = "+strconv.FormatInt(n, 10), nil)
				return err
			},
		})
	})
}

// setJournalSizeLimit 连接级 PRAGMA 的目标值,须在首个 sql.Open 前调用。
func setJournalSizeLimit(n int64) {
	hookLimitMu.Lock()
	hookJSizeLim = n
	hookLimitMu.Unlock()
}
