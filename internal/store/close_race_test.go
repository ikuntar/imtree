// close_race_test.go —— store 关停竞态回归:
// ①并发 InTx 与 Close 竞争不得 panic(send-on-closed-channel);
// ②Close 之后 InTx 一律返回 ErrQueueClosed;③Close 幂等。
package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"imtree/internal/config"
)

// openBareDB 建一个临时空库(不种子),供关停竞态用例自行控制 Close 时机。
func openBareDB(t *testing.T) *DB {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	abs, err := filepath.Abs(filepath.Join("..", "..", "db"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.SchemaDir = abs
	db, err := Open(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return db
}

// TestCloseNoPanicUnderLoad —— 16 个 goroutine 持续 InTx,主 goroutine 与之并发
// Close:旧实现 close(tasks)+阻塞发送在队满背压时会 panic(send on closed channel)。
// 修复后必须不 panic,且每个 goroutine 最终仅以 ErrQueueClosed 收尾。
func TestCloseNoPanicUnderLoad(t *testing.T) {
	db := openBareDB(t)

	const workers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for {
				err := db.InTx(context.Background(), func(tx *sql.Tx) error {
					_, e := tx.Exec(`SELECT 1`)
					return e
				})
				if err != nil {
					// 关停后只允许 ErrQueueClosed;其它错误(含 panic 前兆)即失败。
					if !errors.Is(err, ErrQueueClosed) {
						mu.Lock()
						t.Errorf("关停后 InTx 非预期错误: %v", err)
						mu.Unlock()
					}
					return
				}
			}
		}()
	}
	close(start)
	// 与提交竞争地关闭(可能命中队满背压,即旧实现的 panic 窗口)
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	wg.Wait()

	// 幂等:重复 Close 不 panic、结果一致(不重复 checkpoint/关连接)。
	if err := db.Close(); err != nil {
		t.Fatalf("重复 Close: %v", err)
	}
}

// TestInTxAfterCloseReturnsError —— Close 之后再 InTx 立即返回 ErrQueueClosed
// (含已取消 ctx 的情形:closed 快路径优先)。
func TestInTxAfterCloseReturnsError(t *testing.T) {
	db := openBareDB(t)
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	err := db.InTx(context.Background(), func(tx *sql.Tx) error { return nil })
	if !errors.Is(err, ErrQueueClosed) {
		t.Fatalf("关闭后 InTx 期望 ErrQueueClosed,实际 %v", err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	err = db.InTx(canceled, func(tx *sql.Tx) error { return nil })
	if !errors.Is(err, ErrQueueClosed) {
		t.Fatalf("关闭后 InTx(已取消 ctx)期望 ErrQueueClosed,实际 %v", err)
	}
}
