// writer goroutine + 写队列:所有写事务经 InTx 提交,由唯一 writer goroutine
// 逐条 Begin→fn→Commit/Rollback(PARAMS Q8 单写串行化)。
// 串行化红利:conv.seq 事务内递增无竞态(PROTOCOL §4.1);回滚即 seq 回退,
// 「分配失败不消耗号」(§4.1「seq 从 1 起连续,不允许跳号」)。
package store

import (
	"context"
	"database/sql"
	"fmt"
)

// task 一次写事务的提交单元:闭包 + 完成回执。
type task struct {
	fn   func(tx *sql.Tx) error
	done chan error
}

// InTx 把 fn 排入写队列并同步等待其事务结果。
// ctx 取消只解除调用方等待;事务本身在 writer 侧不可中断(避免半途回滚放大窗口)。
func (d *DB) InTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	t := &task{fn: fn, done: make(chan error, 1)}
	select {
	case d.tasks <- t: // 队列满=背压,提交侧阻塞(Q8 写路径)
	case <-ctx.Done():
		return ctx.Err()
	case <-d.done: // 已关闭
		return fmt.Errorf("store: 写队列已关闭")
	}
	select {
	case err := <-t.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// writeLoop 唯一的 writer goroutine:串行消费写队列。
func (d *DB) writeLoop() {
	defer close(d.done)
	for t := range d.tasks {
		t.done <- d.runTx(t.fn)
	}
}

// runTx 在单写连接上开事务执行 fn;err→回滚(seq 等中间效果整体作废,§4.1)。
func (d *DB) runTx(fn func(tx *sql.Tx) error) error {
	tx, err := d.writer.Begin()
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit: %w", err)
	}
	return nil
}

// QueryRow 走读连接池(读写分离,Q8);只读事务不受写队列排队影响。
func (d *DB) QueryRow(ctx context.Context, query string, args ...any) *sql.Row {
	return d.reader.QueryRowContext(ctx, query, args...)
}

// Query 走读连接池。
func (d *DB) Query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return d.reader.QueryContext(ctx, query, args...)
}
