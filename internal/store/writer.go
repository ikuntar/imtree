// writer goroutine + 写队列:所有写事务经 InTx 提交,由唯一 writer goroutine
// 逐条 Begin→fn→Commit/Rollback(PARAMS Q8 单写串行化)。
// 串行化红利:conv.seq 事务内递增无竞态(PROTOCOL §4.1);回滚即 seq 回退,
// 「分配失败不消耗号」(§4.1「seq 从 1 起连续,不允许跳号」)。
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ErrQueueClosed 在 store 已关停后仍提交写事务时返回(写队列已关闭)。
// 调用方可据此区分「关停拒绝」与「事务本身失败」。
var ErrQueueClosed = errors.New("store: 写队列已关闭")

// task 一次写事务的提交单元:闭包 + 完成回执。
type task struct {
	fn   func(tx *sql.Tx) error
	done chan error
}

// InTx 把 fn 排入写队列并同步等待其事务结果。
// ctx 取消只作用于「排队等待」阶段(队满背压或关停等待);入队成功后一律返回
// 事务结果,不再监听 ctx——避免审计 C3-11:ctx 恰在事务提交完成后才取消时,
// 调用方因 ctx.Err() 误判「未落盘」(事务实际已提交)。
func (d *DB) InTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if d.closed.Load() { // 快路径:已关停,直接拒绝(不再触碰通道)
		return ErrQueueClosed
	}
	t := &task{fn: fn, done: make(chan error, 1)}

	// 持 RLock 入队,与 Close 的 Lock 互斥:要么本次发送先完成(Close 等它),
	// 要么 Close 先置关闭标志(本次发送被复核拒绝)——从根上消除向已关闭通道
	// 发送(send on closed channel)的 panic 窗口。队满时本 RLock 会短暂持锁
	// 阻塞,但 writeLoop 持续排空队列 ⇒ 发送必然返回,不会与 Close 死锁。
	d.sendMu.RLock()
	if d.closed.Load() { // 复核:防 RLock 获取前的关闭竞争
		d.sendMu.RUnlock()
		return ErrQueueClosed
	}
	select {
	case d.tasks <- t: // 队列满=背压,提交侧阻塞(Q8 写路径)
		d.sendMu.RUnlock()
	case <-d.done: // 防御性:writeLoop 已退出(正常由 closed 复核拦截)
		d.sendMu.RUnlock()
		return ErrQueueClosed
	case <-ctx.Done(): // ctx 只解除排队等待;此时尚未入队,可安全放弃
		d.sendMu.RUnlock()
		return ctx.Err()
	}
	// 入队成功:提交后一律返回事务结果,提交后不再看 ctx.Done()(审计 C3-11)。
	return <-t.done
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
