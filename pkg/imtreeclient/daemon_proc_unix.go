//go:build !windows

// daemon_proc_unix.go:父进程存活探测(unix/Android)。
//
// 用途:`imtree-cli daemon --parent-pid N` —— 宿主(App/桌面壳)进程被系统回收后,
// 子进程不能活成孤儿(会继续占着会话与映射端口,下次启动就撞「第二实例/顶号」)。
// 这里只做「存活探测」,不含任何平台特有的等待/通知机制。
package imtreeclient

import (
	"errors"
	"os"
	"syscall"
)

// parentWatchSupported 该平台是否支持父进程看门。
const parentWatchSupported = true

// parentAlive 判断 pid 是否仍存在:
//   - kill(pid, 0) 成功 → 存在;
//   - ESRCH → 已退出(僵尸父被 init 收养后这里为真,另有 Getppid 兜底);
//   - EPERM → 存在但无权限(仍算活)。
func parentAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	if err == nil {
		return true
	}
	if errors.Is(err, syscall.EPERM) {
		return true
	}
	if errors.Is(err, syscall.ESRCH) {
		return false
	}
	// 其他错误(极少见)按「活着」处理:宁可多跑一轮也不误杀引擎。
	_ = os.Getpid()
	return true
}
