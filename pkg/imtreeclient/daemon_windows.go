//go:build windows

// daemon_windows.go:守护模式控制面在 Windows 上的本地监听 —— 命名管道。
//
// 现状(已于本轮替换掉旧的「TCP 回环 + 会合文件」退化方案):
//   - 不带 "tcp:" 前缀的 sockPath → 命名管道 \\.\pipe\<name>,ACL 只给当前用户
//     (实现与名字归一化见 pipe_windows.go),与 unix socket chmod 0600 同一语义;
//   - "tcp:127.0.0.1:port" 仍然可用,**但仅建议调试**:TCP 端口没有 ACL,任何本机
//     用户只要知道端口就能 map/unmap/stop。生产与多用户机器上一律用管道;
//   - 命名管道是内核对象,进程退出(含崩溃/被 SIGKILL 等价物强杀)后自动消失:
//     没有残留文件要清理,也不会出现「死 socket 挡住下次启动」。
//
// 与 unix 侧的差异(都是有意为之):
//   - 控制面地址不是文件系统路径,故 cleanupLocal 不删任何东西;
//   - 同名管道已被占用时,启动失败在 Run 里返回「已有引擎实例占用该管道」,而不是
//     unix 那种「dial 一下看是否还活着」的探测。
package imtreeclient

import "net"

// listenLocal 在 sockPath 上建命名管道监听(短名会自动补 \\.\pipe\ 前缀)。
func listenLocal(sockPath string) (net.Listener, error) {
	return listenPipe(sockPath)
}

// cleanupLocal 关监听。命名管道无文件可删 —— 与 unix 不同,这里没有残留清理。
func cleanupLocal(_ string, ln net.Listener) {
	_ = ln.Close()
}
