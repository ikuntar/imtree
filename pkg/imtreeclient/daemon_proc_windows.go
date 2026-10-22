//go:build windows

// daemon_proc_windows.go:父进程看门在 Windows 上未实现。
//
// Windows 没有 `kill(pid,0)` 这种无副作用的存活探测;正确做法是
// OpenProcess(SYNCHRONIZE) + WaitForSingleObject,需要 x/sys/windows 的句柄
// 生命周期管理,而本仓库当前没有 Windows 真机验证手段。为避免「看起来支持、
// 实际静默不生效」,这里显式不支持:NewDaemon 见到 ParentPID>0 会直接报错。
package imtreeclient

// parentWatchSupported 该平台是否支持父进程看门。
const parentWatchSupported = false

// parentAlive Windows 上不会被调用(parentWatchSupported=false 时装配期拒绝)。
func parentAlive(pid int) bool { return true }
