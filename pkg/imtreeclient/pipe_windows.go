//go:build windows

// pipe_windows.go:Windows 控制面的底座 —— 用 go-winio 的命名管道实现 net.Listener,
// 让 daemon.go 的 accept / 逐行协议逻辑与 unix 侧共用同一份代码。
//
// 为什么是命名管道而不是 TCP 回环:TCP 端口没有 ACL 语义(任何本机用户都能连,只有
// 「端口号没人知道」这种隐晦性),而管道 DACL 与 unix socket 的 0600 是同一类东西 ——
// 内核在 connect 时判权,「仅当前用户可连」是可强制的。go-winio 基于 IO completion
// port,纯 Go 无 cgo;它只在 //go:build windows 文件里 import,Linux 构建不拉这个包。
//
// 名字归一化(三种写法都收):
//
//	\\.\pipe\imtree-engine   完整管道名,原样使用
//	imtree-engine            短名 → \\.\pipe\imtree-engine
//	C:\...\imtree-engine-1.sock  兼容 CLI 旧默认值(文件路径):取 basename 去 .sock
//
// ACL 设计意图(实际可达性见交付报告):
//
//	D:P(A;;GA;;;<当前用户 SID>)(A;;GA;;;SY)(A;;GA;;;BA)
//
// P=protected(不继承父容器 ACE),GA=GENERIC_ALL。只有创建者本人、SYSTEM、
// Administrators 有 ACE;Everyone / Authenticated Users / Users 都没有。
// 与 unix 0600 等价性:unix 是「同 uid」,这里是「同 user SID」;同 SID 的进程本来
// 就能 kill 本进程、读状态文件,故不再叠应用层令牌(与 daemon.go 威胁边界一致)。
//
// 做不到的:
//   - 不校验对端进程身份(没有 GetNamedPipeClientProcessId→TokenUser 白名单),
//     同 SID 下任何进程都能连 —— 与 unix「同 uid 即可连」同等边界;
//   - 挡不住同 SID 者抢先占用同名管道(后果是 daemon 起不来,不是控制面泄露)。
//
// 生命周期:命名管道是内核对象,最后一个句柄关闭即消失,**没有** unix 那种残留
// socket 文件要清,cleanupLocal 只需 Close()。
package imtreeclient

import (
	"errors"
	"fmt"
	"net"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Microsoft/go-winio"
)

// pipePrefix 管道命名空间:Windows 上命名管道的唯一合法形态。
const pipePrefix = `\\.\pipe\`

// Win32 错误码(直接写字面量,避免为一个常量把 x/sys 提成直接依赖;值属稳定 ABI)。
const (
	errPipeBusy     = syscall.Errno(231) // ERROR_PIPE_BUSY:管道所有实例都被占用
	errAccessDenied = syscall.Errno(5)   // ERROR_ACCESS_DENIED
)

// pipePath 把 sockPath 归一化成 \\.\pipe\<name>。
func pipePath(sockPath string) (string, error) {
	p := strings.TrimSpace(sockPath)
	if p == "" {
		return "", errors.New("imtreeclient: daemon 管道名为空")
	}
	name := p
	if strings.HasPrefix(strings.ToLower(p), pipePrefix) {
		name = p[len(pipePrefix):]
	} else {
		// 短名与「文件路径」都归到 basename:CLI 默认值仍是 %TEMP%\imtree-engine-<pid>.sock,
		// 整串当管道名会带分隔符(非法),故取末段并去掉 .sock 尾巴。
		name = filepath.Base(p)
		if ext := filepath.Ext(name); strings.EqualFold(ext, ".sock") {
			name = strings.TrimSuffix(name, ext)
		}
	}
	if err := validatePipeName(name); err != nil {
		return "", fmt.Errorf("imtreeclient: daemon 管道名 %q 非法: %w", sockPath, err)
	}
	return pipePrefix + name, nil
}

// validatePipeName 拒掉空名与 Windows 文件名非法字符(管道名与文件名同规则,另禁分隔符)。
func validatePipeName(name string) error {
	if name == "" || name == "." || name == ".." {
		return errors.New("名称为空或为 . / ..")
	}
	if strings.ContainsAny(name, `\/:*?"<>|`) {
		return errors.New(`不能含 \ / : * ? " < > |`)
	}
	return nil
}

// pipeSDDL 生成「当前用户 + SYSTEM + Administrators」的 SDDL。
//
// Windows 上 os/user 把 User.Uid 填成字符串 SID(S-1-5-…),正好是 SDDL 需要的形式,
// 因此不碰令牌 API、不引 x/sys;拿不到 SID 就拒绝启动(fail closed,不落回 Everyone)。
func pipeSDDL() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", fmt.Errorf("取当前用户(需要其 SID 建管道 ACL): %w", err)
	}
	sid := strings.TrimSpace(u.Uid)
	if !strings.HasPrefix(sid, "S-1-") {
		return "", fmt.Errorf("当前用户标识 %q 不是 SID", u.Uid)
	}
	return "D:P(A;;GA;;;" + sid + ")(A;;GA;;;SY)(A;;GA;;;BA)", nil
}

// listenPipe 在归一化后的管道名上建监听,ACL 收敛到 owner-only。
func listenPipe(sockPath string) (net.Listener, error) {
	path, err := pipePath(sockPath)
	if err != nil {
		return nil, err
	}
	sd, err := pipeSDDL()
	if err != nil {
		return nil, fmt.Errorf("imtreeclient: daemon 管道 ACL: %w", err)
	}
	// 字节流模式(PipeConfig 其余字段留零值):协议按换行切分,消息模式会把一次
	// 写入当消息边界,与 bufio.Scanner 的语义打架。
	ln, err := winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: sd})
	if err != nil {
		return nil, pipeListenError(path, err)
	}
	return ln, nil
}

// pipeListenError 把「同名管道已存在」翻成人话。
//
// go-winio 建首个实例时带 FILE_FLAG_FIRST_PIPE_INSTANCE:同名管道已被别人占住时,
// CreateNamedPipeW 回的是 ERROR_ACCESS_DENIED(而不是直觉里的 ERROR_PIPE_BUSY);
// 老实现/实例全忙的路径回 ERROR_PIPE_BUSY。两者都按「已被占用」报,并保留 %w
// 让上游能用 errors.Is 判原始错误码。
func pipeListenError(path string, err error) error {
	if errors.Is(err, errPipeBusy) || errors.Is(err, errAccessDenied) {
		return fmt.Errorf("imtreeclient: 已有引擎实例占用该管道(或当前用户无权访问): %s: %w", path, err)
	}
	return fmt.Errorf("imtreeclient: daemon 监听命名管道 %s: %w", path, err)
}
