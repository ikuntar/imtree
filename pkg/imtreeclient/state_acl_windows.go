//go:build windows

package imtreeclient

import (
	"fmt"
	"os/user"

	"golang.org/x/sys/windows"
)

// restrictFileACL 收紧 Windows 状态文件 DACL(M-7)。
//
// 状态文件含 refresh_token/access_token,仅当前用户、SYSTEM、Administrators
// 可完全控制(D:P 保护 DACL,阻断父目录继承):
//
//	D:P(A;;FA;;;<当前用户SID>)(A;;FA;;;SY)(A;;FA;;;BA)
//
// 先 StringToSid 校验 Uid 再由 SDDL 构造描述符:Uid 非合法 SID 时直接失败,
// 绝不让未经校验的字符串拼进 SDDL。任何一步失败都返回错误(fail closed)——调用
// 方(FileStore.Save)据此拒绝把含凭证的文件留在宽 ACL 上。
func restrictFileACL(path string) error {
	u, err := user.Current()
	if err != nil {
		return fmt.Errorf("取当前用户: %w", err)
	}
	if _, err := windows.StringToSid(u.Uid); err != nil {
		return fmt.Errorf("当前用户 UID 非合法 SID(%q): %w", u.Uid, err)
	}
	sddl := "D:P(A;;FA;;;" + u.Uid + ")(A;;FA;;;SY)(A;;FA;;;BA)"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("构造安全描述符: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("读取安全描述符 DACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("设置命名安全信息: %w", err)
	}
	return nil
}
