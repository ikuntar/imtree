//go:build !windows

package imtreeclient

// restrictFileACL 非 Windows 平台无需额外 ACL:FileStore.Save 已把挂载内容写成
// 0600、目录写成 0700,Unix 权限位即为访问控制的唯一来源(无继承 ACL 语义)。
// 保留同名入口让 Save 的平台分支收敛在一处。
func restrictFileACL(path string) error { return nil }
