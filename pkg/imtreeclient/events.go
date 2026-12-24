// events.go:引擎结构化事件面(Event + OnEvent)。
//
// 引擎不再只往 stdout 喷人读文本:所有对宿主的可观测点都收敛成一条 Event,
// 由宿主(桌面壳/Android/CLI)自己格式化。Client.OnEvent == nil 时,emit 退回旧的
// 人读 stdout 打印,既有 CLI 输出与测试断言不变(向后兼容)。
//
// 事件流(正常会话):state/connecting → state/online → services → mapping*
//   - 断开:state/offline(带断开原因),退避重连后再 connecting;
//   - AUTH 被拒:state/auth_failed(Reason=错误码),会话终止;
//   - 直传:direct(命中 LocalAddr=对端,降级 Reason=原因);
//   - 不可恢复:error(开流失败/超时、refresh 持久化失败等)。
package imtreeclient

import (
	"fmt"
	"time"

	"imtree/internal/frame"
)

// Event.Kind 取值(宿主观测面五类)。
const (
	KindState    = "state"     // 会话状态迁移(State 字段有效)
	KindServices = "services"  // 服务发现整表(ServiceIDs 有效)
	KindMapping  = "mapping"   // 某映射本地监听就绪(LocalAddr=实际地址)
	KindDirect   = "direct"    // 直传命中/降级(Reason 空=命中)
	KindLanRelay = "lan_relay" // LAN 节点转发命中/失败回落(LocalAddr=节点入口,Reason=失败原因)
	KindError    = "error"     // 不可恢复错误或持久化失败(Reason=错误文本)
)

// Event.State 取值(仅 Kind=KindState 时有意义)。
const (
	StateConnecting = "connecting"  // 发起云端会话前
	StateOnline     = "online"      // AUTH_OK(登录成功)
	StateOffline    = "offline"     // 会话断开/重连退避前(Reason=断开原因)
	StateAuthFailed = "auth_failed" // AUTH 被拒(Reason=错误码/错误文本)
)

// Event 引擎事件(Kind 决定哪些字段有效)。
//
// 字段名是宿主契约,不得改名;宿主按 Kind 取用对应字段:
//
//	state    → State(+ Reason: offline 的断开原因 / auth_failed 的错误码)
//	services → ServiceIDs(整表全部可用服务 id)
//	mapping  → ServiceID + LocalAddr(实际监听地址;端口 0 时是分配到的真实端口)
//	direct   → ServiceID + LocalAddr(命中时直连对端)+ Reason(降级原因)
//	lan_relay→ ServiceID + LocalAddr(命中时节点入口地址)+ Reason(失败回落原因)
//	error    → Reason(错误文本;可能带 ServiceID)
type Event struct {
	Kind       string   // state | services | mapping | direct | lan_relay | error
	State      string   // Kind=state:connecting|online|offline|auth_failed
	ServiceID  string   // services/mapping/direct/lan_relay 时的服务 id
	LocalAddr  string   // mapping:本地监听地址(含实际端口);direct 命中:直连对端地址;lan_relay 命中:节点入口地址
	ServiceIDs []string // Kind=services:整表(全部可用服务 id)
	Reason     string   // direct/lan_relay 失败回落原因 / auth_failed 的错误码 / error 文本
	TS         int64    // unix 毫秒(emit 自动填)

	// detail 仅供引擎无回调兼容分支还原人读细节(登录成功的 user/到期、服务表
	// 明细行);宿主不可见、可忽略。事件契约只认上面的导出字段。
	detail string
}

// emit 投递一条结构化事件:自动填 TS(unix 毫秒)。
//
//   - OnEvent != nil:同上下文同步调用(不另起 goroutine)。**回调必须快速返回**,
//     慢回调会阻塞会话帧循环/映射 accept 循环;回调可能被多个 goroutine 并发调用
//     (直传降级发生在每连接 goroutine),须自行保证并发安全;
//     回调 panic 被 recover 捕获(只记日志),不影响引擎后续流程。
//   - OnEvent == nil:退回旧的人读 stdout 打印(clid_test 断言的文本保持不变)。
//
// emit 不另起 goroutine、不改变 Run/sessionOnce/auth 的控制流。
func (c *Client) emit(ev Event) {
	if ev.TS == 0 {
		ev.TS = time.Now().UnixMilli()
	}
	if c.OnEvent != nil {
		// recover:宿主回调 panic 绝不能弄死引擎(会话/映射继续跑)。
		defer func() {
			if r := recover(); r != nil {
				c.logger().Warn("clid: OnEvent 回调 panic 已忽略",
					"kind", ev.Kind, "state", ev.State, "service", ev.ServiceID, "panic", r)
			}
		}()
		c.OnEvent(ev)
		return
	}
	c.printEvent(ev)
}

// printEvent 无回调时的兼容打印:文案沿用 E-4 之前的 fmt.Fprintf 输出。
func (c *Client) printEvent(ev Event) {
	switch ev.Kind {
	case KindState:
		// connecting/offline/auth_failed 原本只走 slog 日志,stdout 保持沉默。
		if ev.State == StateOnline {
			if ev.detail != "" {
				fmt.Fprintf(c.out(), "登录成功 %s\n", ev.detail)
				return
			}
			fmt.Fprintln(c.out(), "登录成功")
		}
	case KindServices:
		fmt.Fprintf(c.out(), "服务表(%d 条):\n", len(ev.ServiceIDs))
		fmt.Fprint(c.out(), ev.detail) // 每服务明细行(proto/lan/direct),明细不在事件契约内
	case KindMapping:
		fmt.Fprintf(c.out(), "映射 %s → %s\n", ev.ServiceID, ev.LocalAddr)
	case KindDirect:
		if ev.Reason == "" { // 命中:Reason 空
			fmt.Fprintf(c.out(), "直传 %s → %s\n", ev.ServiceID, ev.LocalAddr)
			return
		}
		fmt.Fprintf(c.out(), "回落 relay %s (%s): %s\n", ev.ServiceID, frame.ErrDirectFailed, ev.Reason)
	case KindLanRelay:
		if ev.Reason == "" { // 命中:Reason 空
			fmt.Fprintf(c.out(), "LAN 转发 %s → %s\n", ev.ServiceID, ev.LocalAddr)
			return
		}
		fmt.Fprintf(c.out(), "回落 relay %s (LAN 转发失败): %s\n", ev.ServiceID, ev.Reason)
	case KindError:
		if ev.Reason != "" {
			fmt.Fprintln(c.out(), ev.Reason)
		}
	}
}
