// core_auth.go:会话建立期的 AUTH 与 SVC_REG 交换(严格线性:一问一答)。
package noded

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"

	"imtree/internal/frame"
)

// ErrPermanentAuth 不可重试的认证/权限/证书类错误哨兵。
// Run 命中时停止退避重连并向调用方返回该 error(errors.Is 可判定);原错误文案保留为子串。
var ErrPermanentAuth = errors.New("noded: 不可重试的认证错误")

// permanentAuthCodes 云端 ERR 帧中不可重试的认证/权限错误码。
var permanentAuthCodes = map[string]struct{}{
	"ERR_SCOPE_DENIED":      {},
	"ERR_NOT_AUTHENTICATED": {},
	"ERR_ACCOUNT_DISABLED":  {},
	"ERR_AUTH_RATE_LIMITED": {},
}

// isPermanentAuthCode 判断云端错误码是否属于永久认证/权限错误。
func isPermanentAuthCode(code string) bool {
	_, ok := permanentAuthCodes[strings.TrimSpace(code)]
	return ok
}

// errCodeOf 从 ERR 帧提取 code(载荷非法/缺 code 返回空串)。
func errCodeOf(f *frame.Frame) string {
	if f == nil {
		return ""
	}
	var p frame.ErrPayload
	if err := f.DecodeJSON(&p); err != nil || p.Code == nil {
		return ""
	}
	return strings.TrimSpace(*p.Code)
}

// permanentAuthErr 构造 ERR 帧响应错误;命中永久码时包装 ErrPermanentAuth,
// 未命中保持原错误文案(prefix+detail 与旧实现一致以便调用方按子串匹配)。
func permanentAuthErr(f *frame.Frame, prefix, detail string) error {
	base := errors.New(prefix + detail)
	if isPermanentAuthCode(errCodeOf(f)) {
		return fmt.Errorf("%w: %w", ErrPermanentAuth, base)
	}
	return base
}

// auth 发 AUTH(method=node_cert)并等待 AUTH_OK。
// 节点身份=节点隧道 mTLS 客户端证书(PROTOCOL §3.3):CN=node_id,设备号=
// "node:<node_id>";不再使用用户账号/口令。资源属主经 SVC_REG.owner 上报。
func (n *NodeCore) auth(ctrl net.Conn, rid *ridRef) error {
	if err := frame.WriteFrame(ctrl, frame.MustJSONFrame(frame.TypeAuth, rid.rid(), n.buildAuthPayload())); err != nil {
		return fmt.Errorf("noded: 发 AUTH: %w", err)
	}
	f, err := frame.ReadFrame(ctrl)
	if err != nil {
		return fmt.Errorf("noded: 等 AUTH_OK: %w", err)
	}
	switch f.Type {
	case frame.TypeAuthOK:
		return nil
	case frame.TypeErr:
		return permanentAuthErr(f, "noded: AUTH 被拒: ", errDetail(f))
	default:
		return fmt.Errorf("noded: AUTH 应答帧型异常 0x%02X(断连重连)", f.Type)
	}
}

// buildAuthPayload 组装节点证书鉴权载荷(PROTOCOL §3.3):
// method=node_cert,device_id="node:<node_id>";证书在 TLS 握手层出示。
func (n *NodeCore) buildAuthPayload() frame.AuthPayload {
	ver := int(frame.Version)    // proto_version 必填 =1
	method := "node_cert"        // mTLS 客户端证书 CN=node_id
	device := "node:" + n.NodeID // 设备号 = 节点身份派生
	return frame.AuthPayload{
		ProtoVersion: &ver,
		Method:       &method,
		DeviceID:     &device,
	}
}

// svcBinds 解析「服务 → 绑定会话」表:SvcBinds(装配处从 config.node_service_binds
// 填入)优先;未填则读环境变量 IMTREE_SVC_BINDS(JSON 对象)。返回 nil=不绑任何
// 会话(SVC_REG 各条 bind_conv 空 → 帧里省略该字段 → 云端行为与 v1 一致)。
// 解析失败只记日志并按「不绑」处理:绑群是可选增强,坏配置不得拖住服务注册。
func (n *NodeCore) svcBinds() map[string]string {
	if len(n.SvcBinds) > 0 {
		return n.SvcBinds
	}
	raw := strings.TrimSpace(os.Getenv("IMTREE_SVC_BINDS"))
	if raw == "" {
		return nil
	}
	out := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		n.logger().Warn("noded: IMTREE_SVC_BINDS 解析失败,本轮按「不绑会话」处理", "err", err)
		return nil
	}
	return out
}

// svcReg 全量覆盖式服务注册(§6.1;幂等),等 ACK。
// service_id 形如 "node:<名字>"(配置键原样),Proto 固定 tcp(本地地址=TCP)。
func (n *NodeCore) svcReg(ctrl net.Conn, rid *ridRef) error {
	binds := n.svcBinds()
	ids := make([]string, 0, len(n.Services))
	for id := range n.Services {
		ids = append(ids, id)
	}
	sort.Strings(ids) // 确定性顺序(测试断言与排障友好)
	entries := make([]frame.SvcEntry, 0, len(ids))
	for _, id := range ids {
		// 局域网通告(§6.2 按服务 opt-in):Node 子键约定 id/online/lan;
		// 仅当 SVCLan[该服务] 非空才附带 lan 且 DirectHint=lan(客户端据此走直传候选),
		// 否则省略 lan 键、DirectHint=relay(永远走云端转发)。
		// LANAddr 为兼容保留字段,不再直接进 Node.lan(全局单地址无法表达按服务粒度)。
		node := map[string]any{"id": n.NodeID, "online": true}
		hint := "relay"
		if lan := n.SVCLan[id]; lan != "" {
			node["lan"] = lan
			hint = "lan"
		}
		// Proto 广告(可选 SvcProto;缺失=tcp):UDP 服务据此被客户端按 UDP 建流,
		// 节点侧转发路径由 STREAM_OPEN proto_hint 触发(见 core_bridge.go)。
		proto := "tcp"
		if pr := n.SvcProto[id]; pr != "" {
			proto = pr
		}
		// 绑群(v1.1 可选):SvcBinds 命中则带 bind_conv,空则字段被 omitempty 省略,
		// 帧字节与 v1 完全一致(旧云端不认该字段也能正常解析)。
		bind := strings.TrimSpace(binds[id])
		meta := n.SvcMeta[id]
		switch meta.DirectHint {
		case "relay":
			hint = "relay"
		case "lan":
			if _, hasLan := node["lan"]; hasLan {
				hint = "lan"
			}
		}
		entries = append(entries, frame.SvcEntry{
			ID: id, Name: meta.Name, Proto: proto, Node: node,
			RequiredScope: meta.RequiredScope, Access: meta.Access,
			DirectHint: hint, Desc: meta.Desc, BindConv: bind,
		})
	}
	nodeID := n.NodeID
	owner := strings.TrimSpace(n.Owner)
	// 只有 LAN 入口监听实际启用时才通告 relay 地址;避免半配置对外宣告死入口。
	lanRelayAdvertise := ""
	if strings.TrimSpace(n.LanRelayListen) != "" {
		lanRelayAdvertise = strings.TrimSpace(n.LanRelayAdvertise)
	}
	ridNow := rid.rid()
	if err := frame.WriteFrame(ctrl, frame.MustJSONFrame(frame.TypeSvcReg, ridNow,
		frame.SvcRegPayload{NodeID: &nodeID, Services: entries, Shares: n.SvcShares,
			Owner: owner, LanRelay: lanRelayAdvertise})); err != nil {
		return fmt.Errorf("noded: 发 SVC_REG: %w", err)
	}
	f, err := frame.ReadFrame(ctrl)
	if err != nil {
		return fmt.Errorf("noded: 等 SVC_REG ACK: %w", err)
	}
	switch f.Type {
	case frame.TypeAck:
		if f.RID != ridNow {
			return fmt.Errorf("noded: SVC_REG ACK rid 不符(期望 %d 实际 %d)", ridNow, f.RID)
		}
		return nil
	case frame.TypeErr:
		return permanentAuthErr(f, "noded: SVC_REG 被拒: ", errDetail(f))
	default:
		return fmt.Errorf("noded: SVC_REG 应答帧型异常 0x%02X(断连重连)", f.Type)
	}
}

// errDetail 从 ERR 帧提取可读信息;载荷非 JSON 时退化为原始字节(不断言,由调用方决定)。
func errDetail(f *frame.Frame) string {
	var p frame.ErrPayload
	if err := f.DecodeJSON(&p); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return "<ERR 载荷截断>"
		}
		return fmt.Sprintf("<ERR 载荷非法:%v>", err)
	}
	code := "?"
	if p.Code != nil {
		code = *p.Code
	}
	return fmt.Sprintf("%s %s", code, p.Message)
}
