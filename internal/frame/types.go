// 各帧型载荷结构体,字段严格按 PROTOCOL §2.3 表(冻结版;JSON 字段名 snake_case,
// 指针=可省略字段,必填字段解码时校验)。序列化统一走 EncodeJSON:无 BOM UTF-8,
// Go 标准 json 不产 NaN/Infinity(§2.1 禁止,解码侧用 json.Decoder+UseNumber
// 之外的语法级校验兜底)。
package frame

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
)

// jsonNoEscape:v1 载荷无需 HTML 转义;setEscape(false) 保证同样本序列化字节全等
// (TV-11:三实现对同一样本字节全等——转义策略必须固定)。
func jsonNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil // Encoder 追加 \n,线上不带
}

// require 必填字段校验辅助(§2.3 标 * 的字段;缺失=JSON 帧非法)。
func requireField(frameType string, name string, ok bool) error {
	if !ok {
		return fmt.Errorf("%w: %s 缺必填字段 %s", ErrBadFrame, frameType, name)
	}
	return nil
}

// ---------------------------------------------------------------- AUTH(0x01)

// MaxDeviceIDLen device_id 字节长度上限(PROTOCOL §2.3)。
const MaxDeviceIDLen = 64

func validDeviceID(id string) bool {
	if id == "" || len(id) > MaxDeviceIDLen {
		return false
	}
	for _, r := range id {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// AuthPayload C→S 登录帧(§2.3;method 词表与凭证语义见 §3,帧层只搬运)。
type AuthPayload struct {
	ProtoVersion *int           `json:"proto_version"` // *必填 =1
	Method       *string        `json:"method"`        // *password|email_code|access_token|l1_token|agent_token|node_cert
	Username     string         `json:"username,omitempty"`
	Password     string         `json:"password,omitempty"`
	Identifier   string         `json:"identifier,omitempty"` // method=password 可选,优先于 username(用户名/user_id/邮箱)
	Email        string         `json:"email,omitempty"`      // method=email_code 必填
	Code         string         `json:"code,omitempty"`       // method=email_code 必填
	Token        string         `json:"token,omitempty"`
	DeviceID     *string        `json:"device_id"` // *
	Proof        *AuthProof     `json:"proof,omitempty"`
	ClientCaps   map[string]any `json:"client_caps,omitempty"` // v1 保留空对象
}

// AuthProof 首用绑定自证(DPoP 式,§3.2)。
type AuthProof struct {
	Pubkey string `json:"pubkey,omitempty"`
	Sig    string `json:"sig,omitempty"`
}

// Validate 必填齐全 + proto_version 兼容窗(v1 只收 1,§「版本化」)。
func (p *AuthPayload) Validate() error {
	if err := requireField("AUTH", "proto_version", p.ProtoVersion != nil); err != nil {
		return err
	}
	if err := requireField("AUTH", "method", p.Method != nil && *p.Method != ""); err != nil {
		return err
	}
	if err := requireField("AUTH", "device_id", p.DeviceID != nil && *p.DeviceID != ""); err != nil {
		return err
	}
	if !validDeviceID(*p.DeviceID) {
		return fmt.Errorf("%w: device_id 非法(须 1..%d 字符且不含空白/控制符)", ErrBadFrame, MaxDeviceIDLen)
	}
	if *p.ProtoVersion != int(Version) {
		return ErrVersionMismatch
	}
	return nil
}

// ------------------------------------------------------------- AUTH_OK(0x02)

// AuthOKPayload S→C,下发会话参数(§3.1;access/refresh 仅 method=password)。
type AuthOKPayload struct {
	SessionID         *string `json:"session_id"` // *
	UserID            *string `json:"user_id"`    // * user:<id>/agent:<id>
	AccessToken       string  `json:"access_token,omitempty"`
	RefreshToken      string  `json:"refresh_token,omitempty"`
	ExpiresAt         *string `json:"expires_at"` // * RFC3339 UTC
	ServerTime        *int64  `json:"server_time"`
	MaxFrameBytes     *int64  `json:"max_frame_bytes"`    // * 示意 16777216
	HeartbeatInterval *int    `json:"heartbeat_interval"` // * PING 间隔秒(实际值由服务端按配置下发,默认 15)
}

// Validate S→C 必填校验(§2.3 标 * 字段:session_id/user_id/expires_at/
// max_frame_bytes/heartbeat_interval;补全此前完全缺失的校验入口)。
func (p *AuthOKPayload) Validate() error {
	if err := requireField("AUTH_OK", "session_id", p.SessionID != nil && *p.SessionID != ""); err != nil {
		return err
	}
	if err := requireField("AUTH_OK", "user_id", p.UserID != nil && *p.UserID != ""); err != nil {
		return err
	}
	if err := requireField("AUTH_OK", "expires_at", p.ExpiresAt != nil && *p.ExpiresAt != ""); err != nil {
		return err
	}
	if err := requireField("AUTH_OK", "max_frame_bytes", p.MaxFrameBytes != nil); err != nil {
		return err
	}
	return requireField("AUTH_OK", "heartbeat_interval", p.HeartbeatInterval != nil)
}

// ------------------------------------------------------------------ ERR(0x03)

// ErrPayload 统一错误载荷(§2.3;码表与 retryable 见 §7)。
type ErrPayload struct {
	Code      *string `json:"code"` // * ERR_*
	Message   string  `json:"message,omitempty"`
	RIDRef    int64   `json:"rid_ref,omitempty"` // 回填出错请求的 rid
	Retryable bool    `json:"retryable"`         // 未列码一律 false(§7)
	AfterMs   int64   `json:"after_ms,omitempty"`
	// QueuePos 并发闸排队位置(字段只增;仅 ERR_QUEUE_FULL 有意义)=当前排队
	// 位置或该用户 in-flight 流数(PARAMS 并发闸:队列满即拒并回队列位置)。
	QueuePos int `json:"queue_pos,omitempty"`
}

// Validate ERR 帧必填校验(§2.3:code 标 * 必填;retryable 未列码默认 false)。
func (p *ErrPayload) Validate() error {
	return requireField("ERR", "code", p.Code != nil && *p.Code != "")
}

// NewErrFrame 构造 ERR 帧;rid 回填请求帧 rid(§2.1 应答匹配唯一依据)。
func NewErrFrame(code, message string, rid uint32, retryable bool, afterMs int64) *Frame {
	p := ErrPayload{Code: &code, Message: message, RIDRef: int64(rid), Retryable: retryable, AfterMs: afterMs}
	return MustJSONFrame(TypeErr, rid, p)
}

// ------------------------------------------------------------------ MSG(0x10)

// MsgPayload C↔S 同一帧型双向,字段子集不同(§2.3):
// 发送方向带 conv_id/client_msg_id/kind/body/head/ts_client,禁止携带 seq;
// 投递方向服务端补 seq/sender_id。
type MsgPayload struct {
	ConvID      *string        `json:"conv_id"`       // *
	ClientMsgID *string        `json:"client_msg_id"` // * UUID 幂等键(§4.2)
	Kind        *string        `json:"kind"`          // * text|image|file|audio|video|revoke(消息不可编辑)
	Body        string         `json:"body,omitempty"`
	Head        map[string]any `json:"head,omitempty"` // attachments/reply/mentions 预留键
	TsClient    int64          `json:"ts_client,omitempty"`
	// MsgTs 服务端消息时间(epoch 毫秒;仅 S→C)。PULL 补拉时客户端靠它渲染
	// 时间线 —— 没有它,重连后补到的消息全部没有时间(契约缺口,2026-10-29 补)。
	MsgTs    *int64  `json:"msg_ts,omitempty"`
	Seq      *uint64 `json:"seq,omitempty"`       // 仅 S→C;客户端发送必须省略
	SenderID string  `json:"sender_id,omitempty"` // 仅 S→C 投递
	// PULL_RESP 墓碑形态专用(§4.3):{"kind":"revoke","seq":N,"tombstone":true}
	Tombstone bool `json:"tombstone,omitempty"`
}

// Kind 枚举白名单(§2.3/schema.sql CHECK 一致;未知 kind=非法帧)。
// 消息不可编辑已移除:kind=edit 不在词表内,校验失败按 ERR_BAD_FRAME 处理。
var msgKinds = map[string]bool{
	"text": true, "image": true, "file": true, "audio": true,
	"video": true, "revoke": true,
}

// Validate 发送方向必填校验(§2.3/§4.3):
//   - 通用:conv_id/kind/client_msg_id 必填且 kind 在词表内;
//   - seq 必须省略(服务端分配,不信任客户端序号)。
//
// 三层修复之(a):标 * 必填指针须非 nil 且非空,缺 client_msg_id 的帧此前可绕过
// 校验直达 handler,解引用 *p.ClientMsgID 直接 nil panic。
func (p *MsgPayload) Validate() error {
	if err := requireField("MSG", "conv_id", p.ConvID != nil && *p.ConvID != ""); err != nil {
		return err
	}
	if err := requireField("MSG", "kind", p.Kind != nil && msgKinds[*p.Kind]); err != nil {
		return err
	}
	if err := requireField("MSG", "client_msg_id", p.ClientMsgID != nil && *p.ClientMsgID != ""); err != nil {
		return err
	}
	if p.Seq != nil {
		return fmt.Errorf("%w: MSG 客户端发送禁止携带 seq", ErrBadFrame)
	}
	return nil
}

// -------------------------------------------------------------- MSG_ACK(0x11)

// MsgAckPayload S→C 发送确认(§2.3;重复投递回原 seq,status=duplicate)。
type MsgAckPayload struct {
	ClientMsgID *string `json:"client_msg_id"` // *
	Seq         *uint64 `json:"seq"`           // *
	ConvID      *string `json:"conv_id"`       // *
	Status      *string `json:"status"`        // * ok|duplicate
	MsgTs       *int64  `json:"msg_ts"`        // * 服务端落库时刻(epoch 毫秒;仅 S→C)
}

// Validate MSG_ACK 全字段必填校验(§2.3 五个字段均标 *;client_msg_id 为
// 幂等键回填——三层修复之(a)点名的第二个 payload)。
func (p *MsgAckPayload) Validate() error {
	if err := requireField("MSG_ACK", "client_msg_id", p.ClientMsgID != nil && *p.ClientMsgID != ""); err != nil {
		return err
	}
	if err := requireField("MSG_ACK", "seq", p.Seq != nil); err != nil {
		return err
	}
	if err := requireField("MSG_ACK", "conv_id", p.ConvID != nil && *p.ConvID != ""); err != nil {
		return err
	}
	if err := requireField("MSG_ACK", "status", p.Status != nil && (*p.Status == "ok" || *p.Status == "duplicate")); err != nil {
		return err
	}
	return requireField("MSG_ACK", "msg_ts", p.MsgTs != nil)
}

// ------------------------------------------------------ PULL(0x12)/PULL_RESP(0x13)

// PullPayload C→S 补拉(§4.4)。limit 缺省 200、上限 500(§2.3)。
type PullPayload struct {
	ConvID   *string `json:"conv_id"`         // *
	SinceSeq *uint64 `json:"since_seq"`       // *
	Limit    int     `json:"limit,omitempty"` // 默认 200,上限 500
}

// Validate 必填校验;limit 越界由服务端钳制(非帧非法)。
func (p *PullPayload) Validate() error {
	if err := requireField("PULL", "conv_id", p.ConvID != nil && *p.ConvID != ""); err != nil {
		return err
	}
	return requireField("PULL", "since_seq", p.SinceSeq != nil)
}

// PullRespPayload S→C 补拉区间(§4.4;messages 按 seq 升序,含墓碑形态)。
// LastReadSeq 为当前用户在该会话的已读水位(§2.3/§4.4,只增不删,兼容旧客户端)。
type PullRespPayload struct {
	ConvID      *string      `json:"conv_id"`
	SinceSeq    *uint64      `json:"since_seq"`
	Messages    []MsgPayload `json:"messages"`
	MaxSeq      *uint64      `json:"max_seq"`
	HasMore     *bool        `json:"has_more"`
	LastReadSeq *uint64      `json:"last_read_seq,omitempty"`
	// Members 会话成员裸 user_id 数组(群成员管理;字段只增,旧客户端可忽略)。
	Members []string `json:"members,omitempty"`
}

// ------------------------------------------------------------------ NOTE(0x20)

// NotePayload 即时通知(§2.3;type=read|kp|typing,后两二期)。
type NotePayload struct {
	ConvID *string `json:"conv_id"` // *
	Type   *string `json:"type"`    // * read|kp|typing
	Seq    uint64  `json:"seq,omitempty"`
	UserID string  `json:"user_id,omitempty"` // S→C 转发时必填
}

var noteTypes = map[string]bool{"read": true, "kp": true, "typing": true}

// NoteTypeKnown 判定 NOTE.type 是否 v1 冻结词表内的已知值(read|kp|typing)。
// 帧层不据此拒帧(§2.2:未知 enum 值=忽略该帧并 ACK,不断连);api 层用它
// 决定「转发 + 推进水位(read)」还是「仅 ACK、不转发」。
func NoteTypeKnown(t string) bool { return noteTypes[t] }

// Validate 只校验 §2.3 标 * 的必填字段(conv_id/type 必须出现且非空)。
// type 的**值**不做白名单硬拒:未知 enum 由接收方忽略并 ACK(§2.2 勘误,
// 审计 M-4:此前硬拒 → ERR_BAD_FRAME + 断连,违反「未知值容忍」)。已知类型
// 的语义分派(read/kp/typing)在 api.handleNote。
func (p *NotePayload) Validate() error {
	if err := requireField("NOTE", "conv_id", p.ConvID != nil && *p.ConvID != ""); err != nil {
		return err
	}
	return requireField("NOTE", "type", p.Type != nil && *p.Type != "")
}

// -------------------------------------------- GRP_ADD/KICK/LEAVE(0x21/0x22/0x23)

// MaxGroupMembers 群成员数上限(DESIGN §8「群 ≤50 人」=应用层校验,DDL 不背)。
const MaxGroupMembers = 50

// GrpAddPayload C→S 群加人(conv_id 必填 + members user_id 数组非空且 ≤50)。
type GrpAddPayload struct {
	ConvID  *string  `json:"conv_id"` // *
	Members []string `json:"members"` // * 非空;单帧条数上限由 api 业务层校验
}

// Validate conv_id 必填;members 非空。**不校验**单帧条数上限(>MaxGroupMembers
// 属业务拒绝,由 api 层回 ERR_BAD_REQUEST 且不断连;L-6:帧边界完好时不应
// 用 ERR_BAD_FRAME 断连)。
func (p *GrpAddPayload) Validate() error {
	if err := requireField("GRP_ADD", "conv_id", p.ConvID != nil && *p.ConvID != ""); err != nil {
		return err
	}
	if len(p.Members) == 0 {
		return fmt.Errorf("%w: GRP_ADD members 必填且非空", ErrBadFrame)
	}
	return nil
}

// GrpKickPayload C→S 群踢人(conv_id + user_id 均必填)。
type GrpKickPayload struct {
	ConvID *string `json:"conv_id"` // *
	UserID *string `json:"user_id"` // *
}

// Validate conv_id/user_id 必填(§群成员管理)。
func (p *GrpKickPayload) Validate() error {
	if err := requireField("GRP_KICK", "conv_id", p.ConvID != nil && *p.ConvID != ""); err != nil {
		return err
	}
	return requireField("GRP_KICK", "user_id", p.UserID != nil && *p.UserID != "")
}

// GrpLeavePayload C→S 群退出(conv_id 必填;任何成员可退出)。
type GrpLeavePayload struct {
	ConvID *string `json:"conv_id"` // *
}

// Validate conv_id 必填(§群成员管理)。
func (p *GrpLeavePayload) Validate() error {
	return requireField("GRP_LEAVE", "conv_id", p.ConvID != nil && *p.ConvID != "")
}

// ------------------------------------- STREAM_OPEN(0x30)/CLOSE(0x31)/ACK(0x32)

// StreamOpenPayload 打开服务流(§6.2;之后字节走 yamux 数据流上的 DATA)。
type StreamOpenPayload struct {
	StreamID    *string `json:"stream_id"`              // *
	ServiceID   *string `json:"service_id"`             // *
	ProtoHint   string  `json:"proto_hint,omitempty"`   // tcp|udp
	WindowBytes int64   `json:"window_bytes,omitempty"` // 示意 65536
	// LanRelay 可选:true=优先 LAN 节点转发。云端鉴权通过且有节点入口(非 UDP)
	// 时改回 ACK(detail.transport=lan_relay)+ 一次性 ticket;缺省/false=云端 relay。
	LanRelay bool `json:"lan_relay,omitempty"`
}

// Validate 必填校验 + proto_hint 白名单(空/tcp/udp;未知值属帧契约错误)。
func (p *StreamOpenPayload) Validate() error {
	if err := requireField("STREAM_OPEN", "stream_id", p.StreamID != nil && *p.StreamID != ""); err != nil {
		return err
	}
	if err := requireField("STREAM_OPEN", "service_id", p.ServiceID != nil && *p.ServiceID != ""); err != nil {
		return err
	}
	switch p.ProtoHint {
	case "", "tcp", "udp":
		return nil
	default:
		return fmt.Errorf("%w: STREAM_OPEN proto_hint 非法 %q(仅允许 tcp|udp)", ErrBadFrame, p.ProtoHint)
	}
}

// ClosePayload 关闭服务流(§6.2;error_code 取 §7 码)。
type ClosePayload struct {
	StreamID  *string `json:"stream_id"` // *
	Reason    string  `json:"reason,omitempty"`
	ErrorCode string  `json:"error_code,omitempty"`
}

// Validate 必填校验。
func (p *ClosePayload) Validate() error {
	return requireField("CLOSE", "stream_id", p.StreamID != nil && *p.StreamID != "")
}

// AckPayload 通用确认(§2.3;rid_ref 必填,失败一律转 ERR 帧)。
type AckPayload struct {
	RIDRef *uint64        `json:"rid_ref"` // *
	OK     *bool          `json:"ok"`
	Detail map[string]any `json:"detail,omitempty"`
}

// Validate ACK 必填校验(§2.3:rid_ref 标 * 必填)。
func (p *AckPayload) Validate() error {
	return requireField("ACK", "rid_ref", p.RIDRef != nil)
}

// ------------------------------------ SVC_REG(0x90)/SVC_LIST(0x91)(§6.3 信封)

// SvcEntry 服务条目(SVC_REG 与 SVC_LIST 共用;原则:id 稳定 name 可弃,
// 机器执行字段缺省=最安全,proto 未知=不可用,desc 永不参与鉴权)。
type SvcEntry struct {
	ID            string         `json:"id"`
	Name          string         `json:"name,omitempty"`
	Node          map[string]any `json:"node,omitempty"` // {id,online,lan}
	Proto         string         `json:"proto"`          // tcp|udp|http
	HTTPHints     map[string]any `json:"http_hints,omitempty"`
	RequiredScope string         `json:"required_scope,omitempty"`
	Access        string         `json:"access,omitempty"`
	DirectHint    string         `json:"direct_hint,omitempty"` // lan|relay;缺省 relay
	Limits        map[string]any `json:"limits,omitempty"`
	Desc          string         `json:"desc,omitempty"` // 人类描述,永不参与鉴权
	// BindConv 可选(v1.1 只增字段):把该服务绑定到一个会话,该会话成员即可
	// 连接(与「属主」「有效 grant」并列的第三条放行路径,G-5 conv_share 来源)。
	// 空=不绑会话(行为与 v1 完全一致);非空必须是**存在**的会话 id —— 服务端
	// 在落库前用 conversations 表校验,不存在则忽略该绑定并记日志,**不因此拒
	// 注册**(注册可用性优先)。旧节点不发该字段 → 零行为变化。
	BindConv string `json:"bind_conv,omitempty"`
}

// SvcShare SVC_REG 可选共享目录声明(只增字段,不改既有语义)。
// 落库为 shares 行(mode='dir'):node_id=所属节点, bind_conv 非空=ACL 绑定该会话
// (仅该会话成员可挂载/连接);缺省(空数组/字段缺省)=节点未声明共享,不落行。
type SvcShare struct {
	Name     string `json:"name"`                // 挂载发现展示名(必填)
	Path     string `json:"path,omitempty"`      // 节点上宿主路径
	BindConv string `json:"bind_conv,omitempty"` // 绑定的会话 id(空=未挂载)
}

// SvcRegPayload node→S 全量覆盖式注册(§6.1;幂等)。
type SvcRegPayload struct {
	NodeID   *string    `json:"node_id"` // *
	Services []SvcEntry `json:"services"`
	// Shares 可选(只增字段):节点声明的共享目录;缺省=不落 shares 行。
	Shares []SvcShare `json:"shares,omitempty"`
	// Owner 可选(只增字段,协议 v1.1):资源属主真实账号(user id 或用户名,
	// 也可 "user:<id>");服务端解析为活跃用户后落 services.registered_by /
	// shares.owner_id / nodes.owner_id。node_cert 鉴权节点必填(缺失→
	// ERR_SCOPE_DENIED);旧 password 节点会话可省略,回退会话用户为属主。
	Owner string `json:"owner,omitempty"`
	// LanRelay 可选(只增字段,§6.4):节点 LAN 转发入口 host:port(节点启用
	// LAN 转发入口时通告;空=无入口)。仅写入内存注册表各服务条目的 node.relay,
	// 不新增 DB 列,旧节点不发=行为不变。
	LanRelay string `json:"lan_relay,omitempty"`
}

// validLanRelayAddr 校验 SVC_REG.lan_relay 字符串形状:≤255 字节且不含空白/
// 控制字符(内容本身不做 host:port 解析,留到 STREAM_OPEN 签发时再判定可用性)。
func validLanRelayAddr(s string) bool {
	if len(s) > 255 {
		return false
	}
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Validate 必填校验 + 可选 owner/lan_relay 形状约束。
func (p *SvcRegPayload) Validate() error {
	if err := requireField("SVC_REG", "node_id", p.NodeID != nil && *p.NodeID != ""); err != nil {
		return err
	}
	if len(p.Owner) > 128 || strings.ContainsAny(p.Owner, "\r\n\x00") {
		return fmt.Errorf("%w: SVC_REG.owner 非法(≤128 字符且不含控制符)", ErrBadFrame)
	}
	if !validLanRelayAddr(p.LanRelay) {
		return fmt.Errorf("%w: SVC_REG.lan_relay 非法(≤255 字符且不含空白/控制符)", ErrBadFrame)
	}
	return nil
}

// SvcListPayload S→C 服务发现信封(svc_schema 独立版本轴,§6.3)。
type SvcListPayload struct {
	SvcSchema *int       `json:"svc_schema"` // =1
	Services  []SvcEntry `json:"services"`
}

// ------------------------------------------ LAN_AUTH_REQ(0x92)/RESP(0x93)(§6.4)

// LanAuthReqPayload node→S LAN 转发入口票据核验请求(§6.4):节点收到客户端
// 出示的一次性 ticket 后经已有节点证书隧道请云端核验。ticket 明文不记日志。
type LanAuthReqPayload struct {
	Ticket *string `json:"ticket"` // *
}

// Validate ticket 必填非空且长度 ≤256(防畸形超长票据撑爆内存/日志)。
func (p *LanAuthReqPayload) Validate() error {
	if err := requireField("LAN_AUTH_REQ", "ticket", p.Ticket != nil && *p.Ticket != ""); err != nil {
		return err
	}
	if len(*p.Ticket) > 256 {
		return fmt.Errorf("%w: LAN_AUTH_REQ.ticket 过长(≤256 字符)", ErrBadFrame)
	}
	return nil
}

// LanAuthRespPayload S→node LAN 票据核验应答(§6.4;rid 回填请求帧)。
// ok=true 时 ServiceID 为允许转发的目标服务 id;失败时 ok=false + Code/Message
// (码取 §7,message 不泄露票据/内部细节)。
type LanAuthRespPayload struct {
	OK        *bool  `json:"ok"` // *
	ServiceID string `json:"service_id,omitempty"`
	Code      string `json:"code,omitempty"`
	Message   string `json:"message,omitempty"`
}

// Validate ok 必填(失败应答也必须显式带 ok=false)。
func (p *LanAuthRespPayload) Validate() error {
	return requireField("LAN_AUTH_RESP", "ok", p.OK != nil)
}

// ------------------------------------------------------ PING(0xF0)/PONG(0xF1)

// PingPayload 心跳(§2.3;连续 3 周期无 PONG 即拆流)。
type PingPayload struct {
	Nonce string `json:"nonce,omitempty"`
}

// PongPayload 心跳应答(回填 PING 的 nonce 与 rid)。
type PongPayload struct {
	Nonce string `json:"nonce,omitempty"`
}

// __APPEND_POINT_TYPES__
