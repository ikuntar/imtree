// Package frame:imtree 应用协议 v1 帧层(PROTOCOL §2,冻结版)。
// 布局:4B 大端长度前缀(= 帧头+载荷,不含前缀)+ 8B 帧头(ver/type/flags/rid)+ 载荷。
// WS/yamux/裸 TCP 共用本解析器——字节级同构,换传输零改动(§1/§2.1)。
// 容错铁律(§7):长度前缀/帧头非法、JSON 语法错 = ERR_BAD_FRAME,**必须断连**
// (帧边界已失同步,不可续读);帧长超限 = ERR_FRAME_TOO_LARGE 后同样断流。
package frame

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// 协议常量(PROTOCOL §2.1,禁止实现期私改)。
const (
	Version              byte   = 0x01             // 帧头主版本(v1 冻结)
	TransportID          byte   = 0x49             // 连接首字节协商:'I' = imtree v1 over 本帧格式
	HeaderSize           int    = 8                // 帧头定长
	PreAuthMaxFrameBytes uint32 = 16 * 1024        // 鉴权前单帧上限 16KiB(H-2 防未认证大帧撑爆内存)
	MaxFrameBytes        uint32 = 16 * 1024 * 1024 // 单帧上限 16MiB(含头,不含前缀)(§2.1)
)

// 错误码常量(§7 子集;只增不改)。供客户端/网关在自身日志与提示中复用同一码表,
// 避免字符串字面量散落。
const (
	// ErrDirectFailed 直传短路探测/传输失败、自动降级云端中继(§7 502)。
	// 降级本身是成功路径(云端中继永久兜底),该码仅用于可观测:客户端 warn 日志、
	// 本地提示与网关侧提示字段。
	ErrDirectFailed = "ERR_DIRECT_FAILED"
)

// 帧类型枚举(PROTOCOL §2.2;未列值接收方必须忽略、不报错不断连)。
const (
	TypeAuth     byte = 0x01 // C→S 登录/委托凭证(§3)
	TypeAuthOK   byte = 0x02 // S→C 鉴权成功
	TypeErr      byte = 0x03 // S↔C 错误(§7)
	TypeMsg      byte = 0x10 // C↔S 消息发送/投递(§4)
	TypeMsgAck   byte = 0x11 // S→C 发送确认,分配 seq
	TypePull     byte = 0x12 // C→S since_seq 补拉
	TypePullResp byte = 0x13 // S→C 补拉区间列表(§4.4)
	TypeNote     byte = 0x20 // C↔S read/kp/typing(后两二期)
	// 群组成员管理(§群成员管理;协议预留段 0x21-0x2F,C→S,应答通用 ACK)。
	TypeGrpAdd     byte = 0x21 // C→S 群加人(conv_id+members[])
	TypeGrpKick    byte = 0x22 // C→S 群踢人(conv_id+user_id)
	TypeGrpLeave   byte = 0x23 // C→S 群退出(conv_id)
	TypeStreamOpen byte = 0x30 // C→S 打开服务流(§6.2)
	TypeClose      byte = 0x31 // C↔S 关闭服务流
	TypeAck        byte = 0x32 // S→C 通用确认(rid 回填)
	TypeData       byte = 0x80 // 二进制:服务流裸字节(哑管道,§6.2)
	TypeSvcReg     byte = 0x90 // node→S 服务注册(§6.1)
	TypeSvcList    byte = 0x91 // S→C 服务发现信封(§6.3)
	// LAN 转发入口票据核验(§6.4):node→S 请求云端核验客户端一次性 ticket,
	// 云端重新鉴权/查服务后回 LAN_AUTH_RESP(rid 回填请求帧)。
	TypeLanAuthReq  byte = 0x92 // node→S LAN 转发入口票据核验请求
	TypeLanAuthResp byte = 0x93 // S→node LAN 票据核验应答
	TypePing        byte = 0xF0 // 双向心跳
	TypePong        byte = 0xF1 // 心跳应答(回填 PING rid)
)

// IsJSONType 判定载荷是否为 JSON 帧。
// §2.1 文字说 JSON=0x01-0x3F、二进制=0x80-0x9F,但 §2.2 表把 0x90/0x91
// 明确标 JSON,PING(0xF0)/PONG(0xF1) 载荷同样是 JSON 对象——以逐类型表
// 为准(§2.2 是字段级冻结真相):
// JSON = 0x01-0x3F(含 GRP 0x21-0x23)∪ {0x90,0x91,0x92,0x93} ∪ {0xF0,0xF1};
// 0x80-0x9F 其余位段视为二进制预留(仅 0x80 DATA 已启用;0x90-0x93 为 JSON 信封/核验帧)。
//
// 审计 M-4 根因:此前漏了 0xF0/0xF1,PONG 载荷 {"nonce":...} 被 DecodeJSON
// 以「非 JSON 帧」拒绝,调用方吞错后心跳 nonce 永久丢失。新增 JSON 帧型必须
// 同步本函数与 TestDecodeJSONAllKnownJSONTypes(逐型解码守卫)。
func IsJSONType(t byte) bool {
	switch {
	case t >= 0x01 && t <= 0x3F: // AUTH..CLOSE(含 GRP 0x21-0x23)+ 预留 JSON 段
		return true
	case t == TypeSvcReg, t == TypeSvcList, t == TypeLanAuthReq, t == TypeLanAuthResp: // §6.3/§6.4 JSON 帧
		return true
	case t == TypePing, t == TypePong: // §2.3 心跳载荷 {"nonce":...}
		return true
	}
	return false
}

// 帧层哨兵错误;api 层按此映射 §7 错误码。断连语义由调用方看 Close 标志。
var (
	// ErrBadFrame:长度前缀/帧头/JSON 语法非法 → 回 ERR_BAD_FRAME 并断连(§7)。
	ErrBadFrame = errors.New("frame: 非法帧(断连重连)")
	// ErrFrameTooLarge:帧长 > MaxFrame_bytes 或 > 16MiB → ERR_FRAME_TOO_LARGE 后断流。
	ErrFrameTooLarge = errors.New("frame: 帧超限")
	// ErrVersionMismatch:帧头 ver ≠ 0x01(兼容窗 v1 只收 1)。
	ErrVersionMismatch = errors.New("frame: 帧头版本不符")
	// ErrTransportMismatch:连接首字节 ≠ 0x49(§2.1 transport ID 协商失败)。
	ErrTransportMismatch = errors.New("frame: transport ID 协商失败")
)

// Header 8 字节定长帧头(§2.1 offset 表)。
type Header struct {
	Ver   byte   // offset0:主版本 =0x01
	Type  byte   // offset1:帧类型(§2.2)
	Flags uint16 // offset2:位图,v1 全部保留=0x0000(预留分片/压缩)
	RID   uint32 // offset4:请求关联 ID,u32 大端;应答帧必须回填请求 rid
}

// Frame 一帧 = 帧头 + 原始载荷字节。JSON 帧用 DecodeJSON 解出结构体;
// 二进制帧(DATA)载荷原样透传,禁止解析(网关哑管道,§1/§6.2)。
type Frame struct {
	Header
	Payload []byte
}

// Bytes 序列化为「4B 大端长度前缀 + 帧头 + 载荷」的完整线上字节(TV-11)。
func (f *Frame) Bytes() []byte {
	total := HeaderSize + len(f.Payload) // 前缀值=帧头+载荷,不含前缀本身(§2.1)
	buf := make([]byte, 4+total)
	binary.BigEndian.PutUint32(buf[0:4], uint32(total))
	f.Header.encode(buf[4:12])
	copy(buf[12:], f.Payload)
	return buf
}

// encode 写 8B 帧头(大端钉死:任何小端实现即 FAIL,TV-11 判定)。
func (h Header) encode(b []byte) {
	b[0] = h.Ver
	b[1] = h.Type
	binary.BigEndian.PutUint16(b[2:4], h.Flags)
	binary.BigEndian.PutUint32(b[4:8], h.RID)
}

// decodeHeader 解析 8B 帧头并做 v1 合法性检查。
func decodeHeader(b []byte) (Header, error) {
	var h Header
	h.Ver, h.Type = b[0], b[1]
	h.Flags = binary.BigEndian.Uint16(b[2:4])
	h.RID = binary.BigEndian.Uint32(b[4:8])
	if h.Ver != Version {
		return h, fmt.Errorf("%w: ver=0x%02X", ErrVersionMismatch, h.Ver)
	}
	// flags v1 保留=0;非零按向前兼容忽略(不报错),二期分片/压缩位启用后收紧
	return h, nil
}

// WriteFrame 把一帧(含长度前缀)写入 w。
func WriteFrame(w io.Writer, f *Frame) error {
	_, err := w.Write(f.Bytes())
	return err
}

// ReadFrame 从 r 读取恰好一帧——长度前缀驱动,天然「不粘不拆」(TV-11 判定:
// 帧边界在字节流上自描述,两段一读、一段拆读都得原帧)。
// 失败语义:前缀读不满/长度<HeaderSize/载荷读不满 → ErrBadFrame(断连);
// 长度>16MiB → ErrFrameTooLarge(断连);流在帧首干净 EOF → io.EOF(正常关闭)。
func ReadFrame(r io.Reader) (*Frame, error) {
	return ReadFrameLimit(r, MaxFrameBytes)
}

// ReadFrameLimit 同 ReadFrame,但允许调用方指定更严的单帧上限 maxBytes
// (如鉴权前传 PreAuthMaxFrameBytes;0 或超 MaxFrameBytes 时夹取为 MaxFrameBytes)。
func ReadFrameLimit(r io.Reader, maxBytes uint32) (*Frame, error) {
	if maxBytes == 0 || maxBytes > MaxFrameBytes {
		maxBytes = MaxFrameBytes
	}
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF // 帧边界处正常 EOF
		}
		return nil, fmt.Errorf("%w: 长度前缀截断(%v)", ErrBadFrame, err)
	}
	total := binary.BigEndian.Uint32(lenBuf[:])
	if total < uint32(HeaderSize) {
		return nil, fmt.Errorf("%w: 长度前缀 %d < 帧头 8", ErrBadFrame, total)
	}
	if total > maxBytes {
		return nil, fmt.Errorf("%w: 帧长 %d > %d", ErrFrameTooLarge, total, maxBytes)
	}
	body := make([]byte, total)
	if _, err := io.ReadFull(r, body); err != nil {
		// 含 io.ErrUnexpectedEOF:半帧断流,边界已失同步
		return nil, fmt.Errorf("%w: 帧体截断(%v)", ErrBadFrame, err)
	}
	h, err := decodeHeader(body[:HeaderSize])
	if err != nil {
		return nil, err
	}
	payload := make([]byte, int(total)-HeaderSize)
	copy(payload, body[HeaderSize:])
	return &Frame{Header: h, Payload: payload}, nil
}

// MustJSONFrame 构造 JSON 帧(载荷=jsonNoEscape 序列化)。仅用于内部受控结构体,
// 序列化失败属编程错误直接 panic。
func MustJSONFrame(t byte, rid uint32, v any) *Frame {
	payload, err := jsonNoEscape(v)
	if err != nil {
		panic(fmt.Sprintf("frame: 序列化帧 0x%02X: %v", t, err))
	}
	return &Frame{Header: Header{Ver: Version, Type: t, RID: rid}, Payload: payload}
}

// DecodeJSON 解 JSON 帧载荷到 v;非 JSON 帧或语法非法 → ErrBadFrame(断连,§7)。
func (f *Frame) DecodeJSON(v any) error {
	if !IsJSONType(f.Type) {
		return fmt.Errorf("%w: 帧 0x%02X 非 JSON 帧", ErrBadFrame, f.Type)
	}
	if err := json.Unmarshal(f.Payload, v); err != nil {
		return fmt.Errorf("%w: JSON 语法错(%v)", ErrBadFrame, err)
	}
	return nil
}

// NewDataFrame DATA 二进制帧(0x80):载荷原样,网关禁止解析(哑管道,§6.2)。
func NewDataFrame(rid uint32, payload []byte) *Frame {
	return &Frame{Header: Header{Ver: Version, Type: TypeData, RID: rid}, Payload: payload}
}

// __APPEND_POINT__
