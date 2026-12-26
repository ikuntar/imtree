// HTTP 数据面 handler(标准库 net/http,PROTOCOL §5 状态机/§7 错误码;PARAMS Q13/Q14)。
// 路由(前缀 /files,§5.1 的 POST /files 等端点即此):
//
//	POST /files                     initiate(预检:大小/配额/水位)
//	GET  /files                     我的文件列表(?status=&limit=&cursor=,只列本人)
//	DELETE /files/{id}              属主删除(软删墓碑 + 立即释放磁盘/配额)
//	PUT  /files/{id}/chunks/{idx}   分片上传(同 idx 覆盖=断点续传,§5.1)
//	POST /files/{id}/complete       整体 sha256 校验→ready;失败回 bad_chunks
//	POST /files/{id}/hold           outbox 续命 GCHoldDuration(默认 30 天,Q13)
//	POST /files/{id}/release        主动解 hold(Q13)
//	GET  /files/{id}                下载(鉴权=属主或已挂接文件的会话成员,§5.4)
//	GET  /files/{id}/thumb?size=256|1024  服务端缩略图(Q12,鉴权同下载)
//
// 鉴权:internal/auth 由并行子代理开发中,此处以可注入的 identify 占位
// (默认读 X-Imtree-User 头),接入后只换 identify 实现,不动业务路径。
package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"imtree/internal/audit"
	"imtree/internal/config"
	"imtree/internal/ratelimit"
	"imtree/internal/store"
)

// 协议常量(§5.1/§7;PARAMS 未给配置项的钉死值,注释锚点)。
// 宽限/周期类参数已收敛进 config(E-5C):见 config.Files.UploadGraceHours /
// ReadyGraceHours / GCTickSeconds / GCHoldDuration,此处不再保留同名常量。
const (
	// headerUser    = "X-Imtree-User" // [已废弃]旧占位头;红线①后走 Bearer token,勿再用
	bodyLimitJSON = 64 << 10 // initiate/complete JSON 体上限(防御)
	hex64         = 64       // sha256 hex 长度
)

// InitiateRequest POST /files 请求体(§5.1;mime 为 v1 扩展字段,缺省 octet-stream)。
type InitiateRequest struct {
	Name          string `json:"name"`
	Size          int64  `json:"size"`
	SHA256        string `json:"sha256"`
	ChunkSize     int64  `json:"chunk_size,omitempty"` // 默认 8MiB,客户端可请求更小片
	MIME          string `json:"mime,omitempty"`
	ExpectMessage bool   `json:"expect_message,omitempty"` // true→自动 hold 30 天(Q13)
	Pinned        bool   `json:"pinned,omitempty"`         // true→云盘常驻(豁免 48h GC)
}

// CompleteRequest POST /files/{id}/complete(§5.1:提交整体 sha256;
// chunks 为可选的逐片声明,服务端据此在整体不符时精确定位 bad_chunks)。
type CompleteRequest struct {
	SHA256 string     `json:"sha256,omitempty"`
	Chunks []ChunkRef `json:"chunks,omitempty"` // [{idx,hash}] 位置参数可稀疏
}

// ChunkRef 单片声明:idx + 客户端算的该片 sha256。
type ChunkRef struct {
	Idx  int    `json:"idx"`
	Hash string `json:"hash"`
}

// 缩略图异步池(H-8):complete 成功后入队,固定 2 worker 消费,队列 64。
// 有界并发防大图解码并发 OOM;队列满即丢弃并落 failed 终态,绝不阻塞 complete。
const (
	defaultThumbWorkers = 2
	defaultThumbQueue   = 64
)

// thumbJob 一次缩略图生成任务(主对象路径在入队时快照)。
type thumbJob struct {
	fileID   string
	mainPath string
}

// Handler 数据面 HTTP 入口。diskStat/clock/identify 均可注入(测试桩)。
type Handler struct {
	cfg         *config.Config
	db          *store.DB
	blobs       *blobStore
	identify    func(*http.Request) string                      // 请求→user_id(Bearer token 校验,红线①)
	verifyToken func(token string) (string, error)              // L2 access token 校验注入
	diskStat    func(dir string) (total, free int64, err error) // 水位预检(Statfs)
	clock       func() time.Time
	// 横切接线(接线②,nil=不启用):SetLimiter/SetAudit 注入,装配期写、运行期只读。
	limiter *ratelimit.Limiter
	auditor *audit.Logger
	// 磁盘水位监控(Q14):diskState 由监控 goroutine 每 5min 置位/清除,
	// storageCheck 只读;diskLogf 可注入(测试静默,默认 log.Printf)。
	diskState *DiskState
	diskLogf  func(format string, args ...any)
	// 缩略图异步池(H-8):thumbCtx 取消后 worker 停止取新任务;Close 置
	// thumbClosed 后不再入队,close(thumbJobs) 后 worker 排空退出。
	thumbCtx    context.Context
	thumbCancel context.CancelFunc
	thumbMu     sync.RWMutex
	thumbClosed bool
	thumbJobs   chan thumbJob
	thumbWG     sync.WaitGroup
}

// 审计动作词表扩展(注意:schema 注释约定词表由应用层枚举;audit 包只导出
// 登录/授权/邀请/管理/节点/流 通用集)。上传=资源进入服务端、下载=资源离开
// 服务端,两者都是 Q9 安全事件,故落 security=true(必录,不受非安全开关影响)。
const (
	ActionFileUpload   = "file_upload"
	ActionFileDownload = "file_download"
	ActionFileCopy     = "file_copy"
	ActionFilePin      = "file_pin"
)

// SetLimiter 注入分项限速器(nil=不启用)。档位:
//   - KindUpload(操作者维度 10/min):只用于 initiate(低频控制面);
//   - KindHTTP  (操作者维度 240/min):分片 PUT(高频数据面)与其余逐请求端点
//     complete/hold/release/download/thumb(见 allowIn)。
//
// 分片 PUT 不再走 KindUpload:100MB=13 片、并发 2-4 片(Q15)会在一次上传
// 中途耗尽 10/min 配额而误伤正常上传(审计 M-7)。
func (h *Handler) SetLimiter(l *ratelimit.Limiter) { h.limiter = l }

// SetAudit 注入审计日志器(nil=不启用;initiate/download 落安全事件,
// hold/release 落 admin_op)。
func (h *Handler) SetAudit(a *audit.Logger) { h.auditor = a }

// auditOp 落一条资源操作审计(security=true 时必录;失败只记日志不影响响应)。
// actor 经 audit.NormalizeActor 归一为 schema 语义:user:<uid>(已认证用户)/
// ip:<addr>(匿名)/system(内部定时),不再写裸 uid。
func (h *Handler) auditOp(actor, action, target string, security bool) {
	if h.auditor == nil {
		return
	}
	if err := h.auditor.Log(audit.NormalizeActor(actor), action, target, security); err != nil {
		log.Printf("files: 审计写入失败(%s): %v", action, err)
	}
}

// allowKind 按档位取令牌(nil 安全:未注入限速器=放行)。
func (h *Handler) allowKind(uid, kind string) (bool, int64) {
	if h.limiter == nil {
		return true, 0
	}
	return h.limiter.Allow(kind, uid)
}

// allowIn 逐请求端点防刷(KindHTTP,操作者维度;与 adminapi.allowIn 同模式)。
// 适用:complete/hold/release/download/thumb。
func (h *Handler) allowIn(uid string) (bool, int64) {
	return h.allowKind(uid, ratelimit.KindHTTP)
}

// allowUpload 上传会话建立限速(KindUpload,操作者维度;仅 initiate 使用)。
// 分片 PUT 走 allowIn(KindHTTP):一次上传的多片写不该各自消耗低频配额,
// 也不该把 10/min 当成片速率上限(M-7)。
func (h *Handler) allowUpload(uid string) (bool, int64) {
	return h.allowKind(uid, ratelimit.KindUpload)
}

// gate 限速闸统一应答:拒绝时已写出 429 + ERR_RATE_LIMITED(after_ms),
// 调用方直接 return 即可(allowIn/allowUpload 任选其一作为 allow)。
func (h *Handler) gate(w http.ResponseWriter, uid string, allow func(string) (bool, int64)) bool {
	ok, afterMs := allow(uid)
	if !ok {
		writeErr(w, errRateLimited(afterMs))
	}
	return ok
}

// NewHandler 组装 handler;blobStore 建在 <DataDir>/blobs。
func NewHandler(cfg *config.Config, db *store.DB) (*Handler, error) {
	b, err := newBlobStore(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	h := &Handler{cfg: cfg, db: db, blobs: b, diskStat: statfsDisk, clock: time.Now,
		diskState: newDiskState(), diskLogf: log.Printf}
	h.identify = h.bearerIdentify // 默认真鉴权(Bearer);测试可注入覆盖
	h.thumbCtx, h.thumbCancel = context.WithCancel(context.Background())
	h.thumbJobs = make(chan thumbJob, defaultThumbQueue)
	for range defaultThumbWorkers {
		h.thumbWG.Add(1)
		go func() {
			defer h.thumbWG.Done()
			for job := range h.thumbJobs {
				if h.thumbCtx.Err() != nil {
					continue
				}
				if err := h.generateThumbs(job.fileID, job.mainPath); err != nil {
					log.Printf("files: 缩略图生成失败(%s): %v", job.fileID, err)
				}
			}
		}()
	}
	return h, nil
}

// enqueueThumb 非阻塞入队缩略图任务(H-8):队列满/已关闭即丢弃,complete 不受
// 缩略图生成拖累;丢弃时落 failed 终态,避免前端永远停在 generating。
func (h *Handler) enqueueThumb(fileID, mainPath string) {
	h.thumbMu.RLock()
	if h.thumbClosed {
		h.thumbMu.RUnlock()
		return
	}
	select {
	case h.thumbJobs <- thumbJob{fileID: fileID, mainPath: mainPath}:
		h.thumbMu.RUnlock()
	default:
		h.thumbMu.RUnlock()
		log.Printf("files: 缩略图队列满,丢弃 %s", fileID)
		writeThumbMarker(h.cfg.DataDir, fileID, thumbStatusFailed)
	}
}

// Close 停掉缩略图池并等待 worker 退出(幂等)。必须早于 db.Close:
// worker 的 generateThumbs 只碰磁盘,但 GC/complete 路径与 db 的生命周期需一致,
// 关停顺序显式化避免 store 收尾后仍有 goroutine 在写盘。
func (h *Handler) Close() {
	h.thumbMu.Lock()
	if h.thumbClosed {
		h.thumbMu.Unlock()
		return
	}
	h.thumbClosed = true
	h.thumbCancel()
	close(h.thumbJobs)
	h.thumbMu.Unlock()
	h.thumbWG.Wait()
}

// SetTokenVerifier 注入 L2 access token 校验(红线①:HTTP 数据面真鉴权;
// 未注入时 identify 恒空=fail closed,绝不回落信头)。
func (h *Handler) SetTokenVerifier(v func(token string) (string, error)) {
	h.verifyToken = v
}

// bearerIdentify 默认 identify:Authorization: Bearer <access token> →
// verifyToken 校验出 user_id;任何失败返回空串 → 上层 401(§5.4)。
func (h *Handler) bearerIdentify(r *http.Request) string {
	if h.verifyToken == nil {
		return "" // fail closed:未接凭证面不得当已认证
	}
	const p = "Bearer "
	v := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(v) <= len(p) || !strings.EqualFold(v[:len(p)], p) {
		return ""
	}
	uid, err := h.verifyToken(strings.TrimSpace(v[len(p):]))
	if err != nil {
		return ""
	}
	return uid
}

// TODO(internal/auth): 接 L2 access token / grant 校验(§3.1/§5.4),返回 ERR_NOT_AUTHENTICATED 语义不变。

// statfsDisk Linux statfs:total/free 字节(Q14 水位按实际盘算)。
func statfsDisk(dir string) (int64, int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	bs := int64(st.Bsize)
	return int64(st.Blocks) * bs, int64(st.Bavail) * bs, nil
}

// Register 挂到 mux(标准 ServeMux;路由解析在本 ServeHTTP,不依赖 1.22 模式语法)。
func (h *Handler) Register(mux *http.ServeMux) {
	mux.Handle("/files", h)
	mux.Handle("/files/", h)
}

// ServeHTTP 手解路径(不依赖 Go 1.22 模式语法;§5.1 端点全部落在 /files 下)。
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// M-5:所有 /files 响应统一禁内容嗅探。下载端点允许客户端上传任意 MIME,
	// 缺此头时浏览器可能把 text/plain 附件当 HTML 执行(XSS 面);必须早于任何
	// 写出(含错误响应),否则部分分支已提交头。
	w.Header().Set("X-Content-Type-Options", "nosniff")
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/files"), "/")
	segs := strings.Split(rest, "/")
	switch {
	case rest == "" && r.Method == http.MethodPost:
		h.initiate(w, r)
	case rest == "" && r.Method == http.MethodGet:
		h.list(w, r) // 我的文件列表(前端第三批 #4;只列本人)
	case rest == "" && r.Method == http.MethodDelete:
		// DELETE /files 没有目标文件:明确拒,而不是落到「未知端点」误导客户端。
		writeErr(w, newErr(ErrBadRequest, "DELETE 需带 file_id:/files/{id}"))
	case len(segs) == 3 && segs[1] == "chunks" && r.Method == http.MethodPut:
		h.putChunk(w, r, segs[0], segs[2])
	case len(segs) == 2 && segs[1] == "complete" && r.Method == http.MethodPost:
		h.complete(w, r, segs[0])
	case len(segs) == 2 && segs[1] == "hold" && r.Method == http.MethodPost:
		h.hold(w, r, segs[0])
	case len(segs) == 2 && segs[1] == "release" && r.Method == http.MethodPost:
		h.release(w, r, segs[0])
	case len(segs) == 2 && segs[1] == "pin" && r.Method == http.MethodPost:
		h.pin(w, r, segs[0])
	case len(segs) == 2 && segs[1] == "copy" && r.Method == http.MethodPost:
		h.copyFile(w, r, segs[0])
	case len(segs) == 2 && segs[1] == "thumb" && r.Method == http.MethodGet:
		h.thumb(w, r, segs[0]) // Q12:GET /files/{id}/thumb?size=256|1024
	case len(segs) == 1 && r.Method == http.MethodGet:
		h.download(w, r, segs[0])
	case len(segs) == 1 && r.Method == http.MethodDelete:
		h.deleteFile(w, r, segs[0]) // 属主软删 + 立即释放(前端第三批 #4)
	default:
		writeErr(w, newErr(ErrBadRequest, "未知端点或方法"))
	}
}

// user 取鉴权主体;占位失败 → ERR_NOT_AUTHENTICATED(§7,401)。
func (h *Handler) user(r *http.Request) (string, *APIError) {
	u := h.identify(r)
	if u == "" {
		return "", newErr(ErrNotAuthenticated, "未鉴权(HTTP 数据面需有效会话凭证,§5.4)")
	}
	return u, nil
}

// validFileID 只含 [0-9a-f](blob.go 注释:id 即物理目录名,防路径注入)。
func validFileID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// initiate POST /files(§5.1)。预检顺序(全部在落 uploading 行之前):
// ① 字段合法 → ② 单文件默认 100MB 拒超 / 硬顶 4GB 拒(§7 无专用码→新增
// ERR_FILE_TOO_LARGE/413,见 errors.go 注) → ③ 磁盘水位 ≥90% 或剩余 <2G
// → ERR_STORAGE_FULL/507(Q14:按 Content-Length 即声明 size 预检,不足不落 uploading,
// §5.1 状态机图) → ④ 用户配额(默认 2G)→ ERR_QUOTA_EXCEEDED/507(§7 区分个人 vs 全局;
// H-8:配额校验与 uploading 行写入在 store 的同一事务内完成,并发 initiate 无法突破配额)。
// expect_message=true → 自动 hold config.Files.GCHoldDuration(默认 30 天,Q13)。
// maxChunksPerFile 单文件分片总数硬顶(C-4 防护:避免 chunk_size=1 等极小片引发上亿片 OOM)。
// 4096 兼容 4GiB@1MiB 及常规测试分片,同时将单文件元数据数组控制在数十 KB 级。
const maxChunksPerFile = 4096

func (h *Handler) initiate(w http.ResponseWriter, r *http.Request) {
	uid, e := h.user(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	// 限速闸(接线②):入口 Allow(KindUpload, userID);拒绝→429+JSON error
	// (code=ERR_RATE_LIMITED、after_ms 平铺于 error 对象,retryable=true)。
	if !h.gate(w, uid, h.allowUpload) {
		return
	}
	var req InitiateRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, bodyLimitJSON)).Decode(&req); err != nil {
		writeErr(w, newErr(ErrBadRequest, "JSON 体非法: "+err.Error()))
		return
	}
	if req.Name == "" || req.Size <= 0 || len(req.SHA256) != hex64 {
		writeErr(w, newErr(ErrBadRequest, "name/size/sha256(64hex) 必填"))
		return
	}
	// ② 大小双限:默认上限 100MB(DESIGN §4 应用层校验,超过即拒);
	// 硬顶 4GB(Q4「>4GB 仅共享目录流式读」,绝对界,给不同拒辞便于客户端引导)。
	// v1 裁决:两条都回 ERR_FILE_TOO_LARGE/413;§7 表无单文件超限码,见 errors.go 注。
	if req.Size > h.cfg.Files.HardCapBytes {
		writeErr(w, newErr(ErrFileTooLarge, "超 4GB 硬顶,改走共享目录流式(Q4)"))
		return
	}
	if req.Size > h.cfg.Files.MaxFileSizeBytes {
		writeErr(w, newErr(ErrFileTooLarge, "超单文件默认上限(100MB,Q14/DESIGN §4)"))
		return
	}
	// 片大小:客户端可请求更小片,不得超协议 8MiB/片(Q4 钉死上限),且总片数不得超 maxChunksPerFile
	chunkSize := h.cfg.Files.ChunkSizeBytes
	if req.ChunkSize != 0 {
		if req.ChunkSize <= 0 || req.ChunkSize > chunkSize {
			writeErr(w, newErr(ErrBadRequest, "chunk_size 须在 (0, 8MiB]"))
			return
		}
		chunkSize = req.ChunkSize
	}
	chunkTotal64 := (req.Size + chunkSize - 1) / chunkSize
	if chunkTotal64 <= 0 || chunkTotal64 > maxChunksPerFile {
		writeErr(w, newErr(ErrBadRequest, fmt.Sprintf("分片总数超过上限(%d),请增大 chunk_size", maxChunksPerFile)))
		return
	}
	// ③ 水位预检(Q14:≥90% 或剩余 <2G)
	if e := h.storageCheck(req.Size); e != nil {
		writeErr(w, e)
		return
	}
	// ④ 个人配额(Q14:2G/人)+ 落 uploading 行:同一事务内原子校验(H-8),
	// 防并发 POST /files 各自读到旧水位后一起越过配额。
	// expect_message → 自动 hold(30 天,§5.2)随行写入。
	fileID, err := newFileID()
	if err != nil {
		writeErr(w, newErr(ErrInternal, "生成 file_id: "+err.Error()))
		return
	}
	now := h.clock()
	var holdUntil int64
	if req.ExpectMessage {
		holdUntil = now.Add(h.cfg.Files.GCHoldDuration.Duration).Unix()
	}
	mime := req.MIME
	if mime == "" {
		mime = "application/octet-stream"
	}
	err = h.db.InitiateFileWithQuotaPinned(r.Context(), fileID, uid, req.Name,
		strings.ToLower(req.SHA256), "blobs/"+fileID, mime,
		req.Size, req.ChunkSize, now.Unix(), req.ExpectMessage, req.Pinned, holdUntil, h.cfg.Files.UserQuotaBytes)
	if errors.Is(err, store.ErrQuotaExceeded) {
		writeErr(w, newErr(ErrQuotaExceeded, "用户云盘配额不足"))
		return
	}
	if err != nil {
		writeErr(w, newErr(ErrInternal, "initiate 落库: "+err.Error()))
		return
	}
	// 审计(Q9:上传=资源进入服务端,安全事件必录)。一次上传会话只记这一行:
	// 分片 PUT/complete 属同一会话的高频数据面,不重复落审计(否则单片一条、
	// 审计链被数据面噪声淹没)。
	h.auditOp(uid, ActionFileUpload, "file:"+fileID, true)
	chunkTotal := int((req.Size + chunkSize - 1) / chunkSize)
	writeJSON(w, http.StatusCreated, map[string]any{
		"file_id":     fileID,
		"upload_url":  "/files/" + fileID + "/chunks/",
		"chunk_size":  chunkSize,
		"chunk_total": chunkTotal,
		"chunks":      []int{}, // 新上传无已收片;续传语义经 GET 对账(见缺口注)
	})
}

// storageCheck Q14 写满保护预检:读监控 goroutine 维护的共享水位档——≥96% 只读、
// ≥90% 写保护 → ERR_STORAGE_FULL(507);另按剩余空间扣除本次声明 size 判 <2G。
// 监控未装配(diskState==nil,罕见)时退回直读 statfs 判 90%,保持无监控路径行为。
// 「消息写入永不拒」——本检查只挂云盘写路径(§7 ERR_STORAGE_FULL 行)。
func (h *Handler) storageCheck(size int64) *APIError {
	if h.diskState != nil {
		if h.diskState.ReadOnly() {
			return newErr(ErrStorageFull, "磁盘水位 ≥96%(Q14 紧急只读,云盘拒收)")
		}
		if h.diskState.WriteProtected() {
			return newErr(ErrStorageFull, "磁盘水位 ≥90%(Q14 写满保护)")
		}
	}
	total, free, err := h.diskStat(h.cfg.DataDir)
	if err != nil {
		return newErr(ErrInternal, "磁盘水位查询: "+err.Error())
	}
	if total <= 0 {
		return nil // 拿不到容量:跳过预检,v1 宁可放行不误伤
	}
	if h.diskState == nil { // 无监控兜底:直算 90%(原静态逻辑)
		if usedPct := (total - free) * 100 / total; usedPct >= int64(h.cfg.Disk.WriteProtectPct) {
			return newErr(ErrStorageFull, "磁盘水位 ≥90%(Q14 写满保护)")
		}
	}
	if free-size < h.cfg.Disk.FreeProtectBytes {
		return newErr(ErrStorageFull, "剩余空间 <2G 或扣除本次后不足(Q14)")
	}
	return nil
}

// loadOwnFile 读文件行 + 授权判定(§5.4)。属主永远可访问;非属主但文件已挂接到
// 会话(status=linked 且 conv_id 非空)且请求者为该会话成员时亦可(下载鉴权=会话
// 成员资格,Q12/§5.4);未挂接文件维持仅属主。其余一律 ERR_FILE_NOT_FOUND(404,
// 不泄露存在性;IDOR 防护不回退)。墓碑态在此统一拦截:410 ERR_FILE_DELETED
// (带 name/size),所有读内容的分支(下载/缩略图/分片/complete/hold/release)
// 共用本函数后都走同一拦截点,不再各自判状态、也绝不碰磁盘。
func (h *Handler) loadOwnFile(ctx context.Context, id, uid string) (fileRow, *APIError) {
	r, err := getFile(ctx, h.db, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fileRow{}, newErr(ErrFileNotFound, "file_id 不存在或无权限(§7)")
		}
		return fileRow{}, newErr(ErrInternal, "读 files 行: "+err.Error())
	}
	if r.OwnerID != uid {
		// 非属主:已挂接(linked)或「挂接后被删的墓碑(deleted ∧ conv_id 非空)」
		// 且请求者为会话成员时放行到状态判定——后者让历史消息的接收者拿到
		// 410+name/size(渲染「文件名 · 已删除」)而不是 404。
		// 未挂接 / 非成员维持 404(IDOR 防护,存在性不泄露)。
		if r.ConvID.String == "" || (r.Status != "linked" && r.Status != "deleted") {
			return fileRow{}, newErr(ErrFileNotFound, "file_id 不存在或无权限(§7)")
		}
		// §7 不变式:linked 行必有引用(ref_count>0)。引用已被撤回/删除清空却
		// 残留 conv_id 的行不构成可读授权,按不存在处理,防止越权读孤儿文件。
		if r.Status == "linked" && r.RefCount <= 0 {
			return fileRow{}, newErr(ErrFileNotFound, "file_id 不存在或无权限(§7)")
		}
		ok, err := h.db.IsMember(ctx, r.ConvID.String, uid)
		if err != nil {
			return fileRow{}, newErr(ErrInternal, "成员判定: "+err.Error())
		}
		if !ok {
			return fileRow{}, newErr(ErrFileNotFound, "file_id 不存在或无权限(§7)")
		}
	}
	if r.Status == "deleted" {
		// 墓碑(用户删除 或 GC 回收):410 + name/size,供前端渲染「文件名 · 已删除」。
		// 状态判定在鉴权之后:未挂接文件与群外用户仍拿 404,不因墓碑泄露存在性。
		return fileRow{}, errFileDeleted(r.Name, r.Size)
	}
	return r, nil
}

// loadOwnedFile 写操作(complete/hold/release)的鉴权:必须属主。
// 下载/缩略图的"属主或会话成员"是**读**权限;W3 发现这三个写端点复用了同一
// 判定,导致群成员能改他人文件的 hold/续命/完成状态 —— 读权限不得等于写权限。
func (h *Handler) loadOwnedFile(ctx context.Context, id, uid string) (fileRow, *APIError) {
	r, e := h.loadOwnFile(ctx, id, uid)
	if e != nil {
		return fileRow{}, e
	}
	if r.OwnerID != uid {
		return fileRow{}, newErr(ErrFileNotFound, "file_id 不存在或无权限(§7)")
	}
	return r, nil
}

// chunkPlan 返回上传会话的片长与片数(审计 H-2)。
// 片长优先取 files.chunk_size(initiate 时把请求值落库),0=该会话未指定 → 回配置
// Files.ChunkSizeBytes;chunk_total=ceil(size/chunkSize),与 initiate 响应同一算式。
// putChunk/complete 必须共用本函数,否则片长契约两处漂移(原缺陷根因)。
func (h *Handler) chunkPlan(row fileRow) (chunkSize int64, chunkTotal int) {
	chunkSize = row.ChunkSize
	if chunkSize <= 0 {
		chunkSize = h.cfg.Files.ChunkSizeBytes
	}
	if chunkSize <= 0 { // 防御:配置非法(Validate 已拒)时不除零
		chunkSize = 1
	}
	chunkTotal = int((row.Size + chunkSize - 1) / chunkSize)
	if chunkTotal < 1 {
		chunkTotal = 1
	}
	return chunkSize, chunkTotal
}

// putChunk 分片 PUT /files/{id}/chunks/{idx}(§5.1):
// 片长取本行 chunk_size(initiate 落库值,0 回配置;审计 H-2),分片边界与
// chunk_total 由 chunkPlan 统一给出;同 idx 重传覆盖=断点续传(blob.writeChunk
// tmp+rename 原子覆盖,store_bridge.recordChunk UPSERT 刷新 received_at);
// 服务端边写边算 sha256,记入 file_chunks.hash(complete 定位 bad_chunks 的基准)。
func (h *Handler) putChunk(w http.ResponseWriter, r *http.Request, id, idxStr string) {
	uid, e := h.user(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	// 限速闸(接线② + M-7 修复):分片 PUT 是高频数据面,走 KindHTTP(240/min);
	// initiate 仍走 KindUpload(10/min)管「上传会话次数」。100MB=13 片、并发
	// 2-4 片(Q15)不再中途撞上 10/min 配额而 429。
	if !h.gate(w, uid, h.allowIn) {
		return
	}
	if !validFileID(id) {
		writeErr(w, newErr(ErrFileNotFound, "file_id 非法"))
		return
	}
	idx, err := strconv.Atoi(idxStr)
	if err != nil || idx < 0 {
		writeErr(w, newErr(ErrBadRequest, "chunk idx 须为非负整数"))
		return
	}
	row, e := h.loadOwnedFile(r.Context(), id, uid)
	if e != nil {
		writeErr(w, e)
		return
	}
	if row.Status != "uploading" {
		// 已完成/已挂接的文件不再收片:400(§7 无「状态不符可续传」专用码;
		// ERR_FILE_NOT_READY 语义是「消息引用非 ready 文件」,不挪用)。待主会话验证项。
		writeErr(w, newErr(ErrBadRequest, "文件状态="+row.Status+",不收分片"))
		return
	}
	// 片长与片数一律取「本行落库的 chunk_size」(审计 H-2):initiate 接受客户端
	// 请求更小片(≤8MiB),该值已随 files 行持久化;0=该会话未指定,回配置默认。
	// 修复前此处固定用配置 8MiB 重算 → 自定义片长(如 1024)的文件在 idx=1 即被
	// 判越界,上传永久卡死(契约违约)。
	chunkSize, chunkTotal := h.chunkPlan(row)
	if idx >= chunkTotal {
		writeErr(w, newErr(ErrBadRequest,
			fmt.Sprintf("chunk idx %d 越界(chunk_total=%d,由声明 size 与片长 %d 算出)", idx, chunkTotal, chunkSize)))
		return
	}
	// 本片声明上界:非末片=chunk_size,末片=size-(total-1)*chunk_size。先限长读入
	// 内存(至多 chunk_size+1 字节以识别超限),超界即拒——超限分片绝不落盘
	// (原实现先落盘再判 n>ChunkSizeBytes,已把坏片写进磁盘,且字节数未与声明对账)。
	expect := chunkSize
	if idx == chunkTotal-1 {
		expect = row.Size - int64(chunkTotal-1)*chunkSize
	}
	// 水位门(Q14 修复):putChunk 原无任何 storageCheck,长上传会话在 initiate 之后
	// 水位继续上涨也无人拦,可逐片叠加绕过写满保护;此处按本片声明上界复检(与
	// initiate 同语义 → 507 ERR_STORAGE_FULL)。超水位即拒,不落盘、不记账。
	if e := h.storageCheck(expect); e != nil {
		writeErr(w, e)
		return
	}
	buf, err := io.ReadAll(io.LimitReader(r.Body, chunkSize+1))
	if err != nil {
		writeErr(w, newErr(ErrInternal, "读分片: "+err.Error()))
		return
	}
	if int64(len(buf)) > expect {
		writeErr(w, newErr(ErrFileTooLarge,
			fmt.Sprintf("分片 idx=%d 实收 %d 字节超声明上界 %d(不落盘)", idx, len(buf), expect)))
		return
	}
	hasher := sha256.New()
	hasher.Write(buf)
	n, err := h.blobs.writeChunk(id, idx, bytes.NewReader(buf))
	if err != nil {
		writeErr(w, newErr(ErrInternal, "分片落盘: "+err.Error()))
		return
	}
	if err := recordChunk(r.Context(), h.db, id, idx, n, hex.EncodeToString(hasher.Sum(nil)), h.clock()); err != nil {
		writeErr(w, newErr(ErrInternal, "file_chunks 记账: "+err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"file_id": id, "idx": idx, "size": n, "received": true,
	})
}

// complete POST /files/{id}/complete(§5.1):整体 sha256 校验。
// 步骤:①状态须 uploading → ②分片连续性/总量对账(缺 idx 或 Σsize≠声明 size
// → 缺口 idx 计入 bad_chunks)→ ③按 idx 升序流式重算整体 sha256 比对声明值
// (不符 → ERR_HASH_MISMATCH + bad_chunks,精确定位法见下)→ ④合并主对象
// (mergeMain tmp+rename 原子落位)→ ⑤删分片目录 → ⑥DB uploading→ready。
// 顺序裁决:物理合并成功后才翻 DB 状态(避免 ready 但无主对象的孤儿);若 ⑥ 失败,
// 主对象已就位、行仍 uploading → 24h GC 回收,客户端重新 initiate 重传,无脏读。
// bad_chunks 定位(v1 冻结,§5.1):优先用请求体逐片声明 hash 与服务侧记录比对;
// 无声明则用 file_chunks.hash 与现场重算的分片 hash 比对(检出磁盘位翻转/写坏);
// 两者都检不出的「内容一致但整体不符」= 客户端 initiate 声明错 → 回空列表,
// 语义为「无差异分片可重传,需重新 initiate」。
func (h *Handler) complete(w http.ResponseWriter, r *http.Request, id string) {
	uid, e := h.user(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	// 限速闸(补线):complete 是逐请求控制面,按操作者计 KindHTTP 档。
	if !h.gate(w, uid, h.allowIn) {
		return
	}
	if !validFileID(id) {
		writeErr(w, newErr(ErrFileNotFound, "file_id 非法"))
		return
	}
	var req CompleteRequest
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req) // 允许空体(只验 initiate 声明)
	row, e := h.loadOwnedFile(r.Context(), id, uid)
	if e != nil {
		writeErr(w, e)
		return
	}
	// 幂等:已 ready/linked → 直接回 ready(§5.1 客户端可安全忽略重复 complete)
	if row.Status != "uploading" {
		writeJSON(w, http.StatusOK, map[string]any{
			"file_id": id, "status": row.Status, "thumb_status": h.thumbStatusOf(row),
		})
		return
	}
	declared := strings.ToLower(req.SHA256)
	if declared == "" {
		declared = row.SHA256
	}
	if len(declared) != hex64 {
		writeErr(w, newErr(ErrBadRequest, "sha256 须 64 hex"))
		return
	}
	// 片长/片数与 putChunk 同源:取 files.chunk_size(0 回配置),审计 H-2。
	chunkSize, chunkTotal := h.chunkPlan(row)
	if chunkTotal <= 0 || chunkTotal > maxChunksPerFile {
		writeErr(w, newErr(ErrBadRequest, fmt.Sprintf("分片总数超过上限(%d)", maxChunksPerFile)))
		return
	}
	idxs, hashes, sizes, sum, err := chunkDigests(r.Context(), h.db, id)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "读 file_chunks: "+err.Error()))
		return
	}
	if len(hashes) == 0 {
		writeErr(w, newErr(ErrHashMismatch, "未收到任何分片").
			with(map[string]any{"bad_chunks": []int{}}))
		return
	}
	// ② 覆盖 + 片长对账(缺口/多余/错长都算 bad_chunks):idx 必须恰好覆盖
	// 0..chunk_total-1,非末片字节数=片长,末片=size-(total-1)*片长。
	bad := reconcileChunks(idxs, sizes, row.Size, chunkSize, chunkTotal)
	// ③ 逐片实测 vs 服务侧记录(检出磁盘写坏);同时累加整体哈希。
	// 实测按物理 idx 0..total-1 读取,故服务侧记录也要按 idx 摆位后再比
	// (DB 行可能稀疏,按切片位置直接比会错位)。
	per, overall, e := h.digestChunks(id, chunkTotal)
	if e != nil {
		writeErr(w, e)
		return
	}
	stored := make([]string, chunkTotal)
	for i, idx := range idxs {
		if idx >= 0 && idx < chunkTotal {
			stored[idx] = hashes[i]
		}
	}
	for i := 0; i < chunkTotal; i++ {
		if per[i] != stored[i] && !containsInt(bad, i) {
			bad = append(bad, i)
		}
	}
	// 客户端声明优先:req.Chunks[idx].hash ≠ 服务侧实测 → 该片需重传
	for _, c := range req.Chunks {
		if c.Idx < 0 || c.Idx >= chunkTotal {
			if !containsInt(bad, c.Idx) {
				bad = append(bad, c.Idx) // 声明了不存在的片
			}
			continue
		}
		if strings.ToLower(c.Hash) != per[c.Idx] && !containsInt(bad, c.Idx) {
			bad = append(bad, c.Idx)
		}
	}
	if sum != row.Size || overall != declared || len(bad) > 0 {
		if len(bad) == 0 {
			// 整体不符且逐片一致=差异不可定位(如 initiate 声明错)→ 全片重传(§5.1 可行动语义)
			for i := 0; i < chunkTotal; i++ {
				bad = append(bad, i)
			}
		}
		_ = h.blobs.writeState(id, per) // sidecar 存实测逐片哈希,重启不丢
		sortInts(bad)
		extra := map[string]any{"bad_chunks": bad, "expected_sha256": declared, "actual_sha256": overall}
		writeErr(w, newErr(ErrHashMismatch, "整体 sha256 校验不符(§5.1);仅重传 bad_chunks 后重试 complete").with(extra))
		return
	}
	// ④ 合并主对象(按 idx 升序拼 0..chunk_total-1,片长不参与合并)
	total, err := h.blobs.mergeMain(id, chunkTotal)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "合并主对象: "+err.Error()))
		return
	}
	if total != row.Size {
		writeErr(w, newErr(ErrHashMismatch, "合并字节数与声明不符").
			with(map[string]any{"bad_chunks": []int{}, "actual_size": total}))
		return
	}
	// ⑤ 分片先删(Q13/§5.2 顺序:分片先、主对象后)
	if err := h.blobs.dropChunks(id); err != nil {
		writeErr(w, newErr(ErrInternal, "清分片: "+err.Error()))
		return
	}
	// ⑥ DB uploading→ready(completed_at 起算 48h GC);sha256 以服务端对已落盘字节
	// 重算的 overall 为准回写(C3:客户端请求体 sha256 仅作校验,不得让它覆盖声明后
	// 又不回写,否则 files.sha256 停在 initiate 声明值)。
	if err := h.db.CompleteFile(r.Context(), id, overall, h.clock().Unix()); err != nil {
		writeErr(w, newErr(ErrInternal, "置 ready: "+err.Error()))
		return
	}
	// Q12:complete 成功后异步生成两档缩略图(256/1024,仅 image/jpeg|png|gif)。
	// H-8:入有界 worker 池(2 并发/队列 64),失败不阻塞 complete;
	// 生成器自身落终态标记(none/failed),thumb_status 由 mime+产物+标记推导。
	if thumbableMIME(row.MIME.String) {
		h.enqueueThumb(id, h.blobs.mainPath(id))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"file_id": id, "status": "ready", "size": total,
		"thumb_status": h.thumbStatusOf(row),
	})
}

// --------------------------------------------------------- hold/release/download

// hold POST /files/{id}/hold:续命 config.Files.GCHoldDuration(默认 30 天,对齐
// client_msg_id 幂等窗 Q13),GC 免疫(TV-09);重复 hold 顺延(幂等)。
// E-5C:原 holdDays=30 与 initiate 的 cfg.Files.GCHoldDuration 双源,已统一。
func (h *Handler) hold(w http.ResponseWriter, r *http.Request, id string) {
	uid, e := h.user(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	// 限速闸(补线):hold 是逐请求控制面,按操作者计 KindHTTP 档。
	if !h.gate(w, uid, h.allowIn) {
		return
	}
	if !validFileID(id) {
		writeErr(w, newErr(ErrFileNotFound, "file_id 非法"))
		return
	}
	row, e := h.loadOwnedFile(r.Context(), id, uid)
	if e != nil {
		writeErr(w, e)
		return
	}
	if row.Status == "deleted" { // 防御:loadOwnFile 已拦截墓碑
		writeErr(w, errFileDeleted(row.Name, row.Size))
		return
	}
	// 续命量读 config.Files.GCHoldDuration(与 initiate 的 expect_message hold 同源;
	// 0 会在 Validate 被拒,故此处直接用)。
	until := h.clock().Add(h.cfg.Files.GCHoldDuration.Duration).Unix()
	// reason=manual(用户主动 hold):store.HoldFile 枚举只认 manual|expect_message,
	// 原传 "outbox" 不在枚举内 → HoldFile 恒返错 → hold 端点 500(修复)。
	if err := h.db.HoldFile(r.Context(), id, until, "manual"); err != nil {
		writeErr(w, newErr(ErrInternal, "hold: "+err.Error()))
		return
	}
	// 审计(接线②):hold=资源操作,admin_op,security=false(非安全事件)。
	h.auditOp(uid, audit.ActionAdminOp, "file:"+id, false)
	writeJSON(w, http.StatusOK, map[string]any{"file_id": id, "status": row.Status, "hold_until": until})
}

// release POST /files/{id}/release:主动解 hold,回到正常 GC 考核(Q13)。
func (h *Handler) release(w http.ResponseWriter, r *http.Request, id string) {
	uid, e := h.user(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	// 限速闸(补线):release 是逐请求控制面,按操作者计 KindHTTP 档。
	if !h.gate(w, uid, h.allowIn) {
		return
	}
	if !validFileID(id) {
		writeErr(w, newErr(ErrFileNotFound, "file_id 非法"))
		return
	}
	if _, e := h.loadOwnedFile(r.Context(), id, uid); e != nil {
		writeErr(w, e)
		return
	}
	if err := releaseHold(r.Context(), h.db, id); err != nil {
		writeErr(w, newErr(ErrInternal, "release: "+err.Error()))
		return
	}
	// 审计(接线②):release=资源操作,admin_op,security=false。
	h.auditOp(uid, audit.ActionAdminOp, "file:"+id, false)
	writeJSON(w, http.StatusOK, map[string]any{"file_id": id, "hold_until": nil})
}

// download GET /files/{id}:鉴权=属主或(文件已挂接且请求者为该会话成员)(§5.4,
// 经 loadOwnFile);Range/条件请求经 http.ServeContent 原生支持(ETag=内容 sha256)。
func (h *Handler) download(w http.ResponseWriter, r *http.Request, id string) {
	uid, e := h.user(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	// 限速闸(补线):下载是逐请求数据面,按操作者计 KindHTTP 档(240/min,
	// 足够覆盖 Range 分段/相册批量,异常批量拉取被令牌桶挡住)。
	if !h.gate(w, uid, h.allowIn) {
		return
	}
	if !validFileID(id) {
		writeErr(w, newErr(ErrFileNotFound, "file_id 非法"))
		return
	}
	row, e := h.loadOwnFile(r.Context(), id, uid)
	if e != nil {
		writeErr(w, e)
		return
	}
	switch row.Status {
	case "deleted": // 防御:loadOwnFile 已拦截墓碑(410 + name/size,不读盘)
		writeErr(w, errFileDeleted(row.Name, row.Size))
		return
	case "uploading":
		writeErr(w, newErr(ErrFileNotReady, "文件未 complete(§5.1)"))
		return
	}
	f, err := h.blobs.openMain(id)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "打开主对象: "+err.Error()))
		return
	}
	defer f.Close()
	w.Header().Set("ETag", `"`+row.SHA256+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", "attachment")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	// 审计(Q9:下载=资源离开服务端,安全事件必录)。属主与「已挂接文件的会话
	// 成员」都会落一行,actor=实际请求者(非属主时即是越权可观测面)。
	h.auditOp(uid, ActionFileDownload, "file:"+id, true)
	http.ServeContent(w, r, id, time.Time{}, f) // ModTime 置零跳过日期条件
}

// ---------------------------------------------------------------- 对账辅助

// reconcileChunks 覆盖 + 片长对账(审计 H-2)。规则由 initiate 落库的片长决定:
//   - idx 必须恰好覆盖 0..chunkTotal-1(缺片/重复/越界都进 bad_chunks);
//   - 非末片字节数 = chunkSize,末片 = declared-(chunkTotal-1)*chunkSize。
//
// 旧实现(gapChunks)拿「首片长度」当片长、且只按位置比对,既无法检出稀疏缺片,
// 也无法在自定义片长下与 initiate 的 chunk_total 对齐。sum 由调用方另行校验。
func reconcileChunks(idxs []int, sizes []int64, declared, chunkSize int64, chunkTotal int) []int {
	bad := make([]int, 0, 2)
	if chunkTotal <= 0 {
		return bad
	}
	seen := make([]bool, chunkTotal)
	for i, idx := range idxs {
		if idx < 0 || idx >= chunkTotal { // 落库片号越界(理论上 putChunk 已拦)
			bad = append(bad, idx)
			continue
		}
		if seen[idx] { // 同 idx 多行(PK 已防,防御性保留)
			bad = append(bad, idx)
			continue
		}
		seen[idx] = true
		expect := chunkSize
		if idx == chunkTotal-1 {
			expect = declared - int64(chunkTotal-1)*chunkSize
		}
		if i < len(sizes) && sizes[i] != expect {
			bad = append(bad, idx)
		}
	}
	for i := 0; i < chunkTotal; i++ {
		if !seen[i] {
			bad = append(bad, i) // 缺口片:客户端只需补传这些 idx
		}
	}
	return bad
}

// digestChunks 逐片实测物理文件 sha256(与 DB 记录比对由调用方做)+ 顺序累加整体哈希;
// 物理片缺失记空串(≠记录哈希→自然进 bad_chunks),不中断流程。
func (h *Handler) digestChunks(id string, n int) ([]string, string, *APIError) {
	per := make([]string, n)
	overall := sha256.New()
	for i := 0; i < n; i++ {
		f, err := h.blobs.readChunkStream(id, i)
		if err != nil {
			per[i] = "" // 缺失→空串,调用方比对落 bad
			continue
		}
		hs := sha256.New()
		if _, err := io.Copy(io.MultiWriter(hs, overall), f); err != nil {
			f.Close()
			return nil, "", newErr(ErrInternal, "读分片: "+err.Error())
		}
		f.Close()
		per[i] = hex.EncodeToString(hs.Sum(nil))
	}
	return per, hex.EncodeToString(overall.Sum(nil)), nil
}

// containsInt 判片号是否已在 bad 表(§5.1 去重追加)。
func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// sortInts bad_chunks 升序输出(响应稳定,§5.1)。
func sortInts(a []int) { sort.Ints(a) }

// ------------------------------------------- 我的文件列表 / 删除(前端第三批 #4)

// fileListItem GET /files 单项(前端云盘页契约;字段顺序与文档一致)。
type fileListItem struct {
	ID string `json:"id"`
	// FileID 与 initiate/complete 等端点的主键名对齐(A§2.1):字段只增,
	// 客户端读哪个都行,不必再写 id↔file_id 归一(第三方客户端视角发现的三处不一致)。
	FileID      string `json:"file_id"`
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	MIME        string `json:"mime"`
	Status      string `json:"status"`
	ConvID      string `json:"conv_id"`    // 空串=未挂接会话(私有区)
	CreatedAt   int64  `json:"created_at"` // unix **毫秒**(库里是秒,出口统一毫秒,与消息面一致)
	HoldUntil   any    `json:"hold_until"` // null=无 hold;否则 unix 毫秒
	Pinned      bool   `json:"pinned"`     // true=个人云盘常驻(豁免 48h GC)
	ThumbStatus string `json:"thumb_status"`
}

// errFileDeleted 墓碑文件的读取拦截:410 + name/size。name/size 让前端在历史
// 消息里渲染「文件名 · 已删除」而不是「文件不存在」,并据此引导重传。
// retryable 不在 §7 表内 = false(客户端不得自动重试)。
func errFileDeleted(name string, size int64) *APIError {
	return newErr(ErrFileDeleted, "文件已删除(墓碑保留;历史消息仅展示,内容不可读取)").
		with(map[string]any{"name": name, "size": size})
}

// list GET /files?status=&limit=&cursor=:只列本人文件(前端第三批 #4)。
// status 仅 ready|linked|deleted(其它值=不限),uploading 永不入列;翻页是
// keyset(cursor=上一页最后一行的 id),语义见 store.ListFilesByOwner。
// 列表项 created_at/hold_until 为 unix 秒;conv_id 空串=未挂接。
func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	uid, e := h.user(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	// 限速闸:列表是逐请求读端点,与下载同档(KindHTTP);云盘页首屏 1 次/刷新,
	// 翻页各 1 次,240/min 足够。
	if !h.gate(w, uid, h.allowIn) {
		return
	}
	q := r.URL.Query()
	limit := 0
	if s := strings.TrimSpace(q.Get("limit")); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			writeErr(w, newErr(ErrBadRequest, "limit 须为非负整数"))
			return
		}
		limit = n
	}
	rows, next, err := h.db.ListFilesByOwner(r.Context(), uid, q.Get("status"), limit, q.Get("cursor"))
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列我的文件: "+err.Error()))
		return
	}
	items := make([]fileListItem, 0, len(rows)) // 空列表也回 [] 而非 null(前端免判空)
	for _, row := range rows {
		items = append(items, h.listItem(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": items, "next_cursor": next})
}

// listItem store.FileRow → 响应项(hold_until 无值时为 null,不落 0 假时刻)。
func (h *Handler) listItem(r store.FileRow) fileListItem {
	// 出口时间戳统一毫秒(库内 initiated_at/hold_until 是秒):前端只面对一种单位。
	var hold any
	if r.HoldUntil > 0 {
		hold = r.HoldUntil * 1000
	}
	return fileListItem{
		ID:          r.ID,
		FileID:      r.ID,
		Name:        r.Name,
		Size:        r.Size,
		MIME:        r.Mime,
		Status:      r.Status,
		ConvID:      r.ConvID,
		CreatedAt:   r.CreatedAt * 1000,
		HoldUntil:   hold,
		Pinned:      r.Pinned,
		ThumbStatus: h.listThumbStatus(r),
	}
}

// pin POST /files/{id}/pin:设置/取消云盘常驻标记({"pinned":true|false},缺省 true)。
func (h *Handler) pin(w http.ResponseWriter, r *http.Request, id string) {
	uid, e := h.user(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	if !h.gate(w, uid, h.allowIn) {
		return
	}
	if !validFileID(id) {
		writeErr(w, newErr(ErrFileNotFound, "file_id 非法"))
		return
	}
	var req struct {
		Pinned *bool `json:"pinned"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, bodyLimitJSON)).Decode(&req)
	}
	want := true
	if req.Pinned != nil {
		want = *req.Pinned
	}
	found, isOwner, status, err := h.db.SetFilePinned(r.Context(), id, uid, want)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "pin: "+err.Error()))
		return
	}
	if !found || !isOwner {
		writeErr(w, newErr(ErrFileNotFound, "file_id 不存在或无权限(§7)"))
		return
	}
	if status == "deleted" {
		row, re := h.loadOwnedFile(r.Context(), id, uid)
		if re != nil {
			writeErr(w, re)
			return
		}
		writeErr(w, errFileDeleted(row.Name, row.Size))
		return
	}
	if status == "uploading" {
		writeErr(w, newErr(ErrFileNotReady, "文件未就绪,无法设置常驻(complete 后再试)"))
		return
	}
	h.auditOp(uid, ActionFilePin, "file:"+id, false)
	writeJSON(w, http.StatusOK, map[string]any{"file_id": id, "pinned": want})
}

// copyFile POST /files/{id}/copy:把本人已有 ready/linked 文件复制出一条独立 ready 副本
// (优先同盘硬链接,零上传转发到另一会话)。
func (h *Handler) copyFile(w http.ResponseWriter, r *http.Request, srcID string) {
	uid, e := h.user(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	if !h.gate(w, uid, h.allowIn) {
		return
	}
	if !validFileID(srcID) {
		writeErr(w, newErr(ErrFileNotFound, "file_id 非法"))
		return
	}
	srcRow, e := h.loadOwnedFile(r.Context(), srcID, uid)
	if e != nil {
		writeErr(w, e)
		return
	}
	if srcRow.Status != "ready" && srcRow.Status != "linked" {
		writeErr(w, newErr(ErrFileNotReady, "文件未就绪,无法复制"))
		return
	}
	newID, err := newFileID()
	if err != nil {
		writeErr(w, newErr(ErrInternal, "生成 file_id: "+err.Error()))
		return
	}
	// 水位检查只在硬链接失败、回退真实拷贝前执行(硬链接零磁盘增长,写保护档
	// 也应允许零上传转发);硬链成功路径不调用 checkBeforeCopy。
	if err := h.blobs.cloneMain(srcID, newID, func() error {
		if ae := h.storageCheck(srcRow.Size); ae != nil {
			return ae
		}
		return nil
	}); err != nil {
		var ae *APIError
		if errors.As(err, &ae) {
			writeErr(w, ae)
			return
		}
		writeErr(w, newErr(ErrInternal, "复制主对象: "+err.Error()))
		return
	}
	// 缩略图硬链接/拷贝(best-effort)
	if thumbableMIME(srcRow.MIME.String) && h.thumbsReady(srcID) {
		for _, sz := range []int{thumbSizeSmall, thumbSizeLarge} {
			s := thumbPath(h.cfg.DataDir, srcID, sz)
			d := thumbPath(h.cfg.DataDir, newID, sz)
			if err := os.Link(s, d); err != nil {
				if in, oe := os.Open(s); oe == nil {
					if data, re := io.ReadAll(in); re == nil {
						_ = os.WriteFile(d, data, 0o600)
					}
					in.Close()
				}
			}
		}
	}
	now := h.clock()
	holdUntil := now.Add(h.cfg.Files.GCHoldDuration.Duration).Unix()
	_, name, mime, sum, size, err := h.db.CopyFileReadyWithQuota(
		r.Context(), srcID, newID, uid, "blobs/"+newID, now.Unix(), holdUntil, h.cfg.Files.UserQuotaBytes)
	if err != nil {
		_ = h.blobs.dropMain(newID)
		removeAllThumbs(h.cfg.DataDir, newID)
		if errors.Is(err, store.ErrQuotaExceeded) {
			writeErr(w, newErr(ErrQuotaExceeded, "用户云盘配额不足"))
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, newErr(ErrFileNotFound, "file_id 不存在或无权限(§7)"))
			return
		}
		writeErr(w, newErr(ErrInternal, "复制文件落库: "+err.Error()))
		return
	}
	// M-13:源缩略图尚未就绪/生成失败时,副本需自行入队生成,否则副本永远
	// 没有缩略图产物与终态标记(listThumbStatus 恒 generating)。
	if thumbableMIME(mime) && !h.thumbsReady(newID) {
		h.enqueueThumb(newID, h.blobs.mainPath(newID))
	}
	h.auditOp(uid, ActionFileCopy, "file:"+newID, true)
	writeJSON(w, http.StatusCreated, map[string]any{
		"file_id": newID,
		"name":    name,
		"size":    size,
		"mime":    mime,
		"sha256":  sum,
		"status":  "ready",
	})
}

// listThumbStatus 列表页 thumb_status:墓碑不再有缩略图语义 → 空串;其余与
// complete/thumb 端点同源推导(mime + 产物 + 终态标记),不读 schema 的预留列
// (files.thumb_status 无写路径)。列表不判 generating 的超时兜底(需要
// completed_at,列表查询不取)——超时兜底仍由 thumb 端点/complete 承担。
func (h *Handler) listThumbStatus(r store.FileRow) string {
	if r.ThumbStatus != "" {
		return r.ThumbStatus
	}
	if r.Status == "deleted" {
		return ""
	}
	if !thumbableMIME(r.Mime) {
		return thumbStatusNone
	}
	if h.thumbsReady(r.ID) {
		return thumbStatusReady
	}
	if s := thumbTerminal(h.cfg.DataDir, r.ID); s != "" {
		return s
	}
	return thumbStatusGenerating
}

// deleteFile DELETE /files/{id}:属主删除(软删墓碑 + **立即**释放磁盘与配额)。
// 语义拍板:即使文件已被消息挂接(linked/ref_count>0)也照删,**不回 409**——
// 只是行不物理删(墓碑),历史消息里的附件仍能显示「文件名 · 已删除」。
// 应答:{id,status:"deleted",freed_bytes};已删重删幂等 200/freed_bytes=0。
// 状态码:404=行不存在或 file_id 非法;403=行存在但请求者非属主(此时必须区分,
// 属主判定本身就要读到行,无法像下载那样对越权者一并回 404)。
func (h *Handler) deleteFile(w http.ResponseWriter, r *http.Request, id string) {
	uid, e := h.user(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	// 限速闸:删除是逐请求控制面(KindHTTP)。不另设更低档:云盘页批量清理
	// 几十个文件属正常操作,10/min 会误伤。
	if !h.gate(w, uid, h.allowIn) {
		return
	}
	if !validFileID(id) {
		writeErr(w, newErr(ErrFileNotFound, "file_id 非法"))
		return
	}
	found, isOwner, alreadyDeleted, path, size, err := h.db.MarkFileDeleted(
		r.Context(), id, uid, h.clock().Unix())
	if err != nil {
		writeErr(w, newErr(ErrInternal, "删除文件: "+err.Error()))
		return
	}
	switch {
	case !found:
		writeErr(w, newErr(ErrFileNotFound, "file_id 不存在(§7)"))
		return
	case !isOwner:
		writeErr(w, newErr(ErrScopeDenied, "只有文件属主可删除"))
		return
	case alreadyDeleted:
		// 幂等:重复删除回 200/freed_bytes=0(客户端重试/双击安全),不再动盘。
		writeJSON(w, http.StatusOK, map[string]any{
			"id": id, "status": "deleted", "freed_bytes": 0,
		})
		return
	}
	// 先翻状态(已提交)再删盘:崩溃最坏留下可回收的孤儿 blob(GC/巡检兜底),
	// 绝不会出现「行仍 ready、盘已删」→ 下载 500(与 GC 同一顺序裁决)。
	h.releaseFileBlobs(id, path)
	h.auditOp(uid, audit.ActionAdminOp, "file:"+id, false) // 资源操作,非安全事件
	writeJSON(w, http.StatusOK, map[string]any{
		"id": id, "status": "deleted", "freed_bytes": size,
	})
}

// releaseFileBlobs 立即释放墓碑文件的物理占用(删除语义:不等 30 天 tombstone
// 到期)。顺序同 GC(Q13):分片/临时文件先删,主对象后删;再按 files.path 兜底
// (存量库 path 可能是绝对路径或历史布局),ENOENT 一律视为已释放。缩略图是派生
// 产物,一并清掉(墓碑不再展示缩略图,留着只是孤儿)。失败只记日志:行已 flipped
// 为 deleted,孤儿 blob 由 GC/磁盘巡检回收;此处回 500 反而会让客户端以为没删掉。
func (h *Handler) releaseFileBlobs(id, path string) {
	if err := h.blobs.dropChunks(id); err != nil {
		log.Printf("files: %s 清分片失败(留待 GC 兜底): %v", id, err)
	}
	if err := h.blobs.dropMain(id); err != nil {
		log.Printf("files: %s 清主对象失败(留待 GC 兜底): %v", id, err)
	}
	if path != "" {
		p := path
		if !filepath.IsAbs(p) {
			p = filepath.Join(h.cfg.DataDir, p) // schema: path 是相对 DataDir 的存储路径
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("files: %s 按 files.path 删盘失败: %v", id, err)
		}
	}
	removeAllThumbs(h.cfg.DataDir, id)
}

// __APPEND__
