// conv_files.go:会话附件列表(2026-12-10)。
//
//	GET /v1/convs/{id}/files?kind=all|image|file&q=<子串>&limit=50&cursor=<seq>
//	  → {files:[{file_id,name,mime,size,kind,thumb_status,seq,sender_id,msg_ts}],next_cursor:""}
//
// 权限:仅该会话成员;非成员与已解散会话一律 404 ERR_NOT_FOUND(不区分,
// 抗枚举)。鉴权顺序同 convResources:requireUser 已在路由前完成,这里只做
// 成员判定。数据面由 *store.DB.ListConvFiles 提供(已删文件/已撤回消息在
// store 层严格过滤)。
package adminapi

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"imtree/internal/store"
)

// convFilesStore 会话附件数据面(生产=*store.DB;测试可注入同签名桩)。
// 装配惰形式与 convResources 一致:优先直接断言 h.users,未装配则 500,
// 不做静默降级(避免把「功能未接线」伪装成空列表)。
type convFilesStore interface {
	ListConvFiles(ctx context.Context, convID, kind, q string, limit int, beforeSeq int64) ([]store.ConvFileRow, int64, error)
}

// 编译期接线断言:生产数据面签名漂移在编译期暴露。
var _ convFilesStore = (*store.DB)(nil)

// 分页口径与 HTTP 契约:默认 50,取值 1..200,越界一律 400(不静默夹取,
// 让调用方尽早发现参数错误)。store 层另有防御性夹取。
const (
	convFilesDefaultLimit = 50
	convFilesMaxLimit     = 200
)

// convFilesJSON GET /v1/convs/{id}/files 响应。next_cursor 是**字符串**:
// 有更多页时为最后一条的消息 seq(十进制),无更多为空串(与响应示例及
// 其它游标端点一致,避免同一 JSON 字段出现数字/字符串两种类型)。
type convFilesJSON struct {
	Files      []store.ConvFileRow `json:"files"`
	NextCursor string              `json:"next_cursor"`
}

// convFiles GET /v1/convs/{id}/files。
func (h *Handler) convFiles(w http.ResponseWriter, r *http.Request, uid, convID string) {
	if r.Method != http.MethodGet {
		writeErr(w, newErr(ErrMethodNotAllowed, "method must be GET, got %s", r.Method))
		return
	}
	// 成员判定兼作解散判定:解散会清空成员关系,原成员同样 404。
	member, wired, err := h.convMembership(r.Context(), convID, uid)
	if !wired {
		writeErr(w, newErr(ErrInternal, "会话成员判定面未装配"))
		return
	}
	if err != nil {
		writeErr(w, newErr(ErrInternal, "会话成员判定: %v", err))
		return
	}
	if !member {
		writeErr(w, newErr(ErrNotFound, "会话不存在或你不是成员"))
		return
	}

	fs, ok := h.users.(convFilesStore)
	if !ok {
		writeErr(w, newErr(ErrInternal, "会话附件面未装配"))
		return
	}

	qv := r.URL.Query()
	kind := strings.TrimSpace(qv.Get("kind"))
	if kind == "" {
		kind = "all"
	}
	switch kind {
	case "all", "image", "file":
	default:
		writeErr(w, newErr(CodeBadRequest, "kind 必须为 all|image|file"))
		return
	}

	limit := convFilesDefaultLimit
	if s := strings.TrimSpace(qv.Get("limit")); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > convFilesMaxLimit {
			writeErr(w, newErr(CodeBadRequest, "limit 非法(需 1~%d 的整数)", convFilesMaxLimit))
			return
		}
		limit = n
	}

	beforeSeq := int64(0)
	if s := strings.TrimSpace(qv.Get("cursor")); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 1 {
			writeErr(w, newErr(CodeBadRequest, "cursor 非法(需正整数消息 seq)"))
			return
		}
		beforeSeq = n
	}

	rows, next, err := fs.ListConvFiles(r.Context(), convID, kind, strings.TrimSpace(qv.Get("q")), limit, beforeSeq)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列会话附件: %v", err))
		return
	}
	if rows == nil {
		rows = []store.ConvFileRow{}
	}
	nextCursor := ""
	if next > 0 {
		nextCursor = strconv.FormatInt(next, 10)
	}
	writeJSON(w, http.StatusOK, convFilesJSON{Files: rows, NextCursor: nextCursor})
}
