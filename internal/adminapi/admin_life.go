// admin_life.go:管理端生命周期/治理动作(docs/ADMIN-DESIGN.md §3 B1-B5)。
//
//	POST /v1/admin/users/{id}/disable   → 停用(标志位+吊销全部凭证+设备撤销+踢线)
//	POST /v1/admin/users/{id}/enable    → 恢复(只复位标志位,不恢复任何凭证)
//	POST /v1/admin/users/{id}/password  → 重置口令(明文仅回显一次)
//	POST /v1/admin/users/{id}/role      → 改角色(admin|member)
//	POST /v1/admin/users/{id}/kick      → 踢线(排障动作用;不动凭证)
//
// 鉴权/路由/限速已在 routes.go 前置(requireAdmin + allowIn),本文件只做业务护栏。
// 分工:凭证层的原子能力在 auth(RevokeAllForUser/SetPassword),这里负责「语义」
// (幂等/自锁护栏/审计/回执计数)。
package adminapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"imtree/internal/audit"
	"imtree/internal/auth"
	"imtree/internal/store"
)

// lifeMinPassword 重置口令的最小长度(与 auth.SetPassword 同口径)。
// 这里先判一次是为了给出干净的 400,而不是让凭证层的内部校验串透给客户端。
const lifeMinPassword = 8

// 踢线/停用下发的会话级错误(约定见 PROTOCOL §7;客户端据此提示并停止重连)。
const (
	lifeKickCodeDisabled = string(auth.ErrCodeAccountDisabled)
	lifeKickMsgDisabled  = "账号已被管理员停用"
	lifeKickCodeKick     = string(auth.ErrCodeSessionSuperseded)
	lifeKickMsgKick      = "管理员已将你踢下线"
)

// lifeMaxReasonRunes 停用原因入审计 detail 的长度上限:审计是哑管道,
// 不能让人把整篇文本塞进链里(也没必要——库里根本不存原因)。
const lifeMaxReasonRunes = 200

// lifeAdmin 管理数据面装配检查(nil=用了不实现 AdminStore 的测试桩)。
// 宁可 500 也不假装成功:管理动作的「成功」被读成「已止血」。
func (h *Handler) lifeAdmin() *APIError {
	if h.admin == nil {
		return newErr(ErrInternal, "管理数据面未装配(docs/ADMIN-DESIGN.md §3)")
	}
	return nil
}

// lifeAcct 账号治理面装配检查(同上,凭证面缺失不能静默跳过吊销)。
func (h *Handler) lifeAcct() *APIError {
	if h.acct == nil {
		return newErr(ErrInternal, "账号治理面未装配(docs/ADMIN-DESIGN.md §3)")
	}
	return nil
}

// lifeDecodeOptional 可选请求体:空体/纯空白 = 「未提供任何字段」。
// decode 遇空体会回 EOF 并报 400,而停用/重置口令都允许无体,故单独一版。
func lifeDecodeOptional(r *http.Request, v any) *APIError {
	if r.Body == nil {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, bodyLimit))
	if err != nil {
		return newErr(CodeBadRequest, "读取请求体: %v", err)
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields() // 同 decode:脏参数不许静默生效
	if err := dec.Decode(v); err != nil {
		return newErr(CodeBadRequest, "请求体 JSON 非法: %v", err)
	}
	return nil
}

// lifeAuditDetail 带精简 detail 的审计落盘(auditOp 不收 detail)。
// 只在「有 detail 才有意义」的动作(停用原因)使用;其余动作仍走 auditOp,
// 保持本包审计口径唯一。
func (h *Handler) lifeAuditDetail(actor, action, target, detail string, security bool) {
	if h.auditor == nil {
		return
	}
	_ = h.auditor.LogDetail(audit.NormalizeActor(actor), action, target, detail, security)
}

// lifeReasonDetail 停用原因 → 审计 detail JSON(空原因=空 detail,不写无意义的 {} )。
func lifeReasonDetail(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return ""
	}
	if r := []rune(reason); len(r) > lifeMaxReasonRunes {
		reason = string(r[:lifeMaxReasonRunes]) // 截断而非拒绝:原因只是备注
	}
	b, err := json.Marshal(map[string]string{"reason": reason})
	if err != nil {
		return ""
	}
	return string(b)
}

// lifeKickUser 按用户踢线(ukicker 优先:一次关掉该用户全部连接)。
// 返回被踢的连接数(未装配踢线面=0;此时靠凭证吊销在下次校验时自然失效)。
func (h *Handler) lifeKickUser(userID, code, msg string) int {
	if h.ukicker == nil {
		return 0
	}
	return h.ukicker.KickUser(userID, code, msg)
}

// disableUser POST /v1/admin/users/{id}/disable(B1)。
// 停用=四处同时生效:disabled 标志位、凭证全 revoked、设备全撤销、尽力踢线。
// 只置标志位会留下「界面已停用、旧 access 还能用」的假停用(access 是 JWT)。
func (h *Handler) disableUser(w http.ResponseWriter, r *http.Request, actor, id string) {
	if !checkPOST(w, r) {
		return
	}
	if e := h.lifeAdmin(); e != nil {
		writeErr(w, e)
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if e := lifeDecodeOptional(r, &req); e != nil {
		writeErr(w, e)
		return
	}

	// 自锁护栏:停用自己=立刻失去管理面入口(且凭证被吊销,无法自救)。
	if actor == id {
		writeErr(w, newErr(ErrScopeDenied, "不能停用自己的账号"))
		return
	}
	ctx := r.Context()
	found, changed, devices, tokens, err := h.admin.DisableUserAtomic(ctx, id, h.now().Unix())
	if err != nil {
		if errors.Is(err, store.ErrLastAdmin) {
			writeErr(w, newErr(ErrScopeDenied, "不能停用最后一个管理员"))
			return
		}
		writeErr(w, newErr(ErrInternal, "停用账号: %v", err))
		return
	}
	if !found {
		writeErr(w, newErr(ErrNotFound, "用户不存在"))
		return
	}
	// 停用用户：先级联撤销其签发/作为服务属主的全部临时分享并关闭活跃流
	// (确保在 RevokeEnrolledNodesByOwner 改写 temp_shares 之前收集并关闭内存活跃流)。
	if h.tempShares != nil {
		if ids, terr := h.tempShares.RevokeTempSharesForUser(ctx, id, "user_disabled", h.now().Unix()); terr == nil && len(ids) > 0 {
			h.closeTempShares(actor, "admin", "user_disabled", ids)
		}
	}
	// 停用用户:级联软吊销其活跃自助节点(仅 self;static/内置不触碰),并踢节点隧道。
	// 即使 !changed 也尝试级联(上次可能只停了账号,节点清理未完成)。
	var revokedNodes []string
	if h.nodes != nil {
		if ids, nerr := h.nodes.RevokeEnrolledNodesByOwner(ctx, id, actor, h.now().Unix()); nerr == nil {
			revokedNodes = ids
			for _, nid := range ids {
				if h.nodeKicker != nil {
					h.nodeKicker.KickNode(nid, "user_disabled")
				}
				h.auditOpDetail(actor, audit.ActionNodeRevoke, "node:"+nid,
					map[string]any{"reason": "user_disabled"}, true)
			}
		}
	}
	if !changed {
		// 幂等:状态未变就不重复吊销。重复吊销会把「本次撤销数」变成噪声,
		// 客户端也无从判断是否真的执行了。
		resp := map[string]any{
			"id": id, "disabled": true,
			"revoked_devices": 0, "revoked_tokens": 0, "kicked": 0,
		}
		if len(revokedNodes) > 0 {
			resp["revoked_nodes"] = revokedNodes
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	kicked := h.lifeKickUser(id, lifeKickCodeDisabled, lifeKickMsgDisabled)
	h.lifeAuditDetail(actor, audit.ActionUserDisable, "user:"+id, lifeReasonDetail(req.Reason), true)
	resp := map[string]any{
		"id": id, "disabled": true,
		"revoked_devices": devices, "revoked_tokens": tokens, "kicked": kicked,
	}
	if len(revokedNodes) > 0 {
		resp["revoked_nodes"] = revokedNodes
	}
	writeJSON(w, http.StatusOK, resp)
}

// enableUser POST /v1/admin/users/{id}/enable(B2)。
// 只复位 disabled 标志位,**不恢复任何凭证**(设计如此):恢复后用户必须重新
// 登录,管理员不能替用户把停用前的会话「复活」。
func (h *Handler) enableUser(w http.ResponseWriter, r *http.Request, actor, id string) {
	if !checkPOST(w, r) {
		return
	}
	if e := h.lifeAdmin(); e != nil {
		writeErr(w, e)
		return
	}
	ctx := r.Context()
	_, disabled, found, err := h.admin.UserAdminMeta(ctx, id)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "读取账号状态: %v", err))
		return
	}
	if !found {
		writeErr(w, newErr(ErrNotFound, "用户不存在"))
		return
	}
	if !disabled { // 幂等:已启用,不重复写库、不落审计
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "disabled": false})
		return
	}
	if _, _, err := h.admin.SetUserDisabled(ctx, id, false, h.now().Unix()); err != nil {
		writeErr(w, newErr(ErrInternal, "恢复账号: %v", err))
		return
	}
	h.auditOp(actor, audit.ActionUserEnable, "user:"+id, true)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "disabled": false})
}

// resetUserPassword POST /v1/admin/users/{id}/password(B4)。
// 口令为空(含 {"password":null} 或字段缺省)→ 生成一次性临时口令。
// 明文口令只在本次响应里回显一次:不写库、不进日志、不进审计 detail。
func (h *Handler) resetUserPassword(w http.ResponseWriter, r *http.Request, actor, id string) {
	if !checkPOST(w, r) {
		return
	}
	if e := h.lifeAdmin(); e != nil {
		writeErr(w, e)
		return
	}
	if e := h.lifeAcct(); e != nil {
		writeErr(w, e)
		return
	}
	var req struct {
		Password *string `json:"password"`
	}
	if e := lifeDecodeOptional(r, &req); e != nil {
		writeErr(w, e)
		return
	}

	ctx := r.Context()
	// 存在性前置判定:口令层对「不存在」只回 ERR_NOT_AUTHENTICATED(防枚举),
	// 管理面要的是 404 资源不存在,故先查一次。
	if _, _, found, err := h.admin.UserAdminMeta(ctx, id); err != nil {
		writeErr(w, newErr(ErrInternal, "读取账号状态: %v", err))
		return
	} else if !found {
		writeErr(w, newErr(ErrNotFound, "用户不存在"))
		return
	}

	generated := false
	var pwd string
	if req.Password == nil || strings.TrimSpace(*req.Password) == "" {
		p, err := h.acct.NewPassword()
		if err != nil {
			writeErr(w, newErr(ErrInternal, "生成临时口令: %v", err))
			return
		}
		pwd, generated = p, true
	} else {
		pwd = *req.Password
		if len([]rune(pwd)) < lifeMinPassword {
			writeErr(w, newErr(CodeBadRequest, "口令至少 %d 个字符", lifeMinPassword))
			return
		}
	}

	if err := h.acct.SetPassword(ctx, id, pwd); err != nil {
		// SetPassword 内部已吊销全部凭证;失败即没改成,码照 auth 映射(400/500)。
		writeErr(w, mapAuthErr(err))
		return
	}
	h.lifeKickUser(id, ErrTokenRevoked, "管理员已重置口令,请重新登录")
	h.auditOp(actor, audit.ActionUserPassword, "user:"+id, true) // 只记「谁重置了谁」,绝不带明文
	writeJSON(w, http.StatusOK, map[string]any{
		"id": id, "password": pwd, "generated": generated,
	})
}

// setUserRole POST /v1/admin/users/{id}/role(B3)。
// 角色只有 admin/member 两档(users.role CHECK 同口径);护栏三条:
// 不能改自己、停用账号先恢复、不能降级最后一个管理员。
func (h *Handler) setUserRole(w http.ResponseWriter, r *http.Request, actor, id string) {
	if !checkPOST(w, r) {
		return
	}
	if e := h.lifeAdmin(); e != nil {
		writeErr(w, e)
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	role := strings.TrimSpace(req.Role)
	if role != "admin" && role != "member" {
		writeErr(w, newErr(CodeBadRequest, `role 只能是 "admin" 或 "member",得到 %q`, req.Role))
		return
	}

	if actor == id {
		writeErr(w, newErr(ErrScopeDenied, "不能修改自己的角色"))
		return
	}
	ctx := r.Context()
	found, changed, err := h.admin.SetUserRoleAtomic(ctx, id, role)
	if err != nil {
		if errors.Is(err, store.ErrUserDisabled) {
			writeErr(w, newErr(CodeBadRequest, "账号已停用,请先恢复再改角色"))
			return
		}
		if errors.Is(err, store.ErrLastAdmin) {
			writeErr(w, newErr(ErrScopeDenied, "不能降级最后一个管理员"))
			return
		}
		writeErr(w, newErr(ErrInternal, "改角色: %v", err))
		return
	}
	if !found {
		writeErr(w, newErr(ErrNotFound, "用户不存在"))
		return
	}
	if !changed { // 幂等:状态未变不落库、不落审计
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "role": role})
		return
	}
	h.auditOp(actor, audit.ActionUserRoleChange, "user:"+id, true)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "role": role})
}

// kickUser POST /v1/admin/users/{id}/kick(B5)。
// 排障动作:**不动凭证**——踢掉当前连接,客户端重连仍可用(凭证没被吊销)。
// 要彻底止血(停号)用 disable;两者职责不能混(kick 若吊销凭证就无法用于
// 「怀疑连接僵死,让客户端重连一次」这类场景)。
func (h *Handler) kickUser(w http.ResponseWriter, r *http.Request, actor, id string) {
	if !checkPOST(w, r) {
		return
	}
	if e := h.lifeAdmin(); e != nil {
		writeErr(w, e)
		return
	}
	ctx := r.Context()
	detail, found, err := h.admin.AdminUserDetail(ctx, id)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "读取用户详情: %v", err))
		return
	}
	if !found {
		writeErr(w, newErr(ErrNotFound, "用户不存在"))
		return
	}

	kicked := 0
	if h.ukicker != nil {
		kicked = h.ukicker.KickUser(id, lifeKickCodeKick, lifeKickMsgKick)
	} else if h.kicker != nil {
		// 降级路径:只有按设备踢线面。已撤销设备没有活连接(踢它是空操作),
		// 仍逐台调用:回执的 kicked 就是本次覆盖的设备数,与「按用户踢」口径一致。
		for _, dev := range detail.Devices {
			h.kicker.KickDevice(id, dev.ID)
			kicked++
		}
	}

	h.auditOp(actor, audit.ActionUserKick, "user:"+id, true)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "kicked": kicked})
}
