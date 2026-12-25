// nodes.go:应用自助节点端点(2026-12-24;docs/API.md §0.6 / PROTOCOL §3.3)。
//
//	GET    /v1/nodes             本人列表(admin 可 ?all=1)
//	POST   /v1/nodes/enroll      {name?, csr_pem, lan_csr_pem?}
//	POST   /v1/nodes/{id}/renew  {csr_pem, lan_csr_pem?}
//	DELETE /v1/nodes/{id}        软吊销(墓碑行保留)
//
// 鉴权/路由分发在 routes.go(用户自助面 requireUser + allowIn);本文件只做业务。
// 依赖装配失败(nodes/nodeCA nil)一律 500 fail-closed,不在请求路径隐式建 CA。
package adminapi

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"imtree/internal/audit"
	"imtree/internal/nodeid"
	"imtree/internal/pki"
	"imtree/internal/ratelimit"
	"imtree/internal/store"
)

// NodeEnrollStore 自助节点持久面(生产=*store.DB;测试可注入桩)。
type NodeEnrollStore interface {
	EnrollNode(ctx context.Context, rec store.NodeEnrollRecord, maxPerUser int) error
	ListEnrolledNodes(ctx context.Context, ownerID string, all bool) ([]store.NodeInfo, error)
	NodeEnrollState(ctx context.Context, nodeID string) (store.NodeEnrollState, error)
	RenewEnrolledNode(ctx context.Context, nodeID, requesterUID string, admin bool,
		pubkey, certSerial string, certExpiresAt int64,
		lanSerial string, lanExpiresAt int64, updateLan bool, now int64) (store.NodeEnrollState, error)
	RevokeEnrolledNode(ctx context.Context, nodeID, actorUID string, admin bool, now int64) (store.NodeRevokeResult, error)
	RevokeEnrolledNodesByOwner(ctx context.Context, ownerID, actorUID string, now int64) ([]string, error)
}

// NodeKicker 节点踢线收尾面(生产=api.Server.KickNode;未注入跳过即时踢线)。
type NodeKicker interface {
	KickNode(nodeID, reason string) int
}

var _ NodeEnrollStore = (*store.DB)(nil)

// nodeEnrollMaxPerUser 每用户活跃自助节点上限。
const nodeEnrollMaxPerUser = 8

// nodeEnrollMaxRetries nodeID 冲突时最多重生次数(初始 + 3 次重生)。
const nodeEnrollMaxRetries = 3

// nodeCertResponse 注册/续期响应(字段与 docs/API.md §0.6 一致)。
type nodeCertResponse struct {
	NodeID           string `json:"node_id"`
	Name             string `json:"name,omitempty"`
	Owner            string `json:"owner"`
	CertPEM          string `json:"cert_pem"`
	CAPEM            string `json:"ca_pem"`
	CertSerial       string `json:"cert_serial"`
	CertExpiresAt    string `json:"cert_expires_at"`
	LanCertPEM       string `json:"lan_cert_pem,omitempty"`
	LanCertSerial    string `json:"lan_cert_serial,omitempty"`
	LanCertExpiresAt string `json:"lan_cert_expires_at,omitempty"`
}

// nodeErr 判断装配是否可用(nil → 500 fail-closed)。
func (h *Handler) nodeEnrollReady(w http.ResponseWriter) bool {
	if h.nodes == nil || h.nodeCA == nil {
		writeErr(w, newErr(ErrInternal, "节点自助注册面未装配"))
		return false
	}
	return true
}

// nodeCallerAdmin 查当前用户角色(用于 admin 越权豁免与 ?all=1)。
func (h *Handler) nodeCallerAdmin(ctx context.Context, uid string) (bool, *APIError) {
	var role string
	err := h.users.QueryRow(ctx, `SELECT role FROM users WHERE id=?`, uid).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return false, newErr(ErrNotAuthenticated, "用户 %q 不存在", uid)
	}
	if err != nil {
		return false, newErr(ErrInternal, "查用户角色: %v", err)
	}
	return role == "admin", nil
}

// nodePubKeyHex 从新签叶证书提取 Ed25519 公钥(小写 hex)。
func nodePubKeyHex(certPEM []byte) (string, error) {
	leaf, err := pki.ParseLeafPEM(certPEM)
	if err != nil {
		return "", err
	}
	pub, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return "", errors.New("证书公钥不是 Ed25519")
	}
	return hex.EncodeToString(pub), nil
}

// nodeNameByID 取节点展示名(续期响应附带;失败返回空串)。
func (h *Handler) nodeNameByID(ctx context.Context, nodeID string) string {
	var name string
	if err := h.users.QueryRow(ctx, `SELECT name FROM nodes WHERE id=?`, nodeID).Scan(&name); err != nil {
		return ""
	}
	return name
}

// formatNodeUnixRFC3339 unix 秒 → RFC3339;<=0 → 空串。
func formatNodeUnixRFC3339(ts int64) string {
	if ts <= 0 {
		return ""
	}
	return time.Unix(ts, 0).UTC().Format(time.RFC3339)
}

// handleNodes 自助节点路由分发(调用方已通过 requireUser + allowIn)。
func (h *Handler) handleNodes(w http.ResponseWriter, r *http.Request, uid, rest string) {
	switch {
	case rest == "nodes":
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
				Error: newErr(ErrMethodNotAllowed, "method must be GET, got %s", r.Method)})
			return
		}
		h.listEnrolledNodes(w, r, uid)
	case rest == "nodes/enroll":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
				Error: newErr(ErrMethodNotAllowed, "method must be POST, got %s", r.Method)})
			return
		}
		h.enrollNode(w, r, uid)
	case strings.HasPrefix(rest, "nodes/"):
		path := strings.TrimPrefix(rest, "nodes/")
		if strings.HasSuffix(path, "/renew") {
			id := strings.TrimSuffix(path, "/renew")
			if strings.Contains(id, "/") || !nodeid.Valid(id) {
				writeErr(w, newErr(CodeBadRequest, "node id 非法"))
				return
			}
			if r.Method != http.MethodPost {
				writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
					Error: newErr(ErrMethodNotAllowed, "method must be POST, got %s", r.Method)})
				return
			}
			h.renewEnrolledNode(w, r, uid, id)
			return
		}
		if strings.Contains(path, "/") || path == "" {
			writeJSON(w, http.StatusNotFound, errEnvelope{
				Error: newErr(CodeBadRequest, "unknown route %q", r.URL.Path)})
			return
		}
		if !nodeid.Valid(path) {
			writeErr(w, newErr(CodeBadRequest, "node id 非法"))
			return
		}
		if r.Method != http.MethodDelete {
			writeJSON(w, http.StatusMethodNotAllowed, errEnvelope{
				Error: newErr(ErrMethodNotAllowed, "method must be DELETE, got %s", r.Method)})
			return
		}
		h.revokeEnrolledNode(w, r, uid, path)
	default:
		writeJSON(w, http.StatusNotFound, errEnvelope{
			Error: newErr(CodeBadRequest, "unknown route %q", r.URL.Path)})
	}
}

// enrollNode POST /v1/nodes/enroll。
func (h *Handler) enrollNode(w http.ResponseWriter, r *http.Request, uid string) {
	if !h.nodeEnrollReady(w) {
		return
	}
	// 防刷:用户 + 来源 IP 双键复用 KindLogin 档(两个键都必须放行)。
	if h.limiter != nil {
		ok, afterMs := h.limiter.Allow(ratelimit.KindLogin, "node-enroll:"+uid)
		if ok {
			ok, afterMs = h.limiter.Allow(ratelimit.KindLogin, "node-enroll-ip:"+h.clientIP(r))
		}
		if !ok {
			writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
			return
		}
	}
	var req struct {
		NodeID    string `json:"node_id"` // 忽略:服务端统一分配
		Name      string `json:"name"`
		CSRPEM    string `json:"csr_pem"`
		LanCSRPEM string `json:"lan_csr_pem"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if strings.TrimSpace(req.CSRPEM) == "" {
		writeErr(w, newErr(CodeBadRequest, "csr_pem 不能为空"))
		return
	}
	name := strings.TrimSpace(req.Name)
	if utf8.RuneCountInString(name) > 64 {
		writeErr(w, newErr(CodeBadRequest, "name 不能超过 64 个字符"))
		return
	}
	ctx := r.Context()

	var lastErr error
	for attempt := 0; attempt <= nodeEnrollMaxRetries; attempt++ {
		nodeID, err := nodeid.NewAppID()
		if err != nil {
			writeErr(w, newErr(ErrInternal, "生成节点 id: %v", err))
			return
		}
		certPEM, certSerial, certExp, err := h.nodeCA.SignCSR(pki.CSRSignRequest{
			CSR:        []byte(req.CSRPEM),
			CommonName: nodeID,
			ClientOnly: true,
		})
		if err != nil {
			writeErr(w, newErr(CodeBadRequest, "CSR 非法: %v", err))
			return
		}
		pubHex, err := nodePubKeyHex(certPEM)
		if err != nil {
			writeErr(w, newErr(ErrInternal, "读取新签证书公钥: %v", err))
			return
		}
		var (
			lanPEM    []byte
			lanSerial string
			lanExp    time.Time
			hasLan    bool
		)
		if strings.TrimSpace(req.LanCSRPEM) != "" {
			lanPEM, lanSerial, lanExp, err = h.nodeCA.SignCSR(pki.CSRSignRequest{
				CSR:        []byte(req.LanCSRPEM),
				CommonName: nodeID,
				DNSNames:   []string{nodeID},
				ServerOnly: true,
			})
			if err != nil {
				writeErr(w, newErr(CodeBadRequest, "LAN CSR 非法: %v", err))
				return
			}
			hasLan = true
		}
		displayName := name
		if displayName == "" {
			displayName = nodeID
		}
		rec := store.NodeEnrollRecord{
			ID:            nodeID,
			Name:          displayName,
			OwnerID:       uid,
			EnrolledBy:    uid,
			PubKey:        pubHex,
			CertSerial:    certSerial,
			CertExpiresAt: certExp.Unix(),
			Now:           h.now().Unix(),
		}
		if hasLan {
			rec.LanCertSerial = lanSerial
			rec.LanCertExpiresAt = lanExp.Unix()
		}
		err = h.nodes.EnrollNode(ctx, rec, nodeEnrollMaxPerUser)
		if errors.Is(err, store.ErrNodeExists) {
			lastErr = err
			continue // 重新生成 nodeID
		}
		if errors.Is(err, store.ErrNodeLimit) {
			writeErr(w, newErr(CodeBadRequest, "节点数已达上限(%d)", nodeEnrollMaxPerUser))
			return
		}
		if err != nil {
			writeErr(w, newErr(ErrInternal, "写节点: %v", err))
			return
		}
		h.auditOp(uid, audit.ActionNodeEnroll, "node:"+nodeID, true)
		resp := nodeCertResponse{
			NodeID:        nodeID,
			Name:          displayName,
			Owner:         "user:" + uid,
			CertPEM:       string(certPEM),
			CAPEM:         string(h.nodeCA.RootPEM()),
			CertSerial:    certSerial,
			CertExpiresAt: certExp.UTC().Format(time.RFC3339),
		}
		if hasLan {
			resp.LanCertPEM = string(lanPEM)
			resp.LanCertSerial = lanSerial
			resp.LanCertExpiresAt = lanExp.UTC().Format(time.RFC3339)
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	_ = lastErr
	writeErr(w, newErr(ErrConflict, "节点 ID 冲突,请重试"))
}

// listEnrolledNodes GET /v1/nodes。
func (h *Handler) listEnrolledNodes(w http.ResponseWriter, r *http.Request, uid string) {
	if !h.nodeEnrollReady(w) {
		return
	}
	all := false
	if r.URL.Query().Get("all") == "1" {
		isAdmin, e := h.nodeCallerAdmin(r.Context(), uid)
		if e != nil {
			writeErr(w, e)
			return
		}
		all = isAdmin
	}
	rows, err := h.nodes.ListEnrolledNodes(r.Context(), uid, all)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "列节点: %v", err))
		return
	}
	out := make([]map[string]any, 0, len(rows))
	for _, n := range rows {
		item := map[string]any{
			"id":              n.ID,
			"name":            n.Name,
			"owner":           "user:" + n.OwnerID,
			"online":          n.Online,
			"tunnel_status":   n.TunnelStatus,
			"last_seen":       n.LastSeen,
			"cert_expires_at": formatNodeUnixRFC3339(n.CertExpiresAt),
			"created_at":      n.CreatedAt,
		}
		if n.LanCertExpiresAt > 0 {
			item["lan_cert_expires_at"] = formatNodeUnixRFC3339(n.LanCertExpiresAt)
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
}

// renewEnrolledNode POST /v1/nodes/{id}/renew。
func (h *Handler) renewEnrolledNode(w http.ResponseWriter, r *http.Request, uid, nodeID string) {
	if !h.nodeEnrollReady(w) {
		return
	}
	// 防刷:与 enroll 同档(用户 + 来源 IP 双键,KindLogin);续期也是证书签发面。
	if h.limiter != nil {
		ok, afterMs := h.limiter.Allow(ratelimit.KindLogin, "node-renew:"+uid)
		if ok {
			ok, afterMs = h.limiter.Allow(ratelimit.KindLogin, "node-renew-ip:"+h.clientIP(r))
		}
		if !ok {
			writeErr(w, newErr(ErrRateLimited, "too many requests, retry after %dms", afterMs))
			return
		}
	}
	var req struct {
		CSRPEM    string `json:"csr_pem"`
		LanCSRPEM string `json:"lan_csr_pem"`
	}
	if e := decode(r, &req); e != nil {
		writeErr(w, e)
		return
	}
	if strings.TrimSpace(req.CSRPEM) == "" {
		writeErr(w, newErr(CodeBadRequest, "csr_pem 不能为空"))
		return
	}
	ctx := r.Context()
	isAdmin, e := h.nodeCallerAdmin(ctx, uid)
	if e != nil {
		writeErr(w, e)
		return
	}
	// 先校验存在性、吊销状态与归属权,再消耗 CA 签发 CSR(防未授权触发签发)。
	pre, err := h.nodes.NodeEnrollState(ctx, nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNodeNotFound) {
			writeErr(w, newErr(ErrNotFound, "节点不存在"))
			return
		}
		writeErr(w, newErr(ErrInternal, "查节点状态: %v", err))
		return
	}
	if !pre.Found || pre.EnrollmentSource != "self" {
		writeErr(w, newErr(ErrNotFound, "节点不存在"))
		return
	}
	if pre.Revoked {
		writeErr(w, newErr(ErrScopeDenied, "节点已吊销"))
		return
	}
	if !isAdmin && pre.EnrolledBy != uid {
		writeErr(w, newErr(ErrScopeDenied, "该节点不属于当前用户"))
		return
	}
	certPEM, certSerial, certExp, err := h.nodeCA.SignCSR(pki.CSRSignRequest{
		CSR:        []byte(req.CSRPEM),
		CommonName: nodeID,
		ClientOnly: true,
	})
	if err != nil {
		writeErr(w, newErr(CodeBadRequest, "CSR 非法: %v", err))
		return
	}
	pubHex, err := nodePubKeyHex(certPEM)
	if err != nil {
		writeErr(w, newErr(ErrInternal, "读取新签证书公钥: %v", err))
		return
	}
	var (
		lanPEM    []byte
		lanSerial string
		lanExp    time.Time
		updateLan bool
	)
	if strings.TrimSpace(req.LanCSRPEM) != "" {
		lanPEM, lanSerial, lanExp, err = h.nodeCA.SignCSR(pki.CSRSignRequest{
			CSR:        []byte(req.LanCSRPEM),
			CommonName: nodeID,
			DNSNames:   []string{nodeID},
			ServerOnly: true,
		})
		if err != nil {
			writeErr(w, newErr(CodeBadRequest, "LAN CSR 非法: %v", err))
			return
		}
		updateLan = true
	}
	st, err := h.nodes.RenewEnrolledNode(ctx, nodeID, uid, isAdmin,
		pubHex, certSerial, certExp.Unix(),
		lanSerial, lanExp.Unix(), updateLan, h.now().Unix())
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNodeNotFound):
			writeErr(w, newErr(ErrNotFound, "节点不存在"))
		case errors.Is(err, store.ErrNodeNotOwned):
			writeErr(w, newErr(ErrScopeDenied, "该节点不属于当前用户"))
		case errors.Is(err, store.ErrNodeRevoked):
			writeErr(w, newErr(ErrScopeDenied, "节点已吊销"))
		default:
			writeErr(w, newErr(ErrInternal, "续期节点: %v", err))
		}
		return
	}
	if h.nodeKicker != nil {
		h.nodeKicker.KickNode(nodeID, "renewed")
	}
	h.auditOp(uid, audit.ActionNodeRenew, "node:"+nodeID, true)
	resp := nodeCertResponse{
		NodeID:        nodeID,
		Name:          h.nodeNameByID(ctx, nodeID),
		Owner:         "user:" + st.OwnerID,
		CertPEM:       string(certPEM),
		CAPEM:         string(h.nodeCA.RootPEM()),
		CertSerial:    certSerial,
		CertExpiresAt: certExp.UTC().Format(time.RFC3339),
	}
	if updateLan {
		resp.LanCertPEM = string(lanPEM)
		resp.LanCertSerial = lanSerial
		resp.LanCertExpiresAt = lanExp.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, resp)
}

// revokeEnrolledNode DELETE /v1/nodes/{id}。
func (h *Handler) revokeEnrolledNode(w http.ResponseWriter, r *http.Request, uid, nodeID string) {
	if !h.nodeEnrollReady(w) {
		return
	}
	ctx := r.Context()
	isAdmin, e := h.nodeCallerAdmin(ctx, uid)
	if e != nil {
		writeErr(w, e)
		return
	}
	res, err := h.nodes.RevokeEnrolledNode(ctx, nodeID, uid, isAdmin, h.now().Unix())
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNodeNotFound):
			writeErr(w, newErr(ErrNotFound, "节点不存在"))
		case errors.Is(err, store.ErrNodeNotOwned):
			writeErr(w, newErr(ErrScopeDenied, "该节点不属于当前用户"))
		default:
			writeErr(w, newErr(ErrInternal, "吊销节点: %v", err))
		}
		return
	}
	if len(res.TempShareIDs) > 0 {
		h.closeTempShares(uid, "owner", "node_revoked", res.TempShareIDs)
	}
	kicked := false
	if h.nodeKicker != nil {
		kicked = h.nodeKicker.KickNode(nodeID, "revoked") > 0
	}
	h.auditOp(uid, audit.ActionNodeRevoke, "node:"+nodeID, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"id": nodeID, "revoked": true, "kicked": kicked,
	})
}
