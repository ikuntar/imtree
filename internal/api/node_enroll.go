// node_enroll.go:节点自助注册强制校验的公共消费面 + 节点踢线收尾。
//
// 自助注册(store.EnrollmentSource=="self")节点在 node_cert 鉴权、SVC_REG、
// LAN_AUTH_REQ 三处强制校验:未吊销、属主未停用、当前证书序列号与登记一致。
// legacy/静态节点(Found=false 或 Source!="self")保持原行为不变。
package api

import (
	"context"
	"strings"
)

// nodeEnrollment 取节点自助注册状态(未装配/桩未实现/存储为 nil → Found=false,
// legacy 路径不受影响;返回 error 由调用方按安全方向拒绝)。
func (srv *Server) nodeEnrollment(nodeID string) (NodeEnrollState, error) {
	if srv == nil || srv.store == nil || nodeID == "" {
		return NodeEnrollState{}, nil
	}
	es, ok := srv.store.(nodeEnrollmentStore)
	if !ok {
		return NodeEnrollState{}, nil
	}
	return es.NodeEnrollment(context.Background(), nodeID)
}

// selfEnrollCertDenied 判断自助注册节点的当前证书校验是否不通过:
// 已吊销、属主停用、登记序列号为空或与会话证书序列号不一致(大小写不敏感)。
// found=false 或 Source!="self" 一律返回 false(legacy 不拦)。
func selfEnrollCertDenied(state NodeEnrollState, certSerial string) bool {
	if !state.Found || state.Source != "self" {
		return false
	}
	if state.Revoked || state.OwnerDisabled {
		return true
	}
	if state.CertSerial == "" || !strings.EqualFold(state.CertSerial, certSerial) {
		return true
	}
	return false
}

// KickNode 节点被吊销/失效时的服务端收尾:踢掉该节点全部在线会话(回
// ERR_NOT_AUTHENTICATED),清空内存服务注册表条目与未消费的 LAN 票据。
// 返回踢掉的会话数;满足 adminapi.NodeKicker 接口。
func (srv *Server) KickNode(nodeID, reason string) int {
	if srv == nil || nodeID == "" {
		return 0
	}
	n := 0
	if srv.registry != nil {
		n = srv.registry.KickNode(nodeID, ErrNotAuthenticated, "节点会话已吊销/失效: "+reason)
	}
	if srv.services != nil {
		srv.services.Unregister(nodeID)
	}
	srv.lanTickets.revokeNode(nodeID)
	return n
}
