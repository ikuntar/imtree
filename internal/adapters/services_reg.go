// services_reg.go:services 表的 api 侧接线(api.nodeRegStore.UpsertNodeServices
// → store.DB)。api 包不 import store(doc.go 设计约束),api 形态 api.SvcRegDecl
// 与 store 形态 store.SvcDecl 的转换收口在本适配器(与 share_adapter 同理)。
package adapters

import (
	"context"

	"imtree/internal/api"
	"imtree/internal/store"
)

// ServiceBindConv 服务绑定会话读取(api.svcConvMember 的取数面):STREAM_OPEN/
// SVC_LIST 的「绑定会话成员可连」判定用它取 services.bind_conv。
func (a *StoreAdapter) ServiceBindConv(ctx context.Context, serviceID string) (string, error) {
	return a.DB.ServiceBindConv(ctx, serviceID)
}

// CheckNodeServicesOwnership 持久化服务归属校验(防离线服务劫持)。
func (a *StoreAdapter) CheckNodeServicesOwnership(ctx context.Context, nodeID, registeredBy string, serviceIDs []string) error {
	return a.DB.CheckNodeServicesOwnership(ctx, nodeID, registeredBy, serviceIDs)
}

// UpsertNodeServices SVC_REG 服务声明落库(全量覆盖式:逐条 upsert + 本节点
// 未声明行软摘除;空 decls=本节点已无服务 → 只做软摘除)。
func (a *StoreAdapter) UpsertNodeServices(ctx context.Context, nodeID, registeredBy string,
	decls []api.SvcRegDecl, now int64) error {
	specs := make([]store.SvcDecl, 0, len(decls))
	for _, d := range decls {
		specs = append(specs, store.SvcDecl{
			ID:            d.ID,
			Name:          d.Name,
			Proto:         d.Proto,
			LocalAddr:     d.LocalAddr,
			BindConv:      d.BindConv,
			RequiredScope: d.RequiredScope,
			Access:        d.Access,
			DirectHint:    d.DirectHint,
			Desc:          d.Desc,
		})
	}
	return a.DB.UpsertNodeServices(ctx, nodeID, registeredBy, specs, now)
}
