// services_reg.go:services 表的 api 侧接线(api.nodeRegStore.UpsertNodeServices
// → store.DB)。api 包不 import store(doc.go 设计约束),api 形态 api.SvcRegDecl
// 与 store 形态 store.SvcDecl 的转换收口在本适配器(与 share_adapter 同理)。
package adapters

import (
	"context"

	"imtree/internal/api"
	"imtree/internal/store"
)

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
