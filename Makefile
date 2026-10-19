# imtree 构建/测试入口。
# go-sqlite3 v1.14.24 的默认构建已含 FTS5:2026-10-19 独立审计实测(L-2)
# 不带 tag 也能构建、启动并创建 db/schema_fts5.sql 的表/触发器。
# TAGS 仅为兼容旧工具链保留;仅当环境确实报 "no such module: fts5" 时才需要它。
TAGS = sqlite_fts5

.PHONY: build test vet tidy release

build:
	go build -tags $(TAGS) ./...


test:
	go test -tags $(TAGS) ./...

vet:
	go vet -tags $(TAGS) ./...

tidy:
	GOPROXY=goproxy.cn,direct GOTOOLCHAIN=auto go mod tidy

# 消费件跨平台构建矩阵(cli/node/certgen × 5 平台,纯 Go 无 CGO;imtreed 留本机)
release:
	bash scripts/release.sh
