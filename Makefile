# imtree 构建/测试入口(mattn/go-sqlite3 的 FTS5 需编译 tag,漏了则 schema_fts5.sql 报 no such module: fts5)
TAGS = sqlite_fts5

.PHONY: build test vet tidy

build:
	go build -tags $(TAGS) ./...

test:
	go test -tags $(TAGS) ./...

vet:
	go vet -tags $(TAGS) ./...

tidy:
	GOPROXY=goproxy.cn,direct GOTOOLCHAIN=auto go mod tidy
