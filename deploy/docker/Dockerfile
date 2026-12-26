# imtree 单容器多阶段构建（Go 1.26 + sqlite_fts5）
FROM golang:1.26-bookworm AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -tags sqlite_fts5 -trimpath -ldflags="-s -w" -o /out/imtreed ./cmd/imtreed

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 10001 -m -d /data imtree
COPY --from=builder /out/imtreed /usr/local/bin/imtreed
# 可选：构建前将前端产物放到 ./web-dist 即可内置托管 SPA
COPY web-dist/ /srv/imtree-web/
ENV IMTREE_DATA_DIR=/data
ENV IMTREE_LISTEN_ADDR=0.0.0.0:8443
ENV IMTREE_FRAME_ADDR=0.0.0.0:8444
ENV IMTREE_NODE_ADDR=0.0.0.0:8445
ENV IMTREE_WEB_DIR=/srv/imtree-web
VOLUME ["/data"]
EXPOSE 8443 8444 8445
USER imtree
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsSk https://127.0.0.1:8443/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/imtreed"]
