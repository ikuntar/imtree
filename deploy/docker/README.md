# imtree Docker + Caddy 一键部署

## 3 步启动

1. **准备静态前端与域名**
   - 将前端构建产物（`imtree-frontend/apps/web/dist`）复制到仓库根目录 `web-dist/`。
     暂不托管前端时至少建空目录 `mkdir -p web-dist`（Dockerfile 的 `COPY web-dist/` 需要它存在；
     空目录时静态入口回落 404，不影响 `/v1` `/ws` `/files` 等接口）。
   - 修改 `Caddyfile` 中的 `imtree.example.com` 为你的域名，并设置 `IMTREE_PUBLIC_URL=https://你的域名`。

2. **启动服务**
   ```bash
   cd deploy/docker
   docker compose up -d --build
   ```

3. **健康自检与首管理员初始化**
   ```bash
   docker compose exec imtreed imtreed doctor
   read -rsp '强口令: ' IMTREE_BOOTSTRAP_PASSWORD; echo
   docker compose exec -e IMTREE_BOOTSTRAP_PASSWORD="$IMTREE_BOOTSTRAP_PASSWORD" \
     imtreed imtreed bootstrap --user admin
   unset IMTREE_BOOTSTRAP_PASSWORD
   ```
   > 用环境变量传口令，避免口令留在 shell history 或 `ps` 的命令行参数里。

## 网络与安全提示

- compose 固定内部网络为 `172.30.0.0/24`，`IMTREE_TRUSTED_PROXIES` 默认只信任该网段（Caddy 回源），
  防止同宿主其它容器伪造 `X-Forwarded-For` / `X-Forwarded-Proto`。
- `8444`（原生帧口）与 `8445`（节点 mTLS）默认对公网发布；只需 Web 接入时可设
  `IMTREE_FRAME_PUBLISH=127.0.0.1:8444` / `IMTREE_NODE_PUBLISH=127.0.0.1:8445`（或防火墙限源）收窄。
- Caddy 回源为自签证书，故 `Caddyfile` 使用 `tls_insecure_skip_verify`；请确保该网络只有
  imtreed 与 caddy 两个容器（不要接入不可信容器）。

## 重要备份提示
除 `/data/imtree.db` 与 `/data/blobs/` 外，请务必同时备份 `/data/pki/`（尤其是 `vapid.key` 与 `token_keys.json`），否则升级/恢复后已有浏览器推送订阅与节点证书会失效。
