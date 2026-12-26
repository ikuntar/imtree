# imtree Docker + Caddy 一键部署

## 3 步启动

1. **准备静态前端与域名**
   - 将前端构建产物（`imtree-frontend/apps/web/dist`）复制到仓库根目录 `web-dist/`（若暂不托管前端可建空目录并清空 `IMTREE_WEB_DIR`）。
   - 修改 `Caddyfile` 中的 `imtree.example.com` 为你的域名，并设置环境变量 `IMTREE_PUBLIC_URL=https://你的域名`。

2. **启动服务**
   ```bash
   cd deploy/docker
   docker compose up -d --build
   ```

3. **健康自检与首管理员初始化**
   ```bash
   docker compose exec imtreed imtreed doctor
   docker compose exec imtreed imtreed bootstrap --user admin --password '<强口令>'
   ```

## 重要备份提示
除 `/data/imtree.db` 与 `/data/blobs/` 外，请务必同时备份 `/data/pki/`（尤其是 `vapid.key` 与 `token_keys.json`），否则升级/恢复后已有浏览器推送订阅与节点证书会失效。
