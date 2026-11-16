# 后端回执:资源 / 授权 / 引用三层模型(2026-11-15)

对应前端交接:`~/project/imtree-frontend/BACKEND-HANDOFF-RESOURCE-LIFECYCLE-20261115.md`
后端版本:`~/project/imtree` @ **`6925749`**,tag **`v0.3.10`**(dev,已推)
契约:新增字段与端点,**无破坏性变更**(旧字段、旧 `bind_conv` 行为全部保留)。

---

## 1. 交付清单

| 编号 | 内容 | 状态 |
|---|---|---|
| P0-2 | 解散会话:显式撤销 `conv:` 授权 + 解绑目录 + 审计汇总 | 已交付 |
| P0-1 | `GET /v1/shares` 认授权行,回填 `visible_reason` / `via` | 已交付 |
| — | `grants` 新增 `kind`(token\|acl)与 `revoked_reason` 两列 | 已交付 |
| — | `POST /v1/grants` 支持 `share:<id>` 资源与 `kind:acl` | 已交付 |
| P1-3 | `GET /v1/convs/{id}/resources` 会话资源聚合 | 已交付 |
| P1-4 | `POST/DELETE /v1/shares/{id}/bind` 目录绑定写路径 | 已交付 |
| #17 | 属主可见性:解绑后属主仍可见(`visible_reason=owner`) | 已交付(v0.3.11) |
| P2-5 | `conv_pins` 引用表 | **未做**(等字段确认) |
| P2-6 | `source`/`via` 结构化(破坏性) | **未做**(暂缓) |

验收脚本:`scripts/e2e/resource_lifecycle.py`,15 项全过(见 §6)。

---

## 2. 与你的设计稿有三处不同(都是实测撞出来的,请确认)

### 2.1 删掉了 `agent:' || uid` 分支
P0-1 草案 SQL 里这一条会让用户 `alice` 命中发给 `agent:alice` 的授权——两个命名空间被拼在一起,
属于提权。现在目录可见性只匹配 `user:<uid>` 与 `conv:<我所在会话>`;agent 主体的授权仍存在,
但由 agent 会话自己消费,不借道用户身份。

### 2.2 ACL 用 `kind` 列,不用 2100 年哨兵
`grants.kind`:`token`(旧行默认)/ `acl`。`acl` 行 `exp=0`,读路径统一 `(kind='acl' OR exp>now)`。
好处是 `GET /v1/grants` 能直接回答"这是长期策略还是短时凭证",UI 也不会显示"到期 2100 年"。

### 2.3 新增 `shares.public` 列(重要)
原语义"`bind_conv` 为空 = 公共目录"和"解绑"冲突:**解绑会把目录变成公开目录**。
e2e 里真实复现:解散群之后,目录对不在群里的 bob 显示了(`visible_reason=public`)。

现在:
- `public=1`(默认,存量行也是 1):从未挂载过 → 对全体可见,行为与旧版一致;
- 一旦发生绑定 / 解绑 / 解散 → `public=0`,此后只认授权行;
- 如果你认为"解绑后应当继续公开",这条可以回退,但需要接受上面的副作用。

---

## 3. 契约细节

### 3.1 `GET /v1/shares`(字段新增)

每行新增:

```json
{ "id": "share:node-x:docs", "bind_conv": "c-…",
  "via": "conv:c-…" | "grant:<grant-id>" | "",
  "visible_reason": "public" | "bind_conv" | "grant" }
```

判定顺序:**`owner`(我是属主)→ `public`(未挂载)→ `bind_conv`(我是成员)→ `grant`(命中授权行)**。
属主恒可见——这是对前端反馈 #17 的修复:解绑后属主仍能在列表里看到自己的目录
(`visible_reason=owner`,`via=""`),从而有入口再挂回去。
授权的 `perm` 必须是 `dav:mount` 或 `file:read`,`resource` 命中 `share:<id>` 或裸 `<id>`。

### 3.2 `GET /v1/convs/{id}/resources`

```json
{ "services": [{ "service_id": "node:webdav", "node_id": "node-dev", "name": "",
                 "proto": "tcp", "direct_hint": "relay",
                 "bind_conv": "c-…", "via": "bind" }],
  "shares":   [{ "id": "share:node-x:docs", "name": "docs", "node_id": "node-x",
                 "online": true, "bind_conv": "c-…", "visible_reason": "bind_conv",
                 "via": "conv:c-…" }] }
```

- 需是该会话成员;已解散按不存在 → 404 `ERR_CONV_NOT_FOUND`;
- 来源 = `bind_conv` 指向该会话 ∪ `conv:<id>` 的授权行;
- 空集合返回 `[]`,不是 `null`。

### 3.3 `POST/DELETE /v1/shares/{id}/bind`

```
POST   /v1/shares/share:node-x:docs/bind   {"conv_id":"c-…"}
  → 200 {"id":"share:node-x:docs","bind_conv":"c-…"}
DELETE /v1/shares/share:node-x:docs/bind
  → 200 {"id":"share:node-x:docs","bind_conv":""}
```

- 路径里的 `{id}` 就是 share id,含冒号,**不需要 URL 转义**;
- 权限:目录属主或 `role=admin`;且调用者必须是目标会话成员;
- 目标会话不存在/已解散 → 404;非属主/非成员 → 403;
- 幂等:重复绑定、重复解绑都 200;
- 审计:`share_bind` / `share_unbind`。

### 3.4 `POST /v1/grants`(扩展)

```json
{ "resource": "share:node-x:docs", "principal": "conv:c-…", "perm": "dav:mount", "kind": "acl" }
→ { "id":"…", "principal":"conv:c-…", "exp":0, "kind":"acl" }
```

- `resource` 仍接受 `svc:<id>`;目录用 share id 全串(自带 `share:` 前缀,不要重复加);
- `share:` 资源默认 `kind=acl`、`perm=dav:mount`;`file:` 暂不开放;
- 属主校验:服务看注册表属主,目录看 `shares.owner_id`;
- `kind=acl` 时 `exp` 恒为 0。

### 3.5 `GET /v1/grants`(字段新增)

每行新增 `kind`(`token|acl`)与 `revoked_reason`(`conv_dissolved` / `owner_revoke` / 省略)。
解散后 `conv:` 行是 `revoked:true` + `revoked_reason:"conv_dissolved"`,不是"行在但没人匹配"。

### 3.6 `POST /v1/convs/{id}/dissolve`(响应新增)

```json
{ "conv_id":"c-…", "dissolved":true, "already":false, "revoked_grants": 3 }
```

同一事务内:打墓碑 → 清成员 → 撤销全部 `conv:` 授权 → 解绑目录。
审计:`conv_dissolve` + `grant_revoke_bulk`(detail `{revoked:N, reason:"conv_dissolved"}`)。

---

## 4. 你的验收线对照

| 你的 §7 | 现在怎么验 | 结果 |
|---|---|---|
| 1 退群即失效 | 群成员连 `svc:x` 成功;退群后同一 token 再 `STREAM_OPEN` → 403 | 既有行为,本轮未改动(动态成员判定);已纳入 e2e 目录侧等价用例 |
| 2 解散留痕 | `GET /v1/grants` 里 `revoked=true` + `revoked_reason=conv_dissolved`;审计有 `grant_revoke_bulk`;成员再连被拒 | 通过 |
| 3 目录多受众 | 同一目录给 `user:bob` 与 `conv:g`,两条都能看见;撤销一条另一条仍在 | 通过(见 §6 第 1–6 项) |
| 4 删除会话不动资源 | 解散后 `user:` 授权目录仍在,`visible_reason=grant` | 通过 |
| 5 可见性可解释 | 每行 `visible_reason` + `via` 与 DB 一致 | 通过 |
| 6 旧 `bind_conv` 行为不变 | 节点注册带 `bind_conv` → 群成员可见 | 通过(`public` 默认 1,未触碰旧路径) |

**注意一处语义**:解散后,原本通过 `bind_conv` 可见的人会失去访问(绑定被清、成员被清),
但如果他还持有 `user:` 授权,目录会继续对他可见——这是设计意图,不是残留。

---

## 5. 存量数据与迁移

启动时自动执行,无需手工:

- `grants` 补 `kind`(默认 `token`)、`revoked_reason`(空)、索引 `ix_grants_principal_revoked`;
- `shares` 补 `public`(默认 **1**)。

一处需要你知道的边界:升级前"绑定过、又因解散而变成 NULL"的旧行,升级后会被当作 `public=1`。
自用环境里这种行应该极少;如果你们的测试库里正好有,手工 `UPDATE shares SET public=0 WHERE ...` 即可。
新版本之后发生的解绑都会自动置 0。

---

## 6. 验收方式(可直接跑)

```bash
cd ~/project/imtree
go test -tags sqlite_fts5 ./internal/store/ ./internal/adminapi/ -count=1
python3 scripts/e2e/resource_lifecycle.py
```

预期:

```
总计 15 项,通过 15 项
```

脚本覆盖:个人授权可见 → 群授权可见 → 属主绑定 → 会话资源聚合 → 解散(撤销 1 条 + 留原因)
→ 个人授权不受影响 → 绑定已清、来源回落到 grant → 已解散不能再绑 → 非属主被拒。

单测另外覆盖:退群即不可见、acl 不过期而 token 过期、解散计数、绑定幂等。

---

## 7. 前端要改的地方

1. 服务页/目录页:`/v1/shares` 直接用 `visible_reason` 展示"为什么我能看见"(公共 / 挂在本群 / 授权);
2. 会话「资源」抽屉:改调 `/v1/convs/{id}/resources`,不用自己拼 bind + 授权;
3. 「我的 → 共享目录」:加上"挂到会话 / 解绑"按钮,调 §3.3 两个方法(只有属主/管理员会成功);
4. 分享目录给群:走 `POST /v1/grants` + `kind=acl`(不传 kind 也行,`share:` 默认就是 acl);
5. 解散确认框:可用回执里的 `revoked_grants` 提示"同时撤销了 N 条授权";
6. 授权列表:用 `kind` 区分"长期策略 / 短时凭证",用 `revoked_reason` 展示失效原因。

---

## 8. 未做与后续

- **P2-5 `conv_pins`**:纯展示引用表,不影响任何鉴权。等你们确认字段(尤其 `missing` 的返回形态)再做,约 0.3 agent-日。
- **P2-6 `source`/`via` 结构化**:破坏性变更,等这一版跑稳、确认旧字段没人依赖后再排。
- 性能:自用规模(<100 授权)未做压测;`/v1/shares` 多两个 EXISTS,若你们在 600s 压测里接入目录列表,顺手看一眼 P99。
