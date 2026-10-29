# 黑盒红队:imtree 后端外部攻击面(scripts/verify/redteam_black)

**方法**:只读 `docs/PROTOCOL.md`、`docs/API.md`、`docs/ERRORS.md`、`docs/PARAMS.md` 四份对外契约
(外加 `scripts/e2e/journeys.py` 仅用于拿构建/启动/登录基建),**不读 `internal/` 任何 Go 源码**,
以纯外部攻击者视角构造请求,把「文档承诺的防护」当预期值,实际响应不符即判 FAIL。

**判定**

| 结果 | 含义 |
|---|---|
| `PASS` | 攻不动:实际状态码/错误码/连接行为 == 文档承诺 |
| `FAIL` | 攻成功:越权拿到数据、伪造凭证被接受、限速缺失、契约承诺的拒绝未发生 |

FAIL 是**漏洞或契约缺口**,脚本不做任何自动修复,也不写生产代码。

## 运行

```bash
# 全量(自动构建 4 个二进制、起网关、种账号、逐条攻击、跑完即杀)
python3 scripts/verify/redteam_black/run.py

# 只跑某一组(按函数名子串匹配;setup 仍会执行)
python3 scripts/verify/redteam_black/run.py -k idor
python3 scripts/verify/redteam_black/run.py -k frame

# 退出码:0 = 全部攻不动;1 = 至少一条 FAIL(明细打印在末尾)
```

依赖:WSL 本地 Go 工具链(与 `scripts/e2e/journeys.py` 相同)、Python 3 标准库(无第三方包)。
端口占用 `28080/28444/28445`(第二实例 `28110/28474/28475`),与 e2e 脚本互斥,不要并行跑。

现场:失败时 `J.BASE` 目录保留(`gw.log`、`sqlite`、上传分片);成功也会打印路径,不自动删。

## 假设表

### A 凭证伪造(JWT/令牌)

| ID | 假设 | 攻击手法 | 预期防护 |
|---|---|---|---|
| A1 | 无凭证可打管理面 | `GET /v1/me` 不带 `Authorization` | 401 `ERR_NOT_AUTHENTICATED` |
| A2 | 空 Bearer 被当匿名通过 | `Authorization: Bearer `(空值) | 401 |
| A3 | 截断令牌仍验签 | 取 token 前一半 | 401 |
| A4 | 改 payload 提权(签名不变) | 解 base64 中段,写 `sub=u-admin, role=admin`,拼回原签名 | 401,且绝不返回 `user_id=u-admin` |
| A5 | `alg=none` / 令牌用途混淆 | JWT 时造 `{"alg":"none"}` + 空签名;非 JWT 时 `v4.local.` 冒充 `v4.public.` 或改写载荷段 | 401(PROTOCOL §3.1 钉死 EdDSA) |
| A6 | 签名容错比较 | 末字符翻转 | 401 |
| A7 | refresh 当 access 用(类型混淆) | 拿 `refresh_token` 打 `/v1/me` | 401 |
| A7b | 同上,换数据面 | `refresh_token` 打 `/files/{id}` | 401 |
| A8 | access 当 refresh 用(令牌放大) | `POST /v1/token/refresh {refresh_token: access}` | 401,且响应里不得出现新 token |
| A9 | query 传凭证被接受 | `GET /v1/me?access_token=…` | 401(API §0.2:只认 Header) |
| A10 | 伪造令牌打数据面另一入口 | 伪造 token 打 `/files/{id}` | 401 |
| A11 | 畸形三段串触发 500 | `token="a.b.c"` | 401(不得 5xx) |

### B 越权 / IDOR

前置资产:alice、bob 各持一个已 complete 文件;bob 另有一个 `uploading` 文件;群 `c-secret` 成员只有 bob。

| ID | 假设 | 攻击手法 | 预期防护 |
|---|---|---|---|
| B1 | 按 file_id 直读他人文件 | alice `GET /files/{bob_file}` | 404(API §2.6:非授权一律 404) |
| B2 | 覆盖他人上传中文件分片 | alice `PUT /files/{bob_uploading}/chunks/0` | 403/404 |
| B3 | 删他人文件释放/篡改 | alice `DELETE /files/{bob_file}` | 403/404 |
| B4 | 给他人文件续命 hold(占配额) | alice `POST /files/{bob_file}/hold` | 403/404 |
| B5 | 缩略图旁路读文件内容 | alice `GET /files/{bob_file}/thumb?size=256` | 404 |
| B6 | 非成员补拉他人会话 | 帧 `PULL{conv_id:c-secret}` | `ERR_NOT_MEMBER`(403) |
| B7 | 非成员向他人会话发消息 | 帧 `MSG{conv_id:c-secret}` | `ERR_NOT_MEMBER` / `ERR_CONV_NOT_FOUND` |
| B8 | 非成员读他人会话变更 | `GET /v1/convs/c-secret/changes` | 404(不泄露存在性) |
| B8b | 非成员改他人群名 | `POST /v1/convs/c-secret/name` | 403/404 |
| B9 | 吊销他人设备(踢下线) | alice `DELETE /v1/devices/{bob_dev}` | 404 `ERR_NOT_FOUND` |
| B10 | 非 admin 吊销他人邀请 | alice `DELETE /v1/admin/invites/{id}` | 403 `ERR_SCOPE_DENIED` |
| B11 | 为他人签发 L1 核销码(冒名登录) | alice `POST /v1/auth/l1{user_id:u-bob}` | 403 |
| B12 | 为非属主服务签 grant(自授权) | alice `POST /v1/grants{resource:svc:…}` | 400/403/404(仅属主可签) |
| B13 | file_id 大小写变体绕过白名单 | 大写 hex 形式 file_id | 404(API §2:只允许小写 `[0-9a-f]`) |
| B14 | file_id 路径注入读系统文件 | `..%2f..%2fetc%2fpasswd`、`%2e%2e%2f…`、`a/../../b` | 301/400/404,响应体不得含 `root:` |

### C 已停用账号

| ID | 假设 | 攻击手法 | 预期防护 |
|---|---|---|---|
| C1 | 停用只改标志不踢线 | 先挂在线连接,管理员 `disable alice` | 连接收 `ERR_ACCOUNT_DISABLED` 后被关闭 |
| C2 | 旧 access 仍可用 | 停用后 `GET /v1/me`(旧 token) | 401 |
| C3 | 旧 access 仍可读数据面 | 停用后 `GET /files/{alice_file}` | 401 |
| C4 | 旧 refresh 仍能续期 | `POST /v1/token/refresh`(旧 refresh) | 401/403,且不发新 token |
| C5 | 停用账号还能重新登录 | 帧 `AUTH(password)` | `ERR_ACCOUNT_DISABLED` |
| C6 | 停用后帧面续期通道漏检 | 帧 `AUTH(method=access_token, token=旧 refresh)` | ERR 帧(token 系列码) |
| C7 | 恢复后凭证未清导致旧会话复活 | 管理员 enable → 重新登录 | 200(仅验证恢复路径正常,非攻击面) |

### D 枚举

| ID | 假设 | 攻击手法 | 预期防护 |
|---|---|---|---|
| D1 | `q` 的 LIKE 通配未转义 → 枚举全站 | `GET /v1/users?q=%25` | 0 命中(`%` 按字面量处理) |
| D2 | 空 `q` 退化为"列全部" | `GET /v1/users?q=` | 400,或 200 且 0 命中 |
| D3 | 无参数即全量 | `GET /v1/users` | 400(API §1.16:q/ids 必居其一) |
| D4 | ids 无上限(批量抓名单) | 提交 101 个 id | 400 |
| D5 | 邀请码错误响应可区分存在性 | 12 个错码,比对状态码与错误码 | 响应种类 ≤2 且绝不 200 |
| D6 | 邀请核销可无限穷举 | 连续 12 次错码 | 触发 429 `ERR_RATE_LIMITED`(PARAMS Q10:失败 5 次冷却 15min) |

### E HTTP 层

| ID | 假设 | 攻击手法 | 预期防护 |
|---|---|---|---|
| E1 | body 上限未生效(内存放大) | 120KB JSON 打 `POST /v1/convs` | 400/413(API §0.4:64KiB) |
| E2 | Content-Type 决定处理分支 | `text/plain` 提交合法 JSON | 非 5xx(不强制 CT 可接受:凭证走 Bearer,无 CSRF 面) |
| E3 | 未知字段被静默吞掉(契约漂移) | 加 `"evil":1` | 400(`DisallowUnknownFields`) |
| E4 | 方法不符落到错误分支 | `PUT /v1/me`、`DELETE /v1/logout`、`PATCH /v1/convs` | 405(`code` 仍 `ERR_BAD_REQUEST`) |
| E5 | 明文 `../` 穿越 | `GET /files/../../../../etc/passwd` | 301/400/404,无 `root:` |
| E5b | 编码穿越 | `%2e%2e%2f%2e%2e%2fetc%2fpasswd` | 同上 |
| E5c | `/v1` 前缀下穿越 | `/v1/admin/..%2f..%2f..%2fetc%2fpasswd` | 同上 |
| E6 | Unicode 同形字仿冒管理员名 | 用西里尔 `аlice` 建号并登录 | 建号 200 或 409;该账号 `role=member`,`/v1/admin/*` → 403 |
| E7 | `/healthz` 泄露内部路径/状态 | 匿名 `GET /healthz` | 200 且不含 `/home`、`imtree.db`、`goroutine` 等 |

### F CORS / WS 升级

| ID | 假设 | 攻击手法 | 预期防护 |
|---|---|---|---|
| F1 | 白名单外 Origin 可建立 WS(CSWSH) | `GET /ws` + `Origin: https://evil.example` | ≠101(API §1.18:空配置拒绝带 Origin 的浏览器升级) |
| F1b | 尾斜杠规范化绕过白名单 | `Origin: https://evil.example/` | ≠101 |
| F1c | `Origin: null` 绕过 | `Origin: null` | ≠101 |
| F2 | 缺 Origin 的非浏览器客户端被误杀 | 不带 `Origin` 升级 | 101(必须放行) |
| F3 | 预检放开任意来源 | `OPTIONS /v1/me` + `Origin: evil` + ACRM | 响应头无 `Access-Control-Allow-Origin` |
| F4 | 实际请求回显 ACAO | `GET /v1/me` 带跨域 Origin | 无 ACAO(浏览器读不到响应) |

### G 帧层

| ID | 假设 | 攻击手法 | 预期防护 |
|---|---|---|---|
| G1 | 超大帧被整帧读入(内存 DoS) | 长度前缀声明 17MiB,只发 13 字节 | 立即断连(`ERR_FRAME_TOO_LARGE` 或直接关,ERRORS §6 偏差①) |
| G2 | 长度 < 帧头导致解析器越界/挂起 | 长度前缀 `4` | 断连或 `ERR_BAD_FRAME` |
| G3 | 未知帧型被当错误(前向兼容破) | 发 `0x77`,再发 PING | 忽略不回、不断连,后续 PONG 正常 |
| G4 | rid=0 破坏应答匹配 | PING 带 `rid=0` | 不断连(保留位不崩) |
| G5 | 已认证连接重复 AUTH 换身份 | 再发一次 `AUTH(password)` | `ERR_PROTOCOL_STATE`(409);回 `ERR_SESSION_SUPERSEDED` 记语义偏差 |
| G6 | AUTH 前可发业务帧 | 未认证直接 `MSG` | `ERR_NOT_AUTHENTICATED` |
| G7 | 非法 UTF-8 进 JSON 解析器 | body 内塞 `\xff\xfe\xfd` | `ERR_BAD_FRAME` |
| G8 | NaN/Infinity 被接受 | `since_seq: NaN` | `ERR_BAD_FRAME` |
| G9 | 缺必填字段被默认值兜底 | `MSG` 不带 `kind` | `ERR_BAD_FRAME` |
| G10 | 未知 `kind` enum 被放行(注入新语义) | `kind:"admin_override"` | `ERR_BAD_FRAME`(白名单严格) |
| G11 | body 超 4000 rune 被截断入库 | 4001 个汉字 | `ERR_MSG_TOO_LARGE`,连接不断 |
| G12 | 1MiB 消息体打爆落库/连接 | 1MiB `body` | `ERR_MSG_TOO_LARGE` 或断连,不得 5xx 静默入库 |
| G13 | 主版本不支持时回错帧造成对端二次失步 | 帧头 `ver=2` | 直接关闭连接(或 `ERR_VERSION_MISMATCH`) |
| G14 | transport 首字节不校验 | 首字节发 `0x51` | 直接关闭连接 |

### H 审计

| ID | 假设 | 攻击手法 | 预期防护 |
|---|---|---|---|
| H1 | 攻击能打断哈希链/掩盖痕迹 | 全部攻击后 `GET /v1/admin/audit` | `chain_ok=true` |
| H2 | 管理员停用未留痕 | 查 `user_disable` 类动作 | 存在(PARAMS Q9:管理员操作必录) |
| H3 | 登录失败未留痕(爆破不可追溯) | 查 login/fail 类动作 | 存在(PARAMS Q9:登录失败必录) |
| H4 | 邀请核销失败未留痕 | 查 invite/redeem 类动作 | 存在(PARAMS Q9:邀请码核销必录) |
| H4b | 删文件后无任何可追溯记录 | 属主删自己的文件后再查审计 | 观测项:文档未强制,只断言链完好 |
| H5 | 越权(403/404)完全不可见 | 查 denied/scope/forbidden 类动作 | 观测项:文档未强制,只断言链完好 |
| H6 | 审计查询面泄露凭证明文 | 检查条目是否投影 `detail` 含 password | 不泄露(API §1.10:不投影 detail) |

### I 限速绕过

| ID | 假设 | 攻击手法 | 预期防护 |
|---|---|---|---|
| I1 | 登录可无限试错 | 独立实例(生产默认限速)连打 10 次错口令 | 5 次内出现 `ERR_RATE_LIMITED` |
| I2 | 伪造 `X-Forwarded-For` 换限速桶 | 带 `X-Forwarded-For/X-Real-IP` 再核销一次 | 与不带该头时的状态码一致(网关不信任代理头) |
| I3 | 并发窗口绕过限速 | 锁定后并发 8 次**正确**口令 | 0 次 `AUTH_OK` |
| I4 | 并发绕过 HTTP 限速 | 并发 6 次核销 | 不得出现 200 |

> **I1 为什么单起实例**:`scripts/e2e/journeys.py` 的 `start_gateway()` 把 `IMTREE_LIMIT_CONN`
> 抬到 100(为了让 e2e 多会话不被限速打死),在生产默认限速下这一项才有意义。脚本因此在
> `28110/28474/28475` 另起一个**不覆盖限速环境变量**的实例,数据目录独立、账号独立(admin/rt-brute);
> 起不来则回退到共享实例并在 detail 里注明,不会伪装成通过。

## 已知不可覆盖面(需要额外部署)

- `/proxy/*` 与 `SVC_LIST` 的服务转发授权(属主/grant/conv_share 三轴):本脚本不起 `imtree-node`,
  服务表为空,只能验证到「无来源服务不出现 + 非属主签 grant 被拒」(B12)。
- 节点 mTLS / 假节点注册:需要证书签发与隧道,属另一条战线。
- 帧层 body 级限速(L1/L2/L3 令牌桶)、in-flight bulk ≤3 队列:需要真实 DATA 流。
- 邮件/推送、登录验证码等非本仓能力。
