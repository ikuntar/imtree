# imtree 工作约定(AGENTS.md)

## 产品定义与文档(定义只活在这里,不活在会话里)
- 用户只拍板业务逻辑核心需求;其余问题调研业界通用方案后按默认值落档,写进 DESIGN.md 已决事项表供用户否决
- 文档即产品定义:docs/DESIGN.md(核心设计/已决事项/验收标准)、docs/PROTOCOL.md(协议 v1)、
  docs/OPEN-QUESTIONS.md(问题清单 Q1-Q16)、TASKS.md(待办)。实现不得偏离;发现文档缺口先补文档再写码

## 循环工作流
发现问题 → 寻找一般解(业界/开源通用做法,带依据与反面)→ 推进(落档/写码)→ 检验目标(对照 DESIGN.md §9 验收标准)→ 回到第一步

## 执行分工
- 写代码:交子代理执行,任务书必须附产品定义要点+本文档/DESIGN.md 路径(防主会话上下文压缩丢失定义);
  主会话只做验收、合并与拍板
- 子代理禁用 terminal/execute_code(曾因权限拒绝空耗超时):产物只用 write_file/patch 落盘,
  构建/测试/运行验证由主会话本地执行
- 子代理任务书纪律:规格全内联+禁读文档可显著提效(读文档会耗尽 600s 窗口);
  落盘优先于完美,分段每段 ≤100 行,超时半成品由主会话接续收尾
- 调研/验证:子代理并行,产出四字段「结论/依据(带来源)/反面意见/具体建议」
- 测试验证:优先本地(WSL)做,不碰 ECS;需要真实服务时本地起
- 技术选型:性能优先(同等功能取更快方案;安全/正确性不妥协)

## 仓库范围
- 本仓库只做**后端**(imtreed 服务端、局域网节点、小客户端、工具链);Web/移动端前端由用户另立项目,
  docs/PROTOCOL.md + HTTP 数据面即前端契约,本仓不留前端代码

## 仓库约定
- 单分支:dev 为唯一主干(远程 origin/dev),不设长期稳定分支,发布节点用 tag 标记;commit 前缀 feat:/fix:/docs:/chore:+中文描述
- 一个能跑的状态一提交;TASKS.md 随做随更新,缺漏不落待办不算收尾
- `bin/`、`dist/`、根 `imtreed` 二进制不入库;`scripts/e2e/*.py` 需要 `bin/imtreed` 时先本地构建(`go build -o bin/imtreed ./cmd/imtreed`)
- 本地交接/协作底稿(`BACKEND-HANDOFF-*.md`、临时说明、扫描输出等)统一放 `workspace/`(已整体 gitignore),不提交到仓库根目录或 `docs/`;根 `.gitignore` 的 `/BACKEND-HANDOFF-*.md` 仅作防误提交兜底

## 公开仓库与防泄露约定(强制:每次提交都要遵守)
- 本仓库将公开到 GitHub;只提交可公开的代码与文档。任何提交前先过一遍本节。
- 禁止入库:真实密码/口令/token/cookie、`*.key`/私钥 `*.pem`、`.env*`、`*.jks`/`*.keystore`、`*.db`/`*.sqlite`、日志/备份/转储、`bin/`、`dist/`、`*.exe`/`*.so`/`*.apk`、设备序列号;测试私钥测试运行时生成,不写死。
- 文字脱敏:不写真实公网/内网 IP、域名、主机名、账号、手机号/邮箱、个人本机路径(如 `/home/<user>`、`C:\Users\<user>`)、安全组/端口细节、内部事故/审计/交接文档;占位统一用 `203.0.113.10`、`server.example.com`、`user@example.com`、`/opt/imtree`、`/home/dev`。
- 契约文档与前端仓库同步时,顺手 grep 敏感模式,避免把内部地址/信息带过去。
- 提交前:逐文件 `git add <path>`(别 `git add -A`);检查 `git status --short` 与 `git diff --cached`;扫描 staged diff 的 `PRIVATE KEY|password|secret|token|/home/|/Users/|真实 IP`;建议跑 gitleaks。
- 绝不提交/分享 `.git/config`、git bundle、备份目录、`~/.git-credentials`;remote URL 不带密码,用 SSH/credential helper。
- 误提交密钥/凭据:先立刻轮换/吊销,再用 `git filter-repo` 清历史;已公开的一律视为已泄露,不能只删文件。
- 2026-12-26 已重写历史脱敏(移除 `bin/imtreed` 等二进制、真实 IP/路径换成占位值);旧 commit hash 已失效,映射见本机 `.git/filter-repo/commit-map`;旧 Gitea 仓库仅作私有存档,不混用、不公开。
- 不执行 `git clean -fdx`/`-fdX`(会删掉被忽略的本地数据)。
