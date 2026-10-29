#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""最小第三方客户端旅程:每一步都断言「文档承诺的字段/状态码」。

用法:python3 scripts/verify/min_client/run.py [--keep]
退出码:0=全部契约断言通过;1=有 FAIL(契约错位);2=环境/启动问题。

设计原则(与任务书一致):
  * 只用 docs/PROTOCOL.md、docs/API.md、docs/ERRORS.md、docs/RUNBOOK.md 的承诺做断言;
  * 每条断言都带文档条款位置,FAIL 时打印「条款 / 期望 / 实际」;
  * 文档自相矛盾、无法判定孰对孰错的地方记 WARN(附两处条款),不臆断实现有 bug;
  * 启动/种用户借用 scripts/e2e/journeys.py(build + 起网关 + 种子用户),
    仅此一处依赖仓库,理由:第三方客户端不需要自己实现服务端部署。
"""
import hashlib
import os
import re
import sys
import time
import traceback
from contextlib import contextmanager

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "scripts", "e2e"))

import journeys  # noqa: E402  仅作启动基建(build/start_gateway/seed_users)
from client import (  # noqa: E402
    TYPE, NAME, FrameConn, Http, ErrFrame, FrameTimeout, ConnClosed,
    ContractError, send_msg, pull, note_read, grp_leave, new_uuid,
)

RESULTS = []   # (step, status, ref, detail)
S = {}         # 旅程状态(conv_id/tokens/seq...)


# ---------------------------------------------------------------- 结果记录

class Fail(Exception):
    def __init__(self, ref, msg):
        Exception.__init__(self, msg)
        self.ref = ref
        self.msg = msg


def rec(status, step, ref, detail=""):
    RESULTS.append((step, status, ref, detail))
    tag = {"PASS": " ok ", "FAIL": "FAIL", "WARN": "warn", "ERROR": "ERR "}[status]
    line = "[%s] %s" % (tag, step)
    if status != "PASS":
        line += "\n        条款: %s\n        详情: %s" % (ref, detail)
    print(line, flush=True)


def need(cond, step, ref, detail="", severity="FAIL"):
    """独立断言:不中断后续步骤,只记录。"""
    if cond:
        rec("PASS", step, ref)
    else:
        rec(severity, step, ref, detail)
    return bool(cond)


def require(cond, step, ref, detail=""):
    """硬依赖:不满足则中止当前 step 块(后续步骤依赖该值)。"""
    if not cond:
        raise Fail(ref, "%s —— %s" % (step, detail or "文档承诺不成立"))
    rec("PASS", step, ref)


@contextmanager
def step(label, ref):
    try:
        yield
    except Fail as e:
        rec("FAIL", label, e.ref or ref, e.msg)
    except ErrFrame as e:
        rec("FAIL", label, ref, "意外收到 ERR %s: %s" % (e.code, e.message))
    except FrameTimeout as e:
        rec("FAIL", label, ref, "等待超时: %s" % e)
    except ConnClosed as e:
        rec("FAIL", label, ref, "连接被关闭: %s" % e)
    except Exception as e:  # noqa: BLE001
        rec("ERROR", label, ref, "%r" % e)
        traceback.print_exc()


def expect_err(conn, timeout=8.0):
    """等一个 ERR 帧;超时返回 (None, None)。"""
    try:
        e = conn.expect_err(timeout=timeout)
        return e.code, e
    except FrameTimeout:
        return None, None


def is_ms(v):
    """毫秒量级粗判(>1e12 且 <1e14)。"""
    return isinstance(v, int) and 10 ** 12 < v < 10 ** 14


def is_s(v):
    """秒量级粗判(>1e9 且 <1e11)。"""
    return isinstance(v, int) and 10 ** 9 < v < 10 ** 11


RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")


# ---------------------------------------------------------------- 启动基建

def bootstrap():
    print("[infra] 构建二进制并起网关", flush=True)
    journeys.build()
    journeys.start_gateway()
    journeys.seed_users()
    # journeys.seed_users 直写 users.pass_hash = sha256(明文).hexdigest()。
    # 文档(A§1.6)只说"口令以 argon2id 编码存储",没写服务端也接受 sha256 存量格式 ——
    # 这是第一个"文档没说、实际必须"的点,记在这里(等下面 admin 登录验证)。
    S["cafile"] = os.path.join(journeys.BASE, "data", "pki", "root_ca.crt")
    S["host"] = "127.0.0.1"
    S["http"] = Http(S["host"], journeys.PORTS["http"], S["cafile"])
    S["frame_port"] = journeys.PORTS["frame"]


def teardown(keep):
    for c in S.get("conns", []):
        try:
            c.close()
        except Exception:  # noqa: BLE001
            pass
    for p in journeys.PROCS:
        try:
            p.terminate()
        except Exception:  # noqa: BLE001
            pass
    time.sleep(0.4)
    if keep or any(r[1] in ("FAIL", "ERROR") for r in RESULTS):
        print("\n[infra] 现场保留: %s" % journeys.BASE)
        try:
            with open(os.path.join(journeys.BASE, "gw.log")) as f:
                print("[infra] gw.log 尾:\n" + f.read()[-1200:])
        except OSError:
            pass
    else:
        import shutil
        shutil.rmtree(journeys.BASE, ignore_errors=True)


def conn(device, who="?"):
    c = FrameConn(S["host"], S["frame_port"], S["cafile"], device)
    S.setdefault("conns", []).append(c)
    S.setdefault("who", {})[device] = who
    return c


# ---------------------------------------------------------------- 阶段一:HTTP 契约

def phase_http_contract():
    """A§0.3 错误信封、A§0.4 未知字段、A§1 路由/方法码。"""
    tok = S["admin_tok"]

    with step("healthz 返回 {status:ok}", "A§0.6 + E§5"):
        r = S["http"].request("GET", "/healthz")
        require(r.status == 200, "healthz 状态码", "A§0.6", "实际 %s" % r.status)
        require(isinstance(r.json, dict) and r.json.get("status") == "ok",
                "healthz 体", "E§5", "实际 %r" % (r.body[:120],))

    with step("未知路由 → 404 + ERR_BAD_REQUEST", "A§1 开头(未命中 404 + ERR_BAD_REQUEST)"):
        r = S["http"].request("GET", "/v1/definitely-not-a-route", token=tok)
        require(r.status == 404, "未知路由状态码", "A§1", "实际 %s" % r.status)
        require(r.code == "ERR_BAD_REQUEST", "未知路由错误码", "A§1",
                "实际 code=%r body=%r" % (r.code, r.body[:160]))

    with step("方法不符 → 405 + ERR_METHOD_NOT_ALLOWED", "A§1 + E§6.4(2026-10-29 起)"):
        r = S["http"].request("DELETE", "/v1/me", token=tok)
        require(r.status == 405, "405 状态码", "A§1", "实际 %s" % r.status)
        require(r.code == "ERR_METHOD_NOT_ALLOWED", "405 专码", "E§6.4",
                "实际 code=%r" % (r.code,))

    with step("/v1/* 未知 JSON 字段被拒(400)", "A§0.4 DisallowUnknownFields"):
        # 用一个"其余字段都合法"的体:若未知字段被忽略就会建群成功(200),从而区分得出来。
        r = S["http"].request("POST", "/v1/convs",
                              {"type": "grp", "members": ["u-alice"], "bogus_field": 1},
                              token=tok)
        require(r.status == 400, "未知字段应 400", "A§0.4",
                "实际 %s body=%r" % (r.status, r.body[:160]))

    with step("/files 未知路由 → 400(不是 404)", "A§5.1 偏差 1 + E§4"):
        r = S["http"].request("GET", "/files/deadbeef/not-a-route", token=tok)
        require(r.status == 400, "/files 未知端点码", "A§5.1 偏差1",
                "实际 %s body=%r" % (r.status, r.body[:160]))

    with step("/v1/me 字段集", "A§1.15"):
        r = S["http"].me(tok)
        require(r.status == 200, "/v1/me 200", "A§1.15", "实际 %s" % r.status)
        j = r.json or {}
        for k in ("user_id", "name", "role", "device_id"):
            need(k in j, "/v1/me 含 %s" % k, "A§1.15 字段表", "实际键=%s" % sorted(j))
        st = j.get("storage")
        need(isinstance(st, dict) and isinstance(st.get("used_bytes"), int),
             "/v1/me.storage.used_bytes 存在", "A§1.15 storage(字段只增)",
             "实际 %r" % (st,))

    with step("/v1/devices 字段与 last_seen 单位(秒)", "A§0.7 + A§1.2"):
        r = S["http"].devices(tok)
        require(r.status == 200, "/v1/devices 200", "A§1.2", "实际 %s" % r.status)
        devs = (r.json or {}).get("devices")
        require(isinstance(devs, list), "devices 为数组(空为 [])", "A§1.2",
                "实际 %r" % (devs,))
        if devs:
            d = devs[0]
            for k in ("id", "last_seen", "ua", "current"):
                need(k in d, "devices[0] 含 %s" % k, "A§1.2 示例 + G-8(current)",
                     "实际键=%s" % sorted(d))
            # 文档冲突:A§0.7 说 devices.last_seen 是 **秒**;A§1.25 admin users 的
            # last_seen 示例是 13 位毫秒。这里按 A§0.7 断言 /v1/devices 为秒。
            need(d.get("last_seen") in (0, None) or is_s(d.get("last_seen")),
                 "/v1/devices.last_seen 为 unix 秒", "A§0.7 字段时间单位表",
                 "实际 %r(12 位以上说明是毫秒)" % (d.get("last_seen"),))


# ---------------------------------------------------------------- 阶段二:鉴权

def phase_auth():
    """P§2.3 AUTH_OK 字段表 / P§3.1 凭证语义 / E§2 断连清单。"""
    # AUTH 前发非 AUTH 帧 → ERR_NOT_AUTHENTICATED 且不断连(P§3.2 + E§2 断连=否)
    with step("AUTH 前发 MSG → ERR_NOT_AUTHENTICATED(不断连)", "P§3.2 + E§2 断连列"):
        c = conn("probe-preauth", "alice")
        try:
            c.send("MSG", {"conv_id": "c-x", "client_msg_id": new_uuid(), "kind": "text",
                           "body": "before auth"})
            code, e = expect_err(c, timeout=4.0)
            require(code == "ERR_NOT_AUTHENTICATED", "AUTH 前拒绝码", "P§3.2",
                    "实际 code=%r" % (code,))
            need(not c.closed and not c.wait_closed(0.5),
                 "拒绝后连接仍可用(ERR_NOT_AUTHENTICATED 不在断连清单)",
                 "E§2 断连=否", "实际连接已被关闭")
        finally:
            c.close()

    # AUTH_OK 字段完整性
    with step("AUTH_OK 必填字段齐全", "P§2.3 AUTH_OK 字段表"):
        c = conn("verify-admin", "admin")
        s = c.auth_password("admin", "adminpw")
        S["admin"] = c
        S["admin_auth"] = s
        miss = s.missing()
        require(not miss, "AUTH_OK 必填字段", "P§2.3 AUTH_OK(*)",
                "缺 %s;实际字段=%s" % (miss, sorted(s.raw)))
        S["admin_tok"] = s.access_token
        S["admin_refresh"] = s.refresh_token
        require(bool(s.access_token) and bool(s.refresh_token),
                "method=password 下发 access+refresh", "P§3.1 + P§2.3",
                "access=%r refresh=%r" % (bool(s.access_token), bool(s.refresh_token)))

    with step("AUTH_OK.user_id 形态 = principal(user:<id>)", "P§2.3 统一口径段"):
        sa = S.get("admin_auth")
        if not sa:
            raise Fail("P§2.3 AUTH_OK", "前置 AUTH 未成功,无法校验 user_id 形态")
        uid = sa.user_id
        need(isinstance(uid, str) and uid.startswith("user:"),
             "AUTH_OK.user_id 带 user: 前缀", "P§2.3「sender_id 形态统一口径」",
             "实际 %r(裸 id ⇒ 与 HTTP 面 /v1/me 同形,文档承诺的 principal 未兑现)" % (uid,))

    with step("AUTH_OK 数值字段单位", "P§2.3(server_time unix ms;heartbeat 固定 15)"):
        a = S.get("admin_auth")
        if not a:
            raise Fail("P§2.3 AUTH_OK", "前置 AUTH 未成功,无法校验数值字段")
        need(a.heartbeat_interval == 15, "heartbeat_interval=15", "P§2.3(示意值一律取 15)",
             "实际 %r" % (a.heartbeat_interval,))
        need(a.max_frame_bytes == 16 * 1024 * 1024, "max_frame_bytes=16MiB", "P§2.1 上限",
             "实际 %r" % (a.max_frame_bytes,))
        need(is_ms(a.server_time), "server_time 为 unix 毫秒", "P§2.3(server_time*: int, unix ms)",
             "实际 %r" % (a.server_time,))
        need(isinstance(a.expires_at, str) and RFC3339.match(a.expires_at),
             "expires_at 为 RFC3339 字符串", "P§2.1 时间戳一律 RFC3339 + P§2.3",
             "实际 %r(数值 ⇒ 客户端按文档解析会炸)" % (a.expires_at,))

    # 未知 kind → ERR_BAD_FRAME + 断连(P§2.2 ②/③)
    with step("MSG.kind 未知值 → ERR_BAD_FRAME 并断连", "P§2.2 未知值三档 ②③"):
        c = conn("probe-badkind", "alice")
        c.auth_password("alice", "alicepw")
        c.send("MSG", {"conv_id": "c-x", "client_msg_id": new_uuid(), "kind": "bogus",
                       "body": "x"})
        code, e = expect_err(c, timeout=4.0)
        need(code == "ERR_BAD_FRAME", "未知 kind 的码", "P§2.2②(白名单,未知即 ERR_BAD_FRAME)",
             "实际 code=%r" % (code,))
        need(c.wait_closed(2.0), "未知 kind 断连", "P§2.2③(MSG/REVOKE 类路径断连)",
             "连接未被关闭")
        c.close()

    # 结构性非法(缺必填)→ 码?断连?文档两处冲突
    with step("MSG 缺 conv_id:码与断连行为", "P§2.2③ vs E§2 ERR_BAD_REQUEST 断连=否"):
        c = conn("probe-nofield", "alice")
        c.auth_password("alice", "alicepw")
        c.send("MSG", {"client_msg_id": new_uuid(), "kind": "text", "body": "x"})
        code, e = expect_err(c, timeout=4.0)
        need(code in ("ERR_BAD_FRAME", "ERR_BAD_REQUEST"), "缺必填字段回 ERR", "P§2.2③",
             "实际 code=%r(未收到 ERR 也算不符)" % (code,))
        closed = c.wait_closed(2.0)
        rec("WARN", "缺必填字段是否断连(文档两处冲突)", "P§2.2③(断连) vs E§2 ERR_BAD_REQUEST(不断连)",
            "实际 code=%s 断连=%s" % (code, closed))
        c.close()

    # 超 16MiB 帧:E§6.1 已声明可能断连而不发码
    with step("超 16MiB 长度前缀:是否收到 ERR_FRAME_TOO_LARGE", "P§2.1 + E§6.1 已知偏差①"):
        c = conn("probe-oversize", "alice")
        c.auth_password("alice", "alicepw")
        c.send_len_prefix_only(16 * 1024 * 1024 + 1)
        code, e = expect_err(c, timeout=3.0)
        closed = c.wait_closed(2.0)
        rec("WARN", "超限帧的实际处置(码 or 直接断连)",
            "P§2.1(超限回 ERR_FRAME_TOO_LARGE) vs E§6.1(可能直接断连)",
            "实际 code=%r 断连=%s" % (code, closed))
        c.close()

    # 已认证连接重复 AUTH
    with step("已认证连接重复 AUTH → ERR_PROTOCOL_STATE", "P§7 ERR_PROTOCOL_STATE(已认证重复 AUTH)"):
        c = conn("probe-reauth", "alice")
        c.auth_password("alice", "alicepw")
        c.send("AUTH", {"proto_version": 1, "method": "password", "username": "alice",
                        "password": "alicepw", "device_id": "probe-reauth"})
        code, e = expect_err(c, timeout=4.0)
        need(code == "ERR_PROTOCOL_STATE", "重复 AUTH 的码", "P§7 表",
             "实际 code=%r(文档点名该场景)" % (code,))
        c.close()


# ---------------------------------------------------------------- 阶段三:邀请注册

def phase_register():
    """A§1.1 邀请核销建号 + A§1.16 用户查找 + A§1.15 身份。"""
    admin_tok = S["admin_tok"]

    with step("admin 签发邀请码", "A§1.8"):
        r = S["http"].invite_create(admin_tok, "min-client verify")
        require(r.status == 200, "签发邀请 200", "A§1.8", "实际 %s %r" % (r.status, r.body[:160]))
        j = r.json or {}
        require(bool(j.get("code")) and bool(j.get("id")), "code + id 都在", "A§1.8 响应",
                "实际 %s" % sorted(j))
        S["invite"] = j["code"]

    with step("邀请码注册(免登录)", "A§1.1(必须带 username/password)"):
        r = S["http"].invite_redeem(S["invite"], "verify-dave", "verifypw")
        require(r.status == 200, "核销 200", "A§1.1", "实际 %s %r" % (r.status, r.body[:200]))
        j = r.json or {}
        require(j.get("status") == "redeemed", "status=redeemed", "A§1.1 响应",
                "实际 %r" % (j.get("status"),))
        need(isinstance(j.get("login_hint"), str) and j.get("login_hint"),
             "login_hint 存在", "A§1.1 响应示例", "实际 %r" % (j.get("login_hint"),))
        # 文档自相矛盾:主体说 user_id「仅在本次新建账号时出现」,但 username/password
        # 已改为必填(只核销模式移除),即"本次一定新建" → user_id 必须出现。
        need(bool(j.get("user_id")), "user_id 出现", "A§1.1(仅新建账号时出现 + 只核销已移除)",
             "实际 %r(唯一合法路径必然新建,缺字段则文档两段互相打架)" % (j.get("user_id"),))
        S["dave_id"] = j.get("user_id")

    with step("新账号登录 + /v1/me 口径", "P§3.1 + A§1.15"):
        c = conn("dave-dev-1", "dave")
        s = c.auth_password("verify-dave", "verifypw")
        require(not s.missing(), "AUTH_OK 字段齐全", "P§2.3 AUTH_OK",
                "缺 %s" % s.missing())
        S["dave"] = c
        S["dave_auth"] = s
        S["dave_tok"] = s.access_token
        S["dave_refresh"] = s.refresh_token
        r = S["http"].me(S["dave_tok"])
        require(r.status == 200, "/v1/me 200", "A§1.15", "实际 %s" % r.status)
        j = r.json or {}
        require(j.get("name") == "verify-dave", "name 回显", "A§1.15",
                "实际 %r" % (j.get("name"),))
        need(isinstance(j.get("user_id"), str) and not j["user_id"].startswith("user:"),
             "/v1/me.user_id 为裸 id", "P§2.3 统一口径(HTTP 面裸 id)",
             "实际 %r" % (j.get("user_id"),))
        need(j.get("role") == "member", "新账号 role=member", "A§1.1(建 member 账号)",
             "实际 %r" % (j.get("role"),))

    with step("按名字找人(GET /v1/users?q=)", "A§1.16"):
        r = S["http"].users(S["dave_tok"], q="bob")
        require(r.status == 200, "查找 200", "A§1.16", "实际 %s" % r.status)
        us = (r.json or {}).get("users")
        require(isinstance(us, list) and us, "找到 bob", "A§1.16", "实际 %r" % (us,))
        u = us[0]
        require(set(u.keys()) == {"user_id", "name"}, "只返回 user_id/name", "A§1.16",
                "实际键=%s(多投影字段会让前端依赖未承诺字段)" % sorted(u))
        need(not str(u["user_id"]).startswith("user:"), "users[].user_id 为裸 id",
             "P§2.3 统一口径", "实际 %r" % (u["user_id"],))
        S["bob_id"] = u["user_id"]


# ---------------------------------------------------------------- 阶段四:会话与消息

def conv_item(conv_id):
    r = S["http"].convs(S["dave_tok"], limit=500)
    for c in (r.json or {}).get("convs", []) or []:
        if c.get("conv_id") == conv_id:
            return c
    return None


def phase_conv_msg():
    """A§1.13/A§1.14 会话字段 + P§4.1-4.5 消息语义。"""
    with step("建群(POST /v1/convs)", "A§1.14"):
        r = S["http"].create_conv(S["dave_tok"], "grp", [S["bob_id"]])
        require(r.status == 200, "建群 200", "A§1.14", "实际 %s %r" % (r.status, r.body[:200]))
        j = r.json or {}
        require(bool(j.get("conv_id")), "返回 conv_id", "A§1.14", "实际 %r" % (j,))
        require(j.get("created") is True, "created=true", "A§1.14", "实际 %r" % (j.get("created"),))
        require(j.get("type") == "grp", "type=grp", "A§1.14", "实际 %r" % (j.get("type"),))
        S["conv"] = j["conv_id"]

    with step("GET /v1/convs 字段集与单位", "A§1.13 + A§0.7"):
        c = conv_item(S["conv"])
        require(c is not None, "新群出现在列表", "A§1.13", "列表里找不到 %s" % S["conv"])
        for k in ("conv_id", "type", "name", "members", "members_read", "max_seq",
                  "last_read_seq", "updated_ts", "rev", "my_role", "frozen"):
            need(k in c, "会话项含 %s" % k, "A§1.13 字段表", "实际键=%s" % sorted(c))
        need(c.get("my_role") == "owner", "建群人 my_role=owner", "A§1.14/A§1.13",
             "实际 %r" % (c.get("my_role"),))
        need(c.get("frozen") is False, "新群 frozen=false", "A§1.13",
             "实际 %r" % (c.get("frozen"),))
        need(c.get("name") == "", "未命名群 name 为空串", "A§1.13",
             "实际 %r" % (c.get("name"),))
        need(is_ms(c.get("updated_ts")), "updated_ts 为毫秒", "A§0.7 + A§1.13",
             "实际 %r" % (c.get("updated_ts"),))
        need(isinstance(c.get("rev"), int), "rev 为整数", "A§1.13 rev(第三批 #2)",
             "实际 %r" % (c.get("rev"),))
        need(isinstance(c.get("members_read"), dict) and
             set(c["members_read"].keys()) == set(c.get("members") or []),
             "members_read 与 members 同集合", "A§1.13",
             "members=%r members_read=%r" % (c.get("members"), c.get("members_read")))
        need(S["bob_id"] in (c.get("members") or []), "bob 在成员里", "A§1.14",
             "实际 %r" % (c.get("members"),))

    with step("首条 MSG → MSG_ACK(seq 从 1 起)", "P§2.3 MSG_ACK + P§4.1"):
        ack = send_msg(S["dave"], S["conv"], "hello-bob", client_msg_id=new_uuid())
        for k in ("client_msg_id", "seq", "conv_id", "status", "msg_ts"):
            need(k in ack, "MSG_ACK 含 %s" % k, "P§2.3 MSG_ACK", "实际键=%s" % sorted(ack))
        need(ack.get("status") == "ok", "status=ok", "P§2.3", "实际 %r" % (ack.get("status"),))
        need(ack.get("seq") == 1, "会话首条 seq=1", "P§4.1(seq 从 1 起连续分配)",
             "实际 %r" % (ack.get("seq"),))
        need(is_ms(ack.get("msg_ts")), "msg_ts 为毫秒", "P§2.3(msg_ts: u64 UTC epoch 毫秒)",
             "实际 %r" % (ack.get("msg_ts"),))
        need(ack.get("_rid") == ack.get("_rid_sent"), "MSG_ACK 回填请求 rid", "P§2.1 rid 生命周期",
             "发送 rid=%r 应答 rid=%r" % (ack.get("_rid_sent"), ack.get("_rid")))
        S["seq1"] = ack.get("seq")
        S["cmid1"] = ack.get("client_msg_id")

    with step("client_msg_id 幂等(重发同 UUID)", "P§4.2 + TV-01"):
        cm = S["cmid1"] or new_uuid()
        ack = send_msg(S["dave"], S["conv"], "hello-bob", client_msg_id=cm)
        need(ack.get("status") == "duplicate", "第二次 status=duplicate", "P§4.2/TV-01",
             "实际 %r" % (ack.get("status"),))
        need(ack.get("seq") == S.get("seq1"), "重复返回原 seq", "P§4.2/TV-01",
             "实际 %r vs 原 %r" % (ack.get("seq"), S.get("seq1")))

    with step("对端 PULL 收到原文", "P§2.3 PULL_RESP + P§4.4"):
        S["bob"] = conn("bob-dev-1", "bob")
        bauth = S["bob"].auth_password("bob", "bobpw")
        S["bob_tok"] = bauth.access_token
        resp = pull(S["bob"], S["conv"], 0, 50)
        for k in ("conv_id", "since_seq", "messages", "max_seq", "has_more"):
            need(k in resp, "PULL_RESP 含 %s" % k, "P§2.3 PULL_RESP(*)",
                 "实际键=%s" % sorted(k for k in resp if not k.startswith("_")))
        msgs = resp.get("messages") or []
        require(bool(msgs), "补拉到消息", "P§4.4", "messages=%r" % (msgs,))
        m = msgs[-1]
        require(m.get("body") == "hello-bob", "原文一致", "P§4.4",
                "实际 %r" % (m.get("body"),))
        for k in ("conv_id", "client_msg_id", "kind", "seq", "sender_id"):
            need(k in m, "PULL 消息含 %s" % k, "P§2.3 MSG 字段表(conv_id/client_msg_id/kind 必填)",
                 "实际键=%s" % sorted(m))
        need(str(m.get("sender_id")).startswith("user:"), "PULL 消息 sender_id 为 principal",
             "P§2.3 统一口径(MSG 投递与 PULL_RESP 用 user:<id>)",
             "实际 %r" % (m.get("sender_id"),))
        seqs = [x.get("seq") for x in msgs]
        need(seqs == sorted(seqs), "messages 按 seq 升序", "P§2.3 PULL_RESP(按 seq 升序)",
             "实际 %r" % (seqs,))
        need(seqs == list(range(1, len(seqs) + 1)), "seq 连续无空洞", "P§4.1",
             "实际 %r" % (seqs,))
        # 时间字段:P§2.3 MSG 表里根本没有时间字段,只有 MSG_ACK 的 msg_ts;
        # 客户端渲染消息时间需要它 —— 记录实际字段名(文档缺口)。
        tkeys = [k for k in ("msg_ts", "created_at", "ts", "ts_server") if k in m]
        if tkeys:
            rec("WARN", "PULL 消息时间字段文档未定义(实测字段: %s)" % ",".join(tkeys),
                "P§2.3 MSG 字段表(无时间字段) vs 客户端渲染需求",
                "实测 %s=%r;单位需自行推断(A§0.7 只覆盖 msg_ts/edited_at)" %
                (tkeys[0], m.get(tkeys[0])))
        else:
            rec("FAIL", "PULL 消息缺任何时间字段",
                "P§2.3 MSG 字段表 / A§0.7", "客户端无法渲染消息时间;实际键=%s" % sorted(m))
        rec("WARN", "PULL 是否另回 ACK(通用确认)", "P§2.2(ACK 覆盖 PULL/NOTE) vs P§2.3 PULL_RESP",
            "实测 pending 中 ACK 数=%d" % len([f for f in S["bob"].pending
                                              if f["typ"] == TYPE["ACK"]]))
        S["bob_cursor"] = max(seqs) if seqs else 0

    with step("在线投递(MSG push)", "P§4.5 投递"):
        ack = send_msg(S["dave"], S["conv"], "second-live", client_msg_id=new_uuid())
        require(ack.get("seq") == 2, "第二条 seq=2", "P§4.1", "实际 %r" % (ack.get("seq"),))
        f = S["bob"].recv(types=[TYPE["MSG"]], timeout=5.0)
        p = f.get("payload") or {}
        require(p.get("seq") == 2, "对端收到第 2 条", "P§4.5",
                "实际 %r" % (p.get("seq"),))
        need(p.get("body") == "second-live", "投递正文一致", "P§4.5", "实际 %r" % (p.get("body"),))
        need(str(p.get("sender_id")).startswith("user:"), "投递 sender_id 为 principal",
             "P§2.3 统一口径", "实际 %r" % (p.get("sender_id"),))
        S["bob_cursor"] = 2

    with step("断线补拉恰好(limit 分批)", "P§4.4 恰好性 + TV-02"):
        S["bob"].close()
        send_msg(S["dave"], S["conv"], "offline-3", client_msg_id=new_uuid())
        send_msg(S["dave"], S["conv"], "offline-4", client_msg_id=new_uuid())
        b2 = conn("bob-dev-2", "bob")
        b2auth = b2.auth_password("bob", "bobpw")
        S["bob_tok"] = b2auth.access_token
        S["bob"] = b2
        got = []
        since = S["bob_cursor"]
        for _ in range(5):
            resp = pull(b2, S["conv"], since, 1)
            msgs = resp.get("messages") or []
            got.extend([x.get("seq") for x in msgs])
            need(resp.get("max_seq") == 4, "max_seq=4", "P§2.3 PULL_RESP(max_seq*)",
                 "实际 %r" % (resp.get("max_seq"),))
            if not msgs:
                break
            since = msgs[-1]["seq"]
            if not resp.get("has_more"):
                break
        need(got == [3, 4], "补拉恰得 2 条且连续", "P§4.4 恰好性 / TV-02",
             "实际 %r(limit=1 分批;多/漏/乱序都算不符)" % (got,))
        need(resp.get("has_more") is False, "末批 has_more=false", "TV-02", "实际 %r" % (resp.get("has_more"),))
        S["bob_cursor"] = 4


# ---------------------------------------------------------------- 阶段五:编辑/撤回/已读

def conv_item_as(tok, conv_id):
    r = S["http"].convs(tok, limit=500)
    for c in (r.json or {}).get("convs", []) or []:
        if c.get("conv_id") == conv_id:
            return c
    return None


def phase_edit_revoke():
    """P§4.3 编辑/撤回 + A§1.24 变更同步 + P§4.4 未读口径。"""
    S["rev_before"] = (conv_item_as(S["dave_tok"], S["conv"]) or {}).get("rev")

    with step("编辑(kind=edit,seq 指向目标)", "P§4.3 + P§2.3 kind=edit 例外"):
        # 文档说 head 承载 "replace 位" 但没给字段名 —— 客户端只能猜 `replace`。
        ack = send_msg(S["dave"], S["conv"], "改后正文", kind="edit", seq=S["seq1"],
                       head={"replace": True})
        need(ack.get("seq") == S["seq1"], "编辑不产生新 seq(ACK 回原 seq)", "P§4.3",
             "实际 %r(目标 %r)" % (ack.get("seq"), S["seq1"]))

    with step("编辑结果可见(PULL)与新字段位置", "P§2.3 head.edit 时 edited_at/edit_count"):
        resp = pull(S["bob"], S["conv"], 0, 50)
        m = [x for x in (resp.get("messages") or []) if x.get("seq") == S["seq1"]]
        require(bool(m), "PULL 含被编辑消息", "P§4.4", "实际 seqs=%r" %
                [x.get("seq") for x in (resp.get("messages") or [])])
        m = m[0]
        require(m.get("body") == "改后正文", "body 整体覆盖", "P§4.3(替换文本,非 diff)",
                "实际 %r" % (m.get("body"),))
        head = m.get("head") or {}
        has_head_edit = isinstance(head, dict) and ("edited_at" in head or "edit_count" in head)
        top_edit = [k for k in ("edited_at", "edit_count") if k in m]
        if has_head_edit:
            rec("PASS", "edited_at/edit_count 在 head 里(P§2.3)", "P§2.3 head 字段")
        elif top_edit:
            rec("FAIL", "edited_at/edit_count 不在 head 而在消息顶层",
                "P§2.3(head: edit 时 edited_at/edit_count) vs A§1.24(顶层)",
                "实测顶层 %s;客户端按协议读 head 会拿不到 → 编辑时间不显示" % top_edit)
        else:
            rec("FAIL", "编辑后的消息没有任何 edited_at/edit_count",
                "P§4.3(编辑 = 原地 update + head.edited_at/edit_count 递增)",
                "PULL 消息键=%s" % sorted(m))

    with step("变更同步 /v1/convs/{id}/changes", "A§1.24"):
        r = S["http"].conv_changes(S["dave_tok"], S["conv"], since_rev=0)
        require(r.status == 200, "changes 200", "A§1.24", "实际 %s %r" % (r.status, r.body[:160]))
        j = r.json or {}
        for k in ("conv_id", "rev", "has_more", "changes"):
            need(k in j, "changes 响应含 %s" % k, "A§1.24 示例", "实际键=%s" % sorted(j))
        ch = [x for x in (j.get("changes") or []) if x.get("seq") == S["seq1"]]
        if need(bool(ch), "changes 含被编辑行", "A§1.24"):
            x = ch[0]
            need(x.get("body") == "改后正文", "changes.body 为最新正文", "A§1.24",
                 "实际 %r" % (x.get("body"),))
            need(not str(x.get("sender_id", "")).startswith("user:"), "changes.sender_id 为裸 id",
                 "A§1.24(sender_id 是裸 id)", "实际 %r" % (x.get("sender_id"),))
            need(is_ms(x.get("edited_at")), "changes.edited_at 毫秒(顶层)", "A§1.24 + A§0.7",
                 "实际 %r(放 head 会让 /changes 消费方读不到)" % (x.get("edited_at"),))
        rev_now = j.get("rev")
        need(isinstance(rev_now, int) and isinstance(S.get("rev_before"), int) and
             rev_now > S["rev_before"], "rev 随编辑递增", "A§1.13(rev 编辑/撤回 +1)",
             "编辑前 %r → 现 %r" % (S.get("rev_before"), rev_now))

    with step("撤回(kind=revoke,head.reply=目标 seq)", "P§4.3 + TV-08"):
        target = 3
        ack = send_msg(S["dave"], S["conv"], kind="revoke", client_msg_id=new_uuid(),
                       head={"reply": target})
        need(ack.get("seq") == target, "撤回 ACK 回目标 seq(不占新 seq)", "P§4.3/TV-08",
             "实际 %r" % (ack.get("seq"),))
        resp = pull(S["bob"], S["conv"], target - 1, 10)
        msgs = resp.get("messages") or []
        need(resp.get("max_seq") == 4, "撤回后 max_seq 不变(=4)", "P§4.3(墓碑不占新 seq)/TV-08",
             "实际 %r" % (resp.get("max_seq"),))
        tb = [x for x in msgs if x.get("seq") == target]
        require(bool(tb), "墓碑仍在补拉结果里", "P§4.3(禁止物理删行)/TV-08",
                "实际 seqs=%r" % [x.get("seq") for x in msgs])
        tb = tb[0]
        need(tb.get("kind") == "revoke", "墓碑 kind=revoke", "P§4.3", "实际 %r" % (tb.get("kind"),))
        need(tb.get("tombstone") is True, "墓碑 tombstone=true", "P§4.3",
             "实际 %r(示例形态 {kind,seq,tombstone})" % (tb.get("tombstone"),))
        need(not tb.get("body"), "墓碑 body 已清空", "P§4.3", "实际 %r" % (tb.get("body"),))
        need(bool(tb.get("client_msg_id")), "墓碑保留原 client_msg_id", "TV-08 判定行",
             "实际 %r(P§4.3 示例里又没有该字段 → 文档两处不一致)" % (tb.get("client_msg_id"),))

    with step("未读口径:公式 vs 墓碑不计入", "P§4.4 未读 / A§1.13"):
        c = conv_item_as(S["bob_tok"], S["conv"]) or {}
        max_seq, last = c.get("max_seq"), c.get("last_read_seq")
        live = 4 - 1  # seq 1..4 中 seq3 是墓碑
        if isinstance(max_seq, int) and isinstance(last, int):
            formula = max_seq - last
            rec("WARN", "未读 = max_seq-last_read 会把墓碑算进未读",
                "P§4.4(未读=max_seq−last_read)vs P§4.4/A§1.13(墓碑不计入未读)",
                "实测 max_seq=%r last_read=%r → 公式 %d;实际活消息 %d 条 ⇒ 两条要求不可兼得"
                % (max_seq, last, formula, live - last if last < live else live))
        else:
            rec("FAIL", "会话项缺 max_seq/last_read_seq", "A§1.13", "实际键=%s" % sorted(c))

    with step("已读 NOTE 与游标推进", "P§2.3 NOTE + P§2.2 ACK + P§4.4"):
        try:
            ack = note_read(S["bob"], S["conv"], 4, timeout=4.0)
            need(bool(ack), "NOTE 有 ACK", "P§2.2(ACK 覆盖 NOTE)", "ACK 载荷=%r" % (ack,))
        except FrameTimeout:
            rec("FAIL", "NOTE(read) 没有 ACK", "P§2.2(ACK 覆盖 PULL/NOTE/STREAM_OPEN/CLOSE/SVC_*)",
                "等 4s 无 ACK 帧;客户端若按文档等 ACK 会卡住")
        c = conv_item_as(S["bob_tok"], S["conv"]) or {}
        need(c.get("last_read_seq") == 4, "本人 last_read_seq 推进到 4", "P§4.4",
             "实际 %r" % (c.get("last_read_seq"),))
        d = conv_item_as(S["dave_tok"], S["conv"]) or {}
        mr = d.get("members_read") or {}
        need(mr.get(S.get("bob_id")) == 4, "对端可见 members_read[bob]=4", "A§1.13 members_read",
             "实际 %r" % (mr,))


# ---------------------------------------------------------------- 阶段六:云盘

def phase_files():
    """A§2 云盘 + P§5.1/5.4 + A§0.4 未知字段差异。"""
    content = (b"min-client-payload-" * 600)[:10000]
    sha = hashlib.sha256(content).hexdigest()

    with step("initiate(POST /files)", "A§2.1(201)+ P§5.1"):
        r = S["http"].file_initiate(S["dave_tok"], "verify.bin", content, chunk_size=4096,
                                    mime="application/octet-stream")
        require(r.status == 201, "initiate 返回 201", "A§2.1(响应 201)",
                "实际 %s %r" % (r.status, r.body[:200]))
        j = r.json or {}
        require(bool(j.get("file_id")), "返回 file_id", "A§2.1", "实际键=%s" % sorted(j))
        need(j.get("chunk_size") == 4096, "chunk_size 回显", "A§2.1", "实际 %r" % (j.get("chunk_size"),))
        need(isinstance(j.get("chunk_total"), int) and j["chunk_total"] == 3,
             "chunk_total=3", "A§2.1", "实际 %r(P§5.1 响应没这个字段,纯协议实现只能自算)"
             % (j.get("chunk_total"),))
        need(j.get("chunks") == [], "chunks 恒为 []", "A§2.1 + A§5.3(偏差 3)",
             "实际 %r(续传状态不能靠 initiate 对账)" % (j.get("chunks"),))
        need(str(j.get("upload_url") or "").startswith("/files/"), "upload_url 为 /files/ 前缀",
             "A§2.1", "实际 %r" % (j.get("upload_url"),))
        S["file"] = j["file_id"]

    with step("分片 PUT + complete", "A§2.2 / A§2.3 + P§5.1"):
        for i in range(0, len(content), 4096):
            idx = i // 4096
            r = S["http"].file_put_chunk(S["dave_tok"], S["file"], idx, content[i:i + 4096])
            require(r.status == 200, "分片 %d PUT 200" % idx, "A§2.2",
                    "实际 %s %r" % (r.status, r.body[:160]))
            j = r.json or {}
            need(j.get("received") is True and j.get("idx") == idx, "分片回执 idx/received",
                 "A§2.2 响应", "实际 %r" % (j,))
        r = S["http"].file_complete(S["dave_tok"], S["file"], sha)
        require(r.status == 200, "complete 200", "A§2.3", "实际 %s %r" % (r.status, r.body[:200]))
        j = r.json or {}
        need(j.get("status") == "ready", "status=ready", "A§2.3", "实际 %r" % (j.get("status"),))
        need(j.get("thumb_status") in ("ready", "none", "failed", "generating"),
             "thumb_status 取值在文档枚举内", "A§2.3", "实际 %r" % (j.get("thumb_status"),))

    with step("下载(属主)字节一致 + ETag", "A§2.6"):
        r = S["http"].file_download(S["dave_tok"], S["file"])
        require(r.status == 200, "下载 200", "A§2.6", "实际 %s" % r.status)
        require(r.body == content, "字节一致", "A§2.6", "长度 %d vs %d" % (len(r.body), len(content)))
        et = r.header("ETag")
        need(isinstance(et, str) and et.startswith('"') and et.endswith('"'),
             'ETag 带引号', "A§2.6(ETag: \"<sha256>\")", "实际 %r" % (et,))

    with step("附件消息 head.attachments", "P§4.3 head 键 + P§5.1 ready→linked"):
        att = [{"file_id": S["file"], "kind": "file", "name": "verify.bin",
                "mime": "application/octet-stream", "size": len(content)}]
        ack = send_msg(S["dave"], S["conv"], "附件", kind="file", client_msg_id=new_uuid(),
                       head={"attachments": att})
        need(bool(ack.get("seq")), "附件消息 ACK", "P§4.5", "实际 %r" % (ack,))
        S["att_seq"] = ack.get("seq")
        resp = pull(S["bob"], S["conv"], 4, 20)
        m = [x for x in (resp.get("messages") or []) if x.get("seq") == S.get("att_seq")]
        require(bool(m), "对端拉到附件消息", "P§4.4", "实际 seqs=%r" %
                [x.get("seq") for x in (resp.get("messages") or [])])
        got = ((m[0].get("head") or {}).get("attachments") or [])
        require(bool(got), "head.attachments 回读", "P§4.3 head 预留键",
                "实际 head=%r" % (m[0].get("head"),))
        require(got[0].get("file_id") == S["file"], "file_id 一致", "P§4.3",
                "实际 %r" % (got[0].get("file_id"),))
        for k in ("kind", "name", "mime", "size"):
            need(k in got[0], "attachments[0] 含 %s" % k, "P§4.3 attachments 字段表",
                 "实际键=%s" % sorted(got[0]))

    with step("会话成员可下载 linked 文件", "P§5.4 / P§3.5 云盘下载鉴权"):
        r = S["http"].file_download(S["bob_tok"], S["file"])
        need(r.status == 200 and r.body == content, "非属主成员下载 200 且字节一致",
             "P§5.4(文件已挂接消息时该会话成员也可下)",
             "实际 %s len=%d" % (r.status, len(r.body)))

    with step("/files 列表字段与分页游标", "A§1.22"):
        r = S["http"].file_list(S["dave_tok"], limit=10)
        require(r.status == 200, "列表 200", "A§1.22", "实际 %s" % r.status)
        j = r.json or {}
        need("next_cursor" in j, "有 next_cursor", "A§1.22", "实际键=%s" % sorted(j))
        items = j.get("files") or []
        require(bool(items), "列表非空", "A§1.22", "实际 %r" % (items,))
        f0 = [x for x in items if x.get("id") == S["file"]] or items[:1]
        f0 = f0[0]
        need("id" in f0, "列表项主键叫 id", "A§1.22", "实际键=%s" % sorted(f0))
        rec("WARN", "文件主键字段名三处不同(initiate=file_id / 列表=id / hold=file_id)",
            "A§2.1(file_id) vs A§1.22(id) vs A§2.4(file_id)",
            "实测列表键=%s;客户端必须写 file_id→id 的归一" % sorted(f0))
        need(is_ms(f0.get("created_at")), "created_at 毫秒", "A§1.22 示例 + 1.25 毫秒口径",
             "实际 %r" % (f0.get("created_at"),))

    with step("/files 未知 JSON 字段被忽略", "A§0.4(/files initiate 忽略 vs /v1/* 拒绝)"):
        r = S["http"].request("POST", "/files",
                              {"name": "x.bin", "size": 4, "sha256": hashlib.sha256(b"abcd").hexdigest(),
                               "chunk_size": 4096, "bogus_field": "y"}, token=S["dave_tok"])
        need(r.status == 201, "未知字段不影响 initiate", "A§0.4",
             "实际 %s %r(/v1/* 同场景是 400,同一客户端两套策略)" % (r.status, r.body[:160]))
        S["file2"] = (r.json or {}).get("file_id")

    with step("超长分片 → 413 ERR_FILE_TOO_LARGE", "A§2.2 + E§4"):
        if S.get("file2"):
            r = S["http"].file_put_chunk(S["dave_tok"], S["file2"], 0, b"z" * (4096 + 1))
            need(r.status == 413 and r.code == "ERR_FILE_TOO_LARGE",
                 "分片超声明上界 → 413 + ERR_FILE_TOO_LARGE", "A§2.2 / E§4",
                 "实际 %s code=%r" % (r.status, r.code))


# ---------------------------------------------------------------- 阶段七:群管理/冻结

def phase_group_mgmt():
    """A§1.19 改名 + P§2.3 GRP_* + A§1.35 冻结。"""
    with step("群主改名", "A§1.19"):
        rev_before = (conv_item_as(S["dave_tok"], S["conv"]) or {}).get("rev")
        r = S["http"].rename_conv(S["dave_tok"], S["conv"], "验证群")
        require(r.status == 200, "改名 200", "A§1.19", "实际 %s %r" % (r.status, r.body[:160]))
        need((r.json or {}).get("name") == "验证群", "回显新名", "A§1.19",
             "实际 %r" % ((r.json or {}).get("name"),))
        c = conv_item_as(S["dave_tok"], S["conv"]) or {}
        need(c.get("name") == "验证群", "列表里名字已更新", "A§1.19", "实际 %r" % (c.get("name"),))
        # A§1.13 只说 rev 在编辑/撤回时 +1 → 改名没有同步信号,客户端只能全量重拉。
        if c.get("rev") == rev_before:
            rec("WARN", "改名不改变 rev,没有变更同步信号",
                "A§1.13(rev = 编辑/撤回 +1)vs A§1.24(rev 是客户端判断有无变更的唯一依据)",
                "改名前后 rev 都是 %r;前端要么轮询全列表,要么错过改名" % (c.get("rev"),))
        else:
            rec("PASS", "改名使 rev 递增(%r → %r)" % (rev_before, c.get("rev")),
                "A§1.13 rev(文档只列编辑/撤回,实测覆盖面更宽 —— 属文档描述不全)")

    with step("普通成员改名 → 403 ERR_SCOPE_DENIED", "A§1.19"):
        r = S["http"].rename_conv(S["bob_tok"], S["conv"], "bob 改名")
        need(r.status == 403 and r.code == "ERR_SCOPE_DENIED", "成员改名被拒 403",
             "A§1.19", "实际 %s code=%r" % (r.status, r.code))

    with step("GRP_ADD(帧)+成员刷新", "P§2.3 GRP_ADD / PULL_RESP.members"):
        r = S["http"].users(S["dave_tok"], q="alice")
        us = (r.json or {}).get("users") or []
        require(bool(us), "找到 alice", "A§1.16", "实际 %r" % (us,))
        S["alice_id"] = us[0]["user_id"]
        rid = S["dave"].send("GRP_ADD", {"conv_id": S["conv"], "members": [S["alice_id"]]})
        f = S["dave"].recv(types=[TYPE["ACK"]], timeout=6.0)
        need((f.get("payload") or {}).get("ok") is True, "GRP_ADD 回 ACK ok", "P§2.3 GRP_ADD",
             "实际 %r" % (f.get("payload"),))
        resp = pull(S["dave"], S["conv"], 0, 5)
        members = resp.get("members")
        need(isinstance(members, list) and S["alice_id"] in members, "PULL_RESP.members 已含新成员",
             "P§2.3 PULL_RESP.members(群组管理后客户端以此刷新)",
             "实际 %r(没有 members 就只能再拉 /v1/convs)" % (members,))
        # P§2.3 GRP_ADD 说会投递 NOTE(type=kp),但 NOTE 行说 kp 是二期:
        try:
            nf = S["bob"].recv(types=[TYPE["NOTE"]], timeout=3.0)
            rec("WARN", "GRP_ADD 真发了 NOTE(实测 type=%r)" % ((nf.get("payload") or {}).get("type"),),
                "P§2.3 GRP_ADD(投递 NOTE type=kp) vs P§2.3 NOTE(kp 为二期)",
                "客户端按 NOTE 行应「忽略未知 type 但回 ACK」,按 GRP_ADD 行又该据此刷新成员 → 无解")
        except FrameTimeout:
            rec("PASS", "GRP_ADD 未向成员推 NOTE(与 kp 二期一致)", "P§2.3 NOTE(kp 二期)")

    with step("GRP_KICK", "P§2.3 GRP_KICK"):
        S["dave"].send("GRP_KICK", {"conv_id": S["conv"], "user_id": S["alice_id"]})
        f = S["dave"].recv(types=[TYPE["ACK"]], timeout=6.0)
        need((f.get("payload") or {}).get("ok") is True, "GRP_KICK 回 ACK ok", "P§2.3",
             "实际 %r" % (f.get("payload"),))
        resp = pull(S["dave"], S["conv"], 0, 5)
        need(S["alice_id"] not in (resp.get("members") or []), "成员列表已剔除",
             "P§2.3 PULL_RESP.members", "实际 %r" % (resp.get("members"),))

    with step("GRP_LEAVE 用于 p2p → ERR_SCOPE_DENIED", "P§2.3 GRP_LEAVE(p2p 拒)"):
        r = S["http"].create_conv(S["dave_tok"], "p2p", [S["bob_id"]])
        require(r.status == 200, "建 p2p 200", "A§1.14", "实际 %s %r" % (r.status, r.body[:160]))
        p2p = (r.json or {}).get("conv_id")
        S["dave"].send("GRP_LEAVE", {"conv_id": p2p})
        code, e = expect_err(S["dave"], timeout=5.0)
        need(code == "ERR_SCOPE_DENIED", "p2p 退群被拒", "P§2.3 GRP_LEAVE(p2p 会话回 ERR_SCOPE_DENIED)",
             "实际 code=%r" % (code,))

    with step("/v1/convs 分页两页不重不漏", "A§1.13(limit/offset + has_more)"):
        a = S["http"].convs(S["dave_tok"], limit=1, offset=0)
        b = S["http"].convs(S["dave_tok"], limit=1, offset=1)
        ia = [x.get("conv_id") for x in ((a.json or {}).get("convs") or [])]
        ib = [x.get("conv_id") for x in ((b.json or {}).get("convs") or [])]
        need(len(ia) == 1 and len(ib) <= 1, "limit=1 每页最多 1 条", "A§1.13",
             "实际 %r / %r" % (ia, ib))
        need(not (set(ia) & set(ib)), "两页无重复", "A§1.13(offset 翻页)",
             "实际 %r vs %r(排序键 updated_ts 可变:翻页期间来消息就会重复/跳过)" % (ia, ib))
        need(isinstance((a.json or {}).get("has_more"), bool), "has_more 为 bool", "A§1.13",
             "实际 %r" % ((a.json or {}).get("has_more"),))

    with step("冻结:写入被拒、编辑/撤回/补拉仍可用", "A§1.35 + P§7 ERR_CONV_FROZEN"):
        r = S["http"].request("POST", "/v1/admin/convs/%s/freeze" % S["conv"], {},
                              token=S["admin_tok"])
        require(r.status == 200, "冻结 200", "A§1.35", "实际 %s %r" % (r.status, r.body[:160]))
        j = r.json or {}
        need(j.get("frozen") is True and j.get("changed") is True, "frozen=true changed=true",
             "A§1.35", "实际 %r" % (j,))
        S["dave"].send("MSG", {"conv_id": S["conv"], "client_msg_id": new_uuid(),
                               "kind": "text", "body": "冻结中发送"})
        code, e = expect_err(S["dave"], timeout=5.0)
        need(code == "ERR_CONV_FROZEN", "冻结中发消息被拒", "P§7 / A§1.35",
             "实际 code=%r" % (code,))
        ack = send_msg(S["dave"], S["conv"], "冻结中编辑", kind="edit", seq=S["seq1"])
        need(ack.get("seq") == S["seq1"], "冻结中编辑仍允许", "A§1.35(编辑与撤回仍允许)",
             "实际 %r" % (ack.get("seq"),))
        resp = pull(S["bob"], S["conv"], 0, 10)
        need(bool(resp.get("messages")), "冻结中 PULL 仍可用", "A§1.35",
             "实际 %r" % (resp.get("messages") is not None,))
        r = S["http"].rename_conv(S["dave_tok"], S["conv"], "冻结改名")
        need(r.status == 403 and r.code == "ERR_CONV_FROZEN", "冻结中改名被拒 403 ERR_CONV_FROZEN",
             "P§7(新消息/群成员变更/改名被拒)", "实际 %s code=%r" % (r.status, r.code))
        r = S["http"].request("POST", "/v1/admin/convs/%s/unfreeze" % S["conv"], {},
                              token=S["admin_tok"])
        need(r.status == 200 and (r.json or {}).get("frozen") is False, "解冻 frozen=false",
             "A§1.35", "实际 %s %r" % (r.status, r.body[:160]))
        ack = send_msg(S["dave"], S["conv"], "解冻后发送", client_msg_id=new_uuid())
        need(ack.get("status") == "ok", "解冻后可发消息", "A§1.35", "实际 %r" % (ack.get("status"),))


# ---------------------------------------------------------------- 阶段八:解散后的可见性

def phase_dissolve():
    """A§1.34 解散语义 + E§7 码区分 + P§5.4 附件鉴权。"""
    with step("群主解散", "A§1.34"):
        r = S["http"].dissolve_conv(S["dave_tok"], S["conv"])
        require(r.status == 200, "解散 200", "A§1.34", "实际 %s %r" % (r.status, r.body[:160]))
        j = r.json or {}
        need(j.get("dissolved") is True and j.get("already") is False, "dissolved=true already=false",
             "A§1.34", "实际 %r" % (j,))
        r = S["http"].dissolve_conv(S["dave_tok"], S["conv"])
        need((r.json or {}).get("already") is True, "重复解散 already=true(幂等)", "A§1.34",
             "实际 %s %r" % (r.status, r.body[:160]))

    with step("解散后从成员列表消失", "A§1.34(成员刷新列表后群就消失)"):
        r = S["http"].convs(S["bob_tok"], limit=500)
        ids = [c.get("conv_id") for c in (r.json or {}).get("convs", []) or []]
        need(S["conv"] not in ids, "bob 列表不再含该群", "A§1.34", "实际 %r" % (ids,))
        r = S["http"].convs(S["dave_tok"], limit=500)
        ids = [c.get("conv_id") for c in (r.json or {}).get("convs", []) or []]
        need(S["conv"] not in ids, "群主列表也不再含该群", "A§1.34", "实际 %r" % (ids,))

    with step("解散后 PULL 的码(存在性 vs 成员)", "E§7 + A§1.34(一律 404)"):
        S["bob"].send("PULL", {"conv_id": S["conv"], "since_seq": 0, "limit": 10})
        code, e = expect_err(S["bob"], timeout=6.0)
        require(code is not None, "PULL 收到 ERR(不能静默成功)", "A§1.34", "未收到 ERR")
        need(code == "ERR_CONV_NOT_FOUND", "解散群 PULL → ERR_CONV_NOT_FOUND",
             "E§7(conv 不存在/已删除 → ERR_CONV_NOT_FOUND)",
             "实际 %r;若为 ERR_NOT_MEMBER,客户端会「刷新列表后无限重试」" % (code,))

    with step("解散后发送/变更同步的码", "E§7 + A§1.24(404)"):
        S["bob"].send("MSG", {"conv_id": S["conv"], "client_msg_id": new_uuid(),
                              "kind": "text", "body": "解散后发送"})
        code, e = expect_err(S["bob"], timeout=6.0)
        need(code in ("ERR_CONV_NOT_FOUND", "ERR_NOT_MEMBER"), "解散群发送被拒", "P§7",
             "实际 code=%r" % (code,))
        r = S["http"].conv_changes(S["bob_tok"], S["conv"], 0)
        need(r.status == 404, "changes 404", "A§1.24(404 会话不存在或非成员)",
             "实际 %s code=%r" % (r.status, r.code))

    with step("解散后附件是否仍可下载", "P§5.4(linked → 会话成员可下)vs A§1.34(清空成员)"):
        if S.get("file"):
            r = S["http"].file_download(S["bob_tok"], S["file"])
            if r.status == 200:
                rec("PASS", "解散后原成员仍可下载附件(与 P§5.4 一致)", "P§5.4")
            else:
                rec("WARN", "解散后原成员下载附件被拒(实测 %s %s)" % (r.status, r.code),
                    "P§5.4(linked 文件该会话成员可下)vs A§1.34(解散清空成员关系)",
                    "群解散 → 历史附件对所有原成员变 404;文档只承诺「消息与文件保留(审计/追溯)」,"
                    "没写客户端该怎样展示「群已解散但附件还在」")


# ---------------------------------------------------------------- 阶段九:令牌续期

def phase_token():
    """A§1.21 HTTP 续期 + P§3.1/TV-07 refresh 重用检测 + A§0.2 401 码口径。"""
    old_access = S.get("dave_tok")
    old_refresh = S.get("dave_refresh")

    with step("HTTP 续期 /v1/token/refresh", "A§1.21"):
        r = S["http"].token_refresh(old_refresh, "dave-dev-1")
        require(r.status == 200, "续期 200", "A§1.21", "实际 %s %r" % (r.status, r.body[:200]))
        j = r.json or {}
        for k in ("access_token", "refresh_token", "expires_at"):
            need(k in j, "响应含 %s" % k, "A§1.21", "实际键=%s" % sorted(j))
        need(isinstance(j.get("expires_at"), str) and RFC3339.match(j["expires_at"]),
             "expires_at 为 RFC3339 字符串", "A§1.21 + A§0.7", "实际 %r" % (j.get("expires_at"),))
        need(j.get("refresh_token") != old_refresh, "refresh 轮换(新值≠旧值)", "P§3.1(轮换即旧失效)",
             "实际新旧相同")
        S["dave_tok2"] = j.get("access_token")
        S["dave_refresh2"] = j.get("refresh_token")

    with step("新 access 可用", "A§1.21 + A§1.15"):
        r = S["http"].me(S.get("dave_tok2") or "")
        need(r.status == 200, "新 access 访问 /v1/me 200", "A§1.21",
             "实际 %s code=%r" % (r.status, r.code))

    with step("旧 refresh 重用 → 401 ERR_TOKEN_REVOKED + 全端吊销", "P§3.1 + TV-07"):
        r = S["http"].token_refresh(old_refresh, "dave-dev-1")
        need(r.status == 401, "重用旧 refresh 被拒 401", "TV-07", "实际 %s %r" % (r.status, r.body[:200]))
        need(r.code == "ERR_TOKEN_REVOKED", "码为 ERR_TOKEN_REVOKED", "P§3.1/TV-07",
             "实际 %r;若为 ERR_NOT_AUTHENTICATED,客户端无法区分「泄露信号→必须重登」与普通失败"
             % (r.code,))
        r2 = S["http"].me(S.get("dave_tok2") or "")
        need(r2.status == 401, "吊销后新 access 也失效(TV-07 ②)", "TV-07", "实际 %s" % r2.status)
        r3 = S["http"].me(old_access or "")
        need(r3.status == 401, "吊销后旧 access 失效", "TV-07", "实际 %s" % r3.status)
        rec("WARN", "401 的 error.code 实测值", "A§0.2(缺失/无效/过期一律 401 ERR_NOT_AUTHENTICATED)vs E§3(区分 EXPIRED/REVOKED)",
            "expired/revoked 实测 code=%r;A§0.2 的「不区分原因」与 E§3 的区分表互斥"
            % (r3.code,))


# ---------------------------------------------------------------- 主流程

def run_phase(fn):
    try:
        fn()
    except Exception as e:  # noqa: BLE001
        rec("ERROR", getattr(fn, "__name__", "phase"), "", "%r" % e)
        traceback.print_exc()


def summary():
    fails = [r for r in RESULTS if r[1] in ("FAIL", "ERROR")]
    warns = [r for r in RESULTS if r[1] == "WARN"]
    print("\n" + "=" * 78)
    print("通过 %d / 失败 %d / 文档歧义 %d" %
          (len([r for r in RESULTS if r[1] == "PASS"]), len(fails), len(warns)))
    if fails:
        print("\n-- FAIL(文档承诺 × 实际行为)--")
        for step_name, status, ref, detail in fails:
            print("  * %s\n    条款: %s\n    实际: %s" % (step_name, ref, detail))
    if warns:
        print("\n-- WARN(文档自相矛盾 / 未定义,需拍板)--")
        for step_name, status, ref, detail in warns:
            print("  * %s\n    条款: %s\n    实测: %s" % (step_name, ref, detail))
    print("=" * 78)
    return 1 if fails else 0


def main():
    keep = "--keep" in sys.argv
    try:
        bootstrap()
    except Exception as e:  # noqa: BLE001
        print("[infra] 启动失败: %r" % e)
        traceback.print_exc()
        return 2

    try:
        run_phase(phase_auth)
        if not S.get("admin_tok"):
            rec("FAIL", "首管理员无法登录(引导路径未文档化)",
                "RUNBOOK(无首管理员 bootstrap 章节)+ A§1.6(口令以 argon2id 存储)",
                "journeys.seed_users 直写 sha256(pw) 才可登录;文档既没写 sha256 兼容,"
                "也没写首个管理员怎么建 —— 第三方客户端无法从零拉起可用环境")
        else:
            run_phase(phase_http_contract)
            run_phase(phase_register)
        if not S.get("dave_tok"):
            rec("WARN", "后续旅程跳过(注册/登录前置失败)", "A§1.1 + P§3.1", "")
        else:
            run_phase(phase_conv_msg)
            run_phase(phase_edit_revoke)
            run_phase(phase_files)
            run_phase(phase_group_mgmt)
            run_phase(phase_dissolve)
            run_phase(phase_token)
    finally:
        code = summary()
        teardown(keep)
    return code


if __name__ == "__main__":
    sys.exit(main())



