#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""imtree 时序/边界验证:专攻「平时绿、生产偶发」的时间窗与竞态。

为什么单独一套:撤回窗口(120s)、心跳(3×15s)、refresh 一次性、顶号、access 过期、
client_msg_id 幂等窗(30d)这些判据全是「时间比较」,单元测试用假时钟能过,真实链路上
却可能因秒/毫秒口径、读超时与心跳超时同值、事务串行化顺序等原因偶发失效。

八组检查(组号=任务书编号):
  a 撤回窗口边界:作者 119s 可撤 / 121s 拒 / 整 120s(严格大于才拒)/ 管理员不受限
  b 心跳:服务端先发 PING、下发间隔=实际间隔、2 周期(30s)不断、3 周期(45s)断开、回 PONG 存活
  c refresh 一次性:同一 refresh 并发两次 → 恰好一次成功;重用检测(TV-07)吊销全端
  d 同 device_id 顶号:旧连接收 ERR_SESSION_SUPERSEDED 后断开,HTTP 侧同步失效
  e HTTP 续期不顶号(v0.2.2 承诺):续期(含二次续期)后旧 WS 连接仍可用
  f access 过期:短 TTL 真实过期 → HTTP 401、refresh 仍能续、帧面 ERR_TOKEN_EXPIRED
  g 幂等窗:29 天内重复回原 seq;挪到 31 天前应当新插入
  h 时钟偏移:无注入位 → 真实偏移不可测(已标注);用「未来时间戳」代理验证窗口行为

纪律:不碰生产代码;全部数据落 tempfile 临时目录,跑完即删(失败保留现场);
需要「时间差」的项一律**改库 timestamp**,不真等 2 分钟 / 30 天。

用法:
  python3 scripts/verify/timing/run.py
  python3 scripts/verify/timing/run.py --only a,g   # 只跑部分组(逗号分隔)
  python3 scripts/verify/timing/run.py --keep       # 保留临时目录(排障)
  python3 scripts/verify/timing/run.py --hb-interval 15
退出码:0=无 FAIL(允许 WARN/SKIP);1=有 FAIL。
"""
import argparse
import base64
import hashlib
import http.client as httpclient
import json
import os
import shutil
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts", "e2e"))
import journeys as J  # noqa: E402  复用 e2e harness:端口就绪探测 / 仓库根 / 种子 SQL 口径

# 帧型(PROTOCOL §2.3;与 internal/frame/frame.go 常量一致)
AUTH, AUTH_OK, ERR = 0x01, 0x02, 0x03
MSG, MSG_ACK, PULL, PULL_RESP = 0x10, 0x11, 0x12, 0x13
PING, PONG = 0xF0, 0xF1

BASEPORT = int(os.environ.get("IMTREE_TIMING_PORT_BASE", "28180"))
PORTS_A = {"http": BASEPORT, "frame": BASEPORT + 274, "node": BASEPORT + 275}
PORTS_B = {"http": BASEPORT + 10, "frame": BASEPORT + 284, "node": BASEPORT + 285}

RESULTS = []
PROCS = []


def log(msg):
    print("[timing]", msg, flush=True)


def record(cid, name, expect, actual, verdict, repro=""):
    RESULTS.append({"id": cid, "name": name, "expect": expect,
                    "actual": actual, "verdict": verdict, "repro": repro})
    log("%-4s %-6s %s | 预期 %s | 实际 %s" % (cid, verdict, name, expect, actual))


def step(cid, name, expect, fn, repro=""):
    """跑一个断言闭包:fn() -> (ok, actual);异常一律 FAIL(带异常摘要)。"""
    try:
        ok, actual = fn()
        record(cid, name, expect, actual, "PASS" if ok else "FAIL", "" if ok else repro)
    except Exception as e:  # noqa: BLE001
        record(cid, name, expect, "%s: %s" % (type(e).__name__, e), "FAIL", repro)


def align_second(margin=0.10):
    """对齐到整秒边界刚过处:让「改库 age 秒前 + 立刻发帧」落在同一秒内,
    使 119/120/121 三个边界判定可重复(否则跨秒抖动会把边界样本推过线)。"""
    frac = time.time() - int(time.time())
    if frac > margin:
        time.sleep(1.0 - frac + 0.02)


# ------------------------------------------------------------------ 网关实例

class Gateway:
    """一个 imtreed 实例(独立数据目录/端口;可带 -config 覆盖 TTL 等)。"""

    def __init__(self, name, base, ports, config=None, env=None):
        self.name, self.base, self.ports = name, base, ports
        self.config, self.env = config or {}, env or {}
        self.data = os.path.join(base, "data-" + name)
        os.makedirs(self.data, exist_ok=True)
        self.ca = os.path.join(self.data, "pki", "root_ca.crt")
        self.db = os.path.join(self.data, "imtree.db")
        self.proc = None

    def start(self):
        env = os.environ.copy()
        env.update({
            "IMTREE_DATA_DIR": self.data,
            "IMTREE_SCHEMA_DIR": os.path.join(REPO, "db"),
            "IMTREE_LISTEN_ADDR": "127.0.0.1:%d" % self.ports["http"],
            "IMTREE_FRAME_ADDR": "127.0.0.1:%d" % self.ports["frame"],
            "IMTREE_NODE_ADDR": "127.0.0.1:%d" % self.ports["node"],
            # 验证脚本一次跑十几个登录/连接:默认档(登录 10/小时、建连 5/分钟)会误伤
            "IMTREE_LIMIT_CONN": "2000", "IMTREE_LIMIT_MSG": "10000",
            "IMTREE_LIMIT_LOGIN": "2000", "IMTREE_LIMIT_HTTP": "5000",
        })
        env.update(self.env)
        args = [os.path.join(self.base, "imtreed")]
        if self.config:
            path = os.path.join(self.base, "config-%s.json" % self.name)
            with open(path, "w", encoding="utf-8") as f:
                json.dump(self.config, f)
            args += ["-config", path]
        logf = open(os.path.join(self.base, "gw-%s.log" % self.name), "w")
        self.proc = subprocess.Popen(args, env=env, stdout=logf, stderr=subprocess.STDOUT, cwd=REPO)
        PROCS.append(self.proc)
        J.wait_port(self.ports["frame"], 25)
        J.wait_port(self.ports["http"], 25)
        wait_db(self)
        log("网关 %s 就绪 http=%d frame=%d" % (self.name, self.ports["http"], self.ports["frame"]))
        return self

    def stop(self):
        if self.proc is not None:
            try:
                self.proc.send_signal(signal.SIGTERM)
            except OSError:
                pass
            self.proc = None


def wait_db(gw, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            sql_one(gw, "SELECT COUNT(*) FROM users")
            return
        except Exception:  # noqa: BLE001
            time.sleep(0.2)
    raise RuntimeError("库 %s 未就绪(users 表不存在)" % gw.db)


# ------------------------------------------------------------------ HTTP/DB 工具

def http_req(gw, method, path, body=None, token=None, timeout=12):
    """HTTPS 数据面请求(自签 CA 校验,禁 hostname);返回 (status, 解析后 body)。"""
    ctx = ssl.create_default_context(cafile=gw.ca)
    ctx.check_hostname = False
    conn = httpclient.HTTPSConnection("127.0.0.1", gw.ports["http"], context=ctx, timeout=timeout)
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    conn.request(method, path, body=data, headers=headers)
    r = conn.getresponse()
    raw = r.read()
    conn.close()
    try:
        out = json.loads(raw) if raw[:1] in (b"{", b"[") else raw
    except ValueError:
        out = raw
    return r.status, out


def code_of(out):
    """从响应体里挖 ERR_* 码(信封形如 {"error":{"code":"ERR_..."}})。"""
    if isinstance(out, dict):
        for v in out.values():
            if isinstance(v, str) and v.startswith("ERR_"):
                return v
            c = code_of(v)
            if c:
                return c
    return ""


def sql_exec(gw, q, params=()):
    """直接改库(制造时间差用);WAL 下短事务可与运行中的服务并存。"""
    last = None
    for i in range(12):
        try:
            c = sqlite3.connect(gw.db, timeout=10.0)
            c.execute("PRAGMA busy_timeout=10000")
            c.execute(q, params)
            c.commit()
            c.close()
            return
        except sqlite3.OperationalError as e:  # database is locked → 退避重试
            last = e
            time.sleep(0.25)
    raise RuntimeError("改库失败:%s(%s)" % (q, last))


def sql_one(gw, q, params=()):
    c = sqlite3.connect(gw.db, timeout=10.0)
    c.execute("PRAGMA busy_timeout=10000")
    try:
        return c.execute(q, params).fetchone()
    finally:
        c.close()


def jwt_claims(tok):
    """只解 payload(不验签):取 jti/exp 用于改库定位与到期断言。"""
    seg = tok.split(".")[1]
    seg += "=" * (-len(seg) % 4)
    return json.loads(base64.urlsafe_b64decode(seg.encode()).decode())


def build():
    out = os.path.join(BASE, "imtreed")
    subprocess.run(["go", "build", "-o", out, "./cmd/imtreed"], cwd=REPO, check=True)
    log("二进制就绪 " + out)


# ------------------------------------------------------------------ 种子数据

TIMING_USERS = [
    # (id, name, password, role)
    ("u-rw", "rw", "pwrw", "member"),      # a 撤回
    ("u-id", "idem", "pwid", "member"),    # g 幂等窗
    ("u-sp", "sup", "pwsp", "member"),     # d 顶号
    ("u-rt", "rot", "pwrt", "member"),     # e 续期不顶号
    ("u-rf", "rf", "pwrf", "member"),      # c refresh 重用
    ("u-ex", "exp", "pwexp", "member"),    # f 过期
    ("u-hb", "hb", "pwhb", "member"),      # b 心跳
    ("u-ck", "ck", "pwck", "member"),      # h 时钟偏移
    ("u-adm", "admin", "adminpw", "admin"),  # a4 管理员撤回
    ("u-bob", "bob", "bobpw", "member"),
]


def seed(gw):
    """插种子用户(pass_hash 用旧 sha256 hex;登录时自动升级 argon2id,e2e 同口径)。"""
    for uid, name, pw, role in TIMING_USERS:
        h = hashlib.sha256(pw.encode()).hexdigest()
        try:
            sql_exec(gw, "INSERT INTO users (id,name,pass_hash,role,quota_bytes,created_at) "
                         "VALUES (?,?,?,?,NULL,1)", (uid, name, h, role))
        except sqlite3.IntegrityError:
            pass  # 已有(重跑/复用目录)
    log("种子用户就绪(%s)" % gw.name)


def admin_token(gw, device="tm-admin-rest"):
    c = Conn(gw, device)
    ok = c.auth("admin", "adminpw")
    c.close()
    tok = ok.get("access_token", "")
    if not tok:
        raise RuntimeError("admin AUTH_OK 缺 access_token: %s" % ok)
    return tok


def create_conv(gw, tok, cid, members):
    st, out = http_req(gw, "POST", "/v1/admin/convs",
                       {"conv_id": cid, "type": "grp", "members": members}, token=tok)
    if st != 200:
        raise RuntimeError("建会话 %s → %s %s" % (cid, st, out))
    return cid


# ------------------------------------------------------------------ 帧客户端

class Closed(Exception):
    """对端 EOF / 连接被服务端关闭。"""


class Timeout(Exception):
    """等帧超时(连接仍活)。"""


class AuthError(Exception):
    def __init__(self, code, msg=""):
        super().__init__("%s: %s" % (code, msg))
        self.code = code
        self.msg = msg


class Conn:
    """TLS 帧连接(§2.1 双向 0x49 协商 + 8B 帧头)。自写而非复用 e2e 的 FrameClient:
    本套用例需要「无请求也读帧」「带 deadline 读到 EOF」「记录所有入站帧」三项能力,
    e2e 的 recv 是阻塞式一次性读,撑不住心跳/顶号的时序断言。"""

    def __init__(self, gw, device, timeout=10.0):
        self.gw, self.device, self.rid = gw, device, 0
        self.log = []
        self._buf = b""
        ctx = ssl.create_default_context(cafile=gw.ca)
        ctx.check_hostname = False
        raw = socket.create_connection(("127.0.0.1", gw.ports["frame"]), timeout=timeout)
        self.s = ctx.wrap_socket(raw, server_hostname="localhost")
        self.s.settimeout(timeout)
        self.s.sendall(b"\x49")
        if self._exact(1) != b"\x49":
            raise Closed("transport 握手失败(§2.1)")

    # -- 底层 --------------------------------------------------------
    def _exact(self, n):
        buf = b""
        while len(buf) < n:
            try:
                chunk = self.s.recv(n - len(buf))
            except socket.timeout:
                raise Timeout("读 %d 字节超时(已得 %d)" % (n, len(buf)))
            except (ssl.SSLError, OSError) as e:
                raise Closed(str(e))
            if not chunk:
                raise Closed("对端 EOF")
            buf += chunk
        return buf

    def _fill(self, timeout):
        """把 socket 上可读字节追加进缓冲;超时**不丢已读字节**(缓冲式读)。"""
        self.s.settimeout(timeout)
        try:
            chunk = self.s.recv(65536)
        except socket.timeout:
            raise Timeout("读超时")
        except (ssl.SSLError, OSError) as e:
            raise Closed(str(e))
        if not chunk:
            raise Closed("对端 EOF")
        self._buf += chunk

    def send(self, typ, payload=None, rid=None):
        self.rid = self.rid + 1 if rid is None else rid
        body = struct.pack(">BBHI", 1, typ, 0, self.rid)
        body += json.dumps(payload if payload is not None else {}, ensure_ascii=False).encode()
        self.s.sendall(struct.pack(">I", len(body)) + body)
        return self.rid

    def recv(self, timeout=10.0):
        """读一帧(缓冲式:跨调用残留的半帧留在 self._buf,不会错位)。"""
        deadline = time.time() + timeout
        while len(self._buf) < 4:
            left = deadline - time.time()
            if left <= 0:
                raise Timeout("等帧头超时")
            self._fill(left)
        ln = struct.unpack(">I", self._buf[:4])[0]
        while len(self._buf) < 4 + ln:
            left = deadline - time.time()
            if left <= 0:
                raise Timeout("等帧体超时(%d/%d 字节)" % (len(self._buf) - 4, ln))
            self._fill(left)
        body = self._buf[4:4 + ln]
        self._buf = self._buf[4 + ln:]
        if len(body) < 8:
            raise Closed("帧头不足 8 字节(%d)" % len(body))
        raw = body[8:]
        fr = {"type": body[1], "rid": struct.unpack(">I", body[4:8])[0],
              "data": raw, "json": json.loads(raw) if raw[:1] == b"{" else {}}
        self.log.append(fr)
        return fr

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass

    # -- 语义层 ------------------------------------------------------
    def pong(self, nonce):
        # PING/PONG 同 rid 语义外,服务端 PING 用 rid=0;PONG 回填 nonce(§2.3)
        self.send(PONG, {"nonce": nonce or ""}, rid=0)

    def read_until(self, types, timeout=10.0, auto_pong=False):
        """读到 types 之一;期间 PING 可按需自动回 PONG;ERR 也计入匹配集之外不吞。"""
        deadline = time.time() + timeout
        while True:
            left = deadline - time.time()
            if left <= 0:
                raise Timeout("等待帧 %s 超时(%.1fs)" % ([hex(t) for t in types], timeout))
            fr = self.recv(left)
            if auto_pong and fr["type"] == PING:
                self.pong(fr["json"].get("nonce", ""))
            if fr["type"] in types:
                return fr

    def auth(self, user=None, password=None, method="password", token=None,
             device=None, timeout=10.0):
        dev = device or self.device
        p = {"proto_version": 1, "method": method, "device_id": dev}
        if method == "password":
            p["username"] = user
            p["password"] = password
        else:
            p["token"] = token
        self.send(AUTH, p)
        fr = self.read_until((AUTH_OK, ERR), timeout)
        if fr["type"] == ERR:
            raise AuthError(fr["json"].get("code", "?"), fr["json"].get("message", ""))
        return fr["json"]


def send_msg(c, conv, cmid, body="timing-body", kind="text", head=None, timeout=10.0):
    """发一条 MSG 并等 MSG_ACK(不幂等重试:幂等/重复由用例自己断言)。"""
    c.send(MSG, {"conv_id": conv, "client_msg_id": cmid, "kind": kind,
                 "body": body, "head": head or {}})
    fr = c.read_until((MSG_ACK, ERR), timeout)
    if fr["type"] == ERR:
        raise AuthError(fr["json"].get("code", "?"), fr["json"].get("message", ""))
    return fr["json"]


def revoke_frame(c, conv, cmid, seq, timeout=10.0):
    """发撤回帧(kind=revoke,head.reply=原 seq);返回帧由调用方断言 ACK/ERR。"""
    c.send(MSG, {"conv_id": conv, "client_msg_id": cmid, "kind": "revoke",
                 "head": {"reply": seq}})
    return c.read_until((MSG_ACK, ERR), timeout)


def revoke_at_age(c, gw, conv, seq, cmid, age):
    """把 created_at 改到 age 秒前(对齐整秒后立刻发帧),再撤回 —— 不真等。"""
    align_second()
    now = int(time.time())
    sql_exec(gw, "UPDATE messages SET created_at=? WHERE conv_id=? AND seq=?",
             (now - age, conv, seq))
    return revoke_frame(c, conv, cmid, seq)


def kind_of(gw, conv, seq):
    row = sql_one(gw, "SELECT kind FROM messages WHERE conv_id=? AND seq=?", (conv, seq))
    return row[0] if row else ""


# ================================================================ 组 a 撤回窗口

def group_a(gw, conv):
    """撤回窗口(G-14:作者 120s;判据 `elapsed > window` 才拒)。
    时间差一律「改库 created_at」制造,不真等两分钟。"""
    c = Conn(gw, "ta-alice")
    c.auth("rw", "pwrw")
    seq119 = send_msg(c, conv, "ta-119", "119 秒前的消息")["seq"]
    seq121 = send_msg(c, conv, "ta-121", "121 秒前的消息")["seq"]
    seq120 = send_msg(c, conv, "ta-120", "整 120 秒的消息")["seq"]

    def a1():
        fr = revoke_at_age(c, gw, conv, seq119, "ta-cm-119", 119)
        ok = fr["type"] == MSG_ACK and kind_of(gw, conv, seq119) == "revoke"
        actual = "%s kind=%s" % (describe(fr), kind_of(gw, conv, seq119))
        return ok, actual

    step("A1", "作者在 119s 撤回", "MSG_ACK ok + 行变 tombstone(kind=revoke)", a1,
         "python3 scripts/verify/timing/run.py --only a;看 gw-a.log 中 seq=%d 的撤回分支" % seq119)

    def a2():
        fr = revoke_at_age(c, gw, conv, seq121, "ta-cm-121", 121)
        k = kind_of(gw, conv, seq121)
        ok = fr["type"] == ERR and fr["json"].get("code") == "ERR_SCOPE_DENIED" and k == "text"
        return ok, "%s kind=%s" % (describe(fr), k)

    step("A2", "作者在 121s 撤回", "ERR_SCOPE_DENIED 且行未被改动(kind=text)", a2,
         "同一会话 seq=%d;若返回 ACK 说明窗口判据退化(未比较 elapsed)" % seq121)

    def a3():
        fr = revoke_at_age(c, gw, conv, seq120, "ta-cm-120", 120)
        ok = fr["type"] == MSG_ACK
        return ok, describe(fr)

    step("A3", "作者在整 120s 撤回(边界)", "MSG_ACK(判据是 elapsed>120 才拒,120 仍可撤)", a3,
         "边界样本受秒对齐影响:对齐整秒后 5ms 内发出,若偶发 ERR 请重跑一次确认")

    def a4():
        adm = Conn(gw, "ta-admin-ws")
        adm.auth("admin", "adminpw")
        ack = send_msg(adm, conv, "ta-adm-1", "管理员将撤的他人消息")
        fr = revoke_at_age(adm, gw, conv, ack["seq"], "ta-adm-rev", 300)
        ok = fr["type"] == MSG_ACK and kind_of(gw, conv, ack["seq"]) == "revoke"
        adm.close()
        return ok, "%s kind=%s" % (describe(fr), kind_of(gw, conv, ack["seq"]))

    step("A4", "管理员撤他人 300s 前消息", "MSG_ACK(管理员不受 120s 窗口限制)", a4,
         "管理员需为会话成员(建会话时已加入 u-adm)")
    c.close()


def describe(fr):
    if fr["type"] == MSG_ACK:
        j = fr["json"]
        return "MSG_ACK status=%s seq=%s" % (j.get("status"), j.get("seq"))
    if fr["type"] == ERR:
        return "ERR %s" % fr["json"].get("code")
    return "帧 0x%02X" % fr["type"]


# ================================================================ 组 g 幂等窗

def group_g(gw, conv):
    """client_msg_id 幂等窗(30 天):窗内重复回原 seq;窗口外同 cmid 视为新消息。
    窗口外样本用「改库把 created_at 挪到 31 天前」制造,不等 30 天。"""
    c = Conn(gw, "tg-writer")
    c.auth("idem", "pwid")
    first = send_msg(c, conv, "tg-1", "第一条")

    def g1():
        dup = send_msg(c, conv, "tg-1", "重复内容")
        n = sql_one(gw, "SELECT COUNT(*) FROM messages WHERE conv_id=? AND client_msg_id=?",
                    (conv, "tg-1"))[0]
        ok = dup["seq"] == first["seq"] and dup["status"] == "duplicate" and n == 1
        return ok, "seq=%s status=%s 行数=%d" % (dup["seq"], dup["status"], n)

    step("G1", "幂等窗内重复(29d 口径)", "原 seq + status=duplicate + 仍 1 行", g1,
         "同 cmid 连发两次;若插入两行说明幂等探测失效")

    def g2():
        sql_exec(gw, "UPDATE messages SET created_at=? WHERE conv_id=? AND seq=?",
                 (int(time.time()) - 31 * 86400, conv, first["seq"]))
        again = send_msg(c, conv, "tg-1", "窗口外同 cmid")
        n = sql_one(gw, "SELECT COUNT(*) FROM messages WHERE conv_id=? AND client_msg_id=?",
                    (conv, "tg-1"))[0]
        ok = again["status"] == "ok" and again["seq"] == first["seq"] + 1 and n == 2
        return ok, "seq=%s status=%s 行数=%d" % (again["seq"], again["status"], n)

    step("G2", "created_at 挪到 31 天前再发同 cmid", "新 seq + status=ok + 2 行(窗口只约束判定)",
         g2, "UPDATE messages SET created_at=now-31d WHERE client_msg_id='tg-1',然后同 cmid 再发")

    def g3():
        dup = send_msg(c, conv, "tg-1", "窗内那条再重复")
        n = sql_one(gw, "SELECT COUNT(*) FROM messages WHERE conv_id=? AND client_msg_id=?",
                    (conv, "tg-1"))[0]
        ok = dup["status"] == "duplicate" and dup["seq"] == first["seq"] + 1 and n == 2
        return ok, "seq=%s status=%s 行数=%d" % (dup["seq"], dup["status"], n)

    step("G3", "新行(在窗内)立刻再重复", "回新 seq + duplicate(窗口按每条行自身 created_at 计)",
         g3, "G2 之后立刻同 cmid 再发一次")
    c.close()


def ping_alive(c, timeout=6.0):
    """PING→PONG 探活;返回 (是否 PONG, 期间收到的 ERR 码列表)。"""
    mark = len(c.log)
    c.send(PING, {"nonce": "alive-%d" % int(time.time() * 1000)})
    fr = c.read_until((PONG, ERR), timeout)
    errs = [f["json"].get("code", "?") for f in c.log[mark:] if f["type"] == ERR]
    return fr["type"] == PONG, errs


# ================================================================ 组 d 顶号

def group_d(gw):
    """同 device_id 二次 AUTH(§3.4):旧连接收 ERR_SESSION_SUPERSEDED 后被关闭,
    旧凭证置 superseded → HTTP 侧同步失效(不只踢 WS)。"""
    dev = "td-dev-a"
    c1 = Conn(gw, dev)
    ok1 = c1.auth("sup", "pwsp")
    c2 = Conn(gw, dev)
    holder = {}

    def d1():
        holder["ok2"] = c2.auth("sup", "pwsp")
        fr = c1.read_until((ERR,), 6)
        code = fr["json"].get("code")
        closed = False
        try:
            while True:
                c1.recv(4)
        except Closed:
            closed = True
        except Timeout:
            closed = False
        ok = code == "ERR_SESSION_SUPERSEDED" and closed
        return ok, "旧连接 ERR=%s 随后断开=%s;新连接 user_id=%s" % (
            code, closed, holder.get("ok2", {}).get("user_id"))

    step("D1", "同 device_id 顶号", "旧连接收 ERR_SESSION_SUPERSEDED 后断开(先回帧后断连)",
         d1, "两个连接用同一 device_id=%s 先后 AUTH password" % dev)

    def d2():
        st_old, out_old = http_req(gw, "GET", "/v1/me", token=ok1.get("access_token"))
        st_new, _ = http_req(gw, "GET", "/v1/me",
                             token=holder.get("ok2", {}).get("access_token", ""))
        ok = st_old == 401 and st_new == 200
        return ok, "旧 access HTTP=%d(%s) 新 access HTTP=%d" % (
            st_old, code_of(out_old) or "-", st_new)

    step("D2", "顶号后 HTTP 侧同步失效", "旧 access → 401(状态 superseded);新 access → 200",
         d2, "GET /v1/me 分别带旧/新 access")

    def d3():
        st, out = http_req(gw, "POST", "/v1/token/refresh", {"refresh_token": ok1.get("refresh_token")})
        ok = st == 401 and code_of(out) == "ERR_TOKEN_REVOKED"
        return ok, "HTTP=%d %s" % (st, code_of(out))

    step("D3", "顶号后旧 refresh 不可续期", "401 ERR_TOKEN_REVOKED(superseded 按吊销处理)", d3,
         "POST /v1/token/refresh 带旧 refresh")
    c2.close()
    c1.close()


# ================================================================ 组 e 续期不顶号

def group_e(gw):
    """v0.2.2 承诺:POST /v1/token/refresh 只轮换凭证、不登记设备,
    所以续期后旧 WS 连接仍可用(不像「新开连接 + refresh 做 AUTH」会顶号)。"""
    c = Conn(gw, "te-dev-a")
    ok = c.auth("rot", "pwrt")
    acc0, ref0 = ok.get("access_token", ""), ok.get("refresh_token", "")
    state = {}

    def e1():
        st, out = http_req(gw, "POST", "/v1/token/refresh",
                           {"refresh_token": ref0, "device_id": "te-dev-a"})
        if st != 200:
            return False, "HTTP=%d %s" % (st, out)
        state["acc"], state["ref"] = out["access_token"], out["refresh_token"]
        return True, "HTTP=200 拿到新对"

    step("E1", "HTTP 续期换新对", "HTTP 200 + 新 access/refresh", e1,
         "POST /v1/token/refresh(不带 access)")

    def e2():
        alive, errs = ping_alive(c)
        ok2 = alive and "ERR_SESSION_SUPERSEDED" not in errs
        return ok2, "PONG=%s 期间 ERR=%s" % (alive, errs or "无")

    step("E2", "续期后旧 WS 连接仍可用", "PING→PONG 且未收到 ERR_SESSION_SUPERSEDED", e2,
         "续期前已 AUTH 的 WS 连接发送 PING")

    def e3():
        st, out = http_req(gw, "POST", "/v1/token/refresh", {"refresh_token": state["ref"]})
        if st != 200:
            return False, "HTTP=%d %s" % (st, out)
        state["acc2"] = out["access_token"]
        alive, errs = ping_alive(c)
        return alive, "二次续期 HTTP=200;旧 WS PONG=%s ERR=%s" % (alive, errs or "无")

    step("E3", "连续二次续期(链式)仍不顶号", "HTTP 200 + 旧 WS 仍 PONG", e3,
         "用续期得到的新 refresh 再续一次")

    def e4():
        st_new, _ = http_req(gw, "GET", "/v1/me", token=state.get("acc2", ""))
        st_old, out_old = http_req(gw, "GET", "/v1/me", token=acc0)
        ok4 = st_new == 200 and st_old == 200
        return ok4, "新 access HTTP=%d 旧 access HTTP=%d%s" % (
            st_new, st_old, "" if st_old == 200 else "(%s)" % code_of(out_old))

    step("E4", "续期不动 access 行(旧 access 仍有效)",
         "新 access 200;续期前的旧 access 仍 200(轮换只动 refresh 行)", e4,
         "GET /v1/me 分别带新/旧 access")

    def e5():
        n = sql_one(gw, "SELECT COUNT(*) FROM issued_tokens WHERE device_id=? AND status='superseded'",
                    ("te-dev-a",))[0]
        return n == 0, "该 device superseded 行数=%d" % n

    step("E5", "续期不登记设备(库面无 superseded)", "issued_tokens 中该 device 无 superseded 行", e5,
         "SELECT COUNT(*) ... WHERE device_id='te-dev-a' AND status='superseded'")
    c.close()


# ================================================================ 组 c refresh 一次性

def group_c(gw):
    """refresh 一次性 + 重用检测(TV-07):同一 refresh 并发两次,恰好一次成功;
    第二次(旧值重放)触发「吊销该用户全部会话」——赢家拿到的新对也一并被判死。
    并发可行性依赖 store 单写队列(InTx 串行):两次轮换不会都读到 active。"""
    c1 = Conn(gw, "tc-d1")
    o1 = c1.auth("rf", "pwrf")
    c2 = Conn(gw, "tc-d2")
    o2 = c2.auth("rf", "pwrf")
    ref = o1["refresh_token"]
    barrier = threading.Barrier(2)
    res, lock = [], threading.Lock()

    def go():
        barrier.wait()
        st, out = http_req(gw, "POST", "/v1/token/refresh", {"refresh_token": ref}, timeout=20)
        with lock:
            res.append((st, out))

    ths = [threading.Thread(target=go) for _ in range(2)]
    for t in ths:
        t.start()
    for t in ths:
        t.join(30)
    holders = {}

    def c1_check():
        oks = [(st, out) for st, out in res if st == 200]
        bad = [(st, out) for st, out in res if st != 200]
        holders["win"] = oks[0][1] if oks else {}
        ok = len(oks) == 1 and len(bad) == 1 and bad[0][0] == 401 and \
            code_of(bad[0][1]) == "ERR_TOKEN_REVOKED"
        return ok, "HTTP 状态=%s 失败侧码=%s" % (
            sorted(st for st, _ in res), [code_of(o) for _, o in bad] or "无")

    step("C1", "同一 refresh 并发两次", "恰好 1×200 + 1×401 ERR_TOKEN_REVOKED", c1_check,
         "两线程同时 POST /v1/token/refresh 同一 refresh_token(barrier 对齐)")

    def c2_check():
        acc = holders.get("win", {}).get("access_token", "")
        st, out = http_req(gw, "GET", "/v1/me", token=acc)
        ok = st == 401
        return ok, "赢家新 access HTTP=%d(%s)" % (st, code_of(out) or "-")

    step("C2", "重用检测连带杀死赢家的新对", "赢家拿到的 access 也已失效(401)", c2_check,
         "TV-07 吊销发生在第二次请求的事务里,revokeAll 覆盖 active/rotated")

    def c3_check():
        st1, out1 = http_req(gw, "GET", "/v1/me", token=o2.get("access_token"))
        st2, out2 = http_req(gw, "POST", "/v1/token/refresh",
                             {"refresh_token": o2.get("refresh_token")})
        ok = st1 == 401 and st2 == 401
        return ok, "另一设备 /v1/me=%d(%s) refresh=%d(%s)" % (
            st1, code_of(out1) or "-", st2, code_of(out2) or "-")

    step("C3", "全端吊销(另一设备一并失效)", "另一设备 access → 401,其 refresh → 401", c3_check,
         "第二个 device 的凭证应随 revokeAllTx 一起死")

    def c4_check():
        alive, errs = ping_alive(c1)
        return True, "旧 WS 会话 PING→PONG=%s ERR=%s" % (alive, errs or "无")

    step("C4", "观测:吊销是否主动踢 WS", "（观测项)帧面会话是否在吊销后立即断开", c4_check)
    if RESULTS and RESULTS[-1]["id"] == "C4":
        # 事实若为「仍活」,说明「全端吊销」只对 HTTP 面即时生效 → 降级为 WARN 并留证
        results_warn = RESULTS[-1]
        if "PONG=True" in results_warn["actual"]:
            results_warn["verdict"] = "WARN"
            results_warn["expect"] = "期望(若要求即时踢线):吊销后 WS 应立即收到 ERR/断开"
            results_warn["actual"] += "(实际仍可用:吊销不触发帧面踢线,见 README 风险 R2)"
            log("WARN C4 %s | %s" % (results_warn["name"], results_warn["actual"]))
    c1.close()
    c2.close()


# ================================================================ 组 b 心跳

def group_b(gw, interval=15):
    """服务端主动心跳(heartbeat.go):每 interval 发 PING;连续 3 个周期无任何入站帧
    才拆连。读循环另有 3×interval 读 deadline(与心跳超时同值,见 README 风险 R1)。
    真实间隔 15s(无配置/环境注入位,只能按真实值等:约 50s)。"""
    silent = Conn(gw, "tb-silent")
    ok = silent.auth("hb", "pwhb")
    t0 = time.time()

    def b1():
        hb = ok.get("heartbeat_interval")
        return hb == interval, "AUTH_OK.heartbeat_interval=%s(代码默认 %ds)" % (hb, interval)

    step("B1", "AUTH_OK 下发的心跳间隔", "= 实际 PING 间隔(15s,不一致会让客户端误判)", b1,
         "读 AUTH_OK.heartbeat_interval")

    # 并行:一条「回 PONG」的连接,按同一时间轴对照
    ponger = {}

    def run_ponger():
        try:
            b = Conn(gw, "tb-pong")
            b.auth("hb", "pwhb")
            n = 0
            end = time.time() + interval * 3.4
            while time.time() < end:
                try:
                    fr = b.recv(min(5.0, max(0.2, end - time.time())))
                except Timeout:
                    continue
                if fr["type"] == PING:
                    b.pong(fr["json"].get("nonce", ""))
                    n += 1
            ponger["pings"] = n
            ponger["alive"] = ping_alive(b)[0]
            ponger["at"] = time.time() - t0
            b.close()
        except Exception as e:  # noqa: BLE001
            ponger["err"] = "%s: %s" % (type(e).__name__, e)

    th = threading.Thread(target=run_ponger)
    th.start()

    events, close_at = [], None
    deadline = t0 + interval * 4.3
    while time.time() < deadline:
        try:
            fr = silent.recv(max(0.3, deadline - time.time()))
        except Closed:
            close_at = time.time() - t0
            break
        except Timeout:
            break
        events.append((round(time.time() - t0, 2), fr["type"], fr["json"].get("nonce", "")))
    pings = [e for e in events if e[1] == PING]

    def b2():
        if not pings:
            return False, "未收到任何服务端 PING(客户端全程静默)"
        at, nonce = pings[0][0], pings[0][2]
        ok2 = interval * 0.8 <= at <= interval * 1.45 and bool(nonce) and events[0][1] == PING
        return ok2, "首帧=%s 首 PING 在 %.1fs nonce=%r" % (
            "PING" if events and events[0][1] == PING else hex(events[0][1]) if events else "无",
            at, nonce[:8])

    step("B2", "服务端主动先发 PING", "鉴权后无人说话,服务端在一个 interval 内发 PING(带 nonce)",
         b2, "AUTH 成功后客户端一帧不发,只读")

    def b3():
        ok3 = len(pings) >= 2 and (close_at is None or close_at > interval * 2.5)
        return ok3, "PING 数=%d 第2个在 %s 断开时刻=%s" % (
            len(pings), pings[1][0] if len(pings) > 1 else "-",
            "%.1fs" % close_at if close_at else "未断")

    step("B3", "2 个周期不回 PONG 不断", "收到第 2 个 PING 后连接仍活(>2.5×interval)",
         b3, "全程静默的连接,30s 处应仍能读到 PING")

    def b4():
        ok4 = close_at is not None and interval * 2.6 <= close_at <= interval * 4.2
        return ok4, "断开于 %.1fs(期望 %.1f~%.1fs)" % (
            close_at or -1, interval * 2.6, interval * 4.2)

    step("B4", "3 个周期后断开", "在 2.6~4.2×interval 之间断开(不早于 2 周期、不无限撑)",
         b4, "心跳失联 3 周期 → onHeartbeatTimeout;读 deadline 亦为 3×interval")

    th.join(interval * 4 + 10)

    def b5():
        if ponger.get("err"):
            return False, ponger["err"]
        ok5 = ponger.get("alive") and ponger.get("pings", 0) >= 3
        return ok5, "回 PONG 连接:收到 PING %d 个,%.1fs 时仍 PONG=%s" % (
            ponger.get("pings", 0), ponger.get("at", -1), ponger.get("alive"))

    step("B5", "每周期回 PONG 的会话不断", "≥3 个 PING 且 3.4×interval 时仍 PONG(心跳可续命)",
         b5, "第二条连接对每个 PING 回 PONG,时间轴同上")
    silent.close()


# ================================================================ 组 f access 过期

def group_f(gw_a, gw_b):
    """access 过期:两条独立事实要分开验——
    (1) 改库 issued_tokens.expires_at 到过去**不会**让请求 401(VerifyAccess 只看 JWT exp);
    (2) 真实短 TTL 过期后 HTTP 401、refresh 仍能续、帧面重新 AUTH 才回 ERR_TOKEN_EXPIRED。"""
    c = Conn(gw_a, "tf-db-a")
    ok = c.auth("exp", "pwexp")
    c.close()
    acc = ok.get("access_token", "")

    def f1():
        jti = jwt_claims(acc)["jti"]
        sql_exec(gw_a, "UPDATE issued_tokens SET expires_at=? WHERE jti=?",
                 (int(time.time()) - 3600, jti))
        st, out = http_req(gw_a, "GET", "/v1/me", token=acc)
        row = sql_one(gw_a, "SELECT expires_at FROM issued_tokens WHERE jti=?", (jti,))[0]
        return st == 200, "库 expires_at=%d(过去) → HTTP=%d %s" % (row, st, code_of(out) or "-")

    step("F1", "改库 expires_at 到过去", "（任务书假设 401)实际:HTTP 仍 200 —— 库列不参与校验", f1,
         "UPDATE issued_tokens SET expires_at=now-3600;GET /v1/me")
    if RESULTS and RESULTS[-1]["id"] == "F1" and RESULTS[-1]["verdict"] == "PASS":
        RESULTS[-1]["verdict"] = "WARN"
        RESULTS[-1]["actual"] += "(偏差:双重到期真相,改库不生效,运维误判)"
        log("WARN F1 %s | %s" % (RESULTS[-1]["name"], RESULTS[-1]["actual"]))

    # ---- 短 TTL 实例:access 2s / refresh 12s
    cb = Conn(gw_b, "tf-short-b")
    ob = cb.auth("exp", "pwexp")
    acc2, ref2 = ob.get("access_token", ""), ob.get("refresh_token", "")
    t0 = time.time()
    state = {}

    def f2a():
        st, out = http_req(gw_b, "GET", "/v1/me", token=acc2)
        return st == 200, "TTL 内 HTTP=%d" % st

    step("F2a", "短 TTL 实例内 access 有效", "HTTP 200", f2a, "access_ttl=2s 配置启动 gw-b")

    def f2():
        time.sleep(max(0.0, (t0 + 2.6) - time.time()))
        st, out = http_req(gw_b, "GET", "/v1/me", token=acc2)
        ok2 = st == 401
        return ok2, "%.1fs 后 HTTP=%d %s" % (time.time() - t0, st, code_of(out) or "-")

    step("F2", "access 真实过期后 HTTP", "401(JWT exp 判据,ERR_NOT_AUTHENTICATED 包装)", f2,
         "tokens.access_ttl=2s;sleep 2.6s 后 GET /v1/me")

    def f3():
        st, out = http_req(gw_b, "POST", "/v1/token/refresh", {"refresh_token": ref2})
        if st != 200:
            return False, "refresh HTTP=%d %s" % (st, out)
        state["acc"], state["ref"] = out["access_token"], out["refresh_token"]
        st2, out2 = http_req(gw_b, "GET", "/v1/me", token=state["acc"])
        return st2 == 200, "refresh=%d → 新 access /v1/me=%d" % (st, st2)

    step("F3", "access 过期后 refresh 仍能续", "refresh 200 + 新 access 立即可用(200)", f3,
         "access 过期不代表 refresh 失败(7d/12s 独立 TTL)")

    def f4():
        time.sleep(max(0.0, (t0 + 13.4) - time.time()))
        c4 = Conn(gw_b, "tf-expired-b")
        try:
            c4.auth(method="access_token", token=ref2)
        except AuthError as e:
            c4.close()
            return e.code == "ERR_TOKEN_EXPIRED", "AUTH 回 %s(%.1fs,refresh 已过期)" % (
                e.code, time.time() - t0)
        c4.close()
        return False, "AUTH 未拒(过期 refresh 竟登录成功)"

    step("F4", "帧面用过期 refresh 做 AUTH", "ERR_TOKEN_EXPIRED(过期码不重试)", f4,
         "AUTH method=access_token + 已过期的 refresh;Rotate 的 ParseToken 先判 exp")

    def f5():
        cb.send(MSG, {"conv_id": "c-not-exist", "client_msg_id": "tf-1",
                      "kind": "text", "body": "access 过期后还能发吗"})
        fr = cb.read_until((MSG_ACK, ERR), 8)
        code = fr["json"].get("code", "ACK") if fr["type"] == ERR else "MSG_ACK"
        return True, "access 过期后帧面回 %s" % code

    step("F5", "观测:access 过期后仍在线的 WS 会话", "（观测项)帧面是否主动下发 ERR_TOKEN_EXPIRED",
         f5)
    if RESULTS and RESULTS[-1]["id"] == "F5":
        rr = RESULTS[-1]
        rr["verdict"] = "WARN"
        rr["expect"] = "若要求「access 到期即踢会话」:应回 ERR_TOKEN_EXPIRED 并断开"
        rr["actual"] += "(实际:会话不因 access 过期失效,见 README 风险 R3)"
        log("WARN F5 %s | %s" % (rr["name"], rr["actual"]))
    cb.close()


# ================================================================ 组 h 时钟偏移

def group_h(gw, conv):
    """时钟偏移:api/audit/ratelimit 的时钟都是包内 time.Now(audit.WithClock /
    latelimit.SetClock 仅测试可注入),没有 config/env 注入位 → **真实偏移不可测**。
    可测的代理:把数据时间戳放到「未来」,等价于服务器时钟回拨,看窗口判据怎么退化。"""
    record("H1", "服务器时钟偏移注入", "可通过 config/env 注入 Now 偏移",
           "不可测:internal/api、internal/audit、internal/ratelimit 的 Now 均为包内 time.Now,"
           "WithClock/SetClock 只在 Go 测试内可用;验证脚本无法改宿主时钟(需 root + 影响全机)",
           "SKIP", "如需可测:给 imtreed 加 IMTREE_CLOCK_OFFSET 注入位(改生产代码,非本任务范围)")

    c = Conn(gw, "th-skew")
    c.auth("ck", "pwck")
    ack = send_msg(c, conv, "th-1", "未来时间戳的消息")
    future = int(time.time()) + 600

    def h2():
        sql_exec(gw, "UPDATE messages SET created_at=? WHERE conv_id=? AND seq=?",
                 (future, conv, ack["seq"]))
        fr = revoke_at_age(c, gw, conv, ack["seq"], "th-rev", -600)  # 再写回 future
        ok2 = fr["type"] == MSG_ACK
        return ok2, "created_at=now+600 → 撤回 %s(负 elapsed 不触发 >120)" % describe(fr)

    step("H2", "时钟回拨代理:数据在未来 10 分钟", "撤回窗口被放宽而不是报错(负 elapsed 恒过)",
         h2, "UPDATE messages SET created_at=now+600;再撤回")
    if RESULTS and RESULTS[-1]["id"] == "H2" and RESULTS[-1]["verdict"] == "PASS":
        RESULTS[-1]["verdict"] = "WARN"
        RESULTS[-1]["actual"] += "(风险:回拨期间窗口/幂等窗行为单向放宽)"
        log("WARN H2 %s | %s" % (RESULTS[-1]["name"], RESULTS[-1]["actual"]))

    def h3():
        m = send_msg(c, conv, "th-2", "未来时间戳 + 幂等")
        sql_exec(gw, "UPDATE messages SET created_at=? WHERE conv_id=? AND seq=?",
                 (int(time.time()) + 600, conv, m["seq"]))
        dup = send_msg(c, conv, "th-2", "同 cmid 再发")
        return dup["status"] == "duplicate" and dup["seq"] == m["seq"], \
            "未来行同 cmid 再发 → status=%s seq=%s" % (dup["status"], dup["seq"])

    step("H3", "时钟回拨代理:幂等窗", "同 cmid 仍判 duplicate(未来行恒在 30d 窗内)", h3,
         "UPDATE ... created_at=now+600 后同 cmid 再发")
    c.close()


# ================================================================ 主流程

def summary(keep, base):
    print()
    print("=" * 78)
    print("imtree 时序/边界验证 —— 预期/实际对照")
    print("=" * 78)
    for r in RESULTS:
        print("%-5s %-4s %s" % (r["verdict"], r["id"], r["name"]))
        print("        预期: %s" % r["expect"])
        print("        实际: %s" % r["actual"])
        if r["verdict"] == "FAIL" and r["repro"]:
            print("        复现: %s" % r["repro"])
    counts = {}
    for r in RESULTS:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    print("-" * 78)
    print("合计 %d 项:PASS=%d FAIL=%d WARN=%d SKIP=%d" % (
        len(RESULTS), counts.get("PASS", 0), counts.get("FAIL", 0),
        counts.get("WARN", 0), counts.get("SKIP", 0)))
    if counts.get("FAIL"):
        print("失败现场保留:%s(日志 gw-a.log / gw-b.log / config-*.json)" % base)
        tail = ""
        try:
            with open(os.path.join(base, "gw-a.log"), encoding="utf-8", errors="replace") as f:
                tail = f.read()[-800:]
        except OSError:
            pass
        if tail:
            print("---- gw-a.log 尾 ----")
            print(tail)
    elif not keep:
        shutil.rmtree(base, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description="imtree 时序/边界验证(撤回窗/心跳/refresh/顶号/过期/幂等窗)")
    ap.add_argument("--only", default="a,b,c,d,e,f,g,h", help="只跑这些组(逗号分隔)")
    ap.add_argument("--keep", action="store_true", help="保留临时数据目录")
    ap.add_argument("--hb-interval", type=int, default=15, help="心跳间隔秒(须与服务端一致)")
    args = ap.parse_args()
    want = {g.strip().lower() for g in args.only.split(",") if g.strip()}

    global BASE
    BASE = tempfile.mkdtemp(prefix="imtree-timing-")
    stray = getattr(J, "BASE", "")
    if stray and stray != BASE:
        shutil.rmtree(stray, ignore_errors=True)  # e2e 模块 import 期自建的空目录

    gw_a = gw_b = None
    try:
        build()
        gw_a = Gateway("a", BASE, PORTS_A).start()
        seed(gw_a)
        tok = admin_token(gw_a)
        conv_a = create_conv(gw_a, tok, "c-tm-a", ["u-rw", "u-adm", "u-bob"])
        conv_g = create_conv(gw_a, tok, "c-tm-g", ["u-id", "u-bob"])
        conv_h = create_conv(gw_a, tok, "c-tm-h", ["u-ck", "u-bob"])

        for name, fn in (("a", lambda: group_a(gw_a, conv_a)),
                         ("g", lambda: group_g(gw_a, conv_g)),
                         ("d", lambda: group_d(gw_a)),
                         ("e", lambda: group_e(gw_a)),
                         ("c", lambda: group_c(gw_a)),
                         ("h", lambda: group_h(gw_a, conv_h)),
                         ("b", lambda: group_b(gw_a, args.hb_interval))):
            if name not in want:
                continue
            log("---- 组 %s 开始 ----" % name)
            try:
                fn()
            except Exception as e:  # noqa: BLE001 组级异常不能吃掉其他组
                record(name.upper() + "0", "组 %s 执行中断" % name, "整组跑完",
                       "%s: %s" % (type(e).__name__, e), "FAIL", "看上面 traceback / gw-a.log")

        if "f" in want:
            log("---- 组 f 开始(需短 TTL 实例)----")
            gw_b = Gateway("b", BASE, PORTS_B,
                           config={"tokens": {"access_ttl": "2s", "refresh_ttl": "12s"}}).start()
            seed(gw_b)
            try:
                group_f(gw_a, gw_b)
            except Exception as e:  # noqa: BLE001
                record("F0", "组 f 执行中断", "整组跑完", "%s: %s" % (type(e).__name__, e),
                       "FAIL", "看 gw-b.log;确认 2s/12s TTL 配置生效")
    finally:
        for gw in (gw_a, gw_b):
            if gw is not None:
                gw.stop()
        time.sleep(0.5)
        summary(args.keep, BASE)

    sys.exit(1 if any(r["verdict"] == "FAIL" for r in RESULTS) else 0)


if __name__ == "__main__":
    main()
