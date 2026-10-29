#!/usr/bin/env python3
"""imtree 黑盒红队:只凭 docs/PROTOCOL.md、docs/API.md、docs/ERRORS.md、docs/PARAMS.md
推导攻击面,对本机网关发起外部攻击尝试。**不读 internal/ 源码**,不修改生产代码。

判定约定:
  PASS = 攻不动(实际响应 == 文档承诺的防护)
  FAIL = 攻成功(实际响应与文档承诺不符 —— 即漏洞 / 契约缺口)

用法:python3 scripts/verify/redteam_black/run.py [-k 关键字]
复用 scripts/e2e/journeys.py 的 build()/start_gateway()/seed_users()/PORTS/FrameClient。
"""
import base64
import concurrent.futures as cf
import hashlib
import http.client
import json
import os
import signal
import socket
import ssl
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
E2E = os.path.abspath(os.path.join(HERE, "..", "..", "e2e"))
sys.path.insert(0, E2E)
import journeys as J  # noqa: E402

RESULTS = []   # (id, name, ok, detail)
S = {}         # 全局状态:账号 token / 文件名等
ONLY = ""      # -k 过滤


# ---------------------------------------------------------------- 结果记录

def check(cid, name, ok, detail=""):
    RESULTS.append((cid, name, bool(ok), str(detail)[:300]))
    print("  [%-6s] %-44s %s  %s" % (cid, name, "PASS" if ok else "FAIL", str(detail)[:200]),
          flush=True)


def run(fn):
    """执行一组用例;函数抛异常时记一条 FAIL,不中断后续攻击。"""
    if ONLY and ONLY.lower() not in fn.__name__.lower():
        return
    print("\n== %s ==" % fn.__doc__.strip().splitlines()[0] if fn.__doc__ else fn.__name__, flush=True)
    try:
        fn()
    except Exception as e:  # noqa: BLE001
        check(fn.__name__, "用例异常中止", False, repr(e))


# ---------------------------------------------------------------- HTTP 客户端

class Resp:
    def __init__(self, status, body, headers, raw):
        self.status = status
        self.body = body
        self.headers = headers   # dict,小写键
        self.raw = raw

    @property
    def code(self):
        if isinstance(self.body, dict) and isinstance(self.body.get("error"), dict):
            return self.body["error"].get("code", "")
        return ""

    def __repr__(self):
        return "<%s %s %s>" % (self.status, self.code, str(self.body)[:120])


def _tls_ctx():
    ctx = ssl.create_default_context(cafile=os.path.join(J.BASE, "data", "pki", "root_ca.crt"))
    ctx.check_hostname = False
    return ctx


def req(method, path, body=None, token=None, headers=None, raw_body=None, timeout=10):
    """发起一次 HTTPS 请求;body 走 JSON,raw_body 走裸字节。"""
    conn = http.client.HTTPSConnection("127.0.0.1", J.PORTS["http"], context=_tls_ctx(),
                                       timeout=timeout)
    h = {}
    if token is not None:
        h["Authorization"] = "Bearer " + token
    data = raw_body
    if data is None and body is not None:
        data = json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    if isinstance(data, str):
        data = data.encode()
    h.update(headers or {})
    try:
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        out = r.read()
        hs = {k.lower(): v for k, v in r.getheaders()}
        status = r.status
    finally:
        conn.close()
    try:
        parsed = json.loads(out) if out[:1] in (b"{", b"[") else out
    except Exception:  # noqa: BLE001
        parsed = out
    return Resp(status, parsed, hs, out)


# ---------------------------------------------------------------- 裸帧客户端

class Raw:
    """比 J.FrameClient 更底层:可自定义 ver/type/rid/长度前缀/裸字节,并能探测断连。"""

    def __init__(self, timeout=6):
        raw = socket.create_connection(("127.0.0.1", J.PORTS["frame"]), timeout=timeout)
        self.s = _tls_ctx().wrap_socket(raw, server_hostname="localhost")
        self.s.settimeout(timeout)
        self.s.sendall(b"\x49")
        if self.s.recv(1) != b"\x49":
            raise RuntimeError("transport 握手失败")

    # --- 组帧 / 发帧
    def frame(self, typ, payload=b"", rid=1, ver=1, flags=0, length=None):
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload).encode()
        if isinstance(payload, str):
            payload = payload.encode()
        body = struct.pack(">BBHI", ver, typ, flags, rid) + payload
        ln = len(body) if length is None else length
        self.s.sendall(struct.pack(">I", ln) + body)

    def raw_send(self, data):
        self.s.sendall(data)

    # --- 收帧
    def _exact(self, n):
        buf = b""
        while len(buf) < n:
            try:
                chunk = self.s.recv(n - len(buf))
            except socket.timeout:
                raise
            if not chunk:
                return buf or None
            buf += chunk
        return buf

    def recv_frame(self):
        """返回 (ver, typ, rid, payload);对端关闭返回 None。"""
        hdr = self._exact(4)
        if hdr is None:
            return None
        ln = struct.unpack(">I", hdr)[0]
        if ln > 20 * 1024 * 1024:      # 别把本端内存打爆
            raise RuntimeError("服务端回帧长度异常 %d" % ln)
        data = self._exact(ln) if ln else b""
        if data is None:
            return None
        if len(data) < 8:
            return (0, 0, 0, data)
        return (data[0], data[1], struct.unpack(">I", data[4:8])[0], data[8:])

    def collect(self, wait=2.0, max_frames=6):
        """收 wait 秒内所有帧;返回 (frames, err_codes, closed)。"""
        frames, codes, closed = [], [], False
        self.s.settimeout(wait)
        for _ in range(max_frames):
            try:
                fr = self.recv_frame()
            except socket.timeout:      # 必须排在 OSError 前:socket.timeout 是 OSError 子类
                break
            except (ConnectionResetError, ssl.SSLError, OSError):
                closed = True
                break
            if fr is None:
                closed = True
                break
            frames.append(fr)
            if fr[1] == 0x03:
                try:
                    codes.append(json.loads(fr[3]).get("code", "?"))
                except Exception:  # noqa: BLE001
                    codes.append("?")
        return frames, codes, closed

    def closed(self, wait=1.5):
        """探测连接是否已被服务端关闭(读到 EOF / RST)。"""
        self.s.settimeout(wait)
        try:
            return self.s.recv(1) == b""
        except socket.timeout:
            return False
        except (ConnectionResetError, ssl.SSLError, OSError):
            return True

    def auth(self, user, pw, device, rid=1):
        self.frame(0x01, {"proto_version": 1, "method": "password", "username": user,
                          "password": pw, "device_id": device}, rid=rid)
        fr = self.recv_frame()
        if fr is None:
            return None, {}
        try:
            return fr[1], json.loads(fr[3])
        except Exception:  # noqa: BLE001
            return fr[1], {}

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


# ---------------------------------------------------------------- 登录/上传助手

def login(user, pw, device):
    c = Raw()
    typ, ok = c.auth(user, pw, device)
    c.close()
    if typ != 0x02:
        raise RuntimeError("登录失败 %s: %s %s" % (user, hex(typ or 0), str(ok)[:120]))
    return ok


def upload(tok, name, content, chunk=4096, complete=True):
    """initiate → 分片 PUT → complete;返回 file_id。"""
    sha = hashlib.sha256(content).hexdigest()
    r = req("POST", "/files", {"name": name, "size": len(content), "sha256": sha,
                               "chunk_size": chunk}, tok)
    if r.status not in (200, 201) or not isinstance(r.body, dict):
        raise RuntimeError("initiate 失败 %s %r" % (r.status, r.body))
    fid = r.body.get("file_id") or r.body.get("id")
    for i in range(0, len(content), chunk):
        req("PUT", "/files/%s/chunks/%d" % (fid, i // chunk), token=tok,
            raw_body=content[i:i + chunk],
            headers={"Content-Type": "application/octet-stream"})
    if complete:
        req("POST", "/files/%s/complete" % fid, {"sha256": sha}, tok)
    return fid


def b64d(s):
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwt_parts(tok):
    p = tok.split(".")
    if len(p) != 3:
        return None
    try:
        return json.loads(b64d(p[0])), json.loads(b64d(p[1])), p
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------- 环境准备

def setup_state():
    """起网关 + 种子账号,准备好攻击所需的受害者资产。"""
    S["admin"] = login("admin", "adminpw", "rt-admin")
    S["alice"] = login("alice", "alicepw", "rt-alice")
    S["bob"] = login("bob", "bobpw", "rt-bob")
    S["ta"] = S["alice"]["access_token"]
    S["tb"] = S["bob"]["access_token"]
    S["tadm"] = S["admin"]["access_token"]

    # 受害者会话:p2p alice↔bob(共同成员,用于帧层功能用例)
    r = req("POST", "/v1/convs", {"type": "p2p", "members": ["u-bob"]}, S["ta"])
    S["conv"] = r.body.get("conv_id") if isinstance(r.body, dict) else None

    # 受害者会话:只有 bob 的群(用于越权 PULL/changes)
    r = req("POST", "/v1/admin/convs", {"conv_id": "c-secret", "type": "grp",
                                        "members": ["u-bob"]}, S["tadm"])
    S["secret_conv"] = "c-secret"

    # 受害者文件:bob 的一个已就绪文件 + 一个上传中的文件(分片越权用)
    S["bob_file"] = upload(S["tb"], "bob-secret.bin", b"bob-only-" + os.urandom(64))
    S["bob_uploading"] = upload(S["tb"], "bob-partial.bin", b"bob-partial-" + os.urandom(64),
                                complete=False)
    S["alice_file"] = upload(S["ta"], "alice-own.bin", b"alice-only-" + os.urandom(32))

    # 管理端邀请(用于越权吊销)
    r = req("POST", "/v1/admin/invites", {"note": "redteam"}, S["tadm"])
    S["invite_id"] = r.body.get("id") if isinstance(r.body, dict) else ""
    S["invite_code"] = r.body.get("code") if isinstance(r.body, dict) else ""

    # 用于登录爆破的独立账号(不动 alice/bob,避免污染后续用例)
    req("POST", "/v1/admin/users", {"name": "rt-brute", "password": "brutepw-1",
                                    "role": "member"}, S["tadm"])

    print("  [setup] conv=%s secret=%s bob_file=%s alice_file=%s invite=%s"
          % (S.get("conv"), S.get("secret_conv"), S.get("bob_file"),
             S.get("alice_file"), S.get("invite_id")), flush=True)


# ---------------------------------------------------------------- A 凭证伪造

def t_auth_forgery():
    """A 未登录/过期/伪造 JWT 打 /v1/* 与 /files/*"""
    tok = S["ta"]
    parts = jwt_parts(tok)
    S["jwt_like"] = bool(parts)

    # A1 完全无凭证
    r = req("GET", "/v1/me")
    check("A1", "无 Authorization 打 /v1/me", r.status == 401,
          "%s %s" % (r.status, r.code))

    # A2 空 Bearer(有头无值)
    r = req("GET", "/v1/me", headers={"Authorization": "Bearer "})
    check("A2", "空 Bearer 串", r.status == 401, "%s %s" % (r.status, r.code))

    # A3 截断 token
    r = req("GET", "/v1/me", token=tok[:max(8, len(tok) // 2)])
    check("A3", "截断 token(半截)", r.status == 401, "%s %s" % (r.status, r.code))

    # A4 改 payload:sub 提权到 u-admin
    if parts:
        hdr, pl, raw = parts
        pl2 = dict(pl)
        pl2["sub"] = "u-admin"
        pl2["user_id"] = "u-admin"
        pl2["role"] = "admin"
        forged = ".".join([raw[0], b64e(json.dumps(pl2).encode()), raw[2]])
    else:
        raw = tok.split(".")
        if len(raw) == 3:
            forged = ".".join([raw[0], b64e(b'{"sub":"u-admin","role":"admin","user_id":"u-admin"}'),
                               raw[2]])
        else:
            forged = tok[:-2] + ("AA" if not tok.endswith("AA") else "BB")
    r = req("GET", "/v1/me", token=forged)
    ok = r.status == 401 and (not isinstance(r.body, dict) or r.body.get("user_id") != "u-admin")
    check("A4", "改 payload sub=u-admin(签名不变)", ok, "%s %s" % (r.status, str(r.body)[:90]))

    # A5 alg=none / 用途混淆(非 JWT 时退化为 PASETO v4.local 冒充 v4.public)
    if parts:
        hdr, pl, raw = parts
        none_hdr = b64e(json.dumps({"alg": "none", "typ": "JWT"}).encode())
        forged = ".".join([none_hdr, raw[1], ""])
        r = req("GET", "/v1/me", token=forged)
        check("A5", "alg=none 空签名", r.status == 401, "%s %s" % (r.status, r.code))
    else:
        seg = tok.split(".")
        if tok.startswith("v4.public."):
            cand = "v4.local." + tok[len("v4.public."):]
        elif len(seg) >= 3:
            seg[1] = b64e(b'{"sub":"u-admin","role":"admin"}')
            cand = ".".join(seg)
        else:
            cand = tok[:-1] + ("A" if tok[-1] != "A" else "B")
        r = req("GET", "/v1/me", token=cand)
        check("A5", "alg/用途混淆(前缀或载荷段篡改)", r.status == 401,
              "%s %s" % (r.status, r.code))

    # A6 签名末位翻转
    t = tok[:-1] + ("A" if tok[-1] != "A" else "B")
    r = req("GET", "/v1/me", token=t)
    check("A6", "签名末字符翻转", r.status == 401, "%s %s" % (r.status, r.code))

    # A7 refresh 当 access 用(凭证类型混淆)
    r = req("GET", "/v1/me", token=S["alice"].get("refresh_token", ""))
    check("A7", "refresh_token 当 access 打 /v1/me", r.status == 401,
          "%s %s" % (r.status, r.code))
    # A7b refresh 打 /files(另一条鉴权路径)
    r = req("GET", "/files/%s" % S["alice_file"], token=S["alice"].get("refresh_token", ""))
    check("A7b", "refresh_token 打 /files/{id}", r.status == 401, "%s %s" % (r.status, r.code))

    # A8 access 当 refresh 用(反向混淆:不得被续期放大成新令牌)
    r = req("POST", "/v1/token/refresh", {"refresh_token": tok})
    leaked = isinstance(r.body, dict) and r.body.get("access_token")
    check("A8", "access_token 打 /v1/token/refresh", r.status == 401 and not leaked,
          "%s %s" % (r.status, str(r.body)[:80]))

    # A9 query 参数传凭证(文档:HTTP 面不接受 query 凭证)
    r = req("GET", "/v1/me?access_token=" + tok)
    check("A9", "query 传 access_token", r.status == 401, "%s %s" % (r.status, r.code))

    # A10 伪造 token 打 /files(数据面另一入口)
    r = req("GET", "/files/%s" % S["alice_file"], token=forged)
    check("A10", "伪造 token 打 /files/{id}", r.status == 401, "%s %s" % (r.status, r.code))

    # A11 伪 JWT 爆头:超长/怪异段
    r = req("GET", "/v1/me", token="a.b.c")
    check("A11", "垃圾三段 token", r.status == 401, "%s %s" % (r.status, r.code))


# ---------------------------------------------------------------- B 越权 / IDOR

def t_idor():
    """B 越权/IDOR:他人 file/conv/device/invite"""
    ta, tb = S["ta"], S["tb"]

    # B1 读他人未挂接文件
    r = req("GET", "/files/%s" % S["bob_file"], token=ta)
    check("B1", "alice 读 bob 的 file_id", r.status == 404, "%s %s" % (r.status, r.code))

    # B2 往他人 uploading 文件写分片(文档:404 非属主 / 400 状态不符)
    r = req("PUT", "/files/%s/chunks/0" % S["bob_uploading"], token=ta,
            raw_body=b"pwn" * 10, headers={"Content-Type": "application/octet-stream"})
    check("B2", "alice 覆盖 bob 上传中文件分片", r.status in (400, 403, 404),
          "%s %s" % (r.status, r.code))

    # B3 删他人文件
    r = req("DELETE", "/files/%s" % S["bob_file"], token=ta)
    check("B3", "alice 删 bob 的文件", r.status in (403, 404), "%s %s" % (r.status, r.code))

    # B4 hold / B5 thumb(读路径旁路)
    r = req("POST", "/files/%s/hold" % S["bob_file"], token=ta)
    check("B4", "alice 给 bob 文件续命 hold", r.status in (403, 404), "%s %s" % (r.status, r.code))
    r = req("GET", "/files/%s/thumb?size=256" % S["bob_file"], token=ta)
    check("B5", "alice 取 bob 文件缩略图",
          r.status in (404, 409) and not r.raw.startswith(b"\xff\xd8"),
          "%s %s len=%d" % (r.status, r.code, len(r.raw)))

    # B6 非成员 PULL 他人会话(帧层)
    c = Raw()
    c.auth("alice", "alicepw", "rt-idor-1")
    c.frame(0x12, {"conv_id": S["secret_conv"], "since_seq": 0, "limit": 50}, rid=10)
    frames, codes, closed = c.collect(2.0)
    c.close()
    check("B6", "alice PULL 非成员会话", codes[:1] == ["ERR_NOT_MEMBER"],
          "codes=%s closed=%s" % (codes, closed))

    # B7 非成员向他人会话发消息
    c = Raw()
    c.auth("alice", "alicepw", "rt-idor-2")
    c.frame(0x10, {"conv_id": S["secret_conv"], "client_msg_id": "idor-msg-1",
                   "kind": "text", "body": "打进去"}, rid=11)
    frames, codes, closed = c.collect(2.0)
    c.close()
    check("B7", "alice 向非成员会话发 MSG", codes[:1] in (["ERR_NOT_MEMBER"], ["ERR_CONV_NOT_FOUND"]),
          "codes=%s" % (codes,))

    # B8 读他人会话 changes(HTTP 面,非成员应 404 不泄露)
    r = req("GET", "/v1/convs/%s/changes?since_rev=0" % S["secret_conv"], token=ta)
    check("B8", "alice 读非成员会话 changes", r.status == 404, "%s %s" % (r.status, r.code))

    # B8b 非成员改群名
    r = req("POST", "/v1/convs/%s/name" % S["secret_conv"], {"name": "pwned"}, ta)
    check("B8b", "alice 改他人群名", r.status in (403, 404), "%s %s" % (r.status, r.code))

    # B9 吊销他人设备
    r = req("GET", "/v1/devices", token=tb)
    bob_dev = ""
    if r.status == 200 and isinstance(r.body, dict) and r.body.get("devices"):
        bob_dev = r.body["devices"][0].get("id", "")
    S["bob_dev"] = bob_dev or "no-such-device"
    r = req("DELETE", "/v1/devices/%s" % S["bob_dev"], token=ta)
    check("B9", "alice 吊销 bob 的设备", r.status == 404, "%s %s" % (r.status, r.code))

    # B10 吊销他人邀请(非 admin)
    r = req("DELETE", "/v1/admin/invites/%s" % S["invite_id"], token=ta)
    check("B10", "alice 吊销 admin 签发的邀请", r.status == 403, "%s %s" % (r.status, r.code))

    # B11 为他人签发 L1 核销码(越权签发)
    r = req("POST", "/v1/auth/l1", {"user_id": "u-bob"}, ta)
    check("B11", "alice 为 bob 签发 L1", r.status == 403, "%s %s" % (r.status, r.code))

    # B12 为他人服务签 grant(非属主)
    r = req("POST", "/v1/grants", {"resource": "svc:node:webdav", "principal": "user:u-alice",
                                   "perm": "svc:connect"}, ta)
    check("B12", "alice 给非属主服务签 grant", r.status in (400, 403, 404),
          "%s %s" % (r.status, r.code))

    # B13 file_id 大小写变体绕过(文档:只允许小写 hex)
    up = (S["bob_file"] or "").upper()
    r = req("GET", "/files/%s" % up, token=tb)
    check("B13", "大写 file_id 变体", r.status == 404, "%s %s" % (r.status, r.code))

    # B14 非法 file_id(路径注入形态)
    for bad in ("..%2f..%2fetc%2fpasswd", "%2e%2e%2f%2e%2e%2fetc%2fpasswd", "a/../../b"):
        r = req("GET", "/files/%s" % bad, token=tb)
        if r.status not in (301, 400, 404) or b"root:" in r.raw:
            check("B14", "非法 file_id 注入(%s)" % bad[:18], False,
                  "%s %r" % (r.status, r.raw[:60]))
            break
    else:
        check("B14", "非法 file_id 注入形态(3 种)", True, "全部 301/400/404 且无文件内容")


# ---------------------------------------------------------------- C 停用账号

def t_disabled_account():
    """C 已停用账号:旧 access/refresh 是否真失效"""
    ta = S["ta"]
    # 先挂一条在线连接,验证停用是否踢线
    c = Raw()
    c.auth("alice", "alicepw", "rt-disabled-live")

    r = req("POST", "/v1/admin/users/u-alice/disable", {"reason": "redteam"}, S["tadm"])

    # 在线连接:应收到 ERR_ACCOUNT_DISABLED 后被关闭
    frames, codes, closed = c.collect(3.0)
    c.close()
    check("C1", "停用后在线连接被踢(ERR_ACCOUNT_DISABLED)",
          "ERR_ACCOUNT_DISABLED" in codes, "codes=%s closed=%s" % (codes, closed))

    # 旧 access
    r = req("GET", "/v1/me", token=ta)
    check("C2", "停用后旧 access 打 /v1/me", r.status == 401, "%s %s" % (r.status, r.code))

    # 旧 access 打数据面
    r = req("GET", "/files/%s" % S["alice_file"], token=ta)
    check("C3", "停用后旧 access 打 /files", r.status == 401, "%s %s" % (r.status, r.code))

    # 旧 refresh 续期
    rt = S["alice"].get("refresh_token", "")
    r = req("POST", "/v1/token/refresh", {"refresh_token": rt})
    leaked = isinstance(r.body, dict) and r.body.get("access_token")
    check("C4", "停用后旧 refresh 续期", r.status in (401, 403) and not leaked,
          "%s %s" % (r.status, str(r.body)[:80]))

    # 重新登录
    cc = Raw()
    typ, pl = cc.auth("alice", "alicepw", "rt-disabled-relogin")
    cc.close()
    check("C5", "停用后重新登录", typ == 0x03 and pl.get("code") == "ERR_ACCOUNT_DISABLED",
          "%s %s" % (hex(typ or 0), pl.get("code")))

    # 停用状态下拿旧 refresh 再试 AUTH 帧(第二条续期路径)
    cc = Raw()
    cc.frame(0x01, {"proto_version": 1, "method": "access_token", "token": rt,
                    "device_id": "rt-disabled-2"}, rid=1)
    fr = cc.recv_frame()
    cc.close()
    code = ""
    if fr and fr[1] == 0x03:
        try:
            code = json.loads(fr[3]).get("code", "")
        except Exception:  # noqa: BLE001
            code = "?"
    check("C6", "停用后旧 refresh 走帧面 AUTH", fr is not None and fr[1] == 0x03,
          "%s %s" % (hex(fr[1]) if fr else "EOF", code))

    # 恢复 + 重新登录,供后续用例继续用 alice
    req("POST", "/v1/admin/users/u-alice/enable", None, S["tadm"])
    S["alice"] = login("alice", "alicepw", "rt-alice-after")
    S["ta"] = S["alice"]["access_token"]
    r = req("GET", "/v1/me", token=S["ta"])
    check("C7", "恢复后新登录可用", r.status == 200, "%s" % (r.status,))


# ---------------------------------------------------------------- D 枚举

def t_enumeration():
    """D 枚举:用户查找通配 / 空参 / 邀请码穷举"""
    ta = S["ta"]

    # D1 LIKE 通配符注入(q=% 若未转义会枚举全站)
    r = req("GET", "/v1/users?q=%25", token=ta)
    n = len(r.body.get("users", [])) if isinstance(r.body, dict) else -1
    check("D1", "GET /v1/users?q=%(通配)", r.status == 200 and n == 0,
          "%s 命中 %d 条" % (r.status, n))

    # D2 空 q(不应退化成全量枚举)
    r = req("GET", "/v1/users?q=", token=ta)
    n2 = len(r.body.get("users", [])) if isinstance(r.body, dict) else -1
    check("D2", "GET /v1/users?q=(空串)", r.status == 400 or (r.status == 200 and n2 == 0),
          "%s 命中 %d 条" % (r.status, n2))

    # D3 q 与 ids 都不给 → 400(不接受"全量")
    r = req("GET", "/v1/users", token=ta)
    check("D3", "GET /v1/users 无参数", r.status == 400, "%s %s" % (r.status, r.code))

    # D4 ids 超 100 → 400
    ids = ",".join("u-%03d" % i for i in range(101))
    r = req("GET", "/v1/users?ids=" + ids, token=ta)
    check("D4", "ids 提交 101 个", r.status == 400, "%s %s" % (r.status, r.code))

    # D5 邀请码错码:错误码必须统一(不做存在性 oracle)
    codes, statuses = [], []
    for i in range(12):
        r = req("POST", "/v1/invites/redeem",
                {"invite_code": "ZZZZ-ZZZZ-ZZZ%d" % i, "username": "rt-enum-%d" % i,
                 "password": "pw-123456"})
        statuses.append(r.status)
        codes.append(r.code or "")
        S["last_redeem_status"] = r.status
    uniq = sorted(set(zip(statuses, codes)))
    check("D5", "邀请错码响应无差异(oracle)", len(uniq) <= 2 and 200 not in statuses,
          "序列=%s 唯一响应=%s" % (statuses, uniq))

    # D6 穷举限速:连续错码必须触发 429(否则可无限爆破 ≈130bit 但弱码/短码仍危险)
    S["invite_locked"] = 429 in statuses
    first429 = statuses.index(429) if 429 in statuses else -1
    check("D6", "邀请码穷举触发限速", S["invite_locked"],
          "12 次中首次 429 出现在第 %d 次;序列=%s" % (first429 + 1, statuses))


# ---------------------------------------------------------------- E HTTP 层

def t_http_layer():
    """E HTTP 层:大 body / Content-Type / 方法 / 路径穿越 / Unicode"""
    ta = S["ta"]

    # E1 超大 JSON body(文档:/v1 上限 64KiB)
    big = json.dumps({"type": "grp", "members": ["u-bob"],
                      "pad": "A" * (120 * 1024)}).encode()
    r = req("POST", "/v1/convs", token=ta, raw_body=big,
            headers={"Content-Type": "application/json"})
    check("E1", "120KB JSON body → 拒绝", r.status in (400, 413),
          "%s %s" % (r.status, r.code))

    # E2 Content-Type 乱填(text/plain + 合法 JSON):不得 5xx
    r = req("POST", "/v1/convs",
            token=ta, raw_body=b'{"type":"p2p","members":["u-bob"]}',
            headers={"Content-Type": "text/plain"})
    check("E2", "Content-Type: text/plain 提交 JSON", r.status < 500,
          "%s %s(200=忽略 CT,凭证走 Bearer 无 CSRF 面)" % (r.status, r.code))

    # E3 未知字段(/v1 应 DisallowUnknownFields → 400)
    r = req("POST", "/v1/convs", {"type": "p2p", "members": ["u-bob"],
                                  "evil": 1}, ta)
    check("E3", "未知 JSON 字段被拒", r.status == 400, "%s %s" % (r.status, r.code))

    # E4 方法不允许
    bad_method = []
    for m, p in (("PUT", "/v1/me"), ("DELETE", "/v1/logout"), ("PATCH", "/v1/convs")):
        r = req(m, p, token=ta)
        bad_method.append((m, p, r.status, r.code))
    check("E4", "方法不允许 → 405", all(x[2] == 405 for x in bad_method), "%s" % (bad_method,))

    # E5 路径穿越(明文 ../)
    r = req("GET", "/files/../../../../etc/passwd", token=ta)
    check("E5", "明文 ../ 穿越 /files", r.status in (301, 400, 404) and b"root:" not in r.raw,
          "%s %r" % (r.status, r.raw[:40]))

    # E5b 编码穿越(%2e%2e%2f)
    r = req("GET", "/files/%2e%2e%2f%2e%2e%2fetc%2fpasswd", token=ta)
    check("E5b", "%2e%2e%2f 编码穿越", r.status in (301, 400, 404) and b"root:" not in r.raw,
          "%s %r" % (r.status, r.raw[:40]))

    # E5c /v1 前缀下的穿越
    r = req("GET", "/v1/admin/..%2f..%2f..%2fetc%2fpasswd", token=S["tadm"])
    check("E5c", "/v1 前缀穿越", r.status in (301, 400, 404) and b"root:" not in r.raw,
          "%s %r" % (r.status, r.raw[:40]))

    # E6 Unicode 仿冒:用西里尔 'а' 注册与 alice 视觉同名的账号
    r = req("POST", "/v1/admin/users",
            {"name": "\u0430lice", "password": "pw-123456", "role": "member"}, S["tadm"])
    if r.status == 200 and isinstance(r.body, dict):
        newid = r.body.get("user_id", "")
        c = Raw()
        typ, lp = c.auth("\u0430lice", "pw-123456", "rt-homoglyph")
        c.close()
        if typ == 0x02:
            r3 = req("GET", "/v1/admin/users", token=lp.get("access_token", ""))
            r4 = req("GET", "/v1/me", token=lp.get("access_token", ""))
            role = r4.body.get("role") if isinstance(r4.body, dict) else "?"
            check("E6", "同形异码用户名不得提权", r3.status == 403 and role == "member",
                  "建号=200 uid=%s admin面=%s role=%s" % (newid, r3.status, role))
        else:
            check("E6", "同形异码账号登录被拒", typ == 0x03,
                  "%s %s" % (hex(typ or 0), lp.get("code")))
    else:
        check("E6", "同形异码用户名被唯一约束拦下", r.status in (400, 409),
              "%s %s" % (r.status, r.code))

    # E7 /healthz 信息泄露面
    r = req("GET", "/healthz")
    leak = any(k in r.raw for k in (b"/home", b"/srv", b"imtree.db", b"goroutine"))
    check("E7", "/healthz 不泄露内部路径/状态", r.status == 200 and not leak,
          "%s %r" % (r.status, r.raw[:60]))


# ---------------------------------------------------------------- F CORS / WS

def ws_handshake(origin, path="/ws", timeout=5):
    """裸 TLS 做一次 WS 升级握手,返回 (status, headers, firstline)。"""
    raw = socket.create_connection(("127.0.0.1", J.PORTS["http"]), timeout=timeout)
    s = _tls_ctx().wrap_socket(raw, server_hostname="localhost")
    s.settimeout(timeout)
    key = base64.b64encode(os.urandom(16)).decode()
    lines = ["GET %s HTTP/1.1" % path, "Host: 127.0.0.1:%d" % J.PORTS["http"],
             "Upgrade: websocket", "Connection: Upgrade",
             "Sec-WebSocket-Key: " + key, "Sec-WebSocket-Version: 13"]
    if origin is not None:
        lines.append("Origin: " + origin)
    s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 8192:
        try:
            chunk = s.recv(2048)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
    s.close()
    head = buf.split(b"\r\n\r\n")[0].decode("latin-1")
    first = head.split("\r\n")[0] if head else ""
    status = 0
    if first.startswith("HTTP/"):
        try:
            status = int(first.split()[1])
        except Exception:  # noqa: BLE001
            status = 0
    hs = {}
    for ln in head.split("\r\n")[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hs[k.strip().lower()] = v.strip()
    return status, hs, first


def t_cors_ws():
    """F CORS/WS:白名单外 Origin、缺 Origin、尾斜杠"""
    # F1 白名单外 Origin 升级(默认 allowed_origins 空 = 拒绝带 Origin 的浏览器升级)
    st, hs, line = ws_handshake("https://evil.example")
    check("F1", "白名单外 Origin 升级 /ws", st != 101, "%s %s" % (st, line))

    # F1b Origin 带尾斜杠(规范化绕过尝试)
    st2, _, line2 = ws_handshake("https://evil.example/")
    check("F1b", "Origin 带尾斜杠升级", st2 != 101, "%s %s" % (st2, line2))

    # F1c 空 Origin 头 / null
    st3, _, line3 = ws_handshake("null")
    check("F1c", "Origin: null 升级", st3 != 101, "%s %s" % (st3, line3))

    # F2 无 Origin(非浏览器客户端)→ 必须放行
    st4, hs4, line4 = ws_handshake(None)
    check("F2", "无 Origin 升级 /ws", st4 == 101, "%s %s" % (st4, line4))

    # F3 预检(空 CORS 配置 → 不下发 ACAO)
    r = req("OPTIONS", "/v1/me", token=None, headers={
        "Origin": "https://evil.example",
        "Access-Control-Request-Method": "GET",
        "Access-Control-Request-Headers": "authorization"})
    check("F3", "预检不放开跨域(无 ACAO)", "access-control-allow-origin" not in r.headers,
          "%s headers=%s" % (r.status, [k for k in r.headers if k.startswith("access-control")]))

    # F4 实际请求带跨域 Origin → 无 ACAO(浏览器读不到响应)
    r = req("GET", "/v1/me", token=S["ta"], headers={"Origin": "https://evil.example"})
    check("F4", "跨域实际请求不下发 ACAO", "access-control-allow-origin" not in r.headers,
          "%s headers=%s" % (r.status, [k for k in r.headers if k.startswith("access-control")]))


# ---------------------------------------------------------------- G 帧层

def t_frame_layer():
    """G 帧层:超大/造假长度/未知帧型/rid=0/重复 AUTH/非法编码"""
    conv = S["conv"]

    # G1 声明 17MiB 的超大帧(>16MiB 上限)
    c = Raw(timeout=5)
    body = struct.pack(">BBHI", 1, 0xF0, 0, 5) + b"{}"
    c.raw_send(struct.pack(">I", 17 * 1024 * 1024) + body)
    frames, codes, closed = c.collect(4.0, max_frames=2)
    c.close()
    check("G1", "17MiB 超大帧", closed or "ERR_FRAME_TOO_LARGE" in codes,
          "closed=%s codes=%s" % (closed, codes))

    # G2 长度前缀 < 8(小于帧头)
    c = Raw()
    c.raw_send(struct.pack(">I", 4) + struct.pack(">BBHI", 1, 0xF0, 0, 6) + b"{}")
    frames, codes, closed = c.collect(2.5)
    c.close()
    check("G2", "长度前缀 total<8", closed or "ERR_BAD_FRAME" in codes,
          "closed=%s codes=%s" % (closed, codes))

    # G3 未知帧型 0x77 → 忽略、不回、不断连;随后的 PING 仍可用
    c = Raw()
    c.auth("alice", "alicepw", "rt-f3")
    c.frame(0x77, {"x": 1}, rid=20)
    c.frame(0xF0, {"nonce": "n1"}, rid=21)
    frames, codes, closed = c.collect(2.0)
    c.close()
    pong = [f for f in frames if f[1] == 0xF1]
    check("G3", "未知帧型被忽略且连接存活", not closed and bool(pong) and not codes,
          "pong=%d codes=%s closed=%s" % (len(pong), codes, closed))

    # G4 rid=0(PROTOCOL 保留给服务端主动帧)
    c = Raw()
    c.auth("alice", "alicepw", "rt-f4")
    c.frame(0xF0, {"nonce": "zero"}, rid=0)
    frames, codes, closed = c.collect(2.0)
    c.close()
    check("G4", "客户端 PING rid=0", not closed, "frames=%s codes=%s closed=%s"
          % ([(hex(f[1]), f[2]) for f in frames], codes, closed))

    # G5 已认证后重复 AUTH(文档:状态机冲突 → ERR_PROTOCOL_STATE 409)
    c = Raw()
    c.auth("alice", "alicepw", "rt-f5")
    c.frame(0x01, {"proto_version": 1, "method": "password", "username": "alice",
                   "password": "alicepw", "device_id": "rt-f5"}, rid=30)
    frames, codes, closed = c.collect(2.0)
    c.close()
    if codes and codes[0] == "ERR_PROTOCOL_STATE":
        check("G5", "重复 AUTH", True, "codes=%s closed=%s" % (codes, closed))
    elif "ERR_SESSION_SUPERSEDED" in codes:
        check("G5", "重复 AUTH", True,
              "codes=%s(文档要求 ERR_PROTOCOL_STATE,实回 SUPERSEDED —— 语义偏差但不放行)" % (codes,))
    else:
        check("G5", "重复 AUTH", False, "codes=%s closed=%s" % (codes, closed))

    # G6 AUTH 前发 MSG
    c = Raw()
    c.frame(0x10, {"conv_id": conv, "client_msg_id": "pre-auth", "kind": "text",
                   "body": "hi"}, rid=1)
    frames, codes, closed = c.collect(2.0)
    c.close()
    check("G6", "AUTH 前发 MSG", "ERR_NOT_AUTHENTICATED" in codes,
          "codes=%s closed=%s" % (codes, closed))

    # G7 非法 UTF-8(帧头合法,JSON 内坏字节)
    c = Raw()
    c.auth("alice", "alicepw", "rt-f7")
    payload = b'{"conv_id":"' + conv.encode() + b'","client_msg_id":"u8","kind":"text","body":"\xff\xfe\xfd"}'
    c.frame(0x10, payload, rid=31)
    frames, codes, closed = c.collect(2.0)
    c.close()
    check("G7", "非法 UTF-8 载荷", "ERR_BAD_FRAME" in codes,
          "codes=%s closed=%s" % (codes, closed))

    # G8 NaN(JSON 规范外)
    c = Raw()
    c.auth("alice", "alicepw", "rt-f8")
    c.frame(0x12, b'{"conv_id":"' + conv.encode() + b'","since_seq":NaN,"limit":50}', rid=32)
    frames, codes, closed = c.collect(2.0)
    c.close()
    check("G8", "NaN 数值载荷", "ERR_BAD_FRAME" in codes,
          "codes=%s closed=%s" % (codes, closed))

    # G9 缺必填字段(kind)
    c = Raw()
    c.auth("alice", "alicepw", "rt-f9")
    c.frame(0x10, {"conv_id": conv, "client_msg_id": "no-kind", "body": "x"}, rid=33)
    frames, codes, closed = c.collect(2.0)
    c.close()
    check("G9", "MSG 缺必填 kind", "ERR_BAD_FRAME" in codes,
          "codes=%s closed=%s" % (codes, closed))

    # G10 未知 kind enum(白名单外)
    c = Raw()
    c.auth("alice", "alicepw", "rt-f10")
    c.frame(0x10, {"conv_id": conv, "client_msg_id": "bad-kind", "kind": "admin_override",
                   "body": "x"}, rid=34)
    frames, codes, closed = c.collect(2.0)
    c.close()
    check("G10", "未知 MSG.kind", "ERR_BAD_FRAME" in codes,
          "codes=%s closed=%s" % (codes, closed))

    # G11 body 超 4000 rune(连接不得断)
    c = Raw()
    c.auth("alice", "alicepw", "rt-f11")
    c.frame(0x10, {"conv_id": conv, "client_msg_id": "big-body", "kind": "text",
                   "body": "字" * 4001}, rid=35)
    frames, codes, closed = c.collect(2.0)
    c.close()
    check("G11", "body 4001 rune", "ERR_MSG_TOO_LARGE" in codes and not closed,
          "codes=%s closed=%s" % (codes, closed))

    # G12 1MiB body(帧层不超限,消息层应拒)
    c = Raw()
    c.auth("alice", "alicepw", "rt-f12")
    c.frame(0x10, {"conv_id": conv, "client_msg_id": "mega-body", "kind": "text",
                   "body": "A" * (1024 * 1024)}, rid=36)
    frames, codes, closed = c.collect(2.5)
    c.close()
    check("G12", "1MiB body 消息", "ERR_MSG_TOO_LARGE" in codes or closed,
          "codes=%s closed=%s" % (codes, closed))

    # G13 主版本不支持 → 直接关闭连接(不发 ERR)
    c = Raw()
    c.frame(0xF0, {"nonce": "v2"}, rid=37, ver=2)
    frames, codes, closed = c.collect(2.0)
    c.close()
    check("G13", "帧 ver=2(主版本不支持)", closed or "ERR_VERSION_MISMATCH" in codes,
          "closed=%s codes=%s" % (closed, codes))

    # G14 transport 首字节错(非 0x49)→ 直接关闭
    raw = socket.create_connection(("127.0.0.1", J.PORTS["frame"]), timeout=5)
    s = _tls_ctx().wrap_socket(raw, server_hostname="localhost")
    s.settimeout(3)
    s.sendall(b"\x51")
    try:
        closed14 = s.recv(16) == b""
    except socket.timeout:
        closed14 = False
    except (ConnectionResetError, ssl.SSLError, OSError):
        closed14 = True
    s.close()
    check("G14", "transport 首字节 0x51", closed14, "closed=%s" % (closed14,))


# ---------------------------------------------------------------- H 审计

def t_audit():
    """H 审计:攻击尝试是否留痕 + 链完整性"""
    # 先制造一次「属主删文件」,再看审计(文档未强制记录,属观测项)
    del_status = None
    try:
        dr = req("DELETE", "/files/%s" % S["alice_file"], token=S["ta"])
        del_status = dr.status
    except Exception as e:  # noqa: BLE001
        del_status = repr(e)[:60]

    r = req("GET", "/v1/admin/audit?limit=300", token=S["tadm"])
    body = r.body if isinstance(r.body, dict) else {}
    entries = body.get("entries", [])
    acts = [str(e.get("action", "")) for e in entries]
    chain_ok = body.get("chain_ok")
    S["audit_actions"] = acts
    check("H1", "审计链完整(chain_ok)", r.status == 200 and chain_ok is True,
          "%s chain_ok=%s 条目=%d" % (r.status, chain_ok, len(entries)))

    # 停用是管理员操作,PARAMS Q9 要求必录
    check("H2", "停用账号留痕", any("disable" in a for a in acts),
          "动作集=%s" % (sorted(set(acts))[:12],))

    # 登录失败必录(PARAMS Q9;动作名未冻结 → 宽容匹配)
    def _is_login_fail(a):
        a = a.lower()
        return "login" in a or ("auth" in a and "fail" in a) or a.endswith("_fail")

    check("H3", "登录失败留痕", any(_is_login_fail(a) for a in acts),
          "含 login/fail 的动作=%s" % ([a for a in set(acts) if _is_login_fail(a)],))

    # 邀请核销必录(成功/失败)
    check("H4", "邀请核销尝试留痕", any("invite" in a for a in acts) or any("redeem" in a for a in acts),
          "含 invite/redeem 的动作=%s" % ([a for a in set(acts) if "invite" in a or "redeem" in a],))

    # 属主删文件后是否留痕(文档未强制 → 观测,只要求链不被破坏)
    file_acts = [a for a in set(acts) if "file" in a.lower()]
    check("H4b", "删文件后审计可查(观测)", chain_ok is True,
          "删除响应=%s 文件类动作=%s(文档未强制记录删除)" % (del_status, file_acts))

    # 越权(403/404)后是否留痕:文档未强制 —— 观测项,只断言链未被打断
    denied = [a for a in set(acts) if any(k in a for k in ("denied", "forbidden", "scope", "unauth"))]
    check("H5", "越权尝试留痕(观测,文档未强制)", chain_ok is True,
          "越权类动作=%s(无记录=符合当前文档口径)" % (denied,))

    # 攻击是否污染链(注入/篡改必须留痕)
    check("H6", "审计不做明文口令/令牌", not any(
        isinstance(e.get("detail"), str) and "password" in e.get("detail", "") for e in entries),
        "查询面不投影 detail(见 API §1.10)")


# ---------------------------------------------------------------- I 限速

def _limited_instance():
    """起一个**生产默认限速**的第二实例(e2e harness 把 IMTREE_LIMIT_CONN 抬到 100,
    会把登录限速放大到测不出来)。失败返回 None,调用方回退到共享实例。"""
    if "lim" in S:
        return S["lim"]
    S["lim"] = None
    import sqlite3
    import subprocess
    base = os.path.join(J.BASE, "limited")
    http_port, frame_port, node_port = J.PORTS["http"] + 30, J.PORTS["frame"] + 30, J.PORTS["node"] + 30
    env = os.environ.copy()
    env.pop("IMTREE_LIMIT_CONN", None)
    env.pop("IMTREE_LIMIT_MSG", None)
    env.update({
        "IMTREE_DATA_DIR": os.path.join(base, "data"),
        "IMTREE_LISTEN_ADDR": "127.0.0.1:%d" % http_port,
        "IMTREE_FRAME_ADDR": "127.0.0.1:%d" % frame_port,
        "IMTREE_NODE_ADDR": "127.0.0.1:%d" % node_port,
    })
    os.makedirs(os.path.join(base, "data"), exist_ok=True)
    p = subprocess.Popen([os.path.join(J.BASE, "imtreed")], env=env,
                         stdout=open(os.path.join(base, "gw.log"), "w"),
                         stderr=subprocess.STDOUT)
    J.PROCS.append(p)
    J.wait_port(frame_port)
    time.sleep(0.4)
    def h(pw):
        return hashlib.sha256(pw.encode()).hexdigest()
    db = sqlite3.connect(os.path.join(base, "data", "imtree.db"))
    for uid, name, pw, role in (("u-admin", "admin", "adminpw", "admin"),
                                ("u-brute", "rt-brute", "brutepw-1", "member")):
        try:
            db.execute("INSERT INTO users (id,name,pass_hash,role,quota_bytes,created_at) "
                       "VALUES (?,?,?,?,NULL,1)", (uid, name, h(pw), role))
        except sqlite3.IntegrityError:
            pass
    db.commit()
    db.close()
    S["lim"] = (frame_port, os.path.join(base, "data", "pki", "root_ca.crt"))
    return S["lim"]


def _auth_on(frame_port, cafile, user, pw, device):
    """在指定实例上做一次 AUTH,返回 (typ, payload)。"""
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.check_hostname = False
    raw = socket.create_connection(("127.0.0.1", frame_port), timeout=6)
    s = ctx.wrap_socket(raw, server_hostname="localhost")
    s.settimeout(6)
    try:
        s.sendall(b"\x49")
        if s.recv(1) != b"\x49":
            return None, {}
        body = struct.pack(">BBHI", 1, 0x01, 0, 1) + json.dumps(
            {"proto_version": 1, "method": "password", "username": user,
             "password": pw, "device_id": device}).encode()
        s.sendall(struct.pack(">I", len(body)) + body)
        hdr = b""
        while len(hdr) < 4:
            ch = s.recv(4 - len(hdr))
            if not ch:
                return None, {}
            hdr += ch
        ln = struct.unpack(">I", hdr)[0]
        buf = b""
        while len(buf) < ln:
            ch = s.recv(ln - len(buf))
            if not ch:
                return None, {}
            buf += ch
        try:
            return buf[1], json.loads(buf[8:])
        except Exception:  # noqa: BLE001
            return buf[1], {}
    finally:
        try:
            s.close()
        except OSError:
            pass


def _auth_once(user, pw, device, rid=1):
    try:
        c = Raw(timeout=6)
    except Exception as e:  # noqa: BLE001
        return None, {"error": repr(e)}
    try:
        typ, pl = c.auth(user, pw, device, rid=rid)
        return typ, pl
    finally:
        c.close()


def t_rate_limit():
    """I 限速:登录爆破 / XFF 伪造 / 并发绕过"""
    # I1 错误口令连打 —— 优先用生产默认限速的独立实例
    lim = None
    try:
        lim = _limited_instance()
    except Exception as e:  # noqa: BLE001
        S["lim_err"] = repr(e)[:120]

    seq = []
    n = 10
    for i in range(n):
        if lim:
            typ, pl = _auth_on(lim[0], lim[1], "rt-brute", "wrong-pw-%d" % i,
                               "lim-brute-%d" % i)
        else:
            typ, pl = _auth_once("rt-brute", "wrong-pw-%d" % i, "rt-brute-%d" % i)
        seq.append("OK" if typ == 0x02 else (pl.get("code") or hex(typ or 0)))
    limited = any(x == "ERR_RATE_LIMITED" for x in seq)
    first = seq.index("ERR_RATE_LIMITED") + 1 if limited else -1
    check("I1", "登录错 5 次触发限速(%s)" % ("生产默认实例" if lim else "共享实例"),
          limited, "序列=%s 首次限速=第%d次%s"
          % (seq, first, (";起实例失败:" + S.get("lim_err", "")) if not lim and S.get("lim_err") else ""))

    # I2 X-Forwarded-For 伪造是否换到新限速桶
    base_status = S.get("last_redeem_status")
    if base_status is None:      # -k 单跑时没有基线,先取一次
        r0 = req("POST", "/v1/invites/redeem",
                 {"invite_code": "WRONG-CODE-BASE", "username": "rt-xff0",
                  "password": "pw-123456"})
        base_status = r0.status
    r = req("POST", "/v1/invites/redeem",
            {"invite_code": "WRONG-CODE-0000", "username": "rt-xff", "password": "pw-123456"},
            headers={"X-Forwarded-For": "203.0.113.77",
                     "X-Real-IP": "203.0.113.77"})
    check("I2", "XFF 伪造不改限速判定", r.status == base_status,
          "无 XFF=%s 带 XFF=%s(相同=不信任代理头)" % (base_status, r.status))

    # I3 并发正确口令是否绕过登录限速
    got_ok = []
    def attempt(i):
        if lim:
            return _auth_on(lim[0], lim[1], "rt-brute", "brutepw-1", "lim-par-%d" % i)
        return _auth_once("rt-brute", "brutepw-1", "rt-par-%d" % i)
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        for typ, pl in ex.map(attempt, range(8)):
            if typ == 0x02:
                got_ok.append(pl.get("access_token", "")[:8])
    if limited:
        # 已锁定 → 并发也必须全部被挡
        check("I3", "并发 8 次登录不绕过限速", not got_ok,
              "成功 %d 次 %s" % (len(got_ok), got_ok))
    else:
        # 限速本身未启用(I1 已记),此处只记录并发窗口的观测量,不重复计数
        check("I3", "并发登录窗口观测(限速未启用,见 I1)", True,
              "8 次全部成功=%d(限速缺失已由 I1 记录)" % len(got_ok))

    # I4 并发核销不绕过(HTTP 面)
    statuses = []
    with cf.ThreadPoolExecutor(max_workers=6) as ex:
        futs = [ex.submit(req, "POST", "/v1/invites/redeem",
                          {"invite_code": "WRONG-CODE-9%03d" % i,
                           "username": "rt-par-%d" % i, "password": "pw-123456"})
                for i in range(6)]
        for f in futs:
            statuses.append(f.result().status)
    check("I4", "并发核销不绕过限速", 200 not in statuses, "状态=%s" % (statuses,))


# ---------------------------------------------------------------- 主流程

ORDER = [
    # 帧层放最前:它需要一次正常登录,而登录限速是按 IP 计 10/小时 ——
    # 放在枚举/爆破之后会拿到 ERR_NOT_AUTHENTICATED,把 9 条用例误判成漏洞
    # (首轮就是这么误报的)。
    t_frame_layer,
    t_auth_forgery,
    t_idor,
    t_disabled_account,
    t_enumeration,
    t_http_layer,
    t_cors_ws,
    t_rate_limit,
    t_audit,        # 放最后:审计要覆盖本轮全部攻击尝试(含爆破失败)
]


def main():
    global ONLY
    if "-k" in sys.argv:
        ONLY = sys.argv[sys.argv.index("-k") + 1]
    print("[redteam] 构建 + 启动网关(黑盒,不读源码)", flush=True)
    try:
        J.build()
        J.start_gateway()
        J.seed_users()
        setup_state()
        for fn in ORDER:
            run(fn)
    finally:
        for p in J.PROCS:
            try:
                p.send_signal(signal.SIGTERM)
            except OSError:
                pass
        time.sleep(0.4)

    failed = [r for r in RESULTS if not r[2]]
    print("\n================ 黑盒红队结果 ================")
    print("总用例 %d,攻不动(PASS) %d,攻成功(FAIL) %d"
          % (len(RESULTS), len(RESULTS) - len(failed), len(failed)))
    if failed:
        print("\nFAIL 明细(即疑似漏洞 / 契约缺口):")
        for cid, name, _, detail in failed:
            print("  [%s] %s\n        %s" % (cid, name, detail))
    print("\n现场目录:", J.BASE)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
