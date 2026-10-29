#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""imtree 极简第三方客户端(契约验证用,不追求功能完整)。

严格按"第三方只看文档"的方式写成:只依据
  docs/PROTOCOL.md(帧/协议语义)、docs/API.md(HTTP 字段级契约)、docs/ERRORS.md(码表)、
  docs/RUNBOOK.md(运维面)。
不 import 仓库内任何客户端实现(internal/、pkg/ 一律没看)。
本文件零仓库依赖,只用标准库;启动/种子用户等基建放在 run.py 里向 journeys.py 借。

文档引用代号:
  P§x.y = PROTOCOL.md 章节
  A§x.y = API.md 章节
  E§x   = ERRORS.md 章节
  TV-xx = PROTOCOL.md §8 测试向量

刻意保留的"文档字面实现":文档没写清的字段,这里不做任何猜测性兼容(例如不会去猜
第 4 种分页风格),猜的地方都在注释里标了 [猜测],方便把"文档缺口"和"实现偏差"区分开。
"""
import http.client
import json
import socket
import ssl
import struct
import time

# ---- 帧类型表(P§2.2)------------------------------------------------------
TYPE = {
    "AUTH": 0x01, "AUTH_OK": 0x02, "ERR": 0x03,
    "MSG": 0x10, "MSG_ACK": 0x11, "PULL": 0x12, "PULL_RESP": 0x13,
    "NOTE": 0x20, "GRP_ADD": 0x21, "GRP_KICK": 0x22, "GRP_LEAVE": 0x23,
    "STREAM_OPEN": 0x30, "CLOSE": 0x31, "ACK": 0x32, "DATA": 0x80,
    "SVC_REG": 0x90, "SVC_LIST": 0x91, "PING": 0xF0, "PONG": 0xF1,
}
NAME = dict((v, k) for k, v in TYPE.items())

MAX_FRAME = 16 * 1024 * 1024  # P§2.1 单帧 ≤16MiB(含 8B 头)


class ContractError(Exception):
    """文档承诺与实测不符时抛出;ref 指向文档条款,便于报告定位。"""

    def __init__(self, msg, ref="", severity="FAIL"):
        Exception.__init__(self, "%s [%s]" % (msg, ref))
        self.msg = msg
        self.ref = ref
        self.severity = severity


class ErrFrame(Exception):
    """收到 ERR 帧(P§2.3):{code*, message, rid_ref, retryable, after_ms}。"""

    def __init__(self, frame):
        self.frame = frame
        p = frame.get("payload") or {}
        self.code = p.get("code")
        self.message = p.get("message", "")
        self.retryable = p.get("retryable")
        self.after_ms = p.get("after_ms")
        self.rid_ref = p.get("rid_ref")
        self.payload = p
        Exception.__init__(self, "ERR %s: %s" % (self.code, self.message))


class FrameTimeout(Exception):
    pass


class ConnClosed(Exception):
    pass


def jdump(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


# ---- 帧连接 ---------------------------------------------------------------

class FrameConn(object):
    """TLS 帧连接:P§2.1 首字节 0x49 协商 + 4B 长度前缀 + 8B 帧头。

    解析器按文档要求支持半包/粘包(长度前缀唯一权威),不依赖一次读到即整帧。
    """

    def __init__(self, host, port, cafile, device_id="min-client", timeout=10.0):
        ctx = ssl.create_default_context(cafile=cafile)
        ctx.check_hostname = False  # 文档只要求 pin 根 CA 的 SPKI(A§0.1 / P§3.3)
        raw = socket.create_connection((host, port), timeout=timeout)
        self.sock = ctx.wrap_socket(raw, server_hostname="localhost")
        self.sock.settimeout(timeout)
        self.timeout = timeout
        self.rid = 0
        self.device_id = device_id
        self.closed = False
        self.buf = b""
        self.pending = []       # 与本次等待无关的入站帧(如自己的广播投递)
        self.trace = []         # [(typ_name, rid)] 便于失败现场排查
        self.sock.sendall(b"\x49")
        hello = self._read_exact(1)
        if hello != b"\x49":
            raise ContractError("transport 首字节不是 0x49(服务端回 %r)" % hello, "P§2.1")

    # -- 底层字节 ----------------------------------------------------------
    def _read_exact(self, n):
        while len(self.buf) < n:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                raise FrameTimeout("等待 %d 字节超时" % n)
            except OSError as e:
                self.closed = True
                raise ConnClosed(str(e))
            if not chunk:
                self.closed = True
                raise ConnClosed("连接被对端关闭")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _read_frame(self):
        ln = struct.unpack(">I", self._read_exact(4))[0]
        if ln < 8:
            raise ContractError("帧长 %d < 帧头 8B,应回 ERR_BAD_FRAME 并断连" % ln, "P§2.1")
        body = self._read_exact(ln)
        ver, typ, flags, rid = struct.unpack(">BBHI", body[:8])
        payload = body[8:]
        frame = {"ver": ver, "typ": typ, "flags": flags, "rid": rid, "payload": payload}
        if typ != TYPE["DATA"]:
            try:
                frame["json"] = json.loads(payload.decode("utf-8")) if payload else {}
            except Exception:
                frame["json"] = None
            frame["payload"] = frame["json"] if frame["json"] is not None else payload
        self.trace.append((NAME.get(typ, hex(typ)), rid))
        return frame

    def send(self, name_or_type, payload=None, raw=None, rid=None):
        typ = TYPE[name_or_type] if isinstance(name_or_type, str) else name_or_type
        if rid is None:
            self.rid = (self.rid + 1) & 0xFFFFFFFF
            if self.rid == 0:
                self.rid = 1
            rid = self.rid
        data = raw if raw is not None else jdump(payload or {})
        frame = struct.pack(">BBHI", 1, typ, 0, rid) + data
        self.sock.sendall(struct.pack(">I", len(frame)) + frame)
        return rid

    def send_len_prefix_only(self, length):
        """只发 4B 长度前缀(用于探测 ERR_FRAME_TOO_LARGE,E§6.1 已知偏差)。"""
        self.sock.sendall(struct.pack(">I", length))

    # -- 接收 --------------------------------------------------------------
    def pong(self, ping_frame):
        """P§2.3 客户端必须 PONG。rid 语义见 P§2.2「PONG 回填 PING 的 rid」与
        P§2.1「rid=0 保留给服务端主动帧」的矛盾 —— 这里按 P§2.2 字面回填。"""
        nonce = ""
        if isinstance(ping_frame.get("payload"), dict):
            nonce = ping_frame["payload"].get("nonce", "")
        try:
            self.send("PONG", {"nonce": nonce}, rid=ping_frame["rid"])
        except OSError:
            self.closed = True

    def recv(self, types=None, rid=None, timeout=None):
        """收一帧;PING 自动 PONG 后继续;不匹配 types 的入站帧缓存到 pending。"""
        deadline = time.time() + (timeout if timeout is not None else self.timeout)
        if types is not None and not isinstance(types, (list, tuple, set)):
            types = [types]
        while True:
            for i, f in enumerate(self.pending):
                if (types is None or f["typ"] in types) and (rid is None or f["rid"] == rid):
                    return self.pending.pop(i)
            remain = deadline - time.time()
            if remain <= 0:
                raise FrameTimeout("等待帧 %s 超时(%.1fs)" % (
                    [NAME.get(t, t) for t in types] if types else "任意", timeout or self.timeout))
            self.sock.settimeout(max(0.05, remain))
            try:
                f = self._read_frame()
            except socket.timeout:
                raise FrameTimeout("等待帧超时")
            if f["typ"] == TYPE["PING"]:
                self.pong(f)
                continue
            if f["typ"] == TYPE["ERR"]:
                if types is not None and TYPE["ERR"] not in types:
                    raise ErrFrame(f)
                return f
            if types is not None and f["typ"] not in types:
                self.pending.append(f)
                continue
            if rid is not None and f["rid"] != rid:
                # P§2.1 应答帧必须回填请求 rid;不匹配的当噪声缓存,由上抛断言负责
                self.pending.append(f)
                continue
            return f

    def expect(self, typ, rid=None, timeout=None):
        f = self.recv(types=[typ], rid=rid, timeout=timeout)
        return f

    def expect_err(self, rid=None, timeout=None):
        f = self.recv(types=[TYPE["ERR"]], rid=rid, timeout=timeout)
        return ErrFrame(f)

    def wait_closed(self, timeout=3.0):
        """等对端关闭连接:返回 True/False(用于验证"断连清单")。"""
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.sock.settimeout(max(0.05, deadline - time.time()))
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                return False
            except OSError:
                return True
            if not chunk:
                return True
            self.buf += chunk
        return False

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass
        self.closed = True

    # -- AUTH(P§2.3 / P§3)--------------------------------------------------
    def auth_password(self, username, password, device_id=None):
        rid = self.send("AUTH", {"proto_version": 1, "method": "password",
                                 "username": username, "password": password,
                                 "device_id": device_id or self.device_id})
        f = self.recv(types=[TYPE["AUTH_OK"]], rid=None)
        return AuthSession(f, rid_expected=rid)

    def auth_refresh(self, refresh_token, device_id=None):
        """P§3.1 续期:method=access_token,token=**refresh_token**(文档原样)。"""
        rid = self.send("AUTH", {"proto_version": 1, "method": "access_token",
                                 "token": refresh_token,
                                 "device_id": device_id or self.device_id})
        f = self.recv(types=[TYPE["AUTH_OK"]], rid=None)
        return AuthSession(f, rid_expected=rid)

    def auth_l1(self, code, device_id=None, proof=None):
        p = {"proto_version": 1, "method": "l1_token", "token": code,
             "device_id": device_id or self.device_id}
        if proof:
            p["proof"] = proof
        rid = self.send("AUTH", p)
        f = self.recv(types=[TYPE["AUTH_OK"]], rid=None)
        return AuthSession(f, rid_expected=rid)


class AuthSession(object):
    """AUTH_OK 的投影(P§2.3 AUTH_OK 字段表)。

    注意:文档把 user_id 定义成 principal(`user:<id>`,见 P§2.3 统一口径段),
    而 HTTP 面 /v1/me 的 user_id 是裸 id —— 客户端要自己归一。
    """

    REQUIRED = ("session_id", "user_id", "expires_at", "server_time",
                "max_frame_bytes", "heartbeat_interval")

    def __init__(self, frame, rid_expected=None):
        self.raw = frame.get("payload") or {}
        self.rid = frame["rid"]
        self.rid_expected = rid_expected
        self.session_id = self.raw.get("session_id")
        self.user_id = self.raw.get("user_id")
        self.access_token = self.raw.get("access_token")
        self.refresh_token = self.raw.get("refresh_token")
        self.expires_at = self.raw.get("expires_at")
        self.server_time = self.raw.get("server_time")
        self.max_frame_bytes = self.raw.get("max_frame_bytes")
        self.heartbeat_interval = self.raw.get("heartbeat_interval")

    def missing(self):
        return [k for k in self.REQUIRED if self.raw.get(k) in (None, "")]


class Resp(object):
    """HTTP 响应;`/v1/*` 与 `/files/*` 的统一错误信封见 A§0.3 / E§3-4。"""

    def __init__(self, status, headers, body, js):
        self.status = status
        self.headers = headers
        self.body = body
        self.json = js

    @property
    def err(self):
        j = self.json if isinstance(self.json, dict) else {}
        e = j.get("error")
        return e if isinstance(e, dict) else {}

    @property
    def code(self):
        return self.err.get("code")

    @property
    def retryable(self):
        return self.err.get("retryable")

    def header(self, name):
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return None

    def __repr__(self):
        return "<Resp %s code=%s body=%r>" % (self.status, self.code, self.body[:160])


class Http(object):
    """HTTPS 数据面:A§0.1(base https://host:8443,自签叶证书)、A§0.2(Bearer L2)。"""

    def __init__(self, host, port, cafile, timeout=15.0):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.ctx = ssl.create_default_context(cafile=cafile)
        self.ctx.check_hostname = False

    def request(self, method, path, body=None, raw=None, token=None,
                headers=None, timeout=None):
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx,
                                          timeout=timeout or self.timeout)
        h = dict(headers or {})
        data = raw
        if body is not None:
            data = jdump(body)
            h.setdefault("Content-Type", "application/json; charset=utf-8")
        if token:
            h["Authorization"] = "Bearer " + token
        try:
            conn.request(method, path, body=data, headers=h)
            r = conn.getresponse()
            payload = r.read()
            hs = dict(r.getheaders())
            status = r.status
        finally:
            conn.close()
        js = None
        if payload[:1] in (b"{", b"["):
            try:
                js = json.loads(payload.decode("utf-8"))
            except Exception:
                js = None
        return Resp(status, hs, payload, js)

    # -- 会话/会话列表 -----------------------------------------------------
    def me(self, token):
        return self.request("GET", "/v1/me", token=token)

    def convs(self, token, limit=None, offset=None):
        q = []
        if limit is not None:
            q.append("limit=%d" % limit)
        if offset is not None:
            q.append("offset=%d" % offset)
        return self.request("GET", "/v1/convs" + ("?" + "&".join(q) if q else ""), token=token)

    def create_conv(self, token, ctype="grp", members=None, conv_id=None):
        b = {"type": ctype, "members": members or []}
        if conv_id:
            b["conv_id"] = conv_id
        return self.request("POST", "/v1/convs", b, token=token)

    def rename_conv(self, token, conv_id, name):
        return self.request("POST", "/v1/convs/%s/name" % conv_id, {"name": name}, token=token)

    def dissolve_conv(self, token, conv_id):
        return self.request("POST", "/v1/convs/%s/dissolve" % conv_id, {}, token=token)

    def conv_changes(self, token, conv_id, since_rev=0, limit=200):
        return self.request("GET", "/v1/convs/%s/changes?since_rev=%d&limit=%d"
                            % (conv_id, since_rev, limit), token=token)

    def users(self, token, q=None, ids=None):
        if q is not None:
            return self.request("GET", "/v1/users?q=" + q, token=token)
        return self.request("GET", "/v1/users?ids=" + ",".join(ids or []), token=token)

    # -- 邀请/设备 ---------------------------------------------------------
    def invite_create(self, token, note=""):
        return self.request("POST", "/v1/admin/invites", {"note": note}, token=token)

    def invite_redeem(self, code, username, password):
        return self.request("POST", "/v1/invites/redeem",
                            {"invite_code": code, "username": username, "password": password})

    def devices(self, token):
        return self.request("GET", "/v1/devices", token=token)

    # -- 令牌续期(A§1.21)---------------------------------------------------
    def token_refresh(self, refresh_token, device_id=None):
        b = {"refresh_token": refresh_token}
        if device_id:
            b["device_id"] = device_id
        return self.request("POST", "/v1/token/refresh", b)

    # -- 云盘(A§2 / P§5)---------------------------------------------------
    def file_initiate(self, token, name, content, chunk_size=None, mime=None,
                      expect_message=False):
        import hashlib
        b = {"name": name, "size": len(content),
             "sha256": hashlib.sha256(content).hexdigest()}
        if chunk_size:
            b["chunk_size"] = chunk_size
        if mime:
            b["mime"] = mime
        if expect_message:
            b["expect_message"] = True
        return self.request("POST", "/files", b, token=token)

    def file_put_chunk(self, token, file_id, idx, data):
        return self.request("PUT", "/files/%s/chunks/%d" % (file_id, idx), raw=data,
                            token=token, headers={"Content-Type": "application/octet-stream"})

    def file_complete(self, token, file_id, sha256, chunks=None):
        b = {"sha256": sha256}
        if chunks:
            b["chunks"] = chunks
        return self.request("POST", "/files/%s/complete" % file_id, b, token=token)

    def file_download(self, token, file_id, extra_headers=None):
        return self.request("GET", "/files/%s" % file_id, token=token,
                            headers=extra_headers)

    def file_list(self, token, status=None, limit=None, cursor=None):
        q = []
        if status:
            q.append("status=" + status)
        if limit:
            q.append("limit=%d" % limit)
        if cursor:
            q.append("cursor=" + cursor)
        return self.request("GET", "/files" + ("?" + "&".join(q) if q else ""), token=token)


# ---- 上层便捷操作(全部按文档字面,不加兼容)--------------------------------

def new_uuid():
    import uuid
    return str(uuid.uuid4())


def send_msg(conn, conv_id, body="", kind="text", client_msg_id=None, head=None,
             seq=None, wait_ack=True, timeout=None):
    """P§2.3 MSG:C→S 必填 conv_id/client_msg_id/kind;kind=edit 例外必须带 seq。"""
    p = {"conv_id": conv_id, "kind": kind}
    if client_msg_id is not None:
        p["client_msg_id"] = client_msg_id
    if seq is not None:
        p["seq"] = seq
    if body:
        p["body"] = body
    if head:
        p["head"] = head
    rid = conn.send("MSG", p)
    if not wait_ack:
        return rid
    f = conn.recv(types=[TYPE["MSG_ACK"]], rid=None, timeout=timeout)
    ack = dict(f.get("payload") or {})
    ack["_rid"] = f["rid"]
    ack["_rid_sent"] = rid
    return ack


def pull(conn, conv_id, since_seq=0, limit=200, timeout=None):
    rid = conn.send("PULL", {"conv_id": conv_id, "since_seq": since_seq, "limit": limit})
    f = conn.recv(types=[TYPE["PULL_RESP"]], rid=None, timeout=timeout)
    resp = dict(f.get("payload") or {})
    resp["_rid"] = f["rid"]
    resp["_rid_sent"] = rid
    return resp


def note_read(conn, conv_id, seq, wait_ack=True, timeout=4.0):
    rid = conn.send("NOTE", {"conv_id": conv_id, "type": "read", "seq": seq})
    if not wait_ack:
        return rid
    f = conn.recv(types=[TYPE["ACK"]], rid=None, timeout=timeout)
    return dict(f.get("payload") or {})


def grp_leave(conn, conv_id, timeout=6.0):
    rid = conn.send("GRP_LEAVE", {"conv_id": conv_id})
    f = conn.recv(types=[TYPE["ACK"]], rid=None, timeout=timeout)
    return dict(f.get("payload") or {})

