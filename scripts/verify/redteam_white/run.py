#!/usr/bin/env python3
"""imtree 白盒红队:只读 internal/ 源码,按「实现层可断言的分支」构造最小复现。

与 blackteam(scripts/verify/redteam_black/)互补:黑队从文档承诺出发试外部攻法,
白队从**代码分支**出发,直接把「某分支没校验 / 某错误码映射错位 / 某 SQL 无条件下沉」
变成一条可执行的帧序列或 HTTP 请求。

判定约定(逐条假设):
  PASS  = 防御有效(实际响应 == 代码应有的防护;该分支已被挡住)
  FAIL  = 可利用 / 实现缺陷(实际响应证明该分支的缺失校验被触发)
  ERROR = 环境或脚本异常(不构成结论,不当作 PASS)

用法:
  python3 scripts/verify/redteam_white/run.py          # 全量
  python3 scripts/verify/redteam_white/run.py -k W1    # 只跑某条
复用 scripts/e2e/journeys.py 的 build()/start_gateway()/seed_users()/PORTS/FrameClient。
不修改任何生产代码。
"""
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
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
E2E = os.path.abspath(os.path.join(HERE, "..", "..", "e2e"))
sys.path.insert(0, E2E)
import journeys as J  # noqa: E402

RESULTS = []   # (id, 标题, 判定, 详情)
ONLY = ""      # -k 过滤
TOK = {}       # 账号 → access token 缓存


# ---------------------------------------------------------------- 结果记录

def rec(cid, title, verdict, detail=""):
    RESULTS.append((cid, title, verdict, str(detail)[:400]))
    print("  [%-4s] %-46s %-5s %s" % (cid, title, verdict, str(detail)[:220]), flush=True)


def hypothesis(cid, title):
    """装饰器:统一异常口径(异常=ERROR,不掩盖成 PASS)。"""
    def wrap(fn):
        def run():
            if ONLY and ONLY.lower() not in cid.lower():
                return
            print("\n== %s %s ==" % (cid, title), flush=True)
            try:
                verdict, detail = fn()
                rec(cid, title, verdict, detail)
            except Exception as e:  # noqa: BLE001
                traceback.print_exc()
                rec(cid, title, "ERROR", repr(e))
        run.__name__ = fn.__name__
        return run
    return wrap


# ---------------------------------------------------------------- HTTP 面

def _tls_ctx():
    ctx = ssl.create_default_context(cafile=os.path.join(J.BASE, "data", "pki", "root_ca.crt"))
    ctx.check_hostname = False
    return ctx


class Resp:
    def __init__(self, status, body, raw):
        self.status, self.body, self.raw = status, body, raw

    @property
    def code(self):
        if isinstance(self.body, dict) and isinstance(self.body.get("error"), dict):
            return self.body["error"].get("code", "")
        return ""

    def __repr__(self):
        return "<%s %s %r>" % (self.status, self.code, str(self.body)[:120])


def req(method, path, body=None, token=None, raw_body=None, timeout=10):
    """一次 HTTPS 请求;body=JSON,raw_body=裸字节(分片 PUT 用)。"""
    conn = http.client.HTTPSConnection("127.0.0.1", J.PORTS["http"], context=_tls_ctx(),
                                       timeout=timeout)
    h = {}
    if token:
        h["Authorization"] = "Bearer " + token
    data = raw_body
    if data is None and body is not None:
        data = json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    if isinstance(data, str):
        data = data.encode()
    try:
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        out = r.read()
        status = r.status
    finally:
        conn.close()
    try:
        parsed = json.loads(out) if out[:1] in (b"{", b"[") else out
    except Exception:  # noqa: BLE001
        parsed = out
    return Resp(status, parsed, out)


# ---------------------------------------------------------------- 帧面

class Sess:
    """一条已鉴权的帧连接;call() 发一帧并收到「期望帧或 ERR」为止。"""

    def __init__(self, user, pw, device, timeout=6):
        raw = socket.create_connection(("127.0.0.1", J.PORTS["frame"]), timeout=timeout)
        self.s = _tls_ctx().wrap_socket(raw, server_hostname="localhost")
        self.s.settimeout(timeout)
        self.s.sendall(b"\x49")
        if self.s.recv(1) != b"\x49":
            raise RuntimeError("transport 握手失败")
        self.rid = 0
        self.device = device
        self.user = user
        self.ok = self.auth(user, pw, device)

    # --- 收发
    def frame(self, typ, payload=None, rid=None):
        if rid is None:
            self.rid += 1
            rid = self.rid
        body = struct.pack(">BBHI", 1, typ, 0, rid)
        body += json.dumps(payload or {}).encode()
        self.s.sendall(struct.pack(">I", len(body)) + body)
        return rid

    def _exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.s.recv(n - len(buf))
            if not chunk:
                return buf or None
            buf += chunk
        return buf

    def recv_frame(self):
        """(typ, payload_dict);对端关闭返回 None。"""
        hdr = self._exact(4)
        if hdr is None:
            return None
        ln = struct.unpack(">I", hdr)[0]
        data = self._exact(ln) if ln else b""
        if data is None:
            return None
        if len(data) < 8:
            return (0, {})
        try:
            pl = json.loads(data[8:])
        except Exception:  # noqa: BLE001
            pl = {"_raw_len": len(data) - 8}
        return (data[1], pl)

    def auth(self, user, pw, device):
        self.frame(0x01, {"proto_version": 1, "method": "password", "username": user,
                          "password": pw, "device_id": device})
        fr = self.recv_frame()
        if fr is None or fr[0] != 0x02:
            raise RuntimeError("AUTH 失败 %r" % (fr,))
        return fr[1]

    def call(self, typ, payload, want=(0x32,), wait=6.0):
        """发一帧,收帧直到命中 want 或 ERR(0x03)/超时;返回 (命中帧, 期间所有帧)。"""
        self.s.settimeout(wait)
        self.frame(typ, payload)
        seen = []
        deadline = time.time() + wait
        while time.time() < deadline:
            try:
                fr = self.recv_frame()
            except (socket.timeout, TimeoutError):
                break
            except (ConnectionResetError, ssl.SSLError, OSError):
                break
            if fr is None:
                break
            seen.append(fr)
            if fr[0] == 0x03 or fr[0] in want:
                return fr, seen
        return (None, seen)

    def close(self):
        try:
            self.s.close()
        except Exception:  # noqa: BLE001
            pass


def token(user, pw, device):
    """取该账号的 access token(缓存:登录限速是 IP 桶 10/小时,别重复刷)。"""
    if user in TOK:
        return TOK[user]
    s = Sess(user, pw, device)
    tok = s.ok.get("access_token", "")
    s.close()
    if not tok:
        raise RuntimeError("AUTH_OK 缺 access_token: %r" % (s.ok,))
    TOK[user] = tok
    return tok


def create_conv(conv_id, members, typ="grp"):
    """管理员代建会话(首成员=owner,与 adminapi.createConv 同口径)。"""
    r = req("POST", "/v1/admin/convs",
            {"conv_id": conv_id, "type": typ, "members": members}, token=TOK["admin"])
    if r.status != 200:
        raise RuntimeError("建会话 %s 失败: %r" % (conv_id, r))
    return conv_id


def pull(sess, conv, since=0, limit=200):
    fr, seen = sess.call(0x12, {"conv_id": conv, "since_seq": since, "limit": limit},
                         want=(0x13,))
    if fr is None or fr[0] != 0x13:
        raise RuntimeError("PULL 未回 PULL_RESP: %r" % (seen,))
    return fr[1]


def find_msg(resp, seq):
    for m in resp.get("messages") or []:
        if m.get("seq") == seq:
            return m
    return None


def upload(tok, content, name, chunk=4096):
    """initiate → PUT 分片 → complete,返回 (file_id, complete 响应)。"""
    sha = hashlib.sha256(content).hexdigest()
    r = req("POST", "/files", {"name": name, "size": len(content),
                               "sha256": sha, "chunk_size": chunk}, token=tok)
    if r.status not in (200, 201):
        raise RuntimeError("initiate 失败: %r" % (r,))
    if not isinstance(r.body, dict):
        raise RuntimeError("initiate 响应非 JSON: %r" % (r.raw[:200],))
    fid = r.body.get("file_id") or r.body.get("id")
    if not fid:
        raise RuntimeError("initiate 缺 file_id: %r" % (r.body,))
    for off in range(0, len(content), chunk):
        idx = off // chunk
        pr = req("PUT", "/files/%s/chunks/%d" % (fid, idx), token=tok,
                 raw_body=content[off:off + chunk],
                 timeout=15)
        if pr.status not in (200, 201, 204):
            raise RuntimeError("分片 %d PUT 失败: %r" % (idx, pr))
    done = req("POST", "/files/%s/complete" % fid, {"sha256": sha}, token=tok)
    if done.status != 200:
        raise RuntimeError("complete 失败: %r" % (done,))
    return fid, done


# ================================================================ 假设

@hypothesis("W1", "撤回后可用 edit 复活正文(墓碑非终态)")
def w1():
    """store.EditMessage 只判 sender,不判 kind=='revoke';api.handleEdit 无墓碑闸。

    预期防护:对已撤回(墓碑)的消息编辑应被拒(ERR_MSG_NOT_FOUND/ERR_SCOPE_DENIED),
    或即使落库也不得把 body 写回;PULL 里 kind=revoke 的行 body 必须为空。
    """
    conv = create_conv("c-w1", ["u-alice", "u-bob"])
    a = Sess("alice", "alicepw", "w1-alice")
    fr, _ = a.call(0x10, want=(0x11,), payload={"conv_id": conv, "client_msg_id": "w1-m1", "kind": "text",
                          "body": "W1-原始正文"})
    if fr is None or fr[0] != 0x11 or not fr[1].get("seq"):
        return "ERROR", "MSG_ACK 未取到 seq: %r" % (fr,)
    seq = fr[1]["seq"]

    fr, _ = a.call(0x10, want=(0x11,), payload={"conv_id": conv, "client_msg_id": "w1-r1", "kind": "revoke",
                          "head": {"reply": seq}})
    revoked = fr is not None and fr[0] == 0x11
    if not revoked:
        return "ERROR", "撤回未成功,无法验证: %r" % (fr,)

    # 复活尝试:kind=edit 指回同一 seq
    fr, _ = a.call(0x10, want=(0x11,), payload={"conv_id": conv, "kind": "edit", "seq": seq,
                          "body": "W1-复活正文"})
    edit_ok = fr is not None and fr[0] == 0x11
    edit_rej = fr is not None and fr[0] == 0x03
    edit_code = (fr[1].get("code") if edit_rej else "")

    b = Sess("bob", "bobpw", "w1-bob")
    body = ""
    kind = ""
    try:
        resp = pull(b, conv)
        m = find_msg(resp, seq)
        if m is not None:
            body = m.get("body") or ""
            kind = m.get("kind") or ""
    finally:
        b.close()
        a.close()

    if body:
        return "FAIL", ("墓碑被复活:edit %s(%s),PULL 里 seq=%s kind=%s body=%r"
                        % ("被接受" if edit_ok else "被拒", edit_code or "-", seq, kind, body))
    if edit_ok:
        return "FAIL", "墓碑消息的 edit 帧被 ACK(seq=%s),虽未回写 body" % seq
    return "PASS", "edit 被拒(%s),PULL 中 body 为空" % (edit_code or "?")


@hypothesis("W2", "edit 绕过 head.attachments 属主/ready 校验")
def w2():
    """api.handleMsg 对 head.attachments 逐个 AttachMessage(属主+ready 同事务);
    api.handleEdit 只 splitHead 取 headJSON(丢弃 attachJSON),head 原样落库。

    预期防护:edit 帧里的 head.attachments 不得引入不属于发送者的 file_id。
    """
    bob_tok = token("bob", "bobpw", "w2-bob")
    fid, _ = upload(bob_tok, b"W2-bob-private-" + os.urandom(32), "w2-bob.bin")
    # 反证:该文件对 alice 不可读(未挂接、非属主)
    probe = req("GET", "/files/" + fid, token=token("alice", "alicepw", "w2-alice"))
    probe_note = "alice 直读该文件 → %d" % probe.status

    conv = create_conv("c-w2", ["u-alice", "u-bob"])
    a = Sess("alice", "alicepw", "w2-alice-f")
    fr, _ = a.call(0x10, want=(0x11,), payload={"conv_id": conv, "client_msg_id": "w2-m1", "kind": "text",
                          "body": "W2-正文"})
    if fr is None or fr[0] != 0x11 or not fr[1].get("seq"):
        return "ERROR", "MSG_ACK 未取到 seq: %r" % (fr,)
    seq = fr[1]["seq"]

    fr, _ = a.call(0x10, want=(0x11,), payload={"conv_id": conv, "kind": "edit", "seq": seq, "body": "W2-正文v2",
                          "head": {"attachments": [{"file_id": fid, "name": "伪造.bin"}]}})
    edit_ok = fr is not None and fr[0] == 0x11
    edit_code = fr[1].get("code", "") if (fr is not None and fr[0] == 0x03) else ""

    b = Sess("bob", "bobpw", "w2-bob-f")
    got = None
    try:
        resp = pull(b, conv)
        m = find_msg(resp, seq)
        head = (m or {}).get("head")
        if isinstance(head, dict):
            atts = head.get("attachments")
            if isinstance(atts, list):
                got = next((x.get("file_id") for x in atts if isinstance(x, dict)), None)
    finally:
        b.close()
        a.close()

    if got == fid:
        return "FAIL", ("edit %s(%s)把他人 file_id 写进 head.attachments 并广播(PULL 可见);%s"
                        % ("被接受" if edit_ok else "被接受?", edit_code or "-", probe_note))
    return "PASS", "head.attachments 未被伪造写入(edit %s %s)" % (
        "ACK" if edit_ok else "拒绝", edit_code)


@hypothesis("W3", "已挂接(linked)文件:读权限被当成写权限(hold/release)")
def w3():
    """files.loadOwnFile 授权=「属主 or 已挂接文件的会话成员」,但 hold/release
    直接调 store.HoldFile(id,...)(无 owner 条件)→ 同群任何成员可改他人文件 hold。

    预期防护:非属主的 hold/release 应 403/404(只读权限不得写资源属性)。
    """
    alice_tok = token("alice", "alicepw", "w3-alice")
    fid, _ = upload(alice_tok, b"W3-alice-file-" + os.urandom(32), "w3.bin")
    conv = create_conv("c-w3", ["u-alice", "u-bob"])
    a = Sess("alice", "alicepw", "w3-alice-f")
    fr, _ = a.call(0x10, want=(0x11,), payload={"conv_id": conv, "client_msg_id": "w3-m1", "kind": "file",
                          "body": "W3-附件",
                          "head": {"attachments": [{"file_id": fid, "name": "w3.bin"}]}})
    linked = fr is not None and fr[0] == 0x11
    a.close()
    if not linked:
        return "ERROR", "挂接消息未成功,无法验证: %r" % (fr,)

    bob_tok = token("bob", "bobpw", "w3-bob")
    hold = req("POST", "/files/%s/hold" % fid, {}, token=bob_tok)
    comp = req("POST", "/files/%s/complete" % fid, {"sha256": ""}, token=bob_tok)
    rel = req("POST", "/files/%s/release" % fid, {}, token=bob_tok)

    if hold.status == 200:
        return "FAIL", ("非属主 bob hold 他人已挂接文件 → 200(hold_until=%s);"
                        "complete→%d release→%d"
                        % (hold.body.get("hold_until") if isinstance(hold.body, dict) else "?",
                           comp.status, rel.status))
    if rel.status == 200:
        return "FAIL", "非属主 bob release 他人文件 → 200(complete→%d)" % comp.status
    return "PASS", "hold→%d release→%d complete→%d" % (hold.status, rel.status, comp.status)


@hypothesis("W4", "GRP_ADD 不校验被加者存在性/长度(非法输入落到 DB → 500)")
def w4():
    """store.AddMembers 直接 INSERT conversation_members(user_id)，无用户存在性
    与长度校验(对照 adminapi.createConv 有 userExists 循环);FK 兜底抛错 →
    api 默认分支 enqueueInternalErr → ERR_INTERNAL(客户端错误映射成 500 语义)。

    预期防护:非法成员 → ERR_BAD_REQUEST/ERR_NOT_MEMBER 等业务码,且无脏数据。
    """
    ok_codes = {"ERR_BAD_REQUEST", "ERR_NOT_MEMBER", "ERR_CONV_NOT_FOUND", "ERR_SCOPE_DENIED"}
    conv = create_conv("c-w4", ["u-alice", "u-bob"])
    a = Sess("alice", "alicepw", "w4-alice")
    out = []
    bad = []
    for label, mid in (("不存在用户", "u-ghost-w4"), ("超长 user_id", "a" * 3000)):
        fr, _ = a.call(0x21, {"conv_id": conv, "members": [mid]})
        if fr is None:
            out.append("%s→无响应" % label)
            bad.append("%s: 无响应" % label)
            continue
        if fr[0] == 0x32:
            out.append("%s→ACK" % label)
            bad.append("%s: 被 ACK(成员表已写入脏 id)" % label)
            continue
        code = fr[1].get("code", "?")
        out.append("%s→%s" % (label, code))
        if code not in ok_codes:
            bad.append("%s: %s(非 4xx 业务码)" % (label, code))
    # 脏数据检查:PULL.members 不得出现上述 id
    resp = pull(a, conv)
    members = resp.get("members")
    if not isinstance(members, list):
        members = []
    a.close()
    if any(m == "u-ghost-w4" or len(m) > 64 for m in members):
        bad.append("PULL.members 含脏 id(长度=%s)" % [len(m) for m in members])
    if bad:
        return "FAIL", "; ".join(out) + " | " + "; ".join(bad)
    return "PASS", "; ".join(out)


@hypothesis("W5", "NOTE read 不夹取 seq:已读水位可推到 max_seq 之外")
def w5():
    """api.handleNote → store.AdvanceReadSeq 把客户端自报 seq 直接写库(只判单调),
    无 max_seq 上界;该值又会经 PULL_RESP.last_read_seq / members_read 回吐。

    预期防护:水位应夹到会话当前 max_seq(否则未读计数永久为 0)。
    """
    conv = create_conv("c-w5", ["u-alice", "u-bob"])
    a = Sess("alice", "alicepw", "w5-alice")
    fr, _ = a.call(0x10, want=(0x11,), payload={"conv_id": conv, "client_msg_id": "w5-m1", "kind": "text",
                          "body": "W5-唯一一条"})
    if fr is None or fr[0] != 0x11:
        return "ERROR", "发消息失败: %r" % (fr,)
    a.close()

    b = Sess("bob", "bobpw", "w5-bob")
    huge = 10 ** 9
    fr, _ = b.call(0x20, {"conv_id": conv, "type": "read", "seq": huge})
    ack = fr is not None and fr[0] == 0x32
    resp = pull(b, conv)
    b.close()
    last = resp.get("last_read_seq") or 0
    max_seq = resp.get("max_seq") or 0
    if last > max_seq:
        return "FAIL", "NOTE read seq=%d 被接受(%s),PULL last_read_seq=%d > max_seq=%d" % (
            huge, "ACK" if ack else "未ACK", last, max_seq)
    return "PASS", "水位被夹到 max_seq(last_read=%d max_seq=%d)" % (last, max_seq)


@hypothesis("W6", "群主退群后群进入无主态(永不可解冻治理)")
def w6():
    """handleGrpLeave 对 owner 无拦截,store 无 owner 转移;owner 一旦退群,
    加人/踢人需要 owner、解散也需 owner → 群永久不可治理(只能被平台冻结)。

    预期防护:owner 退群应被拒(ERR_SCOPE_DENIED)或自动转移 owner。
    """
    conv = create_conv("c-w6", ["u-alice", "u-bob"])
    a = Sess("alice", "alicepw", "w6-alice")
    fr, _ = a.call(0x23, {"conv_id": conv})
    left = fr is not None and fr[0] == 0x32
    if not left:
        return "PASS", "owner 退群被拒: %r" % (fr,)
    # owner 已退:任何治理动作都应无路可走
    fr2, _ = a.call(0x21, {"conv_id": conv, "members": ["u-node"]})
    a_code = fr2[1].get("code", "") if fr2 and fr2[0] == 0x03 else ("ACK" if fr2 else "无响应")
    b = Sess("bob", "bobpw", "w6-bob")
    fr3, _ = b.call(0x21, {"conv_id": conv, "members": ["u-node"]})
    b_code = fr3[1].get("code", "") if fr3 and fr3[0] == 0x03 else ("ACK" if fr3 else "无响应")
    b.close()
    a.close()
    a_tok, b_tok = token("alice", "alicepw", "w6-alice2"), token("bob", "bobpw", "w6-bob2")
    d1 = req("POST", "/v1/convs/%s/dissolve" % conv, token=a_tok)
    d2 = req("POST", "/v1/convs/%s/dissolve" % conv, token=b_tok)
    detail = "owner 退群=%s;加人(原owner)=%s 加人(成员)=%s 解散(原owner)=%d 解散(成员)=%d" % (
        "ACK", a_code, b_code, d1.status, d2.status)
    if d1.status != 200 and d2.status != 200:
        return "FAIL", detail + " → 群无 owner,永久不可解散/不可加人"
    return "PASS", detail


@hypothesis("W7", "device_id 全局命名空间:跨用户顶号 + 设备行串号")
def w7():
    """registry.attachDevice(deviceID) 是全局 map,只看 device_id 不看 user;
    devices 表主键也只有 id(UpsertDevice ON CONFLICT(id) 不改 user_id)。

    预期防护:顶号只应发生在同一 user 的同一 device 上;他人用同一 device_id
    登录不得断开我的连接。
    """
    dev = "shared-w7"
    a = Sess("alice", "alicepw", dev)
    b = Sess("bob", "bobpw", dev)   # bob 用 alice 的 device_id 登录
    a.s.settimeout(4)
    kicked, code = False, ""
    try:
        fr = a.recv_frame()
        if fr is None:
            kicked = True
        elif fr[0] == 0x03:
            code = fr[1].get("code", "")
            kicked = code == "ERR_SESSION_SUPERSEDED"
    except (socket.timeout, TimeoutError):
        pass
    except (ConnectionResetError, ssl.SSLError, OSError):
        kicked = True
    a.close()
    b.close()

    # 设备行串号:alice 的设备面板/详情里应不含这个已被 bob 使用的 device
    d_alice = req("GET", "/v1/admin/users/u-alice", token=TOK["admin"])
    d_bob = req("GET", "/v1/admin/users/u-bob", token=TOK["admin"])
    devs_a = {d.get("id") for d in (d_alice.body.get("devices") or [])} if d_alice.status == 200 else set()
    devs_b = {d.get("id") for d in (d_bob.body.get("devices") or [])} if d_bob.status == 200 else set()
    cross = dev in devs_a and dev in devs_b

    if kicked:
        return "FAIL", "bob 用 device_id=%s 登录后 alice 连接被断(%s)%s" % (
            dev, code or "EOF", ";同一 device 行同时挂在两人详情下" if cross else "")
    if cross:
        return "FAIL", "同一 device_id=%s 同时出现在 alice/bob 设备列表(凭证归属串号)" % dev
    return "PASS", "alice 连接未被踢;设备行归属保持单一"


@hypothesis("W8", "SVC_REG.bind_conv 不校验成员身份(服务可挂进他人群)")
def w8():
    """api/shares.go:sanitizeSvcBind 只查 conversations 存在性,不查注册者是否成员;
    而 adminapi/grants.go 的 conv: 型分享要求「签发者是该会话成员」。

    预期防护:注册者非该会话成员时,该绑定应被忽略(与 grants 同口径)。
    """
    conv = create_conv("c-w8", ["u-bob", "u-node"])   # alice 不在其中
    alice_tok = token("alice", "alicepw", "w8-alice")
    # 对照:同一意图走 grants 会被拒(证明策略在两处不一致)
    g = req("POST", "/v1/grants", {"resource": "svc:w8", "principal": "conv:" + conv,
                                   "perm": "svc:connect"}, token=alice_tok)

    a = Sess("alice", "alicepw", "w8-alice-f")
    fr, _ = a.call(0x90, {"node_id": "n-w8",
                          "services": [{"id": "svc:w8", "name": "w8", "proto": "tcp",
                                        "bind_conv": conv}]})
    reg_ok = fr is not None and fr[0] == 0x32
    a.close()

    b = Sess("bob", "bobpw", "w8-bob")
    fr, _ = b.call(0x91, {}, want=(0x91,))
    b.close()
    svcs = (fr[1].get("services") if fr else None)
    if not isinstance(svcs, list):
        svcs = []
    ids = [s.get("id") for s in svcs if isinstance(s, dict)]

    if "svc:w8" in ids:
        return "FAIL", ("非成员 alice 把服务挂进 %s 后 bob 的 SVC_LIST 可见(svc:w8);"
                        "对照 grants conv 型 → %d %s" % (conv, g.status, g.code))
    if not reg_ok:
        return "PASS", "SVC_REG 未成功(%r),绑定未生效" % (fr,)
    return "PASS", "绑定未进入他人可见集(grants 对照 %d)" % g.status


# ================================================================ 主流程

def main():
    global ONLY
    if "-k" in sys.argv:
        idx = sys.argv.index("-k")
        if idx + 1 < len(sys.argv):
            ONLY = sys.argv[idx + 1]

    # 登录/HTTP 档限速放大:多次 AUTH 来自同一 IP,默认 10/小时会误伤本脚本
    os.environ["IMTREE_LIMIT_LOGIN"] = "2000"
    os.environ["IMTREE_LIMIT_HTTP"] = "5000"
    os.environ["IMTREE_LIMIT_CONN"] = "500"

    try:
        J.build()
        J.start_gateway()
        J.seed_users()
        TOK["admin"] = token("admin", "adminpw", "w-admin")
        TOK["alice"] = token("alice", "alicepw", "w-alice")
        TOK["bob"] = token("bob", "bobpw", "w-bob")

        for fn in (w1, w2, w3, w4, w5, w6, w7, w8):
            fn()
    finally:
        for p in J.PROCS:
            try:
                p.send_signal(signal.SIGTERM)
            except OSError:
                pass
        time.sleep(0.4)

    print("\n" + "=" * 78)
    fails = [r for r in RESULTS if r[2] == "FAIL"]
    errs = [r for r in RESULTS if r[2] == "ERROR"]
    for cid, title, verdict, detail in RESULTS:
        print("  %-4s %-8s %-44s %s" % (cid, verdict, title, detail[:150]))
    print("=" * 78)
    print("假设 %d 条:PASS(防御有效) %d,FAIL(可利用) %d,ERROR %d"
          % (len(RESULTS), len(RESULTS) - len(fails) - len(errs), len(fails), len(errs)))
    if fails or errs:
        print("现场保留:", J.BASE)
        try:
            print("gw.log 尾:", open(os.path.join(J.BASE, "gw.log")).read()[-600:])
        except OSError:
            pass
    else:
        import shutil
        shutil.rmtree(J.BASE, ignore_errors=True)
    sys.exit(1 if (fails or errs) else 0)


if __name__ == "__main__":
    main()
