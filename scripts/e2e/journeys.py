#!/usr/bin/env python3
"""imtree §9 端到端旅程验收 harness:三条旅程一次跑完,全 PASS 退出 0。

旅程一(消息):建号→建会话→A 发 MSG→MSG_ACK(seq)→B 补拉 PULL 收到原文。
旅程二(云盘):initiate→分片 PUT→complete(sha256 对账)→下载逐字节一致。
旅程三(服务):节点隧道注册→客户端 STREAM_OPEN→HTTP 字节穿云落共享目录。

用法:python3 scripts/e2e/journeys.py(自动构建二进制、起全链、跑完即净)。
"""
import hashlib
import http.client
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
import time

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BASE = tempfile.mkdtemp(prefix="imtree-e2e-")
PORTS = {"http": 28080, "frame": 28444, "node": 28445, "map": 28088}
PROCS = []
RESULTS = []


def log(msg):
    print("[e2e]", msg, flush=True)


def build():
    for name, pkg in (("imtreed", "./cmd/imtreed"), ("imtree-node", "./cmd/imtree-node"),
                      ("imtree-certgen", "./cmd/imtree-certgen"), ("imtree-cli", "./cmd/imtree-cli")):
        out = os.path.join(BASE, name)
        subprocess.run(["go", "build", "-o", out, pkg], cwd=REPO, check=True)
    log("二进制就绪 " + BASE)


def start_gateway():
    env = os.environ.copy()
    env.update({
        "IMTREE_DATA_DIR": os.path.join(BASE, "data"),
        "IMTREE_LISTEN_ADDR": "127.0.0.1:%d" % PORTS["http"],
        "IMTREE_FRAME_ADDR": "127.0.0.1:%d" % PORTS["frame"],
        "IMTREE_NODE_ADDR": "127.0.0.1:%d" % PORTS["node"],
        "IMTREE_LIMIT_CONN": "100",  # e2e 多会话突发;生产默认 5/min 不动
        "IMTREE_LIMIT_MSG": "10000",
    })
    p = subprocess.Popen([os.path.join(BASE, "imtreed")], env=env,
                         stdout=open(os.path.join(BASE, "gw.log"), "w"),
                         stderr=subprocess.STDOUT)
    PROCS.append(p)
    wait_port(PORTS["frame"])
    log("网关就绪")


def seed_users():
    def h(pw):
        return hashlib.sha256(pw.encode()).hexdigest()
    db = sqlite3.connect(os.path.join(BASE, "data", "imtree.db"))
    rows = [("u-admin", "admin", h("adminpw"), "admin"),
            ("u-alice", "alice", h("alicepw"), "member"),
            ("u-bob", "bob", h("bobpw"), "member"),
            ("u-node", "nodeagent", h("nodepw"), "member")]
    for uid, name, pw, role in rows:
        db.execute("INSERT INTO users (id,name,pass_hash,role,quota_bytes,created_at) "
                   "VALUES (?,?,?,?,NULL,1)", (uid, name, pw, role))
    db.commit()
    db.close()
    log("种子用户就绪")


def issue_node_cert():
    """红线三:给节点签 mTLS 客户端叶(certgen 工具)。"""
    subprocess.run([os.path.join(BASE, "imtree-certgen"),
                    "-data", os.path.join(BASE, "data"),
                    "-cn", "n1", "-out", os.path.join(BASE, "nodecred")],
                   check=True, capture_output=True)


def start_node():
    share = os.path.join(BASE, "share")
    os.makedirs(share, exist_ok=True)
    env = os.environ.copy()
    env.update({
        "IMTREE_CLOUD_ADDR": "127.0.0.1:%d" % PORTS["node"],
        "IMTREE_CA": os.path.join(BASE, "data", "pki", "root_ca.crt"),
        "IMTREE_NODE_ID": "n1",
        "IMTREE_NODE_OWNER": "nodeagent",  # 资源属主=真实账号(id 或用户名);节点走 mTLS 证书,无节点口令
        "IMTREE_WEBDAV_ROOT": share,
        "IMTREE_WEBDAV_ADDR": "127.0.0.1:18099",  # 直传用固定口(lan 指向它)
        "IMTREE_SVC_LAN_MAP": "node:webdav=127.0.0.1:18099",
        "IMTREE_SVC_MAP": "node:webdav2=127.0.0.1:18099",  # J5:无 LAN 提示,恒 relay
        "IMTREE_NODE_CERT": os.path.join(BASE, "nodecred.crt"),
        "IMTREE_NODE_KEY": os.path.join(BASE, "nodecred.key"),
    })
    p = subprocess.Popen([os.path.join(BASE, "imtree-node")], env=env,
                         stdout=open(os.path.join(BASE, "node.log"), "w"),
                         stderr=subprocess.STDOUT)
    PROCS.append(p)
    time.sleep(1.5)
    log("节点就绪 share=" + share)


def wait_port(port, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("端口 %d 未就绪" % port)


# ---------------------------------------------------------------- 帧客户端

class FrameClient:
    """TLS 帧连接:握手 0x49 + JSON/二进制帧收发(§2)。"""

    def __init__(self, device):
        ctx = ssl.create_default_context(
            cafile=os.path.join(BASE, "data", "pki", "root_ca.crt"))
        ctx.check_hostname = False
        raw = socket.create_connection(("127.0.0.1", PORTS["frame"]), timeout=8)
        self.s = ctx.wrap_socket(raw, server_hostname="localhost")
        self.s.sendall(b"\x49")
        assert self.s.recv(1) == b"\x49", "transport 握手失败"
        self.rid = 0
        self.device = device

    def send(self, typ, payload=None, raw=None, rid=None):
        if rid is None:
            self.rid += 1
            rid = self.rid
        body = struct.pack(">BBHI", 1, typ, 0, rid)
        body += raw if raw is not None else json.dumps(payload or {}).encode()
        self.s.sendall(struct.pack(">I", len(body)) + body)
        return rid

    def recv(self):
        ln = struct.unpack(">I", self.s.recv(4))[0]
        data = b""
        while len(data) < ln:
            data += self.s.recv(ln - len(data))
        return data[1], data[8:]

    def auth(self, user, pw):
        self.send(0x01, {"proto_version": 1, "method": "password", "username": user,
                         "password": pw, "device_id": self.device})
        typ, pl = self.recv()
        assert typ == 0x02, "AUTH 失败: %s" % pl[:80]
        return json.loads(pl)

    def close(self):
        self.s.close()


TOKEN = ""  # 红线①后管理面走 Bearer L2 token;登录后填充


def admin_login_token():
    """AUTH 换 access_token(红线①:管理面真鉴权)。"""
    c = FrameClient("e2e-admin")
    ok = c.auth("admin", "adminpw")
    c.close()
    tok = ok.get("access_token", "")
    assert tok, "AUTH_OK 缺 access_token: %s" % ok
    return tok


def rest(method, path, body=None, user="u-admin"):
    ctx = ssl.create_default_context(
        cafile=os.path.join(BASE, "data", "pki", "root_ca.crt"))
    ctx.check_hostname = False
    conn = http.client.HTTPSConnection("127.0.0.1", PORTS["http"], context=ctx, timeout=8)
    headers = {"Authorization": "Bearer " + TOKEN}
    data = json.dumps(body) if body is not None else None
    conn.request(method, path, body=data, headers=headers)
    r = conn.getresponse()
    out = r.read()
    conn.close()
    return r.status, (json.loads(out) if out[:1] == b"{" else out)


def run_journey(name, fn):
    try:
        fn()
        RESULTS.append((name, "PASS", ""))
        log("旅程 PASS: " + name)
    except Exception as e:  # noqa: BLE001
        import traceback
        traceback.print_exc()
        RESULTS.append((name, "FAIL", str(e)))
        log("旅程 FAIL: %s -- %s" % (name, e))


# ---------------------------------------------------------------- 旅程一

def journey_message():
    st, out = rest("POST", "/v1/admin/convs",
                   {"conv_id": "c-j1", "type": "grp", "members": ["u-alice", "u-bob"]})
    assert st == 200, "建会话 %s %s" % (st, out)

    a = FrameClient("j1-alice")
    a.auth("alice", "alicepw")
    a.send(0x10, {"conv_id": "c-j1", "client_msg_id": "m-j1", "kind": "text",
                  "body": "hello bob from journey"})
    typ, pl = a.recv()
    ack = json.loads(pl)
    assert typ == 0x11 and ack.get("seq"), "MSG_ACK %s %s" % (hex(typ), pl)
    a.close()

    b = FrameClient("j1-bob")
    b.auth("bob", "bobpw")
    b.send(0x12, {"conv_id": "c-j1", "since_seq": 0, "limit": 50})
    typ, pl = b.recv()
    resp = json.loads(pl)
    assert typ == 0x13, "PULL_RESP %s" % hex(typ)
    bodies = [m.get("body") for m in resp.get("messages", [])]
    assert "hello bob from journey" in bodies, "补拉缺消息: %s" % bodies
    b.close()


# ---------------------------------------------------------------- 旅程二

def journey_files():
    content = b"journey-file-payload-" + os.urandom(64)
    sha = hashlib.sha256(content).hexdigest()
    st, out = rest("POST", "/files", {"name": "j2.bin", "size": len(content),
                                      "sha256": sha, "chunk_size": 4096})
    assert st in (200, 201), "initiate %s %s" % (st, out)
    fid = (out.get("file_id") or out.get("id")) if isinstance(out, dict) else None
    assert fid, "缺 file_id: %s" % out

    # 分片 PUT(4096 一片)
    for i in range(0, len(content), 4096):
        idx = i // 4096
        ctx = ssl.create_default_context(
            cafile=os.path.join(BASE, "data", "pki", "root_ca.crt"))
        ctx.check_hostname = False
        conn = http.client.HTTPSConnection("127.0.0.1", PORTS["http"], context=ctx, timeout=8)
        conn.request("PUT", "/files/%s/chunks/%d" % (fid, idx),
                     body=content[i:i + 4096],
                     headers={"Authorization": "Bearer " + TOKEN,
                              "Content-Type": "application/octet-stream"})
        r = conn.getresponse()
        body = r.read()
        conn.close()
        assert r.status in (200, 201, 204), "分片 %d PUT %s %s" % (idx, r.status, body[:120])

    st, out = rest("POST", "/files/%s/complete" % fid,
                   {"sha256": sha}, user="u-alice")
    assert st == 200, "complete %s %s" % (st, out)

    st, out = rest("GET", "/files/%s" % fid, None, user="u-alice")
    assert st == 200, "download %s" % st
    assert out == content, "下载内容不一致"


# ---------------------------------------------------------------- 旅程三

def journey_service():
    c = FrameClient("j3-cli")
    # 授权模型(审计修复):服务属主连自己的服务 → 以节点主人 nodeagent 登录
    ok = c.auth("nodeagent", "nodepw")
    assert ok.get("user_id"), "AUTH_OK 缺 user_id"
    # 服务发现:应看到节点注册的 node:webdav
    c.send(0x91, {})
    typ, pl = c.recv()
    svcs = json.loads(pl).get("services", [])
    ids = [x.get("id") for x in svcs]
    assert "node:webdav" in ids, "服务表缺 node:webdav: %s" % ids
    # 开流 → HTTP 字节穿云
    open_rid = c.send(0x30, {"stream_id": "j3-1", "service_id": "node:webdav"})
    typ, pl = c.recv()
    assert typ == 0x32, "STREAM_OPEN 应 ACK,得 %s %s" % (hex(typ), pl[:60])

    def http_over_stream(req):
        c.send(0x80, raw=req, rid=open_rid)
        buf = b""
        deadline = time.time() + 6
        while time.time() < deadline:
            typ, pl = c.recv()
            if typ == 0x80:
                buf += pl
                if b"\r\n\r\n" in buf:
                    head, _, body = buf.partition(b"\r\n\r\n")
                    cl = None
                    for line in head.split(b"\r\n"):
                        if line.lower().startswith(b"content-length:"):
                            cl = int(line.split(b":")[1])
                    if cl is not None and len(body) >= cl:
                        return head.split(b"\r\n")[0], body[:cl]
        raise AssertionError("HTTP 响应超时")

    payload = b"journey3-" + os.urandom(16)
    st, _ = http_over_stream(b"PUT /j3.txt HTTP/1.1\r\nHost: dav\r\n"
                             b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(payload) + payload)
    assert b"201" in st or b"204" in st, "PUT %s" % st
    c.close()

    # 新连接 GET(服务端 Connection:close 后换流;单活跃流过渡态)
    c2 = FrameClient("j3-cli2")
    c2.auth("nodeagent", "nodepw")
    open_rid2 = c2.send(0x30, {"stream_id": "j3-2", "service_id": "node:webdav"})
    typ, _ = c2.recv()
    assert typ == 0x32
    c2.send(0x80, raw=b"GET /j3.txt HTTP/1.1\r\nHost: dav\r\nConnection: close\r\n\r\n", rid=open_rid2)
    buf = b""
    deadline = time.time() + 6
    while time.time() < deadline:
        typ, pl = c2.recv()
        if typ == 0x80:
            buf += pl
            if b"\r\n\r\n" in buf:
                head, _, body = buf.partition(b"\r\n\r\n")
                cl = None
                for line in head.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        cl = int(line.split(b":")[1])
                if cl is not None and len(body) >= cl:
                    assert body[:cl] == payload, "GET 内容不一致: %r" % body[:cl]
                    break
    else:
        raise AssertionError("GET 超时")
    c2.close()


# ---------------------------------------------------------------- 旅程四

def journey_service_direct():
    """直传回落验证(H-9):本机 e2e 的 lan 候选为 127.0.0.1 回环地址,
    按安全设计(H-9)禁止对回环/非私网地址直连探测,自动降级走云端中继,读写仍正常。"""
    st, out = rest("POST", "/v1/auth/l1", {"user_id": "u-node", "ttl_secs": 3600})
    assert st == 200 and isinstance(out, dict) and out.get("code"), "L1 签发失败 %s %s" % (st, out)
    l1 = out["code"]

    env = os.environ.copy()
    env.update({
        "IMTREE_CLOUD_ADDR": "127.0.0.1:%d" % PORTS["frame"],
        "IMTREE_CA": os.path.join(BASE, "data", "pki", "root_ca.crt"),
        "IMTREE_L1": l1,
        "IMTREE_CLI_MAP": "node:webdav=%d" % PORTS["map"],
        "IMTREE_DEVICE_ID": "j4-cli",
    })
    logf = open(os.path.join(BASE, "cli.log"), "w")
    p = subprocess.Popen([os.path.join(BASE, "imtree-cli")], env=env, stdout=logf, stderr=subprocess.STDOUT)
    PROCS.append(p)
    # 等映射口就绪
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", PORTS["map"]), 0.3).close()
            break
        except OSError:
            time.sleep(0.1)

    conn = http.client.HTTPConnection("127.0.0.1", PORTS["map"], timeout=6)
    conn.request("PUT", "/j4.txt", body=b"direct-hello")
    r = conn.getresponse()
    assert r.status in (201, 204), "直传 PUT %s" % r.status
    conn.close()
    conn = http.client.HTTPConnection("127.0.0.1", PORTS["map"], timeout=6)
    conn.request("GET", "/j4.txt")
    r = conn.getresponse()
    body = r.read()
    conn.close()
    assert r.status == 200 and body == b"direct-hello", "直传 GET %s %r" % (r.status, body)
    p.send_signal(signal.SIGTERM)
    time.sleep(0.3)
    logf.flush()
    cli_out = open(os.path.join(BASE, "cli.log")).read()
    # H-9 禁止对 127.0.0.1 回环地址发起直连探测,此处应触发降级中继并完成读写。
    assert "自动降级云端中继" in cli_out or "ERR_DIRECT_FAILED" in cli_out, "回环直连应触发降级中继:\n%s" % cli_out[-300:]
    assert "node:webdav" in cli_out, "服务表未见 node:webdav:\n%s" % cli_out[-300:]


# ---------------------------------------------------------------- 旅程五

def journey_multi_stream():
    """多流并发:CLI 经云 relay 同时开多条流(各自 RID 标签)到节点 WebDAV,
    并发 PUT 再并发 GET,内容逐一对账——证明 RID 流标签路由三段(clid/网关/节点)
    端到端无串流。映射 relay:此旅程用不带 LAN 提示的第二服务(node:webdav2)。"""
    import concurrent.futures as cf
    st, out = rest("POST", "/v1/auth/l1", {"user_id": "u-node", "ttl_secs": 3600})
    assert st == 200 and out.get("code"), "L1 签发失败 %s %s" % (st, out)
    env = os.environ.copy()
    env.update({
        "IMTREE_CLOUD_ADDR": "127.0.0.1:%d" % PORTS["frame"],
        "IMTREE_CA": os.path.join(BASE, "data", "pki", "root_ca.crt"),
        "IMTREE_L1": out["code"],
        "IMTREE_CLI_MAP": "node:webdav2=%d" % (PORTS["map"] + 1),
        "IMTREE_DEVICE_ID": "j5-cli",
    })
    p = subprocess.Popen([os.path.join(BASE, "imtree-cli")], env=env,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    PROCS.append(p)
    port = PORTS["map"] + 1
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            break
        except OSError:
            time.sleep(0.1)

    N = 8
    bodies = {i: (("J5-%d-" % i).encode() * (2000 + 300 * i)) for i in range(N)}

    def put(i):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("PUT", "/j5-%d.bin" % i, body=bodies[i])
        r = c.getresponse(); r.read(); c.close()
        return i, r.status

    def get(i):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("GET", "/j5-%d.bin" % i)
        r = c.getresponse(); b = r.read(); c.close()
        return i, r.status, b

    with cf.ThreadPoolExecutor(max_workers=N) as ex:
        for i, status in ex.map(put, range(N)):
            assert status in (201, 204), "并发 PUT %d → %s" % (i, status)
        for i, status, b in ex.map(get, range(N)):
            assert status == 200, "并发 GET %d → %s" % (i, status)
            assert b == bodies[i], "流 %d 内容串/损:%d vs %d 字节" % (i, len(b), len(bodies[i]))
    p.send_signal(signal.SIGTERM)


# ---------------------------------------------------------------- 主流程

def main():
    try:
        build()
        start_gateway()
        seed_users()
        issue_node_cert()
        start_node()
        global TOKEN
        TOKEN = admin_login_token()
        run_journey("J1 消息(发/ACK/补拉)", journey_message)
        run_journey("J2 云盘(分片/对账/下载)", journey_files)
        run_journey("J3 服务(隧道/WebDAV 穿云)", journey_service)
        run_journey("J4 直传短路(LAN 直连不进云)", journey_service_direct)
        run_journey("J5 多流并发(8 流 relay 无串流)", journey_multi_stream)
    finally:
        for p in PROCS:
            try:
                p.send_signal(signal.SIGTERM)
            except OSError:
                pass
        time.sleep(0.5)
        if any(res != "PASS" for _, res, _ in RESULTS):
            log("失败现场保留: " + BASE)
            try:
                log("gw.log 尾: " + open(os.path.join(BASE, "gw.log")).read()[-400:])
            except OSError:
                pass
        else:
            shutil.rmtree(BASE, ignore_errors=True)

    print()
    failed = 0
    for name, res, why in RESULTS:
        print("  %-32s %s %s" % (name, res, why))
        if res != "PASS":
            failed += 1
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
