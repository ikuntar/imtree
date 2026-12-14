#!/usr/bin/env python3
"""imtree 长稳 soak(48h):自起 imtreed + node + echo,常连负载 + 编辑/撤回 + 云盘循环 + 节点重启,
每 15 分钟采样进程/DB/延迟/服务状态,结束做审计链、integrity、数据丢失与(可选)备份演练检查。

用法:
    python3 scripts/soak/soak.py --duration-hours 48        # ECS 正式跑
    python3 scripts/soak/soak.py --duration-hours 0.05 --sample-min 1   # 本地燃机

环境变量:
    SOAK_DATA  数据目录(默认 /opt/imtree-soak/data)
    SOAK_BIN   二进制目录(默认 /opt/imtree-soak/bin,需 imtreed/imtree-node/imtree-certgen)
    SOAK_HTTP_PORT / SOAK_FRAME_PORT / SOAK_NODE_PORT(默认 9443/9444/9445)

断点续跑:状态写 <data>/soak-state.json,重启后复用用户/会话/计数;--fresh 强制重建。
"""
import argparse
import hashlib
import http.client
import json
import os
import pathlib
import random
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import threading
import time
import uuid

HTTP_PORT = int(os.environ.get("SOAK_HTTP_PORT", "9443"))
FRAME_PORT = int(os.environ.get("SOAK_FRAME_PORT", "9444"))
NODE_PORT = int(os.environ.get("SOAK_NODE_PORT", "9445"))
DATA = pathlib.Path(os.environ.get("SOAK_DATA", "/opt/imtree-soak/data"))
BIN = pathlib.Path(os.environ.get("SOAK_BIN", "/opt/imtree-soak/bin"))
BIN_IMTREED = BIN / "imtreed"
BIN_NODE = BIN / "imtree-node"
BIN_CERTGEN = BIN / "imtree-certgen"

PASS = "soakpw"
ADMIN = ("u-admin", "admin", "adminpw")
ALICE = ("u-alice", "alice", "alicepw")
BOB = ("u-bob", "bob", "bobpw")

TYPE_AUTH, TYPE_AUTH_OK, TYPE_ERR = 0x01, 0x02, 0x03
TYPE_MSG, TYPE_MSG_ACK, TYPE_PULL = 0x10, 0x11, 0x12
TYPE_PING, TYPE_PONG = 0xF0, 0xF1

STOP = threading.Event()
LOCK = threading.Lock()


def log(msg: str) -> None:
    print(f"[soak {time.strftime('%H:%M:%S')}] {msg}", flush=True)


def now() -> float:
    return time.time()


def ensure_dir(p: pathlib.Path) -> pathlib.Path:
    p.mkdir(parents=True, exist_ok=True)
    return p


def port_open(port: int, host: str = "127.0.0.1") -> bool:
    try:
        socket.create_connection((host, port), 0.4).close()
        return True
    except OSError:
        return False


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def tls_ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=str(DATA / "pki" / "root_ca.crt"))
    ctx.check_hostname = False
    return ctx


def http_json(method: str, path: str, token: str = "", body: dict | None = None,
              raw: bytes | None = None, timeout: float = 10.0) -> tuple[int, dict | bytes]:
    ctx = tls_ctx()
    conn = http.client.HTTPSConnection("127.0.0.1", HTTP_PORT, context=ctx, timeout=timeout)
    headers = {"Authorization": "Bearer " + token} if token else {}
    if body is not None:
        raw = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        if path.startswith("/healthz") or (resp.getheader("Content-Type") or "").startswith("application/json"):
            try:
                return resp.status, json.loads(data.decode() or "{}")
            except Exception:
                return resp.status, data
        return resp.status, data
    finally:
        conn.close()


class FrameConn:
    """TLS 帧连接:reader 线程应答 PING、按 rid 唤醒 ACK/ERR,并统计接收到的投递。"""

    def __init__(self, user: str, pw: str, device: str):
        self.user, self.pw, self.device = user, pw, device
        self.s: ssl.SSLSocket | None = None
        self.send_lock = threading.Lock()
        self.pending: dict[int, dict] = {}
        self.rid = 0
        self.delivered = 0
        self.closed = False
        self.state_lock = threading.Lock()
        self.reader: threading.Thread | None = None
        self.auth_ok: dict = {}
        self.err: str = ""

    # ---- 连接/握手 ----
    def connect(self, timeout: float = 10.0) -> None:
        raw = socket.create_connection(("127.0.0.1", FRAME_PORT), timeout=timeout)
        s = tls_ctx().wrap_socket(raw, server_hostname="localhost")
        s.settimeout(None)
        s.sendall(b"\x49")
        if s.recv(1) != b"\x49":
            raise RuntimeError("帧握手失败")
        self.s = s
        self.closed = False
        self.auth_ok = {}

    def auth(self, timeout: float = 10.0) -> None:
        # reader 必须先起:AUTH_OK 由 reader 分发到 pending slot。
        self.reader = threading.Thread(target=self._read_loop, name=f"rd-{self.device}", daemon=True)
        self.reader.start()
        ok = self.call(TYPE_AUTH, {"proto_version": 1, "method": "password",
                                   "username": self.user, "password": self.pw,
                                   "device_id": self.device}, timeout, expect=TYPE_AUTH_OK)
        self.auth_ok = ok

    def _send(self, typ: int, body: bytes, rid: int) -> None:
        with self.send_lock:
            if self.s is None:
                raise RuntimeError("未连接")
            frame = bytes([1, typ, 0, 0]) + rid.to_bytes(4, "big") + body
            self.s.sendall(len(frame).to_bytes(4, "big") + frame)

    @staticmethod
    def _read_exact(s: ssl.SSLSocket, n: int) -> bytes:
        out = b""
        while len(out) < n:
            chunk = s.recv(n - len(out))
            if not chunk:
                raise ConnectionError("连接关闭")
            out += chunk
        return out

    def _recv_frame(self) -> tuple[int, int, dict]:
        assert self.s is not None
        head = self._read_exact(self.s, 4)
        ln = struct.unpack(">I", head)[0]
        if ln < 8 or ln > 64 * 1024 * 1024:
            raise ConnectionError(f"帧长度异常 {ln}")
        data = self._read_exact(self.s, ln)
        typ, rid = data[1], struct.unpack(">I", data[4:8])[0]
        try:
            payload = json.loads(data[8:] or b"{}")
        except Exception:
            payload = {}
        return typ, rid, payload

    def _read_loop(self) -> None:
        try:
            while not self.closed:
                typ, rid, payload = self._recv_frame()
                if typ == TYPE_PING:
                    self._send(TYPE_PONG, json.dumps({"nonce": payload.get("nonce", "")}).encode(), rid)
                    continue
                if typ == TYPE_MSG:
                    with self.state_lock:
                        self.delivered += 1
                    continue
                with LOCK:
                    slot = self.pending.get(rid)
                if slot is not None:
                    slot["typ"] = typ
                    slot["payload"] = payload
                    slot["done"].set()
        except Exception as e:  # 关连接/解析失败
            self.fail(str(e))

    def fail(self, why: str) -> None:
        with self.state_lock:
            if self.closed:
                return
            self.closed = True
            self.err = why
        try:
            if self.s:
                self.s.close()
        except Exception:
            pass
        self.s = None
        with LOCK:
            slots = list(self.pending.values())
            self.pending.clear()
        for slot in slots:
            slot["typ"] = TYPE_ERR
            slot["payload"] = {"code": "CONN", "message": why}
            slot["done"].set()

    def close(self) -> None:
        self.fail("closed")

    # ---- 请求/应答 ----
    def call(self, typ: int, payload: dict, timeout: float = 10.0, expect: int = TYPE_MSG_ACK,
             start_reader: bool = True) -> dict:
        if self.closed or self.s is None:
            raise ConnectionError(self.err or "closed")
        with LOCK:
            self.rid += 1
            rid = self.rid
        slot = {"done": threading.Event(), "typ": 0, "payload": {}}
        with LOCK:
            self.pending[rid] = slot
        try:
            self._send(typ, json.dumps(payload).encode(), rid)
            if not slot["done"].wait(timeout):
                raise TimeoutError(f"{typ:#x} 超时")
            resp = slot["payload"]
            if slot["typ"] == TYPE_ERR:
                raise RuntimeError(str(resp.get("code") or resp.get("message") or "ERR"))
            if start_reader and slot["typ"] != expect:
                raise RuntimeError(f"应答帧型 {slot['typ']:#x},期望 {expect:#x}")
            return resp
        finally:
            with LOCK:
                self.pending.pop(rid, None)

    def reconnect(self, backoff: float = 1.0) -> bool:
        self.close()
        time.sleep(backoff)
        for _ in range(3):
            if STOP.is_set():
                return False
            try:
                self.connect()
                self.auth()
                return True
            except Exception as e:
                self.err = str(e)
                time.sleep(2.0)
        return False


class Load:
    def __init__(self, users: list[tuple[str, str]], convs: list[str], rate: float, duration_s: float):
        self.users = users          # [(username, device)]
        self.convs = convs          # 每两个用户一个 p2p 会话:convs[i]
        self.rate = rate
        self.duration_s = duration_s
        self.latencies: list[float] = []
        self.sent = 0
        self.acked = 0
        self.dups = 0
        self.errs: dict[str, int] = {}
        self.delivered = 0
        self.bytes_in = 0
        self.lock = threading.Lock()
        self.threads: list[threading.Thread] = []
        self.conns: list[FrameConn] = []

    def bump_err(self, code: str) -> None:
        with self.lock:
            self.errs[code] = self.errs.get(code, 0) + 1

    def take_latencies(self) -> tuple[list[float], int]:
        with self.lock:
            out, self.latencies = self.latencies, []
        return out, len(out)

    def worker(self, i: int) -> None:
        user, device = self.users[i]
        conv = self.convs[i // 2]
        interval = len(self.users) / self.rate
        fc = FrameConn(user, PASS, device)
        self.conns.append(fc)
        if not fc.reconnect(0.5):
            self.bump_err("dial-fail")
            return
        last_seq = 0
        last_ts = 0.0
        revoked = False
        sends = 0
        rnd = random.Random(1000 + i)
        next_at = now() + rnd.random() * interval
        while not STOP.is_set():
            if now() < next_at:
                time.sleep(min(0.2, max(0.01, next_at - now())))
                continue
            if fc.closed and not fc.reconnect(min(30.0, 1.0 + rnd.random() * 3)):
                self.bump_err("reconnect-fail")
                next_at = now() + 5
                continue
            body = f"soak-{device}-{sends}-{rnd.randrange(1 << 30):08x}"
            cmid = f"soak-{uuid.uuid4()}"
            t0 = time.perf_counter()
            try:
                ack = fc.call(TYPE_MSG, {"conv_id": conv, "client_msg_id": cmid, "kind": "text",
                                         "body": body, "ts_client": int(now() * 1000)})
                dt = (time.perf_counter() - t0) * 1000
                with self.lock:
                    self.sent += 1
                    self.latencies.append(dt)
                    if ack.get("status") == "duplicate":
                        self.dups += 1
                    else:
                        self.acked += 1
                last_seq = int(ack.get("seq") or 0)
                last_ts = now()
                revoked = False
                sends += 1
                # 每 ~120 次发送做一次编辑/撤回(保持 120s 窗口内)
                if sends % 120 == 0 and last_seq and now() - last_ts < 90:
                    try:
                        if rnd.random() < 0.5:
                            fc.call(TYPE_MSG, {"conv_id": conv, "kind": "edit", "seq": last_seq,
                                               "body": body + "-edited", "head": {}})
                        else:
                            fc.call(TYPE_MSG, {"conv_id": conv, "client_msg_id": f"soak-{uuid.uuid4()}",
                                               "kind": "revoke", "head": {"reply": last_seq}})
                            revoked = True
                    except Exception as e:
                        self.bump_err(f"editrevoke:{str(e)[:24]}")
            except Exception as e:
                self.bump_err(f"send:{str(e)[:32]}")
                if fc.closed and not fc.reconnect(2.0):
                    self.bump_err("reconnect-fail")
            next_at += interval

    def start(self) -> None:
        for i in range(len(self.users)):
            t = threading.Thread(target=self.worker, args=(i,), name=f"load-{i:02d}", daemon=True)
            t.start()
            self.threads.append(t)

    def counts(self) -> dict:
        with self.lock:
            delivered = sum(c.delivered for c in self.conns)
            recent = self.latencies[-5000:]
            return {"sent": self.sent, "acked": self.acked, "dups": self.dups,
                    "errors": dict(self.errs), "delivered": delivered,
                    "latency_samples": len(recent)}


def http_login(user: str, pw: str, device: str) -> dict:
    fc = FrameConn(user, pw, device)
    fc.connect()
    fc.auth()
    ok = fc.auth_ok
    fc.close()
    return ok


def http_login_retry(user: str, pw: str, device: str, timeout: float = 180.0) -> dict:
    """启动期重试:大库启动备份(VACUUM INTO)会短暂压住写路径,
    固定 10s 的 AUTH 超时会让 soak 直接退出并触发 systemd 重启循环。"""
    deadline = now() + timeout
    last = None
    while now() < deadline:
        try:
            return http_login(user, pw, device)
        except Exception as e:
            last = e
            time.sleep(2)
    raise RuntimeError(f"登录重试 {timeout:.0f}s 仍失败: {last}")


def wait_http(timeout: float = 30.0) -> None:
    deadline = now() + timeout
    while now() < deadline:
        try:
            st, _ = http_json("GET", "/healthz", timeout=2)
            if st == 200:
                return
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError("imtreed 未就绪")


def seed_sql(users: list[tuple[str, str, str, str]]) -> None:
    db = sqlite3.connect(DATA / "imtree.db", timeout=10)
    db.execute("PRAGMA busy_timeout=10000")
    for uid, name, pw, role in users:
        row = db.execute("SELECT id FROM users WHERE id=?", (uid,)).fetchone()
        if row:
            continue
        h = hashlib.sha256(pw.encode()).hexdigest()
        db.execute("INSERT INTO users(id,name,pass_hash,role,quota_bytes,created_at) VALUES(?,?,?,?,NULL,1)",
                   (uid, name, h, role))
    db.commit()
    db.close()


def prepare_users(n: int) -> list[tuple[str, str]]:
    """返回负载用户 (name, device)。"""
    users = []
    for i in range(1, n + 1):
        users.append((f"s{i:02d}", f"soak-{i:02d}"))
    return users


def create_pairs(users: list[tuple[str, str]]) -> list[str]:
    """每两个用户建一个 p2p 会话,返回 conv_id 列表。"""
    convs = []
    for i in range(0, len(users), 2):
        a = users[i][0]
        b = users[i + 1][0]
        ok = http_login(a, PASS, f"seed-{i:02d}")
        st, resp = http_json("POST", "/v1/convs", ok["access_token"],
                             {"type": "p2p", "members": [f"u-{b}"]})
        if st != 200 or not isinstance(resp, dict) or not resp.get("conv_id"):
            raise RuntimeError(f"建 p2p 失败 {a}-{b}: {st} {resp}")
        convs.append(resp["conv_id"])
    return convs


def prepare_users_all(n: int) -> list[tuple[str, str, str, str]]:
    rows = [(ADMIN[0], ADMIN[1], ADMIN[2], "admin"), (ALICE[0], ALICE[1], ALICE[2], "member"),
            (BOB[0], BOB[1], BOB[2], "member")]
    for i in range(1, n + 1):
        rows.append((f"u-s{i:02d}", f"s{i:02d}", PASS, "member"))
    return rows


def start_imtreed() -> subprocess.Popen:
    env = os.environ.copy()
    env.update({
        "GOMAXPROCS": "2",  # 与 ECS 2 vCPU 对齐(本机 32 核时避免 Go 运行时按核数虚增内存)
        "IMTREE_DATA_DIR": str(DATA),
        "IMTREE_LISTEN_ADDR": f"127.0.0.1:{HTTP_PORT}",
        "IMTREE_FRAME_ADDR": f"127.0.0.1:{FRAME_PORT}",
        "IMTREE_NODE_ADDR": f"127.0.0.1:{NODE_PORT}",
        "IMTREE_LIMIT_CONN": "100000", "IMTREE_LIMIT_MSG": "100000",
        "IMTREE_LIMIT_LOGIN": "100000", "IMTREE_LIMIT_HTTP": "100000",
    })
    cfg = DATA / "config.json"
    schema = os.environ.get("SOAK_SCHEMA", str(DATA.parent / "db"))
    cfg.write_text(json.dumps({"allowed_origins": [], "schema_dir": schema,
                               "tokens": {"access_ttl": "2h"},
                               "backup": {"every_hours": 24, "keep_copies": 3}}, indent=2))
    logf = open(DATA / "imtreed.log", "a")
    p = subprocess.Popen([str(BIN_IMTREED), "-config", str(cfg)], env=env, cwd=str(DATA),
                         stdout=logf, stderr=subprocess.STDOUT)
    (DATA / "imtreed.pid").write_text(str(p.pid))
    wait_http()
    return p


def start_echo(share_root: pathlib.Path) -> tuple[subprocess.Popen, int]:
    ensure_dir(share_root / "sub")
    (share_root / "hello.txt").write_text("hello from soak\n")
    (share_root / "sub" / "readme.txt").write_text("docs share\n")
    port = free_port()
    logf = open(DATA / "echo.log", "a")
    p = subprocess.Popen([sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1"],
                         cwd=str(share_root), stdout=logf, stderr=subprocess.STDOUT)
    for _ in range(50):
        if port_open(port):
            return p, port
        time.sleep(0.1)
    raise RuntimeError("echo 未就绪")


def start_node(echo_port: int) -> subprocess.Popen:
    share_root = DATA / "share-docs"
    crt = DATA / "pki" / "node-soak.crt"
    key = DATA / "pki" / "node-soak.key"
    if not crt.exists() or not key.exists():
        subprocess.run([str(BIN_CERTGEN), "-data", str(DATA), "-cn", "node-soak",
                        "-out", str(DATA / "pki" / "node-soak")], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    node_cfg = {
        "cloud_addr": f"127.0.0.1:{NODE_PORT}",
        "ca": str(DATA / "pki" / "root_ca.crt"),
        "node_id": "node-soak", "user": ALICE[1], "pass": ALICE[2],
        "cert": str(crt), "key": str(key),
        "svc_map": f"node:demo-http=127.0.0.1:{echo_port}",
        "webdav": {"root": str(share_root), "addr": "127.0.0.1:0"},
        "shares": [{"name": "docs", "path": str(share_root)}],
    }
    cfg = DATA / "node-soak.json"
    cfg.write_text(json.dumps(node_cfg, indent=2))
    cfg.chmod(0o600)
    env = os.environ.copy()
    for k in ("IMTREE_NODE_SHARES", "IMTREE_SVC_MAP", "IMTREE_WEBDAV_ROOT", "IMTREE_NODE_CONFIG"):
        env.pop(k, None)
    logf = open(DATA / "node.log", "a")
    p = subprocess.Popen([str(BIN_NODE), "-config", str(cfg)], cwd=str(DATA), env=env,
                         stdout=logf, stderr=subprocess.STDOUT)
    (DATA / "node.pid").write_text(str(p.pid))
    return p


def services_ok(token: str) -> tuple[bool, dict]:
    st, resp = http_json("GET", "/v1/services", token)
    if st != 200 or not isinstance(resp, dict):
        return False, {}
    svcs = resp.get("services") or []
    hit = [s for s in svcs if s.get("service_id") == "node:webdav" and s.get("node_id") == "node-soak"]
    st2, resp2 = http_json("GET", "/v1/shares", token)
    shares = (resp2 or {}).get("shares") if isinstance(resp2, dict) else []
    docs = [s for s in (shares or []) if s.get("name") == "docs" and s.get("node_id") == "node-soak"]
    ok = any(bool(s.get("node_online")) for s in hit) and any(bool(s.get("online")) for s in docs)
    return ok, {"services": len(svcs), "shares": len(shares or []), "webdav": len(hit), "docs": len(docs)}


def proc_stat(pidfile: pathlib.Path) -> dict:
    try:
        pid = int(pidfile.read_text().strip())
    except Exception:
        return {"pid": 0, "alive": False}
    try:
        os.kill(pid, 0)
    except OSError:
        return {"pid": pid, "alive": False}
    out = {"pid": pid, "alive": True}
    try:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmRSS:"):
                out["rss_kb"] = int(line.split()[1])
            elif line.startswith("Threads:"):
                out["threads"] = int(line.split()[1])
        out["fds"] = len(os.listdir(f"/proc/{pid}/fd"))
    except Exception:
        pass
    return out


def db_stat() -> dict:
    out = {}
    for name in ("imtree.db", "imtree.db-wal"):
        p = DATA / name
        out[name] = p.stat().st_size if p.exists() else 0
    return out


def p95(vals: list[float]) -> float:
    if not vals:
        return 0.0
    vals = sorted(vals)
    return vals[max(0, int(len(vals) * 0.95) - 1)]


def file_cycle(token: str) -> dict:
    content = os.urandom(64 * 1024)
    sha = hashlib.sha256(content).hexdigest()
    name = f"soak-file-{int(now())}.bin"
    st, init = http_json("POST", "/files", token, {"name": name, "size": len(content),
                                                   "sha256": sha, "chunk_size": len(content),
                                                   "mime": "application/octet-stream"})
    if st not in (200, 201) or not isinstance(init, dict) or not init.get("file_id"):
        return {"ok": False, "step": "initiate", "status": st}
    fid = init["file_id"]
    try:
        ctx = tls_ctx()
        conn = http.client.HTTPSConnection("127.0.0.1", HTTP_PORT, context=ctx, timeout=20)
        conn.request("PUT", f"/files/{fid}/chunks/0", body=content,
                     headers={"Authorization": "Bearer " + token, "Content-Type": "application/octet-stream"})
        r = conn.getresponse(); r.read(); conn.close()
        if r.status != 200:
            return {"ok": False, "step": "chunk", "status": r.status}
        st, comp = http_json("POST", f"/files/{fid}/complete", token, {})
        if st != 200:
            return {"ok": False, "step": "complete", "status": st}
        st, data = http_json("GET", f"/files/{fid}", token)
        if st != 200 or not isinstance(data, bytes) or len(data) != len(content):
            return {"ok": False, "step": "download", "status": st, "bytes": len(data) if isinstance(data, bytes) else 0}
        http_json("DELETE", f"/files/{fid}", token)
        return {"ok": True, "bytes": len(content)}
    except Exception as e:
        return {"ok": False, "step": "exception", "err": str(e)[:80]}


def final_checks(admin_token: str, normal_acked: int, sent: int) -> dict:
    out = {}
    try:
        st, audit = http_json("GET", "/v1/admin/audit?since_ts=0&limit=500", admin_token)
        out["audit_status"] = st
        out["audit_chain_ok"] = bool(audit.get("chain_ok")) if isinstance(audit, dict) else False
        out["audit_entries"] = len(audit.get("entries") or []) if isinstance(audit, dict) else 0
    except Exception as e:
        out["audit_error"] = str(e)
    try:
        db = sqlite3.connect(f"file:{DATA / 'imtree.db'}?mode=ro", uri=True, timeout=30)
        out["integrity"] = db.execute("PRAGMA integrity_check").fetchone()[0]
        out["foreign_key_violations"] = len(db.execute("PRAGMA foreign_key_check").fetchall())
        out["soak_message_rows"] = db.execute(
            "SELECT COUNT(*) FROM messages WHERE client_msg_id LIKE 'soak-%'").fetchone()[0]
        db.close()
    except Exception as e:
        out["db_error"] = str(e)
    out["normal_acked"] = normal_acked
    rows = out.get("soak_message_rows", -1)
    # ACK 丢失但服务端已落库 → rows > acked;ACK 成功但行不存在 → 真丢数据。
    out["data_loss"] = max(0, normal_acked - rows) if rows >= 0 else -1
    out["extra_rows"] = max(0, rows - sent) if rows >= 0 else -1
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration-hours", type=float, default=48)
    ap.add_argument("--clients", type=int, default=40)
    ap.add_argument("--rate", type=float, default=20.0, help="总消息速率 msg/s")
    ap.add_argument("--sample-min", type=float, default=15.0)
    ap.add_argument("--file-min", type=float, default=60.0, help="云盘循环间隔(分钟)")
    ap.add_argument("--refresh-min", type=float, default=110.0, help="access 续期间隔(分钟)")
    ap.add_argument("--node-restart-min", type=float, default=120.0, help="节点重启间隔(分钟)")
    ap.add_argument("--fresh", action="store_true")
    args = ap.parse_args()
    duration_s = args.duration_hours * 3600

    ensure_dir(DATA)
    ensure_dir(BIN)
    if args.fresh:
        assert now() > 0
        for name in ("imtree.db", "imtree.db-wal", "soak-state.json"):
            p = DATA / name
            if p.exists():
                if p.is_dir():
                    shutil.rmtree(p)
                else:
                    p.unlink()

    state_path = DATA / "soak-state.json"
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    state.setdefault("start_ts", now())
    state.setdefault("samples", 0)
    state.setdefault("incidents", [])
    state.setdefault("file_cycles", [])
    state.setdefault("refresh_ok", 0)

    log(f"启动 imtreed(data={DATA}, ports={HTTP_PORT}/{FRAME_PORT}/{NODE_PORT})")
    imtreed = start_imtreed()
    time.sleep(0.5)
    seed_sql(prepare_users_all(args.clients))
    # 需要 imtreed 建好 pki 后签节点证书
    users = prepare_users(args.clients)
    if state.get("convs"):
        convs = state["convs"]
    else:
        convs = create_pairs(users)
        state["convs"] = convs
        state_path.write_text(json.dumps(state, ensure_ascii=False, indent=1))

    echo_proc, echo_port = start_echo(DATA / "share-docs")
    node = start_node(echo_port)
    time.sleep(1)

    alice = http_login_retry(ALICE[1], ALICE[2], "soak-alice")
    token_holder = {"access": alice["access_token"], "refresh": alice.get("refresh_token", ""), "lock": threading.Lock()}
    admin = http_login_retry(ADMIN[1], ADMIN[2], "soak-admin")
    log(f"用户/会话就绪:users={len(users)} convs={len(convs)}")

    # 等节点注册
    deadline = now() + 90
    while now() < deadline:
        ok, info = services_ok(token_holder["access"])
        if ok:
            log(f"节点在线:{info}")
            break
        time.sleep(2)
    else:
        raise RuntimeError("节点 90s 未注册成功(看 node.log)")

    load = Load(users, convs, args.rate, duration_s)
    load.start()
    log(f"负载已起:clients={len(users)} rate={args.rate}/s duration={args.duration_hours}h")

    sample_s = max(30.0, args.sample_min * 60)
    next_sample = now() + sample_s
    next_file = now() + args.file_min * 60
    next_refresh = now() + args.refresh_min * 60
    next_node_restart = now() + args.node_restart_min * 60
    node_restarts = 0
    imtreed_restarts = 0
    node_proc = node
    metrics_path = DATA / "soak-metrics.jsonl"
    start_ts = state["start_ts"]
    last_counts = load.counts()

    try:
        while not STOP.is_set():
            time.sleep(1)
            # 崩溃监督(imtreed):记录后 5s 重启,继续采集
            if imtreed.poll() is not None:
                imtreed_restarts += 1
                inc = {"t": int(now()), "kind": "imtreed-exit", "rc": imtreed.returncode}
                state["incidents"].append(inc)
                log(f"!! imtreed 退出 rc={imtreed.returncode},5s 后重启")
                time.sleep(5)
                try:
                    imtreed = start_imtreed()
                except Exception as e:
                    log(f"!! imtreed 重启失败: {e}")
            if node_proc.poll() is not None:
                inc = {"t": int(now()), "kind": "node-exit", "rc": node_proc.returncode}
                state["incidents"].append(inc)
                log(f"!! node 退出 rc={node_proc.returncode},重启")
                time.sleep(2)
                try:
                    node_proc = start_node(echo_port)
                except Exception as e:
                    log(f"!! node 重启失败: {e}")

            t = now()
            if t >= next_refresh:
                next_refresh = t + 110 * 60
                try:
                    with token_holder["lock"]:
                        st, resp = http_json("POST", "/v1/token/refresh", "",
                                             {"refresh_token": token_holder["refresh"], "device_id": "soak-alice"})
                        if st == 200 and isinstance(resp, dict) and resp.get("access_token"):
                            token_holder["access"] = resp["access_token"]
                            token_holder["refresh"] = resp.get("refresh_token", token_holder["refresh"])
                            state["refresh_ok"] = state.get("refresh_ok", 0) + 1
                            log("access 续期成功")
                        else:
                            load.bump_err(f"refresh:{st}")
                            ok = http_login(ALICE[1], ALICE[2], "soak-alice")
                            token_holder["access"] = ok["access_token"]
                            token_holder["refresh"] = ok.get("refresh_token", "")
                            log("access 续期失败,已用密码重登")
                except Exception as e:
                    load.bump_err(f"refresh-exc:{str(e)[:24]}")
                    log(f"!! access 续期异常: {e}")
            if t >= next_file:
                next_file = t + 3600
                with token_holder["lock"]:
                    try:
                        res = file_cycle(token_holder["access"])
                    except Exception as e:
                        res = {"ok": False, "err": f"file_cycle: {e}"[:200]}
                res["t"] = int(t)
                state["file_cycles"] = (state.get("file_cycles") or [])[-99:] + [res]
                log(f"云盘循环:{res}")
                if not res.get("ok"):
                    load.bump_err("file-cycle")
            if t >= next_node_restart:
                next_node_restart = t + 2 * 3600
                node_restarts += 1
                log("节点重启(计划内,每 2h)")
                down0 = now()
                ok = False
                try:
                    try:
                        node_proc.terminate()
                        node_proc.wait(timeout=10)
                    except Exception:
                        pass
                    node_proc = start_node(echo_port)
                    while now() - down0 < 180:
                        ok, _ = services_ok(token_holder["access"])
                        if ok:
                            break
                        time.sleep(2)
                except Exception as e:
                    log(f"!! 节点重启异常: {e}")
                state["incidents"].append({"t": int(now()), "kind": "node-restart", "down_s": round(now() - down0, 1), "ok": ok})
                log(f"节点重启完成 ok={ok} down={now() - down0:.1f}s")
            if t >= next_sample:
                next_sample = t + sample_s
                lat, n = load.take_latencies()
                counts = load.counts()
                ok, sinfo = services_ok(token_holder["access"]) if token_holder["access"] else (False, {})
                health = False
                try:
                    health = http_json("GET", "/healthz", timeout=3)[0] == 200
                except Exception:
                    pass
                sample = {
                    "t": int(t), "elapsed_h": round((t - start_ts) / 3600, 2),
                    "imtreed": proc_stat(DATA / "imtreed.pid"), "node": proc_stat(DATA / "node.pid"),
                    "soak_pid": os.getpid(),
                    "db": db_stat(), "disk_avail_kb": shutil.disk_usage(DATA).free // 1024,
                    "p95_ms": round(p95(lat), 1), "lat_n": n,
                    "counts": counts, "services_ok": ok, "services": sinfo,
                    "health": health, "imtreed_restarts": imtreed_restarts,
                    "node_restarts_planned": node_restarts,
                    "host_uptime_s": int(float(open("/proc/uptime").read().split()[0])),
                    "file_cycles_ok": sum(1 for x in state.get("file_cycles", []) if x.get("ok")),
                    "refresh_ok": state.get("refresh_ok", 0),
                }
                with metrics_path.open("a") as f:
                    f.write(json.dumps(sample, ensure_ascii=False) + "\n")
                state["samples"] += 1
                state["last_sample"] = sample
                state["imtreed_restarts"] = imtreed_restarts
                state_path.write_text(json.dumps(state, ensure_ascii=False, indent=1))
                log(f"采样#{state['samples']} rss={sample['imtreed'].get('rss_kb')}KB "
                    f"fd={sample['imtreed'].get('fds')} p95={sample['p95_ms']}ms acked={counts['acked']} "
                    f"errs={counts['errors']} db={sample['db']['imtree.db'] // 1048576}MB")
                # 磁盘保护:可用 <4G 提前收尾(避免影响宿主)
                if sample["disk_avail_kb"] < 4 * 1024 * 1024:
                    state["incidents"].append({"t": int(t), "kind": "disk-low", "avail_kb": sample["disk_avail_kb"]})
                    log("!! 可用磁盘 <4G,提前收尾")
                    break
            if now() - start_ts >= duration_s:
                log("达到目标时长,收尾")
                break
    finally:
        STOP.set()
        for th in load.threads:
            th.join(timeout=3)
        for fc in load.conns:
            fc.close()

    log("运行结束,执行终检")
    counts = load.counts()
    # admin token 最初是在启动时取得的,48h 后 access TTL(2h)必然过期;
    # 终检前重新登录,否则 audit 会误报 401/chain_ok=false(本次首轮复跑即如此)。
    final_admin = admin
    try:
        final_admin = http_login_retry(ADMIN[1], ADMIN[2], "soak-admin-final")
    except Exception as e:
        log(f"!! 终检管理员登录失败,沿用旧 token: {e}")
    final = final_checks(final_admin["access_token"], counts["acked"], counts["sent"])
    final["sent"] = counts["sent"]
    summary = {"start_ts": int(start_ts), "end_ts": int(now()),
               "duration_h": round((now() - start_ts) / 3600, 2),
               "config": {"clients": args.clients, "rate": args.rate},
               "counts": counts, "final": final,
               "incidents": state.get("incidents", []),
               "imtreed_restarts": imtreed_restarts, "node_restarts_planned": node_restarts,
               "samples": state.get("samples", 0),
               "file_cycles": state.get("file_cycles", []),
               "refresh_ok": state.get("refresh_ok", 0),
               "host_uptime_s": int(float(open("/proc/uptime").read().split()[0]))}
    (DATA / "soak-summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1))
    log("SUMMARY " + json.dumps(final, ensure_ascii=False))
    log(f"报告: {DATA / 'soak-summary.json'} / 指标: {metrics_path}")

    for p in (node_proc, echo_proc, imtreed):
        try:
            p.terminate()
        except Exception:
            pass
    for p in (node_proc, echo_proc, imtreed):
        try:
            p.wait(timeout=10)
        except Exception:
            p.kill()


if __name__ == "__main__":
    main()
