#!/usr/bin/env python3
"""运维/灾难视角:故障注入与恢复验证(kill -9、备份恢复、旧库迁移、只读目录、证书、锁竞争)。

设计原则(为什么不接受「服务起来了就算过」):
  - 每条检查都落到可核对的数据事实:PULL 返回的消息集合、seq 连续性、
    client_msg_id 唯一性、审计链 chain_ok、manifest 逐表行数、库文件 sha256。
  - 失败注入后必须能区分两种结局:①fail fast(退出码非 0 + 错误可读 + **端口从未监听**);
    ②继续服务(比如证书热加载坏文件时用上一份可用证书)。二者都不许「半启动」。
  - 只在 /tmp 临时目录里折腾;绝不读写用户的真实 DataDir。

复用 scripts/e2e/journeys.py:build() 编二进制、start_gateway() 起首个网关、
seed_users() 造种子用户;Client 继承其 FrameClient 只把 CA/端口/超时参数化。

用法:
  python3 scripts/verify/ops/run.py                # 全部场景
  python3 scripts/verify/ops/run.py --only a,b     # 只跑指定场景
  python3 scripts/verify/ops/run.py --keep         # 保留现场(默认失败才保留)
退出码:0=全部 PASS(允许 SKIP/MANUAL);1=有 FAIL。
"""
import argparse
import glob
import hashlib
import http.client
import json
import os
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "scripts", "e2e"))
import journeys as J  # noqa: E402  (复用 e2e harness;模块级只定义常量)

WORK = tempfile.mkdtemp(prefix="imtree-ops-")
LOGS = os.path.join(WORK, "logs")
os.makedirs(LOGS, exist_ok=True)
PROCS = []      # [(Popen, logfile)] 便于 finally 统一收尸
RESULTS = []    # [{id,title,status,detail}]

CONV = "ops-a"  # 主场景共用的群会话


# ---------------------------------------------------------------- 结果记录

def _record(cid, title, status, detail=""):
    RESULTS.append({"id": cid, "title": title, "status": status, "detail": str(detail)})
    line = "  %-7s %-6s %s" % (cid, status, title)
    if detail:
        line += "  | " + str(detail)
    print(line, flush=True)


def check(cid, title, ok, detail=""):
    _record(cid, title, "PASS" if ok else "FAIL", detail)
    return bool(ok)


def skip(cid, title, why):
    _record(cid, title, "SKIP", why)


def manual(cid, title, why):
    _record(cid, title, "MANUAL", why)


def head(msg):
    print("\n== %s ==" % msg, flush=True)


# ---------------------------------------------------------------- 通用小工具

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def ports():
    return {"http": free_port(), "frame": free_port(), "node": free_port()}


def tcp_open(port, timeout=0.2):
    try:
        socket.create_connection(("127.0.0.1", port), timeout).close()
        return True
    except OSError:
        return False


def wait_port(port, timeout=25):
    end = time.time() + timeout
    while time.time() < end:
        if tcp_open(port):
            return True
        time.sleep(0.05)
    return False


def read_log(path, tail=1600):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()[-tail:]
    except OSError:
        return ""


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rm_tree(path):
    shutil.rmtree(path, ignore_errors=True)


def wipe_db(data_dir, filename="imtree.db"):
    """按 BACKUP.md §七 的「库没了」现场:主库 + WAL + SHM 一并清掉。"""
    for suffix in ("", "-wal", "-shm"):
        p = os.path.join(data_dir, filename + suffix)
        try:
            os.remove(p)
        except FileNotFoundError:
            pass


# ---------------------------------------------------------------- SQLite 读取

def connect_ro(path):
    # 只读 URI(与 internal/backup 的 mode=ro 同口径):不写归档文件。
    # 不加 immutable=1 —— 活库读要看见 WAL 里的最新提交,immutable 会绕过 WAL 读旧数据。
    return sqlite3.connect("file:%s?mode=ro" % path, uri=True, timeout=5)


def connect_rw(path, timeout=5):
    return sqlite3.connect(path, timeout=timeout)


def table_cols(path, table):
    c = connect_ro(path)
    try:
        return [r[1] for r in c.execute("PRAGMA table_info(%s)" % table)]
    finally:
        c.close()


def index_names(path):
    c = connect_ro(path)
    try:
        return {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index'")}
    finally:
        c.close()


def normal_tables(path):
    """与 internal/backup.manifest.tableCounts 同口径:跳过 sqlite_* 与 *_fts 影子表。"""
    c = connect_ro(path)
    try:
        names = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
    finally:
        c.close()
    return [n for n in names if not n.startswith("sqlite_") and "_fts" not in n]


def table_counts(path):
    c = connect_ro(path)
    try:
        out = {}
        for t in normal_tables(path):
            out[t] = c.execute('SELECT COUNT(*) FROM "%s"' % t.replace('"', '""')).fetchone()[0]
        return out
    finally:
        c.close()


def integrity_ok(path):
    c = connect_ro(path)
    try:
        return c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    finally:
        c.close()


def message_rows(path, conv=None):
    c = connect_ro(path)
    try:
        sql = ("SELECT conv_id, seq, sender_id, client_msg_id, kind, body FROM messages"
               + (" WHERE conv_id=?" if conv else "") + " ORDER BY conv_id, seq")
        return [tuple(r) for r in c.execute(sql, (conv,) if conv else ())]
    finally:
        c.close()


def count_where(path, where, args=()):
    c = connect_ro(path)
    try:
        return c.execute("SELECT COUNT(*) FROM messages WHERE " + where, args).fetchone()[0]
    finally:
        c.close()


# ---------------------------------------------------------------- HTTPS / 证书

def rest(method, path, body=None, token=None, http_port=None, data_dir=None,
         insecure=False, timeout=10):
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        assert data_dir, "非 insecure 模式必须给 data_dir 以取根 CA"
        ctx = ssl.create_default_context(cafile=os.path.join(data_dir, "pki", "root_ca.crt"))
        ctx.check_hostname = False
    conn = http.client.HTTPSConnection("127.0.0.1", http_port, context=ctx, timeout=timeout)
    headers = {"Authorization": "Bearer " + token} if token else {}
    data = json.dumps(body) if body is not None else None
    conn.request(method, path, body=data, headers=headers)
    r = conn.getresponse()
    raw = r.read()
    conn.close()
    return r.status, (json.loads(raw) if raw[:1] in (b"{", b"[") else raw)


def peer_fp(port, timeout=8):
    """取本次握手的对端叶证书 DER 的 sha256(与 tlsx.Fingerprint 同口径)。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection(("127.0.0.1", port), timeout)
    try:
        with ctx.wrap_socket(raw, server_hostname="localhost") as s:
            der = s.getpeercert(binary_form=True)
    finally:
        raw.close()
    if not der:
        raise RuntimeError("对端未提供证书")
    return hashlib.sha256(der).hexdigest()


def pem_fp(path):
    with open(path, "r", errors="replace") as f:
        pem = f.read()
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()


def gen_cert(outdir, cn):
    """openssl 现场生成一对自签证书;返回 (cert, key) 路径。"""
    os.makedirs(outdir, exist_ok=True)
    cert = os.path.join(outdir, "cert.pem")
    key = os.path.join(outdir, "key.pem")
    r = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "2", "-keyout", key, "-out", cert,
                        "-subj", "/CN=" + cn,
                        "-addext", "subjectAltName=IP:127.0.0.1"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("openssl 生成证书失败: " + (r.stderr or "")[-300:])
    return cert, key


# ---------------------------------------------------------------- 帧客户端

class Client(J.FrameClient):
    """继承 journeys.FrameClient 的帧编解码;只把 CA/端口/超时参数化,
    并把 recv 换成「整读」——kill -9 与锁等待场景下 recv 可能半包,按
    长度前缀严格读满才不会把一次超时误判成协议错误。"""

    def __init__(self, device, data_dir, frame_port, timeout=15):
        ctx = ssl.create_default_context(cafile=os.path.join(data_dir, "pki", "root_ca.crt"))
        ctx.check_hostname = False
        raw = socket.create_connection(("127.0.0.1", frame_port), timeout=timeout)
        self.s = ctx.wrap_socket(raw, server_hostname="localhost")
        self.s.settimeout(timeout)
        self.s.sendall(b"\x49")
        if self._read_exact(1) != b"\x49":
            raise RuntimeError("transport 握手失败(期望 0x49)")
        self.rid = 0
        self.device = device

    def _read_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.s.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("连接被对端关闭")
            buf += chunk
        return buf

    def recv(self):
        ln = struct.unpack(">I", self._read_exact(4))[0]
        data = self._read_exact(ln)
        return data[1], data[8:]


def login(data_dir, frame_port, user, pw, device, timeout=15):
    c = Client(device, data_dir, frame_port, timeout=timeout)
    ok = c.auth(user, pw)
    tok = ok.get("access_token", "")
    if not tok:
        c.close()
        raise RuntimeError("AUTH_OK 缺 access_token: %s" % json.dumps(ok)[:200])
    return c, tok


def send_msg(c, conv, cmid, body, rid_timeout=None):
    """发一条 MSG 并读一帧;返回 (type, payload_dict)。"""
    c.send(0x10, {"conv_id": conv, "client_msg_id": cmid, "kind": "text", "body": body})
    typ, pl = c.recv()
    try:
        return typ, json.loads(pl)
    except Exception:  # noqa: BLE001
        return typ, {"raw": pl[:120].decode("utf-8", "replace")}


def pull_all(c, conv, limit=200):
    out, since, guard = [], 0, 0
    while True:
        guard += 1
        if guard > 200:
            raise RuntimeError("PULL 分页未收敛(>200 页)")
        c.send(0x12, {"conv_id": conv, "since_seq": since, "limit": limit})
        typ, pl = c.recv()
        if typ != 0x13:
            raise RuntimeError("PULL_RESP 期望 0x13,得 0x%02X %s" % (typ, pl[:160]))
        r = json.loads(pl)
        msgs = r.get("messages") or []
        out.extend(msgs)
        if not r.get("has_more") or not msgs:
            return out
        since = msgs[-1]["seq"]


def audit_of(data_dir, http_port, token):
    st, out = rest("GET", "/v1/admin/audit?since_ts=0&limit=500", token=token,
                   http_port=http_port, data_dir=data_dir)
    if st != 200:
        raise RuntimeError("GET /v1/admin/audit → %s %s" % (st, str(out)[:200]))
    return out


def admin_token(data_dir, http_port, frame_port):
    c, tok = login(data_dir, frame_port, "admin", "adminpw", "ops-admin-%d" % int(time.time() * 1000 % 1e9))
    c.close()
    return tok


def create_conv(data_dir, http_port, token, conv, members):
    st, out = rest("POST", "/v1/admin/convs",
                   {"conv_id": conv, "type": "grp", "members": members},
                   token=token, http_port=http_port, data_dir=data_dir)
    if st != 200:
        raise RuntimeError("建会话 %s: %s %s" % (conv, st, str(out)[:200]))


# ---------------------------------------------------------------- 进程生命周期

def base_env(data_dir, prt, extra=None):
    env = os.environ.copy()
    env.update({
        "IMTREE_DATA_DIR": data_dir,
        "IMTREE_LISTEN_ADDR": "127.0.0.1:%d" % prt["http"],
        "IMTREE_FRAME_ADDR": "127.0.0.1:%d" % prt["frame"],
        "IMTREE_NODE_ADDR": "127.0.0.1:%d" % prt["node"],
        "IMTREE_LIMIT_CONN": "200",   # 故障注入有连发,别被默认 5/min 误伤
        "IMTREE_LIMIT_MSG": "10000",
        "IMTREE_LIMIT_LOGIN": "1000",
        "IMTREE_LIMIT_HTTP": "10000",
        # 宿主环境可能残留在跑 e2e/线上配置:显式清空,保证本脚本 hermetic
        "IMTREE_TLS_CERT_FILE": "",
        "IMTREE_TLS_KEY_FILE": "",
    })
    env.update(extra or {})
    return env


def spawn(data_dir, prt, log_name, extra_env=None, wait_frame=True, timeout=30):
    path = os.path.join(LOGS, log_name + ".log")
    logf = open(path, "w")
    p = subprocess.Popen([os.path.join(J.BASE, "imtreed")], env=base_env(data_dir, prt, extra_env),
                         cwd=REPO, stdout=logf, stderr=subprocess.STDOUT)
    PROCS.append((p, logf))
    if wait_frame and not wait_port(prt["frame"], timeout):
        raise RuntimeError("imtreed 未在 %ss 内就绪:%s" % (timeout, read_log(path, 800)))
    return p, path


def stop(p, timeout=15):
    if p.poll() is not None:
        return
    p.terminate()
    try:
        p.wait(timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait(5)


def flush_logs():
    for _, f in PROCS:
        if f is None:
            continue
        try:
            f.flush()
        except Exception:  # noqa: BLE001
            pass


def expect_start_failure(data_dir, prt, log_name, extra_env=None, timeout=25):
    """启动必须失败:进程自行退出(非 0)+ 端口在存活期间从未监听 + 错误可读。

    返回 dict(exited, code, listened, log)。listened 用 50ms 轮询整个存活窗口,
    这样「起过一次监听再自杀」的半启动也会被抓到。
    """
    p, path = spawn(data_dir, prt, log_name, extra_env=extra_env, wait_frame=False)
    listened = False
    end = time.time() + timeout
    while time.time() < end and p.poll() is None:
        if tcp_open(prt["http"], 0.05) or tcp_open(prt["frame"], 0.05):
            listened = True
        time.sleep(0.05)
    if p.poll() is None:
        p.kill()
        p.wait(5)
        flush_logs()
        return {"exited": False, "code": None, "listened": listened, "log": read_log(path)}
    flush_logs()
    return {"exited": True, "code": p.returncode, "listened": listened, "log": read_log(path)}


# ---------------------------------------------------------------- 场景 A:kill -9

def scenario_a():
    """SIGKILL 打断写入中途 → 重启后「已 ACK 的」零丢失、seq 连续、审计链仍真。"""
    head("A. kill -9 后重启(进程崩溃 / WAL 恢复)")
    J.BASE = os.path.join(WORK, "main")
    os.makedirs(J.BASE, exist_ok=True)
    J.PORTS.update(ports())
    J.build()
    J.start_gateway()          # 复用 journeys:起网关(wait frame 端口)
    # journeys 自己管进程(J.PROCS);本脚本杀进程走 PROCS[-1],必须把网关登记进来,
    # 否则 PROCS 为空 → IndexError(第一次跑就是这么挂的)。
    for pgw in J.PROCS:
        PROCS.append((pgw, None))
    J.seed_users()             # 复用 journeys:造 admin/alice/bob
    data = os.path.join(J.BASE, "data")
    prt = dict(J.PORTS)
    dbp = os.path.join(data, "imtree.db")

    tok = admin_token(data, prt["http"], prt["frame"])
    create_conv(data, prt["http"], tok, CONV, ["u-alice", "u-bob"])

    c, _ = login(data, prt["frame"], "alice", "alicepw", "ops-kill-alice")
    acked, errs = [], []
    lock = threading.Lock()

    def burst():
        try:
            for i in range(80):
                typ, pl = send_msg(c, CONV, "kill-%03d" % i, "kill body %03d" % i)
                if typ == 0x11:
                    with lock:
                        acked.append({"cmid": "kill-%03d" % i, "seq": int(pl["seq"]),
                                      "body": "kill body %03d" % i})
                else:
                    with lock:
                        errs.append("i=%d type=0x%02X %s" % (i, typ, pl))
                    return
                time.sleep(0.004)
        except Exception as e:  # noqa: BLE001  kill 时 socket 必断,属预期
            with lock:
                errs.append("发送中断(预期): %r" % e)

    th = threading.Thread(target=burst, daemon=True)
    th.start()
    end = time.time() + 10
    while time.time() < end and len(acked) < 15:
        time.sleep(0.02)
    killed_at = len(acked)
    live = PROCS[-1][0]
    live.kill()                # SIGKILL:不给优雅关停、不 checkpoint
    live.wait(10)
    th.join(5)
    try:
        c.close()
    except Exception:  # noqa: BLE001
        pass
    flush_logs()

    check("A1", "SIGKILL 确实生效(退出码 -9)", live.returncode == -9,
          "rc=%s 杀死时已 ACK=%d 条" % (live.returncode, killed_at))
    time.sleep(1.2)            # 让重启后的首备文件名(秒级)不与上一份撞名
    p, _ = spawn(data, prt, "a-restart")
    tok2 = admin_token(data, prt["http"], prt["frame"])
    c2, _ = login(data, prt["frame"], "bob", "bobpw", "ops-kill-bob")
    pulled = pull_all(c2, CONV)
    c2.close()

    by_cmid = {m.get("client_msg_id"): m for m in pulled}
    missing = [a for a in acked if by_cmid.get(a["cmid"], {}).get("seq") != a["seq"]]
    bad_body = [a for a in acked
                if by_cmid.get(a["cmid"], {}).get("body") != a["body"]]
    check("A2", "已确认(ACK)消息零丢失、seq/正文逐条一致",
          acked and not missing and not bad_body,
          "acked=%d pulled=%d missing=%d body_diff=%d send_err=%d" % (
              len(acked), len(pulled), len(missing), len(bad_body), len(errs)))

    seqs = sorted(int(m["seq"]) for m in pulled)
    contiguous = bool(seqs) and seqs == list(range(1, len(seqs) + 1))
    check("A3", "重启后 seq 连续无空洞(1..max)", contiguous,
          "n=%d min=%s max=%s" % (len(seqs), seqs[0] if seqs else None, seqs[-1] if seqs else None))

    cmids = [m.get("client_msg_id") for m in pulled]
    no_dup = len(cmids) == len(set(cmids)) and len(seqs) == len(set(seqs))
    rows = message_rows(dbp, CONV)
    check("A4", "重启后无重复消息(cmid/seq 唯一,库行数 == max seq)",
          no_dup and len(rows) == len(seqs),
          "cmid=%d uniq=%d rows=%d" % (len(cmids), len(set(cmids)), len(rows)))

    au = audit_of(data, prt["http"], tok2)
    aseqs = sorted(int(e["seq"]) for e in au.get("entries") or [])
    a_contig = bool(aseqs) and aseqs == list(range(aseqs[0], aseqs[0] + len(aseqs)))
    check("A5", "审计链 chain_ok 仍真,审计 seq 无重无洞",
          au.get("chain_ok") is True and a_contig,
          "chain_ok=%s entries=%d %s..%s reason=%s" % (
              au.get("chain_ok"), len(aseqs), aseqs[0] if aseqs else None,
              aseqs[-1] if aseqs else None, au.get("chain_reason")))

    check("A6", "崩溃恢复后库完整性 integrity_check=ok",
          integrity_ok(dbp), "messages=%d" % len(rows))
    return {"data": data, "ports": prt, "proc": p, "token": tok2, "baseline": rows}


# ---------------------------------------------------------------- 场景 B:备份 / 恢复

def backup_dir(data_dir):
    # main.go 写的是 DataDir/backups;RUNBOOK/BACKUP.md 写 DataDir/backup/。
    # 两个都认(文档与实现命名不一致本身是待修项),优先实际实现。
    for name in ("backups", "backup"):
        d = os.path.join(data_dir, name)
        if os.path.isdir(d):
            return d
    return os.path.join(data_dir, "backups")


def wait_backup(data_dir, timeout=90):
    """等启动首备落盘(db + manifest 成对)。返回 (db_path, manifest_path)。"""
    end = time.time() + timeout
    while time.time() < end:
        d = backup_dir(data_dir)
        # 取**最新**一份:首个启动也会立刻做一次空库冷备,拿最旧的会对着空快照对账
        # (首次跑就是这么误报 B2/B5 的)。
        for m in sorted(glob.glob(os.path.join(d, "imtree-*.db.manifest.json")), reverse=True):
            db = m[: -len(".manifest.json")]
            if os.path.exists(db):
                return db, m
        time.sleep(0.2)
    return None, None


def scalar(path, sql, args=()):
    c = connect_ro(path)
    try:
        return c.execute(sql, args).fetchone()[0]
    finally:
        c.close()


def restore_backup(backup_db, data_dir, filename="imtree.db"):
    """BACKUP.md §七 第 3 步:停服 → 恢复文件放到 DataDir 并改名为 DB.Filename。"""
    wipe_db(data_dir, filename)
    dest = os.path.join(data_dir, filename)
    shutil.copy2(backup_db, dest)
    os.chmod(dest, 0o600)
    return dest


def scenario_b(main):
    """L1 冷备 → 坏库/删库 → 恢复:恢复后数据与审计链与备份时点一致。"""
    head("B. 备份 → 坏库/删库 → 恢复(BACKUP.md §七)")
    data, prt, baseline = main["data"], main["ports"], main["baseline"]
    dbp = os.path.join(data, "imtree.db")

    bpath, mpath = wait_backup(data)
    if not bpath:
        check("B1", "启动冷备产出 db+manifest", False,
              "90s 内未见 manifest;backup 日志: %s" % read_log(os.path.join(LOGS, "a-restart.log"), 500))
        return
    man = json.load(open(mpath))
    check("B1", "冷备 db+manifest 成对,sha256/size/integrity 与清单一致",
          sha256_file(bpath) == man.get("sha256")
          and os.path.getsize(bpath) == man.get("size_bytes")
          and man.get("integrity_ok") is True and integrity_ok(bpath),
          "%s size=%d" % (os.path.basename(bpath), os.path.getsize(bpath)))

    counts = table_counts(bpath)
    check("B2", "清单逐表行数与备份实测一致(对账全绿)",
          counts == man.get("table_counts") and counts.get("messages", 0) > 0,
          "tables=%d messages=%s audit=%s" % (
              len(counts), counts.get("messages"), counts.get("audit_log")))

    # 负面自检:对账手段本身必须能发现坏备份(否则 B1/B2 全绿也无意义)
    tamper = os.path.join(WORK, "tamper.db")
    shutil.copy2(bpath, tamper)
    with open(tamper, "r+b") as f:
        f.seek(os.path.getsize(tamper) // 2)
        b = f.read(1)
        f.seek(-1, os.SEEK_CUR)
        f.write(bytes([b[0] ^ 0xFF]))
    check("B3", "对账能识别被篡改的备份(sha256 不一致)",
          sha256_file(tamper) != man.get("sha256"),
          "篡改后 sha 前缀=%s" % sha256_file(tamper)[:12])
    os.remove(tamper)

    # ---- B4 坏库:主库被垃圾字节覆盖 → 必须 fail fast,不得半启动
    stop(main["proc"])
    flush_logs()
    wipe_db(data)                      # 先清掉 -wal/-shm,让"坏库"只由主库字节决定
    with open(dbp, "wb") as f:
        f.write(b"NOT-A-SQLITE-DATABASE\n" * 256)
    r = expect_start_failure(data, prt, "b-corrupt")
    readable = ("store:" in r["log"]) or ("database" in r["log"].lower())
    check("B4", "坏库启动 fail fast:非 0 退出 + 错误可读 + 端口从未监听",
          r["exited"] and r["code"] not in (0, None) and not r["listened"] and readable,
          "rc=%s listened=%s err=%s" % (r["code"], r["listened"],
                                        (r["log"].strip().splitlines() or [""])[-1][:120]))

    # ---- B5 恢复(坏库场景):按 BACKUP.md §七 恢复
    time.sleep(1.2)
    restore_backup(bpath, data)
    p, _ = spawn(data, prt, "b-restored")
    rows = message_rows(dbp, CONV)
    total_msgs = scalar(dbp, "SELECT COUNT(*) FROM messages")
    man_msgs = (man.get("table_counts") or {}).get("messages")
    check("B5", "恢复后消息逐行等于备份时点(零丢失/零重复)",
          rows == baseline and total_msgs == man_msgs,
          "restored=%d total=%d baseline=%d manifest=%s" % (
              len(rows), total_msgs, len(baseline), man_msgs))

    # ---- B6 恢复后审计链:完整、连续、无丢失
    tok = admin_token(data, prt["http"], prt["frame"])
    au = audit_of(data, prt["http"], tok)
    n_audit = scalar(dbp, "SELECT COUNT(*) FROM audit_log")
    max_seq = scalar(dbp, "SELECT COALESCE(MAX(seq),0) FROM audit_log")
    man_audit = (man.get("table_counts") or {}).get("audit_log", 0)
    check("B6", "恢复后审计链 chain_ok 且审计行数≥清单、seq 连续",
          au.get("chain_ok") is True and n_audit >= man_audit and max_seq == n_audit,
          "chain_ok=%s audit=%d manifest=%d max_seq=%s" % (
              au.get("chain_ok"), n_audit, man_audit, max_seq))

    # ---- B7 删库场景:主库/WAL/SHM 全删 → 同一份冷备恢复
    stop(p)
    flush_logs()
    wipe_db(data)
    gone = not os.path.exists(dbp)
    time.sleep(1.2)
    restore_backup(bpath, data)
    p2, _ = spawn(data, prt, "b-deleted")
    rows2 = message_rows(dbp, CONV)
    check("B7", "删库(含 -wal/-shm)后恢复:行级结果与坏库恢复完全一致",
          gone and rows2 == baseline and integrity_ok(dbp),
          "db_gone=%s rows=%d/%d" % (gone, len(rows2), len(baseline)))

    # ---- B8 恢复后仍可写:seq 从备份时点继续,链继续增长
    c, _ = login(data, prt["frame"], "alice", "alicepw", "ops-post-restore")
    max_before = max(r[1] for r in baseline)
    typ, pl = send_msg(c, CONV, "post-restore-1", "after restore")
    c.close()
    tok2 = admin_token(data, prt["http"], prt["frame"])
    au2 = audit_of(data, prt["http"], tok2)
    check("B8", "恢复后可写:ACK seq=max+1 且审计链继续有效",
          typ == 0x11 and int(pl.get("seq", -1)) == max_before + 1
          and count_where(dbp, "client_msg_id=?", ("post-restore-1",)) == 1
          and au2.get("chain_ok") is True,
          "type=0x%02X seq=%s expect=%d chain_ok=%s" % (
              typ, pl.get("seq"), max_before + 1, au2.get("chain_ok")))
    stop(p2)
    flush_logs()
    return {"backup": bpath, "manifest": man}


# ---------------------------------------------------------------- 场景 C:旧库迁移

# 用「当前 schema 手工删掉新列」模拟存量旧库(仓库 git 历史里没有独立旧 schema 文件)。
DOWNGRADE_COLS = [
    ("messages", "rev"), ("messages", "updated_at"),
    ("conversations", "name"), ("conversations", "rev"),
    ("files", "chunk_size"),
    ("users", "disabled"), ("users", "disabled_at"),
    ("invites", "redeemed_at"),
]
DOWNGRADE_IDX = ["ix_messages_rev", "ix_messages_client_msg", "ux_users_name"]


def build_old_db(src, dest):
    """把当前库降级成旧形态:删新列、删新索引、恢复旧的永久 UNIQUE 幂等索引。

    返回 (已删列表, 拒绝列表)。SQLite 的 DROP COLUMN 对部分带 CHECK/被引用的列
    会拒绝——如实记录,不假装成功。
    """
    shutil.copy2(src, dest)
    os.chmod(dest, 0o600)
    con = sqlite3.connect(dest, isolation_level=None, timeout=10)
    dropped, refused = [], []
    try:
        for idx in DOWNGRADE_IDX:
            con.execute("DROP INDEX IF EXISTS %s" % idx)
        for table, col in DOWNGRADE_COLS:
            try:
                con.execute("ALTER TABLE %s DROP COLUMN %s" % (table, col))
                dropped.append("%s.%s" % (table, col))
            except sqlite3.Error as e:  # 记录原因,不掩盖
                refused.append("%s.%s:%s" % (table, col, e))
        con.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_messages_client_msg "
                    "ON messages(conv_id, client_msg_id)")
        con.execute("PRAGMA user_version = 1")
    finally:
        con.close()
    return dropped, refused


def scenario_c(backup_db):
    """旧库(缺列/旧索引)→ Open 自动补列:数据不丢、幂等窗索引被放宽、链仍真。"""
    head("C. 旧库迁移(自动补列/补索引)")
    if sqlite3.sqlite_version_info < (3, 35, 0):
        skip("C1", "旧库降级模拟", "python sqlite3 %s < 3.35,DROP COLUMN 不可用"
             % sqlite3.sqlite_version)
        return
    data = os.path.join(WORK, "c", "data")
    os.makedirs(data, exist_ok=True)
    dbp = os.path.join(data, "imtree.db")
    dropped, refused = build_old_db(backup_db, dbp)

    cols_old = {t: table_cols(dbp, t) for t in ("messages", "conversations", "files", "users", "invites")}
    gone = [c for t, c in DOWNGRADE_COLS if c not in cols_old[t]]
    old_idx = index_names(dbp)
    ok_shape = ("messages.rev" in dropped and "conversations.name" in dropped
                and len(dropped) >= 3
                and "ux_messages_client_msg" in old_idx
                and "ix_messages_client_msg" not in old_idx)
    check("C1", "旧库形态构造成功(新列已删 + 旧 UNIQUE 幂等索引)",
          ok_shape,
          "dropped=%d gone=%d %s refused=%s" % (
              len(dropped), len(gone), ",".join(dropped), ";".join(refused) or "无"))
    if not ok_shape:
        return

    rows0 = message_rows(dbp, CONV)
    counts0 = table_counts(dbp)
    maxseq0 = max(r[1] for r in rows0)

    prt = ports()
    p, _ = spawn(data, prt, "c-migrated")
    cols_now = {t: table_cols(dbp, t) for t in ("messages", "conversations", "files", "users", "invites")}
    need = {"messages": ["rev", "updated_at"], "conversations": ["name", "rev"],
            "files": ["chunk_size"], "users": ["disabled", "disabled_at"],
            "invites": ["redeemed_at"]}
    absent = ["%s.%s" % (t, c) for t, cs in need.items() for c in cs if c not in cols_now[t]]
    check("C2", "Open 后自动补齐全部目标列(8 列)", not absent,
          "缺=%s" % (absent or "无"))

    idx_now = index_names(dbp)
    check("C3", "迁移修正索引:ix_messages_client_msg 建、旧 ux_ 删、ux_users_name 建",
          "ix_messages_client_msg" in idx_now and "ux_messages_client_msg" not in idx_now
          and "ux_users_name" in idx_now and "ix_messages_rev" in idx_now,
          "idx=%d" % len(idx_now))

    rows1 = message_rows(dbp, CONV)
    counts1 = table_counts(dbp)
    drift = {t: (counts0[t], counts1.get(t)) for t in counts0
             if t != "audit_log" and counts0[t] != counts1.get(t)}
    check("C4", "迁移后业务表零丢失(消息逐行一致、其它表行数不变)",
          rows1 == rows0 and not drift,
          "rows=%d/%d drift=%s" % (len(rows1), len(rows0), drift or "无"))

    c, _ = login(data, prt["frame"], "alice", "alicepw", "ops-mig-alice")
    pulled = pull_all(c, CONV)
    pulled_t = sorted((int(m["seq"]), m.get("client_msg_id"), m.get("body")) for m in pulled)
    snap_t = sorted((r[1], r[3], r[5]) for r in rows0)
    tok = admin_token(data, prt["http"], prt["frame"])
    au = audit_of(data, prt["http"], tok)
    check("C5", "迁移后 PULL 逐条一致、seq 连续、审计链 chain_ok",
          pulled_t == snap_t and [x[0] for x in pulled_t] == list(range(1, len(pulled_t) + 1))
          and au.get("chain_ok") is True,
          "pulled=%d snapshot=%d chain_ok=%s" % (len(pulled_t), len(snap_t), au.get("chain_ok")))

    typ, pl = send_msg(c, CONV, "mig-new-1", "written on migrated schema")
    typ2, pl2 = send_msg(c, CONV, "mig-new-1", "written on migrated schema")  # 同 cmid 重发
    c.close()
    n_cmid = count_where(dbp, "client_msg_id=?", ("mig-new-1",))
    au2 = audit_of(data, prt["http"], admin_token(data, prt["http"], prt["frame"]))
    check("C6", "迁移后新写入可用且幂等:同 cmid 不重复、seq 不跳、链仍真",
          typ == 0x11 and int(pl.get("seq", -1)) == maxseq0 + 1
          and typ2 == 0x11 and int(pl2.get("seq", -1)) == maxseq0 + 1
          and pl2.get("status") == "duplicate" and n_cmid == 1
          and au2.get("chain_ok") is True,
          "seq=%s/%s status=%s rows=%d chain_ok=%s" % (
              pl.get("seq"), pl2.get("seq"), pl2.get("status"), n_cmid, au2.get("chain_ok")))

    stop(p)
    flush_logs()


# ---------------------------------------------------------------- 场景 D:目录不可写

def scenario_d(backup_db):
    """DataDir 不可写(非目录 / 只读目录 / 只读目录+既有库):fail fast、不半启动。"""
    head("D. 数据目录不可写(只读目录 / 非目录)")
    root = os.path.join(WORK, "d")
    os.makedirs(root, exist_ok=True)

    # D1 DataDir 的父路径是普通文件 → MkdirAll 必失败(与权限无关,root 下同样有效)
    blocker = os.path.join(root, "blocker")
    with open(blocker, "w") as f:
        f.write("not a dir\n")
    r = expect_start_failure(os.path.join(blocker, "data"), ports(), "d1-parent-file")
    readable = ("创建数据目录" in r["log"]) or ("not a directory" in r["log"].lower())
    check("D1", "DataDir 父路径非目录 → 非 0 退出、错误可读、端口从未监听",
          r["exited"] and r["code"] not in (0, None) and not r["listened"] and readable,
          "rc=%s listened=%s err=%s" % (r["code"], r["listened"],
                                        (r["log"].strip().splitlines() or [""])[-1][:110]))

    # D2 只读目录(空库):非 root 用 chmod 0555;root 下 DAC 不生效,改用只读文件系统 /proc
    if os.geteuid() == 0:
        d2, how = "/proc/imtree-ops-ro/data", "只读文件系统 /proc(root 环境替代 0555)"
    else:
        d2 = os.path.join(root, "ro-empty")
        os.makedirs(d2, exist_ok=True)
        os.chmod(d2, 0o555)
        how = "chmod 0555 空目录"
    r2 = expect_start_failure(d2, ports(), "d2-readonly-empty")
    low = r2["log"].lower()
    readable2 = any(k in r2["log"] for k in ("store:", "无法", "创建数据目录", "配置")) or \
        any(k in low for k in ("read-only", "readonly", "permission", "unable to open", "denied"))
    check("D2", "只读目录(无库)→ fail fast、错误可读、未监听",
          r2["exited"] and r2["code"] not in (0, None) and not r2["listened"] and readable2,
          "手法=%s rc=%s listened=%s err=%s" % (
              how, r2["code"], r2["listened"],
              (r2["log"].strip().splitlines() or [""])[-1][:110]))

    # D3 只读目录 + 既有库:必须失败,且库文件字节不变(无半写/无迁移半途)
    if os.geteuid() == 0:
        skip("D3", "只读目录 + 既有库", "root 无视 DAC 权限;本项需以普通用户执行")
    else:
        d3 = os.path.join(root, "ro-db")
        os.makedirs(d3, exist_ok=True)
        db3 = os.path.join(d3, "imtree.db")
        shutil.copy2(backup_db, db3)
        os.chmod(db3, 0o444)
        before = sha256_file(db3)
        os.chmod(d3, 0o555)
        r3 = expect_start_failure(d3, ports(), "d3-readonly-db")
        after = sha256_file(db3)
        check("D3", "只读目录+既有库 → fail fast 且库文件 sha256 未变(无半写)",
              r3["exited"] and r3["code"] not in (0, None) and not r3["listened"]
              and before == after,
              "rc=%s listened=%s sha_unchanged=%s err=%s" % (
                  r3["code"], r3["listened"], before == after,
                  (r3["log"].strip().splitlines() or [""])[-1][:100]))
        os.chmod(d3, 0o755)

    manual("D4", "真磁盘满(ENOSPC)",
           "需 root 挂小 tmpfs/loop 设备;脚本内不做特权挂载。手工步骤见 README「人工确认项」")


# ---------------------------------------------------------------- 场景 E:证书

def wait_peer_fp(port, timeout=12):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            return peer_fp(port)
        except OSError as e:  # 监听可能比帧口晚一拍
            last = e
            time.sleep(0.1)
    raise RuntimeError("取对端证书指纹超时: %r" % last)


def http_healthz(http_port, conn=None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    c = conn or http.client.HTTPSConnection("127.0.0.1", http_port, context=ctx, timeout=8)
    c.request("GET", "/healthz")
    r = c.getresponse()
    body = r.read()
    return r.status, body, c


def scenario_e():
    """非法 PEM 启动必败;运行中换证书 → 新连接用新证书、旧连接不断;换坏 → 用上一份。"""
    head("E. 证书(非法 PEM / 运行中热替换)")
    if not shutil.which("openssl"):
        skip("E0", "证书场景", "环境缺 openssl,无法现场签发测试证书")
        return
    root = os.path.join(WORK, "e")
    data = os.path.join(root, "data")
    os.makedirs(data, exist_ok=True)
    cert1, key1 = gen_cert(os.path.join(root, "one"), "imtree-ops-1")
    cert2, key2 = gen_cert(os.path.join(root, "two"), "imtree-ops-2")
    fp1, fp2 = pem_fp(cert1), pem_fp(cert2)

    # E0 只配证书不配私钥 → Validate 拒绝(不静默回落自签)
    r0 = expect_start_failure(data, ports(), "e0-partial",
                              extra_env={"IMTREE_TLS_CERT_FILE": cert1})
    check("E0", "只配 cert_file 不配 key_file → 启动拒绝",
          r0["exited"] and r0["code"] not in (0, None) and not r0["listened"]
          and "同时配置" in r0["log"],
          "rc=%s err=%s" % (r0["code"], (r0["log"].strip().splitlines() or [""])[-1][:110]))

    # E1 非法 PEM(半截/非 base64)→ NewReloader 立即报错,启动失败
    bad = os.path.join(root, "bad")
    os.makedirs(bad, exist_ok=True)
    with open(os.path.join(bad, "cert.pem"), "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\nnot-base64!!!\n-----END CERTIFICATE-----\n")
    with open(os.path.join(bad, "key.pem"), "w") as f:
        f.write("not a private key\n")
    r1 = expect_start_failure(data, ports(), "e1-badpem", extra_env={
        "IMTREE_TLS_CERT_FILE": os.path.join(bad, "cert.pem"),
        "IMTREE_TLS_KEY_FILE": os.path.join(bad, "key.pem")})
    check("E1", "非法 PEM → 启动失败(tlsx 错误可读、端口从未监听)",
          r1["exited"] and r1["code"] not in (0, None) and not r1["listened"]
          and "tlsx" in r1["log"],
          "rc=%s err=%s" % (r1["code"], (r1["log"].strip().splitlines() or [""])[-1][:110]))

    # E2 合法外部证书生效
    prt = ports()
    p, _ = spawn(data, prt, "e2-valid", extra_env={
        "IMTREE_TLS_CERT_FILE": cert1, "IMTREE_TLS_KEY_FILE": key1})
    got = wait_peer_fp(prt["http"])
    check("E2", "外部证书生效:握手指纹 == 配置证书 DER sha256",
          got == fp1, "peer=%s expect=%s" % (got[:12], fp1[:12]))

    # E3 热替换:先复制两份文件、再统一推 mtime → 逼一次「成对就位后」的重载
    status0, _, keep = http_healthz(prt["http"])   # 保留一条已建立的连接
    shutil.copy2(cert2, cert1)
    shutil.copy2(key2, key1)
    stamp = time.time() + 5
    os.utime(cert1, (stamp, stamp))
    os.utime(key1, (stamp, stamp))
    got2 = wait_peer_fp(prt["http"])
    status1, _, keep = http_healthz(prt["http"], conn=keep)
    check("E3", "运行中替换证书 → 新连接用新证书;旧连接不受影响",
          got2 == fp2 and got2 != fp1 and status0 == 200 and status1 == 200,
          "peer=%s expect=%s old=%s healthz=%s/%s" % (
              got2[:12], fp2[:12], fp1[:12], status0, status1))

    # E4 运行中写入非法 PEM → 继续用上一份可用证书,服务不被打挂
    with open(cert1, "w") as f:
        f.write("-----BEGIN CERTIFICATE-----\nbroken\n-----END CERTIFICATE-----\n")
    stamp = time.time() + 10
    os.utime(cert1, (stamp, stamp))
    got3 = wait_peer_fp(prt["http"])
    status2, _, _ = http_healthz(prt["http"])
    check("E4", "运行中换成坏 PEM → 仍用上一份可用证书(不宕机)",
          got3 == fp2 and status2 == 200,
          "peer=%s expect(last good)=%s healthz=%s" % (got3[:12], fp2[:12], status2))

    stop(p)
    flush_logs()


# ---------------------------------------------------------------- 场景 F:写锁竞争

def scenario_f(backup_db):
    """另一进程持写锁:MSG 在 busy_timeout 后返回错误(不挂死)、不留半条、读不受影响、
    释放后同 cmid 重发只落一行。"""
    head("F. SQLite 写锁竞争(写锁被外部进程持有)")
    data = os.path.join(WORK, "f", "data")
    os.makedirs(data, exist_ok=True)
    dbp = os.path.join(data, "imtree.db")
    shutil.copy2(backup_db, dbp)
    os.chmod(dbp, 0o600)

    prt = ports()
    p, path = spawn(data, prt, "f-locked")
    c, _ = login(data, prt["frame"], "alice", "alicepw", "ops-lock-alice", timeout=45)
    max_before = scalar(dbp, "SELECT COALESCE(MAX(seq),0) FROM messages WHERE conv_id=?", (CONV,))

    lk = sqlite3.connect(dbp, isolation_level=None, timeout=0)
    began = False
    try:
        lk.execute("BEGIN IMMEDIATE")     # WAL 下拿写锁
        began = True
        # 自证:第二个写者 timeout=0 必须立即 busy,否则这条锁根本没握住
        probe = sqlite3.connect(dbp, isolation_level=None, timeout=0)
        busy = False
        try:
            probe.execute("BEGIN IMMEDIATE")
            probe.execute("ROLLBACK")
        except sqlite3.OperationalError as e:
            busy = "locked" in str(e).lower() or "busy" in str(e).lower()
        finally:
            probe.close()
        check("L1", "外部写锁确实被持有(第二个写者立即 busy)", busy,
              "probe_busy=%s" % busy)

        # WAL 下写-写冲突是 SQLITE_BUSY 立即返回(busy handler 不参与),
        # 所以判据="不挂死 + 可重试错误",不要求先等满 busy_timeout。
        c.s.settimeout(45)
        t0 = time.time()
        typ, pl = send_msg(c, CONV, "lock-1", "blocked by writer lock")
        dt = time.time() - t0
        flush_logs()
        log = read_log(path, 4000)
        lock_err = "database is locked" in log.lower() or "SQLITE_BUSY" in log
        check("L2", "持锁期间 MSG 在 busy_timeout 后返回 ERR(不挂死)",
              typ == 0x03 and pl.get("code") == "ERR_INTERNAL"
              and pl.get("retryable") is True and dt <= 25.0,
              "type=0x%02X code=%s retryable=%s dt=%.1fs 日志见 busy=%s" % (
                  typ, pl.get("code"), pl.get("retryable"), dt, lock_err))
        check("L3", "失败尝试不留半条消息(该 cmid 行数=0)",
              count_where(dbp, "client_msg_id=?", ("lock-1",)) == 0,
              "rows=%d" % count_where(dbp, "client_msg_id=?", ("lock-1",)))

        st, _, _ = http_healthz(prt["http"])
        check("L4", "持锁期间读路径不受影响(/healthz=200)", st == 200, "healthz=%s" % st)
    finally:
        if began:
            try:
                lk.execute("ROLLBACK")
            except sqlite3.Error:
                pass
        lk.close()

    # 锁释放后:同 cmid 重发必须成功且只落一行(客户端「超时重试」不许造成重复)
    typ2, pl2 = send_msg(c, CONV, "lock-1", "blocked by writer lock")
    n = count_where(dbp, "client_msg_id=?", ("lock-1",))
    check("L5", "锁释放后同 cmid 重发 → ACK、seq=max+1、恰一行",
          typ2 == 0x11 and int(pl2.get("seq", -1)) == max_before + 1 and n == 1,
          "type=0x%02X seq=%s expect=%d rows=%d" % (typ2, pl2.get("seq"), max_before + 1, n))

    # 释放后写通道未卡死:第二条消息应快速 ACK
    t2 = time.time()
    typ3, pl3 = send_msg(c, CONV, "lock-2", "after lock release")
    dt3 = time.time() - t2
    c.close()
    check("L6", "释放后后续写入正常(第二条 <3s ACK)",
          typ3 == 0x11 and int(pl3.get("seq", -1)) == max_before + 2 and dt3 < 3.0,
          "type=0x%02X seq=%s dt=%.2fs" % (typ3, pl3.get("seq"), dt3))

    stop(p)
    flush_logs()


# ---------------------------------------------------------------- 主流程

SCENARIOS = {"b": "备份→坏库/删库→恢复", "c": "旧库迁移", "d": "目录不可写",
             "e": "证书", "f": "写锁竞争"}


def main():
    ap = argparse.ArgumentParser(description="imtree 运维故障注入与恢复验证")
    ap.add_argument("--only", default="", help="只跑这些场景,逗号分隔:%s" % ",".join(SCENARIOS))
    ap.add_argument("--keep", action="store_true", help="保留临时现场(默认仅失败时保留)")
    args = ap.parse_args()
    only = [s.strip().lower() for s in args.only.split(",") if s.strip()] or list(SCENARIOS)
    bad = [s for s in only if s not in SCENARIOS]
    if bad:
        ap.error("未知场景: %s(可选 %s)" % (",".join(bad), ",".join(SCENARIOS)))

    print("[ops] 现场目录 %s" % WORK, flush=True)
    ctx = {}
    try:
        # A 是其余场景的数据/冷备来源,总是先跑
        ctx["a"] = scenario_a()
    except Exception:  # noqa: BLE001
        _record("A-EXC", "场景 A 未抛异常", "FAIL", traceback.format_exc()[-500:])

    runner = {"b": lambda: scenario_b(ctx["a"]),
              "c": lambda: scenario_c(ctx["b"]["backup"]),
              "d": lambda: scenario_d(ctx["b"]["backup"]),
              "e": lambda: scenario_e(),
              "f": lambda: scenario_f(ctx["b"]["backup"])}
    for key in only:
        try:
            ctx[key] = runner[key]()
        except KeyError:
            _record(key.upper() + "-DEP", "前置场景未产出(需 B 成功)",
                    "FAIL", "缺少 backup 路径,先修 B")
        except Exception:  # noqa: BLE001
            _record(key.upper() + "-EXC", "场景 %s 未抛异常" % key.upper(), "FAIL",
                    traceback.format_exc()[-500:])

    # ---- 汇总
    print("\n" + "=" * 78)
    for r in RESULTS:
        print("%-8s %-6s %s" % (r["id"], r["status"], r["title"]))
        if r["detail"] and r["status"] != "PASS":
            print("         └─ %s" % r["detail"])
    counts = {}
    for r in RESULTS:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print("=" * 78)
    print("合计 %d 项:%s" % (len(RESULTS),
                             " ".join("%s=%d" % (k, counts[k]) for k in sorted(counts))))
    nfail = counts.get("FAIL", 0)
    keep = args.keep or nfail > 0
    print("结论:%s" % ("FAIL(%d 项不达标)" % nfail if nfail else "PASS(无 FAIL;SKIP/MANUAL 见 README)"))
    print("现场:%s(%s)" % (WORK, "已保留,可复查" if keep else "已清理"))
    global KEEP_WORK
    KEEP_WORK = keep
    return 1 if nfail else 0


KEEP_WORK = True  # 异常退出时默认保留现场


if __name__ == "__main__":
    code = 0
    try:
        code = main()
    finally:
        for p, f in PROCS:
            try:
                if p.poll() is None:
                    p.kill()
                    p.wait(3)
            except Exception:  # noqa: BLE001
                pass
            try:
                f.close()
            except Exception:  # noqa: BLE001
                pass
        if not KEEP_WORK:
            rm_tree(WORK)
    sys.exit(code)
