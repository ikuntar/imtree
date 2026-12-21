#!/usr/bin/env python3
"""本地真进程 E2E 验收: 管理面热配邮件系统、测试诊断、失败释放冷却、四层配额、
login_code_enabled 开关(HTTP+WS)、/metrics 指标、重启持久化与审计脱敏。
"""

import base64
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
BIN = os.path.join(REPO, "bin/imtreed")
CTX = ssl._create_unverified_context()

OK = 0
FAIL = 0


def check(name, cond, detail=""):
    global OK, FAIL
    if cond:
        OK += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name} :: {detail}")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_req(base, method, path, body=None, token=None, use_ssl=True):
    data = json.dumps(body).encode() if body is not None else None
    headers = {}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    ctx = CTX if use_ssl else None
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=15) as r:
            raw = r.read().decode()
            ctype = r.headers.get("Content-Type", "")
            if "application/json" in ctype:
                return r.status, json.loads(raw) if raw else {}
            return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}


def ws_connect(host, port):
    raw = socket.create_connection((host, port), timeout=10)
    sock = CTX.wrap_socket(raw, server_hostname=host)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET /ws HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    )
    sock.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("WS 握手断开")
        buf += chunk
    if b"101 " not in buf.split(b"\r\n", 1)[0]:
        raise RuntimeError(f"WS 升级失败: {buf!r}")
    return sock


def ws_send_bin(sock, payload):
    mask = os.urandom(4)
    hdr = bytearray([0x82])
    n = len(payload)
    if n < 126:
        hdr.append(0x80 | n)
    elif n < 65536:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack("!H", n))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(struct.pack("!Q", n))
    hdr.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(hdr) + masked)


def _recv_exact(sock, n):
    out = b""
    while len(out) < n:
        c = sock.recv(n - len(out))
        if not c:
            raise RuntimeError("WS 提前关闭")
        out += c
    return out


def ws_recv_bin(sock):
    _, b2 = _recv_exact(sock, 2)
    n = b2 & 0x7F
    if n == 126:
        n = struct.unpack("!H", _recv_exact(sock, 2))[0]
    elif n == 127:
        n = struct.unpack("!Q", _recv_exact(sock, 8))[0]
    return _recv_exact(sock, n)


def ws_auth(host, port, payload):
    sock = ws_connect(host, port)
    try:
        ws_send_bin(sock, b"\x49")
        tid = ws_recv_bin(sock)
        if tid != b"\x49":
            raise RuntimeError(f"transport 协商异常: {tid!r}")
        body = json.dumps(payload).encode()
        frame = struct.pack("!I", 8 + len(body)) + struct.pack("!BBHI", 1, 0x01, 0, 1) + body
        ws_send_bin(sock, frame)
        while True:
            raw = ws_recv_bin(sock)
            total = struct.unpack("!I", raw[:4])[0]
            _, typ, _, rid = struct.unpack("!BBHI", raw[4:12])
            data = json.loads(raw[12:4 + total].decode())
            if typ == 0xF0:
                p = json.dumps({"nonce": data.get("nonce", "")}).encode()
                ws_send_bin(sock, struct.pack("!I", 8 + len(p)) + struct.pack("!BBHI", 1, 0xF1, 0, rid) + p)
                continue
            return typ, data
    finally:
        sock.close()


class FakeSMTPServer:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.lock = threading.Lock()
        self.mode = "ok"
        self.received = []
        self.last_auth_plain = ""
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def set_mode(self, mode):
        with self.lock:
            self.mode = mode

    def get_mode(self):
        with self.lock:
            return self.mode

    def wait_code(self, to_email, after_idx=0, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            with self.lock:
                for item in self.received[after_idx:]:
                    if item["to"].lower() == to_email.lower() and item["code"]:
                        return item["code"]
            time.sleep(0.05)
        raise RuntimeError(f"超时未在模拟 SMTP 中收到发往 {to_email} 的验证码")

    def count_received(self):
        with self.lock:
            return len(self.received)

    def stop(self):
        self._stop = True
        try:
            self.sock.close()
        except Exception:
            pass

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        conn.settimeout(10)
        f = conn.makefile("r", encoding="utf-8", errors="ignore", newline="\r\n")

        def send(line):
            conn.sendall((line + "\r\n").encode("utf-8"))

        cur_to = ""
        try:
            send("220 fake.local ESMTP ready")
            while True:
                line = f.readline()
                if not line:
                    break
                line = line.rstrip("\r\n")
                upper = line.upper()
                if upper.startswith("EHLO") or upper.startswith("HELO"):
                    send("250-fake.local")
                    send("250-AUTH PLAIN")
                    send("250 OK")
                elif upper.startswith("AUTH PLAIN"):
                    if self.get_mode() == "auth_fail":
                        send("535 5.7.8 Authentication failed")
                        continue
                    arg = line[len("AUTH PLAIN"):].strip()
                    if not arg:
                        send("334 ")
                        arg = f.readline().strip()
                    try:
                        decoded = base64.b64decode(arg).decode("utf-8", errors="ignore")
                        with self.lock:
                            self.last_auth_plain = decoded
                    except Exception:
                        pass
                    send("235 2.7.0 Authentication successful")
                elif upper.startswith("MAIL FROM:"):
                    send("250 OK")
                elif upper.startswith("RCPT TO:"):
                    cur_to = line[len("RCPT TO:"):].strip().strip("<>")
                    send("250 OK")
                elif upper == "DATA":
                    send("354 End data with <CR><LF>.<CR><LF>")
                    lines = []
                    while True:
                        dl = f.readline()
                        if not dl:
                            return
                        dl = dl.rstrip("\r\n")
                        if dl == ".":
                            break
                        lines.append(dl)
                    if self.get_mode() == "data_fail":
                        send("451 4.3.0 Temporary failure")
                        continue
                    raw = "\r\n".join(lines)
                    body = raw.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in raw else raw
                    m = re.search(r"(\d{6})", body)
                    code = m.group(1) if m else ""
                    with self.lock:
                        self.received.append({"to": cur_to, "data": raw, "code": code})
                    send("250 OK queued")
                elif upper == "RSET":
                    cur_to = ""
                    send("250 OK")
                elif upper == "NOOP":
                    send("250 OK")
                elif upper == "QUIT":
                    send("221 Bye")
                    break
                else:
                    send("250 OK")
        except Exception:
            pass
        finally:
            try:
                f.close()
                conn.close()
            except Exception:
                pass


def parse_metric(text, name, label_substr=None):
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        if label_substr:
            if line.startswith(name + "{") and label_substr in line:
                return float(line.rsplit(" ", 1)[1])
        else:
            if line.startswith(name + " "):
                return float(line.rsplit(" ", 1)[1])
    return None


def start_imtreed(cfg_path, ops_port, log_path, env):
    log_f = open(log_path, "ab")
    proc = subprocess.Popen(
        [BIN, "-config", cfg_path, "--ops-listen", f"127.0.0.1:{ops_port}"],
        stdout=log_f, stderr=log_f, env=env,
    )
    return proc, log_f


def wait_ready(base, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            st, _ = http_req(base, "GET", "/healthz")
            if st == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError("imtreed 启动超时")


def main():
    tmp = tempfile.mkdtemp(prefix="imtree-mail-admin-e2e-")
    log_path = os.path.join(tmp, "imtreed.log")
    http_port = free_port()
    frame_port = free_port()
    node_port = free_port()
    ops_port = free_port()
    base = f"https://127.0.0.1:{http_port}"
    ops_base = f"http://127.0.0.1:{ops_port}"
    smtp = FakeSMTPServer()

    cfg = {
        "listen_addr": f"127.0.0.1:{http_port}",
        "frame_addr": f"127.0.0.1:{frame_port}",
        "node_addr": f"127.0.0.1:{node_port}",
        "data_dir": tmp,
        "schema_dir": os.path.join(REPO, "db"),
    }
    cfg_path = os.path.join(tmp, "config.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)

    env = os.environ.copy()
    env.update({
        "IMTREE_BOOTSTRAP_ADMIN": "rootadmin",
        "IMTREE_BOOTSTRAP_PASSWORD": "RootPassword1!",
        "IMTREE_BOOTSTRAP_EMAIL": "root@ok.test",
        "IMTREE_LIMIT_LOGIN": "200",
        "IMTREE_LIMIT_CONN": "200",
        "IMTREE_LIMIT_HTTP": "500",
        "IMTREE_LIMIT_EMAIL_CODE": "100",
        "IMTREE_LIMIT_EMAIL_CODE_IP": "200",
    })

    proc, log_f = start_imtreed(cfg_path, ops_port, log_path, env)
    try:
        wait_ready(base)

        typ, auth_ok = ws_auth("127.0.0.1", http_port, {
            "proto_version": 1, "method": "password", "device_id": "e2e-admin",
            "username": "rootadmin", "password": "RootPassword1!",
        })
        check("admin ws login", typ == 0x02 and auth_ok.get("access_token"), f"{typ} {auth_ok}")
        admin_tok = auth_ok["access_token"]

        # 创建一个普通 member 和测试邀请码
        st, inv_m = http_req(base, "POST", "/v1/admin/invites", {"note": "mem"}, token=admin_tok)
        check("create member invite", st == 200 and inv_m.get("code"), f"{st} {inv_m}")
        st, mem_reg = http_req(base, "POST", "/v1/invites/redeem", {
            "invite_code": inv_m["code"], "username": "alice", "password": "AlicePassword1!",
        })
        check("register member", st == 200, f"{st} {mem_reg}")
        typ, mem_ok = ws_auth("127.0.0.1", http_port, {
            "proto_version": 1, "method": "password", "device_id": "e2e-mem",
            "username": "alice", "password": "AlicePassword1!",
        })
        check("member ws login", typ == 0x02 and mem_ok.get("access_token"), f"{typ} {mem_ok}")
        mem_tok = mem_ok["access_token"]

        st, inv_test = http_req(base, "POST", "/v1/admin/invites", {"note": "inv-test"}, token=admin_tok)
        check("create test invite", st == 200 and inv_test.get("code"), f"{st} {inv_test}")
        inv_code = inv_test["code"]

        st, inv_test2 = http_req(base, "POST", "/v1/admin/invites", {"note": "inv-test2"}, token=admin_tok)
        check("create test invite 2", st == 200 and inv_test2.get("code"), f"{st} {inv_test2}")
        inv_code2 = inv_test2["code"]

        print("== 1. disabled state & RBAC ==")
        st, cap = http_req(base, "GET", "/v1/auth/capabilities")
        check("capabilities disabled", st == 200 and cap.get("email_code_enabled") is False and cap.get("email_login_enabled") is False, f"{st} {cap}")
        st, adm_mail = http_req(base, "GET", "/v1/admin/mail", token=admin_tok)
        check("GET /v1/admin/mail disabled", st == 200 and adm_mail.get("source") == "disabled" and adm_mail.get("enabled") is False, f"{st} {adm_mail}")
        st, tst = http_req(base, "POST", "/v1/admin/mail/test", {}, token=admin_tok)
        check("test disabled 503", st == 503, f"{st} {tst}")
        st, denied = http_req(base, "GET", "/v1/admin/mail", token=mem_tok)
        check("member GET /v1/admin/mail 403", st == 403, f"{st} {denied}")

        print("== 2. hot PUT SMTP config ==")
        smtp_pass = "SmtpPass123!"
        put_body = {
            "provider": "smtp",
            "host": "127.0.0.1",
            "port": smtp.port,
            "tls_mode": "none",
            "username": "u",
            "password": smtp_pass,
            "from": "noreply@ok.test",
            "from_name": "imtree",
            "timeout_secs": 5,
            "daily_limit": 5,
            "daily_soft_ratio_pct": 60,
            "per_email_daily_limit": 4,
            "per_invite_send_limit": 2,
            "mx_check": False,
            "login_code_enabled": True,
        }
        st, res = http_req(base, "PUT", "/v1/admin/mail", put_body, token=admin_tok)
        check("PUT SMTP 200", st == 200 and res.get("source") == "db" and res.get("enabled") is True and res.get("password_set") is True, f"{st} {res}")
        check("PUT response redacts password", smtp_pass not in json.dumps(res), f"{res}")
        st, cap = http_req(base, "GET", "/v1/auth/capabilities")
        check("capabilities hot enabled", st == 200 and cap.get("email_code_enabled") is True and cap.get("email_login_enabled") is True, f"{st} {cap}")

        print("== 3. test mail diagnostics ==")
        st, t1 = http_req(base, "POST", "/v1/admin/mail/test", {}, token=admin_tok)
        check("test mail ok", st == 200 and t1.get("ok") is True and t1.get("to") == "root@ok.test", f"{st} {t1}")
        smtp.set_mode("auth_fail")
        st, t2 = http_req(base, "POST", "/v1/admin/mail/test", {}, token=admin_tok)
        check("test mail auth_fail", st == 200 and t2.get("ok") is False and t2.get("stage") == "auth", f"{st} {t2}")
        check("auth_fail redacts password", smtp_pass not in json.dumps(t2), f"{t2}")
        smtp.set_mode("ok")

        print("== 4. failure releases cooldown ==")
        smtp.set_mode("data_fail")
        st, f1 = http_req(base, "POST", "/v1/account/email-code", {"purpose": "change_password"}, token=admin_tok)
        check("data_fail returns 503", st == 503, f"{st} {f1}")
        smtp.set_mode("ok")
        st, f2 = http_req(base, "POST", "/v1/account/email-code", {"purpose": "change_password"}, token=admin_tok)
        check("immediate retry after fail returns 200", st == 200, f"{st} {f2}")

        print("== 5. soft ratio, invite limit & hard cap ==")
        st, r1 = http_req(base, "POST", "/v1/auth/email-code", {"email": "inv1@ok.test", "purpose": "register", "invite_code": inv_code})
        check("register inv1 (sent=3 soft threshold)", st == 200, f"{st} {r1}")
        st, l1 = http_req(base, "POST", "/v1/auth/email-code", {"email": "root@ok.test", "purpose": "login"})
        check("soft ratio blocks existing login 503", st == 503, f"{st} {l1}")
        st, l2 = http_req(base, "POST", "/v1/auth/email-code", {"email": "ghost@ok.test", "purpose": "login"})
        check("soft ratio blocks ghost login 503", st == 503, f"{st} {l2}")
        st, r2 = http_req(base, "POST", "/v1/auth/email-code", {"email": "inv2@ok.test", "purpose": "register", "invite_code": inv_code})
        check("register inv2 (sent=4 invite=2)", st == 200, f"{st} {r2}")
        st, r3 = http_req(base, "POST", "/v1/auth/email-code", {"email": "inv3@ok.test", "purpose": "register", "invite_code": inv_code})
        check("register inv3 exceeds invite limit 429", st == 429, f"{st} {r3}")
        st, r4 = http_req(base, "POST", "/v1/auth/email-code", {"email": "inv4@ok.test", "purpose": "register", "invite_code": inv_code2})
        check("register inv4 (sent=5 hard cap)", st == 200, f"{st} {r4}")
        st, r5 = http_req(base, "POST", "/v1/auth/email-code", {"email": "inv5@ok.test", "purpose": "register", "invite_code": inv_code2})
        check("register inv5 hits hard cap 503", st == 503, f"{st} {r5}")

        print("== 6. login_code_enabled toggle & WS enforcement ==")
        update_base = dict(put_body)
        update_base["password"] = ""
        update_base["daily_limit"] = 20
        update_base["per_email_daily_limit"] = 10
        update_base["per_invite_send_limit"] = 10
        update_base["login_code_enabled"] = False
        st, res = http_req(base, "PUT", "/v1/admin/mail", update_base, token=admin_tok)
        check("toggle login off preserves password", st == 200 and res.get("password_set") is True and res.get("login_code_enabled") is False, f"{st} {res}")
        st, cap = http_req(base, "GET", "/v1/auth/capabilities")
        check("capabilities email_login_enabled false", st == 200 and cap.get("email_code_enabled") is True and cap.get("email_login_enabled") is False, f"{st} {cap}")
        st, l_off = http_req(base, "POST", "/v1/auth/email-code", {"email": "root@ok.test", "purpose": "login"})
        check("HTTP login code disabled 503", st == 503, f"{st} {l_off}")

        update_base["login_code_enabled"] = True
        st, res = http_req(base, "PUT", "/v1/admin/mail", update_base, token=admin_tok)
        check("toggle login on", st == 200 and res.get("login_code_enabled") is True, f"{st} {res}")
        before_idx = smtp.count_received()
        st, l_on = http_req(base, "POST", "/v1/auth/email-code", {"email": "root@ok.test", "purpose": "login"})
        check("HTTP login code sent", st == 200, f"{st} {l_on}")
        login_code = smtp.wait_code("root@ok.test", after_idx=before_idx)

        update_base["login_code_enabled"] = False
        st, _ = http_req(base, "PUT", "/v1/admin/mail", update_base, token=admin_tok)
        check("toggle login off before ws auth", st == 200)
        typ, err_data = ws_auth("127.0.0.1", http_port, {
            "proto_version": 1, "method": "email_code", "device_id": "e2e-ws-mail",
            "email": "root@ok.test", "code": login_code,
        })
        check("WS email_code rejected when disabled", typ == 0x03 and err_data.get("code") == "ERR_MAIL_UNAVAILABLE", f"{typ} {err_data}")

        update_base["login_code_enabled"] = True
        st, _ = http_req(base, "PUT", "/v1/admin/mail", update_base, token=admin_tok)
        check("toggle login back on", st == 200)
        typ, ok_data = ws_auth("127.0.0.1", http_port, {
            "proto_version": 1, "method": "email_code", "device_id": "e2e-ws-mail",
            "email": "root@ok.test", "code": login_code,
        })
        check("WS email_code succeeds after re-enable", typ == 0x02 and ok_data.get("access_token"), f"{typ} {ok_data}")

        print("== 7. /metrics checks ==")
        st, metrics = http_req(ops_base, "GET", "/metrics", use_ssl=False)
        check("GET /metrics 200", st == 200 and isinstance(metrics, str), f"{st}")
        if st == 200 and isinstance(metrics, str):
            check("metric imtree_mail_enabled == 1", parse_metric(metrics, "imtree_mail_enabled") == 1.0, metrics)
            check("metric imtree_mail_login_code_enabled == 1", parse_metric(metrics, "imtree_mail_login_code_enabled") == 1.0)
            check("metric imtree_mail_daily_limit == 20", parse_metric(metrics, "imtree_mail_daily_limit") == 20.0)
            check("metric imtree_mail_daily_sent >= 6", (parse_metric(metrics, "imtree_mail_daily_sent") or 0) >= 6.0)
            check("metric send ok >= 6", (parse_metric(metrics, "imtree_mail_send_total", 'result="ok"') or 0) >= 6.0)
            check("metric send fail >= 2", (parse_metric(metrics, "imtree_mail_send_total", 'result="fail"') or 0) >= 2.0)
            check("metric blocked daily_hard >= 1", (parse_metric(metrics, "imtree_mail_quota_blocked_total", 'reason="daily_hard"') or 0) >= 1.0)
            check("metric blocked daily_soft >= 1", (parse_metric(metrics, "imtree_mail_quota_blocked_total", 'reason="daily_soft"') or 0) >= 1.0)
            check("metric blocked per_invite >= 1", (parse_metric(metrics, "imtree_mail_quota_blocked_total", 'reason="per_invite"') or 0) >= 1.0)
            check("metric mx skipped >= 1", (parse_metric(metrics, "imtree_mail_mx_check_total", 'result="skipped"') or 0) >= 1.0)

        print("== 8. restart persistence & reset ==")
        proc.terminate()
        proc.wait(timeout=10)
        log_f.close()
        proc, log_f = start_imtreed(cfg_path, ops_port, log_path, env)
        wait_ready(base)

        typ, auth_ok2 = ws_auth("127.0.0.1", http_port, {
            "proto_version": 1, "method": "password", "device_id": "e2e-admin2",
            "username": "rootadmin", "password": "RootPassword1!",
        })
        check("relogin after restart", typ == 0x02 and auth_ok2.get("access_token"), f"{typ} {auth_ok2}")
        admin_tok = auth_ok2["access_token"]
        st, adm_after = http_req(base, "GET", "/v1/admin/mail", token=admin_tok)
        check("config persisted after restart", st == 200 and adm_after.get("source") == "db" and adm_after.get("enabled") is True and adm_after.get("password_set") is True, f"{st} {adm_after}")
        check("usage persisted after restart", (adm_after.get("usage", {}).get("sent_today") or 0) >= 6, f"{adm_after}")
        st, t_after = http_req(base, "POST", "/v1/admin/mail/test", {}, token=admin_tok)
        check("test mail after restart ok", st == 200 and t_after.get("ok") is True, f"{st} {t_after}")

        print("== 9. audit check & reset ==")
        st, rst = http_req(base, "DELETE", "/v1/admin/mail", token=admin_tok)
        check("DELETE reset to disabled", st == 200 and rst.get("source") == "disabled" and rst.get("enabled") is False, f"{st} {rst}")
        st, cap = http_req(base, "GET", "/v1/auth/capabilities")
        check("capabilities back to false/false", st == 200 and cap.get("email_code_enabled") is False and cap.get("email_login_enabled") is False, f"{st} {cap}")

        st, aud = http_req(base, "GET", "/v1/admin/audit?limit=100", token=admin_tok)
        check("GET /v1/admin/audit 200", st == 200, f"{st}")
        aud_str = json.dumps(aud)
        actions = {e.get("action") for e in aud.get("entries", [])}
        check("audit has mail_config_update", "mail_config_update" in actions, f"{actions}")
        check("audit has mail_test", "mail_test" in actions, f"{actions}")
        check("audit chain_ok", aud.get("chain_ok") is True, f"{aud.get('chain_ok')}")
        check("audit redacts SMTP password", smtp_pass not in aud_str, "password leaked in audit")
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            log_f.close()
        except Exception:
            pass
        smtp.stop()
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\nTOTAL: {OK + FAIL}  PASS: {OK}  FAIL: {FAIL}")
    raise SystemExit(0 if FAIL == 0 else 1)


if __name__ == "__main__":
    main()
