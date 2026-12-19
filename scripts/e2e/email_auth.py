#!/usr/bin/env python3
"""本地真进程 E2E 验收: 多方式登录(用户名/user_id/邮箱+密码、邮箱+验证码) + 双方式改密/改邮箱。

启动临时 imtreed(mail.provider="log", 关闭高成本参数外的限速干扰), 从 stderr 抓真实 6 位验证码,
经真实 HTTPS + WebSocket 帧协议跑通完整链路。
"""

import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import base64
import hashlib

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


def http_req(base, method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=15) as r:
            raw = r.read().decode()
            return r.status, json.loads(raw) if raw else {}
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
    b1, b2 = _recv_exact(sock, 2)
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
            ver, typ, flags, rid = struct.unpack("!BBHI", raw[4:12])
            data = json.loads(raw[12:4 + total].decode())
            if typ == 0xF0:
                p = json.dumps({"nonce": data.get("nonce", "")}).encode()
                ws_send_bin(sock, struct.pack("!I", 8 + len(p)) + struct.pack("!BBHI", 1, 0xF1, 0, rid) + p)
                continue
            return typ, data
    finally:
        sock.close()


def wait_for_code(log_path, to_email, after_pos=0, timeout=5.0):
    deadline = time.time() + timeout
    pat = re.compile(r'\[DEV-MAIL\].*?to=' + re.escape(to_email) + r'\s.*?验证码[：:\s]+(\d{6})')
    while time.time() < deadline:
        with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
            f.seek(after_pos)
            txt = f.read()
        # slog text format escapes quotes/newlines
        unesc = txt.replace("\\n", "\n")
        matches = []
        for line in txt.splitlines():
            if "[DEV-MAIL]" in line and f"to={to_email}" in line:
                m = re.search(r"(\d{6})", line.split("text=", 1)[-1] if "text=" in line else line)
                if m:
                    matches.append(m.group(1))
        if matches:
            return matches[-1]
        time.sleep(0.05)
    raise RuntimeError(f"超时未在日志中找到发往 {to_email} 的验证码")


def log_size(log_path):
    try:
        return os.path.getsize(log_path)
    except FileNotFoundError:
        return 0


def main():
    tmp = tempfile.mkdtemp(prefix="imtree-email-e2e-")
    log_path = os.path.join(tmp, "imtreed.log")
    http_port = free_port()
    frame_port = free_port()
    node_port = free_port()
    base = f"https://127.0.0.1:{http_port}"
    cfg = {
        "listen_addr": f"127.0.0.1:{http_port}",
        "frame_addr": f"127.0.0.1:{frame_port}",
        "node_addr": f"127.0.0.1:{node_port}",
        "data_dir": tmp,
        "schema_dir": os.path.join(REPO, "db"),
        "mail": {
            "provider": "log",
            "code_ttl": "10m",
            "code_cooldown": "1s",
            "max_attempts": 5,
        },
    }
    cfg_path = os.path.join(tmp, "config.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)

    env = os.environ.copy()
    env.update({
        "IMTREE_BOOTSTRAP_ADMIN": "rootadmin",
        "IMTREE_BOOTSTRAP_PASSWORD": "RootPassword1!",
        "IMTREE_BOOTSTRAP_EMAIL": "ROOT@Example.com",
        "IMTREE_LIMIT_LOGIN": "200",
        "IMTREE_LIMIT_CONN": "200",
        "IMTREE_LIMIT_HTTP": "500",
        "IMTREE_LIMIT_EMAIL_CODE": "100",
        "IMTREE_LIMIT_EMAIL_CODE_IP": "200",
    })
    log_f = open(log_path, "w")
    proc = subprocess.Popen([BIN, "-config", cfg_path], stdout=log_f, stderr=log_f, env=env)
    try:
        for _ in range(100):
            try:
                st, _ = http_req(base, "GET", "/healthz")
                if st == 200:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("imtreed 启动超时")

        print("== 1. capabilities & bootstrap ==")
        st, body = http_req(base, "GET", "/v1/auth/capabilities")
        check("capabilities enabled", st == 200 and body.get("email_code_enabled") is True, f"{st} {body}")

        # 密码登录: 用户名 / 大写邮箱 / user_id
        typ, ok = ws_auth("127.0.0.1", http_port, {"proto_version": 1, "method": "password", "identifier": "rootadmin", "password": "RootPassword1!", "device_id": "d-root"})
        check("admin username login", typ == 0x02 and ok.get("access_token"), f"{typ} {ok}")
        admin_tok = ok["access_token"]
        admin_uid = ok["user_id"].replace("user:", "")

        st, me = http_req(base, "GET", "/v1/me", token=admin_tok)
        check("admin /v1/me email normalized", st == 200 and me.get("email") == "root@example.com", f"{st} {me}")

        typ, ok_id = ws_auth("127.0.0.1", http_port, {"proto_version": 1, "method": "password", "identifier": admin_uid, "password": "RootPassword1!", "device_id": "d-root-id"})
        check("admin user_id login", typ == 0x02 and ok_id.get("user_id") == "user:" + admin_uid, f"{typ} {ok_id}")

        typ, ok_mail = ws_auth("127.0.0.1", http_port, {"proto_version": 1, "method": "password", "identifier": "ROOT@EXAMPLE.COM", "password": "RootPassword1!", "device_id": "d-root-mail"})
        check("admin uppercase email login", typ == 0x02 and ok_mail.get("user_id") == "user:" + admin_uid, f"{typ} {ok_mail}")

        print("== 2. admin create & invite register ==")
        st, body = http_req(base, "POST", "/v1/admin/users", {"name": "bad@u", "password": "Password1!"}, admin_tok)
        check("admin create @ username rejected", st == 400, f"{st} {body}")
        st, body = http_req(base, "POST", "/v1/admin/users", {"name": "dup", "password": "Password1!", "email": "root@example.com"}, admin_tok)
        check("admin create dup email 409", st == 409, f"{st} {body}")

        st, inv1 = http_req(base, "POST", "/v1/admin/invites", {"note": "no-mail"}, admin_tok)
        check("issue invite 1", st == 200, f"{st} {inv1}")
        st, reg1 = http_req(base, "POST", "/v1/invites/redeem", {"invite_code": inv1["code"], "username": "alice", "password": "AlicePassword1!"})
        check("invite register without email", st == 200, f"{st} {reg1}")

        st, inv2 = http_req(base, "POST", "/v1/admin/invites", {"note": "with-mail"}, admin_tok)
        pos = log_size(log_path)
        st, _ = http_req(base, "POST", "/v1/auth/email-code", {"email": "bob@example.com", "purpose": "register", "invite_code": inv2["code"]})
        check("register send email code", st == 200)
        bob_reg_code = wait_for_code(log_path, "bob@example.com", pos)
        st, body = http_req(base, "POST", "/v1/invites/redeem", {"invite_code": inv2["code"], "username": "bob", "password": "BobPassword1!", "email": "bob@example.com"})
        check("register email without code 400", st == 400, f"{st} {body}")
        st, reg2 = http_req(base, "POST", "/v1/invites/redeem", {"invite_code": inv2["code"], "username": "bob", "password": "BobPassword1!", "email": "BOB@Example.com", "email_code": bob_reg_code})
        check("register with email + code", st == 200, f"{st} {reg2}")

        print("== 3. login OTP & anti-enum & reuse/lockout ==")
        pos = log_size(log_path)
        st1, r1 = http_req(base, "POST", "/v1/auth/email-code", {"email": "bob@example.com", "purpose": "login"})
        st2, r2 = http_req(base, "POST", "/v1/auth/email-code", {"email": "nobody@example.com", "purpose": "login"})
        check("login email-code anti-enum 200", st1 == 200 and st2 == 200 and set(r1.keys()) == set(r2.keys()), f"{st1} {r1} / {st2} {r2}")
        bob_login_code = wait_for_code(log_path, "bob@example.com", pos)

        typ, bob_ok = ws_auth("127.0.0.1", http_port, {"proto_version": 1, "method": "email_code", "email": "BOB@example.com", "code": bob_login_code, "device_id": "d-bob-1"})
        check("email_code WS login", typ == 0x02 and bob_ok.get("access_token"), f"{typ} {bob_ok}")
        bob_tok = bob_ok["access_token"]
        st, bob_me = http_req(base, "GET", "/v1/me", token=bob_tok)
        check("bob /v1/me email", st == 200 and bob_me.get("email") == "bob@example.com", f"{st} {bob_me}")

        typ, replay = ws_auth("127.0.0.1", http_port, {"proto_version": 1, "method": "email_code", "email": "bob@example.com", "code": bob_login_code, "device_id": "d-bob-2"})
        check("login OTP replay rejected", typ == 0x03, f"{typ} {replay}")

        print("== 4. dual-mode password & email change + device revocation ==")
        typ, a_d1 = ws_auth("127.0.0.1", http_port, {"proto_version": 1, "method": "password", "identifier": "alice", "password": "AlicePassword1!", "device_id": "d-alice-1"})
        typ2, a_d2 = ws_auth("127.0.0.1", http_port, {"proto_version": 1, "method": "password", "identifier": "alice", "password": "AlicePassword1!", "device_id": "d-alice-2"})
        check("alice login two devices", typ == 0x02 and typ2 == 0x02, f"{typ} {a_d1} / {typ2} {a_d2}")
        a_tok1, a_tok2 = a_d1["access_token"], a_d2["access_token"]

        # 绑定邮箱 (password + bind_email OTP)
        pos = log_size(log_path)
        st, bsend = http_req(base, "POST", "/v1/account/email-code", {"purpose": "bind_email", "new_email": "alice1@example.com"}, a_tok1)
        check("bind_email send", st == 200, f"{st} {bsend}")
        bind_code = wait_for_code(log_path, "alice1@example.com", pos)
        st, bres = http_req(base, "POST", "/v1/email", {"new_email": "alice1@example.com", "new_email_code": bind_code, "password": "AlicePassword1!"}, a_tok1)
        check("bind email ok", st == 200 and bres.get("status") == "bound" and bres.get("revoked_others") is False, f"{st} {bres}")

        # 跨 purpose 重放: 用 login 码去改密必须失败
        time.sleep(1.1)
        pos = log_size(log_path)
        http_req(base, "POST", "/v1/auth/email-code", {"email": "alice1@example.com", "purpose": "login"})
        login_only_code = wait_for_code(log_path, "alice1@example.com", pos)
        st, xres = http_req(base, "POST", "/v1/password", {"email_code": login_only_code, "new_password": "AlicePassword2!"}, a_tok1)
        check("cross-purpose replay rejected", st == 401, f"{st} {xres}")

        # 改密 (email_code) + 踢其他设备
        pos = log_size(log_path)
        st, _ = http_req(base, "POST", "/v1/account/email-code", {"purpose": "change_password"}, a_tok1)
        check("change_password send", st == 200)
        pw_code = wait_for_code(log_path, "alice1@example.com", pos)
        st, pres = http_req(base, "POST", "/v1/password", {"email_code": pw_code, "new_password": "AlicePassword2!"}, a_tok1)
        check("change_password by email_code", st == 200, f"{st} {pres}")
        st, _ = http_req(base, "GET", "/v1/me", token=a_tok2)
        check("other device revoked after pw change", st == 401, f"{st}")

        # 改邮箱 (password + change_email_new)
        typ, a_d3 = ws_auth("127.0.0.1", http_port, {"proto_version": 1, "method": "password", "identifier": "alice1@example.com", "password": "AlicePassword2!", "device_id": "d-alice-3"})
        a_tok3 = a_d3["access_token"]
        pos = log_size(log_path)
        st, _ = http_req(base, "POST", "/v1/account/email-code", {"purpose": "change_email_new", "new_email": "alice2@example.com"}, a_tok1)
        c2_code = wait_for_code(log_path, "alice2@example.com", pos)
        st, cres = http_req(base, "POST", "/v1/email", {"new_email": "alice2@example.com", "new_email_code": c2_code, "password": "AlicePassword2!"}, a_tok1)
        check("change email by password", st == 200 and cres.get("revoked_others") is True, f"{st} {cres}")
        st, _ = http_req(base, "GET", "/v1/me", token=a_tok3)
        check("other device revoked after email change", st == 401, f"{st}")

        # 改邮箱 (change_email_old + change_email_new)
        typ, a_d4 = ws_auth("127.0.0.1", http_port, {"proto_version": 1, "method": "password", "identifier": "alice2@example.com", "password": "AlicePassword2!", "device_id": "d-alice-4"})
        a_tok4 = a_d4["access_token"]
        pos_old = log_size(log_path)
        st, _ = http_req(base, "POST", "/v1/account/email-code", {"purpose": "change_email_old"}, a_tok1)
        old_c = wait_for_code(log_path, "alice2@example.com", pos_old)
        pos_new = log_size(log_path)
        st, _ = http_req(base, "POST", "/v1/account/email-code", {"purpose": "change_email_new", "new_email": "alice3@example.com"}, a_tok1)
        new_c = wait_for_code(log_path, "alice3@example.com", pos_new)
        st, cres2 = http_req(base, "POST", "/v1/email", {"new_email": "alice3@example.com", "new_email_code": new_c, "old_email_code": old_c}, a_tok1)
        check("change email by old+new OTP", st == 200 and cres2.get("email") == "alice3@example.com", f"{st} {cres2}")
        st, _ = http_req(base, "GET", "/v1/me", token=a_tok4)
        check("other device revoked after OTP email change", st == 401, f"{st}")

        typ, old_fail = ws_auth("127.0.0.1", http_port, {"proto_version": 1, "method": "password", "identifier": "alice2@example.com", "password": "AlicePassword2!", "device_id": "d-old-fail"})
        typ2, new_ok = ws_auth("127.0.0.1", http_port, {"proto_version": 1, "method": "password", "identifier": "alice3@example.com", "password": "AlicePassword2!", "device_id": "d-new-ok"})
        check("old email cannot login, new email can", typ == 0x03 and typ2 == 0x02, f"old={typ} new={typ2} {new_ok}")

        print("== 5. OTP 5 wrong attempts lockout (run last to avoid IP login cooldown) ==")
        time.sleep(1.1)
        pos = log_size(log_path)
        st, _ = http_req(base, "POST", "/v1/auth/email-code", {"email": "bob@example.com", "purpose": "login"})
        lock_code = wait_for_code(log_path, "bob@example.com", pos)
        wrong = "000000" if lock_code != "000000" else "999999"
        for i in range(5):
            typ, err = ws_auth("127.0.0.1", http_port, {"proto_version": 1, "method": "email_code", "email": "bob@example.com", "code": wrong, "device_id": f"d-lock-{i}"})
            if typ != 0x03:
                check(f"wrong attempt {i+1}", False, f"{typ} {err}")
                break
        typ, locked = ws_auth("127.0.0.1", http_port, {"proto_version": 1, "method": "email_code", "email": "bob@example.com", "code": lock_code, "device_id": "d-lock-ok"})
        check("OTP locked after 5 wrong attempts", typ == 0x03, f"{typ} {locked}")

        print(f"\nSUMMARY: {OK} PASS, {FAIL} FAIL")
        sys.exit(0 if FAIL == 0 else 1)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        log_f.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
