#!/usr/bin/env python3
"""E-2/E-5 真链验收:引擎进程重启后免新 L1(状态文件持久化 device_id/私钥/refresh)。

流程:起网关 → 种子 alice → 帧登录拿 access token → HTTP 自助签发 L1
     → imtree-cli --list --state 首跑(用 L1)
     → imtree-cli --list --state 二跑(不给 L1,只靠 refresh)
     → 校验两次设备号/私钥相同、第二次日志不含 L1 且登录成功。
"""
import http.client
import json
import os
import signal
import ssl
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import journeys as J  # noqa: E402

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    print("  %-52s %s %s" % (name, "PASS" if cond else "FAIL", detail), flush=True)


def login(user, pw, device):
    c = J.FrameClient(device)
    ok = c.auth(user, pw)
    c.close()
    return ok.get("access_token", "")


def rest(tok, method, path, body=None):
    ctx = ssl.create_default_context(cafile=os.path.join(J.BASE, "data", "pki", "root_ca.crt"))
    ctx.check_hostname = False
    conn = http.client.HTTPSConnection("127.0.0.1", J.PORTS["http"], context=ctx, timeout=8)
    headers = {"Authorization": "Bearer " + tok} if tok else {}
    conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
    r = conn.getresponse()
    out = r.read()
    conn.close()
    return r.status, (json.loads(out) if out[:1] == b"{" else out)


def run_cli(args):
    p = subprocess.run([os.path.join(J.BASE, "imtree-cli")] + args,
                       capture_output=True, text=True, timeout=30)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def main():
    try:
        J.build()
        J.start_gateway()
        J.seed_users()
        ta = login("alice", "alicepw", "e2e-alice-restart")
        st, l1 = rest(ta, "POST", "/v1/auth/l1", {"ttl_secs": 900})
        check("自助签发 L1(HTTP)", st == 200 and l1.get("code"), "%s" % (st,))
        code = l1.get("code", "")

        state = os.path.join(J.BASE, "engine-state.json")
        base = ["--cloud", "127.0.0.1:%d" % J.PORTS["frame"],
                "--ca", os.path.join(J.BASE, "data", "pki", "root_ca.crt"),
                "--state", state, "--list"]
        rc1, out1 = run_cli(base + ["--l1", code])
        check("首跑:L1 登录成功(--list)", rc1 == 0 and "登录成功" in out1, "rc=%s %s" % (rc1, out1.strip()[:120]))

        st_data = json.load(open(state)) if os.path.exists(state) else {}
        dev1 = st_data.get("device_id", "")
        priv1 = st_data.get("priv_key_b64", "")
        check("状态文件落盘 device_id(eng-hex)", dev1.startswith("eng-") and len(dev1) == 20, dev1[:24])
        check("状态文件落盘设备私钥 + refresh", bool(priv1) and bool(st_data.get("refresh_token")), "")

        rc2, out2 = run_cli(base)  # 不给 L1
        check("二跑(无 L1,同 --state)登录成功 = 重启免新 L1",
              rc2 == 0 and "登录成功" in out2, "rc=%s %s" % (rc2, out2.strip()[:120]))

        st_data2 = json.load(open(state))
        check("device_id 跨进程稳定", st_data2.get("device_id") == dev1, "%s" % (st_data2.get("device_id"),))
        check("私钥跨进程稳定(kid 不换 → 不触发 ERR_DEVICE_MISMATCH)",
              st_data2.get("priv_key_b64") == priv1, "")
        check("refresh 已轮换(二跑换了新值且已落盘)",
              st_data2.get("refresh_token") and st_data2.get("refresh_token") != st_data.get("refresh_token"), "")

        rc3, out3 = run_cli(["--cloud", "127.0.0.1:%d" % J.PORTS["frame"],
                             "--ca", os.path.join(J.BASE, "data", "pki", "root_ca.crt"),
                             "--state", os.path.join(J.BASE, "fresh-state.json"), "--list"])
        check("无 L1 且新状态文件 → 明确报缺必填(不静默失败)",
              rc3 != 0 and "l1" in out3.lower(), "rc=%s %s" % (rc3, out3.strip()[:120]))
    finally:
        for p in J.PROCS:
            try:
                p.send_signal(signal.SIGTERM)
            except OSError:
                pass
        time.sleep(0.3)

    failed = [r for r in RESULTS if not r[1]]
    print()
    print("总计 %d 项,失败 %d 项" % (len(RESULTS), len(failed)))
    for name, _, detail in failed:
        print("  FAIL", name, detail)
    print("现场:", J.BASE)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
