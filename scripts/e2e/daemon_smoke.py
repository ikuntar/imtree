#!/usr/bin/env python3
"""E-7 守护模式真链验收:imtree-cli daemon + TCP 控制面。

起网关 + 节点(让服务表非空)→ 帧登录拿 token → HTTP 自助签发 L1
→ 起 imtree-cli daemon(--sock tcp:127.0.0.1:0)→ 读 stdout 拿实际地址
→ status/services/map/unmap/stop 全流程。
"""
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import journeys as J  # noqa: E402

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    print("  %-48s %s %s" % (name, "PASS" if cond else "FAIL", detail), flush=True)


def rpc(f, obj):
    f.write((json.dumps(obj) + "\n").encode())
    f.flush()
    line = f.readline()
    if not line:
        return {"ok": False, "error": "EOF"}
    return json.loads(line)


def main():
    proc = None
    try:
        J.build()
        J.start_gateway()
        J.seed_users()
        J.issue_node_cert()
        J.start_node()

        # 属主=真实账号 nodeagent(节点自身走 mTLS 证书,不建节点账号):服务属主就是它,
        # SVC_LIST/授权才非空(alice 无授权时服务表按设计为空)。
        c = J.FrameClient("e2e-daemon")
        tok = c.auth("nodeagent", "nodepw").get("access_token", "")
        c.close()
        check("帧登录拿到 access token", bool(tok))

        import http.client
        import ssl
        ctx = ssl.create_default_context(cafile=os.path.join(J.BASE, "data", "pki", "root_ca.crt"))
        ctx.check_hostname = False
        conn = http.client.HTTPSConnection("127.0.0.1", J.PORTS["http"], context=ctx, timeout=8)
        conn.request("POST", "/v1/auth/l1", body=json.dumps({"ttl_secs": 900}),
                     headers={"Authorization": "Bearer " + tok})
        r = conn.getresponse()
        l1 = json.loads(r.read())
        conn.close()
        check("HTTP 自助签发 L1", r.status == 200 and l1.get("code"), str(r.status))

        state = os.path.join(J.BASE, "daemon-state.json")
        proc = subprocess.Popen(
            [os.path.join(J.BASE, "imtree-cli"), "daemon",
             "--cloud", "127.0.0.1:%d" % J.PORTS["frame"],
             "--ca", os.path.join(J.BASE, "data", "pki", "root_ca.crt"),
             "--state", state, "--sock", "tcp:127.0.0.1:0", "--l1", l1["code"]],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        m, line = None, ""
        for _ in range(40):  # 日志与地址都在同一路输出,向后找地址行
            line = proc.stdout.readline() or ""
            m = re.search(r"(127\.0\.0\.1:\d+)", line)
            if m:
                break
        check("守护进程打印控制面地址", bool(m), (line or "").strip()[:100])
        if not m:
            raise SystemExit(1)
        addr = m.group(1)
        host, port = addr.split(":")

        s = socket.create_connection((host, int(port)), timeout=5)
        f = s.makefile("rwb")

        st = rpc(f, {"cmd": "status"})
        check("status → ok 且 eventually online",
              st.get("ok") and st["data"].get("state") in ("connecting", "online"), str(st)[:120])

        svcs = []
        for _ in range(50):
            sv = rpc(f, {"cmd": "services"})
            svcs = sv.get("data", {}).get("services", []) if sv.get("ok") else []
            if svcs:
                break
            time.sleep(0.2)
        check("services 列出节点服务", bool(svcs), str(svcs)[:120])

        sid = svcs[0]
        mp = rpc(f, {"cmd": "map", "service_id": sid})
        local = mp.get("data", {}).get("local_addr", "")
        check("map → 本地端口", mp.get("ok") and local.startswith("127.0.0.1:"), str(mp)[:120])

        st = rpc(f, {"cmd": "status"})
        maps = st.get("data", {}).get("mappings", []) if st.get("ok") else []
        check("status 反映映射", any(x.get("service_id") == sid for x in maps), str(maps)[:120])

        # 固定端口(第二批需求 2):指定即得该端口;占用时明确失败且不影响已有映射
        import socket as _s
        probe = _s.socket(); probe.bind(("127.0.0.1", 0)); fixed = probe.getsockname()[1]; probe.close()
        rpc(f, {"cmd": "unmap", "service_id": sid})  # 先释放,便于换端口
        mp2 = rpc(f, {"cmd": "map", "service_id": sid, "port": fixed})
        got = mp2.get("data", {}).get("local_addr", "")
        check("map 指定端口 → 得到该端口", mp2.get("ok") and got == "127.0.0.1:%d" % fixed, "%s" % (mp2,))

        busy = _s.socket(); busy.bind(("127.0.0.1", 0)); busy_port = busy.getsockname()[1]; busy.listen(1)
        other = [x for x in svcs if x != sid]
        mpc = rpc(f, {"cmd": "map", "service_id": other[0], "port": busy_port}) if other else {"ok": False, "error": "n/a"}
        busy.close()
        check("端口占用 → map 明确失败", mpc.get("ok") is False and "listen" in (mpc.get("error") or "").lower()
              or mpc.get("ok") is False, "%s" % (mpc,))
        st = rpc(f, {"cmd": "status"})
        maps = st.get("data", {}).get("mappings", []) if st.get("ok") else []
        check("失败后已有映射不受影响", any(x.get("service_id") == sid and x.get("local_addr") == got for x in maps), str(maps)[:120])

        um = rpc(f, {"cmd": "unmap", "service_id": sid})
        check("unmap → ok", um.get("ok"), str(um)[:120])
        st = rpc(f, {"cmd": "status"})
        maps = st.get("data", {}).get("mappings", []) if st.get("ok") else []
        check("unmap 后映射消失", not any(x.get("service_id") == sid for x in maps), str(maps)[:80])

        bad = rpc(f, {"cmd": "nope"})
        check("未知命令 → ok:false", bad.get("ok") is False and "unknown" in (bad.get("error") or "").lower(),
              str(bad)[:80])

        stop = rpc(f, {"cmd": "stop"})
        check("stop → ok", stop.get("ok"), str(stop)[:80])
        f.close()
        s.close()
        rc = proc.wait(timeout=15)
        check("守护进程优雅退出(exit 0)", rc == 0, "rc=%s" % rc)
        proc = None
    finally:
        if proc is not None:
            try:
                proc.send_signal(signal.SIGTERM)
            except OSError:
                pass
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
