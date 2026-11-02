#!/usr/bin/env python3
"""压测驱动:两档资源画像(local / ecs) × 四个场景。

资源约束(按用户要求,测试本身要克制):
- 服务端:local 用 12 核;ecs 画像用 2 核 + GOMAXPROCS=2 + GOMEMLIMIT=1152MiB
- 压测客户端:taskset 固定 8-15 核,不与被测抢核
- 每个场景 10~15 秒;数据库落临时目录,结束后删除

输出:每个场景的 sent/ok/p50/p95/p99/错误码 + 服务端 RSS 峰值。
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
E2E = os.path.join(HERE, "..", "..", "e2e")
sys.path.insert(0, os.path.abspath(E2E))
import journeys as J  # noqa: E402
from contract_controlplane import rest  # noqa: E402

REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
PORTS = {"http": 28180, "frame": 28484, "node": 28485}
ROWS = []
BIN = ""  # J.build() 产出的 imtreed 绝对路径(之后 J.BASE 会被改成各 profile 的数据目录)


class Server:
    def __init__(self, profile):
        self.profile = profile
        self.dir = tempfile.mkdtemp(prefix="imtree-load-%s-" % profile)
        self.data = os.path.join(self.dir, "data")
        os.makedirs(self.data, exist_ok=True)
        env = dict(os.environ)
        env.update({
            "IMTREE_DATA_DIR": self.data,
            "IMTREE_SCHEMA_DIR": os.path.join(REPO, "db"),
            "IMTREE_LISTEN_ADDR": "127.0.0.1:%d" % PORTS["http"],
            "IMTREE_FRAME_ADDR": "127.0.0.1:%d" % PORTS["frame"],
            "IMTREE_NODE_ADDR": "127.0.0.1:%d" % PORTS["node"],
            "IMTREE_BOOTSTRAP_ADMIN": "load-admin",
            "IMTREE_BOOTSTRAP_PASSWORD": "load-admin-pw",
            "IMTREE_BACKUP_INTERVAL": "1h",
            # 压测要开够连接/消息档位:e2e 默认档(生产 5/min)会直接掐掉并发
            "IMTREE_LIMIT_CONN": "10000",
            "IMTREE_LIMIT_MSG": "100000",
            # 登录限速按 IP 计 10/小时(生产值);压测要 100 个设备各登录一次
            "IMTREE_LIMIT_LOGIN": "100000",
        })
        if profile == "ecs":
            # 目标机规格:2 vCPU / 1.6GB;Go 侧只用 1.1GiB,给系统与页缓存留余量。
            env["GOMAXPROCS"] = "2"
            env["GOMEMLIMIT"] = "1152MiB"
            cmd = ["taskset", "-c", "0,1", BIN]
        else:
            env["GOMAXPROCS"] = "12"
            env["GOMEMLIMIT"] = "2GiB"  # 本机档也限住,测试不许吃满开发机
            cmd = ["taskset", "-c", "0-11", BIN]
        # 每 IP 连接上限默认 64(防 DoS)。压测从单一 127.0.0.1 发起会被限住,
        # 这里抬高到 2048;生产环境客户端来自真实多 IP,不受此影响。
        with open(os.path.join(self.data, "config.json"), "w", encoding="utf-8") as f:
            json.dump({"max_conns": 4096, "per_ip_conns": 2048}, f)
        self.log = open(os.path.join(self.dir, "gw.log"), "w")
        self.p = subprocess.Popen(cmd, env=env, cwd=REPO, stdout=self.log, stderr=subprocess.STDOUT)
        self.peak_kb = 0
        self._stop = False
        self._sampler = threading.Thread(target=self._sample, daemon=True)
        self._sampler.start()

    def _sample(self):
        path = "/proc/%d/status" % self.p.pid
        cmdline = "/proc/%d/cmdline" % self.p.pid
        while not self._stop:
            try:
                # pid 复用防护:进程若已退出,pid 可能被 go build 等复用(内存差一个量级)
                with open(cmdline, "rb") as cf:
                    if b"imtreed" not in cf.read():
                        return
                with open(path) as f:
                    for line in f:
                        if line.startswith("VmRSS:"):
                            kb = int(line.split()[1])
                            self.peak_kb = max(self.peak_kb, kb)
                            break
            except OSError:
                return
            time.sleep(0.25)

    def wait_ready(self, timeout=40):
        # journeys.wait_port 成功返回 None、超时抛异常 —— 别把 None 当失败。
        try:
            J.wait_port(PORTS["frame"], timeout)
            return True
        except Exception:  # noqa: BLE001
            return False

    def stop(self):
        self._stop = True
        try:
            self.p.send_signal(signal.SIGTERM)
            self.p.wait(15)
        except Exception:  # noqa: BLE001
            try:
                self.p.kill()
            except Exception:  # noqa: BLE001
                pass
        self.log.close()

    def rss_mb(self):
        return self.peak_kb / 1024.0


def admin_token():
    c = J.FrameClient("load-admin-dev")
    tok = c.auth("load-admin", "load-admin-pw")["access_token"]
    c.close()
    return tok


def seed(admin):
    ids = {}
    for name in ("load-alice", "load-bob"):
        st, out = rest(admin, "POST", "/v1/admin/users",
                       {"name": name, "password": "load-pw-123", "role": "member"})
        if st != 200:
            raise SystemExit("建号失败 %s %s" % (st, out))
        ids[name] = out["user_id"]
    st, out = rest(admin, "POST", "/v1/admin/convs",
                   {"conv_id": "c-load", "type": "grp",
                    "members": [ids["load-alice"], ids["load-bob"]]})
    if st not in (200, 201):
        raise SystemExit("建会话失败 %s %s" % (st, out))
    return ids


def run_loadgen(mode, devices, rate, conv, duration, ca):
    cmd = ["taskset", "-c", "8-15", "go", "run", os.path.join(REPO, "tools", "loadgen", "main.go"),
           "-addr", "127.0.0.1:%d" % PORTS["frame"],
           "-ca", ca, "-user", "load-alice", "-pass", "load-pw-123",
           "-devices", str(devices), "-conv", conv, "-rate", str(rate),
           "-duration", "%ds" % duration, "-mode", mode, "-json"]
    out = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, timeout=duration + 120)
    line = (out.stdout or "").strip().splitlines()
    if not line:
        return {"error": (out.stderr or "")[:300]}
    try:
        return json.loads(line[-1])
    except json.JSONDecodeError:
        return {"error": line[-1][:300]}


def scenarios():
    """(名字, mode, devices, rate, duration)"""
    return [
        ("idle-100", "conn", 100, 0, 10),
        ("msg-20-100", "msg", 100, 20, 15),
        ("msg-50-100", "msg", 100, 50, 15),
        ("pull-100", "pull", 100, 0, 10),
    ]


def main():
    global BIN
    J.build()
    BIN = os.path.join(J.BASE, "imtreed")
    J.PORTS.update(PORTS)  # FrameClient/rest 都从 J.PORTS 取端口
    ca = None
    for profile in ("local", "ecs"):
        srv = Server(profile)
        try:
            if not srv.wait_ready():
                print("[%s] 服务未就绪:\n%s" % (profile, open(os.path.join(srv.dir, "gw.log")).read()[-800:]))
                continue
            ca = os.path.join(srv.data, "pki", "root_ca.crt")
            J.BASE = srv.dir  # rest() 取 CA 的路径
            admin = admin_token()
            seed(admin)
            time.sleep(1.5)
            base_rss = srv.rss_mb()
            print("\n== profile=%s: 空载 RSS=%.0fMB ==" % (profile, base_rss))
            for name, mode, devices, rate, dur in scenarios():
                srv.peak_kb = int(base_rss * 1024)
                r = run_loadgen(mode, devices, rate, "c-load", dur, ca)
                if "error" in r:
                    print("  %-12s ERROR %s" % (name, r["error"]))
                    ROWS.append({"profile": profile, "scenario": name, "error": r["error"]})
                    continue
                row = {
                    "profile": profile, "scenario": name,
                    "sent": r["sent"], "ok": r["ok"],
                    "p50_ms": r["p50_us"] / 1000.0, "p95_ms": r["p95_us"] / 1000.0,
                    "p99_ms": r["p99_us"] / 1000.0,
                    "errors": r["errors"], "rss_peak_mb": round(srv.rss_mb(), 1),
                }
                ROWS.append(row)
                print("  %-12s sent=%-5d ok=%-5d p50=%.1fms p95=%.1fms p99=%.1fms rss=%.0fMB errs=%s"
                      % (name, row["sent"], row["ok"], row["p50_ms"], row["p95_ms"], row["p99_ms"],
                         row["rss_peak_mb"], row["errors"] or "-"))
        finally:
            srv.stop()

    print("\n== 汇总 ==")
    for r in ROWS:
        print(json.dumps(r, ensure_ascii=False))
    out = os.path.join(REPO, "workspace", "load-result.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(ROWS, f, ensure_ascii=False, indent=2)
    print("结果:", out)


if __name__ == "__main__":
    main()
