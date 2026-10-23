#!/usr/bin/env python3
"""控制面契约真连冒烟(BACKEND-GAPS 决定 1/2 的验收):

两账号 alice/bob(均为 member,不借管理员)完成:
  GET /v1/me → GET /v1/users?q= → POST /v1/convs(p2p 幂等)→ 对端 GET /v1/convs
  → POST /v1/auth/l1(给自己 200 / 给他人 403)→ admin 给他人 200 → POST /v1/logout 后凭证失效

复用 scripts/e2e/journeys.py 的构建/启动/种子/帧登录基建。
"""
import hashlib
import http.client
import json
import os
import signal
import ssl
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import journeys as J  # noqa: E402

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    print("  %-46s %s %s" % (name, "PASS" if cond else "FAIL", detail), flush=True)


def login(user, pw, device):
    c = J.FrameClient(device)
    ok = c.auth(user, pw)
    c.close()
    return ok.get("access_token", "")


def login_pair(user, pw, device):
    """登录并返回完整 AUTH_OK(续期用例要 refresh_token)。"""
    c = J.FrameClient(device)
    ok = c.auth(user, pw)
    c.close()
    return ok


def rest(tok, method, path, body=None):
    ctx = ssl.create_default_context(cafile=os.path.join(J.BASE, "data", "pki", "root_ca.crt"))
    ctx.check_hostname = False
    conn = http.client.HTTPSConnection("127.0.0.1", J.PORTS["http"], context=ctx, timeout=8)
    headers = {"Authorization": "Bearer " + tok} if tok else {}
    data = json.dumps(body) if body is not None else None
    conn.request(method, path, body=data, headers=headers)
    r = conn.getresponse()
    out = r.read()
    conn.close()
    return r.status, (json.loads(out) if out[:1] == b"{" else out)


def main():
    try:
        J.build()
        J.start_gateway()
        J.seed_users()

        ta = login("alice", "alicepw", "e2e-alice")
        tb = login("bob", "bobpw", "e2e-bob")
        tadmin = login("admin", "adminpw", "e2e-admin2")
        check("两账号 + admin 帧登录拿到 access token", ta and tb and tadmin)

        st, me = rest(ta, "GET", "/v1/me")
        check("GET /v1/me", st == 200 and me.get("user_id") == "u-alice"
              and me.get("name") == "alice" and me.get("role") == "member"
              and me.get("device_id") == "e2e-alice", "%s %s" % (st, me))

        st, us = rest(ta, "GET", "/v1/users?q=bo")
        ids = [u["user_id"] for u in us.get("users", [])] if st == 200 else []
        check("GET /v1/users?q= 只回 id/name 且命中 bob", st == 200 and "u-bob" in ids
              and all(set(u) == {"user_id", "name"} for u in us["users"]), "%s %s" % (st, us))

        st, us2 = rest(ta, "GET", "/v1/users?ids=u-bob,u-admin,u-ghost")
        got = [u["user_id"] for u in us2.get("users", [])] if st == 200 else []
        check("GET /v1/users?ids= 保序且缺失静默", st == 200 and got == ["u-bob", "u-admin"], "%s %s" % (st, us2))

        st, e = rest(ta, "GET", "/v1/users?q=a&ids=u-bob")
        check("q 与 ids 互斥 → 400", st == 400, "%s" % (st,))

        st, c1 = rest(ta, "POST", "/v1/convs", {"type": "p2p", "members": ["u-bob"]})
        ok1 = st == 200 and c1.get("created") is True and c1.get("type") == "p2p"
        check("POST /v1/convs p2p 建会话(created=true)", ok1, "%s %s" % (st, c1))

        st, c2 = rest(tb, "POST", "/v1/convs", {"type": "p2p", "members": ["u-alice"]})
        check("反向再建 → 幂等复用同一会话(created=false)",
              st == 200 and c2.get("created") is False and c2.get("conv_id") == c1.get("conv_id"),
              "%s %s" % (st, c2))

        st, lv = rest(tb, "GET", "/v1/convs")
        convs = {c["conv_id"]: c for c in lv.get("convs", [])} if st == 200 else {}
        c = convs.get(c1.get("conv_id"), {})
        check("对端 GET /v1/convs 可见该会话且成员/字段齐",
              st == 200 and c.get("type") == "p2p" and set(c.get("members", [])) == {"u-alice", "u-bob"}
              and c.get("max_seq") == 0 and c.get("last_read_seq") == 0 and c.get("updated_ts", 0) > 0,
              "%s %s" % (st, c))
        check("会话摘要含 name(未命名为空串)与 members_read",
              "name" in c and c["name"] == "" and set(c.get("members_read", {})) == {"u-alice", "u-bob"},
              "%s" % (c,))

        st, gp = rest(ta, "POST", "/v1/convs", {"type": "grp", "members": ["u-bob", "u-admin"]})
        check("POST /v1/convs grp 建群(created=true)", st == 200 and gp.get("created") is True, "%s %s" % (st, gp))
        # G-4 群名:owner 可改、普通成员不可改、对端可见。
        st, rn = rest(ta, "POST", "/v1/convs/" + gp["conv_id"] + "/name", {"name": "研发群"})
        check("群名 owner 改名 → 200", st == 200 and rn.get("name") == "研发群", "%s %s" % (st, rn))
        st, e = rest(tb, "POST", "/v1/convs/" + gp["conv_id"] + "/name", {"name": "抢名"})
        check("普通成员改名 → 403", st == 403, "%s %s" % (st, e))
        st, lv3 = rest(tb, "GET", "/v1/convs")
        nm = [x.get("name") for x in lv3.get("convs", []) if x["conv_id"] == gp["conv_id"]]
        check("对端列表看到新群名", st == 200 and nm == ["研发群"], "%s" % (nm,))

        # G-5 服务清单:无服务注册时也必须是 200 + 空数组(不能 500/漏装配)
        st, sl = rest(ta, "GET", "/v1/services")
        check("GET /v1/services → 200 且 services 为数组",
              st == 200 and isinstance(sl.get("services"), list), "%s %s" % (st, str(sl)[:80]))

        # G-8 设备 current 标记
        st, dv = rest(ta, "GET", "/v1/devices")
        cur = [d for d in dv.get("devices", []) if d.get("current")] if st == 200 else []
        check("设备列表恰一台 current 且为本机", st == 200 and len(cur) == 1
              and cur[0].get("id") == "e2e-alice", "%s %s" % (st, dv))

        st, lv2 = rest(tadmin, "GET", "/v1/convs")
        check("被拉入的 admin 也能在列表看到群",
              st == 200 and any(x["conv_id"] == gp.get("conv_id") for x in lv2.get("convs", [])), "%s" % (st,))

        st, l1 = rest(ta, "POST", "/v1/auth/l1", {"ttl_secs": 900})
        check("非 admin 自助签发 L1(不指定 user_id)→ 200 + code",
              st == 200 and l1.get("code") and l1.get("expires_at"), "%s %s" % (st, str(l1)[:60]))
        st, l1b = rest(ta, "POST", "/v1/auth/l1", {"user_id": "u-alice"})
        check("非 admin 指定自己 → 200", st == 200 and l1b.get("code"), "%s" % (st,))
        st, e = rest(ta, "POST", "/v1/auth/l1", {"user_id": "u-bob"})
        check("非 admin 给他人签发 → 403 ERR_SCOPE_DENIED",
              st == 403 and e.get("error", {}).get("code") == "ERR_SCOPE_DENIED", "%s %s" % (st, e))
        st, l1c = rest(tadmin, "POST", "/v1/auth/l1", {"user_id": "u-bob"})
        check("admin 给他人签发 → 200", st == 200 and l1c.get("code"), "%s" % (st,))

        st, _ = rest(ta, "GET", "/v1/convs")
        before = st
        st, lo = rest(ta, "POST", "/v1/logout")
        check("POST /v1/logout → 200 logged_out", st == 200 and lo.get("status") == "logged_out", "%s %s" % (st, lo))
        st2, e2 = rest(ta, "GET", "/v1/convs")
        check("登出后旧 access token 失效(401)",
              before == 200 and st2 == 401 and e2.get("error", {}).get("code") == "ERR_NOT_AUTHENTICATED",
              "before=%s after=%s" % (before, st2))
        st, lo2 = rest(tb, "POST", "/v1/logout")
        check("登出幂等(另一账号各自成功)", st == 200, "%s" % (st,))

        # 注册只经邀请码(G-16 拍板):纯核销必须被拒,带凭据建号可用。
        st, inv = rest(tadmin, "POST", "/v1/admin/invites", {"note": "e2e-reg"})
        code = inv.get("code", "") if st == 200 else ""
        check("管理员发邀请码", st == 200 and code, "%s" % (st,))
        st, e = rest("", "POST", "/v1/invites/redeem", {"invite_code": code})
        check("纯核销(无 username/password)→ 400", st == 400, "%s %s" % (st, e))
        st, rg = rest("", "POST", "/v1/invites/redeem",
                      {"invite_code": code, "username": "e2e-newbie", "password": "pw-123456"})
        check("带凭据核销建号 → 200 + user_id",
              st == 200 and rg.get("status") == "redeemed" and rg.get("user_id"), "%s %s" % (st, rg))
        tn = login("e2e-newbie", "pw-123456", "e2e-newbie-dev")
        st, me2 = rest(tn, "GET", "/v1/me")
        check("新注册账号可登录且 /v1/me 正确",
              tn and st == 200 and me2.get("name") == "e2e-newbie" and me2.get("role") == "member",
              "%s %s" % (st, me2))
        st, e = rest("", "POST", "/v1/invites/redeem",
                     {"invite_code": code, "username": "e2e-dup", "password": "pw-123456"})
        check("同一邀请码二次核销 → 400(防双花)", st == 400, "%s" % (st,))

        # —— 第三批 #8:心跳下发真实值(此前硬编码 25,实际 15)——
        ok = login_pair("alice", "alicepw", "e2e-hb")
        check("AUTH_OK.heartbeat_interval 与实际一致(=15)", ok.get("heartbeat_interval") == 15,
              "hb=%s" % (ok.get("heartbeat_interval"),))

        # —— 第三批 #3:/v1/me 带云盘额度,上传中文件计入 used_bytes ——
        # 注意:上面的 logout 用例已把 alice 旧 access 置失效,这里重新登录取新 token。
        ta = login_pair("alice", "alicepw", "e2e-alice-quota")["access_token"]
        st, me = rest(ta, "GET", "/v1/me")
        sto = me.get("storage") if isinstance(me, dict) else None
        check("/v1/me 带 storage(配额/上限可见)", st == 200 and isinstance(sto, dict) and
              sto.get("max_file_bytes") == 104857600 and sto.get("hard_cap_bytes") == 4294967296 and
              sto.get("quota_bytes") == 2147483648, "%s" % (sto,))
        used0 = sto.get("used_bytes", -1) if isinstance(sto, dict) else -1
        pay = b"quota-probe-" + os.urandom(32)
        st, out = rest(ta, "POST", "/files", {"name": "q.bin", "size": len(pay),
                                             "sha256": hashlib.sha256(pay).hexdigest(),
                                             "chunk_size": 4096})
        st2, me2 = rest(ta, "GET", "/v1/me")
        used1 = me2["storage"]["used_bytes"] if isinstance(me2, dict) and me2.get("storage") else -1
        check("上传中(uploading)文件计入 used_bytes", st in (200, 201) and used1 >= used0 + len(pay),
              "%s → %s" % (used0, used1))

        # —— 第三批 #11:HTTP 续期(不新开连接、不顶号)——
        pair = login_pair("bob", "bobpw", "e2e-bob-refresh")
        st, r1 = rest("", "POST", "/v1/token/refresh", {"refresh_token": pair.get("refresh_token", "")})
        check("POST /v1/token/refresh → 200 且回新对", st == 200 and bool(r1.get("access_token"))
              and bool(r1.get("refresh_token")), "%s" % (st,))
        st, _ = rest(r1.get("access_token", ""), "GET", "/v1/me")
        check("续期后的新 access 立即可用", st == 200, "%s" % (st,))
        st, _ = rest("", "POST", "/v1/token/refresh", {"refresh_token": pair.get("refresh_token", "")})
        check("旧 refresh 重放 → 401(TV-07 吊销)", st == 401, "%s" % (st,))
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
