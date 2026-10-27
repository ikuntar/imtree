#!/usr/bin/env python3
"""管理端能力真连验收(docs/ADMIN-DESIGN.md 批 A + 批 B + 批 C):

  A 只读:用户列表/详情、邀请列表、会话列表
  B 生命周期:停用(四处同时生效)/恢复、改角色护栏
  C 口令与踢线:重置口令(一次性明文、旧凭证失效)、踢线(不动凭证)

复用 scripts/e2e/journeys.py 的构建/启动/种子基建与 contract_controlplane 的 rest/login_pair。
"""
import json
import os
import signal
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import journeys as J  # noqa: E402
from contract_controlplane import check, login_pair, rest, RESULTS  # noqa: E402


def frame_auth(user, pw, device):
    """帧面密码登录,返回 (type, payload dict)。"""
    c = J.FrameClient(device)
    c.send(0x01, {"proto_version": 1, "method": "password",
                  "username": user, "password": pw, "device_id": device})
    typ, pl = c.recv()
    c.close()
    try:
        return typ, json.loads(pl)
    except Exception:
        return typ, {}


def main():
    try:
        J.build()
        J.start_gateway()
        J.seed_users()

        admin = login_pair("admin", "adminpw", "adm-1")["access_token"]
        alice = login_pair("alice", "alicepw", "adm-alice")["access_token"]
        bob_pair = login_pair("bob", "bobpw", "adm-bob")
        bob = bob_pair["access_token"]
        bob_id = "u-bob"

        # ---------- A 只读 ----------
        st, users = rest(admin, "GET", "/v1/admin/users")
        items = users.get("items", []) if st == 200 else []
        one = next((u for u in items if u["id"] == bob_id), None)
        check("用户列表:字段齐全", st == 200 and one is not None and
              {"id", "name", "role", "disabled", "created_at", "device_count"} <= set(one), "%s" % (st,))
        # 种子用户的 created_at 是 1(秒),×1000 后只有 1000 —— 用真建号验证毫秒口径。
        st, _ = rest(admin, "POST", "/v1/admin/users",
                     {"name": "e2e-ms-user", "password": "pw-123456", "role": "member"})
        st, fresh = rest(admin, "GET", "/v1/admin/users?q=e2e-ms-user")
        fitems = fresh.get("items", []) if st == 200 else []
        check("用户列表:created_at 是毫秒", len(fitems) == 1 and int(fitems[0]["created_at"]) > 10**11,
              "%s" % (fitems[0]["created_at"] if fitems else None,))
        check("用户列表:meta.admin_count = 1", users.get("meta", {}).get("admin_count") == 1,
              "%s" % (users.get("meta"),))

        st, only = rest(admin, "GET", "/v1/admin/users?q=%25")
        check("用户列表:q=% 被转义(不返回全站)", st == 200 and len(only.get("items", [])) == 0,
              "%s 条" % (len(only.get("items", [])) if st == 200 else "?",))

        st, detail = rest(admin, "GET", "/v1/admin/users/%s" % bob_id)
        check("用户详情:设备/配额字段", st == 200 and isinstance(detail.get("devices"), list)
              and "storage" in detail and "conv_count" in detail, "%s" % (st,))
        st, _ = rest(admin, "GET", "/v1/admin/users/no-such-user")
        check("用户详情:不存在 → 404", st == 404, "%s" % (st,))

        st, inv = rest(admin, "POST", "/v1/admin/invites", {"note": "管理端列表用例"})
        inv_id = inv.get("id") if st == 200 else ""
        st, invs = rest(admin, "GET", "/v1/admin/invites?status=pending")
        check("邀请列表:能看到刚签的码", st == 200 and any(i["id"] == inv_id for i in invs.get("items", [])),
              "%s" % (st,))

        st, convs = rest(admin, "GET", "/v1/admin/convs")
        check("会话列表:只读可用", st == 200 and isinstance(convs.get("items"), list), "%s" % (st,))

        # 非 admin 与未登录
        st, _ = rest(alice, "GET", "/v1/admin/users")
        check("非 admin 调管理端 → 403", st == 403, "%s" % (st,))
        st, _ = rest("", "GET", "/v1/admin/users")
        check("未登录调管理端 → 401", st == 401, "%s" % (st,))

        # ---------- B 停用 / 恢复 ----------
        st, out = rest(admin, "POST", "/v1/admin/users/%s/disable" % bob_id, {"reason": "e2e 离职"})
        check("停用 → 200 且回吊销计数", st == 200 and out.get("disabled") is True
              and int(out.get("revoked_tokens", 0)) >= 1, "%s %s" % (st, out))

        st, _ = rest(bob, "GET", "/v1/me")
        check("停用后旧 access 立即失效(401)", st == 401, "%s" % (st,))
        st, _ = rest("", "POST", "/v1/token/refresh", {"refresh_token": bob_pair.get("refresh_token", "")})
        check("停用后旧 refresh 不能续期", st in (401, 403), "%s" % (st,))
        typ, pl = frame_auth("bob", "bobpw", "adm-bob2")
        check("停用后重新登录 → ERR_ACCOUNT_DISABLED",
              typ == 0x03 and pl.get("code") == "ERR_ACCOUNT_DISABLED", "%s %s" % (hex(typ), pl.get("code")))

        st, out = rest(admin, "POST", "/v1/admin/users/%s/disable" % bob_id)
        check("重复停用幂等(计数 0)", st == 200 and int(out.get("revoked_devices", -1)) == 0, "%s %s" % (st, out))

        st, _ = rest(admin, "POST", "/v1/admin/users/%s/enable" % bob_id)
        check("恢复 → 200", st == 200, "%s" % (st,))
        typ, pl = frame_auth("bob", "bobpw", "adm-bob3")
        check("恢复后重新登录成功", typ == 0x02 and bool(pl.get("access_token")), "%s" % (hex(typ),))
        bob = pl.get("access_token", "")

        # 护栏:停用自己 / 降级自己
        st, out = rest(admin, "POST", "/v1/admin/users/u-admin/disable")
        check("停用自己 → 403", st == 403, "%s %s" % (st, out))
        st, out = rest(admin, "POST", "/v1/admin/users/u-admin/role", {"role": "member"})
        check("降级自己 → 403", st == 403, "%s %s" % (st, out))

        # ---------- 改角色 ----------
        st, out = rest(admin, "POST", "/v1/admin/users/%s/role" % bob_id, {"role": "admin"})
        check("升管理员 → 200", st == 200 and out.get("role") == "admin", "%s %s" % (st, out))
        st, out = rest(bob, "GET", "/v1/admin/users")
        check("升权后立即能调管理端", st == 200, "%s" % (st,))
        st, _ = rest(admin, "POST", "/v1/admin/users/%s/role" % bob_id, {"role": "member"})
        check("降回成员 → 200", st == 200, "%s" % (st,))

        # ---------- C 重置口令 / 踢线 ----------
        st, out = rest(admin, "POST", "/v1/admin/users/%s/password" % bob_id, {"password": None})
        newpw = out.get("password", "")
        check("重置口令:回一次性明文(≥8 位)", st == 200 and len(newpw) >= 8, "%s" % (st,))
        typ, pl = frame_auth("bob", "bobpw", "adm-bob4")
        check("旧口令登录失败", typ == 0x03, "%s" % (hex(typ),))
        typ, pl = frame_auth("bob", newpw, "adm-bob5")
        check("新口令登录成功", typ == 0x02 and bool(pl.get("access_token")), "%s" % (hex(typ),))
        bob = pl.get("access_token", "")  # 后续"非群主解散"用这一枚(旧 token 已随重置口令吊销)

        st, out = rest(admin, "POST", "/v1/admin/users/%s/kick" % bob_id)
        check("踢线 → 200(kicked≥0)", st == 200 and "kicked" in out, "%s %s" % (st, out))
        st, _ = rest(pl.get("access_token", ""), "GET", "/v1/me")
        check("踢线不动凭证(重连/继续用仍 200)", st == 200, "%s" % (st,))

        # 审计:新增动作可查
        st, au = rest(admin, "GET", "/v1/admin/audit?limit=50")
        acts = [e.get("action") for e in au.get("entries", [])] if st == 200 else []
        check("审计含 user_disable/user_role_change", st == 200 and
              "user_disable" in acts and "user_role_change" in acts, "%s" % (acts,))
        check("审计链完整", st == 200 and au.get("chain_ok") is True, "%s" % (au.get("chain_ok"),))

        # ---------- 会话治理:冻结(管理员) / 解散(群主) ----------
        st, out = rest(admin, "POST", "/v1/admin/convs",
                       {"conv_id": "c-gov", "type": "grp", "members": ["u-alice", "u-bob"]})
        check("管理员代建群", st in (200, 201), "%s %s" % (st, out))

        st, out = rest(admin, "POST", "/v1/admin/convs/c-gov/freeze")
        check("冻结群 → 200", st == 200 and out.get("frozen") is True, "%s %s" % (st, out))

        c = J.FrameClient("gov-alice")
        c.auth("alice", "alicepw")
        c.send(0x10, {"conv_id": "c-gov", "client_msg_id": "gov-1", "kind": "text", "body": "冻结期间发的"})
        typ, pl = c.recv()
        code = json.loads(pl).get("code") if typ == 0x03 else ""
        check("冻结期间发消息 → ERR_CONV_FROZEN", typ == 0x03 and code == "ERR_CONV_FROZEN",
              "%s %s" % (hex(typ), code))
        c.close()

        st, out = rest(admin, "POST", "/v1/admin/convs/c-gov/unfreeze")
        check("解冻 → 200", st == 200 and out.get("frozen") is False, "%s %s" % (st, out))
        c = J.FrameClient("gov-alice2")
        c.auth("alice", "alicepw")
        c.send(0x10, {"conv_id": "c-gov", "client_msg_id": "gov-2", "kind": "text", "body": "解冻后正常"})
        typ, pl = c.recv()
        check("解冻后可正常发送", typ == 0x11, "%s" % (hex(typ),))
        c.close()

        alice_tok = login_pair("alice", "alicepw", "gov-alice3")["access_token"]
        st, out = rest(bob, "POST", "/v1/convs/c-gov/dissolve")
        check("非群主解散 → 403", st == 403, "%s %s" % (st, out))
        st, out = rest(alice_tok, "POST", "/v1/convs/c-gov/dissolve")
        check("群主解散 → 200", st == 200 and out.get("dissolved") is True, "%s %s" % (st, out))
        st, lst = rest(alice_tok, "GET", "/v1/convs")
        gone = all(c.get("conv_id") != "c-gov" for c in lst.get("convs", [])) if st == 200 else False
        check("解散后成员列表里消失", gone, "%s" % (st,))
        st, adl = rest(admin, "GET", "/v1/admin/convs")
        rec = next((x for x in adl.get("items", []) if x.get("conv_id") == "c-gov"), None)
        check("管理端仍能看到已解散群(dissolved_at>0)", bool(rec) and int(rec.get("dissolved_at", 0)) > 0,
              "%s" % (rec and rec.get("dissolved_at"),))
        st, _ = rest(alice_tok, "GET", "/v1/convs/c-gov/changes?since_rev=0")
        check("解散后变更同步 → 404", st == 404, "%s" % (st,))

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
