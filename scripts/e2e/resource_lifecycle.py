#!/usr/bin/env python3
"""三层资源/授权模型真连验收(2026-11-15 交接文档 §7 的 1/2/3/4/5)。

覆盖:
  1. 目录通过 grants 对个人可见(visible_reason=grant / via=grant:<id>)
  2. 目录挂到会话(POST /v1/shares/{id}/bind)→ /v1/convs/{id}/resources 可见
  3. 解散会话:显式撤销 conv: 授权(revoked_reason=conv_dissolved)+ 解绑目录
  4. 撤销后不可见、不能再绑到已解散会话
  5. 非属主不能绑定别人的目录
"""
import json
import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import journeys as J  # noqa: E402
from contract_controlplane import check, login_pair, rest, RESULTS  # noqa: E402

SHARE = "share:node-x:docs"
NODE = "node-x"


def seed_share():
    db = os.path.join(J.BASE, "data", "imtree.db")
    conn = sqlite3.connect(db)
    try:
        conn.execute("INSERT OR REPLACE INTO nodes(id,name,type,tunnel_status,pubkey,created_at)"
                     " VALUES(?,?,'lan','up','',1)", (NODE, NODE))
        # 绑到另一个群(g-other),这样 alice/bob 都不是成员 → 只能靠授权看见
        conn.execute("INSERT OR REPLACE INTO conversations(id,type,created_at)"
                     " VALUES('g-other','grp',1)")
        conn.execute("INSERT OR REPLACE INTO shares(id,node_id,name,path,mode,bind_conv,owner_id,created_at)"
                     " VALUES(?,?,'docs','/srv/docs','dir','g-other','u-alice',1)", (SHARE, NODE))
        conn.commit()
    finally:
        conn.close()


def shares_row(tok, who=""):
    st, body = rest(tok, "GET", "/v1/shares")
    row = next((x for x in body.get("shares", []) if x["id"] == SHARE), None) if st == 200 else None
    return st, row


def main():
    try:
        J.build()
        J.start_gateway()
        J.seed_users()
        seed_share()

        alice = login_pair("alice", "alicepw", "rl-alice")["access_token"]
        bob = login_pair("bob", "bobpw", "rl-bob")["access_token"]

        # alice 建群(带 bob),用于 conv: 授权与资源聚合
        st, conv = rest(alice, "POST", "/v1/convs", {"type": "grp", "members": ["u-bob"]})
        check("alice 建群", st == 200 and conv.get("conv_id"), f"status={st} {conv}")
        gid = conv.get("conv_id", "")
        if not gid:
            return

        # ---------- 1) 个人授权可见 ----------
        st, g = rest(alice, "POST", "/v1/grants",
                     {"resource": SHARE, "principal": "user:u-bob", "perm": "dav:mount"})
        check("目录授权给 bob(kind=acl)", st == 200 and g.get("kind") == "acl", f"status={st} {g}")
        gid_user = g.get("id", "")

        st, body = rest(bob, "GET", "/v1/shares")
        row = next((s for s in body.get("shares", []) if s["id"] == SHARE), None)
        check("bob 通过授权看见目录", st == 200 and row is not None, f"status={st} n={len(body.get('shares', []))}")
        if row:
            check("可见来源= grant/via=grant:<id>",
                  row.get("visible_reason") == "grant" and row.get("via") == "grant:" + gid_user,
                  f"{row.get('visible_reason')}/{row.get('via')}")

        # ---------- 2) conv: 授权 + 挂到会话 + 资源聚合 ----------
        st, gc = rest(alice, "POST", "/v1/grants",
                      {"resource": SHARE, "principal": "conv:" + gid, "perm": "dav:mount"})
        check("目录授权给群(kind=acl)", st == 200 and gc.get("kind") == "acl", f"status={st} {gc}")

        # 属主把目录挂到群;bob 作为成员,可见来源应升级为 bind_conv
        st, b = rest(alice, "POST", f"/v1/shares/{SHARE}/bind", {"conv_id": gid})
        check("属主把目录挂到群", st == 200 and b.get("bind_conv") == gid, f"status={st} {b}")

        st, row = shares_row(bob)
        check("挂载后 bob 的可见来源= bind_conv",
              row is not None and row.get("visible_reason") == "bind_conv", f"{row}")

        st, res = rest(bob, "GET", f"/v1/convs/{gid}/resources")
        ids = [s["id"] for s in res.get("shares", [])] if st == 200 else []
        check("会话资源聚合含该目录", st == 200 and SHARE in ids, f"status={st} ids={ids}")

        # ---------- 3) 解散:撤销 conv 授权 + 解绑(个人授权不受影响) ----------
        st, d = rest(alice, "POST", f"/v1/convs/{gid}/dissolve")
        check("群主解散群", st == 200 and d.get("dissolved") is True, f"status={st} {d}")
        check("解散回执带撤销条数", int(d.get("revoked_grants", 0)) >= 1, f"revoked={d.get('revoked_grants')}")

        st, issued = rest(alice, "GET", "/v1/grants")
        rows = issued.get("issued", []) if st == 200 else []
        cg = next((r for r in rows if r.get("id") == gc.get("id")), None)
        check("conv 授权被显式撤销且留原因",
              cg is not None and cg.get("revoked") is True and cg.get("revoked_reason") == "conv_dissolved",
              f"{cg}")
        ug = next((r for r in rows if r.get("id") == gid_user), None)
        check("个人授权不受解散影响", ug is not None and ug.get("revoked") is False, f"{ug}")

        st, row = shares_row(bob)
        check("解散后绑定已清、仅剩个人授权可见",
              row is not None and row.get("bind_conv", "") == "" and row.get("visible_reason") == "grant",
              f"{row}")

        # ---------- 3b) 属主解绑后仍可见(前端缺口 #17) ----------
        st, u = rest(alice, "DELETE", f"/v1/shares/{SHARE}/bind")
        check("属主解绑", st == 200, f"status={st} {u}")
        st, row = shares_row(alice, who="u-alice")
        check("解绑后属主仍看见自己的目录(owner)",
              row is not None and row.get("visible_reason") == "owner", f"{row}")

        # ---------- 4) 已解散会话不能再绑定 ----------
        st, e = rest(alice, "POST", f"/v1/shares/{SHARE}/bind", {"conv_id": gid})
        check("绑定到已解散会话被拒", st in (403, 404), f"status={st} {e}")

        # ---------- 5) 非属主不能绑定 ----------
        st, e = rest(bob, "POST", f"/v1/shares/{SHARE}/bind", {"conv_id": "g-other"})
        check("非属主绑定被拒", st == 403, f"status={st} {e}")
    finally:
        for p in J.PROCS:
            p.terminate()
        total = len(RESULTS)
        ok = sum(1 for _, cond, _ in RESULTS if cond)
        print(f"\n总计 {total} 项,通过 {ok} 项")
        return 0 if ok == total else 1


if __name__ == "__main__":
    sys.exit(main() or 0)
