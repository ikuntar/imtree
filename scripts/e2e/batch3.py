#!/usr/bin/env python3
"""第三批来件真连验收(BACKEND-REQUESTS-batch3):

  ① 编辑授权(P0):作者编辑 → MSG_ACK;他人编辑 → ERR_SCOPE_DENIED,且库内正文不变
  ② 变更同步:离线方用 GET /v1/convs/{id}/changes?since_rev 补到撤回墓碑与编辑正文
  ③ 云盘:GET /files 列本人(不含 uploading)、DELETE 释放磁盘、删后下载 410
  ④ 列表:GET /v1/convs 带 my_role / rev

复用 scripts/e2e/journeys.py 的构建/启动/种子/帧客户端基建。
"""
import hashlib
import json
import os
import signal
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import journeys as J  # noqa: E402
from contract_controlplane import check, login_pair, rest, RESULTS  # noqa: E402


def main():
    try:
        J.build()
        J.start_gateway()
        J.seed_users()

        ta = login_pair("alice", "alicepw", "b3-alice")["access_token"]
        tb = login_pair("bob", "bobpw", "b3-bob")["access_token"]

        # 建 p2p(alice ↔ bob)
        st, out = rest(ta, "POST", "/v1/convs", {"type": "p2p", "members": ["u-bob"]})
        conv = out.get("conv_id") or out.get("id") or ""
        check("建 p2p 会话", st in (200, 201) and conv != "", "%s %s" % (st, out))

        # ④ 列表项字段
        st, lst = rest(ta, "GET", "/v1/convs")
        item = next((c for c in lst.get("convs", []) if c.get("conv_id") == conv), {}) if st == 200 else {}
        check("GET /v1/convs 带 my_role=owner", item.get("my_role") == "owner", "%s" % (item.get("my_role"),))
        check("GET /v1/convs 带 rev(=0)", item.get("rev") == 0, "%s" % (item.get("rev"),))
        st, lstb = rest(tb, "GET", "/v1/convs")
        itemb = next((c for c in lstb.get("convs", []) if c.get("conv_id") == conv), {}) if st == 200 else {}
        check("被加入者 my_role=member", itemb.get("my_role") == "member", "%s" % (itemb.get("my_role"),))

        # ① alice 发两条消息
        a = J.FrameClient("b3-alice-f")
        a.auth("alice", "alicepw")
        a.send(0x10, {"conv_id": conv, "client_msg_id": "b3-m1", "kind": "text", "body": "要撤回的"})
        typ, pl = a.recv()
        seq1 = json.loads(pl).get("seq")
        a.send(0x10, {"conv_id": conv, "client_msg_id": "b3-m2", "kind": "text", "body": "原正文"})
        typ, pl = a.recv()
        seq2 = json.loads(pl).get("seq")
        check("发出一条消息拿到 seq", bool(seq1) and bool(seq2), "seq=%s/%s" % (seq1, seq2))

        # 作者编辑 → MSG_ACK(P0 回归点:此前回 ERR_SCOPE_DENIED)
        a.send(0x10, {"conv_id": conv, "kind": "edit", "seq": seq2, "body": "改后正文"})
        typ, pl = a.recv()
        check("作者编辑 → MSG_ACK(0x11)", typ == 0x11, "%s %s" % (hex(typ), pl[:80]))

        # 他人编辑 → ERR_SCOPE_DENIED
        b = J.FrameClient("b3-bob-f")
        b.auth("bob", "bobpw")
        b.send(0x10, {"conv_id": conv, "kind": "edit", "seq": seq2, "body": "别人改的"})
        typ, pl = b.recv()
        code = json.loads(pl).get("code") if typ == 0x03 else ""
        check("他人编辑 → ERR_SCOPE_DENIED", typ == 0x03 and code == "ERR_SCOPE_DENIED", "%s %s" % (hex(typ), code))

        # 撤回 seq1(作者,窗口内)
        # 撤回帧形态(PROTOCOL §4.3):kind=revoke + client_msg_id(新 UUID)+ head.reply=原 seq
        a.send(0x10, {"conv_id": conv, "client_msg_id": "b3-m1-revoke", "kind": "revoke",
                      "head": {"reply": seq1}})
        typ, pl = a.recv()
        check("作者撤回 → 成功应答", typ in (0x11, 0x02), "%s %s" % (hex(typ), pl[:80]))
        a.close()
        b.close()

        # ② bob 离线期间发生的编辑/撤回,重连后靠 rev 游标补到
        st, ch = rest(tb, "GET", "/v1/convs/%s/changes?since_rev=0" % conv)
        rows = {int(c["seq"]): c for c in ch.get("changes", [])} if st == 200 else {}
        check("changes 补到撤回墓碑", st == 200 and rows.get(seq1, {}).get("kind") == "revoke", "%s" % (st,))
        check("changes 补到编辑后正文", rows.get(seq2, {}).get("body") == "改后正文",
              "%s" % (rows.get(seq2, {}).get("body"),))
        check("changes 不回非作者篡改内容", rows.get(seq2, {}).get("body") != "别人改的", "")
        cur = int(ch.get("rev", 0)) if st == 200 else 0
        check("changes 返回会话 rev>0", cur > 0, "rev=%s" % (cur,))
        st, ch2 = rest(tb, "GET", "/v1/convs/%s/changes?since_rev=%d" % (conv, cur))
        check("用新游标再拉 → 0 条", st == 200 and len(ch2.get("changes", [])) == 0, "%s" % (st,))

        # ③ 云盘:列表 / 删除 / 410
        payload = b"batch3-file-" + os.urandom(48)
        sha = hashlib.sha256(payload).hexdigest()
        st, out = rest(ta, "POST", "/files", {"name": "b3.bin", "size": len(payload),
                                             "sha256": sha, "chunk_size": len(payload)})
        fid = out.get("file_id") or out.get("id")
        check("initiate 成功", st in (200, 201) and bool(fid), "%s %s" % (st, out))
        ctx_conn = J.ssl.create_default_context(cafile=os.path.join(J.BASE, "data", "pki", "root_ca.crt"))
        ctx_conn.check_hostname = False
        import http.client
        c = http.client.HTTPSConnection("127.0.0.1", J.PORTS["http"], context=ctx_conn, timeout=8)
        c.request("PUT", "/files/%s/chunks/0" % fid, body=payload,
                  headers={"Authorization": "Bearer " + ta, "Content-Type": "application/octet-stream"})
        c.getresponse().read()
        c.close()
        st, out = rest(ta, "POST", "/files/%s/complete" % fid, {"sha256": sha})
        check("complete 成功", st in (200, 201), "%s %s" % (st, out))

        st, lst = rest(ta, "GET", "/files?status=ready")
        ids = [f.get("id") for f in lst.get("files", [])] if st == 200 else []
        check("GET /files 列出刚完成的文件", fid in ids, "%s" % (ids,))
        check("列表时间戳是毫秒", all(int(f.get("created_at", 0)) > 10**11 for f in lst.get("files", [])
                                if f.get("id") == fid) if st == 200 else False, "")

        st, out = rest(ta, "DELETE", "/files/%s" % fid)
        check("DELETE /files 属主 200 + freed_bytes", st == 200 and int(out.get("freed_bytes", 0)) == len(payload),
              "%s %s" % (st, out))
        st, out = rest(ta, "GET", "/files/%s" % fid)
        errd = out.get("error", {}) if isinstance(out, dict) else {}
        check("删后下载 → 410 ERR_FILE_DELETED 且带 name", st == 410 and
              errd.get("code") == "ERR_FILE_DELETED" and errd.get("name") == "b3.bin", "%s %s" % (st, out))
        st, lst = rest(ta, "GET", "/files?status=deleted")
        check("墓碑仍可在 deleted 列表里看到", st == 200 and any(f.get("id") == fid for f in lst.get("files", [])), "")

        # ⑦ 设备可读名:client_caps.device_name → devices.ua(第三批 #7)
        cu = J.FrameClient("b3-ua")
        cu.send(0x01, {"proto_version": 1, "method": "password", "username": "alice",
                       "password": "alicepw", "device_id": "b3-ua",
                       "client_caps": {"device_name": "Web · Chrome · Windows"}})
        typ, pl = cu.recv()
        tu = json.loads(pl).get("access_token", "") if typ == 0x02 else ""
        cu.close()
        st, devs = rest(tu, "GET", "/v1/devices")
        ua = next((d.get("ua") for d in devs.get("devices", []) if d.get("id") == "b3-ua"), None) if st == 200 else None
        check("AUTH.client_caps.device_name → devices.ua", ua == "Web · Chrome · Windows", "%s" % (ua,))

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
