#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""imtree 取证验证(最小闭环):三条断言 —— 审计链 / 删除残留 / 配额守恒。

用法:python3 scripts/verify/forensics/run.py     退出码 0=全 PASS / 1=有 FAIL
复用 scripts/e2e/journeys.py(build/start_gateway/seed_users/BASE/PORTS)与
scripts/e2e/contract_controlplane.py(rest/login_pair)。库是取证第一真相:链重算、
残留判定直查 SQLite 与磁盘;API 只复核「对外可观察行为一致」。

链重算(复刻 internal/audit.ComputeEntryHash,不 import Go):
  entry_hash = SHA256(hex(prev_hash) || "audit1|<seq>|<ts>|" + f(actor)+f(action)
                      + f(target)+f(detail) + ("1" if sec else "0")), f(s)="<utf8字节数>:<s>|"
"""
import hashlib, http.client, json, os, signal, sqlite3, ssl, sys, time, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
E2E = os.path.join(REPO, "scripts", "e2e")
if E2E not in sys.path:
    sys.path.insert(0, E2E)

import journeys as J  # noqa: E402
from contract_controlplane import login_pair, rest  # noqa: E402

DATA = os.path.join(J.BASE, "data")
DBPATH = os.path.join(DATA, "imtree.db")
BLOBS = os.path.join(DATA, "blobs")
CA = os.path.join(DATA, "pki", "root_ca.crt")
RESULTS = []


def check(aid, title, ok, detail=""):
    """记一条断言并打印 PASS/FAIL + 实际值;失败不抛,继续下一条。"""
    ok = bool(ok)
    RESULTS.append((aid, title, ok, detail))
    print("  [%-6s] %-4s %s%s" % (aid, "PASS" if ok else "FAIL", title,
                                  ("  -- " + detail) if detail else ""), flush=True)
    return ok


def run_section(name, fn):
    """一段取证一个异常边界:炸了记 FAIL,不拖垮其余两段。"""
    try:
        fn()
    except Exception as e:  # noqa: BLE001
        traceback.print_exc()
        check(name, "本段未异常终止", False, "%s: %s" % (type(e).__name__, e))


def conn():
    c = sqlite3.connect(DBPATH, timeout=20.0)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=20000")
    return c


def qa(sql, args=()):
    c = conn()
    try:
        return [dict(r) for r in c.execute(sql, args).fetchall()]
    finally:
        c.close()


def q1(sql, args=()):
    rows = qa(sql, args)
    return rows[0] if rows else {}


def ex(sql, args=(), tries=8):
    """外部进程写库(篡改/复原):网关是单 writer,忙等重试。"""
    last = None
    for i in range(tries):
        c = conn()
        try:
            c.execute(sql, args)
            c.commit()
            return c.total_changes
        except sqlite3.OperationalError as e:
            last = e
            time.sleep(0.25 * (i + 1))
        finally:
            c.close()
    raise last if last is not None else RuntimeError("写库失败: " + sql)


def audit_rows():
    return qa("SELECT seq,ts,actor,action,target,detail,is_security_event,"
              "prev_hash,entry_hash,deleted FROM audit_log ORDER BY seq ASC")


def _fld(s):
    b = (s or "").encode("utf-8")
    return str(len(b)).encode("ascii") + b":" + b + b"|"


def entry_hash(r):
    body = (b"audit1|" + str(int(r["seq"])).encode("ascii") + b"|"
            + str(int(r["ts"])).encode("ascii") + b"|"
            + _fld(r["actor"]) + _fld(r["action"]) + _fld(r["target"]) + _fld(r["detail"])
            + (b"1" if r["is_security_event"] else b"0"))
    h = hashlib.sha256()
    if r.get("prev_hash"):
        try:
            h.update(bytes.fromhex(r["prev_hash"]))
        except ValueError:
            pass  # Go 侧同样「非法 prev 不进哈希」
    h.update(body)
    return h.hexdigest()


def verify_chain(rows):
    """复刻 internal/audit.VerifyChain;rows 须是**从 seq=1 起的前缀**。"""
    prev_entry, prev_seq = "", 0
    for r in rows:
        seq = int(r["seq"])
        if prev_seq and seq != prev_seq + 1:
            return False, seq, "seq_gap"
        if not prev_seq and seq < 1:
            return False, seq, "seq_gap"
        if (r.get("prev_hash") or "") != prev_entry:
            return False, seq, "prev_mismatch"
        if entry_hash(r).lower() != (r.get("entry_hash") or "").lower():
            return False, seq, "hash_mismatch"
        prev_entry, prev_seq = r.get("entry_hash"), seq
    return True, 0, ""


def put_chunk(tok, fid, idx, data):
    ctx = ssl.create_default_context(cafile=CA)
    ctx.check_hostname = False
    c = http.client.HTTPSConnection("127.0.0.1", J.PORTS["http"], context=ctx, timeout=20)
    try:
        c.request("PUT", "/files/%s/chunks/%d" % (fid, idx), body=data,
                  headers={"Authorization": "Bearer " + tok,
                           "Content-Type": "application/octet-stream"})
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def upload(tok, name, data, chunk=None):
    """initiate → 分片 PUT → complete,返回 file_id。"""
    chunk = chunk or max(1, len(data))
    sha = hashlib.sha256(data).hexdigest()
    st, out = rest(tok, "POST", "/files",
                   {"name": name, "size": len(data), "sha256": sha, "chunk_size": chunk})
    fid = (out.get("file_id") or out.get("id")) if isinstance(out, dict) else None
    if st not in (200, 201) or not fid:
        raise AssertionError("initiate %s -> %s %s" % (name, st, out))
    for i in range(0, len(data), chunk):
        st2, body = put_chunk(tok, fid, i // chunk, data[i:i + chunk])
        if st2 not in (200, 201, 204):
            raise AssertionError("分片 %d 上传 -> %s %s" % (i // chunk, st2, body[:120]))
    st3, out3 = rest(tok, "POST", "/files/%s/complete" % fid, {"sha256": sha})
    if st3 != 200:
        raise AssertionError("complete %s -> %s %s" % (name, st3, out3))
    return fid


def used_bytes(tok):
    """对外配额口径:/v1/me.storage.used_bytes(库侧同口径见 files.usedBytes)。"""
    st, me = rest(tok, "GET", "/v1/me")
    sto = me.get("storage") if isinstance(me, dict) else None
    if st != 200 or not isinstance(sto, dict) or "used_bytes" not in sto:
        raise AssertionError("/v1/me 无 storage.used_bytes: %s %s" % (st, me))
    return int(sto["used_bytes"])


def t1_audit_chain(admin, alice):
    """任意前缀可独立验过;手工改一条历史行任一字段 → 整链校验必变假。"""
    # 先制造可取证的历史行(conv_create / l1_issue / 管理员动作都入审计)
    rest(alice, "POST", "/v1/convs", {"type": "grp", "members": ["u-bob"]})
    rest(alice, "POST", "/v1/auth/l1", {"ttl_secs": 600})
    rest(admin, "POST", "/v1/admin/invites", {"note": "forensics"})

    rows = audit_rows()
    n = len(rows)
    check("A1", "审计链有可取证的历史行(>=3)", n >= 3,
          "rows=%d tail=%s" % (n, [r["action"] for r in rows[-6:]]))
    if n < 3:
        check("A2", "整链重算", False, "行数不足,链断言无意义")
        return
    ok, bad, why = verify_chain(rows)
    check("A2", "全链重算通过(库侧复刻 ComputeEntryHash)", ok,
          "rows=%d broken_at=%s %s" % (n, bad, why))
    st, out = rest(admin, "GET", "/v1/admin/audit?since_ts=0&limit=500")
    check("A3", "服务端 GET /v1/admin/audit chain_ok=true",
          st == 200 and isinstance(out, dict) and out.get("chain_ok") is True,
          "%s chain_ok=%s" % (st, out.get("chain_ok") if isinstance(out, dict) else out))

    # 任意前缀:首行 prev_hash 为空 → 前缀天然可独立验,每段都必须自洽
    picks = list(range(1, n + 1)) if n <= 40 else sorted({1, 2, 3, n // 2, n - 1, n})
    broken = [(k, bp, wp) for k in picks for okp, bp, wp in [verify_chain(rows[:k])] if not okp]
    check("A4", "任意前缀独立验过(抽样 %d 个前缀)" % len(picks), not broken,
          "bad=%s" % (broken[:3],))

    # 篡改:改中间一条历史行的任一字段 → 库重算 + 服务端校验都必变假
    mid = rows[n // 2]
    seq = int(mid["seq"])
    for fld, val in (("actor", "user:tampered"), ("detail", '{"tampered":true}'),
                     ("ts", int(mid["ts"]) + 1)):
        ex("UPDATE audit_log SET %s=? WHERE seq=?" % fld, (val, seq))
        okf, bf, wf = verify_chain(audit_rows())
        st, out = rest(admin, "GET", "/v1/admin/audit?since_ts=0&limit=500")
        srv = out.get("chain_ok") if isinstance(out, dict) else None
        at = out.get("chain_broken_at") if isinstance(out, dict) else None
        check("A5.%s" % fld, "改 seq=%d 的 %s → 库重算与服务端校验均变假" % (seq, fld),
              (not okf) and bf == seq and srv is False and int(at or 0) == seq,
              "lib=%s@%s/%s server=%s@%s" % (okf, bf, wf, srv, at))
        ex("UPDATE audit_log SET %s=? WHERE seq=?" % fld, (mid[fld], seq))
    okr, br, wr = verify_chain(audit_rows())
    check("A6", "篡改复原后整链重新验过(断链定位可逆)", okr, "broken_at=%s %s" % (br, wr))


def t2_delete_residue(alice):
    """上传→挂消息→删:库行墓碑、磁盘清零、配额回落、历史附件 id 仍在、下载 410。"""
    st, out = rest(alice, "POST", "/v1/convs", {"type": "p2p", "members": ["u-bob"]})
    conv = out.get("conv_id") if isinstance(out, dict) else None
    check("B0", "建 p2p 会话(附件消息载体)", st == 200 and bool(conv), "%s %s" % (st, out))
    if not conv:
        raise AssertionError("无会话,删除残留取证无法继续")

    data = b"forensic-delete-" + os.urandom(4000)
    base = used_bytes(alice)
    fid = upload(alice, "forensic-del.bin", data)
    main_path = os.path.join(BLOBS, fid)
    row = q1("SELECT status,path FROM files WHERE id=?", (fid,))
    check("B1", "上传完成:status=ready 且主对象已落盘",
          row.get("status") == "ready" and os.path.exists(main_path),
          "status=%s path=%s exists=%s" % (row.get("status"), row.get("path"),
                                           os.path.exists(main_path)))

    cli = J.FrameClient("fs-alice-del")
    try:
        cli.auth("alice", "alicepw")
        cli.send(0x10, {"conv_id": conv, "client_msg_id": "fs-del-1", "kind": "file",
                        "body": "附件删除取证",
                        "head": {"attachments": [{"file_id": fid, "name": "forensic-del.bin",
                                                  "size": len(data)}]}})
        typ, pl = cli.recv()
    finally:
        cli.close()
    ack = json.loads(pl) if pl[:1] == b"{" else {}
    seq = int(ack.get("seq") or 0)
    check("B2", "附件随消息挂接 → MSG_ACK 带 seq", typ == 0x11 and seq > 0,
          "type=%s seq=%s" % (hex(typ), seq))
    st, body = rest(alice, "GET", "/files/%s" % fid)
    check("B3", "删除前下载 200 且逐字节一致", st == 200 and body == data,
          "%s bytes=%s" % (st, len(body) if isinstance(body, (bytes, bytearray)) else type(body).__name__))

    st, out = rest(alice, "DELETE", "/files/%s" % fid)
    check("B4", "DELETE → 200 status=deleted 且 freed_bytes=size",
          st == 200 and isinstance(out, dict) and out.get("status") == "deleted"
          and int(out.get("freed_bytes", -1)) == len(data), "%s %s" % (st, out))
    row = q1("SELECT status,deleted_at FROM files WHERE id=?", (fid,))
    check("B5", "files 行 status=deleted 且墓碑时刻已落(行不物理删)",
          row.get("status") == "deleted" and bool(row.get("deleted_at")), "%s" % (row,))
    check("B6", "blobs/<id> 主对象与分片目录已清(磁盘零残留)",
          not os.path.exists(main_path) and not os.path.isdir(main_path),
          "exists=%s isdir=%s" % (os.path.exists(main_path), os.path.isdir(main_path)))
    after = used_bytes(alice)
    check("B7", "GET /v1/me used_bytes 回落(容差 0)", after == base,
          "%d -> %d (delta=%d)" % (base, after, after - base))
    msg = q1("SELECT attachments FROM messages WHERE conv_id=? AND seq=?", (conv, seq))
    check("B8", "历史消息里该附件 id 仍在(墓碑语义:可显示「已删除」)",
          fid in (msg.get("attachments") or ""), "attachments=%s" % (msg.get("attachments"),))
    st, body = rest(alice, "GET", "/files/%s" % fid)
    code = (body.get("error") or {}).get("code") if isinstance(body, dict) else ""
    check("B9", "删后下载 → 410 ERR_FILE_DELETED", st == 410 and code == "ERR_FILE_DELETED",
          "%s %s" % (st, code))


def t3_quota(bob):
    """3 个已知大小文件:used == sum;删 1 个后精确减该值(容差 0,GC 未触发)。"""
    sizes = [1234, 5000, 777]
    base = used_bytes(bob)
    fids = [upload(bob, "quota-%d.bin" % i, bytes([65 + i]) * n) for i, n in enumerate(sizes)]
    total = sum(sizes)
    u1 = used_bytes(bob)
    db_sum = int(q1("SELECT COALESCE(SUM(size),0) AS n FROM files "
                    "WHERE owner_id='u-bob' AND status<>'deleted'")["n"])
    check("C1", "上传 3 个已知大小文件后 used == sum(sizes)",
          u1 - base == total, "used=%d base=%d sum=%d delta=%d" % (u1, base, total, u1 - base))
    check("C2", "API used_bytes 与库侧 SUM(非 deleted) 同口径", u1 == db_sum,
          "api=%d db=%d" % (u1, db_sum))
    st, out = rest(bob, "DELETE", "/files/%s" % fids[1])
    u2 = used_bytes(bob)
    freed = int(out.get("freed_bytes", -1)) if isinstance(out, dict) else -1
    check("C3", "删 1 个后 used 精确减少该文件大小",
          st == 200 and freed == sizes[1] and u1 - u2 == sizes[1],
          "freed=%d used %d -> %d (应减 %d)" % (freed, u1, u2, sizes[1]))
    left = [q1("SELECT status FROM files WHERE id=?", (f,)).get("status") for f in (fids[0], fids[2])]
    check("C4", "未删文件状态未受牵连(GC 未触发)", left == ["ready", "ready"], "%s" % (left,))


def main():
    try:
        # 一次演练的 HTTP/AUTH 次数远超生产默认档,临时放宽(不改产品默认)
        os.environ["IMTREE_LIMIT_LOGIN"] = "1000"
        os.environ["IMTREE_LIMIT_HTTP"] = "5000"
        J.build()
        J.start_gateway()
        J.seed_users()
        admin = login_pair("admin", "adminpw", "fs-admin").get("access_token", "")
        alice = login_pair("alice", "alicepw", "fs-alice").get("access_token", "")
        bob = login_pair("bob", "bobpw", "fs-bob").get("access_token", "")
        print("[forensics] 现场就绪: %s" % J.BASE, flush=True)
        check("S0", "三账号帧登录拿到 access_token", bool(admin and alice and bob),
              "admin=%s alice=%s bob=%s" % (bool(admin), bool(alice), bool(bob)))
        run_section("T2 删除残留", lambda: t2_delete_residue(alice))
        run_section("T3 配额守恒", lambda: t3_quota(bob))
        run_section("T1 审计链", lambda: t1_audit_chain(admin, alice))
    finally:
        for p in J.PROCS:
            try:
                p.send_signal(signal.SIGTERM)
            except OSError:
                pass
        time.sleep(0.3)

    failed = [r for r in RESULTS if not r[2]]
    print()
    print("=" * 78)
    for aid, title, ok, detail in RESULTS:
        print("  %-6s %-4s %s%s" % (aid, "PASS" if ok else "FAIL", title,
                                    ("  -- " + detail) if detail else ""))
    print("=" * 78)
    print("汇总: 共 %d 条, PASS %d, FAIL %d" %
          (len(RESULTS), len(RESULTS) - len(failed), len(failed)))
    for aid, title, _ok, detail in failed:
        print("  FAIL %s %s -- %s" % (aid, title, detail))
    print("现场:", J.BASE)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
