#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""imtree 取证验收(e2e):事故发生后,仅凭**库 + 审计**能不能还原发生过什么。

用法:python3 scripts/verify/forensics/run.py [-v]
退出码 0 = 全 PASS(允许已知缺口 XFAIL);1 = 有 FAIL 或 XPASS。

设计要点
--------
* 复用 scripts/e2e/journeys.py 的 build/起网关/种子用户 —— 现场就是 journeys.BASE
  (临时目录,跑完即净),不另建一套启动逻辑,也不碰生产 code。
* 断言一律「直查 SQLite」为主、「API 复核」为辅:取证时人会先拿到库,所以库是
  第一真相;API 只用来证明「库里的结论对外部可观察行为一致」。
* 每条断言独立捕获异常 —— 一条炸掉不影响其余取证面(现场还在,能继续看)。
* 已知缺口用 XFAIL 显式登记(见 README):缺口存在 → XFAIL,缺口被修好 → XPASS
  (提醒把断言改成 PASS,否则「绿」会掩盖新行为)。

审计链重算
----------
库侧独立复刻 internal/audit.ComputeEntryHash(schema 语义,非 import Go 代码):

    entry_hash = SHA256( hex_decode(prev_hash) || "audit1|" + seq + "|" + ts + "|"
                         + f(actor) + f(action) + f(target) + f(detail) + sec )
    f(s)       = "<len(s) 字节数>:<s>|"

长度前缀防「target 含 | 时分列混淆」;len 按 **UTF-8 字节** 计(Go len(string))。
"""

import hashlib
import http.client
import json
import os
import re
import shutil
import sqlite3
import ssl
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
E2E = os.path.join(REPO, "scripts", "e2e")
if E2E not in sys.path:
    sys.path.insert(0, E2E)

import journeys as J  # noqa: E402  (复用:build / start_gateway / seed_users / FrameClient)

VERBOSE = "-v" in sys.argv or "--verbose" in sys.argv

# 帧类型(PROTOCOL §2.2,只列本脚本用到的)
T_MSG, T_MSG_ACK, T_PULL, T_PULL_RESP, T_ERR = 0x10, 0x11, 0x12, 0x13, 0x03

# 现场路径(全部由 J.BASE 推出)
DATA = os.path.join(J.BASE, "data")
DBPATH = os.path.join(DATA, "imtree.db")
BLOBS = os.path.join(DATA, "blobs")
CA = os.path.join(DATA, "pki", "root_ca.crt")


# --------------------------------------------------------------- 报告原语

class Report:
    """断言结果簿:PASS / FAIL / XFAIL(已知缺口) / XPASS(缺口已修)。"""

    def __init__(self):
        self.rows = []

    def add(self, aid, title, status, detail=""):
        self.rows.append((aid, title, status, detail))
        if VERBOSE or status in ("FAIL", "XPASS"):
            print("  [%s] %-5s %s%s" % (aid, status, title,
                                        ("  -- " + detail) if detail else ""), flush=True)

    def check(self, aid, title, fn):
        """fn() -> (ok, detail);异常一律记 FAIL(继续跑后面的取证面)。"""
        try:
            ok, detail = fn()
        except Exception as e:  # noqa: BLE001
            self.add(aid, title, "FAIL", "断言异常 %s: %s" % (type(e).__name__, e))
            if VERBOSE:
                traceback.print_exc()
            return False
        self.add(aid, title, "PASS" if ok else "FAIL", detail)
        return ok

    def xfail(self, aid, title, fn, why):
        """fn() -> (gap_present, detail)。gap_present=True 记 XFAIL(缺口在)。"""
        try:
            gap, detail = fn()
        except Exception as e:  # noqa: BLE001
            self.add(aid, title, "FAIL", "断言异常 %s: %s" % (type(e).__name__, e))
            return False
        if gap:
            self.add(aid, title, "XFAIL", "已知缺口: %s | %s" % (why, detail))
            return True
        self.add(aid, title, "XPASS", "缺口疑似已修,请把本断言升级为 PASS | " + detail)
        return False

    def summary(self):
        order = ["PASS", "XFAIL", "FAIL", "XPASS"]
        cnt = {k: 0 for k in order}
        for _, _, st, _ in self.rows:
            cnt[st] = cnt.get(st, 0) + 1
        print()
        print("=" * 78)
        for aid, title, st, detail in self.rows:
            print("  %-6s %-5s %s%s" % (aid, st, title, ("  -- " + detail) if detail else ""))
        print("=" * 78)
        print("  断言 %d 条: %s" % (len(self.rows),
                                   "  ".join("%s=%d" % (k, cnt[k]) for k in order if cnt[k])))
        bad = cnt["FAIL"] + cnt["XPASS"]
        print("  判定: " + ("全部通过(含 %d 条已知缺口)" % cnt["XFAIL"] if not bad
                            else "未通过(%d 条 FAIL/XPASS)" % bad))
        return bad


def log(msg):
    print("[forensics]", msg, flush=True)


# --------------------------------------------------------------- 库访问

def conn():
    """每次新开连接:WAL 下新连接必然读到最新已提交状态(避免缓存串味)。"""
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


def q1(sql, args=(), default=None):
    rows = qa(sql, args)
    return rows[0] if rows else default


def ex(sql, args=(), tries=8):
    """外部进程写库(篡改/复原/造龄):网关是单 writer,忙等重试。"""
    last = None
    for i in range(tries):
        c = conn()
        try:
            c.execute(sql, args)
            c.commit()
            return c.total_changes
        except sqlite3.OperationalError as e:  # database is locked
            last = e
            time.sleep(0.25 * (i + 1))
        finally:
            c.close()
    raise last if last is not None else RuntimeError("审计/库写入失败: %s" % sql)


def audit_rows():
    return qa("SELECT seq,ts,actor,action,target,detail,is_security_event,"
              "prev_hash,entry_hash,deleted FROM audit_log ORDER BY seq ASC")


# --------------------------------------------------------------- 审计链重算

def _field(s):
    b = (s or "").encode("utf-8")
    return str(len(b)).encode("ascii") + b":" + b + b"|"


def entry_hash(r):
    """复刻 internal/audit.ComputeEntryHash(见文件头公式)。"""
    body = (b"audit1|" + str(int(r["seq"])).encode("ascii") + b"|"
            + str(int(r["ts"])).encode("ascii") + b"|"
            + _field(r.get("actor")) + _field(r.get("action"))
            + _field(r.get("target")) + _field(r.get("detail"))
            + (b"1" if r.get("is_security_event") else b"0"))
    h = hashlib.sha256()
    prev = r.get("prev_hash") or ""
    if prev:
        try:
            h.update(bytes.fromhex(prev))
        except ValueError:
            h.update(b"\x00" * 0)  # 非法 prev(篡改):按 Go 语义视为不参与哈希
    h.update(body)
    return h.hexdigest()


def verify_chain(rows):
    """复刻 internal/audit.VerifyChain;rows 为**空前缀**(从 seq=1 起)。

    返回 (ok, broken_at, reason, checked)。前缀语义:首行 seq 必须为 1 且
    prev_hash 为空 —— 因此「取前 k 条」天然可独立验过。
    """
    prev_entry, prev_seq = "", 0
    for r in rows:
        seq = int(r["seq"])
        if prev_seq != 0 and seq != prev_seq + 1:
            return False, seq, "seq_gap", len(rows)
        if prev_seq == 0 and seq < 1:
            return False, seq, "seq_gap", len(rows)
        if (r.get("prev_hash") or "") != prev_entry:
            return False, seq, "prev_mismatch", len(rows)
        want = entry_hash(r)
        if want.lower() != (r.get("entry_hash") or "").lower():
            return False, seq, "hash_mismatch", len(rows)
        prev_entry, prev_seq = r.get("entry_hash"), seq
    return True, 0, "", len(rows)


# --------------------------------------------------------------- HTTP / 帧

def api(method, path, body=None, token=None, raw_body=None, timeout=20):
    """HTTPS 管理面/数据面请求。返回 (status, parsed_body|bytes)。"""
    ctx = ssl.create_default_context(cafile=CA)
    ctx.check_hostname = False
    c = http.client.HTTPSConnection("127.0.0.1", J.PORTS["http"], context=ctx, timeout=timeout)
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = None
    if raw_body is not None:
        data = raw_body
        headers["Content-Type"] = "application/octet-stream"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    try:
        c.request(method, path, body=data, headers=headers)
        r = c.getresponse()
        out = r.read()
        status = r.status
    finally:
        c.close()
    parsed = out
    if out[:1] in (b"{", b"["):
        try:
            parsed = json.loads(out)
        except ValueError:
            parsed = out
    return status, parsed


def err_code(body):
    """取 {error:{code}} 或帧 ERR 载荷的 code。"""
    if isinstance(body, dict):
        if isinstance(body.get("error"), dict):
            return body["error"].get("code", "")
        return body.get("code", "")
    return ""


def frame_call(cli, typ, payload, timeout=12.0):
    """发一帧并读一条应答,返回 (type, parsed_or_None)。超时返回 (0, None)。"""
    cli.send(typ, payload)
    cli.s.settimeout(timeout)
    try:
        t, pl = cli.recv()
    except (OSError, ValueError):
        return 0, None
    finally:
        try:
            cli.s.settimeout(12.0)
        except OSError:
            pass
    if pl[:1] in (b"{", b"["):
        try:
            return t, json.loads(pl)
        except ValueError:
            return t, pl
    return t, pl


# --------------------------------------------------------------- 现场与种子

class Ctx:
    """一次取证演练里被多个断言共用的观测值(全部来自真实调用/查询)。"""


def prepare():
    """起现场:GC 窗口调小(否则「GC 后不计配额」要等 48h),其余原样复用 journeys。"""
    os.makedirs(DATA, exist_ok=True)
    with open(os.path.join(DATA, "config.json"), "w") as f:
        # gc_tick=1s:GC 每轮扫一次;gc_ready_grace=6s:complete 后 6s 才可回收,
        # 留出「上传→挂消息→删除」的窗口(配额类文件一律加 hold,天然豁免 GC)。
        json.dump({"files": {"gc_tick_seconds": 1, "gc_ready_grace": "6s"}}, f)
    # 限速档放宽:一次演练要跑 7 次 AUTH / 若干 HTTP 控制面(生产默认值不动)。
    os.environ["IMTREE_LIMIT_LOGIN"] = "1000"
    os.environ["IMTREE_LIMIT_HTTP"] = "5000"
    J.build()
    J.start_gateway()
    J.seed_users()
    log("现场就绪: %s" % J.BASE)


def login(user, pw, device):
    """帧面登录,返回 (client, AUTH_OK)。AUTH_OK 带 access/refresh 明文。"""
    c = J.FrameClient(device)
    ok = c.auth(user, pw)
    return c, ok


# --------------------------------------------------------------- 数据面动作

def upload(tok, name, data, chunk=1024, expect_message=False):
    sha = hashlib.sha256(data).hexdigest()
    st, out = api("POST", "/files", {"name": name, "size": len(data), "sha256": sha,
                                     "chunk_size": chunk,
                                     "expect_message": expect_message}, tok)
    if st != 201:
        raise AssertionError("initiate %s -> %s %s" % (name, st, out))
    fid = out["file_id"]
    for i in range(0, len(data), chunk):
        st, body = api("PUT", "/files/%s/chunks/%d" % (fid, i // chunk),
                       raw_body=data[i:i + chunk], token=tok)
        if st not in (200, 201, 204):
            raise AssertionError("分片 %d %s" % (i // chunk, body))
    st, out = api("POST", "/files/%s/complete" % fid, {"sha256": sha}, tok)
    if st != 200:
        raise AssertionError("complete %s -> %s %s" % (name, st, out))
    return fid


def download(tok, fid):
    return api("GET", "/files/%s" % fid, token=tok)


def used_bytes(uid):
    """与 files.usedBytes 同口径:非 deleted 的 size 之和(Q14 配额结算)。"""
    return int(q1("SELECT COALESCE(SUM(size),0) AS n FROM files "
                  "WHERE owner_id=? AND status<>'deleted'", (uid,))["n"])


def blob_dir(fid):
    return os.path.join(BLOBS, fid)


def disk_bytes(fid):
    d = blob_dir(fid)
    if not os.path.isdir(d):
        return 0
    n = 0
    for root, _dirs, files in os.walk(d):
        for fn in files:
            try:
                n += os.path.getsize(os.path.join(root, fn))
            except OSError:
                pass
    return n


def fts_count(term):
    """全文索引命中数;索引不可用返回 -1(断言侧据此判 FAIL 而不是静默 0)。"""
    try:
        return int(q1("SELECT COUNT(*) AS n FROM messages_fts WHERE messages_fts MATCH ?",
                      (term,))["n"])
    except sqlite3.Error:
        return -1


def token_counts(uid, device=None):
    """issued_tokens 状态直方图 {(aud,status): n}。"""
    sql = "SELECT aud,status,COUNT(*) n FROM issued_tokens WHERE user_id=?"
    args = [uid]
    if device:
        sql += " AND device_id=?"
        args.append(device)
    sql += " GROUP BY aud,status"
    return {(r["aud"], r["status"]): int(r["n"]) for r in qa(sql, tuple(args))}


# --------------------------------------------------------------- 帧面动作

def send(cli, conv, cmid, kind="text", body="", head=None):
    p = {"conv_id": conv, "client_msg_id": cmid, "kind": kind}
    if body:
        p["body"] = body
    if head:
        p["head"] = head
    return frame_call(cli, T_MSG, p)


def revoke(cli, conv, cmid, seq):
    return frame_call(cli, T_MSG, {"conv_id": conv, "client_msg_id": cmid,
                                   "kind": "revoke", "head": {"reply": seq}})


def pull(cli, conv, since=0, limit=500):
    return frame_call(cli, T_PULL, {"conv_id": conv, "since_seq": since, "limit": limit})


def try_login(user, pw, device):
    """登录尝试,失败不抛(journeys.FrameClient.auth 用 assert 表达失败)。"""
    c = J.FrameClient(device)
    try:
        return True, c.auth(user, pw)
    except AssertionError as e:
        return False, str(e)
    finally:
        try:
            c.close()
        except OSError:
            pass


# --------------------------------------------------------------- 演练(造素材)

def scene(cx):
    """把七类取证素材全部造出来:每个动作都是真实的 API / 帧调用。"""
    cx.admin = J.admin_login_token()
    cx.alice_cli, ok = login("alice", "alicepw", "fs-alice")
    cx.alice = ok["access_token"]
    cx.bob_cli, ok = login("bob", "bobpw", "fs-bob")
    cx.bob = ok["access_token"]

    st, out = api("POST", "/v1/admin/users", {"name": "creduser", "password": "credpass1"}, cx.admin)
    assert st == 200, "建 creduser: %s %s" % (st, out)
    cx.cred_id = out["user_id"]
    st, out = api("POST", "/v1/admin/users", {"name": "quotauser", "password": "quotapass1"}, cx.admin)
    assert st == 200, "建 quotauser: %s %s" % (st, out)
    cx.quota_id = out["user_id"]
    cx.quota_cli, ok = login("quotauser", "quotapass1", "fs-quota")
    cx.quota = ok["access_token"]

    for cid in ("c-forensic", "c-dissolve"):
        st, out = api("POST", "/v1/admin/convs",
                      {"conv_id": cid, "type": "grp", "members": ["u-alice", "u-bob"]}, cx.admin)
        assert st == 200, "建会话 %s: %s %s" % (cid, st, out)
    log("身份/会话就绪(admin, alice=群主, bob, creduser, quotauser)")

    # ---------- 治理:冻结闸(动作「有效」,不只是「有记录」)
    st, out = api("POST", "/v1/admin/convs/c-forensic/freeze", {}, cx.admin)
    assert st == 200, "冻结: %s %s" % (st, out)
    cx.freeze_resp = (st, out)
    t, e = send(cx.bob_cli, "c-forensic", "cm-frozen-probe", body="frozen 期间应被拒")
    cx.frozen_send = (t, err_code(e))
    st, out = api("POST", "/v1/admin/convs/c-forensic/unfreeze", {}, cx.admin)
    assert st == 200, "解冻: %s %s" % (st, out)
    cx.unfreeze_resp = (st, out)

    # ---------- C:删文件(先挂消息,再删)
    payload_a = b"A" * 4096
    cx.fa = upload(cx.alice, "forensic-a.bin", payload_a, expect_message=True)
    cx.fb = upload(cx.alice, "forensic-b.bin", b"B" * 2048, expect_message=True)
    cx.fa_sha = hashlib.sha256(payload_a).hexdigest()
    cx.alice_used_before = used_bytes("u-alice")
    t, ack = send(cx.alice_cli, "c-forensic", "cm-attach", kind="file", body="附件对照",
                  head={"attachments": [{"file_id": cx.fa, "kind": "file",
                                         "name": "forensic-a.bin", "size": 4096}]})
    assert t == T_MSG_ACK, "挂附件消息未 ACK: %s %s" % (type(ack), ack)
    cx.attach_seq = int(ack["seq"])
    st, body = download(cx.alice, cx.fa)
    cx.dl_before = (st, body == payload_a)
    st, out = api("DELETE", "/files/%s" % cx.fa, token=cx.alice)
    cx.delete_resp = (st, out)
    cx.alice_used_after = used_bytes("u-alice")
    st, body = download(cx.alice, cx.fa)
    cx.dl_owner_after = (st, err_code(body))
    st, body = download(cx.bob, cx.fa)
    cx.dl_member_after = (st, err_code(body))
    st, body = download(cx.quota, cx.fa)
    cx.dl_outsider_after = (st, err_code(body))
    log("删文件素材就绪: %s" % cx.fa)

    # ---------- F:配额守恒(4 个文件 → 删一半 → GC)
    sizes = [1024, 2048, 3072, 4096]
    cx.qfiles = [upload(cx.quota, "quota-%d.bin" % i, bytes([65 + i]) * n, expect_message=True)
                 for i, n in enumerate(sizes)]
    cx.q_sizes = sizes
    cx.q_used_1 = used_bytes(cx.quota_id)
    cx.q_del_resps = [api("DELETE", "/files/%s" % cx.qfiles[0], token=cx.quota),
                      api("DELETE", "/files/%s" % cx.qfiles[2], token=cx.quota)]
    cx.q_used_2 = used_bytes(cx.quota_id)
    cx.q_redelete = api("DELETE", "/files/%s" % cx.qfiles[0], token=cx.quota)
    cx.q_used_3 = used_bytes(cx.quota_id)
    cx.q_live_ids = [cx.qfiles[1], cx.qfiles[3]]

    cx.gc_file = upload(cx.quota, "gc-probe.bin", b"G" * 5000)  # 无 hold → 可被 GC 回收
    cx.q_used_4 = used_bytes(cx.quota_id)
    ex("UPDATE files SET completed_at = completed_at - 7200 WHERE id=?", (cx.gc_file,))
    deadline, cx.gc_status = time.time() + 30, ""
    while time.time() < deadline:
        r = q1("SELECT status FROM files WHERE id=?", (cx.gc_file,)) or {}
        cx.gc_status = r.get("status", "")
        if cx.gc_status == "deleted":
            break
        time.sleep(0.5)
    cx.q_used_5 = used_bytes(cx.quota_id)
    log("配额素材就绪: 4 文件/删 2/GC 探针 status=%s" % cx.gc_status)

    # ---------- E:撤回
    cx.marker = "zzrevokemarker"
    cx.conv_seq_before = int(q1("SELECT seq FROM conversations WHERE id='c-forensic'")["seq"])
    cx.msg_rows_before = int(q1("SELECT COUNT(*) n FROM messages WHERE conv_id='c-forensic'")["n"])
    t, ack = send(cx.alice_cli, "c-forensic", "cm-revoke-target",
                  body=cx.marker + " confidential-line")
    assert t == T_MSG_ACK, "撤回目标消息未 ACK: %s %s" % (type(ack), ack)
    cx.revoked_seq = int(ack["seq"])
    cx.fts_before = fts_count(cx.marker)
    t, ack = revoke(cx.alice_cli, "c-forensic", "cm-revoke-op", cx.revoked_seq)
    cx.revoke_ack = (t, err_code(ack))
    cx.conv_seq_after = int(q1("SELECT seq FROM conversations WHERE id='c-forensic'")["seq"])
    cx.msg_rows_after = int(q1("SELECT COUNT(*) n FROM messages WHERE conv_id='c-forensic'")["n"])
    cx.fts_after = fts_count(cx.marker)
    log("撤回素材就绪: seq=%d fts %d→%d" % (cx.revoked_seq, cx.fts_before, cx.fts_after))

    # ---------- D:解散
    t, ack = send(cx.bob_cli, "c-dissolve", "cm-dissolve-1", body="dissolve-carrier")
    assert t == T_MSG_ACK, "解散前消息未 ACK: %s %s" % (type(ack), ack)
    cx.d_msg_before = q1("SELECT COUNT(*) n, COALESCE(SUM(LENGTH(body)),0) blen "
                         "FROM messages WHERE conv_id='c-dissolve'")
    cx.d_members_before = int(q1("SELECT COUNT(*) n FROM conversation_members "
                                 "WHERE conv_id='c-dissolve'")["n"])
    cx.dissolve_resp = api("POST", "/v1/convs/c-dissolve/dissolve", {}, cx.alice)
    st, out = api("GET", "/v1/convs?limit=500", None, cx.alice)
    ids = [c.get("conv_id") for c in (out.get("convs") or [])] if isinstance(out, dict) else []
    cx.d_list_has = "c-dissolve" in ids
    st, out = api("GET", "/v1/convs/c-dissolve/changes?since_rev=0", None, cx.alice)
    cx.d_changes = (st, err_code(out))
    t, e = pull(cx.bob_cli, "c-dissolve", 0)
    cx.d_pull = (t, err_code(e))
    t, e = send(cx.bob_cli, "c-dissolve", "cm-after-dissolve", body="must-fail")
    cx.d_send = (t, err_code(e))
    cx.d_msg_after = q1("SELECT COUNT(*) n FROM messages WHERE conv_id='c-dissolve'")
    log("解散素材就绪: %s" % (cx.dissolve_resp,))

    # ---------- G:凭证状态机
    cx.cred_cli, ok = login("creduser", "credpass1", "dev-cred")
    cx.cred_at1, cx.cred_rt1 = ok["access_token"], ok["refresh_token"]
    cx.cred_c1 = token_counts(cx.cred_id, "dev-cred")
    st, out = api("POST", "/v1/token/refresh", {"refresh_token": cx.cred_rt1})
    cx.cred_refresh_st = st
    cx.cred_at2 = out.get("access_token") if isinstance(out, dict) else None
    cx.cred_rt2 = out.get("refresh_token") if isinstance(out, dict) else None
    cx.cred_c2 = token_counts(cx.cred_id, "dev-cred")
    cx.cred_me_at1 = api("GET", "/v1/me", None, cx.cred_at1)[0]

    cx.disable_resp = api("POST", "/v1/admin/users/%s/disable" % cx.cred_id,
                          {"reason": "forensic drill"}, cx.admin)
    cx.cred_c3 = token_counts(cx.cred_id)
    cx.cred_dev = q1("SELECT revoked, COALESCE(token_hash,'') th FROM devices WHERE id='dev-cred'")
    st, out = api("GET", "/v1/me", None, cx.cred_at2)
    cx.cred_me_after_disable = (st, err_code(out))
    st, out = api("POST", "/v1/token/refresh", {"refresh_token": cx.cred_rt2})
    cx.cred_refresh_after_disable = (st, err_code(out))

    cx.enable_resp = api("POST", "/v1/admin/users/%s/enable" % cx.cred_id, {}, cx.admin)
    cx.cred_c4 = token_counts(cx.cred_id)
    cx.reset_resp = api("POST", "/v1/admin/users/%s/password" % cx.cred_id,
                        {"password": "newcredpass9"}, cx.admin)
    cx.cred_c5 = token_counts(cx.cred_id)
    st, out = api("GET", "/v1/me", None, cx.cred_at2)
    cx.cred_me_after_reset = (st, err_code(out))
    cx.cred_old_pw_ok, cx.cred_old_pw_err = try_login("creduser", "credpass1", "dev-cred-old")
    cx.cred_cli3, ok = login("creduser", "newcredpass9", "dev-cred-new")
    cx.cred_at3 = ok["access_token"]
    cx.cred_c6 = token_counts(cx.cred_id, "dev-cred-new")
    st, out = api("POST", "/v1/token/refresh", {"refresh_token": cx.cred_rt1})  # 重放 rotated
    cx.cred_reuse = (st, err_code(out))
    cx.cred_c7 = token_counts(cx.cred_id)
    st, out = api("GET", "/v1/me", None, cx.cred_at3)
    cx.cred_me_after_reuse = (st, err_code(out))
    log("凭证素材就绪: 停用/恢复/重置/续期/重放 全部跑过")

    # ---------- B:改角色 / 踢线(放在最后:bob 会被踢下线)
    cx.role_resp = api("POST", "/v1/admin/users/u-bob/role", {"role": "admin"}, cx.admin)
    cx.role_resp2 = api("POST", "/v1/admin/users/u-bob/role", {"role": "member"}, cx.admin)
    cx.kick_resp = api("POST", "/v1/admin/users/u-bob/kick", {}, cx.admin)


