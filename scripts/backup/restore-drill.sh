#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# restore-drill.sh —— Q14 三层验收的最后一道闸:季度恢复演练。
#
# 流程:restic restore latest → 临时目录 → 对恢复出的冷备执行
#   PRAGMA integrity_check + 逐普通表 count(*) → 与伴随 manifest 的
#   TableCounts 逐项比对 → 输出「演练通过/失败」与实测 RTO(秒),清理临时目录。
#
# 完整性/计数优先用 sqlite3 命令行;系统无 sqlite3 时退化为 python3 sqlite3 模块。
# 输出契约:通过 = 一行 DRILL-OK: ...(退 0);失败 = 一行 DRILL-FAIL: ...(退 1);
# restic 缺失 = 退 2。整数比较在 Python 侧做,避免 shell 浮点/字串陷阱。
#
# 环境变量:
#   RESTIC_REPOSITORY / RESTIC_PASSWORD_FILE   同 offsite.sh
# 环境变量(可选):
#   DRILL_KEEP=1  保留临时目录以便人工排查(默认清理)
# 步骤与验收标准(RTO 目标)见 docs/BACKUP.md。
# ---------------------------------------------------------------------------
set -euo pipefail

fail() { echo "DRILL-FAIL: $*" >&2; exit 1; }

: "${RESTIC_REPOSITORY:-}"
: "${RESTIC_PASSWORD_FILE:-}"
[ -n "$RESTIC_REPOSITORY" ]    || fail "未设置 RESTIC_REPOSITORY"
[ -n "$RESTIC_PASSWORD_FILE" ] || fail "未设置 RESTIC_PASSWORD_FILE"
[ -f "$RESTIC_PASSWORD_FILE" ] || fail "RESTIC_PASSWORD_FILE 不存在: $RESTIC_PASSWORD_FILE"
export RESTIC_REPOSITORY RESTIC_PASSWORD_FILE

if ! command -v restic >/dev/null 2>&1; then
  echo "DRILL-FAIL: restic 未安装" >&2
  exit 2
fi

has_sqlite3=0
if command -v sqlite3 >/dev/null 2>&1; then has_sqlite3=1; fi
if [ "$has_sqlite3" -eq 0 ] && ! command -v python3 >/dev/null 2>&1; then
  fail "既无 sqlite3 也无 python3,无法执行完整性校验"
fi

# 恢复临时目录默认放 /var/tmp(磁盘),不要用 /tmp:很多主机 /tmp 是 tmpfs,
# 1.5GB 冷备恢复会直接 ENOSPC。可用 DRILL_WORKDIR 指定有足够空间的磁盘目录。
work_base="${DRILL_WORKDIR:-/var/tmp}"
[ -d "$work_base" ] || fail "演练工作目录不存在: $work_base(请设置 DRILL_WORKDIR)"
workdir="$(mktemp -d "$work_base/imtree-drill.XXXXXX")" || fail "创建演练临时目录失败: $work_base"
cleanup() {
  if [ "${DRILL_KEEP:-0}" = "1" ]; then
    echo "DRILL-INFO: 保留临时目录 $workdir" >&2
  else
    rm -rf "$workdir"
  fi
}
trap cleanup EXIT

# ---- RTO 计时开始:从拉起 restic restore 起算到对账结束 ----
t0="$(date +%s)"
restic restore latest --target "$workdir" >/dev/null 2>&1 || fail "restic restore latest 失败"

db="$(find "$workdir" -type f -name 'imtree-*.db' 2>/dev/null | sort | tail -n 1 || true)"
manifest="$(find "$workdir" -type f -name 'imtree-*.db.manifest.json' 2>/dev/null | sort | tail -n 1 || true)"
[ -n "$db" ] || fail "快照中未找到冷备 imtree-*.db"
[ -n "$manifest" ] || fail "快照中未找到伴随清单 imtree-*.db.manifest.json"

# ---- 完整性 + 逐表计数 → records(首行 INTG\t<结果>,其后每表一行 <表>\t<行数>) ----
records=""
if [ "$has_sqlite3" -eq 1 ]; then
  intg="$(sqlite3 "$db" 'PRAGMA integrity_check;' 2>&1 | head -n 1 || true)"
  tabs="$(sqlite3 "$db" "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;" 2>/dev/null \
    | while IFS= read -r tbl; do
        case "$tbl" in sqlite_*|*_fts*) continue ;; esac
        printf '%s\t%s\n' "$tbl" "$(sqlite3 "$db" "SELECT COUNT(*) FROM \"$tbl\";" 2>/dev/null || echo 0)"
      done || true)"
  records="$(printf 'INTG\t%s\n%s\n' "$intg" "$tabs")"
else
  records="$(python3 - "$db" <<'PY' || true
import sqlite3, sys
con = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
print("INTG\t%s" % con.execute("PRAGMA integrity_check").fetchone()[0])
for (name,) in con.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
    if name.startswith("sqlite_") or "_fts" in name:
        continue
    print("%s\t%s" % (name, con.execute('SELECT COUNT(*) FROM "%s"' % name).fetchone()[0]))
PY
)"
fi

# ---- 与 manifest 逐项比对(sha256/size/integrity/逐表行数;Python 侧做整数比较) ----
verdict="$(RECORDS="$records" python3 - "$manifest" "$db" <<'PY' || echo "FAIL: 比对器异常"
import hashlib, json, os, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    man = json.load(fh)
bad, intg, got = [], "", {}
if man.get("integrity_ok") is not True:
    bad.append("清单 integrity_ok 非 true")
# 先核对恢复文件整体指纹/大小(避免只看表行数漏掉同义改写/坏块)。
h = hashlib.sha256()
size = 0
with open(sys.argv[2], "rb") as fh:
    while True:
        b = fh.read(4 << 20)
        if not b:
            break
        size += len(b)
        h.update(b)
if size != man.get("size_bytes"):
    bad.append("size_bytes 实际 %d != 清单 %r" % (size, man.get("size_bytes")))
if h.hexdigest() != man.get("sha256"):
    bad.append("sha256 实际 %s != 清单 %r" % (h.hexdigest(), man.get("sha256")))
for line in os.environ.get("RECORDS", "").splitlines():
    if "\t" not in line:
        continue
    key, val = line.split("\t", 1)
    if key == "INTG":
        intg = val.strip()
    else:
        got[key] = int(val)
if intg != "ok":
    bad.append("integrity_check 非 ok(%s)" % (intg or "空"))
want = man.get("table_counts", {})
for name in sorted(want):
    if name not in got:
        bad.append("表 %s 缺失(清单 %s 行)" % (name, want[name]))
    elif got[name] != want[name]:
        bad.append("表 %s 行数 %s != 清单 %s" % (name, got[name], want[name]))
for name in sorted(got):
    if name not in want:
        bad.append("表 %s 清单外新增(%s 行)" % (name, got[name]))
print("FAIL: " + "; ".join(bad) if bad else "OK")
PY
)"

t1="$(date +%s)"
rto="$((t1 - t0))"

if [ "$verdict" = "OK" ]; then
  echo "DRILL-OK: 恢复演练通过 — 实测 RTO=${rto}s,文件 $(basename "$db"),integrity ok,逐表对账全绿"
  exit 0
fi
echo "DRILL-FAIL: 恢复演练失败 — RTO=${rto}s,文件 $(basename "$db"): ${verdict#FAIL: }" >&2
exit 1
