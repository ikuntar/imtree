#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# offsite.sh —— Q14 二层:restic 离场备份。
#
# 把本地最新一份 VACUUM INTO 冷备(imtree-*.db)与其伴随清单
# (imtree-*.db.manifest.json)推送到离场 restic 仓库,再按
# 日 7 / 周 4 / 月 6 的保留策略 forget --prune。
#
# 清单由 imtreed 备份定时器在产出冷备后伴随写落
# (Go: backup.BuildManifest + backup.WriteManifest),本脚本只校验其存在。
#
# 调用约定(看门狗):成功不输出任何内容、退 0;
# 失败只输出一行 "OFFSITE-FAIL: <原因>" 并以非零退出(restic 缺失时退 2)。
#
# 环境变量:
#   RESTIC_REPOSITORY     restic 仓库地址(如 s3:.../imtree 或 /mnt/offsite/imtree)
#   RESTIC_PASSWORD_FILE  仓库口令文件路径(须 0600,不入库)
#   BACKUP_DIR            本地冷备目录(内含 imtree-*.db)
#   OFFSITE_LOG(可选)    restic 详细输出落点,默认 /dev/null
#
# 调度见 docs/BACKUP.md(ECS cron)。
# ---------------------------------------------------------------------------
set -euo pipefail

fail() { echo "OFFSITE-FAIL: $*" >&2; exit 1; }

: "${RESTIC_REPOSITORY:-}"
: "${RESTIC_PASSWORD_FILE:-}"
: "${BACKUP_DIR:-}"
[ -n "$RESTIC_REPOSITORY" ]    || fail "未设置 RESTIC_REPOSITORY"
[ -n "$RESTIC_PASSWORD_FILE" ] || fail "未设置 RESTIC_PASSWORD_FILE"
[ -f "$RESTIC_PASSWORD_FILE" ] || fail "RESTIC_PASSWORD_FILE 不存在: $RESTIC_PASSWORD_FILE"
[ -n "$BACKUP_DIR" ]           || fail "未设置 BACKUP_DIR(冷备目录)"
export RESTIC_REPOSITORY RESTIC_PASSWORD_FILE

# restic 未安装:与"备份失败"区分(退 2),便于看门狗区分部署缺失与运行故障。
if ! command -v restic >/dev/null 2>&1; then
  echo "OFFSITE-FAIL: restic 未安装(安装方式见 docs/BACKUP.md)" >&2
  exit 2
fi

LOG="${OFFSITE_LOG:-/dev/null}"

[ -d "$BACKUP_DIR" ] || fail "冷备目录不存在: $BACKUP_DIR"

# 最新冷备:文件名 imtree-<时间戳>.db,字典序即时间序(与 backup.Prune 同一约定)。
latest="$(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'imtree-*.db' 2>/dev/null | sort | tail -n 1 || true)"
[ -n "$latest" ] || fail "冷备目录无 imtree-*.db: $BACKUP_DIR"

manifest="${latest}.manifest.json"  # 约定:<冷备文件名>.manifest.json
[ -f "$manifest" ] || fail "缺少伴随清单 ${manifest}(应由 imtreed 备份定时器产出)"

# 推送该冷备与清单。清单内已含内容指纹,restic 另做块级去重/校验,双保险。
if ! restic backup "$latest" "$manifest" >>"$LOG" 2>&1; then
  fail "restic backup 失败(详情见 $LOG)"
fi

# 保留策略:日 7 / 周 4 / 月 6;--prune 真正回收空间。
if ! restic forget --keep-daily 7 --keep-weekly 4 --keep-monthly 6 --prune >>"$LOG" 2>&1; then
  fail "restic forget --prune 失败(详情见 $LOG)"
fi

exit 0
