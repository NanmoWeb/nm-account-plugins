#!/usr/bin/env bash
# 从宿主仓库同步插件契约源码（sdk/ 是 nm-account-plugin-api 的同源副本）。
#
# 用法：./scripts/sync-sdk.sh [宿主仓库路径，默认 ../nm-account]
set -euo pipefail

CORE="${1:-../nm-account}"
SRC="$CORE/nm-account-plugin-api/src"

if [ ! -d "$SRC" ]; then
  echo "找不到契约源码：$SRC" >&2
  echo "用法：$0 <nm-account 仓库路径>" >&2
  exit 1
fi

rsync -a --delete "$SRC/" "$(dirname "$0")/../sdk/src/"
echo "已从 $SRC 同步到 sdk/src/"
echo "接下来：git diff sdk/ 检查差异，然后一并提交。"
