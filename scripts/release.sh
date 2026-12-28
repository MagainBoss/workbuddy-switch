#!/bin/bash
# 一条命令完成发布：升版本 → 提交到 dev → fast-forward 到 main → 打 tag 并推送
# 用法：sh scripts/release.sh 0.2.1
set -e
V=$1
if [ -z "$V" ]; then
  echo "用法: sh scripts/release.sh <新版本>" >&2
  exit 1
fi
if ! printf '%s' "$V" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "错误: 版本号必须形如 x.y.z（收到：$V）" >&2
  exit 1
fi
cd "$(dirname "$0")/.."

if [ -n "$(git status --porcelain)" ]; then
  echo "错误: 工作区不干净，请先提交或暂存改动" >&2
  exit 1
fi
BRANCH=$(git branch --show-current)
if [ "$BRANCH" != "dev" ]; then
  echo "错误: 请在 dev 分支执行发布（当前：$BRANCH）" >&2
  exit 1
fi

REMOTE_URL=$(git remote get-url --push origin)
case "$REMOTE_URL" in
  git@github.com:MagainBoss/workbuddy-switch.git|https://github.com/MagainBoss/workbuddy-switch.git) ;;
  *)
    echo "错误: origin 推送地址不是 MagainBoss/workbuddy-switch：$REMOTE_URL" >&2
    exit 1
    ;;
esac

if git rev-parse -q --verify "refs/tags/v$V" >/dev/null; then
  echo "错误: tag v$V 已存在" >&2
  exit 1
fi

git fetch origin
if [ "$(git rev-list --count dev..origin/dev)" != "0" ]; then
  echo "错误: 本地 dev 落后 origin/dev，请先 git pull --ff-only origin dev" >&2
  exit 1
fi
if [ "$(git rev-list --count main..origin/main)" != "0" ]; then
  echo "错误: 本地 main 落后 origin/main，请先 git pull --ff-only origin main" >&2
  exit 1
fi
if ! git merge-base --is-ancestor main dev || ! git merge-base --is-ancestor origin/main dev; then
  echo "错误: main 含 dev 没有的提交，请先把 main 合并回 dev" >&2
  exit 1
fi

sh scripts/bump-version.sh "$V"
git add package.json package-lock.json src-tauri/tauri.conf.json src-tauri/Cargo.toml crates/wb-switch-core/Cargo.toml Cargo.lock
git commit -m "chore: 发布 $V"

git switch main
if ! git merge --ff-only dev; then
  git switch dev
  echo "错误: main 无法 fast-forward 到 dev，已切回 dev" >&2
  exit 1
fi
git tag "v$V"
git push origin dev main
git push origin "v$V"
git switch dev
echo "已发布 v$V（Release workflow 会在 tag 推送后自动构建并创建 GitHub Release）"
