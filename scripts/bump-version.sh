#!/bin/bash
# 统一 bump 版本：usage: sh scripts/bump-version.sh 0.2.0
set -e
V=$1
if [ -z "$V" ]; then
  echo "用法: sh scripts/bump-version.sh <新版本>" >&2
  exit 1
fi
if ! printf '%s' "$V" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "错误: 版本号必须形如 x.y.z（收到：$V）" >&2
  exit 1
fi
cd "$(dirname "$0")/.."
perl -pi -e "s/\"version\": \"[0-9.]+\"/\"version\": \"$V\"/" package.json src-tauri/tauri.conf.json
perl -pi -e "s/^version = \"[0-9.]+\"/version = \"$V\"/" src-tauri/Cargo.toml crates/wb-switch-core/Cargo.toml
# 锁文件只同步工作区包自身版本，避免 cargo/npm 重写整份 lock 引入无关 diff
V="$V" perl -0777 -pi -e 's/(\[\[package\]\]\r?\nname = "(?:wb-switch-core|wb-switch-rust)"\r?\nversion = ")[^"]*(")/${1}$ENV{V}$2/g' Cargo.lock
V="$V" perl -0777 -pi -e 's/("name": "wb-switch-rust",\r?\n\s*"version": ")[^"]*(")/${1}$ENV{V}$2/g' package-lock.json
echo "所有版本已同步为 $V"
