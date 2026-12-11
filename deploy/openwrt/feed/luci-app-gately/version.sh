#!/bin/sh
# 供 OpenWrt feed 的 Makefile 在解析阶段获取版本与校验值。
# 优先使用源码仓的 git tag；源码被 feeds 拷贝、不带 .git 时回退到 GitHub latest release。
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../../../.." 2>/dev/null && pwd || printf '%s' "$SCRIPT_DIR")
REPO="AspirantH/gately_rust"

latest_tag() {
	# 以 GitHub latest release 为准，避免本地 clone 未 fetch 新 tag 时打到旧版本。
	if command -v curl >/dev/null 2>&1; then
		url=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" 2>/dev/null || true)
		tag=${url##*/tag/}
		if [ -n "$tag" ] && [ "$tag" != "$url" ]; then
			printf '%s\n' "$tag"
			return 0
		fi
	elif command -v wget >/dev/null 2>&1; then
		tag=$(wget -qO- "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null |
			sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1 || true)
		if [ -n "$tag" ]; then
			printf '%s\n' "$tag"
			return 0
		fi
	fi
	# 离线或无法访问 GitHub 时回退到源码仓 tag，保证已 clone 的项目仍可继续构建。
	if [ -d "$REPO_ROOT/.git" ]; then
		tag=$(git -C "$REPO_ROOT" describe --tags --abbrev=0 2>/dev/null || true)
		if [ -n "$tag" ]; then
			printf '%s\n' "$tag"
			return 0
		fi
	fi
	echo "version.sh: 无法确定版本号（需要 GitHub 访问或本地 git tag）" >&2
	exit 1
}

checksum() {
	arch=$1
	tag=$2
	file="gately_${tag}_linux_${arch}.tar.gz"
	url="https://github.com/$REPO/releases/download/$tag/checksums.txt"
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL "$url"
	elif command -v wget >/dev/null 2>&1; then
		wget -qO- "$url"
	else
		echo "version.sh: 需要 curl 或 wget 获取校验值" >&2
		exit 1
	fi | awk -v want="$file" '$2 == want { print $1; exit }'
}

tag=$(latest_tag)
[ -n "$tag" ] || { echo "version.sh: 无法确定版本号" >&2; exit 1; }

case "${1:-version}" in
tag)
	printf '%s\n' "$tag"
	;;
version)
	printf '%s\n' "${tag#v}"
	;;
hash)
	[ $# -ge 2 ] || { echo "用法: version.sh hash <goarch>" >&2; exit 1; }
	checksum "$2" "$tag"
	;;
*)
	echo "用法: version.sh [version|tag|hash <goarch>]" >&2
	exit 1
	;;
esac
