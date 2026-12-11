#!/bin/sh
# 打包单个 OpenWrt 集成安装包：Gately 二进制 + LuCI 页面 + 简体中文语言，安装内容与
# deploy/openwrt/feed/luci-app-gately 的 Makefile 一致，方便一次性部署到 OpenWrt。
#
# 用法：deploy/openwrt/build-integrated.sh <版本> <Go 架构> <gately 二进制> [输出目录]
#   版本     发布标签，如 v0.7.5.1
#   Go 架构 amd64 / arm64 / arm / mipsle / mips / riscv64
#   输出     luci-app-gately-integrated_<版本>_openwrt_<Go 架构>.ipk 与 .apk
#
# 与 build.sh / build-luci.sh 相同，需要以 root 运行并提供 apk-tools v3。
set -eu

if [ $# -lt 3 ]; then
	echo "用法: $0 <版本> <Go 架构> <gately 二进制> [输出目录]" >&2
	exit 1
fi
TAG=$1
GOARCH_NAME=$2
BIN=$3
OUT=${4:-dist}
HERE=$(cd "$(dirname "$0")" && pwd)
FEED="$HERE/feed/luci-app-gately"

if [ "$(id -u)" != 0 ]; then
	echo "需要以 root 运行，包内文件的属主才是 root" >&2
	exit 1
fi
if ! apk --version 2>/dev/null | grep -q 'apk-tools 3'; then
	echo "需要 apk-tools v3（OpenWrt 25.12 的 apk 包格式），可在 alpine:3.23 及以上的容器中运行" >&2
	exit 1
fi
if [ ! -f "$BIN" ]; then
	echo "找不到二进制: $BIN" >&2
	exit 1
fi
if [ ! -d "$FEED/files" ]; then
	echo "找不到 feed 安装文件: $FEED/files" >&2
	exit 1
fi

case "$GOARCH_NAME" in
amd64)
	ARCH_GLOB='x86_64'
	ARCH_DESC='x86_64'
	;;
arm64)
	ARCH_GLOB='aarch64_*'
	ARCH_DESC='aarch64_*'
	;;
arm)
	ARCH_GLOB='arm_cortex-a*_*'
	ARCH_DESC='arm_cortex-a*（ARMv7 且带 VFP/NEON）'
	;;
mipsle)
	ARCH_GLOB='mipsel_*'
	ARCH_DESC='mipsel_*'
	;;
mips)
	ARCH_GLOB='mips_*'
	ARCH_DESC='mips_*'
	;;
riscv64)
	ARCH_GLOB='riscv64_*'
	ARCH_DESC='riscv64_*'
	;;
*)
	echo "不支持的架构: $GOARCH_NAME" >&2
	exit 1
	;;
esac

. "$HERE/pkgver.sh"
pkg_versions "$TAG"
NAME="luci-app-gately-integrated_${TAG}_openwrt_${GOARCH_NAME}"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

# ---- 安装内容：完全取自 feed，再补上二进制与简体中文语言 ----
ROOT="$WORK/root"
mkdir -p "$ROOT"
cp -R "$FEED/files/." "$ROOT/"
# 集成包只带简体中文语言；其他语言仍由 luci-i18n-gately-* 单独提供
find "$ROOT/usr/lib/lua/luci/i18n" -type f -name 'gately.*.lmo' ! -name 'gately.zh-cn.lmo' -delete
install -d -m 0755 "$ROOT/usr/bin"
install -m 0755 "$BIN" "$ROOT/usr/bin/gately"
# UCI 配置由安装脚本在缺失时创建，升级时不随包覆盖，和 build.sh 的行为一致
rm -f "$ROOT/etc/config/gately"
find "$ROOT" -type d -exec chmod 0755 {} +
find "$ROOT" -type f -exec chmod 0644 {} +
chmod 0755 "$ROOT/usr/bin/gately" "$ROOT/etc/init.d/gately" "$ROOT/usr/libexec/rpcd/luci.gately"
chown -R 0:0 "$ROOT"
SIZE=$(du -sk "$ROOT" | cut -f1)

# ---- 维护脚本 ----
# 架构校验、失败时保留原二进制，以及 LuCI 缓存刷新均与 feed/build 脚本保持一致。
SCRIPTS="$WORK/scripts"
mkdir -p "$SCRIPTS"

cat >"$SCRIPTS/arch_check" <<EOF
arch_ok() {
	arch=\$( . "\${IPKG_INSTROOT}/etc/openwrt_release" 2>/dev/null; echo "\$DISTRIB_ARCH" )
	case "\$arch" in
	""|$ARCH_GLOB)
		return 0
		;;
	esac
	echo "gately: 此安装包适用于 $ARCH_DESC 架构，本机为 \$arch，请下载对应架构的安装包" >&2
	return 1
}
EOF

cat >"$SCRIPTS/keep_bin" <<'EOF'
GATELY_BIN="${IPKG_INSTROOT}/usr/bin/gately"
GATELY_KEEP="${IPKG_INSTROOT}/usr/bin/.gately.arch-keep"
keep_bin() {
	rm -f "$GATELY_KEEP"
	if [ -f "$GATELY_BIN" ]; then
		ln -f "$GATELY_BIN" "$GATELY_KEEP" 2>/dev/null || cp -p "$GATELY_BIN" "$GATELY_KEEP"
	fi
}
restore_bin() {
	if [ -f "$GATELY_KEEP" ]; then
		mv -f "$GATELY_KEEP" "$GATELY_BIN"
		return 0
	fi
	return 1
}
EOF

{
	echo '#!/bin/sh'
	cat "$SCRIPTS/arch_check"
	echo 'arch_ok || exit 1'
} >"$SCRIPTS/preinst"

{
	echo '#!/bin/sh'
	cat "$SCRIPTS/arch_check" "$SCRIPTS/keep_bin"
	cat <<'EOF'
if arch_ok; then
	rm -f "$GATELY_KEEP"
	exit 0
fi
keep_bin
exit 1
EOF
} >"$SCRIPTS/apk_pre"

{
	echo '#!/bin/sh'
	cat "$SCRIPTS/arch_check" "$SCRIPTS/keep_bin"
	cat <<'EOF'
if ! arch_ok; then
	if restore_bin; then
		echo "gately: 已保留原有程序，未替换为其他架构的版本" >&2
	else
		echo "gately: 已跳过启动，请移除后安装正确架构的安装包" >&2
	fi
	exit 1
fi
rm -f "$GATELY_KEEP"
# UCI 配置只在缺失时创建，升级不覆盖用户在 LuCI 中的设置
if [ ! -f "${IPKG_INSTROOT}/etc/config/gately" ]; then
	mkdir -p "${IPKG_INSTROOT}/etc/config"
	printf "\nconfig gately 'main'\n" >"${IPKG_INSTROOT}/etc/config/gately"
fi
if [ -n "${IPKG_INSTROOT}" ]; then
	mkdir -p "${IPKG_INSTROOT}/etc/rc.d"
	ln -sf ../init.d/gately "${IPKG_INSTROOT}/etc/rc.d/S99gately"
	ln -sf ../init.d/gately "${IPKG_INSTROOT}/etc/rc.d/K10gately"
	exit 0
fi
# 清掉 LuCI 菜单与模块缓存并通知 rpcd，新菜单与权限立即生效
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
killall -HUP rpcd 2>/dev/null
# 正在运行时重启以换上新程序，否则直接启动
start_or_restart() {
	if /etc/init.d/gately running; then
		/etc/init.d/gately restart
	else
		/etc/init.d/gately start
	fi
}
if [ "${PKG_UPGRADE}" = 1 ]; then
	if /etc/init.d/gately running || /etc/init.d/gately enabled; then
		start_or_restart
	fi
	exit 0
fi
/etc/init.d/gately enable
start_or_restart
echo "gately: 已启动，管理界面 http://<路由器地址>:16680，默认账号 admin，默认密码 gately.cn；可在 LuCI「服务 → Gately」中管理"
exit 0
EOF
} >"$SCRIPTS/postinst"

cat >"$SCRIPTS/prerm" <<'EOF'
#!/bin/sh
rm -f "${IPKG_INSTROOT}/usr/bin/.gately.arch-keep"
if [ -n "${IPKG_INSTROOT}" ]; then
	rm -f "${IPKG_INSTROOT}/etc/rc.d/S99gately" "${IPKG_INSTROOT}/etc/rc.d/K10gately"
	exit 0
fi
/etc/init.d/gately running && /etc/init.d/gately stop
[ "${PKG_UPGRADE}" = 1 ] || /etc/init.d/gately disable
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
killall -HUP rpcd 2>/dev/null
exit 0
EOF

# 卸载后清掉 LuCI 菜单与模块缓存，和 feed 的 postrm 一致
cat >"$SCRIPTS/postrm" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
killall -HUP rpcd 2>/dev/null
exit 0
EOF
chmod 0755 "$SCRIPTS"/*

DESC='Gately integrated OpenWrt package: Gately binary, LuCI app and Simplified Chinese translation.'
URL='https://github.com/AspirantH/gately_rust'
MAINT='Gately <https://github.com/AspirantH/gately_rust>'

# ---- ipk ----
IPK="$WORK/ipk"
mkdir -p "$IPK/control"
cat >"$IPK/control/control" <<EOF
Package: luci-app-gately
Version: $IPK_VER
Depends: luci-base, ca-bundle, jsonfilter
Conflicts: gately
Replaces: gately
License: Apache-2.0
Section: luci
URL: $URL
Maintainer: $MAINT
Architecture: all
Installed-Size: $((SIZE * 1024))
Description: $DESC
EOF
cp "$SCRIPTS/preinst" "$SCRIPTS/postinst" "$SCRIPTS/prerm" "$SCRIPTS/postrm" "$IPK/control/"
chown -R 0:0 "$IPK/control"
echo "2.0" >"$IPK/debian-binary"
(cd "$ROOT" && tar -czf "$IPK/data.tar.gz" .)
(cd "$IPK/control" && tar -czf "$IPK/control.tar.gz" .)
(cd "$IPK" && tar -czf "$OUT/$NAME.ipk" ./debian-binary ./data.tar.gz ./control.tar.gz)

# ---- apk ----
{
	echo '#!/bin/sh'
	echo 'PKG_UPGRADE=1'
	tail -n +2 "$SCRIPTS/postinst"
} >"$SCRIPTS/apk_post_upgrade"
chmod 0755 "$SCRIPTS/apk_post_upgrade"

# apk 没有 conflicts 元数据字段；按 OpenWrt 的 apk 打包做法用 !gately 依赖表达冲突
apk mkpkg \
	--info "name:luci-app-gately" \
	--info "version:$APK_VER" \
	--info "description:$DESC" \
	--info "arch:noarch" \
	--info "license:Apache-2.0" \
	--info "origin:gately" \
	--info "url:$URL" \
	--info "maintainer:$MAINT" \
	--info "depends:luci-base ca-bundle jsonfilter !gately" \
	--info "replaces:gately" \
	--script "pre-install:$SCRIPTS/apk_pre" \
	--script "pre-upgrade:$SCRIPTS/apk_pre" \
	--script "post-install:$SCRIPTS/postinst" \
	--script "post-upgrade:$SCRIPTS/apk_post_upgrade" \
	--script "pre-deinstall:$SCRIPTS/prerm" \
	--script "post-deinstall:$SCRIPTS/postrm" \
	--files "$ROOT" \
	--output "$OUT/$NAME.apk"

echo "已生成 $OUT/$NAME.ipk 与 $OUT/$NAME.apk"
