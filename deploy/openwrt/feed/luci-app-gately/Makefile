# Gately OpenWrt 包：一份 luci-app-gately 同时安装 Gately 二进制与 LuCI 管理页面。
#
# Gately 是静态链接的 Go 程序，不依赖 OpenWrt 的 libc 版本，因此按 Go 架构分别出包；
# 版本号取自 GitHub latest release（离线时回退源码仓 git tag），校验值取自对应 release 的 checksums.txt。
# 安装内容、init 调用、维护脚本与说明文字与发布包的 gately + luci-app-gately 保持一致。
# 翻译拆成 luci-i18n-gately-*，基础包使用英文源文案，语言包按需选择。
GATELY_PKG_DIR:=$(abspath $(dir $(lastword $(MAKEFILE_LIST))))
GATELY_VERSION:=$(shell sh $(GATELY_PKG_DIR)/version.sh version)
include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-gately
PKG_VERSION:=$(GATELY_VERSION)
PKG_RELEASE:=1
PKG_MAINTAINER:=Gately <https://github.com/AspirantH/gately_rust>
PKG_LICENSE:=Apache-2.0

# 一份包同时提供 LuCI 页面与 gately 二进制，二进制来自同版本 release 的 linux tar.gz，
# 避免 OpenWrt 构建环境额外安装 Go 工具链。PKG_SOURCE 按目标架构选择，因此本包不是 all/noarch。
GATELY_GOARCH:=$(if $(filter x86_64,$(ARCH)),amd64,$(if $(filter aarch64_%,$(ARCH)),arm64,$(if $(filter arm_cortex-a%,$(ARCH)),$(if $(findstring _,$(patsubst arm_cortex-a%,%,$(ARCH))),arm,unsupported),$(if $(filter mipsel_%,$(ARCH)),mipsle,$(if $(filter mips_%,$(ARCH)),mips,$(if $(filter riscv64%,$(ARCH)),riscv64,unsupported))))))
PKG_SOURCE:=gately_v$(PKG_VERSION)_linux_$(GATELY_GOARCH).tar.gz
PKG_SOURCE_URL:=https://github.com/AspirantH/gately_rust/releases/download/v$(PKG_VERSION)
# 校验值按目标架构从对应 release/checksums.txt 读取，避免下载被替换
PKG_HASH:=$(shell sh $(GATELY_PKG_DIR)/version.sh hash $(GATELY_GOARCH))

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-gately
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=Gately - open-source network gateway with LuCI
  DEPENDS:=+luci-base +ca-bundle +jsonfilter
  CONFLICTS:=gately
  REPLACES:=gately
endef

define Package/luci-app-gately/description
Open-source network gateway: port forwarding, reverse proxy, DDNS, ACME certificates, WAF and more. Web UI on port 16680; config in /etc/gately.
LuCI support for Gately: service status, start / stop, start on boot, admin port and a shortcut to the Gately admin interface.
endef

define Package/luci-app-gately/conffiles
/etc/config/gately
endef

define Build/Prepare
	[ "$(GATELY_GOARCH)" != "unsupported" ] || { echo "luci-app-gately: unsupported OpenWrt ARCH $(ARCH)" >&2; exit 1; }
	mkdir -p $(PKG_BUILD_DIR)
	$(TAR) -xzf $(DL_DIR)/$(PKG_SOURCE) -C $(PKG_BUILD_DIR)
endef

define Build/Compile
endef

define Package/luci-app-gately/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/init.d $(1)/etc/config
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d $(1)/usr/libexec/rpcd
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/gately
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/gately $(1)/usr/bin/gately
	# 不复制 files/usr/lib/lua/luci/i18n，翻译由 luci-i18n-gately-* 单独安装
	$(CP) ./files/etc/. $(1)/etc/
	$(CP) ./files/lib/. $(1)/lib/
	$(CP) ./files/usr/libexec/. $(1)/usr/libexec/
	$(CP) ./files/usr/share/. $(1)/usr/share/
	$(CP) ./files/www/. $(1)/www/
endef

define Package/luci-app-gately/preinst
#!/bin/sh
rm -f "$$IPKG_INSTROOT/usr/bin/.gately.arch-keep"
exit 0
endef

define Package/luci-app-gately/postinst
#!/bin/sh
# UCI 配置 /etc/config/gately 只在缺失时创建，升级时不会覆盖用户在 LuCI 中的设置
if [ ! -f "$$IPKG_INSTROOT/etc/config/gately" ]; then
	mkdir -p "$$IPKG_INSTROOT/etc/config"
	printf "\nconfig gately 'main'\n" >"$$IPKG_INSTROOT/etc/config/gately"
fi
# 打进固件（设置了 IPKG_INSTROOT）时只建立开机自启链接，不在构建机启动服务
if [ -n "$$IPKG_INSTROOT" ]; then
	mkdir -p "$$IPKG_INSTROOT/etc/rc.d"
	ln -sf ../init.d/gately "$$IPKG_INSTROOT/etc/rc.d/S99gately"
	ln -sf ../init.d/gately "$$IPKG_INSTROOT/etc/rc.d/K10gately"
	exit 0
fi
# 清掉 LuCI 菜单与模块缓存并通知 rpcd，新菜单与权限立即生效
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
killall -HUP rpcd 2>/dev/null
# 正在运行（升级或覆盖手动部署的程序）时重启以换上新程序，否则直接启动
start_or_restart() {
	if /etc/init.d/gately running; then
		/etc/init.d/gately restart
	else
		/etc/init.d/gately start
	fi
}
# 升级时（opkg 设置 PKG_UPGRADE=1）保留用户的开机自启选择：已停用且未运行的服务不重新启用、不启动
if [ "$$PKG_UPGRADE" = 1 ]; then
	if /etc/init.d/gately running || /etc/init.d/gately enabled; then
		start_or_restart
	fi
	exit 0
fi
/etc/init.d/gately enable
start_or_restart
echo "gately: 已启动，管理界面 http://<路由器地址>:16680，默认账号 admin，默认密码 gately.cn；可在 LuCI「服务 → Gately」中管理"
exit 0
endef

define Package/luci-app-gately/prerm
#!/bin/sh
rm -f "$$IPKG_INSTROOT/usr/bin/.gately.arch-keep"
if [ -n "$$IPKG_INSTROOT" ]; then
	rm -f "$$IPKG_INSTROOT/etc/rc.d/S99gately" "$$IPKG_INSTROOT/etc/rc.d/K10gately"
	exit 0
fi
/etc/init.d/gately running && /etc/init.d/gately stop
# 升级时不取消开机自启；卸载时一并取消。配置目录 /etc/gately 保留，需要时手动删除
[ "$$PKG_UPGRADE" = 1 ] || /etc/init.d/gately disable
exit 0
endef

define Package/luci-app-gately/postrm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.* /tmp/luci-gately-version
rm -rf /tmp/luci-modulecache/
killall -HUP rpcd 2>/dev/null
exit 0
endef

$(eval $(call BuildPackage,luci-app-gately))

# LuCI 翻译包：每个语言一个独立 ipk，只包含对应的 gately.<lang>.lmo。
# PKGARCH:=all，依赖 luci-base；在 menuconfig 中按需选择语言包。
define LuciGatelyTranslation
  define Package/luci-i18n-gately-$(1)
    SECTION:=luci
    CATEGORY:=LuCI
    SUBMENU:=3. Applications
    TITLE:=Gately LuCI translation ($(2))
    DEPENDS:=+luci-base
    PKGARCH:=all
  endef

  define Package/luci-i18n-gately-$(1)/description
LuCI support for Gately: service status, start / stop, start on boot, admin port and
a shortcut to the Gately admin interface. $(2) translation.
  endef

  define Package/luci-i18n-gately-$(1)/install
	$$(INSTALL_DIR) $$(1)/usr/lib/lua/luci/i18n
	$$(INSTALL_DATA) ./files/usr/lib/lua/luci/i18n/gately.$(1).lmo $$(1)/usr/lib/lua/luci/i18n/gately.$(1).lmo
  endef

  define Package/luci-i18n-gately-$(1)/postinst
#!/bin/sh
[ -n "$$$$IPKG_INSTROOT" ] && exit 0
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
killall -HUP rpcd 2>/dev/null
exit 0
  endef

  define Package/luci-i18n-gately-$(1)/postrm
#!/bin/sh
[ -n "$$$$IPKG_INSTROOT" ] && exit 0
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
rm -rf /tmp/luci-modulecache/
killall -HUP rpcd 2>/dev/null
exit 0
  endef

  $$(eval $$(call BuildPackage,luci-i18n-gately-$(1)))
endef

$(eval $(call LuciGatelyTranslation,zh-cn,Simplified Chinese))
$(eval $(call LuciGatelyTranslation,zh-tw,Traditional Chinese))
$(eval $(call LuciGatelyTranslation,ja,Japanese))
$(eval $(call LuciGatelyTranslation,ko,Korean))
$(eval $(call LuciGatelyTranslation,de,German))
$(eval $(call LuciGatelyTranslation,es,Spanish))
$(eval $(call LuciGatelyTranslation,fr,French))
$(eval $(call LuciGatelyTranslation,ru,Russian))
$(eval $(call LuciGatelyTranslation,pt-br,Portuguese Brazil))
