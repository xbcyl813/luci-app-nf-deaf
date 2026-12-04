include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-nf-deaf
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

PKG_LICENSE:=Apache-2.0
PKG_MAINTAINER:=Ryu

LUCI_TITLE:=LuCI support for NF-Deaf TCP packet experiment probe
LUCI_DEPENDS:=+kmod-nf-deaf +nftables +luci-base
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk

define Package/$(PKG_NAME)/conffiles
/etc/config/nf_deaf
/etc/nf_deaf/payloads.list
endef

# call BuildPackage - OpenWrt buildroot signature
