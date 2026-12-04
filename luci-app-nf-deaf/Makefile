include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI support for NF-Deaf kernel module
LUCI_DEPENDS:=+luci-base +kmod-nf-deaf +nftables-json
LUCI_PKGARCH:=all

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
