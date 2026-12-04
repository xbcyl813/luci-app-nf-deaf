include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-nf-deaf
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_ARCH:=all

LUCI_TITLE:=LuCI support for NF-Deaf TCP Experiment Probe
LUCI_DEPENDS:=+luci-base +kmod-nf-deaf +nftables +kmod-nft-nat
LUCI_PKGARCH:=all

define Package/$(PKG_NAME)/conffiles
/etc/config/nf_deaf
/etc/nf_deaf/payloads.list
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./root/etc/config/nf_deaf $(1)/etc/config/nf_deaf
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./root/etc/init.d/nf-deaf $(1)/etc/init.d/nf-deaf
	$(INSTALL_DIR) $(1)/etc/nf_deaf
	$(INSTALL_CONF) ./root/etc/nf_deaf/payloads.list $(1)/etc/nf_deaf/payloads.list
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) ./root/usr/libexec/nf_deaf_apply.sh $(1)/usr/libexec/nf_deaf_apply.sh
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/nf-deaf
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/nf-deaf/overview.js $(1)/www/luci-static/resources/view/nf-deaf/overview.js
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-nf-deaf.json $(1)/usr/share/luci/menu.d/luci-app-nf-deaf.json
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-nf-deaf.json $(1)/usr/share/rpcd/acl.d/luci-app-nf-deaf.json
endef

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
