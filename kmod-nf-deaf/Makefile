include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=kmod-nf-deaf
PKG_VERSION:=1.0.0
PKG_RELEASE:=1

include $(INCLUDE_DIR)/package.mk

define KernelPackage/nf-deaf
  SUBMENU:=Network Support
  TITLE:=Netfilter TCP packet injection and delay module
  DEPENDS:=+kmod-ipt-core +kmod-nf-conntrack +kmod-ipv6
  FILES:=$(PKG_BUILD_DIR)/nf_deaf.ko
  AUTOLOAD:=$(call AutoLoad,90,nf_deaf)
endef

define KernelPackage/nf-deaf/description
  Kernel module for Netfilter POST_ROUTING TCP packet forging and delay based on skb->mark.
endef

define Build/Compile
	$(KERNEL_MAKE) M="$(PKG_BUILD_DIR)" modules
endef

$(eval $(call KernelPackage,nf-deaf))
