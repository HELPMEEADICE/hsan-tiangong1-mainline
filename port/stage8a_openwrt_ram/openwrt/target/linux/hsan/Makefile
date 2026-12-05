# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

ARCH:=arm
BOARD:=hsan
BOARDNAME:=HiSilicon HSAN
CPU_TYPE:=cortex-a9
DEVICE_TYPE:=basic
FEATURES:=gpio separate_ramdisk
KERNEL_PATCHVER:=6.18
KERNELNAME:=zImage

include $(INCLUDE_DIR)/target.mk

DEFAULT_PACKAGES:=$(filter-out fstools procd-ujail,$(DEFAULT_PACKAGES))
DEFAULT_PACKAGES += dnsmasq firewall4 kmod-nft-offload nftables

define Target/Description
  Embedded ARMv7 platform for the HSAN Tiangong1 HBMB (board 600).
  This target is for RAM boot and board qualification.
endef

$(eval $(call BuildTarget))
