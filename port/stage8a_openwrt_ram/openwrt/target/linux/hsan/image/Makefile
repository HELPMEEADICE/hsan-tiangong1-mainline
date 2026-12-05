# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/image.mk

define Device/hsan_tiangong1
  DEVICE_VENDOR := HSAN
  DEVICE_MODEL := Tiangong1 HBMB
  DEVICE_VARIANT := 600
  DEVICE_DTS := hisilicon/hsan-tiangong1-hbmb-stage6m
  SUPPORTED_DEVICES := hsan,tiangong1-hbmb
  DEVICE_PACKAGES := wpad-openssl hostapd-utils wifi-scripts iw conntrack iperf3 ethtool
  KERNEL_LOADADDR := 0x85000000
  KERNEL_ENTRY := 0x85000000
  KERNEL_INITRAMFS := kernel-bin | uImage none
  KERNEL_INITRAMFS_SUFFIX := .uImage
  # The bench uses the byte-verified external DTB and a legacy uInitrd.
  # No persistent root filesystem images are defined for this profile.
  IMAGES :=
endef
TARGET_DEVICES += hsan_tiangong1

$(eval $(call BuildImage))
