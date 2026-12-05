# SPDX-License-Identifier: GPL-2.0-only

define Package/base-files/install-target
	sed -i '\|/sbin/mount_root|d;\|/proc/jffs2_bbc|d;\|/sys/fs/pstore|d' $(1)/etc/init.d/boot
	rm -f $(1)/sbin/sysupgrade $(1)/lib/preinit/80_mount_root
	rm -rf $(1)/lib/upgrade
	chmod 0755 $(1)/etc/init.d/done $(1)/etc/init.d/hsan-wifi
endef
