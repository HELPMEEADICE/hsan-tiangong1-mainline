obj-$(CONFIG_HSAN_TG1_WIFI) += hsan-tg1-wifi.o
hsan-tg1-wifi-y := boot.o woe-owner.o woe-station.o hsan-fermion-imem.o \
	hsan-fermion-prepare.o hsan-fermion-reloc.o hsan-fermion-start.o \
	hsan-woe-pool.o hsan-woe-ring.o hsan-woe-mqoe.o \
	hsan-woe-flush.o hsan-woe-cop-mailbox.o hsan-woe-pool-canary.o
ifeq ($(CONFIG_HSAN_TG1_WIFI)$(CONFIG_NF_FLOW_TABLE),yy)
hsan-tg1-wifi-y += hsan-ft.o hsan-flow-rule.o
endif
