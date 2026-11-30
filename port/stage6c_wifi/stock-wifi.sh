#!/bin/sh
set -eu

grep -qw 'rdinit=/bin/sh' /proc/cmdline
test "$(cat /sys/firmware/devicetree/base/fmc@102a0000/status)" = disabled
test "$(cat /proc/mtd)" = 'dev:    size   erasesize  name'
if grep -Eq '(^/dev/(mtd|ubi)| (ubifs|jffs2|squashfs) )' /proc/mounts; then
    echo 'Unexpected flash-backed mount' >&2
    exit 1
fi

transport='hi_kpie hi_kcfe_pub hi_kcfe_lrn hi_khslink hi_cryp hi_lsw_pub hi_lsw_dp
           hi_lsw_pfe hi_kfermion hi_lsw_xoe hi_lsw_woe hi_woe_wifi_tg hi_kwoe_dev wifi_plat'
mode=${1:-wifi}
case $mode in
base)
    modules='hi_crg ksecurec hi_basic hi_clk hi_kreset hi_sysctrl hi_acp hi_ksysenv'
    ;;
transport) modules=$transport ;;
host) modules=wifi_host ;;
wifi) modules="$transport wifi_host" ;;
*) exit 2 ;;
esac

for module in $modules; do
    if [ ! -d "/sys/module/$module" ]; then
        echo "insmod $module"
        if [ "$module" = wifi_host ] && [ "${2:-woe}" = cpu ]; then
            insmod "/lib/hisilicon/ko/$module.ko" g_close_np_flag=1
        else
            insmod "/lib/hisilicon/ko/$module.ko"
        fi
    fi
done
if [ "$mode" = base ]; then
    insmod /lib/modules/5.10.0/dw_wdt.ko
elif [ "$mode" = wifi ] || [ "$mode" = host ]; then
    /bin/sh /usr/bin/wifi_cal_init.sh
fi
