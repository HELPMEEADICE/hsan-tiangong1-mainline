#!/bin/busybox-stage6e sh
set -eu

trace=/sys/kernel/tracing
case $1 in
    stock)
        # Both stock HCC submission entry points converge here. r1 is netbuf.
        target=wifi_plat:hcc_queue_add_msg
        frame='+280(%r1)'
        ;;
    stock-ete)
        # Stock wifi_plat 0x133c4: MOV r2,r6 before the TX DMA-map callback.
        target=wifi_plat:ete_s_tx_queue_handle+0x1d0
        frame='%r6'
        ;;
    mainline)
        target=tg1_submit
        frame='%r1'
        ;;
    stock-enqueue)
        fields=
        for offset in -20 -16 -12 -8 -4 0 4 8 12 16 20 24; do
            case $offset in -*) loc=$offset ;; *) loc=+$offset ;; esac
            fields="$fields b$((offset + 20))=$loc(+280(%r2)):x32"
        done
        printf '%s\n' "p:stage6e/msdu wifi_host:tg1_set_tx_msdu_info_ring dma=+0(%r1):x32 len=+4(%r1):u32$fields" \
            >>"$trace/kprobe_events"
        echo 1 >"$trace/events/stage6e/msdu/enable"
        exit ;;
    stop)
        echo 0 >"$trace/tracing_on"
        exit ;;
    *) exit 2 ;;
esac

if [ ! -f "$trace/kprobe_events" ]; then
    mount -t tracefs tracefs "$trace"
fi
echo 0 >"$trace/tracing_on"
echo global >"$trace/trace_clock"
echo 1024 >"$trace/buffer_size_kb"
: >"$trace/trace"

header="kind=+0($frame):x8 dst=+1($frame):x8 subtype=+2($frame):x8 vap=+3($frame):u8 len=+4($frame):u16 id=+6($frame):u16"
probe() {
    name=$1
    shift
    printf '%s\n' "p:stage6e/$name $target $*" >>"$trace/kprobe_events"
}

probe hcc "$header"
probe hcc_first "$header w0=+12($frame):x32"
echo 'len >= 16' >"$trace/events/stage6e/hcc_first/filter"
probe hcc_cfg "$header wid=+20($frame):u16 size=+22($frame):u16"
echo 'id == 3 && len >= 24' >"$trace/events/stage6e/hcc_cfg/filter"

# Exclude key material and records too short for these fields.
fields=
for offset in 16 20 24 28 32 36 40; do
    fields="$fields w$offset=+$offset($frame):x32"
done
probe hcc_body "$header wid=+20($frame):u16$fields"
echo 'len >= 44 && (id != 3 || wid != 120)' >"$trace/events/stage6e/hcc_body/filter"
probe hcc_peer "$header ctx=+224($frame):x32 ctx2=+228($frame):x32 link=+240($frame):x32"
echo 'len >= 244 && (id == 9 || id == 12)' >"$trace/events/stage6e/hcc_peer/filter"
probe hcc_key "$header wid=+20($frame):u16 index=+24($frame):x8 pair=+25($frame):u8 keylen=+80($frame):u32 cipher=+88($frame):x32"
echo 'id == 3 && wid == 120 && len >= 92' >"$trace/events/stage6e/hcc_key/filter"

if [ "$1" = mainline ]; then
    printf '%s\n' 'p:stage6e/mailbox tg1_mailbox_send mask=%r1:x32' >>"$trace/kprobe_events"
fi
echo 1 >"$trace/events/stage6e/enable"
echo 1 >"$trace/tracing_on"
