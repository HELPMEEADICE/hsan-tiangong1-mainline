#!/bin/sh
set -u
export LC_ALL=C

nft=/bin/nft
offload=/bin/hsan-stage6k-offload.nft
software=/bin/hsan-stage6k-software.nft
cpu=/bin/hsan-stage6k-cpu.nft

"$nft" -V
software_status=0
"$nft" -c -f "$software" || software_status=$?
printf 'HSAN_NFT_SOFTWARE_CHECK=%s\n' "$software_status"

offload_status=0
offload_output=$("$nft" -c -f "$offload" 2>&1) || offload_status=$?
printf '%s\n' "$offload_output"
case "$offload_status:$offload_output" in
    0:*) offload_result=ACCEPTED ;;
    *'Operation not supported'*|*'Error: Could not process rule: Not supported'*) offload_result=EOPNOTSUPP ;;
    *) offload_result=ERROR ;;
esac
printf 'HSAN_NFT_OFFLOAD_CHECK=%s %s\n' "$offload_status" "$offload_result"

"$nft" -f "$cpu" || exit $?
"$nft" -f "$cpu" || exit $?
tables=$("$nft" list tables) || exit $?
if printf '%s\n' "$tables" | grep -Fxq 'table inet hsan_stage6k'; then
    printf 'HSAN_NFT_CPU_FALLBACK=trial-table-present\n'
    exit 1
fi
printf 'HSAN_NFT_CPU_FALLBACK=trial-table-absent\n'
