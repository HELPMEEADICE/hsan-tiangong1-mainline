#!/usr/bin/env python3
"""Encode the stock HBMB 600 wireless EQM rows and idle IRQ masks."""

import argparse
import json


DP_WIRELESS_ROOT = 32
ROOT_EQM_INDEX = 1
ROOT_QUEUE_FIRST = 16
ALIAS_PORT_FIRST = 40
ALIAS_COUNT = 4
QUEUES_PER_ALIAS = 8
FIRST_QUEUE = 41
POOL_FIRST = 16
FULL = 0xffffffff
QUEUE_VALID = 0x40000
QUEUE_FIELDS = 0x5e03f


def wireless_profile(total_available=8128, threshold_coefficient=2):
    if not 768 <= total_available <= 0xffff:
        raise ValueError("EQM buffer total is outside the encoded range")
    if not 1 <= threshold_coefficient <= 0xffff:
        raise ValueError("invalid EQM threshold coefficient")
    rows = []

    def append(table, index, words, masks):
        rows.append({"table": table, "index": index, "words": words, "masks": masks})

    def one(table, index, value, mask):
        append(table, index, [value, 0, 0, 0, 0], [mask, 0, 0, 0, 0])

    # Stock initializes the no-queue root scheduler on DP profile 32.
    one(32, ROOT_EQM_INDEX, ROOT_QUEUE_FIRST, 0xff)
    for alias in range(ALIAS_COUNT):
        eqm_index = ROOT_QUEUE_FIRST + alias
        alias_queue = FIRST_QUEUE + QUEUES_PER_ALIAS * alias
        one(32, eqm_index, ROOT_QUEUE_FIRST, 0xff)
        one(34, 128 + eqm_index, QUEUE_VALID | 0x2000 | (alias << 14) | ROOT_EQM_INDEX,
            QUEUE_FIELDS)
        for queue in range(alias_queue, alias_queue + QUEUES_PER_ALIAS):
            append(35, queue, [0x70000, 0, 0, 0, 0], [FULL] * 5)
        for priority in range(QUEUES_PER_ALIAS):
            queue = alias_queue + priority
            pool = POOL_FIRST + priority
            quota = 1000
            threshold = quota
            if total_available >> 2 >= quota:
                threshold //= threshold_coefficient
            append(17, pool, [0x80000000, (16 << 20) | quota, threshold, 0, 0], [FULL] * 5)
            word, shift = divmod(queue % 16, 4)
            profile = [0] * 5
            profile[word] = (0x80 | pool) << (shift * 8)
            mask = [0] * 5
            mask[word] = 0xbf << (shift * 8)
            append(16, queue // 16, profile, mask)
            one(34, queue, QUEUE_VALID | (priority << 14) | eqm_index, QUEUE_FIELDS)

    return {
        "wireless_dp_root": DP_WIRELESS_ROOT,
        "alias_ports": list(range(ALIAS_PORT_FIRST, ALIAS_PORT_FIRST + ALIAS_COUNT)),
        "queue_range": [FIRST_QUEUE, FIRST_QUEUE + ALIAS_COUNT * QUEUES_PER_ALIAS - 1],
        "eqm_global_after_fam": [
            {"offset": 0x18, "value": 0x80000000 | (total_available - 768), "mask": 0x8000ffff},
            {"offset": 0x38, "value": total_available >> 2, "mask": 0xffff},
            {"offset": 0x40, "value": 0x8a880000, "mask": 0x8a880000},
        ],
        "shared_threshold_row": {
            "table": 19, "index": 0, "words": [FULL, 0xffff03e8, FULL, FULL, FULL],
        },
        "wireless_rows": rows,
        "idle_polling_irq_masks": [
            {"bank": "quark", "offset": 0x704, "value": 0},
            {"bank": "quark", "offset": 0x824, "value": 0},
            {"bank": "quark", "offset": 0x854, "value": 0},
            {"bank": "mqoe", "offset": 0x808, "value": 1},
        ],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--total-available", type=lambda value: int(value, 0), default=8128)
    parser.add_argument("--threshold-coefficient", type=lambda value: int(value, 0), default=2)
    args = parser.parse_args()
    try:
        print(json.dumps(wireless_profile(args.total_available, args.threshold_coefficient), indent=2))
    except ValueError as error:
        parser.error(str(error))
