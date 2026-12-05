/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _HSAN_BOSA_H
#define _HSAN_BOSA_H

#include <linux/types.h>

struct device;

int hsan_bosa_guard(struct device *dev, bool verify_reload);

#endif
