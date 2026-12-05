/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _HSAN_FLOW_RULE_H
#define _HSAN_FLOW_RULE_H

#include <linux/if_ether.h>
#include <linux/types.h>

struct flow_rule;
struct net_device;

struct hsan_flow_ipv4_tuple {
	__be32 src_addr;
	__be32 dst_addr;
	__be16 src_port;
	__be16 dst_port;
};

enum hsan_flow_nat {
	HSAN_FLOW_ROUTE,
	HSAN_FLOW_EDIT_SOURCE,
	HSAN_FLOW_EDIT_DESTINATION,
};

struct hsan_flow_ipv4_rule {
	struct hsan_flow_ipv4_tuple match;
	struct hsan_flow_ipv4_tuple edit;
	int ingress_ifindex;
	int egress_ifindex;
	enum hsan_flow_nat nat;
	u8 src_mac[ETH_ALEN];
	u8 dst_mac[ETH_ALEN];
	u8 protocol;
};

/* Decode one nf_flow_table IPv4 route. The output holds no borrowed references. */
int hsan_flow_decode_ipv4(const struct flow_rule *rule,
			 const struct net_device *ingress,
			 struct hsan_flow_ipv4_rule *result);

#endif
