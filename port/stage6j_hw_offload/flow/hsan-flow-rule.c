// SPDX-License-Identifier: GPL-2.0-only
#include <linux/etherdevice.h>
#include <linux/ip.h>
#include <linux/limits.h>
#include <linux/tcp.h>
#include <linux/tc_act/tc_csum.h>
#include <net/flow_offload.h>

#include "hsan-flow-rule.h"

static int hsan_flow_decode_match(const struct flow_rule *rule,
				  const struct net_device *ingress,
				  struct hsan_flow_ipv4_rule *decoded)
{
	const u64 required_keys = BIT_ULL(FLOW_DISSECTOR_KEY_META) |
		BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) |
		BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) |
		BIT_ULL(FLOW_DISSECTOR_KEY_IPV4_ADDRS) |
		BIT_ULL(FLOW_DISSECTOR_KEY_PORTS);
	const u64 tcp_key = BIT_ULL(FLOW_DISSECTOR_KEY_TCP);
	const u64 used_keys = rule->match.dissector->used_keys;
	struct flow_match_ipv4_addrs ipv4;
	struct flow_match_control control;
	struct flow_match_basic basic;
	struct flow_match_ports ports;
	struct flow_match_meta meta;
	struct flow_match_tcp tcp;
	__be16 tcp_mask;

	if (used_keys != required_keys && used_keys != (required_keys | tcp_key))
		return -EOPNOTSUPP;

	flow_rule_match_meta(rule, &meta);
	if (meta.mask->ingress_ifindex != -1 || meta.mask->ingress_iftype ||
	    meta.mask->l2_miss || meta.key->ingress_ifindex <= 0)
		return -EOPNOTSUPP;
	if (meta.key->ingress_ifindex != ingress->ifindex)
		return -ENOENT;

	flow_rule_match_control(rule, &control);
	flow_rule_match_basic(rule, &basic);
	flow_rule_match_ipv4_addrs(rule, &ipv4);
	flow_rule_match_ports(rule, &ports);
	if (control.key->addr_type != FLOW_DISSECTOR_KEY_IPV4_ADDRS ||
	    control.mask->addr_type != U16_MAX || control.mask->thoff ||
	    control.mask->flags || basic.key->n_proto != cpu_to_be16(ETH_P_IP) ||
	    basic.mask->n_proto != cpu_to_be16(U16_MAX) ||
	    basic.mask->ip_proto != U8_MAX ||
	    ipv4.mask->src != cpu_to_be32(U32_MAX) ||
	    ipv4.mask->dst != cpu_to_be32(U32_MAX) ||
	    ports.mask->src != cpu_to_be16(U16_MAX) ||
	    ports.mask->dst != cpu_to_be16(U16_MAX))
		return -EOPNOTSUPP;

	switch (basic.key->ip_proto) {
	case IPPROTO_TCP:
		if (!(used_keys & tcp_key))
			return -EOPNOTSUPP;
		flow_rule_match_tcp(rule, &tcp);
		tcp_mask = cpu_to_be16(be32_to_cpu(TCP_FLAG_FIN | TCP_FLAG_RST) >> 16);
		if (tcp.key->flags || tcp.mask->flags != tcp_mask)
			return -EOPNOTSUPP;
		break;
	case IPPROTO_UDP:
		if (used_keys & tcp_key)
			return -EOPNOTSUPP;
		break;
	default:
		return -EOPNOTSUPP;
	}

	decoded->ingress_ifindex = ingress->ifindex;
	decoded->protocol = basic.key->ip_proto;
	decoded->match.src_addr = ipv4.key->src;
	decoded->match.dst_addr = ipv4.key->dst;
	decoded->match.src_port = ports.key->src;
	decoded->match.dst_port = ports.key->dst;
	decoded->edit = decoded->match;
	return 0;
}

static bool hsan_flow_is_mangle(const struct flow_action_entry *action,
			       enum flow_action_mangle_base header,
			       u32 offset, u32 mask)
{
	return action->id == FLOW_ACTION_MANGLE && action->mangle.htype == header &&
	       action->mangle.offset == offset && action->mangle.mask == mask &&
	       !(action->mangle.val & mask);
}

static int hsan_flow_decode_mac(const struct flow_action_entry *actions,
			       struct hsan_flow_ipv4_rule *decoded)
{
	const enum flow_action_mangle_base eth = FLOW_ACT_MANGLE_HDR_TYPE_ETH;
	u16 word;

	if (!hsan_flow_is_mangle(&actions[0], eth, 4, 0x0000ffff) ||
	    !hsan_flow_is_mangle(&actions[1], eth, 8, 0) ||
	    !hsan_flow_is_mangle(&actions[2], eth, 0, 0) ||
	    !hsan_flow_is_mangle(&actions[3], eth, 4, 0xffff0000))
		return -EOPNOTSUPP;

	/* The Ethernet action stores the MAC fragments in native byte order. */
	word = actions[0].mangle.val >> 16;
	memcpy(decoded->src_mac, &word, sizeof(word));
	memcpy(decoded->src_mac + sizeof(word), &actions[1].mangle.val, sizeof(u32));
	memcpy(decoded->dst_mac, &actions[2].mangle.val, sizeof(u32));
	word = actions[3].mangle.val;
	memcpy(decoded->dst_mac + sizeof(u32), &word, sizeof(word));
	if (!is_valid_ether_addr(decoded->src_mac) ||
	    !is_valid_ether_addr(decoded->dst_mac))
		return -EOPNOTSUPP;

	return 0;
}

static int hsan_flow_decode_nat(const struct flow_action_entry *actions,
			       struct hsan_flow_ipv4_rule *decoded)
{
	const struct flow_action_entry *ip = &actions[0];
	const struct flow_action_entry *port = &actions[1];
	const struct flow_action_entry *csum = &actions[2];
	enum flow_action_mangle_base transport;
	u32 checksums = TCA_CSUM_UPDATE_FLAG_IPV4HDR;
	u32 port_mask;
	u32 ports;
	bool edit_source;

	if (decoded->protocol == IPPROTO_TCP) {
		transport = FLOW_ACT_MANGLE_HDR_TYPE_TCP;
		checksums |= TCA_CSUM_UPDATE_FLAG_TCP;
	} else {
		transport = FLOW_ACT_MANGLE_HDR_TYPE_UDP;
		checksums |= TCA_CSUM_UPDATE_FLAG_UDP;
	}

	if (hsan_flow_is_mangle(ip, FLOW_ACT_MANGLE_HDR_TYPE_IP4,
				   offsetof(struct iphdr, saddr), 0))
		edit_source = true;
	else if (hsan_flow_is_mangle(ip, FLOW_ACT_MANGLE_HDR_TYPE_IP4,
					   offsetof(struct iphdr, daddr), 0))
		edit_source = false;
	else
		return -EOPNOTSUPP;

	port_mask = ~(__force u32)cpu_to_be32(edit_source ? 0xffff0000 : 0x0000ffff);
	if (!hsan_flow_is_mangle(port, transport, 0, port_mask) ||
	    csum->id != FLOW_ACTION_CSUM || csum->csum_flags != checksums)
		return -EOPNOTSUPP;

	ports = be32_to_cpu((__force __be32)port->mangle.val);
	if (edit_source) {
		decoded->nat = HSAN_FLOW_EDIT_SOURCE;
		decoded->edit.src_addr = (__force __be32)ip->mangle.val;
		decoded->edit.src_port = cpu_to_be16(ports >> 16);
	} else {
		decoded->nat = HSAN_FLOW_EDIT_DESTINATION;
		decoded->edit.dst_addr = (__force __be32)ip->mangle.val;
		decoded->edit.dst_port = cpu_to_be16(ports);
	}

	return 0;
}

int hsan_flow_decode_ipv4(const struct flow_rule *rule,
			 const struct net_device *ingress,
			 struct hsan_flow_ipv4_rule *result)
{
	struct hsan_flow_ipv4_rule decoded = {};
	const struct flow_action_entry *redirect;
	unsigned int count = rule->action.num_entries;
	int err;

	/* Four MAC fragments, optionally one address/port/checksum, then redirect. */
	if (count != 5 && count != 8)
		return -EOPNOTSUPP;

	err = hsan_flow_decode_match(rule, ingress, &decoded);
	if (err)
		return err;
	err = hsan_flow_decode_mac(rule->action.entries, &decoded);
	if (err)
		return err;
	if (count == 8) {
		err = hsan_flow_decode_nat(&rule->action.entries[4], &decoded);
		if (err)
			return err;
	}

	redirect = &rule->action.entries[count - 1];
	if (redirect->id != FLOW_ACTION_REDIRECT || !redirect->dev ||
	    redirect->dev == ingress || redirect->dev->ifindex <= 0 ||
	    !net_eq(dev_net(ingress), dev_net(redirect->dev)))
		return -EOPNOTSUPP;

	decoded.egress_ifindex = redirect->dev->ifindex;
	*result = decoded;
	return 0;
}
