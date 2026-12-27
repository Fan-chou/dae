// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>

//go:build exclude

// Keep BPF tests close to production code size by default.
// Enable verbose debug output only when explicitly requested via CFLAGS:
//   -D__BPF_TEST_ENABLE_DEBUG
#ifdef __BPF_TEST_ENABLE_DEBUG
#define __DEBUG
#define __DEBUG_ROUTING
#define __PRINT_ROUTING_RESULT
#endif
#define __BPF_TEST_DISABLE_LPM_CACHE  // Disable LPM cache in test mode

#include "../tproxy.c"
#include "./bpf_test.h"

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(key_size, sizeof(__u32));
	__uint(max_entries, 1);
	__array(values, int());
} entry_call_map SEC(".maps") = {
	.values = {
		[0] = &tproxy_wan_egress_l2,
	},
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct domain_routing);
	__uint(max_entries, 1);
} test_domain_routing_scratch_map SEC(".maps");

struct test_routing_cache_ctx {
	struct tuples_key key;
	struct routing_result result;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct test_routing_cache_ctx);
	__uint(max_entries, 1);
} test_routing_cache_ctx_map SEC(".maps");

// Scratch storage for writing conn_state_map entries without placing a
// ~56-byte struct on the BPF stack, which would push multi-call setup
// programs such as testsetup_wan_tcp_cached_outbound_survives_connectivity_change
// past the 512-byte verifier limit on older (5.x) kernels.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct conn_state);
	__uint(max_entries, 1);
} test_conn_state_scratch_map SEC(".maps");

static __always_inline int
setup_cached_routing_result_for_proto(__u32 saddr, __u32 daddr,
				      __u16 sport, __u16 dport,
				      __u8 l4proto, __u8 outbound,
				      __u32 mark)
{
	struct test_routing_cache_ctx *ctx =
		bpf_map_lookup_elem(&test_routing_cache_ctx_map, &zero_key);

	if (!ctx)
		return TC_ACT_SHOT;

	__builtin_memset(ctx, 0, sizeof(*ctx));
	ctx->key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	ctx->key.sip.u6_addr32[3] = bpf_htonl(saddr);
	ctx->key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	ctx->key.dip.u6_addr32[3] = bpf_htonl(daddr);
	ctx->key.sport = bpf_htons(sport);
	ctx->key.dport = bpf_htons(dport);
	ctx->key.l4proto = l4proto;
	ctx->result.outbound = outbound;
	ctx->result.mark = mark;

	// Scheme3: Store routing result in conn_state_map instead of routing_tuples_map.
	// Use a percpu scratch map value instead of a stack-local struct, otherwise
	// deep call chains (setup -> do_tproxy_wan_egress -> ...) blow past the
	// 512-byte stack limit on 5.x kernels.
	struct conn_state *conn_state =
		bpf_map_lookup_elem(&test_conn_state_scratch_map, &zero_key);

	if (!conn_state)
		return TC_ACT_SHOT;
	__builtin_memset(conn_state, 0, sizeof(*conn_state));

	conn_state->is_wan_ingress_direction = false;
	conn_state->state = TCP_STATE_ACTIVE;
	conn_state->last_seen_ns = bpf_ktime_get_ns();
	conn_state->meta.data.has_routing = 1;
	conn_state->meta.data.outbound = outbound;
	conn_state->meta.data.mark = mark;
	conn_state->meta.data.must = 0;

	return bpf_map_update_elem(&conn_state_map, &ctx->key, conn_state, BPF_ANY);
}

static __always_inline int
setup_cached_routing_result(__u32 saddr, __u32 daddr,
			    __u16 sport, __u16 dport,
			    __u8 outbound, __u32 mark)
{
	return setup_cached_routing_result_for_proto(saddr, daddr, sport, dport,
					     IPPROTO_TCP, outbound, mark);
}

/* Match cidrToBpfLpmKey: IPv4 prefixlen = 96 + v4 bits, ::ffff:network. */
static __always_inline int
program_fakeip_inet4(__u32 network, __u32 v4_bits)
{
	struct lpm_key key = {};
	__u32 one = 1;

	key.prefixlen = 96 + v4_bits;
	key.data[2] = bpf_htonl(0x0000ffff);
	key.data[3] = bpf_htonl(network);
	return bpf_map_update_elem(&fakeip_lpm_map, &key, &one, BPF_ANY);
}

static __always_inline int
set_test_outbound_connectivity(__u8 outbound, __u8 l4proto, __u32 alive)
{
	__u32 domain_idx = l4proto == IPPROTO_UDP ? 2 : 0;
	__u32 key = ((__u32)outbound * 6) + (domain_idx * 2);

	return bpf_map_update_elem(&outbound_connectivity_map, &key, &alive,
				   BPF_ANY);
}

static __always_inline int
set_routing_epoch_port_rule(__u32 slot, __u16 port, __u8 outbound)
{
	struct match_set match_set = {};
	struct port_range port_range = {port, port};
	__u32 routing_key = slot * MAX_MATCH_SET_LEN;
	__u32 rules_len = 1;

	if (slot >= ROUTING_EPOCH_SLOT_NUM)
		return TC_ACT_SHOT;

	match_set.port_range = port_range;
	match_set.type = MatchType_Port;
	match_set.outbound = outbound;

	if (bpf_map_update_elem(&routing_map, &routing_key, &match_set, BPF_ANY))
		return TC_ACT_SHOT;
	if (bpf_map_update_elem(&routing_meta_map, &slot, &rules_len, BPF_ANY))
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

static __always_inline int
setup_routing_epoch_lan_ingress(struct __sk_buff *skb, __u32 active_slot)
{
	__u32 slot_zero = 0;
	int ret;

	if (set_routing_epoch_port_rule(0, 443, OUTBOUND_USER_DEFINED_MIN))
		return TC_ACT_SHOT;
	if (set_routing_epoch_port_rule(1, 443,
					OUTBOUND_USER_DEFINED_MIN + 1))
		return TC_ACT_SHOT;
	if (bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
				&active_slot, BPF_ANY))
		return TC_ACT_SHOT;

	ret = do_tproxy_lan_ingress(skb, ETH_HLEN);
	if (bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
				&slot_zero, BPF_ANY))
		return TC_ACT_SHOT;
	return ret;
}

static __always_inline int
set_routing_epoch_domain_rule(__u32 slot, __u8 outbound, __u32 bitmap,
			      __u8 ambiguous, __u8 must)
{
	struct match_set domain_rule = {};
	struct match_set fallback_rule = {};
	struct routing_epoch_ip ip_key = {};
	struct domain_routing *projection;
	__u32 scratch_key = 0;
	__u32 domain_key = slot * MAX_MATCH_SET_LEN;
	__u32 fallback_key = domain_key + 1;
	__u32 rules_len = 2;

	if (slot >= ROUTING_EPOCH_SLOT_NUM)
		return TC_ACT_SHOT;

	domain_rule.type = MatchType_DomainSet;
	domain_rule.outbound = outbound;
	domain_rule.must = must;
	if (bpf_map_update_elem(&routing_map, &domain_key, &domain_rule,
				BPF_ANY))
		return TC_ACT_SHOT;

	fallback_rule.type = MatchType_Fallback;
	fallback_rule.outbound = OUTBOUND_USER_DEFINED_MIN + 2;
	if (bpf_map_update_elem(&routing_map, &fallback_key, &fallback_rule,
				BPF_ANY))
		return TC_ACT_SHOT;
	if (bpf_map_update_elem(&routing_meta_map, &slot, &rules_len,
				BPF_ANY))
		return TC_ACT_SHOT;

	// The packet generator below targets 198.51.100.20.
	ip_key.slot = slot;
	ip_key.addr[2] = bpf_htonl(0xffff);
	ip_key.addr[3] = bpf_htonl(0xc6336414);
	projection = bpf_map_lookup_elem(&test_domain_routing_scratch_map,
					 &scratch_key);
	if (!projection)
		return TC_ACT_SHOT;
	__builtin_memset(projection, 0, sizeof(*projection));
	projection->bitmap[0] = bitmap;
	projection->ambiguous = ambiguous;
	return bpf_map_update_elem(&domain_routing_map, &ip_key, projection,
				   BPF_ANY);
}

static __always_inline int
setup_routing_epoch_domain_lan_ingress(struct __sk_buff *skb,
				       __u32 active_slot)
{
	__u32 zero_key = 0;
	int ret;

	// Only slot zero projects this destination into the domain rule.
	if (set_routing_epoch_domain_rule(0, OUTBOUND_USER_DEFINED_MIN, 1, 0, 0))
		return TC_ACT_SHOT;
	if (set_routing_epoch_domain_rule(1, OUTBOUND_USER_DEFINED_MIN + 1, 0, 0, 0))
		return TC_ACT_SHOT;
	if (bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
				&active_slot, BPF_ANY))
		return TC_ACT_SHOT;

	ret = do_tproxy_lan_ingress(skb, ETH_HLEN);
	zero_key = 0;
	if (bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
				&zero_key, BPF_ANY))
		return TC_ACT_SHOT;
	return ret;
}

static __always_inline int
setup_domain_ambiguous_lan_ingress(struct __sk_buff *skb, __u8 outbound,
				   __u8 must)
{
	__u32 zero_key = 0;
	__u32 active_slot = 0;
	int ret;

	if (set_routing_epoch_domain_rule(0, outbound, 1, 1, must))
		return TC_ACT_SHOT;
	if (bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
				&active_slot, BPF_ANY))
		return TC_ACT_SHOT;

	ret = do_tproxy_lan_ingress(skb, ETH_HLEN);
	zero_key = 0;
	if (bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
				&zero_key, BPF_ANY))
		return TC_ACT_SHOT;
	return ret;
}

// Dest 198.51.100.20 as used by the domain-routing packet generators.
static __always_inline int
put_dest_domain_projection(__u32 slot, __u32 bitmap, __u8 ambiguous)
{
	struct routing_epoch_ip ip_key = {};
	struct domain_routing *projection;
	__u32 scratch_key = 0;

	if (slot >= ROUTING_EPOCH_SLOT_NUM)
		return TC_ACT_SHOT;
	ip_key.slot = slot;
	ip_key.addr[2] = bpf_htonl(0xffff);
	ip_key.addr[3] = bpf_htonl(0xc6336414);
	projection = bpf_map_lookup_elem(&test_domain_routing_scratch_map,
					 &scratch_key);
	if (!projection)
		return TC_ACT_SHOT;
	__builtin_memset(projection, 0, sizeof(*projection));
	projection->bitmap[0] = bitmap;
	projection->ambiguous = ambiguous;
	return bpf_map_update_elem(&domain_routing_map, &ip_key, projection,
				   BPF_ANY);
}

static __always_inline int put_sip_222_lpm(void)
{
	struct lpm_key lpm_key = {
		.prefixlen = 128,
	};
	__u32 lpm_value = bpf_ntohl(0x01000000);

	// 192.168.124.222/32 as IPv4-mapped, same layout as source_ipset_match.
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0xc0a87cde);
	if (bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value,
				BPF_ANY))
		return TC_ACT_SHOT;
	return 0;
}

static __always_inline int
run_lan_ingress_epoch_zero(struct __sk_buff *skb)
{
	__u32 zero = 0;
	__u32 active_slot = 0;
	int ret;

	if (bpf_map_update_elem(&active_routing_epoch_map, &zero, &active_slot,
				BPF_ANY))
		return TC_ACT_SHOT;
	ret = do_tproxy_lan_ingress(skb, ETH_HLEN);
	if (bpf_map_update_elem(&active_routing_epoch_map, &zero, &zero,
				BPF_ANY))
		return TC_ACT_SHOT;
	return ret;
}

static __always_inline int
check_routing_epoch_lan_ingress(struct __sk_buff *skb,
				__u32 expected_status_code,
				__u32 saddr, __u32 daddr,
				__u16 sport, __u16 dport,
				__u8 expected_outbound,
				__u8 expected_epoch_slot)
{
	struct tuples_key key = {};
	struct conn_state *conn_state;
	struct routing_handoff_entry *handoff;

	if (check_tcp_conn_state_ipv4_tcp(skb, expected_status_code,
					  saddr, daddr, sport, dport,
					  expected_outbound, 0, true))
		return TC_ACT_SHOT;

	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(saddr);
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(daddr);
	key.sport = bpf_htons(sport);
	key.dport = bpf_htons(dport);
	key.l4proto = IPPROTO_TCP;

	conn_state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!conn_state || conn_state->routing_epoch_slot != expected_epoch_slot ||
	    conn_state->datapath_generation != PARAM.datapath_generation) {
		bpf_printk("conn_state routing epoch slot mismatch\n");
		return TC_ACT_SHOT;
	}

	handoff = bpf_map_lookup_elem(&routing_handoff_map, &key);
	if (!handoff || handoff->result.outbound != expected_outbound ||
	    handoff->result.routing_epoch_slot != expected_epoch_slot ||
	    handoff->result.datapath_generation != PARAM.datapath_generation) {
		bpf_printk("routing handoff epoch attribution mismatch\n");
		return TC_ACT_SHOT;
	}

	return TC_ACT_OK;
}

SEC("tc/pktgen/dport_match")
int testpktgen_dport_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/dport_match")
int testsetup_dport_match(struct __sk_buff *skb)
{
	/* dport(80) -> proxy */
	struct match_set ms = {};
	struct port_range pr = {80, 80};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dport_match")
int testcheck_dport_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/dport_mismatch")
int testpktgen_dport_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/dport_mismatch")
int testsetup_dport_mismatch(struct __sk_buff *skb)
{
	/* dport(80) -> proxy */
	struct match_set ms = {};
	struct port_range pr = {80, 80};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dport_mismatch")
int testcheck_dport_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      DAE_TC_CONTINUE,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/ipset_match")
int testpktgen_ipset_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(100,64,0,2), 19233, 80);
}

SEC("tc/setup/ipset_match")
int testsetup_ipset_match(struct __sk_buff *skb)
{
	/* dip(100.64.0.0/16) -> direct */
	struct match_set ms = {};

	ms.not = false;
	ms.type = MatchType_IpSet;
	ms.outbound = 0;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	struct lpm_key lpm_key = {
		.prefixlen = 112, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0x64400000); // 100.64.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);

	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: proxy */
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipset_match")
int testcheck_ipset_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      DAE_TC_CONTINUE,
				      IPV4(192,168,0,1), IPV4(100,64,0,2),
				      19233, 80);
}

SEC("tc/pktgen/ipset_mismatch")
int testpktgen_ipset_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(100,65,0,2), 19233, 80);
}

SEC("tc/setup/ipset_mismatch")
int testsetup_ipset_mismatch(struct __sk_buff *skb)
{
	// dip(100.64.0.0/16) -> direct
	struct match_set ms = {};

	ms.not = false;
	ms.type = MatchType_IpSet;
	ms.outbound = 0;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	struct lpm_key lpm_key = {
		.prefixlen = 112, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0x64400000); // 100.64.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);

	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: proxy */
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipset_mismatch")
int testcheck_ipset_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(100,65,0,2),
				      19233, 80);
}

SEC("tc/pktgen/source_ipset_match")
int testpktgen_source_ipset_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,50,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/source_ipset_match")
int testsetup_source_ipset_match(struct __sk_buff *skb)
{
	/* sip(192.168.50.0/24) -> direct */
	struct match_set ms = {};

	ms.not = false;
	ms.type = MatchType_SourceIpSet;
	ms.outbound = 0;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	struct lpm_key lpm_key = {
		.prefixlen = 120,
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0xc0a83200); // 192.168.50.0
	__u32 lpm_value = bpf_ntohl(0x01000000);

	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: proxy */
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/source_ipset_match")
int testcheck_source_ipset_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      DAE_TC_CONTINUE,
				      IPV4(192,168,50,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/source_ipset_mismatch")
int testpktgen_source_ipset_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,51,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/source_ipset_mismatch")
int testsetup_source_ipset_mismatch(struct __sk_buff *skb)
{
	/* sip(192.168.50.0/24) -> direct */
	struct match_set ms = {};

	ms.not = false;
	ms.type = MatchType_SourceIpSet;
	ms.outbound = 0;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	struct lpm_key lpm_key = {
		.prefixlen = 120,
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0xc0a83200); // 192.168.50.0
	__u32 lpm_value = bpf_ntohl(0x01000000);

	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: proxy */
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/source_ipset_mismatch")
int testcheck_source_ipset_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,51,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/sport_match")
int testpktgen_sport_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/sport_match")
int testsetup_sport_match(struct __sk_buff *skb)
{
	/* sport(19000-20000) -> proxy */
	struct match_set ms = {};
	struct port_range pr = {19000, 20000};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_SourcePort;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/sport_match")
int testcheck_sport_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/sport_mismatch")
int testpktgen_sport_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/sport_mismatch")
int testsetup_sport_mismatch(struct __sk_buff *skb)
{
	/* sport(19230-19232) -> proxy */
	struct match_set ms = {};
	struct port_range pr = {19230, 19232};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_SourcePort;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/sport_mismatch")
int testcheck_sport_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      DAE_TC_CONTINUE,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/tcp_non_syn_mark_restore")
int testpktgen_tcp_non_syn_mark_restore(struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,0,1), IPV4(1,1,1,1),
				       19233, 80,
				       false, true, true);
}

SEC("tc/setup/tcp_non_syn_mark_restore")
int testsetup_tcp_non_syn_mark_restore(struct __sk_buff *skb)
{
	int ret = setup_cached_routing_result(IPV4(192,168,0,1), IPV4(1,1,1,1),
					      19233, 80, 0, TPROXY_MARK);

	if (ret)
		return TC_ACT_SHOT;

	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/tcp_non_syn_mark_restore")
int testcheck_tcp_non_syn_mark_restore(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, TPROXY_MARK);
}

SEC("tc/pktgen/tcp_non_syn_cached_proxy_redirect")
int testpktgen_tcp_non_syn_cached_proxy_redirect(struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,0,1), IPV4(8,8,8,8),
				       23456, 443,
				       false, true, false);
}

SEC("tc/setup/tcp_non_syn_cached_proxy_redirect")
int testsetup_tcp_non_syn_cached_proxy_redirect(struct __sk_buff *skb)
{
	int ret = setup_cached_routing_result(IPV4(192,168,0,1), IPV4(8,8,8,8),
					      23456, 443,
					      OUTBOUND_USER_DEFINED_MIN,
					      TPROXY_MARK);

	if (ret)
		return TC_ACT_SHOT;

	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/tcp_non_syn_cached_proxy_redirect")
int testcheck_tcp_non_syn_cached_proxy_redirect(struct __sk_buff *skb)
{
	return check_redirect_non_syn_tcp(skb);
}

SEC("tc/pktgen/tcp_non_syn_stateless_passthrough")
int testpktgen_tcp_non_syn_stateless_passthrough(struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,0,1), IPV4(8,8,4,4),
				       23456, 443,
				       false, true, true);
}

SEC("tc/setup/tcp_non_syn_stateless_passthrough")
int testsetup_tcp_non_syn_stateless_passthrough(struct __sk_buff *skb)
{
	struct match_set ms = {};
	struct port_range pr = {443, 443};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	set_routing_fallback(OUTBOUND_DIRECT, true);

	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/tcp_non_syn_stateless_passthrough")
int testcheck_tcp_non_syn_stateless_passthrough(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, 0);
}

SEC("tc/pktgen/wan_egress_tcp_non_syn_cached_proxy_redirect")
int testpktgen_wan_egress_tcp_non_syn_cached_proxy_redirect(struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,10,1), IPV4(9,9,9,9),
				       34567, 443,
				       false, true, false);
}

SEC("tc/setup/wan_egress_tcp_non_syn_cached_proxy_redirect")
int testsetup_wan_egress_tcp_non_syn_cached_proxy_redirect(struct __sk_buff *skb)
{
	int ret = setup_cached_routing_result(IPV4(192,168,10,1), IPV4(9,9,9,9),
					      34567, 443,
					      OUTBOUND_USER_DEFINED_MIN,
					      TPROXY_MARK);

	if (ret)
		return TC_ACT_SHOT;

	return do_tproxy_wan_egress(skb, 14);
}

SEC("tc/check/wan_egress_tcp_non_syn_cached_proxy_redirect")
int testcheck_wan_egress_tcp_non_syn_cached_proxy_redirect(struct __sk_buff *skb)
{
	return check_redirect_non_syn_tcp(skb);
}

SEC("tc/pktgen/wan_egress_tcp_non_syn_stateless_passthrough")
int testpktgen_wan_egress_tcp_non_syn_stateless_passthrough(struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,10,2), IPV4(9,9,9,10),
				       34568, 443,
				       false, true, true);
}

SEC("tc/setup/wan_egress_tcp_non_syn_stateless_passthrough")
int testsetup_wan_egress_tcp_non_syn_stateless_passthrough(struct __sk_buff *skb)
{
	struct match_set ms = {};
	struct port_range pr = {443, 443};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	set_routing_fallback(OUTBOUND_DIRECT, true);

	return do_tproxy_wan_egress(skb, 14);
}

SEC("tc/check/wan_egress_tcp_non_syn_stateless_passthrough")
int testcheck_wan_egress_tcp_non_syn_stateless_passthrough(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, 0);
}

SEC("tc/pktgen/wan_egress_tcp_syn_redirect_track")
int testpktgen_wan_egress_tcp_syn_redirect_track(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,10,3), IPV4(9,9,9,11),
			    34569, 443);
}

SEC("tc/setup/wan_egress_tcp_syn_redirect_track")
int testsetup_wan_egress_tcp_syn_redirect_track(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/wan_egress_tcp_syn_redirect_track")
int testcheck_wan_egress_tcp_syn_redirect_track(struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto_and_track_ipv4(skb,
								   IPPROTO_TCP,
								   1);
}

SEC("tc/pktgen/wan_egress_udp_redirect_track")
int testpktgen_wan_egress_udp_redirect_track(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb,
					   IPV4(192,168,10,3), IPV4(9,9,9,11),
					   34569, 443, 0);
}

SEC("tc/setup/wan_egress_udp_redirect_track")
int testsetup_wan_egress_udp_redirect_track(struct __sk_buff *skb)
{
	struct match_set fallback_rule = {};
	__u32 rules_len = 1;

	fallback_rule.type = MatchType_Fallback;
	fallback_rule.outbound = OUTBOUND_USER_DEFINED_MIN;
	if (bpf_map_update_elem(&routing_map, &zero_key, &fallback_rule,
				BPF_ANY))
		return TC_ACT_SHOT;
	if (bpf_map_update_elem(&routing_meta_map, &zero_key, &rules_len,
				BPF_ANY))
		return TC_ACT_SHOT;
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/wan_egress_udp_redirect_track")
int testcheck_wan_egress_udp_redirect_track(struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto_and_track_ipv4(skb,
								   IPPROTO_UDP,
								   1);
}

SEC("tc/pktgen/tcp_active_idle_state_retained")
int testpktgen_tcp_active_idle_state_retained(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,20,1), IPV4(10,20,0,1),
			    41000, 443);
}

SEC("tc/setup/tcp_active_idle_state_retained")
int testsetup_tcp_active_idle_state_retained(struct __sk_buff *skb)
{
	struct conn_state state = {};
	(void)skb;

	state.state = TCP_STATE_ACTIVE;
	state.last_seen_ns = 1;
	state.seen_non_syn = 0;
	state.datapath_generation = PARAM.datapath_generation;
	if (tcp_conn_state_expired(
		    &state, state.last_seen_ns + TCP_CONN_STATE_SYN_TIMEOUT_NS))
		return TC_ACT_SHOT;
	if (!tcp_conn_state_expired(
		    &state,
		    state.last_seen_ns + TCP_CONN_STATE_SYN_TIMEOUT_NS + 1))
		return TC_ACT_SHOT;

	/* Old generation with seen_non_syn=0 is treated as established. */
	state.datapath_generation = PARAM.datapath_generation + 1;
	if (tcp_conn_state_expired(
		    &state,
		    state.last_seen_ns + TCP_CONN_STATE_SYN_TIMEOUT_NS + 1))
		return TC_ACT_SHOT;
	state.datapath_generation = PARAM.datapath_generation;

	/* Established ACTIVE is expired only in userspace (pinned sessions). */
	state.seen_non_syn = 1;
	if (tcp_conn_state_expired(&state, 120000000002ULL))
		return TC_ACT_SHOT;
	if (tcp_conn_state_expired(
		    &state,
		    state.last_seen_ns + TCP_CONN_STATE_SYN_TIMEOUT_NS + 1))
		return TC_ACT_SHOT;

	state.state = TCP_STATE_CLOSING;
	if (tcp_conn_state_expired(
		    &state, state.last_seen_ns + TCP_CONN_STATE_CLOSING_TIMEOUT_NS))
		return TC_ACT_SHOT;
	if (!tcp_conn_state_expired(
		    &state,
		    state.last_seen_ns + TCP_CONN_STATE_CLOSING_TIMEOUT_NS + 1))
		return TC_ACT_SHOT;

	return TC_ACT_OK;
}

SEC("tc/check/tcp_active_idle_state_retained")
int testcheck_tcp_active_idle_state_retained(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, TC_ACT_OK, 0);
}

SEC("tc/pktgen/tcp_pure_syn_replaces_stale_state")
int testpktgen_tcp_pure_syn_replaces_stale_state(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,20,2), IPV4(10,20,0,2),
			    41001, 443);
}

SEC("tc/setup/tcp_pure_syn_replaces_stale_state")
int testsetup_tcp_pure_syn_replaces_stale_state(struct __sk_buff *skb)
{
	struct tuples_key key = {};
	struct conn_state stale_state = {};
	struct tcphdr tcph = {};
	struct conn_state *new_state;
	(void)skb;

	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,20,2));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(10,20,0,2));
	key.sport = bpf_htons(41001);
	key.dport = bpf_htons(443);
	key.l4proto = IPPROTO_TCP;
	stale_state.state = TCP_STATE_ACTIVE;
	stale_state.last_seen_ns = 1;
	stale_state.meta.data.has_routing = 1;
	stale_state.meta.data.outbound = OUTBOUND_USER_DEFINED_MIN;
	if (bpf_map_update_elem(&conn_state_map, &key, &stale_state, BPF_ANY))
		return TC_ACT_SHOT;

	tcph.syn = 1;
	new_state = mark_tcp_seen(&key, &tcph, false,
				  NULL, NULL, NULL, NULL,
				  0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN);
	if (!new_state || new_state->meta.data.has_routing ||
	    new_state->state != TCP_STATE_ACTIVE || new_state->seen_non_syn)
		return TC_ACT_SHOT;

	tcph.syn = 0;
	tcph.ack = 1;
	new_state = mark_tcp_seen(&key, &tcph, false,
				  NULL, NULL, NULL, NULL,
				  0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN);
	if (!new_state || !new_state->seen_non_syn ||
	    new_state->state != TCP_STATE_ACTIVE)
		return TC_ACT_SHOT;

	return TC_ACT_OK;
}

SEC("tc/check/tcp_pure_syn_replaces_stale_state")
int testcheck_tcp_pure_syn_replaces_stale_state(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, TC_ACT_OK, 0);
}

SEC("tc/pktgen/lan_tcp_cached_outbound_survives_connectivity_change")
int testpktgen_lan_tcp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,20,3), IPV4(10,20,0,3),
				       41002, 443,
				       false, true, false);
}

SEC("tc/setup/lan_tcp_cached_outbound_survives_connectivity_change")
int testsetup_lan_tcp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	int ret;

	ret = setup_cached_routing_result(IPV4(192,168,20,3),
					  IPV4(10,20,0,3), 41002, 443,
					  outbound, TPROXY_MARK);
	if (ret || set_test_outbound_connectivity(outbound, IPPROTO_TCP, 0))
		return TC_ACT_SHOT;

	ret = do_tproxy_lan_ingress(skb, ETH_HLEN);
	if (set_test_outbound_connectivity(outbound, IPPROTO_TCP, 1))
		return TC_ACT_SHOT;
	return ret;
}

SEC("tc/check/lan_tcp_cached_outbound_survives_connectivity_change")
int testcheck_lan_tcp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return check_redirect_non_syn_tcp(skb);
}

SEC("tc/pktgen/wan_tcp_cached_outbound_survives_connectivity_change")
int testpktgen_wan_tcp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,20,4), IPV4(10,20,0,4),
				       41003, 443,
				       false, true, false);
}

SEC("tc/setup/wan_tcp_cached_outbound_survives_connectivity_change")
int testsetup_wan_tcp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	int ret;

	ret = setup_cached_routing_result(IPV4(192,168,20,4),
					  IPV4(10,20,0,4), 41003, 443,
					  outbound, TPROXY_MARK);
	if (ret || set_test_outbound_connectivity(outbound, IPPROTO_TCP, 0))
		return TC_ACT_SHOT;

	ret = do_tproxy_wan_egress(skb, ETH_HLEN);
	if (set_test_outbound_connectivity(outbound, IPPROTO_TCP, 1))
		return TC_ACT_SHOT;
	return ret;
}

SEC("tc/check/wan_tcp_cached_outbound_survives_connectivity_change")
int testcheck_wan_tcp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return check_redirect_non_syn_tcp(skb);
}

SEC("tc/pktgen/lan_udp_cached_outbound_survives_connectivity_change")
int testpktgen_lan_udp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,20,5), IPV4(10,20,0,5), 41004, 8443, 0);
}

SEC("tc/setup/lan_udp_cached_outbound_survives_connectivity_change")
int testsetup_lan_udp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	int ret;

	ret = setup_cached_routing_result_for_proto(
		IPV4(192,168,20,5), IPV4(10,20,0,5), 41004, 8443,
		IPPROTO_UDP, outbound, TPROXY_MARK);
	if (ret || set_test_outbound_connectivity(outbound, IPPROTO_UDP, 0))
		return TC_ACT_SHOT;

	ret = do_tproxy_lan_ingress(skb, ETH_HLEN);
	if (set_test_outbound_connectivity(outbound, IPPROTO_UDP, 1))
		return TC_ACT_SHOT;
	return ret;
}

SEC("tc/check/lan_udp_cached_outbound_survives_connectivity_change")
int testcheck_lan_udp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto(skb, IPPROTO_UDP);
}

SEC("tc/pktgen/wan_udp_cached_outbound_survives_connectivity_change")
int testpktgen_wan_udp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,20,6), IPV4(10,20,0,6), 41005, 8443, 0);
}

SEC("tc/setup/wan_udp_cached_outbound_survives_connectivity_change")
int testsetup_wan_udp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	int ret;

	ret = setup_cached_routing_result_for_proto(
		IPV4(192,168,20,6), IPV4(10,20,0,6), 41005, 8443,
		IPPROTO_UDP, outbound, TPROXY_MARK);
	if (ret || set_test_outbound_connectivity(outbound, IPPROTO_UDP, 0))
		return TC_ACT_SHOT;

	ret = do_tproxy_wan_egress(skb, ETH_HLEN);
	if (set_test_outbound_connectivity(outbound, IPPROTO_UDP, 1))
		return TC_ACT_SHOT;
	return ret;
}

SEC("tc/check/wan_udp_cached_outbound_survives_connectivity_change")
int testcheck_wan_udp_cached_outbound_survives_connectivity_change(
	struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto_and_track_ipv4(
		skb, IPPROTO_UDP, 1);
}

SEC("tc/pktgen/wan_tcp_new_outbound_obeys_connectivity_change")
int testpktgen_wan_tcp_new_outbound_obeys_connectivity_change(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,20,7), IPV4(10,20,0,7),
			    41006, 443);
}

SEC("tc/setup/wan_tcp_new_outbound_obeys_connectivity_change")
int testsetup_wan_tcp_new_outbound_obeys_connectivity_change(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	int ret;

	set_routing_fallback(outbound, false);
	if (set_test_outbound_connectivity(outbound, IPPROTO_TCP, 0))
		return TC_ACT_SHOT;

	ret = do_tproxy_wan_egress(skb, ETH_HLEN);
	if (set_test_outbound_connectivity(outbound, IPPROTO_TCP, 1))
		return TC_ACT_SHOT;
	return ret;
}

SEC("tc/check/wan_tcp_new_outbound_obeys_connectivity_change")
int testcheck_wan_tcp_new_outbound_obeys_connectivity_change(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, TC_ACT_SHOT, 0);
}

SEC("tc/pktgen/wan_udp_new_outbound_obeys_connectivity_change")
int testpktgen_wan_udp_new_outbound_obeys_connectivity_change(
	struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,20,8), IPV4(10,20,0,8), 41007, 8443, 0);
}

SEC("tc/setup/wan_udp_new_outbound_obeys_connectivity_change")
int testsetup_wan_udp_new_outbound_obeys_connectivity_change(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	int ret;

	set_routing_fallback(outbound, false);
	if (set_test_outbound_connectivity(outbound, IPPROTO_UDP, 0))
		return TC_ACT_SHOT;

	ret = do_tproxy_wan_egress(skb, ETH_HLEN);
	if (set_test_outbound_connectivity(outbound, IPPROTO_UDP, 1))
		return TC_ACT_SHOT;
	return ret;
}

SEC("tc/check/wan_udp_new_outbound_obeys_connectivity_change")
int testcheck_wan_udp_new_outbound_obeys_connectivity_change(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, TC_ACT_SHOT, 0);
}

SEC("tc/pktgen/lan_udp_kernel_direct_group_skips_userspace")
int testpktgen_lan_udp_kernel_direct_group_skips_userspace(
	struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,20,9), IPV4(10,20,0,9), 41008, 8443, 0);
}

SEC("tc/setup/lan_udp_kernel_direct_group_skips_userspace")
int testsetup_lan_udp_kernel_direct_group_skips_userspace(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;

	set_routing_fallback(outbound, false);
	if (set_test_outbound_connectivity(outbound, IPPROTO_UDP,
					   1u | 2u))
		return TC_ACT_SHOT;
	return do_tproxy_lan_ingress(skb, ETH_HLEN);
}

SEC("tc/check/lan_udp_kernel_direct_group_skips_userspace")
int testcheck_lan_udp_kernel_direct_group_skips_userspace(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, 0);
}

SEC("tc/pktgen/lan_udp_kernel_direct_group_keeps_dns_userspace")
int testpktgen_lan_udp_kernel_direct_group_keeps_dns_userspace(
	struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,20,10), IPV4(10,20,0,10), 41009, 53, 0);
}

SEC("tc/setup/lan_udp_kernel_direct_group_keeps_dns_userspace")
int testsetup_lan_udp_kernel_direct_group_keeps_dns_userspace(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;

	set_routing_fallback(outbound, false);
	if (set_test_outbound_connectivity(outbound, IPPROTO_UDP,
					   1u | 2u))
		return TC_ACT_SHOT;
	return do_tproxy_lan_ingress(skb, ETH_HLEN);
}

SEC("tc/check/lan_udp_kernel_direct_group_keeps_dns_userspace")
int testcheck_lan_udp_kernel_direct_group_keeps_dns_userspace(
	struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto(skb, IPPROTO_UDP);
}

SEC("tc/pktgen/lan_udp_cached_group_ignores_kernel_direct_flag")
int testpktgen_lan_udp_cached_group_ignores_kernel_direct_flag(
	struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,20,11), IPV4(10,20,0,11), 41010, 8443, 0);
}

SEC("tc/setup/lan_udp_cached_group_ignores_kernel_direct_flag")
int testsetup_lan_udp_cached_group_ignores_kernel_direct_flag(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	int ret;

	ret = setup_cached_routing_result_for_proto(
		IPV4(192,168,20,11), IPV4(10,20,0,11), 41010, 8443,
		IPPROTO_UDP, outbound, TPROXY_MARK);
	if (ret || set_test_outbound_connectivity(outbound, IPPROTO_UDP,
						  1u | 2u))
		return TC_ACT_SHOT;
	return do_tproxy_lan_ingress(skb, ETH_HLEN);
}

SEC("tc/check/lan_udp_cached_group_ignores_kernel_direct_flag")
int testcheck_lan_udp_cached_group_ignores_kernel_direct_flag(
	struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto(skb, IPPROTO_UDP);
}

SEC("tc/pktgen/wan_udp_kernel_direct_group_skips_userspace")
int testpktgen_wan_udp_kernel_direct_group_skips_userspace(
	struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,20,12), IPV4(10,20,0,12), 41011, 8443, 0);
}

SEC("tc/setup/wan_udp_kernel_direct_group_skips_userspace")
int testsetup_wan_udp_kernel_direct_group_skips_userspace(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;

	set_routing_fallback(outbound, false);
	if (set_test_outbound_connectivity(outbound, IPPROTO_UDP,
					   1u | 2u))
		return TC_ACT_SHOT;
	return do_tproxy_wan_egress(skb, ETH_HLEN);
}

SEC("tc/check/wan_udp_kernel_direct_group_skips_userspace")
int testcheck_wan_udp_kernel_direct_group_skips_userspace(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, 0);
}

SEC("tc/pktgen/wan_tcp_kernel_direct_group_skips_userspace")
int testpktgen_wan_tcp_kernel_direct_group_skips_userspace(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,20,13), IPV4(10,20,0,13),
			    41012, 443);
}

SEC("tc/setup/wan_tcp_kernel_direct_group_skips_userspace")
int testsetup_wan_tcp_kernel_direct_group_skips_userspace(
	struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;

	set_routing_fallback(outbound, false);
	if (set_test_outbound_connectivity(outbound, IPPROTO_TCP,
					   1u | 2u))
		return TC_ACT_SHOT;
	return do_tproxy_wan_egress(skb, ETH_HLEN);
}

SEC("tc/check/wan_tcp_kernel_direct_group_skips_userspace")
int testcheck_wan_tcp_kernel_direct_group_skips_userspace(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, 0);
}

SEC("tc/pktgen/lan_ingress_udp_first_fragment_listener")
int testpktgen_lan_ingress_udp_first_fragment_listener(struct __sk_buff *skb)
{
	return set_ipv4_udp_first_fragment(skb,
					   IPV4(192,168,0,1), IPV4(8,8,8,8),
					   5353, 1053);
}

SEC("tc/setup/lan_ingress_udp_first_fragment_listener")
int testsetup_lan_ingress_udp_first_fragment_listener(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/lan_ingress_udp_first_fragment_listener")
int testcheck_lan_ingress_udp_first_fragment_listener(struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto(skb, IPPROTO_UDP);
}

SEC("tc/pktgen/lan_ingress_tcp_syn_first_fragment_listener")
int testpktgen_lan_ingress_tcp_syn_first_fragment_listener(struct __sk_buff *skb)
{
	return set_ipv4_tcp_first_fragment_with_flags(skb,
						      IPV4(192,168,0,1), IPV4(1,1,1,1),
						      19233, 443,
						      true, false, false);
}

SEC("tc/setup/lan_ingress_tcp_syn_first_fragment_listener")
int testsetup_lan_ingress_tcp_syn_first_fragment_listener(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/lan_ingress_tcp_syn_first_fragment_listener")
int testcheck_lan_ingress_tcp_syn_first_fragment_listener(struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto(skb, IPPROTO_TCP);
}

SEC("tc/pktgen/lan_ingress_tcp_dscp_conn_state")
int testpktgen_lan_ingress_tcp_dscp_conn_state(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fastpath_with_dscp(skb,
					   IPV4(192,168,0,1), IPV4(1,1,1,1),
					   19233, 443, 10);
}

SEC("tc/setup/lan_ingress_tcp_dscp_conn_state")
int testsetup_lan_ingress_tcp_dscp_conn_state(struct __sk_buff *skb)
{
	struct match_set ms = {};
	struct port_range pr = {443, 443};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	set_routing_fallback(OUTBOUND_DIRECT, true);

	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/lan_ingress_tcp_dscp_conn_state")
int testcheck_lan_ingress_tcp_dscp_conn_state(struct __sk_buff *skb)
{
	return check_tcp_conn_state_ipv4_tcp_dscp(skb,
						  TC_ACT_REDIRECT,
						  IPV4(192,168,0,1), IPV4(1,1,1,1),
						  19233, 443,
						  OUTBOUND_USER_DEFINED_MIN,
						  0, 10, true);
}

SEC("tc/pktgen/routing_epoch_slot_zero_handoff")
int testpktgen_routing_epoch_slot_zero_handoff(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,0,10), IPV4(1,1,1,1),
			    24560, 443);
}

SEC("tc/setup/routing_epoch_slot_zero_handoff")
int testsetup_routing_epoch_slot_zero_handoff(struct __sk_buff *skb)
{
	return setup_routing_epoch_lan_ingress(skb, 0);
}

SEC("tc/check/routing_epoch_slot_zero_handoff")
int testcheck_routing_epoch_slot_zero_handoff(struct __sk_buff *skb)
{
	return check_routing_epoch_lan_ingress(skb, TC_ACT_REDIRECT,
						   IPV4(192,168,0,10), IPV4(1,1,1,1),
						   24560, 443,
						   OUTBOUND_USER_DEFINED_MIN,
						   routing_epoch_slot_encode(0));
}

SEC("tc/pktgen/routing_epoch_slot_one_handoff")
int testpktgen_routing_epoch_slot_one_handoff(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,0,11), IPV4(1,1,1,1),
			    24561, 443);
}

SEC("tc/setup/routing_epoch_slot_one_handoff")
int testsetup_routing_epoch_slot_one_handoff(struct __sk_buff *skb)
{
	return setup_routing_epoch_lan_ingress(skb, 1);
}

SEC("tc/check/routing_epoch_slot_one_handoff")
int testcheck_routing_epoch_slot_one_handoff(struct __sk_buff *skb)
{
	return check_routing_epoch_lan_ingress(skb, TC_ACT_REDIRECT,
						   IPV4(192,168,0,11), IPV4(1,1,1,1),
						   24561, 443,
						   OUTBOUND_USER_DEFINED_MIN + 1,
						   routing_epoch_slot_encode(1));
}

SEC("tc/pktgen/routing_epoch_domain_projection_slot_zero")
int testpktgen_routing_epoch_domain_projection_slot_zero(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(198,51,100,20),
			    19233, 443);
}

SEC("tc/setup/routing_epoch_domain_projection_slot_zero")
int testsetup_routing_epoch_domain_projection_slot_zero(struct __sk_buff *skb)
{
	return setup_routing_epoch_domain_lan_ingress(skb, 0);
}

SEC("tc/check/routing_epoch_domain_projection_slot_zero")
int testcheck_routing_epoch_domain_projection_slot_zero(struct __sk_buff *skb)
{
	return check_routing_epoch_lan_ingress(
		skb, TC_ACT_REDIRECT, IPV4(192,168,0,1),
		IPV4(198,51,100,20), 19233, 443, OUTBOUND_USER_DEFINED_MIN,
		routing_epoch_slot_encode(0));
}

SEC("tc/pktgen/routing_epoch_domain_projection_slot_one")
int testpktgen_routing_epoch_domain_projection_slot_one(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(198,51,100,20),
			    19233, 443);
}

SEC("tc/setup/routing_epoch_domain_projection_slot_one")
int testsetup_routing_epoch_domain_projection_slot_one(struct __sk_buff *skb)
{
	return setup_routing_epoch_domain_lan_ingress(skb, 1);
}

SEC("tc/check/routing_epoch_domain_projection_slot_one")
int testcheck_routing_epoch_domain_projection_slot_one(struct __sk_buff *skb)
{
	return check_routing_epoch_lan_ingress(
		skb, TC_ACT_REDIRECT, IPV4(192,168,0,1),
		IPV4(198,51,100,20), 19233, 443, OUTBOUND_USER_DEFINED_MIN + 2,
		routing_epoch_slot_encode(1));
}

SEC("tc/pktgen/domain_routing_ambiguous_userspace")
int testpktgen_domain_routing_ambiguous_userspace(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(198,51,100,20),
			    19233, 443);
}

SEC("tc/setup/domain_routing_ambiguous_userspace")
int testsetup_domain_routing_ambiguous_userspace(struct __sk_buff *skb)
{
	return setup_domain_ambiguous_lan_ingress(skb, OUTBOUND_USER_DEFINED_MIN,
						  0);
}

SEC("tc/check/domain_routing_ambiguous_userspace")
int testcheck_domain_routing_ambiguous_userspace(struct __sk_buff *skb)
{
	return check_routing_epoch_lan_ingress(
		skb, TC_ACT_REDIRECT, IPV4(192,168,0,1),
		IPV4(198,51,100,20), 19233, 443,
		OUTBOUND_CONTROL_PLANE_ROUTING,
		routing_epoch_slot_encode(0));
}

SEC("tc/pktgen/domain_routing_ambiguous_must_direct")
int testpktgen_domain_routing_ambiguous_must_direct(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(198,51,100,20),
			    19233, 443);
}

SEC("tc/setup/domain_routing_ambiguous_must_direct")
int testsetup_domain_routing_ambiguous_must_direct(struct __sk_buff *skb)
{
	return setup_domain_ambiguous_lan_ingress(skb, OUTBOUND_DIRECT, 1);
}

SEC("tc/check/domain_routing_ambiguous_must_direct")
int testcheck_domain_routing_ambiguous_must_direct(struct __sk_buff *skb)
{
	return check_routing_epoch_lan_ingress(
		skb, TC_ACT_REDIRECT, IPV4(192,168,0,1),
		IPV4(198,51,100,20), 19233, 443,
		OUTBOUND_CONTROL_PLANE_ROUTING,
		routing_epoch_slot_encode(0));
}

SEC("tc/pktgen/sip_must_direct_domain_ambiguous")
int testpktgen_sip_must_direct_domain_ambiguous(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,124,222), IPV4(198,51,100,20),
			    19233, 80);
}

SEC("tc/setup/sip_must_direct_domain_ambiguous")
int testsetup_sip_must_direct_domain_ambiguous(struct __sk_buff *skb)
{
	struct match_set sip_rule = {};
	__u32 rules_len = 2;

	// sip(192.168.124.222) -> must_direct, dest IP is domain-ambiguous.
	sip_rule.type = MatchType_SourceIpSet;
	sip_rule.outbound = OUTBOUND_DIRECT;
	sip_rule.must = 1;
	if (bpf_map_update_elem(&routing_map, &zero_key, &sip_rule, BPF_ANY))
		return TC_ACT_SHOT;
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	if (bpf_map_update_elem(&routing_meta_map, &zero_key, &rules_len,
				BPF_ANY))
		return TC_ACT_SHOT;
	if (put_sip_222_lpm())
		return TC_ACT_SHOT;
	// Bitmap bit 0 is set so a DomainSet at index 0 would hit; this rule
	// never evaluates DomainSet, so the flow must stay kernel-direct.
	if (put_dest_domain_projection(0, 1, 1))
		return TC_ACT_SHOT;
	return run_lan_ingress_epoch_zero(skb);
}

SEC("tc/check/sip_must_direct_domain_ambiguous")
int testcheck_sip_must_direct_domain_ambiguous(struct __sk_buff *skb)
{
	struct tuples_key key = {};
	struct conn_state *conn_state;

	// Kernel direct does not publish routing_handoff; conn_state is enough.
	if (check_tcp_conn_state_ipv4_tcp(skb, DAE_TC_CONTINUE,
					  IPV4(192,168,124,222),
					  IPV4(198,51,100,20), 19233, 80,
					  OUTBOUND_DIRECT, 0, true))
		return TC_ACT_SHOT;
	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,124,222));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(198,51,100,20));
	key.sport = bpf_htons(19233);
	key.dport = bpf_htons(80);
	key.l4proto = IPPROTO_TCP;
	conn_state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!conn_state ||
	    conn_state->routing_epoch_slot != routing_epoch_slot_encode(0))
		return TC_ACT_SHOT;
	if (bpf_map_lookup_elem(&routing_handoff_map, &key))
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

SEC("tc/pktgen/sip_and_domain_ambiguous")
int testpktgen_sip_and_domain_ambiguous(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,124,222), IPV4(198,51,100,20),
			    19233, 443);
}

SEC("tc/setup/sip_and_domain_ambiguous")
int testsetup_sip_and_domain_ambiguous(struct __sk_buff *skb)
{
	struct match_set sip_rule = {};
	struct match_set domain_rule = {};
	__u32 rules_len = 3;

	sip_rule.type = MatchType_SourceIpSet;
	sip_rule.outbound = OUTBOUND_LOGICAL_AND;
	if (bpf_map_update_elem(&routing_map, &zero_key, &sip_rule, BPF_ANY))
		return TC_ACT_SHOT;
	domain_rule.type = MatchType_DomainSet;
	domain_rule.outbound = OUTBOUND_USER_DEFINED_MIN;
	if (bpf_map_update_elem(&routing_map, &one_key, &domain_rule, BPF_ANY))
		return TC_ACT_SHOT;
	{
		struct match_set fallback_rule = {};

		fallback_rule.type = MatchType_Fallback;
		fallback_rule.outbound = OUTBOUND_DIRECT;
		fallback_rule.must = 1;
		if (bpf_map_update_elem(&routing_map, &two_key, &fallback_rule,
					BPF_ANY))
			return TC_ACT_SHOT;
	}
	if (bpf_map_update_elem(&routing_meta_map, &zero_key, &rules_len,
				BPF_ANY))
		return TC_ACT_SHOT;
	if (put_sip_222_lpm())
		return TC_ACT_SHOT;
	// DomainSet sits at match index 1.
	if (put_dest_domain_projection(0, 1U << 1, 1))
		return TC_ACT_SHOT;
	return run_lan_ingress_epoch_zero(skb);
}

SEC("tc/check/sip_and_domain_ambiguous")
int testcheck_sip_and_domain_ambiguous(struct __sk_buff *skb)
{
	return check_routing_epoch_lan_ingress(
		skb, TC_ACT_REDIRECT, IPV4(192,168,124,222),
		IPV4(198,51,100,20), 19233, 443,
		OUTBOUND_CONTROL_PLANE_ROUTING,
		routing_epoch_slot_encode(0));
}

SEC("tc/pktgen/not_domain_ambiguous_false_positive")
int testpktgen_not_domain_ambiguous_false_positive(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(198,51,100,20),
			    19233, 443);
}

SEC("tc/setup/not_domain_ambiguous_false_positive")
int testsetup_not_domain_ambiguous_false_positive(struct __sk_buff *skb)
{
	struct match_set domain_rule = {};
	__u32 rules_len = 2;

	// !domain(...) -> must_direct; merged bitmap bit is a false positive.
	domain_rule.type = MatchType_DomainSet;
	domain_rule.not = 1;
	domain_rule.outbound = OUTBOUND_DIRECT;
	domain_rule.must = 1;
	if (bpf_map_update_elem(&routing_map, &zero_key, &domain_rule,
				BPF_ANY))
		return TC_ACT_SHOT;
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN + 2, false);
	if (bpf_map_update_elem(&routing_meta_map, &zero_key, &rules_len,
				BPF_ANY))
		return TC_ACT_SHOT;
	if (put_dest_domain_projection(0, 1, 1))
		return TC_ACT_SHOT;
	return run_lan_ingress_epoch_zero(skb);
}

SEC("tc/check/not_domain_ambiguous_false_positive")
int testcheck_not_domain_ambiguous_false_positive(struct __sk_buff *skb)
{
	return check_routing_epoch_lan_ingress(
		skb, TC_ACT_REDIRECT, IPV4(192,168,0,1),
		IPV4(198,51,100,20), 19233, 443,
		OUTBOUND_CONTROL_PLANE_ROUTING,
		routing_epoch_slot_encode(0));
}

SEC("tc/pktgen/lan_ingress_tcp_ipv6_dscp_conn_state")
int testpktgen_lan_ingress_tcp_ipv6_dscp_conn_state(struct __sk_buff *skb)
{
	return set_ipv6_tcp_fastpath_with_dscp(skb,
					   0x20010db8, 0, 0, 0x10,
					   0x26064700, 0, 0, 0x1111,
					   19233, 443, 10);
}

SEC("tc/setup/lan_ingress_tcp_ipv6_dscp_conn_state")
int testsetup_lan_ingress_tcp_ipv6_dscp_conn_state(struct __sk_buff *skb)
{
	struct match_set ms = {};
	struct port_range pr = {443, 443};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	set_routing_fallback(OUTBOUND_DIRECT, true);

	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/lan_ingress_tcp_ipv6_dscp_conn_state")
int testcheck_lan_ingress_tcp_ipv6_dscp_conn_state(struct __sk_buff *skb)
{
	return check_tcp_conn_state_ipv6_tcp_dscp(skb,
						  TC_ACT_REDIRECT,
						  0x20010db8, 0, 0, 0x10,
						  0x26064700, 0, 0, 0x1111,
						  19233, 443,
						  OUTBOUND_USER_DEFINED_MIN,
						  0, 10, true);
}

SEC("tc/pktgen/lan_ingress_udp_dscp_conn_state")
int testpktgen_lan_ingress_udp_dscp_conn_state(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb,
					   IPV4(192,168,0,1), IPV4(1,1,1,1),
					   24567, 443, 10);
}

SEC("tc/setup/lan_ingress_udp_dscp_conn_state")
int testsetup_lan_ingress_udp_dscp_conn_state(struct __sk_buff *skb)
{
	struct match_set ms = {};
	struct port_range pr = {443, 443};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	set_routing_fallback(OUTBOUND_DIRECT, true);

	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/lan_ingress_udp_dscp_conn_state")
int testcheck_lan_ingress_udp_dscp_conn_state(struct __sk_buff *skb)
{
	return check_udp_conn_state_ipv4_udp_dscp(skb,
						  TC_ACT_REDIRECT,
						  IPV4(192,168,0,1), IPV4(1,1,1,1),
						  24567, 443,
						  OUTBOUND_USER_DEFINED_MIN,
						  0, 10, true);
}

SEC("tc/pktgen/lan_ingress_udp_ipv6_dscp_conn_state")
int testpktgen_lan_ingress_udp_ipv6_dscp_conn_state(struct __sk_buff *skb)
{
	return set_ipv6_udp_fastpath_with_dscp(skb,
					   0x20010db8, 0, 0, 0x10,
					   0x26064700, 0, 0, 0x1111,
					   24567, 443, 10);
}

SEC("tc/setup/lan_ingress_udp_ipv6_dscp_conn_state")
int testsetup_lan_ingress_udp_ipv6_dscp_conn_state(struct __sk_buff *skb)
{
	struct match_set ms = {};
	struct port_range pr = {443, 443};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	set_routing_fallback(OUTBOUND_DIRECT, true);

	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/lan_ingress_udp_ipv6_dscp_conn_state")
int testcheck_lan_ingress_udp_ipv6_dscp_conn_state(struct __sk_buff *skb)
{
	return check_udp_conn_state_ipv6_udp_dscp(skb,
						  TC_ACT_REDIRECT,
						  0x20010db8, 0, 0, 0x10,
						  0x26064700, 0, 0, 0x1111,
						  24567, 443,
						  OUTBOUND_USER_DEFINED_MIN,
						  0, 10, true);
}

SEC("tc/pktgen/wan_egress_udp_first_fragment_listener")
int testpktgen_wan_egress_udp_first_fragment_listener(struct __sk_buff *skb)
{
	return set_ipv4_udp_first_fragment(skb,
					   IPV4(127,0,0,1), IPV4(8,8,4,4),
					   45678, 2053);
}

SEC("tc/setup/wan_egress_udp_first_fragment_listener")
int testsetup_wan_egress_udp_first_fragment_listener(struct __sk_buff *skb)
{
	struct match_set fallback_rule = {};
	__u32 rules_len = 1;

	// Fallback must occupy slot 0. The Go harness sets routing_meta to 5
	// and zeroes slots; a leftover DomainSet (type 0) at index 0 would
	// otherwise run before fallback and steal the verdict.
	fallback_rule.type = MatchType_Fallback;
	fallback_rule.outbound = OUTBOUND_USER_DEFINED_MIN;
	if (bpf_map_update_elem(&routing_map, &zero_key, &fallback_rule,
				BPF_ANY))
		return TC_ACT_SHOT;
	if (bpf_map_update_elem(&routing_meta_map, &zero_key, &rules_len,
				BPF_ANY))
		return TC_ACT_SHOT;
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/wan_egress_udp_first_fragment_listener")
int testcheck_wan_egress_udp_first_fragment_listener(struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto(skb, IPPROTO_UDP);
}

SEC("tc/pktgen/lan_ingress_udp_non_initial_fragment_passthrough")
int testpktgen_lan_ingress_udp_non_initial_fragment_passthrough(struct __sk_buff *skb)
{
	return set_ipv4_udp_non_initial_fragment(skb,
						 IPV4(192,168,0,1), IPV4(8,8,8,8));
}

SEC("tc/setup/lan_ingress_udp_non_initial_fragment_passthrough")
int testsetup_lan_ingress_udp_non_initial_fragment_passthrough(struct __sk_buff *skb)
{
	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/lan_ingress_udp_non_initial_fragment_passthrough")
int testcheck_lan_ingress_udp_non_initial_fragment_passthrough(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, 0);
}

SEC("tc/pktgen/wan_egress_udp_non_initial_fragment_passthrough")
int testpktgen_wan_egress_udp_non_initial_fragment_passthrough(struct __sk_buff *skb)
{
	return set_ipv4_udp_non_initial_fragment(skb,
						 IPV4(127,0,0,1), IPV4(8,8,4,4));
}

SEC("tc/setup/wan_egress_udp_non_initial_fragment_passthrough")
int testsetup_wan_egress_udp_non_initial_fragment_passthrough(struct __sk_buff *skb)
{
	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/wan_egress_udp_non_initial_fragment_passthrough")
int testcheck_wan_egress_udp_non_initial_fragment_passthrough(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, 0);
}

SEC("tc/pktgen/wan_egress_direct_mark_reroute")
int testpktgen_wan_egress_direct_mark_reroute(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,0,1), IPV4(9,9,9,9),
			    24567, 80);
}

SEC("tc/setup/wan_egress_direct_mark_reroute")
int testsetup_wan_egress_direct_mark_reroute(struct __sk_buff *skb)
{
	struct tuples_key key = {};
	struct tcphdr tcph = {};
	__u8 outbound = OUTBOUND_DIRECT;
	__u32 mark = TPROXY_MARK;
	__u8 must = 0;

	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(IPV4(192,168,0,1));
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(IPV4(9,9,9,9));
	key.sport = bpf_htons(24567);
	key.dport = bpf_htons(80);
	key.l4proto = IPPROTO_TCP;
	tcph.syn = true;

	if (!mark_tcp_seen(&key, &tcph, false,
			   &outbound, &mark, &must, NULL,
			   0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN))
		return TC_ACT_SHOT;

	return TC_ACT_OK;
}

SEC("tc/check/wan_egress_direct_mark_reroute")
int testcheck_wan_egress_direct_mark_reroute(struct __sk_buff *skb)
{
	return check_tcp_conn_state_ipv4_tcp(skb,
					     TC_ACT_OK,
					     IPV4(192,168,0,1), IPV4(9,9,9,9),
					     24567, 80,
					     OUTBOUND_DIRECT,
					     TPROXY_MARK,
					     true);
}

SEC("tc/pktgen/conntrack_args_scratch_reset")
int testpktgen_conntrack_args_scratch_reset(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,0,1), IPV4(1,1,1,1),
			    19233, 443);
}

SEC("tc/setup/conntrack_args_scratch_reset")
int testsetup_conntrack_args_scratch_reset(struct __sk_buff *skb)
{
	__u8 outbound = OUTBOUND_USER_DEFINED_MIN;
	__u32 mark = 0x12345678;
	__u8 must = 1;
	char pname[TASK_COMM_LEN] = "conntrack-test";
	struct conntrack_args *args =
		bpf_map_lookup_elem(&conntrack_args_map, &zero_key);

	if (!args)
		return TC_ACT_SHOT;

	conntrack_args_set(args, &outbound, &mark, &must, NULL, 11, pname, 99,
			   ROUTING_EPOCH_SLOT_UNKNOWN);
	conntrack_args_set(args, NULL, NULL, NULL, NULL, 0, NULL, 0,
			   ROUTING_EPOCH_SLOT_UNKNOWN);

	if (args->flags != 0) {
		bpf_printk("args->flags(%u) != 0\n", args->flags);
		return TC_ACT_SHOT;
	}
	if (args->dscp != 0) {
		bpf_printk("args->dscp(%u) != 0\n", args->dscp);
		return TC_ACT_SHOT;
	}
	if (conntrack_args_pname_or_null(args)) {
		bpf_printk("conntrack_args_pname_or_null(args) != NULL\n");
		return TC_ACT_SHOT;
	}
	for (int i = 0; i < TASK_COMM_LEN; i++) {
		if (args->pname[i] != 0) {
			bpf_printk("args->pname[%d](%u) != 0\n", i,
				   args->pname[i]);
			return TC_ACT_SHOT;
		}
	}
	if (args->pid != 0) {
		bpf_printk("args->pid(%u) != 0\n", args->pid);
		return TC_ACT_SHOT;
	}

	return TC_ACT_OK;
}

SEC("tc/check/conntrack_args_scratch_reset")
int testcheck_conntrack_args_scratch_reset(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, TC_ACT_OK, 0);
}

SEC("tc/pktgen/l4proto_match")
int testpktgen_l4proto_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/l4proto_match")
int testsetup_l4proto_match(struct __sk_buff *skb)
{
	/* l4proto(tcp) -> proxy */
	struct match_set ms = {};

	ms.l4proto_type = L4ProtoType_TCP;
	ms.not = false;
	ms.type = MatchType_L4Proto;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/l4proto_match")
int testcheck_l4proto_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/l4proto_mismatch")
int testpktgen_l4proto_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/l4proto_mismatch")
int testsetup_l4proto_mismatch(struct __sk_buff *skb)
{
	/* l4proto(udp) -> proxy */
	struct match_set ms = {};

	ms.l4proto_type = L4ProtoType_UDP;
	ms.not = false;
	ms.type = MatchType_L4Proto;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/l4proto_mismatch")
int testcheck_l4proto_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      DAE_TC_CONTINUE,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/ipversion_match")
int testpktgen_ipversion_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/ipversion_match")
int testsetup_ipversion_match(struct __sk_buff *skb)
{
	/* ipversion(4) -> proxy */
	struct match_set ms = {};

	ms.ip_version = IpVersionType_4;
	ms.not = false;
	ms.type = MatchType_IpVersion;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipversion_match")
int testcheck_ipversion_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/ipversion_mismatch")
int testpktgen_ipversion_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/ipversion_mismatch")
int testsetup_ipversion_mismatch(struct __sk_buff *skb)
{
	/* ipversion(6) -> proxy */
	struct match_set ms = {};

	ms.ip_version = IpVersionType_6;
	ms.not = false;
	ms.type = MatchType_IpVersion;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/ipversion_mismatch")
int testcheck_ipversion_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      DAE_TC_CONTINUE,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/mac_match")
int testpktgen_mac_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/mac_match")
int testsetup_mac_match(struct __sk_buff *skb)
{
	/* mac('06:07:08:09:0a:0b') -> proxy */
	struct match_set ms = {};

	ms.not = false;
	ms.type = MatchType_Mac;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	struct lpm_key lpm_key = {
		.prefixlen = 128,
	};
	__u8 *data = (__u8 *)&lpm_key.data;

	data[10] = 0x6;
	data[11] = 0x7;
	data[12] = 0x8;
	data[13] = 0x9;
	data[14] = 0xa;
	data[15] = 0xb;
	__u32 lpm_value = bpf_ntohl(0x01000000);

	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/mac_match")
int testcheck_mac_match(struct __sk_buff *skb)
{
	struct lpm_key lpm_key = {
		.prefixlen = 128,
	};
	__u8 *data = (__u8 *)&lpm_key.data;

	data[10] = 0x6;
	data[11] = 0x7;
	data[12] = 0x8;
	data[13] = 0x9;
	data[14] = 0xa;
	data[15] = 0xb;
	bpf_map_delete_elem(&unused_lpm_type, &lpm_key);

	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/mac_mismatch")
int testpktgen_mac_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/mac_mismatch")
int testsetup_mac_mismatch(struct __sk_buff *skb)
{
	/* mac('00:01:02:03:04:05') -> proxy */
	struct match_set ms = {};

	ms.not = false;
	ms.type = MatchType_Mac;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	struct lpm_key lpm_key = {
		.prefixlen = 128,
	};
	__u8 *data = (__u8 *)&lpm_key.data;

	data[10] = 0x0;
	data[11] = 0x1;
	data[12] = 0x2;
	data[13] = 0x3;
	data[14] = 0x4;
	data[15] = 0x5;
	__u32 lpm_value = bpf_ntohl(0x01000000);

	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/mac_mismatch")
int testcheck_mac_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      DAE_TC_CONTINUE,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/dscp_match")
int testpktgen_dscp_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fastpath_with_dscp(skb,
					   IPV4(192,168,0,1), IPV4(1,1,1,1),
					   19233, 79, 4);
}

SEC("tc/setup/dscp_match")
int testsetup_dscp_match(struct __sk_buff *skb)
{
	/* dscp(4) -> proxy */
	struct match_set ms = {};

	ms.dscp = 4;
	ms.not = false;
	ms.type = MatchType_Dscp;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dscp_match")
int testcheck_dscp_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/dscp_ipv6_match")
int testpktgen_dscp_ipv6_match(struct __sk_buff *skb)
{
	return set_ipv6_tcp_fastpath_with_dscp(skb,
					   0x20010db8, 0, 0, 0x10,
					   0x26064700, 0, 0, 0x1111,
					   19233, 79, 4);
}

SEC("tc/setup/dscp_ipv6_match")
int testsetup_dscp_ipv6_match(struct __sk_buff *skb)
{
	struct match_set ms = {};

	ms.dscp = 4;
	ms.not = false;
	ms.type = MatchType_Dscp;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dscp_ipv6_match")
int testcheck_dscp_ipv6_match(struct __sk_buff *skb)
{
	return check_routing_ipv6_tcp(skb,
				      TC_ACT_REDIRECT,
				      0x20010db8, 0, 0, 0x10,
				      0x26064700, 0, 0, 0x1111,
				      19233, 79);
}

SEC("tc/pktgen/dscp_mismatch")
int testpktgen_dscp_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp_fastpath_with_dscp(skb,
					   IPV4(192,168,0,1), IPV4(1,1,1,1),
					   19233, 79, 4);
}

SEC("tc/setup/dscp_mismatch")
int testsetup_dscp_mismatch(struct __sk_buff *skb)
{
	/* dscp(5) -> proxy */
	struct match_set ms = {};

	ms.dscp = 5;
	ms.not = false;
	ms.type = MatchType_Dscp;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dscp_mismatch")
int testcheck_dscp_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      DAE_TC_CONTINUE,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/dscp_ipv6_mismatch")
int testpktgen_dscp_ipv6_mismatch(struct __sk_buff *skb)
{
	return set_ipv6_tcp_fastpath_with_dscp(skb,
					   0x20010db8, 0, 0, 0x10,
					   0x26064700, 0, 0, 0x1111,
					   19233, 79, 4);
}

SEC("tc/setup/dscp_ipv6_mismatch")
int testsetup_dscp_ipv6_mismatch(struct __sk_buff *skb)
{
	struct match_set ms = {};

	ms.dscp = 5;
	ms.not = false;
	ms.type = MatchType_Dscp;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/dscp_ipv6_mismatch")
int testcheck_dscp_ipv6_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv6_tcp(skb,
				      DAE_TC_CONTINUE,
				      0x20010db8, 0, 0, 0x10,
				      0x26064700, 0, 0, 0x1111,
				      19233, 79);
}

SEC("tc/pktgen/and_match_1")
int testpktgen_and_match_1(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/and_match_1")
int testsetup_and_match_1(struct __sk_buff *skb)
{
	/* dip(1.1.0.0/16) && l4proto(tcp) && dport(1-1023, 8443) -> proxy */
	struct match_set ms = {};

	ms.not = false;
	ms.type = MatchType_IpSet;
	ms.outbound = OUTBOUND_LOGICAL_AND;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	struct lpm_key lpm_key = {
		.prefixlen = 112, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0x01010000); // 1.1.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);

	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	__builtin_memset(&ms, 0, sizeof(ms));
	ms.l4proto_type = L4ProtoType_TCP;
	ms.not = false;
	ms.type = MatchType_L4Proto;
	ms.outbound = OUTBOUND_LOGICAL_AND;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &one_key, &ms, BPF_ANY);

	__builtin_memset(&ms, 0, sizeof(ms));
	struct port_range pr = {1, 1023};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_LOGICAL_OR;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &two_key, &ms, BPF_ANY);

	__builtin_memset(&ms, 0, sizeof(ms));
	pr.port_start = 8443;
	pr.port_end = 8443;
	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &three_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	ms.not = false;
	ms.type = MatchType_Fallback;
	ms.outbound = OUTBOUND_DIRECT;
	ms.must = true;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &four_key, &ms, BPF_ANY);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/and_match_1")
int testcheck_and_match_1(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

SEC("tc/pktgen/and_match_2")
int testpktgen_and_match_2(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 8443);
}

SEC("tc/setup/and_match_2")
int testsetup_and_match_2(struct __sk_buff *skb)
{
	/* dip(1.1.0.0/16) && l4proto(tcp) && dport(1-1023, 8443) -> proxy */
	struct match_set ms = {};

	ms.not = false;
	ms.type = MatchType_IpSet;
	ms.outbound = OUTBOUND_LOGICAL_AND;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	struct lpm_key lpm_key = {
		.prefixlen = 112, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0x01010000); // 1.1.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);

	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	__builtin_memset(&ms, 0, sizeof(ms));
	ms.l4proto_type = L4ProtoType_TCP;
	ms.not = false;
	ms.type = MatchType_L4Proto;
	ms.outbound = OUTBOUND_LOGICAL_AND;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &one_key, &ms, BPF_ANY);

	__builtin_memset(&ms, 0, sizeof(ms));
	struct port_range pr = {1, 1023};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_LOGICAL_OR;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &two_key, &ms, BPF_ANY);

	__builtin_memset(&ms, 0, sizeof(ms));
	pr.port_start = 8443;
	pr.port_end = 8443;
	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &three_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	ms.not = false;
	ms.type = MatchType_Fallback;
	ms.outbound = OUTBOUND_DIRECT;
	ms.must = true;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &four_key, &ms, BPF_ANY);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/and_match_2")
int testcheck_and_match_2(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 8443);
}

SEC("tc/pktgen/and_mismatch")
int testpktgen_and_mismatch(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 2333);
}

SEC("tc/setup/and_mismatch")
int testsetup_and_mismatch(struct __sk_buff *skb)
{
	/* dip(1.1.0.0/16) && l4proto(tcp) && dport(1-1023, 8443) -> proxy */
	struct match_set ms = {};

	ms.not = false;
	ms.type = MatchType_IpSet;
	ms.outbound = OUTBOUND_LOGICAL_AND;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	struct lpm_key lpm_key = {
		.prefixlen = 112, // */16
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0x01010000); // 1.1.0.0
	__u32 lpm_value = bpf_ntohl(0x01000000);

	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	__builtin_memset(&ms, 0, sizeof(ms));
	ms.l4proto_type = L4ProtoType_TCP;
	ms.not = false;
	ms.type = MatchType_L4Proto;
	ms.outbound = OUTBOUND_LOGICAL_AND;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &one_key, &ms, BPF_ANY);

	__builtin_memset(&ms, 0, sizeof(ms));
	struct port_range pr = {1, 1023};

	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_LOGICAL_OR;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &two_key, &ms, BPF_ANY);

	__builtin_memset(&ms, 0, sizeof(ms));
	pr.port_start = 8443;
	pr.port_end = 8443;
	ms.port_range = pr;
	ms.not = false;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &three_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	ms.not = false;
	ms.type = MatchType_Fallback;
	ms.outbound = OUTBOUND_DIRECT;
	ms.must = true;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &four_key, &ms, BPF_ANY);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/and_mismatch")
int testcheck_and_mismatch(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      DAE_TC_CONTINUE,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 2333);
}

SEC("tc/pktgen/not_match")
int testpktgen_not_match(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/not_match")
int testsetup_not_match(struct __sk_buff *skb)
{
	/* !dport(80) -> proxy */
	struct match_set ms = {};
	struct port_range pr = {80, 80};

	ms.port_range = pr;
	ms.not = true;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/not_match")
int testcheck_not_match(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      DAE_TC_CONTINUE,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/source_ipset_match_mac_assoc")
int testpktgen_source_ipset_match_mac_assoc(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,51,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/source_ipset_match_mac_assoc")
int testsetup_source_ipset_match_mac_assoc(struct __sk_buff *skb)
{
	/* sip(match_mac: 192.168.50.1/32) -> direct */
	struct match_set ms = {};

	ms.not = false;
	ms.type = MatchType_SourceIpSetMatchMac;
	ms.outbound = 0;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	struct lpm_key lpm_key = {
		.prefixlen = 128,
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0xc0a83201); // 192.168.50.1
	__u32 lpm_value = bpf_ntohl(0x01000000);

	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	struct mac_assoc_key key = {
		.mac = { 0x6, 0x7, 0x8, 0x9, 0xa, 0xb },
	};
	struct mac_assoc_entry entry = {};

	__builtin_memcpy(entry.ips[0].ip, lpm_key.data, 16);
	entry.ips[0].last_seen_ns = 1;
	bpf_map_update_elem(&mac_assoc_map, &key, &entry, BPF_ANY);

	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/source_ipset_match_mac_assoc")
int testcheck_source_ipset_match_mac_assoc(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      DAE_TC_CONTINUE,
				      IPV4(192,168,51,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/source_ipset_match_mac_miss")
int testpktgen_source_ipset_match_mac_miss(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,51,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/source_ipset_match_mac_miss")
int testsetup_source_ipset_match_mac_miss(struct __sk_buff *skb)
{
	/* sip(match_mac: 192.168.50.1/32) -> direct; no association */
	struct match_set ms = {};

	ms.not = false;
	ms.type = MatchType_SourceIpSetMatchMac;
	ms.outbound = 0;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	struct lpm_key lpm_key = {
		.prefixlen = 128,
	};
	lpm_key.data[2] = bpf_ntohl(0xffff);
	lpm_key.data[3] = bpf_ntohl(0xc0a83201); // 192.168.50.1
	__u32 lpm_value = bpf_ntohl(0x01000000);

	bpf_map_update_elem(&unused_lpm_type, &lpm_key, &lpm_value, BPF_ANY);

	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/source_ipset_match_mac_miss")
int testcheck_source_ipset_match_mac_miss(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,51,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/mac_assoc_learn_keeps_ip")
int testpktgen_mac_assoc_learn_keeps_ip(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,50,1), IPV4(1,1,1,1), 19233, 80);
}

SEC("tc/setup/mac_assoc_learn_keeps_ip")
int testsetup_mac_assoc_learn_keeps_ip(struct __sk_buff *skb)
{
	__u8 mac[6] = { 0x6, 0x7, 0x8, 0x9, 0xa, 0xb };
	struct lpm_key host = {
		.prefixlen = 128,
	};
	struct mac_assoc_key key = {
		.mac = { 0x6, 0x7, 0x8, 0x9, 0xa, 0xb },
	};
	struct mac_assoc_entry *entry;
	int i;

	host.data[2] = bpf_ntohl(0xffff);
	host.data[3] = bpf_ntohl(0xc0a83201);
	mac_assoc_learn(mac, (__u8 *)host.data);
	entry = bpf_map_lookup_elem(&mac_assoc_map, &key);
	if (!entry)
		return TC_ACT_SHOT;
#pragma unroll
	for (i = 0; i < MAC_ASSOC_IP_SLOTS; i++) {
		if (__builtin_memcmp(entry->ips[i].ip, host.data, 16) == 0)
			return TC_ACT_OK;
	}
	return TC_ACT_SHOT;
}

SEC("tc/check/mac_assoc_learn_keeps_ip")
int testcheck_mac_assoc_learn_keeps_ip(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_OK,
				      IPV4(192,168,50,1), IPV4(1,1,1,1),
				      19233, 80);
}

SEC("tc/pktgen/not_mismtach")
int testpktgen_not_mismtach(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 79);
}

SEC("tc/setup/not_mismtach")
int testsetup_not_mismtach(struct __sk_buff *skb)
{
	/* !dport(80) -> proxy */
	struct match_set ms = {};
	struct port_range pr = {80, 80};

	ms.port_range = pr;
	ms.not = true;
	ms.type = MatchType_Port;
	ms.outbound = OUTBOUND_USER_DEFINED_MIN;
	ms.must = false;
	ms.mark = 0;
	bpf_map_update_elem(&routing_map, &zero_key, &ms, BPF_ANY);

	/* fallback: must_direct */
	set_routing_fallback(OUTBOUND_DIRECT, true);

	bpf_tail_call(skb, &entry_call_map, 0);
	return TC_ACT_OK;
}

SEC("tc/check/not_mismtach")
int testcheck_not_mismtach(struct __sk_buff *skb)
{
	return check_routing_ipv4_tcp(skb,
				      TC_ACT_REDIRECT,
				      IPV4(192,168,0,1), IPV4(1,1,1,1),
				      19233, 79);
}

/* Forwarded LAN→WAN FakeIP must SHOT (not leak 28.x onto the wire). */
SEC("tc/pktgen/wan_egress_fakeip_forward_drop")
int testpktgen_wan_egress_fakeip_forward_drop(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb,
			    IPV4(192,168,124,220), IPV4(28,1,102,250),
			    54321, 443);
}

SEC("tc/setup/wan_egress_fakeip_forward_drop")
int testsetup_wan_egress_fakeip_forward_drop(struct __sk_buff *skb)
{
	if (program_fakeip_inet4(IPV4(28,0,0,0), 15))
		return TC_ACT_SHOT;
	set_routing_fallback(OUTBOUND_DIRECT, true);
	return do_tproxy_wan_egress(skb, 14);
}

SEC("tc/check/wan_egress_fakeip_forward_drop")
int testcheck_wan_egress_fakeip_forward_drop(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, TC_ACT_SHOT, 0);
}

/* Established FakeIP TCP without conn-state must tproxy, not passthrough. */
SEC("tc/pktgen/lan_fakeip_nonsyn_stateless_tproxy")
int testpktgen_lan_fakeip_nonsyn_stateless_tproxy(struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,124,220), IPV4(28,1,102,250),
				       54321, 443,
				       false, true, true);
}

SEC("tc/setup/lan_fakeip_nonsyn_stateless_tproxy")
int testsetup_lan_fakeip_nonsyn_stateless_tproxy(struct __sk_buff *skb)
{
	if (program_fakeip_inet4(IPV4(28,0,0,0), 15))
		return TC_ACT_SHOT;
	set_routing_fallback(OUTBOUND_DIRECT, true);
	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/lan_fakeip_nonsyn_stateless_tproxy")
int testcheck_lan_fakeip_nonsyn_stateless_tproxy(struct __sk_buff *skb)
{
	return check_redirect_non_syn_tcp(skb);
}

struct ipv6_ah_hdr_fixture {
	__u8 nexthdr;
	__u8 payload_len;
	__be16 reserved;
	__be32 spi;
	__be32 seq_no;
};

SEC("tc/regression/control_plane_custom_mark")
int test_control_plane_custom_mark(struct __sk_buff *skb)
{
	struct pid_pname *p = NULL;

	skb->mark = 0x100;
	if (pid_is_control_plane(skb, &p))
		return 1;

	skb->mark = 0x200;
	if (!pid_is_control_plane(skb, &p))
		return 2;

	skb->mark = 0x201;
	if (pid_is_control_plane(skb, &p))
		return 3;

	return 0;
}

SEC("tc/regression/ipv6_ah_udp_parse")
int test_ipv6_ah_udp_parse(struct __sk_buff *skb)
{
	const __u32 packet_len = FAST_PATH_PACKET_SIZE;
	const __u32 ah_offset = ETH_HLEN + IP6_HLEN;
	const __u32 udp_offset = ah_offset + sizeof(struct ipv6_ah_hdr_fixture);

	if (bpf_skb_change_tail(skb, packet_len, 0))
		return 1;

	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	if (data + packet_len > data_end)
		return 2;

	struct ethhdr *eth = data;
	struct ipv6hdr *ip6 = data + ETH_HLEN;
	struct ipv6_ah_hdr_fixture *ah = data + ah_offset;
	struct udphdr *udp = data + udp_offset;

	eth->h_proto = bpf_htons(ETH_P_IPV6);
	set_ipv6_header_dscp(ip6, 0);
	ip6->payload_len = bpf_htons(packet_len - ETH_HLEN - IP6_HLEN);
	ip6->nexthdr = IPPROTO_AH;
	ip6->hop_limit = 64;
	ip6->saddr.in6_u.u6_addr32[3] = bpf_htonl(1);
	ip6->daddr.in6_u.u6_addr32[3] = bpf_htonl(2);

	ah->nexthdr = IPPROTO_UDP;
	ah->payload_len = 1;
	ah->spi = bpf_htonl(1);
	ah->seq_no = bpf_htonl(1);

	udp->source = bpf_htons(23456);
	udp->dest = bpf_htons(34567);
	udp->len = bpf_htons(packet_len - udp_offset);

	struct parse_transport_ctx *ctx =
		bpf_map_lookup_elem(&parse_ctx_scratch_map, &zero_key);
	if (!ctx)
		return 3;
	__builtin_memset(ctx, 0, sizeof(*ctx));

	if (parse_transport(skb, ETH_HLEN, ctx) != 0)
		return 4;
	if (ctx->l4proto != IPPROTO_UDP ||
	    ctx->listener_l4proto != IPPROTO_UDP)
		return 5;
	if (ctx->udph.source != bpf_htons(23456) ||
	    ctx->udph.dest != bpf_htons(34567))
		return 6;

	return 0;
}

#define LAN_INGRESS_HOST_UDP_PORT 54321

SEC("tc/regression/lan_ingress_udp_host_listener_pktgen")
int test_lan_ingress_udp_host_listener_pktgen(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(skb,
					   IPV4(192,168,0,1), IPV4(1,1,1,1),
					   24567, LAN_INGRESS_HOST_UDP_PORT, 0);
}

SEC("tc/regression/lan_ingress_udp_host_listener")
int test_lan_ingress_udp_host_listener(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, true);
	return do_tproxy_lan_ingress(skb, ETH_HLEN);
}

SEC("tc/pktgen/conntrack_refresh_bypass")
int testpktgen_conntrack_refresh_bypass(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19234, 443);
}

SEC("tc/setup/conntrack_refresh_bypass")
int testsetup_conntrack_refresh_bypass(struct __sk_buff *skb)
{
	struct conntrack_args *args = bpf_map_lookup_elem(&conntrack_args_map, &zero_key);
	struct tuples_key key = {};
	struct conn_state *state;
	struct tcphdr tcp = {};

	if (!args)
		return TC_ACT_SHOT;
	args->flags = 0x80;
	args->dscp = 55;
	args->pid = 123;
	key.l4proto = IPPROTO_UDP;
	key.sport = bpf_htons(19234);
	key.dport = bpf_htons(443);
	state = mark_udp_seen(&key, true, NULL, NULL, NULL, NULL, 0, NULL, 0,
			      ROUTING_EPOCH_SLOT_UNKNOWN);
	if (state || args->flags != 0x80 || args->pid != 123)
		return TC_ACT_SHOT;
	state = mark_udp_seen(&key, false, NULL, NULL, NULL, NULL, 0, NULL, 0,
			      ROUTING_EPOCH_SLOT_UNKNOWN);
	if (!state || !state->is_wan_ingress_direction || state->pid ||
	    state->meta.data.dscp || args->flags != 0x80 ||
	    args->pid != 123)
		return TC_ACT_SHOT;
	bpf_map_delete_elem(&conn_state_map, &key);

	key.l4proto = IPPROTO_TCP;
	tcp.syn = 1;
	state = mark_tcp_seen(&key, &tcp, false, NULL, NULL, NULL, NULL, 0, NULL, 0,
			      ROUTING_EPOCH_SLOT_UNKNOWN);
	if (!state || state->pid || state->meta.data.dscp || args->flags != 0x80)
		return TC_ACT_SHOT;
	tcp.syn = 0;
	tcp.fin = 1;
	state = mark_tcp_seen(&key, &tcp, true, NULL, NULL, NULL, NULL, 0, NULL, 0,
			      ROUTING_EPOCH_SLOT_UNKNOWN);
	if (!state || state->state != TCP_STATE_CLOSING || args->flags != 0x80)
		return TC_ACT_SHOT;
	bpf_map_delete_elem(&conn_state_map, &key);
	return TC_ACT_OK;
}

SEC("tc/check/conntrack_refresh_bypass")
int testcheck_conntrack_refresh_bypass(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, TC_ACT_OK, 0);
}

/*
 * egress_proof_* tests exercise PARAM.direct_proof_mark. They only run in
 * TestEgressProofMark*, which loads the collection with
 * directProofMark == EGRESS_PROOF_TEST_MARK; the generic Test() skips them
 * because every other test expects a zero proof mark.
 */
#define EGRESS_PROOF_TEST_MARK 0x40000000

static __always_inline int
setup_udp_wan_ingress_direction_state(__u32 saddr, __u32 daddr,
				      __u16 sport, __u16 dport)
{
	struct tuples_key key = {};
	struct conn_state *conn_state =
		bpf_map_lookup_elem(&test_conn_state_scratch_map, &zero_key);

	if (!conn_state)
		return TC_ACT_SHOT;

	key.sip.u6_addr32[2] = bpf_htonl(0xffff);
	key.sip.u6_addr32[3] = bpf_htonl(saddr);
	key.dip.u6_addr32[2] = bpf_htonl(0xffff);
	key.dip.u6_addr32[3] = bpf_htonl(daddr);
	key.sport = bpf_htons(sport);
	key.dport = bpf_htons(dport);
	key.l4proto = IPPROTO_UDP;

	__builtin_memset(conn_state, 0, sizeof(*conn_state));
	conn_state->is_wan_ingress_direction = true;
	conn_state->state = TCP_STATE_ACTIVE;
	conn_state->last_seen_ns = bpf_ktime_get_ns();
	conn_state->datapath_generation = PARAM.datapath_generation;

	return bpf_map_update_elem(&conn_state_map, &key, conn_state, BPF_ANY);
}

SEC("tc/pktgen/egress_proof_tcp_new_direct")
int testpktgen_egress_proof_tcp_new_direct(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(1,1,1,1), 19233, 443);
}

SEC("tc/setup/egress_proof_tcp_new_direct")
int testsetup_egress_proof_tcp_new_direct(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_DIRECT, true);
	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/egress_proof_tcp_new_direct")
int testcheck_egress_proof_tcp_new_direct(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE,
				     EGRESS_PROOF_TEST_MARK);
}

SEC("tc/pktgen/egress_proof_tcp_cached_direct_keeps_route_mark")
int testpktgen_egress_proof_tcp_cached_direct_keeps_route_mark(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,0,1), IPV4(1,1,1,1),
				       19233, 80,
				       false, true, true);
}

SEC("tc/setup/egress_proof_tcp_cached_direct_keeps_route_mark")
int testsetup_egress_proof_tcp_cached_direct_keeps_route_mark(
	struct __sk_buff *skb)
{
	/* A cached direct flow with a non-zero routing mark keeps that mark. */
	if (setup_cached_routing_result(IPV4(192,168,0,1), IPV4(1,1,1,1),
					19233, 80, OUTBOUND_DIRECT, 0x1234))
		return TC_ACT_SHOT;
	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/egress_proof_tcp_cached_direct_keeps_route_mark")
int testcheck_egress_proof_tcp_cached_direct_keeps_route_mark(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE,
				     0x1234 | EGRESS_PROOF_TEST_MARK);
}

SEC("tc/pktgen/egress_proof_udp_new_direct")
int testpktgen_egress_proof_udp_new_direct(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,20,9), IPV4(10,20,0,9), 41008, 8443, 0);
}

SEC("tc/setup/egress_proof_udp_new_direct")
int testsetup_egress_proof_udp_new_direct(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_DIRECT, true);
	return do_tproxy_lan_ingress(skb, ETH_HLEN);
}

SEC("tc/check/egress_proof_udp_new_direct")
int testcheck_egress_proof_udp_new_direct(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE,
				     EGRESS_PROOF_TEST_MARK);
}

SEC("tc/pktgen/egress_proof_udp_wan_ingress_replay")
int testpktgen_egress_proof_udp_wan_ingress_replay(struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,20,9), IPV4(10,20,0,9), 41008, 8443, 0);
}

SEC("tc/setup/egress_proof_udp_wan_ingress_replay")
int testsetup_egress_proof_udp_wan_ingress_replay(struct __sk_buff *skb)
{
	/* The fallback must not matter: the replay shortcut returns first. */
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	if (setup_udp_wan_ingress_direction_state(IPV4(192,168,20,9),
						  IPV4(10,20,0,9),
						  41008, 8443))
		return TC_ACT_SHOT;
	return do_tproxy_lan_ingress(skb, ETH_HLEN);
}

SEC("tc/check/egress_proof_udp_wan_ingress_replay")
int testcheck_egress_proof_udp_wan_ingress_replay(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE,
				     EGRESS_PROOF_TEST_MARK);
}

SEC("tc/pktgen/egress_proof_tcp_proxy_no_proof")
int testpktgen_egress_proof_tcp_proxy_no_proof(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,0,1), IPV4(8,8,8,8), 23456, 443);
}

SEC("tc/setup/egress_proof_tcp_proxy_no_proof")
int testsetup_egress_proof_tcp_proxy_no_proof(struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_USER_DEFINED_MIN, false);
	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/egress_proof_tcp_proxy_no_proof")
int testcheck_egress_proof_tcp_proxy_no_proof(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, TC_ACT_REDIRECT, 0);
}

SEC("tc/pktgen/egress_proof_tcp_stateless_passthrough_no_proof")
int testpktgen_egress_proof_tcp_stateless_passthrough_no_proof(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,0,1), IPV4(8,8,4,4),
				       23456, 443,
				       false, true, true);
}

SEC("tc/setup/egress_proof_tcp_stateless_passthrough_no_proof")
int testsetup_egress_proof_tcp_stateless_passthrough_no_proof(
	struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_DIRECT, true);
	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/egress_proof_tcp_stateless_passthrough_no_proof")
int testcheck_egress_proof_tcp_stateless_passthrough_no_proof(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, 0);
}

SEC("tc/pktgen/egress_proof_stale_bit_cleared_on_passthrough")
int testpktgen_egress_proof_stale_bit_cleared_on_passthrough(
	struct __sk_buff *skb)
{
	int ret = set_ipv4_tcp_with_flags(skb,
					  IPV4(192,168,0,1), IPV4(8,8,4,4),
					  23456, 443,
					  false, true, true);

	/* A forged/stale proof bit must not survive a passthrough path. */
	skb->mark = EGRESS_PROOF_TEST_MARK;
	return ret;
}

SEC("tc/setup/egress_proof_stale_bit_cleared_on_passthrough")
int testsetup_egress_proof_stale_bit_cleared_on_passthrough(
	struct __sk_buff *skb)
{
	set_routing_fallback(OUTBOUND_DIRECT, true);
	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/check/egress_proof_stale_bit_cleared_on_passthrough")
int testcheck_egress_proof_stale_bit_cleared_on_passthrough(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, 0);
}

static __always_inline int
set_routing_epoch_fallback(__u32 slot, __u8 outbound, bool must)
{
	struct match_set fallback_rule = {};
	__u32 routing_key = slot * MAX_MATCH_SET_LEN;
	__u32 rules_len = 1;

	if (slot >= ROUTING_EPOCH_SLOT_NUM)
		return TC_ACT_SHOT;

	fallback_rule.type = MatchType_Fallback;
	fallback_rule.outbound = outbound;
	fallback_rule.must = must;
	if (bpf_map_update_elem(&routing_map, &routing_key, &fallback_rule,
				BPF_ANY))
		return TC_ACT_SHOT;
	if (bpf_map_update_elem(&routing_meta_map, &slot, &rules_len,
				BPF_ANY))
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

static __always_inline void
fill_ipv4_tuples_key(struct tuples_key *key, __u32 saddr, __u32 daddr,
		     __u16 sport, __u16 dport, __u8 l4proto)
{
	__builtin_memset(key, 0, sizeof(*key));
	key->sip.u6_addr32[2] = bpf_htonl(0xffff);
	key->sip.u6_addr32[3] = bpf_htonl(saddr);
	key->dip.u6_addr32[2] = bpf_htonl(0xffff);
	key->dip.u6_addr32[3] = bpf_htonl(daddr);
	key->sport = bpf_htons(sport);
	key->dport = bpf_htons(dport);
	key->l4proto = l4proto;
}

static __always_inline int
setup_closing_tcp_conn_state(__u32 saddr, __u32 daddr,
			     __u16 sport, __u16 dport,
			     __u8 outbound, __u32 mark,
			     __u64 last_seen_ns)
{
	struct test_routing_cache_ctx *ctx =
		bpf_map_lookup_elem(&test_routing_cache_ctx_map, &zero_key);
	struct conn_state *conn_state =
		bpf_map_lookup_elem(&test_conn_state_scratch_map, &zero_key);

	if (!ctx || !conn_state)
		return TC_ACT_SHOT;

	fill_ipv4_tuples_key(&ctx->key, saddr, daddr, sport, dport,
			     IPPROTO_TCP);
	__builtin_memset(conn_state, 0, sizeof(*conn_state));
	conn_state->is_wan_ingress_direction = false;
	conn_state->state = TCP_STATE_CLOSING;
	conn_state->seen_non_syn = 1;
	conn_state->last_seen_ns = last_seen_ns;
	conn_state->datapath_generation = PARAM.datapath_generation;
	conn_state->meta.data.has_routing = 1;
	conn_state->meta.data.outbound = outbound;
	conn_state->meta.data.mark = mark;
	return bpf_map_update_elem(&conn_state_map, &ctx->key, conn_state,
				   BPF_ANY);
}

static __always_inline int
set_skb_ipv4_tcp_flags(struct __sk_buff *skb, bool syn, bool ack,
		       bool fin, bool rst)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct tcphdr *tcp = data + ETH_HLEN + IP4_HLEN;

	if ((void *)(tcp + 1) > data_end)
		return -1;
	tcp->syn = syn;
	tcp->ack = ack;
	tcp->fin = fin;
	tcp->rst = rst;
	return 0;
}

SEC("tc/pktgen/wan_egress_udp_direct_caches_routing_and_epoch")
int testpktgen_wan_egress_udp_direct_caches_routing_and_epoch(
	struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,30,1), IPV4(1,1,1,1), 41020, 443, 0);
}

SEC("tc/setup/wan_egress_udp_direct_caches_routing_and_epoch")
int testsetup_wan_egress_udp_direct_caches_routing_and_epoch(
	struct __sk_buff *skb)
{
	struct test_routing_cache_ctx *ctx =
		bpf_map_lookup_elem(&test_routing_cache_ctx_map, &zero_key);
	struct conn_state *state;
	__u32 active_slot = 0;
	int ret;

	if (!ctx)
		return TC_ACT_SHOT;
	if (set_routing_epoch_fallback(0, OUTBOUND_DIRECT, false))
		return TC_ACT_SHOT;
	if (bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
				&active_slot, BPF_ANY))
		return TC_ACT_SHOT;

	ret = do_tproxy_wan_egress(skb, ETH_HLEN);
	if (ret != DAE_TC_CONTINUE)
		return TC_ACT_SHOT;

	fill_ipv4_tuples_key(&ctx->key, IPV4(192,168,30,1), IPV4(1,1,1,1),
			     41020, 443, IPPROTO_UDP);
	state = bpf_map_lookup_elem(&conn_state_map, &ctx->key);
	if (!state || !state->meta.data.has_routing ||
	    state->meta.data.outbound != OUTBOUND_DIRECT ||
	    state->meta.data.mark != 0 ||
	    state->routing_epoch_slot != routing_epoch_slot_encode(0))
		return TC_ACT_SHOT;

	/* Sentinel + poisoned slot 0 rule prove packet 2 skips route() and
	 * skips rewriting conn_state metadata on fast-path hit.
	 */
	state->mac[0] = 0xAA;
	if (set_routing_epoch_fallback(0, OUTBOUND_USER_DEFINED_MIN, false))
		return TC_ACT_SHOT;

	ret = do_tproxy_wan_egress(skb, ETH_HLEN);
	state = bpf_map_lookup_elem(&conn_state_map, &ctx->key);
	if (!state || state->mac[0] != 0xAA ||
	    state->meta.data.outbound != OUTBOUND_DIRECT)
		return TC_ACT_SHOT;
	return ret;
}

SEC("tc/check/wan_egress_udp_direct_caches_routing_and_epoch")
int testcheck_wan_egress_udp_direct_caches_routing_and_epoch(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, 0);
}

SEC("tc/pktgen/wan_egress_udp_direct_cache_invalidates_on_epoch_reload")
int testpktgen_wan_egress_udp_direct_cache_invalidates_on_epoch_reload(
	struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,30,2), IPV4(1,1,1,1), 41021, 443, 0);
}

SEC("tc/setup/wan_egress_udp_direct_cache_invalidates_on_epoch_reload")
int testsetup_wan_egress_udp_direct_cache_invalidates_on_epoch_reload(
	struct __sk_buff *skb)
{
	struct tuples_key key;
	struct conn_state *state;
	__u32 slot0 = 0;
	__u32 slot1 = 1;
	int ret;

	if (set_routing_epoch_fallback(0, OUTBOUND_DIRECT, false) ||
	    set_routing_epoch_fallback(1, OUTBOUND_USER_DEFINED_MIN, false))
		return TC_ACT_SHOT;
	if (bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
				&slot0, BPF_ANY))
		return TC_ACT_SHOT;

	ret = do_tproxy_wan_egress(skb, ETH_HLEN);
	if (ret != DAE_TC_CONTINUE)
		return TC_ACT_SHOT;

	fill_ipv4_tuples_key(&key, IPV4(192,168,30,2), IPV4(1,1,1,1),
			     41021, 443, IPPROTO_UDP);
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state || !state->meta.data.has_routing ||
	    state->meta.data.outbound != OUTBOUND_DIRECT ||
	    state->routing_epoch_slot != routing_epoch_slot_encode(0))
		return TC_ACT_SHOT;

	if (bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
				&slot1, BPF_ANY))
		return TC_ACT_SHOT;

	ret = do_tproxy_wan_egress(skb, ETH_HLEN);
	bpf_map_update_elem(&active_routing_epoch_map, &zero_key,
			    &slot0, BPF_ANY);

	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state || !state->meta.data.has_routing ||
	    state->meta.data.outbound != OUTBOUND_USER_DEFINED_MIN ||
	    state->routing_epoch_slot != routing_epoch_slot_encode(1))
		return TC_ACT_SHOT;
	return ret;
}

SEC("tc/check/wan_egress_udp_direct_cache_invalidates_on_epoch_reload")
int testcheck_wan_egress_udp_direct_cache_invalidates_on_epoch_reload(
	struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto_and_track_ipv4(
		skb, IPPROTO_UDP, 1);
}

SEC("tc/pktgen/wan_egress_udp_cached_proxy_skips_metadata_rewrite")
int testpktgen_wan_egress_udp_cached_proxy_skips_metadata_rewrite(
	struct __sk_buff *skb)
{
	return set_ipv4_udp_fastpath_with_dscp(
		skb, IPV4(192,168,30,3), IPV4(10,20,0,1), 41022, 8443, 0);
}

SEC("tc/setup/wan_egress_udp_cached_proxy_skips_metadata_rewrite")
int testsetup_wan_egress_udp_cached_proxy_skips_metadata_rewrite(
	struct __sk_buff *skb)
{
	struct tuples_key key;
	struct conn_state *state;
	int ret;

	if (setup_cached_routing_result_for_proto(
		    IPV4(192,168,30,3), IPV4(10,20,0,1), 41022, 8443,
		    IPPROTO_UDP, OUTBOUND_USER_DEFINED_MIN, TPROXY_MARK))
		return TC_ACT_SHOT;

	fill_ipv4_tuples_key(&key, IPV4(192,168,30,3), IPV4(10,20,0,1),
			     41022, 8443, IPPROTO_UDP);
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state)
		return TC_ACT_SHOT;
	state->mac[0] = 0x5A;

	ret = do_tproxy_wan_egress(skb, ETH_HLEN);
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state || state->mac[0] != 0x5A)
		return TC_ACT_SHOT;
	return ret;
}

SEC("tc/check/wan_egress_udp_cached_proxy_skips_metadata_rewrite")
int testcheck_wan_egress_udp_cached_proxy_skips_metadata_rewrite(
	struct __sk_buff *skb)
{
	return check_redirect_with_listener_l4proto_and_track_ipv4(
		skb, IPPROTO_UDP, 1);
}

SEC("tc/pktgen/tcp_seen_preserves_closing_and_established_state")
int testpktgen_tcp_seen_preserves_closing_and_established_state(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,30,4), IPV4(10,20,0,4),
			    41023, 443);
}

SEC("tc/setup/tcp_seen_preserves_closing_and_established_state")
int testsetup_tcp_seen_preserves_closing_and_established_state(
	struct __sk_buff *skb)
{
	struct tuples_key key;
	struct tcphdr tcph = {};
	struct conn_state *state;
	(void)skb;

	fill_ipv4_tuples_key(&key, IPV4(192,168,30,4), IPV4(10,20,0,4),
			     41023, 443, IPPROTO_TCP);
	tcph.syn = 1;
	state = mark_tcp_seen(&key, &tcph, false, NULL, NULL, NULL, NULL,
			      0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN);
	if (!state || state->seen_non_syn || state->state != TCP_STATE_ACTIVE)
		return TC_ACT_SHOT;

	tcph.syn = 0;
	tcph.ack = 1;
	state = mark_tcp_seen(&key, &tcph, false, NULL, NULL, NULL, NULL,
			      0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN);
	if (!state || !state->seen_non_syn || state->state != TCP_STATE_ACTIVE)
		return TC_ACT_SHOT;

	tcph.fin = 1;
	state = mark_tcp_seen(&key, &tcph, false, NULL, NULL, NULL, NULL,
			      0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN);
	if (!state || state->state != TCP_STATE_CLOSING || !state->seen_non_syn)
		return TC_ACT_SHOT;

	tcph.fin = 0;
	state = mark_tcp_seen(&key, &tcph, false, NULL, NULL, NULL, NULL,
			      0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN);
	if (!state || state->state != TCP_STATE_CLOSING || !state->seen_non_syn)
		return TC_ACT_SHOT;

	bpf_map_delete_elem(&conn_state_map, &key);
	return TC_ACT_OK;
}

SEC("tc/check/tcp_seen_preserves_closing_and_established_state")
int testcheck_tcp_seen_preserves_closing_and_established_state(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, TC_ACT_OK, 0);
}

SEC("tc/pktgen/mac_assoc_learn_throttles_unchanged_updates")
int testpktgen_mac_assoc_learn_throttles_unchanged_updates(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,50,10), IPV4(1,1,1,1),
			    41024, 80);
}

SEC("tc/setup/mac_assoc_learn_throttles_unchanged_updates")
int testsetup_mac_assoc_learn_throttles_unchanged_updates(
	struct __sk_buff *skb)
{
	__u8 mac1[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
	__u8 mac2[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x66 };
	struct ip_mac_assoc_key ip_key = {};
	struct mac_assoc_key mkey1 = {
		.mac = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 },
	};
	struct mac_assoc_key mkey2 = {
		.mac = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x66 },
	};
	struct mac_assoc_key *mapped_mac;
	struct mac_assoc_entry *entry;
	__u64 first_ts = 0;
	int i;
	(void)skb;

	ip_key.ip[10] = 0xff;
	ip_key.ip[11] = 0xff;
	ip_key.ip[12] = 192;
	ip_key.ip[13] = 168;
	ip_key.ip[14] = 50;
	ip_key.ip[15] = 10;

	mac_assoc_learn(mac1, ip_key.ip);
	entry = bpf_map_lookup_elem(&mac_assoc_map, &mkey1);
	if (!entry)
		return TC_ACT_SHOT;
#pragma unroll
	for (i = 0; i < MAC_ASSOC_IP_SLOTS; i++) {
		if (ip16_equal(entry->ips[i].ip, ip_key.ip)) {
			first_ts = entry->ips[i].last_seen_ns;
			break;
		}
	}
	if (!first_ts)
		return TC_ACT_SHOT;

	/* Repeat within 1s: timestamp must remain throttled. */
	mac_assoc_learn(mac1, ip_key.ip);
	entry = bpf_map_lookup_elem(&mac_assoc_map, &mkey1);
	if (!entry)
		return TC_ACT_SHOT;
#pragma unroll
	for (i = 0; i < MAC_ASSOC_IP_SLOTS; i++) {
		if (ip16_equal(entry->ips[i].ip, ip_key.ip)) {
			if (entry->ips[i].last_seen_ns != first_ts)
				return TC_ACT_SHOT;
			entry->ips[i].last_seen_ns = 1;
			break;
		}
	}

	/* After >1s: timestamp refreshes. */
	mac_assoc_learn(mac1, ip_key.ip);
	entry = bpf_map_lookup_elem(&mac_assoc_map, &mkey1);
	if (!entry)
		return TC_ACT_SHOT;
#pragma unroll
	for (i = 0; i < MAC_ASSOC_IP_SLOTS; i++) {
		if (ip16_equal(entry->ips[i].ip, ip_key.ip)) {
			if (entry->ips[i].last_seen_ns <= 1)
				return TC_ACT_SHOT;
			break;
		}
	}

	/* Changing MAC updates ip_mac_assoc_map and migrates IP slot. */
	mac_assoc_learn(mac2, ip_key.ip);
	mapped_mac = bpf_map_lookup_elem(&ip_mac_assoc_map, &ip_key);
	if (!mapped_mac || __builtin_memcmp(mapped_mac->mac, mac2, 6) != 0)
		return TC_ACT_SHOT;
	entry = bpf_map_lookup_elem(&mac_assoc_map, &mkey1);
	if (entry) {
#pragma unroll
		for (i = 0; i < MAC_ASSOC_IP_SLOTS; i++) {
			if (ip16_equal(entry->ips[i].ip, ip_key.ip))
				return TC_ACT_SHOT;
		}
	}
	entry = bpf_map_lookup_elem(&mac_assoc_map, &mkey2);
	if (!entry)
		return TC_ACT_SHOT;
#pragma unroll
	for (i = 0; i < MAC_ASSOC_IP_SLOTS; i++) {
		if (ip16_equal(entry->ips[i].ip, ip_key.ip))
			return TC_ACT_OK;
	}
	return TC_ACT_SHOT;
}

SEC("tc/check/mac_assoc_learn_throttles_unchanged_updates")
int testcheck_mac_assoc_learn_throttles_unchanged_updates(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, TC_ACT_OK, 0);
}

SEC("tc/pktgen/lan_ingress_tcp_closing_proxy_tail_stays_redirected")
int testpktgen_lan_ingress_tcp_closing_proxy_tail_stays_redirected(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,30,10), IPV4(9,9,9,10),
				       41030, 443,
				       false, true, false);
}

SEC("tc/setup/lan_ingress_tcp_closing_proxy_tail_stays_redirected")
int testsetup_lan_ingress_tcp_closing_proxy_tail_stays_redirected(
	struct __sk_buff *skb)
{
	if (setup_closing_tcp_conn_state(IPV4(192,168,30,10), IPV4(9,9,9,10),
					 41030, 443,
					 OUTBOUND_USER_DEFINED_MIN,
					 TPROXY_MARK, bpf_ktime_get_ns()))
		return TC_ACT_SHOT;

	if (set_skb_ipv4_tcp_flags(skb, false, true, true, false))
		return TC_ACT_SHOT;
	if (do_tproxy_lan_ingress(skb, ETH_HLEN) != TC_ACT_REDIRECT)
		return TC_ACT_SHOT;

	if (set_skb_ipv4_tcp_flags(skb, false, false, false, true))
		return TC_ACT_SHOT;
	skb->cb[0] = 0;
	skb->cb[1] = 0;
	if (do_tproxy_lan_ingress(skb, ETH_HLEN) != TC_ACT_REDIRECT)
		return TC_ACT_SHOT;

	if (set_skb_ipv4_tcp_flags(skb, false, true, false, false))
		return TC_ACT_SHOT;
	skb->cb[0] = 0;
	skb->cb[1] = 0;
	return do_tproxy_lan_ingress(skb, ETH_HLEN);
}

SEC("tc/check/lan_ingress_tcp_closing_proxy_tail_stays_redirected")
int testcheck_lan_ingress_tcp_closing_proxy_tail_stays_redirected(
	struct __sk_buff *skb)
{
	return check_redirect_non_syn_tcp(skb);
}

SEC("tc/pktgen/wan_egress_tcp_closing_proxy_tail_stays_redirected")
int testpktgen_wan_egress_tcp_closing_proxy_tail_stays_redirected(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,30,11), IPV4(9,9,9,11),
				       41031, 443,
				       false, true, false);
}

SEC("tc/setup/wan_egress_tcp_closing_proxy_tail_stays_redirected")
int testsetup_wan_egress_tcp_closing_proxy_tail_stays_redirected(
	struct __sk_buff *skb)
{
	if (setup_closing_tcp_conn_state(IPV4(192,168,30,11), IPV4(9,9,9,11),
					 41031, 443,
					 OUTBOUND_USER_DEFINED_MIN,
					 TPROXY_MARK, bpf_ktime_get_ns()))
		return TC_ACT_SHOT;

	if (set_skb_ipv4_tcp_flags(skb, false, true, true, false))
		return TC_ACT_SHOT;
	if (do_tproxy_wan_egress(skb, ETH_HLEN) != TC_ACT_REDIRECT)
		return TC_ACT_SHOT;

	if (set_skb_ipv4_tcp_flags(skb, false, false, false, true))
		return TC_ACT_SHOT;
	skb->cb[0] = 0;
	skb->cb[1] = 0;
	if (do_tproxy_wan_egress(skb, ETH_HLEN) != TC_ACT_REDIRECT)
		return TC_ACT_SHOT;

	if (set_skb_ipv4_tcp_flags(skb, false, true, false, false))
		return TC_ACT_SHOT;
	skb->cb[0] = 0;
	skb->cb[1] = 0;
	return do_tproxy_wan_egress(skb, ETH_HLEN);
}

SEC("tc/check/wan_egress_tcp_closing_proxy_tail_stays_redirected")
int testcheck_wan_egress_tcp_closing_proxy_tail_stays_redirected(
	struct __sk_buff *skb)
{
	return check_redirect_non_syn_tcp(skb);
}

SEC("tc/pktgen/lan_ingress_tcp_closing_syn_reuse_rebuilds")
int testpktgen_lan_ingress_tcp_closing_syn_reuse_rebuilds(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,30,12), IPV4(9,9,9,12),
			    41032, 443);
}

SEC("tc/setup/lan_ingress_tcp_closing_syn_reuse_rebuilds")
int testsetup_lan_ingress_tcp_closing_syn_reuse_rebuilds(
	struct __sk_buff *skb)
{
	struct tuples_key key;
	struct conn_state *state;
	int ret;

	if (setup_closing_tcp_conn_state(IPV4(192,168,30,12), IPV4(9,9,9,12),
					 41032, 443,
					 OUTBOUND_USER_DEFINED_MIN,
					 TPROXY_MARK, bpf_ktime_get_ns()))
		return TC_ACT_SHOT;

	set_routing_fallback(OUTBOUND_DIRECT, true);
	ret = do_tproxy_lan_ingress(skb, ETH_HLEN);

	fill_ipv4_tuples_key(&key, IPV4(192,168,30,12), IPV4(9,9,9,12),
			     41032, 443, IPPROTO_TCP);
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state || state->state != TCP_STATE_ACTIVE ||
	    state->seen_non_syn || !state->meta.data.has_routing ||
	    state->meta.data.outbound != OUTBOUND_DIRECT)
		return TC_ACT_SHOT;
	return ret;
}

SEC("tc/check/lan_ingress_tcp_closing_syn_reuse_rebuilds")
int testcheck_lan_ingress_tcp_closing_syn_reuse_rebuilds(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, 0);
}

SEC("tc/pktgen/wan_egress_tcp_closing_syn_reuse_rebuilds")
int testpktgen_wan_egress_tcp_closing_syn_reuse_rebuilds(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,30,13), IPV4(9,9,9,13),
			    41033, 443);
}

SEC("tc/setup/wan_egress_tcp_closing_syn_reuse_rebuilds")
int testsetup_wan_egress_tcp_closing_syn_reuse_rebuilds(
	struct __sk_buff *skb)
{
	struct tuples_key key;
	struct conn_state *state;
	int ret;

	if (setup_closing_tcp_conn_state(IPV4(192,168,30,13), IPV4(9,9,9,13),
					 41033, 443,
					 OUTBOUND_USER_DEFINED_MIN,
					 TPROXY_MARK, bpf_ktime_get_ns()))
		return TC_ACT_SHOT;

	set_routing_fallback(OUTBOUND_DIRECT, false);
	ret = do_tproxy_wan_egress(skb, ETH_HLEN);

	fill_ipv4_tuples_key(&key, IPV4(192,168,30,13), IPV4(9,9,9,13),
			     41033, 443, IPPROTO_TCP);
	state = bpf_map_lookup_elem(&conn_state_map, &key);
	if (!state || state->state != TCP_STATE_ACTIVE ||
	    state->seen_non_syn || state->meta.data.has_routing)
		return TC_ACT_SHOT;
	return ret;
}

SEC("tc/check/wan_egress_tcp_closing_syn_reuse_rebuilds")
int testcheck_wan_egress_tcp_closing_syn_reuse_rebuilds(
	struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, 0);
}

SEC("tc/pktgen/tcp_closing_future_last_seen_not_expired")
int testpktgen_tcp_closing_future_last_seen_not_expired(
	struct __sk_buff *skb)
{
	return set_ipv4_tcp_with_flags(skb,
				       IPV4(192,168,30,14), IPV4(9,9,9,14),
				       41034, 443,
				       false, true, false);
}

SEC("tc/setup/tcp_closing_future_last_seen_not_expired")
int testsetup_tcp_closing_future_last_seen_not_expired(
	struct __sk_buff *skb)
{
	struct conn_state probe = {};

	probe.state = TCP_STATE_CLOSING;
	probe.last_seen_ns = 1000;
	if (tcp_conn_state_expired(&probe, 999))
		return TC_ACT_SHOT;

	if (setup_closing_tcp_conn_state(IPV4(192,168,30,14), IPV4(9,9,9,14),
					 41034, 443,
					 OUTBOUND_USER_DEFINED_MIN,
					 TPROXY_MARK,
					 bpf_ktime_get_ns() + 1000000000ULL))
		return TC_ACT_SHOT;

	return do_tproxy_lan_ingress(skb, ETH_HLEN);
}

SEC("tc/check/tcp_closing_future_last_seen_not_expired")
int testcheck_tcp_closing_future_last_seen_not_expired(
	struct __sk_buff *skb)
{
	return check_redirect_non_syn_tcp(skb);
}

SEC("tc/pktgen/crash_failsafe_direct_continues")
int testpktgen_crash_failsafe_direct_continues(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,40,1), IPV4(8,8,8,8), 41040, 443);
}

SEC("tc/setup/crash_failsafe_direct_continues")
int testsetup_crash_failsafe_direct_continues(struct __sk_buff *skb)
{
	struct crash_failsafe_state st = {
		.active_tgid = 1234,
		.policy = CRASH_FAILSAFE_DIRECT,
		.armed = 1,
		.triggered = 1,
	};
	struct crash_failsafe_state zero_st = {};
	int ret;

	bpf_map_update_elem(&crash_failsafe_map, &zero_key, &st, BPF_ANY);
	ret = do_tproxy_lan_ingress(skb, ETH_HLEN);
	bpf_map_update_elem(&crash_failsafe_map, &zero_key, &zero_st, BPF_ANY);
	return ret;
}

SEC("tc/check/crash_failsafe_direct_continues")
int testcheck_crash_failsafe_direct_continues(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, DAE_TC_CONTINUE, 0);
}

SEC("tc/pktgen/crash_failsafe_block_drops")
int testpktgen_crash_failsafe_block_drops(struct __sk_buff *skb)
{
	return set_ipv4_tcp(skb, IPV4(192,168,40,2), IPV4(8,8,8,8), 41041, 443);
}

SEC("tc/setup/crash_failsafe_block_drops")
int testsetup_crash_failsafe_block_drops(struct __sk_buff *skb)
{
	struct crash_failsafe_state st = {
		.active_tgid = 1234,
		.policy = CRASH_FAILSAFE_BLOCK,
		.armed = 1,
		.triggered = 1,
	};
	struct crash_failsafe_state zero_st = {};
	int ret;

	bpf_map_update_elem(&crash_failsafe_map, &zero_key, &st, BPF_ANY);
	ret = do_tproxy_lan_ingress(skb, ETH_HLEN);
	bpf_map_update_elem(&crash_failsafe_map, &zero_key, &zero_st, BPF_ANY);
	return ret;
}

SEC("tc/check/crash_failsafe_block_drops")
int testcheck_crash_failsafe_block_drops(struct __sk_buff *skb)
{
	return check_status_and_mark(skb, TC_ACT_SHOT, 0);
}
