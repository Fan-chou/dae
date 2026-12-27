// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>

// +build ignore

// Disable implicit CO-RE from vmlinux.h to bypass bad relocation caused by GCC 15 DTE stripping UAPI structs.
#define BPF_NO_PRESERVE_ACCESS_INDEX 1

#include "headers/errno-base.h"
#include "headers/if_ether_defs.h"
#include "headers/pkt_cls_defs.h"
#include "headers/socket_defs.h"
#include "headers/upai_in6_defs.h"
#include "headers/vmlinux.h"

#include "headers/bpf_core_read.h"
#include "headers/bpf_endian.h"
#include "headers/bpf_helpers.h"
/* bpf_tracing.h (kprobe arg accessors) needs a target arch; mirror the
 * vmlinux.h fallback (x86) unless the build already selects one. */
#if !defined(__TARGET_ARCH_x86) && !defined(__TARGET_ARCH_arm) && \
	!defined(__TARGET_ARCH_arm64) && !defined(__TARGET_ARCH_riscv) && \
	!defined(__TARGET_ARCH_loongarch) &&                              \
	!defined(__TARGET_ARCH_powerpc) && !defined(__TARGET_ARCH_s390) && \
	!defined(__TARGET_ARCH_mips)
#define __TARGET_ARCH_x86
#endif
#include "headers/bpf_tracing.h"
#include "ebpf_sync_defs.h"

// #define __DEBUG_ROUTING
// #define __PRINT_ROUTING_RESULT
// #define __PRINT_SETUP_PROCESS_CONNNECTION
// #define __DEBUG
// #define __UNROLL_ROUTE_LOOP

#ifndef __DEBUG
#undef bpf_printk
#define bpf_printk(...) ((void)0)
#endif
// #define likely(x) x
// #define unlikely(x) x
#define likely(x) __builtin_expect((x), 1)
#define unlikely(x) __builtin_expect((x), 0)
// TC_ACT_UNSPEC and TCX_NEXT are both -1: the shared continuation action for
// classic cls_bpf and TCX multiprogram attachment.
#define DAE_TC_CONTINUE TC_ACT_UNSPEC
#ifndef BIT
#define BIT(nr) (1UL << (nr))
#endif
#ifndef BIT_ULL
#define BIT_ULL(nr) (1ULL << (nr))
#endif

#define IPV6_BYTE_LENGTH 16
#define TASK_COMM_LEN 16

#define PACKET_HOST 0
#define PACKET_OTHERHOST 3

#define NOWHERE_IFINDEX 0

#define MAX_INTERFACE_NUM 256

/* Exact host addresses, maintained from netlink by the control plane. A
 * wildcard UDP socket is not evidence that the packet's destination is local.
 * Keep this map unpinned: each fresh datapath gets its own address snapshot.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, struct in6_addr);
	__type(value, __u8);
} local_addr_map SEC(".maps");
#ifndef MAX_MATCH_SET_LEN
#define MAX_MATCH_SET_LEN \
	(32 * 32) // Should be sync with common/consts/ebpf_sync_spec.json.
#endif
#define ROUTING_EPOCH_SLOT_NUM 2
#define ROUTING_EPOCH_SLOT_UNKNOWN 0
#define ROUTING_EPOCH_SLOT_RESULT_SHIFT 41
#define ROUTING_EPOCH_SLOT_RESULT_MASK 0x3
#define MAX_LPM_SIZE 2048000
#define MAX_LPM_NUM (ROUTING_EPOCH_SLOT_NUM * MAX_MATCH_SET_LEN + 8)
// Sizing of the BPF_F_NO_PREALLOC hash maps below follows the measured cost
// model: the kernel charges max_entries * 16 B for the bucket array at load
// time regardless of use, while live entries cost ~145 B each on top. A
// 2026-10-10 read of a live gateway (223) showed 834 conn_state, 95
// redirect_track, 62 routing_handoff and 0 cookie_pid entries against
// capacities of 262144 / 65536 / 65536 / 65536, i.e. about 9.6 MB of bucket
// arrays for under 1000 entries. Every map keeps >=60x headroom over that
// load, and every map-full path degrades to the slow path with a
// bpf_stats_map overflow counter, so an undersized deployment is observable
// and recoverable instead of fatal. conn_state is also tunable through
// global.bpf_conn_state_map_size.
#define MAX_CONN_STATE_NUM 65536
#define MAX_REDIRECT_TRACK_NUM 16384
#define MAX_ROUTING_HANDOFF_NUM 16384
#define MAX_COOKIE_PID_PNAME_MAPPING_NUM 16384
#define MAX_DOMAIN_ROUTING_NUM 8192
// MAX_TCP_OFFLOAD_NUM bounds concurrent TCP relay offload sessions. Each
// session occupies two fast_sock entries (one per direction).
#define MAX_TCP_OFFLOAD_NUM 16384
#define MAX_ARG_LEN 128
#define IPV6_MAX_EXTENSIONS 8

#define TPROXY_MARK 0x8000000

#define NDP_REDIRECT 137

// Param keys:
static const __u32 zero_key;
static const __u32 one_key = 1;
static const __u32 two_key = 2;

// Outbound Connectivity Map:

// Key format: outbound_id * 6 + domain * 2 + ipversion
// domain: 0=TCP, 1=DNS UDP, 2=data UDP; ipversion: 0=IPv4, 1=IPv6
//
// Value bits:
//   bit0 OUTBOUND_CONN_ALIVE_BIT: new connections may reach userspace
//   bit1 OUTBOUND_KERNEL_DIRECT_BIT: the group's published leaf is builtin
//        direct, so new non-DNS flows can skip tproxy (collapse to
//        OUTBOUND_DIRECT before conn_state is cached). Set only when the
//        selected path is stable (no random) and the leaf is builtin
//        DIRECT; first_alive/min republish on leaf change.

#define OUTBOUND_CONN_ALIVE_BIT 1u
#define OUTBOUND_KERNEL_DIRECT_BIT 2u

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 1536); // 256 outbounds * 3 domains * 2 ipversions
} outbound_connectivity_map SEC(".maps");

// Sockmap:
struct {
	__uint(type, BPF_MAP_TYPE_SOCKMAP);
	__type(key, __u32); // 0 is tcp4, 1 is udp, 2 is tcp6.
	__type(value, __u64); // fd of socket.
	__uint(max_entries, 3);
} listen_socket_map SEC(".maps");

#define CRASH_FAILSAFE_DIRECT 0u
#define CRASH_FAILSAFE_BLOCK 1u

struct crash_failsafe_state {
	__u32 active_tgid;
	__u32 policy;
	__u32 armed;
	__u32 triggered;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct crash_failsafe_state);
	__uint(max_entries, 1);
} crash_failsafe_map SEC(".maps");

static __always_inline bool crash_failsafe_action(int *action)
{
	struct crash_failsafe_state *st =
		bpf_map_lookup_elem(&crash_failsafe_map, &zero_key);

	if (unlikely(st && st->triggered)) {
		*action = st->policy == CRASH_FAILSAFE_BLOCK ?
			  TC_ACT_SHOT : DAE_TC_CONTINUE;
		return true;
	}
	return false;
}

union ip6 {
	__u8 u6_addr8[16];
	__be16 u6_addr16[8];
	__be32 u6_addr32[4];
	__be64 u6_addr64[2];
};

struct redirect_tuple {
	union ip6 sip;
	union ip6 dip;
};

struct redirect_entry {
	__u32 ifindex;
	__u8 smac[6];
	__u8 dmac[6];
	__u8 from_wan;
	__u8 padding[3];
	__u64 last_seen_ns;
};

// redirect_track: reply traffic routing; HASH with timestamp-based cleanup.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct redirect_tuple);
	__type(value, struct redirect_entry);
	__uint(max_entries, MAX_REDIRECT_TRACK_NUM);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} redirect_track SEC(".maps");

#define MAC_ASSOC_IP_SLOTS 8
#define MAC_ASSOC_MAX_ENTRIES 4096

struct mac_assoc_key {
	__u8 mac[6];
	__u8 pad[2];
};

struct mac_assoc_ip {
	__u8 ip[16];
	__u64 last_seen_ns;
};

struct mac_assoc_entry {
	struct mac_assoc_ip ips[MAC_ASSOC_IP_SLOTS];
};

struct ip_mac_assoc_key {
	__u8 ip[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct mac_assoc_key);
	__type(value, struct mac_assoc_entry);
	__uint(max_entries, MAC_ASSOC_MAX_ENTRIES);
} mac_assoc_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ip_mac_assoc_key);
	__type(value, struct mac_assoc_key);
	__uint(max_entries, MAC_ASSOC_MAX_ENTRIES * MAC_ASSOC_IP_SLOTS);
} ip_mac_assoc_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct mac_assoc_entry);
	__uint(max_entries, 1);
} mac_assoc_scratch_map SEC(".maps");

struct ip_port {
	union ip6 ip;
	__be16 port;
};

// routing_result: routing decision for userspace cache and first-packet handoff.
struct routing_result {
	__u32 mark;
	__u8 must;
	__u8 mac[6];
	__u8 outbound;
	__u8 pname[TASK_COMM_LEN];
	__u32 pid;
	__u8 dscp;
	// 0 is unknown; active routing slots 0 and 1 are encoded as 1 and 2.
	__u8 routing_epoch_slot;
	__u16 datapath_generation;
};

static __always_inline __u8 routing_epoch_slot_encode(__u32 slot)
{
	if (slot >= ROUTING_EPOCH_SLOT_NUM)
		return ROUTING_EPOCH_SLOT_UNKNOWN;
	return (__u8)(slot + 1);
}

static __always_inline __u8 routing_epoch_slot_sanitize(__u8 encoded_slot)
{
	return encoded_slot <= ROUTING_EPOCH_SLOT_NUM ? encoded_slot :
		ROUTING_EPOCH_SLOT_UNKNOWN;
}

static __always_inline __u8
routing_epoch_slot_from_route_result(__s64 route_result)
{
	return routing_epoch_slot_sanitize(
		(__u8)(((__u64)route_result >> ROUTING_EPOCH_SLOT_RESULT_SHIFT) &
		       ROUTING_EPOCH_SLOT_RESULT_MASK));
}

struct tuples_key {
	union ip6 sip;
	union ip6 dip;
	__u16 sport;
	__u16 dport;
	__u8 l4proto;
};

struct tuples {
	struct tuples_key five;
	__u8 dscp;
};

struct routing_handoff_entry {
	__u64 last_seen_ns;
	struct routing_result result;
};

struct dae_param {
	__u32 tproxy_port;
	__u32 control_plane_pid;
	__u32 dae0_ifindex;
	__u32 dae_netns_id;
	__u8 dae0peer_mac[6];
	__u8 padding_after_mac[2]; // pad to align use_redirect_peer
	__u8 use_redirect_peer;
	__u8 has_bpf_get_current_task;
	__u16 datapath_generation;
	// dae_socket_mark is set on dae's own sockets (Anyfrom pool) to identify them.
	// When bpf_sk_lookup_* finds a socket, we check this mark to skip dae's own sockets.
	// This prevents false positives in NAT loopback detection for transparent proxying.
	__u32 dae_socket_mark;
	// direct_proof_mark is the single fwmark bit that LAN ingress ORs into
	// skb->mark for packets whose final routing decision is OUTBOUND_DIRECT
	// (see direct_proof_skb_mark). 0 disables it. It lets an external
	// egress guard (e.g. egress-guard's nft prerouting hook) tell packets that
	// dae itself decided to forward directly from packets dae never routed.
	__u32 direct_proof_mark;
};

/* Use const volatile for cilium/ebpf v0.20.0 compatibility.
 * This ensures the variable is placed in .rodata section and
 * can be rewritten from userspace via RewriteConstants. */
const volatile struct dae_param PARAM = {};

/* Runtime-writable flag in .data (defaults to 1 for standalone BPF unit tests
 * and pre-programming traffic). Userspace sets this to 1 when active routing
 * rules include mac() or sip(mac:...) and 0 otherwise so LAN ingress skips
 * mac_assoc_learn completely when MAC association is unused. */
volatile __u32 mac_assoc_enabled = 1;

/* direct_proof_skb_mark returns the skb->mark to use for a packet that dae has
 * just decided (or replayed from cache) to forward directly: the routing mark
 * plus the optional direct-proof bit. Only call it on paths where the final
 * outbound is OUTBOUND_DIRECT and the destination is not FakeIP; passthrough
 * paths that never ran routing must NOT use it.
 */
static __always_inline __u32 direct_proof_skb_mark(__u32 mark)
{
	return mark | PARAM.direct_proof_mark;
}

/* dae_ifindex_map holds the runtime-updatable ifindex of the dae0 device.
 * Unlike PARAM.dae0_ifindex (frozen in .rodata at load time), this ARRAY map
 * can be updated from userspace without reloading the BPF program. This allows
 * hot-recovery when the kernel recreates the netkit/veth device and assigns a
 * new ifindex. BPF falls back to PARAM.dae0_ifindex if the map is uninitialized.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 1);
} dae_ifindex_map SEC(".maps");

/* fast_sock holds the two sockets of every user-space offloaded TCP relay
 * pair. The Go control plane registers each socket under its reversed
 * four-tuple (sip=remote, dip=local, sport=remote_port, dport=local_port),
 * pointing at the peer socket's fd. The sk_skb stream-verdict program
 * tcp_offload_redirect then splices received data between the pair in-kernel.
 * Sockets are automatically deleted from the map once closed.
 */
struct {
	__uint(type, BPF_MAP_TYPE_SOCKHASH);
	__type(key, struct tuples_key);
	__type(value, __u64);
	__uint(max_entries, MAX_TCP_OFFLOAD_NUM * 2);
} fast_sock SEC(".maps");

/* tcp_offload_pause is the backlog fuse: while a key is present, the
 * stream-verdict program passes received data through (SK_PASS) instead of
 * redirecting, so the userspace fallback forwards it while the kernel drains
 * skbs already queued on the peer's egress retry path. Unlike deleting the
 * fast_sock entry, a pause does not tear down the psock (which would drop
 * the queued skbs). Use a non-LRU hash map so memory pressure cannot evict a
 * latched pause key and silently re-enable redirection.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct tuples_key);
	__type(value, __u8);
	__uint(max_entries, MAX_TCP_OFFLOAD_NUM * 2);
} tcp_offload_pause SEC(".maps");

#define TCP_OFFLOAD_PAUSE_NONE 0
#define TCP_OFFLOAD_PAUSE_GO 1
#define TCP_OFFLOAD_PAUSE_BPF_FLOW 2
#define TCP_OFFLOAD_PAUSE_BPF_GLOBAL 3
#define TCP_OFFLOAD_PAUSE_BPF_MEM 4

#define TCP_OFFLOAD_CTRL_FLAG_GLOBAL_BUDGET BIT_ULL(0)
#define TCP_OFFLOAD_CTRL_FLAG_MEM_PRESSURE  BIT_ULL(1)

#define TCP_OFFLOAD_GLOBAL_NOISE_FLOOR (256ULL << 10)
#define TCP_OFFLOAD_MEM_PRESSURE_FLOOR (64ULL << 10)

struct tcp_offload_state_val {
	__u64 tx_base;
	__u64 redirected_bytes;
	__u64 limit_bytes;
	__u64 last_excess;
	__u8 paused;
	__u8 pad[7];
};

struct tcp_offload_ctrl_val {
	__u64 global_budget;
	__u64 go_global_backlog;
	__u64 go_epoch;
	__u64 pause_flags;
};

struct tcp_offload_stats_val {
	__u64 flow_fuses;
	__u64 global_fuses;
	__u64 mem_fuses;
	__u64 burst_epoch;
	__u64 burst_bytes[4];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct tuples_key);
	__type(value, struct tcp_offload_state_val);
	__uint(max_entries, MAX_TCP_OFFLOAD_NUM * 2);
} tcp_offload_state SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct tcp_offload_ctrl_val);
	__uint(max_entries, 1);
} tcp_offload_ctrl SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct tcp_offload_stats_val);
	__uint(max_entries, 1);
} tcp_offload_stats SEC(".maps");

/* tcp_offload_sent counts attempted bytes at the send-function entry,
 * keyed by the skb's reversed four-tuple. Partial writes and retries can
 * overcount; this is diagnostic data, not proof of delivery or queue drain.
 * The Go backlog fuse uses TCP acceptance counters instead.
 * The probe also sees sockets outside dae. Bound their retention by LRU
 * eviction, since only registered pairs have a userspace cleanup callback.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__type(key, struct tuples_key);
	__type(value, __u64);
	__uint(max_entries, MAX_TCP_OFFLOAD_NUM * 2);
} tcp_offload_sent SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct tuples_key);
	__type(value, struct routing_handoff_entry);
	__uint(max_entries, MAX_ROUTING_HANDOFF_NUM);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} routing_handoff_map SEC(".maps");

// Array of LPM tries:
struct lpm_key {
	/* Keep the LPM trie header layout local to avoid unnecessary CO-RE
	 * relocations against struct bpf_lpm_trie_key. The map ABI only
	 * requires prefixlen to be the first u32 in the key. */
	__u32 prefixlen;
	__be32 data[4];
};

struct map_lpm_type {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, MAX_LPM_SIZE);
	__uint(key_size, sizeof(struct lpm_key));
	__uint(value_size, sizeof(__u32));
} unused_lpm_type SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(key_size, sizeof(__u32));
	__uint(max_entries, MAX_LPM_NUM);
	// __uint(pinning, LIBBPF_PIN_BY_NAME);
	__array(values, struct map_lpm_type);
} lpm_array_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 64);
	__uint(key_size, sizeof(struct lpm_key));
	__uint(value_size, sizeof(__u32));
} fakeip_lpm_map SEC(".maps");

static __always_inline bool fakeip_hit_v4(__be32 daddr)
{
	struct lpm_key key = {};
	__u32 *val;

	/* Userspace programs IPv4 prefixes as IPv4-mapped IPv6
	 * (prefixlen = 96 + v4 bits). Lookup must use the same layout as
	 * route()'s lpm_key_daddr: prefixlen 128 + ::ffff:addr. prefixlen 32
	 * with the v4 address in data[0] never matches, so 28.x leaked to WAN.
	 */
	key.prefixlen = 128;
	key.data[2] = bpf_htonl(0x0000ffff);
	key.data[3] = daddr;
	val = bpf_map_lookup_elem(&fakeip_lpm_map, &key);
	return !!val;
}

static __always_inline bool fakeip_hit_v6(const union ip6 *daddr)
{
	struct lpm_key key = {};
	__u32 *val;

	key.prefixlen = 128;
	__builtin_memcpy(key.data, daddr, 16);
	val = bpf_map_lookup_elem(&fakeip_lpm_map, &key);
	return !!val;
}

static __always_inline bool fakeip_hit_dest(const struct tuples *t, __u16 eth_proto)
{
	struct lpm_key key = {};
	__u32 *val;

	key.prefixlen = 128;
	__builtin_memcpy(key.data, &t->five.dip, 16);
	val = bpf_map_lookup_elem(&fakeip_lpm_map, &key);
	(void)eth_proto;
	return !!val;
}

/* Dest-only LPM from the IP header. Used when L4 parse fails, and as a
 * WAN-egress safety net for forwarded packets (those skip the localhost-only
 * wan_egress path and would otherwise leak 28.x/198.18 onto the wire). */
static __always_inline bool fakeip_skb_daddr(struct __sk_buff *skb, __u32 link_h_len)
{
	__u16 eth_proto;
	__u32 ip_off = link_h_len;

	if (link_h_len >= ETH_HLEN) {
		if (bpf_skb_load_bytes(skb, 12, &eth_proto, sizeof(eth_proto)))
			return false;
	} else {
		eth_proto = skb->protocol;
	}
	if (eth_proto == bpf_htons(ETH_P_IP)) {
		__be32 daddr;

		if (bpf_skb_load_bytes(skb, ip_off + 16, &daddr, sizeof(daddr)))
			return false;
		return fakeip_hit_v4(daddr);
	}
	if (eth_proto == bpf_htons(ETH_P_IPV6)) {
		union ip6 daddr = {};

		if (bpf_skb_load_bytes(skb, ip_off + 24, &daddr, sizeof(daddr)))
			return false;
		return fakeip_hit_v6(&daddr);
	}
	return false;
}

struct fakeip_icmphdr {
	__u8 type;
	__u8 code;
	__be16 checksum;
	__be16 id;
	__be16 seq;
};

#ifndef IPPROTO_ICMP
#define IPPROTO_ICMP 1
#endif
#ifndef ICMP_ECHO
#define ICMP_ECHO 8
#endif
#ifndef ICMP_ECHOREPLY
#define ICMP_ECHOREPLY 0
#endif
#ifndef ICMPV6_ECHO_REQUEST
#define ICMPV6_ECHO_REQUEST 128
#endif
#ifndef ICMPV6_ECHO_REPLY
#define ICMPV6_ECHO_REPLY 129
#endif

static __noinline int fakeip_swap_eth(struct __sk_buff *skb, __u32 link_h_len)
{
	__u8 smac[6];
	__u8 dmac[6];

	if (link_h_len < ETH_HLEN)
		return 0;
	if (bpf_skb_load_bytes(skb, 0, dmac, 6))
		return -1;
	if (bpf_skb_load_bytes(skb, 6, smac, 6))
		return -1;
	if (bpf_skb_store_bytes(skb, 0, smac, 6, 0))
		return -1;
	if (bpf_skb_store_bytes(skb, 6, dmac, 6, 0))
		return -1;
	return 0;
}

static __noinline int fakeip_icmp4_echo_reply(struct __sk_buff *skb,
					      __u32 link_h_len)
{
	struct iphdr iph;
	struct fakeip_icmphdr icmph;
	__u32 ip_off = link_h_len;
	__u32 icmp_off;
	__be32 tmp;

	if (bpf_skb_load_bytes(skb, ip_off, &iph, sizeof(iph)))
		return TC_ACT_SHOT;
	if (iph.ihl < 5)
		return TC_ACT_SHOT;
	icmp_off = ip_off + (iph.ihl << 2);
	if (bpf_skb_load_bytes(skb, icmp_off, &icmph, sizeof(icmph)))
		return TC_ACT_SHOT;
	if (icmph.type != ICMP_ECHO || icmph.code != 0)
		return TC_ACT_SHOT;
	if (fakeip_swap_eth(skb, link_h_len))
		return TC_ACT_SHOT;
	tmp = iph.saddr;
	if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct iphdr, saddr),
				&iph.daddr, 4, 0))
		return TC_ACT_SHOT;
	if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct iphdr, daddr),
				&tmp, 4, 0))
		return TC_ACT_SHOT;
	if (bpf_l4_csum_replace(skb, icmp_off + offsetof(struct fakeip_icmphdr, checksum),
				bpf_htons((ICMP_ECHO << 8)), 0, 2))
		return TC_ACT_SHOT;
	{
		__u8 type = ICMP_ECHOREPLY;

		if (bpf_skb_store_bytes(skb, icmp_off, &type, 1, 0))
			return TC_ACT_SHOT;
	}
	return bpf_redirect(skb->ifindex, 0);
}

static __noinline int fakeip_icmp6_echo_reply(struct __sk_buff *skb,
					      __u32 link_h_len, __u32 icmp_off)
{
	struct ipv6hdr ip6h;
	struct fakeip_icmphdr icmph;
	__u32 ip_off = link_h_len;
	union {
		struct in6_addr a;
		__u8 b[16];
	} tmp;

	if (icmp_off < ip_off + sizeof(ip6h) ||
	    bpf_skb_load_bytes(skb, ip_off, &ip6h, sizeof(ip6h)))
		return TC_ACT_SHOT;
	if (bpf_skb_load_bytes(skb, icmp_off, &icmph, sizeof(icmph)))
		return TC_ACT_SHOT;
	if (icmph.type != ICMPV6_ECHO_REQUEST || icmph.code != 0)
		return TC_ACT_SHOT;
	if (fakeip_swap_eth(skb, link_h_len))
		return TC_ACT_SHOT;
	__builtin_memcpy(&tmp.a, &ip6h.saddr, 16);
	if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct ipv6hdr, saddr),
				&ip6h.daddr, 16, 0))
		return TC_ACT_SHOT;
	if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct ipv6hdr, daddr),
				&tmp.a, 16, 0))
		return TC_ACT_SHOT;
	if (bpf_l4_csum_replace(skb,
				icmp_off + offsetof(struct fakeip_icmphdr, checksum),
				bpf_htons((ICMPV6_ECHO_REQUEST << 8)),
				bpf_htons((ICMPV6_ECHO_REPLY << 8)), 2))
		return TC_ACT_SHOT;
	{
		__u8 type = ICMPV6_ECHO_REPLY;

		if (bpf_skb_store_bytes(skb, icmp_off, &type, 1, 0))
			return TC_ACT_SHOT;
	}
	return bpf_redirect(skb->ifindex, 0);
}

static __always_inline int fakeip_lan_non_tcpudp(struct __sk_buff *skb,
						 __u32 link_h_len, __u16 eth_proto,
						 __u8 ip_proto, __u8 l4proto, __u32 icmp6_off)
{
	if (eth_proto == bpf_htons(ETH_P_IP) && ip_proto == IPPROTO_ICMP)
		return fakeip_icmp4_echo_reply(skb, link_h_len);
	if (eth_proto == bpf_htons(ETH_P_IPV6) && l4proto == IPPROTO_ICMPV6)
		return fakeip_icmp6_echo_reply(skb, link_h_len, icmp6_off);
	return TC_ACT_SHOT;
}

struct port_range {
	__u16 port_start;
	__u16 port_end;
};

/*
 * Rule is like as following:
 *
 * domain(geosite:cn, suffix: google.com) && l4proto(tcp) -> my_group
 *
 * pseudocode: domain(geosite:cn || suffix:google.com) && l4proto(tcp) ->
 * my_group
 *
 * A match_set can be: IP set geosite:cn, suffix google.com, tcp proto
 */
struct match_set {
	union {
		__u8 __value[16]; // Placeholder for bpf2go.

		__u32 index;
		struct port_range port_range;
		enum L4ProtoType l4proto_type;
		enum IpVersionType ip_version;
		__u32 pname[TASK_COMM_LEN / 4];
		__u8 dscp;
	};
	__u8 not; // Subrule inversion flag.
	enum MatchType type;
	__u8 outbound; // User-defined value range is [0, 252].
	__u8 must;
	__u32 mark;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, struct match_set);
	__uint(max_entries, ROUTING_EPOCH_SLOT_NUM * MAX_MATCH_SET_LEN);
	// __uint(pinning, LIBBPF_PIN_BY_NAME);
} routing_map SEC(".maps");

// Each slot holds the active routing rules length for that epoch.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, ROUTING_EPOCH_SLOT_NUM);
} routing_meta_map SEC(".maps");

// key=0: active routing epoch slot. The zero-initialized value selects slot 0.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u32);
	__uint(max_entries, 1);
} active_routing_epoch_map SEC(".maps");

// Slot-to-policy-epoch metadata. It is populated before the slot is published.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, ROUTING_EPOCH_SLOT_NUM);
} routing_epoch_map SEC(".maps");

struct domain_routing {
	__u32 bitmap[MAX_MATCH_SET_LEN / 32];
	__u8 ambiguous;
	__u8 pad[3];
};

struct routing_epoch_ip {
	__u32 slot;
	__be32 addr[4];
};

// domain_routing_map: epoch+address → routing bitmap cache (HASH, no LRU).
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct routing_epoch_ip);
	__type(value, struct domain_routing);
	__uint(max_entries, ROUTING_EPOCH_SLOT_NUM * MAX_DOMAIN_ROUTING_NUM);
} domain_routing_map SEC(".maps");

struct ip_port_proto {
	__u32 ip[4];
	__be16 port;
	__u8 proto;
};

struct pid_pname {
	__u64 last_seen_ns;
	__u32 pid;
	char pname[TASK_COMM_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, __u64);
	__type(value, struct pid_pname);
	__uint(max_entries, MAX_COOKIE_PID_PNAME_MAPPING_NUM);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} cookie_pid_map SEC(".maps");

// conn_state: shared TCP/UDP connection state with embedded routing.
union routing_meta {
	struct {
		__u32 mark;
		__u8 outbound;
		__u8 must;
		__u8 dscp;
		__u8 has_routing;
	} data;
	__u64 raw;
} __attribute__((aligned(8)));

static __always_inline union routing_meta
build_routing_meta(__u8 outbound, __u32 mark, __u8 must, __u8 dscp)
{
	union routing_meta meta = { 0 };

	meta.data.outbound = outbound;
	meta.data.mark = mark;
	meta.data.must = must;
	meta.data.dscp = dscp;
	meta.data.has_routing = 1;
	return meta;
}

static __always_inline void
publish_routing_meta(union routing_meta *dst, union routing_meta meta)
{
	/* Publish routing only after side fields (mac/pname/pid) are ready.
	 *
	 * barrier() is a COMPILER-ONLY fence: it orders the generated machine
	 * code but emits no CPU fence, so the store-release guarantee is
	 * architecture-dependent. On strongly ordered targets (x86 TSO) the
	 * prior writes to mac/pname/pid are observed before has_routing=1.
	 * On weakly ordered targets a reader that observes has_routing=1 may
	 * briefly read stale side fields. This is an accepted trade-off: the
	 * side fields are advisory per-flow metadata consumed through the
	 * conn_state cache domain, the window is a single first-packet
	 * publication, and a full __sync_synchronize() fence in this hot path
	 * would need verification across the whole kernel matrix before it
	 * could be considered.
	 */
	barrier();
	*(volatile __u64 *)&dst->raw = meta.raw;
}

static __always_inline bool bpf_sock_is_dae_socket(const struct bpf_sock *sk)
{
	if (!sk || !PARAM.dae_socket_mark)
		return false;

	struct bpf_sock *fullsock = bpf_sk_fullsock((struct bpf_sock *)sk);

	return fullsock && fullsock->mark == PARAM.dae_socket_mark;
}

struct conn_state {
	// For each flow (echo symmetric path), note the original flow direction.
	// Mark as true if traffic go through wan ingress.
	// For traffic from lan that go through wan ingress, dae parse them in lan egress
	bool is_wan_ingress_direction;

	// TCP state. UDP entries leave this as TCP_STATE_ACTIVE.
	__u8 state;

	// Use the existing alignment gap before last_seen_ns. Slots can be
	// reused while an idle UDP decision is still cached.
	__u32 udp_policy_epoch;

	// Last seen timestamp in nanoseconds (bpf_ktime_get_ns()).
	// Userspace janitor periodically cleans up expired entries by protocol.
	__u64 last_seen_ns;

	// Embedded routing decision result for this flow.
	// This avoids a separate routing_tuples_map lookup and ensures consistency.
	union routing_meta meta;
	__u8 mac[6];               // Next hop MAC for redirected packets
	__u8 padding[2];           // Alignment
	__u8 pname[TASK_COMM_LEN]; // Process name (for WAN egress; empty for LAN)
	__u32 pid;                 // Process ID (for WAN egress; 0 for LAN)
	// 0 is unknown; active routing slots 0 and 1 are encoded as 1 and 2.
	__u8 routing_epoch_slot;
	// Cilium-style CT: 0 = only SYN seen (short idle timeout); 1 = a non-SYN
	// packet was observed (established). Reuses the former padding_after_pid
	// byte so the conn_state ABI size and later field offsets stay put.
	__u8 seen_non_syn;
	__u16 datapath_generation;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, MAX_CONN_STATE_NUM);
	__type(key, struct tuples_key);
	__type(value, struct conn_state);
	__uint(pinning, LIBBPF_PIN_BY_NAME);  // Loader may override pinning on cold start.
	__uint(map_flags, BPF_F_NO_PREALLOC);
} conn_state_map SEC(".maps");

// A remote datagram alone must not reserve an outbound conntrack slot.
// Keep only a bounded hint until a local or forwarded reply is observed.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct tuples_key);
	__type(value, __u64);
} udp_reply_hints SEC(".maps");

// key=0: UDP conn overflow count; key=1: TCP conn overflow count.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 2);
} bpf_stats_map SEC(".maps");

enum bpf_stats_key {
	BPF_STATS_UDP_CONN_OVERFLOW = 0,
	BPF_STATS_TCP_CONN_OVERFLOW = 1,
};

// alive_block_rate_map rate-limits DAE_EVENT_BLOCKED_ALIVE emission per
// outbound: key = outbound id, value = last emission time (CLOCK_MONOTONIC ns).
// Without this, an outbound that is not alive would emit one event per blocked
// packet and flood the ringbuf until the periodic health check recovers it.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 256);
} alive_block_rate_map SEC(".maps");

// Events delivered to userspace via ring buffer.
enum dae_event_type {
	DAE_EVENT_BLOCKED = 0,       // Connection blocked (OUTBOUND_BLOCK)
	DAE_EVENT_UDP_CONN_OVERFLOW = 1, // UDP conn state map overflow
	DAE_EVENT_TCP_CONN_OVERFLOW = 2, // TCP conn state map overflow
	DAE_EVENT_BLOCKED_ALIVE = 3, // Connection blocked (outbound not alive)
};

struct dae_event {
	__u64 timestamp;
	__u32 type;
	__u32 pid;
	__u8 pname[16];
	__u8 outbound;
	__u8 l4proto;
	__u8 pad[2];
	__u32 sip[4];
	__u32 dip[4];
	__u16 sport;
	__u16 dport;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);  // 256KB ring buffer
} event_ringbuf SEC(".maps");

// TCP connection state constants.
enum tcp_state {
	TCP_STATE_ACTIVE = 0,
	TCP_STATE_CLOSING = 1,  // FIN or RST seen
};

// Parsed header state; lives in per-CPU scratch map to stay under 512-byte stack.
struct parse_transport_ctx {
	struct ethhdr ethh;
	struct iphdr iph;
	struct ipv6hdr ipv6h;
	struct icmp6hdr icmp6h;
	__u32 icmp6_off;
	struct tcphdr tcph;
	struct udphdr udph;
	__u8 ihl;
	__u8 l4proto;
	__u8 listener_l4proto;
	__u8 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct parse_transport_ctx);
	__uint(max_entries, 1);
} parse_ctx_scratch_map SEC(".maps");

// Functions:

static __always_inline int
send_dae_event(__u32 type, __u32 pid, const char *pname, __u8 outbound,
	       __u8 l4proto, const __u32 *sip, const __u32 *dip,
	       __u16 sport, __u16 dport)
{
	struct dae_event e = {};

	e.timestamp = bpf_ktime_get_ns();
	e.type = type;
	e.pid = pid;
	e.outbound = outbound;
	e.l4proto = l4proto;
	e.sport = sport;
	e.dport = dport;

	if (pname)
		__builtin_memcpy(e.pname, pname, 16);

	if (sip)
		__builtin_memcpy(e.sip, sip, 16);

	if (dip)
		__builtin_memcpy(e.dip, dip, 16);

	return bpf_ringbuf_output(&event_ringbuf, &e, sizeof(e), 0);
}

// send_blocked_alive_event emits DAE_EVENT_BLOCKED_ALIVE at most once per
// second per outbound. The rate limit keeps a dead outbound from flooding the
// ringbuf with one event per blocked packet while the periodic health check is
// still recovering it. Returns true when an event was actually emitted.
static __always_inline bool
send_blocked_alive_event(__u8 outbound, __u8 l4proto, const __u32 *sip,
			 const __u32 *dip, __u16 sport, __u16 dport)
{
	__u32 key = (__u32)outbound;
	__u64 *last = bpf_map_lookup_elem(&alive_block_rate_map, &key);

	if (!last)
		return false;

	__u64 now = bpf_ktime_get_ns();
	__u64 old = *last;

	if (now - old < 1000000000ULL)  // 1s
		return false;
	/* CAS makes the read-modify-write atomic: concurrent CPUs blocked on the
	 * same outbound all read the same old timestamp and only one wins the
	 * update, so the 1s-per-outbound limit holds under multi-CPU datapath.
	 */
	if (__sync_val_compare_and_swap(last, old, now) != old)
		return false;

	send_dae_event(DAE_EVENT_BLOCKED_ALIVE, 0, NULL, outbound, l4proto,
		       sip, dip, sport, dport);
	return true;
}

// Keep ring buffer event construction off the routing stack.
static __noinline void wan_blocked_alive_event(__u8 outbound, const struct tuples *tuples)
{
	send_blocked_alive_event(outbound, tuples->five.l4proto,
				 tuples->five.sip.u6_addr32, tuples->five.dip.u6_addr32,
				 tuples->five.sport, tuples->five.dport);
}

static __always_inline __u8 ipv4_get_dscp(const struct iphdr *iph)
{
	return (iph->tos & 0xfc) >> 2;
}

static __always_inline __u8 ipv6_get_dscp(const struct ipv6hdr *ipv6h)
{
	const __u8 *version_and_tc = (const __u8 *)ipv6h;

	/* Read DSCP from raw bytes to avoid bitfield layout variability. */
	return ((version_and_tc[0] & 0x0f) << 2) | (version_and_tc[1] >> 6);
}

static __always_inline void
get_tuples(const struct __sk_buff *skb, struct tuples *tuples,
	   const struct iphdr *iph, const struct ipv6hdr *ipv6h,
	   const struct tcphdr *tcph, const struct udphdr *udph, __u8 l4proto)
{
	__builtin_memset(tuples, 0, sizeof(*tuples));
	tuples->five.l4proto = l4proto;

	// Both iph and ipv6h are stack-allocated; check version field.
	if (iph->version == 4) {
		tuples->five.sip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		tuples->five.sip.u6_addr32[3] = iph->saddr;

		tuples->five.dip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		tuples->five.dip.u6_addr32[3] = iph->daddr;

		tuples->dscp = ipv4_get_dscp(iph);

	} else {
		// IPv6
		__builtin_memcpy(&tuples->five.dip, &ipv6h->daddr,
				 IPV6_BYTE_LENGTH);
		__builtin_memcpy(&tuples->five.sip, &ipv6h->saddr,
				 IPV6_BYTE_LENGTH);

		tuples->dscp = ipv6_get_dscp(ipv6h);
	}
	if (l4proto == IPPROTO_TCP && tcph) {
		tuples->five.sport = tcph->source;
		tuples->five.dport = tcph->dest;
	} else if (udph) {
		tuples->five.sport = udph->source;
		tuples->five.dport = udph->dest;
	}
}

static __always_inline bool equal16(const __be32 x[4], const __be32 y[4])
{
	return ((__be64 *)x)[0] == ((__be64 *)y)[0] &&
	       ((__be64 *)x)[1] == ((__be64 *)y)[1];
}

#include "include/ipv6_ext.h"

#define PARSE_FRAGMENT 2

static __always_inline __u8
tcp_listener_l4proto(const struct tcphdr *tcph)
{
	return tcph && tcph->syn && !tcph->ack ? IPPROTO_TCP : 0;
}

// Without an L2 header the verifier places the IP header at NET_IP_ALIGN (2),
// so a field at a multiple of 4 sits at 2 mod 4 and strict-alignment kernels
// reject a 4-byte load of it. On that path pkt_load32 reads such a field as two
// 2-byte halves, and pkt_load16 reads 2-byte fields as volatile so clang cannot
// fuse neighbouring halves into one such 4-byte load.
static __always_inline __u16 pkt_load16(const void *p, __u32 link_h_len)
{
	if (link_h_len == ETH_HLEN)
		return *(const __u16 *)p;
	return *(const volatile __u16 *)p;
}

static __always_inline __u32 pkt_load32(const void *p, __u32 link_h_len)
{
	union {
		__u16 half[2];
		__u32 word;
	} v;

	if (link_h_len == ETH_HLEN)
		return *(const __u32 *)p;
	v.half[0] = pkt_load16(p, link_h_len);
	v.half[1] = pkt_load16((const __u16 *)p + 1, link_h_len);
	return v.word;
}

// Fast-path packet parsing via bpf_skb_pull_data + direct access.
// Returns 0 on success, -1 for slow-path fallback, -EFAULT for malformed.
static __always_inline int
parse_transport_fast(struct __sk_buff *skb, __u32 link_h_len,
		     struct parse_transport_ctx *ctx)
{
	struct ethhdr *ethh = &ctx->ethh;
	struct iphdr *iph = &ctx->iph;
	struct ipv6hdr *ipv6h = &ctx->ipv6h;
	struct icmp6hdr *icmp6h = &ctx->icmp6h;
	struct tcphdr *tcph = &ctx->tcph;
	struct udphdr *udph = &ctx->udph;
	__u8 *ihl = &ctx->ihl;
	__u8 *l4proto = &ctx->l4proto;
	__u8 *listener_l4proto = &ctx->listener_l4proto;

	void *data, *data_end;
	__u32 offset = 0;

	*ihl = 0;
	*l4proto = 0;
	*listener_l4proto = 0;
	__builtin_memset(ethh, 0, sizeof(struct ethhdr));
	__builtin_memset(iph, 0, sizeof(struct iphdr));
	__builtin_memset(ipv6h, 0, sizeof(struct ipv6hdr));
	ctx->icmp6_off = 0;
	__builtin_memset(icmp6h, 0, sizeof(struct icmp6hdr));
	__builtin_memset(tcph, 0, sizeof(struct tcphdr));
	__builtin_memset(udph, 0, sizeof(struct udphdr));

	// Pull up to 128 bytes: eth(14)+IP(20)+TCP(20)+options. Larger sizes hurt verifier.
	// Clamp to skb->len so small packets (<128B, e.g. SYN/SYN-ACK/ACK/DNS) stay on the fast path.
#define HEADER_PULL_SIZE 128
	__u32 pull_len = skb->len < HEADER_PULL_SIZE ? skb->len : HEADER_PULL_SIZE;

	if (pull_len == 0 || bpf_skb_pull_data(skb, pull_len))
		return -1;

	data = (void *)(long)skb->data;
	data_end = (void *)(long)skb->data_end;

	// Parse Ethernet header (or L3-only)
	if (link_h_len == ETH_HLEN) {
		struct ethhdr *eth_ptr = data;

		if ((void *)(eth_ptr + 1) > data_end)
			return -1;

		ethh->h_proto = eth_ptr->h_proto;
		ethh->h_dest[0] = eth_ptr->h_dest[0];
		ethh->h_dest[1] = eth_ptr->h_dest[1];
		ethh->h_dest[2] = eth_ptr->h_dest[2];
		ethh->h_dest[3] = eth_ptr->h_dest[3];
		ethh->h_dest[4] = eth_ptr->h_dest[4];
		ethh->h_dest[5] = eth_ptr->h_dest[5];
		ethh->h_source[0] = eth_ptr->h_source[0];
		ethh->h_source[1] = eth_ptr->h_source[1];
		ethh->h_source[2] = eth_ptr->h_source[2];
		ethh->h_source[3] = eth_ptr->h_source[3];
		ethh->h_source[4] = eth_ptr->h_source[4];
		ethh->h_source[5] = eth_ptr->h_source[5];
		offset += sizeof(struct ethhdr);
	} else {
		ethh->h_proto = skb->protocol;
	}

	// Parse IP header
	if (ethh->h_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph_ptr = data + offset;

		if ((void *)(iph_ptr + 1) > data_end)
			return -1;
		// Malformed IP header: ihl < 5 is invalid, no point falling back
		if (iph_ptr->ihl < 5)
			return -EFAULT;

		// Copy saddr/daddr early so get_tuples() works for PARSE_FRAGMENT.
		iph->version = iph_ptr->version;
		iph->ihl = iph_ptr->ihl;
		iph->tos = iph_ptr->tos;
		iph->protocol = iph_ptr->protocol;
		iph->saddr = pkt_load32(&iph_ptr->saddr, link_h_len);
		iph->daddr = pkt_load32(&iph_ptr->daddr, link_h_len);
		*ihl = iph_ptr->ihl;
		*l4proto = iph_ptr->protocol;

		__u32 ip_hdr_len = iph_ptr->ihl * 4;
		__u32 l4_offset = offset + ip_hdr_len;

		// First fragment carries L4 header; non-initial fragments fall back.
		__u16 frag_off = bpf_ntohs(pkt_load16(&iph_ptr->frag_off, link_h_len));

		if ((frag_off & 0x1FFF) != 0)
			return PARSE_FRAGMENT;

		switch (iph->protocol) {
		case IPPROTO_TCP: {
			struct tcphdr *tcph_ptr = data + l4_offset;

			if ((void *)(tcph_ptr + 1) > data_end)
				return -1;
			tcph->source = pkt_load16(&tcph_ptr->source, link_h_len);
			tcph->dest = pkt_load16(&tcph_ptr->dest, link_h_len);
			tcph->seq = pkt_load32(&tcph_ptr->seq, link_h_len);
			tcph->ack_seq = pkt_load32(&tcph_ptr->ack_seq, link_h_len);
			tcph->doff = tcph_ptr->doff;
			tcph->rst = tcph_ptr->rst;
			tcph->syn = tcph_ptr->syn;
			tcph->ack = tcph_ptr->ack;
			tcph->fin = tcph_ptr->fin;
			tcph->window = pkt_load16(&tcph_ptr->window, link_h_len);
			*listener_l4proto = tcp_listener_l4proto(tcph_ptr);
			return 0;
		}
		case IPPROTO_UDP: {
			struct udphdr *udph_ptr = data + l4_offset;

			if ((void *)(udph_ptr + 1) > data_end)
				return -1;
			udph->source = pkt_load16(&udph_ptr->source, link_h_len);
			udph->dest = pkt_load16(&udph_ptr->dest, link_h_len);
			udph->len = pkt_load16(&udph_ptr->len, link_h_len);
			udph->check = pkt_load16(&udph_ptr->check, link_h_len);
			*listener_l4proto = IPPROTO_UDP;
			return 0;
		}
		default:
			return 1;
		}
	}

	if (ethh->h_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ipv6h_ptr = data + offset;

		if ((void *)(ipv6h_ptr + 1) > data_end)
			return -1;

		/* Preserve version, traffic class, and flow label for DSCP extraction. */
		__u32 ipv6h_word0 = pkt_load32(ipv6h_ptr, link_h_len);

		__builtin_memcpy(ipv6h, &ipv6h_word0, 4);
		ipv6h->nexthdr = ipv6h_ptr->nexthdr;
		ipv6h->payload_len = pkt_load16(&ipv6h_ptr->payload_len, link_h_len);
		__u32 *saddr_dst = (__u32 *)ipv6h->saddr.in6_u.u6_addr32;
		const __u32 *saddr_src = (const __u32 *)ipv6h_ptr->saddr.in6_u.u6_addr32;

		saddr_dst[0] = pkt_load32(&saddr_src[0], link_h_len);
		saddr_dst[1] = pkt_load32(&saddr_src[1], link_h_len);
		saddr_dst[2] = pkt_load32(&saddr_src[2], link_h_len);
		saddr_dst[3] = pkt_load32(&saddr_src[3], link_h_len);
		__u32 *daddr_dst = (__u32 *)ipv6h->daddr.in6_u.u6_addr32;
		const __u32 *daddr_src = (const __u32 *)ipv6h_ptr->daddr.in6_u.u6_addr32;

		daddr_dst[0] = pkt_load32(&daddr_src[0], link_h_len);
		daddr_dst[1] = pkt_load32(&daddr_src[1], link_h_len);
		daddr_dst[2] = pkt_load32(&daddr_src[2], link_h_len);
		daddr_dst[3] = pkt_load32(&daddr_src[3], link_h_len);

		*l4proto = ipv6h_ptr->nexthdr;
		*ihl = sizeof(struct ipv6hdr) / 4;
		offset += sizeof(struct ipv6hdr);

		__u8 nexthdr = ipv6h_ptr->nexthdr;
		const __u8 *ext_hdr;

		for (int i = 0; i < IPV6_MAX_EXTENSIONS; i++) {
			if (nexthdr == IPPROTO_NONE)
				return -EFAULT;
			if (nexthdr == IPPROTO_FRAGMENT) {
				// First fragment still has L4; non-initial falls back.
				struct frag_hdr *fragh = data + offset;

				if ((void *)(fragh + 1) > data_end)
					return -1;
				__u16 frag_off = bpf_ntohs(
					pkt_load16(&fragh->frag_off, link_h_len));

				nexthdr = fragh->nexthdr;
				*l4proto = nexthdr;
				offset += sizeof(*fragh);
				if ((frag_off & 0xFFF8) != 0)
					return PARSE_FRAGMENT;
				continue;
			}
			if (!is_extension_header(nexthdr))
				break;

			ext_hdr = data + offset;
			if ((void *)(ext_hdr + 2) > data_end)
				return -1;

			__u8 cur_hdr = nexthdr;

			nexthdr = ext_hdr[0];
			offset += ipv6_exthdr_len(cur_hdr, ext_hdr[1]);
			*l4proto = nexthdr;
		}

		if (is_extension_header(nexthdr))
			return -EFAULT;

		// L4 parsing for IPv6
		switch (nexthdr) {
		case IPPROTO_TCP: {
			struct tcphdr *tcph_ptr = data + offset;

			if ((void *)(tcph_ptr + 1) > data_end)
				return -1;
			tcph->source = pkt_load16(&tcph_ptr->source, link_h_len);
			tcph->dest = pkt_load16(&tcph_ptr->dest, link_h_len);
			tcph->seq = pkt_load32(&tcph_ptr->seq, link_h_len);
			tcph->ack_seq = pkt_load32(&tcph_ptr->ack_seq, link_h_len);
			tcph->doff = tcph_ptr->doff;
			tcph->rst = tcph_ptr->rst;
			tcph->syn = tcph_ptr->syn;
			tcph->ack = tcph_ptr->ack;
			tcph->fin = tcph_ptr->fin;
			tcph->window = pkt_load16(&tcph_ptr->window, link_h_len);
			*listener_l4proto = tcp_listener_l4proto(tcph_ptr);
			return 0;
		}
		case IPPROTO_UDP: {
			struct udphdr *udph_ptr = data + offset;

			if ((void *)(udph_ptr + 1) > data_end)
				return -1;
			udph->source = pkt_load16(&udph_ptr->source, link_h_len);
			udph->dest = pkt_load16(&udph_ptr->dest, link_h_len);
			udph->len = pkt_load16(&udph_ptr->len, link_h_len);
			udph->check = pkt_load16(&udph_ptr->check, link_h_len);
			*listener_l4proto = IPPROTO_UDP;
			return 0;
		}
		case IPPROTO_ICMPV6: {
			struct icmp6hdr *icmp6h_ptr = data + offset;

			if ((void *)(icmp6h_ptr + 1) > data_end)
				return -1;
			ctx->icmp6_off = offset;
			icmp6h->icmp6_type = icmp6h_ptr->icmp6_type;
			icmp6h->icmp6_code = icmp6h_ptr->icmp6_code;
			return 0;
		}
		default:
			return 1;
		}
	}

	return 1;
}

// Slow-path fallback using bpf_skb_load_bytes.
static __always_inline int
parse_transport_slow(struct __sk_buff *skb, __u32 link_h_len,
		     struct parse_transport_ctx *ctx)
{
	struct ethhdr *ethh = &ctx->ethh;
	struct iphdr *iph = &ctx->iph;
	struct ipv6hdr *ipv6h = &ctx->ipv6h;
	struct icmp6hdr *icmp6h = &ctx->icmp6h;
	struct tcphdr *tcph = &ctx->tcph;
	struct udphdr *udph = &ctx->udph;
	__u8 *ihl = &ctx->ihl;
	__u8 *l4proto = &ctx->l4proto;
	__u8 *listener_l4proto = &ctx->listener_l4proto;

	__u32 offset = 0;
	int ret;

	if (link_h_len == ETH_HLEN) {
		ret = bpf_skb_load_bytes(skb, offset, ethh,
					 sizeof(struct ethhdr));
		if (ret)
			return 1;
		offset += sizeof(struct ethhdr);
	} else {
		__builtin_memset(ethh, 0, sizeof(struct ethhdr));
		ethh->h_proto = skb->protocol;
	}

	*ihl = 0;
	*l4proto = 0;
	*listener_l4proto = 0;
	__builtin_memset(iph, 0, sizeof(struct iphdr));
	__builtin_memset(ipv6h, 0, sizeof(struct ipv6hdr));
	ctx->icmp6_off = 0;
	__builtin_memset(icmp6h, 0, sizeof(struct icmp6hdr));
	__builtin_memset(tcph, 0, sizeof(struct tcphdr));
	__builtin_memset(udph, 0, sizeof(struct udphdr));

	if (ethh->h_proto == bpf_htons(ETH_P_IP)) {
		ret = bpf_skb_load_bytes(skb, offset, iph,
					 sizeof(struct iphdr));
		if (ret)
			return -EFAULT;
		if (iph->ihl < 5)
			return -EFAULT;
		*ihl = iph->ihl;
		*l4proto = iph->protocol;

		// First fragment carries L4; non-initial falls back.
		__u16 frag_off = bpf_ntohs(iph->frag_off);

		if ((frag_off & 0x1FFF) != 0)
			return PARSE_FRAGMENT;

		offset += iph->ihl * 4;

		switch (iph->protocol) {
		case IPPROTO_TCP:
			ret = bpf_skb_load_bytes(skb, offset, tcph,
						 sizeof(struct tcphdr));
			if (ret)
				return -EFAULT;
			*listener_l4proto = tcp_listener_l4proto(tcph);
			break;
		case IPPROTO_UDP:
			ret = bpf_skb_load_bytes(skb, offset, udph,
						 sizeof(struct udphdr));
			if (ret)
				return -EFAULT;
			*listener_l4proto = IPPROTO_UDP;
			break;
		default:
			return 1;
		}
		return 0;
	}

	if (ethh->h_proto == bpf_htons(ETH_P_IPV6)) {
		ret = bpf_skb_load_bytes(skb, offset, ipv6h,
					 sizeof(struct ipv6hdr));
		if (ret)
			return -EFAULT;

		offset += sizeof(struct ipv6hdr);
		*ihl = sizeof(struct ipv6hdr) / 4;
		__u8 nexthdr = ipv6h->nexthdr;

		// Skip extension headers using bpf_skb_load_bytes
		for (int i = 0; i < IPV6_MAX_EXTENSIONS; i++) {
			if (nexthdr == IPPROTO_NONE)
				return -EFAULT;
			if (nexthdr == IPPROTO_FRAGMENT) {
				// First fragment still has L4; non-initial falls back.
				struct frag_hdr fragh = {};

				ret = bpf_skb_load_bytes(skb, offset, &fragh,
							 sizeof(fragh));
				if (ret)
					return -EFAULT;
				nexthdr = fragh.nexthdr;
				*l4proto = nexthdr;
				offset += sizeof(fragh);
				if ((bpf_ntohs(fragh.frag_off) & 0xFFF8) != 0)
					return PARSE_FRAGMENT;
				continue;
			}

			if (!is_extension_header(nexthdr))
				break;

			__u8 cur_hdr = nexthdr;

			ret = bpf_skb_load_bytes(skb, offset, &nexthdr, 1);
			if (ret)
				return -EFAULT;

			__u8 hdr_ext_len = 0;

			ret = bpf_skb_load_bytes(skb, offset + 1, &hdr_ext_len,
						 sizeof(hdr_ext_len));
			if (ret)
				return -EFAULT;

			__u32 ext_len = ipv6_exthdr_len(cur_hdr, hdr_ext_len);

			offset += ext_len;
		}

		if (is_extension_header(nexthdr))
			return -EFAULT;

		*l4proto = nexthdr;
		switch (nexthdr) {
		case IPPROTO_TCP:
			ret = bpf_skb_load_bytes(skb, offset, tcph,
						 sizeof(struct tcphdr));
			if (ret)
				return -EFAULT;
			*listener_l4proto = tcp_listener_l4proto(tcph);
			break;
		case IPPROTO_UDP:
			ret = bpf_skb_load_bytes(skb, offset, udph,
						 sizeof(struct udphdr));
			if (ret)
				return -EFAULT;
			*listener_l4proto = IPPROTO_UDP;
			break;
		case IPPROTO_ICMPV6:
			ctx->icmp6_off = offset;
			ret = bpf_skb_load_bytes(skb, offset, icmp6h,
						 sizeof(struct icmp6hdr));
			if (ret)
				return -EFAULT;
			break;
		default:
			return 1;
		}
		return 0;
	}

	return 1;
}

// Try fast path first; fall back to slow path on -1.
static __always_inline int
parse_transport(struct __sk_buff *skb, __u32 link_h_len,
		struct parse_transport_ctx *ctx)
{
	int ret = parse_transport_fast(skb, link_h_len, ctx);

	if (ret == -1)
		return parse_transport_slow(skb, link_h_len, ctx);
	return ret;
}

struct parsed_packet {
	struct ethhdr ethh;
	struct tuples tuples;
	struct tcphdr tcph;
	struct udphdr udph;
	__u8 l4proto;
	__u8 listener_l4proto;
	__u16 datapath_generation;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct parsed_packet);
	__uint(max_entries, 1);
} pkt_scratch_map SEC(".maps");

static __always_inline int
parse_packet(struct __sk_buff *skb, __u32 link_h_len,
	     struct parsed_packet *out)
{
	__u32 scratch_key = 0;
	struct parse_transport_ctx *ctx =
		bpf_map_lookup_elem(&parse_ctx_scratch_map, &scratch_key);

	if (!ctx)
		return -EFAULT;

	int ret = parse_transport(skb, link_h_len, ctx);

	if (ret < 0)
		return ret;
	if (ctx->l4proto == IPPROTO_ICMPV6)
		return 1;

	// PARSE_FRAGMENT still populates the IP tuple for callers.
	__builtin_memset(out, 0, sizeof(*out));
	out->ethh = ctx->ethh;
	out->tcph = ctx->tcph;
	out->udph = ctx->udph;
	out->l4proto = ctx->l4proto;
	out->listener_l4proto = ctx->listener_l4proto;
	get_tuples(skb, &out->tuples, &ctx->iph, &ctx->ipv6h, &ctx->tcph, &ctx->udph, ctx->l4proto);
	return ret;
}

struct route_ctx {
	__u32 flag[8];
	__u8 is_wan;
	__be32 mac[4];
	__u16 h_dport;
	__u16 h_sport;
	__s64 result;
	struct lpm_key lpm_key_saddr, lpm_key_daddr, lpm_key_mac;
	__u32 domain_word_idx;
	__u32 domain_word_bits;
	__u32 routing_epoch_slot;
	bool domain_word_cached;
	__u8 domain_ambiguous;
	__u8 route_state;
};

struct route_loop_ctx {
	struct route_ctx *work;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct route_ctx);
	__uint(max_entries, 1);
} route_ctx_scratch_map SEC(".maps");

enum route_state_flags {
	ROUTE_STATE_BAD_RULE = 1U << 0,
	ROUTE_STATE_GOOD_SUBRULE = 1U << 1,
	ROUTE_STATE_MUST = 1U << 2,
	ROUTE_STATE_DNS_QUERY = 1U << 3,
	// Sticky for the whole route() call: a domain bitmap bit was 1.
	// Ambiguous shared-IP projections can only fabricate extra 1s, so a
	// 1 is the untrusted signal; a 0 is always safe. Identity rules that
	// never consult the bitmap must not be lifted to userspace.
	ROUTE_STATE_SAW_DOMAIN_BIT = 1U << 4,
};

struct wan_egress_route_scratch {
	__u32 flag[8];
	__be32 mac_be[4];
	__u8 is_wan;
	__u8 must_val;
	__u8 mac[6];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct wan_egress_route_scratch);
	__uint(max_entries, 1);
} wan_egress_route_scratch_map SEC(".maps");

// Per-CPU scratch to tunnel conntrack args past the BPF 5-argument limit.
#define CT_ARGS_HAS_ROUTING  BIT(0)
#define CT_ARGS_HAS_MAC      BIT(1)
#define CT_ARGS_HAS_PNAME    BIT(2)

struct conntrack_args {
	__u8 flags;        // CT_ARGS_HAS_* bitmask
	__u8 outbound;
	__u8 must;
	__u8 dscp;
	__u32 mark;
	__u32 pid;
	__u8 mac[6];
	__u8 routing_epoch_slot;
	__u8 padding;
	__u8 pname[TASK_COMM_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct conntrack_args);
	__uint(max_entries, 1);
} conntrack_args_map SEC(".maps");

static __always_inline void
conntrack_args_set(struct conntrack_args *a,
		   __u8 *outbound, __u32 *mark, __u8 *must, __u8 *mac,
		   __u8 dscp, const char *pname, __u32 pid,
		   __u8 routing_epoch_slot)
{
	__u8 flags = 0;

	a->outbound = 0;
	a->must = 0;
	a->dscp = dscp;
	a->mark = 0;
	a->pid = 0;
	a->routing_epoch_slot = ROUTING_EPOCH_SLOT_UNKNOWN;
	__builtin_memset(a->mac, 0, sizeof(a->mac));
	__builtin_memset(a->pname, 0, sizeof(a->pname));

	if (outbound) {
		flags |= CT_ARGS_HAS_ROUTING;
		a->outbound = *outbound;
		a->mark = *mark;
		a->must = *must;
		a->routing_epoch_slot =
			routing_epoch_slot_sanitize(routing_epoch_slot);
	}
	if (mac) {
		flags |= CT_ARGS_HAS_MAC;
		__builtin_memcpy(a->mac, mac, 6);
	}
	if (pname) {
		flags |= CT_ARGS_HAS_PNAME;
		__builtin_memcpy(a->pname, pname, TASK_COMM_LEN);
	}
	a->pid = pid;
	a->flags = flags;
}

// Reverse-side refreshes have no routing metadata to copy through scratch.
static __always_inline bool
conntrack_args_are_empty(__u8 *outbound, __u32 *mark, __u8 *must, __u8 *mac,
			 __u8 dscp, const char *pname, __u32 pid,
			 __u8 routing_epoch_slot)
{
	return !outbound && !mark && !must && !mac && !dscp && !pname && !pid &&
	       routing_epoch_slot == ROUTING_EPOCH_SLOT_UNKNOWN;
}

static __always_inline const char *
conntrack_args_pname_or_null(const struct conntrack_args *a)
{
	return a && (a->flags & CT_ARGS_HAS_PNAME) ? (const char *)a->pname : NULL;
}

static __always_inline int ip16_is_unspecified(const __u8 *ip)
{
	return !(ip[0] | ip[1] | ip[2] | ip[3] | ip[4] | ip[5] | ip[6] | ip[7] |
		 ip[8] | ip[9] | ip[10] | ip[11] | ip[12] | ip[13] | ip[14] |
		 ip[15]);
}

static __always_inline int ip16_equal(const __u8 *a, const __u8 *b)
{
	return !__builtin_memcmp(a, b, 16);
}

static __always_inline int mac6_is_learnable(const __u8 *mac)
{
	if (!(mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]))
		return 0;
	if (mac[0] & 0x1)
		return 0;
	return 1;
}

static __always_inline void mac_assoc_key_from_mac(struct mac_assoc_key *key,
						   const __u8 *mac)
{
	__builtin_memcpy(key->mac, mac, 6);
	key->pad[0] = 0;
	key->pad[1] = 0;
}

static __always_inline void
mac_assoc_key_from_route_mac(struct mac_assoc_key *key, const __be32 *mac)
{
	const __u8 *p = (const __u8 *)mac;

	__builtin_memcpy(key->mac, p + 10, 6);
	key->pad[0] = 0;
	key->pad[1] = 0;
}

static __always_inline void mac_assoc_remove_ip(struct mac_assoc_entry *entry,
						const __u8 *ip)
{
	int i;

#pragma unroll
	for (i = 0; i < MAC_ASSOC_IP_SLOTS; i++) {
		if (ip16_equal(entry->ips[i].ip, ip)) {
			__builtin_memset(&entry->ips[i], 0,
					 sizeof(entry->ips[i]));
			return;
		}
	}
}

static __always_inline void mac_assoc_upsert_ip(struct mac_assoc_entry *entry,
						const __u8 *ip, __u64 now)
{
	int i;
	int empty = -1;
	int oldest = 0;
	__u64 oldest_ns = entry->ips[0].last_seen_ns;

#pragma unroll
	for (i = 0; i < MAC_ASSOC_IP_SLOTS; i++) {
		if (ip16_equal(entry->ips[i].ip, ip)) {
			if (now > entry->ips[i].last_seen_ns &&
			    now - entry->ips[i].last_seen_ns > 1000000000ULL)
				entry->ips[i].last_seen_ns = now;
			return;
		}
		if (empty < 0 && ip16_is_unspecified(entry->ips[i].ip))
			empty = i;
		if (entry->ips[i].last_seen_ns < oldest_ns) {
			oldest_ns = entry->ips[i].last_seen_ns;
			oldest = i;
		}
	}
	if (empty < 0)
		empty = oldest;
	__builtin_memcpy(entry->ips[empty].ip, ip, 16);
	entry->ips[empty].last_seen_ns = now;
}

static __always_inline void mac_assoc_learn(const __u8 *mac, const __u8 *ip)
{
	struct mac_assoc_key key = {};
	struct ip_mac_assoc_key ip_key = {};
	struct mac_assoc_key *old_mac;
	struct mac_assoc_entry *entry;
	struct mac_assoc_entry *scratch;
	__u32 scratch_key = 0;
	__u64 now;

	if (!mac6_is_learnable(mac) || ip16_is_unspecified(ip))
		return;

	now = bpf_ktime_get_ns();
	mac_assoc_key_from_mac(&key, mac);
	__builtin_memcpy(ip_key.ip, ip, 16);

	old_mac = bpf_map_lookup_elem(&ip_mac_assoc_map, &ip_key);
	if (!old_mac || __builtin_memcmp(old_mac->mac, mac, 6) != 0) {
		if (old_mac) {
			entry = bpf_map_lookup_elem(&mac_assoc_map, old_mac);
			if (entry)
				mac_assoc_remove_ip(entry, ip);
		}
		bpf_map_update_elem(&ip_mac_assoc_map, &ip_key, &key, BPF_ANY);
	}

	entry = bpf_map_lookup_elem(&mac_assoc_map, &key);
	if (entry) {
		mac_assoc_upsert_ip(entry, ip, now);
		return;
	}

	scratch = bpf_map_lookup_elem(&mac_assoc_scratch_map, &scratch_key);
	if (!scratch)
		return;
	__builtin_memset(scratch, 0, sizeof(*scratch));
	mac_assoc_upsert_ip(scratch, ip, now);
	bpf_map_update_elem(&mac_assoc_map, &key, scratch, BPF_ANY);
}

static __noinline int
route_match_mac_assoc(struct route_ctx *ctx, const struct match_set *match_set)
{
	struct mac_assoc_key key = {};
	struct mac_assoc_entry *entry;
	struct map_lpm_type *lpm;
	struct lpm_key host_key;
	__u32 lpm_index;
	int i;

	mac_assoc_key_from_route_mac(&key, ctx->mac);
	if (!mac6_is_learnable(key.mac))
		return 0;

	entry = bpf_map_lookup_elem(&mac_assoc_map, &key);
	if (!entry)
		return 0;

	if (unlikely(ctx->routing_epoch_slot >= ROUTING_EPOCH_SLOT_NUM ||
		     match_set->index >= MAX_MATCH_SET_LEN)) {
		ctx->result = -EFAULT;
		return 1;
	}

	lpm_index = ctx->routing_epoch_slot * MAX_MATCH_SET_LEN +
		    match_set->index;
	lpm = bpf_map_lookup_elem(&lpm_array_map, &lpm_index);
	if (unlikely(!lpm)) {
		ctx->result = -EFAULT;
		return 1;
	}

#pragma unroll
	for (i = 0; i < MAC_ASSOC_IP_SLOTS; i++) {
		if (ip16_is_unspecified(entry->ips[i].ip))
			continue;
		__builtin_memset(&host_key, 0, sizeof(host_key));
		host_key.prefixlen = IPV6_BYTE_LENGTH * 8;
		__builtin_memcpy(host_key.data, entry->ips[i].ip, 16);
		if (bpf_map_lookup_elem(lpm, &host_key)) {
			ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
			return 0;
		}
	}
	return 0;
}

static __always_inline int
route_match_lpm(struct route_ctx *ctx, const struct match_set *match_set,
		struct lpm_key *lpm_key)
{
	struct map_lpm_type *lpm;
	__u32 lpm_index;

	if (unlikely(ctx->routing_epoch_slot >= ROUTING_EPOCH_SLOT_NUM ||
		     match_set->index >= MAX_MATCH_SET_LEN)) {
		ctx->result = -EFAULT;
		return 1;
	}

	lpm_index = ctx->routing_epoch_slot * MAX_MATCH_SET_LEN +
		match_set->index;

	lpm = bpf_map_lookup_elem(&lpm_array_map, &lpm_index);
	if (unlikely(!lpm)) {
		ctx->result = -EFAULT;
		return 1;
	}

	if (bpf_map_lookup_elem(lpm, lpm_key)) {
		// match_set hits.
		ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
	}
	return 0;
}

static __always_inline struct lpm_key *
route_select_lpm_key(struct route_ctx *ctx, __u8 match_type)
{
	if (match_type == MatchType_Mac)
		return &ctx->lpm_key_mac;
	if (match_type == MatchType_IpSet)
		return &ctx->lpm_key_daddr;
	return &ctx->lpm_key_saddr;
}

static __always_inline int route_match_domain_set(struct route_ctx *ctx,
						  __u32 index)
{
	__u32 bitmap_word_idx;
	struct domain_routing *domain_routing;

	if (unlikely(index >= MAX_MATCH_SET_LEN)) {
		ctx->result = -EFAULT;
		return 1;
	}
	bitmap_word_idx = index >> 5;

	if (!ctx->domain_word_cached || ctx->domain_word_idx != bitmap_word_idx) {
		// Refresh one 32-rule bitmap word at a time.
		struct routing_epoch_ip daddr = {
			.slot = ctx->routing_epoch_slot,
		};

		__builtin_memcpy(daddr.addr, ctx->lpm_key_daddr.data,
				 sizeof(daddr.addr));
		domain_routing = bpf_map_lookup_elem(&domain_routing_map, &daddr);
		ctx->domain_word_idx = bitmap_word_idx;
		if (domain_routing)
			ctx->domain_word_bits =
				domain_routing->bitmap[bitmap_word_idx];
		else
			ctx->domain_word_bits = 0;
		ctx->domain_word_cached = true;
	}

	if ((ctx->domain_word_bits >> (index % 32)) & 1) {
		ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
		ctx->route_state |= ROUTE_STATE_SAW_DOMAIN_BIT;
	}
	return 0;
}

static __always_inline void route_load_domain_routing(struct route_ctx *ctx)
{
	struct routing_epoch_ip daddr = {
		.slot = ctx->routing_epoch_slot,
	};
	struct domain_routing *domain_routing;

	__builtin_memcpy(daddr.addr, ctx->lpm_key_daddr.data, sizeof(daddr.addr));
	domain_routing = bpf_map_lookup_elem(&domain_routing_map, &daddr);
	if (!domain_routing)
		return;
	ctx->domain_ambiguous = domain_routing->ambiguous;
	ctx->domain_word_idx = 0;
	ctx->domain_word_bits = domain_routing->bitmap[0];
	ctx->domain_word_cached = true;
}

static __always_inline int
route_eval_match(struct route_ctx *ctx, const struct match_set *match_set,
		 __u32 index, __u8 l4proto_type, __u8 ipversion_type,
		 const __u32 *pname, __u8 is_wan, __u8 dscp)
{
	__u8 match_type = match_set->type;

	switch (match_type) {
	case MatchType_Mac:
	case MatchType_IpSet:
	case MatchType_SourceIpSet:
	{
		struct lpm_key *lpm_key = route_select_lpm_key(ctx, match_type);

#ifdef __DEBUG_ROUTING
		bpf_printk(
			"CHECK: lpm_key_map, match_set->type: %u, not: %d, outbound: %u",
			match_type, match_set->not, match_set->outbound);
		bpf_printk("\tip: %pI6", lpm_key->data);
#endif
		if (route_match_lpm(ctx, match_set, lpm_key))
			return 1;
		break;
	}
	case MatchType_SourceIpSetMatchMac:
	{
		if (route_match_lpm(ctx, match_set, &ctx->lpm_key_saddr))
			return 1;
		if (ctx->route_state & ROUTE_STATE_GOOD_SUBRULE)
			break;
		if (route_match_mac_assoc(ctx, match_set))
			return 1;
		break;
	}
	case MatchType_Port:
	case MatchType_SourcePort:
	{
		__u16 check_port = match_type == MatchType_Port ? ctx->h_dport :
						      ctx->h_sport;
#ifdef __DEBUG_ROUTING
		bpf_printk(
			"CHECK: h_port_map, match_set->type: %u, not: %d, outbound: %u",
			match_type, match_set->not, match_set->outbound);
		bpf_printk("\tport: %u, range: [%u, %u]", check_port,
			   match_set->port_range.port_start,
			   match_set->port_range.port_end);
#endif
		if (check_port >= match_set->port_range.port_start &&
		    check_port <= match_set->port_range.port_end)
			ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
		break;
	}
	case MatchType_L4Proto:
	case MatchType_IpVersion:
	{
		__u8 value = match_type == MatchType_L4Proto ? l4proto_type :
							      ipversion_type;
		__u8 mask = match_type == MatchType_L4Proto ?
				    match_set->l4proto_type :
				    match_set->ip_version;
#ifdef __DEBUG_ROUTING
		if (match_type == MatchType_L4Proto) {
			bpf_printk(
				"CHECK: l4proto, match_set->type: %u, not: %d, outbound: %u",
				match_type, match_set->not,
				match_set->outbound);
		} else {
			bpf_printk(
				"CHECK: ipversion, match_set->type: %u, not: %d, outbound: %u",
				match_type, match_set->not,
				match_set->outbound);
		}
#endif
		if (value & mask)
			ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
		break;
	}
	case MatchType_DomainSet:
#ifdef __DEBUG_ROUTING
		bpf_printk(
			"CHECK: domain, match_set->type: %u, not: %d, outbound: %u",
			match_type, match_set->not, match_set->outbound);
#endif
		if (route_match_domain_set(ctx, index))
			return 1;
		break;
	case MatchType_ProcessName:
#ifdef __DEBUG_ROUTING
		bpf_printk(
			"CHECK: pname, match_set->type: %u, not: %d, outbound: %u",
			match_type, match_set->not, match_set->outbound);
#endif
		if (is_wan && equal16(match_set->pname, pname))
			ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
		break;
	case MatchType_Dscp:
#ifdef __DEBUG_ROUTING
		bpf_printk(
			"CHECK: dscp, match_set->type: %u, not: %d, outbound: %u",
			match_type, match_set->not, match_set->outbound);
#endif
		if (dscp == match_set->dscp)
			ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
		break;
	case MatchType_Fallback:
#ifdef __DEBUG_ROUTING
		bpf_printk("CHECK: hit fallback");
#endif
		ctx->route_state |= ROUTE_STATE_GOOD_SUBRULE;
		break;
	default:
#ifdef __DEBUG_ROUTING
		bpf_printk(
			"CHECK: <unknown>, match_set->type: %u, not: %d, outbound: %u",
			match_type, match_set->not, match_set->outbound);
#endif
		ctx->result = -EINVAL;
		return 1;
	}

	return 0;
}

static __always_inline int
route_finalize_match(struct route_ctx *ctx, const struct match_set *match_set)
{
	__u8 match_outbound = match_set->outbound;
	bool match_not = match_set->not;

#ifdef __DEBUG_ROUTING
	bpf_printk("good_subrule: %d, bad_rule: %d",
		   !!(ctx->route_state & ROUTE_STATE_GOOD_SUBRULE),
		   !!(ctx->route_state & ROUTE_STATE_BAD_RULE));
#endif
	if (match_outbound != OUTBOUND_LOGICAL_OR) {
		// This match_set reaches the end of subrule.
		// We are now at end of rule, or next match_set belongs to another
		// subrule.
		if (!!(ctx->route_state & ROUTE_STATE_GOOD_SUBRULE) == match_not)
			// This subrule does not hit.
			ctx->route_state |= ROUTE_STATE_BAD_RULE;

		// Reset good_subrule.
		ctx->route_state &= ~ROUTE_STATE_GOOD_SUBRULE;
	}
#ifdef __DEBUG_ROUTING
	bpf_printk("_bad_rule: %d", !!(ctx->route_state & ROUTE_STATE_BAD_RULE));
#endif
	if ((match_outbound & OUTBOUND_LOGICAL_MASK) != OUTBOUND_LOGICAL_MASK) {
		// Tail of a rule (line).
		// Decide whether to hit.
		if (!(ctx->route_state & ROUTE_STATE_BAD_RULE)) {
#ifdef __DEBUG_ROUTING
			bpf_printk(
				"MATCHED: match_set->type: %u, match_set->not: %d",
				match_set->type, match_not);
#endif
			// DNS requests should routed by control plane if outbound is not
			// must_direct.
			if (unlikely(match_outbound == OUTBOUND_MUST_RULES)) {
				ctx->route_state |= ROUTE_STATE_MUST;
			} else {
				bool must = !!(ctx->route_state & ROUTE_STATE_MUST) ||
					    match_set->must;

				if (!must &&
				    (ctx->route_state & ROUTE_STATE_DNS_QUERY)) {
					ctx->result =
						(__s64)OUTBOUND_CONTROL_PLANE_ROUTING |
						((__s64)match_set->mark << 8) |
						((__s64)must << 40);
#ifdef __DEBUG_ROUTING
					bpf_printk(
						"OUTBOUND_CONTROL_PLANE_ROUTING: %ld",
						ctx->result);
#endif
					return 1;
				}
				{
					__u8 outbound = match_outbound;

					// Shared-IP domain conflicts cannot trust a
					// domain-derived must_direct: the merged bitmap
					// may hit another owner's must rule. Userspace
					// recomputes must after sniffing the real name.
					// Only lift when this route() actually saw a
					// domain bit; sip/mac/dscp hits stay in-kernel.
					if (ctx->domain_ambiguous &&
					    (ctx->route_state &
					     ROUTE_STATE_SAW_DOMAIN_BIT))
						outbound =
							OUTBOUND_CONTROL_PLANE_ROUTING;
					ctx->result =
						(__s64)outbound |
						((__s64)match_set->mark << 8) |
						((__s64)must << 40);
				}
#ifdef __DEBUG_ROUTING
				bpf_printk("outbound %u: %ld",
					   match_outbound, ctx->result);
#endif
				return 1;
			}
		}
		ctx->route_state &= ~ROUTE_STATE_BAD_RULE;
	}
	return 0;
}

static __noinline int route_loop_cb(__u32 index, void *data)
{
	struct route_loop_ctx *loop = data;
	struct route_ctx *ctx = loop->work;
	struct match_set *match_set;
	__u8 l4proto_type = ctx->flag[0];
	__u8 ipversion_type = ctx->flag[1];
	const __u32 *pname = &ctx->flag[2];
	__u8 is_wan = ctx->is_wan;
	__u8 dscp = ctx->flag[6];
	volatile __u32 logical_index;

	// Rule is like: domain(suffix:baidu.com, suffix:google.com) && port(443) ->
	// proxy Subrule is like: domain(suffix:baidu.com, suffix:google.com) Match
	// set is like: suffix:baidu.com
	// Preserve the callback's u32 bound in the verifier.
	logical_index = index;

	if (unlikely(logical_index >= MAX_MATCH_SET_LEN)) {
		ctx->result = -EFAULT;
		return 1;
	}

	if (unlikely(ctx->routing_epoch_slot >= ROUTING_EPOCH_SLOT_NUM)) {
		ctx->result = -EFAULT;
		return 1;
	}

	__u32 k = ctx->routing_epoch_slot * MAX_MATCH_SET_LEN + logical_index;

	match_set = bpf_map_lookup_elem(&routing_map, &k);
	if (unlikely(!match_set)) {
		ctx->result = -EFAULT;
		return 1;
	}

	if (!(ctx->route_state &
	      (ROUTE_STATE_BAD_RULE | ROUTE_STATE_GOOD_SUBRULE))) {
		if (route_eval_match(ctx, match_set, logical_index, l4proto_type,
				     ipversion_type, pname, is_wan, dscp))
			return 1;
	} else {
#ifdef __DEBUG_ROUTING
		bpf_printk("key(match_set->type): %llu", match_set->type);
		bpf_printk("Skip to judge. bad_rule: %d, good_subrule: %d",
			   !!(ctx->route_state & ROUTE_STATE_GOOD_SUBRULE),
			   !!(ctx->route_state & ROUTE_STATE_BAD_RULE));
#endif
	}

	return route_finalize_match(ctx, match_set);
}

static __noinline __s64 route(const __u32 *flag, const void *l4hdr,
			      const __be32 *saddr, const __be32 *daddr,
			      const __be32 *mac)
{
#define _l4proto_type flag[0]
#define _ipversion_type flag[1]
#define _pname (&flag[2])
#define _is_wan flag[7]
#define _dscp flag[6]

	__u32 scratch_key = 0;
	struct route_ctx *ctx =
		bpf_map_lookup_elem(&route_ctx_scratch_map, &scratch_key);

	if (!ctx)
		return -EFAULT;

	__builtin_memset(ctx, 0, sizeof(*ctx));
	__builtin_memcpy(ctx->flag, flag, sizeof(ctx->flag));
	ctx->is_wan = _is_wan;
	__builtin_memcpy(ctx->mac, mac, sizeof(ctx->mac));
	ctx->result = -ENOEXEC;

	// Variables for further use.
	if (_l4proto_type == L4ProtoType_TCP) {
		ctx->h_dport = bpf_ntohs(((struct tcphdr *)l4hdr)->dest);
		ctx->h_sport =
			bpf_ntohs(((struct tcphdr *)l4hdr)->source);
	} else {
		ctx->h_dport = bpf_ntohs(((struct udphdr *)l4hdr)->dest);
		ctx->h_sport =
			bpf_ntohs(((struct udphdr *)l4hdr)->source);
	}

	// Rule is like: domain(suffix:baidu.com, suffix:google.com) && port(443) ->
	// proxy Subrule is like: domain(suffix:baidu.com, suffix:google.com) Match
	// set is like: suffix:baidu.com
	ctx->route_state =
		(ctx->h_dport == 53 &&
		 (_l4proto_type == L4ProtoType_UDP ||
		  _l4proto_type == L4ProtoType_TCP))
		? ROUTE_STATE_DNS_QUERY
		: 0;

	ctx->lpm_key_saddr.prefixlen = IPV6_BYTE_LENGTH * 8;
	ctx->lpm_key_daddr.prefixlen = IPV6_BYTE_LENGTH * 8;
	ctx->lpm_key_mac.prefixlen = IPV6_BYTE_LENGTH * 8;
	__builtin_memcpy(ctx->lpm_key_saddr.data, saddr,
			 IPV6_BYTE_LENGTH);
	__builtin_memcpy(ctx->lpm_key_daddr.data, daddr,
			 IPV6_BYTE_LENGTH);
	__builtin_memcpy(ctx->lpm_key_mac.data, mac, IPV6_BYTE_LENGTH);

	__u32 active_routing_epoch_slot = 0;
	__u32 *active_routing_epoch_slot_ptr =
		bpf_map_lookup_elem(&active_routing_epoch_map, &zero_key);
	__u32 active_rules_len = MAX_MATCH_SET_LEN;
	__u32 *active_rules_len_ptr =
		NULL;
	int ret;

	if (active_routing_epoch_slot_ptr) {
		active_routing_epoch_slot = *active_routing_epoch_slot_ptr;
		if (unlikely(active_routing_epoch_slot >= ROUTING_EPOCH_SLOT_NUM))
			return -EFAULT;
	}
	ctx->routing_epoch_slot = active_routing_epoch_slot;
	route_load_domain_routing(ctx);
	active_rules_len_ptr = bpf_map_lookup_elem(&routing_meta_map, &active_routing_epoch_slot);

	if (active_rules_len_ptr && *active_rules_len_ptr <= MAX_MATCH_SET_LEN)
		active_rules_len = *active_rules_len_ptr;

	struct route_loop_ctx loop_ctx = {
		.work = ctx,
	};
	ret = bpf_loop(active_rules_len, route_loop_cb, &loop_ctx, 0);
	if (unlikely(ret < 0))
		return ret;
	if (ctx->result >= 0) {
		// Preserve the policy slot alongside the existing packed result bits.
		return ctx->result |
		       ((__s64)routing_epoch_slot_encode(ctx->routing_epoch_slot)
			<< ROUTING_EPOCH_SLOT_RESULT_SHIFT);
	}
#ifdef __DEBUG_ROUTING
	bpf_printk(
		"No match_set hits. Did coder forget to sync common/consts/ebpf_sync_spec.json with enum MatchType?");
#endif
	return -EPERM;
#undef _l4proto_type
#undef _ipversion_type
#undef _pname
#undef _is_wan
#undef _dscp
}

/* TCP uses sk_lookup inside daens so SO_REUSEPORT listeners are matched
 * reliably on Linux 6.1+ while retaining established/TIME_WAIT lookup before
 * selecting a listener.
 */
SEC("sk_lookup/tcp_listener")
int tproxy_tcp_listener(struct bpf_sk_lookup *ctx)
{
	if (ctx->protocol != IPPROTO_TCP)
		return SK_PASS;

	/* TC writes the owner of every SYN into the process-shared connection
	 * table. A newly populated listener must not steal an old generation's
	 * handshake while the interface hooks are being replaced. */
	struct tuples_key tuple = {};

	tuple.l4proto = IPPROTO_TCP;
	tuple.sport = (__u16)ctx->remote_port;
	tuple.dport = bpf_htons(ctx->local_port);
	if (ctx->family == AF_INET) {
		tuple.sip.u6_addr32[2] = bpf_htonl(0xffff);
		tuple.dip.u6_addr32[2] = bpf_htonl(0xffff);
		tuple.sip.u6_addr32[3] = ctx->remote_ip4;
		tuple.dip.u6_addr32[3] = ctx->local_ip4;
	} else if (ctx->family == AF_INET6) {
		__builtin_memcpy(tuple.sip.u6_addr32, ctx->remote_ip6, 16);
		__builtin_memcpy(tuple.dip.u6_addr32, ctx->local_ip6, 16);
	} else {
		return SK_PASS;
	}
	struct conn_state *state = bpf_map_lookup_elem(&conn_state_map, &tuple);

	if (!state || state->datapath_generation != PARAM.datapath_generation)
		return SK_PASS;

	const __u32 *key;

	if (ctx->family == AF_INET)
		key = &zero_key;
	else if (ctx->family == AF_INET6)
		key = &two_key;
	else
		return SK_PASS;

	struct bpf_sock *sk = bpf_map_lookup_elem(&listen_socket_map, key);

	if (!sk)
		return SK_PASS;

	/* Replace the default socket only for the generation selected by TC. */
	bpf_sk_assign(ctx, sk, BPF_SK_LOOKUP_F_REPLACE | BPF_SK_LOOKUP_F_NO_REUSEPORT);
	bpf_sk_release(sk);
	return SK_PASS;
}

/* get_dae0_ifindex returns the current dae0 ifindex, preferring the
 * runtime-updatable map over the frozen rodata constant. This allows
 * transparent recovery when dae0 is recreated with a new ifindex.
 */
static __always_inline __u32 get_dae0_ifindex(void)
{
	__u32 key = 0;
	__u32 *val = bpf_map_lookup_elem(&dae_ifindex_map, &key);

	if (val && *val)
		return *val;
	return PARAM.dae0_ifindex;
}

static __always_inline int redirect_to_control_plane_ingress(void)
{
	__u32 ifindex = get_dae0_ifindex();
	// bpf_redirect_peer requires the CVE-2025-37959 fix (mainline >= 6.14.7
	// or official stable backports); the loader only sets
	// PARAM.use_redirect_peer on kernels known to contain it.
	if (PARAM.use_redirect_peer)
		return bpf_redirect_peer(ifindex, 0);
	return bpf_redirect(ifindex, 0);
}

static __always_inline int redirect_to_control_plane_egress(void)
{
	__u32 ifindex = get_dae0_ifindex();
	// bpf_redirect_peer() is NOT supported in egress direction.
	// Only use it for ingress hooks.
	return bpf_redirect(ifindex, 0);
}

static __always_inline bool
wan_egress_needs_control_plane(__u8 outbound, __u32 mark)
{
	return !(outbound == OUTBOUND_DIRECT && mark == 0);
}

static __always_inline __u32
outbound_connectivity_map_key(const struct __sk_buff *skb, __u8 outbound,
			      __u8 l4proto, __be16 dport)
{
	return ((__u32)outbound * 6) +
	       ((l4proto == IPPROTO_UDP) ?
			((dport == bpf_htons(53)) ? 1 : 2) : 0) * 2 +
	       (skb->protocol == bpf_htons(ETH_P_IP) ? 0 : 1);
}

// noinline: always_inline lookup locals would grow do_tproxy_wan_egress_tcp
// past the verifier's 512-byte combined-stack limit with route().
static __noinline __u8
collapse_kernel_direct_outbound(struct __sk_buff *skb, __u8 outbound,
				__u8 l4proto, __be16 dport)
{
	__u32 key;
	__u32 *flags;

	if (outbound == OUTBOUND_DIRECT)
		return OUTBOUND_DIRECT;
	if (outbound == OUTBOUND_BLOCK ||
	    outbound == OUTBOUND_CONTROL_PLANE_ROUTING)
		return outbound;
	/* DNS must stay in userspace so the DNS controller can rewrite. */
	if (dport == bpf_htons(53))
		return outbound;

	key = outbound_connectivity_map_key(skb, outbound, l4proto, dport);
	flags = bpf_map_lookup_elem(&outbound_connectivity_map, &key);
	if (flags && (*flags & OUTBOUND_KERNEL_DIRECT_BIT))
		return OUTBOUND_DIRECT;
	return outbound;
}

static __always_inline void
fill_routing_result(struct routing_result *dst,
		    __u32 mark, __u8 must, __u8 outbound,
		    const __u8 mac[6], __u8 dscp,
		    const char *pname, __u32 pid,
		    __u8 routing_epoch_slot, __u16 datapath_generation)
{
	__builtin_memset(dst, 0, sizeof(*dst));
	dst->mark = mark;
	dst->must = must;
	dst->outbound = outbound;
	dst->pid = pid;
	dst->dscp = dscp;
	dst->routing_epoch_slot =
		routing_epoch_slot_sanitize(routing_epoch_slot);
	dst->datapath_generation = datapath_generation;
	if (mac)
		__builtin_memcpy(dst->mac, mac, sizeof(dst->mac));
	if (pname)
		__builtin_memcpy(dst->pname, pname, TASK_COMM_LEN);
}

static __always_inline int
publish_routing_handoff(const struct tuples_key *tuples,
			const struct routing_result *result)
{
	struct routing_handoff_entry handoff = {};
	long ret;

	handoff.last_seen_ns = bpf_ktime_get_ns();
	handoff.result = *result;
	ret = bpf_map_update_elem(&routing_handoff_map, tuples, &handoff, BPF_ANY);
	if (ret)
		bpf_printk("routing_handoff update failed: %d", (int)ret);
	return (int)ret;
}

static __always_inline void
fill_redirect_tuple_from_forward_packet(const struct __sk_buff *skb,
					const struct tuples *tuples,
					struct redirect_tuple *redirect_tuple)
{
	__builtin_memset(redirect_tuple, 0, sizeof(*redirect_tuple));
	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		redirect_tuple->sip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		redirect_tuple->sip.u6_addr32[3] = tuples->five.sip.u6_addr32[3];
		redirect_tuple->dip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		redirect_tuple->dip.u6_addr32[3] = tuples->five.dip.u6_addr32[3];
	} else {
		__builtin_memcpy(&redirect_tuple->sip, &tuples->five.sip,
				 IPV6_BYTE_LENGTH);
		__builtin_memcpy(&redirect_tuple->dip, &tuples->five.dip,
				 IPV6_BYTE_LENGTH);
	}
}

static __always_inline void
fill_redirect_entry_from_forward_packet(__u32 ifindex, __u32 link_h_len,
					const struct ethhdr *ethh, __u8 from_wan,
					struct redirect_entry *redirect_entry)
{
	__builtin_memset(redirect_entry, 0, sizeof(*redirect_entry));
	redirect_entry->ifindex = ifindex;
	redirect_entry->from_wan = from_wan;
	{
		__u64 now = bpf_ktime_get_ns();

		if (now > redirect_entry->last_seen_ns &&
		    now - redirect_entry->last_seen_ns > 1000000000ULL)
			redirect_entry->last_seen_ns = now;
	}
	if (link_h_len == ETH_HLEN && ethh) {
		__builtin_memcpy(redirect_entry->smac, ethh->h_source, 6);
		__builtin_memcpy(redirect_entry->dmac, ethh->h_dest, 6);
	}
}

static __always_inline int
publish_redirect_track_for_packet(struct __sk_buff *skb, __u32 link_h_len,
				  const struct tuples *tuples,
				  const struct ethhdr *ethh, __u8 from_wan)
{
	struct redirect_tuple redirect_tuple = {};
	struct redirect_entry redirect_entry = {};
	long map_ret;

	fill_redirect_tuple_from_forward_packet(skb, tuples, &redirect_tuple);
	fill_redirect_entry_from_forward_packet(skb->ifindex, link_h_len, ethh,
						from_wan, &redirect_entry);

	map_ret = bpf_map_update_elem(&redirect_track, &redirect_tuple,
				      &redirect_entry, BPF_ANY);
	if (map_ret) {
		bpf_printk("redirect_track update failed: %d", (int)map_ret);
		return (int)map_ret;
	}
	return 0;
}

static __always_inline int
rewrite_packet_for_control_plane(struct __sk_buff *skb, __u32 link_h_len,
				 __u8 from_wan)
{
	bool use_redirect_peer = PARAM.use_redirect_peer && !from_wan;
	int ret;

	if (!use_redirect_peer) {
		if (!link_h_len) {
			__u16 l3proto = skb->protocol;
			__u8 zero_mac[6] = {0};

			ret = bpf_skb_change_head(skb, sizeof(struct ethhdr), 0);
			if (ret) {
				bpf_printk("prep_redirect: bpf_skb_change_head failed: %d", ret);
				return ret;
			}
			ret = bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_proto),
						  &l3proto, sizeof(l3proto), 0);
			if (ret)
				return ret;
			ret = bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_source),
						  zero_mac, sizeof(zero_mac), 0);
			if (ret)
				return ret;
		}

		ret = bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_dest),
					  (void *)&PARAM.dae0peer_mac, 6, 0);
		if (ret)
			return ret;
	}
	return 0;
}

static __noinline int prep_redirect_to_control_plane(
	struct __sk_buff *skb, __u32 link_h_len, struct tuples *tuples,
	struct ethhdr *ethh, __u8 from_wan)
{
	int ret = rewrite_packet_for_control_plane(skb, link_h_len, from_wan);

	if (ret)
		return ret;
	return publish_redirect_track_for_packet(skb, link_h_len, tuples, ethh,
						 from_wan);
}

static __always_inline void copy_reversed_tuples(struct tuples_key *key,
						 struct tuples_key *dst)
{
	__builtin_memset(dst, 0, sizeof(*dst));
	dst->dip = key->sip;
	dst->sip = key->dip;
	dst->sport = key->dport;
	dst->dport = key->sport;
	dst->l4proto = key->l4proto;
}

static __always_inline bool is_short_lived_udp_traffic(struct tuples_key *key)
{
	return key->l4proto == IPPROTO_UDP &&
	       (key->dport == bpf_htons(53) || key->sport == bpf_htons(53));
}

static __always_inline bool
udp_wan_egress_handoff_mandatory(const struct tuples *tuples,
				 const struct conn_state *udp_conn_state)
{
	return is_short_lived_udp_traffic((struct tuples_key *)&tuples->five) ||
	       !udp_conn_state;
}

// mark_udp_seen: update/create UDP conn state with optional routing metadata.
// Expired entries are pruned on lookup. Map overflow increments bpf_stats_map.
#define UDP_CONN_STATE_TIMEOUT_NS 300000000000ULL        // 300-second backstop, aligned with QuicNatTimeout; userspace endpoint teardown is the primary owner
#define UDP_CONN_STATE_UPDATE_INTERVAL_NS 1000000000ULL  // 1 second

static __always_inline bool
udp_conn_state_expired(const struct conn_state *state, __u64 now)
{
	if (!state || now <= state->last_seen_ns)
		return false;
	return now - state->last_seen_ns > UDP_CONN_STATE_TIMEOUT_NS;
}

static __noinline struct conn_state *
__mark_udp_seen(struct tuples_key *key, bool is_wan_ingress_direction,
		const struct conntrack_args *args)
{
	__u64 now = bpf_ktime_get_ns();
	struct conn_state *state =
		bpf_map_lookup_elem(&conn_state_map, key);

	if (is_wan_ingress_direction && (!state || udp_conn_state_expired(state, now))) {
		bpf_map_update_elem(&udp_reply_hints, key, &now, BPF_ANY);
		return NULL;
	}

	if (udp_conn_state_expired(state, now)) {
		bpf_map_delete_elem(&conn_state_map, key);
		state = NULL;
	}

	if (state) {
		// Fast path: lazy timestamp update (only if interval > 1 second)
		if (now > state->last_seen_ns &&
		    now - state->last_seen_ns > UDP_CONN_STATE_UPDATE_INTERVAL_NS)
			state->last_seen_ns = now;

		// Update routing if provided (e.g., routing decision changed)
		if (args && (args->flags & CT_ARGS_HAS_ROUTING)) {
			union routing_meta meta =
				build_routing_meta(args->outbound, args->mark,
						   args->must, args->dscp);

			if (args->flags & CT_ARGS_HAS_MAC)
				__builtin_memcpy(state->mac, args->mac, 6);
			if (args->flags & CT_ARGS_HAS_PNAME)
				__builtin_memcpy(state->pname, args->pname,
						 TASK_COMM_LEN);
			state->pid = args->pid;
			state->routing_epoch_slot = args->routing_epoch_slot;
			state->datapath_generation = PARAM.datapath_generation;
			publish_routing_meta(&state->meta, meta);
		}
		return state;
	}

	// Slow path: create new entry (either no entry or expired one was deleted)
	bool has_rt = args && (args->flags & CT_ARGS_HAS_ROUTING);
	struct conn_state new_state = {};

	__u64 *hint = bpf_map_lookup_elem(&udp_reply_hints, key);

	if (hint && !has_rt) {
		__u64 seen = *hint;

		new_state.is_wan_ingress_direction =
			now <= seen || now - seen <= UDP_CONN_STATE_TIMEOUT_NS;
	}
	new_state.last_seen_ns = now;
	new_state.meta.data.dscp = args ? args->dscp : 0;
	new_state.pid = args ? args->pid : 0;

	if (has_rt) {
		new_state.meta = build_routing_meta(args->outbound, args->mark,
						    args->must, args->dscp);
		if (args->flags & CT_ARGS_HAS_MAC)
			__builtin_memcpy(new_state.mac, args->mac, 6);
		if (args->flags & CT_ARGS_HAS_PNAME)
			__builtin_memcpy(new_state.pname, args->pname,
					 TASK_COMM_LEN);
		new_state.routing_epoch_slot = args->routing_epoch_slot;
		new_state.datapath_generation = PARAM.datapath_generation;
	}

	int ret = bpf_map_update_elem(&conn_state_map, key,
				      &new_state, BPF_ANY);

	if (unlikely(ret)) {
		// Map full or other error: increment overflow counter
		__u32 stats_key = BPF_STATS_UDP_CONN_OVERFLOW;
		__u64 *overflow_count =
			bpf_map_lookup_elem(&bpf_stats_map, &stats_key);

		if (overflow_count)
			__sync_fetch_and_add(overflow_count, 1);
		send_dae_event(DAE_EVENT_UDP_CONN_OVERFLOW, args ? args->pid : 0,
			       conntrack_args_pname_or_null(args), 0,
			       key->l4proto, key->sip.u6_addr32,
			       key->dip.u6_addr32, key->sport, key->dport);
		return NULL;
	}

	if (hint)
		bpf_map_delete_elem(&udp_reply_hints, key);
	return bpf_map_lookup_elem(&conn_state_map, key);
}

// mark_udp_seen: thin inline wrapper that populates per-CPU scratch args once
// and then delegates to the single-copy __mark_udp_seen body.
static __always_inline struct conn_state *
mark_udp_seen(struct tuples_key *key, bool is_wan_ingress_direction,
	      __u8 *outbound, __u32 *mark, __u8 *must, __u8 *mac,
	      __u8 dscp, const char *pname, __u32 pid,
	      __u8 routing_epoch_slot)
{
	if (conntrack_args_are_empty(outbound, mark, must, mac, dscp, pname, pid,
				     routing_epoch_slot))
		return __mark_udp_seen(key, is_wan_ingress_direction, NULL);

	__u32 zero = 0;
	struct conntrack_args *args =
		bpf_map_lookup_elem(&conntrack_args_map, &zero);

	if (unlikely(!args))
		return NULL;
	conntrack_args_set(args, outbound, mark, must, mac, dscp, pname, pid,
			   routing_epoch_slot);
	return __mark_udp_seen(key, is_wan_ingress_direction, args);
}

// mark_tcp_seen: update/create TCP conn state with optional routing metadata.
// SYN starts new lifecycle; FIN/RST transitions to CLOSING.
// Timeouts follow Cilium CT: SYN-only 60s, FIN/RST 10s. Established ACTIVE
// idle expiry is owned by userspace so pinned tproxy sessions are skipped.
#define TCP_CONN_STATE_SYN_TIMEOUT_NS 60000000000ULL           // 60 seconds
#define TCP_CONN_STATE_CLOSING_TIMEOUT_NS 10000000000ULL       // 10 seconds
#define TCP_CONN_STATE_UPDATE_INTERVAL_NS 1000000000ULL  // 1 second

static __always_inline bool
tcp_conn_state_expired(const struct conn_state *state, __u64 now)
{
	if (!state || now <= state->last_seen_ns)
		return false;
	if (state->state == TCP_STATE_CLOSING)
		return now - state->last_seen_ns > TCP_CONN_STATE_CLOSING_TIMEOUT_NS;
	/* SYN-only entries are never pinned; expire them here as a fast path
	 * when the 4-tuple is reused. Entries from a previous datapath
	 * generation reused seen_non_syn=0 padding, so treat those as
	 * established until userspace janitor decides. */
	if (!state->seen_non_syn) {
		if (state->datapath_generation != PARAM.datapath_generation)
			return false;
		return now - state->last_seen_ns > TCP_CONN_STATE_SYN_TIMEOUT_NS;
	}
	return false;
}

// __mark_tcp_seen: noinline core. tcp_flags: bit 0 = SYN && !ACK (new
// connection), bit 1 = FIN || RST, bit 2 = !SYN (promotes to established).
static __noinline struct conn_state *
__mark_tcp_seen(struct tuples_key *key, bool is_wan_ingress_direction,
		__u8 tcp_flags, const struct conntrack_args *args)
{
	__u64 now = bpf_ktime_get_ns();
	struct conn_state *state =
		bpf_map_lookup_elem(&conn_state_map, key);
	bool new_conn_syn = tcp_flags & 1;
	bool is_fin_rst   = tcp_flags & 2;

	// Only the forward hook owns TCP admission. Replies to inbound TCP
	// already pass through on a cache miss, including the SYN-ACK.
	if (is_wan_ingress_direction && new_conn_syn)
		return NULL;

	/*
	 * A forward SYN always starts a fresh TCP lifecycle. If an older entry still
	 * exists under the same 4-tuple (for example because only the reverse-side
	 * FIN/RST was observed previously), drop it now so the new connection does
	 * not inherit stale routing metadata.
	 */
	if (state && new_conn_syn) {
		bpf_map_delete_elem(&conn_state_map, key);
		state = NULL;
	} else if (tcp_conn_state_expired(state, now)) {
		bpf_map_delete_elem(&conn_state_map, key);
		state = NULL;
	}

	if (state) {
		// Fast path: lazy timestamp update (only if interval > 1 second)
		if (now > state->last_seen_ns &&
		    now - state->last_seen_ns > TCP_CONN_STATE_UPDATE_INTERVAL_NS)
			state->last_seen_ns = now;

		// Cilium seen_non_syn: any packet without SYN promotes SYN-only
		// to established (bit 2 of tcp_flags).
		if ((tcp_flags & 4) && !state->seen_non_syn)
			state->seen_non_syn = 1;

		// Check for connection close signals (FIN or RST)
		if (is_fin_rst && state->state != TCP_STATE_CLOSING) {
			state->state = TCP_STATE_CLOSING;
			if (now > state->last_seen_ns)
				state->last_seen_ns = now;
		}

		// Update routing if provided (rare: routing decision changed)
		if (args && (args->flags & CT_ARGS_HAS_ROUTING)) {
			union routing_meta meta =
				build_routing_meta(args->outbound, args->mark,
						   args->must, args->dscp);

			if (args->flags & CT_ARGS_HAS_MAC)
				__builtin_memcpy(state->mac, args->mac, 6);
			if (args->flags & CT_ARGS_HAS_PNAME)
				__builtin_memcpy(state->pname, args->pname,
						 TASK_COMM_LEN);
			state->pid = args->pid;
			state->routing_epoch_slot = args->routing_epoch_slot;
			state->datapath_generation = PARAM.datapath_generation;
			publish_routing_meta(&state->meta, meta);
		}

		return state;
	}

	// Only create new entry on SYN (new connection)
	if (new_conn_syn) {
		bool has_rt = args && (args->flags & CT_ARGS_HAS_ROUTING);
		struct conn_state new_state = {};

		new_state.is_wan_ingress_direction = is_wan_ingress_direction;
		new_state.state = TCP_STATE_ACTIVE;
		new_state.last_seen_ns = now;
		new_state.meta.data.dscp = args ? args->dscp : 0;
		new_state.pid = args ? args->pid : 0;

		if (has_rt) {
			new_state.meta = build_routing_meta(args->outbound,
							    args->mark,
							    args->must,
							    args->dscp);
			if (args->flags & CT_ARGS_HAS_MAC)
				__builtin_memcpy(new_state.mac, args->mac, 6);
			if (args->flags & CT_ARGS_HAS_PNAME)
				__builtin_memcpy(new_state.pname, args->pname,
						 TASK_COMM_LEN);
			new_state.routing_epoch_slot = args->routing_epoch_slot;
			new_state.datapath_generation = PARAM.datapath_generation;
		}

		int ret = bpf_map_update_elem(&conn_state_map, key,
					      &new_state, BPF_ANY);

		if (unlikely(ret)) {
			__u32 stats_key = BPF_STATS_TCP_CONN_OVERFLOW;
			__u64 *overflow_count =
				bpf_map_lookup_elem(&bpf_stats_map, &stats_key);

			if (overflow_count)
				__sync_fetch_and_add(overflow_count, 1);
			send_dae_event(DAE_EVENT_TCP_CONN_OVERFLOW, args ? args->pid : 0,
				       conntrack_args_pname_or_null(args), 0,
				       key->l4proto, key->sip.u6_addr32,
				       key->dip.u6_addr32, key->sport,
				       key->dport);
			return NULL;
		}

		return bpf_map_lookup_elem(&conn_state_map, key);
	}

	// Non-SYN packets without existing state must never allocate new state.
	return NULL;
}

// mark_tcp_seen: thin inline wrapper that populates per-CPU scratch args once
// and then delegates to the single-copy __mark_tcp_seen body.
static __always_inline struct conn_state *
mark_tcp_seen(struct tuples_key *key, const struct tcphdr *tcph,
	      bool is_wan_ingress_direction,
	      __u8 *outbound, __u32 *mark, __u8 *must, __u8 *mac,
	      __u8 dscp, const char *pname, __u32 pid,
	      __u8 routing_epoch_slot)
{
	if (conntrack_args_are_empty(outbound, mark, must, mac, dscp, pname, pid,
				     routing_epoch_slot)) {
		__u8 flags = 0;

		if (tcph->syn && !tcph->ack)
			flags |= 1;
		if (tcph->fin || tcph->rst)
			flags |= 2;
		if (!tcph->syn)
			flags |= 4;
		return __mark_tcp_seen(key, is_wan_ingress_direction, flags, NULL);
	}

	__u32 zero = 0;
	struct conntrack_args *args =
		bpf_map_lookup_elem(&conntrack_args_map, &zero);

	if (unlikely(!args))
		return NULL;
	conntrack_args_set(args, outbound, mark, must, mac, dscp, pname, pid,
			   routing_epoch_slot);

	__u8 tcp_flags = 0;

	if (tcph->syn && !tcph->ack)
		tcp_flags |= 1;
	if (tcph->fin || tcph->rst)
		tcp_flags |= 2;
	if (!tcph->syn)
		tcp_flags |= 4;
	return __mark_tcp_seen(key, is_wan_ingress_direction, tcp_flags, args);
}

static __always_inline bool is_new_tcp_connection(const struct tcphdr *tcph)
{
	return tcph->syn && !tcph->ack;
}

// Reverse-direction conntrack refresh for LAN egress.
static __noinline int do_tproxy_lan_egress(struct __sk_buff *skb, __u32 link_h_len)
{
	__u32 scratch_key = 0;
	struct parse_transport_ctx *ctx =
		bpf_map_lookup_elem(&parse_ctx_scratch_map, &scratch_key);

	if (!ctx)
		return TC_ACT_SHOT;

	int ret = parse_transport(skb, link_h_len, ctx);

	if (ret) {
		// Negative: error - drop; Positive: unsupported protocol - pass through
		if (ret < 0) {
			bpf_printk("parse_transport error: %d, dropping", ret);
			return TC_ACT_SHOT;
		}
		return TC_ACT_OK;
	}

	if (skb->ingress_ifindex == NOWHERE_IFINDEX &&  // Only drop NDP_REDIRECT packets from localhost
		ctx->l4proto == IPPROTO_ICMPV6 && ctx->icmp6h.icmp6_type == NDP_REDIRECT) {
		// REDIRECT (NDP)
		return TC_ACT_SHOT;
	}

	// Update UDP Conntrack
	if (ctx->l4proto == IPPROTO_TCP) {
		struct tuples tuples;
		struct tuples_key reversed_tuples_key;

		get_tuples(skb, &tuples, &ctx->iph, &ctx->ipv6h,
			   &ctx->tcph, &ctx->udph, ctx->l4proto);
		copy_reversed_tuples(&tuples.five, &reversed_tuples_key);
		// Reverse-side TCP packets should refresh the forward conn-state and
		// surface FIN/RST so the lifecycle does not remain ACTIVE until the
		// janitor backstop expires.
		mark_tcp_seen(&reversed_tuples_key, &ctx->tcph, true,
			      NULL, NULL, NULL, NULL,
			      0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN);
	} else if (ctx->l4proto == IPPROTO_UDP) {
		if (ctx->udph.source == bpf_htons(53) || ctx->udph.dest == bpf_htons(53))
			return DAE_TC_CONTINUE;

		struct tuples tuples;
		struct tuples_key reversed_tuples_key;

		get_tuples(skb, &tuples, &ctx->iph, &ctx->ipv6h,
			   &ctx->tcph, &ctx->udph, ctx->l4proto);
		copy_reversed_tuples(&tuples.five, &reversed_tuples_key);
		mark_udp_seen(&reversed_tuples_key, true,
			      NULL, NULL, NULL, NULL,
			      0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN);
	}

	return DAE_TC_CONTINUE;
}

SEC("tc/lan_egress_l2")
int tproxy_lan_egress_l2(struct __sk_buff *skb)
{
	return do_tproxy_lan_egress(skb, 14);
}

SEC("tc/lan_egress_l3")
int tproxy_lan_egress_l3(struct __sk_buff *skb)
{
	return do_tproxy_lan_egress(skb, 0);
}

static __noinline bool
wan_outbound_is_alive(struct __sk_buff *skb, __u8 outbound, __u8 l4proto,
		      __be16 dport);

static __noinline int
redirect_lan_packet_to_control_plane(struct __sk_buff *skb, __u32 link_h_len,
				     struct parsed_packet *pkt,
				     __u64 routing_meta_raw,
				     __u8 routing_epoch_slot)
{
	union routing_meta routing_meta = {
		.raw = routing_meta_raw,
	};
	struct routing_handoff_entry handoff = {};

	if (prep_redirect_to_control_plane(skb, link_h_len, &pkt->tuples,
					   &pkt->ethh, 0)) {
		return TC_ACT_SHOT;
	}

	skb->cb[0] = TPROXY_MARK;
	skb->cb[1] = pkt->listener_l4proto;

	handoff.last_seen_ns = bpf_ktime_get_ns();
	handoff.result.mark = routing_meta.data.mark;
	handoff.result.must = routing_meta.data.must;
	handoff.result.outbound = routing_meta.data.outbound;
	handoff.result.dscp = routing_meta.data.dscp;
	handoff.result.routing_epoch_slot =
		routing_epoch_slot_sanitize(routing_epoch_slot);
	handoff.result.datapath_generation = pkt->datapath_generation;
	__builtin_memcpy(handoff.result.mac, pkt->ethh.h_source, 6);
	bpf_map_update_elem(&routing_handoff_map, &pkt->tuples.five,
			    &handoff, BPF_ANY);
	return redirect_to_control_plane_ingress();
}

static __always_inline __u64 udp_policy_epoch(__u8 encoded_slot)
{
	__u32 slot = (__u32)encoded_slot - 1;

	if (slot >= ROUTING_EPOCH_SLOT_NUM)
		return ~0ULL;

	__u64 *epoch = bpf_map_lookup_elem(&routing_epoch_map, &slot);

	return epoch ? *epoch : ~0ULL;
}

static __always_inline bool udp_cached_route_valid(const struct conn_state *state)
{
	__u8 out = state->meta.data.outbound;

	// Proxied flows are pinned to a userspace owner across reloads.
	if (out != OUTBOUND_DIRECT && out != OUTBOUND_BLOCK)
		return true;

	__u32 *active = bpf_map_lookup_elem(&active_routing_epoch_map, &zero_key);
	__u8 slot = state->routing_epoch_slot;

	// Compare at full width. Beyond the stored 32-bit range, recompute
	// instead of allowing a wrapped epoch to match an older decision.
	return active && slot && slot == routing_epoch_slot_encode(*active) &&
	       state->datapath_generation == PARAM.datapath_generation &&
	       state->udp_policy_epoch == udp_policy_epoch(slot);
}

static __always_inline void stamp_udp_route(struct conn_state *state,
					    __u8 slot, __u8 outbound)
{
	state->routing_epoch_slot = slot;
	state->udp_policy_epoch = (outbound == OUTBOUND_DIRECT ||
				   outbound == OUTBOUND_BLOCK) ?
				  (__u32)udp_policy_epoch(slot) : 0;
}

static __noinline int do_tproxy_lan_ingress(struct __sk_buff *skb, __u32 link_h_len)
{
	int failsafe_act;

	if (crash_failsafe_action(&failsafe_act))
		return failsafe_act;

	// Per-CPU scratch to stay under 512-byte stack limit.
	__u32 scratch_key = 0;
	struct parsed_packet *pkt =
		bpf_map_lookup_elem(&pkt_scratch_map, &scratch_key);

	if (!pkt)
		return TC_ACT_SHOT;

	/* A direct-proof bit is only ever granted by the direct branches below.
	 * Drop any stale copy so passthrough paths cannot carry one. */
	if (PARAM.direct_proof_mark)
		skb->mark &= ~PARAM.direct_proof_mark;

	/* Ensure scratch bytes are initialized even if verifier can't precisely
	 * track writes done through callee pointer arguments. */
	__builtin_memset(pkt, 0, sizeof(*pkt));
	int ret = parse_packet(skb, link_h_len, pkt);

	if (ret) {
		if (ret < 0) {
			bpf_printk("parse_transport error: %d, dropping", ret);
			return TC_ACT_SHOT;
		}
		if (fakeip_skb_daddr(skb, link_h_len)) {
			__u32 k = 0;
			struct parse_transport_ctx *tctx =
				bpf_map_lookup_elem(&parse_ctx_scratch_map, &k);

			if (tctx && ret != PARSE_FRAGMENT)
				return fakeip_lan_non_tcpudp(
					skb, link_h_len, tctx->ethh.h_proto,
					tctx->iph.protocol, tctx->l4proto, tctx->icmp6_off);
			return TC_ACT_SHOT;
		}
		return DAE_TC_CONTINUE;
	}

	bool dest_is_fakeip = fakeip_hit_dest(&pkt->tuples, pkt->ethh.h_proto);

	if (link_h_len == ETH_HLEN && mac_assoc_enabled)
		mac_assoc_learn(pkt->ethh.h_source,
				pkt->tuples.five.sip.u6_addr8);

	/*
   * ip rule add fwmark 0x8000000/0x8000000 table 2023
   * ip route add local default dev lo table 2023
   * ip -6 rule add fwmark 0x8000000/0x8000000 table 2023
   * ip -6 route add local default dev lo table 2023

   * ip rule del fwmark 0x8000000/0x8000000 table 2023
   * ip route del local default dev lo table 2023
   * ip -6 rule del fwmark 0x8000000/0x8000000 table 2023
   * ip -6 route del local default dev lo table 2023
   */
	if (pkt->l4proto == IPPROTO_TCP &&
	    !is_new_tcp_connection(&pkt->tcph)) {
		__u8 outbound;
		__u32 mark;
		struct conn_state *tcp_state;

		// Track TCP connection state; reuse returned pointer.
		tcp_state = mark_tcp_seen(&pkt->tuples.five, &pkt->tcph, false,
					  NULL, NULL, NULL, NULL,
					  0, NULL, 0,
					  ROUTING_EPOCH_SLOT_UNKNOWN);
		// No cached state for an established packet: keep the historical
		// passthrough behavior instead of recomputing routing.
		// FakeIP must not take that passthrough: 28.x/198.18 is not a
		// real on-wire destination (RFC 6890). Continue to routing below.
		if (!tcp_state) {
			if (dest_is_fakeip)
				goto lan_new_flow_route;
			return DAE_TC_CONTINUE;
		}

		/* Compatibility restore for 030902f behavior and align with WAN
		 * non-SYN session handling: reuse cached routing result for
		 * established TCP packets.
		 */
		if (!tcp_state->meta.data.has_routing) {
			if (dest_is_fakeip)
				goto lan_new_flow_route;
			/* No cache: keep historical direct-pass semantics (e.g.
			 * single-arm / reply-path traffic).
			 */
			return DAE_TC_CONTINUE;
		}

		// Load routing from the conn_state we already looked up
		union routing_meta meta = { .raw = tcp_state->meta.raw };

		outbound = meta.data.outbound;
		mark = meta.data.mark;

		if (outbound == OUTBOUND_DIRECT && !dest_is_fakeip) {
			skb->mark = direct_proof_skb_mark(mark);
			return DAE_TC_CONTINUE;
		}
		if (dest_is_fakeip)
			outbound = OUTBOUND_CONTROL_PLANE_ROUTING;
		if (unlikely(outbound == OUTBOUND_BLOCK))
			return TC_ACT_SHOT;
		meta.data.outbound = outbound;
		pkt->datapath_generation = tcp_state->datapath_generation;
		return redirect_lan_packet_to_control_plane(
			skb, link_h_len, pkt, meta.raw,
			tcp_state->routing_epoch_slot);
	}

	// Routing for new connection.
lan_new_flow_route:;
	__u32 route_flag[8] = {};
	struct conn_state *tcp_state = NULL;
	struct conn_state *udp_state = NULL;

	if (pkt->l4proto == IPPROTO_TCP) {
		// Track TCP connection state for new connections from LAN.
		// This ensures routing cache entries can be cleaned up via
		// cascade deletion when the connection expires.
		tcp_state = mark_tcp_seen(&pkt->tuples.five, &pkt->tcph, false,
					  NULL, NULL, NULL, NULL,
					  pkt->tuples.dscp, NULL, 0,
					  ROUTING_EPOCH_SLOT_UNKNOWN);
		route_flag[0] = L4ProtoType_TCP;
	} else {
		if (!is_short_lived_udp_traffic(&pkt->tuples.five)) {
			// Fast path: Check conn state for established UDP flows
			udp_state = mark_udp_seen(&pkt->tuples.five, false,
						  NULL, NULL, NULL, NULL,
						  pkt->tuples.dscp, NULL, 0,
						  ROUTING_EPOCH_SLOT_UNKNOWN);
			if (udp_state && udp_state->is_wan_ingress_direction &&
			    !dest_is_fakeip) {
				// Replay (outbound) of an inbound flow => direct.
				skb->mark |= PARAM.direct_proof_mark;
				return DAE_TC_CONTINUE;
			}

			// Fast path: Use cached routing if available
			if (udp_state && udp_state->meta.data.has_routing &&
			    !dest_is_fakeip && udp_cached_route_valid(udp_state)) {
				// Load routing from conn state - skip expensive route() call!
				__u8 outbound = udp_state->meta.data.outbound;
				__u32 mark = udp_state->meta.data.mark;

				if (outbound == OUTBOUND_DIRECT) {
					skb->mark = direct_proof_skb_mark(mark);
					goto direct;
				} else if (unlikely(outbound == OUTBOUND_BLOCK)) {
					goto block;
				}

				/* last_seen_ns already refreshed by mark_udp_seen. */
				pkt->datapath_generation = udp_state->datapath_generation;
				return redirect_lan_packet_to_control_plane(
					skb, link_h_len, pkt, udp_state->meta.raw,
					udp_state->routing_epoch_slot);
			}
		}
		route_flag[0] = L4ProtoType_UDP;
	}
	route_flag[1] = (skb->protocol == bpf_htons(ETH_P_IP)) ? IpVersionType_4 :
							      IpVersionType_6;
	route_flag[6] = pkt->tuples.dscp;
	__be32 mac_be[4] = {
		0,
		0,
		bpf_htonl(((__u32)pkt->ethh.h_source[0] << 8) |
			  (__u32)pkt->ethh.h_source[1]),
		bpf_htonl(((__u32)pkt->ethh.h_source[2] << 24) |
			  ((__u32)pkt->ethh.h_source[3] << 16) |
			  ((__u32)pkt->ethh.h_source[4] << 8) |
			  (__u32)pkt->ethh.h_source[5]),
	};

	// Socket lookup before routing for UDP services addressed to this host.
	// Wildcard listeners also match forwarded destinations, so require an
	// exact local address before looking up a socket. Never bypass FakeIP.
	// TCP is not looked up here: every non-SYN packet already returned above,
	// so only SYNs reach this point and a SYN must go through routing.
	if (pkt->l4proto == IPPROTO_UDP && !dest_is_fakeip &&
	    bpf_map_lookup_elem(&local_addr_map, &pkt->tuples.five.dip)) {
		struct bpf_sock_tuple tuple = { 0 };
		__u32 tuple_size;
		struct bpf_sock *sk;

		// Use ethh->h_proto instead of skb->protocol for consistency
		// with parse_transport and to handle L3-only packets correctly
		if (pkt->ethh.h_proto == bpf_htons(ETH_P_IP)) {
			tuple.ipv4.daddr = pkt->tuples.five.dip.u6_addr32[3];
			tuple.ipv4.saddr = pkt->tuples.five.sip.u6_addr32[3];
			tuple.ipv4.dport = pkt->tuples.five.dport;
			tuple.ipv4.sport = pkt->tuples.five.sport;
			tuple_size = sizeof(tuple.ipv4);
		} else {
			__builtin_memcpy(tuple.ipv6.daddr, &pkt->tuples.five.dip,
					 IPV6_BYTE_LENGTH);
			__builtin_memcpy(tuple.ipv6.saddr, &pkt->tuples.five.sip,
					 IPV6_BYTE_LENGTH);
			tuple.ipv6.dport = pkt->tuples.five.dport;
			tuple.ipv6.sport = pkt->tuples.five.sport;
			tuple_size = sizeof(tuple.ipv6);
		}

		/* Look up in the netns of the hook (the LAN-side host netns):
		 * dae_netns_id would search dae's own netns, which can only ever
		 * match dae sockets and makes the local-service branch below
		 * unreachable. -1 selects "the netns of ctx".
		 */
		sk = bpf_sk_lookup_udp(skb, &tuple, tuple_size,
				       (__u64)(s32)-1, 0);
		if (sk) {
			if (!bpf_sock_is_dae_socket(sk)) {
				bpf_sk_release(sk);
#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
				bpf_printk("udp(lan): local socket found, pass through");
#endif
				return DAE_TC_CONTINUE;
			}
			bpf_sk_release(sk);
		}
	}

	__s64 s64_ret;

	if (dest_is_fakeip) {
		s64_ret = OUTBOUND_CONTROL_PLANE_ROUTING;
	} else {
		s64_ret = route(route_flag,
				pkt->l4proto == IPPROTO_TCP ? (const void *)&pkt->tcph :
							      (const void *)&pkt->udph,
				pkt->tuples.five.sip.u6_addr32,
				pkt->tuples.five.dip.u6_addr32,
				mac_be);
	}
	if (s64_ret < 0) {
		bpf_printk("shot routing: %d", s64_ret);
		return TC_ACT_SHOT;
	}

	__u8 outbound = s64_ret & 0xff;
	__u32 mark = s64_ret >> 8;
	__u8 must = (s64_ret >> 40) & 1;
	__u8 routing_epoch_slot =
		routing_epoch_slot_from_route_result(s64_ret);

	outbound = collapse_kernel_direct_outbound(skb, outbound, pkt->l4proto,
						   pkt->tuples.five.dport);

	// Cache routing in conn state (skip DNS to avoid map churn).
	if (pkt->l4proto == IPPROTO_UDP &&
	    is_short_lived_udp_traffic(&pkt->tuples.five)) {
		// Skip cache for short-lived DNS to avoid map churn.
	} else if (pkt->l4proto == IPPROTO_TCP && tcp_state) {
		// Directly update the TCP conn state we already looked up
		__builtin_memcpy(tcp_state->mac, pkt->ethh.h_source, 6);
		tcp_state->routing_epoch_slot = routing_epoch_slot;
		tcp_state->datapath_generation = PARAM.datapath_generation;
		union routing_meta _m = build_routing_meta(outbound, mark, must,
						    pkt->tuples.dscp);
		publish_routing_meta(&tcp_state->meta, _m);
	} else if (pkt->l4proto == IPPROTO_UDP && udp_state) {
		// Directly update the UDP conn state we already looked up
		__builtin_memcpy(udp_state->mac, pkt->ethh.h_source, 6);
		stamp_udp_route(udp_state, routing_epoch_slot, outbound);
		udp_state->datapath_generation = PARAM.datapath_generation;
		union routing_meta _m = build_routing_meta(outbound, mark, must,
							    pkt->tuples.dscp);
		publish_routing_meta(&udp_state->meta, _m);
	}

	// Fail-closed: TCP without conn state must drop to prevent traffic leakage.
	// FakeIP is the exception: non-SYN never creates conn_state, and
	// forwarding 28.x/198.18 is RFC 6890 leakage. Tproxy even if the map
	// did not insert an entry.
	if (pkt->l4proto == IPPROTO_TCP && !tcp_state && !dest_is_fakeip) {
		if (outbound == OUTBOUND_DIRECT && mark == 0) {
			skb->mark = direct_proof_skb_mark(mark);
#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
			bpf_printk("tcp(lan): GO OUTBOUND_DIRECT (MAP FULL)");
#endif
			goto direct;
		}
#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
		if (outbound == OUTBOUND_DIRECT)
			bpf_printk("tcp(lan): SHOT - MAP FULL, DIRECT WITH NON-ZERO MARK DROPPED");
		else
			bpf_printk("tcp(lan): SHOT - MAP FULL, PROXY CONNECTION DROPPED");
#endif
		goto block;
	}

#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
	if (pkt->l4proto == IPPROTO_TCP) {
		bpf_printk("tcp(lan): outbound: %u, target: %pI6:%u", outbound,
			   pkt->tuples.five.dip.u6_addr32,
			   bpf_ntohs(pkt->tuples.five.dport));
	} else {
		bpf_printk("udp(lan): outbound: %u, target: %pI6:%u", outbound,
			   pkt->tuples.five.dip.u6_addr32,
			   bpf_ntohs(pkt->tuples.five.dport));
	}
#endif

	if (outbound == OUTBOUND_DIRECT) {
		skb->mark = direct_proof_skb_mark(mark);
#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
		bpf_printk("GO OUTBOUND DIRECT");
#endif
		goto direct;
	} else if (unlikely(outbound == OUTBOUND_BLOCK)) {
#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
		bpf_printk("SHOT OUTBOUND_BLOCK");
#endif
		send_dae_event(DAE_EVENT_BLOCKED, 0, NULL, outbound,
			       pkt->l4proto, pkt->tuples.five.sip.u6_addr32,
			       pkt->tuples.five.dip.u6_addr32,
			       pkt->tuples.five.sport, pkt->tuples.five.dport);
		goto block;
	}

	if (!wan_outbound_is_alive(skb, outbound, pkt->l4proto,
				   pkt->tuples.five.dport)) {
		send_blocked_alive_event(outbound, pkt->l4proto,
					 pkt->tuples.five.sip.u6_addr32,
					 pkt->tuples.five.dip.u6_addr32,
					 pkt->tuples.five.sport,
					 pkt->tuples.five.dport);
		goto block;
	}
	pkt->datapath_generation = PARAM.datapath_generation;
	return redirect_lan_packet_to_control_plane(
		skb, link_h_len, pkt,
		build_routing_meta(outbound, mark, must, pkt->tuples.dscp).raw,
		routing_epoch_slot);

direct:
	return DAE_TC_CONTINUE;

block:
	return TC_ACT_SHOT;
}

SEC("tc/lan_ingress_l2")
int tproxy_lan_ingress_l2(struct __sk_buff *skb)
{
	return do_tproxy_lan_ingress(skb, 14);
}

SEC("tc/lan_ingress_l3")
int tproxy_lan_ingress_l3(struct __sk_buff *skb)
{
	return do_tproxy_lan_ingress(skb, 0);
}

// Cookie will change after the first packet, so we just use it for
// handshake.
static __always_inline bool pid_is_control_plane(struct __sk_buff *skb,
						 struct pid_pname **p)
{
	struct pid_pname *pid_pname;
	__u64 cookie = bpf_get_socket_cookie(skb);

	pid_pname = bpf_map_lookup_elem(&cookie_pid_map, &cookie);
	if (pid_pname) {
		__u64 now = bpf_ktime_get_ns();

		if (now - pid_pname->last_seen_ns > 1000000000ULL)
			pid_pname->last_seen_ns = now;
		if (p) {
			// Assign.
			*p = pid_pname;
		}
		// Get tproxy pid and compare if they are equal.
		__u32 pid_tproxy;

		pid_tproxy = PARAM.control_plane_pid;
		if (!pid_tproxy) {
			bpf_printk("control_plane_pid is not set.");
			return false;
		}
		return pid_pname->pid == pid_tproxy;
	}
	if (p)
		*p = NULL;
	/* Fallback for sockets that missed cookie_pid_map (e.g. non-handshake
	 * packets). Preserve the default reserved-bit behavior, but treat a
	 * custom so_mark_from_dae as the exact fwmark value configured by the
	 * user rather than silently turning it into a mask.
	 */
	if (PARAM.dae_socket_mark && PARAM.dae_socket_mark != 0x100)
		return skb->mark == PARAM.dae_socket_mark;
	return (skb->mark & 0x100) == 0x100;
}

static __noinline int do_tproxy_wan_ingress(struct __sk_buff *skb, __u32 link_h_len)
{
	__u32 scratch_key = 0;
	struct parse_transport_ctx *ctx =
		bpf_map_lookup_elem(&parse_ctx_scratch_map, &scratch_key);

	if (!ctx)
		return TC_ACT_SHOT;

	int ret = parse_transport(skb, link_h_len, ctx);

	if (ret) {
		// Negative: error - drop; Positive: unsupported protocol - pass through
		if (ret < 0) {
			bpf_printk("parse_transport error: %d, dropping", ret);
			return TC_ACT_SHOT;
		}
		{
			bool hit = false;

			if (ctx->ethh.h_proto == bpf_htons(ETH_P_IP))
				hit = fakeip_hit_v4(ctx->iph.daddr);
			else if (ctx->ethh.h_proto == bpf_htons(ETH_P_IPV6))
				hit = fakeip_hit_v6((const union ip6 *)&ctx->ipv6h.daddr);
			if (hit)
				return TC_ACT_SHOT;
		}
		return TC_ACT_OK;
	}

	struct tuples tuples;

	get_tuples(skb, &tuples, &ctx->iph, &ctx->ipv6h,
		   &ctx->tcph, &ctx->udph, ctx->l4proto);
	if (fakeip_hit_dest(&tuples, ctx->ethh.h_proto))
		return TC_ACT_SHOT;

	// Reverse-direction conntrack refresh.
	if (ctx->l4proto == IPPROTO_TCP) {
		struct tuples_key reversed_tuples_key;

		copy_reversed_tuples(&tuples.five, &reversed_tuples_key);
		mark_tcp_seen(&reversed_tuples_key, &ctx->tcph, true,
			      NULL, NULL, NULL, NULL,
			      0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN);
	} else if (ctx->l4proto == IPPROTO_UDP) {
		if (ctx->udph.source == bpf_htons(53) || ctx->udph.dest == bpf_htons(53))
			return DAE_TC_CONTINUE;

		struct tuples_key reversed_tuples_key;

		copy_reversed_tuples(&tuples.five, &reversed_tuples_key);
		mark_udp_seen(&reversed_tuples_key, true,
			      NULL, NULL, NULL, NULL,
			      0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN);
	}

	return DAE_TC_CONTINUE;
}

SEC("tc/wan_ingress_l2")
int tproxy_wan_ingress_l2(struct __sk_buff *skb)
{
	return do_tproxy_wan_ingress(skb, 14);
}

SEC("tc/wan_ingress_l3")
int tproxy_wan_ingress_l3(struct __sk_buff *skb)
{
	return do_tproxy_wan_ingress(skb, 0);
}

static __always_inline int
do_tproxy_wan_lan_ingress(struct __sk_buff *skb, __u32 link_h_len)
{
	int ret = do_tproxy_wan_ingress(skb, link_h_len);

	if (ret != DAE_TC_CONTINUE)
		return ret;
	return do_tproxy_lan_ingress(skb, link_h_len);
}

SEC("tc/wan_lan_ingress_l2")
int tproxy_wan_lan_ingress_l2(struct __sk_buff *skb)
{
	return do_tproxy_wan_lan_ingress(skb, 14);
}

SEC("tc/wan_lan_ingress_l3")
int tproxy_wan_lan_ingress_l3(struct __sk_buff *skb)
{
	return do_tproxy_wan_lan_ingress(skb, 0);
}

// Routing and redirect the packet back.
// We cannot modify the dest address here. So we cooperate with wan_ingress.
static __noinline bool
wan_outbound_is_alive(struct __sk_buff *skb, __u8 outbound, __u8 l4proto,
		      __be16 dport)
{
	/* Reserved outbounds (must_rules, control-plane routing, logical
	 * markers) have no connectivity entries: the map below is sized for
	 * user-defined ids only, so a reserved id would read a zeroed entry
	 * and silently drop the flow. This includes the control-plane punt
	 * outbound used by implicit sniff-punt rules; DNS bypasses below for
	 * the same reason. */
	if (outbound >= OUTBOUND_MUST_RULES)
		return true;

	/* DNS must always reach control plane; userspace handles fallback. */
	if (dport == bpf_htons(53))
		return true;
	/* FakeIP / kernel handoff uses outbound 0xFD. That slot is never
	 * written in outbound_connectivity_map (only real group ids are),
	 * so the ARRAY default 0 would SHOT every FakeIP SYN. */
	if (outbound == OUTBOUND_CONTROL_PLANE_ROUTING)
		return true;

	__u32 key = outbound_connectivity_map_key(skb, outbound, l4proto, dport);
	__u32 *alive = bpf_map_lookup_elem(&outbound_connectivity_map, &key);

	if (alive && (*alive & OUTBOUND_CONN_ALIVE_BIT) == 0)
		return false;
	return true;
}

static __noinline int
do_tproxy_wan_egress_tcp(struct __sk_buff *skb, __u32 link_h_len,
			 struct tuples *tuples, struct ethhdr *ethh,
			 struct tcphdr *tcph)
{
	bool tcp_state_syn = is_new_tcp_connection(tcph);
	__u8 outbound;
	bool must;
	__u32 mark;
	struct pid_pname *pid_pname = NULL;
	const char *handoff_pname = NULL;
	__u32 handoff_pid = 0;
	__u8 routing_epoch_slot = ROUTING_EPOCH_SLOT_UNKNOWN;
	__u16 datapath_generation = PARAM.datapath_generation;
	struct wan_egress_route_scratch *scratch =
		bpf_map_lookup_elem(&wan_egress_route_scratch_map, &zero_key);

	if (!scratch)
		return TC_ACT_SHOT;

	if (unlikely(tcp_state_syn)) {
		__builtin_memset(scratch, 0, sizeof(*scratch));
		scratch->flag[0] = L4ProtoType_TCP;
		if (skb->protocol == bpf_htons(ETH_P_IP))
			scratch->flag[1] = IpVersionType_4;
		else
			scratch->flag[1] = IpVersionType_6;
		scratch->flag[6] = tuples->dscp;
		if (pid_is_control_plane(skb, &pid_pname))
			return DAE_TC_CONTINUE;
		if (pid_pname)
			__builtin_memcpy(&scratch->flag[2], pid_pname->pname,
					 TASK_COMM_LEN);
		scratch->flag[7] = 1;
		if (link_h_len == ETH_HLEN) {
			scratch->mac_be[2] = bpf_htonl(((__u32)ethh->h_source[0] << 8) |
						  (__u32)ethh->h_source[1]);
			scratch->mac_be[3] = bpf_htonl(((__u32)ethh->h_source[2] << 24) |
						  ((__u32)ethh->h_source[3] << 16) |
						  ((__u32)ethh->h_source[4] << 8) |
						  (__u32)ethh->h_source[5]);
			__builtin_memcpy(scratch->mac, ethh->h_source, 6);
		}

		__s64 s64_ret = route(scratch->flag, tcph,
				      tuples->five.sip.u6_addr32,
				      tuples->five.dip.u6_addr32,
				      scratch->mac_be);

		if (s64_ret < 0) {
			bpf_printk("shot routing: %d", s64_ret);
			return TC_ACT_SHOT;
		}

		outbound = s64_ret & 0xff;
		mark = s64_ret >> 8;
		must = (s64_ret >> 40) & 1;
		routing_epoch_slot = routing_epoch_slot_from_route_result(s64_ret);
		outbound = collapse_kernel_direct_outbound(skb, outbound,
							   IPPROTO_TCP,
							   tuples->five.dport);
		scratch->must_val = must;

		__u8 dscp = tuples->dscp;
		const char *pname_str = NULL;
		__u32 pid_val = 0;

		if (pid_pname) {
			pname_str = pid_pname->pname;
			pid_val = pid_pname->pid;
			handoff_pname = pid_pname->pname;
			handoff_pid = pid_pname->pid;
		}

		__u8 *outbound_ptr = &outbound;
		__u32 *mark_ptr = &mark;
		__u8 *must_ptr = &scratch->must_val;

		if (outbound == OUTBOUND_DIRECT && mark == 0 && !must) {
			outbound_ptr = NULL;
			mark_ptr = NULL;
			must_ptr = NULL;
		}

		struct conn_state *tcp_conn = mark_tcp_seen(
			&tuples->five, tcph, false, outbound_ptr, mark_ptr,
			must_ptr, scratch->mac, dscp, pname_str, pid_val,
			routing_epoch_slot);

		if (!tcp_conn) {
			if (outbound == OUTBOUND_DIRECT && mark == 0)
				return DAE_TC_CONTINUE;
			return TC_ACT_SHOT;
		}

#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
		__u32 pid = pid_pname ? pid_pname->pid : 0;

		bpf_printk("tcp(wan): from %pI6:%u [PID %u]",
			   tuples->five.sip.u6_addr32,
			   bpf_ntohs(tuples->five.sport), pid);
		bpf_printk("tcp(wan): outbound: %u, %pI6:%u", outbound,
			   tuples->five.dip.u6_addr32,
			   bpf_ntohs(tuples->five.dport));
#endif
	} else {
		// Established TCP: only proxied connections have cached state.
		struct conn_state *tcp_conn = mark_tcp_seen(
			&tuples->five, tcph, false,
			NULL, NULL, NULL, NULL,
			0, NULL, 0, ROUTING_EPOCH_SLOT_UNKNOWN);

		if (!tcp_conn || !tcp_conn->meta.data.has_routing)
			return DAE_TC_CONTINUE;

		outbound = tcp_conn->meta.data.outbound;
		mark = tcp_conn->meta.data.mark;
		must = tcp_conn->meta.data.must;
		__builtin_memcpy(scratch->mac, tcp_conn->mac, 6);
		handoff_pname = (const char *)tcp_conn->pname;
		handoff_pid = tcp_conn->pid;
		routing_epoch_slot =
			routing_epoch_slot_sanitize(tcp_conn->routing_epoch_slot);
		datapath_generation = tcp_conn->datapath_generation;
	}

	if (!wan_egress_needs_control_plane(outbound, mark)) {
#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
		bpf_printk("GO OUTBOUND_DIRECT");
#endif
		skb->mark = mark;
		return DAE_TC_CONTINUE;
	} else if (unlikely(outbound == OUTBOUND_BLOCK)) {
#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
		bpf_printk("SHOT OUTBOUND_BLOCK");
#endif
		return TC_ACT_SHOT;
	}

	if (tcp_state_syn &&
	    !wan_outbound_is_alive(skb, outbound, IPPROTO_TCP,
				   tuples->five.dport)) {
		wan_blocked_alive_event(outbound, tuples);
		return TC_ACT_SHOT;
	}

	struct routing_result routing_result = {};

	fill_routing_result(&routing_result, mark, must, outbound, scratch->mac,
			    tuples->dscp, handoff_pname, handoff_pid,
			    routing_epoch_slot, datapath_generation);
	/* TCP has embedded conn-state routing metadata; handoff is best-effort. */
	publish_routing_handoff(&tuples->five, &routing_result);

	/* TCP needs redirect_track before the kernel-side handshake completes.
	 * Publishing it later from userspace is too late for the first SYN path.
	 */
	if (prep_redirect_to_control_plane(skb, link_h_len, tuples,
					   ethh, 1))
		return TC_ACT_SHOT;
	skb->cb[0] = TPROXY_MARK;
	skb->cb[1] = tcp_listener_l4proto(tcph);
	return redirect_to_control_plane_egress();
}

static __noinline int
do_tproxy_wan_egress_udp(struct __sk_buff *skb, __u32 link_h_len,
			 struct tuples *tuples, struct ethhdr *ethh,
			 struct udphdr *udph)
{
	struct pid_pname *pid_pname;
	__u8 outbound;
	__u32 mark;
	bool must;
	struct conn_state *udp_conn_state = NULL;
	__u8 mac[6] = {};
	const char *handoff_pname = NULL;
	__u32 handoff_pid = 0;
	__u8 routing_epoch_slot = ROUTING_EPOCH_SLOT_UNKNOWN;
	__u16 datapath_generation = PARAM.datapath_generation;
	bool cached_routing = false;

	__u32 scratch_key = 0;
	struct wan_egress_route_scratch *scratch =
		bpf_map_lookup_elem(&wan_egress_route_scratch_map, &scratch_key);
	if (!scratch)
		return TC_ACT_SHOT;

	__builtin_memset(scratch, 0, sizeof(*scratch));
	scratch->flag[0] = L4ProtoType_UDP;
	if (skb->protocol == bpf_htons(ETH_P_IP))
		scratch->flag[1] = IpVersionType_4;
	else
		scratch->flag[1] = IpVersionType_6;
	scratch->flag[6] = tuples->dscp;
	if (pid_is_control_plane(skb, &pid_pname))
		return DAE_TC_CONTINUE;

	if (!is_short_lived_udp_traffic(&tuples->five)) {
		udp_conn_state = mark_udp_seen(&tuples->five, false,
					       NULL, NULL, NULL, NULL,
					       0, NULL, 0,
					       ROUTING_EPOCH_SLOT_UNKNOWN);
		if (udp_conn_state && udp_conn_state->is_wan_ingress_direction)
			return DAE_TC_CONTINUE;

		if (udp_conn_state && udp_conn_state->meta.data.has_routing &&
		    udp_cached_route_valid(udp_conn_state)) {
			outbound = udp_conn_state->meta.data.outbound;
			mark = udp_conn_state->meta.data.mark;
			must = udp_conn_state->meta.data.must;
			__builtin_memcpy(mac, udp_conn_state->mac, 6);
			handoff_pname =
				(const char *)udp_conn_state->pname;
			handoff_pid = udp_conn_state->pid;
			routing_epoch_slot = routing_epoch_slot_sanitize(
				udp_conn_state->routing_epoch_slot);
			datapath_generation =
				udp_conn_state->datapath_generation;
			cached_routing = true;
			goto fast_path_skip_routing;
		}
	}

	if (pid_pname) {
		__builtin_memcpy(&scratch->flag[2], pid_pname->pname,
				 TASK_COMM_LEN);
		handoff_pname = pid_pname->pname;
		handoff_pid = pid_pname->pid;
	}
	scratch->flag[7] = 1;
	if (ethh) {
		scratch->mac_be[2] = bpf_htonl(((__u32)ethh->h_source[0] << 8) |
					  (__u32)ethh->h_source[1]);
		scratch->mac_be[3] = bpf_htonl(((__u32)ethh->h_source[2] << 24) |
					  ((__u32)ethh->h_source[3] << 16) |
					  ((__u32)ethh->h_source[4] << 8) |
					  (__u32)ethh->h_source[5]);
		__builtin_memcpy(mac, ethh->h_source, 6);
		__builtin_memcpy(scratch->mac, ethh->h_source, 6);
	}

	__s64 s64_ret = route(scratch->flag, udph,
			      tuples->five.sip.u6_addr32,
			      tuples->five.dip.u6_addr32,
			      scratch->mac_be);

	if (s64_ret < 0) {
		bpf_printk("shot routing: %d", s64_ret);
		return TC_ACT_SHOT;
	}

	outbound = s64_ret & 0xff;
	mark = s64_ret >> 8;
	must = (s64_ret >> 40) & 1;
	routing_epoch_slot = routing_epoch_slot_from_route_result(s64_ret);
	outbound = collapse_kernel_direct_outbound(skb, outbound, IPPROTO_UDP,
						   tuples->five.dport);

fast_path_skip_routing:
	/* last_seen_ns is owned by mark_udp_seen's 1s lazy refresh. Do not
	 * rewrite it here: that undoes the rate-limit and contends the
	 * conn_state_map cacheline on high-PPS WAN flows.
	 */
	if (!cached_routing && udp_conn_state &&
	    tuples->five.dport != bpf_htons(53)) {
		__builtin_memcpy(udp_conn_state->mac, mac, 6);
		if (pid_pname) {
			__builtin_memcpy(udp_conn_state->pname,
					 pid_pname->pname,
					 TASK_COMM_LEN);
			udp_conn_state->pid = pid_pname->pid;
		} else {
			__builtin_memset(udp_conn_state->pname, 0,
					 TASK_COMM_LEN);
			udp_conn_state->pid = 0;
		}
		stamp_udp_route(udp_conn_state, routing_epoch_slot, outbound);
		udp_conn_state->datapath_generation = datapath_generation;
		union routing_meta _m = build_routing_meta(outbound,
						   mark,
						   must,
						   tuples->dscp);
		publish_routing_meta(&udp_conn_state->meta, _m);
	}

#if defined(__DEBUG_ROUTING) || defined(__PRINT_ROUTING_RESULT)
	__u32 pid = pid_pname ? pid_pname->pid : 0;

	bpf_printk("udp(wan): from %pI6:%u [PID %u]", tuples->five.sip.u6_addr32,
		   bpf_ntohs(tuples->five.sport), pid);
	bpf_printk("udp(wan): outbound: %u, %pI6:%u", outbound,
		   tuples->five.dip.u6_addr32, bpf_ntohs(tuples->five.dport));
#endif

	if (!wan_egress_needs_control_plane(outbound, mark))
		return DAE_TC_CONTINUE;
	else if (unlikely(outbound == OUTBOUND_BLOCK))
		return TC_ACT_SHOT;

	if (!cached_routing &&
	    !wan_outbound_is_alive(skb, outbound, IPPROTO_UDP,
				   tuples->five.dport)) {
		wan_blocked_alive_event(outbound, tuples);
		return TC_ACT_SHOT;
	}

	struct routing_result routing_result = {};
	bool handoff_mandatory = udp_wan_egress_handoff_mandatory(tuples,
							      udp_conn_state);

	fill_routing_result(&routing_result, mark, must, outbound, mac,
			    tuples->dscp, handoff_pname, handoff_pid,
			    routing_epoch_slot, datapath_generation);
	if (publish_routing_handoff(&tuples->five, &routing_result) &&
	    handoff_mandatory)
		return TC_ACT_SHOT;

	if (prep_redirect_to_control_plane(skb, link_h_len, tuples,
					   ethh, 1))
		return TC_ACT_SHOT;
	skb->cb[0] = TPROXY_MARK;
	skb->cb[1] = IPPROTO_UDP;
	return redirect_to_control_plane_egress();
}

// Per-CPU scratch to stay under 512-byte stack limit across the call chain.
//
// Pass-through returns DAE_TC_CONTINUE, not TC_ACT_OK, so later programs see
// the packet under both classic cls_bpf and TCX multiprogram attachment.
static __noinline int do_tproxy_wan_egress(struct __sk_buff *skb, __u32 link_h_len)
{
	int failsafe_act;

	if (crash_failsafe_action(&failsafe_act))
		return failsafe_act;

	/* Forwarded LAN→WAN frames have ingress_ifindex != 0 and used to skip
	 * this hook entirely. If LAN ingress missed the FakeIP trap, 28.x
	 * leaked onto PPPoE (real DoD space) and TLS died with unexpected EOF.
	 */
	if (fakeip_skb_daddr(skb, link_h_len))
		return TC_ACT_SHOT;

	if (skb->ingress_ifindex != NOWHERE_IFINDEX)
		return DAE_TC_CONTINUE;

	__u32 scratch_key = 0;
	struct parsed_packet *pkt =
		bpf_map_lookup_elem(&pkt_scratch_map, &scratch_key);

	if (!pkt)
		return TC_ACT_SHOT;

	/* Zero-init for verifier. */
	__builtin_memset(pkt, 0, sizeof(*pkt));
	int ret = parse_packet(skb, link_h_len, pkt);

	if (ret) {
		if (ret < 0) {
			bpf_printk("wan_egress parse error: %d, dropping", ret);
			return TC_ACT_SHOT;
		}
		return DAE_TC_CONTINUE;
	}

	if (pkt->l4proto == IPPROTO_TCP)
		return do_tproxy_wan_egress_tcp(skb, link_h_len, &pkt->tuples,
						&pkt->ethh, &pkt->tcph);
	if (pkt->l4proto == IPPROTO_UDP)
		return do_tproxy_wan_egress_udp(skb, link_h_len, &pkt->tuples,
						&pkt->ethh, &pkt->udph);
	return DAE_TC_CONTINUE;
}

SEC("tc/wan_egress_l2")
int tproxy_wan_egress_l2(struct __sk_buff *skb)
{
	return do_tproxy_wan_egress(skb, 14);
}

SEC("tc/wan_egress_l3")
int tproxy_wan_egress_l3(struct __sk_buff *skb)
{
	return do_tproxy_wan_egress(skb, 0);
}

static __always_inline int
do_tproxy_lan_wan_egress(struct __sk_buff *skb, __u32 link_h_len)
{
	int ret = do_tproxy_lan_egress(skb, link_h_len);

	if (ret != DAE_TC_CONTINUE)
		return ret;
	return do_tproxy_wan_egress(skb, link_h_len);
}

SEC("tc/lan_wan_egress_l2")
int tproxy_lan_wan_egress_l2(struct __sk_buff *skb)
{
	return do_tproxy_lan_wan_egress(skb, 14);
}

SEC("tc/lan_wan_egress_l3")
int tproxy_lan_wan_egress_l3(struct __sk_buff *skb)
{
	return do_tproxy_lan_wan_egress(skb, 0);
}

static __always_inline int assign_udp_listener(struct __sk_buff *skb)
{
	struct bpf_sock *sk = bpf_map_lookup_elem(&listen_socket_map, &one_key);

	if (!sk)
		return -1;

	int ret = bpf_sk_assign(skb, sk, 0);

	bpf_sk_release(sk);
	return ret;
}

SEC("tc/dae0peer_ingress")
int tproxy_dae0peer_ingress(struct __sk_buff *skb)
{
	/* Only packets redirected from wan_egress or lan_ingress have this cb mark.
   */
	if (skb->cb[0] != TPROXY_MARK)
		return TC_ACT_SHOT;

	/* ip rule add fwmark 0x8000000/0x8000000 table 2023
   * ip route add local default dev lo table 2023
   */
	skb->mark = TPROXY_MARK;
	bpf_skb_change_type(skb, PACKET_HOST);

	/* TCP, including SYN, retains the kernel's established/TIME_WAIT lookup
	 * so tproxy_tcp_listener selects its listener later in the stack.
	 * UDP uses TC bpf_sk_assign so skb_steal_sock bypasses bound
	 * AnyfromPool sockets inside daens and natively delivers dual-stack
	 * IPv4/IPv6 packets; the UDP TPROXY listener omits SO_REUSEPORT so
	 * Linux 6.1+ accepts bpf_sk_assign without rejecting the socket.
	 */
	__u8 l4proto = skb->cb[1];

	if (l4proto == IPPROTO_UDP)
		assign_udp_listener(skb);
	return TC_ACT_OK;
}

// load_redirect_tuple_fast returns this code when it cannot safely parse via
// direct packet access and should fall back to bpf_skb_load_bytes.
#define LOAD_REDIRECT_TUPLE_FALLBACK 2

static __always_inline int
load_redirect_tuple_fast(struct __sk_buff *skb,
			 struct redirect_tuple *redirect_tuple)
{
	void *data, *data_end;

	// Pull up to 128 bytes to linear region for direct access.
	// Clamp to skb->len so small packets (<128B) do not fail with -ENOMEM.
#define REDIRECT_PULL_SIZE 128
	__u32 pull_len = skb->len < REDIRECT_PULL_SIZE ? skb->len : REDIRECT_PULL_SIZE;

	if (pull_len == 0 || bpf_skb_pull_data(skb, pull_len))
		return LOAD_REDIRECT_TUPLE_FALLBACK;

	data = (void *)(long)skb->data;
	data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;

	if ((void *)(eth + 1) > data_end)
		return LOAD_REDIRECT_TUPLE_FALLBACK;
	if (eth->h_proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *iph = data + ETH_HLEN;

		if ((void *)(iph + 1) > data_end)
			return LOAD_REDIRECT_TUPLE_FALLBACK;
		// Use IPv4-mapped IPv6 format with ffff marker to match insert side
		redirect_tuple->sip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		redirect_tuple->sip.u6_addr32[3] = iph->daddr;
		redirect_tuple->dip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		redirect_tuple->dip.u6_addr32[3] = iph->saddr;
		return 0;
	}
	if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ipv6h = data + ETH_HLEN;

		if ((void *)(ipv6h + 1) > data_end)
			return LOAD_REDIRECT_TUPLE_FALLBACK;
		__builtin_memcpy(&redirect_tuple->sip, &ipv6h->daddr,
				 sizeof(redirect_tuple->sip));
		__builtin_memcpy(&redirect_tuple->dip, &ipv6h->saddr,
				 sizeof(redirect_tuple->dip));
		return 0;
	}
	return 1;
}

static __always_inline int
load_redirect_tuple_slow(struct __sk_buff *skb,
			 struct redirect_tuple *redirect_tuple)
{
	int ret;

	if (skb->protocol == bpf_htons(ETH_P_IP)) {
		// Set ffff marker first for IPv4-mapped IPv6 format
		__u32 ffff_marker = bpf_htonl(0x0000ffff);

		redirect_tuple->sip.u6_addr32[2] = ffff_marker;
		redirect_tuple->dip.u6_addr32[2] = ffff_marker;

		ret = bpf_skb_load_bytes(skb,
					 ETH_HLEN + offsetof(struct iphdr, daddr),
					 &redirect_tuple->sip.u6_addr32[3],
					 sizeof(redirect_tuple->sip.u6_addr32[3]));
		if (ret)
			return ret;
		ret = bpf_skb_load_bytes(skb,
					 ETH_HLEN + offsetof(struct iphdr, saddr),
					 &redirect_tuple->dip.u6_addr32[3],
					 sizeof(redirect_tuple->dip.u6_addr32[3]));
		if (ret)
			return ret;
		return 0;
	}
	if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
		ret = bpf_skb_load_bytes(skb,
					 ETH_HLEN + offsetof(struct ipv6hdr, daddr),
					 &redirect_tuple->sip,
					 sizeof(redirect_tuple->sip));
		if (ret)
			return ret;
		ret = bpf_skb_load_bytes(skb,
					 ETH_HLEN + offsetof(struct ipv6hdr, saddr),
					 &redirect_tuple->dip,
					 sizeof(redirect_tuple->dip));
		if (ret)
			return ret;
		return 0;
	}
	return 1;
}

static __always_inline int
load_redirect_tuple(struct __sk_buff *skb,
		    struct redirect_tuple *redirect_tuple)
{
	int ret = load_redirect_tuple_fast(skb, redirect_tuple);

	if (ret == LOAD_REDIRECT_TUPLE_FALLBACK)
		return load_redirect_tuple_slow(skb, redirect_tuple);
	return ret;
}

SEC("tc/dae0_ingress")
int tproxy_dae0_ingress(struct __sk_buff *skb)
{
	struct redirect_tuple redirect_tuple = {};
	int ret;

	ret = load_redirect_tuple(skb, &redirect_tuple);
	if (ret)
		return TC_ACT_OK;
	struct redirect_entry *redirect_entry =
		bpf_map_lookup_elem(&redirect_track, &redirect_tuple);

	if (!redirect_entry)
		return TC_ACT_OK;

	{
		__u64 now = bpf_ktime_get_ns();

		if (now > redirect_entry->last_seen_ns &&
		    now - redirect_entry->last_seen_ns > 1000000000ULL)
			redirect_entry->last_seen_ns = now;
	}

	bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_source),
			    redirect_entry->dmac, sizeof(redirect_entry->dmac),
			    0);
	bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_dest),
			    redirect_entry->smac, sizeof(redirect_entry->smac),
			    0);
	__u32 type = redirect_entry->from_wan ? PACKET_HOST : PACKET_OTHERHOST;

	bpf_skb_change_type(skb, type);
	__u64 flags = redirect_entry->from_wan ? BPF_F_INGRESS : 0;

	return bpf_redirect(redirect_entry->ifindex, flags);
}

struct get_real_comm_ctx {
	char *arg_buf;
	u8 l;
};

static int __noinline get_real_comm_loop_cb(__u32 index, void *data)
{
	/*
	* For string like: /usr/lib/sddm/sddm-helper --socket /tmp/sddm-auth1
	* We extract "sddm-helper" from it.
	*/
	struct get_real_comm_ctx *ctx = (struct get_real_comm_ctx *)data;

	if (index >= MAX_ARG_LEN) // always false, just to make verifier happy
		return 1;
	if (unlikely(ctx->arg_buf[index] == '/'))
		ctx->l = index + 1;
	if (unlikely(ctx->arg_buf[index] == ' ' ||
		     ctx->arg_buf[index] == '\0')) {
		// Write to dst.
		ctx->arg_buf[index] = '\0';
		return 1;
	}
	return 0;
}

/// Parse command line arguments to get the real command name and tgid.
static __always_inline int get_pid_pname(struct pid_pname *pid_pname)
{
	int ret;

	// Populate tgid and timestamp first
	pid_pname->last_seen_ns = bpf_ktime_get_ns();
	pid_pname->pid = bpf_get_current_pid_tgid() >> 32;

	if (!PARAM.has_bpf_get_current_task) {
		if (bpf_get_current_comm(&pid_pname->pname, sizeof(pid_pname->pname)))
			pid_pname->pname[0] = '\0';
		return 0;
	}

	// Get pointer to args string.
	struct task_struct *task = (void *)bpf_get_current_task();
	char *args = (void *)BPF_CORE_READ(task, mm, arg_start);

	// Read args to buffer.
	char arg_buf[MAX_ARG_LEN]; // Allocate it out of ctx to pass CO-RE
	struct get_real_comm_ctx ctx = {};

	ctx.arg_buf = arg_buf;
	ret = bpf_core_read_user_str(arg_buf, MAX_ARG_LEN, args);
	if (unlikely(ret < 0)) {
		bpf_printk(
			"failed to read process name: bpf_core_read_user_str: %d",
			ret);
		return ret;
	}

	// Find range of command name.
	ret = bpf_loop(MAX_ARG_LEN, get_real_comm_loop_cb, &ctx, 0);
	if (unlikely(ret < 0))
		return ret;

	__u32 offset = ctx.l;

	_Static_assert((MAX_ARG_LEN & (MAX_ARG_LEN - 1)) == 0,
		       "MAX_ARG_LEN must be power of two");
	if (offset >= MAX_ARG_LEN) {
		pid_pname->pname[0] = '\0';
		return 0;
	}

	for (u8 i = 0; i < TASK_COMM_LEN; i++) {
		__u32 idx = offset + i;

		if (idx >= MAX_ARG_LEN) {
			pid_pname->pname[i] = '\0';
			break;
		}
		/* Keep bounds on the indexing register itself so clang cannot
		 * hoist &arg_buf[offset] as an unbounded pointer before the
		 * loop check.
		 */
		barrier_var(idx);
		idx &= MAX_ARG_LEN - 1;
		char ch = arg_buf[idx];

		if (ch == '\0') {
			pid_pname->pname[i] = '\0';
			break;
		}
		pid_pname->pname[i] = ch;
	}

	return 0;
}

static __always_inline int _update_map_elem_by_cookie(const __u64 cookie)
{
	if (unlikely(!cookie)) {
		bpf_printk("zero cookie");
		return -EINVAL;
	}
	struct pid_pname *existing = bpf_map_lookup_elem(&cookie_pid_map, &cookie);

	if (existing) {
		// Cookie to pid mapping already exists.
		existing->last_seen_ns = bpf_ktime_get_ns();
		return 0;
	}

	int ret;
	// Build value.
	struct pid_pname val = { 0 };

	ret = get_pid_pname(&val);
	if (ret)
		return ret;

	// Update map.
	ret = bpf_map_update_elem(&cookie_pid_map, &cookie, &val, BPF_ANY);
	if (unlikely(ret))
		return ret;

#ifdef __PRINT_SETUP_PROCESS_CONNNECTION
	bpf_printk("setup_mapping: %llu -> %s (%d)", cookie, val.pname,
		   val.pid);
#endif
	return 0;
}

static __always_inline int update_map_elem_by_cookie(const __u64 cookie)
{
	int ret;

	ret = _update_map_elem_by_cookie(cookie);
	if (ret) {
		// Fallback to only write pid to avoid loop due to packets sent by dae.
		struct pid_pname val = { 0 };

		val.last_seen_ns = bpf_ktime_get_ns();
		val.pid = bpf_get_current_pid_tgid() >> 32;
		bpf_map_update_elem(&cookie_pid_map, &cookie, &val, BPF_ANY);
		return ret;
	}
	return 0;
}

// Create cookie to pid, pname mapping.
SEC("cgroup/sock_create")
int tproxy_wan_cg_sock_create(struct bpf_sock *sk)
{
	update_map_elem_by_cookie(bpf_get_socket_cookie(sk));
	return 1;
}

// Remove cookie to pid, pname mapping.
SEC("cgroup/sock_release")
int tproxy_wan_cg_sock_release(struct bpf_sock *sk)
{
	__u64 cookie = bpf_get_socket_cookie(sk);

	if (unlikely(!cookie)) {
		bpf_printk("zero cookie");
		return 1;
	}
	bpf_map_delete_elem(&cookie_pid_map, &cookie);
	return 1;
}

SEC("cgroup/connect4")
int tproxy_wan_cg_connect4(struct bpf_sock_addr *ctx)
{
	update_map_elem_by_cookie(bpf_get_socket_cookie(ctx));
	return 1;
}

SEC("cgroup/connect6")
int tproxy_wan_cg_connect6(struct bpf_sock_addr *ctx)
{
	update_map_elem_by_cookie(bpf_get_socket_cookie(ctx));
	return 1;
}

SEC("cgroup/sendmsg4")
int tproxy_wan_cg_sendmsg4(struct bpf_sock_addr *ctx)
{
	update_map_elem_by_cookie(bpf_get_socket_cookie(ctx));
	return 1;
}

SEC("cgroup/sendmsg6")
int tproxy_wan_cg_sendmsg6(struct bpf_sock_addr *ctx)
{
	update_map_elem_by_cookie(bpf_get_socket_cookie(ctx));
	return 1;
}

#include "include/tcp_offload.h"

// tcp_offload_redirect is the stream-verdict (RX path) program for the
// fast_sock SOCKHASH. When a socket registered by the Go control plane
// receives data, this program redirects it to the peer relay socket's egress
// path (i.e. the peer socket transmits it), splicing the pair in-kernel.
//
// The upstream sockmap fast redirect used an sk_msg program with
// BPF_F_INGRESS (delivering written data into the peer receive queue), which
// never transmits bytes for a local<->remote relay pair; this sk_skb +
// egress-redirect design matches kernel selftest semantics instead.
//
// bpf_sk_redirect_hash returns SK_DROP when the key is not found, so a miss
// must be turned into SK_PASS before calling the helper or the packet would
// be silently dropped.
static __always_inline __u8
tcp_offload_check_pressure(struct tcp_offload_state_val *state,
			   struct tcp_offload_ctrl_val *ctrl,
			   struct tcp_offload_stats_val *stats,
			   __u64 cur_backlog, __u64 projected)
{
	__u64 flags = *(const volatile __u64 *)&ctrl->pause_flags;
	__u64 budget, go_bl, go_ep, excess, delta;
	__u64 cur_burst = 0;
	__u32 slot;

	if ((flags & TCP_OFFLOAD_CTRL_FLAG_MEM_PRESSURE) &&
	    projected > TCP_OFFLOAD_MEM_PRESSURE_FLOOR)
		return TCP_OFFLOAD_PAUSE_BPF_MEM;

	if (projected <= TCP_OFFLOAD_GLOBAL_NOISE_FLOOR) {
		if (cur_backlog <= (TCP_OFFLOAD_GLOBAL_NOISE_FLOOR >> 1) &&
		    state->last_excess > 0)
			state->last_excess = 0;
		return TCP_OFFLOAD_PAUSE_NONE;
	}

	budget = *(const volatile __u64 *)&ctrl->global_budget;
	go_bl = *(const volatile __u64 *)&ctrl->go_global_backlog;
	go_ep = *(const volatile __u64 *)&ctrl->go_epoch;
	excess = projected - TCP_OFFLOAD_GLOBAL_NOISE_FLOOR;
	delta = excess > state->last_excess ? excess - state->last_excess : 0;
	slot = (__u32)(go_ep & 3);

	if (stats) {
		__u64 seen_ep = *(const volatile __u64 *)&stats->burst_epoch;

		if (seen_ep != go_ep &&
		    __sync_val_compare_and_swap(&stats->burst_epoch,
						seen_ep, go_ep) == seen_ep) {
			__u32 clear_slot = (__u32)((go_ep + 2) & 3);

			*(volatile __u64 *)&stats->burst_bytes[clear_slot] = 0;
		}
		cur_burst = *(const volatile __u64 *)&stats->burst_bytes[slot];
	}

	if ((flags & TCP_OFFLOAD_CTRL_FLAG_GLOBAL_BUDGET) ||
	    (budget > 0 && go_bl + cur_burst + delta > budget))
		return TCP_OFFLOAD_PAUSE_BPF_GLOBAL;

	if (delta > 0) {
		state->last_excess = excess;
		if (stats)
			__sync_fetch_and_add(&stats->burst_bytes[slot], delta);
	}
	return TCP_OFFLOAD_PAUSE_NONE;
}

SEC("sk_skb/tcp_offload_redirect")
int tcp_offload_redirect(struct __sk_buff *skb)
{
	__u32 skb_len = skb->len;
	struct tuples_key peer_key = {};
	struct tcp_offload_state_val *state;
	struct bpf_sock *peer;
	int ret;

	/* A FIN-only skb has no payload for skb_send_sock. Redirecting it
	 * queues a zero-byte send, which sk_psock_backlog treats as EPIPE.
	 * Leave EOF on the source socket for the relay's half-close state. */
	if (skb_len == 0)
		return SK_PASS;

	// Key layout must match Go's makeTuplesKey(remote, local, TCP):
	// sip=remote, dip=local, sport=remote_port(BE), dport=local_port(BE).
	// __sk_buff.remote_port carries the network-order port in the high 16
	// bits on little-endian targets (convert_skb_access LSH 16);
	// local_port is host byte order.
	peer_key.l4proto = IPPROTO_TCP;
	peer_key.sport = tcp_offload_remote_port(skb->remote_port);
	peer_key.dport = bpf_htons((__u16)skb->local_port);
	if (skb->family == AF_INET) {
		peer_key.sip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		peer_key.sip.u6_addr32[3] = skb->remote_ip4;
		peer_key.dip.u6_addr32[2] = bpf_htonl(0x0000ffff);
		peer_key.dip.u6_addr32[3] = skb->local_ip4;
	} else if (skb->family == AF_INET6) {
		__builtin_memcpy(&peer_key.sip, skb->remote_ip6,
				 IPV6_BYTE_LENGTH);
		__builtin_memcpy(&peer_key.dip, skb->local_ip6, IPV6_BYTE_LENGTH);
	} else {
		return SK_PASS;
	}

	// Backlog fuse: a paused key passes data through to the userspace
	// fallback. The fast_sock entry stays registered so the kernel keeps
	// draining already-redirected skbs from the peer's egress retry queue.
	if (bpf_map_lookup_elem(&tcp_offload_pause, &peer_key))
		return SK_PASS;

	state = bpf_map_lookup_elem(&tcp_offload_state, &peer_key);
	if (state && state->paused)
		return SK_PASS;

	// Pre-check: bpf_sk_redirect_hash returns SK_DROP when the key is not
	// found, which would silently discard the packet. Pass instead. The
	// lookup acquires a socket reference that must be released before the
	// program exits (the redirect helper takes its own reference).
	peer = bpf_map_lookup_elem(&fast_sock, &peer_key);
	if (!peer)
		return SK_PASS;

	if (state) {
		struct tcp_offload_stats_val *stats = NULL;
		struct tcp_offload_ctrl_val *ctrl = NULL;
		struct tcp_sock *tp;
		__u64 cur_backlog = 0;
		__u64 projected = 0;
		bool have_backlog = false;
		__u8 pause_reason = TCP_OFFLOAD_PAUSE_NONE;
		__u32 zero = 0;

		tp = bpf_skc_to_tcp_sock(peer);
		if (tp) {
			/* Read bytes_acked before snd_una/write_seq so a
			 * concurrent ACK only undercounts accepted bytes. */
			__u64 acked = *(const volatile __u64 *)
				__builtin_preserve_access_index(&tp->bytes_acked);
			__u32 una = *(const volatile __u32 *)
				__builtin_preserve_access_index(&tp->snd_una);
			__u32 wseq = *(const volatile __u32 *)
				__builtin_preserve_access_index(&tp->write_seq);
			__s32 outq_s = (__s32)(wseq - una);
			__u64 outq = outq_s > 0 ? (__u64)(__u32)outq_s : 0;
			__u64 accepted = acked + outq;
			__u64 sent = accepted > state->tx_base ?
				     accepted - state->tx_base : 0;

			cur_backlog = state->redirected_bytes > sent ?
				      state->redirected_bytes - sent : 0;
			projected = cur_backlog + skb_len;
			have_backlog = true;
		}

		ctrl = bpf_map_lookup_elem(&tcp_offload_ctrl, &zero);
		stats = bpf_map_lookup_elem(&tcp_offload_stats, &zero);

		if (have_backlog && state->limit_bytes > 0 &&
		    projected > state->limit_bytes)
			pause_reason = TCP_OFFLOAD_PAUSE_BPF_FLOW;
		else if (ctrl && have_backlog)
			pause_reason = tcp_offload_check_pressure(state, ctrl,
								  stats,
								  cur_backlog,
								  projected);

		if (pause_reason != TCP_OFFLOAD_PAUSE_NONE) {
			__u8 one = 1;

			state->paused = pause_reason;
			bpf_map_update_elem(&tcp_offload_pause, &peer_key, &one,
					    BPF_ANY);
			if (stats) {
				if (pause_reason == TCP_OFFLOAD_PAUSE_BPF_FLOW)
					__sync_fetch_and_add(&stats->flow_fuses, 1);
				else if (pause_reason == TCP_OFFLOAD_PAUSE_BPF_GLOBAL)
					__sync_fetch_and_add(&stats->global_fuses, 1);
				else if (pause_reason == TCP_OFFLOAD_PAUSE_BPF_MEM)
					__sync_fetch_and_add(&stats->mem_fuses, 1);
			}
			bpf_sk_release(peer);
			return SK_PASS;
		}
	}

	bpf_sk_release(peer);

	// flags == 0 selects the egress path: the peer socket sends the data.
	ret = bpf_sk_redirect_hash(skb, &fast_sock, &peer_key, 0);
	if (ret == SK_PASS && state)
		state->redirected_bytes += skb_len;
	return ret;
}

SEC("license") const char __license[] = "Dual BSD/GPL";

/* tcp_offload_sent_account records, per reversed four-tuple, the bytes that
 * skb_send_sock pushes into a peer socket's send path. The key layout
 * must match tcp_offload_redirect's peer_key so the Go session can look up
 * both directions with its registered keys. Userspace picks the attach
 * site per kernel (see tcp_offload_hook.go): fentry on the outer wrapper
 * when only it is verified, or the kprobe variant on the shared inner
 * __skb_send_sock when LTO can bypass the wrapper.
 *
 * NOTE: the hook must sit on skb_send_sock, not skb_send_sock_locked.
 * The sockmap verdict egress path is sk_psock_verdict_apply ->
 * sk_psock_skb_redirect -> sk_psock_handle_skb -> skb_send_sock
 * (net/core/skmsg.c); skb_send_sock_locked's only caller in the whole
 * kernel is net/xfrm/espintcp.c, so a hook placed there never fires on
 * our redirect path and the sent counters stay empty (verified against
 * v6.12 and v6.17 sources). Both functions are identical one-line
 * tail-call wrappers into __skb_send_sock with the same first four
 * arguments, so the BPF_PROG signature below is unchanged.
 *
 * A successful attach does not prove this wrapper executes. LTO kernels
 * can bypass it and call __skb_send_sock directly; the E2E sent/inflow
 * assertions must still pass before relying on accounting on that kernel.
 *
 * An earlier EBUSY when attaching to skb_send_sock on 6.12/6.17/6.18 was
 * an attachment-conflict signal, not a function-shape artifact: the
 * kernel-side EBUSY conditions for fentry link_create are an EXT/freplace
 * program on the target, the same prog linked twice, or an existing
 * direct call on the target function (a trampoline with a different key,
 * or any other ftrace direct-call user); see kernel/bpf/trampoline.c
 * __bpf_trampoline_link_prog and kernel/trace/ftrace.c
 * register_ftrace_direct. The actual conflict was the reload-leftover
 * fentry link, fixed at the root by the per-bpfObjects link registry
 * (reuse across reload generations), so re-attaching to skb_send_sock
 * should now succeed.
 *
 * Accounting caveat: entry hooks count attempted lengths, including
 * partially completed and failed sends. Repeated attempts can exceed total
 * input, so this counter must not control the backlog fuse or FIN propagation.
 * The !sock_writeable check in sk_psock_handle_skb precedes this function;
 * retries rejected by that check do not reach this hook.
 *
 * KPROBE FALLBACK: on kernels without CONFIG_DYNAMIC_FTRACE (trimmed
 * router builds such as ImmortalWrt), functions carry no mcount NOP
 * entry, so fentry attach goes through bpf_arch_text_poke, which requires
 * the entry to be a 5-byte NOP and returns EBUSY for tail-call wrappers
 * whose entry is `jmp`. The kprobe variant attaches at any instruction
 * boundary and is selected by the Go side when the fentry attach fails. */
static __always_inline void
tcp_offload_sent_account_body(struct sk_buff *skb, int len)
{
	struct tuples_key key = {};
	__u64 *v;

	if (!tcp_offload_skb_key(skb, &key))
		return;

	v = bpf_map_lookup_elem(&tcp_offload_sent, &key);
	if (v) {
		__sync_fetch_and_add(v, len);
	} else {
		__u64 init = len;

		bpf_map_update_elem(&tcp_offload_sent, &key, &init, BPF_ANY);
	}
}

SEC("fentry/skb_send_sock")
int BPF_PROG(tcp_offload_sent_account, struct sock *sk, struct sk_buff *skb,
	     int offset, int len)
{
	tcp_offload_sent_account_body(skb, len);
	return 0;
}

SEC("kprobe/skb_send_sock")
int BPF_KPROBE(tcp_offload_sent_account_kprobe, struct sock *sk,
	       struct sk_buff *skb, int offset, int len)
{
	tcp_offload_sent_account_body(skb, len);
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int tproxy_sched_process_exit(void *ctx)
{
	struct crash_failsafe_state *st =
		bpf_map_lookup_elem(&crash_failsafe_map, &zero_key);

	if (!st || !st->armed)
		return 0;

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u32 tgid = (__u32)(pid_tgid >> 32);
	__u32 pid = (__u32)pid_tgid;

	if (pid == tgid && tgid == st->active_tgid)
		st->triggered = 1;
	return 0;
}
