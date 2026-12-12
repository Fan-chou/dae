/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef __DAE_IPV6_EXT_H
#define __DAE_IPV6_EXT_H

static __always_inline bool is_extension_header(__u8 nexthdr)
{
	switch (nexthdr) {
	case IPPROTO_HOPOPTS:
	case IPPROTO_ROUTING:
	case IPPROTO_FRAGMENT:
	case IPPROTO_DSTOPTS:
	case IPPROTO_AH:
	case IPPROTO_MH:
		return true;
	default:
		return false;
	}
}

/* Total length in bytes of a walkable IPv6 extension header. AH (RFC 4302)
 * encodes its length in 4-octet units excluding the first 8 octets:
 * (payload_len + 2) * 4. Every other extension header (incl. MH) uses
 * 8-octet units.
 */
static __always_inline __u32 ipv6_exthdr_len(__u8 nexthdr, __u8 len_field)
{
	if (nexthdr == IPPROTO_AH)
		return (__u32)(len_field + 2) * 4;
	return (__u32)(len_field + 1) << 3;
}

#endif
