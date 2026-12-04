/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+ */

/* This file contains definitions related to the UDP tunnel that carries
 * all Homa packets.
 */

#ifndef _HOMA_UDP_TUNNEL_H
#define _HOMA_UDP_TUNNEL_H

#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>

/**
 * define HOMA_UDP_PORT - All Homa packets are carried in UDP datagrams
 * whose source and destination ports are both this value.
 */
#define HOMA_UDP_PORT 5001

/**
 * define TRANSPORT_PROTOCOL - IP protocol number used on the wire for
 * packets carrying Homa messages (Homa packets are encapsulated in UDP).
 */
#define TRANSPORT_PROTOCOL IPPROTO_UDP

void     homa_udp_encap_err_rcv(struct sock *sk, struct sk_buff *skb, int err,
				__be16 udp_port, u32 info, u8 *payload);
void     homa_udp_destroy(struct homa_net *hnet);
int      homa_udp_init(struct homa_net *hnet, struct net *net);
void     homa_udp_xmit(struct sk_buff *skb, struct homa_net *hnet,
		       struct dst_entry *dst, struct flowi *flow, u8 tos);

/**
 * homa_encap_is_homa() - Return true if a packet is a Homa packet.
 * @skb:          Packet whose transport header is set.
 * @ip_protocol:  The protocol field from @skb's IP header (next header
 *                for IPv6).
 * Return:        See above.
 */
static inline bool homa_encap_is_homa(struct sk_buff *skb, int ip_protocol)
{
	struct udphdr _uh, *uh;

	if (ip_protocol != IPPROTO_UDP)
		return false;
	uh = skb_header_pointer(skb, skb_transport_offset(skb), sizeof(_uh),
				&_uh);
	return uh && uh->dest == htons(HOMA_UDP_PORT);
}

/**
 * homa_skb_reserve_tunnel_header() - Configure a newly allocated sk_buff
 * so that its transport header refers to where the UDP header will go,
 * immediately before the Homa header.
 * @skb:     Newly allocated sk_buff, with no headers set up yet.
 */
static inline void homa_skb_reserve_tunnel_header(struct sk_buff *skb)
{
	skb_set_transport_header(skb, -(int)sizeof(struct udphdr));
}

/**
 * homa_ip_udp_hdr_len() - Return the number of bytes of IP and UDP headers
 * that precede the Homa header in packets sent on a route.
 * @dst:     The route's dst.
 * Return:   See above.
 */
static inline int homa_ip_udp_hdr_len(const struct dst_entry *dst)
{
	return (dst->ops->family == AF_INET6 ? sizeof(struct ipv6hdr) :
		sizeof(struct iphdr)) + sizeof(struct udphdr);
}

#endif /* _HOMA_UDP_TUNNEL_H */
