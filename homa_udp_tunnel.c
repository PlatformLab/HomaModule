// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

/* This file implements the UDP tunnel that carries all Homa packets. Each
 * Homa packet travels in a UDP datagram whose source and destination ports
 * are both HOMA_UDP_PORT. The functions here set up the tunnel sockets,
 * add the UDP header to outgoing packets and handle ICMP errors for them.
 */

#include "homa_impl.h"
#include <net/udp_tunnel.h>
#include "homa_peer.h"
#include "homa_rpc.h"
#include "homa_udp_tunnel.h"

#ifndef __STRIP__ /* See strip.py */
#include "homa_offload.h"
#endif /* See strip.py */

/**
 * homa_udp_init() - Initialize UDP tunneling for a network namespace.
 * @hnet:    Homa's information about the namespace.
 * @net:     The network namespace.
 * Return:   Zero for success, otherwise a negative errno.
 */
int homa_udp_init(struct homa_net *hnet, struct net *net)
{
	struct udp_tunnel_sock_cfg tunnel = {
		/* Any nonzero value enables the encap callbacks. */
		.encap_type = 1,
		.encap_rcv = homa_softirq,
		.encap_err_lookup = homa_udp_err_lookup,
#ifndef __STRIP__ /* See strip.py */
		.gro_receive = homa_gro_receive,
		.gro_complete = homa_gro_complete,
#endif /* See strip.py */
	};
	struct udp_port_cfg port = {
		.family = AF_INET,
		.local_udp_port = htons(HOMA_UDP_PORT),
		.use_udp_checksums = true,
	};
	struct socket *udp4, *udp6;
	int err;

	err = udp_sock_create4(net, &port, &udp4);
	if (err)
		return err;
	port.family = AF_INET6;
	port.ipv6_v6only = true;
	port.use_udp6_tx_checksums = true;
	port.use_udp6_rx_checksums = true;
	err = udp_sock_create6(net, &port, &udp6);
	if (err) {
		udp_tunnel_sock_release(udp4);
		return err;
	}
	setup_udp_tunnel_sock(net, udp4, &tunnel);
	setup_udp_tunnel_sock(net, udp6, &tunnel);
	hnet->udp4 = udp4;
	hnet->udp6 = udp6;
	return 0;
}

/**
 * homa_udp_destroy() - This function is invoked during namespace
 * destruction to clean up information related to UDP tunneling. It must
 * not be invoked until all Homa sockets in the namespace have been shut
 * down.
 * @hnet:    Homa's information about the namespace.
 */
void homa_udp_destroy(struct homa_net *hnet)
{
	udp_tunnel_sock_release(hnet->udp4);
	udp_tunnel_sock_release(hnet->udp6);

	/* Callbacks for packets that arrived before the sockets were
	 * closed may still be running; wait for them, since hnet will be
	 * freed when this namespace's Homa information is destroyed.
	 */
	synchronize_rcu();
}

/**
 * homa_udp_xmit4() - Add UDP and IPv4 headers to a Homa packet and transmit
 * it. This saves about 0.2 μsecs per packet relative to udp_tunnel_xmit_skb
 * (as of December 2026) because it omits skb_scrub_packet (not needed for
 * Homa packets) and computes an IP id with siphash only when the packet can
 * be fragmented.
 * @skb:     Packet to transmit, with skb->data at the Homa header. The
 *           packet is consumed.
 * @sk:      Homa's IPv4 UDP tunnel socket.
 * @dst:     Route for the packet; the caller's reference is consumed.
 * @flow4:   Flow used to look up @dst.
 * @tos:     Value for the TOS field of the IP header.
 */
void homa_udp_xmit4(struct sk_buff *skb, struct sock *sk,
		    struct dst_entry *dst, struct flowi4 *flow4, u8 tos)
{
	struct iphdr *iph;
	struct udphdr *uh;

	__skb_push(skb, sizeof(*uh));
	skb_reset_transport_header(skb);
	uh = udp_hdr(skb);
	uh->source = htons(HOMA_UDP_PORT);
	uh->dest = htons(HOMA_UDP_PORT);
	uh->len = htons(skb->len);
	udp_set_csum(false, skb, flow4->saddr, flow4->daddr, skb->len);

	skb_dst_set(skb, dst);
	memset(IPCB(skb), 0, sizeof(*IPCB(skb)));
	__skb_push(skb, sizeof(*iph));
	skb_reset_network_header(skb);
	iph = ip_hdr(skb);
	iph->version = 4;
	iph->ihl = sizeof(*iph) >> 2;
	iph->tos = tos;
	iph->protocol = IPPROTO_UDP;
	iph->ttl = ip4_dst_hoplimit(dst);
	iph->saddr = flow4->saddr;
	iph->daddr = flow4->daddr;
	if (ip_mtu_locked(dst)) {
		iph->frag_off = 0;
		__ip_select_ident(sock_net(sk), iph,
				  skb_shinfo(skb)->gso_segs ?: 1);
	} else {
		/* As in ip_select_ident_segs for unfragmentable packets. */
		iph->frag_off = htons(IP_DF);
		iph->id = 0;
	}
	ip_local_out(sock_net(sk), sk, skb);
}

/**
 * homa_udp_xmit() - Encapsulate a Homa packet in a UDP datagram and
 * transmit it.
 * @skb:     Packet to transmit, with skb->data at the Homa header. The
 *           packet is consumed.
 * @hnet:    Homa's information about the namespace in which the packet
 *           is sent.
 * @route:   Route for the packet.
 * @tos:     Value for the TOS field of the IP header (traffic class for
 *           IPv6).
 */
void homa_udp_xmit(struct sk_buff *skb, struct homa_net *hnet,
		   struct homa_route *route, u8 tos)
{
	struct dst_entry *dst = homa_route_dst(route);
	struct flowi *flow = homa_route_flow(route);
	struct socket *udp_sock;

	/* GSO packets must be set up for checksum offload here (the UDP
	 * header will be added just before skb->data); the UDP tunnel code
	 * does this itself for other packets.
	 */
	if (skb_is_gso(skb)) {
		skb->ip_summed = CHECKSUM_PARTIAL;
		skb->csum_start = skb_headroom(skb) - sizeof(struct udphdr);
		skb->csum_offset = offsetof(struct udphdr, check);
	}

	/* udp_tunnel_xmit_skb and udp_tunnel6_xmit_skb must be invoked with
	 * bottom halves disabled.
	 */
	rcu_read_lock_bh();
	if (dst->ops->family == AF_INET6) {
		struct flowi6 *flow6 = &flow->u.ip6;
		struct net *net;
		__be32 label;

		udp_sock = hnet->udp6;

		/* Same flow label as ip6_xmit would generate. */
		net = sock_net(udp_sock->sk);
		label = ip6_make_flowlabel(net, skb, flow6->flowlabel,
					   ip6_default_np_autolabel(net),
					   flow6);
		udp_tunnel6_xmit_skb(dst, udp_sock->sk, skb, NULL,
				     &flow6->saddr, &flow6->daddr, tos,
				     ip6_dst_hoplimit(dst), label,
				     htons(HOMA_UDP_PORT),
				     htons(HOMA_UDP_PORT), false);
	} else {
		homa_udp_xmit4(skb, hnet->udp4->sk, dst, &flow->u.ip4, tos);
	}
	rcu_read_unlock_bh();
}

/**
 * homa_udp_handle_err() - Aborts the RPCs affected by an incoming ICMP
 * error message for a Homa packet.
 * @sk:       Homa's UDP tunnel socket for the namespace.
 * @skb:      The ICMP message; skb->data refers to the IP header of the
 *            original packet (the start of the packet that caused the
 *            error, which the ICMP message carries). Not consumed.
 * @type:     ICMP (or ICMPv6) type from the message.
 * @code:     ICMP (or ICMPv6) code from the message.
 * @info:     ICMP information field (used only for logging).
 * @payload:  Homa header of the original packet (only the part included in
 *            the ICMP message is present).
 */
void homa_udp_handle_err(struct sock *sk, struct sk_buff *skb, int type,
			 int code, u32 info, u8 *payload)
{
	struct homa_net *hnet = homa_net(sock_net(sk));
	__be16 *dport, dport_buf;
	struct in6_addr daddr;
	int homa_port = 0;
	int error = 0;

	if (sk->sk_family == AF_INET) {
		ipv6_addr_set_v4mapped(((struct iphdr *)skb->data)->daddr,
				       &daddr);
		if (type == ICMP_DEST_UNREACH && code == ICMP_PORT_UNREACH)
			error = -ENOTCONN;
		else if (type == ICMP_DEST_UNREACH && code == ICMP_PROT_UNREACH)
			error = -EPROTONOSUPPORT;
		else if (type == ICMP_DEST_UNREACH)
			error = -EHOSTUNREACH;
		else
			pr_notice("%s invoked with info %x, ICMP type %d, ICMP code %d\n",
				  __func__, info, type, code);
	} else {
		daddr = ((struct ipv6hdr *)skb->data)->daddr;
		if (type == ICMPV6_DEST_UNREACH && code == ICMPV6_PORT_UNREACH)
			error = -ENOTCONN;
		else if (type == ICMPV6_DEST_UNREACH &&
			 code == ICMPV6_ADDR_UNREACH)
			error = -EHOSTUNREACH;
		else if (type == ICMPV6_PARAMPROB &&
			 code == ICMPV6_UNK_NEXTHDR)
			error = -EPROTONOSUPPORT;
	}
	if (error == 0)
		return;
	if (error == -ENOTCONN) {
		/* If the ICMP message doesn't include the Homa port, abort
		 * all RPCs for the peer.
		 */
		dport = skb_header_pointer(skb, payload - skb->data +
					   offsetof(struct homa_common_hdr,
						    dport),
					   sizeof(dport_buf), &dport_buf);
		if (dport)
			homa_port = ntohs(*dport);
	}
	homa_abort_rpcs(hnet, &daddr, homa_port, error);
}

/**
 * homa_udp_err_lookup() - Invoked by the UDP stack (as the tunnel's
 * encap_err_lookup callback) when an ICMP error message arrives for a Homa
 * packet; handles the error. This kernel has no encap_err_rcv callback,
 * which would be the natural place to handle errors.
 * @sk:       Homa's UDP tunnel socket for the namespace.
 * @skb:      The ICMP message; skb->data and the network header refer to
 *            the IP header of the original packet and the transport header
 *            refers to its UDP header. Not consumed.
 * Return:    Always 0, which tells the UDP stack that @sk owns the error
 *            (so the stack does nothing more with it).
 */
int homa_udp_err_lookup(struct sock *sk, struct sk_buff *skb)
{
	/* The ICMP header immediately precedes the original packet; ICMP
	 * and ICMPv6 headers have the same size and layout for the fields
	 * used here.
	 */
	struct icmphdr *icmp = (struct icmphdr *)(skb->data - sizeof(*icmp));

	homa_udp_handle_err(sk, skb, icmp->type, icmp->code,
			    ntohl(icmp->un.gateway),
			    (u8 *)(udp_hdr(skb) + 1));
	return 0;
}
