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

#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 3, 0)
/* In Linux 6.18 these functions take a struct socket. */
#define setup_udp_tunnel_sock(net, sk, cfg) \
	setup_udp_tunnel_sock(net, (sk)->sk_socket, cfg)
#define udp_tunnel_sock_release(sk) udp_tunnel_sock_release((sk)->sk_socket)
#endif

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
		.encap_err_rcv = homa_udp_err_handler,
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
		udp_tunnel_sock_release(udp4->sk);
		return err;
	}
	setup_udp_tunnel_sock(net, udp4->sk, &tunnel);
	setup_udp_tunnel_sock(net, udp6->sk, &tunnel);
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
	udp_tunnel_sock_release(hnet->udp4->sk);
	udp_tunnel_sock_release(hnet->udp6->sk);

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
				     htons(HOMA_UDP_PORT), false, 0);
	} else {
		homa_udp_xmit4(skb, hnet->udp4->sk, dst, &flow->u.ip4, tos);
	}
	rcu_read_unlock_bh();
}

/**
 * homa_udp_err_handler() - Invoked by the UDP stack when an ICMP error
 * message arrives for a Homa packet; aborts the RPCs affected by the error.
 * @sk:       Homa's UDP tunnel socket for the namespace.
 * @skb:      The ICMP message; skb->data refers to the IP header of the
 *            original packet (the start of the packet that caused the
 *            error, which the ICMP message carries). Not consumed.
 * @err:      Positive errno derived from the ICMP type and code (not used).
 * @udp_port: UDP destination port of the original packet.
 * @info:     ICMP information field.
 * @payload:  Homa header of the original packet (only the part included in
 *            the ICMP message is present).
 */
void homa_udp_err_handler(struct sock *sk, struct sk_buff *skb, int err,
			  __be16 udp_port, u32 info, u8 *payload)
{
	struct homa_net *hnet = homa_net(sock_net(sk));
	__be16 *dport, dport_buf;
	struct in6_addr daddr;
	int homa_port = 0;
	int error = 0;
	int type, code;

	if (sk->sk_family == AF_INET) {
		type = icmp_hdr(skb)->type;
		code = icmp_hdr(skb)->code;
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
		type = icmp6_hdr(skb)->icmp6_type;
		code = icmp6_hdr(skb)->icmp6_code;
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
