// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

#include "homa_impl.h"
#include "homa_peer.h"
#include "homa_rpc.h"
#include "homa_sock.h"
#include "homa_udp_tunnel.h"
#define KSELFTEST_NOT_MAIN 1
#include "kselftest_harness.h"
#include "ccutils.h"
#include "mock.h"
#include "utils.h"

#ifndef __STRIP__ /* See strip.py */
#include "homa_offload.h"
#endif /* See strip.py */

FIXTURE(homa_udp_tunnel) {
	struct homa homa;
	struct homa_net *hnet;
	struct homa_sock hsk;
	struct in6_addr client;
	struct in6_addr server;
	struct homa_data_hdr data;
};

FIXTURE_SETUP(homa_udp_tunnel)
{
	homa_init(&self->homa);
	self->hnet = mock_hnet(0, &self->homa);
	mock_sock_init(&self->hsk, self->hnet, 99);
	self->client = unit_get_in_addr("1.2.3.4");
	self->server = unit_get_in_addr("5.6.7.8");
	memset(&self->data, 0, sizeof(self->data));
	self->data.common.sport = htons(40000);
	self->data.common.dport = htons(99);
	self->data.common.sender_id = cpu_to_be64(100);
	self->data.common.type = DATA;
	self->data.msg_length = htonl(64);
	unit_log_clear();
}

FIXTURE_TEARDOWN(homa_udp_tunnel)
{
	homa_destroy(&self->homa);
	unit_teardown();
}

/**
 * tx_skb() - Create an outgoing Homa DATA packet with the headroom and
 * layout that the real packet builders produce (skb->data at the Homa
 * header).
 * @header:  Homa DATA header to copy.
 * @payload: Number of data bytes to add after the header.
 * Return:   The new packet.
 */
static struct sk_buff *tx_skb(struct homa_data_hdr *header, int payload)
{
	struct sk_buff *skb;

	skb = __homa_skb_alloc(sizeof(*header) + payload);
	memcpy(skb_put(skb, sizeof(*header)), header, sizeof(*header));
	memset(skb_put(skb, payload), 0, payload);
	memset(homa_get_skb_info(skb), 0, sizeof(struct homa_skb_info));
	homa_get_skb_info(skb)->data_bytes = payload;
	return skb;
}

/**
 * use_family() - Configure the fixture and mocks for IPv4 or IPv6.
 * @self:  Test fixture.
 * @ipv6:  Nonzero means IPv6.
 */
static void use_family(FIXTURE_DATA(homa_udp_tunnel) *self, int ipv6)
{
	mock_ipv6 = ipv6;
	self->hsk.sock.sk_family = ipv6 ? AF_INET6 : AF_INET;
	self->client = unit_get_in_addr(ipv6 ? "2001:db8::1" : "1.2.3.4");
	self->server = unit_get_in_addr(ipv6 ? "2001:db8::2" : "5.6.7.8");
}

TEST_F(homa_udp_tunnel, homa_udp_init__basics)
{
	struct homa_net fresh = {};
	struct socket *udp4, *udp6;

	mock_log_udp = 1;
	ASSERT_EQ(0, homa_udp_init(&fresh, &mock_nets[1]));
	EXPECT_STREQ("udp_sock_create4 port 5001 csum; "
		     "udp_sock_create6 port 5001 csum v6only tx_csum6 rx_csum6",
		     unit_log_get());
	udp4 = fresh.udp4;
	udp6 = fresh.udp6;
	EXPECT_EQ(AF_INET, udp4->sk->sk_family);
	EXPECT_EQ(AF_INET6, udp6->sk->sk_family);
	EXPECT_NE(0, udp_sk(udp4->sk)->encap_type);
	EXPECT_NE(0, udp_sk(udp6->sk)->encap_type);
	EXPECT_EQ(&homa_softirq, udp_sk(udp4->sk)->encap_rcv);
	EXPECT_EQ(&homa_udp_encap_err_rcv, udp_sk(udp6->sk)->encap_err_rcv);
#ifndef __STRIP__ /* See strip.py */
	EXPECT_EQ(&homa_gro_receive, udp_sk(udp6->sk)->gro_receive);
	EXPECT_EQ(&homa_gro_complete, udp_sk(udp6->sk)->gro_complete);
#endif /* See strip.py */
	homa_udp_destroy(&fresh);
}
TEST_F(homa_udp_tunnel, homa_udp_init__create_ipv4_socket_fails)
{
	struct homa_net fresh = {};

	mock_udp_create_errors = 1;
	mock_log_udp = 1;
	EXPECT_EQ(-EADDRINUSE, homa_udp_init(&fresh, &mock_nets[1]));
	EXPECT_STREQ("udp_sock_create4 port 5001 csum", unit_log_get());
}
TEST_F(homa_udp_tunnel, homa_udp_init__create_ipv6_socket_fails)
{
	struct homa_net fresh = {};

	mock_udp_create_errors = 2;
	mock_log_udp = 1;
	EXPECT_EQ(-EADDRINUSE, homa_udp_init(&fresh, &mock_nets[1]));
	EXPECT_STREQ("udp_sock_create4 port 5001 csum; "
		     "udp_sock_create6 port 5001 csum v6only tx_csum6 rx_csum6; "
		     "udp_tunnel_sock_release ipv4", unit_log_get());
}

TEST_F(homa_udp_tunnel, homa_udp_destroy__basics)
{
	struct homa_net fresh = {};

	ASSERT_EQ(0, homa_udp_init(&fresh, &mock_nets[1]));
	mock_log_udp = 1;
	homa_udp_destroy(&fresh);
	EXPECT_STREQ("udp_tunnel_sock_release ipv4; "
		     "udp_tunnel_sock_release ipv6", unit_log_get());
}

TEST_F(homa_udp_tunnel, homa_udp_xmit__basics)
{
	int i;

	mock_log_udp = 1;
	for (i = 0; i < 2; i++) {
		struct homa_route *route;
		struct sk_buff *skb;
		int count, refs;

		mock_ipv6 = i;
		if (i)
			self->client = unit_get_in_addr("2001:db8::1");
		self->hsk.sock.sk_family = i ? AF_INET6 : AF_INET;
		route = homa_route_get(&self->hsk, &self->client);
		ASSERT_FALSE(IS_ERR(route));
		count = mock_skb_count();
		refs = refcount_read(&route->refs);
		unit_log_clear();
		skb = tx_skb(&self->data, 64);
		homa_udp_xmit(skb, self->hnet, homa_route_dst(route),
			      &route->flow, 6 << 5);
		EXPECT_EQ(count, mock_skb_count());
		EXPECT_EQ(refs, refcount_read(&route->refs));
		EXPECT_SUBSTR(i ? "udp_tunnel6_xmit_skb" :
			      "udp_tunnel_xmit_skb", unit_log_get());
		EXPECT_SUBSTR("5001->5001 tos 192 priority 0 mark 0",
			      unit_log_get());
		EXPECT_NOSUBSTR("nocheck", unit_log_get());
		EXPECT_NOSUBSTR("csum_partial", unit_log_get());
		homa_route_release(route);
	}
}
TEST_F(homa_udp_tunnel, homa_udp_xmit__ipv6_flow_label)
{
	struct homa_route *route;
	struct sk_buff *skb;

	use_family(self, 1);
	route = homa_route_get(&self->hsk, &self->client);
	ASSERT_FALSE(IS_ERR(route));
	mock_log_udp = 1;

	/* Automatic flow labels disabled: the label stays 0. */
	mock_nets[0].ipv6.sysctl.auto_flowlabels = IP6_AUTO_FLOW_LABEL_OFF;
	unit_log_clear();
	skb = tx_skb(&self->data, 64);
	homa_udp_xmit(skb, self->hnet, homa_route_dst(route), &route->flow, 0);
	EXPECT_NOSUBSTR("label", unit_log_get());

	/* Kernel default: a label is generated from the flow. */
	mock_nets[0].ipv6.sysctl.auto_flowlabels = IP6_AUTO_FLOW_LABEL_OPTOUT;
	unit_log_clear();
	skb = tx_skb(&self->data, 64);
	homa_udp_xmit(skb, self->hnet, homa_route_dst(route), &route->flow, 0);
	EXPECT_SUBSTR("label 0x", unit_log_get());

	mock_nets[0].ipv6.sysctl.auto_flowlabels = 0;
	homa_route_release(route);
}
TEST_F(homa_udp_tunnel, homa_udp_xmit__gso)
{
	struct homa_route *route = homa_route_get(&self->hsk, &self->client);
	struct sk_buff *skb;

	ASSERT_FALSE(IS_ERR(route));
	skb = tx_skb(&self->data, sizeof(self->data) + 64);
	skb_shinfo(skb)->gso_type = SKB_GSO_UDP_L4;
	skb_shinfo(skb)->gso_size = sizeof(self->data) + 32;
	skb_shinfo(skb)->gso_segs = 2;
	mock_log_udp = 1;
	unit_log_clear();
	homa_udp_xmit(skb, self->hnet, homa_route_dst(route), &route->flow, 0);
	EXPECT_SUBSTR("mark 0 csum_partial", unit_log_get());
	homa_route_release(route);
}

/**
 * icmp_msg() - Create an ICMP error message that carries the start of a
 * Homa packet that was sent to self->server.
 * @self:       Test fixture.
 * @ipv6:       True means ICMPv6 for an IPv6 packet, false means ICMP for
 *              an IPv4 packet.
 * @type:       ICMP type.
 * @code:       ICMP code.
 * @homa_bytes: Number of bytes of the Homa common header included in the
 *              message after the UDP header.
 * @dport:      Homa destination port in the original packet.
 * Return:      skb with data at the IP header of the original packet and
 *              the transport header at the ICMP header.
 */
static struct sk_buff *icmp_msg(FIXTURE_DATA(homa_udp_tunnel) *self,
				bool ipv6, int type, int code,
				int homa_bytes, int dport)
{
	struct homa_common_hdr common = self->data.common;
	struct sk_buff *skb = mock_raw_skb(&self->server, &self->client,
					   ipv6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP,
					   200);
	struct udphdr *uh;

	common.dport = htons(dport);
	if (ipv6) {
		struct icmp6hdr *icmp = skb_put(skb, sizeof(*icmp));
		struct ipv6hdr *ip;

		memset(icmp, 0, sizeof(*icmp));
		icmp->icmp6_type = type;
		icmp->icmp6_code = code;
		__skb_pull(skb, sizeof(*icmp));
		ip = skb_put(skb, sizeof(*ip));
		memset(ip, 0, sizeof(*ip));
		ip->version = 6;
		ip->nexthdr = IPPROTO_UDP;
		ip->saddr = self->client;
		ip->daddr = self->server;
	} else {
		struct icmphdr *icmp = skb_put(skb, sizeof(*icmp));
		struct iphdr *ip;

		memset(icmp, 0, sizeof(*icmp));
		icmp->type = type;
		icmp->code = code;
		__skb_pull(skb, sizeof(*icmp));
		ip = skb_put(skb, sizeof(*ip));
		memset(ip, 0, sizeof(*ip));
		ip->version = 4;
		ip->ihl = 5;
		ip->protocol = IPPROTO_UDP;
		ip->saddr = ipv6_to_ipv4(self->client);
		ip->daddr = ipv6_to_ipv4(self->server);
	}
	uh = skb_put(skb, sizeof(*uh));
	memset(uh, 0, sizeof(*uh));
	uh->source = htons(HOMA_UDP_PORT);
	uh->dest = htons(HOMA_UDP_PORT);
	uh->len = htons(sizeof(*uh) + sizeof(common));
	memcpy(skb_put(skb, homa_bytes), &common, homa_bytes);
	return skb;
}

/**
 * deliver_err() - Invoke the tunnel's error callback the way the UDP
 * stack does for an ICMP error.
 * @sk:     Tunnel socket to use.
 * @msg:    ICMP message created by icmp_msg.
 * @ipv6:   True means @msg is an ICMPv6 message.
 * @err:    Positive errno that UDP would have derived from the ICMP error.
 */
static void deliver_err(struct sock *sk, struct sk_buff *msg, bool ipv6,
			int err)
{
	u8 *payload = msg->data + sizeof(struct udphdr) +
		      (ipv6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr));

	udp_sk(sk)->encap_err_rcv(sk, msg, err, htons(HOMA_UDP_PORT), 0,
				  payload);
}

static struct sock *tunnel_sock(struct homa_net *hnet, bool ipv6)
{
	return (ipv6 ? hnet->udp6 : hnet->udp4)->sk;
}

TEST_F(homa_udp_tunnel, homa_udp_encap_err_rcv__packet_too_big)
{
	int i;

	for (i = 0; i < 2; i++) {
		struct homa_rpc *rpc;
		struct sk_buff *msg;

		use_family(self, i);
		rpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client,
				      &self->server, 99, 100 + 2 * i, 100,
				      200);
		ASSERT_NE(NULL, rpc);
		msg = icmp_msg(self, i, i ? ICMPV6_PKT_TOOBIG :
					    ICMP_DEST_UNREACH,
			       i ? 0 : ICMP_FRAG_NEEDED,
			       sizeof(struct homa_common_hdr), 99);
		mock_printk_output[0] = 0;
		deliver_err(tunnel_sock(self->hnet, i), msg, i, EMSGSIZE);

		/* IPv4 treats this like any other unreachable destination;
		 * IPv6 ignores it.
		 */
		EXPECT_EQ(i ? 0 : -EHOSTUNREACH, rpc->error);
		EXPECT_STREQ("", mock_printk_output);
		kfree_skb(msg);
	}
}

TEST_F(homa_udp_tunnel, homa_udp_encap_err_rcv__host_unreachable)
{
	int i;

	for (i = 0; i < 2; i++) {
		struct homa_rpc *rpc;
		struct sk_buff *msg;

		use_family(self, i);
		rpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client,
				      &self->server, 99, 100 + 2 * i, 100,
				      200);
		ASSERT_NE(NULL, rpc);
		msg = icmp_msg(self, i, i ? ICMPV6_DEST_UNREACH :
					    ICMP_DEST_UNREACH,
			       i ? ICMPV6_ADDR_UNREACH : ICMP_HOST_UNREACH,
			       sizeof(struct homa_common_hdr), 99);
		deliver_err(tunnel_sock(self->hnet, i), msg, i, EHOSTUNREACH);
		EXPECT_EQ(-EHOSTUNREACH, rpc->error);
		kfree_skb(msg);
	}
}

TEST_F(homa_udp_tunnel, homa_udp_encap_err_rcv__protocol_not_supported)
{
	int i;

	for (i = 0; i < 2; i++) {
		struct homa_rpc *rpc;
		struct sk_buff *msg;

		use_family(self, i);
		rpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client,
				      &self->server, 99, 100 + 2 * i, 100,
				      200);
		ASSERT_NE(NULL, rpc);
		msg = icmp_msg(self, i, i ? ICMPV6_PARAMPROB :
					    ICMP_DEST_UNREACH,
			       i ? ICMPV6_UNK_NEXTHDR : ICMP_PROT_UNREACH,
			       sizeof(struct homa_common_hdr), 99);
		deliver_err(tunnel_sock(self->hnet, i), msg, i, EPROTO);
		EXPECT_EQ(-EPROTONOSUPPORT, rpc->error);
		kfree_skb(msg);
	}
}

TEST_F(homa_udp_tunnel, homa_udp_encap_err_rcv__port_unreachable)
{
	int i;

	for (i = 0; i < 2; i++) {
		struct homa_rpc *rpc, *other_port;
		struct sk_buff *msg;
		int unreach = i ? ICMPV6_DEST_UNREACH : ICMP_DEST_UNREACH;
		int port = i ? ICMPV6_PORT_UNREACH : ICMP_PORT_UNREACH;

		use_family(self, i);
		rpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client,
				      &self->server, 99, 100 + 4 * i, 100, 200);
		other_port = unit_client_rpc(&self->hsk, UNIT_OUTGOING,
					     &self->client, &self->server, 100,
					     102 + 4 * i, 100, 200);
		ASSERT_NE(NULL, rpc);
		ASSERT_NE(NULL, other_port);

		/* The Homa destination port in the message selects the RPCs. */
		msg = icmp_msg(self, i, unreach, port,
			       sizeof(struct homa_common_hdr), 99);
		deliver_err(tunnel_sock(self->hnet, i), msg, i, ECONNREFUSED);
		EXPECT_EQ(-ENOTCONN, rpc->error);
		EXPECT_EQ(0, other_port->error);
		kfree_skb(msg);

		/* A message too short to hold the port affects the whole peer. */
		msg = icmp_msg(self, i, unreach, port,
			       offsetof(struct homa_common_hdr, dport) + 1,
			       99);
		deliver_err(tunnel_sock(self->hnet, i), msg, i, ECONNREFUSED);
		EXPECT_EQ(-ENOTCONN, other_port->error);
		kfree_skb(msg);
	}
}

TEST_F(homa_udp_tunnel, homa_udp_encap_err_rcv__other_icmp_type_ignored)
{
	int i;

	for (i = 0; i < 2; i++) {
		struct homa_rpc *rpc;
		struct sk_buff *msg;

		use_family(self, i);
		rpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client,
				      &self->server, 99, 100 + 2 * i, 100,
				      200);
		ASSERT_NE(NULL, rpc);
		msg = icmp_msg(self, i, i ? ICMPV6_TIME_EXCEED :
					    ICMP_TIME_EXCEEDED, 0,
			       sizeof(struct homa_common_hdr), 99);
		mock_printk_output[0] = 0;
		deliver_err(tunnel_sock(self->hnet, i), msg, i, EHOSTUNREACH);

		/* Logged (IPv4 handler only), but the RPC is not aborted. */
		EXPECT_EQ(0, rpc->error);
		if (!i)
			EXPECT_SUBSTR("ICMP type 11, ICMP code 0",
				      mock_printk_output);
		kfree_skb(msg);
	}
}
