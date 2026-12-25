// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

#include "homa_impl.h"
#include "homa_grant.h"
#include "homa_peer.h"
#include "homa_rpc.h"
#include "homa_tx_pool.h"
#define KSELFTEST_NOT_MAIN 1
#include "kselftest_harness.h"
#include "ccutils.h"
#include "mock.h"
#include "utils.h"

#ifndef __STRIP__ /* See strip.py */
#include "homa_qdisc.h"
#endif /* See strip.py */

FIXTURE(homa_wire) {
	struct in6_addr client_ip;
	int client_port;
	struct in6_addr server_ip;
	int server_port;
	u64 client_id;
	u64 server_id;
	struct homa homa;
	struct homa_net *hnet;
	struct net_device *dev;
	struct homa_sock hsk;
	union sockaddr_in_union server_addr;
	struct homa_route *route;
};
FIXTURE_SETUP(homa_wire)
{
	self->client_ip = unit_get_in_addr("196.168.0.1");
	self->client_port = 40000;
	self->server_ip = unit_get_in_addr("1.2.3.4");
	self->server_port = 99;
	self->client_id = 1234;
	self->server_id = 1235;
	homa_init(&self->homa);
	self->hnet = mock_hnet(0, &self->homa);
	self->dev = mock_dev(0, &self->homa);
	mock_clock = 10000;
#ifndef __STRIP__ /* See strip.py */
	self->homa.max_gso_size = 10000;
	self->homa.unsched_bytes = 10000;
	self->homa.grant->window = 10000;
	self->homa.qshared->fifo_fraction = 0;
#endif /* See strip.py */
	mock_sock_init(&self->hsk, self->hnet, self->client_port);
	self->server_addr.in6.sin6_family = AF_INET;
	self->server_addr.in6.sin6_addr = self->server_ip;
	self->server_addr.in6.sin6_port = htons(self->server_port);
	self->route = homa_route_get(&self->hsk,
				     &self->server_addr.in6.sin6_addr);
	unit_log_clear();
}
FIXTURE_TEARDOWN(homa_wire)
{
	homa_route_release(self->route);
	homa_net_destroy(self->hnet);
	homa_destroy(&self->homa);
	unit_teardown();
}

TEST_F(homa_wire, homa_wire_homa_data_len_and_homa_msg_bytes)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			       &self->server_ip, self->server_port,
			       self->client_id, 5000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 3;

	/* First packet has only one segment. */
	end = 1501;
	skb = homa_tx_skb_alloc(crpc, 1500, &end);
	if (IS_ERR(skb))
		EXPECT_EQ(0, -PTR_ERR(skb));
	EXPECT_EQ(2800, end);
	EXPECT_EQ(0, skb_shinfo(skb)->gso_segs);
	EXPECT_EQ(1400, homa_data_len(skb));
	EXPECT_EQ(1400, homa_msg_bytes(skb));
	kfree_skb(skb);

	/* Second packet has multiple segments. */
	end = 3000;
	skb = homa_tx_skb_alloc(crpc, 0, &end);
	if (IS_ERR(skb))
		EXPECT_EQ(0, -PTR_ERR(skb));
	EXPECT_EQ(4200, end);
	EXPECT_EQ(3, skb_shinfo(skb)->gso_segs);
	EXPECT_EQ(4200 + 2 * sizeof(struct homa_data_hdr), homa_data_len(skb));
	EXPECT_EQ(4200, homa_msg_bytes(skb));
	kfree_skb(skb);
}

