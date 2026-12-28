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


/* The following hook function ends an RPC when it is locked. */
static struct homa_rpc *hook_rpc;
static void lock_end_hook(char *id)
{
	if (strcmp(id, "spin_lock") != 0)
		return;
	if (hook_rpc) {
		homa_rpc_end(hook_rpc);
		hook_rpc = NULL;
	}
}

/* Log the data in an array of fragments.
 * @frags:        Array of fragments to log; has the format of
 *                @homa_message_out.frags: one or more segments, each
 *                consisting of a homa_data_hdr followed by up to @data_per_seg
 *                bytes of message data.
 * @num_frags:    Number of fragments in the @frags array.
 * @data_per_seg: Maximum number of bytes of message data per segment.
 * @initial_hdr:  True if the first segment has a homa_data_hdr, false
 *                otherwise.
 * Return:        Pointer to the new contents of the unit test log.
 */
static const char *log_frags(skb_frag_t *frags, int num_frags,
			     int data_per_seg, bool initial_hdr)
{
	int chunk_start, chunk_end, log_start, log_len, split_bytes;
	int total_bytes = 0, buf_pos, seg_bytes, frag, i;
	static int frag_end[100];
	struct homa_data_hdr h;
	static u8 buf[100000];
	int split_value;

	if (num_frags > ARRAY_SIZE(frag_end))
		return "log_frags too many frags";
	for (i = 0; i < num_frags; i++) {
		total_bytes += skb_frag_size(&frags[i]);
		frag_end[i] = total_bytes;
	}
	if (total_bytes > sizeof(buf))
		return "log_frags buffer too small";

	/* Copy the fragments into one buffer, so that values split between
	 * fragments can be read.
	 */
	for (i = 0, buf_pos = 0; i < num_frags; i++) {
		memcpy(buf + buf_pos, unit_frag_first_byte(&frags[i]),
		       skb_frag_size(&frags[i]));
		buf_pos += skb_frag_size(&frags[i]);
	}
	for (buf_pos = 0; buf_pos < total_bytes; buf_pos += seg_bytes) {
		if (initial_hdr || buf_pos != 0) {
			memcpy(&h, buf + buf_pos, sizeof(h));
			unit_log_printf("; ", "offset %d", ntohl(h.offset));
			buf_pos += sizeof(h);
		}
		seg_bytes = min(data_per_seg, total_bytes - buf_pos);
		frag = 0;
		while (frag_end[frag] <= buf_pos)
			frag++;
		for (chunk_start = buf_pos; chunk_start < buf_pos + seg_bytes;
		     chunk_start = chunk_end, frag++) {
			chunk_end = min(frag_end[frag], buf_pos + seg_bytes);
			log_start = (chunk_start - buf_pos + 3) & ~3;
			split_bytes = chunk_end < buf_pos + seg_bytes ?
				      (chunk_end - buf_pos) % 4 : 0;
			log_len = chunk_end - buf_pos - split_bytes - log_start;
			if (log_len > 0) {
				unit_log_printf(", ", "data in frag %d:", frag);
				unit_log_data(" ", buf + buf_pos + log_start,
					      log_len);
			}
			if (split_bytes) {
				memcpy(&split_value,
				       buf + chunk_end - split_bytes,
				       sizeof(split_value));
				unit_log_printf(", ", "split %d (%d+%d bytes)",
						split_value, split_bytes,
						4 - split_bytes);
			}
		}
	}
	return unit_log_get();
}

#ifndef __STRIP__ /* See strip.py */
/* Return a string listing the ids of the RPCs in homa->tx_inactive_rpcs. */
static const char *log_tx_inactive(struct homa *homa)
{
	struct homa_rpc *rpc;

	unit_log_clear();
	list_for_each_entry(rpc, &homa->tx_inactive_rpcs, tx_inactive_links)
		unit_log_printf(" ", "%llu", rpc->id);
	return unit_log_get();
}
#endif /* See strip.py */

FIXTURE(homa_outgoing) {
	struct in6_addr client_ip[1];
	int client_port;
	struct in6_addr server_ip[1];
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
FIXTURE_SETUP(homa_outgoing)
{
	self->client_ip[0] = unit_get_in_addr("196.168.0.1");
	self->client_port = 40000;
	self->server_ip[0] = unit_get_in_addr("1.2.3.4");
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
	self->server_addr.in6.sin6_addr = self->server_ip[0];
	self->server_addr.in6.sin6_port = htons(self->server_port);
	self->route = homa_route_get(&self->hsk,
				     &self->server_addr.in6.sin6_addr);
	unit_log_clear();
}
FIXTURE_TEARDOWN(homa_outgoing)
{
	homa_route_release(self->route);
	homa_net_destroy(self->hnet);
	homa_destroy(&self->homa);
	unit_teardown();
}

#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_outgoing, homa_message_out_init__basics)
{
	struct homa_rpc *srpc;

	srpc = unit_server_rpc(&self->hsk, UNIT_RCVD_ONE_PKT, self->client_ip,
		self->server_ip, self->client_port, 1111, 10000, 10000);
	ASSERT_NE(NULL, srpc);
	homa_peer_set_cutoffs(srpc->route->peer, INT_MAX, 0, 0, INT_MAX, 10000,
			      5000, 1000, 500);

	/* First call: unsched < length. */
	self->homa.unsched_bytes = 5000;
	EXPECT_EQ(0, homa_message_out_init(srpc, 10000));
	EXPECT_EQ(1, srpc->msgout.unscheduled);
	EXPECT_EQ(1, srpc->msgout.granted);
	EXPECT_EQ(4, srpc->msgout.priority);

	/* Second call: unsched > length. */
	EXPECT_EQ(0, homa_message_out_init(srpc, 2000));
	EXPECT_EQ(2000, srpc->msgout.unscheduled);
	EXPECT_EQ(2000, srpc->msgout.granted);
}
#endif /* See strip.py */
TEST_F(homa_outgoing, homa_message_out_init__max_seg_data)
{
	union sockaddr_in_union addr = self->server_addr;
	struct homa_rpc *crpc;

	mock_set_ipv6(&self->hsk);
	addr.in6.sin6_family = AF_INET6;

	/* IPv4 route. */
	addr.in6.sin6_addr = unit_get_in_addr("1.2.3.4");
	crpc = homa_rpc_alloc_client(&self->hsk, &addr);
	ASSERT_FALSE(IS_ERR(crpc));
	mock_mtu = 1200;
	EXPECT_EQ(0, homa_message_out_init(crpc, 10000));
	EXPECT_EQ(1200 - sizeof(struct iphdr) - sizeof(struct udphdr) -
		  sizeof(struct homa_data_hdr), crpc->msgout.max_seg_data);
	homa_rpc_unlock(crpc);

	/* IPv6 route. */
	addr.in6.sin6_addr = unit_get_in_addr("2001:db8::1");
	crpc = homa_rpc_alloc_client(&self->hsk, &addr);
	ASSERT_FALSE(IS_ERR(crpc));
	EXPECT_EQ(0, homa_message_out_init(crpc, 10000));
	EXPECT_EQ(1200 - sizeof(struct ipv6hdr) - sizeof(struct udphdr) -
		  sizeof(struct homa_data_hdr), crpc->msgout.max_seg_data);
	homa_rpc_unlock(crpc);
}
TEST_F(homa_outgoing, homa_message_out_init__mtu_too_small)
{
	struct homa_rpc *srpc;

	srpc = unit_server_rpc(&self->hsk, UNIT_RCVD_ONE_PKT, self->client_ip,
		self->server_ip, self->client_port, 1111, 10000, 10000);
	ASSERT_NE(NULL, srpc);

	mock_mtu = 50;
	EXPECT_EQ(EHOSTUNREACH, -homa_message_out_init(srpc, 10001));
	EXPECT_STREQ("route has MTU too small for Homa", srpc->hsk->error_msg);
}
TEST_F(homa_outgoing, homa_message_out_init__max_gso_segs)
{
	struct homa_rpc *crpc;

	crpc = homa_rpc_alloc_client(&self->hsk, &self->server_addr);

	/* First call: limited by dev->gso_max_segs. */
	mock_devices[0].gso_max_segs = 2;
	self->homa.max_gso_size = 100000;
	mock_devices[0].gso_max_size = 100000;
	EXPECT_EQ(0, homa_message_out_init(crpc, 10000));
	EXPECT_EQ(2, crpc->msgout.max_gso_segs);

	/* Second call: limited by homa->max_gso_size. */
	mock_devices[0].gso_max_segs = 10;
	self->homa.max_gso_size = 5000;
	mock_devices[0].gso_max_size = 100000;
	EXPECT_EQ(0, homa_message_out_init(crpc, 10000));
	EXPECT_EQ(3, crpc->msgout.max_gso_segs);

	/* Third call: limited by dev->gso_max_size. */
	mock_devices[0].gso_max_segs = 10;
	self->homa.max_gso_size = 100000;
	mock_devices[0].gso_max_size = 6900;
	EXPECT_EQ(0, homa_message_out_init(crpc, 10000));
	EXPECT_EQ(4, crpc->msgout.max_gso_segs);

	/* Fourth call: ensure at least one segment. */
	mock_devices[0].gso_max_segs = 10;
	self->homa.max_gso_size = 100000;
	mock_devices[0].gso_max_size = 1000;
	EXPECT_EQ(0, homa_message_out_init(crpc, 10000));
	EXPECT_EQ(1, crpc->msgout.max_gso_segs);

	/* Fifth call: GSO size smaller than header overhead. */
	mock_devices[0].gso_max_segs = 10;
	self->homa.max_gso_size = 100000;
	mock_devices[0].gso_max_size = 20;
	EXPECT_EQ(0, homa_message_out_init(crpc, 10000));
	EXPECT_EQ(1, crpc->msgout.max_gso_segs);

	homa_rpc_unlock(crpc);
}

TEST_F(homa_outgoing, homa_tx_copy_from_user__basics)
{
	struct homa_rpc *crpc;
	struct iov_iter *iter;
	u8 data[9000];

	crpc = homa_rpc_alloc_client(&self->hsk, &self->server_addr);
	unit_fill_data(data, sizeof(data), 5000);
	iter = unit_iov_iter(data, sizeof(data));
	mock_no_high_order_pages = true;

	EXPECT_EQ(0, homa_message_out_init(crpc, iter->count));
	EXPECT_EQ(0, homa_tx_copy_from_user(crpc, iter, false));
	EXPECT_EQ(3, crpc->msgout.num_frags);
	EXPECT_EQ(0, skb_frag_off(&crpc->msgout.frags[0]));
	EXPECT_EQ(PAGE_SIZE, skb_frag_size(&crpc->msgout.frags[0]));
	unit_log_clear();
	EXPECT_STREQ("offset 0, data in frag 0: 5000-6399; "
		     "offset 1400, data in frag 0: 6400-7799; "
		     "offset 2800, data in frag 0: 7800-8979, "
		     "split 8980 (2+2 bytes), data in frag 1: 8984-9199; "
		     "offset 4200, data in frag 1: 9200-10599; "
		     "offset 5600, data in frag 1: 10600-11999; "
		     "offset 7000, data in frag 1: 12000-12963, "
		     "data in frag 2: 12964-13399; "
		     "offset 8400, data in frag 2: 13400-13999",
		     log_frags(crpc->msgout.frags, crpc->msgout.num_frags,
			       crpc->msgout.max_seg_data, true));
	EXPECT_EQ(9000 + 7 * sizeof(struct homa_data_hdr),
		  crpc->msgout.frag_bytes);
	EXPECT_EQ(9000 + 7 * sizeof(struct homa_data_hdr) + 1,
		  refcount_read(&self->hsk.sock.sk_wmem_alloc));
	IF_NO_STRIP(EXPECT_EQ(9000, homa_metrics_per_cpu()->sent_msg_bytes));
	homa_rpc_unlock(crpc);
}
TEST_F(homa_outgoing, homa_tx_copy_from_user__cant_allocate_frags)
{
	struct homa_rpc *crpc;
	struct iov_iter *iter;

	crpc = homa_rpc_alloc_client(&self->hsk, &self->server_addr);
	iter = unit_iov_iter(NULL, 1000);
	mock_alloc_page_errors = 0xff;

	EXPECT_EQ(0, homa_message_out_init(crpc, iter->count));
	EXPECT_EQ(-ENOMEM, homa_tx_copy_from_user(crpc, iter, false));
	EXPECT_EQ(0, crpc->msgout.num_frags);
	homa_rpc_unlock(crpc);
}
TEST_F(homa_outgoing, homa_tx_copy_from_user__nonzero_nid)
{
	struct homa_tx_pool_core *tx_core;
	struct homa_rpc *crpc;
	struct iov_iter *iter;
	u8 data[1000];

	crpc = homa_rpc_alloc_client(&self->hsk, &self->server_addr);
	unit_fill_data(data, sizeof(data), 5000);
	iter = unit_iov_iter(data, sizeof(data));
	tx_core = &per_cpu(homa_tx_pool_core, pcpu_hot.cpu_number);
	tx_core->nid = 4;

	EXPECT_EQ(0, homa_message_out_init(crpc, iter->count));
	EXPECT_EQ(0, homa_tx_copy_from_user(crpc, iter, false));
	EXPECT_EQ(1, crpc->msgout.num_frags);
	unit_log_clear();
	EXPECT_STREQ("offset 0, data in frag 0: 5000-5999",
		     log_frags(crpc->msgout.frags, crpc->msgout.num_frags,
			       crpc->msgout.max_seg_data, true));
	EXPECT_EQ(4, crpc->msgout.frag_nid);
	homa_rpc_unlock(crpc);
}
TEST_F(homa_outgoing, homa_tx_copy_from_user__homa_copy_to_frags_fails)
{
	struct homa_rpc *crpc;
	struct iov_iter *iter;

	crpc = homa_rpc_alloc_client(&self->hsk, &self->server_addr);
	iter = unit_iov_iter(NULL, 1000);
	mock_copy_to_frags_errors = 1;

	EXPECT_EQ(0, homa_message_out_init(crpc, iter->count));
	EXPECT_EQ(EINVAL, -homa_tx_copy_from_user(crpc, iter, false));
	homa_rpc_unlock(crpc);
}
TEST_F(homa_outgoing, homa_tx_copy_from_user__homa_copy_iter_to_frags_fails)
{
	struct homa_rpc *crpc;
	struct iov_iter *iter;

	crpc = homa_rpc_alloc_client(&self->hsk, &self->server_addr);
	iter = unit_iov_iter(NULL, 9000);
	mock_copy_data_errors = 1;

	EXPECT_EQ(0, homa_message_out_init(crpc, iter->count));
	EXPECT_EQ(EFAULT, -homa_tx_copy_from_user(crpc, iter, false));
	homa_rpc_unlock(crpc);
}
#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_outgoing, homa_tx_copy_from_user__call_homa_xmit_data_while_copying)
{
	struct homa_rpc *crpc;
	struct iov_iter *iter;
	u8 data[10000];

	crpc = homa_rpc_alloc_client(&self->hsk, &self->server_addr);
	iter = unit_iov_iter(data, sizeof(data));
	unit_log_clear();
	mock_copy_from_iter_no_log = true;

	EXPECT_EQ(0, homa_message_out_init(crpc, iter->count));
	crpc->msgout.unscheduled = 5000;
	crpc->msgout.granted = 5000;
	EXPECT_EQ(0, homa_tx_copy_from_user(crpc, iter, true));
	EXPECT_STREQ("xmit DATA 1400@0; xmit DATA 1400@1400; "
		     "xmit DATA 1400@2800; xmit DATA 1400@4200; "
		     "homa_tx_copy_to_user done",
		     unit_log_get());
	homa_rpc_unlock(crpc);
}
TEST_F(homa_outgoing, homa_tx_copy_from_user__call_homa_xmit_data_at_end)
{
	struct homa_rpc *crpc;
	struct iov_iter *iter;
	u8 data[500];

	crpc = homa_rpc_alloc_client(&self->hsk, &self->server_addr);
	iter = unit_iov_iter(data, sizeof(data));
	unit_log_clear();
	mock_copy_from_iter_no_log = true;

	EXPECT_EQ(0, homa_message_out_init(crpc, iter->count));
	crpc->msgout.unscheduled = 0;
	EXPECT_EQ(0, homa_tx_copy_from_user(crpc, iter, true));
	EXPECT_STREQ("homa_tx_copy_to_user done; xmit DATA 500@0",
		     unit_log_get());
	homa_rpc_unlock(crpc);
}
#endif /* See strip.py */
TEST_F(homa_outgoing, homa_tx_copy_from_user__xmit_false)
{
	struct homa_rpc *crpc;
	struct iov_iter *iter;
	u8 data[1500];

	crpc = homa_rpc_alloc_client(&self->hsk, &self->server_addr);
	iter = unit_iov_iter(data, sizeof(data));
	unit_log_clear();
	mock_copy_from_iter_no_log = true;

	EXPECT_EQ(0, homa_message_out_init(crpc, iter->count));
	EXPECT_EQ(0, homa_tx_copy_from_user(crpc, iter, false));
	EXPECT_STREQ("homa_tx_copy_to_user done", unit_log_get());
	IF_NO_STRIP(EXPECT_EQ(1500, homa_metrics_per_cpu()->sent_msg_bytes));
	homa_rpc_unlock(crpc);
}

#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_outgoing, homa_skb_alloc__allocation_metrics)
{
	struct sk_buff *skb;

	mock_clock_tick = 300;
	skb = __homa_skb_alloc(500);
	ASSERT_NE(NULL, skb);
	kfree_skb(skb);

	EXPECT_EQ(1, homa_metrics_per_cpu()->skb_allocs);
	EXPECT_EQ(300, homa_metrics_per_cpu()->skb_alloc_cycles);
}
#endif /* See strip.py */

TEST_F(homa_outgoing, homa_tx_skb_alloc__basics)
{
	struct homa_data_hdr *h;
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	char buffer[1000];
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 2500, 100);
	ASSERT_NE(NULL, crpc);

	end = 1550;
	skb = homa_tx_skb_alloc(crpc, 1520, &end);
	if (IS_ERR(skb))
		EXPECT_EQ(0, -PTR_ERR(skb));
	EXPECT_EQ(2500, end);
	EXPECT_STREQ("DATA from 0.0.0.0:40000, dport 99, id 1234, "
		     "msg_length 2500, offset 1400, data_length 1100"
		     IF_NO_STRIP(", incoming 2500"),
		     homa_print_packet(skb, buffer, sizeof(buffer)));
	unit_log_clear();
	EXPECT_STREQ("data in frag 0: 1400-2499",
		     log_frags(skb_shinfo(skb)->frags,
		     	       skb_shinfo(skb)->nr_frags,
			       crpc->msgout.max_seg_data, false));
	h = homa_header(skb);
	EXPECT_EQ(1400, ntohl(h->offset));
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__round_end_down_to_msg_length)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	char buffer[1000];
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 100, 100);
	ASSERT_NE(NULL, crpc);

	end = 1000;
	skb = homa_tx_skb_alloc(crpc, 20, &end);
	if (IS_ERR(skb))
		EXPECT_EQ(0, -PTR_ERR(skb));
	EXPECT_EQ(100, end);
	EXPECT_STREQ("DATA from 0.0.0.0:40000, dport 99, id 1234, "
		     "msg_length 100, offset 0, data_length 100"
		     IF_NO_STRIP(", incoming 100"),
		     homa_print_packet(skb, buffer, sizeof(buffer)));
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__invalid_offset)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 100, 100);
	ASSERT_NE(NULL, crpc);

	end = 10000;
	skb = homa_tx_skb_alloc(crpc, 100, &end);
	EXPECT_EQ(EINVAL, -PTR_ERR(skb));
	EXPECT_EQ(100, end);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__find_starting_point)
{
	struct skb_shared_info *shinfo;
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	mock_no_high_order_pages = true;
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 20000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 1;

	end = 10001;
	skb = homa_tx_skb_alloc(crpc, 10000, &end);
	if (IS_ERR(skb))
		EXPECT_EQ(0, -PTR_ERR(skb));
	shinfo = skb_shinfo(skb);
	EXPECT_EQ(11200, end);
	EXPECT_EQ(1, shinfo->nr_frags);
	EXPECT_EQ(1912, skb_frag_off(&shinfo->frags[0]));
	EXPECT_EQ(1400, skb_frag_size(&shinfo->frags[0]));
	unit_log_clear();
	unit_log_data("; ", unit_frag_first_byte(&shinfo->frags[0]),
		       skb_frag_size(&shinfo->frags[0]));
	EXPECT_STREQ("9800-11199", unit_log_get());
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__reuse_fragment_hint)
{
	struct homa_rpc *rpc;
	struct sk_buff *skb;
	u32 end;
	int cached_index, cached_offset;

	mock_no_high_order_pages = true;
	rpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			      self->server_ip, self->server_port,
			      self->client_id, 20000, 100);
	ASSERT_NE(NULL, rpc);
	rpc->msgout.max_gso_segs = 1;

	end = 10001;
	skb = homa_tx_skb_alloc(rpc, 10000, &end);
	ASSERT_FALSE(IS_ERR(skb));
	cached_index = rpc->msgout.cur_frag;
	cached_offset = rpc->msgout.cur_frag_offset;
	EXPECT_GT(cached_index, 0);
	kfree_skb(skb);

	/* A later skb in the same page reuses the cached fragment. */
	end = 11201;
	skb = homa_tx_skb_alloc(rpc, 11200, &end);
	ASSERT_FALSE(IS_ERR(skb));
	EXPECT_EQ(cached_index, rpc->msgout.cur_frag);
	EXPECT_EQ(cached_offset, rpc->msgout.cur_frag_offset);
	EXPECT_EQ(12600, end);
	kfree_skb(skb);

	/* A retransmission before the hint falls back to the first page. */
	end = 1;
	skb = homa_tx_skb_alloc(rpc, 0, &end);
	ASSERT_FALSE(IS_ERR(skb));
	EXPECT_EQ(0, rpc->msgout.cur_frag);
	EXPECT_EQ(0, rpc->msgout.cur_frag_offset);
	EXPECT_EQ(1400, end);
	EXPECT_EQ(skb_frag_page(&rpc->msgout.frags[0]),
		  skb_frag_page(&skb_shinfo(skb)->frags[0]));
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__compute_num_segs)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	mock_no_high_order_pages = true;
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 6000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 10;

	/* First call fills 2 segments. */
	end = 4200;
	skb = homa_tx_skb_alloc(crpc, 1500, &end);
	if (IS_ERR(skb))
		ASSERT_EQ(0, -PTR_ERR(skb));
	EXPECT_EQ(4200, end);
	kfree_skb(skb);

	/* Second call overflows into a third segment*/
	end = 4201;
	skb = homa_tx_skb_alloc(crpc, 1500, &end);
	if (IS_ERR(skb))
		ASSERT_EQ(0, -PTR_ERR(skb));
	EXPECT_EQ(5600, end);
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__omit_short_final_segment)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 5000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 10;

	end = 5000;
	skb = homa_tx_skb_alloc(crpc, 0, &end);
	ASSERT_FALSE(IS_ERR(skb));
	EXPECT_EQ(4200, end);
	EXPECT_EQ(3, skb_shinfo(skb)->gso_segs);
	EXPECT_EQ(3 * (crpc->msgout.max_seg_data +
		       sizeof(struct homa_data_hdr)), skb->len);
	kfree_skb(skb);

	/* The short final segment gets a non-GSO packet. */
	end = 5000;
	skb = homa_tx_skb_alloc(crpc, 4200, &end);
	ASSERT_FALSE(IS_ERR(skb));
	EXPECT_EQ(5000, end);
	EXPECT_FALSE(skb_is_gso(skb));
	EXPECT_EQ(800 + sizeof(struct homa_data_hdr), skb->len);
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__final_segment_full_size)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 4200, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 10;

	end = 4200;
	skb = homa_tx_skb_alloc(crpc, 0, &end);
	ASSERT_FALSE(IS_ERR(skb));
	EXPECT_EQ(4200, end);
	EXPECT_EQ(3, skb_shinfo(skb)->gso_segs);
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__error_in_homa_skb_alloc)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 6000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 10;
	mock_alloc_skb_errors = 1;

	end = 4201;
	skb = homa_tx_skb_alloc(crpc, 1500, &end);
	EXPECT_EQ(ENOMEM, -PTR_ERR(skb));
	EXPECT_EQ(5600, end);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__priority_and_mark)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 2500, 100);
	ASSERT_NE(NULL, crpc);
	self->hsk.sock.sk_priority = 5;
	self->hsk.sock.sk_mark = 7;

	end = 1400;
	skb = homa_tx_skb_alloc(crpc, 0, &end);
	ASSERT_FALSE(IS_ERR(skb));
	EXPECT_EQ(5, skb->priority);
	EXPECT_EQ(7, skb->mark);
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__ack)
{
	struct homa_route *route;
	struct homa_data_hdr *h;
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 5000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 10;
	route = crpc->route;
	route->acks[0].client_id = cpu_to_be64(90);
	route->acks[0].server_port = htons(99);
	route->num_acks = 1;

	end = 5000;
	skb = homa_tx_skb_alloc(crpc, 0, &end);
	ASSERT_FALSE(IS_ERR(skb));
	EXPECT_EQ(3, skb_shinfo(skb)->gso_segs);
	h = homa_header(skb);
	EXPECT_EQ(90, be64_to_cpu(h->ack.client_id));

	/* The other segments use the headers in rpc->msgout.frags, which
	 * carry no ack.
	 */
	h = (struct homa_data_hdr *)(unit_frag_first_byte(crpc->msgout.frags) +
				     sizeof(*h) + crpc->msgout.max_seg_data);
	EXPECT_EQ(0, be64_to_cpu(h->ack.client_id));
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__set_retransmit)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	char buffer[1000];
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 10000, 100);
	ASSERT_NE(NULL, crpc);

	/* First call is a retransmit. */
	crpc->msgout.next_xmit_offset = 5000;
	end = 3001;
	skb = homa_tx_skb_alloc(crpc, 3000, &end);
	if (IS_ERR(skb))
		ASSERT_EQ(0, -PTR_ERR(skb));
	EXPECT_STREQ("DATA from 0.0.0.0:40000, dport 99, id 1234, "
		     "msg_length 10000, offset 2800, data_length 1400, "
		     IF_NO_STRIP("incoming 10000, ") "RETRANSMIT",
		     homa_print_packet(skb, buffer, sizeof(buffer)));
	kfree_skb(skb);

	/* Second call is not a retransmit. */
	crpc->msgout.next_xmit_offset = 5000;
	end = 7001;
	skb = homa_tx_skb_alloc(crpc, 7000, &end);
	if (IS_ERR(skb))
		ASSERT_EQ(0, -PTR_ERR(skb));
	EXPECT_STREQ("DATA from 0.0.0.0:40000, dport 99, id 1234, "
		     "msg_length 10000, offset 7000, data_length 1400"
		     IF_NO_STRIP(", incoming 10000"),
		     homa_print_packet(skb, buffer, sizeof(buffer)));
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__fill_in_skb_frags)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	mock_no_high_order_pages = true;
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 20000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 10;

	end = 15000;
	skb = homa_tx_skb_alloc(crpc, 5000, &end);
	if (IS_ERR(skb))
		EXPECT_EQ(0, -PTR_ERR(skb));
	unit_log_clear();
	EXPECT_STREQ("data in frag 0: 4200-5599; "
		     "offset 5600, data in frag 0: 5600-6999; "
		     "offset 7000, data in frag 0: 7000-7963, "
		     "data in frag 1: 7964-8399; "
		     "offset 8400, data in frag 1: 8400-9799; "
		     "offset 9800, data in frag 1: 9800-11199; "
		     "offset 11200, data in frag 1: 11200-11943, "
		     "split 11944 (2+2 bytes), data in frag 2: 11948-12599; "
		     "offset 12600, data in frag 2: 12600-13999; "
		     "offset 14000, data in frag 2: 14000-15399",
		     log_frags(skb_shinfo(skb)->frags,
		     	       skb_shinfo(skb)->nr_frags,
			       crpc->msgout.max_seg_data, false));
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__not_enough_frags_in_skb)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	mock_no_high_order_pages = true;
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 20000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 10;
	mock_max_skb_frags = 2;

	end = 18000;
	skb = homa_tx_skb_alloc(crpc, 4000, &end);
	if (IS_ERR(skb))
		EXPECT_EQ(0, -PTR_ERR(skb));
	unit_log_clear();
	EXPECT_STREQ("data in frag 0: 2800-3979, "
		     "split 3980 (2+2 bytes), data in frag 1: 3984-4199; "
		     "offset 4200, data in frag 1: 4200-5599; "
		     "offset 5600, data in frag 1: 5600-6999",
		     log_frags(skb_shinfo(skb)->frags,
		     	       skb_shinfo(skb)->nr_frags,
			       crpc->msgout.max_seg_data, false));
	EXPECT_EQ(7000, end);
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__not_enough_frags_in_skb_must_drop_frag)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	/* Allow 7000 bytes of data per segment. */
	mock_mtu += 7000 - 1400;
	mock_no_high_order_pages = true;
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 20000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 10;
	mock_max_skb_frags = 3;

	end = 14000;
	skb = homa_tx_skb_alloc(crpc, 0, &end);
	if (IS_ERR(skb))
		EXPECT_EQ(0, -PTR_ERR(skb));
	unit_log_clear();
	EXPECT_STREQ("data in frag 0: 0-4055, "
		     "split 4056 (2+2 bytes), data in frag 1: 4060-6999",
		     log_frags(skb_shinfo(skb)->frags,
		     	       skb_shinfo(skb)->nr_frags,
			       crpc->msgout.max_seg_data, false));
	EXPECT_EQ(7000, end);
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__not_enough_space_for_one_segment)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	/* Allow 7000 bytes of data per segment. */
	mock_mtu += 7000 - 1400;
	mock_no_high_order_pages = true;
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 20000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 10;
	mock_max_skb_frags = 1;

	end = 14000;
	skb = homa_tx_skb_alloc(crpc, 0, &end);
	EXPECT_TRUE(IS_ERR(skb));
	EXPECT_EQ(EINVAL, -PTR_ERR(skb));
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__message_ends_mid_fragment)
{
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	mock_no_high_order_pages = true;
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 2000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 1;

	end = 3000;
	skb = homa_tx_skb_alloc(crpc, 1500, &end);
	if (IS_ERR(skb))
		EXPECT_EQ(0, -PTR_ERR(skb));
	unit_log_clear();
	EXPECT_STREQ("data in frag 0: 1400-1999",
		     log_frags(skb_shinfo(skb)->frags,
		     	       skb_shinfo(skb)->nr_frags,
			       crpc->msgout.max_seg_data, false));
	EXPECT_EQ(2000, end);
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_tx_skb_alloc__shinfo_gso_fields)
{
	struct skb_shared_info *shinfo;
	struct homa_rpc *crpc;
	struct sk_buff *skb;
	u32 end;

	mock_no_high_order_pages = true;
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 5000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 3;

	/* First packet has only one segment. */
	end = 1501;
	skb = homa_tx_skb_alloc(crpc, 1500, &end);
	if (IS_ERR(skb))
		EXPECT_EQ(0, -PTR_ERR(skb));
	unit_log_clear();
	EXPECT_STREQ("data in frag 0: 1400-2799",
		     log_frags(skb_shinfo(skb)->frags,
		     	       skb_shinfo(skb)->nr_frags,
			       crpc->msgout.max_seg_data, false));
	EXPECT_EQ(2800, end);
	shinfo = skb_shinfo(skb);
	EXPECT_EQ(0, shinfo->gso_segs);
	EXPECT_EQ(0, shinfo->gso_size);
	EXPECT_EQ(0, shinfo->gso_type);
	kfree_skb(skb);

	/* Second packet has multiple segments. */
	end = 3000;
	skb = homa_tx_skb_alloc(crpc, 0, &end);
	if (IS_ERR(skb))
		EXPECT_EQ(0, -PTR_ERR(skb));
	unit_log_clear();
	EXPECT_STREQ("data in frag 0: 0-1399; "
		     "offset 1400, data in frag 0: 1400-2799; "
		     "offset 2800, data in frag 0: 2800-3979, "
		     "split 3980 (2+2 bytes), data in frag 1: 3984-4199",
		     log_frags(skb_shinfo(skb)->frags,
		     	       skb_shinfo(skb)->nr_frags,
			       crpc->msgout.max_seg_data, false));
	EXPECT_EQ(4200, end);
	shinfo = skb_shinfo(skb);
	EXPECT_EQ(3, shinfo->gso_segs);
	EXPECT_EQ(1400 + sizeof(struct homa_data_hdr), shinfo->gso_size);
	EXPECT_EQ(SKB_GSO_UDP_L4, shinfo->gso_type);
	kfree_skb(skb);
}

TEST_F(homa_outgoing, homa_tx_skb_send__basics)
{
	struct homa_rpc *crpc;
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 5000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 1;
	unit_log_clear();

	homa_rpc_lock(crpc);
	end = 2000;
	homa_tx_skb_send(crpc, 1500, &end);
	EXPECT_STREQ("xmit DATA 1400@1400", unit_log_get());
	homa_rpc_unlock(crpc);
}
TEST_F(homa_outgoing, homa_tx_skb_send__skb_alloc_error)
{
	struct homa_rpc *crpc;
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 5000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 1;
	mock_alloc_skb_errors = 1;
	unit_log_clear();

	homa_rpc_lock(crpc);
	end = 2000;
	homa_tx_skb_send(crpc, 1500, &end);
	EXPECT_STREQ("", unit_log_get());
	EXPECT_EQ(2800, end);
	EXPECT_EQ(2800, crpc->msgout.next_xmit_offset);
	IF_NO_STRIP(EXPECT_EQ(1, homa_metrics_per_cpu()->data_xmit_errors));
	homa_rpc_unlock(crpc);
}
TEST_F(homa_outgoing, homa_tx_skb_send__update_next_xmit_offset)
{
	struct homa_rpc *crpc;
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 10000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 1;
	unit_log_clear();
	homa_rpc_lock(crpc);

	/* First call updates next_xmit_offset. */
	end = 4100;
	homa_tx_skb_send(crpc, 4000, &end);
	EXPECT_STREQ("xmit DATA 1400@2800", unit_log_get());
	EXPECT_EQ(4200, crpc->msgout.next_xmit_offset);
	EXPECT_EQ(4200, end);

	/* Second call doesn't update next_xmit_offset. */
	unit_log_clear();
	end = 2100;
	homa_tx_skb_send(crpc, 2000, &end);
	EXPECT_STREQ("xmit DATA retrans 1400@1400", unit_log_get());
	EXPECT_EQ(4200, crpc->msgout.next_xmit_offset);
	EXPECT_EQ(2800, end);

	homa_rpc_unlock(crpc);
}
#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_outgoing, homa_tx_skb_send__priorities)
{
	struct homa_rpc *crpc;
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 20000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 1;
	crpc->msgout.granted = 10000;
	crpc->msgout.priority = 2;
	crpc->msgout.retrans_priority = 3;
	crpc->msgout.next_xmit_offset = 1500;
	mock_xmit_log_verbose = 1;
	self->homa.priority_map[2] = 4;
	self->homa.priority_map[3] = 5;
	self->homa.priority_map[4] = 7;
	self->homa.priority_map[5] = 7;

	/* First packet uses retransmit priority.*/
	homa_rpc_lock(crpc);
	end = 100;
	homa_tx_skb_send(crpc, 0, &end);
	EXPECT_STREQ("5", mock_xmit_prios);

	/* Second packet uses msgout.priority.*/
	mock_clear_xmit_prios();
	end = 2000;
	homa_tx_skb_send(crpc, 1500, &end);
	EXPECT_STREQ("4", mock_xmit_prios);
	homa_rpc_unlock(crpc);
}
TEST_F(homa_outgoing, homa_tx_skb_send__route_validate_error)
{
	struct homa_rpc *crpc;
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 5000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 1;
	mock_dst_check_errors = 1;
	mock_kmalloc_errors = 1;
	unit_log_clear();

	homa_rpc_lock(crpc);
	end = 2000;
	homa_tx_skb_send(crpc, 1500, &end);
	EXPECT_STREQ("", unit_log_get());
	EXPECT_EQ(2800, crpc->msgout.next_xmit_offset);
	IF_NO_STRIP(EXPECT_EQ(1, homa_metrics_per_cpu()->data_xmit_errors));
	homa_rpc_unlock(crpc);
}
TEST_F(homa_outgoing, homa_tx_skb_send__metrics)
{
	struct homa_rpc *crpc;
	u32 end;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 5000, 100);
	ASSERT_NE(NULL, crpc);
	crpc->msgout.max_gso_segs = 1;
	unit_log_clear();

	homa_rpc_lock(crpc);
	end = 2000;
	homa_tx_skb_send(crpc, 1500, &end);
	EXPECT_EQ(1, homa_metrics_per_cpu()->packets_sent[0]);
	EXPECT_EQ(1438, homa_metrics_per_cpu()->priority_bytes[6]);
	EXPECT_EQ(1, homa_metrics_per_cpu()->priority_packets[6]);
	homa_rpc_unlock(crpc);
}
#endif /* See strip.py */

TEST_F(homa_outgoing, homa_xmit_control__busy_from_server_request)
{
	struct homa_busy_hdr h;
	struct homa_rpc *srpc;

	homa_sock_bind(self->hnet, &self->hsk, self->server_port);
	srpc = unit_server_rpc(&self->hsk, UNIT_RCVD_ONE_PKT, self->client_ip,
			self->server_ip, self->client_port, self->server_id,
			10000, 10000);
	ASSERT_NE(NULL, srpc);
	unit_log_clear();

	mock_xmit_log_verbose = 1;
	homa_rpc_lock(srpc);
	mock_clear_xmit_prios();
	EXPECT_EQ(0, homa_xmit_control(BUSY, &h, sizeof(h), srpc));
	EXPECT_STREQ("padded control packet with 5 bytes; "
		     "xmit BUSY from 0.0.0.0:99, dport 40000, id 1235",
			unit_log_get());
#ifndef __STRIP__ /* See strip.py */
	EXPECT_STREQ("7", mock_xmit_prios);
#endif /* See strip.py */
	homa_rpc_unlock(srpc);
}
TEST_F(homa_outgoing, homa_xmit_control__busy_from_client_response)
{
	struct homa_busy_hdr h;
	struct homa_rpc *crpc;

	crpc = unit_client_rpc(&self->hsk, UNIT_RCVD_ONE_PKT, self->client_ip,
			self->server_ip, self->server_port, self->client_id,
			100, 10000);
	ASSERT_NE(NULL, crpc);
	unit_log_clear();

	mock_xmit_log_verbose = 1;
	homa_rpc_lock(crpc);
	mock_clear_xmit_prios();
	EXPECT_EQ(0, homa_xmit_control(BUSY, &h, sizeof(h), crpc));
	EXPECT_STREQ("padded control packet with 5 bytes; "
		     "xmit BUSY from 0.0.0.0:40000, dport 99, id 1234",
			unit_log_get());
#ifndef __STRIP__ /* See strip.py */
	EXPECT_STREQ("7", mock_xmit_prios);
#endif /* See strip.py */
	homa_rpc_unlock(crpc);
}

TEST_F(homa_outgoing, __homa_xmit_control__cant_alloc_skb)
{
	struct homa_busy_hdr h;
	struct homa_rpc *srpc;

	srpc = unit_server_rpc(&self->hsk, UNIT_RCVD_ONE_PKT, self->client_ip,
		self->server_ip, self->client_port, 1111, 10000, 10000);
	ASSERT_NE(NULL, srpc);
	unit_log_clear();

	h.common.type = BUSY;
	mock_xmit_log_verbose = 1;
	mock_alloc_skb_errors = 1;
	EXPECT_EQ(ENOBUFS, -__homa_xmit_control(&h, sizeof(h), srpc->route,
		  &self->hsk));
	EXPECT_STREQ("", unit_log_get());
}
TEST_F(homa_outgoing, __homa_xmit_control__pad_packet)
{
	struct homa_rpc *srpc;
	struct homa_busy_hdr h;

	srpc = unit_server_rpc(&self->hsk, UNIT_RCVD_ONE_PKT, self->client_ip,
		self->server_ip, self->client_port, 1111, 10000, 10000);
	ASSERT_NE(NULL, srpc);
	unit_log_clear();
	homa_rpc_lock(srpc);
	EXPECT_EQ(0, homa_xmit_control(BUSY, &h, 10, srpc));
	EXPECT_STREQ("padded control packet with 8 bytes; "
			"xmit unknown packet type 0x0",
			unit_log_get());
	homa_rpc_unlock(srpc);
}
TEST_F(homa_outgoing, __homa_xmit_control__priority_and_mark)
{
	struct homa_rpc *srpc;
	struct homa_busy_hdr h;

	srpc = unit_server_rpc(&self->hsk, UNIT_RCVD_ONE_PKT, self->client_ip,
		self->server_ip, self->client_port, 1111, 10000, 10000);
	ASSERT_NE(NULL, srpc);
	self->hsk.sock.sk_priority = 5;
	self->hsk.sock.sk_mark = 7;
	mock_log_udp = 1;
	unit_log_clear();
	homa_rpc_lock(srpc);
	EXPECT_EQ(0, homa_xmit_control(BUSY, &h, sizeof(h), srpc));
	homa_rpc_unlock(srpc);
	EXPECT_SUBSTR("priority 5 mark 7", unit_log_get());
}

#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_outgoing, homa_xmit_unknown__basics)
{
	struct homa_grant_hdr h = {{.sport = htons(self->client_port),
			.dport = htons(self->server_port),
			.sender_id = cpu_to_be64(99990),
			.type = GRANT},
			.offset = htonl(11200)};
	struct sk_buff *skb;

	mock_xmit_log_verbose = 1;
	skb = mock_skb_alloc(self->client_ip, self->server_ip, &h.common, 0, 0);
	homa_xmit_unknown(skb, &self->hsk);
	EXPECT_STREQ("padded control packet with 5 bytes; "
		     "xmit RPC_UNKNOWN from 0.0.0.0:99, dport 40000, id 99991",
			unit_log_get());
	kfree_skb(skb);
}
TEST_F(homa_outgoing, homa_xmit_unknown__cant_find_peer)
{
	struct homa_grant_hdr h = {{.sport = htons(self->client_port),
			.dport = htons(self->server_port),
			.sender_id = cpu_to_be64(99990),
			.type = GRANT},
			.offset = htonl(11200)};
	struct sk_buff *skb;

	mock_kmalloc_errors = 1;
	skb = mock_skb_alloc(self->client_ip, self->server_ip, &h.common, 0, 0);
	homa_xmit_unknown(skb, &self->hsk);
	EXPECT_STREQ("", unit_log_get());
	kfree_skb(skb);
}

#endif /* See strip.py */

TEST_F(homa_outgoing, homa_xmit_data__basics)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 4000, 1000);

	unit_log_clear();
	homa_rpc_lock(crpc);
	homa_xmit_data(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_STREQ("xmit DATA 1400@0; "
		     "xmit DATA 1400@1400; "
		     "xmit DATA 1200@2800", unit_log_get());
	EXPECT_EQ(4000, crpc->msgout.next_xmit_offset);
}
TEST_F(homa_outgoing, homa_xmit_data__rpc_ended)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 6000, 1000);

	unit_log_clear();
	homa_rpc_lock(crpc);
	unit_hook_register(lock_end_hook);
	hook_rpc = crpc;
	homa_xmit_data(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_STREQ("xmit DATA 1400@0; homa_rpc_end invoked",
			unit_log_get());
	EXPECT_EQ(1400, crpc->msgout.next_xmit_offset);
}
#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_outgoing, homa_xmit_data__not_activated)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 20000, 1000);

	self->homa.max_active_sched_tx = 1;
	self->homa.tx_num_active = 1;
	unit_log_clear();
	homa_rpc_lock(crpc);
	homa_xmit_data(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_STREQ("", unit_log_get());
	EXPECT_EQ(0, crpc->msgout.next_xmit_offset);
	EXPECT_STREQ("1234", log_tx_inactive(&self->homa));
}
TEST_F(homa_outgoing, homa_xmit_data__activated)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 20000, 1000);

	self->homa.max_active_sched_tx = 1;
	unit_log_clear();
	homa_rpc_lock(crpc);
	homa_xmit_data(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_STREQ("xmit DATA 1400@0", unit_log_get());
	EXPECT_TRUE(crpc->msgout.active);
	EXPECT_EQ(1, self->homa.tx_num_active);
}
TEST_F(homa_outgoing, homa_xmit_data__already_active)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 20000, 1000);

	self->homa.max_active_sched_tx = 1;
	self->homa.tx_num_active = 1;
	crpc->msgout.active = true;
	unit_log_clear();
	homa_rpc_lock(crpc);
	homa_xmit_data(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_STREQ("xmit DATA 1400@0", unit_log_get());
	EXPECT_EQ(1, self->homa.tx_num_active);
}
TEST_F(homa_outgoing, homa_xmit_data__admission_not_needed_after_first_packet)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 20000, 1000);

	self->homa.max_active_sched_tx = 1;
	self->homa.tx_num_active = 1;
	crpc->msgout.next_xmit_offset = 1400;
	crpc->msgout.granted = 2800;
	unit_log_clear();
	homa_rpc_lock(crpc);
	homa_xmit_data(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_STREQ("xmit DATA 1400@1400", unit_log_get());
	EXPECT_STREQ("", log_tx_inactive(&self->homa));
}
TEST_F(homa_outgoing, homa_xmit_data__stop_because_no_more_granted)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 6000, 1000);

	unit_log_clear();
	crpc->msgout.granted = 1000;
	homa_rpc_lock(crpc);
	homa_xmit_data(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_STREQ("xmit DATA 1400@0", unit_log_get());
}
TEST_F(homa_outgoing, homa_xmit_data__stop_after_unscheduled)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 6000, 1000);

	crpc->msgout.unscheduled = 1300;
	crpc->msgout.granted = 1300;
	crpc->msgout.max_gso_segs = 2;
	crpc->msgout.max_gso_data = 2800;

	unit_log_clear();
	homa_rpc_lock(crpc);
	homa_xmit_data(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_STREQ("xmit DATA 1400@0", unit_log_get());
}
#endif /* See strip.py */
TEST_F(homa_outgoing, homa_xmit_data__stop_because_not_enough_data_copied_from_user_space)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 6000, 1000);
	crpc->msgout.copied_from_user = 2799;
	unit_log_clear();
	homa_rpc_lock(crpc);

	/* First call can't quite transmit the second packet. */
	homa_xmit_data(crpc);
	EXPECT_STREQ("xmit DATA 1400@0", unit_log_get());

	/* Second call transmits the second packet. */
	unit_log_clear();
	crpc->msgout.copied_from_user = 2800;
	homa_xmit_data(crpc);
	EXPECT_STREQ("xmit DATA 1400@1400", unit_log_get());

	homa_rpc_unlock(crpc);
}
TEST_F(homa_outgoing, homa_xmit_data__send_short_packet_at_message_end)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 6000, 1000);
	crpc->msgout.next_xmit_offset = 2800;
	crpc->msgout.max_gso_data = 10000;
	unit_log_clear();
	homa_rpc_lock(crpc);

	homa_xmit_data(crpc);
	EXPECT_STREQ("xmit DATA 1400@2800; "
		     "xmit DATA 1400@4200; "
		     "xmit DATA 400@5600", unit_log_get());
	homa_rpc_unlock(crpc);
}
#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_outgoing, homa_xmit_data__send_short_packet_for_unscheduled)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 6000, 1000);
	crpc->msgout.unscheduled = 3200;
	crpc->msgout.granted = 3200;
	crpc->msgout.next_xmit_offset = 1400;
	crpc->msgout.copied_from_user = 2900;
	crpc->msgout.max_gso_data = 10000;
	crpc->msgout.max_gso_segs = 5;
	unit_log_clear();
	homa_rpc_lock(crpc);

	/* First attempt: can't send short packet because it doesn't contain
	 * all of the unscheduled data.
	 */
	homa_xmit_data(crpc);
	EXPECT_STREQ("", unit_log_get());

	/* Second attempt: there is now enough data copied for all of the
	 * unscheduled data.
	 */
	crpc->msgout.copied_from_user = 5000;
	homa_xmit_data(crpc);
	EXPECT_STREQ("xmit DATA 1400@1400 1400@2800", unit_log_get());
	homa_rpc_unlock(crpc);
}
#endif /* See strip.py */
TEST_F(homa_outgoing, homa_xmit_data__continue_after_error_in_homa_tx_skb_send)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 6000, 1000);

	unit_log_clear();
	mock_alloc_skb_errors = 1;
	homa_rpc_lock(crpc);
	homa_xmit_data(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_STREQ("xmit DATA 1400@1400; xmit DATA 1400@2800; "
		     "xmit DATA 1400@4200; xmit DATA 400@5600",
		     unit_log_get());
	EXPECT_EQ(6000, crpc->msgout.next_xmit_offset);
}
#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_outgoing, homa_xmit_data__metrics_for_client_rpc)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 6000, 1000);

	crpc->msgout.granted = 4000;
	homa_rpc_lock(crpc);
	homa_xmit_data(crpc);
	EXPECT_EQ(4200, homa_metrics_per_cpu()->client_request_bytes_done);
	EXPECT_EQ(0, homa_metrics_per_cpu()->client_requests_done);

	crpc->msgout.granted = 6000;
	homa_xmit_data(crpc);
	EXPECT_EQ(6000, homa_metrics_per_cpu()->client_request_bytes_done);
	EXPECT_EQ(1, homa_metrics_per_cpu()->client_requests_done);
	homa_rpc_unlock(crpc);
}
TEST_F(homa_outgoing, homa_xmit_data__metrics_for_server_rpc)
{
	struct homa_rpc *srpc;

	srpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->client_port,
			       self->server_id, 1000, 10000);

	srpc->msgout.granted = 4000;
	homa_rpc_lock(srpc);
	homa_xmit_data(srpc);
	EXPECT_EQ(4200, homa_metrics_per_cpu()->server_response_bytes_done);
	EXPECT_EQ(0, homa_metrics_per_cpu()->server_responses_done);

	srpc->msgout.granted = 9900;
	homa_xmit_data(srpc);
	EXPECT_EQ(10000, homa_metrics_per_cpu()->server_response_bytes_done);
	EXPECT_EQ(1, homa_metrics_per_cpu()->server_responses_done);
	homa_rpc_unlock(srpc);
}
TEST_F(homa_outgoing, homa_xmit_data__deactivate_after_last_packet)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 4000, 1000);

	crpc->msgout.active = true;
	self->homa.tx_num_active = 1;
	homa_rpc_lock(crpc);
	homa_xmit_data(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_EQ(4000, crpc->msgout.next_xmit_offset);
	EXPECT_FALSE(crpc->msgout.active);
	EXPECT_EQ(0, self->homa.tx_num_active);
}
TEST_F(homa_outgoing, homa_xmit_data__dont_deactivate_message_not_fully_sent)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 20000, 1000);

	crpc->msgout.active = true;
	self->homa.tx_num_active = 1;
	homa_rpc_lock(crpc);
	homa_xmit_data(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_EQ(1400, crpc->msgout.next_xmit_offset);
	EXPECT_TRUE(crpc->msgout.active);
	EXPECT_EQ(1, self->homa.tx_num_active);
}
#endif /* See strip.py */

#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_outgoing, homa_tx_precedes)
{
	struct homa_rpc *crpc1, *crpc2;

	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id, 20000, 1000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id + 2, 30000, 1000);
	crpc1->msgout.init_time = 2000;
	crpc2->msgout.init_time = 1000;

	/* Different bytes remaining. */
	EXPECT_TRUE(homa_tx_precedes(crpc1, crpc2));
	EXPECT_FALSE(homa_tx_precedes(crpc2, crpc1));

	/* Longer message, but fewer bytes remaining. */
	crpc2->msgout.next_xmit_offset = 15000;
	EXPECT_FALSE(homa_tx_precedes(crpc1, crpc2));
	EXPECT_TRUE(homa_tx_precedes(crpc2, crpc1));

	/* Same bytes remaining. */
	crpc2->msgout.next_xmit_offset = 10000;
	EXPECT_FALSE(homa_tx_precedes(crpc1, crpc2));
	EXPECT_TRUE(homa_tx_precedes(crpc2, crpc1));
}

TEST_F(homa_outgoing, homa_tx_activate__message_entirely_unscheduled)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 4000, 1000);

	self->homa.max_active_sched_tx = 1;
	self->homa.tx_num_active = 1;
	EXPECT_TRUE(homa_tx_activate(crpc));
	EXPECT_FALSE(crpc->msgout.active);
	EXPECT_EQ(1, self->homa.tx_num_active);
}
TEST_F(homa_outgoing, homa_tx_activate__already_active)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 20000, 1000);

	self->homa.max_active_sched_tx = 1;
	self->homa.tx_num_active = 1;
	crpc->msgout.active = true;
	EXPECT_TRUE(homa_tx_activate(crpc));
	EXPECT_EQ(1, self->homa.tx_num_active);
}
TEST_F(homa_outgoing, homa_tx_activate__room_available)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 20000, 1000);

	self->homa.max_active_sched_tx = 2;
	self->homa.tx_num_active = 1;
	EXPECT_TRUE(homa_tx_activate(crpc));
	EXPECT_TRUE(crpc->msgout.active);
	EXPECT_EQ(2, self->homa.tx_num_active);
}
TEST_F(homa_outgoing, homa_tx_activate__room_available_but_others_waiting)
{
	struct homa_rpc *crpc1, *crpc2;

	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id, 20000, 1000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id + 2, 30000, 1000);
	self->homa.max_active_sched_tx = 1;
	self->homa.tx_num_active = 1;
	EXPECT_FALSE(homa_tx_activate(crpc2));

	self->homa.tx_num_active = 0;
	EXPECT_FALSE(homa_tx_activate(crpc1));
	EXPECT_FALSE(crpc1->msgout.active);
	EXPECT_STREQ("1234 1236", log_tx_inactive(&self->homa));
}
TEST_F(homa_outgoing, homa_tx_activate__already_waiting)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 20000, 1000);

	self->homa.max_active_sched_tx = 1;
	self->homa.tx_num_active = 1;
	EXPECT_FALSE(homa_tx_activate(crpc));
	EXPECT_FALSE(homa_tx_activate(crpc));
	EXPECT_STREQ("1234", log_tx_inactive(&self->homa));
}
TEST_F(homa_outgoing, homa_tx_activate__sort_waiting_rpcs)
{
	struct homa_rpc *crpc1, *crpc2, *crpc3, *crpc4;

	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id, 30000, 1000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id + 2, 20000, 1000);
	crpc3 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id + 4, 40000, 1000);
	crpc4 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id + 6, 20000, 1000);
	crpc2->msgout.init_time = 1000;
	crpc4->msgout.init_time = 2000;
	self->homa.max_active_sched_tx = 1;
	self->homa.tx_num_active = 1;
	unit_log_clear();
	EXPECT_FALSE(homa_tx_activate(crpc1));
	EXPECT_FALSE(homa_tx_activate(crpc2));
	EXPECT_FALSE(homa_tx_activate(crpc3));
	EXPECT_FALSE(homa_tx_activate(crpc4));
	EXPECT_STREQ("", unit_log_get());
	EXPECT_STREQ("1236 1240 1234 1238", log_tx_inactive(&self->homa));
}
TEST_F(homa_outgoing, homa_tx_activate__call_queue_work)
{
	struct homa_rpc *crpc1, *crpc2;

	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id, 20000, 1000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id + 2, 30000, 1000);
	self->homa.max_active_sched_tx = 2;
	self->homa.tx_num_active = 2;

	/* No room: don't queue work. */
	unit_log_clear();
	EXPECT_FALSE(homa_tx_activate(crpc1));
	EXPECT_STREQ("", unit_log_get());

	/* Room exists: queue work. */
	self->homa.tx_num_active = 1;
	EXPECT_FALSE(homa_tx_activate(crpc2));
	EXPECT_STREQ("work queued for system_bh_wq", unit_log_get());
}

TEST_F(homa_outgoing, homa_tx_active_cleanup__basics)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 20000, 1000);

	EXPECT_TRUE(homa_tx_activate(crpc));
	EXPECT_TRUE(crpc->msgout.active);
	EXPECT_EQ(1, self->homa.tx_num_active);
	unit_log_clear();
	homa_tx_active_cleanup(crpc);
	EXPECT_FALSE(crpc->msgout.active);
	EXPECT_EQ(0, self->homa.tx_num_active);
	EXPECT_STREQ("", unit_log_get());
}
TEST_F(homa_outgoing, homa_tx_active_cleanup__not_active_or_waiting)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 20000, 1000);

	self->homa.tx_num_active = 3;
	homa_tx_active_cleanup(crpc);
	EXPECT_EQ(3, self->homa.tx_num_active);
}
TEST_F(homa_outgoing, homa_tx_active_cleanup__remove_from_waiting)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 20000, 1000);

	self->homa.max_active_sched_tx = 1;
	self->homa.tx_num_active = 1;
	EXPECT_FALSE(homa_tx_activate(crpc));
	EXPECT_STREQ("1234", log_tx_inactive(&self->homa));
	homa_tx_active_cleanup(crpc);
	EXPECT_STREQ("", log_tx_inactive(&self->homa));
	EXPECT_EQ(1, self->homa.tx_num_active);
}
TEST_F(homa_outgoing, homa_tx_active_cleanup__active_others_waiting)
{
	struct homa_rpc *crpc1, *crpc2;

	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id, 20000, 1000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id + 2, 20000, 1000);
	self->homa.max_active_sched_tx = 1;
	EXPECT_TRUE(homa_tx_activate(crpc1));
	EXPECT_FALSE(homa_tx_activate(crpc2));
	unit_log_clear();
	homa_tx_active_cleanup(crpc1);
	EXPECT_EQ(0, self->homa.tx_num_active);
	EXPECT_STREQ("work queued for system_bh_wq", unit_log_get());
}

TEST_F(homa_outgoing, homa_tx_activate_worker__basics)
{
	struct homa_rpc *crpc1, *crpc2;

	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id, 20000, 1000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id + 2, 30000, 1000);
	self->homa.max_active_sched_tx = 2;
	self->homa.tx_num_active = 2;
	EXPECT_FALSE(homa_tx_activate(crpc1));
	EXPECT_FALSE(homa_tx_activate(crpc2));

	self->homa.tx_num_active = 1;
	unit_log_clear();
	homa_tx_activate_worker(&self->homa.tx_activate_work);
	EXPECT_STREQ("xmit DATA 1400@0", unit_log_get());
	EXPECT_TRUE(crpc1->msgout.active);
	EXPECT_FALSE(crpc2->msgout.active);
	EXPECT_EQ(2, self->homa.tx_num_active);
	EXPECT_STREQ("1236", log_tx_inactive(&self->homa));
}
TEST_F(homa_outgoing, homa_tx_activate_worker__activate_multiple)
{
	struct homa_rpc *crpc1, *crpc2;

	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id, 20000, 1000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
				self->server_ip, self->server_port,
				self->client_id + 2, 30000, 1000);
	self->homa.max_active_sched_tx = 1;
	self->homa.tx_num_active = 1;
	EXPECT_FALSE(homa_tx_activate(crpc1));
	EXPECT_FALSE(homa_tx_activate(crpc2));

	self->homa.max_active_sched_tx = 10;
	unit_log_clear();
	homa_tx_activate_worker(&self->homa.tx_activate_work);
	EXPECT_STREQ("xmit DATA 1400@0; xmit DATA 1400@0", unit_log_get());
	EXPECT_EQ(3, self->homa.tx_num_active);
	EXPECT_STREQ("", log_tx_inactive(&self->homa));
}
TEST_F(homa_outgoing, homa_tx_activate_worker__rpc_dead)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 20000, 1000);

	self->homa.max_active_sched_tx = 1;
	self->homa.tx_num_active = 1;
	EXPECT_FALSE(homa_tx_activate(crpc));

	/* Simulate homa_rpc_end running just after the RPC leaves
	 * tx_inactive_rpcs.
	 */
	crpc->state = RPC_DEAD;
	self->homa.tx_num_active = 0;
	unit_log_clear();
	homa_tx_activate_worker(&self->homa.tx_activate_work);
	crpc->state = RPC_OUTGOING;
	EXPECT_STREQ("", unit_log_get());
	EXPECT_FALSE(crpc->msgout.active);
	EXPECT_EQ(0, self->homa.tx_num_active);
}
#endif /* See strip.py */

TEST_F(homa_outgoing, homa_resend_data__basics)
{
	struct homa_rpc *crpc;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			self->server_ip, self->server_port, self->client_id,
			16000, 1000);
	unit_log_clear();

	homa_rpc_lock(crpc);
	homa_resend_data(crpc, 7100, 10000);
	EXPECT_STREQ("xmit DATA 1400@7000; "
		     "xmit DATA 1400@8400; "
		     "xmit DATA 1400@9800", unit_log_get());
	IF_NO_STRIP(EXPECT_EQ(3, homa_metrics_per_cpu()->resent_packets));
	homa_rpc_unlock(crpc);
}
TEST_F(homa_outgoing, homa_resend_data__single_segment_per_packet)
{
	struct homa_rpc *crpc;

	/* Allow multiple segments per GSO packet, so that without
	 * homa_resend_data's pkt_end clamp this resend would be
	 * coalesced into one skb and only the first segment's header
	 * would carry an accurate retransmit flag.
	 */
	mock_devices[0].gso_max_segs = 10;
	mock_devices[0].gso_max_size = 100000;
	self->homa.max_gso_size = 100000;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 16000, 1000);
	crpc->msgout.next_xmit_offset = crpc->msgout.length;
	unit_log_clear();

	homa_rpc_lock(crpc);
	homa_resend_data(crpc, 7000, 9800);
	EXPECT_STREQ("xmit DATA retrans 1400@7000; "
		     "xmit DATA retrans 1400@8400", unit_log_get());
	IF_NO_STRIP(EXPECT_EQ(2, homa_metrics_per_cpu()->resent_packets));
	homa_rpc_unlock(crpc);
}
#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_outgoing, homa_resend_data__continue_after_error)
{
	struct homa_rpc *crpc;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			self->server_ip, self->server_port, self->client_id,
			16000, 1000);
	unit_log_clear();
	mock_alloc_skb_errors = 2;

	homa_rpc_lock(crpc);
	homa_resend_data(crpc, 7100, 10000);
	EXPECT_STREQ("xmit DATA 1400@7000; xmit DATA 1400@9800",
		     unit_log_get());
	IF_NO_STRIP(EXPECT_EQ(3, homa_metrics_per_cpu()->resent_packets));
	homa_rpc_unlock(crpc);
}

TEST_F(homa_outgoing, homa_rpc_tx_end)
{
	struct homa_qdisc_dev *qdev;
	struct homa_data_hdr h;
	struct homa_rpc *srpc;
	struct sk_buff *skb;
	int offset, length;

	qdev = homa_qdisc_qdev_get(self->dev);
	srpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->client_port, 1111,
			       10000, 10000);

	EXPECT_EQ(0, homa_rpc_tx_end(srpc));

	homa_rpc_lock(srpc);
	srpc->msgout.granted = 5000;
	homa_xmit_data(srpc);
	EXPECT_EQ(5600, homa_rpc_tx_end(srpc));
	homa_rpc_unlock(srpc);

	h.common = (struct homa_common_hdr){
		.sport = htons(srpc->hsk->port),
		.dport = htons(srpc->dport),
		.type = DATA,
		.sender_id = cpu_to_be64(srpc->id)
	};
	offset = 3000;
	length = 1000;
	h.offset = htonl(offset);
	h.msg_length = htonl(srpc->msgout.length);
	skb = mock_skb_alloc(self->server_ip, self->client_ip, &h.common,
			     length, 0);

	homa_qdisc_defer_homa(qdev, skb);
	EXPECT_EQ(3000, homa_rpc_tx_end(srpc));

	homa_qdisc_xmit_deferred_homa(qdev);
	EXPECT_EQ(5600, homa_rpc_tx_end(srpc));

        homa_qdisc_qdev_put(qdev);
}
#endif /* See strip.py */
