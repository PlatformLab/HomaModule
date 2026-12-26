// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

#include "homa_impl.h"
#include "homa_offload.h"
#include "homa_rpc.h"
#define KSELFTEST_NOT_MAIN 1
#include "kselftest_harness.h"
#include "ccutils.h"
#include "mock.h"
#include "utils.h"

#define cur_offload_core (&per_cpu(homa_offload_core, smp_processor_id()))

FIXTURE(homa_offload)
{
	struct homa homa;
	struct homa_net *hnet;
	struct homa_sock hsk;
	struct sock sk;
	struct in6_addr src_ip;
	struct in6_addr dst_ip;
	struct homa_data_hdr header;
	struct sk_buff *skb, *skb2;
	struct list_head gro_list;
	struct list_head empty_list;
};
FIXTURE_SETUP(homa_offload)
{
	homa_init(&self->homa);
	self->hnet = mock_hnet(0, &self->homa);
	self->homa.unsched_bytes = 10000;
	mock_sock_init(&self->hsk, self->hnet, 99);
	memset(&self->sk, 0, sizeof(self->sk));
	self->src_ip = unit_get_in_addr("196.168.0.1");
	self->dst_ip = unit_get_in_addr("1.2.3.4");
	memset(&self->header, 0, sizeof(self->header));
	self->header.common = (struct homa_common_hdr){
		.sport = htons(40000), .dport = htons(99),
		.type = DATA,
		.sender_id = cpu_to_be64(1000)
	};
	self->header.offset = htonl(2000);
	self->header.msg_length = htonl(10000);
	self->header.incoming = htonl(10000);
	self->header.offset = htonl(2000);

	self->skb = unit_gro_skb(&self->src_ip, &self->dst_ip,
				 &self->header.common, 1400);
	NAPI_GRO_CB(self->skb)->same_flow = 0;
	NAPI_GRO_CB(self->skb)->last = self->skb;
	NAPI_GRO_CB(self->skb)->count = 1;
	self->header.offset = htonl(4000);
	self->header.common.dport = htons(88);
	self->header.common.sender_id = cpu_to_be64(1002);
	self->skb2 = unit_gro_skb(&self->src_ip, &self->dst_ip,
				  &self->header.common, 1400);
	NAPI_GRO_CB(self->skb2)->same_flow = 0;
	NAPI_GRO_CB(self->skb2)->last = self->skb2;
	INIT_LIST_HEAD(&self->gro_list);
	list_add_tail(&self->skb->list, &self->gro_list);
	list_add_tail(&self->skb2->list, &self->gro_list);
	INIT_LIST_HEAD(&self->empty_list);
	homa_offload_init();

	unit_log_clear();

	/* Configure so core isn't considered too busy for bypasses. */
	mock_clock = 1000;
	self->homa.gro_busy_cycles = 500;
	cur_offload_core->last_gro = 400;
}
FIXTURE_TEARDOWN(homa_offload)
{
	struct sk_buff *skb, *next;

	list_for_each_entry_safe(skb, next, &self->gro_list, list)
		kfree_skb(skb);
	homa_net_destroy(self->hnet);
	homa_destroy(&self->homa);
	unit_teardown();
}

TEST_F(homa_offload, homa_gro_receive__homa_make_header_avl_fails)
{
	struct sk_buff *skb;

	skb = unit_gro_skb(&self->src_ip, &self->dst_ip, &self->header.common,
			   1400);
	skb->data_len = skb->len - 20;
	EXPECT_EQ(-EINPROGRESS,
		  PTR_ERR(homa_gro_receive(&self->sk, &self->empty_list, skb)));
}
TEST_F(homa_offload, homa_gro_receive__no_udp_checksum)
{
	struct sk_buff *skb;
	int count;

	skb = unit_gro_skb(&self->src_ip, &self->dst_ip, &self->header.common,
			   1400);
	udp_hdr(skb)->check = 0;
	count = mock_skb_count();
	EXPECT_EQ(EINPROGRESS, -PTR_ERR(homa_gro_receive(&self->sk,
						       &self->empty_list,
						       skb)));
	EXPECT_EQ(count - 1, mock_skb_count());
	EXPECT_EQ(SKB_DROP_REASON_UDP_CSUM, mock_drop_reasons[0]);
}
TEST_F(homa_offload, homa_gro_receive__flush_already_set)
{
	struct sk_buff *skb;

	skb = unit_gro_skb(&self->src_ip, &self->dst_ip, &self->header.common,
			   1400);
	NAPI_GRO_CB(skb)->flush = 1;
	EXPECT_EQ(NULL, homa_gro_receive(&self->sk, &self->empty_list, skb));
	kfree_skb(skb);
}
TEST_F(homa_offload, homa_gro_receive__HOMA_GRO_SHORT_BYPASS)
{
	struct in6_addr client_ip = unit_get_in_addr("196.168.0.1");
	struct in6_addr server_ip = unit_get_in_addr("1.2.3.4");
	struct sk_buff *skb, *skb2, *skb3, *skb4;
	struct sk_buff *result;
	int client_port = 40000;
	u64 client_id = 1234;
	u64 server_id = 1235;
	struct homa_rpc *srpc;
	int server_port = 99;
	struct homa_data_hdr h;

	memset(&h, 0, sizeof(h));
	h.common.sport = htons(40000);
	h.common.dport = htons(server_port);
	h.common.type = DATA;
	h.common.sender_id = cpu_to_be64(client_id);
	h.offset = htonl(2000);
	h.msg_length = htonl(10000);
	h.incoming = htonl(10000);

	srpc = unit_server_rpc(&self->hsk, UNIT_RCVD_ONE_PKT,
			&client_ip, &server_ip, client_port, server_id, 10000,
			200);
	ASSERT_NE(NULL, srpc);
	unit_log_clear();

	/* First attempt: HOMA_GRO_SHORT_BYPASS not enabled. */
	skb = unit_gro_skb(&self->src_ip, &self->dst_ip, &h.common, 1400);
	result = homa_gro_receive(&self->sk, &self->empty_list, skb);
	EXPECT_EQ(0, -PTR_ERR(result));
	EXPECT_EQ(0, homa_metrics_per_cpu()->gro_data_bypasses);

	/* Second attempt: HOMA_GRO_SHORT_BYPASS enabled but message longer
	 * than one packet.
	 */
	self->homa.gro_policy |= HOMA_GRO_SHORT_BYPASS;
	cur_offload_core->last_gro = 400;
	skb2 = unit_gro_skb(&self->src_ip, &self->dst_ip, &h.common, 1400);
	result = homa_gro_receive(&self->sk, &self->empty_list, skb2);
	EXPECT_EQ(0, -PTR_ERR(result));
	EXPECT_EQ(0, homa_metrics_per_cpu()->gro_data_bypasses);

	/* Third attempt: bypass should happen. */
	h.msg_length = htonl(1400);
	h.incoming = htonl(1400);
	cur_offload_core->last_gro = 400;
	skb3 = unit_gro_skb(&self->src_ip, &self->dst_ip, &h.common, 1400);
	result = homa_gro_receive(&self->sk, &self->empty_list, skb3);
	EXPECT_EQ(EINPROGRESS, -PTR_ERR(result));
	EXPECT_EQ(1, homa_metrics_per_cpu()->gro_data_bypasses);

	/* Fourth attempt: no bypass because core busy. */
	cur_offload_core->last_gro = 600;
	skb4 = unit_gro_skb(&self->src_ip, &self->dst_ip, &h.common, 1400);
	result = homa_gro_receive(&self->sk, &self->empty_list, skb3);
	EXPECT_EQ(0, -PTR_ERR(result));
	EXPECT_EQ(1, homa_metrics_per_cpu()->gro_data_bypasses);

	kfree_skb(skb);
	kfree_skb(skb2);
	kfree_skb(skb4);
}
TEST_F(homa_offload, homa_gro_receive__fast_grant_optimization)
{
	struct in6_addr client_ip = unit_get_in_addr("196.168.0.1");
	struct in6_addr server_ip = unit_get_in_addr("1.2.3.4");
	struct sk_buff *skb, *skb2, *skb3;
	struct sk_buff *result;
	struct homa_grant_hdr h;
	int client_port = 40000;
	u64 client_id = 1234;
	u64 server_id = 1235;
	struct homa_rpc *srpc;

	srpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING,
			&client_ip, &server_ip, client_port, server_id, 100,
			20000);
	ASSERT_NE(NULL, srpc);
	homa_rpc_lock(srpc);
	homa_xmit_data(srpc);
	homa_rpc_unlock(srpc);
	unit_log_clear();

	h.common.sport = htons(srpc->dport);
	h.common.dport = htons(self->hsk.port);
	h.common.sender_id = cpu_to_be64(client_id);
	h.common.type = GRANT;
	h.offset = htonl(12000);
	h.priority = 3;

	/* First attempt: HOMA_GRO_FAST_GRANTS not enabled. */
	self->homa.gro_policy = 0;
	skb = unit_gro_skb(&client_ip, &server_ip, &h.common, 0);
	result = homa_gro_receive(&self->sk, &self->empty_list, skb);
	EXPECT_EQ(0, -PTR_ERR(result));
	EXPECT_EQ(0, homa_metrics_per_cpu()->gro_grant_bypasses);
	EXPECT_STREQ("homa_gro_receive", unit_log_get());

	/* Second attempt: HOMA_FAST_GRANTS is enabled. */
	self->homa.gro_policy = HOMA_GRO_FAST_GRANTS;
	cur_offload_core->last_gro = 400;
	skb2 = unit_gro_skb(&client_ip, &server_ip, &h.common, 0);
	result = homa_gro_receive(&self->sk, &self->empty_list, skb2);
	EXPECT_EQ(EINPROGRESS, -PTR_ERR(result));
	EXPECT_EQ(1, homa_metrics_per_cpu()->gro_grant_bypasses);
	EXPECT_SUBSTR("xmit DATA 1400@11200", unit_log_get());

	/* Third attempt: core is too busy for fast grants. */
	cur_offload_core->last_gro = 600;
	skb3 = unit_gro_skb(&client_ip, &server_ip, &h.common, 0);
	result = homa_gro_receive(&self->sk, &self->empty_list, skb3);
	EXPECT_EQ(0, -PTR_ERR(result));
	EXPECT_EQ(1, homa_metrics_per_cpu()->gro_grant_bypasses);
	kfree_skb(skb);
	kfree_skb(skb3);
}
TEST_F(homa_offload, homa_gro_receive__no_held_skbs)
{
	struct sk_buff *skb;
	int same_flow;

	self->header.offset = htonl(6000);
	skb = unit_gro_skb(&self->src_ip, &self->dst_ip, &self->header.common,
			   1400);
	NAPI_GRO_CB(skb)->same_flow = 0;
	EXPECT_EQ(NULL, homa_gro_receive(&self->sk, &self->empty_list, skb));
	same_flow = NAPI_GRO_CB(skb)->same_flow;
	EXPECT_EQ(0, same_flow);
	kfree_skb(skb);
}
TEST_F(homa_offload, homa_gro_receive__add_to_frag_list)
{
	struct sk_buff *skb;
	int same_flow;

	self->header.offset = htonl(6000);
	skb = unit_gro_skb(&self->src_ip, &self->dst_ip, &self->header.common,
			   1400);
	NAPI_GRO_CB(skb)->same_flow = 0;
	EXPECT_EQ(NULL, homa_gro_receive(&self->sk, &self->gro_list, skb));
	same_flow = NAPI_GRO_CB(skb)->same_flow;
	EXPECT_EQ(1, same_flow);

	self->header.offset = htonl(7400);
	skb = unit_gro_skb(&self->src_ip, &self->dst_ip, &self->header.common,
			   1400);
	NAPI_GRO_CB(skb)->same_flow = 0;
	EXPECT_EQ(NULL, homa_gro_receive(&self->sk, &self->gro_list, skb));
	same_flow = NAPI_GRO_CB(skb)->same_flow;
	EXPECT_EQ(1, same_flow);
	unit_log_clear();
	unit_log_frag_list(self->skb, 0);
	EXPECT_STREQ("DATA 1400@6000; DATA 1400@7400", unit_log_get());
}
TEST_F(homa_offload, homa_gro_receive__set_softirq_cpu)
{
	struct sk_buff *skb;

	mock_set_core(5);

	/* First call: HOMA_GRO_SAME_CORE not set. */
	skb = unit_gro_skb(&self->src_ip, &self->dst_ip, &self->header.common,
			   1400);
	NAPI_GRO_CB(skb)->same_flow = 0;
	skb->hash = 0;
	self->homa.gro_policy &= ~HOMA_GRO_SAME_CORE;
	EXPECT_EQ(NULL, homa_gro_receive(&self->sk, &self->empty_list, skb));
	EXPECT_EQ(0, skb->hash);

	/* Second call: HOMA_GRO_SAME_CORE set. */
	self->homa.gro_policy |= HOMA_GRO_SAME_CORE;
	EXPECT_EQ(NULL, homa_gro_receive(&self->sk, &self->empty_list, skb));
	EXPECT_EQ(rps_cpu_mask + 6, skb->hash);
	kfree_skb(skb);
}

TEST_F(homa_offload, homa_gro_gen2__check_last_gro)
{
	self->homa.gro_policy = HOMA_GRO_GEN2;
	mock_clock = 1000;
	self->homa.busy_cycles = 100;
	mock_set_core(7);
	mock_softirq_pending_mask |= 1 << 6;
	per_cpu(homa_offload_core, 7).last_gro = 901;
	per_cpu(homa_offload_core, 0).last_gro = 950;
	per_cpu(homa_offload_core, 1).last_gro = 0;

	homa_gro_complete(&self->sk, self->skb, 0);
	EXPECT_EQ(1, self->skb->hash - 32);
}
TEST_F(homa_offload, homa_gro_gen2__check_softirq_pending)
{
	self->homa.gro_policy = HOMA_GRO_GEN2;
	mock_clock = 1000;
	self->homa.busy_cycles = 100;
	mock_set_core(1);
	mock_softirq_pending_mask = 0xb;
	homa_gro_complete(&self->sk, self->skb, 0);
	EXPECT_EQ(2, self->skb->hash - 32);
}
TEST_F(homa_offload, homa_gro_gen2__all_cores_busy)
{
	self->homa.gro_policy = HOMA_GRO_GEN2;
	mock_clock = 1000;
	self->homa.busy_cycles = 100;
	mock_set_core(5);
	mock_softirq_pending_mask = 0xc3;
	per_cpu(homa_offload_core, 5).softirq_offset = 2;

	homa_gro_complete(&self->sk, self->skb, 0);
	EXPECT_EQ(0, self->skb->hash - 32);
	EXPECT_EQ(3, per_cpu(homa_offload_core, 5).softirq_offset);
	homa_gro_complete(&self->sk, self->skb, 0);
	EXPECT_EQ(1, self->skb->hash - 32);
	EXPECT_EQ(4, per_cpu(homa_offload_core, 5).softirq_offset);
	homa_gro_complete(&self->sk, self->skb, 0);
	EXPECT_EQ(6, self->skb->hash - 32);
	EXPECT_EQ(1, per_cpu(homa_offload_core, 5).softirq_offset);
	homa_gro_complete(&self->sk, self->skb, 0);
	EXPECT_EQ(7, self->skb->hash - 32);
	EXPECT_EQ(2, per_cpu(homa_offload_core, 5).softirq_offset);
}

TEST_F(homa_offload, homa_gro_gen3__basics)
{
	struct homa_offload_core *offload_core = cur_offload_core;
	struct homa_offload_core *offload3 = &per_cpu(homa_offload_core, 3);
	struct homa_offload_core *offload5 = &per_cpu(homa_offload_core, 5);
	struct homa_offload_core *offload7 = &per_cpu(homa_offload_core, 7);

	self->homa.gro_policy = HOMA_GRO_GEN3;
	offload_core->gen3_softirq_cores[0] = 3;
	offload_core->gen3_softirq_cores[1] = 7;
	offload_core->gen3_softirq_cores[2] = 5;
	offload3->last_app_active = 4100;
	offload7->last_app_active = 3900;
	offload5->last_app_active = 2000;
	mock_clock = 5000;
	self->homa.busy_cycles = 1000;

	homa_gro_complete(&self->sk, self->skb, 0);
	EXPECT_EQ(7, self->skb->hash - 32);
	EXPECT_EQ(0, offload3->last_active);
	EXPECT_EQ(5000, offload7->last_active);
}
TEST_F(homa_offload, homa_gro_gen3__stop_on_negative_core_id)
{
	struct homa_offload_core *offload_core = cur_offload_core;

	self->homa.gro_policy = HOMA_GRO_GEN3;
	offload_core->gen3_softirq_cores[0] = 3;
	offload_core->gen3_softirq_cores[1] = -1;
	offload_core->gen3_softirq_cores[2] = 5;
	per_cpu(homa_offload_core, 3).last_app_active = 4100;
	per_cpu(homa_offload_core, 5).last_app_active = 2000;
	mock_clock = 5000;
	self->homa.busy_cycles = 1000;

	homa_gro_complete(&self->sk, self->skb, 0);
	EXPECT_EQ(3, self->skb->hash - 32);
	EXPECT_EQ(5000, per_cpu(homa_offload_core, 3).last_active);
}
TEST_F(homa_offload, homa_gro_gen3__all_cores_busy_so_pick_first)
{
	struct homa_offload_core *offload_core = cur_offload_core;

	self->homa.gro_policy = HOMA_GRO_GEN3;
	offload_core->gen3_softirq_cores[0] = 3;
	offload_core->gen3_softirq_cores[1] = 7;
	offload_core->gen3_softirq_cores[2] = 5;
	per_cpu(homa_offload_core, 3).last_app_active = 4100;
	per_cpu(homa_offload_core, 7).last_app_active = 4001;
	per_cpu(homa_offload_core, 5).last_app_active = 4500;
	mock_clock = 5000;
	self->homa.busy_cycles = 1000;

	homa_gro_complete(&self->sk, self->skb, 0);
	EXPECT_EQ(3, self->skb->hash - 32);
	EXPECT_EQ(5000, per_cpu(homa_offload_core, 3).last_active);
}


TEST_F(homa_offload, homa_gro_complete__clear_gso_size)
{
	skb_shinfo(self->skb)->gso_size = 1441;
	EXPECT_EQ(0, homa_gro_complete(&self->sk, self->skb, 0));
	EXPECT_EQ(0, skb_shinfo(self->skb)->gso_size);
}
TEST_F(homa_offload, homa_gro_complete__GRO_IDLE)
{
	self->homa.gro_policy = HOMA_GRO_IDLE;
	per_cpu(homa_offload_core, 6).last_active = 30;
	per_cpu(homa_offload_core, 7).last_active = 25;
	per_cpu(homa_offload_core, 0).last_active = 20;
	per_cpu(homa_offload_core, 1).last_active = 15;
	per_cpu(homa_offload_core, 2).last_active = 10;

	mock_set_core(5);
	homa_gro_complete(&self->sk, self->skb, 0);
	EXPECT_EQ(1, self->skb->hash - 32);

	per_cpu(homa_offload_core, 6).last_active = 5;
	mock_set_core(5);
	homa_gro_complete(&self->sk, self->skb, 0);
	EXPECT_EQ(6, self->skb->hash - 32);

	mock_set_core(6);
	homa_gro_complete(&self->sk, self->skb, 0);
	EXPECT_EQ(2, self->skb->hash - 32);
}
