// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

#include "homa_impl.h"
#include "homa_grant.h"
#include "homa_peer.h"
#include "homa_pool.h"
#include "homa_rpc.h"
#define KSELFTEST_NOT_MAIN 1
#include "kselftest_harness.h"
#include "ccutils.h"
#include "mock.h"
#include "utils.h"

FIXTURE(homa_timer) {
	struct in6_addr client_ip[1];
	int client_port;
	struct in6_addr server_ip[1];
	int server_port;
	u64 client_id;
	u64 server_id;
	union sockaddr_in_union server_addr;
	struct homa homa;
	struct homa_net *hnet;
	struct homa_sock hsk;
};
FIXTURE_SETUP(homa_timer)
{
	self->client_ip[0] = unit_get_in_addr("196.168.0.1");
	self->client_port = 40000;
	self->server_ip[0] = unit_get_in_addr("1.2.3.4");
	self->server_port = 99;
	self->client_id = 1234;
	self->server_id = 1235;
	self->server_addr.in6.sin6_family = AF_INET;
	self->server_addr.in6.sin6_addr = *self->server_ip;
	self->server_addr.in6.sin6_port =  htons(self->server_port);
	homa_init(&self->homa);
	self->hnet = mock_hnet(0, &self->homa);
	self->homa.resend_ticks = 2;
	self->homa.timer_ticks = 100;
#ifndef __STRIP__ /* See strip.py */
	self->homa.unsched_bytes = 10000;
	self->homa.grant->window = 10000;
#endif /* See strip.py */
	mock_sock_init(&self->hsk, self->hnet, 0);
	unit_log_clear();
}
FIXTURE_TEARDOWN(homa_timer)
{
	mock_hnets_destroy();
	homa_destroy(&self->homa);
	unit_teardown();
}

TEST_F(homa_timer, homa_timer_check_ack)
{
	struct homa_rpc *srpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 100, 100);

	ASSERT_NE(NULL, srpc);
	self->homa.request_ack_ticks = 2;

	/* First call: set done_timer_ticks. */
	homa_rpc_lock(srpc);
	unit_log_clear();
	homa_timer_check_ack(srpc);
	EXPECT_EQ(100, srpc->done_timer_ticks);
	EXPECT_STREQ("", unit_log_get());

	/* Second call: haven't hit request_ack_ticks yet. */
	unit_log_clear();
	self->homa.timer_ticks++;
	homa_timer_check_ack(srpc);
	EXPECT_EQ(100, srpc->done_timer_ticks);
	EXPECT_STREQ("", unit_log_get());

	/* Third call: request ack. */
	unit_log_clear();
	self->homa.timer_ticks++;
	homa_timer_check_ack(srpc);
	homa_rpc_unlock(srpc);
	EXPECT_EQ(100, srpc->done_timer_ticks);
	EXPECT_STREQ("xmit NEED_ACK", unit_log_get());
}

#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_timer, homa_timer_check_rpc__all_granted_bytes_received)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_RCVD_ONE_PKT, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 100, 5000);

	ASSERT_NE(NULL, crpc);
	unit_log_clear();
	crpc->msgin.granted = 1400;
	crpc->silent_ticks = 10;
	homa_rpc_lock(crpc);
	homa_timer_check_rpc(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_EQ(0, crpc->silent_ticks);
	EXPECT_STREQ("xmit BUSY", unit_log_get());
}
#endif /* See strip.py */
TEST_F(homa_timer, homa_timer_check_rpc__no_buffer_space)
{
	struct homa_rpc *crpc;

	crpc = unit_client_rpc(&self->hsk, UNIT_RCVD_ONE_PKT, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 100, 5000);
	ASSERT_NE(NULL, crpc);
	unit_log_clear();
	homa_pool_free_bufs(crpc->hsk->buffer_pool, crpc->msgin.num_bpages,
			    crpc->msgin.bpage_offsets);
	crpc->msgin.num_bpages = 0;
	crpc->silent_ticks = 10;
	homa_rpc_lock(crpc);
	homa_timer_check_rpc(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_EQ(0, crpc->silent_ticks);
	EXPECT_STREQ("xmit BUSY", unit_log_get());
}
TEST_F(homa_timer, homa_timer_check_rpc__granted_bytes_not_sent)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 5000, 200);

	ASSERT_NE(NULL, crpc);
	crpc->msgout.next_xmit_offset = 0;
	unit_log_clear();
	crpc->silent_ticks = 10;
	homa_rpc_lock(crpc);
	homa_timer_check_rpc(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_EQ(0, crpc->silent_ticks);
	EXPECT_STREQ("", unit_log_get());
}
#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_timer, homa_timer_check_rpc__server_waiting_for_grants)
{
	struct homa_rpc *srpc;

	srpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->client_port,
			       self->server_id, 100, 10000);
	ASSERT_NE(NULL, srpc);
	srpc->msgout.next_xmit_offset = 5000;
	srpc->msgout.granted = 5000;
	unit_log_clear();
	homa_rpc_lock(srpc);

	/* First call: not timed out yet. */
	srpc->silent_ticks = self->homa.timeout_ticks - 1;
	homa_timer_check_rpc(srpc);
	EXPECT_EQ(self->homa.timeout_ticks - 1, srpc->silent_ticks);
	EXPECT_EQ(RPC_OUTGOING, srpc->state);
	EXPECT_STREQ("", unit_log_get());
	EXPECT_EQ(0, homa_metrics_per_cpu()->rpc_timeouts);

	/* Second call: timeout. */
	srpc->silent_ticks = self->homa.timeout_ticks;
	homa_timer_check_rpc(srpc);
	EXPECT_EQ(RPC_DEAD, srpc->state);
	EXPECT_STREQ("homa_rpc_end invoked", unit_log_get());
	EXPECT_EQ(1, homa_metrics_per_cpu()->rpc_timeouts);

	homa_rpc_unlock(srpc);
}
#endif /* See strip.py */
TEST_F(homa_timer, homa_timer_check_rpc__dont_check_acks_if_server_response_not_transmitted)
{
	struct homa_rpc *srpc;

	srpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->client_port,
			       self->server_id, 100, 10000);
	ASSERT_NE(NULL, srpc);
	srpc->msgout.next_xmit_offset = 5000;
	IF_NO_STRIP(srpc->msgout.granted = 6000);
	unit_log_clear();
	homa_rpc_lock(srpc);

	/* First call: granted < transmitted < length. */
	srpc->silent_ticks = self->homa.timeout_ticks;
	homa_timer_check_rpc(srpc);
	EXPECT_EQ(0, srpc->silent_ticks);
	EXPECT_EQ(RPC_OUTGOING, srpc->state);
	EXPECT_STREQ("", unit_log_get());

	/* Second call: transmitted == length. */
	srpc->msgout.next_xmit_offset = 10000;
	srpc->silent_ticks = self->homa.timeout_ticks;
	homa_timer_check_rpc(srpc);
	EXPECT_NE(0, srpc->silent_ticks);
	EXPECT_EQ(RPC_DEAD, srpc->state);
	EXPECT_STREQ("homa_rpc_end invoked", unit_log_get());

	homa_rpc_unlock(srpc);
}
TEST_F(homa_timer, homa_timer_check_rpc__send_NEED_ACK)
{
	struct homa_rpc *srpc;

	srpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->client_port,
			       self->server_id, 100, 10000);
	ASSERT_NE(NULL, srpc);
	EXPECT_EQ(0, srpc->silent_ticks);
	unit_log_clear();
	homa_rpc_lock(srpc);

	srpc->done_timer_ticks = self->homa.timer_ticks -
				 self->homa.request_ack_ticks;
	srpc->msgout.next_xmit_offset = srpc->msgout.length;
	homa_timer_check_rpc(srpc);
	EXPECT_EQ(RPC_OUTGOING, srpc->state);
	EXPECT_STREQ("xmit NEED_ACK", unit_log_get());

	homa_rpc_unlock(srpc);
}
TEST_F(homa_timer, homa_timer_check_rpc__server_processing_request)
{
	struct homa_rpc *srpc = unit_server_rpc(&self->hsk, UNIT_IN_SERVICE,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 100, 100);

	ASSERT_NE(NULL, srpc);
	unit_log_clear();
	srpc->silent_ticks = self->homa.timeout_ticks;
	homa_rpc_lock(srpc);
	homa_timer_check_rpc(srpc);
	homa_rpc_unlock(srpc);
	EXPECT_EQ(0, srpc->silent_ticks);
	EXPECT_STREQ("", unit_log_get());
}
TEST_F(homa_timer, homa_timer_check_rpc__request_retransmission)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_RCVD_ONE_PKT, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 200, 10000);

	ASSERT_NE(NULL, crpc);
	self->homa.resend_ticks = 3;
	self->homa.resend_interval = 2;
#ifndef __STRIP__ /* See strip.py */
	crpc->msgin.granted = 5000;
	crpc->msgout.granted = 0;
#endif /* See strip.py */

	/* First call: resend_ticks-1. */
	crpc->silent_ticks = 2;
	unit_log_clear();
	homa_timer_check_rpc(crpc);
	EXPECT_STREQ("", unit_log_get());

	/* Second call: resend_ticks. */
	crpc->silent_ticks = 3;
	unit_log_clear();
	homa_rpc_lock(crpc);
	homa_timer_check_rpc(crpc);
#ifndef __STRIP__ /* See strip.py */
	EXPECT_STREQ("xmit RESEND 1400, 3600 @7", unit_log_get());
#else /* See strip.py */
	EXPECT_STREQ("xmit RESEND 1400, 8600", unit_log_get());
#endif /* See strip.py */

	/* Third call: not yet time for next resend. */
	crpc->silent_ticks = 4;
	unit_log_clear();
	homa_timer_check_rpc(crpc);
	EXPECT_STREQ("", unit_log_get());

	/* Fourth call: time for second resend. */
	crpc->silent_ticks = 5;
	unit_log_clear();
	homa_timer_check_rpc(crpc);
	homa_rpc_unlock(crpc);
#ifndef __STRIP__ /* See strip.py */
	EXPECT_STREQ("xmit RESEND 1400, 3600 @7", unit_log_get());
#else /* See strip.py */
	EXPECT_STREQ("xmit RESEND 1400, 8600", unit_log_get());
#endif /* See strip.py */
}
TEST_F(homa_timer, homa_timer_check_rpc__withholding_busy_only_every_resend_interval)
{
	struct homa_rpc *crpc;

	crpc = unit_client_rpc(&self->hsk, UNIT_RCVD_ONE_PKT, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 100, 5000);
	ASSERT_NE(NULL, crpc);
	homa_pool_free_bufs(crpc->hsk->buffer_pool, crpc->msgin.num_bpages,
			    crpc->msgin.bpage_offsets);
	crpc->msgin.num_bpages = 0;
	self->homa.resend_interval = 3;
	unit_log_clear();
	homa_rpc_lock(crpc);

	self->homa.timer_ticks = 100;
	homa_timer_check_rpc(crpc);
	EXPECT_STREQ("", unit_log_get());

	self->homa.timer_ticks = 102;
	homa_timer_check_rpc(crpc);
	EXPECT_STREQ("xmit BUSY", unit_log_get());

	homa_rpc_unlock(crpc);
}
TEST_F(homa_timer, homa_timer_check_rpc__withholding_no_busy_from_server)
{
	struct homa_rpc *srpc;

	srpc = unit_server_rpc(&self->hsk, UNIT_RCVD_ONE_PKT, self->client_ip,
			       self->server_ip, self->client_port,
			       self->server_id, 5000, 100);
	ASSERT_NE(NULL, srpc);
	homa_pool_free_bufs(srpc->hsk->buffer_pool, srpc->msgin.num_bpages,
			    srpc->msgin.bpage_offsets);
	srpc->msgin.num_bpages = 0;
	unit_log_clear();
	homa_rpc_lock(srpc);
	homa_timer_check_rpc(srpc);
	homa_rpc_unlock(srpc);
	EXPECT_STREQ("", unit_log_get());
}
TEST_F(homa_timer, homa_timer_check_rpc__withholding_no_busy_if_message_complete)
{
	struct homa_rpc *crpc;

	crpc = unit_client_rpc(&self->hsk, UNIT_RCVD_ONE_PKT, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 100, 5000);
	ASSERT_NE(NULL, crpc);
	homa_pool_free_bufs(crpc->hsk->buffer_pool, crpc->msgin.num_bpages,
			    crpc->msgin.bpage_offsets);
	crpc->msgin.num_bpages = 0;
	crpc->msgin.bytes_remaining = 0;
	unit_log_clear();
	homa_rpc_lock(crpc);
	homa_timer_check_rpc(crpc);
	homa_rpc_unlock(crpc);
	EXPECT_STREQ("", unit_log_get());
}
TEST_F(homa_timer, homa_timer_check_rpc__timeout)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_RCVD_ONE_PKT, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 200, 10000);

	ASSERT_NE(NULL, crpc);
	unit_log_clear();
	crpc->silent_ticks = self->homa.timeout_ticks-1;
	homa_rpc_lock(crpc);
	homa_timer_check_rpc(crpc);
#ifndef __STRIP__ /* See strip.py */
	EXPECT_EQ(0, homa_metrics_per_cpu()->rpc_timeouts);
#endif /* See strip.py */
	EXPECT_EQ(0, crpc->error);
	crpc->silent_ticks = self->homa.timeout_ticks;
	homa_timer_check_rpc(crpc);
	homa_rpc_unlock(crpc);
#ifndef __STRIP__ /* See strip.py */
	EXPECT_EQ(1, homa_metrics_per_cpu()->rpc_timeouts);
#endif /* See strip.py */
	EXPECT_EQ(ETIMEDOUT, -crpc->error);
}

TEST_F(homa_timer, homa_timer__basics)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_RCVD_ONE_PKT, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 200, 5000);

	ASSERT_NE(NULL, crpc);
	self->homa.timeout_ticks = 5;
	self->homa.resend_ticks = 3;
	self->homa.resend_interval = 2;
	unit_log_clear();
	crpc->silent_ticks = 1;
	homa_timer(&self->homa);
	EXPECT_EQ(2, crpc->silent_ticks);
	EXPECT_STREQ("", unit_log_get());

	/* Send RESEND. */
	unit_log_clear();
	homa_timer(&self->homa);
	EXPECT_EQ(3, crpc->silent_ticks);
#ifndef __STRIP__ /* See strip.py */
	EXPECT_STREQ("xmit RESEND 1400, 3600 @7", unit_log_get());
#else /* See strip.py */
	EXPECT_STREQ("xmit RESEND 1400, 3600", unit_log_get());
#endif /* See strip.py */

	/* Don't send another RESEND (resend_interval not reached). */
	unit_log_clear();
	homa_timer(&self->homa);
	EXPECT_EQ(4, crpc->silent_ticks);
	EXPECT_STREQ("", unit_log_get());

	/* Timeout the peer. */
	unit_log_clear();
	homa_timer(&self->homa);
#ifndef __STRIP__ /* See strip.py */
	EXPECT_EQ(1, homa_metrics_per_cpu()->rpc_timeouts);
#endif /* See strip.py */
	EXPECT_EQ(ETIMEDOUT, -crpc->error);
}
TEST_F(homa_timer, homa_timer__multiple_hnets)
{
	struct homa_rpc *crpc1, *crpc2;
	struct homa_net *hnet2;
	struct homa_sock hsk2;

	hnet2 = mock_hnet(1, &self->homa);
	mock_sock_init(&hsk2, hnet2, 0);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_RCVD_ONE_PKT,
				self->client_ip, self->server_ip,
				self->server_port, self->client_id, 200, 5000);
	crpc2 = unit_client_rpc(&hsk2, UNIT_RCVD_ONE_PKT,
				self->client_ip, self->server_ip,
				self->server_port, self->client_id + 2, 200,
				5000);
	ASSERT_NE(NULL, crpc1);
	ASSERT_NE(NULL, crpc2);
	unit_log_clear();
	homa_timer(&self->homa);
	EXPECT_EQ(1, crpc1->silent_ticks);
	EXPECT_EQ(1, crpc2->silent_ticks);
	unit_sock_destroy(&hsk2);
}
TEST_F(homa_timer, homa_timer__maybe_get_net_fails)
{
	struct homa_rpc *crpc1, *crpc2;
	struct homa_net *hnet2;
	struct homa_sock hsk2;

	hnet2 = mock_hnet(1, &self->homa);
	mock_sock_init(&hsk2, hnet2, 0);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_RCVD_ONE_PKT,
				self->client_ip, self->server_ip,
				self->server_port, self->client_id, 200, 5000);
	crpc2 = unit_client_rpc(&hsk2, UNIT_RCVD_ONE_PKT,
				self->client_ip, self->server_ip,
				self->server_port, self->client_id + 2, 200,
				5000);
	ASSERT_NE(NULL, crpc1);
	ASSERT_NE(NULL, crpc2);
	unit_log_clear();
	mock_maybe_get_net_errors = 1;
	homa_timer(&self->homa);
	EXPECT_EQ(0, crpc1->silent_ticks);
	EXPECT_EQ(1, crpc2->silent_ticks);
	unit_sock_destroy(&hsk2);
}
TEST_F(homa_timer, homa_timer__skip_hnet_with_no_sockets)
{
	mock_hnet(1, &self->homa);
	unit_log_clear();
	mock_log_net_refs = 1;
	homa_timer(&self->homa);
	EXPECT_STREQ("maybe_get_net, rcu depth 1; put_net, rcu depth 1",
		     unit_log_get());
}
TEST_F(homa_timer, homa_timer__rcu_lock_held_for_put_net)
{
	struct homa_sock hsk2;

	mock_sock_init(&hsk2, mock_hnet(1, &self->homa), 0);
	unit_log_clear();
	mock_log_net_refs = 1;
	homa_timer(&self->homa);
	EXPECT_STREQ("maybe_get_net, rcu depth 1; put_net, rcu depth 1; "
		     "maybe_get_net, rcu depth 1; put_net, rcu depth 1",
		     unit_log_get());
	unit_sock_destroy(&hsk2);
}
TEST_F(homa_timer, homa_timer__reap_dead_rpcs)
{
	struct homa_rpc *dead;

	mock_no_high_order_pages = true;
	dead = unit_client_rpc(&self->hsk, UNIT_RCVD_MSG, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 60000, 1000);

	ASSERT_NE(NULL, dead);
	homa_rpc_end(dead);
	EXPECT_EQ(16, self->hsk.dead_frags);

	// First call to homa_timer: not enough dead skbs.
	self->homa.dead_frags_limit = 16;
	homa_timer(&self->homa);
	EXPECT_EQ(16, self->hsk.dead_frags);

	// Second call to homa_timer: must reap.
	self->homa.dead_frags_limit = 15;
	homa_timer(&self->homa);
	EXPECT_EQ(0, self->hsk.dead_frags);
}
TEST_F(homa_timer, homa_timer__rpc_in_service)
{
	struct homa_rpc *srpc = unit_server_rpc(&self->hsk, UNIT_IN_SERVICE,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 5000, 5000);

	ASSERT_NE(NULL, srpc);
	unit_log_clear();
	homa_timer(&self->homa);
	EXPECT_EQ(0, srpc->silent_ticks);
	EXPECT_STREQ("", unit_log_get());
}
