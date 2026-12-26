// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

#include "homa_impl.h"
#include "homa_qdisc.h"
#include "homa_rpc.h"
#include "homa_udp_tunnel.h"
#define KSELFTEST_NOT_MAIN 1
#include "kselftest_harness.h"
#include "ccutils.h"
#include "mock.h"
#include "utils.h"

#include <net/pkt_sched.h>

/**
 * new_test_skb() - Create a new skb for use in testing qdisc stuff.
 * The skb will have a homa_data_hdr followed by a small amount of data.
 * @rpc:        RPC that the packet belongs to.
 * @saddr:      Source address for packet.
 * @daddr:      Destination address for packet.
 * @offset:     Offset of packet data within output message.
 * @length:     Number of bytes of message data in packet; also used as
 *              qdisc_skb_cb(skb)->pkt_len.
 */
static struct sk_buff *new_test_skb(struct homa_rpc *rpc,
				    struct in6_addr *saddr,
				    struct in6_addr *daddr, int offset,
				    int length)
{
	struct homa_data_hdr data;
	struct udphdr udp;
	struct sk_buff *skb;

	data.common = (struct homa_common_hdr){
		.sport = htons(rpc->hsk->port),
		.dport = htons(rpc->dport),
		.type = DATA,
		.sender_id = cpu_to_be64(rpc->id)
	};
	data.offset = htonl(offset);
	data.msg_length = htonl(rpc->msgout.length);
	udp = (struct udphdr){.source = htons(HOMA_UDP_PORT),
			      .dest = htons(HOMA_UDP_PORT),
			      .len = htons(sizeof(udp) + sizeof(data) + length)};
	skb = mock_raw_skb(saddr, daddr, IPPROTO_UDP,
			   sizeof(udp) + sizeof(data) + length);
	memcpy(skb_put(skb, sizeof(udp)), &udp, sizeof(udp));
	memcpy(skb_put(skb, sizeof(data)), &data, sizeof(data));
	if (length != 0)
		unit_fill_data(skb_put(skb, length), length, 0);
	qdisc_skb_cb(skb)->pkt_len = length + 100;
	return skb;
}

/**
 * init_qdisc() - Make a homa_qdisc out of a Qdisc.
 * @qdisc:    Qdisc to initialize for use as a homa_qdisc.
 * Return:    The homa_qdisc private data.
 */
struct homa_qdisc *init_qdisc(struct Qdisc *qdisc)
{
	EXPECT_EQ(0, homa_qdisc_init(qdisc, NULL, NULL));
	return qdisc_priv(qdisc);
}

void log_tcp_deferred(struct homa_qdisc *q)
{
	struct sk_buff *skb;

	skb_queue_walk(&q->deferred_tcp, skb) {
		unit_log_printf(" ", "%d", ntohl(tcp_hdr(skb)->seq));
	}
}

static struct homa_qdisc_dev *exit_hook_qdev;
static int exit_hook_count;
static void exit_hook(char *id) {
	if (strcmp(id, "prepare_to_wait") != 0)
		return;
	if (exit_hook_count > 0) {
		exit_hook_count--;
		if (exit_hook_count == 0)
			mock_exit_thread = true;
	}
}

static struct homa_qdisc_dev *defer_hook_qdev;
static struct sk_buff *defer_hook_skb;
static void defer_hook(char *id)
{
	if (strcmp(id, "prepare_to_wait") == 0 && defer_hook_qdev) {
		homa_qdisc_defer_homa(defer_hook_qdev, defer_hook_skb);
		defer_hook_qdev = NULL;
	}
}

static struct homa_rpc *flush_hook_rpc;
static int flush_hook_skbs_at_unlock;
static int flush_hook_queued_at_unlock;
static void flush_unlock_hook(char *id)
{
	if (strcmp(id, "unlock") != 0 || !flush_hook_rpc ||
	    !mock_is_locked(&flush_hook_rpc->qrpc.qdev->defer_lock))
		return;
	flush_hook_skbs_at_unlock = mock_skb_count();
	flush_hook_queued_at_unlock = skb_queue_len(&flush_hook_rpc->qrpc.packets);
}

static int create_hook_count;
static struct net_device *hook_dev;
static void qdev_create_hook(char *id)
{
	if (strcmp(id, "mutex_lock") != 0)
		return;
	if (create_hook_count <= 0)
		return;
	create_hook_count--;
	if (create_hook_count == 0)
		homa_qdisc_qdev_get(hook_dev);
}

FIXTURE(homa_qdisc) {
	struct homa homa;
	struct homa_net *hnet;
	struct in6_addr addr;
	struct in6_addr addr2;
	struct net_device *dev;
#define NUM_TXQS 5
	struct netdev_queue txqs[2 * NUM_TXQS];
	struct Qdisc *qdiscs[NUM_TXQS];
	struct ethtool_ops ethtool_ops;
	struct in6_addr client_ip;
	struct in6_addr server_ip;
	int client_port;
	int server_port;
	u64 client_id;
	u64 server_id;
	struct homa_sock hsk;
	struct homa_data_hdr data;
};
FIXTURE_SETUP(homa_qdisc)
{
	int i;

	homa_qdisc_register();
	homa_init(&self->homa);
	self->hnet = mock_hnet(0, &self->homa);
	self->addr = unit_get_in_addr("1.2.3.4");
	self->addr2 = unit_get_in_addr("1.2.3.5");
	self->dev = mock_dev(0, &self->homa);
	self->dev->_tx = self->txqs;
	self->dev->num_tx_queues = NUM_TXQS * 2;
	self->dev->real_num_tx_queues = NUM_TXQS;
	self->dev->nd_net.net = mock_net_for_hnet(self->hnet);
	self->dev->ethtool_ops = &self->ethtool_ops;
	memset(&self->ethtool_ops, 0, sizeof(self->ethtool_ops));
	self->ethtool_ops.get_link_ksettings = mock_get_link_ksettings;

	memset(&self->txqs, 0, sizeof(self->txqs));
	memset(&self->qdiscs, 0, sizeof(self->qdiscs));
	for (i = 0; i < NUM_TXQS; i++) {
		self->txqs[i].state = 0;
		self->txqs[i].dev = self->dev;
		self->qdiscs[i] = mock_alloc_qdisc(&self->txqs[i]);
		self->txqs[i].qdisc = self->qdiscs[i];
	}
	mock_net_queue.dev = self->dev;

	self->client_ip = unit_get_in_addr("196.168.0.1");
	self->server_ip = unit_get_in_addr("1.2.3.4");
	self->client_port = 40000;
	self->server_port = 99;
	self->client_id = 1234;
	self->server_id = 1235;
	mock_sock_init(&self->hsk, self->hnet, self->client_port);

	self->data.common = (struct homa_common_hdr){
		.sport = htons(1000),
		.dport = htons(2000),
		.type = DATA,
		.sender_id = cpu_to_be64(100)
	};
	self->data.msg_length = htonl(10000);

	mock_clock = 10000;
	unit_log_clear();
}
FIXTURE_TEARDOWN(homa_qdisc)
{
	int i;

	for (i = 0; i < NUM_TXQS; i++) {
		struct homa_qdisc *q = qdisc_priv(self->qdiscs[i]);
		if (q->qdev)
			homa_qdisc_destroy(self->qdiscs[i]);
		kfree(self->qdiscs[i]);
	}
	homa_net_destroy(self->hnet);
	homa_destroy(&self->homa);
	homa_qdisc_unregister();
	unit_teardown();
}

TEST_F(homa_qdisc, homa_rcu_kfree__kmalloc_succeeds)
{
	/* Nothing to check in this test; if it fails, test infrastructure
	 * will detect memory alloc-free mismatches.
	 */

	homa_rcu_kfree(kmalloc(100, GFP_KERNEL));
}
TEST_F(homa_qdisc, homa_rcu_kfree__kmalloc_fails)
{
	mock_kmalloc_errors = 2;
	homa_rcu_kfree(kmalloc(100, GFP_KERNEL));
	EXPECT_STREQ("homa_rcu_kfree kmalloc failed", unit_log_get());
}

TEST_F(homa_qdisc, homa_rcu_kfree_callback)
{
	struct homa_rcu_kfreer *freer;

	/* Any errors in freeing will be detected by test infrastructure. */
	freer = kmalloc(sizeof(*freer), GFP_KERNEL);
	freer->object = kmalloc(200, GFP_KERNEL);
	homa_rcu_kfree_callback(&freer->rcu_head);
}

TEST_F(homa_qdisc, homa_qdisc_shared_alloc__success)
{
	struct homa_qdisc_shared *qshared;

	qshared = homa_qdisc_shared_alloc();
	ASSERT_FALSE(IS_ERR(qshared));
	EXPECT_EQ(0, unit_list_length(&qshared->qdevs));
	kfree(qshared);
}
TEST_F(homa_qdisc, homa_qdisc_shared_alloc__kmalloc_failure)
{
	struct homa_qdisc_shared *qshared;

	mock_kmalloc_errors = 1;
	qshared = homa_qdisc_shared_alloc();
	ASSERT_TRUE(IS_ERR(qshared));
	EXPECT_EQ(ENOMEM, -PTR_ERR(qshared));
}
TEST_F(homa_qdisc, homa_qdisc_shared_alloc__cant_register_sysctls)
{
	struct homa_qdisc_shared *qshared;

	mock_register_sysctl_errors = 1;
	qshared = homa_qdisc_shared_alloc();
	ASSERT_TRUE(IS_ERR(qshared));
	EXPECT_EQ(ENOMEM, -PTR_ERR(qshared));
}

TEST_F(homa_qdisc, homa_qdisc_shared_free__basics)
{
	struct homa_qdisc_shared *qshared;

	/* Test infrastructure will report any inconsistencie in
	 * memory allocation.
	 */
	qshared = homa_qdisc_shared_alloc();
	homa_qdisc_shared_free(qshared);
	EXPECT_STREQ("unregister_net_sysctl_table; call_rcu invoked",
		     unit_log_get());
}
TEST_F(homa_qdisc, homa_qdisc_shared_free__unfreed_qdevs)
{
	struct homa_qdisc_shared *qshared, *saved_qshared;
	struct homa_qdisc_dev *qdev;

	qshared = homa_qdisc_shared_alloc();
	saved_qshared = self->homa.qshared;
	self->homa.qshared = qshared;
	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_EQ(1, unit_list_length(&qshared->qdevs));
	self->homa.qshared = saved_qshared;
	mock_printk_output[0] = 0;
	homa_qdisc_shared_free(qshared);
	EXPECT_STREQ("homa_qdisc_devs_free found 1 live qdevs "
		     "(should have been none)", mock_printk_output);
	homa_qdisc_qdev_put(qdev);
}

TEST_F(homa_qdisc, homa_qdisc_qdev_get__basics)
{
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_FALSE(IS_ERR(qdev));
	EXPECT_EQ(1, refcount_read(&qdev->refs));
	EXPECT_EQ(1, unit_list_length(&self->homa.qshared->qdevs));

	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_get__use_existing)
{
	struct homa_qdisc_dev *qdev, *qdev2;

	/* Arrange for the desired qdev not to be first on this list, to
	 * exercise list traversal.
	 */
	qdev = homa_qdisc_qdev_get(self->dev);
	qdev2 = homa_qdisc_qdev_get(mock_dev(1, &self->homa));

	EXPECT_FALSE(IS_ERR(qdev));
	EXPECT_EQ(2, unit_list_length(&self->homa.qshared->qdevs));
	EXPECT_EQ(1, refcount_read(&qdev->refs));

	EXPECT_EQ(qdev, homa_qdisc_qdev_get(self->dev));
	EXPECT_EQ(2, refcount_read(&qdev->refs));

	homa_qdisc_qdev_put(qdev2);
	homa_qdisc_qdev_put(qdev);
	homa_qdisc_qdev_put(qdev);
	homa_net_destroy(mock_hnet(1, &self->homa));
}
TEST_F(homa_qdisc, homa_qdisc_qdev_get__race_when_creating)
{
	struct homa_qdisc_dev *qdev;

	unit_hook_register(qdev_create_hook);
	hook_dev = self->dev;
	create_hook_count = 1;
	unit_log_clear();
	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_FALSE(IS_ERR(qdev));
	EXPECT_EQ(1, unit_list_length(&self->homa.qshared->qdevs));
	EXPECT_EQ(2, refcount_read(&qdev->refs));
	EXPECT_SUBSTR("race in homa_qdisc_qdev_get", unit_log_get());

	homa_qdisc_qdev_put(qdev);
	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_qdev_get__kmalloc_failure)
{
	struct homa_qdisc_dev *qdev;

	mock_kmalloc_errors = 1;
	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_TRUE(IS_ERR(qdev));
	EXPECT_EQ(ENOMEM, -PTR_ERR(qdev));
}
TEST_F(homa_qdisc, homa_qdisc_qdev_get__initialize_nic_queues)
{
	struct homa_qdisc_dev *qdev;

	self->dev->_tx[0].dql.num_queued = 100;
	self->dev->_tx[1].dql.num_queued = 200;
	self->dev->_tx[2].dql.num_queued = 300;
	self->dev->_tx[3].dql.num_queued = 400;
	self->dev->real_num_tx_queues = 3;
	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_FALSE(IS_ERR(qdev));
	EXPECT_EQ(100, qdev->nic_queues[0].num_queued);
	EXPECT_EQ(200, qdev->nic_queues[1].num_queued);
	EXPECT_EQ(300, qdev->nic_queues[2].num_queued);
	EXPECT_EQ(0, qdev->nic_queues[3].num_queued);

	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_qdev_get__cant_create_thread)
{
	struct homa_qdisc_dev *qdev;

	mock_kthread_create_errors = 1;
	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_TRUE(IS_ERR(qdev));
	EXPECT_EQ(EACCES, -PTR_ERR(qdev));
}

TEST_F(homa_qdisc, homa_qdisc_qdev_put)
{
	struct homa_qdisc_dev *qdev1, *qdev2, *qdev3;

	qdev1 = homa_qdisc_qdev_get(self->dev);
	EXPECT_FALSE(IS_ERR(qdev1));
	qdev2 = homa_qdisc_qdev_get(mock_dev(1, &self->homa));
	EXPECT_FALSE(IS_ERR(qdev2));
	qdev3 = homa_qdisc_qdev_get(mock_dev(2, &self->homa));
	EXPECT_FALSE(IS_ERR(qdev3));

	EXPECT_EQ(qdev2, homa_qdisc_qdev_get(mock_dev(1, &self->homa)));
	EXPECT_EQ(2, refcount_read(&qdev2->refs));

	/* First call: refcount doesn't hit zero. */
	homa_qdisc_qdev_put(qdev2);
	EXPECT_EQ(1, refcount_read(&qdev2->refs));
	EXPECT_EQ(3, unit_list_length(&self->homa.qshared->qdevs));

	/* Second call: refcount hits zero. */
	homa_qdisc_qdev_put(qdev2);
	EXPECT_EQ(2, unit_list_length(&self->homa.qshared->qdevs));

	homa_qdisc_qdev_put(qdev3);
	homa_qdisc_qdev_put(qdev1);
	EXPECT_EQ(0, unit_list_length(&self->homa.qshared->qdevs));
	homa_net_destroy(mock_hnet(1, &self->homa));
	homa_net_destroy(mock_hnet(2, &self->homa));
}

TEST_F(homa_qdisc, homa_qdisc_dev_callback)
{
	struct homa_rpc *crpc1, *crpc2;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 5000, 5000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 5000, 5000);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 1000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 2000, 1500));
	EXPECT_STREQ("[id 1236, offsets 2000]; [id 1234, offsets 1000]",
		     unit_log_deferred(qdev));

	/* If skbs aren't freed, test infrastructure will complain. */
        homa_qdisc_qdev_put(qdev);
	EXPECT_EQ(0, unit_list_length(&self->homa.qshared->qdevs));
}

TEST_F(homa_qdisc, homa_qdisc_init__basics)
{
	struct Qdisc *qdisc = mock_alloc_qdisc(&mock_net_queue);
	struct homa_qdisc_dev *qdev;
	struct homa_qdisc *q;

	EXPECT_EQ(0, homa_qdisc_init(qdisc, NULL, NULL));
	qdev = list_first_or_null_rcu(&self->homa.qshared->qdevs,
				      struct homa_qdisc_dev, links);
	ASSERT_NE(NULL, qdev);
	EXPECT_EQ(1, refcount_read(&qdev->refs));
	EXPECT_EQ(10000, qdev->link_mbps);
	EXPECT_EQ(10240, qdisc->limit);
	q = qdisc_priv(qdisc);
	EXPECT_EQ(-1, q->ix);
	homa_qdisc_destroy(qdisc);
	kfree(qdisc);
}
TEST_F(homa_qdisc, homa_qdisc_init__cant_create_new_qdisc_dev)
{
	struct Qdisc *qdisc = mock_alloc_qdisc(&mock_net_queue);

	mock_kmalloc_errors = 1;
	EXPECT_EQ(ENOMEM, -homa_qdisc_init(qdisc, NULL, NULL));
	EXPECT_EQ(0, unit_list_length(&self->homa.qshared->qdevs));
	kfree(qdisc);
}

TEST_F(homa_qdisc, homa_qdisc_destroy__basics)
{
	struct Qdisc *qdisc, *qdisc2;
	struct homa_qdisc_dev *qdev;
	struct homa_qdisc *q, *q2;

	qdisc = mock_alloc_qdisc(&mock_net_queue);
	EXPECT_EQ(0, homa_qdisc_init(qdisc, NULL, NULL));
	q = qdisc_priv(qdisc);
	q->ix = 3;
	qdisc2 = mock_alloc_qdisc(&mock_net_queue);
	EXPECT_EQ(0, homa_qdisc_init(qdisc2, NULL, NULL));
	q2 = qdisc_priv(qdisc2);
	q2->ix = 4;
	qdev = list_first_or_null_rcu(&self->homa.qshared->qdevs,
				      struct homa_qdisc_dev, links);
	EXPECT_NE(NULL, qdev);
	EXPECT_EQ(2, refcount_read(&qdev->refs));

	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					     1000));
	homa_qdisc_defer_tcp(q2, mock_tcp_skb(&self->addr, &self->addr2, 6000,
					      1100));
	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 7000,
					     1100));
	EXPECT_EQ(2, unit_list_length(&qdev->deferred_qdiscs));

	homa_qdisc_destroy(qdisc);
	EXPECT_EQ(1, refcount_read(&qdev->refs));
	EXPECT_EQ(1, unit_list_length(&qdev->deferred_qdiscs));

	homa_qdisc_destroy(qdisc2);
	EXPECT_EQ(0, unit_list_length(&self->homa.qshared->qdevs));
	kfree(qdisc);
	kfree(qdisc2);
}
TEST_F(homa_qdisc, homa_qdisc_destroy__advance_next_qdisc)
{
	struct Qdisc *qdisc, *qdisc2;
	struct homa_qdisc_dev *qdev;
	struct homa_qdisc *q, *q2;

	qdisc = mock_alloc_qdisc(&mock_net_queue);
	EXPECT_EQ(0, homa_qdisc_init(qdisc, NULL, NULL));
	q = qdisc_priv(qdisc);
	qdisc2 = mock_alloc_qdisc(&mock_net_queue);
	EXPECT_EQ(0, homa_qdisc_init(qdisc2, NULL, NULL));
	q2 = qdisc_priv(qdisc2);
	qdev = q->qdev;

	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					     1000));
	homa_qdisc_defer_tcp(q2, mock_tcp_skb(&self->addr, &self->addr2, 6000,
					      1100));
	qdev->next_qdisc = &q2->defer_links;

	/* The pacer must not be left pointing at the destroyed qdisc. */
	homa_qdisc_destroy(qdisc2);
	EXPECT_EQ(&qdev->deferred_qdiscs, qdev->next_qdisc);

	homa_qdisc_destroy(qdisc);
	kfree(qdisc);
	kfree(qdisc2);
}

TEST_F(homa_qdisc, homa_qdisc_add_queued__no_lag)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;
	struct sk_buff *skb;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, 700);
	skb_set_queue_mapping(skb, 3);

	atomic_set(&qdev->total_nic_queue, 1000);
	qdev->nic_queues[3].num_queued = 2000;
	self->qdiscs[3]->dev_queue->dql.num_completed = 1500;
	atomic_set(&qdev->nic_queues[3].length, 400);

	homa_qdisc_add_queued(qdev, skb);
	EXPECT_EQ(2000 + qdisc_pkt_len(skb), qdev->nic_queues[3].num_queued);
	EXPECT_EQ(1300, atomic_read(&qdev->nic_queues[3].length));
	EXPECT_EQ(1900, atomic_read(&qdev->total_nic_queue));

	homa_qdisc_qdev_put(qdev);
	kfree_skb(skb);
}
TEST_F(homa_qdisc, homa_qdisc_add_queued__fix_lag)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;
	struct sk_buff *skb;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
				&self->server_ip, self->client_port,
				self->server_id, 10000, 10000);
	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, 700);
	skb_set_queue_mapping(skb, 3);

	atomic_set(&qdev->total_nic_queue, 1000);
	qdev->nic_queues[3].num_queued = 2000;
	self->qdiscs[3]->dev_queue->dql.num_completed = 1500;
	self->qdiscs[3]->dev_queue->dql.num_queued = 2500;
	atomic_set(&qdev->nic_queues[3].length, 400);

	homa_qdisc_add_queued(qdev, skb);
	EXPECT_EQ(2500 + qdisc_pkt_len(skb), qdev->nic_queues[3].num_queued);
	EXPECT_EQ(1800, atomic_read(&qdev->nic_queues[3].length));
	EXPECT_EQ(2400, atomic_read(&qdev->total_nic_queue));

	homa_qdisc_qdev_put(qdev);
	kfree_skb(skb);
}

TEST_F(homa_qdisc, homa_qdisc_set_gso_partial__pkt_doesnt_request_udp_gso)
{
	int hdr = sizeof(struct homa_data_hdr);
	struct homa_rpc *crpc;
	struct sk_buff *skb;

	crpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			       &self->server_ip, self->client_port,
			       self->server_id, 100, 10000);
	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, hdr + 1000);
	skb_shinfo(skb)->gso_size = hdr + 500;
	skb_shinfo(skb)->gso_segs = 2;
	self->dev->gso_partial_features = NETIF_F_GSO_UDP_L4;

	homa_qdisc_set_gso_partial(skb, self->dev);
	EXPECT_EQ(0, skb_shinfo(skb)->gso_type);
	kfree_skb(skb);
}
TEST_F(homa_qdisc, homa_qdisc_set_gso_partial__device_doesnt_support_partial_gso)
{
	int hdr = sizeof(struct homa_data_hdr);
	struct homa_rpc *crpc;
	struct sk_buff *skb;

	/* (Typically, when the device doesn't support partial GSO it actually
	 * supports full GSO, in which case there's no need to modify the
	 * packet)
	 */

	crpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			       &self->server_ip, self->client_port,
			       self->server_id, 100, 10000);
	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, hdr + 1000);
	skb_shinfo(skb)->gso_type = SKB_GSO_UDP_L4;
	skb_shinfo(skb)->gso_size = hdr + 500;
	skb_shinfo(skb)->gso_segs = 2;

	homa_qdisc_set_gso_partial(skb, self->dev);
	EXPECT_EQ(SKB_GSO_UDP_L4, skb_shinfo(skb)->gso_type);
	kfree_skb(skb);
}
TEST_F(homa_qdisc, homa_qdisc_set_gso_partial__header_cloned)
{
	int hdr = sizeof(struct homa_data_hdr);
	struct homa_rpc *crpc;
	struct sk_buff *skb;

	crpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			       &self->server_ip, self->client_port,
			       self->server_id, 100, 10000);
	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, hdr + 1000);
	skb_shinfo(skb)->gso_type = SKB_GSO_UDP_L4;
	skb_shinfo(skb)->gso_size = hdr + 500;
	skb_shinfo(skb)->gso_segs = 2;
	self->dev->gso_partial_features = NETIF_F_GSO_UDP_L4;
	skb->cloned = 1;
	atomic_set(&skb_shinfo(skb)->dataref, 2);

	homa_qdisc_set_gso_partial(skb, self->dev);
	EXPECT_EQ(SKB_GSO_UDP_L4, skb_shinfo(skb)->gso_type);
	skb->cloned = 0;
	atomic_set(&skb_shinfo(skb)->dataref, 1);
	kfree_skb(skb);
}
TEST_F(homa_qdisc, homa_qdisc_set_gso_partial__short_last_segment)
{
	int hdr = sizeof(struct homa_data_hdr);
	struct homa_rpc *crpc;
	struct sk_buff *skb;

	crpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			       &self->server_ip, self->client_port,
			       self->server_id, 100, 10000);
	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, hdr + 990);
	skb_shinfo(skb)->gso_type = SKB_GSO_UDP_L4;
	skb_shinfo(skb)->gso_size = hdr + 500;
	skb_shinfo(skb)->gso_segs = 2;
	self->dev->gso_partial_features = NETIF_F_GSO_UDP_L4;

	homa_qdisc_set_gso_partial(skb, self->dev);
	EXPECT_EQ(SKB_GSO_UDP_L4, skb_shinfo(skb)->gso_type);
	kfree_skb(skb);
}
TEST_F(homa_qdisc, homa_qdisc_set_gso_partial__all_segments_full)
{
	int hdr = sizeof(struct homa_data_hdr);
	struct homa_rpc *crpc;
	struct sk_buff *skb;

	crpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			       &self->server_ip, self->client_port,
			       self->server_id, 100, 10000);
	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, hdr + 1000);
	skb_shinfo(skb)->gso_type = SKB_GSO_UDP_L4;
	skb_shinfo(skb)->gso_size = hdr + 500;
	skb_shinfo(skb)->gso_segs = 2;
	self->dev->gso_partial_features = NETIF_F_GSO_UDP_L4;
	udp_hdr(skb)->check = htons(0x1234);

	homa_qdisc_set_gso_partial(skb, self->dev);
	EXPECT_EQ(SKB_GSO_UDP_L4 | SKB_GSO_PARTIAL, skb_shinfo(skb)->gso_type);
	EXPECT_EQ(sizeof(struct udphdr) + hdr + 500,
		  ntohs(udp_hdr(skb)->len));

	/* The length in the checksum seed drops by hdr + 500. */
	EXPECT_EQ(0x1234 - (hdr + 500), ntohs(udp_hdr(skb)->check));
	kfree_skb(skb);
}

TEST_F(homa_qdisc, homa_qdisc_enqueue__short_tcp_packet)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb, *to_free;

	atomic64_set(&q->qdev->link_idle_time, 1000000);
	mock_queue_index = 3;

	/* First packet is short but gets transmitted in spite of
	 * link_idle_time.
	 */
	skb = mock_tcp_skb(&self->addr, &self->addr2, 5000, 500);
	to_free = NULL;
	homa_qdisc_enqueue(skb, q->qdisc, &to_free);
	EXPECT_EQ(NULL, to_free);
	EXPECT_EQ(0, skb_queue_len(&q->deferred_tcp));
	EXPECT_EQ(1, q->qdisc->q.qlen);

	/* Second packet also gets transmitted: previously deferred
	 * packet is for different flow.
	 */
	homa_qdisc_enqueue(mock_tcp_skb(&self->addr, &self->addr2, 5000, 2000),
			   q->qdisc, &to_free);
	EXPECT_EQ(NULL, to_free);
	EXPECT_EQ(1, skb_queue_len(&q->deferred_tcp));

	skb = mock_tcp_skb(&self->addr, &self->addr2, 7000, 500);
	tcp_hdr(skb)->source = 13;
	to_free = NULL;
	homa_qdisc_enqueue(skb, q->qdisc, &to_free);
	EXPECT_EQ(NULL, to_free);
	EXPECT_EQ(1, skb_queue_len(&q->deferred_tcp));
	EXPECT_EQ(2, q->qdisc->q.qlen);

	/* Thiurd packet gets differed: same flow as previously deferred
	 * packet.
	 */
	skb = mock_tcp_skb(&self->addr, &self->addr2, 8000, 500);
	to_free = NULL;
	homa_qdisc_enqueue(skb, q->qdisc, &to_free);
	EXPECT_EQ(NULL, to_free);
	EXPECT_EQ(2, skb_queue_len(&q->deferred_tcp));
	EXPECT_EQ(2, q->qdisc->q.qlen);
}
TEST_F(homa_qdisc, homa_qdisc_enqueue__defer_tcp_packet_because_of_nic_queue_congestion)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb, *to_free;

	mock_queue_index = 3;
	atomic_set(&q->qdev->total_nic_queue, 1500);
	q->qdev->max_nic_queue_bytes = 1499;

	skb = mock_tcp_skb(&self->addr, &self->addr2, 6000, 1500);
	to_free = NULL;
	homa_qdisc_enqueue(skb, q->qdisc, &to_free);
	EXPECT_EQ(NULL, to_free);
	EXPECT_EQ(1, skb_queue_len(&q->deferred_tcp));
}
TEST_F(homa_qdisc, homa_qdisc_enqueue__defer_tcp_packet_because_of_other_deferred_packets)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb, *to_free;

	mock_queue_index = 3;
	atomic_set(&q->qdev->total_nic_queue, 1500);
	q->qdev->max_nic_queue_bytes = 1499;

	/* First packet gets deferred because of NIC queue congestion. */
	skb = mock_tcp_skb(&self->addr, &self->addr2, 6000, 1500);
	to_free = NULL;
	homa_qdisc_enqueue(skb, q->qdisc, &to_free);
	EXPECT_EQ(NULL, to_free);
	EXPECT_EQ(1, skb_queue_len(&q->deferred_tcp));

	/* Second packet gets deferred because the first packet was deferred. */
	q->qdev->max_nic_queue_bytes = 1500;
	skb = mock_tcp_skb(&self->addr, &self->addr2, 6000, 1500);
	to_free = NULL;
	homa_qdisc_enqueue(skb, q->qdisc, &to_free);
	EXPECT_EQ(NULL, to_free);
	EXPECT_EQ(2, skb_queue_len(&q->deferred_tcp));
}
TEST_F(homa_qdisc, homa_qdisc_enqueue__defer_tcp_packet_because_of_link_idle_time)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb, *to_free;

	mock_queue_index = 3;
	atomic64_set(&q->qdev->link_idle_time, 1000000);

	skb = mock_tcp_skb(&self->addr, &self->addr2, 6000, 1500);
	to_free = NULL;
	homa_qdisc_enqueue(skb, q->qdisc, &to_free);
	EXPECT_EQ(NULL, to_free);
	EXPECT_EQ(1, skb_queue_len(&q->deferred_tcp));
	EXPECT_EQ(1000000, atomic64_read(&q->qdev->link_idle_time));
}
TEST_F(homa_qdisc, homa_qdisc_enqueue__dont_defer_skb)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb, *to_free;
	struct homa_rpc *crpc;

	crpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
				&self->server_ip, self->client_port,
				self->server_id, 100, 7100);
	ASSERT_NE(NULL, crpc);

	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, 1500);
	to_free = NULL;
	mock_log_wakeups = 1;
	atomic_set(&q->qdev->total_nic_queue, 1500);
	q->qdev->max_nic_queue_bytes = 1499;
	homa_qdisc_cb(skb)->dont_defer_skb = skb;

	unit_log_clear();
	EXPECT_EQ(NET_XMIT_SUCCESS, homa_qdisc_enqueue(skb, q->qdisc,
						       &to_free));
	EXPECT_FALSE(homa_qdisc_any_deferred(q->qdev));
	EXPECT_EQ(1, q->qdisc->q.qlen);
	EXPECT_EQ(3100, atomic_read(&q->qdev->total_nic_queue));
	EXPECT_EQ(NULL, homa_qdisc_cb(skb)->dont_defer_skb);
}
TEST_F(homa_qdisc, homa_qdisc_enqueue__set_gso_partial)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	int hdr = sizeof(struct homa_data_hdr);
	struct sk_buff *skb, *to_free;
	struct homa_rpc *crpc;

	crpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			       &self->server_ip, self->client_port,
			       self->server_id, 100, 10000);
	ASSERT_NE(NULL, crpc);

	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, hdr + 1000);
	skb_shinfo(skb)->gso_type = SKB_GSO_UDP_L4;
	skb_shinfo(skb)->gso_size = hdr + 500;
	skb_shinfo(skb)->gso_segs = 2;
	self->dev->gso_partial_features = NETIF_F_GSO_UDP_L4;
	to_free = NULL;

	EXPECT_EQ(NET_XMIT_SUCCESS, homa_qdisc_enqueue(skb, q->qdisc,
						       &to_free));
	EXPECT_EQ(SKB_GSO_UDP_L4 | SKB_GSO_PARTIAL, skb_shinfo(skb)->gso_type);
}
TEST_F(homa_qdisc, homa_qdisc_enqueue__short_homa_message)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb, *to_free;
	struct homa_rpc *crpc;

	crpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
				&self->server_ip, self->client_port,
				self->server_id, 100, 200);
	ASSERT_NE(NULL, crpc);

	atomic64_set(&q->qdev->link_idle_time, 1000000);
	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, 200);
	to_free = NULL;
	unit_log_clear();

	EXPECT_EQ(NET_XMIT_SUCCESS,
		  homa_qdisc_enqueue(skb, q->qdisc, &to_free));
	EXPECT_EQ(NULL, to_free);
	EXPECT_FALSE(homa_qdisc_any_deferred(q->qdev));
	EXPECT_EQ(1, q->qdisc->q.qlen);
	EXPECT_STREQ("", unit_log_get());
	EXPECT_LT(1000000, atomic64_read(&q->qdev->link_idle_time));
}
TEST_F(homa_qdisc, homa_qdisc_enqueue__short_final_packet_in_long_message)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb, *to_free;
	struct homa_rpc *crpc;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			       &self->server_ip, self->server_port,
			       self->client_id, 7100, 100);
	ASSERT_NE(NULL, crpc);

	atomic64_set(&q->qdev->link_idle_time, 1000000);
	self->data.offset = htonl(2800);
	self->data.msg_length = htonl(3000);
	skb = new_test_skb(crpc, &self->addr, &self->addr2, 7000, 100);
	to_free = NULL;
	unit_log_clear();

	EXPECT_EQ(NET_XMIT_SUCCESS,
		  homa_qdisc_enqueue(skb, q->qdisc, &to_free));
	EXPECT_EQ(NULL, to_free);
	EXPECT_TRUE(homa_qdisc_any_deferred(q->qdev));
	EXPECT_EQ(0, q->qdisc->q.qlen);
}
TEST_F(homa_qdisc, homa_qdisc_enqueue__defer_homa_packet_because_of_nic_queue_congestion)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb, *to_free;
	struct homa_rpc *crpc;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			       &self->server_ip, self->server_port,
			       self->client_id, 7100, 100);
	ASSERT_NE(NULL, crpc);

	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, 1500);
	to_free = NULL;
	mock_log_wakeups = 1;
	atomic_set(&q->qdev->total_nic_queue, 1500);
	q->qdev->max_nic_queue_bytes = 1499;

	unit_log_clear();
	EXPECT_EQ(NET_XMIT_SUCCESS, homa_qdisc_enqueue(skb, q->qdisc,
						       &to_free));
	EXPECT_STREQ("wake_up", unit_log_get());
	EXPECT_EQ(NULL, to_free);
	EXPECT_TRUE(homa_qdisc_any_deferred(q->qdev));
	EXPECT_STREQ("[id 1234, offsets 0]", unit_log_deferred(q->qdev));
}
TEST_F(homa_qdisc, homa_qdisc_enqueue__defer_homa_packet_other_packets_deferred)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb, *to_free;
	struct homa_rpc *crpc;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			       &self->server_ip, self->server_port,
			       self->client_id, 7100, 100);
	ASSERT_NE(NULL, crpc);
	atomic_set(&q->qdev->total_nic_queue, 1500);
	q->qdev->max_nic_queue_bytes = 1499;

	/* First packet is deferred because of congested qdisc. */
	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, 1500);
	to_free = NULL;
	unit_log_clear();
	mock_log_wakeups = 1;
	EXPECT_EQ(NET_XMIT_SUCCESS,
		  homa_qdisc_enqueue(skb, q->qdisc, &to_free));
	EXPECT_EQ(NULL, to_free);
	EXPECT_TRUE(homa_qdisc_any_deferred(q->qdev));

	/* Second packet is deferred because first packet was deferred. */
	q->qdev->max_nic_queue_bytes = 2000;
	skb = new_test_skb(crpc, &self->addr, &self->addr2, 1500, 1500);
	to_free = NULL;
	EXPECT_EQ(NET_XMIT_SUCCESS,
		  homa_qdisc_enqueue(skb, q->qdisc, &to_free));
	EXPECT_EQ(NULL, to_free);
	EXPECT_STREQ("[id 1234, offsets 0 1500]", unit_log_deferred(q->qdev));
}
TEST_F(homa_qdisc, homa_qdisc_enqueue__defer_homa_packet_nic_idle_time)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb, *to_free;
	struct homa_rpc *crpc;
	u64 idle;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			       &self->server_ip, self->server_port,
			       self->client_id, 7100, 100);
	ASSERT_NE(NULL, crpc);

	idle = mock_clock + 1 + self->homa.qshared->max_nic_est_backlog_cycles + 1;
	atomic64_set(&q->qdev->link_idle_time, idle);
	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, 1500);
	to_free = NULL;
	unit_log_clear();
	mock_log_wakeups = 1;

	EXPECT_EQ(NET_XMIT_SUCCESS,
		  homa_qdisc_enqueue(skb, q->qdisc, &to_free));
	EXPECT_EQ(NULL, to_free);
	EXPECT_TRUE(homa_qdisc_any_deferred(q->qdev));
	EXPECT_STREQ("wake_up", unit_log_get());
}
TEST_F(homa_qdisc, homa_qdisc_enqueue__update_queue_lengths)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb, *to_free;
	struct homa_rpc *crpc;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			       &self->server_ip, self->server_port,
			       self->client_id, 100, 200);
	ASSERT_NE(NULL, crpc);

	atomic_set(&q->qdev->total_nic_queue, 1000);
	skb = new_test_skb(crpc, &self->addr, &self->addr2, 0, 200);
	to_free = NULL;
	unit_log_clear();

	EXPECT_EQ(NET_XMIT_SUCCESS,
		  homa_qdisc_enqueue(skb, q->qdisc, &to_free));
	EXPECT_EQ(1300, atomic_read(&q->qdev->total_nic_queue));
}

TEST_F(homa_qdisc, homa_qdisc_can_bypass__skb_not_tcp)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb;

	/* First packet: IPv4 but not TCP. */
	mock_ipv6 = false;
	skb = mock_tcp_skb(&self->addr, &self->addr2, 4000, 100);
	ip_hdr(skb)->protocol = IPPROTO_TCP + 1;
	EXPECT_EQ(0, homa_qdisc_can_bypass(skb, q));
	kfree_skb(skb);

	/* Second packet: IPv6 but not TCP. */
	mock_ipv6 = true;
	skb = mock_tcp_skb(&self->addr, &self->addr2, 4000, 100);
	ipv6_hdr(skb)->nexthdr = IPPROTO_TCP + 1;
	EXPECT_EQ(0, homa_qdisc_can_bypass(skb, q));
	kfree_skb(skb);

	/* Third packet: not IPv4 or IPv6. */
	skb = mock_tcp_skb(&self->addr, &self->addr2, 4000, 100);
	skb->protocol = 1;
	EXPECT_EQ(0, homa_qdisc_can_bypass(skb, q));
	kfree_skb(skb);

	/* Fourth packet: TCP so reordering is allowed (no packets to
	 * conflict with).
	 */
	skb = mock_tcp_skb(&self->addr, &self->addr2, 4000, 100);
	EXPECT_EQ(1, homa_qdisc_can_bypass(skb, q));
	kfree_skb(skb);
}
TEST_F(homa_qdisc, homa_qdisc_can_bypass__ipv6_address_uses_all_words)
{
	struct in6_addr daddr = unit_get_in_addr("1:2:3::4");
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb;

	mock_ipv6 = true;
	skb = mock_tcp_skb(&self->addr, &daddr, 4000, 100);
	homa_qdisc_defer_tcp(q, skb);

	/* Same flow: must not bypass the deferred packet. */
	skb = mock_tcp_skb(&self->addr, &daddr, 5000, 200);
	EXPECT_EQ(0, homa_qdisc_can_bypass(skb, q));

	/* Address differs only in the second 32-bit word. */
	ipv6_hdr(skb)->daddr = unit_get_in_addr("1:2:5::4");
	EXPECT_EQ(1, homa_qdisc_can_bypass(skb, q));

	kfree_skb(skb);
}
TEST_F(homa_qdisc, homa_qdisc_can_bypass__ack)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb;

	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 4000,
					     100));

	/* First packet conflicts (not an ack). */
	skb = mock_tcp_skb(&self->addr, &self->addr2, 5000, 200);
	EXPECT_EQ(0, homa_qdisc_can_bypass(skb, q));
	kfree_skb(skb);

	/* Second packet is an ack. */
	skb = mock_tcp_skb(&self->addr, &self->addr2, 5000, 0);
	EXPECT_EQ(1, homa_qdisc_can_bypass(skb, q));
	kfree_skb(skb);
}
TEST_F(homa_qdisc, homa_qdisc_can_bypass__skb2_not_tcp)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb, *skb2;

	skb = mock_tcp_skb(&self->addr, &self->addr2, 4000, 100);

	/* First attempt: IPv4 but not TCP. */
	mock_ipv6 = false;
	skb2 = mock_tcp_skb(&self->addr, &self->addr2, 5000, 200);
	ip_hdr(skb2)->protocol = IPPROTO_TCP + 1;
	homa_qdisc_defer_tcp(q, skb2);
	EXPECT_EQ(1, homa_qdisc_can_bypass(skb, q));
	__skb_queue_purge(&q->deferred_tcp);

	/* Second packet: IPv6 but not TCP. */
	mock_ipv6 = true;
	skb2 = mock_tcp_skb(&self->addr, &self->addr2, 5000, 200);
	ipv6_hdr(skb2)->nexthdr = IPPROTO_TCP + 1;
	homa_qdisc_defer_tcp(q, skb2);
	EXPECT_EQ(1, homa_qdisc_can_bypass(skb, q));
	__skb_queue_purge(&q->deferred_tcp);

	/* Third packet: not IPv4 or IPv6. */
	skb2 = mock_tcp_skb(&self->addr, &self->addr2, 4000, 100);
	skb2->protocol = 1;
	homa_qdisc_defer_tcp(q, skb2);
	EXPECT_EQ(1, homa_qdisc_can_bypass(skb, q));

	kfree_skb(skb);
}
TEST_F(homa_qdisc, homa_qdisc_can_bypass__test_address_and_ports)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb;

	mock_ipv6 = true;
	skb = mock_tcp_skb(&self->addr, &self->addr2, 4000, 100);
	ipv6_hdr(skb)->daddr = self->addr2;
	tcp_hdr(skb)->source = 13;
	tcp_hdr(skb)->dest = 42;
	homa_qdisc_defer_tcp(q, skb);

	/* First packet differs on daddr. */
	skb = mock_tcp_skb(&self->addr, &self->addr2, 5000, 200);
	ipv6_hdr(skb)->daddr = self->addr;
	tcp_hdr(skb)->source = 13;
	tcp_hdr(skb)->dest = 42;
	EXPECT_EQ(1, homa_qdisc_can_bypass(skb, q));

	/* Second packet differs on source port. */
	ipv6_hdr(skb)->daddr = self->addr2;
	tcp_hdr(skb)->source = 12;
	EXPECT_EQ(1, homa_qdisc_can_bypass(skb, q));

	/* Third packet differs on dest port. */
	tcp_hdr(skb)->source = 13;
	tcp_hdr(skb)->dest = 43;
	EXPECT_EQ(1, homa_qdisc_can_bypass(skb, q));

	/* Fourth packet conflicts. */
	tcp_hdr(skb)->dest = 42;
	EXPECT_EQ(0, homa_qdisc_can_bypass(skb, q));

	kfree_skb(skb);
}
TEST_F(homa_qdisc, homa_qdisc_can_bypass__multiple_packets_in_list)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);
	struct sk_buff *skb;

	skb = mock_tcp_skb(&self->addr, &self->addr2, 4000, 100);
	tcp_hdr(skb)->source = 13;
	homa_qdisc_defer_tcp(q, skb);
	skb = mock_tcp_skb(&self->addr, &self->addr2, 4000, 100);
	tcp_hdr(skb)->source = 14;
	homa_qdisc_defer_tcp(q, skb);
	skb = mock_tcp_skb(&self->addr, &self->addr2, 4000, 100);
	tcp_hdr(skb)->source = 15;
	homa_qdisc_defer_tcp(q, skb);

	/* First packet conflicts. */
	skb = mock_tcp_skb(&self->addr, &self->addr2, 5000, 200);
	tcp_hdr(skb)->source = 14;
	EXPECT_EQ(0, homa_qdisc_can_bypass(skb, q));

	/* Second packet conflicts. */
	tcp_hdr(skb)->source = 15;
	EXPECT_EQ(0, homa_qdisc_can_bypass(skb, q));

	/* Third packet doesn't conflict. */
	tcp_hdr(skb)->source = 16;
	EXPECT_EQ(1, homa_qdisc_can_bypass(skb, q));

	kfree_skb(skb);
}

TEST_F(homa_qdisc, homa_qdisc_defer_tcp__basics)
{
	struct homa_rpc *crpc;
	struct homa_qdisc *q;

	crpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
				&self->server_ip, self->client_port,
				self->server_id, 100, 10000);
	ASSERT_NE(NULL, crpc);

	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[2], NULL, NULL));
	q = qdisc_priv(self->qdiscs[2]);
	q->ix = 2;
	mock_queue_index = 2;

	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					     1500));
	EXPECT_EQ(1, unit_list_length(&q->qdev->deferred_qdiscs));
	EXPECT_EQ(1, skb_queue_len(&q->deferred_tcp));

	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 7000,
					     1500));
	EXPECT_EQ(1, unit_list_length(&q->qdev->deferred_qdiscs));
	EXPECT_EQ(2, skb_queue_len(&q->deferred_tcp));
}
TEST_F(homa_qdisc, homa_qdisc_defer_tcp__update_metrics_and_wakeup)
{
	struct homa_rpc *crpc;
	struct homa_qdisc *q;

	crpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
				&self->server_ip, self->client_port,
				self->server_id, 100, 10000);
	ASSERT_NE(NULL, crpc);
	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[2], NULL, NULL));
	q = qdisc_priv(self->qdiscs[2]);
	q->ix = 7;
	mock_queue_index = 7;
	mock_log_wakeups = 1;

	/* First packet: qdev->last_defer is 0. */
	EXPECT_EQ(0, q->qdev->last_defer);
	mock_clock = 5000;
	unit_log_clear();
	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					     1500));
	EXPECT_EQ(5000, q->qdev->last_defer);
	EXPECT_EQ(0, homa_metrics_per_cpu()->nic_backlog_cycles);
	EXPECT_STREQ("wake_up", unit_log_get());

	/* Second packet: qdev->last_defer != 0. */
	mock_clock = 15000;
	unit_log_clear();
	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 7000,
					     1500));
	EXPECT_EQ(15000, q->qdev->last_defer);
	EXPECT_EQ(10000, homa_metrics_per_cpu()->nic_backlog_cycles);
	EXPECT_STREQ("wake_up", unit_log_get());
}

TEST_F(homa_qdisc, homa_qdisc_defer_homa__basics)
{
	struct homa_rpc *crpc1, *crpc2, *crpc3, *crpc4;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	mock_clock = 1000;
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	mock_clock = 2000;
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	crpc3 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 4, 10000, 10000);
	crpc4 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 6, 10000, 10000);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 5000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 4000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc3, &self->addr,
						 &self->addr2, 8000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc4, &self->addr,
						 &self->addr2, 5000, 1500));
	EXPECT_STREQ("[id 1238, offsets 8000]; "
		     "[id 1234, offsets 5000]; "
		     "[id 1240, offsets 5000]; "
		     "[id 1236, offsets 4000]", unit_log_deferred(qdev));
	EXPECT_EQ(5000, crpc1->qrpc.tx_left);
	EXPECT_EQ(6000, crpc2->qrpc.tx_left);
	EXPECT_EQ(2000, crpc3->qrpc.tx_left);
	EXPECT_EQ(5000, crpc4->qrpc.tx_left);
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_defer_homa__multiple_pkts_for_rpc)
{
	struct homa_rpc *crpc1, *crpc2;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 1000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 2000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 6000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 2500, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 4000, 1500));
	EXPECT_STREQ("[id 1236, offsets 2000]; "
		     "[id 1234, offsets 1000 6000 2500 4000]",
		     unit_log_deferred(qdev));
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_defer_homa__dont_update_tx_left)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
				&self->server_ip, self->client_port,
				self->server_id, 10000, 10000);
	crpc->qrpc.tx_left = 2000;

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr, &self->addr2, 5000, 500));
	EXPECT_EQ(2000, crpc->qrpc.tx_left);
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_defer_homa__nic_backlog_cycles_metric)
{
	struct homa_rpc *crpc1, *crpc2;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);

	mock_clock = 5000;
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 1000, 1500));
	EXPECT_EQ(5000, qdev->last_defer);
	EXPECT_EQ(0, homa_metrics_per_cpu()->nic_backlog_cycles);

	mock_clock = 12000;
	homa_qdisc_defer_homa(qdev,
			      new_test_skb(crpc2, &self->addr, &self->addr2, 2000, 1500));
	EXPECT_EQ(12000, qdev->last_defer);
	EXPECT_EQ(7000, homa_metrics_per_cpu()->nic_backlog_cycles);

        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_defer_homa__wake_up_pacer)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;
	struct sk_buff *skb;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			       &self->server_ip, self->server_port,
			       self->client_id, 10000, 10000);

	skb = new_test_skb(crpc, &self->addr, &self->addr2, 5000, 1500);
	unit_log_clear();
	mock_log_wakeups = 1;
	homa_qdisc_defer_homa(qdev, skb);
	EXPECT_STREQ("wake_up", unit_log_get());
	EXPECT_STREQ("[id 1234, offsets 5000]", unit_log_deferred(qdev));
        homa_qdisc_qdev_put(qdev);
}

TEST_F(homa_qdisc, homa_qdisc_insert_rb__basics)
{
	struct homa_rpc *crpc1, *crpc2, *crpc3;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	crpc3 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 4, 10000, 10000);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 5000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 7000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc3, &self->addr,
						 &self->addr2, 3000, 1500));
	EXPECT_STREQ("[id 1236, offsets 7000]; "
		     "[id 1234, offsets 5000]; "
		     "[id 1238, offsets 3000]",
		     unit_log_deferred(qdev));
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_insert_rb__long_left_chain)
{
	struct homa_rpc *crpc1, *crpc2, *crpc3, *crpc4;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	crpc3 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 4, 10000, 10000);
	crpc4 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 6, 10000, 10000);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 5000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 6000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc3, &self->addr,
						 &self->addr2,  7000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc4, &self->addr,
						 &self->addr2, 8000, 1500));
	EXPECT_STREQ("[id 1240, offsets 8000]; "
		     "[id 1238, offsets 7000]; "
		     "[id 1236, offsets 6000]; "
		     "[id 1234, offsets 5000]",
		     unit_log_deferred(qdev));
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_insert_rb__long_right_chain)
{
	struct homa_rpc *crpc1, *crpc2, *crpc3, *crpc4;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	crpc3 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 4, 10000, 10000);
	crpc4 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 6, 10000, 10000);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 5000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 4000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc3, &self->addr,
						 &self->addr2, 3000, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc4, &self->addr,
						 &self->addr2, 2000, 1500));
	EXPECT_STREQ("[id 1234, offsets 5000]; "
		     "[id 1236, offsets 4000]; "
		     "[id 1238, offsets 3000]; "
		     "[id 1240, offsets 2000]",
		     unit_log_deferred(qdev));
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_insert_rb__update_oldest_rpc)
{
	struct homa_rpc *crpc1, *crpc2, *crpc3;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	crpc3 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 4, 10000, 10000);

	/* First insertion: oldest_rpc currently unknown, so can't update. */
	EXPECT_EQ(NULL, qdev->oldest_rpc);
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 5000, 1500));
	EXPECT_EQ(NULL, qdev->oldest_rpc);

	/* Second insertion: new RPC is older. */
	crpc1->msgout.init_time = 10000;
	crpc2->msgout.init_time = 5000;
	qdev->oldest_rpc = crpc1;
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 7000, 1500));
	EXPECT_EQ(crpc2, qdev->oldest_rpc);

	/* Third insertion: new RPC is younger than oldest_rpc. */
	crpc3->msgout.init_time = 5001;
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc3, &self->addr,
						 &self->addr2, 3000, 1500));
	EXPECT_EQ(crpc2, qdev->oldest_rpc);
        homa_qdisc_qdev_put(qdev);
}

TEST_F(homa_qdisc, homa_qdisc_xmit_deferred_tcp__basics)
{
	struct homa_qdisc *q;

	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[2], NULL, NULL));
	q = qdisc_priv(self->qdiscs[2]);
	q->ix = 2;
	mock_queue_index = 2;
	self->qdiscs[2]->dev_queue->dql.num_queued =
			q->qdev->max_nic_queue_bytes + 1;
	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					     1000));
	atomic64_set(&q->qdev->link_idle_time, 20000);

	EXPECT_EQ(1100, homa_qdisc_xmit_deferred_tcp(q->qdev));
	EXPECT_EQ(1, self->qdiscs[2]->q.qlen);
	EXPECT_EQ(0, unit_list_length(&q->qdev->deferred_qdiscs));
	EXPECT_LT(20000, atomic64_read(&q->qdev->link_idle_time));
}
TEST_F(homa_qdisc, homa_qdisc_xmit_deferred_tcp__no_deferred_packets)
{
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	unit_log_clear();
	EXPECT_EQ(0, homa_qdisc_xmit_deferred_tcp(qdev));
	EXPECT_EQ(0, self->qdiscs[2]->q.qlen);
	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_xmit_deferred_tcp__round_robin_between_qdiscs)
{
	struct homa_qdisc *q1, *q2, *q3;

	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[1], NULL, NULL));
	q1 = qdisc_priv(self->qdiscs[1]);
	q1->ix = 1;
	mock_queue_index = 1;
	homa_qdisc_defer_tcp(q1, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					      1000));

	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[2], NULL, NULL));
	q2 = qdisc_priv(self->qdiscs[2]);
	q2->ix = 2;
	mock_queue_index = 2;
	homa_qdisc_defer_tcp(q2, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					      1100));

	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[3], NULL, NULL));
	q3 = qdisc_priv(self->qdiscs[3]);
	q3->ix = 3;
	mock_queue_index = 3;
	homa_qdisc_defer_tcp(q3, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					      1200));
	EXPECT_EQ(3, unit_list_length(&q3->qdev->deferred_qdiscs));

	q2->qdev->next_qdisc = &q3->defer_links;
	EXPECT_EQ(1300, homa_qdisc_xmit_deferred_tcp(q2->qdev));
	EXPECT_EQ(1, self->qdiscs[3]->q.qlen);
	EXPECT_EQ(2, unit_list_length(&q3->qdev->deferred_qdiscs));
	EXPECT_EQ(1100, homa_qdisc_xmit_deferred_tcp(q2->qdev));
	EXPECT_EQ(1, self->qdiscs[1]->q.qlen);
	EXPECT_EQ(1, unit_list_length(&q1->qdev->deferred_qdiscs));
	EXPECT_EQ(1200, homa_qdisc_xmit_deferred_tcp(q2->qdev));
	EXPECT_EQ(1, self->qdiscs[2]->q.qlen);
	EXPECT_EQ(0, unit_list_length(&q2->qdev->deferred_qdiscs));
}
TEST_F(homa_qdisc, homa_qdisc_xmit_deferred_tcp__update_queue_length)
{
	struct homa_qdisc *q;

	mock_clock = 10000;
	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[1], NULL, NULL));
	q = qdisc_priv(self->qdiscs[1]);
	q->ix = 1;
	mock_queue_index = 1;
	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					     500));

	EXPECT_EQ(600, homa_qdisc_xmit_deferred_tcp(q->qdev));
	EXPECT_EQ(600, atomic_read(&q->qdev->total_nic_queue));
	EXPECT_EQ(600, atomic_read(&q->qdev->nic_queues[q->ix].length));
}

TEST_F(homa_qdisc, homa_qdisc_get_oldest__return_cached_value)
{
	struct homa_rpc *crpc;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_server_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
				&self->server_ip, self->client_port,
				self->server_id, 10000, 5000);\

	qdev->oldest_rpc = crpc;
	EXPECT_EQ(crpc, homa_qdisc_get_oldest(qdev));

        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_get_oldest__iterate_rbtree)
{
	struct homa_rpc *crpc1, *crpc2, *crpc3;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 5000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 3000);
	crpc3 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 4, 10000, 10000);

	crpc1->msgout.init_time = 10000;
	crpc2->msgout.init_time = 5000;
	crpc3->msgout.init_time = 7000;

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 0, 1000));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 0, 1000));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc3, &self->addr,
						 &self->addr2, 0, 1000));

	EXPECT_EQ(crpc2, homa_qdisc_get_oldest(qdev));
	EXPECT_EQ(crpc2, qdev->oldest_rpc);
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_get_oldest__no_rpcs_in_rbtree)
{
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);

	EXPECT_EQ(NULL, homa_qdisc_get_oldest(qdev));

        homa_qdisc_qdev_put(qdev);
}

TEST_F(homa_qdisc, homa_qdisc_get_deferred_homa__no_deferred_rpcs)
{
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_FALSE(homa_qdisc_any_deferred(qdev));

	EXPECT_EQ(NULL, homa_qdisc_get_deferred_homa(qdev));
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_get_deferred_homa__basics)
{
	struct homa_rpc *crpc1;
	struct homa_qdisc_dev *qdev;
	struct sk_buff *skb;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc1);

	skb = new_test_skb(crpc1, &self->addr, &self->addr2, 5000, 500);
	homa_qdisc_defer_homa(qdev, skb);
	EXPECT_STREQ("[id 1234, offsets 5000]", unit_log_deferred(qdev));

	qdev->srpt_bytes = 200;
	EXPECT_EQ(skb, homa_qdisc_get_deferred_homa(qdev));
	EXPECT_STREQ("", unit_log_deferred(qdev));
	kfree_skb(skb);
	EXPECT_EQ(-400, qdev->srpt_bytes);
	EXPECT_EQ(4500, crpc1->qrpc.tx_left);
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_get_deferred_homa__choose_fifo_rpc)
{
	struct homa_rpc *crpc1, *crpc2;
	struct homa_qdisc_dev *qdev;
	struct sk_buff *skb;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	ASSERT_NE(NULL, crpc1);
	ASSERT_NE(NULL, crpc2);

	skb = new_test_skb(crpc1, &self->addr, &self->addr2, 0, 900);
	homa_qdisc_defer_homa(qdev, skb);
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 2000, 900));
	EXPECT_STREQ("[id 1236, offsets 2000]; [id 1234, offsets 0]",
		     unit_log_deferred(qdev));
	crpc1->msgout.init_time = 5000;
	crpc2->msgout.init_time = 6000;

	self->homa.qshared->fifo_fraction = 200;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	qdev->srpt_bytes = -100;

	EXPECT_EQ(skb, homa_qdisc_get_deferred_homa(qdev));
	EXPECT_STREQ("[id 1236, offsets 2000]", unit_log_deferred(qdev));
	kfree_skb(skb);
	EXPECT_EQ(3900, qdev->srpt_bytes);
	EXPECT_EQ(NULL, qdev->oldest_rpc);
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_get_deferred_homa__fifo_fraction_zero)
{
	struct homa_rpc *crpc1, *crpc2;
	struct homa_qdisc_dev *qdev;
	struct sk_buff *skb;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	ASSERT_NE(NULL, crpc1);
	ASSERT_NE(NULL, crpc2);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 0, 900));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 2000, 900));
	EXPECT_STREQ("[id 1236, offsets 2000]; [id 1234, offsets 0]",
		     unit_log_deferred(qdev));
	crpc1->msgout.init_time = 5000;
	crpc2->msgout.init_time = 6000;

	self->homa.qshared->fifo_fraction = 0;
	qdev->srpt_bytes = -100;

	skb = homa_qdisc_get_deferred_homa(qdev);
	EXPECT_STREQ("[id 1234, offsets 0]", unit_log_deferred(qdev));
	kfree_skb(skb);
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_get_deferred_homa__multiple_packets_for_rpc)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc1;
	struct sk_buff *skb;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc1);

	skb = new_test_skb(crpc1, &self->addr, &self->addr2, 2000, 500);
	homa_qdisc_defer_homa(qdev, skb);
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 3000, 500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 4000, 500));
	EXPECT_STREQ("[id 1234, offsets 2000 3000 4000]", unit_log_deferred(qdev));

	EXPECT_EQ(skb, homa_qdisc_get_deferred_homa(qdev));
	EXPECT_STREQ("[id 1234, offsets 3000 4000]", unit_log_deferred(qdev));
	kfree_skb(skb);
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_get_deferred_homa__last_packet_for_rpc)
{
	struct homa_rpc *crpc1, *crpc2;
	struct homa_qdisc_dev *qdev;
	struct sk_buff *skb;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	ASSERT_NE(NULL, crpc1);
	ASSERT_NE(NULL, crpc2);

	skb = new_test_skb(crpc1, &self->addr, &self->addr2, 5000, 500);
	homa_qdisc_defer_homa(qdev, skb);
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 2000, 500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 3000, 500));
	EXPECT_STREQ("[id 1234, offsets 5000]; [id 1236, offsets 2000 3000]",
		     unit_log_deferred(qdev));
	qdev->oldest_rpc = crpc1;

	EXPECT_EQ(skb, homa_qdisc_get_deferred_homa(qdev));
	EXPECT_STREQ("[id 1236, offsets 2000 3000]", unit_log_deferred(qdev));
	EXPECT_EQ(NULL, qdev->oldest_rpc);
	kfree_skb(skb);
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_get_deferred_homa__update_tx_left)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc1;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc1);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 3000, 500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 4000, 500));
	crpc1->qrpc.tx_left = 6000;

	/* First packet doesn't update tx_left. */
	kfree_skb(homa_qdisc_get_deferred_homa(qdev));
	EXPECT_EQ(6000, crpc1->qrpc.tx_left);

	/* Second packet does update tx_left. */
	kfree_skb(homa_qdisc_get_deferred_homa(qdev));
	EXPECT_EQ(5500, crpc1->qrpc.tx_left);

        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_get_deferred_homa__reposition_rpc_in_rbtree)
{
	struct homa_rpc *crpc1, *crpc2;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	ASSERT_NE(NULL, crpc1);
	ASSERT_NE(NULL, crpc2);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 0, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 1500, 1500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 1000, 1000));
	EXPECT_STREQ("[id 1236, offsets 1000]; [id 1234, offsets 0 1500]",
		     unit_log_deferred(qdev));

	qdev->oldest_rpc = crpc1;
	qdev->srpt_bytes = -100;

	/* First extraction: FIFO RPC must be repositioned in rbtree. */
	kfree_skb(homa_qdisc_get_deferred_homa(qdev));
	EXPECT_STREQ("[id 1234, offsets 1500]; [id 1236, offsets 1000]",
		     unit_log_deferred(qdev));

	/* Second extraction: FIFO RPC removed from tree.*/
	qdev->oldest_rpc = crpc2;
	qdev->srpt_bytes = -100;
	kfree_skb(homa_qdisc_get_deferred_homa(qdev));
	EXPECT_STREQ("[id 1234, offsets 1500]", unit_log_deferred(qdev));
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_get_deferred_homa__pacer_fifo_bytes_metric)
{
	struct homa_rpc *crpc1;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc1);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 0, 1500));

	qdev->oldest_rpc = crpc1;
	qdev->srpt_bytes = -100;
	kfree_skb(homa_qdisc_get_deferred_homa(qdev));
	EXPECT_EQ(1600, homa_metrics_per_cpu()->pacer_fifo_bytes);
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_get_deferred_homa__nic_backlog_cycles_metric)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc);

	mock_clock = 5000;
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 2000, 500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 3000, 500));
	EXPECT_EQ(0, homa_metrics_per_cpu()->nic_backlog_cycles);
	EXPECT_EQ(5000, qdev->last_defer);

	mock_clock = 12000;
	kfree_skb(homa_qdisc_get_deferred_homa(qdev));
	EXPECT_EQ(0, homa_metrics_per_cpu()->nic_backlog_cycles);
	EXPECT_EQ(5000, qdev->last_defer);
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));

	mock_clock = 14000;
	kfree_skb(homa_qdisc_get_deferred_homa(qdev));
	EXPECT_EQ(9000, homa_metrics_per_cpu()->nic_backlog_cycles);
	EXPECT_FALSE(homa_qdisc_any_deferred(qdev));
	EXPECT_EQ(0, qdev->last_defer);
        homa_qdisc_qdev_put(qdev);
}

TEST_F(homa_qdisc, homa_qdisc_xmit_deferred_homa__no_packets_available)
{
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_EQ(0, homa_qdisc_xmit_deferred_homa(qdev));
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_xmit_deferred_homa__packet_available)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;
	u64 link_idle;

	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[3], NULL, NULL));
	EXPECT_EQ(0, self->qdiscs[3]->q.qlen);
	mock_clock = 10000;
	mock_queue_index = 3;
	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc);

	link_idle = atomic64_read(&qdev->link_idle_time);
	self->qdiscs[3]->dev_queue->dql.num_queued = qdev->max_nic_queue_bytes +
						     1;
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 0, 1000));
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));

	mock_clock = 11000;
	unit_log_clear();
	EXPECT_EQ(1100, homa_qdisc_xmit_deferred_homa(qdev));
	EXPECT_FALSE(homa_qdisc_any_deferred(qdev));
	EXPECT_STREQ("__dev_queue_xmit invoked for id 1234, offset 0",
		     unit_log_get());
	EXPECT_LT(link_idle, atomic64_read(&qdev->link_idle_time));

        homa_qdisc_qdev_put(qdev);
}

TEST_F(homa_qdisc, homa_qdisc_free_homa)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 1000, 500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 2000, 500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 3000, 500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 4000, 500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 5000, 500));
	EXPECT_STREQ("[id 1234, offsets 1000 2000 3000 4000 5000]",
		     unit_log_deferred(qdev));

        homa_qdisc_free_homa(qdev);
	EXPECT_STREQ("", unit_log_deferred(qdev));
        homa_qdisc_qdev_put(qdev);
}

TEST_F(homa_qdisc, homa_qdisc_flush_rpc__qrpc_qdev_null)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 1000, 500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 2000, 500));
	EXPECT_EQ(qdev, crpc->qrpc.qdev);
	crpc->qrpc.qdev = NULL;

        homa_qdisc_flush_rpc(crpc);
	EXPECT_STREQ("[id 1234, offsets 1000 2000]", unit_log_deferred(qdev));
	crpc->qrpc.qdev = qdev;
	EXPECT_EQ(0, homa_metrics_per_cpu()->qdisc_flushes);
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_flush_rpc__free_packets)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 1000, 500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 2000, 500));
	EXPECT_STREQ("[id 1234, offsets 1000 2000]", unit_log_deferred(qdev));
	qdev->oldest_rpc = crpc;

        homa_qdisc_flush_rpc(crpc);
	EXPECT_STREQ("", unit_log_deferred(qdev));
	EXPECT_EQ(NULL, qdev->oldest_rpc);
	EXPECT_EQ(1, homa_metrics_per_cpu()->qdisc_flushes);
        homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_flush_rpc__free_after_unlock)
{
	int counts[] = {0, 1, 128};
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;
	int before, i, j;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			      &self->server_ip, self->server_port,
			      self->client_id, 100000, 100000);
	ASSERT_NE(NULL, crpc);
	flush_hook_rpc = crpc;
	unit_hook_register(flush_unlock_hook);
	for (i = 0; i < ARRAY_SIZE(counts); i++) {
		before = mock_skb_count();
		for (j = 0; j < counts[i]; j++)
			homa_qdisc_defer_homa(qdev, new_test_skb(crpc,
					 &self->addr, &self->addr2, j * 500, 500));
		/* Cover empty queues with a non-NULL qdev as well. */
		crpc->qrpc.qdev = qdev;
		flush_hook_skbs_at_unlock = -1;
		flush_hook_queued_at_unlock = -1;
		homa_qdisc_flush_rpc(crpc);
		EXPECT_EQ(0, flush_hook_queued_at_unlock);
		EXPECT_EQ(before + counts[i], flush_hook_skbs_at_unlock);
		EXPECT_EQ(before, mock_skb_count());
		EXPECT_FALSE(mock_is_locked(&qdev->defer_lock));
		EXPECT_STREQ("", unit_log_deferred(qdev));
	}
	flush_hook_rpc = NULL;
	unit_hook_clear();
	homa_qdisc_qdev_put(qdev);
}

TEST_F(homa_qdisc, homa_qdisc_flush_rpc__update_last_defer_and_metrics)
{
	struct homa_rpc *crpc1, *crpc2;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	ASSERT_NE(NULL, crpc1);
	ASSERT_NE(NULL, crpc2);

	mock_clock= 5000;
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc1, &self->addr,
						 &self->addr2, 1000, 500));
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc2, &self->addr,
						 &self->addr2, 2000, 500));
	EXPECT_STREQ("[id 1236, offsets 2000]; [id 1234, offsets 1000]",
		     unit_log_deferred(qdev));
	EXPECT_EQ(5000, qdev->last_defer);
	EXPECT_EQ(0, homa_metrics_per_cpu()->nic_backlog_cycles);

	/* First flush leaves some deferred packets. */
	mock_clock = 12000;
        homa_qdisc_flush_rpc(crpc1);
	EXPECT_EQ(5000, qdev->last_defer);
	EXPECT_STREQ("[id 1236, offsets 2000]", unit_log_deferred(qdev));
	EXPECT_EQ(0, homa_metrics_per_cpu()->nic_backlog_cycles);

	/* Second flush eliminates all deferred packets.*/
        homa_qdisc_flush_rpc(crpc2);
	EXPECT_EQ(0, qdev->last_defer);
	EXPECT_STREQ("", unit_log_deferred(qdev));
	EXPECT_EQ(7000, homa_metrics_per_cpu()->nic_backlog_cycles);

        homa_qdisc_qdev_put(qdev);
}

TEST_F(homa_qdisc, homa_qdisc_update_link_idle__nic_idle)
{
	struct homa_qdisc_dev qdev;

	memset(&qdev, 0, sizeof(qdev));
	qdev.cycles_per_mibyte = 1 << 20;     /* 1 cycle per byte. */
	mock_clock = 1000;

	EXPECT_EQ(1, homa_qdisc_update_link_idle(&qdev, 200, 0));
	EXPECT_EQ(1200 + HOMA_ETH_FRAME_OVERHEAD,
		  atomic64_read(&qdev.link_idle_time));
}
TEST_F(homa_qdisc, homa_qdisc_update_link_idle__queue_too_long)
{
	struct homa_qdisc_dev qdev;

	memset(&qdev, 0, sizeof(qdev));
	qdev.cycles_per_mibyte = 1 << 20;     /* 1 cycle per byte. */
	mock_clock = 1000;
	atomic64_set(&qdev.link_idle_time, 1100);

	/* First attempt: queue too long. */
	EXPECT_EQ(0, homa_qdisc_update_link_idle(&qdev, 200, 99));
	EXPECT_EQ(1100, atomic64_read(&qdev.link_idle_time));

	/* Second attempt tolerates longer queue. */
	EXPECT_EQ(1, homa_qdisc_update_link_idle(&qdev, 200, 110));
	EXPECT_EQ(1300 + HOMA_ETH_FRAME_OVERHEAD,
		  atomic64_read(&qdev.link_idle_time));
}
TEST_F(homa_qdisc, homa_qdisc_update_link_idle__ignore_queue_length)
{
	struct homa_qdisc_dev qdev;

	memset(&qdev, 0, sizeof(qdev));
	qdev.cycles_per_mibyte = 1 << 20;     /* 1 cycle per byte. */
	mock_clock = 1000;
	atomic64_set(&qdev.link_idle_time, 1200);

	EXPECT_EQ(1, homa_qdisc_update_link_idle(&qdev, 120, -1));
	EXPECT_EQ(1320 + HOMA_ETH_FRAME_OVERHEAD,
		  atomic64_read(&qdev.link_idle_time));
}
TEST_F(homa_qdisc, homa_qdisc_update_link_idle__cmpxchg_conflicts)
{
	struct homa_qdisc_dev qdev;

	memset(&qdev, 0, sizeof(qdev));
	qdev.cycles_per_mibyte = 1 << 20;     /* 1 cycle per byte. */
	mock_clock = 1000;
	mock_cmpxchg_errors = 0xf;

	EXPECT_EQ(1, homa_qdisc_update_link_idle(&qdev, 200, 0));
	EXPECT_EQ(1200 + HOMA_ETH_FRAME_OVERHEAD,
		  atomic64_read(&qdev.link_idle_time));
	EXPECT_EQ(4, homa_metrics_per_cpu()->idle_time_conflicts);
}

TEST_F(homa_qdisc, homa_qdisc_pacer_main)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;

	/* This test checks for two things:
	 * (a) proper handling of deferred packets that arrive while sleeping
	 * (b) proper thread exit
	 */
	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[3], NULL, NULL));
	mock_queue_index = 3;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc);

	exit_hook_qdev = qdev;
	exit_hook_count = 10;
	unit_hook_register(exit_hook);
	defer_hook_qdev = qdev;
	defer_hook_skb = new_test_skb(crpc, &self->addr, &self->addr2, 1000,
				      500);
	unit_hook_register(defer_hook);
	unit_log_clear();

	homa_qdisc_pacer_main(qdev);
	EXPECT_STREQ("__dev_queue_xmit invoked for id 1234, offset 1000",
		     unit_log_get());
	EXPECT_EQ(1, homa_metrics_per_cpu()->pacer_homa_packets);
	EXPECT_EQ(0, exit_hook_count);

	homa_qdisc_qdev_put(qdev);
}

TEST_F(homa_qdisc, homa_qdisc_pacer__pacer_already_running)
{
	struct homa_qdisc_dev *qdev;
	u64 link_idle;
	struct homa_rpc *crpc;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc);

	link_idle = atomic64_read(&qdev->link_idle_time);
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 0, 1000));
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));
	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[3], NULL, NULL));
	EXPECT_EQ(0, self->qdiscs[3]->q.qlen);
	unit_log_clear();

	mock_trylock_errors = 1;
	homa_qdisc_pacer(qdev);
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));
	EXPECT_STREQ("", unit_log_get());
	EXPECT_EQ(link_idle, atomic64_read(&qdev->link_idle_time));

	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_pacer__link_idle_time_too_large)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;

	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[3], NULL, NULL));
	EXPECT_EQ(0, self->qdiscs[3]->q.qlen);
	mock_queue_index = 3;
	qdev = homa_qdisc_qdev_get(self->dev);

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 0, 1000));

	mock_clock = 0;
	atomic64_set(&qdev->link_idle_time, 3600);
	self->homa.qshared->max_nic_est_backlog_cycles = 3500;
	unit_log_clear();

	/* First call fails because of link_idle_time. */
	unit_log_clear();
	homa_qdisc_pacer(qdev);
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));
	EXPECT_STREQ("", unit_log_get());

	/* Second call succeeds. */
	atomic64_set(&qdev->link_idle_time, 3400);
	unit_log_clear();
	homa_qdisc_pacer(qdev);
	EXPECT_FALSE(homa_qdisc_any_deferred(qdev));
	EXPECT_STREQ("__dev_queue_xmit invoked for id 1234, offset 0",
		     unit_log_get());

	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_pacer__nic_queues_overloaded)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;

	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[3], NULL, NULL));
	EXPECT_EQ(0, self->qdiscs[3]->q.qlen);
	mock_queue_index = 3;
	qdev = homa_qdisc_qdev_get(self->dev);
	qdev->dev->real_num_rx_queues = 4;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc);
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 0, 1000));

	/* First call fails because of congestion. */
	mock_clock = 1000;
	qdev->nic_queues[3].num_queued = qdev->max_nic_queue_bytes + 10;
	self->qdiscs[3]->dev_queue->dql.num_completed = 0;
	atomic_set(&qdev->nic_queues[3].length, qdev->max_nic_queue_bytes + 10);
	atomic_set(&qdev->total_nic_queue, qdev->max_nic_queue_bytes + 10);
	unit_log_clear();
	homa_qdisc_pacer(qdev);
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));
	EXPECT_STREQ("", unit_log_get());
	EXPECT_EQ(qdev->max_nic_queue_bytes + 10,
		  atomic_read(&qdev->total_nic_queue));
	EXPECT_EQ(0, homa_metrics_per_cpu()->nic_congest_cycles);

	/* Second call succeeds and resets congestion. */
	mock_clock = 4000;
	self->qdiscs[3]->dev_queue->dql.num_completed += 11;
	unit_log_clear();
	homa_qdisc_pacer(qdev);
	EXPECT_FALSE(homa_qdisc_any_deferred(qdev));
	EXPECT_STREQ("__dev_queue_xmit invoked for id 1234, offset 0",
		     unit_log_get());
	EXPECT_EQ(qdev->max_nic_queue_bytes - 1,
		  atomic_read(&qdev->total_nic_queue));
	EXPECT_EQ(qdev->max_nic_queue_bytes - 1,
		  atomic_read(&qdev->nic_queues[3].length));
	EXPECT_EQ(3000, homa_metrics_per_cpu()->nic_congest_cycles);

	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_pacer__record_bubble)
{
	struct homa_qdisc_dev *qdev;

	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[3], NULL, NULL));
	EXPECT_EQ(0, self->qdiscs[3]->q.qlen);
	mock_queue_index = 3;
	qdev = homa_qdisc_qdev_get(self->dev);

	mock_clock = 0;
	atomic64_set(&qdev->link_idle_time, 1000);
	self->homa.qshared->max_nic_est_backlog_cycles = 5000;

	/* First call: no bubble because NIC hasn't underflowed. */
	homa_qdisc_pacer(qdev);
	EXPECT_EQ(0, homa_metrics_per_cpu()->pacer_bubble_cycles);

	/* Second call: no bubble because unfinished not set. */
	mock_clock = 3000;
	homa_qdisc_pacer(qdev);
	EXPECT_EQ(0, homa_metrics_per_cpu()->pacer_bubble_cycles);

	/* Third call records bubble. */
	qdev->unfinished = 1;
	homa_qdisc_pacer(qdev);
	EXPECT_EQ(2000, homa_metrics_per_cpu()->pacer_bubble_cycles);

	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_pacer__return_after_one_packet)
{
	struct homa_rpc *crpc1, *crpc2;
	struct homa_qdisc_dev *qdev;
	struct sk_buff *skb;

	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[3], NULL, NULL));
	EXPECT_EQ(0, self->qdiscs[3]->q.qlen);
	mock_queue_index = 3;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	ASSERT_NE(NULL, crpc1);
	ASSERT_NE(NULL, crpc1);
	ASSERT_NE(NULL, crpc2);

	skb = new_test_skb(crpc1, &self->addr, &self->addr2, 5000, 1500);
	homa_qdisc_defer_homa(qdev, skb);
	skb = new_test_skb(crpc2, &self->addr, &self->addr2, 4000, 1500);
	homa_qdisc_defer_homa(qdev, skb);
	EXPECT_STREQ("[id 1234, offsets 5000]; [id 1236, offsets 4000]",
		     unit_log_deferred(qdev));

	mock_clock = atomic64_read(&qdev->link_idle_time);
	self->homa.qshared->max_nic_est_backlog_cycles = 100;
	unit_log_clear();

	homa_qdisc_pacer(qdev);
	EXPECT_STREQ("__dev_queue_xmit invoked for id 1234, offset 5000",
		     unit_log_get());
	EXPECT_STREQ("[id 1236, offsets 4000]", unit_log_deferred(qdev));
	EXPECT_LT(mock_clock + 100, atomic64_read(&qdev->link_idle_time));

	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_pacer__no_deferred_packets)
{
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	qdev->homa_credit = -1000;

	homa_qdisc_pacer(qdev);
	EXPECT_EQ(0, atomic64_read(&qdev->link_idle_time));
	EXPECT_EQ(-1000, qdev->homa_credit);

	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_pacer__xmit_homa_packet_no_tcp)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;

	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[3], NULL, NULL));
	EXPECT_EQ(0, self->qdiscs[3]->q.qlen);
	mock_queue_index = 3;
	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 0, 1000));
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));
	qdev->homa_credit = -100;
	qdev->hnet->homa->qshared->homa_share = 40;

	unit_log_clear();
	EXPECT_EQ(1100, homa_qdisc_pacer(qdev));
	EXPECT_FALSE(homa_qdisc_any_deferred(qdev));
	EXPECT_STREQ("__dev_queue_xmit invoked for id 1234, offset 0",
		     unit_log_get());
	EXPECT_EQ(-65999, qdev->homa_credit);
	EXPECT_EQ(1, homa_metrics_per_cpu()->pacer_homa_packets);
	EXPECT_EQ(1100, homa_metrics_per_cpu()->pacer_homa_bytes);
	EXPECT_EQ(0, homa_metrics_per_cpu()->pacer_help_bytes);

	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_pacer__xmit_tcp_no_homa)
{
	struct homa_qdisc_dev *qdev;
	struct homa_qdisc *q;

	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[2], NULL, NULL));
	q = qdisc_priv(self->qdiscs[2]);
	q->ix = 2;
	mock_queue_index = 2;

	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					     1100));
	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					     1200));
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));
	qdev->homa_credit = 1000;
	qdev->hnet->homa->qshared->homa_share = 40;

	EXPECT_EQ(2500, homa_qdisc_pacer(qdev));
	EXPECT_FALSE(homa_qdisc_any_deferred(qdev));
	EXPECT_EQ(2, self->qdiscs[2]->q.qlen);
	EXPECT_EQ(52000, qdev->homa_credit);
	EXPECT_EQ(2, homa_metrics_per_cpu()->pacer_tcp_packets);
	EXPECT_EQ(2500, homa_metrics_per_cpu()->pacer_tcp_bytes);
	EXPECT_EQ(0, homa_metrics_per_cpu()->pacer_help_bytes);

	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_pacer__both_protocols_have_packets_choose_tcp)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;
	struct homa_qdisc *q;

	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[2], NULL, NULL));
	q = qdisc_priv(self->qdiscs[2]);
	q->ix = 2;
	mock_queue_index = 2;
	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[3], NULL, NULL));
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc);

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 0, 1000));
	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					     1100));
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));
	EXPECT_EQ(0, self->qdiscs[3]->q.qlen);
	qdev->homa_credit = -100;
	qdev->hnet->homa->qshared->homa_share = 40;

	/* Arrange for the the NIC queue to exceed its limit once the next
	 * packet is transmitted.
	 */
	atomic64_set(&qdev->link_idle_time, 1000000);
	qdev->hnet->homa->qshared->max_nic_est_backlog_cycles = 10000;
	mock_clock = 1000000 - 10000 + 100;

	unit_log_clear();
	homa_qdisc_pacer(qdev);
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));
	EXPECT_EQ(1, self->qdiscs[2]->q.qlen);
	EXPECT_STREQ("", unit_log_get());
	EXPECT_EQ(40*1200 - 100, qdev->homa_credit);
	EXPECT_EQ(1, homa_metrics_per_cpu()->pacer_tcp_packets);
	EXPECT_EQ(1200, homa_metrics_per_cpu()->pacer_tcp_bytes);
	EXPECT_EQ(0, homa_metrics_per_cpu()->pacer_help_bytes);

	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdisc_pacer__xmit_multiple_packets)
{
	struct homa_qdisc_dev *qdev;
	struct homa_qdisc *q;

	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[2], NULL, NULL));
	q = qdisc_priv(self->qdiscs[2]);
	q->ix = 2;
	mock_queue_index = 2;

	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					     1100));
	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					     1200));
	homa_qdisc_defer_tcp(q, mock_tcp_skb(&self->addr, &self->addr2, 5000,
					     1300));
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));
	qdev->hnet->homa->qshared->homa_share = 40;
	qdev->hnet->homa->qshared->max_nic_est_backlog_cycles = 100000;

	homa_qdisc_pacer(qdev);
	EXPECT_FALSE(homa_qdisc_any_deferred(qdev));
	EXPECT_EQ(3, self->qdiscs[2]->q.qlen);
	EXPECT_EQ(3, homa_metrics_per_cpu()->pacer_tcp_packets);
	EXPECT_EQ(3900, homa_metrics_per_cpu()->pacer_tcp_bytes);
	EXPECT_EQ(0, homa_metrics_per_cpu()->pacer_help_bytes);

	homa_qdisc_qdev_put(qdev);
}

TEST_F(homa_qdisc, homa_qdisc_pacer_check__enqueue_packet)
{
	struct homa_qdisc_dev *qdev, *qdev2;
	struct homa_rpc *crpc;

	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[3], NULL, NULL));
	EXPECT_EQ(0, self->qdiscs[3]->q.qlen);
	mock_queue_index = 3;

	/* Create 2 qdevs to verify that homa_qdisc_pacer_check loops over
	 * all qdevs.
	 */
	qdev2 = homa_qdisc_qdev_get(mock_dev(1, &self->homa));
	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc);
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 0, 1000));
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));

	atomic64_set(&qdev->link_idle_time, 20000);
	mock_clock = 15000;
	self->homa.qshared->max_nic_est_backlog_cycles = 12000;

	unit_log_clear();
	homa_qdisc_pacer_check(&self->homa);
	EXPECT_STREQ("__dev_queue_xmit invoked for id 1234, offset 0",
		     unit_log_get());
	EXPECT_FALSE(homa_qdisc_any_deferred(qdev));
	EXPECT_EQ(1100, homa_metrics_per_cpu()->pacer_help_bytes);
	EXPECT_EQ(1, homa_metrics_per_cpu()->pacer_checks);
	EXPECT_EQ(1, homa_metrics_per_cpu()->pacer_helps);

	homa_qdisc_qdev_put(qdev);
	homa_qdisc_qdev_put(qdev2);
	homa_net_destroy(mock_hnet(1, &self->homa));
}
TEST_F(homa_qdisc, homa_qdisc_pacer_check__no_deferred_rpcs)
{
	struct homa_qdisc_dev *qdev, *qdev2;

	/* Create 2 qdevs to verify that homa_qdisc_pacer_check loops over
	 * all qdevs.
	 */
	qdev2 = homa_qdisc_qdev_get(mock_dev(1, &self->homa));
	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[3], NULL, NULL));
	EXPECT_EQ(0, self->qdiscs[3]->q.qlen);

	atomic64_set(&qdev->link_idle_time, 20000);
	mock_clock = 15000;
	self->homa.qshared->max_nic_est_backlog_cycles = 12000;

	unit_log_clear();
	homa_qdisc_pacer_check(&self->homa);
	EXPECT_STREQ("", unit_log_get());
	EXPECT_FALSE(homa_qdisc_any_deferred(qdev));
	EXPECT_EQ(1, homa_metrics_per_cpu()->pacer_checks);
	EXPECT_EQ(0, homa_metrics_per_cpu()->pacer_helps);

	homa_qdisc_qdev_put(qdev);
	homa_qdisc_qdev_put(qdev2);
	homa_net_destroy(mock_hnet(1, &self->homa));
}
TEST_F(homa_qdisc, homa_qdisc_pacer_check__lag_not_long_enough)
{
	struct homa_qdisc_dev *qdev;
	struct homa_rpc *crpc;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	ASSERT_NE(NULL, crpc);
	EXPECT_EQ(0, homa_qdisc_init(self->qdiscs[3], NULL, NULL));
	EXPECT_EQ(0, self->qdiscs[3]->q.qlen);
	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 0, 1000));
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));

	atomic64_set(&qdev->link_idle_time, 20000);
	mock_clock = 13000;
	self->homa.qshared->max_nic_est_backlog_cycles = 12000;

	unit_log_clear();
	homa_qdisc_pacer_check(&self->homa);
	EXPECT_STREQ("", unit_log_get());
	EXPECT_TRUE(homa_qdisc_any_deferred(qdev));

	homa_qdisc_qdev_put(qdev);
}

TEST_F(homa_qdisc, homa_qdisc_refresh_from_dql__basics)
{
	struct homa_qdisc *q = init_qdisc(self->qdiscs[3]);

	atomic_set(&q->qdev->total_nic_queue, 1000);
	atomic_set(&q->qdev->nic_queues[3].length, 100);
	q->qdev->nic_queues[3].num_queued = 2000;
	self->qdiscs[3]->dev_queue->dql.num_completed = 1500;

	/* First call doesn't see this queue (out of range). */
	q->qdev->dev->real_num_tx_queues = 3;
	homa_qdisc_refresh_from_dql(q->qdev);
	EXPECT_EQ(100, atomic_read(&q->qdev->nic_queues[3].length));
	EXPECT_EQ(1000, atomic_read(&q->qdev->total_nic_queue));

	/* Second call updates the queue. */
	q->qdev->dev->real_num_tx_queues = 4;
	homa_qdisc_refresh_from_dql(q->qdev);
	EXPECT_EQ(500, atomic_read(&q->qdev->nic_queues[3].length));
	EXPECT_EQ(1400, atomic_read(&q->qdev->total_nic_queue));

	/* Third call advances completed again. */
	self->qdiscs[3]->dev_queue->dql.num_completed = 1800;
	homa_qdisc_refresh_from_dql(q->qdev);
	EXPECT_EQ(200, atomic_read(&q->qdev->nic_queues[3].length));
	EXPECT_EQ(1100, atomic_read(&q->qdev->total_nic_queue));
}
TEST_F(homa_qdisc, homa_qdisc_refresh_from_dql__skip_queue_with_zero_length_in_qdev)
{
	struct homa_qdisc *q1 = init_qdisc(self->qdiscs[1]);
	struct homa_qdisc *q2 = init_qdisc(self->qdiscs[2]);

	/* First queue has length 0, so it should be skipped. */
	atomic_set(&q1->qdev->total_nic_queue, 3000);
	q1->qdev->nic_queues[1].num_queued = 2000;
	self->qdiscs[1]->dev_queue->dql.num_completed = 1500;

	/* Second queue has nonzero length, so it will be processed. */
	q2->qdev->nic_queues[2].num_queued = 2000;
	atomic_set(&q2->qdev->nic_queues[2].length, 300);
	self->qdiscs[2]->dev_queue->dql.num_completed = 500;

	q1->qdev->dev->real_num_tx_queues = 4;
	homa_qdisc_refresh_from_dql(q1->qdev);
	EXPECT_EQ(0, atomic_read(&q1->qdev->nic_queues[1].length));
	EXPECT_EQ(1500, atomic_read(&q1->qdev->nic_queues[2].length));
	EXPECT_EQ(4200, atomic_read(&q1->qdev->total_nic_queue));
}

TEST_F(homa_qdisc, homa_qdev_update_sysctl__basics)
{
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_FALSE(IS_ERR(qdev));

	self->homa.link_mbps = 25000;
	mock_link_mbps = 8000;
	self->homa.qshared->max_link_usage = 90;
	self->homa.qshared->max_nic_queue_usecs = 50;
	qdev->srpt_bytes = -1000;
	homa_qdev_update_sysctl(qdev);
	EXPECT_EQ(8000, qdev->link_mbps);
	EXPECT_EQ(1165084, qdev->cycles_per_mibyte);
	EXPECT_EQ(50000, qdev->max_nic_queue_bytes);
	EXPECT_EQ(0, qdev->srpt_bytes);

	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdev_update_sysctl__cant_get_link_speed_from_dev)
{
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_FALSE(IS_ERR(qdev));

	self->homa.link_mbps = 16000;
	mock_link_mbps = 8000;
	mock_ethtool_ksettings_errors = 1;
	homa_qdev_update_sysctl(qdev);
	EXPECT_EQ(16000, qdev->link_mbps);
	EXPECT_EQ(529583, qdev->cycles_per_mibyte);

	homa_qdisc_qdev_put(qdev);
}
TEST_F(homa_qdisc, homa_qdev_update_sysctl__link_speed_unknown)
{
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	EXPECT_FALSE(IS_ERR(qdev));

	/* Some drivers, such as virtio_net, don't know the link speed. */
	self->homa.link_mbps = 16000;
	mock_link_mbps = SPEED_UNKNOWN;
	homa_qdev_update_sysctl(qdev);
	EXPECT_EQ(16000, qdev->link_mbps);
	EXPECT_EQ(529583, qdev->cycles_per_mibyte);

	homa_qdisc_qdev_put(qdev);
}

TEST_F(homa_qdisc, homa_qdisc_update_sysctl_deps__clamp_values)
{
	self->homa.qshared->max_nic_est_backlog_usecs = -100;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(0, self->homa.qshared->max_nic_est_backlog_usecs);

	self->homa.qshared->max_nic_queue_usecs = -100;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(0, self->homa.qshared->max_nic_queue_usecs);

	self->homa.qshared->fifo_fraction = 2000;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(500, self->homa.qshared->fifo_fraction);
	self->homa.qshared->fifo_fraction = -1;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(0, self->homa.qshared->fifo_fraction);

	self->homa.qshared->defer_min_bytes = -100;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(0, self->homa.qshared->defer_min_bytes);

	self->homa.qshared->homa_share = -100;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(0, self->homa.qshared->homa_share);
	self->homa.qshared->homa_share = 150;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(100, self->homa.qshared->homa_share);

	self->homa.qshared->max_link_usage = 4;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(5, self->homa.qshared->max_link_usage);
	self->homa.qshared->max_link_usage = 102;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(100, self->homa.qshared->max_link_usage);
}
TEST_F(homa_qdisc, homa_qdisc_update_sysctl_deps__fifo_fraction)
{
	self->homa.qshared->fifo_fraction = 500;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(1<<HOMA_FIFO_WEIGHT_SHIFT, self->homa.qshared->fifo_weight);

	self->homa.qshared->fifo_fraction = 200;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(4 * (1 << HOMA_FIFO_WEIGHT_SHIFT),
		  self->homa.qshared->fifo_weight);

	self->homa.qshared->fifo_fraction = 0;
	self->homa.qshared->fifo_weight = -1;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(-1, self->homa.qshared->fifo_weight);
}
TEST_F(homa_qdisc, homa_qdisc_update_sysctl_deps__max_nic_est_backlog_cycles)
{
	self->homa.qshared->max_nic_est_backlog_usecs = 6;
	self->homa.link_mbps = 10000;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(6000, self->homa.qshared->max_nic_est_backlog_cycles);
}
TEST_F(homa_qdisc, homa_qdisc_update_sysctl_deps__limit_homa_share)
{
	self->homa.qshared->homa_share = -1;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(0, self->homa.qshared->homa_share);

	self->homa.qshared->homa_share = 0;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(0, self->homa.qshared->homa_share);

	self->homa.qshared->homa_share = 100;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(100, self->homa.qshared->homa_share);

	self->homa.qshared->homa_share = 101;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(100, self->homa.qshared->homa_share);
}
TEST_F(homa_qdisc, homa_qdisc_update_sysctl_deps__limit_max_link_usage)
{
	self->homa.qshared->max_link_usage = 4;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(5, self->homa.qshared->max_link_usage);

	self->homa.qshared->max_link_usage = 6;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(6, self->homa.qshared->max_link_usage);

	self->homa.qshared->max_link_usage = 100;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(100, self->homa.qshared->max_link_usage);

	self->homa.qshared->max_link_usage = 101;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);
	EXPECT_EQ(100, self->homa.qshared->max_link_usage);
}
TEST_F(homa_qdisc, homa_qdisc_update_sysctl_deps__update_all_qdevs)
{
	struct Qdisc *qdisc = mock_alloc_qdisc(&mock_net_queue);
	struct netdev_queue txq2;
	struct net_device net_device2;
        struct homa_qdisc *q, *q2;
	struct Qdisc *qdisc2;

	/* qdisc has a net device that provides link speed; qdisc2, created
	 * below, has a net device that doesn't provide link speed, so it
	 * uses homa->link_mbps.
	 */
	memset(&txq2, 0, sizeof(txq2));
	memset(&net_device2, 0, sizeof(net_device2));
	txq2.dev = &net_device2;
	net_device2.nd_net.net = &mock_nets[0];
	qdisc2 = mock_alloc_qdisc(&txq2);

	self->homa.link_mbps = 16000;
	mock_link_mbps = 40000;

	EXPECT_EQ(0, homa_qdisc_init(qdisc, NULL, NULL));
	EXPECT_EQ(0, homa_qdisc_init(qdisc2, NULL, NULL));
	q = qdisc_priv(qdisc);
	q2 = qdisc_priv(qdisc2);
	EXPECT_EQ(40000, q->qdev->link_mbps);
	EXPECT_EQ(16000, q2->qdev->link_mbps);

	self->homa.link_mbps = 25000;
	mock_link_mbps = 8000;
	homa_qdisc_update_sysctl_deps(self->homa.qshared);

	EXPECT_EQ(8000, q->qdev->link_mbps);
	EXPECT_EQ(25000, q2->qdev->link_mbps);

	homa_qdisc_destroy(qdisc);
	kfree(qdisc);
	homa_qdisc_destroy(qdisc2);
	kfree(qdisc2);
}

/*-----------------------------------------------------
 * Inline functions in homa_qdisc.h
 *-----------------------------------------------------
 */

TEST_F(homa_qdisc, homa_qdisc_precedes__bytes_left)
{
	struct homa_rpc *crpc1, *crpc2, *crpc3;

	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	crpc3 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 4, 10000, 10000);

	crpc1->qrpc.tx_left = 5000;
	crpc2->qrpc.tx_left = 3000;
	crpc3->qrpc.tx_left = 7000;
	EXPECT_EQ(0, homa_qdisc_precedes(crpc1, crpc2));
	EXPECT_EQ(1, homa_qdisc_precedes(crpc1, crpc3));
}
TEST_F(homa_qdisc, homa_qdisc_precedes__init_time)
{
	struct homa_rpc *crpc1, *crpc2, *crpc3;

	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	crpc3 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 4, 10000, 10000);
	crpc1->msgout.init_time = 1000;
	crpc2->msgout.init_time = 500;
	crpc3->msgout.init_time = 2000;

	EXPECT_EQ(0, homa_qdisc_precedes(crpc1, crpc2));
	EXPECT_EQ(1, homa_qdisc_precedes(crpc1, crpc3));
}
TEST_F(homa_qdisc, homa_qdisc_precedes__rpc_struct_address)
{
	struct homa_rpc *crpc1, *crpc2, *crpc3;
	int result;

	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);
	crpc2 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 2, 10000, 10000);
	crpc3 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id + 4, 10000, 10000);

	if (crpc1 > crpc2)
		result = homa_qdisc_precedes(crpc1, crpc2);
	else
		result = homa_qdisc_precedes(crpc2, crpc1);
	EXPECT_EQ(0, result);
	if (crpc1 < crpc3)
		result = homa_qdisc_precedes(crpc1, crpc3);
	else
		result = homa_qdisc_precedes(crpc3, crpc1);
	EXPECT_EQ(1, result);
}

TEST_F(homa_qdisc, homa_qdisc_deferred_offset)
{
	struct homa_rpc *crpc;
	struct homa_qdisc_dev *qdev;

	qdev = homa_qdisc_qdev_get(self->dev);
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, &self->client_ip,
			        &self->server_ip, self->server_port,
			        self->client_id, 10000, 10000);

	EXPECT_EQ(-1, homa_qdisc_deferred_offset(crpc));

	homa_qdisc_defer_homa(qdev, new_test_skb(crpc, &self->addr,
						 &self->addr2, 5000, 1500));
	EXPECT_EQ(5000, homa_qdisc_deferred_offset(crpc));

	homa_qdisc_xmit_deferred_homa(qdev);
	EXPECT_EQ(-1, homa_qdisc_deferred_offset(crpc));

        homa_qdisc_qdev_put(qdev);
}