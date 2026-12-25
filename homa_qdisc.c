// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

/* This file implements a special-purpose queuing discipline for Homa,
 * which serves the following purposes:
 * - It paces output traffic so that queues do not build up in the NIC
 *   (they build up here instead).
 * - It implements the SRPT policy for Homa traffic (highest priority goes
 *   to the message with the fewest bytes remaining to transmit).
 * - It manages TCP traffic as well as Homa traffic, so that TCP doesn't
 *   create long NIC queues.
 * - When queues do build up, it balances output traffic between Homa and TCP.
 */

/* PACING:
 *
 * Preventing congestion in the NIC is essential for a proper implementation
 * of SRPT (otherwise a short message could get stuck behind a long message
 * in the NIC). The Linux DQL mechanism is inadequate for this purpose in
 * two ways. First, it allows large queues to accumulate in the NIC (100 usec
 * of delay or more). Second, when queues build up, Homa wants to know so
 * it can throttle long messages more than short ones in order to implement
 * SRPT. DQL provides no feedback to qdiscs; it simply stops the entire output
 * queue, throttling short and long messages alike. This nullifies Homa's
 * SRPT scheduler.
 *
 * This file uses two techniques to limit NIC queues to much lower occupancy
 * than DQL, while still maintaining full link throughput.
 *
 * First, it paces output traffic so that packets are passed to the NIC at
 * a data rate no more than the uplink bandwidth. It implements this by
 * keeping a variable qdev->link_idle_time, which is an estimate of when
 * the NIC will have finished transmitting all data that has been passed to
 * it (assuming transmission at full link speed). If this time gets too far
 * into the future (determined by the max_nic_est_backlog_usecs sysctl
 * variable) then Homa stops handing off packets to the NIC until link_idle_time
 * is no longer too far in the future.
 *
 * Unfortunately, this technique is not adequate by itself because NICs
 * cannot always transmit at full link bandwidth; for example, measurements
 * of Intel NICs in December 2025 showed NIC output as low as 80% of link
 * bandwidth even with a large backlog of (mixed-size) output packets. As a
 * result, with this approach alone NIC queues frequently build up
 * (measurements showed total NIC backlogs of 5 MB or more under high
 * network load, even with DQL). If the pacing rate is reduced to a level
 * where the NIC could always keep up, it would sacrifice link bandwidth in
 * situations where the NIC can transmit at closer to line rate.
 *
 * Thus Homa also uses a second approach, which is based on information
 * maintained by the dynamic queue limits mechanism (DQL). DQL keeps
 * counters for each netdev_queue that indicate how many bytes are in the
 * NIC's possession for each queue (i.e. packets that have been passed
 * to the NIC but not yet returned after transmission). If the total number of
 * outstanding bytes in the NIC exceeds a limit (determined by the
 * max_nic_queue_usecs sysctl parameter) then the NIC is considered
 * congested and Homa will stop queuing more packets until the congestion
 * subsides. This reduces worst-case total NIC queuing by 2-3x (as of
 * January 2026).
 *
 * It might seem that the second approach is sufficient by itself, so the
 * first approach is not needed. Unfortunately there can be a significant lag
 * (10's of usecs) between when a packet is transmitted and when the DQL
 * counters get updated. In order to keep the NIC running at line rate,
 * max_nic_queue_usecs must be high enough to cover that lag (40 usecs as
 * of May 2026); this means that outgoing packets can be queued for as much
 * as 40 usecs. In contrast, max_nic_est_backlog_usecs can be set to around
 * 5 usecs, which provides a much tighter bound on NIC queue length. Thus,
 * P99 latency for short packets is minimized with a dual approach:
 * max_nic_est_backlog_usecs keeps the NIC queue very short in the normal
 * case where the NIC can transmit at full link speed, and max_nic_queue_usecs
 * limits queue buildup in situations where the NIC can't transmit at full
 * link speed. Measurements in May 2026 indicate that disabling either of
 * these techniques increases P99 latency for short packets by 10-15%.
 *
 * There is one additional twist, which is that the rate limits above do
 * not apply to small packets. The reasons for this are explained in a comment
 * in homa_qdisc_enqueue.
 */

#include "homa_impl.h"
#include "homa_qdisc.h"
#include "homa_rpc.h"
#include "homa_udp_tunnel.h"
#include "timetrace.h"

#include <linux/ethtool.h>

/* Used to enable sysctl access to configuration parameters related to
 * homa_qdisc. The @data fields are actually offsets within a struct
 * homa_qdisc_shared; these are converted to pointers into a net-specific
 * struct homa later.
 */
#define OFFSET(field) ((void *)offsetof(struct homa_qdisc_shared, field))
static struct ctl_table homa_qdisc_ctl_table[] = {
	{
		.procname	= "max_nic_est_backlog_usecs",
		.data		= OFFSET(max_nic_est_backlog_usecs),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_qdisc_dointvec
	},
	{
		.procname	= "max_nic_queue_usecs",
		.data		= OFFSET(max_nic_queue_usecs),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_qdisc_dointvec
	},
	{
		.procname	= "pacer_fifo_fraction",
		.data		= OFFSET(fifo_fraction),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_qdisc_dointvec
	},
	{
		.procname	= "defer_min_bytes",
		.data		= OFFSET(defer_min_bytes),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_qdisc_dointvec
	},
	{
		.procname	= "homa_share",
		.data		= OFFSET(homa_share),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_qdisc_dointvec
	},
	{
		.procname	= "max_link_usage",
		.data		= OFFSET(max_link_usage),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_qdisc_dointvec
	},
};

static struct Qdisc_ops homa_qdisc_ops __read_mostly = {
	.id = "homa",
	.priv_size = sizeof(struct homa_qdisc),
	.enqueue = homa_qdisc_enqueue,
	.dequeue = qdisc_dequeue_head,
	.peek = qdisc_peek_head,
	.init = homa_qdisc_init,
	.reset = qdisc_reset_queue,
	.destroy = homa_qdisc_destroy,
	.owner = THIS_MODULE,
};

/**
 * homa_is_ip_and_homa() - Return true if @skb is an IPv4 or IPv6 packet
 * carrying Homa, false otherwise.
 * @skb:    Packet buffer to check.
 * Return:  see above.
 */
static inline bool homa_is_ip_and_homa(struct sk_buff *skb)
{
	int eth_prot, protocol;

	eth_prot = ntohs(skb_protocol(skb, true));
	if (eth_prot == ETH_P_IP)
		protocol = ip_hdr(skb)->protocol;
	else if (eth_prot == ETH_P_IPV6)
		protocol = ipv6_hdr(skb)->nexthdr;
	else
		return false;
	return homa_is_homa(skb, protocol);
}

/**
 * homa_qdisc_register() - Invoked when the Homa module is loaded; makes
 * the homa qdisc known to Linux.
 * Return:  0 for success or a negative errno if an error occurred.
 */
int homa_qdisc_register(void)
{
	return register_qdisc(&homa_qdisc_ops);
}

/**
 * homa_qdisc_unregister() - Invoked when the Homa module is about to be
 * unloaded: deletes all information related to the homa qdisc.
 */
void homa_qdisc_unregister(void)
{
	unregister_qdisc(&homa_qdisc_ops);
}

/**
 * homa_rcu_kfree() - Call kfree on a block of memory when it is safe to
 * do so from an RCU standpoint. If possible, the freeing is done
 * asynchronously.
 * @object:     Eventually invoke kfree on this.
 */
void homa_rcu_kfree(void *object)
{
	struct homa_rcu_kfreer *freer;

	freer = kmalloc(sizeof(*freer), GFP_KERNEL);
	if (!freer) {
		/* Can't allocate memory needed for asynchronous freeing,
		 * so free synchronously.
		 */
		UNIT_LOG("; ", "homa_rcu_kfree kmalloc failed");
		synchronize_rcu();
		kfree(object);
	} else {
		freer->object = object;
		call_rcu(&freer->rcu_head, homa_rcu_kfree_callback);
	}
}

/**
 * homa_rcu_kfree_callback() - This function is invoked by the RCU subsystem
 * when it safe to free an object previously passed to homa_rcu_kfree.
 * @head:     Points to the rcu_head member of a struct homa_rcu_kfreer.
 */
void homa_rcu_kfree_callback(struct rcu_head *head)
{
	struct homa_rcu_kfreer *freer;

	freer = container_of(head, struct homa_rcu_kfreer, rcu_head);
	kfree(freer->object);
	kfree(freer);
}

/**
 * homa_qdisc_shared_alloc() - Allocate and initialize a new homa_qdisc_shared
 * object.
 * Return:   The new object, or an ERR_PTR if an error occurred.
 */
struct homa_qdisc_shared *homa_qdisc_shared_alloc(void)
{
	struct homa_qdisc_shared *qshared;

	qshared = kzalloc(sizeof(*qshared), GFP_KERNEL);
	if (!qshared)
		return ERR_PTR(-ENOMEM);

	mutex_init(&qshared->mutex);
	INIT_LIST_HEAD(&qshared->qdevs);
	qshared->fifo_fraction = 50;
	qshared->max_nic_est_backlog_usecs = 5;
	qshared->max_nic_queue_usecs = 40;
	qshared->defer_min_bytes = 1000;
	qshared->homa_share = 50;
	qshared->max_link_usage = 99;
	qshared->sysctl_header = register_net_sysctl(&init_net, "net/homa",
						     homa_qdisc_ctl_table);
	if (!qshared->sysctl_header) {
		pr_err("couldn't register sysctl parameters for Homa qdisc\n");
		kfree(qshared);
		return ERR_PTR(-ENOMEM);
	}
	homa_qdisc_update_sysctl_deps(qshared);
	return qshared;
}

/**
 * homa_qdisc_shared_free() - Invoked when a struct homa is being freed;
 * releases information related to all the associated homa_qdiscs.
 * @qshared:    Information about homa_qdisc_devs associated with a
 *              particular struct homa.
 */
void homa_qdisc_shared_free(struct homa_qdisc_shared *qshared)
{
	struct homa_qdisc_dev *qdev;
	int stranded = 0;

	/* At this point no-one else besides us should ever access this object
	 * again, but lock it just to be safe.
	 */
	mutex_lock(&qshared->mutex);
	while (1) {
		qdev = list_first_or_null_rcu(&qshared->qdevs,
					      struct homa_qdisc_dev, links);
		if (!qdev)
			break;

		/* This code should never execute (all the qdevs should
		 * already have been deleted). We can't safely free the
		 * stranded qdevs, but at least stop their pacer threads to
		 * reduce the likelihood of dereferencing dangling pointers.
		 */
		stranded++;
		list_del_rcu(&qdev->links);
		INIT_LIST_HEAD(&qdev->links);
		kthread_stop(qdev->pacer_kthread);
		qdev->pacer_kthread = NULL;
	}
	if (stranded != 0)
		pr_err("homa_qdisc_devs_free found %d live qdevs (should have been none)\n",
		       stranded);

	if (qshared->sysctl_header) {
		unregister_net_sysctl_table(qshared->sysctl_header);
		qshared->sysctl_header = NULL;
	}
	mutex_unlock(&qshared->mutex);
	homa_rcu_kfree(qshared);
}

/**
 * homa_qdisc_qdev_get() - Find the homa_qdisc_dev to use for a particular
 * net_device and increment its reference count. Create a new one if there
 * isn't an existing one to use. Do this in an RCU-safe fashion.
 * @dev:      NIC that the homa_qdisc_dev will manage.
 * Return:    A pointer to the new homa_qdisc_dev, or a PTR_ERR errno.
 */
struct homa_qdisc_dev *homa_qdisc_qdev_get(struct net_device *dev)
{
	struct homa_qdisc_shared *qshared;
	struct homa_nic_queue *queues;
	struct homa_qdisc_dev *qdev;
	struct homa_net *hnet;
	int i;

	rcu_read_lock();
	hnet = homa_net(dev_net(dev));
	qshared = hnet->homa->qshared;
	list_for_each_entry_rcu(qdev, &qshared->qdevs, links) {
		if (qdev->dev == dev && refcount_inc_not_zero(&qdev->refs)) {
			rcu_read_unlock();
			return qdev;
		}
	}
	rcu_read_unlock();

	/* Must allocate a new homa_qdisc_dev (but must check again,
	 * after acquiring the mutex, in case someone else already
	 * created it).
	 */
	mutex_lock(&qshared->mutex);
	list_for_each_entry_rcu(qdev, &qshared->qdevs, links) {
		if (qdev->dev == dev && refcount_inc_not_zero(&qdev->refs)) {
			UNIT_LOG("; ", "race in homa_qdisc_qdev_get");
			goto done;
		}
	}

	qdev = kzalloc(sizeof(*qdev), GFP_KERNEL);
	if (!qdev) {
		qdev = ERR_PTR(-ENOMEM);
		goto done;
	}
	queues = kzalloc(dev->num_tx_queues * sizeof(*queues), GFP_KERNEL);
	if (!queues) {
		kfree(qdev);
		qdev = ERR_PTR(-ENOMEM);
		goto done;
	}
	qdev->dev = dev;
	qdev->hnet = hnet;
	refcount_set(&qdev->refs, 1);
	homa_qdev_update_sysctl(qdev);
	INIT_LIST_HEAD(&qdev->links);
	spin_lock_init(&qdev->defer_lock);
	qdev->deferred_rpcs = RB_ROOT_CACHED;
	INIT_LIST_HEAD(&qdev->deferred_qdiscs);
	qdev->next_qdisc = &qdev->deferred_qdiscs;
	qdev->nic_queues = queues;
	for (i = 0; i < dev->real_num_tx_queues; i++)
		qdev->nic_queues[i].num_queued = dev->_tx[i].dql.num_queued;
	init_waitqueue_head(&qdev->pacer_sleep);
	spin_lock_init(&qdev->pacer_mutex);

	qdev->pacer_kthread = kthread_run(homa_qdisc_pacer_main, qdev,
					  "homa_qdisc_pacer");
	if (IS_ERR(qdev->pacer_kthread)) {
		int error = PTR_ERR(qdev->pacer_kthread);

		pr_err("couldn't create homa qdisc pacer thread: error %d\n",
		       error);
		kfree(qdev->nic_queues);
		kfree(qdev);
		qdev = ERR_PTR(error);
		goto done;
	}
	list_add_rcu(&qdev->links, &qshared->qdevs);

done:
	mutex_unlock(&qshared->mutex);
	return qdev;
}

/**
 * homa_qdisc_qdev_put() - Decrement the reference count for a homa_qdisc_qdev
 * and free it if the count becomes zero.
 * @qdev:       Object to unreference.
 */
void homa_qdisc_qdev_put(struct homa_qdisc_dev *qdev)
{
	struct homa_qdisc_shared *qshared;

	if (!refcount_dec_and_test(&qdev->refs))
		return;

	/* Make this homa_qdisc_dev inaccessible, then schedule an RCU-safe
	 * free. Think carefully before you modify this code, to ensure that
	 * concurrent RCU scans of qshared->qdevs are safe.
	 */
	qshared = qdev->hnet->homa->qshared;
	mutex_lock(&qshared->mutex);
	list_del_rcu(&qdev->links);
	kthread_stop(qdev->pacer_kthread);
	qdev->pacer_kthread = NULL;
	call_rcu(&qdev->rcu_head, homa_qdisc_dev_callback);
	mutex_unlock(&qshared->mutex);
}

/**
 * homa_qdisc_dev_callback() - Invoked by the RCU subsystem when it is
 * safe to finish deleting a homa_qdisc_dev.
 * @head:    Pointer to the rcu_head field in a homa_qdisc_qdev.
 */
void homa_qdisc_dev_callback(struct rcu_head *head)
{
	struct homa_qdisc_dev *qdev;

	qdev = container_of(head, struct homa_qdisc_dev, rcu_head);
	homa_qdisc_free_homa(qdev);
	WARN_ON(!list_empty(&qdev->deferred_qdiscs));
	kfree(qdev->nic_queues);
	kfree(qdev);
}

/**
 * homa_qdisc_init() - Initialize a new instance of this queuing discipline.
 * @sch:      Qdisc to initialize.
 * @opt:      Options for this qdisc; not currently used.
 * @extack:   For reporting detailed information relating to errors; not used.
 * Return:    0 for success, otherwise a negative errno.
 */
int homa_qdisc_init(struct Qdisc *sch, struct nlattr *opt,
		    struct netlink_ext_ack *extack)
{
	struct homa_qdisc *q = qdisc_priv(sch);
	struct homa_qdisc_dev *qdev;
	int i;

	qdev = homa_qdisc_qdev_get(sch->dev_queue->dev);
	if (IS_ERR(qdev))
		return PTR_ERR(qdev);

	q->qdisc = sch;
	q->qdev = qdev;
	q->ix = -1;
	for (i = 0; i < qdev->dev->num_tx_queues; i++) {
		if (netdev_get_tx_queue(qdev->dev, i) == sch->dev_queue) {
			q->ix = i;
			break;
		}
	}
	skb_queue_head_init(&q->deferred_tcp);
	INIT_LIST_HEAD(&q->defer_links);

	sch->limit = 10 * 1024;
	return 0;
}

/**
 * homa_qdisc_destroy() - This function is invoked to perform final cleanup
 * before a qdisc is deleted.
 * @qdisc:      Qdisc that is being deleted.
 */
void homa_qdisc_destroy(struct Qdisc *qdisc)
{
	struct homa_qdisc *q = qdisc_priv(qdisc);

	qdisc_reset_queue(qdisc);

	homa_qdisc_lock_qdev(q->qdev);
	while (!skb_queue_empty(&q->deferred_tcp))
		kfree_skb_reason(__skb_dequeue(&q->deferred_tcp),
				 SKB_DROP_REASON_QDISC_DROP);
	if (q->qdev->next_qdisc == &q->defer_links)
		q->qdev->next_qdisc = q->defer_links.next;
	list_del_init(&q->defer_links);
	homa_qdisc_unlock_qdev(q->qdev);
	homa_qdisc_qdev_put(q->qdev);
}

/**
 * homa_qdisc_add_queued() - This function is invoked just before Homa
 * forwards a packet downward towards the NIC (it must be invoked *before*
 * the packet is actually handed off to the NIC). It incorporates info
 * about this packet into queue length information.
 * @qdev:    Our information about all the qdiscs for a device.
 * @skb:     Packet that is going to be transmitted.
 */
void homa_qdisc_add_queued(struct homa_qdisc_dev *qdev, struct sk_buff *skb)
{
	int dql_queued, queued, pending, old;
	struct homa_nic_queue *queue;
	struct dql *dql;

	queue = &qdev->nic_queues[skb_get_queue_mapping(skb)];
	dql = &qdev->dev->_tx[skb_get_queue_mapping(skb)].dql;
	dql_queued = READ_ONCE(dql->num_queued);
	queued = READ_ONCE(queue->num_queued);

	/* Check to see if queue->num_queued lags behind dql->num_queued
	 * (perhaps races in updates?); if so, correct it.
	 */
	if (after(dql_queued, queued)) {
		tt_record4("dql_queued (%d) ahead of queued (%d), diff %d, for qix %d\n",
			   dql_queued, queued, dql_queued - queued,
			   skb_get_queue_mapping(skb));
		queued = dql_queued;
	}
	queued += qdisc_pkt_len(skb);
	queue->num_queued = queued;
	pending = queued - READ_ONCE(dql->num_completed);
	old = atomic_xchg_relaxed(&queue->length, pending);
	atomic_add(pending - old, &qdev->total_nic_queue);
	if (pending != old)
		tt_record4("homa_qdisc_add_queued added %d to total_nic_queue, now %d, pending for qix %d now %d",
			   pending - old, atomic_read(&qdev->total_nic_queue),
			   skb_get_queue_mapping(skb), pending);
}

/**
 * homa_qdisc_set_gso_partial() - Adjust GSO flags and the UDP header (when
 * possible) to improve UDP segmentation performance.
 *
 * The motivating problem is that some devices (e.g. mlx5) support UDP
 * GSO only via GSO_PARTIAL, which means all segments in a GSO frame must
 * be full-size. If SKB_GSO_PARTIAL is not set in @skb, the stack calls
 * skb_segment in case a short final segment needs to be split off into a
 * separate packet; this adds about 1 μsec of overhead. If all of @skb's
 * segments are full-size that is unnecessary, so this function sets
 * SKB_GSO_PARTIAL to allow the packet to be passed directly to the NIC without
 * software segmentation. Ideally the flag should be set in homa_outgoing.c,
 * but that doesn't work because intermediate devices such as VLANs don't
 * support SKB_GSO_PARTIAL and would then segment the packet fully in software.
 * By the time we get here we are past all the intermediate devices, with
 * just the actual NIC hardware left.
 * @skb:   Homa packet to be transmitted on @dev.
 * @dev:   Device on which @skb will be transmitted.
 */
void homa_qdisc_set_gso_partial(struct sk_buff *skb, struct net_device *dev)
{
	struct skb_shared_info *shinfo = skb_shinfo(skb);
	struct udphdr *uh;
	__be16 newlen;
	int bytes;

	if (!(shinfo->gso_type & SKB_GSO_UDP_L4) ||
	    !(dev->gso_partial_features & NETIF_F_GSO_UDP_L4) ||
	    skb_header_cloned(skb))
		return;
	bytes = skb->len - skb_transport_offset(skb) - sizeof(*uh);
	if (bytes != shinfo->gso_segs * shinfo->gso_size)
		return;
	shinfo->gso_type |= SKB_GSO_PARTIAL;

	/* The NIC replicates the UDP header in each segment, so (as in
	 * __udp_gso_segment) it must hold the length of a single segment,
	 * and the pseudo-header checksum seed must match.
	 */
	uh = udp_hdr(skb);
	newlen = htons(sizeof(*uh) + shinfo->gso_size);
	uh->check = csum16_add(csum16_sub(uh->check, uh->len), newlen);
	uh->len = newlen;
}

/**
 * homa_qdisc_enqueue() - Invoked when a new packet becomes available for
 * transmission; this function determines whether to send it immediately
 * or defer it until the NIC queue subsides.
 * @skb:      Packet to eventually transmit.
 * @sch:      Qdisc via which to transmit @skb.
 * @to_free:  Used when dropping packets.
 */
int homa_qdisc_enqueue(struct sk_buff *skb, struct Qdisc *sch,
		       struct sk_buff **to_free)
{
	struct homa_qdisc *q = qdisc_priv(sch);
	struct homa_qdisc_dev *qdev = q->qdev;
	struct homa_qdisc_shared *qshared;
	struct homa_data_hdr *h;
	int max_backlog;
	int pkt_len;

	/* This function tries to transmit short packets immediately for both
	 * Homa and TCP, even when the NIC queue is long. We do this because
	 * (a) it reduces tail latency significantly for short packets,
	 * (b) there is no way to generate enough short packets to cause NIC
	 * queue buildup, and (c) the pacer's single thread doesn't have
	 * enough throughput to handle all the short packets at high load
	 * (whereas processing here happens concurrently on multiple cores).
	 */
	qshared = qdev->hnet->homa->qshared;
	pkt_len = qdisc_pkt_len(skb);
	if (!homa_is_ip_and_homa(skb)) {
		/* This is a TCP packet (or something else other than Homa).
		 * Defer short TCP packets only if they are in the same flow
		 * as a previously deferred packet for this qdisc.
		 */
		INC_METRIC(qdisc_tcp_packets, 1);
		if (pkt_len < qshared->defer_min_bytes) {
			if (skb_queue_empty(&q->deferred_tcp) ||
			    homa_qdisc_can_bypass(skb, q)) {
				homa_qdisc_update_link_idle(qdev, pkt_len, -1);
				goto enqueue;
			}
			homa_qdisc_defer_tcp(q, skb);
			return NET_XMIT_SUCCESS;
		}
		max_backlog = qshared->max_nic_est_backlog_cycles;
		if (atomic_read(&qdev->total_nic_queue) <=
		    qdev->max_nic_queue_bytes &&
		    !homa_qdisc_any_deferred(qdev) &&
		    homa_qdisc_update_link_idle(qdev, pkt_len, max_backlog))
			goto enqueue;
		homa_qdisc_defer_tcp(q, skb);
		return NET_XMIT_SUCCESS;
	}

	if (homa_qdisc_cb(skb)->dont_defer_skb == skb) {
		/* Reset dont_defer_skb in case the packet passes through
		 * another homa_qdisc (e.g. for a lower-level device).
		 */
		homa_qdisc_cb(skb)->dont_defer_skb = NULL;
		homa_qdisc_add_queued(qdev, skb);
		return qdisc_enqueue_tail(skb, sch);
	}
	homa_qdisc_set_gso_partial(skb, qdisc_dev(sch));

	/* For Homa packets it's important to use message length, not packet
	 * length when deciding whether to bypass the pacer. If packet
	 * length were used, then the short packet at the end of a long
	 * message might be transmitted when all the earlier packets in the
	 * message have been deferred, and the deferred packets might not be
	 * transmitted for a long time due to SRPT. In the meantime, the
	 * receiver will have reserved incoming for those packets. These
	 * reservations can pile up to the point where the receiver can't
	 * issue any grants, even though the "incoming" data isn't going to
	 * be transmitted anytime soon.
	 */
	h = homa_header(skb);
	if (h->common.type != DATA ||
	    ntohl(h->msg_length) < qshared->defer_min_bytes) {
		homa_qdisc_update_link_idle(qdev, pkt_len, -1);
		goto enqueue;
	}

	if (atomic_read(&qdev->total_nic_queue) <= qdev->max_nic_queue_bytes &&
	    !homa_qdisc_any_deferred(qdev) &&
	    homa_qdisc_update_link_idle(qdev, pkt_len,
					qshared->max_nic_est_backlog_cycles))
		goto enqueue;

	/* This packet needs to be deferred until the NIC queue has
	 * been drained a bit.
	 */
	tt_record3("homa_qdisc_enqueue deferring homa data packet for id %d, offset %d on qid %d",
		   be64_to_cpu(h->common.sender_id), ntohl(h->offset), q->ix);
	homa_qdisc_defer_homa(qdev, skb);
	return NET_XMIT_SUCCESS;

enqueue:
	if (homa_is_ip_and_homa(skb)) {
		h = homa_header(skb);
		if (h->common.type == DATA) {
			tt_record3("homa_qdisc_enqueue queuing homa data packet for id %d, offset %d on qid %d",
				   be64_to_cpu(h->common.sender_id),
				   ntohl(h->offset), q->ix);
		}
	} else {
		tt_record1("homa_qdisc_enqueue queuing non-homa packet, qid %d",
			   q->ix);
	}
	homa_qdisc_add_queued(qdev, skb);
	return qdisc_enqueue_tail(skb, sch);
}

/**
 * homa_qdisc_can_bypass() - Determine whether it is OK to transmit a given
 * TCP packet before those already deferred for a qdisc.
 * @skb:     New packet
 * @q:       Qdisc with deferred TCP packets
 * Return:   True if skb can be transmitted before the packets in @list
 *           without violating reordering rules.
 */
bool homa_qdisc_can_bypass(struct sk_buff *skb, struct homa_qdisc *q)
{
	struct sk_buff *skb2;
	__be32 daddr, daddr2;
	__be16 source, dest;
	bool result;
	int element;

	/* Collect information from skb. If it isn't a TCP packet then
	 * reordering constraints are unknown so deny reordering.
	 */
	if (skb->protocol == htons(ETH_P_IP)) {
		if (ip_hdr(skb)->protocol != IPPROTO_TCP)
			return false;
		daddr = ip_hdr(skb)->daddr;
	} else if (skb->protocol == htons(ETH_P_IPV6)) {
		if (ipv6_hdr(skb)->nexthdr != IPPROTO_TCP)
			return false;
		daddr = ipv6_hdr(skb)->daddr.in6_u.u6_addr32[0] ^
			ipv6_hdr(skb)->daddr.in6_u.u6_addr32[1] ^
			ipv6_hdr(skb)->daddr.in6_u.u6_addr32[2] ^
			ipv6_hdr(skb)->daddr.in6_u.u6_addr32[3];
	} else {
		return false;
	}

	/* If skb is an ack (i.e. no payload) then reordering is fine. */
	if ((skb->len - skb_transport_offset(skb) - tcp_hdrlen(skb)) == 0)
		return true;

	/* If any packets in the list are TCP packets on the same flow
	 * then deny reordering. The flow check is overconservative, in that
	 * it may sometimes deny even when the flows aren't the same.
	 */
	source = tcp_hdr(skb)->source;
	dest = tcp_hdr(skb)->dest;
	element = 0;
	result = true;
	homa_qdisc_lock_qdev(q->qdev);
	skb_queue_walk(&q->deferred_tcp, skb2) {
		element++;
		if (skb2->protocol == htons(ETH_P_IP)) {
			if (ip_hdr(skb2)->protocol != IPPROTO_TCP)
				continue;
			daddr2 = ip_hdr(skb2)->daddr;
		} else if (skb2->protocol == htons(ETH_P_IPV6)) {
			if (ipv6_hdr(skb2)->nexthdr != IPPROTO_TCP)
				continue;
			daddr2 = ipv6_hdr(skb2)->daddr.in6_u.u6_addr32[0] ^
				 ipv6_hdr(skb2)->daddr.in6_u.u6_addr32[1] ^
				 ipv6_hdr(skb2)->daddr.in6_u.u6_addr32[2] ^
				 ipv6_hdr(skb2)->daddr.in6_u.u6_addr32[3];

		} else {
			continue;
		}

		if (daddr == daddr2 && dest == tcp_hdr(skb2)->dest &&
		    source == tcp_hdr(skb2)->source) {
			result = false;
			break;
		}
	}
	homa_qdisc_unlock_qdev(q->qdev);
	return result;
}

/**
 * homa_qdisc_defer_tcp() - Add a non-Homa packet to the deferred list for
 * a qdisc.
 * @q:       Qdisc where the packet was submitted.
 * @skb:     Packet to defer (must not be a Homa packet).
 */
void homa_qdisc_defer_tcp(struct homa_qdisc *q, struct sk_buff *skb)
{
	struct homa_qdisc_dev *qdev = q->qdev;
	u64 now = homa_clock();

	tt_record_tcp("homa_qdisc deferring TCP packet from 0x%x to 0x%x, data bytes %d, seq/ack %u",
		      skb, ip_hdr(skb)->saddr, ip_hdr(skb)->daddr);

	homa_qdisc_lock_qdev(qdev);
	__skb_queue_tail(&q->deferred_tcp, skb);
	if (list_empty(&q->defer_links))
		list_add_tail(&q->defer_links, &qdev->deferred_qdiscs);
	if (qdev->last_defer)
		INC_METRIC(nic_backlog_cycles, now - qdev->last_defer);
	qdev->last_defer = now;
	homa_qdisc_unlock_qdev(qdev);
	wake_up_interruptible(&qdev->pacer_sleep);
}

/**
 * homa_qdisc_defer_homa() - Add a Homa packet to the deferred list for
 * a qdev.
 * @qdev:    Network device for which the packet should be enqueued.
 * @skb:     Packet to enqueue.
 */
void homa_qdisc_defer_homa(struct homa_qdisc_dev *qdev, struct sk_buff *skb)
{
	u64 now = homa_clock();
	struct homa_rpc *rpc;

	/* Must hold the RPC lock while queuing the RPC in the qdisc, in
	 * order to prevent concurrent deletion of the RPC.
	 */
	rpc = homa_rpc_find_from_skb(skb, false);
	if (!rpc) {
		/* RPC has ended; discard packet. */
		kfree_skb_reason(skb, SKB_DROP_REASON_NO_SOCKET);
		return;
	}

	homa_qdisc_lock_qdev(qdev);
	__skb_queue_tail(&rpc->qrpc.packets, skb);
	if (skb_queue_len(&rpc->qrpc.packets) == 1) {
		struct homa_data_hdr *h;
		int bytes_left;

		h = homa_header(skb);
		bytes_left = rpc->msgout.length - ntohl(h->offset);
		if (bytes_left < rpc->qrpc.tx_left)
			WRITE_ONCE(rpc->qrpc.tx_left, bytes_left);
		rpc->qrpc.qdev = qdev;
		homa_qdisc_insert_rb(qdev, rpc);
	}
	if (qdev->last_defer)
		INC_METRIC(nic_backlog_cycles, now - qdev->last_defer);
	qdev->last_defer = now;
	homa_qdisc_unlock_qdev(qdev);
	homa_rpc_unlock(rpc);
	wake_up_interruptible(&qdev->pacer_sleep);
}

/**
 * homa_qdisc_insert_rb() - Insert an RPC into the deferred_rpcs red-black
 * tree.
 * @qdev:    Network device for the RPC.
 * @rpc:     RPC to insert.
 */
void homa_qdisc_insert_rb(struct homa_qdisc_dev *qdev, struct homa_rpc *rpc)
{
	struct rb_node **new = &qdev->deferred_rpcs.rb_root.rb_node;
	struct rb_node *parent = NULL;
	struct homa_rpc *rpc2;
	bool leftmost = true;

	while (*new) {
		parent = *new;
		rpc2 = container_of(*new, struct homa_rpc, qrpc.rb_node);
		if (homa_qdisc_precedes(rpc, rpc2)) {
			new = &((*new)->rb_left);
		} else {
			new = &((*new)->rb_right);
			leftmost = false;
		}
	}

	/* Add new node and rebalance tree. */
	rb_link_node(&rpc->qrpc.rb_node, parent, new);
	rb_insert_color_cached(&rpc->qrpc.rb_node, &qdev->deferred_rpcs,
			       leftmost);

	if (qdev->oldest_rpc && rpc->msgout.init_time <
				qdev->oldest_rpc->msgout.init_time)
		qdev->oldest_rpc = rpc;
}

/**
 * homa_qdisc_xmit_deferred_tcp() - Transmit the "next" non-Homa packet
 * that has been deferred for a particular homa_qdisc_dev.
 * @qdev:     Device on which to transmit packet.
 * Return:    The number of bytes in the transmitted packet, or 0 if there
 *            were no deferred TCP packets.
 */
int homa_qdisc_xmit_deferred_tcp(struct homa_qdisc_dev *qdev)
{
	struct homa_qdisc *q;
	struct sk_buff *skb;
	struct Qdisc *qdisc;
	int pkt_len;

	/* When there are deferred TCP packets on multiple queues, we
	 * will cycle between the queues in round-robin style, transmitting
	 * one packet from each queue.  An earlier implementation kept all
	 * of the deferred TCP packets on a single global queue for the qdev
	 * and transmitted them in FIFO fashion. However, this resulted in
	 * head-of-line blocking where a short message for one queue could
	 * get stuck behind a long messaage for a different queue, resulting
	 * in high tail latency. With the round-robin approach, shorter
	 * messages get transmitted more quickly as long as they don't use
	 * the same NIC queue as a long message.
	 */

	homa_qdisc_lock_qdev(qdev);
	if (list_empty(&qdev->deferred_qdiscs)) {
		homa_qdisc_unlock_qdev(qdev);
		return 0;
	}
	if (qdev->next_qdisc == &qdev->deferred_qdiscs)
		q = list_first_entry(&qdev->deferred_qdiscs, struct homa_qdisc,
				     defer_links);
	else
		q = list_entry(qdev->next_qdisc, struct homa_qdisc,
			       defer_links);
	qdev->next_qdisc = q->defer_links.next;
	skb = __skb_dequeue(&q->deferred_tcp);
	if (skb_queue_empty(&q->deferred_tcp)) {
		list_del_init(&q->defer_links);
		if (!rb_first_cached(&qdev->deferred_rpcs) &&
		    list_empty(&qdev->deferred_qdiscs)) {
			INC_METRIC(nic_backlog_cycles,
				   homa_clock() - qdev->last_defer);
			qdev->last_defer = 0;
		}
	}
	homa_qdisc_unlock_qdev(qdev);

	pkt_len = qdisc_pkt_len(skb);
	homa_qdisc_update_link_idle(qdev, pkt_len, -1);
	if (ip_hdr(skb)->protocol == IPPROTO_TCP)
		tt_record_tcp("homa_qdisc_pacer requeued TCP packet from "
			"0x%x to 0x%x, data bytes %d, seq/ack %u",
			skb, ip_hdr(skb)->saddr, ip_hdr(skb)->daddr);
	homa_qdisc_add_queued(qdev, skb);

	/* Can't invoke dev_queue_xmit as for Homa packets, because it
	 * will choose a new output queue for the skb, which could result
	 * in undesirable packet reordering.
	 */
	qdisc = homa_qdisc_from_priv(q);
	spin_lock_bh(qdisc_lock(qdisc));
	qdisc_enqueue_tail(skb, qdisc);
	spin_unlock_bh(qdisc_lock(qdisc));
	__netif_schedule(qdisc);

	return pkt_len;
}

/**
 * homa_qdisc_get_oldest() - Find and return the oldest Homa RPC with deferred
 * packets for a qdev.
 * @qdev:    Info about deferred RPCs is stored here.
 * Return:   See above. NULL is returned if there are no deferred RPCs in qdev.
 */
struct homa_rpc *homa_qdisc_get_oldest(struct homa_qdisc_dev *qdev)
{
	struct rb_node *node;
	struct homa_rpc *rpc;
	u64 oldest_time;

	if (qdev->oldest_rpc)
		return qdev->oldest_rpc;
	qdev->oldest_rpc = NULL;
	oldest_time = ~0;

	for (node = rb_first_cached(&qdev->deferred_rpcs); node;
	     node = rb_next(node)) {
		rpc = container_of(node, struct homa_rpc, qrpc.rb_node);
		if (rpc->msgout.init_time < oldest_time) {
			oldest_time = rpc->msgout.init_time;
			qdev->oldest_rpc = rpc;
		}
	}
	return qdev->oldest_rpc;
}

/**
 * homa_qdisc_get_deferred_homa() - Return the highest-priority deferred Homa
 * packet and dequeue it from the structures that manage deferred packets.
 * @qdev:    Info about deferred packets is stored here.
 * Return:   The next packet to transmit, or NULL if there are no deferred
 *           Homa packets.
 */
struct sk_buff *homa_qdisc_get_deferred_homa(struct homa_qdisc_dev *qdev)
{
	struct homa_rpc_qdisc *qrpc;
	struct homa_data_hdr *h;
	struct homa_rpc *rpc;
	struct rb_node *node;
	struct sk_buff *skb;
	bool fifo = false;
	int bytes_left;

	homa_qdisc_lock_qdev(qdev);
	node = rb_first_cached(&qdev->deferred_rpcs);
	if (!node) {
		homa_qdisc_unlock_qdev(qdev);
		return NULL;
	}
	qrpc = container_of(node, struct homa_rpc_qdisc, rb_node);
	rpc = container_of(qrpc, struct homa_rpc, qrpc);
	if (qdev->srpt_bytes <= 0 &&
	    qdev->hnet->homa->qshared->fifo_fraction != 0) {
		fifo = true;
		rpc = homa_qdisc_get_oldest(qdev);
		qrpc = &rpc->qrpc;
		node = &qrpc->rb_node;
	}
	/* qdev->defer_lock protects all mutations of this packet queue. */
	skb = __skb_dequeue(&qrpc->packets);
	if (skb_queue_len(&qrpc->packets) == 0) {
		rb_erase_cached(node, &qdev->deferred_rpcs);
		if (rpc == qdev->oldest_rpc)
			qdev->oldest_rpc = NULL;
	}

	/* Update qrpc->tx_left and qdev->srpt_bytes. This can increase the
	 * priority of the RPC in qdev->deferred_rpcs; if this is the FIFO RPC
	 * then we have to remove it from the tree and reinsert it to make
	 * sure it's in the right position (if this isn't the FIFO RPC then
	 * it's position won't change because it is already highest priority).
	 */
	h = homa_header(skb);
	bytes_left = rpc->msgout.length - (ntohl(h->offset) +
					   homa_msg_bytes(skb));
	if (bytes_left < qrpc->tx_left)
		WRITE_ONCE(qrpc->tx_left, bytes_left);
	if (fifo) {
		if (skb_queue_len(&qrpc->packets) > 0) {
			rb_erase_cached(node, &qdev->deferred_rpcs);
			homa_qdisc_insert_rb(qdev, rpc);
		}
		qdev->srpt_bytes += (qdisc_pkt_len(skb) *
				     qdev->hnet->homa->qshared->fifo_weight) >>
				     HOMA_FIFO_WEIGHT_SHIFT;
		INC_METRIC(pacer_fifo_bytes, qdisc_pkt_len(skb));
	} else {
		qdev->srpt_bytes -= qdisc_pkt_len(skb);
	}

	if (!rb_first_cached(&qdev->deferred_rpcs) &&
	    list_empty(&qdev->deferred_qdiscs)) {
		INC_METRIC(nic_backlog_cycles, homa_clock() - qdev->last_defer);
		qdev->last_defer = 0;
	}
	homa_qdisc_unlock_qdev(qdev);
	return skb;
}

/**
 * homa_qdisc_xmit_deferred_homa() - Transmit the highest-priority deferred
 * Homa packet and dequeue it from the structures that manage deferred packets.
 * @qdev:    Info about deferred packets is stored here.
 * Return:   The number of bytes in the transmitted packet (including headers)
 *           or 0 if there were no deferred Homa packets.
 */
int homa_qdisc_xmit_deferred_homa(struct homa_qdisc_dev *qdev)
{
	struct homa_data_hdr *h;
	struct sk_buff *skb;
	int pkt_len;

	skb = homa_qdisc_get_deferred_homa(qdev);
	if (!skb)
		return 0;

	pkt_len = qdisc_pkt_len(skb);
	homa_qdisc_update_link_idle(qdev, pkt_len, -1);
	h = homa_header(skb);
	tt_record2("homa_qdisc_pacer queuing homa data packet for id %d, offset %d",
		   be64_to_cpu(h->common.sender_id), ntohl(h->offset));

	/* Run the packet through dev_queue_xmit again to transmit it;
	 * this means it will pass through homa_disc_enqueue again, but
	 * homa_qdisc_enqueue will see dont_defer_skb and pass it along
	 * without additional deferral. We call dev_queue_xmit rather
	 * than enqueuing the packet and calling __netif_schedule (as in
	 * homa_qdisc_xmit_deferred_tcp) so that the packet is transmitted
	 * immediately. The __netif_schedule approach runs the qdisc
	 * asynchronously, which means it won't run until other SoftIRQ
	 * handlers complete. This can result in significant delays in
	 * getting the packet out, which can then cause multiple output
	 * packets to bunch up, creating undesirable queues in the NIC.
	 */
	homa_qdisc_cb(skb)->dont_defer_skb = skb;
	dev_queue_xmit(skb);
	return pkt_len;
}

/**
 * homa_qdisc_free_homa() - Free all of the Homa packets that have been
 * deferred for @qdev.
 * @qdev:   Object whose @homa_deferred list should be emptied.
 */
void homa_qdisc_free_homa(struct homa_qdisc_dev *qdev)
{
	struct sk_buff *skb;

	while (1) {
		skb = homa_qdisc_get_deferred_homa(qdev);
		if (!skb)
			break;
		kfree_skb_reason(skb, SKB_DROP_REASON_QUEUE_PURGE);
	}
}

/**
 * homa_qdisc_flush_rpc() - If an RPC has any packets queued here,
 * unqueue them and free them (they will not be transmitted).
 * @rpc:   RPC whose deferred packets should be freed. Caller must
 *         ensure that there will be no concurrent access to this; normally
 *         the RPC is dead when this function is called.
 */
void homa_qdisc_flush_rpc(struct homa_rpc *rpc)
	__must_hold(rpc->bucket->lock)
{
	struct homa_qdisc_dev *qdev = rpc->qrpc.qdev;
	struct sk_buff_head packets;
	struct sk_buff *skb;

	if (!qdev)
		return;

	__skb_queue_head_init(&packets);
	INC_METRIC(qdisc_flushes, 1);
	homa_qdisc_lock_qdev(qdev);
	if (skb_queue_len(&rpc->qrpc.packets) > 0) {
		/* Remove the RPC from the table of deferred RPCs. */
		rb_erase_cached(&rpc->qrpc.rb_node, &qdev->deferred_rpcs);
		if (rpc == qdev->oldest_rpc)
			qdev->oldest_rpc = NULL;

		/* Detach the packets while holding qdev->defer_lock. The local
		 * queue is private, so freeing it needs no queue lock.
		 */
		skb_queue_splice_init(&rpc->qrpc.packets, &packets);

		if (!rb_first_cached(&qdev->deferred_rpcs) &&
		    list_empty(&qdev->deferred_qdiscs)) {
			INC_METRIC(nic_backlog_cycles, homa_clock() - qdev->last_defer);
			qdev->last_defer = 0;
		}
	}
	homa_qdisc_unlock_qdev(qdev);
	while ((skb = __skb_dequeue(&packets)) != NULL)
		kfree_skb_reason(skb, SKB_DROP_REASON_NO_SOCKET);
}

/**
 * homa_qdisc_update_link_idle() - This function is invoked before transmitting
 * a packet. If the current NIC queue length is no more than @max_queue_cycles
 * then it updates @qdev->link_idle_time to include @bytes; otherwise it does
 * nothing.
 * @qdev:              Information about the device.
 * @bytes:             Size of a packet that is about to be transmitted;
 *                     includes all headers out through the Ethernet header,
 *                     but not additional overhead such as CRC and gap
 *                     between packets.
 * @max_queue_cycles:  If it will take longer than this amount of time for
 *                     previously queued bytes to be transmitted, then don't
 *                     update @qdev->link_idle_time. A negative value means
 *                     any length queue is OK.
 * Return:             Nonzero if @qdev->link_idle_time was updated, false
 *                     if the queue was too long.
 */
int homa_qdisc_update_link_idle(struct homa_qdisc_dev *qdev, int bytes,
				int max_queue_cycles)
{
	u64 idle, new_idle, clock, cycles_for_packet;

	cycles_for_packet = qdev->cycles_per_mibyte;
	cycles_for_packet = (cycles_for_packet *
			     (bytes + HOMA_ETH_FRAME_OVERHEAD)) >> 20;

	/* The following loop may be executed multiple times if there
	 * are conflicting updates to qdev->link_idle_time.
	 */
	while (1) {
		clock = homa_clock();
		idle = atomic64_read(&qdev->link_idle_time);
		if (idle < clock) {
			new_idle = clock + cycles_for_packet;
		} else {
			if (max_queue_cycles >= 0 && (idle - clock) >
						     max_queue_cycles)
				return 0;
			new_idle = idle + cycles_for_packet;
		}

		if (atomic64_cmpxchg_relaxed(&qdev->link_idle_time, idle,
					     new_idle) == idle)
			break;
		INC_METRIC(idle_time_conflicts, 1);
	}
	return 1;
}

/**
 * homa_qdisc_pacer_main() - Top-level function for a device-specific
 * thread that is responsible for transmitting deferred packets on that
 * device.
 * @device:  Pointer to a struct homa_qdisc_dev.
 * Return:   Always 0.
 */
int homa_qdisc_pacer_main(void *device)
{
	struct homa_qdisc_dev *qdev = device;
	int status;
	u64 start;

	while (1) {
		if (kthread_should_stop())
			break;
		start = homa_clock();
		homa_qdisc_pacer(qdev);
		INC_METRIC(pacer_cycles, homa_clock() - start);

		if (homa_qdisc_any_deferred(qdev)) {
			/* There are more packets to transmit (the NIC queue
			 * must be full); call the pacer again, but first
			 * give other threads a chance to run (otherwise
			 * low-level packet processing such as softirq could
			 * starve).
			 */
			schedule();
			continue;
		}

		tt_record("homa_qdisc pacer sleeping");
		status = wait_event_interruptible(qdev->pacer_sleep,
						  kthread_should_stop() ||
						  homa_qdisc_any_deferred(qdev));
		tt_record1("homa_qdisc pacer woke up with status %d", status);
		if (status != 0 && status != -ERESTARTSYS)
			break;
	}
	return 0;
}

/**
 * homa_qdisc_pacer() - Transmit a few packets from the homa_deferred and
 * tcp_deferred lists if the NIC isn't congested. There may still be
 * deferred packets when this function returns.
 *
 * Note: this function may be invoked from places other than
 * homa_qdisc_pacer_main. The reason for this is that (as of 10/2019)
 * Linux's thread scheduler is unpredictable and could neglect the thread
 * for long periods of time (e.g., because it is assigned to the same
 * CPU as a busy interrupt handler). This can result in poor utilization
 * of the network link. So, this method gets invoked from other places as
 * well, to increase the likelihood that we keep the link busy. Those other
 * invocations are not guaranteed to happen, so the pacer thread provides a
 * backstop.
 * @qdev:       The device on which to transmit.
 * Return:      The number of bytes transmitted.
 */
int homa_qdisc_pacer(struct homa_qdisc_dev *qdev)
{
	int i, xmit_bytes, max_cycles;
	int result = 0;

	/* Make sure only one instance of this function executes at a
	 * time.
	 */
	if (!spin_trylock_bh(&qdev->pacer_mutex))
		return 0;

	/* Each iteration through the following loop sends one packet. We
	 * limit the number of passes through this loop in order to cap the
	 * time spent in one call to this function (see note in
	 * homa_qdisc_pacer_main about interfering with softirq handlers).
	 */
	max_cycles = qdev->hnet->homa->qshared->max_nic_est_backlog_cycles;
	for (i = 0; i < 5; i++) {
		u64 idle_time, now;

		/* Return if the NIC is congested using either of the two
		 * approaches described in the PACING comment at the top
		 * of this file.
		 */
		now = homa_clock();
		idle_time = atomic64_read(&qdev->link_idle_time);
		if (idle_time > now + max_cycles)
			goto done;

		if (atomic_read(&qdev->total_nic_queue) >
		    qdev->max_nic_queue_bytes) {
			int delta;

			/* The NIC appears to be congested; refresh our
			 * info about queue lengths and check again.
			 */
			if (qdev->congest_start == 0)
				qdev->congest_start = now;
			homa_qdisc_refresh_from_dql(qdev);
			if (atomic_read(&qdev->total_nic_queue) >
			    qdev->max_nic_queue_bytes)
				goto done;
			delta = homa_clock() - qdev->congest_start;
			INC_METRIC(nic_congest_cycles, delta);
			tt_record1("homa_qdisc_pacer stalled for %d cycles because of total_nic_queue limit",
				   delta);
			qdev->congest_start = 0;
		}

		/* See if the pacer stalled to the point where the NIC queue
		 * underflowed and bandwidth was lost. Note: this will not
		 * detect long lags in transmitting the first deferred packet
		 * after the pacer has been completely caught up.
		 */
		if (idle_time < now && qdev->unfinished) {
			INC_METRIC(pacer_bubble_cycles, now - idle_time);
			tt_record3("homa_qdisc_pacer bubble: %d cycles, homa_pending %d, tcp_pending %d",
				   now - idle_time,
				   rb_first_cached(&qdev->deferred_rpcs) !=
				   NULL, !list_empty(&qdev->deferred_qdiscs));
		}

		/* Decide whether to transmit a Homa or TCP packet. If
		 * only one protocol has packets, reset homa_credit to
		 * prevent negative credit buildup for the protocol
		 * with packets.
		 */
		if (list_empty(&qdev->deferred_qdiscs)) {
			if (!rb_first_cached(&qdev->deferred_rpcs))
				break;
			qdev->homa_credit = 1;
		} else if (!rb_first_cached(&qdev->deferred_rpcs)) {
			qdev->homa_credit = 0;
		}
		if (qdev->homa_credit > 0) {
			xmit_bytes = homa_qdisc_xmit_deferred_homa(qdev);
			if (xmit_bytes > 0) {
				INC_METRIC(pacer_homa_packets, 1);
				INC_METRIC(pacer_homa_bytes, xmit_bytes);
				qdev->homa_credit -= xmit_bytes * (100 -
					qdev->hnet->homa->qshared->homa_share);
			}
		} else {
			xmit_bytes = homa_qdisc_xmit_deferred_tcp(qdev);
			if (xmit_bytes > 0) {
				INC_METRIC(pacer_tcp_packets, 1);
				INC_METRIC(pacer_tcp_bytes, xmit_bytes);
				qdev->homa_credit += xmit_bytes *
					qdev->hnet->homa->qshared->homa_share;
			}
		}
		result += xmit_bytes;
		INC_METRIC(pacer_xmit_cycles, homa_clock() - now);
	}
done:
	qdev->unfinished = homa_qdisc_any_deferred(qdev);
	spin_unlock_bh(&qdev->pacer_mutex);
	return result;
}

/**
 * homa_qdisc_pacer_check() - Check whether any of the homa_qdisc pacer
 * threads associated with @homa have fallen behind (e.g. because they
 * got descheduled by Linux). If so, call the pacer directly to transmit
 * deferred packets.
 * @homa:       Overall information about the Homa transport; used to find
 *              homa_qdisc_devs to check.
 */
void homa_qdisc_pacer_check(struct homa *homa)
{
	struct homa_qdisc_dev *qdev;
	u64 now = homa_clock();
	int max_cycles;
	int xmit_bytes;

	INC_METRIC(pacer_checks, 1);
	max_cycles = homa->qshared->max_nic_est_backlog_cycles;
	rcu_read_lock();
	list_for_each_entry_rcu(qdev, &homa->qshared->qdevs, links) {
		if (!homa_qdisc_any_deferred(qdev))
			continue;

		/* The ">> 1" means that we only help out if the NIC queue has
		 * dropped below half of its maximum allowed capacity. This
		 * gives the pacer thread the first shot at queuing new
		 * packets.
		 */
		if (now + (max_cycles >> 1) <
		    atomic64_read(&qdev->link_idle_time))
			continue;
		INC_METRIC(pacer_helps, 1);
		xmit_bytes = homa_qdisc_pacer(qdev);
		tt_record1("homa_qdisc_pacer_check transmitted %d bytes",
			   xmit_bytes);
		INC_METRIC(pacer_help_bytes, xmit_bytes);
	}
	rcu_read_unlock();
}

/**
 * homa_qdisc_refresh_from_dql() - Read completion information from DQL
 * for all of the queues for a device and use that to update our estimate
 * of total queued bytes. This function is needed because we have no
 * reliable way of being notified when packets are returned by the NIC
 * after transmission. Thus this function must be called to scan all of the
 * queues and collect the latest information about completions.
 * @qdev:    Homa's information about the device.
 */
void homa_qdisc_refresh_from_dql(struct homa_qdisc_dev *qdev)
{
	struct homa_nic_queue *queue;
	int pending, old, i;
	int num_updates = 0;
	int recovered = 0;
	struct dql *dql;

	for (i = 0; i < qdev->dev->real_num_tx_queues; i++) {
		queue = &qdev->nic_queues[i];
		if (atomic_read(&queue->length) == 0)
			continue;
		dql = &qdev->dev->_tx[i].dql;
		pending = READ_ONCE(queue->num_queued) -
			  READ_ONCE(dql->num_completed);
		old = atomic_xchg_relaxed(&queue->length, pending);
		atomic_add(pending - old, &qdev->total_nic_queue);
		if (pending - old != 0) {
			recovered += old - pending;
			num_updates++;
		}
	}
}

/**
 * homa_qdisc_dointvec() - This function is a wrapper around proc_dointvec. It
 * is invoked to read and write pacer-related sysctl values.
 * @table:    sysctl table describing value to be read or written.
 * @write:    Nonzero if writing to the sysctl, zero if reading.
 * @buffer:   Address in kernel space of the input/output data.
 * @lenp:     Points to available space in buffer; must be modified to hold
 *            number of bytes actually read or written.
 * @ppos:     File pointer; must be incremented by number of bytes read
 *            or written.
 *
 * Return: 0 for success, nonzero for error.
 */
int homa_qdisc_dointvec(const struct ctl_table *table, int write,
			void *buffer, size_t *lenp, loff_t *ppos)
{
	struct homa_qdisc_shared *qshared;
	struct ctl_table table_copy;
	int result;

	qshared = homa_net(current->nsproxy->net_ns)->homa->qshared;

	/* Generate a new ctl_table that refers to a field in the
	 * net-specific struct homa.
	 */
	table_copy = *table;
	table_copy.data = ((char *)qshared) + (uintptr_t)table_copy.data;

	result = proc_dointvec(&table_copy, write, buffer, lenp, ppos);
	if (write)
		homa_qdisc_update_sysctl_deps(qshared);
	return result;
}

/**
 * homa_qdev_update_sysctl() - Recompute information in a homa_qdisc_dev
 * that depends on sysctl parameters.
 * @qdev:    Update information here that depends on sysctl values.
 */
void homa_qdev_update_sysctl(struct homa_qdisc_dev *qdev)
{
	struct ethtool_link_ksettings ksettings;
	struct homa *homa = qdev->hnet->homa;
	const struct ethtool_ops *ops;
	u64 tmp, tmp2;

	qdev->link_mbps = homa->link_mbps;
	ops = qdev->dev->ethtool_ops;
	if (ops && ops->get_link_ksettings) {
		if (ops->get_link_ksettings(qdev->dev, &ksettings) == 0 &&
		    ksettings.base.speed != 0 &&
		    ksettings.base.speed != SPEED_UNKNOWN)
			qdev->link_mbps = ksettings.base.speed;
	}

	/* Must reset srpt_bytes: if qshared->fifo_fraction was previously
	 * zero, srpt_bytes could be an enormous negative number. Without
	 * a reset, the pacer could transmit exclusively FIFO for a long time.
	 */
	qdev->srpt_bytes = 0;

	/* Compute cycles_per_mibyte based on the link speed (mibytes/sec)
	 * and max_link_usage:
	 *
	 *                                            cycles/sec
	 * cycles/mibyte =    (100/max_link_usage) * -------------
	 *                                            mibytes/sec
	 *
	 *                             100 * homa_clock_khz() * 1000
	 *               =    --------------------------------------------------
	 *                    max_link_usage * link_mbps * (1000000 / 1<<20) / 8
	 *
	 *                         8 * homa_clock_khz()        1<<20
	 *               =    ----------------------------- * -------
	 *                      max_link_usage * link_mbps      10
	 */
	tmp = 8ULL * homa_clock_khz();
	tmp <<= 20;
	tmp2 = 10ULL * homa->qshared->max_link_usage * qdev->link_mbps;
	do_div(tmp, tmp2);
	qdev->cycles_per_mibyte = tmp;

	qdev->max_nic_queue_bytes = (homa->qshared->max_nic_queue_usecs *
				     qdev->link_mbps) >> 3;
}

/**
 * homa_qdisc_update_sysctl_deps() - Update any qdisc fields that depend
 * on values set by sysctl. This function is invoked anytime a qdisc sysctl
 * value is updated.
 * @qshared:   Qdisc data to update.
 */
void homa_qdisc_update_sysctl_deps(struct homa_qdisc_shared *qshared)
{
	struct homa_qdisc_dev *qdev;
	u64 tmp;

	/* Clamp values to safe ranges. */
	if (qshared->max_nic_est_backlog_usecs < 0)
		qshared->max_nic_est_backlog_usecs = 0;
	if (qshared->max_nic_queue_usecs < 0)
		qshared->max_nic_queue_usecs = 0;
	if (qshared->fifo_fraction > 500)
		qshared->fifo_fraction = 500;
	if (qshared->fifo_fraction < 0)
		qshared->fifo_fraction = 0;
	if (qshared->defer_min_bytes < 0)
		qshared->defer_min_bytes = 0;
	if (qshared->homa_share < 0)
		qshared->homa_share = 0;
	if (qshared->homa_share > 100)
		qshared->homa_share = 100;
	if (qshared->max_link_usage < 5)
		qshared->max_link_usage = 5;
	if (qshared->max_link_usage > 100)
		qshared->max_link_usage = 100;

	if (qshared->fifo_fraction > 0) {
		tmp = (1000 - qshared->fifo_fraction) << HOMA_FIFO_WEIGHT_SHIFT;
		do_div(tmp, qshared->fifo_fraction);
		qshared->fifo_weight = tmp;
	}

	qshared->max_nic_est_backlog_cycles = homa_ns_to_cycles(1000 *
			qshared->max_nic_est_backlog_usecs);

	/* Use a mutex rather than RCU to prevent qdev deletion while we
	 * traverse the list. This is more expensive, but RCU isn't safe
	 * because homa_qdev_update_sysctl may block (and efficiency isn't
	 * paramount here).
	 */
	mutex_lock(&qshared->mutex);
	list_for_each_entry_rcu(qdev, &qshared->qdevs, links)
		homa_qdev_update_sysctl(qdev);
	mutex_unlock(&qshared->mutex);
}

/**
 * homa_qdisc_lock_qdev_slow() - This function implements the slow path for
 * acquiring athe lock for a homa_qdisc_dev. It is invoked when a lock isn't
 * immediately available. It waits for the lock, but also records statistics
 * about the waiting time.
 * @qdev:   Acquire the defer lock for this struct.
 */
void homa_qdisc_lock_qdev_slow(struct homa_qdisc_dev *qdev)
	__acquires(qdev->defer_lock)
{
	u64 start = homa_clock();

	tt_record("beginning wait for homa_qdisc_dev->defer_lock");
	spin_lock_bh(&qdev->defer_lock);
	tt_record("ending wait for homa_qdisc_dev->defer_lock");
	INC_METRIC(qdisc_lock_misses, 1);
	INC_METRIC(qdisc_lock_miss_cycles, homa_clock() - start);
}
