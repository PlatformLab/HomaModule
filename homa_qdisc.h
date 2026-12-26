/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+ */

/* This file contains definitions related to Homa's special-purpose
 * queuing discipline
 */

#include "homa_rpc.h"

#ifdef __UNIT_TEST__
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-variable"
#endif /* __UNIT_TEST__ */
#include <net/sch_generic.h>
#ifdef __UNIT_TEST__
#pragma GCC diagnostic pop
#endif /* __UNIT_TEST__ */

#ifndef __UNIT_TEST__
#include <linux/rbtree.h>
#else
#include "rbtree.h"
#endif /* __UNIT_TEST__ */
#include <net/pkt_sched.h>

#ifndef _HOMA_QDISC_H
#define _HOMA_QDISC_H

/**
 * struct homa_qdisc_skb_cb - Homa's private information for a packet that
 * is passing through a homa_qdisc. It is stored in qdisc_skb_cb(skb)->data,
 * which is reserved for the qdisc that currently owns the packet; it is
 * only meaningful from the time a packet reaches homa_qdisc_enqueue until
 * the packet leaves the qdisc. Use homa_qdisc_cb() to access it.
 */
struct homa_qdisc_skb_cb {
	/**
	 * @dont_defer_skb: If this field holds the address of the skb
	 * itself, it means the pacer is transmitting the packet after
	 * deferring it, so homa_qdisc_enqueue should pass it along without
	 * considering NIC congestion. An address is used rather than a boolean
	 * because this memory is not initialized when a packet first arrives
	 * at the qdisc (it holds leftovers from the IP layer, which also uses
	 * skb->cb); those leftovers will not match the skb's own address.
	 */
	struct sk_buff *dont_defer_skb;
};

/**
 * struct homa_qdisc - Contains Homa-specific data for a single instance of
 * the homa queuing discipline.
 */
struct homa_qdisc {
	/** @qdisc: The Qdisc that this structure is associated with. */
	struct Qdisc *qdisc;

	/** @qdev: Info shared among all qdiscs for a net_device. */
	struct homa_qdisc_dev *qdev;

	/**
	 * @ix: Index of this qdisc's transmit queue among all those for
	 * its net_device.
	 */
	int ix;

	/**
	 * @deferred_tcp: List of non-Homa packets for this qdisc that have
	 * been deferred because of NIC overload, in order of arrival.
	 * Synchronize with qdev->defer_lock.
	 */
	struct sk_buff_head deferred_tcp;

	/**
	 * @defer_links: Used to link this object into qdev->deferred_qdiscs
	 * when deferred_tcp is nonempty. This will be an empty list if
	 * deferred_tcp is nonempty. Synchronized with qdev->defer_lock.
	 */
	struct list_head defer_links;
};

/**
 * struct homa_nic_queue - Contains Homa-specific information for a
 * particular netdev_queue.
 */
struct homa_nic_queue {
	/**
	 * @length: Estimate of the bytes in packets that Homa has decided to
	 * pass to the NIC for this queue but which have not yet been returned
	 * after transmission. This amount is included in qdev->total_nic_queue.
	 * Manipulated locklessly with atomic_xchg.
	 */
	atomic_t length;

	/**
	 * @num_queued: This has the same meaning as dql->num_queued, except
	 * that it is incremented as soon as homa_qdisc decides that a
	 * packet is ready to transmit, whereas dql->num_queued is not
	 * incremented until the packet is actually queued for the NIC.
	 * Thus, this is an estimate of what dql->num_queued will be once
	 * all packets that homa_qdisc has decided to transmit have actually
	 * been passed to the NIC.
	 *
	 * Homa initially used dql->num_queued directly, but there can be
	 * a significant lag before Homa sees changes to dql->num_queued,
	 * which resulted in overloading of NIC queues.
	 *
	 * This value may be manipulated without synchronzation: any
	 * race-induced errors will eventually be corrected.
	 */
	unsigned int num_queued;
};

/**
 * struct homa_qdisc_dev - Contains information shared across all of the
 * homa_qdiscs associated with a net_device.
 */
struct homa_qdisc_dev {
	/** @dev: Device common to all qdiscs using this struct. */
	struct net_device *dev;

	/**
	 * @hnet: Homa's information about the network namespace
	 * this object belongs to.
	 */
	struct homa_net *hnet;

	/**
	 * @refs: Reference count (e.g. includes one reference for each
	 * homa_qdisc that references this object).  Must hold
	 * hnet->qdisc_devs_lock to access.
	 */
	refcount_t refs;

	/** @link_mbps: Speed of the link associated with @dev, in Mbps. */
	int link_mbps;

	/**
	 * @cycles_per_mibyte: The number of homa_clock cycles that it takes
	 * to transmit 2**20 bytes on the link associated with @dev; computed
	 * from @link_mbps. This is actually a slight overestimate (if we
	 * underestimate, the link queue could grow without bound during
	 * periods of high traffic).
	 */
	int cycles_per_mibyte;

	/**
	 * @links: Used to link this object into the qdevs list in a
	 * homa_qdisc_shared struct.
	 */
	struct list_head links;

	/**
	 * @link_idle_time: The time, measured by homa_clock, at which we
	 * estimate that all of the packets passed to @dev will have been
	 * transmitted, assuming the NIC can transmit at full link speed.
	 * May be in the past. See the PACING comment at the top of
	 * homa_qdisc.c for a discussion of the pacing mechanism.
	 */
	atomic64_t link_idle_time __aligned(L1_CACHE_BYTES);

	/**
	 * @defer_lock: Synchronizes access to information about deferred
	 * packets, including deferred_rpcs, deferred_qdiscs, next_qdisc,
	 * last_defer, and some information in homa_qdiscs.
	 */
	spinlock_t defer_lock;

	/**
	 * @deferred_rpcs: Contains all homa_rpc's with deferred packets, in
	 * SRPT order.
	 */
	struct rb_root_cached deferred_rpcs;

	/**
	 * @deferred_qdiscs: List of all homa_qdiscs with non-Homa packets
	 * that have been deferred because of NIC overload.
	 */
	struct list_head deferred_qdiscs;

	/**
	 * @next_qdisc: Points to either the defer_links field in a homa_qdisc
	 * or to deferred_qdiscs above. Used to select the next non-Homa packet
	 * for transmission. Note: this may refer to deferred_qdiscs even when
	 * deferred_qdiscs is nonempty.
	 */
	struct list_head *next_qdisc;

	/**
	 * @last_defer: The most recent homa_clock() time when a packet was
	 * deferred, or 0 if there are currently no deferred packets. Must
	 * hold defer_lock to modify.
	 */
	u64 last_defer;

	/**
	 * @unfinished: True means that the last time homa_qdisc_pacer
	 * returned there were still deferred packets waiting to be
	 * transmitted.
	 */
	bool unfinished;

	/**
	 * @homa_credit: When there are both Homa and TCP deferred packets,
	 * this is used to balance output between them according to the
	 * homa_share sysctl value. Positive means that Homa packets should
	 * be transmitted next, zero or negative means TCP. When a TCP
	 * packet is transmitted, this is incremented by the packet length
	 * times homa_share; when a Homa packet is transmitted, it is
	 * decremented by packet length times (100 - homa_share). Used only
	 * by the pacer, so no need for synchronization.
	 */
	int homa_credit;

	/**
	 * @oldest_rpc: The RPC in deferred_rpcs with the oldest init_time, or
	 * NULL if not currently known.
	 */
	struct homa_rpc *oldest_rpc;

	/**
	 * @srpt_bytes: The number of bytes that should be transmitted from
	 * SRPT packets before transmitting a FIFO packet. <= 0 means
	 * the next packet transmission should be FIFO.
	 */
	s64 srpt_bytes;

	/**
	 * @max_nic_queue_bytes: The number of bytes corresponding to
	 * qdev->max_nic_queue_usecs.
	 */
	int max_nic_queue_bytes;

	/**
	 * @nic_queues: Information used to compute @total_nic_queue,
	 * one struct for each entry in @dev->_tx.
	 */
	struct homa_nic_queue *nic_queues;

	/**
	 * @total_nic_queue: Sum of all the @length values in @nic_queues.
	 * Manipulated locklessly with atomic_xchg.
	 */
	atomic_t total_nic_queue;

	/**
	 * @congest_start: Time when total_nic_queue was found to be
	 * excessive, or 0 if it is not currently believed to be excessive.
	 */
	u64 congest_start;

	/**
	 * @pacer_kthread: Kernel thread that eventually transmits packets
	 * on homa_deferred and tcp_deferred.
	 */
	struct task_struct *pacer_kthread;

	/**
	 * @pacer_sleep: Used to block the pacer thread when there
	 * are no throttled RPCs.
	 */
	struct wait_queue_head pacer_sleep;

	/**
	 * @pacer_mutex: Ensures that only one instance of
	 * homa_qdisc_pacer runs at a time. Only used in "try" mode:
	 * never block on this.
	 */
	spinlock_t pacer_mutex ____cacheline_aligned_in_smp;

	/**
	 * @rcu_head: Holds state of a pending call_rcu invocation when
	 * this struct is deleted.
	 */
	struct rcu_head rcu_head;
};

/**
 * struct homa_qdisc_shared - There is one of these structs for each
 * struct homa. Contains information that is shared across all homq_qdiscs
 * and homa_qdisc_devs for the struct homa.
 */
struct homa_qdisc_shared {
	/**
	 * @mutex: Must hold when modifying qdevs. Can scan qdevs
	 * without locking using RCU.
	 */
	struct mutex mutex;

	/**
	 * @qdevs: RCU list of all homa_qdisc_devs that currently
	 * exist for this struct homa.
	 */
	struct list_head qdevs;

	/**
	 * @fifo_fraction: Out of every 1000 packets transmitted by the
	 * pacer, this number will be transmitted from the oldest message
	 * rather than the highest-priority message. Set externally via
	 * sysctl.
	 */
	int fifo_fraction;

	/**
	 * @fifo_weight: Determines how much qdev->fifo_count is updated
	 * when a FIFO packet is transmitted (for each FIFO byte transmitted,
	 * @fifo_weight >> HOMA_FIFO_WEIGHT_SHIFT SRPT bytes should be
	 * transmitted); computed from @fifo_fraction. Valid only if
	 * fifo_fraction is nonzero.
	 */
	int fifo_weight;
#define HOMA_FIFO_WEIGHT_SHIFT 10

	/**
	 * @max_nic_est_backlog_usecs: Limits the NIC queue length: we won't
	 * queue packets in the NIC for transmission if link_idle_time is
	 * this many nanoseconds in the future (or more). Set externally via
	 * sysctl.
	 */
	int max_nic_est_backlog_usecs;

	/**
	 * @max_nic_est_backlog_cycles: Same as max_nic_est_backlog_usecs
	 * except in homa_clock() units.
	 */
	int max_nic_est_backlog_cycles;

	/**
	 * @max_nic_queue_usecs: An additional limit on NIC queue buildup:
	 * if the total number of bytes in all packets that have been handed
	 * off to the NIC but not yet returned after transmission would take
	 * at least this many microseconds to transmit, then no more packets
	 * will be queued for the NIC queue until the packets in its
	 * possession get below this limit. Set externally via sysctl.
	 */
	int max_nic_queue_usecs;

	/**
	 * @defer_min_bytes: If a packet has fewer bytes than this, then it
	 * will be transmitted immediately, regardless of NIC queue length.
	 * We have this limit because for very small packets CPU overheads
	 * make it impossible to keep up with the NIC so (a) the NIC queue
	 * can't grow and (b) using the pacer would serialize all of these
	 * packets through a single core, which makes things even worse.
	 * Set externally via sysctl.
	 */
	int defer_min_bytes;

	/**
	 * @homa_share: When the uplink is overloaded, this determines how
	 * to share bandwidth between TCP and Homa. It gives the percentage
	 * of bandwidth that Homa will receive; TCP (and all other protocols,
	 * such as UDP) get the remainder. Must be between 0 and 100,
	 * inclusive.
	 */
	int homa_share;

	/**
	 * @max_link_usage: An integer <= 100 indicating the maximum percentage
	 * of uplink bandwidth that Homa will attempt to utilize. A smaller
	 * value reduces the likelihood of queue buildup in the NIC, but
	 * also prevents full link utilization.
	 */
	int max_link_usage;

#ifndef __STRIP__ /* See strip.py */
	/**
	 * @sysctl_header: Used to remove sysctl values when this structure
	 * is destroyed.
	 */
	struct ctl_table_header *sysctl_header;
#endif /* See strip.py */
};

/**
 * struct homa_rcu_kfreer - Used by homa_rcu_kfree to defer kfree-ing
 * an object until it is RCU-safe.
 */
struct homa_rcu_kfreer {
	/** @rcu_head: Holds state of a pending call_rcu invocation. */
	struct rcu_head rcu_head;

	/** @object: Kfree this after waiting until RCU has synced. */
	void *object;
};

void            homa_qdev_update_sysctl(struct homa_qdisc_dev *qdev);
void            homa_qdisc_add_queued(struct homa_qdisc_dev *qdev,
				      struct sk_buff *skb);
bool            homa_qdisc_can_bypass(struct sk_buff *skb,
				      struct homa_qdisc *q);
void            homa_qdisc_defer_homa(struct homa_qdisc_dev *qdev,
				      struct sk_buff *skb);
void            homa_qdisc_defer_tcp(struct homa_qdisc *q, struct sk_buff *skb);
void            homa_qdisc_destroy(struct Qdisc *sch);
void            homa_qdisc_dev_callback(struct rcu_head *head);
int             homa_qdisc_dointvec(struct ctl_table *table, int write,
				    void *buffer, size_t *lenp, loff_t *ppos);
int             homa_qdisc_enqueue(struct sk_buff *skb, struct Qdisc *sch,
				   struct sk_buff **to_free);
void            homa_qdisc_flush_rpc(struct homa_rpc *rpc);
void            homa_qdisc_free_homa(struct homa_qdisc_dev *qdev);
struct sk_buff *homa_qdisc_get_deferred_homa(struct homa_qdisc_dev *qdev);
struct homa_rpc *
		homa_qdisc_get_oldest(struct homa_qdisc_dev *qdev);
int             homa_qdisc_init(struct Qdisc *sch, struct nlattr *opt,
				struct netlink_ext_ack *extack);
void            homa_qdisc_insert_rb(struct homa_qdisc_dev *qdev,
				     struct homa_rpc *rpc);
void            homa_qdisc_lock_qdev_slow(struct homa_qdisc_dev *qdev);
int             homa_qdisc_pacer(struct homa_qdisc_dev *qdev);
void            homa_qdisc_pacer_check(struct homa *homa);
int             homa_qdisc_pacer_main(void *device);
struct homa_qdisc_dev *
		homa_qdisc_qdev_get(struct net_device *dev);
void            homa_qdisc_qdev_put(struct homa_qdisc_dev *qdev);
void            homa_qdisc_refresh_from_dql(struct homa_qdisc_dev *qdev);
int             homa_qdisc_register(void);
struct homa_qdisc_shared *
		homa_qdisc_shared_alloc(void);
void            homa_qdisc_set_gso_partial(struct sk_buff *skb,
					   struct net_device *dev);
void            homa_qdisc_shared_free(struct homa_qdisc_shared *qshared);
void            homa_qdisc_unregister(void);
int             homa_qdisc_update_link_idle(struct homa_qdisc_dev *qdev,
					    int bytes, int max_queue_ns);
void            homa_qdisc_update_sysctl_deps(struct homa_qdisc_shared *qshared);
int             homa_qdisc_xmit_deferred_homa(struct homa_qdisc_dev *qdev);
int             homa_qdisc_xmit_deferred_tcp(struct homa_qdisc_dev *qdev);
void            homa_rcu_kfree(void *object);
void            homa_rcu_kfree_callback(struct rcu_head *head);

/**
 * homa_qdisc_cb() - Return Homa's qdisc-private information for a packet.
 * @skb:     Packet whose information is desired.
 * Return:   See above.
 */
static inline struct homa_qdisc_skb_cb *homa_qdisc_cb(struct sk_buff *skb)
{
	qdisc_cb_private_validate(skb, sizeof(struct homa_qdisc_skb_cb));
	return (struct homa_qdisc_skb_cb *)qdisc_skb_cb(skb)->data;
}

/**
 * homa_qdisc_from_priv() - Given a pointer to qdisc private data (e.g. a
 * struct homa_disc *), return a pointer to the Qdisc.
 * @priv:    Private data associated with a qdisc.
 * Return:   See above.
 */
static inline struct Qdisc *homa_qdisc_from_priv(void *priv)
{
	return container_of(priv, struct Qdisc, privdata);
}

/**
 * homa_qdisc_active() - Return true if homa qdiscs are enabled for @hnet
 * (so the old pacer should not be used), false otherwise.
 * @homa:    Information about the Homa transport.
 * Return:   See above.
 */
static inline bool homa_qdisc_active(struct homa *homa)
{
	return list_first_or_null_rcu(&homa->qshared->qdevs,
				      struct homa_qdisc_dev, links) != NULL;
}

/**
 * homa_qdisc_rpc_init() - Initialize a homa_rpc_qdisc struct.
 * @qrpc:  Struct to initialize.
 */
static inline void homa_qdisc_rpc_init(struct homa_rpc_qdisc *qrpc)
{
	skb_queue_head_init(&qrpc->packets);
	qrpc->tx_left = HOMA_MAX_MESSAGE_LENGTH;
}

/**
 * homa_qdisc_any_deferred() - Returns true if there are currently any
 * deferred packets in a homa_qdisc_dev, false if there are none.
 * @qdev:      Holds info about deferred packets.
 * Return:     See above.
 */
static inline bool homa_qdisc_any_deferred(struct homa_qdisc_dev *qdev)
{
	return READ_ONCE(qdev->last_defer) != 0;
}

/**
 * homa_qdisc_precedes() - Return true if @rpc1 is considered "less" than
 * @rpc2 (i.e. higher priority) for the purposes of qdev->deferred_rpcs, or
 * false if @rpc1 is consdered "greater" (ties not allowed).
 * @rpc1:    RPC to compare
 * @rpc2:    RPC to compare; must be different from rpc1
 * Return:   See above
 */
static inline bool homa_qdisc_precedes(struct homa_rpc *rpc1,
				       struct homa_rpc *rpc2)
{
	/* The primary metric for comparison is bytes left to transmit;
	 * in case of ties, use RPC age as secondar metric (oldest RPC
	 * is "less"), and if still tied (highly unlikely) use the
	 * addresses of the RPCs as a tie-breaker.
	 */
	if (rpc1->qrpc.tx_left < rpc2->qrpc.tx_left)
		return true;
	else if (rpc2->qrpc.tx_left < rpc1->qrpc.tx_left)
		return false;
	if (rpc1->msgout.init_time < rpc2->msgout.init_time)
		return true;
	else if (rpc2->msgout.init_time < rpc1->msgout.init_time)
		return false;
	return rpc1 < rpc2;
}

/**
 * homa_qdisc_deferred_offset() - If there are any deferred packets
 * for @rpc, return the smallest offset of any packet for that RPC that
 * has been deferred but not subsequently transmitted. If there are no
 * deferred packets, return -1.
 * @rpc:     RPC to check.
 * Return:   See above.
 */
static inline int homa_qdisc_deferred_offset(struct homa_rpc *rpc)
{
	/* This doesn't synchronize, but the worst that can happen is
	 * to return a slightly out-of-date result. The pacer modifies
	 * these fields concurrently, under qdev->defer_lock.
	 */
	if (skb_queue_len_lockless(&rpc->qrpc.packets) > 0)
		return rpc->msgout.length - READ_ONCE(rpc->qrpc.tx_left);
	return -1;
}

/**
 * homa_qdisc_lock_qdev() - Acquire the defer_lock for a homa_qdisc_dev. If
 * the lock isn't immediately available, record stats on the waiting time.
 * @qdev:     Acquire the defer_lock for this struct.
 */
static inline void homa_qdisc_lock_qdev(struct homa_qdisc_dev *qdev)
	__acquires(qdev->defer_lock)
{
	if (!spin_trylock_bh(&qdev->defer_lock))
		homa_qdisc_lock_qdev_slow(qdev);
}

/**
 * homa_qdisc_unlock_qdev() - Release the defer_lock for a homa_qdisc_dev.
 * @qdev:   Release the defer_lock for this struct.
 */
static inline void homa_qdisc_unlock_qdev(struct homa_qdisc_dev *qdev)
	__releases(qdev->defer_lock)
{
	spin_unlock_bh(&qdev->defer_lock);
}

#endif /* _HOMA_QDISC_H */
