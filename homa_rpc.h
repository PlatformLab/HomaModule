/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+ */

/* This file defines homa_rpc and related structs.  */

#ifndef _HOMA_RPC_H
#define _HOMA_RPC_H

#include <linux/percpu-defs.h>
#include <linux/skbuff.h>
#include <linux/types.h>

#include "homa_sock.h"
#include "homa_wire.h"

/* Forward references. */
struct homa_ack;

/**
 * struct homa_message_out - Describes a message (either request or response)
 * for which this machine is the sender.
 */
struct homa_message_out {
	/**
	 * @length: Total bytes in message (excluding headers).  A value
	 * less than 0 means this structure is uninitialized and therefore
	 * not in use (all other fields will be zero in this case).
	 */
	int length;

	/**
	 * @frags: Array of fragments that hold the tx message in a ready-
	 * to-transmit form, consisting of segments, each with a
	 * homa_seg_hdr followed by the data for that segment. These
	 * fragments will be incorporated into skb's to transmit the message.
	 * If this doesn't point to @frag below then it is dynamically
	 * allocated and must be freed with kvfree.  Immutable once allocated.
	 */
	skb_frag_t *frags;

	/** @num_frags: Number of fragments at @frags. */
	int num_frags;

	/**
	 * @cur_frag: Index of a fragment in @frags (typically the most
	 * recent fragment used by homa_tx_skb_alloc). Used to avoid
	 * rescanning fragments from the beginning.
	 */
	int cur_frag;

	/**
	 * @cur_frag_offset: Byte offset within the message of
	 * @frags[@cur_frag].
	 */
	int cur_frag_offset;

	/**
	 * @frag_bytes: Total amount of memory in all of @frags; this is
	 * included in sk_wmem_alloc.
	 */
	int frag_bytes;

	/**
	 * @frag_nid: NUMA node to which the fragments should be
	 * returned when freed.
	 */
	int frag_nid;

	/**
	 * @frag: @frags will point here if the message data all fits in a
	 * single fragment (avoid alloc/free overhead).
	 */
	skb_frag_t frag;

	/**
	 * @max_seg_data: Maximum amount of message data to include in each
	 * segment of tx packets.
	 */
	int max_seg_data;

	/**
	 * @max_gso_segs: Maximum number of segments that can be present in a
	 * single GSO packet.
	 */
	int max_gso_segs;

	/**
	 * @max_gso_data: Maximum amount of message data in a GSO frame
	 * (@max_seg_data * @max_gso_segs).
	 */
	int max_gso_data;

	/**
	 * @copied_from_user: Number of bytes of the message that have
	 * been copied from user space into @frags. Used for lockless
	 * communication between one core copying in data and another
	 * core transmitting the data in skbs, so must access with
	 * smp_load_acquire and smp_store_release.
	 */
	int copied_from_user;

	/**
	 * @next_xmit_offset: All bytes in the message, up to but not
	 * including this one, have been passed to ip_queue_xmit or
	 * ip6_xmit at least once.
	 */
	int next_xmit_offset;

	/**
	 * @active: True means this message counts against
	 * homa->max_active_sched_tx. Modify only with homa->tx_lock held;
	 * access with READ_ONCE and WRITE_ONCE.
	 */
	bool active;

#ifndef __STRIP__ /* See strip.py */
	/**
	 * @unscheduled: Initial bytes of message that we'll send
	 * without waiting for grants.
	 */
	int unscheduled;

	/**
	 * @granted: Total number of bytes we are currently permitted to
	 * send, including unscheduled bytes; must wait for grants before
	 * sending bytes at or beyond this position. Never larger than
	 * @length.
	 */
	int granted;

	/**
	 * @priority: Priority level to use for outgoing DATA packets.
	 */
	u8 priority;

	/**
	 * @retrans_priority: Priority level to use for retransmitted
	 * packets.
	 */
	u8 retrans_priority;
#endif /* See strip.py */

	/**
	 * @init_time: homa_clock() time when this structure was initialized.
	 * Used to find the oldest outgoing message.
	 */
	u64 init_time;
};

/**
 * struct homa_gap - Represents a range of bytes within a message that have
 * not yet been received.
 */
struct homa_gap {
	/** @start: offset of first byte in this gap. */
	int start;

	/** @end: offset of byte just after last one in this gap. */
	int end;

	/**
	 * @time: homa_clock() time when the gap was first detected.
	 * As of 7/2024 this isn't used for anything.
	 */
	u64 time;

	/** @links: for linking into list in homa_message_in. */
	struct list_head links;
};

/**
 * struct homa_message_in - Holds the state of a message received by
 * this machine; used for both requests and responses.
 */
struct homa_message_in {
	/**
	 * @length: Payload size in bytes. -1 means this structure is
	 * uninitialized and therefore not in use.
	 */
	int length;

	/**
	 * @packets: DATA packets for this message that have been received but
	 * not yet copied to user space (ordered by increasing offset). The
	 * lock in this structure is not used (the RPC lock is used instead).
	 */
	struct sk_buff_head packets;

	/**
	 * @recv_end: Offset of the byte just after the highest one that
	 * has been received so far.
	 */
	int recv_end;

	/**
	 * @gaps: List of homa_gaps describing all of the bytes with
	 * offsets less than @recv_end that have not yet been received.
	 * Entries are ordered by increasing start offset and never overlap.
	 */
	struct list_head gaps;

	/**
	 * @bytes_remaining: Amount of data for this message that has
	 * not yet been received; will determine the message's priority.
	 */
	int bytes_remaining;

	/**
	 * @num_bpages: The number of entries in @bpage_offsets used for this
	 * message (0 means buffers not allocated yet or the buffers have
	 * been handed off to the application).
	 */
	u32 num_bpages;

	/**
	 * @bpage_offsets: Describes buffer space allocated for this message.
	 * Each entry is an offset from the start of the buffer region.
	 * All but the last pointer refer to areas of size HOMA_BPAGE_SIZE.
	 */
	u32 bpage_offsets[HOMA_MAX_BPAGES];

#ifndef __STRIP__ /* See strip.py */

	/**
	 * @active_ix: Index of slot in @grant->active_rpcs that refers
	 * to this RPC, or -1 if none. Managed by homa_grant.c; must hold
	 * grant lock and RPC lock to modify.
	 */
	int active_ix;

	/**
	 * @granted: Total # of bytes (starting from offset 0) that the sender
	 * will transmit without additional grants, including unscheduled bytes.
	 * Never larger than @length. Managed by homa_grant.c.
	 */
	int granted;

	/**
	 * @prev_grant: Offset in the last GRANT packet sent for this RPC
	 * (initially set to unscheduled bytes). Managed by homa_grant.c.
	 */
	int prev_grant;

	/**
	 * @rec_incoming: Number of bytes in homa->total_incoming currently
	 * contributed ("recorded") from this RPC. Managed by homa_grant.c.
	 */
	int rec_incoming;

	/**
	 * @birth: homa_clock() time when this structure was initialized
	 * (i.e. first data packet was received for message).
	 */
	u64 birth;
#endif /* See strip.py */
};

#ifndef __STRIP__ /* See strip.py */
/**
 * struct homa_rpc_qdisc - Information that homa_qdisc needs to store in
 * each RPC. Managed entirely by homa_qdisc, normally while holding
 * qdev->defer_lock.
 */
struct homa_rpc_qdisc {
	/**
	 * @qdev: If @packets has ever been non-empty, this points to the
	 * structure where this RPC is enqueued; otherwise NULL. This also
	 * serves as an indicator that qdisc-related cleanup is required
	 * when the RPC ends.
	 */
	struct homa_qdisc_dev *qdev;

	/**
	 * @packets: List of tx skbs from this RPC that have been deferred
	 * by homa_qdisc. Non-empty means this RPC is currently linked into
	 * homa_qdisc_dev->deferred_rpcs.
	 */
	struct sk_buff_head packets;

	/**
	 * @rb_node: Used to link this struct into
	 * homa_qdisc_dev->deferred_rpcs.
	 */
	struct rb_node rb_node;

	/**
	 * @tx_left: The number of (trailing) bytes of the tx message
	 * that have not been transmitted by homa_qdisc yet. Only updated
	 * when packets are added to or removed from the deferred list;
	 * may be out of date (too high) if packets have been transmitted
	 * without being deferred.
	 */
	int tx_left;
};
#endif /* See strip.py */

/**
 * struct homa_rpc - One of these structures exists for each active
 * RPC. The same structure is used to manage both outgoing RPCs on
 * clients and incoming RPCs on servers.
 */
struct homa_rpc {
	/** @hsk:  Socket that owns the RPC. */
	struct homa_sock *hsk;

	/**
	 * @bucket: Pointer to the bucket in hsk->client_rpc_buckets or
	 * hsk->server_rpc_buckets where this RPC is linked. Used primarily
	 * for locking the RPC (which is done by locking its bucket).
	 */
	struct homa_rpc_bucket *bucket;

	/**
	 * @state: The current state of this RPC:
	 *
	 * @RPC_OUTGOING:     The RPC is waiting for @msgout to be transmitted
	 *                    to the peer.
	 * @RPC_INCOMING:     The RPC is waiting for data @msgin to be received
	 *                    from the peer; at least one packet has already
	 *                    been received.
	 * @RPC_IN_SERVICE:   Used only for server RPCs: the request message
	 *                    has been read from the socket, but the response
	 *                    message has not yet been presented to the kernel.
	 * @RPC_DEAD:         The RPC has been killed and is waiting to be
	 *                    reaped. The RPC may continue to be used in this
	 *                    state using references that existed when
	 *                    homa_rpc_end was invoked, but it can no longer
	 *                    be discovered and no code may make it
	 *                    discoverable.
	 *
	 * Client RPCs pass through states in the following order:
	 * RPC_OUTGOING, RPC_INCOMING, RPC_DEAD.
	 *
	 * Server RPCs pass through states in the following order:
	 * RPC_INCOMING, RPC_IN_SERVICE, RPC_OUTGOING, RPC_DEAD.
	 */
	enum {
		RPC_OUTGOING            = 5,
		RPC_INCOMING            = 6,
		RPC_IN_SERVICE          = 8,
		RPC_DEAD                = 9
	} state;

	/**
	 * @flags: Additional state information: an OR'ed combination of
	 * various single-bit flags. See below for definitions. Must be
	 * manipulated with atomic operations because some of the manipulations
	 * occur without holding the RPC lock.
	 */
	unsigned long flags;

	/* Valid bit numbers for @flags:
	 * RPC_PKTS_READY -        The RPC has input packets ready to be
	 *                         copied to user space.
	 * APP_NEEDS_LOCK -        Means that code in the application thread
	 *                         needs the RPC lock (e.g. so it can start
	 *                         copying data to user space) so others
	 *                         (e.g. SoftIRQ processing) should relinquish
	 *                         the lock ASAP. Without this, SoftIRQ can
	 *                         lock out the application for a long time,
	 *                         preventing data copies to user space from
	 *                         starting (and they limit throughput at
	 *                         high network speeds).
	 * RPC_PRIVATE -           This RPC will be waited on in "private" mode,
	 *                         where the app explicitly requests the
	 *                         response from this particular RPC.
	 * RPC_GRANTABLE -         1 means this RPC needs help from the grant
	 *                         mechanism to receive its incoming message. 0
	 *                         means either it is entirely unscheduled or
	 *                         the message has been completely received.
	 *                         This bit gets set at most once in the life
	 *                         of an RPC; once cleared, it never gets set
	 *                         again.
	 * RPC_GRANT_MANAGED -     1 means this RPC has been inserted in the
	 *                         grant management data structures. This
	 *                         doesn't happen until the first time
	 *                         homa_grant_check_rpc is called, so it is
	 *                         possible for RPC_GRANTABLE to be set but
	 *                         not RPC_GRANT_MANAGED.
	 */
#define RPC_PKTS_READY        0
#define APP_NEEDS_LOCK        1
#define RPC_PRIVATE           2
#define RPC_GRANTABLE         3
#define RPC_GRANT_MANAGED     4

	/**
	 * @refs: Number of references to this RPC, including one for each
	 * unmatched call to homa_rpc_hold plus one for the socket's reference
	 * in either active_rpcs or dead_rpcs. References are acquired at
	 * "top level", such as homa_dispatch_pkts or homa_recvmsg. If a
	 * function receives a locked RPC as parameter, it can assume
	 * that the caller is also holding a reference to it.
	 */
	refcount_t refs;

	/**
	 * @route: Holds a dst_entry that can be used to route to the peer;
	 * also provides indirect access to a homa_peer for the peer. This
	 * value can change due to route invalidations, if RPC lock not held.
	 * Code that reads this field without holding the RPC lock must use
	 * READ_ONCE, and must be in an RCU read-side critical section.
	 */
	struct homa_route *route;

	/** @dport: Port number on @peer that will handle packets. */
	u16 dport;

	/**
	 * @id: Unique identifier for the RPC among all those issued
	 * from its port. The low-order bit indicates whether we are
	 * server (1) or client (0) for this RPC.
	 */
	u64 id;

	/**
	 * @completion_cookie: Only used on clients. Contains identifying
	 * information about the RPC provided by the application; returned to
	 * the application with the RPC's result.
	 */
	u64 completion_cookie;

	/**
	 * @error: Only used on clients. If nonzero, then the RPC has
	 * failed and the value is a negative errno that describes the
	 * problem.
	 */
	int error;

	/**
	 * @msgin: Information about the message we receive for this RPC
	 * (for server RPCs this is the request, for client RPCs this is the
	 * response).
	 */
	struct homa_message_in msgin;

	/**
	 * @msgout: Information about the message we send for this RPC
	 * (for client RPCs this is the request, for server RPCs this is the
	 * response).
	 */
	struct homa_message_out msgout;

#ifndef __STRIP__ /* See strip.py */
	/** @qrpc: Information managed by homa_qdisc for this RPC. */
	struct homa_rpc_qdisc qrpc;
#endif /* See strip.py */

	/**
	 * @hash_links: Used to link this object into a hash bucket for
	 * either @hsk->client_rpc_buckets (for a client RPC), or
	 * @hsk->server_rpc_buckets (for a server RPC).
	 */
	struct hlist_node hash_links;

	/**
	 * @ready_links: Used to link this object into @hsk->ready_rpcs.
	 */
	struct list_head ready_links;

	/**
	 * @buf_links: Used to link this RPC into @pool->waiting_for_bufs.
	 * If the RPC isn't on @pool->waiting_for_bufs, this is an empty
	 * list pointing to itself.
	 */
	struct list_head buf_links;

	/**
	 * @tx_inactive_links: Used to link this RPC into
	 * homa->tx_inactive_rpcs. If the RPC isn't on that list, this is an
	 * empty list pointing to itself. Synchronized with homa->tx_lock.
	 */
	struct list_head tx_inactive_links;

	/**
	 * @active_links: For linking this object into @hsk->active_rpcs.
	 * The next field will be LIST_POISON1 if this RPC hasn't yet been
	 * linked into @hsk->active_rpcs. Access with RCU.
	 */
	struct list_head active_links;

	/** @dead_links: For linking this object into @hsk->dead_rpcs. */
	struct list_head dead_links;

	/**
	 * @private_interest: If there is a thread waiting for this RPC in
	 * homa_wait_private, then this points to that thread's interest.
	 */
	struct homa_interest *private_interest;

#ifndef __STRIP__ /* See strip.py */
	/**
	 * @grantable_links: Used to link this RPC into peer->grantable_rpcs.
	 * If this RPC isn't in peer->grantable_rpcs, this is an empty
	 * list pointing to itself. Must hold homa->grant->lock when accessing.
	 */
	struct list_head grantable_links;
#endif /* See strip.py */

	/**
	 * @silent_ticks: Number of times homa_timer has been invoked
	 * since the last time a packet indicating progress was received
	 * for this RPC, so we don't need to send a resend for a while.
	 */
	int silent_ticks;

	/**
	 * @resend_timer_ticks: Value of homa->timer_ticks the last time
	 * we sent a RESEND for this RPC.
	 */
	u32 resend_timer_ticks;

	/**
	 * @done_timer_ticks: The value of homa->timer_ticks the first
	 * time we noticed that this (server) RPC is done (all response
	 * packets have been transmitted), so we're ready for an ack.
	 * Zero means we haven't reached that point yet.
	 */
	u32 done_timer_ticks;

	/**
	 * @magic: when the RPC is alive, this holds a distinct value that
	 * is unlikely to occur naturally. The value is cleared when the
	 * RPC is reaped, so we can detect accidental use of an RPC after
	 * it has been reaped.
	 */
#define HOMA_RPC_MAGIC 0xdeadbeef
	int magic;

	/**
	 * @start_time: homa_clock() time when this RPC was created. Used
	 * occasionally for testing.
	 */
	u64 start_time;
};

void     homa_abort_rpcs(struct homa_net *hnet, const struct in6_addr *addr,
			 int port, int error);
void     homa_abort_sock_rpcs(struct homa_sock *hsk, int error);
void     homa_rpc_abort(struct homa_rpc *crpc, int error);
void     homa_rpc_ack(struct homa_sock *hsk, struct homa_rpc *rpc,
		      const struct in6_addr *saddr, int num_acks,
		      struct homa_ack *acks);
struct homa_rpc
	*homa_rpc_alloc_client(struct homa_sock *hsk,
			       const union sockaddr_in_union *dest);
struct homa_rpc
	*homa_rpc_alloc_server(struct homa_sock *hsk,
			       const struct in6_addr *source,
			       struct homa_data_hdr *h);
void     homa_rpc_end(struct homa_rpc *rpc);
struct homa_rpc
	*homa_rpc_find_client(struct homa_sock *hsk, u64 id);
struct homa_rpc
	*homa_rpc_find_from_skb(struct sk_buff *skb, bool incoming);
struct homa_rpc
	*homa_rpc_find_server(struct homa_sock *hsk,
			      const struct in6_addr *saddr, u64 id);
void     homa_rpc_get_info(struct homa_rpc *rpc, struct homa_rpc_info *info);
int      homa_rpc_reap(struct homa_sock *hsk);

/**
 * homa_rpc_lock() - Acquire the lock for an RPC.
 * @rpc:    RPC to lock.
 */
static inline void homa_rpc_lock(struct homa_rpc *rpc)
	__acquires(rpc->bucket->lock)
{
	homa_bucket_lock(rpc->bucket, rpc->id);
}

/**
 * homa_rpc_try_lock() - Acquire the lock for an RPC if it is available.
 * @rpc:       RPC to lock.
 * Return:     Nonzero if lock was successfully acquired, zero if it is
 *             currently owned by someone else.
 */
static inline int homa_rpc_try_lock(struct homa_rpc *rpc)
	__COND_ACQUIRES(rpc->bucket->lock)
{
	if (!spin_trylock_bh(&rpc->bucket->lock))
		return 0;
	return 1;
}

/**
 * homa_rpc_lock_preempt() - Same as homa_rpc_lock, except sets the
 * APP_NEEDS_LOCK flags while waiting to encourage the existing lock
 * owner to relinquish the lock.
 * @rpc:   RPC to lock.
 */
static inline void homa_rpc_lock_preempt(struct homa_rpc *rpc)
	__acquires(rpc->bucket->lock)
{
	set_bit(APP_NEEDS_LOCK, &rpc->flags);
	homa_bucket_lock(rpc->bucket, rpc->id);
	clear_bit(APP_NEEDS_LOCK, &rpc->flags);
}

/**
 * homa_rpc_unlock() - Release the lock for an RPC.
 * @rpc:   RPC to unlock.
 */
static inline void homa_rpc_unlock(struct homa_rpc *rpc)
	__releases(rpc->bucket->lock)
{
	homa_bucket_unlock(rpc->bucket, rpc->id);
}

/**
 * homa_protect_rpcs() - Ensures that no RPCs will be reaped for a given
 * socket until homa_unprotect_rpcs is called. Typically used by functions
 * that want to scan the active RPCs for a socket without holding the socket
 * lock.  Multiple calls to this function may be in effect at once. See
 * "Homa Locking Strategy" in homa_impl.h for more info on why this function
 * is needed.
 * @hsk:    Socket whose RPCs should be protected. Must not be locked
 *          by the caller; will be locked here.
 *
 * Return:  1 for success, 0 if the socket has been shutdown, in which
 *          case its RPCs cannot be protected.
 */
static inline int homa_protect_rpcs(struct homa_sock *hsk)
{
	int result;

	homa_sock_lock(hsk);
	result = !hsk->shutdown;
	if (result)
		atomic_inc(&hsk->protect_count);
	homa_sock_unlock(hsk);
	return result;
}

/**
 * homa_unprotect_rpcs() - Cancel the effect of a previous call to
 * homa_protect_rpcs(), so that RPCs can once again be reaped.
 * @hsk:    Socket whose RPCs should be unprotected.
 */
static inline void homa_unprotect_rpcs(struct homa_sock *hsk)
{
	atomic_dec(&hsk->protect_count);
}

#ifndef __UNIT_TEST__
/**
 * homa_rpc_hold() - Increment the reference count on an RPC, which will
 * prevent it from being freed until homa_rpc_put() is called. References
 * are taken in two situations:
 * 1. An RPC is going to be manipulated by a collection of functions. In
 *    this case the top-most function that identifies the RPC takes the
 *    reference; any function that receives an RPC as an argument can
 *    assume that a reference has been taken on the RPC by some higher
 *    function on the call stack.
 * 2. A pointer to an RPC is stored in an object for use later, such as
 *    an interest. A reference must be held as long as the pointer remains
 *    accessible in the object.
 * @rpc:      RPC on which to take a reference.
 */
static inline void homa_rpc_hold(struct homa_rpc *rpc)
{
	refcount_inc(&rpc->refs);
}

/**
 * homa_rpc_put() - Release a reference on an RPC (cancels the effect of
 * a previous call to homa_rpc_hold).
 * @rpc:      RPC to release.
 */
static inline void homa_rpc_put(struct homa_rpc *rpc)
{
	refcount_dec(&rpc->refs);
}
#endif /* __UNIT_TEST__ */

/**
 * homa_is_client(): returns true if we are the client for a particular RPC,
 * false if we are the server.
 * @id:  Id of the RPC in question.
 * Return: true if we are the client for RPC id, false otherwise
 */
static inline bool homa_is_client(u64 id)
{
	return (id & 1) == 0;
}

/**
 * homa_rpc_needs_attention() - Returns true if @rpc has failed or if
 * its incoming message is ready for attention by an application thread
 * (e.g., packets are ready to copy to user space).
 * @rpc: RPC to check.
 * Return: See above.
 */
static inline bool homa_rpc_needs_attention(struct homa_rpc *rpc)
{
	return (rpc->error != 0 || test_bit(RPC_PKTS_READY, &rpc->flags));
}

/**
 * homa_rpc_msgout_complete() - Return true if the outgoing message for
 * an RPC has been fully initialized, false otherwise.
 * @rpc:     RPC to check.
 * Return:   See above.
 */
static inline bool homa_rpc_msgout_complete(struct homa_rpc *rpc)
{
	int copied;

	/* Pairs with smp_store_release in homa_tx_copy_from_user. */
	copied = smp_load_acquire(&rpc->msgout.copied_from_user);
	return rpc->msgout.length >= 0 && copied == rpc->msgout.length;
}

#endif /* _HOMA_RPC_H */
