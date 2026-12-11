/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+ */

/* This file defines structs and other things related to Homa sockets.  */

#ifndef _HOMA_SOCK_H
#define _HOMA_SOCK_H

/* Forward declarations. */
struct homa;
struct homa_pool;
struct homa_sock;

/* Number of hash buckets in a homa_socktab. Must be a power of 2. */
#define HOMA_SOCKTAB_BUCKET_BITS 10
#define HOMA_SOCKTAB_BUCKETS BIT(HOMA_SOCKTAB_BUCKET_BITS)

/**
 * struct homa_socktab - A hash table that maps from port numbers (either
 * client or server) to homa_sock objects.
 *
 * This table is managed exclusively by homa_socktab.c, using RCU to
 * minimize synchronization during lookups.
 */
struct homa_socktab {
	/**
	 * @write_lock: Controls all modifications to this object; not needed
	 * for socket lookups (RCU is used instead). Also used to
	 * synchronize port allocation.
	 */
	spinlock_t write_lock;

	/**
	 * @next_sequence: Next sequence number to assign for a
	 * homa_sock_link.
	 */
	u64 next_sequence;

	/**
	 * @buckets: Heads of chains for hash table buckets. Chains
	 * consist of homa_sock_link objects, in decreasing order of
	 * sequence number.
	 */
	struct hlist_head buckets[HOMA_SOCKTAB_BUCKETS];
};

/**
 * struct homa_sock_link - Used to link a socket into a list associated
 * with a bucket in a homa_socktab. This is a separate dynamically
 * allocated object because a socket may need to change its position in
 * the homa_socktab (because its port number changes); during the
 * transition, multiple of these objects may exist for a socket so that
 * socktab scans are not disrupted by the change in position. The lifetime
 * of these objects is managed with RCU.
 */
struct homa_sock_link {
	/** @hsk: The socket associated with this link. */
	struct homa_sock *hsk;

	/**
	 * @sequence: Unique sequence number for this struct among all structs
	 * in a socktab (smaller means older).
	 */
	u64 sequence;

	/**
	 * @links: Links this object into the chain for a bucket in a
	 * homa_socktab.
	 */
	struct hlist_node links;

	/** @rcu_head: Used for RCU-based freeing of this object. */
	struct rcu_head rcu_head;
};

/**
 * struct homa_socktab_scan - Records the state of an iteration over all
 * the entries in a homa_socktab, in a way that is safe against concurrent
 * reclamation of sockets.
 */
struct homa_socktab_scan {
	/** @socktab: The table that is being scanned. */
	struct homa_socktab *socktab;

	/**
	 * @hsk: Points to the current socket in the iteration, or NULL if
	 * we're at the beginning of the iteration or have reached the end of
	 * the current bucket. If non-NULL then we are holding a reference
	 * to this socket.
	 */
	struct homa_sock *hsk;

	/**
	 * @current_bucket: The index of the bucket in socktab->buckets
	 * currently being scanned.
	 */
	int current_bucket;

	/**
	 * @avail: The first @avail entries in @links are valid and
	 * available for homa_sock_next to return.
	 */
	int avail;

	/**
	 * @socks: Used to collect a bunch of sockets by scanning hash table
	 * bucket chains. Sockets are then returned from here by
	 * homa_socktab_next. We own a reference for each of these sockets.
	 */
#define HOMA_MAX_SCANNED_SOCKS 5
	struct homa_sock *socks[HOMA_MAX_SCANNED_SOCKS];

	/**
	 * @sequence: All homa_sock_links with @sequence numbers >= this
	 * have already been scanned from @current_bucket.
	 */
	u64 sequence;
};

/**
 * struct homa_rpc_bucket - One bucket in a hash table of RPCs.
 */

struct homa_rpc_bucket {
	/**
	 * @lock: serves as a lock both for this bucket (e.g., when
	 * adding and removing RPCs) and also for all of the RPCs in
	 * the bucket. Must be held whenever looking up an RPC in
	 * this bucket or manipulating an RPC in the bucket. This approach
	 * has the following properties:
	 * 1. An RPC can be looked up and locked (a common operation) with
	 *    a single lock acquisition.
	 * 2. Looking up and locking are atomic: there is no window of
	 *    vulnerability where someone else could delete an RPC after
	 *    it has been looked up and before it has been locked.
	 * 3. The lookup mechanism does not use RCU.  This is important because
	 *    RPCs are created rapidly and typically live only a few tens of
	 *    microseconds.  As of May 2025 RCU introduces a lag of about
	 *    25 ms before objects can be deleted; for RPCs this would result
	 *    in hundreds or thousands of RPCs accumulating before RCU allows
	 *    them to be deleted.
	 * This approach has the disadvantage that RPCs within a bucket share
	 * locks and thus may not be able to work concurrently, but there are
	 * enough buckets in the table to make such colllisions rare.
	 *
	 * See "Homa Locking Strategy" in homa_impl.h for more info about
	 * locking.
	 */
	spinlock_t lock;

	/**
	 * @id: identifier for this bucket, used in error messages etc.
	 * It's the index of the bucket within its hash table bucket
	 * array, with an additional offset to separate server and
	 * client RPCs.
	 */
	int id;

	/** @rpcs: list of RPCs that hash to this bucket. */
	struct hlist_head rpcs;
};

/**
 * define HOMA_CLIENT_RPC_BUCKETS - Number of buckets in hash tables for
 * client RPCs. Must be a power of 2.
 */
#define HOMA_CLIENT_RPC_BUCKETS 1024

/**
 * define HOMA_SERVER_RPC_BUCKETS - Number of buckets in hash tables for
 * server RPCs. Must be a power of 2.
 */
#define HOMA_SERVER_RPC_BUCKETS 1024

/**
 * struct homa_sock - Information about an open socket.
 */
struct homa_sock {
	/* Info for other network layers. Note: IPv6 info (struct ipv6_pinfo
	 * comes at the very end of the struct, *after* Homa's data, if this
	 * socket uses IPv6).
	 */
	union {
		/** @sock: generic socket data; must be the first field. */
		struct sock sock;

		/**
		 * @inet: generic Internet socket data; must also be the
		 first field (contains sock as its first member).
		 */
		struct inet_sock inet;
	};

	/**
	 * @homa: Overall state about the Homa implementation. NULL
	 * means this socket was never initialized or has been deleted.
	 */
	struct homa *homa;

	/**
	 * @hnet: Overall state specific to the network namespace for
	 * this socket.
	 */
	struct homa_net *hnet;

	/**
	 * @buffer_pool: used to allocate buffer space for incoming messages.
	 * Storage is dynamically allocated.
	 */
	struct homa_pool *buffer_pool;

	/**
	 * @saved_destruct: The value of sock.sk_destruct (e.g.
	 * inet_sock_destruct) before Homa replaced it with
	 * homa_sock_destruct; homa_sock_destruct must invoke it.
	 */
	void (*saved_destruct)(struct sock *sk);

	/**
	 * @port: Port number: identifies this socket uniquely among all
	 * those on this node.
	 */
	u16 port;

	/**
	 * @is_server: True means that this socket can act as both client
	 * and server; false means the socket is client-only.
	 */
	bool is_server;

	/**
	 * @shutdown: True means the socket is no longer usable (either
	 * shutdown has already been invoked, or the socket was never
	 * properly initialized). Note: can't use the SOCK_DEAD flag for
	 * this because that flag doesn't get set until much later in the
	 * process of closing a socket.
	 */
	bool shutdown;

	/**
	 * @ip_header_length: Length of IP headers for this socket (depends
	 * on IPv4 vs. IPv6).
	 */
	int ip_header_length;

	/** @slink: Links this socket into a homa_socktab bucket. */
	struct homa_sock_link *slink;

	/**
	 * @error_msg: Static string giving human-readable information about
	 * the reason for the last error returned by a Homa kernel call.
	 * Applications can fetch this with the HOMAIOCINFO ioctl to figure
	 * out why a call failed. This field is intentionally unsynchronized:
	 * if errors occur concurrently in different threads, the last
	 * writer wins. However, all accesses must use READ_ONCE/WRITE_ONCE
	 * (set it with homa_sock_set_msg) so that the compiler cannot tear
	 * the pointer into multiple smaller loads or stores.
	 */
	char *error_msg;

	/* Information above is (almost) never modified; start a new
	 * cache line below for info that is modified frequently.
	 */

	/**
	 * @main_lock: Synchronizes access to most of the fields of the socket,
	 * such as @active_rpcs, @dead_rpcs, @dead_frags, or @shutdown. A
	 * few fields have been split off under @recv_lock in order to reduce
	 * contention for this lock. This lock is used in place of sk->sk_lock
	 * because it's used differently (it's always used as a simple
	 * spin lock).  See "Homa Locking Strategy" in homa_impl.h
	 * for more on Homa's synchronization strategy.
	 */
	spinlock_t main_lock ____cacheline_aligned_in_smp;

	/**
	 * @protect_count: counts the number of calls to homa_protect_rpcs
	 * for which there have not yet been calls to homa_unprotect_rpcs.
	 */
	atomic_t protect_count;

	/**
	 * @flags: Additional state information: an OR'ed combination of
	 * various single-bit flags. See below for definitions. Must be
	 * manipulated with test_bit etc. because some of the manipulations
	 * occur without holding @main_lock.
	 */
	unsigned long flags;

	/* Valid bit numbers for @flags:
	 * HOMA_SOCK_NOSPACE -     Nonzero means that a thread has found tx
	 *                         memory unavailable and memory has not become
	 *                         available since then. It is not safe to
	 *                         use this flag to decide whether to wake up
	 *                         waiting threads (there is a race between a
	 *                         thread wanting memory and one freeing it).
	 *                         Used instead of SOCK_NOSPACE in
	 *                         @sock.sk_socket->flags because sk_socket can
	 *                         become NULL while Homa is still using the
	 *                         socket.
	 */
#define HOMA_SOCK_NOSPACE        0

	/**
	 * @active_rpcs: List of all existing RPCs related to this socket,
	 * including both client and server RPCs. This list isn't strictly
	 * needed, since RPCs are already in one of the hash tables below,
	 * but it's more efficient for homa_timer to have this list
	 * (so it doesn't have to scan large numbers of hash buckets).
	 * The list is sorted, with the oldest RPC first. Manipulate with
	 * RCU so timer can access without locking.
	 */
	struct list_head active_rpcs;

	/**
	 * @dead_rpcs: Contains RPCs for which homa_rpc_end has been
	 * called, but which have not yet been reaped by homa_rpc_reap.
	 */
	struct list_head dead_rpcs;

	/**
	 * @dead_frags: An estimate of the amount of memory tied up in
	 * RPCs that are dead but have not yet been reaped. The sum of
	 * rpc->msgout.num_frags + 1 for all of the dead RPCs (the 1 accounts
	 * for the RPC itself). Used to detect when the reaper is lagging
	 * behind. See "RPC Reaping Strategy" in homa_rpc_reap code for
	 * deetails.
	 */
	u64 dead_frags;

	/**
	 * @recv_lock: Must be held when accessing @ready_rpcs or @interests.
	 * Separate from @main_lock to reduce contention. If both locks are
	 * needed, @main_lock must be acquired first.
	 */
	spinlock_t recv_lock ____cacheline_aligned_in_smp;

	/**
	 * @ready_rpcs: List of all RPCs that are ready for attention from
	 * an application thread.
	 */
	struct list_head ready_rpcs;

	/**
	 * @interests: List of threads that are currently waiting for
	 * incoming messages via homa_wait_shared.
	 */
	struct list_head interests;

	/**
	 * @client_rpc_buckets: Hash table for fast lookup of client RPCs.
	 * Modifications are synchronized with bucket locks, not
	 * the socket lock.
	 */
	struct homa_rpc_bucket client_rpc_buckets[HOMA_CLIENT_RPC_BUCKETS];

	/**
	 * @server_rpc_buckets: Hash table for fast lookup of server RPCs.
	 * Modifications are synchronized with bucket locks, not
	 * the socket lock.
	 */
	struct homa_rpc_bucket server_rpc_buckets[HOMA_SERVER_RPC_BUCKETS];
};

/**
 * struct homa_v6_sock - For IPv6, additional IPv6-specific information
 * is present in the socket struct after Homa-specific information.
 */
struct homa_v6_sock {
	/** @homa: All socket info except for IPv6-specific stuff. */
	struct homa_sock homa;

	/** @inet6: Socket info specific to IPv6. */
	struct ipv6_pinfo inet6;
};

#ifndef __STRIP__ /* See strip.py */
#endif /* See strip.py */
int                homa_sock_bind(struct homa_net *hnet, struct homa_sock *hsk,
				  u16 port);
void               homa_sock_destroy(struct sock *sk);
void               homa_sock_destruct(struct sock *sk);
void               homa_socktab_fill_scan(struct homa_socktab_scan *scan);
struct homa_sock  *homa_sock_find(struct homa_net *hnet, u16 port);
int                homa_sock_init(struct homa_sock *hsk);
int                homa_sock_link(struct homa_sock *hsk, int port);
void               homa_sock_shutdown(struct homa_sock *hsk);
void               homa_sock_unlink(struct homa_sock *hsk);
int                homa_sock_wait_wmem(struct homa_sock *hsk, int nonblocking);
void               homa_sock_write_space(struct sock *sk);
void               homa_socktab_destroy(struct homa_socktab *socktab,
					struct homa_net *hnet);
void               homa_socktab_end_scan(struct homa_socktab_scan *scan);
void               homa_socktab_init(struct homa_socktab *socktab);
struct homa_sock  *homa_socktab_next(struct homa_socktab_scan *scan);
struct homa_sock  *homa_socktab_start_scan(struct homa_socktab *socktab,
					   struct homa_socktab_scan *scan);

#ifndef __STRIP__ /* See strip.py */
void               homa_bucket_lock_slow(struct homa_rpc_bucket *bucket,
					 u64 id);
void               homa_sock_lock_slow(struct homa_sock *hsk);
void               homa_sock_recv_lock_slow(struct homa_sock *hsk);

/**
 * homa_sock_lock() - Acquire the main_lock for a socket. If the lock
 * isn't immediately available, record stats on the waiting time.
 * @hsk:     Socket to lock.
 */
static inline void homa_sock_lock(struct homa_sock *hsk)
	__acquires(hsk->main_lock)
{
	if (!spin_trylock_bh(&hsk->main_lock))
		homa_sock_lock_slow(hsk);
}

/**
 * homa_sock_recv_lock() - Acquire the recv_lock for a socket. If the lock
 * isn't immediately available, record stats on the waiting time.
 * @hsk:     Socket whose recv_lock should be acquired.
 */
static inline void homa_sock_recv_lock(struct homa_sock *hsk)
	__acquires(hsk->recv_lock)
{
	if (!spin_trylock_bh(&hsk->recv_lock))
		homa_sock_recv_lock_slow(hsk);
}
#else /* See strip.py */
/**
 * homa_sock_lock() - Acquire the main_lock for a socket.
 * @hsk:     Socket to lock.
 */
static inline void homa_sock_lock(struct homa_sock *hsk)
	__acquires(hsk->main_lock)
{
	spin_lock_bh(&hsk->main_lock);
}

/**
 * homa_sock_recv_lock() - Acquire the recv_lock for a socket.
 * @hsk:     Socket whose recv_lock should be acquired.
 */
static inline void homa_sock_recv_lock(struct homa_sock *hsk)
	__acquires(hsk->recv_lock)
{
	spin_lock_bh(&hsk->recv_lock);
}
#endif /* See strip.py */

/**
 * homa_sock_unlock() - Release the main_lock for a socket.
 * @hsk:   Socket to lock.
 */
static inline void homa_sock_unlock(struct homa_sock *hsk)
	__releases(hsk->main_lock)
{
	spin_unlock_bh(&hsk->main_lock);
}

/**
 * homa_sock_recv_unlock() - Release the recv_lock for a socket.
 * @hsk:   Socket whose recv_lock should be released.
 */
static inline void homa_sock_recv_unlock(struct homa_sock *hsk)
	__releases(hsk->recv_lock)
{
	spin_unlock_bh(&hsk->recv_lock);
}

/**
 * homa_socktab_bucket() - Compute the bucket number in a homa_socktab
 * that will contain a particular socket.
 * @hnet:   Network namespace of the desired socket.
 * @port:   Port number of the socket.
 *
 * Return:  The index of the bucket in which a socket matching @hnet and
 *          @port will be found (if it exists).
 */
static inline int homa_socktab_bucket(struct homa_net *hnet, u16 port)
{
#ifdef __UNIT_TEST__
	return port & (HOMA_SOCKTAB_BUCKETS - 1);
#else /* __UNIT_TEST__ */
	return hash_32((uintptr_t)hnet ^ port, HOMA_SOCKTAB_BUCKET_BITS);
#endif /* __UNIT_TEST__ */
}

/**
 * homa_client_rpc_bucket() - Find the bucket containing a given
 * client RPC.
 * @hsk:      Socket associated with the RPC.
 * @id:       Id of the desired RPC.
 *
 * Return:    The bucket in which this RPC will appear, if the RPC exists.
 */
static inline struct homa_rpc_bucket
		*homa_client_rpc_bucket(struct homa_sock *hsk, u64 id)
{
	/* We can use a really simple hash function here because RPC ids
	 * are allocated sequentially.
	 */
	return &hsk->client_rpc_buckets[(id >> 1) &
	       (HOMA_CLIENT_RPC_BUCKETS - 1)];
}

/**
 * homa_server_rpc_bucket() - Find the bucket containing a given
 * server RPC.
 * @hsk:         Socket associated with the RPC.
 * @id:          Id of the desired RPC.
 *
 * Return:    The bucket in which this RPC will appear, if the RPC exists.
 */
static inline struct homa_rpc_bucket
		*homa_server_rpc_bucket(struct homa_sock *hsk, u64 id)
{
	/* Each client allocates RPC ids sequentially, so they will
	 * naturally distribute themselves across the hash space.
	 * Thus we can use the id directly as hash.
	 */
	return &hsk->server_rpc_buckets[(id >> 1)
			& (HOMA_SERVER_RPC_BUCKETS - 1)];
}

#ifndef __STRIP__ /* See strip.py */
/**
 * homa_bucket_lock() - Acquire the lock for an RPC hash table bucket.
 * @bucket:    Bucket to lock.
 * @id:        Id of the RPC on whose behalf the bucket is being locked.
 *             Used only for metrics.
 */
static inline void homa_bucket_lock(struct homa_rpc_bucket *bucket, u64 id)
	__acquires(bucket->lock)
{
	if (!spin_trylock_bh(&bucket->lock))
		homa_bucket_lock_slow(bucket, id);
}
#else /* See strip.py */
/**
 * homa_bucket_lock() - Acquire the lock for an RPC hash table bucket.
 * @bucket:    Bucket to lock.
 * @id:        Id of the RPC on whose behalf the bucket is being locked.
 *             Used only for metrics.
 */
static inline void homa_bucket_lock(struct homa_rpc_bucket *bucket, u64 id)
	__acquires(bucket->lock)
{
	spin_lock_bh(&bucket->lock);
}
#endif /* See strip.py */

/**
 * homa_bucket_unlock() - Release the lock for an RPC hash table bucket.
 * @bucket:   Bucket to unlock.
 * @id:       ID of the RPC that was using the lock.
 */
static inline void homa_bucket_unlock(struct homa_rpc_bucket *bucket, u64 id)
	__releases(bucket->lock)
{
	spin_unlock_bh(&bucket->lock);
}

static inline struct homa_sock *homa_sk(const struct sock *sk)
{
	return (struct homa_sock *)sk;
}

/**
 * homa_sock_wmem_avl() - Returns true if the socket is within its limit
 * for output memory usage. False means that no new messages should be sent
 * until memory is freed.
 * @hsk:   Socket of interest.
 * Return: See above.
 */
static inline bool homa_sock_wmem_avl(struct homa_sock *hsk)
{
	return refcount_read(&hsk->sock.sk_wmem_alloc) < hsk->sock.sk_sndbuf;
}

/**
 * homa_sock_kzalloc() - Allocate zeroed memory with GFP_ATOMIC, charging it
 * to the memory cgroup of a socket (if the socket has one).
 * @hsk:   Socket whose memory cgroup should be charged.
 * @size:  Number of bytes to allocate.
 * Return: The new memory, or NULL if it couldn't be allocated.
 */
static inline void *homa_sock_kzalloc(struct homa_sock *hsk, size_t size)
{
	struct mem_cgroup *memcg, *old;
	void *result;

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
	memcg = hsk->sock.sk_memcg;
#else
	memcg = mem_cgroup_from_sk(&hsk->sock);
#endif
	if (!memcg)
		return kzalloc(size, GFP_ATOMIC);

	/* Callers may run in softirq context, where current is unrelated
	 * to @hsk, so the memcg must be specified explicitly.
	 */
	old = set_active_memcg(memcg);
	result = kzalloc(size, GFP_ATOMIC | __GFP_ACCOUNT);
	set_active_memcg(old);
	return result;
}

/**
 * homa_sock_set_msg() - Record information about the most recent error
 * on a socket, for retrieval by applications via HOMAIOCINFO.
 * @hsk:     Socket on which the error occurred.
 * @msg:     Human-readable description of the error. Must be a static
 *           string.
 */
static inline void homa_sock_set_msg(struct homa_sock *hsk, char *msg)
{
	WRITE_ONCE(hsk->error_msg, msg);
}

#endif /* _HOMA_SOCK_H */
