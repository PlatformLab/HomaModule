// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

/* This file provides simplified substitutes for many Linux variables and
 * functions in order to allow Homa unit tests to be run outside a Linux
 * kernel.
 */

#include "homa_impl.h"
#include "homa_pool.h"
#include "homa_tx_pool.h"
#include "homa_udp_tunnel.h"
#ifndef __STRIP__ /* See strip.py */
#include "homa_qdisc.h"
#endif /* See strip.py */
#include "ccutils.h"
#include "utils.h"

#include <linux/irq_work.h>
#include <linux/rhashtable.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
#include <linux/hrtimer_bases.h>
#endif

#include <errno.h>

/* It isn't safe to include some header files, such as stdlib, because
 * they conflict with kernel header files. The explicit declarations
 * below replace those header files.
 */

extern void       free(void *ptr);
extern void      *malloc(size_t size);
#ifdef memcpy
#undef memcpy
#endif
extern void      *memcpy(void *dest, const void *src, size_t n);

/* The variables below can be set to non-zero values by unit tests in order
 * to simulate error returns from various functions. If bit 0 is set to 1,
 * the next call to the function will fail; bit 1 corresponds to the next
 * call after that, and so on.
 */
int mock_alloc_page_errors;
int mock_alloc_skb_errors;
int mock_cmpxchg_errors;
int mock_copy_data_errors;
int mock_copy_to_frags_errors;
int mock_copy_to_iter_errors;
int mock_copy_to_user_errors;
int mock_cpu_idle;
int mock_dst_check_errors;
int mock_ethtool_ksettings_errors;
int mock_import_ubuf_errors;
int mock_import_iovec_errors;
int mock_kmalloc_errors;
int mock_kthread_create_errors;
int mock_prepare_to_wait_errors;
int mock_register_pernet_errors;
int mock_register_protosw_errors;
int mock_register_qdisc_errors;
int mock_register_sysctl_errors;
int mock_rht_init_errors;
int mock_rht_insert_errors;
int mock_route_errors;
int mock_trylock_errors;
int mock_udp_create_errors;
int mock_vmalloc_errors;
int mock_wait_intr_irq_errors;

/* The value that prepare_to_wait_event should return when
 * mock_prepare_to_wait_errors is nonzero.
 */
int mock_prepare_to_wait_status = -ERESTARTSYS;

/* The return value from calls to signal_pending(). */
int mock_signal_pending;

/* If a test sets this variable to nonzero, ip_local_out and
 * udp_tunnel6_xmit_skb will log outgoing packets using the long format
 * rather than short.
 */
int mock_xmit_log_verbose;

/* If a test sets this variable to nonzero, log messages are generated
 * for various calls related to UDP tunnel sockets.
 */
int mock_log_udp;

/* Every UDP socket created during the current test. */
#define MOCK_MAX_UDP_SOCKS 40
static struct {
	struct socket *socket;
	bool open;
} mock_udp_socks[MOCK_MAX_UDP_SOCKS];
static int mock_num_udp_socks;

/* If a test sets this variable to nonzero, calls to wake_up and
 * wake_up_all will be logged.
 */
int mock_log_wakeups;

/* If a test sets this variable to nonzero, call_rcu_sched will log
 * whenever it is invoked.
 */
int mock_log_rcu_sched;

/* If set by a test to nonzero, kmalloc will log whenever it is invoked.
 * The value is the expected "units" of allocation, in bytes (e.g. the size
 * of each object in an array); the log message will indicate how many
 * units were requested.
 */
int mock_log_mallocs;

/* True means copy_from_iter should not log anything; false means
 * it will log info about what it has copied.
 */
bool mock_copy_from_iter_no_log;

/* A zero value means that copy_to_user will actually copy bytes to
 * the destination address; if nonzero, then 0 bits determine which
 * copies actually occur (bit 0 for the first copy, etc., just like
 * error masks).
 */
int mock_copy_to_user_dont_copy;

/* HOMA_BPAGE_SIZE will evaluate to this. */
int mock_bpage_size = 0x10000;

/* HOMA_BPAGE_SHIFT will evaluate to this. */
int mock_bpage_shift = 16;

/* True means that mock_alloc_pages will refuse any allocation request
 * for pages larger than PAGE_SIZE.
 */
bool mock_no_high_order_pages = false;

/* Keeps track of all the spinlocks that have been locked but not unlocked.
 * Reset for each test.
 */
static struct unit_hash *spinlocks_held;

/* Keeps track of all the blocks of memory that have been allocated by
 * kmalloc but not yet freed by kfree. The value is a string indicating
 * whethher the block must be freed with kfree or kvfree. Reset for each test.
 */
static struct unit_hash *kmallocs_in_use;

/* Keeps track of all the results returned by proc_create that have not
 * yet been closed by calling proc_remove. Reset for each test.
 */
static struct unit_hash *proc_files_in_use;

/* Keeps track of all the results returned by alloc_pages that have
 * not yet been released by calling put_page. The value of each entry is
 * a (char *) giving the reference count for the page. Reset for each test.
 */
static struct unit_hash *pages_in_use;

/* Number of qdiscs that have been registered but not yet unregistered
 * during the current test. Reset for each test.
 */
static int registered_qdiscs;

/* Registered by most recent call to register_qdisc. */
static struct Qdisc_ops *qdisc_ops;

/* Keeps track of all the results returned by ip_route_output_flow that
 * have not yet been freed. Reset for each test.
 */
static struct unit_hash *routes_in_use;

/* Keeps track of all sk_buffs that are alive in the current test.
 * Reset for each test.
 */
static struct unit_hash *skbs_in_use;

/* Keeps track of all the blocks of memory that have been allocated by
 * vmalloc but not yet freed by vfree. Reset for each test.
 */
static struct unit_hash *vmallocs_in_use;

/* The number of locks (other than spin locks) that have been acquired
 * but not yet released. Should be 0 at the end of each test.
 */
static int mock_active_locks;

/* Total number of successful spinlock acquisitions during current test. */
int mock_total_spin_locks;

/* The number of times rcu_read_lock has been called minus the number
 * of times rcu_read_unlock has been called.
 * Should be 0 at the end of each test.
 */
static int mock_active_rcu_locks;

/* Pointers to memory blocks that were passed to kfree_rcu; they will
 * be freed by mock_rcu_free.
 */
#define MAX_RCU_FREES 100
static void *rcu_frees[MAX_RCU_FREES];

/* The number of entries in rcu_frees that are currently occupied. */
static int num_rcu_frees;

/* Used to queue up RCU requests made by calls to call_rcu.  They will
 * be free by mock_rcu_free.
 */
struct rcu_head *mock_first_rcu, *mock_last_rcu;

/* Number of calls to sock_hold that haven't been matched with calls
 * to sock_put.
 */
int mock_sock_holds;

/* Number of calls to homa_rpc_hold that haven't been matched with calls
 * to homa_rpc_put.
 */
int mock_rpc_holds;

/* The number of times local_bh_disable() has been invoked, minus the
 * number of times local_bh_enable has been invoked.
 */
static int mock_local_bh_disables;

/* The number of times local_lock_nested_bh() has been invoked, minus the
 * number of times local_unlock_nested_bh has been invoked.
 */
static int mock_local_bh_locks;

/* The number of times preempt_disable() has been invoked, minus the
 * number of times preempt_enable has been invoked.
 */
static int mock_preempt_disables;

/* Used as the return value for calls to homa_clock. */
u64 mock_clock;

/* Add this value to mock_clock every time homa_clock is invoked. */
u64 mock_clock_tick;

/* If values are present here, use them as the return values from
 * homa_clock, without considering mock_clock or mock_clock_tick.
 */
#define MAX_CLOCK_VALS 10
u64 mock_clock_vals[MAX_CLOCK_VALS];
int mock_next_clock_val = 0;
int mock_num_clock_vals = 0;

/* Used as the return value for tt_get_cycles. */
u64 mock_tt_cycles;

unsigned int tsc_khz = 1000000;

/* True means that kthread_stop has been invoked for some thread,
 * so kthread_should_stop should return true.
 */
bool mock_exit_thread;

/* Indicates whether we should be simulating IPv6 or IPv4 in the
 * current test. Can be overridden by a test.
 */
bool mock_ipv6 = true;

/* The value to use for mock_ipv6 in each test unless overridden. */
bool mock_ipv6_default;

/* Total number of bytes passed to kernel_write in the most recent call
 * in the current test.
 */
int mock_kernel_write_bytes;

/* Information about priorities for outbound packets is appended to
 * this string.
 */
char mock_xmit_prios[1000];
int mock_xmit_prios_offset;

/* Maximum packet size allowed by "network" (see homa_tx_copy_from_user);
 * chosen so that data packets will have UNIT_TEST_DATA_PER_PACKET bytes
 * of payload. The variable can be modified if useful in some tests.
 * Set by mock_sock_init.
 */
int mock_mtu;

/* Value for mock_ip_mtu_locked to return. */
int mock_mtu_locked;

/* Used instead of MAX_SKB_FRAGS when running some unit tests. */
int mock_max_skb_frags = 10;

/* Indices are core numbers, value is NUMA node for that core. */
int mock_numa_nodes[20];

/* Defines range of NUMA ids. */
int mock_num_numas = 5;

/* Bits determine the result of successive calls to compound order, starting
 * at the lowest bit. 0 means return HOMA_SKB_PAGE_ORDER, 1 means return 0.
 */
int mock_compound_order_mask;

/* Bits specify the NUMA node number that will be returned by the next
 * calls to mock_page_to_nid, starting with the low-order bit.
 */
int mock_page_nid_mask;

/* Used to collect printk output. */
char mock_printk_output [5000];

/* Current value of the "active memcg" set by set_active_memcg. */
struct mem_cgroup *mock_active_memcg;

/* Used as the return values from rhashtable_walk_next calls. */
void **mock_rht_walk_results;
int mock_rht_num_walk_results;

/* Bit N indicates whether homa_softirq_pending should return true for
 * core N.
 */
u64 mock_softirq_pending_mask;

/* Used instead of HOMA_MIN_DEFAULT_PORT by homa_skb.c. */
__u16 mock_min_default_port = 0x8000;

/* Used as sk_socket for all sockets created by mock_sock_init.
 * Its sk field points to the most recently created Homa socket. */
static struct socket mock_socket;

/* Linked into the wait queue of mock_socket by mock_sock_init, so that
 * the queue appears to have a sleeper.
 */
static struct wait_queue_entry mock_sleeper;

/* Each of the entries in mock_hnets below is associated with the
 * corresonding entry in mock_nets.
 */
#define MOCK_MAX_NETS 10
struct net mock_nets[MOCK_MAX_NETS];
struct homa_net *mock_hnets[MOCK_MAX_NETS];
struct net_device mock_devices[MOCK_MAX_NETS];

/* Connects mock_task to mock_nets. */
struct nsproxy mock_nsproxy = {.net_ns = &mock_nets[0]};

/* Used as current task during tests. Also returned by kthread_run. */
struct task_struct mock_task = {.nsproxy = &mock_nsproxy};

/* Nonzero means don't generate a unit test failure when freeing peers
 * if the reference count isn't zero (log a message instead).
 */
int mock_peer_free_no_fail;

/* Link speed to return from mock_get_link_ksettings. */
int mock_link_mbps = 10000;

struct ethtool_ops mock_ethtool_ops =
		{.get_link_ksettings = mock_get_link_ksettings};
struct dst_ops mock_dst_ops = {
	.family = AF_INET,
	.mtu = mock_get_mtu,
	.check = mock_dst_check};
struct dst_ops mock_dst6_ops = {
	.family = AF_INET6,
	.mtu = mock_get_mtu,
	.check = mock_dst_check};
struct netdev_queue mock_net_queue = {.state = 0};

/* Use this as the dev queue index in new skbs. */
int mock_queue_index = 0;

/* Number of invocations of netif_schedule_queue. */
int mock_netif_schedule_calls;

/* True means that failures should be logged if a test ends with buffer
 * space still allocated in a homa_pool.
 */
bool mock_check_bpool_leaks = true;

/* Keeps track of all of the sockets created by mock_sock_init during the
 * current test that have not yet been destructed. Used to attribute calls
 * to refcount_inc_not_zero to a socket (or not), and to destruct sockets
 * at the end of each test.
 */
#define MOCK_MAX_SOCKS 100
struct homa_sock *mock_socks[MOCK_MAX_SOCKS];
int mock_num_socks;

/* Keeps track of the reasons given for freeing skbs. */
#define MAX_DROP_REASONS 10
enum skb_drop_reason mock_drop_reasons[MAX_DROP_REASONS];
int mock_num_drop_reasons;

/* Integer value that will be used for the value of the sysctl variable
 * in calls to functions like proc_dointvec.
 */
int mock_sysctl_intval;

const struct net_offload *inet_offloads[MAX_INET_PROTOS];
const struct net_offload *inet6_offloads[MAX_INET_PROTOS];

static struct hrtimer_clock_base clock_base;
struct task_struct *current_task = &mock_task;
unsigned long ex_handler_refcount;
struct net init_net;
unsigned long volatile jiffies = 1100;
unsigned int nr_cpu_ids = 8;
unsigned long page_offset_base;
unsigned long phys_base;
unsigned long vmemmap_base;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
kmem_buckets kmalloc_caches[NR_KMALLOC_TYPES];
#endif
unsigned long random_kmalloc_seed;
#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 3, 0)
int __preempt_count;
#else
unsigned long __preempt_count;
#endif
int cpu_number = 1;
#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 3, 0)
char sock_flow_table[RPS_SOCK_FLOW_TABLE_SIZE(1024)];
#else
/* The low-order bits of an rps_tag_ptr hold log2 of the table size. The size
 * is rps_cpu_mask + 1.
 */
struct rps_sock_flow_table sock_flow_table[32] __aligned(32);
#endif
struct net_hotdata net_hotdata = {
	.rps_cpu_mask = 0x1f,
#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 3, 0)
	.rps_sock_flow_table = (struct rps_sock_flow_table *) sock_flow_table
#else
	.rps_sock_flow_table = (rps_tag_ptr) sock_flow_table + 5
#endif
};
int debug_locks;
struct static_call_key __SCK__cond_resched;
struct static_call_key __SCK__might_resched;
struct static_call_key __SCK__preempt_schedule;
struct static_call_key __SCK__WARN_trap;
struct paravirt_patch_template pv_ops;
struct workqueue_struct *system_wq;
struct workqueue_struct *system_percpu_wq;
struct workqueue_struct *system_bh_wq;
struct static_key_true validate_usercopy_range;
unsigned long __per_cpu_offset[NR_CPUS];
struct tracepoint __tracepoint_sched_set_state_tp;

#ifdef CONFIG_DEBUG_LOCK_ALLOC
struct lockdep_map rcu_lock_map;
#endif /* CONFIG_DEBUG_LOCK_ALLOC */

extern void add_wait_queue(struct wait_queue_head *wq_head,
		struct wait_queue_entry *wq_entry)
{}

struct sk_buff *__alloc_skb(unsigned int size, gfp_t priority, int flags,
		int node)
{
	struct sk_buff *skb;
	int shinfo_size;

	if (mock_check_error(&mock_alloc_skb_errors))
		return NULL;
	skb = malloc(sizeof(struct sk_buff));
	if (skb == NULL)
		FAIL(" skb malloc failed in %s", __func__);
	memset(skb, 0, sizeof(*skb));
	if (!skbs_in_use)
		skbs_in_use = unit_hash_new();
	unit_hash_set(skbs_in_use, skb, "used");
	shinfo_size = SKB_DATA_ALIGN(sizeof(struct skb_shared_info));
	skb->head = malloc(size + shinfo_size);
	memset(skb->head, 0, size + shinfo_size);
	if (skb->head == NULL)
		FAIL(" data malloc failed in %s", __func__);
	skb->data = skb->head;
	skb_reset_tail_pointer(skb);
	skb->end = skb->tail + size;
	skb->network_header = 0;
	skb->transport_header = 0;
	skb->data_len = 0;
	skb->len = 0;
	skb->users.refs.counter = 1;
	skb->_skb_refdst = 0;
	ip_hdr(skb)->saddr = 0;
	skb->truesize = SKB_TRUESIZE(size);
	skb->dev = &mock_devices[0];
	return skb;
}

int autoremove_wake_function(struct wait_queue_entry *wq_entry, unsigned mode,
			     int sync, void *key)
{
	return 0;
}

void BUG_func(void)
{}

void call_rcu(struct rcu_head *head, void free_func(struct rcu_head *head))
{
	unit_log_printf("; ", "call_rcu invoked");
	head->func = free_func;
	head->next = NULL;
	if (!mock_first_rcu)
		mock_first_rcu = head;
	else
		mock_last_rcu->next = head;
	mock_last_rcu = head;
}

bool cancel_work_sync(struct work_struct *work)
{
	unit_log_printf("; ", "cancel_work_sync invoked");
	return false;
}

void __check_object_size(const void *ptr, unsigned long n, bool to_user) {}

void consume_skb(struct sk_buff *skb) {
	kfree_skb(skb);
}

size_t _copy_from_iter(void *addr, size_t bytes, struct iov_iter *iter)
{
	size_t bytes_left = bytes;

	if (mock_check_error(&mock_copy_data_errors))
		return false;
	if (bytes > iter->count) {
		unit_log_printf("; ", "copy_from_iter needs %lu bytes, but iov_iter has only %lu", bytes,
				iter->count);
		return 0;
	}
	while (bytes_left > 0) {
		struct iovec *iov = (struct iovec *) iter_iov(iter);
		uintptr_t int_base = (uintptr_t)iov->iov_base;
		size_t chunk_bytes = iov->iov_len;

		if (chunk_bytes > bytes_left)
			chunk_bytes = bytes_left;
		if (!mock_copy_from_iter_no_log)
			unit_log_printf("; ",
					"_copy_from_iter %lu bytes at %lu",
					chunk_bytes, int_base);
		/* Copy actual data unless it the iterator address is
		 * obviously bogus (e.g. created by passing NULL to
		 * unit_iov_iter).
		 */
		if (int_base > 1000000)
			memcpy(addr, iov->iov_base, chunk_bytes);
		addr = (u8 *)addr + chunk_bytes;
		bytes_left -= chunk_bytes;
		iter->count -= chunk_bytes;
		iov->iov_base = (void *) (int_base + chunk_bytes);
		iov->iov_len -= chunk_bytes;
		if (iov->iov_len == 0)
			iter->__iov++;
	}
	return bytes;
}

bool _copy_from_iter_full(void *addr, size_t bytes, struct iov_iter *i)
{
	if (mock_check_error(&mock_copy_data_errors))
		return false;
	unit_log_printf("; ", "_copy_from_iter_full copied %lu bytes", bytes);
	return true;
}

bool _copy_from_iter_full_nocache(void *addr, size_t bytes, struct iov_iter *i)
{
	if (mock_check_error(&mock_copy_data_errors))
		return false;
	unit_log_printf("; ", "_copy_from_iter_full_nocache copid %lu bytes",
			bytes);
	return true;
}

size_t _copy_to_iter(const void *addr, size_t bytes, struct iov_iter *i)
{
	if (mock_check_error(&mock_copy_to_iter_errors))
		return 0;
	unit_log_printf("; ", "_copy_to_iter: %.*s", (int) bytes,
			(char *) addr);
	return bytes;
}

unsigned long _copy_to_user(void __user *to, const void *from, unsigned long n)
{
	if (mock_check_error(&mock_copy_to_user_errors))
		return -1;
	if (!mock_check_error(&mock_copy_to_user_dont_copy))
		memcpy(to, from, n);
	unit_log_printf("; ", "_copy_to_user copied %lu bytes to %p", n, to);
	return 0;
}

unsigned long _copy_from_user(void *to, const void __user *from,
		unsigned long n)
{
	u64 int_from = (u64) from;

	if (mock_check_error(&mock_copy_data_errors))
		return 1;
	if (int_from > 200000)
		memcpy(to, from, n);
	unit_log_printf("; ", "_copy_from_user %lu bytes at %llu", n, int_from);
	return 0;
}

void __copy_overflow(int size, unsigned long count)
{
	abort();
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 0, 0)
__sum16 csum_ipv6_magic(const struct in6_addr *saddr,
			const struct in6_addr *daddr,
			__u32 len, __u8 proto, __wsum csum)
{
	return 0;
}
#endif

#ifdef CONFIG_DEBUG_LOCK_ALLOC
int debug_lockdep_rcu_enabled(void)
{
	return 0;
}
#endif

int __dev_queue_xmit(struct sk_buff *skb, struct net_device *sb_dev)
{
	struct homa_data_hdr *h;

	h = homa_header(skb);
	unit_log_printf("; ", "__dev_queue_xmit invoked for id %llu, offset %d",
			be64_to_cpu(h->common.sender_id), ntohl(h->offset));
	kfree_skb(skb);
	return 0;
}

int do_wait_intr_irq(wait_queue_head_t *, wait_queue_entry_t *)
{
	UNIT_HOOK("do_wait_intr_irq");
	if (mock_check_error(&mock_wait_intr_irq_errors))
		return -ERESTARTSYS;
	return 0;
}

void dst_release(struct dst_entry *dst)
{
	if (!dst)
		return;
	if (!rcuref_put(&dst->__rcuref))
		return;
	if (!routes_in_use || unit_hash_get(routes_in_use, dst) == NULL) {
		FAIL(" %s on unknown route", __func__);
		return;
	}
	unit_hash_erase(routes_in_use, dst);
	free(dst);
}

void finish_wait(struct wait_queue_head *wq_head,
		struct wait_queue_entry *wq_entry)
{}

__u32 __get_hash_from_flowi6(const struct flowi6 *fl6, struct flow_keys *keys)
{
	memset(keys, 0, sizeof(*keys));
	return 0x12345;
}

void get_random_bytes(void *buf, size_t nbytes)
{
	memset(buf, 0, nbytes);
}

u32 get_random_u32(void)
{
	return 0;
}

int hrtimer_cancel(struct hrtimer *timer)
{
	return 0;
}

u64 hrtimer_forward(struct hrtimer *timer, ktime_t now,
		ktime_t interval)
{
	return 0;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
ktime_t hrtimer_get_time(void)
{
	return 0;
}
#endif

void hrtimer_init(struct hrtimer *timer, clockid_t clock_id,
		  enum hrtimer_mode mode)
{
	timer->base = &clock_base;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
	/* struct hrtimer_clock_base lost its get_time member in 6.18. */
	clock_base.get_time = &hrtimer_get_time;
#endif
}

void hrtimer_setup(struct hrtimer *timer,
		   enum hrtimer_restart (*function)(struct hrtimer *),
		   clockid_t clock_id, enum hrtimer_mode mode)
{
	timer->base = &clock_base;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
	clock_base.get_time = &hrtimer_get_time;
#endif
	timer->function = function;
}

void hrtimer_start_range_ns(struct hrtimer *timer, ktime_t tim,
		u64 range_ns, const enum hrtimer_mode mode)
{}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
void __icmp_send(struct sk_buff *skb, int type, int code, __be32 info,
		const struct inet_skb_parm *parm)
#else
void __icmp_send(struct sk_buff *skb, int type, int code, __be32 info,
		const struct ip_options *opt)
#endif
{
	unit_log_printf("; ", "icmp_send type %d, code %d", type, code);
}

void icmp6_send(struct sk_buff *skb, u8 type, u8 code, u32 info,
		const struct in6_addr *force_saddr,
		const struct inet6_skb_parm *parm)
{
	unit_log_printf("; ", "icmp6_send type %d, code %d", type, code);
}

int idle_cpu(int cpu)
{
	return mock_check_error(&mock_cpu_idle);
}

ssize_t import_iovec(int type, const struct iovec __user *uvector,
		unsigned long nr_segs, unsigned int fast_segs,
		struct iovec **iov, struct iov_iter *iter)
{
	ssize_t size;
	unsigned int i;

	*iov = kmalloc(nr_segs*sizeof(struct iovec), GFP_KERNEL);
	if (mock_check_error(&mock_import_iovec_errors))
		return -EINVAL;
	size = 0;
	for (i = 0; i < nr_segs; i++) {
		size += uvector[i].iov_len;
		(*iov)[i] = uvector[i];
	}
	iov_iter_init(iter, type, *iov, nr_segs, size);
	return size;
}

bool irq_work_queue(struct irq_work *work)
{
	return true;
}

void irq_work_sync(struct irq_work *work)
{}

int import_ubuf(int rw, void __user *buf, size_t len, struct iov_iter *i)
{
	if (mock_check_error(&mock_import_ubuf_errors))
		return -EACCES;
	iov_iter_ubuf(i, rw,  buf, len);
	return 0;
}

int inet6_getname(struct socket *sock, struct sockaddr *uaddr, int peer)
{
	return 0;
}

int inet6_ioctl(struct socket *sock, unsigned int cmd, unsigned long arg)
{
	return 0;
}

int inet6_register_protosw(struct inet_protosw *p)
{
	if (mock_check_error(&mock_register_protosw_errors))
		return -EINVAL;
	return 0;
}

int inet6_release(struct socket *sock)
{
	return 0;
}

void inet6_unregister_protosw(struct inet_protosw *p)
{
	UNIT_LOG("; ", "inet6_unregister_protosw %u", p->protocol);
}

int inet_dgram_connect(struct socket *sock, struct SOCKADDR *uaddr,
		       int addr_len, int flags)
{
	return 0;
}

int inet_getname(struct socket *sock, struct sockaddr *uaddr, int peer)
{
	return 0;
}

int inet_ioctl(struct socket *sock, unsigned int cmd, unsigned long arg)
{
	return 0;
}

int inet_recvmsg(struct socket *sock, struct msghdr *msg, size_t size,
		int flags)
{
	return 0;
}

void inet_register_protosw(struct inet_protosw *p)
{}

int inet_release(struct socket *sock)
{
	return 0;
}

int inet_sendmsg(struct socket *sock, struct msghdr *msg, size_t size)
{
	return 0;
}

void inet_unregister_protosw(struct inet_protosw *p)
{
	UNIT_LOG("; ", "inet_unregister_protosw %u", p->protocol);
}

void __init_swait_queue_head(struct swait_queue_head *q, const char *name,
		struct lock_class_key *key)
{}

void init_wait_entry(struct wait_queue_entry *wq_entry, int flags)
{}

void __init_waitqueue_head(struct wait_queue_head *wq_head, const char *name,
			   struct lock_class_key *)
{}

void iov_iter_init(struct iov_iter *i, unsigned int direction,
			const struct iovec *iov, unsigned long nr_segs,
			size_t count)
{
	direction &= READ | WRITE;
	i->iter_type = ITER_IOVEC | direction;
	i->__iov = iov;
	i->nr_segs = nr_segs;
	i->iov_offset = 0;
	i->count = count;
}

void iov_iter_revert(struct iov_iter *i, size_t bytes)
{
	unit_log_printf("; ", "iov_iter_revert %lu", bytes);
}

int ip6_datagram_connect(struct sock *sk, struct SOCKADDR *addr, int addr_len)
{
	return 0;
}

struct dst_entry *ip6_dst_check(struct dst_entry *dst, u32 cookie)
{
	if (mock_check_error(&mock_dst_check_errors))
		return NULL;
	return dst;
}

int ip6_dst_hoplimit(struct dst_entry *dst)
{
	return 64;
}

struct dst_entry *ip6_dst_lookup_flow(struct net *net, const struct sock *sk,
		struct flowi6 *fl6, const struct in6_addr *final_dst)
{
	struct rtable *route;

	if (mock_check_error(&mock_route_errors))
		return ERR_PTR(-EHOSTUNREACH);
	route = malloc(sizeof(struct rtable));
	if (!route) {
		FAIL(" malloc failed");
		return ERR_PTR(-ENOMEM);
	}
	rcuref_init(&route->dst.__rcuref, 1);
	route->dst.ops = &mock_dst6_ops;
	route->dst.dev = &mock_devices[0];

	/* This forces all calls to dst_check to invoke mock_dst_check,
	 * which gives us control over whether an error is returned
	 * (via mock_dst_check_errors).
	 */
	route->dst.obsolete = 1;
	if (!routes_in_use)
		routes_in_use = unit_hash_new();
	unit_hash_set(routes_in_use, route, "used");
	return &route->dst;
}

unsigned int ip6_mtu(const struct dst_entry *dst)
{
	return mock_mtu;
}

struct dst_entry *ipv4_dst_check(struct dst_entry *dst, u32 cookie)
{
	if (mock_check_error(&mock_dst_check_errors))
		return NULL;
	return dst;
}

unsigned int ipv4_mtu(const struct dst_entry *dst)
{
	return mock_mtu;
}

void __ip_select_ident(struct net *net, struct iphdr *iph, int segs)
{
	iph->id = htons(1000);
	if (mock_log_udp)
		unit_log_printf("; ", "__ip_select_ident segs %d", segs);
}

int ip_local_out(struct net *net, struct sock *sk, struct sk_buff *skb)
{
	int homa_offset = skb_transport_offset(skb) + sizeof(struct udphdr);
	struct udphdr *uh = udp_hdr(skb);
	struct iphdr *iph = ip_hdr(skb);
	u8 *cb = (u8 *)IPCB(skb);
	__be32 saddr = iph->saddr;
	int i;

	/* Log the packet as udp_tunnel6_xmit_skb does, before any IP
	 * header exists (so no source address).
	 */
	iph->saddr = 0;
	__skb_pull(skb, homa_offset);
	mock_udp_log_xmit(skb, iph->tos);
	__skb_push(skb, homa_offset);
	iph->saddr = saddr;
	if (!skb_dst(skb))
		FAIL(" no dst for outgoing packet");
	if (mock_log_udp) {
		unit_log_printf("; ", "ip_local_out v%d ihl %d tos %d ttl %d proto %d %s->%s",
				iph->version, iph->ihl, iph->tos, iph->ttl,
				iph->protocol,
				homa_print_ipv4_addr(iph->saddr),
				homa_print_ipv4_addr(iph->daddr));
		unit_log_printf("", " frag_off 0x%x id %d udp %d->%d len %d priority %u mark %u",
				ntohs(iph->frag_off), ntohs(iph->id),
				ntohs(uh->source), ntohs(uh->dest),
				ntohs(uh->len), skb->priority, skb->mark);
		if (skb->ip_summed == CHECKSUM_PARTIAL)
			unit_log_printf("", "%s",
					skb_checksum_start(skb) == (u8 *)uh &&
					skb->csum_offset ==
					offsetof(struct udphdr, check) ?
					" csum_partial" : " bad_csum_location");
		for (i = 0; i < sizeof(struct inet_skb_parm); i++) {
			if (cb[i] != 0) {
				unit_log_printf("", " ipcb_not_cleared");
				break;
			}
		}
	}
	kfree_skb(skb);
	return 0;
}

struct rtable *ip_route_output_flow(struct net *net, struct flowi4 *flp4,
		const struct sock *sk)
{
	struct rtable *route;

	if (mock_check_error(&mock_route_errors))
		return ERR_PTR(-EHOSTUNREACH);
	route = malloc(sizeof(struct rtable));
	if (!route) {
		FAIL(" malloc failed");
		return ERR_PTR(-ENOMEM);
	}
	rcuref_init(&route->dst.__rcuref, 1);
	route->dst.ops = &mock_dst_ops;
	route->dst.dev = &mock_devices[0];

	/* This forces all calls to dst_check to invoke mock_dst_check,
	 * which gives us control over whether an error is returned
	 * (via mock_dst_check_errors).
	 */
	route->dst.obsolete = 1;
	if (!routes_in_use)
		routes_in_use = unit_hash_new();
	unit_hash_set(routes_in_use, route, "used");
	return route;
}

int ip4_datagram_connect(struct sock *sk, struct SOCKADDR *uaddr,
		int addr_len)
{
	return 0;
}

void device_set_wakeup_capable(struct device *dev, bool capable)
{}

void device_wakeup_disable(struct device *dev)
{}

int device_wakeup_enable(struct device *dev)
{
	return 0;
}

int filp_close(struct file *, fl_owner_t id)
{
	return 0;
}

struct file *filp_open(const char *, int, umode_t)
{
	return NULL;
}

void __fortify_panic(const u8 reason, const size_t avail, const size_t size)
{
	FAIL(" __fortify_panic invoked");

	/* API prohibits return. */
	while (1) ;
}

ssize_t kernel_read(struct file *file, void *buf, size_t count, loff_t *pos)
{
	return 0;
}

ssize_t kernel_write(struct file *file, const void *buf, size_t count,
		loff_t *pos)
{
	mock_kernel_write_bytes += count;
	return count;
}

void kfree(const void *block)
{
	mock_free(block, "kfree");
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
void kfree_skb_reason(struct sk_buff *skb, enum skb_drop_reason reason)
#else
void __kfree_skb(struct sk_buff *skb)
#endif
{
	int i;
	struct skb_shared_info *shinfo = skb_shinfo(skb);

	skb->users.refs.counter--;
	if (skb->users.refs.counter > 0)
		return;
	skb_dst_drop(skb);
	if (!skbs_in_use || unit_hash_get(skbs_in_use, skb) == NULL) {
		FAIL(" kfree_skb on unknown sk_buff");
		return;
	}
	unit_hash_erase(skbs_in_use, skb);
	while (shinfo->frag_list) {
		struct sk_buff *next = shinfo->frag_list->next;

		kfree_skb(shinfo->frag_list);
		shinfo->frag_list = next;
	}
	for (i = 0; i < shinfo->nr_frags; i++)
		put_page(skb_frag_page(&shinfo->frags[i]));
	free(skb->head);
	free(skb);
}

void kfree_skb_list_reason(struct sk_buff *segs, enum skb_drop_reason reason)
{
	while (segs) {
		struct sk_buff *next = segs->next;

		__kfree_skb(segs);
		segs = next;
	}
}

void *__kmalloc_cache_noprof(struct kmem_cache *s, gfp_t gfpflags, size_t size)
{
	return mock_malloc(size, gfpflags, "kfree");
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 3, 0)
void kvfree_call_rcu(struct rcu_head *head, void *block)
#else
void kvfree_call_rcu(struct kvfree_rcu_head *head, void *block)
#endif
{
	if (block == NULL)
		return;
	UNIT_HOOK("kfree");
	if (num_rcu_frees >= MAX_RCU_FREES) {
		FAIL(" num_rcu_frees exceeded MAX_RCU_FREES (%d)",
		     MAX_RCU_FREES);
		mock_free(block, "kvfree");
	} else {
		rcu_frees[num_rcu_frees] = block;
		num_rcu_frees++;
	}
}

#ifdef CONFIG_DEBUG_ATOMIC_SLEEP
void __might_sleep(const char *file, int line)
{
	UNIT_HOOK("might_sleep");
}
#endif

void *__kmalloc_noprof(size_t size, gfp_t flags)
{
	return mock_malloc(size, flags, "kfree");
}

int kstrtoint(const char *s, unsigned int base, int *res)
{
	long int strtol(const char *nptr, char **endptr, int base);
	char *end;

	errno = 0;
	*res = strtol(s, &end, base);
	if (end == s)
		return -EINVAL;
	return -errno;
}

void kvfree(const void *addr)
{
	mock_free(addr, "kvfree");
}

void kvfree_atomic(const void *addr)
{
	kvfree(addr);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
void *__kvmalloc_node_noprof(DECL_BUCKET_PARAMS(size, b), unsigned long align,
			     gfp_t flags, int node)
#else
void *__kvmalloc_node_noprof(DECL_BUCKET_PARAMS(size, b), gfp_t flags, int node)
#endif
{
	return mock_malloc(size, flags, "kvfree");
}

struct task_struct *kthread_create_on_node(int (*threadfn)(void *data),
					   void *data, int node,
					   const char namefmt[],
					   ...)
{
	if (mock_check_error(&mock_kthread_create_errors))
		return ERR_PTR(-EACCES);
	return &mock_task;
}

bool kthread_should_stop(void) {
	return mock_exit_thread;
}

int kthread_stop(struct task_struct *k)
{
	unit_log_printf("; ", "kthread_stop");
	mock_exit_thread = true;
	return 0;
}

#ifdef CONFIG_DEBUG_LIST
bool __list_add_valid(struct list_head *new, struct list_head *prev,
		      struct list_head *next)
{
	return true;
}
#endif

bool __list_add_valid_or_report(struct list_head *new, struct list_head *prev,
				struct list_head *next)
{
	return true;
}

#ifdef CONFIG_DEBUG_LIST
bool __list_del_entry_valid(struct list_head *entry)
{
	return true;
}
#endif

bool __list_del_entry_valid_or_report(struct list_head *entry)
{
	return true;
}

void __local_bh_enable_ip(unsigned long ip, unsigned int cnt) {}

#ifdef CONFIG_DEBUG_LOCK_ALLOC
void lock_acquire(struct lockdep_map *lock, unsigned int subclass,
		  int trylock, int read, int check,
		  struct lockdep_map *nest_lock, unsigned long ip)
{}

void lockdep_rcu_suspicious(const char *file, const int line, const char *s)
{}
#endif

int lock_is_held_type(const struct lockdep_map *lock, int read)
{
	return 0;
}

#ifdef CONFIG_DEBUG_LOCK_ALLOC
void lock_release(struct lockdep_map *lock, unsigned long ip)
{}
#endif

void lock_sock_nested(struct sock *sk, int subclass)
{
	mock_active_locks++;
	sk->sk_lock.owned = 1;
}

ssize_t __modver_version_show(const struct module_attribute *a,
		struct module_kobject *b, char *c)
{
	return 0;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 19, 0)
void __mutex_init(struct mutex *lock, const char *name,
			 struct lock_class_key *key)
{}
#endif

/* since 6.19, static inline __mutex_init() calls mutex_init_generic(). */
void mutex_init_generic(struct mutex *lock)
{}

#ifdef CONFIG_DEBUG_LOCK_ALLOC
void mutex_lock_nested(struct mutex *lock, unsigned int subclass)
#else
void mutex_lock(struct mutex *lock)
#endif
{
	UNIT_HOOK("mutex_lock");
	mock_active_locks++;
}

void mutex_unlock(struct mutex *lock)
{
	UNIT_HOOK("unlock");
	mock_active_locks--;
}

void netif_schedule_queue(struct netdev_queue *txq)
{
	mock_netif_schedule_calls++;
}

int netif_receive_skb(struct sk_buff *skb)
{
	struct homa_data_hdr *h = homa_header(skb);

	unit_log_printf("; ", "netif_receive_skb, id %llu, offset %d",
			be64_to_cpu(h->common.sender_id), ntohl(h->offset));
	return 0;
}

void __netif_schedule(struct Qdisc *q)
{}

void preempt_count_add(int val)
{
	int i;

	for (i = 0; i < val; i++)
		preempt_disable();
}

void preempt_count_sub(int val)
{
	int i;

	for (i = 0; i < val; i++)
		preempt_enable();
}

long prepare_to_wait_event(struct wait_queue_head *wq_head,
		struct wait_queue_entry *wq_entry, int state)
{
	UNIT_HOOK("prepare_to_wait");
	if (mock_check_error(&mock_prepare_to_wait_errors))
		return mock_prepare_to_wait_status;
	return 0;
}

int _printk(const char *format, ...)
{
	int len = strlen(mock_printk_output);
	int available;
	va_list ap;

	available = sizeof(mock_printk_output) - len;
	if (available >= 10) {
		if (len != 0) {
			strcpy(mock_printk_output + len, "; ");
			len += 2;
			available -= 2;
		}
		va_start(ap, format);

		/* Skip initial characters of format that are used to
		 * indicate priority.
		 */
		if (format[0] == 1)
			format += 2;
		vsnprintf(mock_printk_output + len, available, format, ap);
		va_end(ap);

		/* Remove trailing newline. */
		len += strlen(mock_printk_output + len);
		if (mock_printk_output[len-1]  == '\n')
			mock_printk_output[len-1] = 0;
	}
	return 0;
}

struct proc_dir_entry *proc_create(const char *name, umode_t mode,
				   struct proc_dir_entry *parent,
				   const struct proc_ops *proc_ops)
{
	struct proc_dir_entry *entry = malloc(40);

	if (!entry) {
		FAIL(" malloc failed");
		return ERR_PTR(-ENOMEM);
	}
	if (!proc_files_in_use)
		proc_files_in_use = unit_hash_new();
	unit_hash_set(proc_files_in_use, entry, "used");
	return entry;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
int proc_dointvec(struct ctl_table *table, int write,
		     void __user *buffer, size_t *lenp, loff_t *ppos)
#else
int proc_dointvec(const struct ctl_table *table, int write,
		     void __user *buffer, size_t *lenp, loff_t *ppos)
#endif
{
	if (table->maxlen == sizeof(int))
		*((int *)table->data) = mock_sysctl_intval;
	else
		*((int64_t *)table->data) = mock_sysctl_intval;
	return 0;
}

void proc_remove(struct proc_dir_entry *de)
{
	if (!de)
		return;
	if (!proc_files_in_use
			|| unit_hash_get(proc_files_in_use, de) == NULL) {
		FAIL(" %s on unknown dir_entry", __func__);
		return;
	}
	unit_hash_erase(proc_files_in_use, de);
	free(de);

}

void proc_set_user(struct proc_dir_entry *de, kuid_t uid, kgid_t gid)
{

}

int proto_register(struct proto *prot, int alloc_slab)
{
	return 0;
}

void proto_unregister(struct proto *prot)
{
	UNIT_LOG("; ", "proto_unregister %s", prot->name);
}

void *__pskb_pull_tail(struct sk_buff *skb, int delta)
{
	return NULL;
}

bool queue_work_on(int cpu, struct workqueue_struct *wq,
		   struct work_struct *work)
{
	if (wq == system_bh_wq)
		unit_log_printf("; ", "work queued for system_bh_wq");
	return true;
}

void _raw_spin_lock(raw_spinlock_t *lock)
{
	mock_record_locked(lock);
	mock_total_spin_locks++;
}

void __lockfunc _raw_spin_lock_bh(raw_spinlock_t *lock)
{
	UNIT_HOOK("spin_lock");
	mock_record_locked(lock);
	mock_total_spin_locks++;
}

void __lockfunc _raw_spin_lock_irq(raw_spinlock_t *lock)
{
	UNIT_HOOK("spin_lock");
	mock_record_locked(lock);
	mock_total_spin_locks++;
}

unsigned long _raw_spin_lock_irqsave(raw_spinlock_t *lock)
{
	UNIT_HOOK("spin_lock_irqsave");
	mock_record_locked(lock);
	return 1234;
}

void __raw_spin_lock_init(raw_spinlock_t *lock, const char *name,
			  struct lock_class_key *key, short inner)
{}

int __lockfunc _raw_spin_trylock_bh(raw_spinlock_t *lock)
{
	UNIT_HOOK("spin_lock");
	if (mock_check_error(&mock_trylock_errors))
		return 0;
	if (mock_is_locked(lock))
		return 0;
	mock_record_locked(lock);
	mock_total_spin_locks++;
	return 1;
}

void __lockfunc _raw_spin_unlock(raw_spinlock_t *lock)
{
	UNIT_HOOK("unlock");
	mock_record_unlocked(lock);
}

void __lockfunc _raw_spin_unlock_bh(raw_spinlock_t *lock)
{
	UNIT_HOOK("unlock");
	mock_record_unlocked(lock);
}

void __lockfunc _raw_spin_unlock_irq(raw_spinlock_t *lock)
{
	mock_record_unlocked(lock);
}

void _raw_spin_unlock_irqrestore(raw_spinlock_t *lock,
					    unsigned long flags)
{
	if (flags != 1234)
		FAIL(" incorrect flags %ld returned to %sa (expected 1234)",
		     flags, __func__);
	mock_record_unlocked(lock);
}

int __lockfunc _raw_spin_trylock(raw_spinlock_t *lock)
{
	UNIT_HOOK("spin_lock");
	if (mock_check_error(&mock_trylock_errors))
		return 0;
	mock_record_locked(lock);
	return 1;
}

void rcu_barrier(void)
{
	mock_rcu_free();
}

bool rcu_is_watching(void)
{
	return true;
}

#ifdef CONFIG_DEBUG_LOCK_ALLOC
int rcu_read_lock_any_held(void)
{
	return 1;
}

int rcu_read_lock_held(void)
{
	return 0;
}

int rcu_read_lock_bh_held(void)
{
	return 0;
}
#endif

void __rcu_read_lock(void)
{}

void __rcu_read_unlock(void)
{}

bool rcuref_get_slowpath(rcuref_t *ref)
{
	return true;
}

bool rcuref_put_slowpath(rcuref_t *ref, unsigned int cnt)
{
	return cnt == RCUREF_NOREF;
}

void refcount_warn_saturate(refcount_t *r, enum refcount_saturation_type t) {}

int register_pernet_subsys(struct pernet_operations *)
{
	if (mock_check_error(&mock_register_pernet_errors))
		return -EINVAL;
	return 0;
}

int register_qdisc(struct Qdisc_ops *qops)
{
	if (mock_check_error(&mock_register_qdisc_errors))
		return -EINVAL;
	registered_qdiscs++;
	qdisc_ops = qops;
	return 0;
}

void release_sock(struct sock *sk)
{
	mock_active_locks--;
	sk->sk_lock.owned = 0;
}

void remove_wait_queue(struct wait_queue_head *wq_head,
		struct wait_queue_entry *wq_entry)
{}

int rtnl_is_locked(void) {
	return 0;
}

void rtnl_kfree_skbs(struct sk_buff *head, struct sk_buff *tail)
{
	if (!head || !tail)
		return;

	while (true) {
		struct sk_buff *next = head->next;

		__kfree_skb(head);
		if (head == tail)
			break;
		head = next;
	}
}

void schedule(void)
{
	UNIT_HOOK("schedule");
}

signed long schedule_timeout(signed long timeout)
{
	UNIT_HOOK("schedule_timeout");

	/* Result is time remaining in timeout. */
	return timeout - 1;
}

int scnprintf(char *buf, size_t size, const char *fmt, ...)
{
	va_list args;
	int i;

	va_start(args, fmt);
	i = vsnprintf(buf, size, fmt, args);
	va_end(args);
	if (i < (int)size)
		return i;
	return size ? size - 1 : 0;
}

int __SCT__cond_resched(void)
{
	return 0;
}

int __SCT__might_resched(void)
{
	return 0;
}

void __SCT__preempt_schedule(void)
{}

/* since 6.19, x86 asm/bug.h routes WARN() through a static call (WARN_trap). */
void __SCT__WARN_trap(struct bug_entry *bug, ...)
{}

void security_sk_classify_flow(const struct sock *sk,
		struct flowi_common *flic)
{}

#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 3, 0)
void setup_udp_tunnel_sock(struct net *net, struct socket *socket,
			   struct udp_tunnel_sock_cfg *cfg)
{
	struct sock *sk = socket->sk;
#else
void setup_udp_tunnel_sock(struct net *net, struct sock *sk,
			   struct udp_tunnel_sock_cfg *cfg)
{
#endif
	struct udp_sock *udp = udp_sk(sk);

	rcu_assign_sk_user_data(sk, cfg->sk_user_data);
	udp->encap_type = cfg->encap_type;
	udp->encap_rcv = cfg->encap_rcv;
	udp->encap_err_rcv = cfg->encap_err_rcv;
	udp->gro_receive = cfg->gro_receive;
	udp->gro_complete = cfg->gro_complete;
}

void __show_free_areas(unsigned int filter, nodemask_t *nodemask,
		int max_zone_idx)
{}

void sk_common_release(struct sock *sk)
{}

int sk_set_peek_off(struct sock *sk, int val)
{
	return 0;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 3, 0)
void sk_skb_reason_drop(struct sock *sk, struct sk_buff *skb,
		enum skb_drop_reason reason)
#else
void sk_skb_reason_drop(const struct sock *sk, struct sk_buff *skb,
		enum skb_drop_reason reason)
#endif
{
	if (mock_num_drop_reasons < MAX_DROP_REASONS) {
		mock_drop_reasons[mock_num_drop_reasons] = reason;
		mock_num_drop_reasons++;
	}
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
	kfree_skb(skb);
#else
	__kfree_skb(skb);
#endif
}
__wsum skb_checksum(const struct sk_buff *skb, int offset, int len, __wsum csum)
{
	return 0;
}

int skb_copy_bits(const struct sk_buff *skb, int offset, void *dest, int length)
{
	int chunk_size, frags_left, frag_offset, head_len;
	struct skb_shared_info *shinfo = skb_shinfo(skb);
	char *dst = dest;
	skb_frag_t *frag;

	if (offset > (int)skb->len - length)
		return -EFAULT;

	/* Copy bytes from the linear part of the skb, if any. */
	head_len = skb_headlen(skb);
	if (offset < head_len) {
		chunk_size = length;
		if (chunk_size > (head_len - offset))
			chunk_size = head_len - offset;
		memcpy(dst, skb->data + offset, chunk_size);
		offset += chunk_size;
		length -= chunk_size;
		dst += chunk_size;
	}

	frag_offset = head_len;
	for (frags_left = shinfo->nr_frags, frag = &shinfo->frags[0];
			(frags_left > 0) && (length > 0);
			frags_left--,
			frag_offset += skb_frag_size(frag), frag++) {
		if (offset >= (frag_offset + skb_frag_size(frag)))
			continue;
		chunk_size = skb_frag_size(frag) - (offset - frag_offset);
		if (chunk_size > length)
			chunk_size = length;
		memcpy(dst, page_address(skb_frag_page(frag)) + frag->offset
				+ (offset - frag_offset),
				chunk_size);
		offset += chunk_size;
		length -= chunk_size;
		dst += chunk_size;
	}
	return 0;
}

int skb_copy_datagram_iter(const struct sk_buff *from, int offset,
		struct iov_iter *iter, int size)
{
	size_t bytes_left = size;

	if (mock_check_error(&mock_copy_data_errors))
		return -EFAULT;
	if (bytes_left > iter->count) {
		unit_log_printf("; ", "%s needs %lu bytes, but iov_iter has only %lu",
				__func__, bytes_left, iter->count);
		return 0;
	}
	while (bytes_left > 0) {
		struct iovec *iov = (struct iovec *) iter_iov(iter);
		u64 int_base = (u64) iov->iov_base;
		size_t chunk_bytes = iov->iov_len;

		if (chunk_bytes > bytes_left)
			chunk_bytes = bytes_left;
		unit_log_printf("; ",
				"%s: %lu bytes to 0x%llx: ", __func__,
				chunk_bytes, int_base);
		unit_log_data(NULL, from->data + offset + size - bytes_left,
				chunk_bytes);
		bytes_left -= chunk_bytes;
		iter->count -= chunk_bytes;
		iov->iov_base = (void *) (int_base + chunk_bytes);
		iov->iov_len -= chunk_bytes;
		if (iov->iov_len == 0)
			iter->__iov++;
	}
	return 0;
}

struct sk_buff *skb_dequeue(struct sk_buff_head *list)
{
	return __skb_dequeue(list);
}

void skb_dump(const char *level, const struct sk_buff *skb, bool full_pkt)
{}

void *skb_pull(struct sk_buff *skb, unsigned int len)
{
	if ((skb_tail_pointer(skb) - skb->data) < len)
		FAIL(" sk_buff underflow during %s", __func__);
	skb->len -= len;
	return skb->data += len;
}

void *skb_push(struct sk_buff *skb, unsigned int len)
{
	skb->data -= len;
	skb->len += len;
	if (unlikely(skb->data < skb->head))
		FAIL(" sk_buff underflow during %s", __func__);
	return skb->data;
}

void *skb_put(struct sk_buff *skb, unsigned int len)
{
	unsigned char *result = skb_tail_pointer(skb);

	skb->tail += len;
	skb->len += len;
	return result;
}

void skb_queue_purge_reason(struct sk_buff_head *list,
			    enum skb_drop_reason reason)
{
	while (skb_queue_len(list) > 0)
		kfree_skb(__skb_dequeue(list));
}

int sock_common_getsockopt(struct socket *sock, int level, int optname,
		char __user *optval, int __user *optlen)
{
	return 0;
}

int sock_common_setsockopt(struct socket *sock, int level, int optname,
		sockptr_t optval, unsigned int optlen)
{
	return 0;
}

int sock_no_accept(struct socket *sock, struct socket *newsock,
		struct proto_accept_arg *arg)
{
	return -EOPNOTSUPP;
}

int sock_no_connect(struct socket *sock, struct SOCKADDR *saddr, int len,
		    int flags)
{
	return -EOPNOTSUPP;
}

int sock_no_listen(struct socket *sock, int backlog)
{
	return -EOPNOTSUPP;
}

int sock_no_mmap(struct file *file, struct socket *sock,
		struct vm_area_struct *vma)
{
	return -EOPNOTSUPP;
}

int sock_no_shutdown(struct socket *sock, int how)
{
	return -EOPNOTSUPP;
}

ssize_t sock_no_sendpage(struct socket *sock, struct page *page, int offset,
		size_t size, int flags)
{
	return -EOPNOTSUPP;
}

int sock_no_socketpair(struct socket *sock1, struct socket *sock2)
{
	return -EOPNOTSUPP;
}

int sock_wake_async(struct socket_wq *wq, int how, int band)
{
	unit_log_printf("; ", "sock_wake_async how %d band %d", how, band);
	return 0;
}

void synchronize_rcu(void)
{}

void synchronize_net(void)
{
	UNIT_HOOK("synchronize_net");
}

void __tasklet_hi_schedule(struct tasklet_struct *t)
{}

void tasklet_init(struct tasklet_struct *t,
		void (*func)(unsigned long), unsigned long data)
{}

void tasklet_kill(struct tasklet_struct *t)
{}

void __trace_set_current_state(int state_value)
{}

int udp_sock_create4(struct net *net, struct udp_port_cfg *cfg,
		      struct socket **socket)
{
	return mock_udp_create(net, cfg, socket);
}

int udp_sock_create6(struct net *net, struct udp_port_cfg *cfg,
		      struct socket **socket)
{
	return mock_udp_create(net, cfg, socket);
}

void udp_tunnel6_xmit_skb(struct dst_entry *dst, struct sock *sk,
			   struct sk_buff *skb, struct net_device *dev,
			   const struct in6_addr *src, const struct in6_addr *dest,
			   u8 tos, u8 ttl, __be32 label, __be16 sport,
			   __be16 dport, bool nocheck, u16 flags)
{
	struct ipv6hdr *ip;

	mock_udp_log_xmit(skb, tos);
	mock_udp_push(skb, "udp_tunnel6_xmit_skb", tos, label, sport, dport,
		      nocheck);
	ip = (struct ipv6hdr *)skb_push(skb, sizeof(*ip));
	skb_reset_network_header(skb);
	memset(ip, 0, sizeof(*ip));
	ip->version = 6;
	ip->nexthdr = IPPROTO_UDP;
	ip->saddr = *src;
	ip->daddr = *dest;
	ip->hop_limit = ttl;
	skb_dst_set(skb, dst);
	kfree_skb(skb);
}

/* The memory for the socket is not freed until mock_teardown, so that a
 * second release of the same socket is detected.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 3, 0)
void udp_tunnel_sock_release(struct socket *socket)
{
#else
void udp_tunnel_sock_release(struct sock *sk)
{
	struct socket *socket = sk->sk_socket;
#endif
	int i;

	for (i = 0; i < mock_num_udp_socks; i++) {
		if (mock_udp_socks[i].socket == socket)
			break;
	}
	if (i >= mock_num_udp_socks || !mock_udp_socks[i].open) {
		FAIL(" releasing a UDP socket that isn't open");
		return;
	}
	mock_udp_socks[i].open = false;
	rcu_assign_sk_user_data(socket->sk, NULL);
	synchronize_rcu();
	if (mock_log_udp)
		unit_log_printf("; ", "udp_tunnel_sock_release %s",
				socket->sk->sk_family == AF_INET6 ? "ipv6" :
				"ipv4");
}

void udp_set_csum(bool nocheck, struct sk_buff *skb, __be32 saddr,
		  __be32 daddr, int len)
{
	struct udphdr *uh = udp_hdr(skb);

	/* Same logic as the kernel, but with fake checksum values. */
	if (nocheck) {
		uh->check = 0;
	} else if (skb_is_gso(skb) || skb->ip_summed == CHECKSUM_PARTIAL) {
		uh->check = htons(0xabcd);
	} else {
		skb->ip_summed = CHECKSUM_PARTIAL;
		skb->csum_start = skb_transport_header(skb) - skb->head;
		skb->csum_offset = offsetof(struct udphdr, check);
		uh->check = htons(0xabcd);
	}
}

void unregister_net_sysctl_table(struct ctl_table_header *header)
{
	UNIT_LOG("; ", "unregister_net_sysctl_table");
}

void unregister_pernet_subsys(struct pernet_operations *)
{
	UNIT_LOG("; ", "unregister_pernet_subsys");
}

void unregister_qdisc(struct Qdisc_ops *qops)
{
	registered_qdiscs--;
	qdisc_ops = NULL;
}

void vfree(const void *block)
{
	if (!vmallocs_in_use || unit_hash_get(vmallocs_in_use, block) == NULL) {
		FAIL(" %s on unknown block", __func__);
		return;
	}
	unit_hash_erase(vmallocs_in_use, block);
	free((void *) block);
}

int vfs_fsync(struct file *file, int datasync)
{
	return 0;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 0, 0)
#else
struct vlan_type_depth __vlan_get_protocol_offset(const struct sk_buff *skb,
						  __be16 type,
						  int mac_offset)
{
	struct vlan_type_depth result = {0, 0};
	return result;
}
#endif

int vscnprintf(char *buf, size_t size, const char *fmt, va_list args)
{
	int i;

	i = vsnprintf(buf, size, fmt, args);
	if (i < (int)size)
		return i;
	return size ? size - 1 : 0;
}

void wait_for_completion(struct completion *x) {}

long wait_woken(struct wait_queue_entry *wq_entry, unsigned int mode,
		long timeout)
{
	return 0;
}

int __wake_up(struct wait_queue_head *wq_head, unsigned int mode,
		int nr_exclusive, void *key)
{
	if (!mock_log_wakeups)
		return 0;
	if (nr_exclusive == 1)
		unit_log_printf("; ", "wake_up");
	else
		unit_log_printf("; ", "wake_up_all");
	return 0;
}

void __wake_up_locked(struct wait_queue_head *wq_head, unsigned int mode,
		      int nr)
{
	if (!mock_log_wakeups)
		return;
	unit_log_printf("; ", "wake_up_locked");
}

int wake_up_process(struct task_struct *tsk)
{
	unit_log_printf("; ", "wake_up_process pid %d", tsk ? tsk->pid : -1);
	return 0;
}

void __warn_printk(const char *s, ...) {}

int woken_wake_function(struct wait_queue_entry *wq_entry, unsigned int mode,
		int sync, void *key)
{
	return 0;
}

/**
 * mock_alloc_pages() - Called instead of alloc_pages when Homa is compiled
 * for unit testing.
 */
struct page *mock_alloc_pages(gfp_t gfp, unsigned int order)
{
	struct page *page;

	if (order > 0 && mock_no_high_order_pages)
		return NULL;
	if (mock_check_error(&mock_alloc_page_errors))
		return NULL;
	page = (struct page *)malloc(PAGE_SIZE << order);
	if (!pages_in_use)
		pages_in_use = unit_hash_new();
	unit_hash_set(pages_in_use, page, (char *)1);
	return page;
}

#ifndef __STRIP__ /* See strip.py */
/**
 * mock_alloc_qdisc() - Allocate and initialize a new Qdisc suitable for
 * use in unit tests as a homa qdisc.
 * Return:  The new Qdisc. The memory is dynamically allocated and must
 * be kfree-d by the caller. homa_qdisc_init has not been invoked on
 * this Qdisc yet.
 */
struct Qdisc *mock_alloc_qdisc(struct netdev_queue *dev_queue)
{
	struct Qdisc *qdisc;

	qdisc = kzalloc(sizeof(struct Qdisc) + sizeof(struct homa_qdisc),
		      GFP_ATOMIC);
	qdisc->dev_queue = dev_queue;
	qdisc->ops = qdisc_ops;
	spin_lock_init(&qdisc->q.lock);
	return qdisc;
}
#endif /* See strip.py */

/**
 * mock_check_error() - Determines whether a method should simulate an error
 * return.
 * @errorMask:  Address of a variable containing a bit mask, indicating
 *              which of the next calls should result in errors.
 *
 * Return:      zero means the function should behave normally; 1 means return
 *              an error
 */
int mock_check_error(int *errorMask)
{
	int result = *errorMask & 1;
	*errorMask = *errorMask >> 1;
	return result;
}

/**
 * mock_cmpxchg() - Replacement for atomic64_cmpxchg_relaxed.
 */
s64 mock_cmpxchg(atomic64_t *target, s64 old, s64 new)
{
	if (mock_check_error(&mock_cmpxchg_errors))
		return old+1;
	atomic64_set(target, new);
	return old;
}

/**
 * mock_clear_xmit_prios() - Remove all information from the list of
 * transmit priorities.
 */
void mock_clear_xmit_prios(void)
{
	mock_xmit_prios_offset = 0;
	mock_xmit_prios[0] = 0;
}

/**
 * mock_compound_order() - Replacement for compound_order function.
 */
unsigned int mock_compound_order(struct page *page)
{
	unsigned int result;

	if (mock_compound_order_mask & 1)
		result = 0;
	else
		result = HOMA_TX_PAGE_ORDER;
	mock_compound_order_mask >>= 1;
	return result;
}

void mock_cpu_relax(void)
{
	UNIT_HOOK("cpu_relax");
}

/**
 * mock_cpu_to_node() - Replaces cpu_to_node to determine NUMA node for
 * a CPU.
 */
int mock_cpu_to_node(int core)
{
	return mock_numa_nodes[core];
}

/**
 * mock_data_ready() - Invoked through sk->sk_data_ready; logs a message
 * to indicate that it was invoked.
 * @sk:    Associated socket; not used here.
 */
void mock_data_ready(struct sock *sk)
{
	unit_log_printf("; ", "sk->sk_data_ready invoked");
}

/**
 * mock_dev() - Return a net_device suitable for use in unit tests.
 * @index:  Index of the desired device among all those available; must
 *          be < MOCK_MAX_NETS.
 * @homa:   struct homa that the device will be associated with; may be
 *          needed for hnet initialization.
 * Return:  The specified net_device. If this is the first call for @index
 *          in this unit test, the device will be initialized. It will be
 *          associated with mock_hnet(index), which will also be initialized
 *          if it wasn't already initialized.
 */
struct net_device *mock_dev(int index, struct homa *homa)
{
	struct net_device *dev;

	if (index >= MOCK_MAX_NETS) {
		FAIL(" index %d exceeds maximum number of network namespaces (%d)",
		     index, MOCK_MAX_NETS);
		index = 0;
	}
	dev = &mock_devices[index];
	if (!dev->ethtool_ops) {
		dev->gso_max_size = mock_mtu;
		dev->gso_max_segs = 1;
		dev->_tx = &mock_net_queue;
		dev->nd_net.net = &mock_nets[0];
		dev->ethtool_ops = &mock_ethtool_ops;
		dev->num_tx_queues = 1;
		dev->real_num_tx_queues = 1;
		mock_hnet(index, homa);
	}
	return dev;
}

struct dst_entry *mock_dst_check(struct dst_entry *dst, __u32 cookie)
{
	if (mock_check_error(&mock_dst_check_errors))
		return NULL;
	return dst;
}

/**
 * mock_free() - Called instead of kfree and kvfree when Homa is compiled for
 * unit testing.
 * @block:       Pointer to the memory block to free.
 * @free_type:   Indicates how the block was freed (e.g.,"kfree" or "kvfree").
 *               Must match the free_type passed to mock_malloc when the
 *               block was allocated.
 */
void mock_free(const void *block, const char *free_type)
{
	const char *alloc_type;

	if (block == NULL)
		return;
	UNIT_HOOK("kfree");
	if (!kmallocs_in_use || unit_hash_get(kmallocs_in_use, block) == NULL) {
		FAIL(" %s on unknown block %p", __func__, block);
		return;
	}
	alloc_type = unit_hash_get(kmallocs_in_use, block);
	if (strcmp(alloc_type, free_type) != 0)
		/* It's OK to use kvfree on something allocated with kmalloc. */
		if (strcmp(alloc_type, "kfree") != 0 ||
		    strcmp(free_type, "kvfree") != 0)
			FAIL(" %s used to free block but should have been %s",
			     free_type, alloc_type);
	unit_hash_erase(kmallocs_in_use, block);
	free((void *) block);
}

/**
 * mock_free_pool() - Invoked by homa_pool_free during unit tests;
 * checks for leaks of pool memory.
 * @pool:       Structure to check.
 */
void mock_free_pool(struct homa_pool *pool)
{
	int avail = homa_pool_avail_bytes(pool);
	int size = pool->num_bpages * HOMA_BPAGE_SIZE;

	if (mock_check_bpool_leaks && avail != size)
		FAIL(" homa_pool freed with %d bytes still in use",
		     size - avail);
}

/**
 * mock_get_clock() - Replacement for homa_clock; allows time to be
 * controlled by unit tests.
 */
u64 mock_get_clock(void)
{
	if (mock_next_clock_val < mock_num_clock_vals) {
		mock_next_clock_val++;
		return mock_clock_vals[mock_next_clock_val - 1];
	}
	mock_clock += mock_clock_tick;
	return mock_clock;
}

/**
 * This function is invoked through dst->dst_ops.mtu. It returns the
 * maximum size of packets that the network can transmit.
 * @dst_entry:   The route whose MTU is desired.
 */
unsigned int mock_get_mtu(const struct dst_entry *dst)
{
	return mock_mtu;
}

void mock_get_page(struct page *page)
{
	int64_t ref_count = (int64_t) unit_hash_get(pages_in_use, page);

	if (ref_count == 0)
		FAIL(" unallocated page passed to %s", __func__);
	else
		unit_hash_set(pages_in_use, page, (void *) (ref_count+1));
}

int mock_get_link_ksettings(struct net_device *dev,
			    struct ethtool_link_ksettings *settings)
{
	if (mock_check_error(&mock_ethtool_ksettings_errors))
		return -EOPNOTSUPP;
	memset(settings, 0, sizeof(*settings));
	settings->base.speed = mock_link_mbps;
	return 0;
}

/**
 * mock_hnet() - Return a struct homa_net suitable for use in tests.
 * @index:  Index of this homa_net among those available for unit tests (must
 *          be < MOCK_MAX_NETS)
 * @homa:   struct homa that the homa_net will be associated with.
 * Return:  The requested homa_net. If this is the first time that @index
 *          has been specified during this unit test, the hnet will be
 *          initialized.
 */
struct homa_net *mock_hnet(int index, struct homa *homa)
{
	struct homa_net *hnet;

	if (index >= MOCK_MAX_NETS) {
		FAIL(" index %d exceeds maximum number of network namespaces (%d)",
		     index, MOCK_MAX_NETS);
		index = 0;
	}
	hnet = mock_hnets[index];
	if (!hnet) {
		hnet = malloc(sizeof(*hnet));
		mock_hnets[index] = hnet;
		if (homa_net_init(hnet, homa, &mock_nets[index]))
			FAIL("couldn't initialize mock namespace");
		if (index == 0)
			mock_dev(0, homa);
	}
	return hnet;
}

/**
 * mock_ip4_dst_hoplimit() - Replacement for ip4_dst_hoplimit function.
 */
int mock_ip4_dst_hoplimit(const struct dst_entry *dst)
{
	return 64;
}

/**
 * mock_ip_mtu_locked() - Replacement for ip_mtu_locked function.
 */
int mock_ip_mtu_locked(const struct dst_entry *dst)
{
	return mock_mtu_locked;
}

void mock_local_bh_disable(void)
{
	mock_local_bh_disables++;
}

void mock_local_bh_enable(void)
{
	if (mock_local_bh_disables == 0)
		FAIL(" lcoal_bh_enable invoked without local_bh_disable");
	mock_local_bh_disables--;
}

void mock_local_lock_nested_bh(void)
{
	if (mock_local_bh_disables == 0)
		FAIL(" local_lock_nested_bh invoked without local_bh_disable");
	mock_local_bh_locks++;
}

void mock_local_unlock_nested_bh(void)
{
	if (mock_local_bh_locks == 0)
		FAIL(" local_unlock_nested_bh invoked without local_lock_nested_bh");
	mock_local_bh_locks--;
}

/**
 * mock_malloc() - Called instead of kmalloc and kvmalloc when Homa is
 * compiled for unit testing.
 * @size:       Number of bytes to allocate.
 * @flags:      GFP flags for the allocation.
 * @free_type:  String indicating how the memory will be freed (e.g.,"kfree"
 *              or "kvfree"). Used to detect bugs such as kfree-ing a block
 *              that was allocated with kvmalloc.
 */
void *mock_malloc(size_t size, gfp_t flags, const char *free_type)
{
	void *block;

	UNIT_HOOK("kmalloc");
	if (mock_log_mallocs)
		UNIT_LOG("; ", "kmalloc %lu units",
			 (size + mock_log_mallocs - 1) / mock_log_mallocs);
	if (mock_check_error(&mock_kmalloc_errors))
		return NULL;
	if (unit_hash_size(spinlocks_held)  > 0 &&
	    !(flags & GFP_ATOMIC))
		FAIL(" incorrect flags 0x%x passed to mock_malloc; expected GFP_ATOMIC (0x%x)",
		     flags, GFP_ATOMIC);
	block = malloc(size);
	if (!block) {
		FAIL(" malloc failed");
		return NULL;
	}
	if (flags & __GFP_ZERO)
		memset(block, 0, size);
	if ((flags & __GFP_ACCOUNT) && mock_active_memcg)
		unit_log_printf("; ", "kmalloc charged to memcg");
	if (!kmallocs_in_use)
		kmallocs_in_use = unit_hash_new();
	unit_hash_set(kmallocs_in_use, block, free_type);
	return block;
}

/**
 * mock_net_for_hnet() - Return the struct net associated with a struct
 * homa_net, or NULL if the struct net can't be identified.
 * @hnet:     Find the struct net associated with this.
 * Return:    See above.
 */
struct net *mock_net_for_hnet(struct homa_net *hnet)
{
	int i;

	for (i = 0; i <  MOCK_MAX_NETS; i++) {
		if (hnet == mock_hnets[i])
			return &mock_nets[i];
	}
	return NULL;
}

void *mock_net_generic(const struct net *net, unsigned int id)
{
	int i;

	if (id != homa_net_id)
		return NULL;
	for (i = 0; i <  MOCK_MAX_NETS; i++) {
		if (net == &mock_nets[i])
			return mock_hnets[i];
	}
	return NULL;
}

/**
 * mock_page_refs() - Returns current reference count for page (0 if no
 * such page exists).
 */
int mock_page_refs(struct page *page)
{
	return (int64_t) unit_hash_get(pages_in_use, page);
}

/**
 * mock_page_to_nid() - Replacement for page_to_nid function.
 */
int mock_page_to_nid(struct page *page)
{
	int result;

	if (mock_page_nid_mask & 1)
		result = 2;
	else
		result = 0;
	mock_page_nid_mask >>= 1;
	return result;
}

void mock_preempt_disable()
{
	mock_preempt_disables++;
}

void mock_preempt_enable()
{
	if (mock_preempt_disables == 0)
		FAIL(" preempt_enable invoked without preempt_disable");
	mock_preempt_disables--;
}

int mock_processor_id()
{
	return cpu_number;
}

void mock_put_page(struct page *page)
{
	int64_t ref_count = (int64_t) unit_hash_get(pages_in_use, page);

	if (ref_count == 0)
		FAIL(" unallocated page passed to %s", __func__);
	else {
		ref_count--;
		if (ref_count == 0) {
			unit_hash_erase(pages_in_use, page);
			free(page);
		} else {
			unit_hash_set(pages_in_use, page, (void *) ref_count);
		}
	}
}

/**
 * mock_raw_skb() - Performs most of the work of mock_skb_alloc and
 * mock_tcp_skb. Allocates and initializes an skb.
 * @saddr:        IPv6 address to use as the sender of the packet, in
 *                network byte order.
 * @daddr:        IPv6 address to use as the destination of the packet, in
 *                network byte order.
 * @protocol:     Protocol to use in the IP header, such as IPPROTO_HOMA.
 * @length:       How many bytes of space to allocate after the IP header.
 * Return:        The new packet buffer, initialized as if the packet just
 *                arrived from the network and is about to be processed at
 *                transport level (e.g. there will be an IP header before
 *                skb->tail). The skb has room for @length additional bytes,
 *                but they have not yet been allocated with skb_put(). The
 *                caller must eventually free the skb.
 */
struct sk_buff *mock_raw_skb(struct in6_addr *saddr, struct in6_addr *daddr,
			     int protocol, int length)
{
	int ip_size, data_size, shinfo_size;
	struct sk_buff *skb;

	/* Don't let the IP header start at the beginning of the packet
	 * buffer: that will confuse homa_is_ip_and_homa.
	 */
#define IP_HDR_OFFSET 4

	skb = malloc(sizeof(struct sk_buff));
	memset(skb, 0, sizeof(*skb));
	if (!skbs_in_use)
		skbs_in_use = unit_hash_new();
	unit_hash_set(skbs_in_use, skb, "used");

	ip_size = mock_ipv6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
	data_size = SKB_DATA_ALIGN(IP_HDR_OFFSET + ip_size + length);
	shinfo_size = SKB_DATA_ALIGN(sizeof(struct skb_shared_info));
	skb->head = malloc(data_size + shinfo_size);
	memset(skb->head, 0, data_size + shinfo_size);
	skb->data = skb->head;
	skb_reset_tail_pointer(skb);
	skb->end = skb->tail + data_size;

	/* Don't want IP header starting at the beginning of the packet
	 * buffer (will confuse homa_is_ip_and_homa).
	 */
	skb_reserve(skb, IP_HDR_OFFSET + ip_size);
	skb_reset_transport_header(skb);
	skb_reset_network_header(skb);
	skb_set_network_header(skb, -ip_size);
	if (mock_ipv6) {
		ipv6_hdr(skb)->version = 6;
		ipv6_hdr(skb)->saddr = *saddr;
		ipv6_hdr(skb)->daddr = *daddr;
		ipv6_hdr(skb)->nexthdr = protocol;
		skb->protocol = htons(ETH_P_IPV6);
	} else {
		ip_hdr(skb)->version = 4;
		ip_hdr(skb)->saddr = saddr->in6_u.u6_addr32[3];
		ip_hdr(skb)->daddr = daddr->in6_u.u6_addr32[3];
		ip_hdr(skb)->protocol = protocol;
		ip_hdr(skb)->check = 0;
		skb->protocol = htons(ETH_P_IP);
	}
	skb->users.refs.counter = 1;
	skb->_skb_refdst = 0;
	skb->hash = 3;
	skb->next = NULL;
	skb->dev = &mock_devices[0];
	skb_set_queue_mapping(skb, mock_queue_index);
	qdisc_skb_cb(skb)->pkt_len = length + 100;
	return skb;
}

/**
 * mock_rcu_free() - Called to simulate RCU's cleanup after the grace period.
 * Frees objects previously passed to call_rcu or kfree_rcu.
 */
void mock_rcu_free(void)
{
	struct rcu_head *head;

	while (mock_first_rcu) {
		head = mock_first_rcu;
		mock_first_rcu = head->next;
		head->func(head);
	}
	mock_last_rcu = NULL;

	while (num_rcu_frees > 0) {
		num_rcu_frees--;
		mock_free(rcu_frees[num_rcu_frees], "kvfree");
	}
}

/**
 * mock_rcu_read_lock() - Called instead of rcu_read_lock when Homa is compiled
 * for unit testing.
 */
void mock_rcu_read_lock(void)
{
	mock_active_rcu_locks++;
}

/**
 * mock_rcu_read_unlock() - Called instead of rcu_read_unlock when Homa is
 * compiled for unit testing.
 */
void mock_rcu_read_unlock(void)
{
	if (mock_active_rcu_locks == 0)
		FAIL(" rcu_read_unlock called without rcu_read_lock");
	mock_active_rcu_locks--;
}

void mock_record_locked(void *lock)
{
	if (!spinlocks_held)
		spinlocks_held = unit_hash_new();
	if (unit_hash_get(spinlocks_held, lock) != NULL)
		FAIL(" locking lock 0x%p when already locked", lock);
	else
		unit_hash_set(spinlocks_held, lock, "locked");
}

bool mock_is_locked(void *lock)
{
	if (!spinlocks_held)
		spinlocks_held = unit_hash_new();
	return unit_hash_get(spinlocks_held, lock) != NULL;
}

void mock_record_unlocked(void *lock)
{
	if (!spinlocks_held || unit_hash_get(spinlocks_held, lock) == NULL) {
		FAIL(" unlocking lock 0x%p that isn't locked", lock);
		return;
	}
	unit_hash_erase(spinlocks_held, lock);
}

/**
 * mock_refcount_inc_not_zero() - Called instead of refcount_inc_not_zero;
 * behaves the same, except records information used to track socket
 * reference counts.
 */
bool mock_refcount_inc_not_zero(refcount_t *r)
{
	int i;

	if (atomic_read(&r->refs) == 0)
		return false;
	atomic_inc(&r->refs);

	/* See if this is a socket reference count. */
	for (i = 0; i < mock_num_socks; i++) {
		if (r == &mock_socks[i]->sock.sk_refcnt) {
			mock_sock_holds++;
			break;
		}
	}
	return true;
}

/**
 * mock_register_net_sysctl() - Called instead of register_net_sysctl
 * when Homa is compiled for unit testing.
 */
struct ctl_table_header *mock_register_net_sysctl(struct net *net,
		const char *path, struct ctl_table *table)
{
	if (mock_check_error(&mock_register_sysctl_errors))
		return NULL;
	return (struct ctl_table_header *)11111;
}

int mock_rht_init(struct rhashtable *ht,
		    const struct rhashtable_params *params)
{
	if (mock_check_error(&mock_rht_init_errors))
		return -EINVAL;
	return rhashtable_init(ht, params);
}

void *mock_rht_lookup_get_insert_fast(struct rhashtable *ht,
				      struct rhash_head *obj,
				      const struct rhashtable_params params)
{
	if (mock_check_error(&mock_rht_insert_errors))
		return ERR_PTR(-EINVAL);
	return rhashtable_lookup_get_insert_fast(ht, obj, params);
}

void *mock_rht_lookup_get_insert_key(struct rhashtable *ht, void *key,
				      struct rhash_head *obj,
				      const struct rhashtable_params params)
{
	if (mock_check_error(&mock_rht_insert_errors))
		return ERR_PTR(-EINVAL);
	return rhashtable_lookup_get_insert_key(ht, key, obj, params);
}

int mock_rht_lookup_insert_fast(struct rhashtable *ht,
				struct rhash_head *obj,
				const struct rhashtable_params params)
{
	if (mock_check_error(&mock_rht_insert_errors))
		return -EINVAL;
	return rhashtable_lookup_insert_fast(ht, obj, params);
}

void *mock_rht_walk_next(struct rhashtable_iter *iter)
{
	void *result;

	if (!mock_rht_walk_results)
		return rhashtable_walk_next(iter);
	if (mock_rht_num_walk_results == 0)
		return NULL;
	result = *mock_rht_walk_results;
	mock_rht_walk_results++;
	mock_rht_num_walk_results--;
	return result;
}

void mock_rpc_hold(struct homa_rpc *rpc)
{
	mock_rpc_holds++;
	refcount_inc(&rpc->refs);
}

void mock_rpc_put(struct homa_rpc *rpc)
{
	if (refcount_read(&rpc->refs) < 2)
		FAIL(" homa_rpc_put invoked when RPC has no active holds");
	mock_rpc_holds--;
	refcount_dec(&rpc->refs);
}

struct mem_cgroup *mock_set_active_memcg(struct mem_cgroup *memcg)
{
	struct mem_cgroup *old = mock_active_memcg;

	mock_active_memcg = memcg;
	return old;
}

/**
 * mock_set_clock_vals() - Specify one or more clock values to be returned
 * by the next calls to homa_clock(). The list of arguments must be
 * terminated by a zero value (which will not be used as a clock value).
 * @t:    The first clock reading to return.
 */
void mock_set_clock_vals(u64 t, ...)
{
	va_list args;

	mock_clock_vals[0] = t;
	mock_num_clock_vals = 1;
	va_start(args, t);
	while (mock_num_clock_vals < MAX_CLOCK_VALS) {
		u64 time = va_arg(args, u64);

		if (time == 0)
			break;
		mock_clock_vals[mock_num_clock_vals] = time;
		mock_num_clock_vals++;
	}
	va_end(args);
	mock_next_clock_val = 0;
}

/**
 * mock_set_core() - Set internal state that indicates the "current core".
 * @num:     Integer identifier for a core.
 */
void mock_set_core(int num)
{
	cpu_number = num;
}

/**
 * mock_set_ipv6() - Invoked by some tests to make them work when tests
 * are run with --ipv4. Changes the socket to an IPv6 socket and sets
 * mock_mtu and mock_ipv6.
 * @hsk:     Socket to reset for IPv6, if it's currently set for IPv4.
 */
void mock_set_ipv6(struct homa_sock *hsk)
{
	mock_ipv6 = true;
	if (hsk->sock.sk_family == AF_INET)
		mock_mtu += sizeof(struct ipv6hdr) - sizeof(struct iphdr);
	hsk->sock.sk_family = AF_INET6;
}

/**
 * mock_skb_alloc() - Allocate and return a Homa packet buffer. The buffer is
 * initialized as if it just arrived from the network and is being passed
 * to Homa by the UDP stack.
 * @saddr:        IPv6 address to use as the sender of the packet, in
 *                network byte order.
 * @daddr:        IPv6 address to use as the destination for the packet, in
 *                network byte order.
 * @h:            Header for the buffer; actual length and contents depend
 *                on the type. If NULL then no Homa header is added;
 *                extra_bytes of total space will be allocated for the
 *                skb, initialized to zero.
 * @extra_bytes:  How much additional data to add to the buffer after
 *                the header.
 * @first_value:  Determines the data contents: the first u32 will have
 *                this value, and each successive u32 will increment by 4.
 *
 * Return:        A packet buffer containing the information described above.
 *                The caller owns this buffer and is responsible for freeing it.
 *                skb->data and the transport header refer to the UDP header,
 *                which is followed by the Homa header.
 */
struct sk_buff *mock_skb_alloc(struct in6_addr *saddr, struct in6_addr *daddr,
			       struct homa_common_hdr *h, int extra_bytes,
			       int first_value)
{
	struct sk_buff *skb;
	struct udphdr *udp;
	unsigned char *p;
	int header_size;

	/* Don't let the IP header start at the beginning of the packet
	 * buffer: that will confuse homa_is_ip_and_homa.
	 */
#define IP_HDR_OFFSET 4

	if (h) {
		switch (h->type) {
		case DATA:
			header_size = sizeof(struct homa_data_hdr);
			break;
#ifndef __STRIP__ /* See strip.py */
		case GRANT:
			header_size = sizeof(struct homa_grant_hdr);
			break;
#endif /* See strip.py */
		case RESEND:
			header_size = sizeof(struct homa_resend_hdr);
			break;
		case RPC_UNKNOWN:
			header_size = sizeof(struct homa_rpc_unknown_hdr);
			break;
		case BUSY:
			header_size = sizeof(struct homa_busy_hdr);
			break;
#ifndef __STRIP__ /* See strip.py */
		case CUTOFFS:
			header_size = sizeof(struct homa_cutoffs_hdr);
			break;
		case FREEZE:
			header_size = sizeof(struct homa_freeze_hdr);
			break;
#endif /* See strip.py */
		case NEED_ACK:
			header_size = sizeof(struct homa_need_ack_hdr);
			break;
		case ACK:
			header_size = sizeof(struct homa_ack_hdr);
			break;
		default:
			header_size = sizeof(struct homa_common_hdr);
			break;
		}
	} else {
		header_size = 0;
	}
	skb = mock_raw_skb(saddr, daddr, IPPROTO_UDP,
			   sizeof(*udp) + header_size + extra_bytes);
	udp = skb_put(skb, sizeof(*udp));
	udp->source = htons(HOMA_UDP_PORT);
	udp->dest = htons(HOMA_UDP_PORT);
	udp->len = htons(sizeof(*udp) + header_size + extra_bytes);
	udp->check = htons(0xabcd);
	if (header_size != 0) {
		p = skb_put(skb, header_size);
		memcpy(p, h, header_size);
	}
	if (h && extra_bytes != 0) {
		p = skb_put(skb, extra_bytes);
		unit_fill_data(p, extra_bytes, first_value);
	}
	qdisc_skb_cb(skb)->pkt_len = extra_bytes + 100;
	return skb;
}

/* Standin for homa_softirq_pending. */
bool mock_softirq_pending(int core)
{
	return (mock_softirq_pending_mask >> core) & 1;
}

/**
 * mock_tcp_skb() - Allocate and return a TCP packet buffer. The buffer is
 * initialized as if it just arrived from the network.
 * @saddr:        IPv6 address to use as the sender of the packet, in
 *                network byte order.
 * @daddr:        IPv6 address to use as the destination for the packet, in
 *                network byte order.
 * @sequence:     Sequence number to store in the TCP header.
 * @extra_bytes:  How much additional data to add to the buffer after
 *                the TCP header.
 *
 * Return:        A packet buffer containing the information described above.
 *                The caller owns this buffer and is responsible for freeing it.
 */
struct sk_buff *mock_tcp_skb(struct in6_addr *saddr, struct in6_addr *daddr,
			     int sequence, int extra_bytes)
{
	struct sk_buff *skb;
	struct tcphdr *tcp;

	skb = mock_raw_skb(saddr, daddr, IPPROTO_TCP,
			   sizeof(struct tcphdr) + extra_bytes);
	tcp = (struct tcphdr *)skb_put(skb, sizeof(struct tcphdr));
	tcp->seq = htonl(sequence);
	tcp->doff = sizeof(struct tcphdr) / 4;
	skb_put(skb, extra_bytes);
	qdisc_skb_cb(skb)->pkt_len = extra_bytes + 100;
	return skb;
}

/**
 * Returns the number of sk_buffs currently in use.
 */
int mock_skb_count(void)
{
	return unit_hash_size(skbs_in_use);
}

/**
 * mock_sk_destruct() - Used in place of inet_sock_destruct as the initial
 * value of sk->sk_destruct for sockets created by mock_sock_init. Removes
 * the socket from mock_socks.
 * @sk:    Socket being destructed.
 */
void mock_sk_destruct(struct sock *sk)
{
	int i;

	for (i = 0; i < mock_num_socks; i++) {
		if (&mock_socks[i]->sock == sk) {
			mock_num_socks--;
			mock_socks[i] = mock_socks[mock_num_socks];
			return;
		}
	}
}

void mock_sock_hold(struct sock *sk)
{
	atomic_inc(&sk->sk_refcnt.refs);
	mock_sock_holds++;
}

/**
 * mock_sock_release() - Releases the reference to a socket that was
 * created by mock_sock_init (as sk_common_release does when a socket is
 * closed); destructs the socket if there are no other references.
 * @sk:    Socket to release.
 */
void mock_sock_release(struct sock *sk)
{
	if (atomic_dec_and_test(&sk->sk_refcnt.refs))
		sk->sk_destruct(sk);
}

void mock_sock_put(struct sock *sk)
{
	if (mock_sock_holds == 0)
		FAIL(" sock_put invoked when there were no active sock_holds");
	mock_sock_holds--;
	if (atomic_dec_and_test(&sk->sk_refcnt.refs))
		sk->sk_destruct(sk);
}

/**
 * mock_sock_init() - Constructor for sockets; initializes the Homa-specific
 * part, and mocks out the non-Homa-specific parts.
 * @hsk:          Storage area to be initialized.
 * @hnet:         Network namesspace for the socket.
 * @port:         Port number to use for the socket, or 0 to
 *                use default.
 * Return: 0 for success, otherwise a negative errno.
 */
int mock_sock_init(struct homa_sock *hsk, struct homa_net *hnet, int port)
{
	static struct ipv6_pinfo hsk_pinfo;
	struct sock *sk = &hsk->sock;
	int saved_port;
	int err = 0;
	int i;

	/* If @hsk is being reused, the previous socket in it must be
	 * destructed (otherwise its resources will leak).
	 */
	for (i = 0; i < mock_num_socks; i++) {
		if (mock_socks[i] == hsk) {
			sk->sk_destruct(sk);
			break;
		}
	}

	if (mock_num_socks < MOCK_MAX_SOCKS) {
		mock_socks[mock_num_socks] = hsk;
		mock_num_socks++;
	} else {
		FAIL("ran out of space in mock_socks; need to increase MOCK_MAX_SOCKS");
	}

	saved_port = hnet->prev_default_port;
	memset(hsk, 0, sizeof(*hsk));
	atomic_set(&sk->sk_refcnt.refs, 1);
	sk->sk_data_ready = mock_data_ready;
	sk->sk_state_change = mock_state_change;
	sk->sk_destruct = mock_sk_destruct;
	sk->sk_family = mock_ipv6 ? AF_INET6 : AF_INET;
	sk->sk_socket = &mock_socket;
	memset(&mock_socket, 0, sizeof(mock_socket));
	mock_socket.sk = sk;
	sk->sk_net.net = mock_net_for_hnet(hnet);
	refcount_set(&sk->sk_wmem_alloc, 1);
	init_waitqueue_head(&mock_socket.wq.wait);
	INIT_LIST_HEAD(&mock_socket.wq.wait.head);
	list_add(&mock_sleeper.entry, &mock_socket.wq.wait.head);
	rcu_assign_pointer(sk->sk_wq, &mock_socket.wq);
	sk->sk_sndtimeo = MAX_SCHEDULE_TIMEOUT;
	sk->sk_protocol = IPPROTO_HOMA;
	if (port != 0 && port >= mock_min_default_port)
		hnet->prev_default_port = port - 1;
	err = homa_sock_init(hsk);
	hsk->is_server = true;
	if (port != 0)
		hnet->prev_default_port = saved_port;
	if (err != 0)
		return err;
	if (port != 0 && port < mock_min_default_port)
		homa_sock_bind(hnet, hsk, port);
	hsk->inet.pinet6 = &hsk_pinfo;
	hsk->inet.inet_saddr = ipv6_to_ipv4(unit_get_in_addr("2.4.6.8"));
	hsk->inet.pinet6->saddr = unit_get_in_addr("6::7:8:9");
	mock_mtu = UNIT_TEST_DATA_PER_PACKET + sizeof(struct iphdr)
		+ sizeof(struct udphdr) + sizeof(struct homa_data_hdr);
	mock_devices[0].gso_max_size = mock_mtu;
	err = homa_pool_set_region(hsk->buffer_pool, (void *) 0x1000000,
				   100*HOMA_BPAGE_SIZE);
	return err;
}

/**
 * mock_spin_unlock() - Called instead of spin_unlock when Homa is compiled
 * for unit testing.
 * @lock:   Lock to be released (ignored).
 */
void mock_spin_unlock(spinlock_t *lock)
{
	UNIT_HOOK("unlock");
	mock_record_unlocked(lock);
}

/**
 * mock_state_change() - Invoked through sk->sk_state_change; logs a message
 * to indicate that it was invoked.
 * @sk:    Associated socket; not used here.
 */
void mock_state_change(struct sock *sk)
{
	unit_log_printf("; ", "sk->sk_state_change invoked");
}

/**
 * mock_teardown() - Invoked at the end of each unit test to check for
 * consistency issues with all of the information managed by this file.
 * This function also cleans up the mocking information, so it is ready
 * for the next unit test.
 */
void mock_teardown(void)
{
	int count, i;

	/* Destruct any sockets that haven't already been destructed (e.g.
	 * because the test didn't release their last reference). Must be
	 * done before checking for leaks below.
	 */
	while (mock_num_socks > 0) {
		struct homa_sock *hsk = mock_socks[mock_num_socks - 1];

		count = mock_num_socks;
		hsk->sock.sk_destruct(&hsk->sock);
		if (mock_num_socks == count)
			FAIL(" sk_destruct didn't remove socket from mock_socks");
		mock_num_socks = count - 1;
	}
	mock_rcu_free();

	cpu_number = 1;
	current_task = &mock_task;
	mock_alloc_page_errors = 0;
	mock_alloc_skb_errors = 0;
	mock_cmpxchg_errors = 0;
	mock_copy_data_errors = 0;
	mock_copy_to_frags_errors = 0;
	mock_copy_to_iter_errors = 0;
	mock_copy_to_user_errors = 0;
	mock_cpu_idle = 0;
	mock_clock = 0;
	mock_clock = 0;
	mock_clock_tick = 0;
	mock_next_clock_val = 0;
	mock_num_clock_vals = 0;
	mock_tt_cycles = 0;
	mock_ethtool_ksettings_errors = 0;
	mock_exit_thread = false;
	mock_ipv6 = mock_ipv6_default;
	mock_dst_check_errors = 0;
	mock_import_ubuf_errors = 0;
	mock_import_iovec_errors = 0;
	mock_kernel_write_bytes = 0;
	mock_kmalloc_errors = 0;
	mock_kthread_create_errors = 0;
	mock_prepare_to_wait_errors = 0;
	mock_register_pernet_errors = 0;
	mock_register_protosw_errors = 0;
	mock_register_qdisc_errors = 0;
	mock_register_sysctl_errors = 0;
	mock_rht_init_errors = 0;
	mock_rht_insert_errors = 0;
	mock_wait_intr_irq_errors = 0;
	mock_copy_from_iter_no_log = false;
	mock_copy_to_user_dont_copy = 0;
	mock_bpage_size = 0x10000;
	mock_bpage_shift = 16;
	mock_no_high_order_pages = false;
	mock_xmit_prios_offset = 0;
	mock_xmit_prios[0] = 0;
	mock_log_rcu_sched = 0;
	mock_log_mallocs = 0;
	if (mock_active_memcg) {
		FAIL(" active memcg still set at end of test");
		mock_active_memcg = NULL;
	}
	mock_log_udp = 0;
	mock_route_errors = 0;
	mock_trylock_errors = 0;
	mock_udp_create_errors = 0;
	mock_vmalloc_errors = 0;
	memset(&mock_nsproxy, 0, sizeof(mock_nsproxy));
	mock_nsproxy.net_ns = &mock_nets[0];
	memset(&mock_task, 0, sizeof(mock_task));
	mock_task.nsproxy = &mock_nsproxy;
	mock_prepare_to_wait_status = -ERESTARTSYS;
	mock_signal_pending = 0;
	mock_xmit_log_verbose = 0;
	mock_log_wakeups = 0;
	mock_mtu = 0;
	mock_mtu_locked = 0;
	mock_max_skb_frags = 10;
	memset(mock_numa_nodes, 0, sizeof(mock_numa_nodes));
	mock_num_numas = 5;
	mock_compound_order_mask = 0;
	mock_page_nid_mask = 0;
	mock_printk_output[0] = 0;
	mock_rht_walk_results = NULL;
	mock_rht_num_walk_results = 0;
	mock_softirq_pending_mask = 0;
	mock_min_default_port = 0x8000;
	homa_net_id = 0;
	for (i = 0; i < MOCK_MAX_NETS; i++) {
		if (mock_hnets[i]) {
			free(mock_hnets[i]);
			mock_hnets[i] = NULL;
		}
	}
	memset(mock_devices, 0, sizeof(mock_devices));
	mock_peer_free_no_fail = 0;
	mock_link_mbps = 10000;
	memset(&mock_net_queue, 0, sizeof(mock_net_queue));
	mock_queue_index = 0;
	mock_netif_schedule_calls = 0;
	mock_check_bpool_leaks = true;
	mock_num_socks = 0;
	for (i = 0; i < mock_num_udp_socks; i++) {
		if (mock_udp_socks[i].open)
			FAIL("UDP tunnel socket %d still open at end of test",
			      i);
		free(mock_udp_socks[i].socket->sk);
		free(mock_udp_socks[i].socket);
	}
	mock_num_udp_socks = 0;
	mock_num_drop_reasons = 0;
	for (i = 0; i < MAX_DROP_REASONS; i++)
		mock_drop_reasons[i] = -1;
	mock_sysctl_intval = 0;
	for (i = 0; i < MAX_INET_PROTOS; i++) {
		if (i == IPPROTO_TCP)
			continue;
		if (inet_offloads[i] != NULL)
			FAIL("IPv4 offload callbacks not removed for protocol %d",
			      i);
		if (inet6_offloads[i] != NULL)
			FAIL("IPv6 offload callbacks not removed for protocol %d",
			      i);
	}
	memset(inet_offloads, 0, sizeof(inet_offloads));
	memset(inet6_offloads, 0, sizeof(inet6_offloads));
	jiffies = 1100;
	nr_cpu_ids = 8;

	count = unit_hash_size(skbs_in_use);
	if (count > 0)
		FAIL(" %u sk_buff(s) still in use after test", count);
	unit_hash_free(skbs_in_use);
	skbs_in_use = NULL;

	count = unit_hash_size(spinlocks_held);
	if (count > 0)
		FAIL(" %u spinlocks still held after test", count);
	unit_hash_free(spinlocks_held);
	spinlocks_held = NULL;

	count = unit_hash_size(kmallocs_in_use);
	if (count > 0)
		FAIL(" %u kmalloced block(s) still allocated after test", count);
	unit_hash_free(kmallocs_in_use);
	kmallocs_in_use = NULL;

	count = unit_hash_size(pages_in_use);
	if (count > 0)
		FAIL(" %u pages still allocated after test", count);
	unit_hash_free(pages_in_use);
	pages_in_use = NULL;

	if (registered_qdiscs != 0)
		FAIL(" %d qdiscs still registered after test",
		     registered_qdiscs);
	registered_qdiscs = 0;
	qdisc_ops = NULL;

	count = unit_hash_size(proc_files_in_use);
	if (count > 0)
		FAIL(" %u proc file(s) still allocated after test", count);
	unit_hash_free(proc_files_in_use);
	proc_files_in_use = NULL;

	count = unit_hash_size(routes_in_use);
	if (count > 0)
		FAIL(" %u route(s) still allocated after test", count);
	unit_hash_free(routes_in_use);
	routes_in_use = NULL;

	count = unit_hash_size(vmallocs_in_use);
	if (count > 0)
		FAIL(" %u vmalloced block(s) still allocated after test", count);
	unit_hash_free(vmallocs_in_use);
	vmallocs_in_use = NULL;

	if (mock_active_locks != 0)
		FAIL(" %d (non-spin) locks still locked after test",
		     mock_active_locks);
	mock_active_locks = 0;
	mock_total_spin_locks = 0;

	if (mock_active_rcu_locks != 0)
		FAIL(" %d rcu_read_locks still active after test",
				mock_active_rcu_locks);
	mock_active_rcu_locks = 0;

	if (mock_sock_holds != 0)
		FAIL(" %d sock_holds still active after test",
				mock_sock_holds);
	mock_sock_holds = 0;

	if (mock_rpc_holds != 0)
		FAIL(" %d homa_rpc_holds still active after test",
				mock_rpc_holds);
	mock_rpc_holds = 0;

	if (mock_local_bh_disables != 0)
		FAIL(" %d local_bh_disables still active after test",
				mock_local_bh_disables);
	mock_local_bh_disables = 0;

	if (mock_local_bh_locks != 0)
		FAIL(" %d local_lock_nested_bhs still active after test",
				mock_local_bh_locks);
	mock_local_bh_locks = 0;

	if (mock_preempt_disables != 0)
		FAIL(" %d preempt_disables still active after test",
				mock_preempt_disables);
	mock_preempt_disables = 0;

#ifndef __STRIP__ /* See strip.py */
	memset(homa_metrics, 0, sizeof(homa_metrics));
#endif /* See strip.py */

	unit_hook_clear();
}

/**
 * mock_udp_create() - Shared function for creating UDP sockets for Homa
 * tunneling.
 * @net:      Network namespace in which to create the socket.
 * @cfg:      Configuration for the UDP socket.
 * @result:   Pointer to store the created socket.
 *
 * Return: 0 on success, negative error code on failure.
 */
int mock_udp_create(struct net *net, struct udp_port_cfg *cfg,
		    struct socket **result)
{
	struct socket *socket;
	struct udp_sock *udp;

	if (mock_log_udp)
		unit_log_printf("; ", "udp_sock_create%c port %d%s%s%s%s",
				cfg->family == AF_INET6 ? '6' : '4',
				ntohs(cfg->local_udp_port),
				cfg->use_udp_checksums ? " csum" : "",
				cfg->ipv6_v6only ? " v6only" : "",
				cfg->use_udp6_tx_checksums ? " tx_csum6" : "",
				cfg->use_udp6_rx_checksums ? " rx_csum6" : "");
	if (mock_check_error(&mock_udp_create_errors))
		return -EADDRINUSE;
	if (mock_num_udp_socks >= MOCK_MAX_UDP_SOCKS) {
		FAIL(" too many UDP sockets created (max %d)",
		     MOCK_MAX_UDP_SOCKS);
		return -ENOMEM;
	}
	socket = malloc(sizeof(*socket));
	udp = malloc(sizeof(*udp));
	memset(socket, 0, sizeof(*socket));
	memset(udp, 0, sizeof(*udp));
	socket->sk = &udp->inet.sk;
	socket->sk->sk_socket = socket;
	socket->sk->sk_family = cfg->family;
	socket->sk->sk_net.net = net;
	mock_udp_socks[mock_num_udp_socks].socket = socket;
	mock_udp_socks[mock_num_udp_socks].open = true;
	mock_num_udp_socks++;
	*result = socket;
	return 0;
}

/**
 * mock_udp_log_xmit() - Append information to the unit test log about
 * a UDP packet being transmitted.
 * @skb:      Packet being transmitted.
 * @tos:      TOS (or traffic class) for the packet.
 */
void mock_udp_log_xmit(struct sk_buff *skb, u8 tos)
{
	char buffer[300];
	const char *prefix = mock_xmit_prios_offset ? " " : "";

	if (unit_hash_size(spinlocks_held))
		FAIL("UDP transmit invoked with spinlocks held");
	if (!mock_active_rcu_locks)
		FAIL("UDP transmit invoked without RCU protection");
	mock_xmit_prios_offset += snprintf(
		mock_xmit_prios + mock_xmit_prios_offset,
		sizeof(mock_xmit_prios) - mock_xmit_prios_offset,
		"%s%d", prefix, tos >> 5);
	if (mock_xmit_log_verbose)
		homa_print_packet(skb, buffer, sizeof(buffer));
	else
		homa_print_packet_short(skb, buffer, sizeof(buffer));
	unit_log_printf("; ", "xmit %s", buffer);
}

/**
 * mock_udp_push() - Add a UDP header to an outgoing packet, as
 * udp_tunnel6_xmit_skb does. If mock_log_udp is set, also log information
 * about the packet.
 * @skb:      Packet to which the header is added.
 * @name:     Name of the function that is transmitting the packet.
 * @tos:      TOS (or traffic class) for the packet.
 * @label:    IPv6 flow label for the packet (0 for IPv4).
 * @sport:    UDP source port.
 * @dport:    UDP destination port.
 * @nocheck:  True means the packet gets no UDP checksum.
 */
void mock_udp_push(struct sk_buff *skb, const char *name, u8 tos,
		   __be32 label, __be16 sport, __be16 dport, bool nocheck)
{
	struct udphdr *udp = (struct udphdr *)skb_push(skb, sizeof(*udp));

	skb_reset_transport_header(skb);
	udp->source = sport;
	udp->dest = dport;
	udp->len = htons(skb->len);
	udp->check = nocheck ? 0 : htons(0xabcd);
	if (!mock_log_udp)
		return;
	unit_log_printf("; ", "%s %d->%d tos %d priority %u mark %u", name,
			ntohs(sport), ntohs(dport), tos, skb->priority,
			skb->mark);
	if (nocheck)
		unit_log_printf("", " nocheck");
	if (skb->ip_summed == CHECKSUM_PARTIAL)
		unit_log_printf("", "%s",
				skb_checksum_start(skb) == (u8 *)udp &&
				skb->csum_offset ==
				offsetof(struct udphdr, check) ?
				" csum_partial" : " bad_csum_location");
	if (label)
		unit_log_printf("", " label 0x%x", ntohl(label));
}

/**
 * mock_vmalloc() - Called instead of vmalloc when Homa is compiled
 * for unit testing.
 * @size:   Number of bytes to allocate.
 */
void *mock_vmalloc(size_t size)
{
	void *block;

	UNIT_HOOK("kmalloc");
	if (mock_check_error(&mock_vmalloc_errors))
		return NULL;
	block = malloc(size);
	if (!block) {
		FAIL(" malloc failed");
		return NULL;
	}
	if (!vmallocs_in_use)
		vmallocs_in_use = unit_hash_new();
	unit_hash_set(vmallocs_in_use, block, "used");
	return block;
}
