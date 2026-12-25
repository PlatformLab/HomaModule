/* Copyright (c) 2019-2022 Homa Developers
 * SPDX-License-Identifier: BSD-1-Clause
 */
#ifndef _HOMA_MOCK_H
#define _HOMA_MOCK_H

#include <linux/ethtool.h>
#include <net/udp_tunnel.h>

/* Replace various Linux variables and functions with mocked ones. */
#undef alloc_pages
#define alloc_pages mock_alloc_pages

#define atomic64_cmpxchg_relaxed mock_cmpxchg

#undef alloc_percpu_gfp
#define alloc_percpu_gfp(type, flags) mock_malloc(10 * sizeof(type), flags, \
						  "free_percpu")

#define compound_order mock_compound_order

#undef cpu_relax
#define cpu_relax mock_cpu_relax

#ifdef cpu_to_node
#undef cpu_to_node
#endif
#define cpu_to_node mock_cpu_to_node

#undef current
#define current current_task

#undef DECLARE_PER_CPU
#define DECLARE_PER_CPU(type, name) extern type name[10]

#undef debug_smp_processor_id
#define debug_smp_processor_id() (pcpu_hot.cpu_number)

#undef DEFINE_PER_CPU
#define DEFINE_PER_CPU(type, name) type name[10]

#undef first_node
#define first_node(...) 0

#undef for_each_node
#define for_each_node(nid) for (nid = 0; nid < mock_num_numas; nid++)

#undef for_each_possible_cpu
#define for_each_possible_cpu(i) for (i = 0; i < nr_cpu_ids; i++)

#undef free_percpu
#define free_percpu(name) mock_free(name, "free_percpu")

#define get_page mock_get_page

#undef HOMA_BPAGE_SIZE
#define HOMA_BPAGE_SIZE mock_bpage_size

#undef HOMA_BPAGE_SHIFT
#define HOMA_BPAGE_SHIFT mock_bpage_shift

#undef HOMA_MAX_BPAGES
#define HOMA_MAX_BPAGES 16

#undef HOMA_MIN_DEFAULT_PORT
#define HOMA_MIN_DEFAULT_PORT mock_min_default_port

#define homa_rpc_hold mock_rpc_hold

#define homa_rpc_put mock_rpc_put

#define ip4_dst_hoplimit mock_ip4_dst_hoplimit

#define ip_mtu_locked mock_ip_mtu_locked

#undef kmalloc
#define kmalloc(size, flags) mock_malloc((size), (flags), "kfree")

#undef kmalloc_array
#define kmalloc_array(count, size, type) mock_malloc((count) * (size), type, \
						     "kfree")

#undef kmap_local_page
#define kmap_local_page(page) ((void *)page)

#define kthread_complete_and_exit(...)

#undef local_bh_disable
#define local_bh_disable() mock_local_bh_disable()

#undef local_bh_enable
#define local_bh_enable() mock_local_bh_enable()

#undef local_irq_save
#define local_irq_save(flags) (flags) = 0

#undef local_lock_nested_bh
#define local_lock_nested_bh(lock) mock_local_lock_nested_bh()

#undef local_unlock_nested_bh
#define local_unlock_nested_bh(lock) mock_local_unlock_nested_bh()

#undef MAX_SKB_FRAGS
#define MAX_SKB_FRAGS mock_max_skb_frags

#define net_generic(net, id) mock_net_generic(net, id)

#ifdef page_address
#undef page_address
#endif
#define page_address(page) ((void *)page)

#define page_ref_count mock_page_refs

#define page_to_nid mock_page_to_nid

#undef per_cpu
#define per_cpu(name, core) (name[core])

#undef per_cpu_ptr
#define per_cpu_ptr(name, core) (&name[core])

#undef preempt_disable
#define preempt_disable() mock_preempt_disable()

#undef preempt_enable
#define preempt_enable() mock_preempt_enable()

#define put_page mock_put_page

#undef raw_smp_processor_id
#define raw_smp_processor_id() (cpu_number)

#define rcu_read_lock mock_rcu_read_lock

#define rcu_read_lock_bh mock_rcu_read_lock

#define rcu_read_unlock mock_rcu_read_unlock

#define rcu_read_unlock_bh mock_rcu_read_unlock

#define refcount_inc_not_zero mock_refcount_inc_not_zero

#undef register_net_sysctl
#define register_net_sysctl mock_register_net_sysctl

#define signal_pending(...) mock_signal_pending

#undef set_active_memcg
#define set_active_memcg mock_set_active_memcg

/* Must redefine skb_frag_foreach_page because page pointers are different
 * when unit testing (a page point points to an actual page, rather than
 * a descriptor)
 */
#undef skb_frag_foreach_page
#define skb_frag_foreach_page(f, f_off, f_len, p, p_off, p_len, copied)	\
	for (p = skb_frag_page(f),                      \
	     p_off = (f_off),                           \
	     p_len = f_len,                             \
	     copied = 0;                                \
	     copied < f_len;                            \
	     copied += p_len, p++, p_off = 0,           \
	     p_len = f_len - copied)                    \

#undef smp_processor_id
#define smp_processor_id() mock_processor_id()

#define sock_hold(sock) mock_sock_hold(sock)

#define sock_put(sock) mock_sock_put(sock)

#define spin_unlock mock_spin_unlock

#undef this_cpu_ptr
#define this_cpu_ptr(name) (&name[cpu_number])

#undef __this_cpu_read
#define __this_cpu_read(name) (name[cpu_number])

#undef this_cpu_read
#define this_cpu_read(name) (name[cpu_number])

#undef this_cpu_write
#define this_cpu_write(name, val) (name[cpu_number] = (val))

#undef vmalloc
#define vmalloc mock_vmalloc

/* Forward references: */
struct homa;
struct homa_pool;
struct homa_rpc;
struct homa_sock;
struct homa_socktab;

/* Variables and functions for mocking that are exported to test code. */
extern int         mock_alloc_page_errors;
extern int         mock_alloc_skb_errors;
extern int         mock_bpage_size;
extern int         mock_bpage_shift;
extern u64         mock_clock;
extern u64         mock_clock_tick;
extern bool        mock_check_bpool_leaks;
extern int         mock_cmpxchg_errors;
extern int         mock_compound_order_mask;
extern int         mock_copy_data_errors;
extern bool        mock_copy_from_iter_no_log;
extern int         mock_copy_to_frags_errors;
extern int         mock_copy_to_user_dont_copy;
extern int         mock_copy_to_user_errors;
extern int         mock_cpu_idle;
extern struct net_device
		   mock_devices[];
extern enum skb_drop_reason
		   mock_drop_reasons[];
extern int         mock_dst_check_errors;
extern int         mock_ethtool_ksettings_errors;
extern bool        mock_exit_thread;
extern int         mock_import_iovec_errors;
extern int         mock_import_ubuf_errors;
extern bool        mock_ipv6;
extern bool        mock_ipv6_default;
extern int         mock_kernel_write_bytes;
extern int         mock_kmalloc_errors;
extern int         mock_kthread_create_errors;
extern int         mock_link_mbps;
extern int         mock_log_mallocs;
extern int         mock_log_wakeups;
extern int         mock_log_rcu_sched;
extern int         mock_log_udp;
extern int         mock_max_grants;
extern int         mock_max_skb_frags;
extern __u16       mock_min_default_port;
extern int         mock_mtu;
extern int         mock_mtu_locked;
extern struct netdev_queue
		   mock_net_queue;
extern int         mock_netif_schedule_calls;
extern struct net  mock_nets[];
extern int         mock_num_numas;
extern int         mock_numa_nodes[20];
extern bool        mock_no_high_order_pages;
extern int         mock_num_drop_reasons;
extern int         mock_page_nid_mask;
extern int         mock_peer_free_no_fail;
extern int         mock_prepare_to_wait_errors;
extern int         mock_prepare_to_wait_status;
extern char        mock_printk_output[];
extern int         mock_queue_index;
extern int         mock_register_pernet_errors;
extern int         mock_register_protosw_errors;
extern int         mock_register_qdisc_errors;
extern int         mock_register_sysctl_errors;
extern int         mock_rht_init_errors;
extern int         mock_rht_insert_errors;
extern void      **mock_rht_walk_results;
extern int         mock_rht_num_walk_results;
extern int         mock_route_errors;
extern int         mock_signal_pending;
extern int         mock_sock_holds;
extern u64         mock_softirq_pending_mask;
extern int         mock_sysctl_intval;
extern struct task_struct
		   mock_task;
extern struct mem_cgroup
		   *mock_active_memcg;
extern int         mock_total_spin_locks;
extern int         mock_trylock_errors;
extern u64         mock_tt_cycles;
extern int         mock_udp_create_errors;
extern int         mock_vmalloc_errors;
extern int         mock_wait_intr_irq_errors;
extern int         mock_xmit_log_verbose;
extern char        mock_xmit_prios[];

extern struct task_struct *current_task;

struct page *
	    mock_alloc_pages(gfp_t gfp, unsigned order);
struct Qdisc
	   *mock_alloc_qdisc(struct netdev_queue *dev_queue);
int         mock_check_error(int *errorMask);
void        mock_clear_xmit_prios(void);
s64         mock_cmpxchg(atomic64_t *target, s64 old, s64 new);
unsigned int mock_compound_order(struct page *page);
void        mock_cpu_relax(void);
int         mock_cpu_to_node(int core);
void        mock_data_ready(struct sock *sk);
struct net_device
	   *mock_dev(int index, struct homa *homa);
struct dst_entry
	   *mock_dst_check(struct dst_entry *, __u32 cookie);
void        mock_free(const void *block, const char *free_type);
void        mock_free_pool(struct homa_pool *pool);
cycles_t    mock_get_cycles(void);
int         mock_get_link_ksettings(struct net_device *dev,
				    struct ethtool_link_ksettings *settings);
unsigned int
	    mock_get_mtu(const struct dst_entry *dst);
void        mock_get_page(struct page *page);
struct homa_net
	   *mock_hnet(int index, struct homa *homa);
int         mock_ip4_dst_hoplimit(const struct dst_entry *dst);
int         mock_ip_mtu_locked(const struct dst_entry *dst);
bool        mock_is_locked(void *lock);
void        mock_local_bh_disable(void);
void        mock_local_bh_enable(void);
void        mock_local_lock_nested_bh(void);
void        mock_local_unlock_nested_bh(void);
void       *mock_malloc(size_t size, gfp_t flags, const char *free_type);
struct net *mock_net_for_hnet(struct homa_net *hnet);
void       *mock_net_generic(const struct net *net, unsigned int id);
int         mock_page_refs(struct page *page);
int         mock_page_refs(struct page *page);
int         mock_page_to_nid(struct page *page);
void        mock_preempt_disable(void);
void        mock_preempt_enable(void);
int         mock_processor_id(void);
void        mock_put_page(struct page *page);
struct sk_buff *
	    mock_raw_skb(struct in6_addr *saddr, struct in6_addr *daddr,
			 int protocol, int length);
void        mock_rcu_free(void);
void        mock_rcu_read_lock(void);
void        mock_rcu_read_unlock(void);
void        mock_record_locked(void *lock);
void        mock_record_unlocked(void *lock);
bool        mock_refcount_inc_not_zero(refcount_t *r);
struct ctl_table_header *
	    mock_register_net_sysctl(struct net *net,
				     const char *path,
				     struct ctl_table *table);
int         mock_rht_init(struct rhashtable *ht,
			  const struct rhashtable_params *params);
void       *mock_rht_lookup_get_insert_fast(struct rhashtable *ht,
					    struct rhash_head *obj,
					    const struct rhashtable_params params);
void       *mock_rht_lookup_get_insert_key(struct rhashtable *ht, void *key,
					   struct rhash_head *obj,
					   const struct rhashtable_params params);
int         mock_rht_lookup_insert_fast(struct rhashtable *ht,
					struct rhash_head *obj,
					const struct rhashtable_params params);
void       *mock_rht_walk_next(struct rhashtable_iter *iter);
void        mock_rpc_hold(struct homa_rpc *rpc);
void        mock_rpc_put(struct homa_rpc *rpc);
struct mem_cgroup *
            mock_set_active_memcg(struct mem_cgroup *memcg);
void        mock_set_clock_vals(u64 t, ...);
void        mock_set_core(int num);
void        mock_set_ipv6(struct homa_sock *hsk);
struct sk_buff *
            mock_skb_alloc(struct in6_addr *saddr, struct in6_addr *daddr,
			   struct homa_common_hdr *h, int extra_bytes,
			   int first_value);
int         mock_skb_count(void);
void        mock_sock_destroy(struct homa_sock *hsk,
			      struct homa_socktab *socktab);
void        mock_sk_destruct(struct sock *sk);
void        mock_sock_hold(struct sock *sk);
int         mock_sock_init(struct homa_sock *hsk, struct homa_net *hnet,
			   int port);
void        mock_sock_put(struct sock *sk);
void        mock_sock_release(struct sock *sk);
bool        mock_softirq_pending(int core);
void        mock_spin_lock(spinlock_t *lock);
void        mock_spin_unlock(spinlock_t *lock);
void        mock_state_change(struct sock *sk);
struct sk_buff *
	    mock_tcp_skb(struct in6_addr *saddr, struct in6_addr *daddr,
			 int sequence, int extra_bytes);
void        mock_teardown(void);
int         mock_udp_create(struct net *net, struct udp_port_cfg *cfg,
			    struct socket **result);
void        mock_udp_log_xmit(struct sk_buff *skb, u8 tos);
void        mock_udp_push(struct sk_buff *skb, const char *name, u8 tos,
			  __be32 label, __be16 sport, __be16 dport,
			  bool nocheck);
void       *mock_vmalloc(size_t size);

#endif /* _HOMA_MOCK_H */
