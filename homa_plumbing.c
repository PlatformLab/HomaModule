// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

/* This file consists mostly of "glue" that hooks Homa into the rest of
 * the Linux kernel. The guts of the protocol are in other files.
 */

#include "homa_impl.h"
#include "homa_peer.h"
#include "homa_pool.h"

#ifndef __STRIP__ /* See strip.py */
#include "homa_grant.h"
#include "homa_hijack.h"
#include "homa_offload.h"
#include "homa_qdisc.h"
#endif /* See strip.py */

/* Identifier for retrieving Homa-specific data for a struct net. */
unsigned int homa_net_id;

/* This structure defines functions that allow Homa to be used as a
 * pernet subsystem.
 */
static struct pernet_operations homa_net_ops = {
	.init = homa_net_start,
	.exit = homa_net_exit,
	.id = &homa_net_id,
	.size = sizeof(struct homa_net)
};

/* Global data for Homa. Avoid referencing directly except when there is
 * no alternative (instead, use a homa pointer stored in a struct or
 * passed via a parameter). This allows overriding during unit tests.
 */
static struct homa homa_data;

/* This structure defines functions that handle various operations on
 * Homa sockets. These functions are relatively generic: they are called
 * to implement top-level system calls. Many of these operations can
 * be implemented by PF_INET6 functions that are independent of the
 * Homa protocol.
 */
static const struct proto_ops homa_proto_ops = {
	.family		   = PF_INET,
	.owner		   = THIS_MODULE,
	.release	   = inet_release,
	.bind		   = homa_bind,
	.connect	   = sock_no_connect,
	.socketpair	   = sock_no_socketpair,
	.accept		   = sock_no_accept,
	.getname	   = inet_getname,
	.poll		   = homa_poll,
	.ioctl		   = homa_ioctl,
	.listen		   = sock_no_listen,
	.shutdown	   = homa_shutdown,
	.setsockopt	   = sock_common_setsockopt,
	.getsockopt	   = sock_common_getsockopt,
	.sendmsg	   = inet_sendmsg,
	.recvmsg	   = inet_recvmsg,
	.mmap		   = sock_no_mmap,
	.set_peek_off	   = sk_set_peek_off,
};

static const struct proto_ops homav6_proto_ops = {
	.family		   = PF_INET6,
	.owner		   = THIS_MODULE,
	.release	   = inet6_release,
	.bind		   = homa_bind,
	.connect	   = sock_no_connect,
	.socketpair	   = sock_no_socketpair,
	.accept		   = sock_no_accept,
	.getname	   = inet6_getname,
	.poll		   = homa_poll,
	.ioctl		   = homa_ioctl,
	.listen		   = sock_no_listen,
	.shutdown	   = homa_shutdown,
	.setsockopt	   = sock_common_setsockopt,
	.getsockopt	   = sock_common_getsockopt,
	.sendmsg	   = inet_sendmsg,
	.recvmsg	   = inet_recvmsg,
	.mmap		   = sock_no_mmap,
	.set_peek_off	   = sk_set_peek_off,
};

#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 1, 0)
#else
/**
 * homa_recvmsg_proto() - Adapts homa_recvmsg to kernels where
 * proto.recvmsg has no addr_len argument: the handler must set
 * msg->msg_namelen itself.
 * @sk:      Socket on which the system call was invoked.
 * @msg:     Controlling information for the receive.
 * @len:     Total bytes of space available in msg->msg_iov.
 * @flags:   Flags from system call.
 * Return:   Same as homa_recvmsg.
 */
static int homa_recvmsg_proto(struct sock *sk, struct msghdr *msg,
			      size_t len, int flags)
{
	int addr_len = 0;
	int result;

	result = homa_recvmsg(sk, msg, len, flags, &addr_len);
	if (result >= 0)
		msg->msg_namelen = addr_len;
	return result;
}
#endif

/* This structure also defines functions that handle various operations
 * on Homa sockets. However, these functions are lower-level than those
 * in homa_proto_ops: they are specific to the PF_INET or PF_INET6
 * protocol family, and in many cases they are invoked by functions in
 * homa_proto_ops. Most of these functions have Homa-specific implementations.
 */
static struct proto homa_prot = {
	.name		   = "HOMA",
	.owner		   = THIS_MODULE,
	.close		   = homa_close,
	.init		   = homa_socket,
	.destroy	   = homa_sock_destroy,
	.setsockopt	   = homa_setsockopt,
	.getsockopt	   = homa_getsockopt,
	.sendmsg	   = homa_sendmsg,
#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 1, 0)
	.recvmsg	   = homa_recvmsg,
#else
	.recvmsg	   = homa_recvmsg_proto,
#endif
	.hash		   = homa_hash,
	.unhash		   = homa_unhash,
	.obj_size	   = sizeof(struct homa_sock),
	.no_autobind       = 1,
};

static struct proto homav6_prot = {
	.name		   = "HOMAv6",
	.owner		   = THIS_MODULE,
	.close		   = homa_close,
	.init		   = homa_socket,
	.destroy	   = homa_sock_destroy,
	.setsockopt	   = homa_setsockopt,
	.getsockopt	   = homa_getsockopt,
	.sendmsg	   = homa_sendmsg,
#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 1, 0)
	.recvmsg	   = homa_recvmsg,
#else
	.recvmsg	   = homa_recvmsg_proto,
#endif
	.hash		   = homa_hash,
	.unhash		   = homa_unhash,
	.obj_size	   = sizeof(struct homa_v6_sock),
	.ipv6_pinfo_offset = offsetof(struct homa_v6_sock, inet6),
	.no_autobind       = 1,
};

/* Top-level structure describing the Homa protocol. */
static struct inet_protosw homa_protosw = {
	.type              = SOCK_DGRAM,
	.protocol          = IPPROTO_HOMA,
	.prot              = &homa_prot,
	.ops               = &homa_proto_ops,
	.flags             = INET_PROTOSW_REUSE,
};

static struct inet_protosw homav6_protosw = {
	.type              = SOCK_DGRAM,
	.protocol          = IPPROTO_HOMA,
	.prot              = &homav6_prot,
	.ops               = &homav6_proto_ops,
	.flags             = INET_PROTOSW_REUSE,
};

/* This structure is used by IP to deliver incoming Homa packets to us. */
static struct net_protocol homa_protocol = {
	.handler =	homa_softirq,
	.err_handler =	homa_err_handler_v4,
	.no_policy =     1,
};

static struct inet6_protocol homav6_protocol = {
	.handler =	homa_softirq,
	.err_handler =	homa_err_handler_v6,
	.flags =        INET6_PROTO_NOPOLICY | INET6_PROTO_FINAL,
};

#ifndef __STRIP__ /* See strip.py */
/* Used to configure sysctl access to Homa configuration parameters. The
 * @data fields are actually offsets within a struct homa; these are converted
 * to pointers into a net-specific struct homa later.
 */
#define OFFSET(field) ((void *)offsetof(struct homa, field))
struct ctl_table homa_ctl_table[] = {
	{
		.procname	= "accept_bits",
		.data		= OFFSET(accept_bits),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "action",
		.data		= OFFSET(sysctl_action),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "bpage_lease_usecs",
		.data		= OFFSET(bpage_lease_usecs),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "busy_usecs",
		.data		= OFFSET(busy_usecs),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "cutoff_version",
		.data		= OFFSET(cutoff_version),
		.maxlen		= sizeof(int),
		.mode		= 0444,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "dead_frags_limit",
		.data		= OFFSET(dead_frags_limit),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "drop_bits",
		.data		= OFFSET(drop_bits),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "freeze_type",
		.data		= OFFSET(freeze_type),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "gen3_softirq_cores",
		.data		= NULL,
		.maxlen		= 0,
		.mode		= 0644,
		.proc_handler	= homa_sysctl_softirq_cores
	},
	{
		.procname	= "gro_busy_usecs",
		.data		= OFFSET(gro_busy_usecs),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "gro_policy",
		.data		= OFFSET(gro_policy),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "gso_force_software",
		.data		= OFFSET(gso_force_software),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "hijack_tcp",
		.data		= OFFSET(hijack_tcp),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "link_mbps",
		.data		= OFFSET(link_mbps),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "max_dead_frags",
		.data		= OFFSET(max_dead_frags),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "max_gro_skbs",
		.data		= OFFSET(max_gro_skbs),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "max_gso_size",
		.data		= OFFSET(max_gso_size),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "max_sched_prio",
		.data		= OFFSET(max_sched_prio),
		.maxlen		= sizeof(int),
		.mode		= 0444,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "next_id",
		.data		= OFFSET(next_id),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "num_priorities",
		.data		= OFFSET(num_priorities),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "poll_usecs",
		.data		= OFFSET(poll_usecs),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "priority_map",
		.data		= OFFSET(priority_map),
		.maxlen		= HOMA_MAX_PRIORITIES * sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "request_ack_ticks",
		.data		= OFFSET(request_ack_ticks),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "resend_interval",
		.data		= OFFSET(resend_interval),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "resend_ticks",
		.data		= OFFSET(resend_ticks),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "temp",
		.data		= OFFSET(temp[0]),
		.maxlen		= sizeof(((struct homa *)0)->temp),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "timeout_ticks",
		.data		= OFFSET(timeout_ticks),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "tx_page_frees_per_sec",
		.data		= OFFSET(tx_page_frees_per_sec),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "tx_page_pool_min_kb",
		.data		= OFFSET(tx_page_pool_min_kb),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "unsched_bytes",
		.data		= OFFSET(unsched_bytes),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "unsched_cutoffs",
		.data		= OFFSET(unsched_cutoffs),
		.maxlen		= HOMA_MAX_PRIORITIES * sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "verbose",
		.data		= OFFSET(verbose),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
	{
		.procname	= "wmem_max",
		.data		= OFFSET(wmem_max),
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= homa_dointvec
	},
};
#endif /* See strip.py */

/* Sizes of the headers for each Homa packet type, in bytes. */
#ifndef __STRIP__ /* See strip.py */
static const u16 header_lengths[] = {
	sizeof(struct homa_data_hdr),
	sizeof(struct homa_grant_hdr),
	sizeof(struct homa_resend_hdr),
	sizeof(struct homa_rpc_unknown_hdr),
	sizeof(struct homa_busy_hdr),
	sizeof(struct homa_cutoffs_hdr),
	sizeof(struct homa_freeze_hdr),
	sizeof(struct homa_need_ack_hdr),
	sizeof(struct homa_ack_hdr)
};
#else /* See strip.py */
static const u16 header_lengths[] = {
	sizeof(struct homa_data_hdr),
	0,
	sizeof(struct homa_resend_hdr),
	sizeof(struct homa_rpc_unknown_hdr),
	sizeof(struct homa_busy_hdr),
	0,
	0,
	sizeof(struct homa_need_ack_hdr),
	sizeof(struct homa_ack_hdr)
};
#endif /* See strip.py */

#ifndef __STRIP__ /* See strip.py */
/* Used to remove sysctl values when the module is unloaded. */
static struct ctl_table_header *homa_ctl_header;
#endif /* See strip.py */

/* Thread that runs timer code to detect lost packets and crashed peers. */
static struct task_struct *timer_kthread;

/* Used to wakeup timer_kthread at regular intervals. */
static struct hrtimer hrtimer;

/**
 * homa_load() - invoked when this module is loaded into the Linux kernel
 * Return: 0 on success, otherwise a negative errno.
 */
int __init homa_load(void)
{
	struct homa *homa = &homa_data;
	bool init_protocol6 = false;
	bool init_protosw6 = false;
	bool init_protocol = false;
	bool init_protosw = false;
	bool init_net_ops = false;
	bool init_proto6 = false;
	bool init_proto = false;
	bool init_homa = false;
	int status;

	IF_NO_STRIP(bool init_metrics = false);
	IF_NO_STRIP(bool init_offload = false);
	IF_NO_STRIP(bool init_sysctl = false);
	IF_NO_STRIP(bool init_qdisc = false);

	/* Compile-time validations that no packet header is longer
	 * than HOMA_MAX_HEADER.
	 */
	BUILD_BUG_ON(sizeof(struct homa_data_hdr) > HOMA_MAX_HEADER);
#ifndef __STRIP__ /* See strip.py */
	BUILD_BUG_ON(sizeof(struct homa_grant_hdr) > HOMA_MAX_HEADER);
#endif /* See strip.py */
	BUILD_BUG_ON(sizeof(struct homa_resend_hdr) > HOMA_MAX_HEADER);
	BUILD_BUG_ON(sizeof(struct homa_rpc_unknown_hdr) > HOMA_MAX_HEADER);
	BUILD_BUG_ON(sizeof(struct homa_busy_hdr) > HOMA_MAX_HEADER);
#ifndef __STRIP__ /* See strip.py */
	BUILD_BUG_ON(sizeof(struct homa_cutoffs_hdr) > HOMA_MAX_HEADER);
#endif /* See strip.py */
#ifndef __UPSTREAM__ /* See strip.py */
	BUILD_BUG_ON(sizeof(struct homa_freeze_hdr) > HOMA_MAX_HEADER);
#endif /* See strip.py */
	BUILD_BUG_ON(sizeof(struct homa_need_ack_hdr) > HOMA_MAX_HEADER);
	BUILD_BUG_ON(sizeof(struct homa_ack_hdr) > HOMA_MAX_HEADER);

	/* Extra constraints on data packets:
	 * - Ensure minimum header length so Homa doesn't have to worry about
	 *   padding data packets.
	 * - Make sure data packet headers are a multiple of 4 bytes (needed
	 *   for TCP/TSO compatibility).
	 */
	BUILD_BUG_ON(sizeof(struct homa_data_hdr) < HOMA_MIN_PKT_LENGTH);
	BUILD_BUG_ON((sizeof(struct homa_data_hdr) -
		      sizeof(struct homa_seg_hdr)) & 0x3);

#ifndef __STRIP__ /* See strip.py */
	/* Homa requires at least 8 priority levels. */
	BUILD_BUG_ON(HOMA_MAX_PRIORITIES < 8);
#endif /* See strip.py */

	/* Detect size changes in uAPI structs. */
	BUILD_BUG_ON(sizeof(struct homa_sendmsg_args) != 24);
	BUILD_BUG_ON(sizeof(struct homa_recvmsg_args) != 88);
#ifndef __STRIP__ /* See strip.py */
	BUILD_BUG_ON(sizeof(struct homa_abort_args) != 32);
#endif /* See strip.py */

#ifndef __UPSTREAM__ /* See strip.py */
	pr_err("Homa module loading\n");
	pr_notice("Homa structure sizes: homa_data_hdr %lu, homa_seg_hdr %lu, ack %lu, route %lu, peer %lu, ip_hdr %lu flowi %lu ipv6_hdr %lu, flowi6 %lu tcp_sock %lu homa_rpc %lu sk_buff %lu skb_shared_info %lu rcvmsg_control %lu union sockaddr_in_union %lu HOMA_MAX_BPAGES %u NR_CPUS %u nr_cpu_ids %u, MAX_NUMNODES %d\n",
		  sizeof(struct homa_data_hdr),
		  sizeof(struct homa_seg_hdr),
		  sizeof(struct homa_ack),
		  sizeof(struct homa_route),
		  sizeof(struct homa_peer),
		  sizeof(struct iphdr),
		  sizeof(struct flowi),
		  sizeof(struct ipv6hdr),
		  sizeof(struct flowi6),
		  sizeof(struct tcp_sock),
		  sizeof(struct homa_rpc),
		  sizeof(struct sk_buff),
		  sizeof(struct skb_shared_info),
		  sizeof(struct homa_recvmsg_args),
		  sizeof(union sockaddr_in_union),
		  HOMA_MAX_BPAGES,
		  NR_CPUS,
		  nr_cpu_ids,
		  MAX_NUMNODES);
#endif /* See strip.py */

#ifndef __UPSTREAM__ /* See strip.py */
	status = tt_init("timetrace");
	if (status)
		return status;
#endif /* See strip.py */

	status = homa_init(homa);
	if (status)
		goto error;
	init_homa = true;

	status = register_pernet_subsys(&homa_net_ops);
	if (status != 0) {
		pr_err("Homa got error from register_pernet_subsys: %d\n",
		       status);
		goto error;
	}
	init_net_ops = true;

	status = proto_register(&homa_prot, 1);
	if (status != 0) {
		pr_err("proto_register failed for homa_prot: %d\n", status);
		goto error;
	}
	init_proto = true;

	status = proto_register(&homav6_prot, 1);
	if (status != 0) {
		pr_err("proto_register failed for homav6_prot: %d\n", status);
		goto error;
	}
	init_proto6 = true;

	inet_register_protosw(&homa_protosw);
	init_protosw = true;

	status = inet6_register_protosw(&homav6_protosw);
	if (status != 0) {
		pr_err("inet6_register_protosw failed in %s: %d\n", __func__,
		       status);
		goto error;
	}
	init_protosw6 = true;

	status = inet_add_protocol(&homa_protocol, IPPROTO_HOMA);
	if (status != 0) {
		pr_err("inet_add_protocol failed in %s: %d\n", __func__,
		       status);
		goto error;
	}
	init_protocol = true;

	status = inet6_add_protocol(&homav6_protocol, IPPROTO_HOMA);
	if (status != 0) {
		pr_err("inet6_add_protocol failed in %s: %d\n",  __func__,
		       status);
		goto error;
	}
	init_protocol6 = true;

#ifndef __STRIP__ /* See strip.py */
	status = homa_metrics_init();
	if (status != 0)
		goto error;
	init_metrics = true;

	homa_ctl_header = register_net_sysctl(&init_net, "net/homa",
					      homa_ctl_table);
	if (!homa_ctl_header) {
		pr_err("couldn't register Homa sysctl parameters\n");
		status = -ENOMEM;
		goto error;
	}
	init_sysctl = true;

	status = homa_offload_init();
	if (status != 0) {
		pr_err("Homa couldn't init offloads\n");
		goto error;
	}
	init_offload = true;

	status = homa_qdisc_register();
	if (status != 0) {
		pr_err("Homa couldn't load its qdisc: error %d\n", status);
		goto error;
	}
	init_qdisc = true;
#endif /* See strip.py */

	timer_kthread = kthread_run(homa_timer_main, homa, "homa_timer");
	if (IS_ERR(timer_kthread)) {
		status = PTR_ERR(timer_kthread);
		pr_err("couldn't create Homa timer thread: error %d\n",
		       status);
		timer_kthread = NULL;
		goto error;
	}

#ifndef __STRIP__ /* See strip.py */
	homa_hijack_init();
#endif /* See strip.py */
#ifndef __UPSTREAM__ /* See strip.py */
	tt_set_temp(homa->temp);
#endif /* See strip.py */

	return 0;

error:
	if (timer_kthread)
		kthread_stop(timer_kthread);
#ifndef __STRIP__ /* See strip.py */
	if (init_qdisc)
		homa_qdisc_unregister();
	if (init_offload)
		homa_offload_end();
	if (init_sysctl)
		unregister_net_sysctl_table(homa_ctl_header);
	if (init_metrics)
		homa_metrics_end();
#endif /* See strip.py */
	if (init_protocol)
		inet_del_protocol(&homa_protocol, IPPROTO_HOMA);
	if (init_protocol6)
		inet6_del_protocol(&homav6_protocol, IPPROTO_HOMA);
	if (init_protosw)
		inet_unregister_protosw(&homa_protosw);
	if (init_protosw6)
		inet6_unregister_protosw(&homav6_protosw);
	if (init_proto)
		proto_unregister(&homa_prot);
	if (init_proto6)
		proto_unregister(&homav6_prot);
	if (init_net_ops)
		unregister_pernet_subsys(&homa_net_ops);
	/* Must not destroy homa until after namespace cleanup: it will
	 * access info in homa.
	 */
	if (init_homa)
		homa_destroy(homa);
#ifndef __UPSTREAM__ /* See strip.py */
	tt_destroy();
#endif /* See strip.py */
	return status;
}

/**
 * homa_unload() - invoked when this module is unloaded from the Linux kernel.
 */
void __exit homa_unload(void)
{
	struct homa *homa = &homa_data;

	pr_notice("Homa module unloading\n");

#ifndef __STRIP__ /* See strip.py */
	homa_hijack_end();
#endif /* See strip.py */
	if (timer_kthread)
		kthread_stop(timer_kthread);
#ifndef __STRIP__ /* See strip.py */
	homa_qdisc_unregister();
	if (homa_offload_end() != 0)
		pr_err("Homa couldn't stop offloads\n");
	unregister_net_sysctl_table(homa_ctl_header);
	homa_metrics_end();
#endif /* See strip.py */
	inet_del_protocol(&homa_protocol, IPPROTO_HOMA);
	inet_unregister_protosw(&homa_protosw);
	inet6_del_protocol(&homav6_protocol, IPPROTO_HOMA);
	inet6_unregister_protosw(&homav6_protosw);
	proto_unregister(&homa_prot);
	proto_unregister(&homav6_prot);
	unregister_pernet_subsys(&homa_net_ops);
	homa_destroy(homa);
#ifndef __UPSTREAM__ /* See strip.py */
	tt_destroy();
#endif /* See strip.py */
}

module_init(homa_load);
module_exit(homa_unload);

/**
 * homa_net_start() - Initialize Homa for a new network namespace.
 * @net:    The net that Homa will be associated with.
 * Return:  0 on success, otherwise a negative errno.
 */
int homa_net_start(struct net *net)
{
	pr_notice("Homa attaching to net namespace\n");
	return homa_net_init(homa_net(net), &homa_data);
}

/**
 * homa_net_exit() - Perform Homa cleanup needed when a network namespace
 * is destroyed.
 * @net:    The net from which Homa should be removed.
 */
void homa_net_exit(struct net *net)
{
	pr_notice("Homa detaching from net namespace\n");
	homa_net_destroy(homa_net(net));
}

/**
 * homa_bind() - Implements the bind system call for Homa sockets: associates
 * a well-known service port with a socket. Unlike other AF_INET6 protocols,
 * there is no need to invoke this system call for sockets that are only
 * used as clients.
 * @sock:     Socket on which the system call was invoked.
 * @addr:     Contains the desired port number.
 * @addr_len: Number of bytes in uaddr.
 * Return:    0 on success, otherwise a negative errno. Sets hsk->error_msg
 *            on errors.
 */
int homa_bind(struct socket *sock, struct SOCKADDR *addr, int addr_len)
{
	union sockaddr_in_union *addr_in = (union sockaddr_in_union *)addr;
	struct homa_sock *hsk = homa_sk(sock->sk);
	int port = 0;

	if (unlikely(addr->sa_family != sock->sk->sk_family)) {
		homa_sock_set_msg(hsk, "address family in bind address didn't match socket");
		return -EAFNOSUPPORT;
	}
	if (addr_in->in6.sin6_family == AF_INET6) {
		if (addr_len < sizeof(struct sockaddr_in6)) {
			homa_sock_set_msg(hsk, "ipv6 address too short");
			return -EINVAL;
		}
		port = ntohs(addr_in->in6.sin6_port);
	} else if (addr_in->in4.sin_family == AF_INET) {
		if (addr_len < sizeof(struct sockaddr_in)) {
			homa_sock_set_msg(hsk, "ipv4 address too short");
			return -EINVAL;
		}
		port = ntohs(addr_in->in4.sin_port);
	}
	return homa_sock_bind(hsk->hnet, hsk, port);
}

/**
 * homa_close() - Invoked when close system call is invoked on a Homa socket.
 * @sk:      Socket being closed
 * @timeout: ??
 */
void homa_close(struct sock *sk, long timeout)
{
	struct homa_sock *hsk = homa_sk(sk);
#ifndef __UPSTREAM__ /* See strip.py */
	int port = hsk->port;
#endif /* See strip.py */

	homa_sock_shutdown(hsk);
	sk_common_release(sk);
	tt_record1("closed socket, port %d", port);
}

/**
 * homa_shutdown() - Implements the shutdown system call for Homa sockets.
 * @sock:    Socket to shut down.
 * @how:     Ignored: for other sockets, can independently shut down
 *           sending and receiving, but for Homa any shutdown will
 *           shut down everything.
 *
 * Return: 0 on success, otherwise a negative errno.
 */
int homa_shutdown(struct socket *sock, int how)
{
	homa_sock_shutdown(homa_sk(sock->sk));
	return 0;
}

#ifndef __STRIP__ /* See strip.py */
/**
 * homa_ioc_abort() - The top-level function for the ioctl that implements
 * the homa_abort user-level API.
 * @sock:     Socket for this request.
 * @arg:      User-space address of a homa_abort_args struct.
 *
 * Return:    0 on success, otherwise a negative errno. Sets hsk->error_msg
 *            on errors.
 */
int homa_ioc_abort(struct socket *sock, unsigned long arg)
{
	struct homa_sock *hsk = homa_sk(sock->sk);
	struct homa_abort_args args;
	struct homa_rpc *rpc;
	int ret = 0;

	if (unlikely(copy_from_user(&args, (void __user *)arg, sizeof(args)))) {
		homa_sock_set_msg(hsk, "invalid address for homa_abort_args");
		return -EFAULT;
	}

	if (args._pad1 || args._pad2[0] || args._pad2[1]) {
		homa_sock_set_msg(hsk, "reserved fields in homa_abort_args must be zero");
		return -EINVAL;
	}
	if (args.id == 0) {
		homa_abort_sock_rpcs(hsk, -args.error);
		return 0;
	}

	rpc = homa_rpc_find_client(hsk, args.id);
	if (!rpc) {
		homa_sock_set_msg(hsk, "RPC identifier did not match any existing RPC");
		return -EINVAL;
	}
	if (args.error == 0)
		homa_rpc_end(rpc);
	else
		homa_rpc_abort(rpc, -args.error);
	homa_rpc_unlock(rpc); /* Locked by homa_rpc_find_client. */
	return ret;
}
#endif /* See strip.py */

/**
 * homa_ioc_info() - The top-level function that implements the
 * HOMAIOCINFO ioctl for Homa sockets.
 * @sock:  Socket for this request
 * @arg:   The address in user space of the argument to ioctl, which
 *          is a homa_info struct.
 *
 * Return:  0 on success, otherwise a negative errno. Sets hsk->error_msg
 *          on errors.
 */
int homa_ioc_info(struct socket *sock, unsigned long arg)
{
	struct homa_sock *hsk = homa_sk(sock->sk);
	struct homa_rpc **rpcs = NULL;
	struct homa_rpc_info rinfo;
	struct homa_info hinfo;
	struct homa_rpc *rpc;
	char __user *dst;
	int result = 0;
	u64 bytes_avl;
	int num_rpcs;
	int i;

	if (unlikely(copy_from_user(&hinfo, (void __user *)arg,
				    sizeof(hinfo)))) {
		homa_sock_set_msg(hsk, "invalid address for homa_info");
		return -EFAULT;
	}

	if (!homa_protect_rpcs(hsk)) {
		homa_sock_set_msg(hsk, "socket has been shut down");
		return -ESHUTDOWN;
	}
	hinfo.bpool_avail_bytes = homa_pool_avail_bytes(hsk->buffer_pool);
	hinfo.port = hsk->port;
	dst = u64_to_user_ptr(hinfo.rpc_info);
	bytes_avl = hinfo.rpc_info_length;
	hinfo.num_rpcs = 0;

	/* This function is tricky because we need to hold an RCU lock
	 * while scanning the RPCs of the socket, but we can't hold the
	 * RCU lock while copying status information out to user space.
	 * Thus, we first collect pointers to all the RPCs in a separate
	 * array (while holding an RCU lock), acquire a reference on each
	 * RPC, then release the RCU lock and copy out to user space.
	 */
	num_rpcs = 0;
	rcu_read_lock();
	list_for_each_entry_rcu(rpc, &hsk->active_rpcs, active_links)
		num_rpcs++;

	if (num_rpcs > 0) {
		/* Allocate an array and populate it with homa_rpc pointers.
		 * Must release the RCU lock temporarily while allocating.
		 */
		rcu_read_unlock();
		rpcs = kmalloc_array(num_rpcs, sizeof(*rpcs),
				     GFP_KERNEL_ACCOUNT);
		if (!rpcs) {
			homa_unprotect_rpcs(hsk);
			return -ENOMEM;
		}
		rcu_read_lock();
		i = 0;
		list_for_each_entry_rcu(rpc, &hsk->active_rpcs, active_links) {
			homa_rpc_lock(rpc);
			if (rpc->state != RPC_DEAD) {
				rpcs[i] = rpc;
				homa_rpc_hold(rpc);
				i++;
			}
			homa_rpc_unlock(rpc);
			if (i == num_rpcs)
				break;
		}
		/* The number of RPCs could have changed between the first
		 * pass and the second pass.
		 */
		num_rpcs = i;
	}
	rcu_read_unlock();
	homa_unprotect_rpcs(hsk);

	/* Now scan the array and copy information out to user space.  Note
	 * that RPCs could have ended since we added them to the array.
	 */
	for (i = 0; i < num_rpcs; i++) {
		rpc = rpcs[i];
		homa_rpc_lock(rpc);
		homa_rpc_put(rpc);
		if (rpc->state == RPC_DEAD) {
			homa_rpc_unlock(rpc);
			continue;
		}
		homa_rpc_get_info(rpc, &rinfo);
		homa_rpc_unlock(rpc);
		if (dst && bytes_avl >= sizeof(rinfo) && result == 0) {
			if (copy_to_user(dst, &rinfo, sizeof(rinfo))) {
				homa_sock_set_msg(hsk, "couldn't copy homa_rpc_info to user space: invalid or read-only address?");
				result = -EFAULT;
			}
			dst += sizeof(rinfo);
			bytes_avl -= sizeof(rinfo);
		}
		hinfo.num_rpcs++;
	}
	kfree(rpcs);

	snprintf(hinfo.error_msg, HOMA_ERROR_MSG_SIZE, "%s",
		 READ_ONCE(hsk->error_msg));

	if (copy_to_user((void __user *)arg, &hinfo, sizeof(hinfo))) {
		homa_sock_set_msg(hsk, "couldn't copy homa_info to user space: read-only address?");
		return -EFAULT;
	}
	return result;
}

/**
 * homa_ioc_release() - Return receive buffers.
 * @sock:   Socket owning the buffer pool.
 * @arg:    Address of user-space homa_recvmsg_args; only num_bpages,
 *          bpage_offsets, and reserved are used. The first num_bpages
 *          entries in bpage_offsets will be released back to Homa; these
 *          must have previously been owned by the application.
 * Return:  zero on success or a negative errno.
 */
int homa_ioc_release(struct socket *sock, unsigned long arg)
{
	struct homa_sock *hsk = homa_sk(sock->sk);
	struct homa_recvmsg_args args;
	int result = 0;

	if (copy_from_user(&args, (void __user *)arg, sizeof(args))) {
		homa_sock_set_msg(hsk, "invalid address for HOMAIOCRELEASE arguments");
		return -EFAULT;
	}
	if (args.reserved || args.num_bpages > HOMA_MAX_BPAGES) {
		homa_sock_set_msg(hsk, "invalid HOMAIOCRELEASE arguments");
		return -EINVAL;
	}
	if (!homa_pool_exists(hsk->buffer_pool)) {
		homa_sock_set_msg(hsk, "SO_HOMA_RECVBUF socket option has not been set");
		return -EINVAL;
	}
	result = homa_pool_free_bufs(hsk->buffer_pool, args.num_bpages,
				     args.bpage_offsets);
	if (result)
		homa_sock_set_msg(hsk, "error while releasing buffer pages");
	return result;
}

/**
 * homa_ioctl() - Implements the ioctl system call for Homa sockets.
 * @sock:  Socket on which the system call was invoked.
 * @cmd:   Identifier for a particular ioctl operation.
 * @arg:   Operation-specific argument; typically the address of a block
 *         of data in user address space.
 *
 * Return: 0 on success, otherwise a negative errno. Sets hsk->error_msg
 *         on errors.
 */
int homa_ioctl(struct socket *sock, unsigned int cmd, unsigned long arg)
{
#ifndef __STRIP__ /* See strip.py */
	if (cmd == HOMAIOCABORT) {
		u64 start = homa_clock();
		int result;

		result = homa_ioc_abort(sock, arg);
		INC_METRIC(abort_calls, 1);
		INC_METRIC(abort_cycles, homa_clock() - start);
		return result;
	}
	if (cmd == HOMAIOCFREEZE) {
		tt_record1("Freezing timetrace because of HOMAIOCFREEZE ioctl, pid %d",
			   current->pid);
		tt_freeze();
		return 0;
	}
#endif /* See strip.py */
	if (cmd == HOMAIOCRELEASE)
		return homa_ioc_release(sock, arg);
	if (cmd == HOMAIOCINFO)
		return homa_ioc_info(sock, arg);
	homa_sock_set_msg(homa_sk(sock->sk), "ioctl opcode isn't supported by Homa");
	return -EINVAL;
}

/**
 * homa_socket() - Implements the socket(2) system call for sockets.
 * @sk:    Socket on which the system call was invoked. The non-Homa
 *         parts have already been initialized.
 *
 * Return: always 0 (success).
 */
int homa_socket(struct sock *sk)
{
	return homa_sock_init(homa_sk(sk));
}

/**
 * homa_setsockopt() - Implements the setsockopt system call for Homa sockets.
 * @sk:      Socket on which the system call was invoked.
 * @level:   Level at which the operation should be handled; will always
 *           be IPPROTO_HOMA.
 * @optname: Identifies a particular setsockopt operation.
 * @optval:  Address in user space of information about the option.
 * @optlen:  Number of bytes of data at @optval.
 * Return:   0 on success, otherwise a negative errno. Sets hsk->error_msg
 *           on errors.
 */
int homa_setsockopt(struct sock *sk, int level, int optname,
		    sockptr_t optval, unsigned int optlen)
{
	struct homa_sock *hsk = homa_sk(sk);
	int ret;

	if (level != IPPROTO_HOMA) {
		homa_sock_set_msg(hsk, "homa_setsockopt invoked with level not IPPROTO_HOMA");
		return -ENOPROTOOPT;
	}

	if (optname == SO_HOMA_RCVBUF) {
		struct homa_rcvbuf_args args;
		char probe;
#ifndef __STRIP__ /* See strip.py */
		u64 start = homa_clock();
#endif /* See strip.py */

		if (optlen != sizeof(struct homa_rcvbuf_args)) {
			homa_sock_set_msg(hsk, "invalid optlen argument: must be sizeof(struct homa_rcvbuf_args)");
			return -EINVAL;
		}

		if (copy_from_sockptr(&args, optval, optlen)) {
			homa_sock_set_msg(hsk, "invalid address for homa_rcvbuf_args");
			return -EFAULT;
		}

		/* Do a trivial test to make sure we can at least write the
		 * first page of the region. Write back the byte that is
		 * already there, so the region is unchanged if we fail below.
		 */
		if (copy_from_user(&probe, u64_to_user_ptr(args.start),
				   sizeof(probe)) ||
		    copy_to_user(u64_to_user_ptr(args.start), &probe,
				 sizeof(probe))) {
			homa_sock_set_msg(hsk, "receive buffer region is not writable");
			return -EFAULT;
		}

		ret = homa_pool_set_region(hsk->buffer_pool,
					   u64_to_user_ptr(args.start),
					   args.length);
		INC_METRIC(so_set_buf_calls, 1);
		INC_METRIC(so_set_buf_cycles, homa_clock() - start);
	} else if (optname == SO_HOMA_SERVER) {
		int arg;

		if (optlen != sizeof(arg)) {
			homa_sock_set_msg(hsk, "invalid optlen argument: must be sizeof(int)");
			return -EINVAL;
		}

		if (copy_from_sockptr(&arg, optval, optlen)) {
			homa_sock_set_msg(hsk, "invalid address for SO_HOMA_SERVER value");
			return -EFAULT;
		}

		if (arg)
			hsk->is_server = true;
		else
			hsk->is_server = false;
		ret = 0;
	} else {
		homa_sock_set_msg(hsk, "setsockopt option not supported by Homa");
		ret = -ENOPROTOOPT;
	}
	return ret;
}

/**
 * homa_getsockopt() - Implements the getsockopt system call for Homa sockets.
 * @sk:      Socket on which the system call was invoked.
 * @level:   Selects level in the network stack to handle the request;
 *           must be IPPROTO_HOMA.
 * @optname: Identifies a particular setsockopt operation.
 * @optval:  Address in user space where the option's value should be stored.
 * @optlen:  Number of bytes available at optval; will be overwritten with
 *           actual number of bytes stored.
 * Return:   0 on success, otherwise a negative errno. Sets hsk->error_msg
 *           on errors.
 */
int homa_getsockopt(struct sock *sk, int level, int optname,
		    char __user *optval, int __user *optlen)
{
	struct homa_sock *hsk = homa_sk(sk);
	struct homa_rcvbuf_args rcvbuf_args;
	int is_server;
	void *result;
	int len;

	if (copy_from_sockptr(&len, USER_SOCKPTR(optlen), sizeof(int))) {
		homa_sock_set_msg(hsk, "invalid address for optlen argument to getsockopt");
		return -EFAULT;
	}

	if (level != IPPROTO_HOMA) {
		homa_sock_set_msg(hsk, "homa_getsockopt invoked with level not IPPROTO_HOMA");
		return -ENOPROTOOPT;
	}
	if (optname == SO_HOMA_RCVBUF) {
		if (len < sizeof(rcvbuf_args)) {
			homa_sock_set_msg(hsk, "invalid optlen argument: must be sizeof(struct homa_rcvbuf_args)");
			return -EINVAL;
		}

		homa_sock_lock(hsk);
		homa_pool_get_rcvbuf(hsk->buffer_pool, &rcvbuf_args);
		homa_sock_unlock(hsk);
		len = sizeof(rcvbuf_args);
		result = &rcvbuf_args;
	} else if (optname == SO_HOMA_SERVER) {
		if (len < sizeof(is_server)) {
			homa_sock_set_msg(hsk, "invalid optlen argument: must be sizeof(int)");
			return -EINVAL;
		}

		is_server = hsk->is_server;
		len = sizeof(is_server);
		result = &is_server;
	} else {
		homa_sock_set_msg(hsk, "getsockopt option not supported by Homa");
		return -ENOPROTOOPT;
	}

	if (copy_to_sockptr(USER_SOCKPTR(optlen), &len, sizeof(int))) {
		homa_sock_set_msg(hsk, "couldn't update optlen argument to getsockopt: read-only?");
		return -EFAULT;
	}

	if (copy_to_sockptr(USER_SOCKPTR(optval), result, len)) {
		homa_sock_set_msg(hsk, "couldn't update optval argument to getsockopt: read-only?");
		return -EFAULT;
	}

	return 0;
}

/**
 * homa_sendmsg() - Send a request or response message on a Homa socket.
 * @sk:     Socket on which the system call was invoked.
 * @msg:    Structure describing the message to send; the msg_control
 *          field points to additional information.
 * @length: Number of bytes of the message.
 * Return:  0 on success, otherwise a negative errno. Sets hsk->error_msg
 *          on errors.
 */
int homa_sendmsg(struct sock *sk, struct msghdr *msg, size_t length)
{
	struct homa_sock *hsk = homa_sk(sk);
	struct homa_sendmsg_args args;
	union sockaddr_in_union *addr;
	struct homa_rpc *rpc = NULL;
	int result = 0;

	IF_NO_STRIP(u64 start = homa_clock());
	IF_NO_STRIP(u64 finish);

#ifndef __STRIP__ /* See strip.py */
	per_cpu(homa_offload_core, raw_smp_processor_id()).last_app_active =
			start;
#endif /* See strip.py */

	addr = (union sockaddr_in_union *)msg->msg_name;
	if (!addr) {
		homa_sock_set_msg(hsk, "no msg_name passed to sendmsg");
		result = -EINVAL;
		goto error;
	}

	if (unlikely(!msg->msg_control_is_user)) {
		tt_record("homa_sendmsg error: !msg->msg_control_is_user");
		homa_sock_set_msg(hsk, "msg_controllen must be 0 for sendmsg");
		result = -EINVAL;
		goto error;
	}
	if (unlikely(copy_from_user(&args, msg->msg_control_user,
				    sizeof(args)))) {
		homa_sock_set_msg(hsk, "invalid address for msg_control argument to sendmsg");
		result = -EFAULT;
		goto error;
	}
	if (args.flags & ~HOMA_SENDMSG_VALID_FLAGS ||
	    args.reserved != 0) {
		homa_sock_set_msg(hsk, "reserved fields in homa_sendmsg_args must be zero");
		result = -EINVAL;
		goto error;
	}

	if (!homa_sock_wmem_avl(hsk)) {
		result = homa_sock_wait_wmem(hsk,
					     msg->msg_flags & MSG_DONTWAIT);
		if (result != 0)
			goto error;
	}

	if (addr->sa.sa_family != sk->sk_family) {
		homa_sock_set_msg(hsk, "address family in sendmsg address must match the socket");
		result = -EAFNOSUPPORT;
		goto error;
	}
	if (msg->msg_namelen < sizeof(struct sockaddr_in) ||
	    (msg->msg_namelen < sizeof(struct sockaddr_in6) &&
	     addr->in6.sin6_family == AF_INET6)) {
		homa_sock_set_msg(hsk, "msg_namelen too short");
		result = -EINVAL;
		goto error;
	}

	if (unlikely(msg->msg_iter.count == 0)) {
		homa_sock_set_msg(hsk, "message has length zero");
		result = -EINVAL;
		goto error;
	}
	if (unlikely(msg->msg_iter.count > HOMA_MAX_MESSAGE_LENGTH)) {
		homa_sock_set_msg(hsk, "message length exceeded HOMA_MAX_MESSAGE_LENGTH");
		result = -EINVAL;
		goto error;
	}

	if (!args.id) {
		/* This is a request message. */
		rpc = homa_rpc_alloc_client(hsk, addr);
		if (IS_ERR(rpc)) {
			result = PTR_ERR(rpc);
			rpc = NULL;
			goto error;
		}
		homa_rpc_hold(rpc);
		if (args.flags & HOMA_SENDMSG_PRIVATE)
			set_bit(RPC_PRIVATE, &rpc->flags);
		INC_METRIC(send_calls, 1);
		tt_record4("homa_sendmsg request, target 0x%x:%d, id %u, length %d",
			   (addr->in6.sin6_family == AF_INET)
			   ? ntohl(addr->in4.sin_addr.s_addr)
			   : tt_addr(addr->in6.sin6_addr),
			   ntohs(addr->in6.sin6_port), rpc->id, length);
		rpc->completion_cookie = args.completion_cookie;
		result = homa_message_out_init(rpc, msg->msg_iter.count);
		if (result)
			goto error;
		result = homa_tx_copy_from_user(rpc, &msg->msg_iter, true);
		if (result)
			goto error;
		args.id = rpc->id;
		homa_rpc_unlock(rpc); /* Locked by homa_rpc_alloc_client. */

		if (unlikely(copy_to_user(msg->msg_control_user,
					  &args, sizeof(args)))) {
			homa_rpc_lock(rpc);
			homa_sock_set_msg(hsk, "couldn't update homa_sendmsg_args argument to sendmsg: read-only?");
			result = -EFAULT;
			goto error;
		}
		homa_rpc_put(rpc);
#ifndef __STRIP__ /* See strip.py */
		finish = homa_clock();
#endif /* See strip.py */
		INC_METRIC(send_cycles, finish - start);
		INC_METRIC(client_requests_started, 1);
		INC_METRIC(client_request_bytes_started, length);
	} else {
		/* This is a response message. */
		struct in6_addr canonical_dest;

		INC_METRIC(reply_calls, 1);
		tt_record4("homa_sendmsg response, id %llu, port %d, pid %d, length %d",
			   args.id, hsk->port, current->pid, length);
		if (args.completion_cookie != 0) {
			homa_sock_set_msg(hsk, "completion_cookie must be zero when sending responses");
			result = -EINVAL;
			goto error;
		}
		canonical_dest = canonical_ipv6_addr(addr);

		rpc = homa_rpc_find_server(hsk, &canonical_dest, args.id);
		if (!rpc) {
			/* Return without an error if the RPC doesn't exist;
			 * this could be totally valid (e.g. client is
			 * no longer interested in it).
			 */
			return 0;
		}
		homa_rpc_hold(rpc);
		if (rpc->error) {
			homa_sock_set_msg(hsk, "RPC has failed, so can't send response");
			result = rpc->error;
			goto error;
		}
		if (rpc->state != RPC_IN_SERVICE) {
			homa_sock_set_msg(hsk, "RPC is not in a state where a response can be sent");
			result = -EINVAL;
			goto error_dont_end_rpc;
		}
		rpc->state = RPC_OUTGOING;

		result = homa_message_out_init(rpc, msg->msg_iter.count);
		if (result)
			goto error;
		result = homa_tx_copy_from_user(rpc, &msg->msg_iter, true);
		if (result && rpc->state != RPC_DEAD) {
			homa_sock_set_msg(hsk, "error copying response message data from user space");
			goto error;
		}
		homa_rpc_put(rpc);
		homa_rpc_unlock(rpc); /* Locked by homa_rpc_find_server. */
#ifndef __STRIP__ /* See strip.py */
		finish = homa_clock();
#endif /* See strip.py */
		INC_METRIC(reply_cycles, finish - start);
		INC_METRIC(server_responses_started, 1);
		INC_METRIC(server_response_bytes_started, length);
	}
	tt_record1("homa_sendmsg finished, id %d", args.id);
	return 0;

error:
	if (rpc)
		homa_rpc_end(rpc);

error_dont_end_rpc:
	if (rpc) {
		homa_rpc_put(rpc);

		/* Locked by homa_rpc_find_server or homa_rpc_alloc_client. */
		homa_rpc_unlock(rpc);
	}
	tt_record2("homa_sendmsg returning error %d for id %d",
		   result, args.id);
	return result;
}

/**
 * homa_recvmsg() - Receive a message from a Homa socket.
 * @sk:          Socket on which the system call was invoked.
 * @msg:         Controlling information for the receive.
 * @len:         Total bytes of space available in msg->msg_iov; not used.
 * @flags:       Flags from system call; only MSG_DONTWAIT is used.
 * @addr_len:    Store the length of the sender address here
 * Return:       The length of the message on success, otherwise a negative
 *               errno. Sets hsk->error_msg on errors.
 */
int homa_recvmsg(struct sock *sk, struct msghdr *msg, size_t len, int flags,
		 int *addr_len)
{
	struct homa_sock *hsk = homa_sk(sk);
	struct homa_recvmsg_args control;
	struct homa_rpc *rpc = NULL;
	int nonblocking;
	int result;

	IF_NO_STRIP(u64 start = homa_clock());
	IF_NO_STRIP(u64 finish);

	INC_METRIC(recv_calls, 1);
	tt_record2("homa_recvmsg starting, port %d, pid %d",
		   hsk->port, current->pid);
#ifndef __STRIP__ /* See strip.py */
	per_cpu(homa_offload_core, raw_smp_processor_id()).last_app_active = start;
#endif /* See strip.py */
	if (unlikely(!msg->msg_control)) {
		/* This test isn't strictly necessary, but it provides a
		 * hook for testing kernel call times.
		 */
		homa_sock_set_msg(hsk, "no msg_control passed to recvmsg");
		return -EINVAL;
	}
	if (msg->msg_controllen != sizeof(control)) {
		homa_sock_set_msg(hsk, "invalid msg_controllen in recvmsg");
		return -EINVAL;
	}
	if (unlikely(copy_from_user(&control, msg->msg_control_user,
				    sizeof(control)))) {
		homa_sock_set_msg(hsk, "invalid address for msg_control argument to recvmsg");
		return -EFAULT;
	}
	control.completion_cookie = 0;

	if (control.num_bpages > HOMA_MAX_BPAGES) {
		homa_sock_set_msg(hsk, "num_pages exceeds HOMA_MAX_BPAGES");
		result = -EINVAL;
		goto done;
	}
	if (control.reserved != 0) {
		homa_sock_set_msg(hsk, "reserved fields in homa_recvmsg_args must be zero");
		result = -EINVAL;
		goto done;
	}
	if (!homa_pool_exists(hsk->buffer_pool)) {
		homa_sock_set_msg(hsk, "SO_HOMA_RECVBUF socket option has not been set");
		result = -EINVAL;
		goto done;
	}
	result = homa_pool_free_bufs(hsk->buffer_pool, control.num_bpages,
				     control.bpage_offsets);
	control.num_bpages = 0;
	if (result != 0) {
		homa_sock_set_msg(hsk, "error while releasing buffer pages");
		goto done;
	}

	nonblocking = flags & MSG_DONTWAIT;
	if (control.id != 0) {
		rpc = homa_rpc_find_client(hsk, control.id); /* Locks RPC. */
		if (!rpc) {
			homa_sock_set_msg(hsk, "invalid RPC id passed to recvmsg");
			result = -EINVAL;
			goto done;
		}
		homa_rpc_hold(rpc);
		result = homa_wait_private(rpc, nonblocking);
		if (result != 0) {
			homa_sock_set_msg(hsk, "error while waiting for private RPC to complete");
			control.id = 0;
			goto done;
		}
	} else {
		rpc = homa_wait_shared(hsk, nonblocking);
		if (IS_ERR(rpc)) {
			/* If we get here, it means there was an error that
			 * prevented us from finding an RPC to return. Errors
			 * in the RPC itself are handled below.
			 */
			homa_sock_set_msg(hsk, "error while waiting for shared RPC to complete");
			result = PTR_ERR(rpc);
			rpc = NULL;
			goto done;
		}
	}
	if (rpc->error) {
		homa_sock_set_msg(hsk, "RPC failed");
		result = rpc->error;
	} else {
		result = rpc->msgin.length;
	}

#ifndef __STRIP__ /* See strip.py */
	/* Generate time traces on both ends for long elapsed times (used
	 * for performance debugging).
	 */
	if (rpc->hsk->homa->freeze_type == SLOW_RPC) {
		u64 elapsed = (homa_clock() - rpc->start_time) >> 10;

		if (elapsed <= hsk->homa->temp[1] &&
		    elapsed >= hsk->homa->temp[0] &&
		    homa_is_client(rpc->id) &&
		    rpc->msgin.length >= hsk->homa->temp[2] &&
		    rpc->msgin.length < hsk->homa->temp[3]) {
			tt_record4("Long RTT: kcycles %d, id %d, peer 0x%x, length %d",
				   elapsed, rpc->id,
				   tt_addr(rpc->route->peer->addr),
				   rpc->msgin.length);
			homa_freeze(rpc, SLOW_RPC,
				    "Freezing because of long elapsed time for RPC id %d, peer 0x%x");
		}
	}
#endif /* See strip.py */

	/* Collect result information. */
	control.id = rpc->id;
	control.completion_cookie = rpc->completion_cookie;
	if (likely(result > 0)) {
		control.num_bpages = rpc->msgin.num_bpages;
		memcpy(control.bpage_offsets, rpc->msgin.bpage_offsets,
		       sizeof(rpc->msgin.bpage_offsets));
	}
	/* Multishot recvmsg leaves msg_name NULL when namelen is 0. */
	if (msg->msg_name) {
		if (sk->sk_family == AF_INET6) {
			struct sockaddr_in6 *in6 = msg->msg_name;

			memset(in6, 0, sizeof(*in6));
			in6->sin6_family = AF_INET6;
			in6->sin6_port = htons(rpc->dport);
			in6->sin6_addr = rpc->route->peer->addr;
			*addr_len = sizeof(*in6);
		} else {
			struct sockaddr_in *in4 = msg->msg_name;

			memset(in4, 0, sizeof(*in4));
			in4->sin_family = AF_INET;
			in4->sin_port = htons(rpc->dport);
			in4->sin_addr.s_addr =
				ipv6_to_ipv4(rpc->route->peer->addr);
			*addr_len = sizeof(*in4);
		}
	}

	if (result < 0) {
		homa_rpc_end(rpc);
	} else {
		/* This indicates that the application now owns the buffers, so
		 * they won't be freed in homa_rpc_end.
		 */
		rpc->msgin.num_bpages = 0;
		if (homa_is_client(rpc->id)) {
			homa_route_add_ack(rpc);
			homa_rpc_end(rpc);
		} else {
			rpc->state = RPC_IN_SERVICE;
		}
	}

done:
	/* Note: must release the RPC lock before calling homa_rpc_reap
	 * or copying results to user space.
	 */
	if (rpc) {
		homa_rpc_put(rpc);

		/* Locked by homa_rpc_find_client or homa_wait_shared. */
		homa_rpc_unlock(rpc);
	}

	while (test_bit(HOMA_SOCK_NOSPACE, &hsk->flags)) {
		/* There are tasks waiting for tx memory, so reap
		 * immediately.
		 */
		if (!homa_rpc_reap(hsk))
			break;
	}

	if (unlikely(copy_to_user(msg->msg_control_user,
				  &control, sizeof(control)))) {
		homa_sock_set_msg(hsk, "couldn't update homa_recvmsg_args argument to recvmsg: read-only?");
		result = -EFAULT;
	}

#ifndef __STRIP__ /* See strip.py */
	finish = homa_clock();
#endif /* See strip.py */
	INC_METRIC(recv_cycles, finish - start);
	tt_record2("homa_recvmsg returning status %d, id %d", result,
		   control.id);
	return result;
}

/**
 * homa_hash() - Not needed for Homa.
 * @sk:    Socket for the operation
 * Return: ??
 */
int homa_hash(struct sock *sk)
{
	return 0;
}

/**
 * homa_unhash() - Not needed for Homa.
 * @sk:    Socket for the operation
 */
void homa_unhash(struct sock *sk)
{
}

/**
 * homa_softirq() - This function is invoked at SoftIRQ level to handle
 * incoming packets.
 * @skb:   The incoming packet.
 * Return: Always 0
 */
int homa_softirq(struct sk_buff *skb)
{
	struct sk_buff *packets, *other_pkts, *next;
	struct sk_buff **prev_link, **other_link;
	enum skb_drop_reason reason;
	struct homa_common_hdr *h;
	int header_offset;

	IF_NO_STRIP(struct homa *homa = homa_net(dev_net(skb->dev))->homa);
	IF_NO_STRIP(u64 start);

#ifndef __STRIP__ /* See strip.py */
	start = homa_clock();
	per_cpu(homa_offload_core, raw_smp_processor_id()).last_active = start;
#endif /* See strip.py */
	INC_METRIC(softirq_calls, 1);

	/* skb may actually contain many distinct packets, linked through
	 * skb_shinfo(skb)->frag_list by the Homa GRO mechanism. Make a
	 * pass through the list to process all of the short packets,
	 * leaving the longer packets in the list. Also, perform various
	 * prep/cleanup/error checking functions.
	 */
	tt_record("homa_softirq starting");
	skb->next = skb_shinfo(skb)->frag_list;
	skb_shinfo(skb)->frag_list = NULL;
	packets = skb;
	prev_link = &packets;
	for (skb = packets; skb; skb = next) {
		next = skb->next;

		/* It's possible that the IP header hasn't been removed yet
		 * (this happens for GRO packets on the frag_list, since they
		 * aren't handled explicitly by IP). If that's the case,
		 * strip the IP header here.
		 */
		header_offset = skb_transport_header(skb) - skb->data;
		if (header_offset)
			__skb_pull(skb, header_offset);

		if (!homa_make_header_avl(skb)) {
#ifndef __STRIP__ /* See strip.py */

			if (homa->verbose) {
				struct in6_addr saddr;

				saddr = skb_canonical_ipv6_saddr(skb);
				h = (struct homa_common_hdr *)
				    skb_transport_header(skb);
				pr_warn("Homa %s packet from %s too short or bogus type: %d bytes\n",
					homa_symbol_for_type(h->type),
					homa_print_ipv6_addr(&saddr),
					skb->len);
			}
#endif /* See strip.py */
			reason = SKB_DROP_REASON_PKT_TOO_SMALL;
			goto discard;
		}
		h = (struct homa_common_hdr *)skb_transport_header(skb);

#ifndef __UPSTREAM__ /* See strip.py */
		/* Check for FREEZE here, rather than in homa_incoming.c, so
		 * it will work even if the RPC and/or socket are unknown.
		 */
		if (unlikely(h->type == FREEZE)) {
			if (!atomic_read(&tt_frozen)) {
				homa_rpc_log_active_tt(homa_net(
						dev_net(skb->dev))->homa, 0);
				tt_record4("Freezing because of request on port %d from 0x%x:%d, id %d",
					   ntohs(h->dport),
					   tt_addr(skb_canonical_ipv6_saddr(skb)),
					   ntohs(h->sport),
					   homa_local_id(h->sender_id));
				tt_freeze();
			}
			reason = SKB_CONSUMED;
			goto discard;
		}
#endif /* See strip.py */

		/* Process the packet now if it is a control packet or
		 * if it contains an entire short message.
		 */
		if (h->type != DATA || ntohl(((struct homa_data_hdr *)h)
				->msg_length) < 1400) {
			UNIT_LOG("; ", "homa_softirq shortcut type 0x%x",
				 h->type);
			*prev_link = skb->next;
			skb->next = NULL;
			homa_dispatch_pkts(skb);
		} else {
			prev_link = &skb->next;
		}
		continue;

discard:
		*prev_link = skb->next;
		kfree_skb_reason(skb, reason);
	}

	/* Now process the longer packets. Each iteration of this loop
	 * collects all of the packets for a particular RPC and dispatches
	 * them (batching the packets for an RPC allows more efficient
	 * generation of grants).
	 */
	while (packets) {
		struct in6_addr saddr, saddr2;
		struct homa_common_hdr *h2;
		struct sk_buff *skb2;

		skb = packets;
		prev_link = &skb->next;
		saddr = skb_canonical_ipv6_saddr(skb);
		other_pkts = NULL;
		other_link = &other_pkts;
		h = (struct homa_common_hdr *)skb->data;
		for (skb2 = skb->next; skb2; skb2 = next) {
			next = skb2->next;
			h2 = (struct homa_common_hdr *)skb2->data;
			if (h2->sender_id == h->sender_id) {
				saddr2 = skb_canonical_ipv6_saddr(skb2);
				if (ipv6_addr_equal(&saddr, &saddr2)) {
					*prev_link = skb2;
					prev_link = &skb2->next;
					continue;
				}
			}
			*other_link = skb2;
			other_link = &skb2->next;
		}
		*prev_link = NULL;
		*other_link = NULL;
#ifdef __UNIT_TEST__
		UNIT_LOG("; ", "homa_softirq id %lld, offsets",
			 homa_local_id(h->sender_id));
		for (skb2 = packets; skb2; skb2 = skb2->next) {
			struct homa_data_hdr *h3 = (struct homa_data_hdr *)
					skb2->data;
			UNIT_LOG("", " %d", ntohl(h3->seg.offset));
		}
#endif /* __UNIT_TEST__ */
		homa_dispatch_pkts(packets);
		packets = other_pkts;
	}

	INC_METRIC(softirq_cycles, homa_clock() - start);
	return 0;
}

/**
 * homa_err_handler_v4() - Invoked by IP to handle an incoming error
 * packet, such as ICMP UNREACHABLE.
 * @skb:    The incoming packet; skb->data points to the byte just after
 *          the ICMP header (the first byte of the embedded packet IP header).
 * @skb:   The incoming packet.
 * @info:  Information about the error that occurred?
 *
 * Return: zero, or a negative errno if the error couldn't be handled here.
 */
int homa_err_handler_v4(struct sk_buff *skb, u32 info)
{
	struct homa *homa = homa_net(dev_net(skb->dev))->homa;
	const struct icmphdr *icmp = icmp_hdr(skb);
	struct in6_addr daddr;
	int type = icmp->type;
	int code = icmp->code;
	struct iphdr *iph;
	int error = 0;
	int port = 0;

	iph = (struct iphdr *)(skb->data);
	ipv6_addr_set_v4mapped(iph->daddr, &daddr);
	if (type == ICMP_DEST_UNREACH && code == ICMP_PORT_UNREACH) {
		struct homa_common_hdr *h = (struct homa_common_hdr *)(skb->data
				+ iph->ihl * 4);

		port = ntohs(h->dport);
		error = -ENOTCONN;
	} else if (type == ICMP_DEST_UNREACH) {
		if (code == ICMP_PROT_UNREACH)
			error = -EPROTONOSUPPORT;
		else
			error = -EHOSTUNREACH;
	} else {
		pr_notice("%s invoked with info %x, ICMP type %d, ICMP code %d\n",
			  __func__, info, type, code);
	}
	if (error != 0)
		homa_abort_rpcs(homa, &daddr, port, error);
	return 0;
}

/**
 * homa_err_handler_v6() - Invoked by IP to handle an incoming error
 * packet, such as ICMP UNREACHABLE.
 * @skb:    The incoming packet; skb->data points to the byte just after
 *          the ICMP header (the first byte of the embedded packet IP header).
 * @opt:    Not used.
 * @type:   Type of ICMP packet.
 * @code:   Additional information about the error.
 * @offset: Total length of IPv6 header, including any extension headers.
 * @info:   Information about the error that occurred?
 *
 * Return: zero, or a negative errno if the error couldn't be handled here.
 */
int homa_err_handler_v6(struct sk_buff *skb, struct inet6_skb_parm *opt,
			u8 type,  u8 code,  int offset,  __be32 info)
{
	const struct ipv6hdr *iph = (const struct ipv6hdr *)skb->data;
	struct homa *homa = homa_net(dev_net(skb->dev))->homa;
	int error = 0;
	int port = 0;

	if (type == ICMPV6_DEST_UNREACH && code == ICMPV6_PORT_UNREACH) {
		const struct homa_common_hdr *h;

		h = (struct homa_common_hdr *)(skb->data + offset);
		port = ntohs(h->dport);
		error = -ENOTCONN;
	} else if (type == ICMPV6_DEST_UNREACH && code == ICMPV6_ADDR_UNREACH) {
		error = -EHOSTUNREACH;
	} else if (type == ICMPV6_PARAMPROB && code == ICMPV6_UNK_NEXTHDR) {
		error = -EPROTONOSUPPORT;
	}
	if (error != 0)
		homa_abort_rpcs(homa, &iph->daddr, port, error);
	return 0;
}

/**
 * homa_poll() - Invoked by Linux as part of implementing select, poll,
 * epoll, etc.
 * @file:  Open file that is participating in a poll, select, etc.
 * @sock:  A Homa socket, associated with @file.
 * @wait:  This table will be registered with the socket, so that it
 *         is notified when the socket's ready state changes.
 *
 * Return: A mask of bits such as EPOLLIN, which indicate the current
 *         state of the socket.
 */
__poll_t homa_poll(struct file *file, struct socket *sock,
		   struct poll_table_struct *wait)
{
	struct homa_sock *hsk = homa_sk(sock->sk);
	__poll_t mask;

	mask = 0;
	sock_poll_wait(file, sock, wait);
	tt_record2("homa_poll found sk_wmem_alloc %d, sk_sndbuf %d",
		   refcount_read(&hsk->sock.sk_wmem_alloc),
		   hsk->sock.sk_sndbuf);
	if (homa_sock_wmem_avl(hsk)) {
		mask |= EPOLLOUT | EPOLLWRNORM;
	} else {
		set_bit(HOMA_SOCK_NOSPACE, &hsk->flags);
		sk_set_bit(SOCKWQ_ASYNC_NOSPACE, &hsk->sock);
	}

	/* These flags mimic what datagram_poll does when sk_shutdown is
	 * SHUTDOWN_MASK.
	 */
	if (hsk->shutdown)
		mask |= EPOLLIN | EPOLLRDNORM | EPOLLRDHUP | EPOLLHUP;

	if (!list_empty(&hsk->ready_rpcs))
		mask |= EPOLLIN | EPOLLRDNORM;
	tt_record1("homa_poll returning mask 0x%x", (__force int)mask);
	return mask;
}

#ifndef __STRIP__ /* See strip.py */
/**
 * homa_dointvec_priority_map() - Handles writes to the priority_map sysctl.
 * Its entries specify the 3 high-order bits of
 * the DSCP field, so they must be in the range 0-7. The new values are
 * parsed into a private copy and checked before any of them is stored, so
 * other cores never see an invalid entry.
 * @homa:     Overall information about the Homa transport.
 * @table:    sysctl table entry for priority_map (its @data field is
 *            ignored).
 * @buffer:   Address in kernel space of the input data.
 * @lenp:     Number of bytes in @buffer; updated by proc_dointvec.
 * @ppos:     File pointer; updated by proc_dointvec.
 *
 * Return: 0 for success, nonzero for error (-EINVAL if a value is out of
 *         range; priority_map is then unchanged).
 */
static int homa_dointvec_priority_map(struct homa *homa,
				      const struct ctl_table *table,
				      void *buffer, size_t *lenp, loff_t *ppos)
{
	int map[HOMA_MAX_PRIORITIES];
	struct ctl_table table_copy;
	int result, i;

	memcpy(map, homa->priority_map, sizeof(map));
	table_copy = *table;
	table_copy.data = map;
	result = proc_dointvec(&table_copy, 1, buffer, lenp, ppos);
	if (result != 0)
		return result;
	for (i = 0; i < HOMA_MAX_PRIORITIES; i++) {
		if (map[i] < 0 || map[i] >= HOMA_MAX_PRIORITIES)
			return -EINVAL;
	}
	for (i = 0; i < HOMA_MAX_PRIORITIES; i++)
		WRITE_ONCE(homa->priority_map[i], map[i]);
	return 0;
}

/**
 * homa_dointvec() - This function is a wrapper around proc_dointvec. It is
 * invoked to read and write sysctl values and also update other values
 * that depend on the modified value.
 * @table:    sysctl table describing value to be read or written.
 * @write:    Nonzero means value is being written, 0 means read.
 * @buffer:   Address in kernel space of the input/output data.
 * @lenp:     Points to available space in buffer; must be modified to hold
 *            number of bytes actually read or written.
 * @ppos:     File pointer; must be incremented by number of bytes read
 *            or written.
 *
 * Return: 0 for success, nonzero for error.
 */
int homa_dointvec(const struct ctl_table *table, int write,
		  void *buffer, size_t *lenp, loff_t *ppos)
{
	struct homa *homa = homa_net(current->nsproxy->net_ns)->homa;
	struct ctl_table table_copy;
	int result;

	/* Generate a new ctl_table that refers to a field in the
	 * net-specific struct homa.
	 */
	table_copy = *table;
	table_copy.data = ((char *)homa) + (uintptr_t)table_copy.data;

	if (write && table_copy.data == (void *)homa->priority_map)
		return homa_dointvec_priority_map(homa, &table_copy, buffer,
						  lenp, ppos);

	result = proc_dointvec(&table_copy, write, buffer, lenp, ppos);
	if (write) {
		/* Clamp values to appropriate ranges to avoid errors. */
		if (homa->accept_bits < 0)
			homa->accept_bits = 0;
		if (homa->bpage_lease_usecs < 0)
			homa->bpage_lease_usecs = 0;
		/* busy_usecs:          no constraints */
		/* cutoff_version:      no constraints */
		if (homa->dead_frags_limit < 0)
			homa->dead_frags_limit = 0;
		if (homa->drop_bits < 0)
			homa->drop_bits = 0;
		/* gro_busy_usecs:      no constraints */
		/* gro_policy:          no constraints */
		/* gso_force_software:  no constraints */
		/* hijack_tcp:          no constraints */
		if (homa->link_mbps < 1)
			homa->link_mbps = 1;
		if (homa->max_dead_frags < 0)
			homa->max_dead_frags = 0;
		if (homa->max_gro_skbs < 1)
			homa->max_gro_skbs = 1;
		/* max_gso_size:        no constraints */
		if (homa->max_sched_prio < 0)
			homa->max_sched_prio = 0;
		/* next_id:             no constraints */
		if (homa->num_priorities < 1)
			homa->num_priorities = 1;
		if (homa->num_priorities > HOMA_MAX_PRIORITIES)
			homa->num_priorities = HOMA_MAX_PRIORITIES;
		if (homa->poll_usecs < 0)
			homa->poll_usecs = 0;
		/* priority_map:        see homa_dointvec_priority_map */
		/* request_ack_ticks:   no constraints */
		if (homa->resend_interval < 1)
			homa->resend_interval = 1;
		/* timeout_ticks:       no constraints */
		if (homa->tx_page_frees_per_sec < 1)
			homa->tx_page_frees_per_sec = 1;
		if (homa->tx_page_pool_min_kb < 0)
			homa->tx_page_pool_min_kb = 0;
		if (homa->unsched_bytes < 0)
			homa->unsched_bytes = 0;
		/* unsched_cutoffs:     no constraints */
		if (homa->wmem_max < 1000)
			homa->wmem_max = 1000;

		/* Update any information that is dependent on sysctl values
		 * (don't worry about which value changed, just refresh all
		 * dependent information).
		 */
		homa_incoming_sysctl_changed(homa);
		homa_qdisc_update_sysctl_deps(homa->qshared);

		/* For this value, only call the method when this
		 * particular value was written (don't want to increment
		 * cutoff_version otherwise).
		 */
		if (table_copy.data == &homa->unsched_cutoffs ||
		    table_copy.data == &homa->num_priorities) {
			homa_prios_changed(homa);
		}

		if (homa->next_id != 0) {
			atomic64_set(&homa->next_outgoing_id, homa->next_id);
			homa->next_id = 0;
		}

		/* Handle the special value "action" by invoking a function
		 * to print information to the log.
		 */
		if (table_copy.data == &homa->sysctl_action) {
			if (homa->sysctl_action == 2) {
				homa_rpc_log_active(homa, 0);
			} else if (homa->sysctl_action == 3) {
				tt_record("Freezing because of sysctl");
				tt_freeze();
			} else if (homa->sysctl_action == 5) {
				tt_printk();
			} else if (homa->sysctl_action == 6) {
				tt_record("Calling homa_rpc_log_active because of action 6");
				homa_rpc_log_active_tt(homa, 0);
				tt_record("Freezing because of action 6");
				tt_freeze();
			} else if (homa->sysctl_action == 7) {
				homa_rpc_log_active_tt(homa, 0);
				tt_record("Freezing cluster because of action 7");
				homa_freeze_peers();
				tt_record("Finished freezing cluster");
				tt_freeze();
			} else if (homa->sysctl_action == 8) {
				pr_notice("homa_total_incoming is %d\n",
					  atomic_read(&homa->grant->total_incoming));
			} else if (homa->sysctl_action == 9) {
				homa_rpc_stats_log();
			} else if (homa->sysctl_action == 10) {
				tt_unfreeze();
			} else if (homa->sysctl_action == 11) {
				pr_notice("Number of live routes: %d\n",
					  homa->peertab->num_routes);
			} else {
				homa_rpc_log_active(homa, homa->sysctl_action);
			}
			homa->sysctl_action = 0;
		}
	}
	return result;
}

/**
 * homa_sysctl_softirq_cores() - This function is invoked to handle sysctl
 * requests for the "gen3_softirq_cores" target, which requires special
 * processing.
 * @table:    sysctl table describing value to be read or written.
 * @write:    Nonzero means value is being written, 0 means read.
 * @buffer:   Address in kernel space of the input/output data.
 * @lenp:     Points to available space in buffer; must be modified to hold
 *            number of bytes actually read or written.
 * @ppos:     File pointer; must be incremented by number of bytes read
 *            or written.
 *
 * Return: 0 for success, nonzero for error.
 */
int homa_sysctl_softirq_cores(const struct ctl_table *table, int write,
			      void *buffer, size_t *lenp, loff_t *ppos)
{
	struct homa_offload_core *offload_core;
	int i, err, out_len;
	char *p;

	if (*ppos != 0) {
		*lenp = 0;
		return 0;
	}

	err = 0;
	if (write) {
		/* Note: buffer is a temporary copy that we can modify. */

		/* Each iteration of this loop scans the information for
		 * one core.
		 */
		p = buffer;
		while (1) {
			int core;

			err = next_int_from_string(&p, &core);
			if (err != 0)
				goto write_done;
			if (core >= nr_cpu_ids) {
				err = -EINVAL;
				goto write_done;
			}
			offload_core = &per_cpu(homa_offload_core, core);

			for (i = 0; i < NUM_GEN3_SOFTIRQ_CORES; i++) {
				int value;

				err = next_int_from_string(&p, &value);
				if (err != 0)
					goto write_done;
				offload_core->gen3_softirq_cores[i] = value;
			}
		}
write_done:
		if (p)
			*lenp = p - (char *)buffer;
		*ppos += *lenp;
		return err == -ENOMSG ? 0 : err;
	}

	/* Read: return values from all of the cores. scnprintf never
	 * returns more than it stored, so out_len stays below *lenp and
	 * the size passed to it can't go negative (it is a size_t).
	 */
	if (*lenp == 0)
		return 0;
	p = buffer;
	out_len = 0;
	for (i = 0; i < nr_cpu_ids; i++) {
		int j;

		offload_core = &per_cpu(homa_offload_core, i);
		if (i != 0)
			out_len += scnprintf(p + out_len, *lenp - out_len, " ");
		out_len += scnprintf(p + out_len, *lenp - out_len, "%d", i);
		for (j = 0; j < NUM_GEN3_SOFTIRQ_CORES; j++)
			out_len += scnprintf(p + out_len, *lenp - out_len, " %d",
					     offload_core->gen3_softirq_cores[j]);
	}
	out_len += scnprintf(p + out_len, *lenp - out_len, "\n");
	*lenp = out_len;
	*ppos += *lenp;
	return err;
}
#endif /* See strip.py */

/**
 * homa_hrtimer() - This function is invoked by the hrtimer mechanism to
 * wake up the timer thread. Runs at IRQ level.
 * @timer:   The timer that triggered; not used.
 *
 * Return:   Always HRTIMER_NORESTART.
 */
enum hrtimer_restart homa_hrtimer(struct hrtimer *timer)
{
	wake_up_process(timer_kthread);
	return HRTIMER_NORESTART;
}

/**
 * homa_timer_main() - Top-level function for the timer thread.
 * @transport:  Pointer to struct homa.
 *
 * Return:         Always 0.
 */
int homa_timer_main(void *transport)
{
	struct homa *homa = (struct homa *)transport;
	ktime_t tick_interval;
	u64 nsec;

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 15, 0)
	hrtimer_init(&hrtimer, CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	hrtimer.function = &homa_hrtimer;
#else
	hrtimer_setup(&hrtimer, homa_hrtimer, CLOCK_MONOTONIC,
		      HRTIMER_MODE_REL);
#endif
	nsec = 1000000;                   /* 1 ms */
	tick_interval = ns_to_ktime(nsec);
	while (1) {
		set_current_state(TASK_UNINTERRUPTIBLE);
		if (!kthread_should_stop()) {
			hrtimer_start(&hrtimer, tick_interval,
				      HRTIMER_MODE_REL);
			schedule();
		}
		__set_current_state(TASK_RUNNING);
		if (kthread_should_stop())
			break;
		homa_timer(homa);
	}
	hrtimer_cancel(&hrtimer);
	return 0;
}

/**
 * homa_make_header_avl() - Invokes pskb_may_pull to make sure that all the
 * Homa header information for a packet is in the linear part of the skb
 * where it can be addressed using skb_transport_header. Also verifies that
 * the packet is long enough to contain a complete header for the Homa
 * packet type.
 * @skb:     Packet for which header is needed.
 * Return:   True for success; false means pskb_may_pull failed, or the
 *           packet didn't contain a complete header.
 */
bool homa_make_header_avl(struct sk_buff *skb)
{
	struct homa_common_hdr *h;
	int header_offset;
	int pull_length;
	int header_avl;

	header_offset = skb_transport_header(skb) - skb->data;
	pull_length = header_offset + HOMA_MAX_HEADER;
	if (pull_length > skb->len)
		pull_length = skb->len;
	if (!pskb_may_pull(skb, pull_length)) {
		UNIT_LOG("", "pskb discard");
		return false;
	}

	header_avl = skb->len - header_offset;
	h = (struct homa_common_hdr *)skb_transport_header(skb);
	if (unlikely(header_avl < sizeof(struct homa_common_hdr) ||
	    h->type < DATA || h->type > MAX_OP ||
	    header_avl < header_lengths[h->type - DATA])) {
		INC_METRIC(malformed_packets, 1);
		return false;
	}
	return true;
}

#ifndef __UNIT_TEST__
MODULE_LICENSE("Dual BSD/GPL");
#endif /* __UNIT_TEST__ */
MODULE_AUTHOR("John Ousterhout <ouster@cs.stanford.edu>");
MODULE_DESCRIPTION("Homa transport protocol");
MODULE_VERSION("1.0");

/* Arrange for this module to be loaded automatically when a Homa socket is
 * opened. Apparently symbols don't work in the macros below, so must use
 * numeric values for IPPROTO_HOMA (146) and SOCK_DGRAM(2).
 */
MODULE_ALIAS_NET_PF_PROTO_TYPE(PF_INET, 146, 2);
MODULE_ALIAS_NET_PF_PROTO_TYPE(PF_INET6, 146, 2);
