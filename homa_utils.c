// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

/* This file contains miscellaneous utility functions for Homa, such
 * as initializing and destroying homa structs.
 */

#include "homa_impl.h"
#include "homa_peer.h"
#include "homa_rpc.h"
#include "homa_tx_pool.h"
#include "homa_udp_tunnel.h"

#ifndef __STRIP__ /* See strip.py */
#include "homa_grant.h"
#include "homa_qdisc.h"
#endif /* See strip.py */

/**
 * homa_init() - Constructor for homa objects.
 * @homa:   Object to initialize.
 *
 * Return:  0 on success, or a negative errno if there was an error.
 */
int homa_init(struct homa *homa)
{
	int err;
#ifdef __STRIP__ /* See strip.py */
	u64 usecs;
#endif /* See strip.py */

	IF_NO_STRIP(int i);

	memset(homa, 0, sizeof(*homa));

	atomic64_set(&homa->next_outgoing_id, 2);
	homa->link_mbps = 25000;
#ifndef __STRIP__ /* See strip.py */
	spin_lock_init(&homa->tx_lock);
	INIT_LIST_HEAD(&homa->tx_inactive_rpcs);
	tasklet_init(&homa->tx_activate_tasklet, homa_tx_activate_worker,
		     (unsigned long)homa);
	homa->qshared = homa_qdisc_shared_alloc();
	if (IS_ERR(homa->qshared)) {
		err = PTR_ERR(homa->qshared);
		homa->qshared = NULL;
		goto error;
	}
	homa->grant = homa_grant_alloc(homa);
	if (IS_ERR(homa->grant)) {
		err = PTR_ERR(homa->grant);
		homa->grant = NULL;
		goto error;
	}
#endif /* See strip.py */
	homa->peertab = homa_peer_alloc_peertab();
	if (IS_ERR(homa->peertab)) {
		err = PTR_ERR(homa->peertab);
		homa->peertab = NULL;
		goto error;
	}
	homa->socktab = kmalloc(sizeof(*homa->socktab), GFP_KERNEL);
	if (!homa->socktab) {
		err = -ENOMEM;
		goto error;
	}
	homa_socktab_init(homa->socktab);
	err = homa_tx_pool_init(homa);
	if (err) {
		pr_err("Couldn't initialize homa_tx_pool (errno %d)\n",
		       -err);
		goto error;
	}

	/* Wild guesses to initialize configuration values... */
#ifndef __STRIP__ /* See strip.py */
	homa->unsched_bytes = 40000;
	homa->poll_usecs = 50;
	homa->num_priorities = HOMA_MAX_PRIORITIES;
	for (i = 0; i < HOMA_MAX_PRIORITIES; i++)
		homa->priority_map[i] = i;
	homa->max_sched_prio = HOMA_MAX_PRIORITIES - 5;
	homa->unsched_cutoffs[HOMA_MAX_PRIORITIES - 1] = 200;
	homa->unsched_cutoffs[HOMA_MAX_PRIORITIES - 2] = 2800;
	homa->unsched_cutoffs[HOMA_MAX_PRIORITIES - 3] = 15000;
	homa->unsched_cutoffs[HOMA_MAX_PRIORITIES - 4] = HOMA_MAX_MESSAGE_LENGTH;
#ifdef __UNIT_TEST__
	/* Unit tests won't send CUTOFFS messages unless the test changes
	 * this variable.
	 */
	homa->cutoff_version = 0;
#else /* __UNIT_TEST__ */
	homa->cutoff_version = 1;
#endif /* __UNIT_TEST__ */
#endif /* See strip.py */
	homa->resend_ticks = 5;
	homa->resend_interval = 5;
	homa->timeout_ticks = 100;
	homa->request_ack_ticks = 2;
	homa->dead_frags_limit = 100;
#ifndef __STRIP__ /* See strip.py */
	homa->verbose = 0;
#endif /* See strip.py */
	homa->max_gso_size = 1000000;
	IF_NO_STRIP(homa->max_active_sched_tx = 20);
	homa->wmem_max = 100000000;
#ifndef __STRIP__ /* See strip.py */
	homa->max_gro_skbs = 20;
	homa->gro_policy = HOMA_GRO_NORMAL;
	homa->busy_usecs = 100;
	homa->gro_busy_usecs = 5;
#endif /* See strip.py */
	homa->bpage_lease_usecs = 10000;
#ifdef __STRIP__ /* See strip.py */
	usecs = homa->bpage_lease_usecs;
	homa->bpage_lease_cycles = homa_usecs_to_cycles(usecs);
#endif /* See strip.py */
#ifndef __STRIP__ /* See strip.py */
	homa_incoming_sysctl_changed(homa);
#endif /* See strip.py */
	return 0;

error:
	homa_destroy(homa);
	return err;
}

/**
 * homa_destroy() -  Destructor for homa objects.
 * @homa:      Object to destroy. It is safe if this object has already
 *             been previously destroyed.
 */
void homa_destroy(struct homa *homa)
{
	UNIT_LOG("; ", "homa_destroy");

	/* The order of the following cleanups matters! */
	if (homa->socktab) {
		homa_socktab_destroy(homa->socktab, NULL);
		kfree(homa->socktab);
		homa->socktab = NULL;
	}

#ifndef __STRIP__ /* See strip.py */
	/* Ending all RPCs (above) empties tx_inactive_rpcs, so
	 * tx_activate_tasklet can't be scheduled after this.
	 */
	tasklet_kill(&homa->tx_activate_tasklet);
	if (homa->grant) {
		homa_grant_free(homa->grant);
		homa->grant = NULL;
	}
	if (homa->qshared) {
		homa_qdisc_shared_free(homa->qshared);
		homa->qshared = NULL;
	}
#endif /* See strip.py */
	if (homa->peertab) {
		homa_peer_free_peertab(homa->peertab);
		homa->peertab = NULL;
	}
	homa_tx_pool_cleanup(homa);
}

/**
 * homa_net_init() - Initialize a new struct homa_net.
 * @hnet:    Struct to initialize.
 * @homa:    The main Homa data structure to use for the net.
 * @net:     The network namespace that @hnet belongs to.
 * Return:  0 on success, otherwise a negative errno.
 */
int homa_net_init(struct homa_net *hnet, struct homa *homa, struct net *net)
{
	memset(hnet, 0, sizeof(*hnet));
	hnet->homa = homa;
	hnet->prev_default_port = HOMA_MIN_DEFAULT_PORT - 1;
	return homa_udp_init(hnet, net);
}

/**
 * homa_net_destroy() - Release any resources associated with a homa_net.
 * @hnet:    Object to destroy; must not be used again after this function
 *           returns.
 */
void homa_net_destroy(struct homa_net *hnet)
{
	homa_socktab_destroy(hnet->homa->socktab, hnet);
	homa_udp_destroy(hnet);
	homa_peer_free_net(hnet);
}

#ifndef __STRIP__ /* See strip.py */
/**
 * homa_prios_changed() - This function is called whenever configuration
 * information related to priorities, such as @homa->unsched_cutoffs or
 * @homa->num_priorities, is modified. It adjusts the cutoffs if needed
 * to maintain consistency, and it updates other values that depend on
 * this information.
 * @homa: Contains the priority info to be checked and updated.
 */
void homa_prios_changed(struct homa *homa)
{
	int i;

	if (homa->num_priorities < 1)
		homa->num_priorities = 1;
	if (homa->num_priorities > HOMA_MAX_PRIORITIES)
		homa->num_priorities = HOMA_MAX_PRIORITIES;

	/* This guarantees that we will choose priority 0 if nothing else
	 * in the cutoff array matches.
	 */
	homa->unsched_cutoffs[0] = INT_MAX;

	for (i = HOMA_MAX_PRIORITIES - 1; ; i--) {
		if (i >= homa->num_priorities) {
			homa->unsched_cutoffs[i] = 0;
			continue;
		}
		if (i == 0) {
			homa->unsched_cutoffs[i] = INT_MAX;
			homa->max_sched_prio = 0;
			break;
		}
		if (homa->unsched_cutoffs[i] >= HOMA_MAX_MESSAGE_LENGTH) {
			homa->max_sched_prio = i - 1;
			break;
		}
	}
	/* cutoff_version travels in a 16-bit field, so keep it in that
	 * range; skip 0, which is the version of a peer that has never
	 * received our cutoffs.
	 */
	homa->cutoff_version = (homa->cutoff_version + 1) & 0xffff;
	if (homa->cutoff_version == 0)
		homa->cutoff_version = 1;
}
#endif /* See strip.py */

/**
 * homa_spin() - Delay (without sleeping) for a given time interval.
 * @ns:   How long to delay (in nanoseconds)
 */
void homa_spin(int ns)
{
	u64 end;

	end = homa_clock() + homa_ns_to_cycles(ns);
	while (homa_clock() < end)
		cpu_relax();
}

/**
 * next_int_from_string() - Extract the next integer value from a string.
 * @p:       Pointer to string pointer; on return, advanced to refer to
 *           the first character after the end of the integer value.
 *           A final value of NULL means the end of the string was
 *           reached.
 * @value:   The integer value is stored here.
 * Return:   0 on success (or end of string), otherwise a negative errno.
 *           -ENOMSG means there was nothing in the string besides separators.
 */
int next_int_from_string(char **p, int *value)
{
	char *token;
	int err;

	while (1) {
		token = strsep(p, " \t\n");
		if (!token)
			return -ENOMSG;
		if (*token == '\0')
			continue;
		err = kstrtoint(token, 0, value);
		if (err != 0)
			return err;
		return 0;
	}
}
