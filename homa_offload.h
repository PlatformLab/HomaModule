/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+ */

/* This file contains definitions related to homa_offload.c. */

#ifndef _HOMA_OFFLOAD_H
#define _HOMA_OFFLOAD_H

#include <linux/types.h>

/**
 * struct homa_offload_core - Stores core-specific information used during
 * GRO operations.
 */
struct homa_offload_core {
	/**
	 * @last_active: homa_clock() time of the last known activity on
	 * this core, such NAPI or SoftIRQ. A hint used for load balancing.
	 * Accessed by other cores, so use READ_ONCE and WRITE_ONCE.
	 */
	u64 last_active;

	/**
	 * @last_gro: the most recent homa_clock() time when
	 * homa_gro_receive returned on this core. A hint used to determine
	 * whether GRO is keeping a core busy. Accessed by other cores, so
	 * use READ_ONCE and WRITE_ONCE.
	 */
	u64 last_gro;

	/**
	 * @softirq_offset: used when rotating SoftIRQ assignment among
	 * the next cores; contains an offset (hint) to add to the current
	 * core to produce the core for SoftIRQ.
	 */
	int softirq_offset;

	/**
	 * @gen3_softirq_cores: when the Gen3 load balancer is in use,
	 * GRO will arrange for SoftIRQ processing to occur on one of
	 * these cores; -1 values are ignored (see balance.txt for more
	 * on lewd balancing). This information is filled in via sysctl.
	 */
#define NUM_GEN3_SOFTIRQ_CORES 3
	int gen3_softirq_cores[NUM_GEN3_SOFTIRQ_CORES];

	/**
	 * @last_app_active: the most recent homa_clock() time when an
	 * application was actively using Homa on this core (e.g., by
	 * sending or receiving messages). A hint used for load balancing
	 * (see balance.txt).
	 */
	u64 last_app_active;

	/**
	 * @held_skb: last packet buffer known to be available for
	 * merging other packets into on this core (note: may not still
	 * be available), or NULL if none.
	 */
	struct sk_buff *held_skb;

	/**
	 * @held_bucket: the index, within napi->gro_hash, of the list
	 * containing @held_skb; undefined if @held_skb is NULL. Used to
	 * verify that @held_skb is still available.
	 */
	int held_bucket;
};
DECLARE_PER_CPU(struct homa_offload_core, homa_offload_core);

int      homa_gro_complete(struct sk_buff *skb, int thoff);
void     homa_gro_gen2(struct homa *homa, struct sk_buff *skb);
void     homa_gro_gen3(struct homa *homa, struct sk_buff *skb);
struct sk_buff *homa_gro_receive(struct list_head *gro_list,
				 struct sk_buff *skb);
struct sk_buff *homa_gso_segment(struct sk_buff *skb,
				 netdev_features_t features);
int      homa_offload_end(void);
int      homa_offload_init(void);
void     homa_send_ipis(void);
void     homa_set_softirq_cpu(struct sk_buff *skb, int cpu);

/**
 * homa_softirq_pending() - Returns true if packets have been backlogged
 * on a given core for SoftIRQ processing but the SoftIRQ processing has
 * not yet completed.
 * @cpu:   The core to check.
 * Return: True if packets are pending on @cpu, false otherwise.
 */
static inline bool homa_softirq_pending(int cpu)
{
#ifndef __UNIT_TEST__
	return test_bit(NAPI_STATE_SCHED,
			&per_cpu(softnet_data, cpu).backlog.state);
#else /* __UNIT_TEST__ */
	return mock_softirq_pending(cpu);
#endif /* __UNIT_TEST__ */
}

#endif /* _HOMA_OFFLOAD_H */
