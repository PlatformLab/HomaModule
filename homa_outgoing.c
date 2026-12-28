// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

/* This file contains functions related to the sender side of message
 * transmission. It also contains utility functions for sending packets.
 */

#include "homa_impl.h"
#include "homa_peer.h"
#include "homa_rpc.h"
#include "homa_tx_pool.h"
#include "homa_udp_tunnel.h"
#include "homa_wire.h"

#ifndef __STRIP__ /* See strip.py */
#include "homa_qdisc.h"
#endif /* See strip.py */

/* Copied from 6.17 sources */
static inline void skb_len_add(struct sk_buff *skb, int delta)
{
	skb->len += delta;
	skb->data_len += delta;
	skb->truesize += delta;
}

/**
 * homa_message_out_init() - Initialize rpc->msgout. This function doesn't
 * read data from user space or create sk_buffs, but it sets up information
 * such as the message geometry.
 * @rpc:       RPC whose output message should be initialized. Must be
 *             locked by caller. Fields in rpc->msgout should have been
 *             zeroed by the caller.
 * @length:    Number of bytes that will eventually be in rpc->msgout.
 * Return:     0 on success, negative errno on failure.
 */
int homa_message_out_init(struct homa_rpc *rpc, int length)
	__must_hold(rpc->bucket->lock)
{
	int gso_bytes, max_segs;
	struct dst_entry *dst;
	int err = 0;
	int mtu;

	memset(&rpc->msgout, 0, sizeof(rpc->msgout));
	rpc->msgout.length = length;
#ifndef __STRIP__ /* See strip.py */
	rpc->msgout.unscheduled = rpc->hsk->homa->unsched_bytes;
	if (rpc->msgout.unscheduled >= length)
		rpc->msgout.unscheduled = length;
	else
		/* If we can't send the entire message unscheduled, send only
		 * a single packet unscheduled (reduces switch buffer usage at
		 * the receiver when congested).
		 */
		rpc->msgout.unscheduled = 1;
	rpc->msgout.granted = rpc->msgout.unscheduled;
	rpc->msgout.priority = homa_unsched_priority(rpc->hsk->homa,
						     rpc->route->peer,
						     rpc->msgout.length);
#endif /* See strip.py */
	rpc->msgout.init_time = homa_clock();

	/* Compute the geometry of packets. */
	rcu_read_lock();
	dst = rcu_dereference(rpc->route->dst);
	mtu = dst_mtu(dst);
	rpc->msgout.max_seg_data = mtu - homa_ip_udp_hdr_len(dst) -
				   sizeof(struct homa_data_hdr);
	if (rpc->msgout.max_seg_data < HOMA_MIN_SEG_DATA) {
		err = -EHOSTUNREACH;
		homa_sock_set_msg(rpc->hsk, "route has MTU too small for Homa");
		goto done;
	}
	/* gso_bytes is signed: it can be negative if GSO sizes are tiny.
	 * If that happens, max_segs will be 0 or negative.
	 */
	gso_bytes = min_t(int, rpc->hsk->homa->max_gso_size,
			  dst->dev->gso_max_size) - HOMA_SKB_EXTRA;
	max_segs = gso_bytes / (rpc->msgout.max_seg_data +
				(int)sizeof(struct homa_data_hdr));
	if (max_segs > dst->dev->gso_max_segs)
		max_segs = dst->dev->gso_max_segs;
	if (max_segs < 1)
		max_segs = 1;
	rpc->msgout.max_gso_segs = max_segs;
	rpc->msgout.max_gso_data = max_segs * rpc->msgout.max_seg_data;

done:
	rcu_read_unlock();
	return err;
}

/**
 * homa_tx_copy_from_user() - Copy outbound message data for an RPC from
 * user space into kernel memory and (possibly) start transmitting packets.
 * @rpc:      RPC whose tx message is to be copied. homa_message_out_init
 *            must have been invoked.
 * @iter:     Describes the location in user space of the message
 *            data.
 * @xmit:     True means this function should also start transmitting packets.
 *            False means only copy data; don't transmit packets.
 * Return:    Zero for success, otherwise a negative errno.
 */
int homa_tx_copy_from_user(struct homa_rpc *rpc, struct iov_iter *iter,
			   bool xmit)
	__must_hold(rpc->bucket->lock)
{
	struct homa_frag_filler filler;
	struct homa_data_hdr h;
	int err, hdr_space;
	u64 num_segs;
	int offset;
	int nid;

	/* Allocate kernel memory to hold the message data (note that we
	 * need to allocate extra space for a homa_data_hdr in each segment).
	 */
	num_segs = rpc->msgout.length + rpc->msgout.max_seg_data - 1;
	do_div(num_segs, rpc->msgout.max_seg_data);
	hdr_space = num_segs * sizeof(struct homa_data_hdr);
	rpc->msgout.frags = &rpc->msgout.frag;
	rpc->msgout.num_frags = 1;
	nid = homa_tx_pool_alloc(rpc->hsk->homa, rpc->msgout.length + hdr_space,
				 &rpc->msgout.num_frags, &rpc->msgout.frags);
	if (nid < 0)
		return nid;
	rpc->msgout.frag_bytes = rpc->msgout.length + hdr_space;
	rpc->msgout.frag_nid = nid;
	refcount_add(rpc->msgout.frag_bytes, &rpc->hsk->sock.sk_wmem_alloc);

	/* Copy the data in from user space, preceding each segment of data
	 * with its homa_data_hdr.
	 */
	memset(&h, 0, sizeof(h));
	h.common.sender_id = cpu_to_be64(rpc->id);
	h.common.sport = htons(rpc->hsk->port);
	h.common.dport = htons(rpc->dport);
	h.common.type = DATA;
	h.msg_length = htonl(rpc->msgout.length);
	IF_NO_STRIP(h.incoming = htonl(rpc->msgout.granted));
	IF_NO_STRIP(h.cutoff_version = rpc->route->peer->cutoff_version);
	homa_rpc_unlock(rpc);
#ifndef __STRIP__ /* See strip.py */
	tt_record3("starting copy from user space for id %d, length %d, unscheduled %d",
		   rpc->id, rpc->msgout.length, rpc->msgout.granted);
#else /* See strip.py */
	tt_record2("starting copy from user space for id %d, length %d",
		   rpc->id, rpc->msgout.length);
#endif /* See strip.py */
	homa_frag_filler_init(&filler, rpc->msgout.num_frags,
			      rpc->msgout.frags);
	offset = 0;
	while (offset < rpc->msgout.length) {
		int seg_size = min(rpc->msgout.length - offset,
				   rpc->msgout.max_seg_data);

		h.offset = htonl(offset);
		err = homa_copy_to_frags(&filler, &h, sizeof(h));
		if (unlikely(err != 0))
			goto done;
		err = homa_copy_iter_to_frags(&filler, iter, seg_size);
		if (unlikely(err != 0))
			goto done;
		offset += seg_size;

		/* Make sure that anyone seeing a change in copied_from_user
		 * also sees related changes to rpc->msgout.
		 */
		smp_store_release(&rpc->msgout.copied_from_user, offset);

#ifndef __STRIP__ /* See strip.py */
		/* Transmit unscheduled data if requested. We only transmit
		 * unscheduled data here, under the assumption that a
		 * SoftIRQ thread will transmit the remaining data as grants
		 * come in. That way we get parallelism between 2 threads:
		 * this thread copies and the SoftIRQ thread transmits.
		 * Parallelism is important on networks of 100 Gbps and more
		 * because copying data is the bottleneck; we don't want to
		 * use cycles in this thread sending packets. It is important
		 * to send all the unscheduled data here in order to keep the
		 * network busy until the first grant arrives.
		 */
		if (xmit && rpc->msgout.next_xmit_offset <
			    rpc->msgout.unscheduled) {
			homa_rpc_lock(rpc);
			homa_xmit_data(rpc);
			homa_rpc_unlock(rpc);
		}
#endif /* See strip.py */
	}
	tt_record2("finished copy from user space for id %d, length %d",
		   rpc->id, rpc->msgout.length);
	INC_METRIC(sent_msg_bytes, rpc->msgout.length);

done:
	UNIT_LOG("; ", "homa_tx_copy_to_user done");
	homa_rpc_lock(rpc);
#ifndef __STRIP__ /* See strip.py */
	/* Must make one more attempt to transmit data (e.g. the message is
	 * entirely unscheduled, so no other thread helped out as described
	 * above).
	 */
#endif /* See strip.py */
	if (xmit && err == 0)
		homa_xmit_data(rpc);
	return err;
}

/**
 * __homa_skb_alloc() - Allocate a new (empty) sk_buff for use in transmitting
 * data or control info.
 * @length:       Number of bytes of data that the caller would like to
 *                have available in the linear part of the sk_buff for
 *                the Homa header and additional data beyond that. This
 *                function will allocate additional space for IP and
 *                Ethernet headers.
 * Return:        New sk_buff, or NULL if there was insufficient memory.
 *                The sk_buff will be configured so that the next
 *                skb_put will be for the Homa header.
 */
struct sk_buff *__homa_skb_alloc(int length)
{
	struct sk_buff *skb;

	IF_NO_STRIP(u64 start = homa_clock());

	skb = alloc_skb(HOMA_SKB_EXTRA + length, GFP_ATOMIC);
	if (likely(skb)) {
		skb_reserve(skb, HOMA_SKB_EXTRA);

		/* Set the transport header where the UDP header will go, so
		 * that homa_header() works before the packet is encapsulated.
		 */
		skb_set_transport_header(skb, -(int)sizeof(struct udphdr));
	}
	INC_METRIC(skb_allocs, 1);
	INC_METRIC(skb_alloc_cycles, homa_clock() - start);
	return skb;
}

/**
 * homa_tx_skb_alloc() - Create an outgoing data packet for a Homa message.
 * @rpc:      RPC for the message. Its @msgout must have been initialized
 *            (e.g. the packet geometry will be determined by information
 *            in @rpc->msgout).
 * @offset:   Offset within the message of the first byte of data for
 *            this packet.
 * @end:      Offset within the message of the byte just after the last
 *            one to include in this packet. The skb may actually end either
 *            before this offset (e.g., if a single packet can't include enough
 *            data to reach this offset) or after (e.g., to round up to a
 *            segment boundary); the value is modified to hold the actual end.
 *            It is set even if an error is returned (to the end the packet
 *            would have had).
 * Return:    A pointer to the sk_buff, or a negative errno for error.
 */
struct sk_buff *homa_tx_skb_alloc(struct homa_rpc *rpc, u32 offset, u32 *end)
	__must_hold(rpc->bucket->lock)
{
	int msg_frags_left, bytes_left, bytes_to_skip, rem;
	struct homa_sock *hsk = rpc->hsk;
	skb_frag_t *msg_frag, *skb_frag;
	struct skb_shared_info *shinfo;
	u64 seg_index, num_segs;
	struct homa_data_hdr *h;
	struct sk_buff *skb;
	int err;

	if (*end > rpc->msgout.length)
		*end = rpc->msgout.length;
	if (offset >= rpc->msgout.length)
		return ERR_PTR(-EINVAL);

	/* Find the location within rpc->msgin.frags of the data for the
	 * first segment to output (skipping its homa_data_hdr, since a new
	 * one will be created in the linear part of the skb). Also, round
	 * offset down to the start of its segment.
	 */
	seg_index = offset;
	rem = do_div(seg_index, rpc->msgout.max_seg_data);
	offset -= rem;
	bytes_to_skip = seg_index * (rpc->msgout.max_seg_data +
				     sizeof(struct homa_data_hdr)) +
			sizeof(struct homa_data_hdr);

	/* Try to continue scanning where we left off the last time (saves
	 * repeatedly rescanning fragments from the beginning)
	 */
	if (bytes_to_skip >= rpc->msgout.cur_frag_offset) {
		bytes_to_skip -= rpc->msgout.cur_frag_offset;
	} else {
		rpc->msgout.cur_frag = 0;
		rpc->msgout.cur_frag_offset = 0;
	}
	while (rpc->msgout.cur_frag < rpc->msgout.num_frags) {
		msg_frag = &rpc->msgout.frags[rpc->msgout.cur_frag];
		if (bytes_to_skip < skb_frag_size(msg_frag))
			break;
		bytes_to_skip -= skb_frag_size(msg_frag);
		rpc->msgout.cur_frag++;
		rpc->msgout.cur_frag_offset += skb_frag_size(msg_frag);
	}
	msg_frags_left = rpc->msgout.num_frags - rpc->msgout.cur_frag;

	/* Compute how much data from rpc->msgout.frags to include in the
	 * packet.
	 */
	num_segs = *end - offset + rpc->msgout.max_seg_data - 1;
	do_div(num_segs, rpc->msgout.max_seg_data);
	if (num_segs > rpc->msgout.max_gso_segs)
		num_segs = rpc->msgout.max_gso_segs;

	/* A short final segment gets a packet of its own, so that GSO
	 * packets contain only full-size segments. Otherwise devices that
	 * support UDP GSO only via GSO_PARTIAL (e.g. mlx5) need software
	 * segmentation for the packet.
	 */
	if (num_segs > 1 && offset + num_segs * rpc->msgout.max_seg_data >
	    rpc->msgout.length)
		num_segs--;
	bytes_left = num_segs * (rpc->msgout.max_seg_data +
				 sizeof(struct homa_data_hdr)) -
		     sizeof(struct homa_data_hdr);
	*end = min_t(u32, offset + num_segs * rpc->msgout.max_seg_data,
		     rpc->msgout.length);

	skb = __homa_skb_alloc(sizeof(struct homa_data_hdr));
	if (unlikely(!skb))
		return ERR_PTR(-ENOMEM);
	skb->ooo_okay = 1;
	skb->priority = READ_ONCE(hsk->sock.sk_priority);
	skb->mark = READ_ONCE(hsk->sock.sk_mark);
	shinfo = skb_shinfo(skb);

	/* Fill in the Homa header for the first segment. The headers for
	 * the other segments are in rpc->msgout.frags; only this one
	 * contains an ack and (if needed) the retransmit flag.
	 */
	h = (struct homa_data_hdr *)skb_put(skb, sizeof(struct homa_data_hdr));
	memset(h, 0, sizeof(*h));
	h->common.sender_id = cpu_to_be64(rpc->id);
	h->common.sport = htons(hsk->port);
	h->common.dport = htons(rpc->dport);
	h->common.type = DATA;
	h->offset = htonl(offset);
	h->msg_length = htonl(rpc->msgout.length);
	IF_NO_STRIP(h->incoming = htonl(rpc->msgout.granted));
	homa_route_get_acks(rpc->route, 1, &h->ack);
	IF_NO_STRIP(h->cutoff_version = rpc->route->peer->cutoff_version);
	if (offset < rpc->msgout.next_xmit_offset)
		h->retransmit = 1;

	/* Virtually copy data from rpc->msgout.frags to the skb; each
	 * iteration of the following loop copies one frag.
	 */
	while (bytes_left > 0 && shinfo->nr_frags < MAX_SKB_FRAGS &&
	       msg_frags_left > 0) {
		skb_frag_t *skb_frag = &shinfo->frags[shinfo->nr_frags];
		struct page *page;
		int frag_avail, frag_bytes;

		/* skb_frag_size() is unsigned; keep the min() operands signed
		 * (matching bytes_left and frag_bytes) so a mixed-sign compare
		 * can't turn an underflow into a huge positive length.
		 */
		frag_avail = (int)skb_frag_size(msg_frag) - bytes_to_skip;
		frag_bytes = min(frag_avail, bytes_left);
		page = skb_frag_page(msg_frag);
		get_page(page);
		skb_frag->bv_page = page;
		skb_frag->bv_offset = msg_frag->bv_offset + bytes_to_skip;
		skb_frag_size_set(skb_frag, frag_bytes);
		skb_len_add(skb, frag_bytes);

		bytes_left -= frag_bytes;
		bytes_to_skip = 0;
		msg_frag++;
		msg_frags_left--;
		shinfo->nr_frags++;
	}

	if (bytes_left > 0 && msg_frags_left > 0 &&
	    shinfo->nr_frags >= MAX_SKB_FRAGS) {
		/* There wasn't enough fragment space in skb to store all the
		 * desired segments. Round the skb back to the nearest segment
		 * boundary.
		 */
		while (bytes_left > 0) {
			bytes_left -= rpc->msgout.max_seg_data +
				      sizeof(struct homa_data_hdr);
			num_segs--;
		}
		if (num_segs == 0) {
			err = -EINVAL;
			goto error;
		}
		*end = min_t(u32,
			     offset + num_segs * rpc->msgout.max_seg_data,
			     rpc->msgout.length);
		while (bytes_left < 0) {
			skb_frag = &shinfo->frags[shinfo->nr_frags - 1];
			if (-bytes_left < skb_frag_size(skb_frag)) {
				skb_frag_size_sub(skb_frag, -bytes_left);
				skb_len_add(skb, bytes_left);
				break;
			}
			bytes_left += skb_frag_size(skb_frag);
			skb_len_add(skb, -skb_frag_size(skb_frag));
			put_page(skb_frag_page(skb_frag));
			shinfo->nr_frags--;
		}
	}

	/* Fill in fields in shinfo. */
	if (num_segs > 1) {
		shinfo->gso_segs = num_segs;
		shinfo->gso_size = rpc->msgout.max_seg_data +
				   sizeof(struct homa_data_hdr);
		shinfo->gso_type = SKB_GSO_UDP_L4;
	}
	return skb;

error:
	kfree_skb_reason(skb, SKB_DROP_REASON_NOT_SPECIFIED);
	return ERR_PTR(err);
}

/**
 * homa_tx_skb_send() - Create and send one (GSO) data packet for an RPC. The
 * dimensions of the packet transmitted may change from those specified
 * in the arguments depending on factors such as availability of GSO,
 * MTU, etc. If an error occurs, the packet is treated as lost (the RPC's
 * state is updated as if it had been transmitted).
 * @rpc:         RPC for which to send the packet. This function releases
 *               and then re-requires rpc's lock, so the RPC could be
 *               dead when this function returns.
 * @offset:      The packet must contain this offset.
 * @end:         Offset of the message byte just after the last one
 *               the caller would like included in the packet. Modified
 *               to hold the offset just after the last byte actually
 *               included in the packet.
 */
void homa_tx_skb_send(struct homa_rpc *rpc, u32 offset, u32 *end)
	__must_hold(rpc->bucket->lock)
{
	struct homa_route *route;
	struct sk_buff *skb;
	u8 tos = 0;
	int err;

	IF_NO_STRIP(int priority);

#ifndef __UPSTREAM__ /* See strip.py */
	int skb_offset, data_bytes, queue;
	struct homa_data_hdr *h;
#endif /* See strip.py */

	skb = homa_tx_skb_alloc(rpc, offset, end);
	if (IS_ERR(skb)) {
		if (*end > rpc->msgout.next_xmit_offset)
			rpc->msgout.next_xmit_offset = *end;
		INC_METRIC(data_xmit_errors, 1);
		return;
	}

#ifndef __STRIP__ /* See strip.py */
	if (offset < rpc->msgout.next_xmit_offset) {
		tt_record3("retransmitting offset %d, length %d, id %d",
			   offset, *end - offset, rpc->id);
		priority = rpc->msgout.retrans_priority;
	} else {
		priority = rpc->msgout.priority;
	}
#endif /* See strip.py */
#ifndef __UPSTREAM__ /* See strip.py */
	h = homa_header(skb);
	skb_offset = ntohl(h->offset);
	data_bytes = homa_msg_bytes(skb);
	queue = skb->queue_mapping;
#endif /* See strip.py */

	/* Note: must update next_xmit_offset here, before releasing the
	 * RPC lock below; otherwise some other thread might decide to
	 * transmit the same bytes.
	 */
	if (*end > rpc->msgout.next_xmit_offset)
		rpc->msgout.next_xmit_offset = *end;

	err = homa_route_validate(rpc);
	if (err != 0) {
		kfree_skb_reason(skb, SKB_DROP_REASON_IP_OUTNOROUTES);
		INC_METRIC(data_xmit_errors, 1);
		return;
	}
	route = rpc->route;

	/* Take a reference on the route so we can safely use it even after
	 * the RPC lock has been released (rpc->route may change, but not
	 * route).
	 */
	homa_route_hold(route);
	homa_rpc_unlock(rpc);
	INC_METRIC(packets_sent[0], 1);
	INC_METRIC(priority_bytes[priority], skb->len);
	INC_METRIC(priority_packets[priority], 1);
	tt_record4("calling homa_udp_xmit: peer 0x%x, id %d, offset %d, length %d",
		   tt_addr(route->peer->addr), rpc->id, skb_offset,
		   data_bytes);
	IF_NO_STRIP(tos = rpc->hsk->homa->priority_map[priority] << 5);
	homa_udp_xmit(skb, rpc->hsk->hnet, route, tos);
	homa_route_release(route);
	homa_rpc_lock(rpc);
	tt_record4("Finished queueing packet: rpc id %llu, offset %d, len %d, qid %d",
		   rpc->id, skb_offset, data_bytes, queue);
}

/**
 * homa_xmit_control() - Send a control packet to the other end of an RPC.
 * @type:      Packet type, such as DATA.
 * @contents:  Address of buffer containing the contents of the packet.
 *             Only information after the common header must be valid;
 *             the common header will be filled in by this function.
 * @length:    Length of @contents (including the common header).
 * @rpc:       The packet will go to the socket that handles the other end
 *             of this RPC. Addressing info for the packet, including all of
 *             the fields of homa_common_hdr except type, will be set from this.
 *
 * Return:     Either zero (for success), or a negative errno value if there
 *             was a problem.
 */
int homa_xmit_control(enum homa_packet_type type, void *contents,
		      size_t length, struct homa_rpc *rpc)
	__must_hold(rpc->bucket->lock)
{
	struct homa_common_hdr *h = contents;
	struct homa_route *route;
	int err;

	memset(h, 0, sizeof(*h));
	h->type = type;
	h->sport = htons(rpc->hsk->port);
	h->dport = htons(rpc->dport);
	h->sender_id = cpu_to_be64(rpc->id);
	err = homa_route_validate(rpc);
	if (err != 0)
		return err;
	route = rpc->route;

	/* Must take a reference on route to ensure it persists through
	 * packet transmission (rpc->route could get replaced once we
	 * release the RPC lock).
	 */
	homa_route_hold(route);
	homa_rpc_unlock(rpc);
	err = __homa_xmit_control(contents, length, route, rpc->hsk);
	homa_route_release(route);
	homa_rpc_lock(rpc);
	return err;
}

/**
 * __homa_xmit_control() - Lower-level version of homa_xmit_control: sends
 * a control packet.
 * @contents:  Address of buffer containing the contents of the packet.
 *             The caller must have filled in all of the information,
 *             including the common header.
 * @length:    Length of @contents.
 * @route:     Route via which to send packet (includes destination).
 * @hsk:       Socket via which the packet will be sent.
 *
 * Return:     Either zero (for success), or a negative errno value if there
 *             was a problem.
 */
int __homa_xmit_control(void *contents, size_t length, struct homa_route *route,
			struct homa_sock *hsk)
{
	struct homa_common_hdr *h;
	struct sk_buff *skb;
	int extra_bytes;
	u8 tos = 0;

	IF_NO_STRIP(int priority);

	skb = __homa_skb_alloc(HOMA_MAX_HEADER);
	if (unlikely(!skb))
		return -ENOBUFS;

	h = skb_put(skb, length);
	memcpy(h, contents, length);
	extra_bytes = HOMA_MIN_PKT_LENGTH - length;
	if (extra_bytes > 0) {
		memset(skb_put(skb, extra_bytes), 0, extra_bytes);
		UNIT_LOG(",", "padded control packet with %d bytes",
			 extra_bytes);
	}
#ifndef __STRIP__ /* See strip.py */
	priority = hsk->homa->num_priorities - 1;
#endif /* See strip.py */
	skb->ooo_okay = 1;
	skb->priority = READ_ONCE(hsk->sock.sk_priority);
	skb->mark = READ_ONCE(hsk->sock.sk_mark);
	INC_METRIC(packets_sent[h->type - DATA], 1);
	INC_METRIC(priority_bytes[priority], skb->len);
	INC_METRIC(priority_packets[priority], 1);
	IF_NO_STRIP(tos = hsk->homa->priority_map[priority] << 5);
	homa_udp_xmit(skb, hsk->hnet, route, tos);
	return 0;
}

/**
 * homa_xmit_unknown() - Send an RPC_UNKNOWN packet to a peer.
 * @skb:         Buffer containing an incoming packet; identifies the peer to
 *               which the RPC_UNKNOWN packet should be sent.
 * @hsk:         Socket that should be used to send the RPC_UNKNOWN packet.
 */
void homa_xmit_unknown(struct sk_buff *skb, struct homa_sock *hsk)
{
	struct homa_common_hdr *h = homa_header(skb);
	struct in6_addr saddr = skb_canonical_ipv6_saddr(skb);
	struct homa_rpc_unknown_hdr unknown;
	struct homa_route *route;

#ifndef __STRIP__ /* See strip.py */
	if (hsk->homa->verbose)
		pr_notice("sending RPC_UNKNOWN to peer %s:%d for id %llu",
			  homa_print_ipv6_addr(&saddr),
			  ntohs(h->sport), homa_local_id(h->sender_id));
#endif /* See strip.py */
	tt_record3("sending unknown to 0x%x:%d for id %llu",
		   tt_addr(saddr), ntohs(h->sport),
		   homa_local_id(h->sender_id));
	memset(&unknown, 0, sizeof(unknown));
	unknown.common.sport = h->dport;
	unknown.common.dport = h->sport;
	unknown.common.type = RPC_UNKNOWN;
	unknown.common.sender_id = cpu_to_be64(homa_local_id(h->sender_id));
	route = homa_route_get(hsk, &saddr);
	if (!IS_ERR(route)) {
		__homa_xmit_control(&unknown, sizeof(unknown), route, hsk);
		homa_route_release(route);
	}
}

/**
 * homa_xmit_data() - If an RPC has outbound data packets that are permitted
 * to be transmitted according to the scheduling mechanism, arrange for
 * them to be sent.
 * @rpc:       RPC to check for transmittable packets. Must be locked by
 *             caller.
 */
void homa_xmit_data(struct homa_rpc *rpc)
	__must_hold(rpc->bucket->lock)
{
	u32 xmit_offset, end;
	int copied;

	while (rpc->state != RPC_DEAD) {
		xmit_offset = rpc->msgout.next_xmit_offset;
#ifndef __STRIP__ /* See strip.py */
		if (xmit_offset == 0 && !READ_ONCE(rpc->msgout.active) &&
		    !homa_tx_activate(rpc))
			break;
#endif /* See strip.py */

		/* Pairs with smp_store_release in homa_tx_copy_from_user. */
		copied = smp_load_acquire(&rpc->msgout.copied_from_user);
#ifndef __STRIP__ /* See strip.py */
		if (xmit_offset >= rpc->msgout.granted) {
			tt_record3("homa_xmit_data stopping at offset %d for id %u: granted is %d",
				   xmit_offset, rpc->id, rpc->msgout.granted);
			break;
		}
#endif /* See strip.py */

#ifndef __STRIP__ /* See strip.py */
		if (xmit_offset < rpc->msgout.unscheduled)
			end = rpc->msgout.unscheduled;
		else
			end = rpc->msgout.length;
#else /* See strip.py */
		if (xmit_offset >= rpc->msgout.length)
			break;
		end = rpc->msgout.length;
#endif /* See strip.py */

#ifndef __STRIP__ /* See strip.py */
		/* Don't transmit if there isn't enough data available to fill
		 * a maximum-size packet, unless we can't actually send a
		 * full-size packet now anyway (e.g., we're at the end of
		 * the message or remaining unscheduled data doesn't fill a
		 * max packet).
		 */
		if (xmit_offset + rpc->msgout.max_gso_data > copied &&
		    copied < rpc->msgout.length &&
		    !(xmit_offset < rpc->msgout.unscheduled &&
		      copied >= rpc->msgout.unscheduled))
			break;
#else /* See strip.py */
		if (xmit_offset + rpc->msgout.max_gso_data > copied &&
		    copied < rpc->msgout.length)
			break;
#endif /* See strip.py */
		homa_tx_skb_send(rpc, xmit_offset, &end);
#ifndef __STRIP__ /* See strip.py */
		if (homa_is_client(rpc->id)) {
			INC_METRIC(client_request_bytes_done, end - xmit_offset);
			INC_METRIC(client_requests_done,
				   rpc->msgout.next_xmit_offset ==
				   rpc->msgout.length);
		} else {
			INC_METRIC(server_response_bytes_done,
				   end - xmit_offset);
			INC_METRIC(server_responses_done,
				   rpc->msgout.next_xmit_offset ==
				   rpc->msgout.length);
		}
#endif /* See strip.py */
	}

#ifndef __STRIP__ /* See strip.py */
	/* If the message has been fully transmitted, must clean up info
	 * related to active messages (there could still be packets queued
	 * in homa_qdisc, but their high SRPT priority will get them out soon).
	 */
	if (READ_ONCE(rpc->msgout.active) &&
	    rpc->msgout.next_xmit_offset >= rpc->msgout.length)
		homa_tx_active_cleanup(rpc);
#endif /* See strip.py */
}

#ifndef __STRIP__ /* See strip.py */
/**
 * homa_tx_precedes() - Determine which of two RPCs has higher SRPT
 * priority for transmission (ties go to the older message).
 * @rpc1:    RPC to compare.
 * @rpc2:    RPC to compare; must be different from @rpc1.
 * Return:   True if @rpc1 should be transmitted before @rpc2, false if
 *           @rpc2 should be transmitted before @rpc1.
 */
bool homa_tx_precedes(struct homa_rpc *rpc1, struct homa_rpc *rpc2)
{
	int left1 = rpc1->msgout.length - rpc1->msgout.next_xmit_offset;
	int left2 = rpc2->msgout.length - rpc2->msgout.next_xmit_offset;

	if (left1 != left2)
		return left1 < left2;
	return rpc1->msgout.init_time < rpc2->msgout.init_time;
}

/**
 * homa_tx_activate() - Invoked before transmitting the first packet of an
 * outgoing message. Decides whether the message can become active now,
 * given homa->max_active_sched_tx.
 * @rpc:     RPC whose outgoing message is about to start transmission.
 *           Must be locked by caller.
 * Return:   True means the message may be transmitted now; false means
 *           it must not be transmitted (@rpc has been queued and will be
 *           transmitted later).
 */
bool homa_tx_activate(struct homa_rpc *rpc)
	__must_hold(rpc->bucket->lock)
{
	struct homa *homa = rpc->hsk->homa;
	struct homa_rpc *other;
	bool result = true;

	/* Limits apply only to messages that need grants. */
	if (rpc->msgout.unscheduled >= rpc->msgout.length)
		return true;

	spin_lock_bh(&homa->tx_lock);
	if (rpc->msgout.active)
		goto done;
	if (homa->tx_num_active < homa->max_active_sched_tx &&
	    list_empty(&homa->tx_inactive_rpcs)) {
		WRITE_ONCE(rpc->msgout.active, true);
		homa->tx_num_active++;
		tt_record2("homa_tx_activate made id %d active, tx_num_active %d",
			   rpc->id, homa->tx_num_active);
		goto done;
	}
	result = false;
	if (!list_empty(&rpc->tx_inactive_links))
		goto done;
	list_for_each_entry(other, &homa->tx_inactive_rpcs,
			    tx_inactive_links) {
		if (homa_tx_precedes(rpc, other))
			break;
	}
	list_add_tail(&rpc->tx_inactive_links, &other->tx_inactive_links);
	tt_record3("homa_tx_activate deferred id %d, length %d, tx_num_active %d",
		   rpc->id, rpc->msgout.length, homa->tx_num_active);

	/* Room may exist if tx_activate_work hasn't run yet; it will choose
	 * the best inactive message.
	 */
	if (homa->tx_num_active < homa->max_active_sched_tx)
		queue_work(system_bh_wq, &homa->tx_activate_work);

done:
	spin_unlock_bh(&homa->tx_lock);
	return result;
}

/**
 * homa_tx_active_cleanup() - Invoked when an outgoing message has been
 * completely transmitted or its RPC has ended. If the message was active,
 * it no longer counts against homa->max_active_sched_tx; if it was waiting,
 * it is removed from homa->tx_inactive_rpcs. It is safe to invoke this
 * multiple times for the same RPC.
 * @rpc:     RPC whose outgoing message is finished. The caller must ensure
 *           that the RPC cannot be freed during this call (e.g., by
 *           locking it), but need not lock it.
 */
void homa_tx_active_cleanup(struct homa_rpc *rpc)
{
	struct homa *homa = rpc->hsk->homa;

	if (!READ_ONCE(rpc->msgout.active) &&
	    list_empty_careful(&rpc->tx_inactive_links))
		return;

	spin_lock_bh(&homa->tx_lock);
	list_del_init(&rpc->tx_inactive_links);
	if (rpc->msgout.active) {
		WRITE_ONCE(rpc->msgout.active, false);
		homa->tx_num_active--;
		tt_record2("homa_tx_active_cleanup released id %d, tx_num_active %d",
			   rpc->id, homa->tx_num_active);
		if (!list_empty(&homa->tx_inactive_rpcs))
			queue_work(system_bh_wq, &homa->tx_activate_work);
	}
	spin_unlock_bh(&homa->tx_lock);
}

/**
 * homa_tx_activate_worker() - Invoked through the work queue mechanism to make
 * messages in homa->tx_inactive_rpcs active, while there is room for them,
 * and start their transmission.
 * @work:    The tx_activate_work field of a struct homa.
 */
void homa_tx_activate_worker(struct work_struct *work)
{
	struct homa *homa = container_of(work, struct homa, tx_activate_work);
	struct homa_rpc *rpc;

	while (1) {
		spin_lock_bh(&homa->tx_lock);
		if (list_empty(&homa->tx_inactive_rpcs) ||
		    homa->tx_num_active >= homa->max_active_sched_tx) {
			spin_unlock_bh(&homa->tx_lock);
			break;
		}
		rpc = list_first_entry(&homa->tx_inactive_rpcs,
				       struct homa_rpc, tx_inactive_links);
		list_del_init(&rpc->tx_inactive_links);
		WRITE_ONCE(rpc->msgout.active, true);
		homa->tx_num_active++;
		tt_record2("homa_tx_activate_worker made id %d active, tx_num_active %d",
			   rpc->id, homa->tx_num_active);

		/* Being in tx_inactive_rpcs kept the RPC from being freed;
		 * need a reference to keep it alive once tx_lock is released.
		 */
		homa_rpc_hold(rpc);
		spin_unlock_bh(&homa->tx_lock);

		homa_rpc_lock(rpc);
		/* If the RPC ended after leaving tx_inactive_rpcs,
		 * homa_rpc_end may have missed the active flag.
		 */
		if (rpc->state == RPC_DEAD)
			homa_tx_active_cleanup(rpc);
		else
			homa_xmit_data(rpc);
		homa_rpc_unlock(rpc);
		homa_rpc_put(rpc);
	}
}
#endif /* See strip.py */

/**
 * homa_resend_data() - This function is invoked as part of handling RESEND
 * requests. It retransmits the packet(s) containing a given range of bytes
 * from a message.
 * @rpc:      RPC for which data should be resent. Must be locked by caller.
 * @start:    Offset within @rpc->msgout of the first byte to retransmit.
 * @end:      Offset within @rpc->msgout of the byte just after the last one
 *            to retransmit.
 */
void homa_resend_data(struct homa_rpc *rpc, int start, int end)
	__must_hold(rpc->bucket->lock)
{
	u32 offset, pkt_end;

	for (offset = start; offset < end; offset = pkt_end) {
		/* Force a single segment per retransmitted packet so that
		 * every resent segment gets its own header, with an
		 * accurate retransmit flag and ack (see homa_tx_skb_alloc,
		 * which only populates those fields for the first segment
		 * of a GSO packet).
		 */
		pkt_end = min_t(u32, end, offset + rpc->msgout.max_seg_data);
		homa_tx_skb_send(rpc, offset, &pkt_end);
		INC_METRIC(resent_packets, 1);
		if (rpc->state == RPC_DEAD)
			break;
	}
}

/**
 * homa_rpc_tx_end() - Return the offset of the first byte in an
 * RPC's outgoing message that has not (with high probability) been
 * passed to the NIC (i.e. offsets beyond this point have not been
 * passed to homa_udp_xmit or are deferred in homa_qdisc).
 * @rpc:    RPC to check
 * Return:  See above. If the message has been fully transmitted then
 *          rpc->msgout.length is returned.
 */
int homa_rpc_tx_end(struct homa_rpc *rpc)
{
#ifndef __STRIP__ /* See strip.py */
	int deferred;

	deferred = homa_qdisc_deferred_offset(rpc);
	if (deferred >= 0)
		return deferred;
#endif /* See strip.py */
	return rpc->msgout.next_xmit_offset;
}
