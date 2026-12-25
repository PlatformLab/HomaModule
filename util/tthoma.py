#!/usr/bin/python3

# Copyright (c)2023 Homa Developers
# SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

"""
This script analyzes time traces gathered from Homa in a variety of ways.
Invoke with the --help option for documentation.
"""

from __future__ import annotations
from collections import defaultdict, deque
from collections.abc import Collection
import copy
from functools import cmp_to_key
from glob import glob
import heapq
import itertools
from io import StringIO
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from optparse import OptionParser
import math
from operator import itemgetter, add
import os
from pathlib import Path
import re
from socket import NI_NUMERICHOST
from statistics import stdev
import string
import sys
import tempfile
import textwrap
import time
from typing import Any

# Placeholder type for things with complex structure so the type annotation
# has been left as a TODO.
TypeToDo = Any

# This global variable holds information about every RPC from every trace
# file; it is created by AnalyzeRpcs. There is a separate entry for the
# client side and the server side of each RPC. Keys are RPC ids, values are
# dictionaries of info about that RPC, with the following elements (some
# elements may be missing if the RPC straddled the beginning or end of the
# timetrace):
# found:             Last time when homa_wait_* found the RPC
# gro_core:          Core that handled GRO processing for this RPC
# gro_data_pkts:     List of packets processed by GRO for this RPC, sorted
#                    in order of 'gro'
# gro_grant_pkts:    List of all incoming grant packets processed by GRO
# handoff:           Last time when RPC was handed off to waiting thread
# id:                RPC's identifier
# in_length:         Size of the incoming message, in bytes, or None if unknown
# nic_data_pkts:     List of packets handed off to the NIC for this RPC, sorted
#                    in order of 'nic'
# node:              'node' field from the trace file where this RPC appeared
#                    (name of trace file without extension)
# out_length:        Size of the outgoing message, in bytes
# peer:              Address of the peer host
# port:              Port of the socket the RPC belongs to.
# queued:            Last time when RPC was added to ready queue (no
#                    waiting threads). At most one of 'handoff' and 'queued'
#                    will be present.
# resend_rx:         List of <time, offset, length> tuples for all incoming
#                    RESEND packets
# resend_tx:         List of <time, offset> tuples for RESEND packets sent
#                    for the incoming message
# retransmits:       One entry for each packet retransmitted; maps from offset
#                    to <time, length> tuple
# softirq_data_pkts: List of all incoming data packets processed by SoftIRQ,
#                    sorted in order of 'softirq'
# softirq_grant_pkts:List of all incoming grant packets processed by SoftIRQ
# recvmsg_done:      Time when homa_recvmsg returned
# rx_live:           Range of times [start, end] when the incoming message
#                    was in the process of being received. Starts when first
#                    homa_sendmsg is called on sender, ends when home_recvmsg
#                    returns. Missing if rx not live during trace.
# sendmsg:           Time when homa_sendmsg was invoked
# send_data_pkts:    List of outgoing data packets, sorted in order of
#                    'xmit'. This includes only TSO packets, not segments
#                    generated from them (i.e. the packets will include a
#                    'tso_length' field).
# send_grant_pkts:   List of all outgoing grant packets
# tx_live:           Range of times [start, end] when the outgoing message was
#                    partially transmitted. Starts when homa_sendmsg is called,
#                    ends when last data packet is transmitted by the NIC.
#                    Missing if tx isn't live during the trace.
# udp_xmits:         Dictionary mapping from offset to udp_xmit time for
#                    that offset. Only contains entries for offsets where
#                    the udp_xmit record has been seen but not send_data
# unsched:           # of bytes of unscheduled data in the incoming message
# end:               Time when the RPC was passed to homa_rpc_end
#
# The following fields will be present if homa_rpc_log_active_tt was invoked
# when the timetraces were frozen; they reflect the RPC's state at the end
# of the trace.
# stats_time:        Time when the information below was recorded
# remaining:         # of bytes in the incoming message still to be received
# granted:           # of bytes granted for the incoming message
# sent:              # of bytes that have been sent for the outgoing message
#                    as of the end of the trace
# active_ix:         RPC's location in array of grantable RPCs or -1 if not
#                    in grantable_rpcs
class RpcDict(dict):
    def __missing__(self, id):
        new_rpc = {'node': Dispatcher.cur_trace['node'],
            'gro_data_pkts': [],
            'gro_grant_pkts': [],
            'id': id,
            'in_length': None,
            'nic_data_pkts': [],
            'softirq_data_pkts': [],
            'softirq_grant_pkts': [],
            'send_data_pkts': [],
            'send_grant_pkts': [],
            'udp_xmits': {},
            'resend_rx': [],
            'resend_tx': [],
            'retransmits': {}
        }
        self[id] = new_rpc
        return new_rpc
rpcs = RpcDict()

# Largest amount of unscheduled data seen any message; set by AnalyzeRpcs.
max_unsched = 0

# This global variable holds information about all of the traces that
# have been read. Maps from the 'node' fields of a trace to a dictionary
# containing the following values:
# file:         Name of file from which the trace was read
# line:         The most recent line read from the file
# node:         The last element of file, with extension removed; used
#               as a host name in various output
# first_time:   Time of the first event read for this trace
# last_time:    Time of the last event read for this trace
# elapsed_time: Total time interval covered by the trace
# records:      Number of trace records in the file
traces = {}

# IP address -> node name. Computed by AnalyzeRpcs and AnalyzePackets.
# A single node may be in the table twice, once using the full 4-byte
# IP address, such as "0xa000105", which is available for Homa packets,
# and once using only the low-order two bytes (e.g. "0x0105") which is
# all that is available in TCP packets.
ip_to_node = {}

# This variable holds information about every data packet in the traces.
# it is created by AnalyzePackets. Packets sent with TSO can turn into
# multiple entries in this dictionary, one for each received packet. Keys
# have the form id:offset where id is the RPC id on the sending side and
# offset is the offset in message of the first byte of the packet. Each
# value is a dictionary containing the following fields (some may not
# be present, depending on which events were present in the traces):
# type:         Packet type: always 'data'
# xmit:         Time when udp_xmit was invoked
# qdisc_defer:  If the packet was deferred by homa_qdisc, gives the
#               time when the deferral decision was made. This field
#               exists only for packets that were deferred.
# qdisc_xmit:   Time when homa_qdisc requeued a packet that was deferred
#               because of NIC queue length (only present for deferred
#               packets)
# xmit2:        qdisc_xmit if it exists, otherwise xmit: a time when Homa
#               has decided to transmit the packet (after any Homa queuing).
# nic:          Time when packet was handed off to the NIC (if available)
# gro:          Time when GRO received the packet
# softirq:      Time when homa_softirq processed the packet
# copied:       Time when packet data was copied to user space on receiver
# free:         Time when skb was freed on receiver
# id:           RPC id on the sender
# offset:       Offset of the data in the packet within its message
# length:       # bytes of message data in the received packet
# tso_length:   # bytes of message data in the sent packet. For TSO packets,
#               which are divided into multiple segments, only the first
#               segment will have this field, and it will give the TSO length
#               (before segmentation). This may be an overestimate for the
#               last packet of a message if the message size isn't known.
# segments:     This field will be present in the first packet of each
#               TSO packet (the one with tso_length set); it will be a
#               list of all the other segments deriving from the same
#               TSO packet.
# msg_length:   Total number of bytes in the message, or None if unknown
# pacer:        If this field exists it has the value True and it means that
#               this is a TSO packet that was transmitted by the pacer
# priority:     Priority at which packet was transmitted
# tx_node:      Name of node from which the packet was transmitted or empty
#               string if unknown (always valid if xmit is present)
# tx_core:      Core on which udp_xmit was invoked
# tx_qid:       NIC channel on which packet was transmitted
# tx_queue:     Hex address of queue corresponding to tx_qid, if known
# rx_node:      Name of node on which packet was received or empty string
#               if unknown
# gro_core:     Core on which homa_gro_receive was invoked
# softirq_core: Core on which SoftIRQ processed the packet
# free_tx_skb:  Time when NAPI released the skb on the sender, which can't
#               happen until the packet has been fully transmitted.
# retransmits:  A list with one entry for each time the packet was
#               retransmitted. The entry is a dictionary with the same
#               fields as a packet (though many may be omitted). There will
#               be an entry "retrans" that gives the time of the trace
#               record declaring retransmission. If there are no retransmits,
#               this will be an empty list.
class PacketDict(dict):
    def __missing__(self, key):
        id_str, offset_str = key.split(':')
        self[key] = {'type': 'data', 'id': int(id_str),
                'offset': int(offset_str), 'retransmits': [],
                'rx_node': '', 'segments': []}
        return self[key]
packets = PacketDict()

# offset -> True for each offset that has occurred in a received data packet;
# filled in by AnalyzePackets and AnalyzeRpcs.
recv_offsets = {}

# This variable holds information about every GRANT packet in the traces.
# It is created by AnalyzePackets. Keys have the form id:offset where id is
# the RPC id on the sending side and offset is the offset in message of
# the first byte of the packet. Each value is a dictionary containing
# the following fields:
# type:         Packet type: always 'grant'
# xmit:         Time when udp_xmit was invoked
# nic:          Time when the the packet was handed off to the NIC
# gro:          Time when GRO received (the first bytes of) the packet
# gro_core:     Core on which homa_gro_receive was invoked
# softirq:      Time when homa_softirq processed the packet
# softirq_core: Core on which SoftIRQ processed the packet
# free_tx_skb:  Time when NAPI released the skb on the sender, which can't
#               happen until the packet has been transmitted.
# tx_qid:       NIC channel on which packet was transmitted
# tx_node:      Node that sent grant, or empty string if unknown
# rx_node:      Node that received grant, or empty string if unknown
# id:           Id of the RPC on the node that sent the grant
# offset:       Offset specified in the grant
# increment:    How much previously ungranted data is covered by this grant;
#               0 if the traces don't contain info about the previous grant
class GrantDict(dict):
    def __missing__(self, key):
        id_str, offset_str = key.split(':')
        self[key] = {'type': 'grant', 'id': int(id_str),
                'offset': int(offset_str), 'increment': 0}
        return self[key]
grants = GrantDict()

# This variable holds information about every TCP packet in the traces.
# It is created by AnalyzePackets. See get_tcp_packet for details on the keys
# used to look up packets. Each value is a dictionary containing the following
# fields:
# type:         Packet type: always 'tcp'
# source:       Hex string identifying source port for the packet: lower 16
#               bits are port number, upper 16 bits are low-order 16-bits of
#               IPv4 address
# dest:         Destination port for the packet; same format as source.
# length:       # bytes of message data in the received packet
# seq_ack:      If length is non-zero then this is the sequence number of
#               the first byte of data in the packet; otherwise it is the
#               acknowledgment sequence number.
# tso_length:   The number of data bytes in the packet (before TSO). This
#               field is not present in packets that are generated by TSO.
# segments:     This field will be present in the first packet of each
#               TSO packet (the one with tso_length set); it will be a
#               list of all the other segments deriving from the same
#               TSO packet.
# total_length: Total length of the packet, including IP and TCP headers
# xmit:         Time when udp_xmit was invoked for the packet
# xmit2:        qdisc_xmit if it exists, otherwise xmit: a time when Homa
#               has decided to transmit the packet (after any Homa queuing)
# tx_core:      Core on which udp_xmit was invoked for the packet
# qdisc_xmit:   Time when homa_qdisc requeued a packet that was deferred
#               because of NIC queue length (only present for deferred
#               packets)
# nic:          Time when the the packet was handed off to the NIC
# free_tx_skb:  Time when NAPI released the skb on the sender, which can't
#               happen until the packet has been fully transmitted.
# gro:          Time when GRO received the packet
# softirq:      Time when SoftIRQ received the packet
# tx_node:      Node that sent the packet (corresponds to saddr), or empty
#               string if unknown
# tx_qid:       NIC channel on which packet was transmitted
# rx_node:      Node that received the packet (corresponds to daddr), or empty
#               string if unknown
# retransmits:  Always empty (for compatibility with Homa packets)
tcp_packets = {}

# This variable holds information about every identifiable RPC sent via
# TCP in the traces. It is created by the tcp_rpcs analyzer. Keys are
# unique identifiers for RPCs in the form 'client server req_seq' with
# the meanings described below. Each value is a dictionary with the following
# entries:
# client:        Client port: hex string whose low 16 bits are the port number,
#                high 16 bits are the low-order bits of the client's IP address
# server:        Server port (same format as client)
# slot:          Slot allocated by cp_node on the client for the message;
#                used to differentiate concurrent RPCs between the same
#                client and server ports
# req_send:      Time when tcp_sendmsg was invoked for the first bytes of
#                the request
# req_seq:       Sequence number of the first byte of the request message
# req_length:    Size of the request message in bytes
# req_end_seq:   req_seq + req_length
# req_pkts:      List of request packets, in the order sent. Includes only
#                data packets
# req_recvd:     Time when tcp_recvmsg returned on the server
# resp_send:     Time when tcp_sendmsg was invoked for the first bytes of
#                the response
# resp_seq:      Sequence number of the first byte of the response message
# resp_length:   Size of the response message in bytes
# resp_end_seq:  resp_seq + resp_length
# resp_pkts:     List of response packets, in the order sent. Includes only
#                data packets
# resp_recvd:    Time when tcp_recvmsg returned on the client (RPC complete)
tcp_rpcs = {}

# Node -> list of intervals for that node. Created by the intervals analyzer.
# Each interval contains information about a particular time range, including
# things that happened during that time range and the state of the node at
# the end of the period. The list entry for each interval is a dictionary with
# the following fields:
# time:           Ending time of the interval (integer usecs); this time is
#                 included in the interval
# rpcs_live:      Number of live RPCs for which this node is the client
# tx_live_req:    Number of outgoing request messages with unsent data as
#                 of the end of the interval
# tx_live_resp:   Number of outgoing response messages with unsent data as
#                 of the end of the interval
# tx_starts:      Number of new outgoing messages that started in the interval
# tx_pkts:        Number of data packets passed to udp_xmit during the interval
#                 (or requeued by homa_qdisc after deferral)
# tx_bytes:       Number of bytes of data passed to udp_xmit during the interval
#                 (or requeued by homa_qdisc after deferral)
# tx_nic_pkts:    Number of data packets passed to the NIC during the interval
# tx_nic_bytes:   Number of bytes of data passed to the NIC during the interval
# tx_in_nic:      Number of bytes of data that have been passed to the NIC
#                 but not yet returned via the tx completion queue, as of the
#                 end of the interval
# tx_in_nic2:     Same as tx_in_nic except excludes bytes that have been
#                 received at target; provides a tighter (over)estimate of
#                 "bytes that are queued in the NIC but have not yet been
#                 transmitted"
# pkts_in_nic2:   The number of packets associated with tx_in_nic2
# tx_in_nic_qx:   Same as tx_in_nic2 except only counts bytes in a particular
#                 tx queue (given by the --tx-qid option, default 0).
# tx_nic_rx:      Number of bytes of data that have been received by the
#                 destination but their packet buffers haven't been returned
#                 from the NIC via the completion queue, as of the end of
#                 the interval
# tx_qdisc:       Bytes of data that have been passed to udp_xmit but not
#                 yet passed to the NIC, as of the end of the interval (large
#                 numbers probably due to qdisc)
# tx_q:           Estimate of the number of unsent bytes in the NIC (based
#                 on when packets passed to the NIC if available, otherwise
#                 when passed to udp_xmit)
# tx_gro_bytes    Bytes of data from this node received by GRO on other nodes
#                 during the interval
# tx_free_bytes:  Bytes of data freed after NIC notified tx completion
# tx_max_free:    Largest value of pkt['free_tx_skb'] - pkt['nic'] for a
#                 packet passed to NIC in this interval (0 if no packets freed)
# tx_min_free:    Smallest value of pkt['free_tx_skb'] - pkt['nic'] for a
#                 packet passed to NIC in this interval (0 if no packets freed)
# tx_max_gro_free:Largest value of pkt['gro'] - pkt['free_tx_skb'] for any
#                 segment of a packet passed to NIC in this interval (None if
#                 no packets freed)
# tx_min_gro_free:Smallest value of pkt['gro'] - pkt['free_tx_skb'] for any
#                 segment of a packet passed to NIC in this interval (None if
#                 no packets freed)
# tx_grants:      Number of outgoing messages with bytes that have been
#                 explicitly granted but not yet passed to NIC
# tx_grant_xmit:  Bytes of grant that have been passsed to udp_xmit but not yet
#                 received by GRO, as of the end of the interval
# tx_grant_gro:   Bytes of grant that have been received by GRO but not SoftIRQ,
#                 as of the end of the interval
# tx_grant_avl:   Bytes of grant that have been received by SoftIRQ but not
#                 yet passed to the NIC, as of the end of the interval
# tx_new_grants:  Bytes of grants that became available at SoftIRQ level
#                 during the interval
#
# rx_starts:      Number of new incoming messages whose first packet was
#                 transmitted by the sender in the interval
# rx_live:        Number of incoming messages that have been partially
#                 transmitted and/or received as of the end of the interval
# rx_pkts:        Number of data packets received by GRO during the interval
# rx_bytes:       Number of bytes of data received by GRO during the interval
# rx_grantable:   Number of incoming RPCs that have not been fully granted
# rx_granted:     Bytes of grant that have been transmitted, but for which
#                 corresponding data has not been passed to NIC
# rx_data_xmit:   Number of bytes of data that have been passed to udp_xmit by
#                 the sender but not yet received by GRO, as of the end of
#                 the interval
# rx_data_qdisc:  Number of bytes of data that have been passed to udp_xmit
#                 by the sender but haven't actually been handed off to
#                 the NIC (they are queued in qdisc).
# rx_overdue:     Number of bytes of data that were transmitted by the NIC
#                 at least 100 us ago but haven't yet been seen by GRO
# rx_data_gro:    Number of bytes of data that have been received by GRO
#                 but not SoftIRQ, as of the end of the interval
# rx_new_grants:  Number of bytes of additional grants passed to udp_xmit
#                 during the interval
#
# The following fields are present only if the buffers analyzer is used.
# They count bytes of incoming packet data (including headers) for this node
# that are queued somewhere in the network between 'nic' and 'gro'.
# q_homa_unsched: Bytes from unscheduled Homa packets
# q_homa_sched:   Bytes from scheduled Homa packets
# q_homa_grant:   Bytes from Homa grant packets
# q_tcp:          Bytes from TCP packets
#
# The following fields are present only if the grants analyzer is used:
# rx_grants:      Number of incoming RPCs with outstanding grants
# rx_grant_bytes: Total bytes of data in outstanding grants for incoming RPCs
# rx_grant_info:  Formatted text describing incoming RPCs with oustanding grants
#                 as of the end of the interval
# tx_grant_info:  Formatted text describing outgoing RPCs with available grants
#                 as of the end of the interval
intervals = None

# Node (src) -> dictionary of
#    Node(dst) -> minimum observed latency (from packet "nic" to "gro")
#                 among all data and grant packets sent from src to dst.
#                 A value of math.inf means there were no packets between
#                 the hosts.
# This structure is created only if the "minlatency" analyzer is active.
min_latency = {}

# Dispatcher used to parse the traces.
dispatcher = None

# Total bytes in an IPv4 header
ipv4_hdr_length = 20

# Total bytes in a UDP header.
udp_hdr_length = 8

# Total header bytes in a Homa data packet, including Homa header, UDP
# header and IP header.
data_hdr_length = 34 + udp_hdr_length + ipv4_hdr_length

# Total bytes in a Homa grant packet, including UDP and IP headers (assume
# IPv4).
grant_pkt_length = 18 + udp_hdr_length + ipv4_hdr_length

# Total header bytes in a TCP packet (TCP and IP headers, assuming IPv4).
tcp_hdr_length = ipv4_hdr_length + 20

# Various color values for plotting:
color_red = '#c00000'
color_blue = '#1f77b4'
color_brown = '#844f1a'
color_green = '#00b050'

def add_to_intervals(node: str, start: float, end: float, key: str,
        delta: float) -> None:
    """
    Find all of the intervals for node whose end times overlap the range
    (start, end], then add delta to the key entry for each of those intervals.
    """

    global intervals, options
    node_intervals = intervals[node]
    t0 = node_intervals[0]['time'] - options.interval
    if start < t0:
        first = 0
    else:
        first = int((start - t0)/options.interval)
    for interval in node_intervals[first:]:
        if interval['time'] > end:
            break
        interval[key] += delta

def avg(data: list[int | float]) -> float:
    """
    Return the average of all the items in data, or 0 if data is empty.
    """
    return sum(data) / len(data) if data else 0

def bytes_to_usec(bytes: int) -> float:
    """
    Compute how long many microseconds it takes to transmit a given number of
    bytes, assuming a network speed equal to the --gbps option.
    """
    global options

    return (bytes*8) / (options.gbps * 1000)

def cmp_pkts(p1: dict[str, Any], p2: dict[str, Any], field: str) -> int:
    """
    Compute a sorting order among packets to print, using a given field
    of the packets (which contains a time value), which may not be present.
    """

    if field in p1:
        if field in p2:
            return p1[field] - p2[field]
        else:
            return 1
    elif field in p2:
        return -1
    if p1['id'] != p2['id']:
        return p1['id'] - p2['id']
    return p1['offset'] - p2['offset']

def dict_avg(data: list[dict[str, Any]], key: str) -> float:
    """
    Given a list of dictionaries, return the average of the elements
    with the given key.
    """
    count = 0
    total = 0.0
    for item in data:
        if (key in item) and (item[key] != None):
            total += item[key]
            count += 1
    if not count:
        return 0
    return total / count

def div_safe(num: int | float, denom: int | float) -> float:
    if denom != 0:
        return num/denom
    else:
        return 0

def list_avg(data: list[list[int | float]], index: int) -> float:
    """
    Given a list of lists, return the average of the index'th elements
    of the lists.
    """
    if len(data) == 0:
        return 0
    total = 0
    for item in data:
        total += item[0]
    return total / len(data)

def extract_num(s: str) -> int | None:
    """
    If the argument contains an integer number as a substring,
    return the number. Otherwise, return None.
    """
    match = re.match('[^0-9]*([0-9]+)', s)
    if match:
        return int(match.group(1))
    return None

def filter_rpcs(rpcs: list[dict[str, Any]], msglen: Any = None,
        rpc_start: Any = None, rtt: Any = None) -> list[dict[str, Any]]:
    """
    Returns a list of all the Homa RPCs that match a set of command-line
    options
    rpcs:      List of RPCs to filter (must be entries in rpcs); only
               client-side RPCs are considered
    msglen:    If not None, filter on msglen (see --msglen arg)
    rpc_start: If not None, filter on RPC start time (see --rpc-start arg)
    rtt:       If not None, filter on round-trip time (see --rtt arg)
    """
    if msglen != None:
        min_length, max_length = get_range(msglen,
                option_name='--msglen', one_value=True)
        if max_length == None:
            max_length = min_length
            min_length = 0
    if rpc_start != None:
        min_start, max_start = get_range(rpc_start,
                parse_float=True, option_name='--rpc-start')
    if rtt != None:
        min_rtt, max_rtt = get_range(rtt, parse_float = True,
                option_name='--rtt')

    result = []
    for rpc in rpcs:
        if rpc['id'] & 1:
            continue
        if msglen != None:
            if not 'out_length' in rpc:
                continue
            length = rpc['out_length']
            if length < min_length or length > max_length:
                continue
        if rpc_start != None:
            if not 'sendmsg' in rpc:
                continue
            start = rpc['sendmsg']
            if start < min_start or start > max_start:
                continue
        if rtt != None:
            if not 'sendmsg' in rpc or not 'recvmsg_done' in rpc:
                continue
            rtt = rpc['recvmsg_done'] - rpc['sendmsg']
            if rtt < min_rtt or rtt > max_rtt:
                continue
        result.append(rpc)
    return result

def filter_tcp_rpcs(rpcs: list[dict[str, Any]], msglen: Any = None,
        rpc_start: Any = None, rtt: Any = None) -> list[dict[str, Any]]:
    """
    Returns a list of all the TCP RPCs that match a set of command-line
    options
    rpcs:      List of TCP RPCs to filter (must be entries in tcp_rpcs)
    msglen:    If not None, filter on msglen (see --msglen arg)
    rpc_start: If not None, filter on RPC start time (see --rpc-start arg)
    rtt:       If not None, filter on round-trip time (see --rtt arg)
    """
    if msglen != None:
        min_length, max_length = get_range(msglen,
                option_name='--msglen', one_value=True)
        if max_length == None:
            max_length = min_length
            min_length = 0
    if rpc_start != None:
        min_start, max_start = get_range(rpc_start,
                parse_float=True, option_name='--rpc-start')
    if rtt != None:
        min_rtt, max_rtt = get_range(rtt, parse_float = True,
                option_name='--rtt')

    result = []
    for rpc in rpcs:
        if msglen != None:
            if not 'req_length' in rpc:
                continue
            length = rpc['req_length']
            if length < min_length or length > max_length:
                continue
        if rpc_start != None:
            if not 'req_send' in rpc:
                continue
            start = rpc['req_send']
            if start < min_start or start > max_start:
                continue
        if rtt != None:
            if not 'req_send' in rpc or not 'resp_recvd' in rpc:
                continue
            rtt = rpc['resp_recvd'] - rpc['req_send']
            if rtt < min_rtt or rtt > max_rtt:
                continue
        result.append(rpc)
    return result

def gbps(bytes: int, usecs: float) -> float:
    """
    Compute the data rate in Gbps for data transmitted or received in
    an interval.

    bytes:   Number of bytes transferred
    usecs:   Amount of time (microseconds) during which the transfer happened
    """
    global options

    return ((bytes*8)/usecs)*1e-3

def get_first_interval_end(node: str | None = None) -> float:
    """
    Used when writing out data at regular intervals during the traces.
    Returns the end time of the first interval that contains any trace data.

    node:   Name of a node: if specified, returns the first interval that
            contains data for this node; otherwise returns the first interval
            that contains data for any node
    """
    global traces, options

    if node == None:
        start = get_first_time()
    else:
        start = traces[node]['first_time']
    interval_end = int(start)//options.interval * options.interval
    if interval_end < start:
        interval_end += options.interval
    return interval_end

def get_first_end() -> float:
    """
    Return the earliest time at which any of the traces ends (i.e. the last
    time that is present in all of the trace files).
    """
    earliest = 1e20
    for trace in traces.values():
        last = trace['last_time']
        if last < earliest:
            earliest = last
    return earliest

def get_first_time() -> float:
    """
    Return the earliest event time across all trace files.
    """
    earliest = 1e20
    for trace in traces.values():
        first = trace['first_time']
        if first < earliest:
            earliest = first
    return earliest

def get_granted(rpc: dict[str, Any], time: float) -> int | None:
    """
    Returns the offset of the last grant sent for an RPC as of a given time,
    or None if no data available.
    """
    max_offset = -1
    for pkt in rpc['send_grant_pkts']:
        t = pkt['xmit']
        offset = pkt['offset']
        if (t < time) and (offset > max_offset):
            max_offset = offset
    if max_offset >= 0:
        return max_offset
    return None

def get_hdr_length(pkt: dict[str, Any], tx: bool = True) -> int:
    """
    Returns the total amount of header data for a packet (i.e. everything
    except message data).
    pkt:    A packet (either Homa data, Homa grant, or TCP)
    tx:     If true, compute the total headers for the transmitted packet,
            which can include multiple segments for TSO frames. If false,
            compute the header for the (single) received packet.
    """
    global data_hdr_length, grant_pkt_length, tcp_hdr_length

    pkt_type = pkt['type']
    if pkt_type == 'data':
        return data_hdr_length * (1 + tx * len(pkt['segments']))
    elif pkt_type == 'tcp':
        return tcp_hdr_length * (1 + tx * len(pkt['segments']))
    elif pkt_type == 'grant':
        return grant_pkt_length
    else:
        return 0

def get_interval(node: str, usecs: float) -> dict[str, Any]:
    """
    Returns the interval dictionary corresponding to the arguments. A
    new interval is created if the desired interval doesn't exist. Returns None
    if the interval ends before the first trace record for the node or starts
    after the last record for the node, or if there is no interval
    information associated with node. The intervals structure must have been
    initialized before this function is called.

    node:     Name of the desired node
    usecs:    Time whose interval is desired. Intervals include their
              ending time but not their starting time
    """
    global intervals, options, traces

    if not node in intervals:
        return None
    data = intervals[node]
    interval_length = options.interval
    first_end = data[0]['time']
    # Adjust time down slightly to ensure that even intervals (e.g. 500.0)
    # end up in the right place.
    i = int((usecs - 1e-5 - (first_end - interval_length)) / interval_length)
    if i < 0 or i >= len(data):
        return None
    return data[i]

def get_last_start() -> float:
    """
    Return the latest time at which any of the traces begins (i.e. the first
    time that is present in all of the trace files).
    """
    latest = -1e20
    for trace in traces.values():
        first = trace['first_time']
        if first > latest:
            latest = first
    return latest

def get_last_time() -> float:
    """
    Return the latest event time across all trace files.
    """
    latest = -1e20
    for trace in traces.values():
        last = trace['last_time']
        if last > latest:
            latest = last
    return latest

def get_max_gro(pkt: dict[str, Any]) -> int | None:
    """
    If pkt is a TSO packet that was divided into multiple segments, returns
    the largest 'gro' from any segment. Otherwise returns pkt['gro'] if it
    exists (result could be None).
    """
    max_gro = 1e-20
    if 'gro' in pkt:
        max_gro = pkt['gro']
    if 'segments' in pkt:
        for seg in pkt['segments']:
            if 'gro' in seg:
                max_gro = max(max_gro, seg['gro'])
    if max_gro == 1e-20:
        return None
    return max_gro

def get_mtu() -> int:
    """
    Returns the amount of message data in a full-size network packet (as
    received by the receiver; GSO packets sent by senders may be larger).
    """

    # Use get_recv_length to do all of the work.
    get_recv_length(0)
    return get_recv_length.mtu

def get_packet(id: int, offset: int) -> dict[str, Any]:
    """
    Returns the entry in packets corresponding to id and offset.
    """
    global packets
    return packets['%d:%d' % (id, offset)]

def get_range(s: str, option_name: str | None = None,
        parse_float:bool = False, one_value:bool = True) -> list[float]:
    """
    Parse a range defined by two endpoints and return the endpoints as a list.
    s:            The input string to parse; may contain either one or
                  two values
    option_name:  If specified, contains the name of the option that was
                  specified as range; used for error messages
    parse_float:  True means parse values as floating-point numbers; False
                  means integers
    one_value:    True means it is OK for s to contain only one value, in
                  which case it is returned as the lower end of the range,
                  with None as the upper end.
    """

    values = s.split()
    if len(values) == 1:
        if not one_value:
            if option_name != None:
                raise Exception('Bad %s spec \'%s\'; must contain two values' %
                        (option_name, s))
            else:
                raise Exception('Bad range spec \'%s\'; must contain two values'
                        % (s))
        min = float(values[0]) if parse_float else int(values[0])
        return [min, None]
    if len(values) == 2:
        min = float(values[0]) if parse_float else int(values[0])
        max = float(values[1]) if parse_float else int(values[1])
        return [min, max]
    if option_name != None:
        raise Exception('Bad %s spec \'%s\'; must be \'value\' or '
                '\'value1 value2\'' % (option_name, s))
    else:
        raise Exception('Bad range spec \'%s\'; must be \'value\' or '
                '\'value1 value2\'' % (s))

def get_recv_length(offset: int, msg_length: int | None = None) -> int:
    """
    Compute the length of a received packet. Uses information collected in the
    recv_offsets global variable, and assumes that all messages use the same
    set of offsets.

    offset:      Offset of the first byte in the packet.
    msg_length:  Total number of bytes in the message, if known. If not
                 supplied, then the last packet in a message may have its
                 length overestimated.
    """
    global recv_offsets
    if len(get_recv_length.lengths) != len(recv_offsets):
        # Must recompute lengths (new offsets have appeared)
        get_recv_length.lengths = {}
        sorted_offsets = sorted(recv_offsets.keys())
        max = 0
        for i in range(len(sorted_offsets)-1):
            length = sorted_offsets[i+1] - sorted_offsets[i]
            if length > max:
                max = length
            get_recv_length.lengths[sorted_offsets[i]] = length
        get_recv_length.lengths[sorted_offsets[-1]] = max
        get_recv_length.mtu = max
    if offset in get_recv_length.lengths:
        length = get_recv_length.lengths[offset]
    else:
        length = get_recv_length.mtu
    if msg_length != None:
        if ((offset + length) > msg_length) or (length == 0):
            length = msg_length - offset
    return length

def get_received(rpc: dict[str, Any], time: float) -> int | None:
    """
    Returns the offset of the byte just after the last one received by
    SoftIRQ for an RPC as of a given time, or None if no data available.
    Assumes that the rpc analyzer has run.
    """
    max_recv = -1
    for pkt in rpc['softirq_data_pkts']:
        t = pkt['softirq']
        recv = pkt['offset'] + pkt['length']
        if (t < time) and (recv > max_recv):
            max_recv = recv
    if max_recv >= 0:
        return max_recv

    # No packets have been received by SoftIRQ
    if ('recvmsg_done' in rpc) and (rpc['recvmsg_done'] < time):
        return rpc['in_length']
    # If there are GRO packets, assume last SoftIRQ packet is the one
    # just before the first GRO packet.
    min_offset = 1e20
    for pkt in rpc['gro_data_pkts']:
        offset = pkt['offset']
        if offset < min_offset:
            min_offset = offset
    if (min_offset < 1e20) and (min_offset > 0):
        return min_offset
    return None

# offset -> max packet length for that offset.
get_recv_length.lengths = {}
# Maximum length for any offset.
get_recv_length.mtu = 0

def get_rpc_node(id: str) -> str:
    """
    Given an RPC id, return the name of the node corresponding
    to that id, or an empty string if a node could not be determined.
    """
    global rpcs, traces, ip_to_node
    if id in rpcs:
        return rpcs[id]['node']
    if id^1 in rpcs:
        rpc = rpcs[id^1]
        if 'peer' in rpc and rpc['peer'] in ip_to_node:
            return ip_to_node[rpc['peer']]
    return ''

def get_sorted_nodes() -> list[str]:
    """
    Returns a list of node names ('node' value from traces), sorted
    by node number if there are numbers in the names, otherwise
    sorted alphabetically.
    """
    global traces

    # We cache the result to avoid recomputing
    if get_sorted_nodes.result != None:
        return get_sorted_nodes.result

    get_sorted_nodes.result = sort_nodes(traces.keys())
    return get_sorted_nodes.result
get_sorted_nodes.result = None

def get_tcp_node(addr_port: str) -> str:
    """
    Return the name of the node corresponding to the argument, or None
    if no corresponding node could be found.
    addr_port:     A hex string used in TCP timetrace entries: the lower
                   16 bits are a port number and the upper 16 bits are
                   the low 16 bits of a node's IP address.
    """
    global ip_to_node

    key = addr_port[:-4]
    if key in ip_to_node:
        return ip_to_node[key]
    return None

def get_tcp_packet(source: str, dest: str, data_bytes: int,
        seq_ack: int) -> dict[str, Any]:
    """
    Returns the entry in tcp_packets corresponding to the arguments. Creates
    a new packet if it doesn't already exist.

    source:     Hex string identifying source for packet; lower 16 bits are
                port number, upper 16 bits are low-order 16-bits of IP address
    dest:       Hex string identifying destination for packet; same format
                as source
    data_bytes: Amount of payload data in the packet
    seq_ack:    Packet sequence number if data_bytes != 0, otherwise
                ack sequence number from packet
    """
    global tcp_packets

    # Distinguish data packets (those where data_bytes is nonzero) from
    # packets that are purely acknowledgments (data_bytes is zero).
    if data_bytes != 0:
        key = f'{source} {dest} {seq_ack} data'
    else:
        key = f'{source} {dest} {seq_ack} ack'
    if key in tcp_packets:
        return tcp_packets[key]
    pkt = {'type': 'tcp', 'source': source, 'dest': dest, 'seq_ack': seq_ack,
            'retransmits': [], 'segments': [], 'tx_node': '', 'rx_node': ''}
    tcp_packets[key] = pkt
    return pkt

def get_time_stats(samples: list[float]) -> str:
    """
    Given a list of elapsed times, returns a string containing statistics
    such as min time, P99, and average.
    """
    if not samples:
        return 'no data'
    sorted_data = sorted(samples)
    average = sum(sorted_data)/len(samples)
    return 'Min %.1f, P50 %.1f, P90 %.1f, P99 %.1f, Avg %.1f' % (
            sorted_data[0],
            sorted_data[50*len(sorted_data)//100],
            sorted_data[90*len(sorted_data)//100],
            sorted_data[99*len(sorted_data)//100],
            average)

def get_xmit_time(offset: int, rpc: dict[str, Any],
        rx_time: float = 1e20) -> float | None:
    """
    Returns the time when a given offset was transmitted by an RPC. If
    there is not a precise record of this, estimate the time based on other
    packets sent for the RPC. If we couldn't even make a reasonable estimate,
    then None is returned.

    offset:   Offset within the outgoing message for rpc
    rpc:      An entry in the global variable "rpcs"
    rx_time:  Time when the packet was received; omit if unknown
    """

    xmit = rx_time
    fallback = None
    for pkt in rpc['send_data_pkts']:
        pkt_time = pkt['xmit']
        pkt_offset = pkt['offset']
        length = pkt['tso_length']
        if offset < pkt_offset:
            if (fallback == None) and (pkt_time < rx_time):
                # No record so far for the desired packet; use the time from
                # the next packet as a fall-back.
                fallback = pkt_time
        elif offset < (pkt_offset + length):
            if (pkt_time < rx_time):
                xmit = pkt_time
        if pkt_time >= rx_time:
            break
    if xmit == 1e20:
        return fallback
    return xmit

def interval_avg(node: str, metric: str):
    """
    Return the average value of a particular metric across all of the intervals
    for a particular node.
    node:       Name of the node to consider
    metric:     Name of the metric to average
    """

    global intervals
    total = 0
    for interval in intervals[node]:
        total += interval[metric]
    return total / len(intervals[node])

def pkt_id(id: int, offset: int) -> str:
    return '%d:%d' % (id, offset)

def pkt_recv_length(pkt: dict[str, Any]) -> int:
    """
    Return the total received length of a packet in bytes, including all
    headers.
    pkt:        Packet to consider (either data, tcp, or grant)
    """

    if pkt['type'] == 'data':
        return data_hdr_length + pkt['length']
    if pkt['type'] == 'grant':
        return grant_pkt_length
    if pkt['type'] == 'tcp':
        return tcp_hdr_length + pkt['length']
    raise Exception('Unexpected packet type "%s" in pkt_recv_length for packet: %s',
            pkt['type'], pkt)

def pkt_state(pkt: dict[str, Any], t: float) -> str:
    """
        Return a string indicating how far a packet has progressed at a
        given time.
        pkt:        Packet to check (either data or grant)
        t:          Time of interest

        The result will be one of the following strings:
        None:       The packet has not yet been passed to udp_xmit
        queued:     The packet has been passed to udp_xmit but has been
                    deferred by homa_qdisc
        stack:      The packet is somewhere in the networking stack; it
                    has not yet been passed to the NIC and is not currently
                    queued in homa_qdisc
        net:        The packet is somewhere in the network: it has been passed
                    to the NIC but not yet received by GRO
        gro:        The packet has been received by GRO but has not yet been
                    processed by SoftIRQ
        recvd:      The packet has been processed by SoftIRQ
    """

    # True means the packet contains an event for nic or later.
    have_nic_or_later = False

    if 'xmit' in pkt and pkt['xmit'] > t:
            return None
    if 'softirq' in pkt:
        have_nic_or_later = True
        if pkt['softirq'] <= t:
            return 'recvd'
    if 'gro' in pkt:
        have_nic_or_later = True
        if pkt['gro'] <= t:
            return 'gro'
    if 'nic' in pkt:
        have_nic_or_later = True
        if pkt['nic'] <= t:
            return 'net'
    if 'qdisc_xmit' in pkt:
        if pkt['qdisc_xmit'] > t:
            return 'queued'
    elif 'qdisc_defer' in pkt and pkt['qdisc_defer'] >= t:
        return 'queued'

    # This check handles situations where the traces don't include nic
    # events: stack and nic get lumped together under net (delays are more
    # likely to occur in the network than the stack).
    return 'net' if have_nic_or_later else 'stack'

def plot_ccdf(data: list[float], file: str, fig_size: list[int] = [8, 6],
        title: str | None = None, size: int = 10,
        y_label: str | None = "Cumulative Fraction",
        x_label: str | None = "Delay (usecs)") -> None:
    """
    Generate a complementary CDF with log-scale y-axis.

    data:     X-values for the graph, in ascending order
    file:     File in which to write the plot.
    """

    plt.figure(figsize=fig_size)
    if title != None:
        plt.title(title, size=size)
    if x_label:
        plt.xlabel(x_label, size=size)
    plt.yscale("log")
    plt.ylim(1e-3, 1.0)
    if y_label:
        plt.ylabel(y_label, size=size)
    plt.tick_params(top=True, which="both", direction="in", labelsize=size,
            length=5)
    plt.grid(which="major", axis="x")
    plt.grid(which="major", axis="y")
    l = len(data)
    y = [(l - i)/l for i in range(0, l)]
    plt.plot(data, y, color=color_blue)
    left, right = plt.xlim()
    print('left: %s, right: %s' % (left, right))
    plt.xlim(left=0, right=right)
    plt.tight_layout()
    plt.savefig(file)

def print_analyzer_help() -> None:
    """
    Prints out documentation for all of the analyzers.
    """

    global options
    analyzers = options.analyzers.split()
    module = sys.modules[__name__]
    for attr in sorted(dir(module)):
        if not attr.startswith('Analyze'):
            continue
        object = getattr(module, attr)
        analyzer = attr[7].lower() + attr[8:]
        if (options.analyzers != 'all') and (not analyzer in analyzers):
            continue
        if hasattr(object, 'output'):
            print('%s:%s' % (analyzer, object.__doc__))

def print_field_if(dict: dict[str, Any], field: str, fmt: str,
        modifier: TypeToDo = None) -> str:
    """
    Format a given field in a dictionary, if it is present. If the field
    isn't present, return an empty string.
    dict:      Dictionary containing the desired field.
    field:     Name of field within dictionary.
    fmt:       Format string (e.g. %7.1f) to apply to the field, if it is
               present.
    modifier:  If specified, this is a lambda that is applied to the field
               to modify its value before formatting.
    """
    if field in dict:
        value = dict[field]
        if modifier != None:
            value = modifier(value)
        return fmt % (value)
    return ''

def print_if(value: Any, fmt: str, modifier: TypeToDo = None) -> str:
    """
    Format a value if it isn't None, otherwise return an empty string.
    value:     Value to format.
    fmt:       Format string (e.g. %7.1f) to apply to the value, if it is
               not None.
    modifier:  If specified, this is a lambda that is applied to the field
               to modify its value before formatting.
    """
    if value != None:
        if modifier != None:
            value = modifier(value)
        return fmt % (value)
    return ''

def print_pctl(values: list[Any], pctl: int, fmt: str) -> str:
    """
    Return a formatted string describing a given percentile from a list
    of values.
    values:      List of values, sorted from 0th percentile to 100th percentile.
                 If empty then an empty string is returned.
    pctl:        Desired percentile, from 0-1000 (e.g. 900 selects P90)
    fmt:         printf-style formt string containing a single % specifier for
                 the selected percentile.
    """
    if len(values) == 0:
        return ''
    ix = len(values) * pctl // 1000
    return fmt % (values[ix] if ix < len(values) else values[-1])

def print_pkts(pkts: list[dict[str, Any]], header: bool = True,
        comment: bool = False) -> str:
    """
    Returns a string containing one line for each packet in pkts, which
    contains various useful information about the packet.
    pkts:    Packets to print (either Homa packets or TCP packets)
    header:  If True, the result string will include initial text describing
             the fields that are printed on each line.
    comment: If True, all of the initial lines except column headers will
             be preceded by '# '.
    """
    global rpcs

    buf = StringIO()
    prefix = '# ' if comment else ''
    if header:
        buf.write(prefix + 'Source:     Node that sent packet\n')
        buf.write(prefix + 'Dest:       Node to which packet was sent\n')
        buf.write(prefix + 'Id/Seq:     RPC identifier for Homa packet on '
                'sender, sequence\n')
        buf.write(prefix + '            number for TCP\n')
        buf.write(prefix + 'MsgLen:     Length of Homa message\n')
        buf.write(prefix + 'Offset:     Offset of packet within message or '
                'grant offset for grants;\n')
        buf.write('                     "TCP" if packet is TCP\n')
        buf.write(prefix + 'Length:     Size of packet; for the first segment '
                'generated from a TSO\n')
        buf.write(prefix + '            frame this is the size of the TSO '
                'frame; for other segments\n')
        buf.write(prefix + '            it is the size of the received packet. '
                'for grants this is "Grant"\n')
        buf.write(prefix + 'Xmit:       Time when packet was passed to udp_xmit\n')
        buf.write(prefix + 'Qdisc:      Time when homa_qdisc requeued packet '
                'after deferral, if any\n')
        buf.write(prefix + 'Qid:        Transmit queue on which packet was sent\n')
        buf.write(prefix + 'Nic:        Time when packet was queued for NIC\n')
        buf.write(prefix + 'NDelay:     Nic - Xmit\n')
        buf.write(prefix + 'Gro:        Time when packet was received by GRO\n')
        buf.write(prefix + 'GDelay:     Gro - Nic\n')
        buf.write(prefix + 'Free:       Time when sk_buff was released on '
                'sender\n')
        buf.write(prefix + 'FDelay:     Free - Nic\n')
        buf.write(prefix + 'Prio:       Packet priority\n')
        buf.write(prefix + 'Rx:         Number of times segments in the packet '
                'were retransmitted\n\n')
        buf.write('Source    Dest         Id/Seq  MsgLen  Offset  Length       ')
        buf.write('Xmit      Qdisc  Qid        Nic  NDelay         ')
        buf.write('Gro  GDelay       Free  FDelay Prio Rx\n')
    for pkt in pkts:
        xmit = pkt['xmit'] if 'xmit' in pkt else None
        if 'qdisc_xmit' in pkt:
            qdisc = pkt['qdisc_xmit']
            qdisc_string = '%10.3f' % (qdisc)
        else:
            qdisc = None
            qdisc_string = ''
        nic_delay = None
        if 'nic' in pkt:
            nic = pkt['nic']
            if xmit != None:
                nic_delay = nic - xmit
        else:
            nic = None
        gro = pkt['gro'] if 'gro' in pkt else None
        free = pkt['free_tx_skb'] if 'free_tx_skb' in pkt else None
        qid = pkt['tx_qid'] if 'tx_qid' in pkt else None
        if 'tso_length' in pkt:
            length = pkt['tso_length']
        elif 'length' in pkt:
            length = pkt['length']
        else:
            length = 'Grant'
        msg_length = ''
        if pkt['type'] == 'data' or pkt['type'] == 'grant':
            if pkt['id'] in rpcs:
                rpc = rpcs[pkt['id']]
                if 'out_length' in rpc:
                    msg_length = '%d' % (rpc['out_length'])
            id_string = '%d' % (pkt['id'])
            offset_string = '%d' % (pkt['offset'])
        else:
            # This is a TCP packet
            id_string = '%d' % (pkt['seq_ack'])
            offset_string = 'TCP'
        if pkt['type'] == 'grant':
            rx_msg = ''
        else:
            rx = len(pkt['retransmits'])
            if 'segments' in pkt:
                for seg in pkt['segments']:
                    rx += len(seg['retransmits'])
            rx_msg = str(rx) if rx > 0 else ""
        nic_delay_string = ''
        if nic_delay != None:
            nic_delay_string = '%.1f' % (nic_delay)
        gro_delay_string = ''
        if gro != None and nic != None:
                gro_delay_string = '%.1f' % (gro - nic)
        free_delay_string = ''
        if (nic != None) and (free != None):
            free_delay_string = '%.1f' % (free - nic)
        prio_string = ''
        if 'priority' in pkt:
            prio_string = pkt['priority']

        line = ' %-8s %-8s %10s %7s %7s  %6s' % (pkt['tx_node'], pkt['rx_node'],
                id_string, msg_length, offset_string, length)
        line += ' %10s %10s  %3s %10s %7s' % (print_if(xmit, '%.3f'),
                qdisc_string, print_if(qid, '%d'), print_if(nic, '%.3f'),
                nic_delay_string)
        line += '  %10s %7s %10s %7s %4s %2s' % (print_if(gro, '%.3f'),
                gro_delay_string, print_if(free, '%.3f'),
                free_delay_string, prio_string, rx_msg)
        buf.write(line.rstrip())
        buf.write('\n')
    return buf.getvalue()

def print_rpcs(client_rpcs: list[dict[str, Any]], header: bool = True) -> str:
    """
    Returns a string containing one line for each RPC in client_rpcs, which
    contains various useful statistics about the RPC. The RPCs are all
    assumed to be client-side RPCs. If header is True then the string also
    includes initial text describing the fields that are printed on each line.
    """
    global rpcs

    buf = StringIO()
    if header:
        buf.write('Start:      Time when homa_sendmsg was invoked for request\n')
        buf.write('Client:     Node that sent the RPC request\n')
        buf.write('Server:     Node that handled the RPC and sent response\n')
        buf.write('Id:         RPC identifier (client side)\n')
        buf.write('Length:     Length of request message\n')
        buf.write('RqNic:      Elapsed time from sendmsg until first '
                'request packet handed\n')
        buf.write('            off to NIC\n')
        buf.write('RqGRO:      Time from NIC handoff to GRO receipt for '
                'first request packet\n')
        buf.write('RqSoft:     Time from GRO to SoftIRQ for first request '
                'packet\n')
        buf.write('RqRecv:     Time from SoftIRQ for first request packet '
                'until recvmsg completes\n')
        buf.write('            on server\n')
        buf.write('Srvc:       Time from recvmsg return on server until '
                'sendmsg for response\n')
        buf.write('RspNic:     Elapsed time from sendmsg of response until '
                'first packet handed\n')
        buf.write('            off to NIC\n')
        buf.write('RspGRO:     Time from NIC handoff to GRO receipt for '
                'first response packet\n')
        buf.write('RspSoft:    Time from GRO to SoftIRQ for first response '
                'packet\n')
        buf.write('RspRecv:    Time from SoftIRQ for first response packet '
                'until RPC completes\n')
        buf.write('End:        Time when response was returned to client\n')
        buf.write('Rtt:        End-to-end RTT\n\n')
        buf.write('Start      Client   Server            Id  Length  RqNic  RqGRO ')
        buf.write('RqSoft RqRecv   Srvc RspNic RspGRO ')
        buf.write('RspSoft RspRecv        End    Rtt\n')
    for rpc in client_rpcs:
        peer_id = rpc['id'] ^ 1
        if peer_id in rpcs:
            srpc = rpcs[peer_id]
        else:
            srpc = {}
        tx = rpc['send_data_pkts'][0] if rpc['send_data_pkts'] else {}
        rx = rpc['softirq_data_pkts'][0] if rpc['softirq_data_pkts'] else {}
        if 'sendmsg' in rpc:
            start = '%.3f' % (rpc['sendmsg'])
        else:
            start = ''
        if 'nic' in tx and 'sendmsg' in rpc:
            rq_nic = '%.1f' % (tx['nic'] - rpc['sendmsg'])
        else:
            rq_nic = ''
        if 'gro' in tx and 'nic' in tx:
            rq_gro = '%.1f' % (tx['gro'] - tx['nic'])
        else:
            rq_gro = ''
        if 'softirq' in tx and 'gro' in tx:
            rq_soft = '%.1f' % (tx['softirq'] - tx['gro'])
        else:
            rq_soft = ''
        if 'recvmsg_done' in srpc and 'softirq' in tx:
            rq_recv = '%.1f' % (srpc['recvmsg_done'] - tx['softirq'])
        else:
            rq_recv = ''
        if 'sendmsg' in srpc and 'recvmsg_done' in srpc:
            srvc = '%.1f' % (srpc['sendmsg'] - srpc['recvmsg_done'])
        else:
            srvc = ''
        if 'nic' in rx and 'sendmsg' in srpc:
            rsp_nic = '%.1f' % (rx['nic'] - srpc['sendmsg'])
        else:
            rsp_nic = ''
        if 'gro' in rx and 'nic' in rx:
            rsp_gro = '%.1f' % (rx['gro'] - rx['nic'])
        else:
            rsp_gro = ''
        if 'softirq' in rx and 'gro' in rx:
            rsp_soft = '%.1f' % (rx['softirq'] - rx['gro'])
        else:
            rsp_soft = ''
        if 'recvmsg_done' in rpc and 'softirq' in rx:
            rsp_recv = '%.1f' % (rpc['recvmsg_done'] - rx['softirq'])
        else:
            rsp_recv = ''
        if 'recvmsg_done' in rpc and 'sendmsg' in rpc:
            rtt = '%.1f' % (rpc['recvmsg_done'] - rpc['sendmsg'])
        else:
            rtt = ''
        if 'recvmsg_done' in rpc:
            end = '%.3f' % (rpc['recvmsg_done'])
        else:
            end = ''
        buf.write('%10s  %-8s %-8s %10s %7d %6s %6s' % (start,
                rpc['node'], get_rpc_node(peer_id), rpc['id'], rpc['out_length'],
                rq_nic, rq_gro))
        buf.write(' %6s %6s %6s %6s %6s' % (
                rq_soft, rq_recv, srvc, rsp_nic, rsp_gro))
        buf.write(' %7s %7s %10s %6s\n' % (rsp_soft, rsp_recv, end, rtt))
    return buf.getvalue()

def print_tcp_rpcs(rpcs: list[dict[str, Any]], header: bool = True) -> str:
    """
    Returns a string containing one line for each RPC in tcp_rpcs, which
    contains various useful statistics about the RPC.
    rpcs:        RPCs to print; must be entries in tcp_rpcs
    header:      If True then the result will include initial text describing
                 the fields printed on each line.
    """
    buf = StringIO()
    if header:
        buf.write('Start:      Time when tcp_sendmsg was invoked for request\n')
        buf.write('Client:     Node that sent the RPC request\n')
        buf.write('Server:     Node that handled the RPC and sent response\n')
        buf.write('Length:     Length of request message\n')
        buf.write('ReqSeq:     Sequence number of first byte of request\n')
        buf.write('RspSeq:     Sequence number of first byte of response\n')
        buf.write('ReqXmit:    Elapsed time from sendmsg until first '
                'request packet handed\n')
        buf.write('            off to NIC\n')
        buf.write('ReqNet:     Time from NIC handoff to GRO receipt for '
                'first request packet\n')
        buf.write('ReqSft:     Time from GRO for last request packet until '
                'SoftIRQ for it\n')
        buf.write('ReqRecv:    Time from SoftIRQ for last request packet '
                'until recvmsg completes\n')
        buf.write('            on server\n')
        buf.write('Srvc:       Time from recvmsg return on server until '
                'sendmsg for response\n')
        buf.write('RspXmit:    Elapsed time from sendmsg of response until '
                'first packet handed\n')
        buf.write('            off to NIC\n')
        buf.write('RspNet:     Time from NIC handoff to GRO receipt for '
                'first response packet\n')
        buf.write('RspSft:     Time from GRO for last response packet until '
                'SoftIRQ for it\n')
        buf.write('RspRecv:    Time from SoftIRQ for last response packet '
                'until End\n')
        buf.write('End:        Time when response was returned to client\n')
        buf.write('Rtt:        RspRecv - Start\n\n')
        buf.write('Start      Client   Server     Length     ReqSeq     RspSeq ')
        buf.write('ReqXmit ReqNet ReqSft ReqRecv   Srvc ')
        buf.write('RspXmit RspNet RspSft RspRecv        End     Rtt\n')
    for rpc in rpcs:
        if rpc['req_pkts']:
            first_req_pkt = rpc['req_pkts'][0]
            last_req_pkt = rpc['req_pkts'][-1]
        else:
            first_req_pkt = []
            last_req_pkt = []
        if rpc['resp_pkts']:
            first_resp_pkt = rpc['resp_pkts'][0]
            last_resp_pkt = rpc['resp_pkts'][-1]
        else:
            first_resp_pkt = []
            last_resp_pkt = []
        if 'resp_seq' in rpc:
            resp_seq = '%d' % (rpc['resp_seq'])
        else:
            resp_seq = ''
        if 'nic' in first_req_pkt:
            rq_xmit = '%.1f' % (first_req_pkt['nic'] - rpc['req_send'])
        else:
            rq_xmit = ''
        if 'gro' in first_req_pkt and 'nic' in first_req_pkt:
            rq_net = '%.1f' % (first_req_pkt['gro'] - first_req_pkt['nic'])
        else:
            rq_net = ''
        if 'gro' in last_req_pkt and 'softirq' in last_req_pkt:
            rq_soft = '%.1f' % (last_req_pkt['softirq'] - last_req_pkt['gro'])
        else:
            rq_soft = ''
        if 'softirq' in last_req_pkt and 'req_recvd' in rpc:
            rq_recv = '%.1f' % (rpc['req_recvd'] - last_req_pkt['gro'])
        else:
            rq_recv = ''
        if 'req_recvd' in rpc and 'resp_send' in rpc:
            srvc = '%.1f' % (rpc['resp_send'] - rpc['req_recvd'])
        else:
            srvc = ''
        if 'nic' in first_resp_pkt:
            rsp_xmit = '%.1f' % (first_resp_pkt['nic'] - rpc['resp_send'])
        else:
            rsp_xmit = ''
        if 'gro' in first_resp_pkt and 'nic' in first_resp_pkt:
            rsp_net = '%.1f' % (first_resp_pkt['gro'] - first_resp_pkt['nic'])
        else:
            rsp_net = ''
        if 'gro' in last_resp_pkt and 'softirq' in last_resp_pkt:
            rsp_soft = '%.1f' % (last_resp_pkt['softirq'] - last_resp_pkt['gro'])
        else:
            rsp_soft = ''
        if 'softirq' in last_resp_pkt and 'resp_recvd' in rpc:
            rsp_recv = '%.1f' % (rpc['resp_recvd'] - last_resp_pkt['softirq'])
        else:
            rsp_recv = ''
        if 'req_send' in rpc and 'resp_recvd' in rpc:
            rtt = '%.1f' % (rpc['resp_recvd'] - rpc['req_send'])
        else:
            rtt = ''
        if 'resp_recvd' in rpc:
            end = '%.3f' % (rpc['resp_recvd'])
        else:
            end = ''
        line = ('%10.3f  %-8s %-8s %7d %10d %10s' % (
                rpc['req_send'], get_tcp_node(rpc['client']),
                get_tcp_node(rpc['server']), rpc['req_length'],
                rpc['req_seq'], resp_seq))
        line += (' %7s %6s %6s %7s %6s' % (
                rq_xmit, rq_net, rq_soft, rq_recv, srvc))
        line += (' %7s %6s %6s %7s %10s %7s' % (
                rsp_xmit, rsp_net, rsp_soft, rsp_recv, end, rtt))
        buf.write(line.rstrip())
        buf.write('\n')
    return buf.getvalue()

def require_options(analyzer: str, *args: str) -> None:
    """
    For each argument, ensures that the associated option has been specified;
    raises an exception if it hasn't. The analyzer argument gives the name
    of the analyzer requiring the options, for use in the exception message.
    """
    global options
    for arg in args:
        if getattr(options, arg) == None:
            raise Exception('The %s analyzer requires the --%s option' % (
                    analyzer, arg))

def set_tcp_ip_node(tcp_endpoint: str, node: str) -> None:
    """
    Add a mapping from IP address to node to the ip_to_node table.
    tcp_endpoint:  An endpoint spec from a TCP packet. Must be a hex string
                   (with leading "0x") whose high-order 16 bits are the
                   low-order 16 bits of an IPv4 address.
    node:          Name of the node corresponding to tcp_endpoing
    """
    key = tcp_endpoint[:-4]
    ip_to_node[key] = node

def sort_nodes(nodes: Collection[str]) -> list[str]:
    """
    Returns a sorted copy of nodes (a collection of node names). Names
    containing numbers come first, sorted by number; names without
    numbers come last, sorted alphabetically.
    """
    def key(name: str) -> tuple[int, int, str]:
        num = extract_num(name)
        if num == None:
            return (1, 0, name)
        return (0, num, name)
    return sorted(nodes, key=key)

def sort_pkts(pkts: Collection[dict[str, Any]],
        keys: Collection[str]) -> list[dict[str, Any]]:
    """
    Sort a list of packets using a given key and return the sorted list.
    pkts:       Packets to sort; this list is sorted in place.
    keys:       Determines sort order; one or more keys, each of which must be
                one of 'Qid', 'Xmit', 'Nic', 'Gro', 'SoftIRQ', or 'Free'.
                First key in the list has highest sort priority.
    """

    sort_keys = {'Qid': 'tx_qid', 'Xmit': 'xmit', 'Qdisc': 'qdisc_xmit',
            'Nic': 'nic', 'Gro': 'gro', 'SoftIRQ': 'softirq',
            'Free': 'free_tx_skb'}

    for key in reversed(keys.split()):
        if not key in sort_keys:
            raise Exception('Invalid sort option %s: must be one of %s' % (
                    key, sort_keys.keys()))
        sort_key = sort_keys[key]
        pkts.sort(key = lambda pkt: pkt[sort_key] if sort_key in pkt else 1e20)
    return pkts

def sum_fields(list: list[dict[str, Any]], field: str) -> int | float:
    """
    Given a list of dictionaries, return the sum of a given field in each
    of the dictionaries.
    """
    total = 0
    for d in list:
        total += d[field]
    return total

def trace_data_avl(node: str, t: float):
    """
    Return True if the trace for node includes the time t, False if t
    is before the beginning of the trace or after the end.
    """
    global traces

    if not node in traces:
        return False
    trace = traces[node]
    return trace['first_time'] < t and trace['last_time'] > t

class Dispatcher:

    # Info about trace file currently being parsed, or None if none.
    cur_trace = None

    """
    This class manages a set of patterns to match against the records
    of a timetrace. It then reads  time trace files and passes information
    about matching records to other classes that are interested in them.
    """

    def __init__(self) -> None:
        # List of all objects with registered interests, in order of
        # registration.
        self.objs = []

        # Keys are names of all classes passed to the interest method.
        # Values are the corresponding objects.
        self.analyzers = {}

        # Pattern name -> list of analyzer classes interested in that pattern.
        self.interests = {}

        # List of objects with tt_all methods, which will be invoked for
        # every record.
        self.all_interests= []

        # Pattern prefix -> list of patterns with that prefix. All of the
        # keys have the same length, given by self.prefix_length. Entries
        # in each list have the same order that they appear in patterns.
        # Setting this to None causes it to be recomputed the next time
        # a trace file is read
        self.parse_table = None

        # Pattern name -> pattern
        self.pattern_dict = {}

        # The number of initial characters of the message portion of a
        # trace record that are used to lookup in parse_table. This is
        # the largest number such that each pattern has at least this many
        # literal initial characters.
        self.prefix_length = -1

        # Total nanoseconds spent parsing trace files so far.
        self.parse_ns = 0

        # Total number of lines parsed from trace files so far.
        self.trace_lines = 0

        # Total number of times regexps were applied to lines of trace
        # files (whether they matched or not)
        self.regex_tries = 0

        # Core -> dictionary of saved values for that core. Used in situations
        # where it takes multiple time trace entries to provide all the data
        # needed for an event: info accumulates here until the last time
        # trace entry is seen.
        self.core_saved = defaultdict(dict)

        for pattern in self.patterns:
            pattern['matches'] = 0
            self.pattern_dict[pattern['name']] = pattern

    def get_analyzer(self, name:str) -> TypeToDo:
        """
        Return the analyzer object associated with name, or None if
        there is no such analyzer.

        name:   Name of an analyzer class.
        """

        if name in self.analyzers:
            return self.analyzers[name]
        else:
            return None

    def get_analyzers(self) -> list[TypeToDo]:
        """
        Return a list of all analyzer objects registered with this
        dispatcher
        """

        return self.objs

    def pattern_matched(self, name: str) -> bool:
        """
        Return True if the pattern with the given name matched at least
        one event in the traces, False if it never matched
        """
        return self.pattern_dict[name]['matches'] > 0

    def interest(self, analyzer: str) -> TypeToDo:
        """
        If analyzer hasn't already been registered with this dispatcher,
        create an instance of that class and arrange for its methods to
        be invoked for matching lines in timetrace files. For each method
        named 'tt_xxx' in the class there must be a pattern named 'xxx';
        the method will be invoked whenever the pattern matches a timetrace
        line, with parameters containing parsed fields from the line. In any
        case, returns analyzer object.

        analyzer: name of a class containing trace analysis code
        """

        if analyzer in self.analyzers:
            return self.analyzers[analyzer]

        # This line breaks circular dependency chains.
        self.analyzers[analyzer] = None
        obj = getattr(sys.modules[__name__], analyzer)(self)
        self.analyzers[analyzer] = obj
        self.objs.append(obj)

        for name in dir(obj):
            if not name.startswith('tt_'):
                continue
            method = getattr(obj, name)
            if not callable(method):
                continue
            name = name[3:]
            if name == 'all':
                self.all_interests.append(obj)
                continue
            name_len = len(name)
            for pattern in self.patterns:
                # Include all patterns whose names either match the given
                # name or consist of the name followed by a number (used for
                # situations where it takes multiple timetrace entries to
                # supply relevant data).
                if not pattern['name'].startswith(name):
                    continue
                if (len(pattern['name']) != name_len and
                        not pattern['name'][name_len:].isdigit()):
                    continue
                found_pattern = True
                if not pattern['name'] in self.interests:
                    self.interests[pattern['name']] = []
                self.interests[pattern['name']].append(obj)
            if not name in self.interests:
                raise Exception('Couldn\'t find pattern %s for analyzer %s'
                        % (name, analyzer))
        return obj

    def parse(self, file: str) -> None:
        """
        Parse a timetrace file and invoke interests.
        file:     Name of the file to parse.
        """

        global traces
        start_ns = time.time_ns()
        self.__build_parse_table()
        # Note: "[^[]*" is much faster than ".*" here (no backtracking).
        prefix_matcher = re.compile(r' *([-0-9.]+) us [^[]*\[C([0-9]+)\] (.*)')

        trace = {}
        trace['file'] = file
        node = Path(file).stem
        trace['node'] = node
        trace['records'] = 0
        traces[node] = trace
        Dispatcher.cur_trace = trace

        print('Reading trace file %s' % (file), file=sys.stderr)
        for analyzer in self.objs:
            if hasattr(analyzer, 'init_trace'):
                analyzer.init_trace(trace)

        f = open(file)
        first = True
        for trace['line'] in f:
            # Parse each line in 2 phases: first the time and core information
            # that is common to all patterns, then the message, which will
            # select at most one pattern.
            # print('\n%s' % (trace['line'].rstrip()))
            self.trace_lines += 1
            self.regex_tries += 1
            match = prefix_matcher.match(trace['line'])
            if not match:
                continue
            t = float(match.group(1))
            core = int(match.group(2))
            msg = match.group(3)

            if first:
                trace['first_time'] = t
                first = False
            elif t < trace['first_time']:
                # tt_record reads the clock before claiming a buffer slot,
                # so a thread preempted in between can write a record
                # later with an older timestamp. If such a record ends up
                # before the start of the trace, discard it: analyzers
                # assume all events fall within [first_time, last_time].
                continue
            trace['last_time'] = t
            trace['records'] += 1
            prefix = msg[0:self.prefix_length]
            if prefix in self.parse_table:
                for pattern in self.parse_table[prefix]:
                    self.regex_tries += 1
                    # print('  %s' % (pattern['regexp']))
                    match = pattern['cregexp'].match(msg)
                    if match:
                        pattern['matches'] += 1
                        pattern['parser'](trace, t, core, match,
                                self.interests[pattern['name']])
                        break
            for interest in self.all_interests:
                interest.tt_all(trace, t, core, msg)
        f.close()
        trace['elapsed_time'] = trace['last_time'] - trace['first_time']
        self.parse_ns += time.time_ns() - start_ns;
        Dispatcher.cur_trace = None

    def print_no_matches(self) -> None:
        """
        Print out information about patterns that didn't match any lines
        in any trace file.
        """
        no_matches = []
        for patterns in self.parse_table.values():
            for pattern in patterns:
                if pattern['matches'] > 0:
                    continue
                no_matches.append(pattern)
        if no_matches:
            print('No lines matched the following patterns:', file=sys.stderr)
            for pattern in no_matches:
                print('  %s' % (pattern['regexp']), file=sys.stderr)

    def print_stats(self) -> None:
        """
        Print statistics about the efficiency of parsing trace files.
        """
        print('Trace file lines read: %d' % (self.trace_lines))
        print('Regex matches attempted: %d (%.1f per line)' % (
                self.regex_tries, self.regex_tries/self.trace_lines))
        print('Trace file parse time: %.3f sec' % (self.parse_ns*1e-9))
        print('(%.1f usec/line, %.1f usec/regex attempt)' % (
                ((self.parse_ns/self.trace_lines)*1e-3),
                ((self.parse_ns/self.regex_tries)*1e-3)))
        sum = 0
        for bucket in self.parse_table.values():
            sum += len(bucket)
        print('Parse table has %d patterns in %d buckets' % (
                sum, len(self.parse_table)))

    def __build_parse_table(self) -> None:
        """
        Builds self.parse_table. Also sets the 'parser' and 'cregexp' elements
        for each pattern.
        """
        if self.parse_table != None:
            return

        # Pattern prefix -> list of patterns with that prefix
        self.parse_table = defaultdict(list)

        # Pass 1: first compute self.prefix_length and set the 'parser'
        # and 'cregexp' elements of pattern entries.
        self.prefix_length = 1000
        for pattern in self.patterns:
            meta_matcher = re.compile(r'[()[\].+*?\^${}]')
            pattern['parser'] = getattr(self, '_Dispatcher__' + pattern['name'])
            pattern['cregexp'] = re.compile(pattern['regexp'])
            if pattern['name'] in self.interests:
                match = meta_matcher.search(pattern['regexp'])
                if not match:
                    length = len(pattern['regexp'])
                else:
                    length = match.start()
                if length < self.prefix_length:
                    self.prefix_length = length
                    if length == 0:
                        print('Warning: parse table has only 1 bucket because '
                                'of the following pattern:\n    %s' % (
                                pattern['regexp']), file = sys.stderr)

        # Pass 2: fill in self.parse_table
        for pattern in self.patterns:
            if pattern['name'] in self.interests:
                prefix = pattern['regexp'][0:self.prefix_length]
                self.parse_table[prefix].append(pattern)

    # Each entry in this list represents one pattern that can be matched
    # against the lines of timetrace files. Each pattern is a dictionary
    # containing the following elements:
    # name:       Name for this pattern. Used for auto-configuration (e.g.
    #             methods named tt_<name> are invoked to handle matching
    #             lines).
    # regexp:     Regular expression to match against the message portion
    #             of timetrace records (everything after the core number).
    #             For efficient matching, there should be several literal
    #             characters before any regexp metachars.
    # cregexp:    Compiled version of regexp.
    # matches:    Number of timetrace lines that matched this pattern.
    # parser:     Method in this class that will be invoked to do additional
    #             parsing of matched lines and invoke interests.
    # This object is initialized as the parser methods are defined below.
    patterns = []

    # The declarations below define parser methods and their associated
    # patterns. The name of a parser is derived from the name of its
    # pattern. Parser methods are invoked when lines match the corresponding
    # pattern. The job of each method is to parse the matches from the pattern,
    # if any, and invoke all of the relevant interests. All of the methods
    # have the same parameters:
    # self:         The Dispatcher object
    # trace:        Holds information being collected from the current trace file
    # time:         Time of the current record (microseconds)
    # core:         Number of the core on which the event occurred
    # match:        The match object returned by re.match
    # interests:    The list of objects to notify for this event

    def __gro_data(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        peer = match.group(1)
        id = int(match.group(2))
        offset = int(match.group(3))
        prio = int(match.group(4))
        for interest in interests:
            interest.tt_gro_data(trace, time, core, peer, id, offset, prio)

    patterns.append({
        'name': 'gro_data',
        'regexp': 'homa_gro_receive got packet from ([^ ]+) id ([0-9]+), '
                  'offset ([0-9.]+), priority ([0-9.]+)'
    })

    def __gro_grant(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        peer = match.group(1)
        id = int(match.group(2))
        offset = int(match.group(3))
        priority = int(match.group(4))
        for interest in interests:
            interest.tt_gro_grant(trace, time, core, peer, id, offset, priority)

    patterns.append({
        'name': 'gro_grant',
        'regexp': 'homa_gro_receive got grant from ([^ ]+) id ([0-9]+), '
                  'offset ([0-9]+), priority ([0-9]+)'
    })

    def __gro_ctl(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        peer = match.group(1)
        id = int(match.group(2))
        type = match.group(3)
        for interest in interests:
            interest.tt_gro_ctl(trace, time, core, peer, id, type)

    patterns.append({
        'name': 'gro_ctl',
        'regexp': 'homa_gro_receive got packet from (0x[0-9a-f]+) id ([0-9]+), '
                'type (0x[0-9a-f]+)'
    })

    def __softirq_data(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        offset = int(match.group(2))
        msg_length = int(match.group(3))
        for interest in interests:
            interest.tt_softirq_data(trace, time, core, id, offset, msg_length)

    patterns.append({
        'name': 'softirq_data',
        'regexp': 'incoming data packet, id ([0-9]+), .*, offset ([0-9.]+)'
                  '/([0-9.]+)'
    })

    def __softirq_grant(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        offset = int(match.group(2))
        priority = int(match.group(3))
        increment = int(match.group(4))
        for interest in interests:
            interest.tt_softirq_grant(trace, time, core, id, offset, priority,
                    increment)

    patterns.append({
        'name': 'softirq_grant',
        'regexp': 'processing grant for id ([0-9]+), offset ([0-9]+), '
                'priority ([0-9]+), increment ([-0-9]+)'
    })

    def __udp_xmit(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        peer = match.group(2)
        id = int(match.group(3))
        offset = int(match.group(4))
        length = int(match.group(5))
        for interest in interests:
            interest.tt_udp_xmit(trace, time, core, peer, id, offset, length)

    patterns.append({
        'name': 'udp_xmit',
        # ip\* below is for backwards compatibility with pre-UDP Homa;
        # can eventually be removed.
        'regexp': r'calling (homa_udp|ip\*)_xmit: peer ([^,]+), id ([0-9]+), '
                  'offset ([0-9]+), length ([0-9]+)'
    })

    def __send_data(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        offset = int(match.group(2))
        length = int(match.group(3))
        qid = int(match.group(4))
        for interest in interests:
            interest.tt_send_data(trace, time, core, id, offset, length, qid)

    patterns.append({
        'name': 'send_data',
        'regexp': 'Finished queueing packet: rpc id ([0-9]+), offset '
                  '([0-9]+), len ([0-9]+), qid ([0-9]+)'
    })

    def __send_grant(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        offset = int(match.group(2))
        priority = int(match.group(3))
        increment = int(match.group(4))
        for interest in interests:
            interest.tt_send_grant(trace, time, core, id, offset, priority,
                    increment)

    patterns.append({
        'name': 'send_grant',
        'regexp': 'sending grant for id ([0-9]+), offset ([0-9]+), '
                  'priority ([0-9]+), increment ([0-9]+)'
    })

    def __qdisc_queue_data(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        offset = int(match.group(2))
        qid = int(match.group(3))
        queue = match.group(4)
        for interest in interests:
            interest.tt_qdisc_queue_data(trace, time, core, id,
                    offset, qid, queue)

    patterns.append({
        'name': 'qdisc_queue_data',
        'regexp': '__dev_xmit_skb queueing homa data packet for '
                  r'id ([0-9]+), offset ([0-9]+), qid ([0-9]+) \(([^)]+)\)'
    })

    def __nic_data(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        peer = match.group(2)
        id = int(match.group(3))
        offset = int(match.group(4))
        tx_queue = match.group(5)
        for interest in interests:
            interest.tt_nic_data(trace, time, core, peer, id, offset, tx_queue)

    patterns.append({
        'name': 'nic_data',
        'regexp': 'sent homa data packet via (mlx|ice) to ([^,]+), id ([0-9]+), '
                  'offset ([0-9]+), queue (0x[0-9a-f]+)'
    })

    def __nic_grant(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        peer = match.group(2)
        id = int(match.group(3))
        offset = int(match.group(4))
        tx_queue = match.group(5)
        for interest in interests:
            interest.tt_nic_grant(trace, time, core, peer, id, offset, tx_queue)

    patterns.append({
        'name': 'nic_grant',
        'regexp': 'sent homa grant via (mlx|ice) to ([^,]+), id ([0-9]+), '
                  'offset ([0-9]+), queue (0x[0-9a-f]+)'
    })

    def __free_tx_skb(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        offset = int(match.group(2))
        qid = int(match.group(3))
        msg_length = int(match.group(4))
        for interest in interests:
            interest.tt_free_tx_skb(trace, time, core, id, offset, qid,
                    msg_length)

    patterns.append({
        'name': 'free_tx_skb',
        'regexp': 'freeing tx skb for homa data, id ([0-9]+), '
                'offset ([0-9]+), qid ([0-9]+), msg_length ([0-9]+)'
    })

    def __free_grant(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        offset = int(match.group(2))
        qid = int(match.group(3))
        for interest in interests:
            interest.tt_free_grant(trace, time, core, id, offset, qid)

    patterns.append({
        'name': 'free_grant',
        'regexp': 'freeing tx skb for homa grant, id ([0-9]+), '
                'offset ([0-9]+), qid ([0-9]+)'
    })

    def __sendmsg_request(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        peer = match.group(1)
        id = int(match.group(2))
        length = int(match.group(3))
        for interest in interests:
            interest.tt_sendmsg_request(trace, time, core, peer, id, length)

    patterns.append({
        'name': 'sendmsg_request',
        'regexp': 'homa_sendmsg request, target ([^: ]+):.* id '
                  '([0-9]+), length ([0-9]+)'
    })

    def __sendmsg_response(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        port = int(match.group(2))
        length = int(match.group(3))
        for interest in interests:
            interest.tt_sendmsg_response(trace, time, core, id, length, port)

    patterns.append({
        'name': 'sendmsg_response',
        'regexp': 'homa_sendmsg response, id ([0-9]+), port ([0-9]+), .*length ([0-9]+)'
    })

    def __sendmsg_done(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        for interest in interests:
            interest.tt_sendmsg_done(trace, time, core, id)

    patterns.append({
        'name': 'sendmsg_done',
        'regexp': 'homa_sendmsg finished, id ([0-9]+)'
    })

    def __recvmsg_start(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        port = int(match.group(1))
        pid = int(match.group(2))
        for interest in interests:
            interest.tt_recvmsg_start(trace, time, core, port, pid)

    patterns.append({
        'name': 'recvmsg_start',
        'regexp': 'homa_recvmsg starting, port ([0-9]+), pid ([0-9]+)'
    })

    def __recvmsg_done(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        status = int(match.group(1))
        id = int(match.group(2))
        for interest in interests:
            interest.tt_recvmsg_done(trace, time, core, id, status)

    patterns.append({
        'name': 'recvmsg_done',
        'regexp': 'homa_recvmsg returning status ([0-9]+), id ([0-9]+)'
    })

    def __copy_in_start(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        for interest in interests:
            interest.tt_copy_in_start(trace, time, core)

    patterns.append({
        'name': 'copy_in_start',
        'regexp': 'starting copy from user space'
    })

    def __copy_in_done(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        num_bytes = int(match.group(2))
        for interest in interests:
            interest.tt_copy_in_done(trace, time, core, id, num_bytes)

    patterns.append({
        'name': 'copy_in_done',
        'regexp': 'finished copy from user space for id ([-0-9.]+), '
                'length ([-0-9.]+)'
    })

    def __copy_out_start(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        for interest in interests:
            interest.tt_copy_out_start(trace, time, core, id)

    patterns.append({
        'name': 'copy_out_start',
        'regexp': 'starting copy to user space for id ([0-9]+)'
    })

    def __copy_out_done(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        start = int(match.group(1))
        end = int(match.group(2))
        id = int(match.group(3))
        for interest in interests:
            interest.tt_copy_out_done(trace, time, core, id, start, end)

    patterns.append({
        'name': 'copy_out_done',
        'regexp': 'copied out bytes ([0-9.]+)-([0-9.]+) for id ([0-9.]+)'
    })

    def __free_skbs(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        num_skbs = int(match.group(1))
        for interest in interests:
            interest.tt_free_skbs(trace, time, core, num_skbs)

    patterns.append({
        'name': 'free_skbs',
        'regexp': 'finished freeing ([0-9]+) skbs'
    })

    def __gro_handoff(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        softirq_core = int(match.group(1))
        for interest in interests:
            interest.tt_gro_handoff(trace, time, core, softirq_core)

    patterns.append({
        'name': 'gro_handoff',
        'regexp': 'homa_gro_.* chose core ([0-9]+)'
    })

    def __softirq_invoked(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        for interest in interests:
            interest.tt_softirq_invoked(trace, time, core)

    patterns.append({
        'name': 'softirq_invoked',
        'regexp': 'homa_softirq starting'
    })

    def __rpc_handoff(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        port = int(match.group(2))
        for interest in interests:
            interest.tt_rpc_handoff(trace, time, core, id, port)

    patterns.append({
        'name': 'rpc_handoff',
        'regexp': 'homa_rpc_handoff handing off id ([0-9]+) for port ([0-9]+)'
    })

    def __rpc_queued(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        port = int(match.group(2))
        for interest in interests:
            interest.tt_rpc_queued(trace, time, core, id, port)

    patterns.append({
        'name': 'rpc_queued',
        'regexp': 'homa_rpc_handoff queued id ([0-9]+) for port ([0-9]+)'
    })

    def __wait_found_rpc(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        pid = int(match.group(2))
        port = int(match.group(3))
        type = match.group(4)
        blocked = int(match.group(5))
        for interest in interests:
            interest.tt_wait_found_rpc(trace, time, core, id, pid, port,
                    type, blocked)

    patterns.append({
        'name': 'wait_found_rpc',
        'regexp': 'homa_wait_[^ ]+ found rpc id ([0-9]+), pid ([0-9]+), '
                'port ([0-9]+) via ([a-z_]+), blocked ([0-9]+)'
    })

    def __resend_tx(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        peer = match.group(2)
        offset = int(match.group(3))
        length = int(match.group(4))
        for interest in interests:
            interest.tt_resend_tx(trace, time, core, id, peer, offset, length)

    patterns.append({
        'name': 'resend_tx',
        'regexp': 'Sending RESEND for id ([0-9]+), peer ([^,]+), '
                'offset ([0-9]+), length ([-0-9]+)'
    })

    def __resend_rx(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        offset = int(match.group(2))
        length = int(match.group(2))
        for interest in interests:
            interest.tt_resend_rx(trace, time, core, id, offset, length)

    patterns.append({
        'name': 'resend_rx',
        'regexp': 'resend request for id ([0-9]+), offset ([0-9]+), '
                'length ([-0-9]+)'
    })

    def __retransmit(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        offset = int(match.group(1))
        length = int(match.group(2))
        id = int(match.group(3))
        for interest in interests:
            interest.tt_retransmit(trace, time, core, id, offset, length)

    patterns.append({
        'name': 'retransmit',
        'regexp': 'retransmitting offset ([0-9]+), length ([0-9]+), id ([0-9]+)'
    })

    def __unsched(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        num_bytes = int(match.group(2))
        for interest in interests:
            interest.tt_unsched(trace, time, core, id, num_bytes)

    patterns.append({
        'name': 'unsched',
        'regexp': 'Incoming message for id ([0-9]+) has ([0-9]+) unscheduled'
    })

    def __lock_wait(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        event = match.group(1)
        lock_name = match.group(2)
        for interest in interests:
            interest.tt_lock_wait(trace, time, core, event, lock_name)

    patterns.append({
        'name': 'lock_wait',
        'regexp': '(beginning|ending) wait for (.*) lock'
    })

    def __resend_busy(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        state = int(match.group(2))
        for interest in interests:
            interest.tt_resend_busy(trace, time, core, id, state)

    patterns.append({
        'name': 'resend_busy',
        'regexp': 'sending BUSY from resend, id ([0-9]+), state ([0-9]+)'
    })

    def __softirq_resend(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        offset = int(match.group(2))
        length = int(match.group(3))
        prio = int(match.group(4))
        for interest in interests:
            interest.tt_softirq_resend(trace, time, core, id, offset,
                    length, prio)

    patterns.append({
        'name': 'softirq_resend',
        'regexp': 'resend request for id ([0-9]+), offset ([0-9]+), '
                'length ([0-9]+), prio ([0-9]+)'
    })

    def __rpc_end(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        port = int(match.group(2))
        for interest in interests:
            interest.tt_rpc_end(trace, time, core, id, port)

    patterns.append({
        'name': 'rpc_end',
        'regexp': 'homa_rpc_end invoked for id ([0-9]+), port ([0-9]+)'
    })

    def __grant_check_start(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        for interest in interests:
            interest.tt_grant_check_start(trace, time, core, id)

    patterns.append({
        'name': 'grant_check_start',
        'regexp': 'homa_grant_check_rpc starting for id ([0-9]+)'
    })

    def __grant_check_unlock(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        for interest in interests:
            interest.tt_grant_check_unlock(trace, time, core, id)

    patterns.append({
        'name': 'grant_check_unlock',
        'regexp': r'homa_grant_check_rpc released grant lock \(id ([0-9]+)\)'
    })

    def __rpc_incoming(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        peer = match.group(2)
        received = int(match.group(3))
        length = int(match.group(4))
        for interest in interests:
            interest.tt_rpc_incoming(trace, time, core, id, peer, received, length)

    patterns.append({
        'name': 'rpc_incoming',
        'regexp': 'Incoming RPC id ([0-9]+), peer ([^,]+), ([0-9]+)/([0-9]+) bytes'
    })

    def __rpc_incoming2(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        incoming = int(match.group(2))
        granted = int(match.group(3))
        for interest in interests:
            interest.tt_rpc_incoming2(trace, time, core, id, incoming, granted)

    patterns.append({
        'name': 'rpc_incoming2',
        'regexp': 'RPC id ([0-9]+) has incoming ([-0-9]+), granted ([0-9]+)'
    })

    def __rpc_incoming3(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        length = int(match.group(2))
        remaining = int(match.group(3))
        active_ix = int(match.group(4))
        for interest in interests:
            interest.tt_rpc_incoming3(trace, time, core, id, length,
                    remaining, active_ix)

    patterns.append({
        'name': 'rpc_incoming3',
        'regexp': 'RPC id ([0-9]+): length ([0-9]+), remaining ([0-9]+), '
                'active_ix ([-0-9]+)'
    })

    def __bpages_alloced(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        bpages = int(match.group(2))
        for interest in interests:
            interest.tt_bpages_alloced(trace, time, core, id, bpages)

    patterns.append({
        'name': 'bpages_alloced',
        'regexp': 'RPC id ([0-9]+) has ([0-9]+) bpages allocated'
    })

    def __rpc_outgoing(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        peer = match.group(2)
        sent = int(match.group(3))
        length = int(match.group(4))
        for interest in interests:
            interest.tt_rpc_outgoing(trace, time, core, id, peer, sent, length)

    patterns.append({
        'name': 'rpc_outgoing',
        'regexp': 'Outgoing RPC id ([0-9]+), peer ([^,]+), '
                '([0-9]+)/([0-9]+) bytes'
    })

    def __discard_unknown(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        for interest in interests:
            interest.tt_discard_unknown(trace, time, core, id)

    patterns.append({
        'name': 'discard_unknown',
        'regexp': 'Discarding packet for unknown RPC, id ([0-9]+),'
    })

    def __qdisc_defer(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        offset = int(match.group(2))
        for interest in interests:
            interest.tt_qdisc_defer(trace, time, core, id, offset)

    patterns.append({
        'name': 'qdisc_defer',
        'regexp': 'homa_qdisc_enqueue deferring homa data packet for '
                'id ([0-9]+), offset ([0-9]+)'
    })

    def __qdisc_xmit(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        offset = int(match.group(2))
        for interest in interests:
            interest.tt_qdisc_xmit(trace, time, core, id, offset)

    patterns.append({
        'name': 'qdisc_xmit',
        'regexp': 'homa_qdisc_pacer queuing homa data packet for id ([0-9]+), '
                'offset ([-0-9]+)'
    })

    def __snapshot_clock(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        usecs = int(match.group(1))
        for interest in interests:
            interest.tt_snapshot_clock(trace, time, core, usecs)

    patterns.append({
        'name': 'snapshot_clock',
        'regexp': 'rpc snapshot usecs ([0-9-]+)'
    })


    def __snapshot_client_request(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        msgs_started = int(match.group(1))
        bytes_started = int(match.group(2))
        bytes_done = int(match.group(3))
        msgs_done = int(match.group(4))
        for interest in interests:
            interest.tt_snapshot_client_request(trace, time, core, msgs_started,
                    bytes_started, bytes_done, msgs_done)

    patterns.append({
        'name': 'snapshot_client_request',
        'regexp': 'rpc snapshot client requests started ([0-9]+), '
                'kbytes_started ([0-9]+), kbytes_done ([0-9]+), done ([0-9]+)'
    })

    def __snapshot_client_response(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        msgs_started = int(match.group(1))
        bytes_started = int(match.group(2))
        bytes_done = int(match.group(3))
        msgs_done = int(match.group(4))
        for interest in interests:
            interest.tt_snapshot_client_response(trace, time, core, msgs_started,
                    bytes_started, bytes_done, msgs_done)

    patterns.append({
        'name': 'snapshot_client_response',
        'regexp': 'rpc snapshot client responses started ([0-9]+), '
                'kbytes_started ([0-9]+), kbytes_done ([0-9]+), done ([0-9]+)'
    })

    def __snapshot_server_request(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        msgs_started = int(match.group(1))
        bytes_started = int(match.group(2))
        bytes_done = int(match.group(3))
        msgs_done = int(match.group(4))
        for interest in interests:
            interest.tt_snapshot_server_request(trace, time, core, msgs_started,
                    bytes_started, bytes_done, msgs_done)

    patterns.append({
        'name': 'snapshot_server_request',
        'regexp': 'rpc snapshot server requests started ([0-9]+), '
                'kbytes_started ([0-9]+), kbytes_done ([0-9]+), done ([0-9]+)'
    })

    def __snapshot_server_response(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        msgs_started = int(match.group(1))
        bytes_started = int(match.group(2))
        bytes_done = int(match.group(3))
        msgs_done = int(match.group(4))
        for interest in interests:
            interest.tt_snapshot_server_response(trace, time, core, msgs_started,
                    bytes_started, bytes_done, msgs_done)

    patterns.append({
        'name': 'snapshot_server_response',
        'regexp': 'rpc snapshot server responses started ([0-9]+), '
                'kbytes_started ([0-9]+), kbytes_done ([0-9]+), done ([0-9]+)'
    })

    def __tcp_sendmsg2(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        saved = self.core_saved[core]
        saved['sendmsg_slot'] = int(match.group(1))
        saved['sendmsg_response'] = int(match.group(2))

    patterns.append({
        'name': 'tcp_sendmsg2',
        'regexp': 'tcp_sendmsg new message slot is ([0-9]+), response ([0-9]+)'
    })

    def __tcp_sendmsg(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        saved = self.core_saved[core]
        if not 'sendmsg_slot' in saved:
            return
        source = match.group(1)
        dest = match.group(2)
        msg_length = int(match.group(3))
        sequence = int(match.group(4))
        for interest in interests:
            interest.tt_tcp_sendmsg(trace, time, core, source, dest, msg_length,
                    sequence, saved['sendmsg_slot'], saved['sendmsg_response'])

    patterns.append({
        'name': 'tcp_sendmsg',
        'regexp': 'tcp_sendmsg invoked for message from (0x[a-f0-9]+) to '
                '(0x[a-f0-9]+), length ([0-9]+), starting sequence ([0-9]+)'
    })

    def __tcp_xmit(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        source = match.group(1)
        dest = match.group(2)
        data_bytes = int(match.group(3))
        seq_ack = int(match.group(4))
        for interest in interests:
            interest.tt_tcp_xmit(trace, time, core, source, dest, data_bytes,
                    seq_ack)

    patterns.append({
        'name': 'tcp_xmit',
        'regexp': 'Transmitting TCP packet from (0x[a-f0-9]+) to '
                '(0x[a-f0-9]+), data bytes ([0-9]+), seq/ack ([0-9]+)'
    })

    def __tcp_qdisc(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        source = match.group(1)
        dest = match.group(2)
        data_bytes = int(match.group(3))
        seq_ack = int(match.group(4))
        for interest in interests:
            interest.tt_tcp_qdisc(trace, time, core, source, dest, data_bytes,
                    seq_ack)

    patterns.append({
        'name': 'tcp_qdisc',
        'regexp': 'homa_qdisc_pacer requeued TCP packet from (0x[a-f0-9]+) to '
                '(0x[a-f0-9]+), data bytes ([0-9]+), seq/ack ([0-9]+)'
    })

    def __tcp_nic(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        source = match.group(2)
        dest = match.group(3)
        data_bytes = int(match.group(4))
        seq_ack = int(match.group(5))
        for interest in interests:
            interest.tt_tcp_nic(trace, time, core, source, dest, data_bytes,
                    seq_ack)

    patterns.append({
        'name': 'tcp_nic',
        'regexp': 'sent TCP packet via (mlx|ice) from (0x[a-f0-9]+) to '
                '(0x[a-f0-9]+), data bytes ([0-9]+), seq/ack ([0-9]+)'
    })

    def __tcp_free2(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        self.core_saved[core]['tcp_free_qid'] = int(match.group(1))

    patterns.append({
        'name': 'tcp_free2',
        'regexp': 'freeing TCP skb for qid ([0-9]+)'
    })

    def __tcp_free(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        saved = self.core_saved[core]
        if not 'tcp_free_qid' in saved:
            return
        source = match.group(1)
        dest = match.group(2)
        data_bytes = int(match.group(3))
        seq_ack = int(match.group(4))
        for interest in interests:
            interest.tt_tcp_free(trace, time, core, source, dest, data_bytes,
                    seq_ack, saved['tcp_free_qid'])

    patterns.append({
        'name': 'tcp_free',
        'regexp': 'freeing TCP skb from (0x[a-f0-9]+) to '
                '(0x[a-f0-9]+), data bytes ([0-9]+), seq/ack ([0-9]+)'
    })

    def __tcp_gro(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        source = match.group(1)
        dest = match.group(2)
        data_bytes = int(match.group(3))
        seq_ack = int(match.group(4))
        for interest in interests:
            interest.tt_tcp_gro(trace, time, core, source, dest, data_bytes,
                    seq_ack)
    patterns.append({
        'name': 'tcp_gro',
        'regexp': 'tcp_gro_receive got packet from (0x[a-f0-9]+) to '
                '(0x[a-f0-9]+), data bytes ([0-9]+), seq/ack ([0-9]+)'
    })

    def __tcp_softirq(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        source = match.group(1)
        dest = match.group(2)
        data_bytes = int(match.group(3))
        seq_ack = int(match.group(4))
        for interest in interests:
            interest.tt_tcp_softirq(trace, time, core, source, dest, data_bytes,
                    seq_ack)
    patterns.append({
        'name': 'tcp_softirq',
        'regexp': 'softirq got TCP packet from (0x[a-f0-9]+) to '
                '(0x[a-f0-9]+), data bytes ([0-9]+), seq/ack ([0-9]+)'
    })

    def __tcp_recvmsg(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        source = match.group(1)
        dest = match.group(2)
        msg_length = int(match.group(3))
        sequence = int(match.group(4))
        for interest in interests:
            interest.tt_tcp_recvmsg(trace, time, core, source, dest, msg_length,
                    sequence)

    patterns.append({
        'name': 'tcp_recvmsg',
        'regexp': 'tcp_recvmsg returning message from (0x[a-f0-9]+) to '
                '(0x[a-f0-9]+), length ([0-9]+), ending sequence ([0-9]+)'
    })

    def __txq_stop(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        queue = match.group(1)
        limit = int(match.group(2))
        queued = int(match.group(3))
        for interest in interests:
            interest.tt_txq_stop(trace, time, core, queue, limit, queued)

    patterns.append({
        'name': 'txq_stop',
        'regexp': r'netdev_tx_sent_queue stopped queue (0x[a-f0-9]+): limit '
                '([0-9]+), queued ([0-9]+)'
    })

    def __txq_restart(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        queue = match.group(1)
        for interest in interests:
            interest.tt_txq_restart(trace, time, core, queue)

    patterns.append({
        'name': 'txq_restart',
        'regexp': r'netdev_tx_completed_queue restarted queue (0x[a-f0-9]+)'
    })

    def __freeze_tx(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        daddr = match.group(1)
        for interest in interests:
            interest.tt_freeze_tx(trace, time, core, daddr)

    patterns.append({
        'name': 'freeze_tx',
        'regexp': r'Sending freeze to (0x[a-f0-9]+)'
    })

    def __freeze_rx(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        saddr = match.group(1)
        sport = int(match.group(2))
        for interest in interests:
            interest.tt_freeze_rx(trace, time, core, saddr, sport)

    patterns.append({
        'name': 'freeze_rx',
        'regexp': r'Freezing because of request on port .* from '
                r'(0x[a-f0-9]+):([0-9]+),'
    })

    def __busy_tx(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        id = int(match.group(1))
        for interest in interests:
            interest.tt_busy_tx(trace, time, core, id)

    patterns.append({
        'name': 'busy_tx',
        'regexp': r'sending BUSY from resend, id ([0-9]+),'
    })

    def __task_switch(self, trace: dict[str, Any], time: float, core: int,
            match: re.Match, interests: list[TypeToDo]) -> None:
        pid = int(match.group(2))
        for interest in interests:
            interest.tt_task_switch(trace, time, core, pid)

    patterns.append({
        'name': 'task_switch',
        'regexp': r'finish_task_switch, old pid ([0-9]+), new pid ([0-9]+)'
    })

#------------------------------------------------
# Analyzer: activity
#------------------------------------------------
class AnalyzeActivity:
    """
    Prints statistics about how many RPCs are live and data throughput.
    If --data is specified, generates activity_<node>.data files that
    describe activity over small intervals across the traces. The information
    in the .dat files includes new and total incoming messages, messages
    with grants, KB of outstanding grants, incoming data, and new and total
    outgoing messages.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeGrants')
        dispatcher.interest('AnalyzeIntervals')
        dispatcher.interest('AnalyzeTcppackets')

    def analyze(self) -> None:
        global rpcs, packets, traces

        # Each of the following lists contains <time, event> entries,
        # where event is 'start' or end'. The entry indicates that an
        # input or output message started arriving or completed at the given time.

        # Node name -> list of events for input messages on that server.
        self.node_in_msgs = {}

        # Node name -> count of new incoming messages that started during
        # the trace.
        self.node_in_starts = defaultdict(lambda: 0)

        # Node name -> list of events for output messages on that server.
        self.node_out_msgs = {}

        # Node name -> count of new outgoing messages that started during
        # the trace.
        self.node_out_starts = defaultdict(lambda: 0)

        # Node name -> dictionary that maps from core number to total GRO data
        # received by that core
        self.node_core_in_bytes = {}

        # Node name -> total bytes output by that node
        self.node_out_bytes = {}

        # Node name -> dictionary that maps from core number to total RPCs
        # that used the given core for GRO.
        self.node_core_rpcs = {}

        # Node name -> dictionary that maps from core number to total RPCs
        # still in incoming state at the end of the trace that use the given
        # core for GRO.
        self.node_core_pending = {}

        for node in get_sorted_nodes():
            self.node_in_msgs[node] = []
            self.node_out_msgs[node] = []
            self.node_core_in_bytes[node] = {}
            self.node_out_bytes[node] = 0
            self.node_core_rpcs[node] = defaultdict(lambda: 0)
            self.node_core_pending[node] = defaultdict(lambda: 0)

        # Scan RPCs to collect data
        for id, rpc in rpcs.items():
            node = rpc['node']

            if 'gro_core' in rpc:
                core = rpc['gro_core']
                self.node_core_rpcs[node][core] += 1
                if 'remaining' in rpc:
                    self.node_core_pending[node][core] += 1

            if 'rx_live' in rpc:
                in_start, in_end = rpc['rx_live']
                self.node_in_msgs[node].append([in_start, 'start'])
                self.node_in_msgs[node].append([in_end, 'end'])

            for pkt in rpc['gro_data_pkts']:
                if pkt['offset'] == 0:
                    self.node_in_starts[node] += 1
                    break

            if 'tx_live' in rpc:
                out_start, out_end = rpc['tx_live']
                self.node_out_msgs[node].append([out_start, 'start'])
                self.node_out_msgs[node].append([out_end, 'end'])

            if 'sendmsg' in rpc:
                self.node_out_starts[node] += 1

            sender_id = id^1
            if sender_id in rpcs:
                sender = rpcs[sender_id]
            else:
                sender = None
            for pkt in rpc['gro_data_pkts']:
                time = pkt['gro']
                offset = pkt['offset']
                xmit = None
                if sender != None:
                    xmit = get_xmit_time(offset, sender)
                if (xmit == None) or (xmit > time):
                    xmit = time
                length = get_recv_length(offset, rpc['in_length'])
                if xmit > time:
                    print('\nNegative transmit time for offset %d in id %d: %s' %
                            (offset, id, rpc))
                    print('\nSending RPC: %s' % (sender))

                cores = self.node_core_in_bytes[node]
                core = rpc['gro_core']
                if not core in cores:
                    cores[core] = length
                else:
                    cores[core] += length

            for pkt in rpc['send_data_pkts']:
                self.node_out_bytes[node] += pkt['tso_length']

    def print_rates(self) -> None:
        """
        Print summary information about packet and data rates for both Homa
        and TCP.
        """
        global packets, grants, tcp_packets

        # node -> dictionary of information about that node:
        # homa_pkts:    Total Homa data packets sent by the node
        # homa_bytes:   Total Homa message bytes sent by the node
        # homa_grants:  Homa grants sent by the node
        # tcp_pkts:     TCP packets with data sent by the node
        # tcp_bytes:    Total data sent in TCP packets
        # tcp_acks:     TCP packets with no data
        nodes = defaultdict(lambda : defaultdict(lambda: 0))

        for pkt in packets.values():
            if (not pkt['tx_node'] or not 'tso_length' in pkt
                    or not 'nic' in pkt):
                continue
            node_stats = nodes[pkt['tx_node']]
            node_stats['homa_pkts'] += 1
            node_stats['homa_bytes'] += pkt['tso_length']

        for pkt in grants.values():
            if not pkt['tx_node'] or not 'nic' in pkt:
                continue
            node_stats = nodes[pkt['tx_node']]
            node_stats['homa_grants'] += 1

        for pkt in tcp_packets.values():
            if not pkt['tx_node'] or not 'nic' in pkt:
                continue
            node_stats = nodes[pkt['tx_node']]
            length = pkt['tso_length']
            if length > 0:
                node_stats['tcp_pkts'] += 1
                node_stats['tcp_bytes'] += length
            else:
                node_stats['tcp_acks'] += 1

        print('Summary of packet and data rates for Homa and TCP for each node:')
        print('HomaGbps:      Rate of outgoing Homa message data from node '
                '(Gbps)')
        print('HomaPkts:      Rate of outgoing Homa data packets from node '
                '(K pkts/sec)')
        print('HomaGrants:    Rate of outgoing Homa grant packets from node '
                '(K pkts/sec)')
        print('TcpGbps:       Rate of outgoing TCP data from node (Gbps)')
        print('TcpPkts:       Rate of outgoing TCP packets with data from node '
                '(K pkts/sec)')
        print('TcpAcks:       Rate of outgoing TCP ack packets from node '
                '(K pkts/sec)')
        print()
        print('Node         HomaGbps HomaPkts HomaGrants TcpGbps TcpPkts TcpAcks')
        print('-----------------------------------------------------------------')
        for node in get_sorted_nodes():
            node_stats = nodes[node]
            usecs = traces[node]['last_time'] - traces[node]['first_time']
            print('%-10s    %7.2f  %7.1f    %7.1f %7.2f %7.1f %7.1f' % (
                    node, node_stats['homa_bytes'] * 8e-3 / usecs,
                    node_stats['homa_pkts'] * 1e3 / usecs,
                    node_stats['homa_grants'] * 1e3 / usecs,
                    node_stats['tcp_bytes'] * 8e-3 / usecs,
                    node_stats['tcp_pkts'] * 1e3 / usecs,
                    node_stats['tcp_acks'] * 1e3 / usecs
            ))

    def sum_list(self, events: list[list[Any]]) -> list[list[Any]]:
        """
        Given a list of <time, event> entries where event is 'start' or 'end',
        return a list <num_starts, live_frac, avg_live>:
        num_starts:    Total number of 'start' events
        live_frac:     Fraction of all time when #starts > #ends
        avg_live:      Average value of #starts - #ends
        The input list should be sorted in order of time by the caller.
        """
        num_starts = 0
        cur_live = 0
        live_time = 0
        live_integral = 0

        if not events:
            return [0, 0, 0]
        last_time = events[0][0]

        for time, event in events:
            # print("%9.3f: %s, cur_live %d, live_time %.1f, live_integral %.1f" %
            #         (time, event, cur_live, live_time, live_integral))
            delta = time - last_time
            if cur_live:
                live_time += delta
            live_integral += delta * cur_live
            if event == 'start':
                num_starts += 1
                cur_live += 1
            else:
                cur_live -= 1
            last_time = time
        total_time = events[-1][0] - events[0][0]
        return num_starts, live_time/total_time, live_integral/total_time

    def output(self) -> None:
        global traces

        print('\n-------------------')
        print('Analyzer: activity')
        print('-------------------\n')
        print('Msgs:          Total number of incoming/outgoing messages that were')
        print('               live at some point during the traces')
        print('MsgRate:       Rate at which new messages were initiated (K/sec)')
        print('LiveFrac:      Fraction of time when at least one message was live')
        print('AvgLive:       Average number of live messages')
        print('Gbps:          Total message throughput (Gbps)')
        print('LiveGbps:      Total throughput when at least one message was live (Gbps)')
        print('MaxCore:       Highest incoming throughput via a single GRO core (Gbps)')
        print('MaxFrac:       Highest fraction of all RPCs serviced by a '
                'single GRO core')
        print('MaxPFrac:      Highest fraction of partially received RPCs (at '
                'end of trace)')
        print('               handled by a single GRO core\n')
        print('Incoming messages:')
        print('Node         Msgs MsgRate  LiveFrac  AvgLive    Gbps LiveGbps'
                '     MaxCore      MaxFrac     MaxPFrac')
        print('-------------------------------------------------------------'
                '--------------------------------------')
        for node in get_sorted_nodes():
            if not node in self.node_in_msgs:
                continue
            events = sorted(self.node_in_msgs[node], key=lambda t : t[0])
            max_core = 0
            max_bytes = 0
            total_bytes = 0
            for core, bytes in self.node_core_in_bytes[node].items():
                total_bytes += bytes
                if bytes > max_bytes:
                    max_bytes = bytes
                    max_core = core
            max_gbps = max_bytes*8e-3/(traces[node]['elapsed_time'])
            max_pending = -1
            max_pending_core = -1
            total_pending = 0
            for core, pending in self.node_core_pending[node].items():
                total_pending += pending
                if pending > max_pending:
                    max_pending = pending
                    max_pending_core = core
            max_rpcs = -1
            max_rpcs_core = -1
            total_rpcs = 0
            for core, num_rpcs in self.node_core_rpcs[node].items():
                total_rpcs += num_rpcs
                if num_rpcs > max_rpcs:
                    max_rpcs = num_rpcs
                    max_rpcs_core = core

            elapsed = traces[node]['elapsed_time']
            msgs, liveFrac, avgLive = self.sum_list(events)
            rate = 1e3 * self.node_in_starts[node] / elapsed
            avg_gbps = total_bytes*8e-3 / elapsed
            print('%-10s %6d %7.2f %9.3f %8.2f %7.2f  %7.2f' % (
                    node, msgs, rate, liveFrac, avgLive, avg_gbps,
                    avg_gbps/liveFrac if liveFrac != 0 else 0,
                    ), end='')
            print(' %5.2f (C%02d) %6.3f (C%02d) %6.3f (C%02d)' % (
                    max_gbps, max_core, div_safe(max_rpcs, total_rpcs),
                    max_rpcs_core, div_safe(max_pending, total_pending),
                    max_pending_core))
        print('\nOutgoing messages:')
        print('Node         Msgs MsgRate  LiveFrac  AvgLive    Gbps LiveGbps')
        print('-------------------------------------------------------------')
        for node in get_sorted_nodes():
            if not node in self.node_out_msgs:
                continue
            bytes = self.node_out_bytes[node]
            elapsed = traces[node]['elapsed_time']
            events = sorted(self.node_out_msgs[node])
            msgs, liveFrac, avgLive = self.sum_list(events)
            rate = 1e3 * self.node_out_starts[node] / elapsed
            avg_gbps = bytes*8e-3 / elapsed
            print('%-10s %6d %7.2f %9.3f %8.2f %7.2f  %7.2f' % (
                    node, msgs, rate, liveFrac, avgLive, avg_gbps,
                    avg_gbps/liveFrac if liveFrac != 0 else 0))

        print()
        self.print_rates()

        if options.data:
            for node in get_sorted_nodes():
                f = open('%s/activity_%s.dat' % (options.data, node), 'w')
                f.write('# Node: %s\n' % (node))
                f.write('# Generated at %s.\n' %
                        (time.strftime('%I:%M %p on %m/%d/%Y')))
                f.write('# Statistics about RPC and packet activity on the ')
                f.write('node over %d usec\n' % (options.interval))
                f.write('# intervals:\n')
                f.write('# Time:       End of the time interval\n')
                f.write('# NewRx:      New incoming messages that started during '
                        'the interval\n')
                f.write('# NumRx:      Incoming messages that were partially '
                        'received at the\n')
                f.write('#             end of the interval\n')
                f.write('# RxGts:      Number of incoming RPCS with outstanding grants at the\n')
                f.write('#             end of the interval (doesn\'t include unscheduled)\n')
                f.write('# RxGtKB:     Number of KB for which grants have been sent but data\n')
                f.write('#             not yet received at the end of the interval\n')
                f.write('# RxPkts:     Number of data packets received during the interval\n')
                f.write('# RxGbps:     Throughput of received data during the interval\n')
                f.write('# Incoming:   KB of data that had been transmitted but not yet\n')
                f.write('#             received, as of the end of the interval\n')
                f.write('# NewTx:      New outgoing messages that started during '
                        'the interval\n')
                f.write('# NumTx:      Outgoing messages that were partially '
                        'transmitted at the\n')
                f.write('#             end of the interval\n')
                f.write('\n')
                f.write('#   Time NewRx NumRx RxGts RxGtKB RxPkts RxGbps Incoming NewTx NumTx\n')
                for interval in intervals[node]:
                    f.write('%8.1f' % (interval['time']))
                    if 'rx_starts' in interval:
                        f.write(' %5d %5d' % (interval['rx_starts'],
                                interval['rx_live']))
                    else:
                        f.write(' '*12)
                    if 'rx_grants' in interval:
                        f.write(' %5d %6.0f' % (interval['rx_grants'],
                            interval['rx_grant_bytes']/1000.0))
                    else:
                        f.write(' ' *13)
                    if 'rx_pkts' in interval:
                        f.write(' %6d %6.1f   %6.1f' % (interval['rx_pkts'],
                                gbps(interval['rx_bytes'], options.interval),
                                (interval['rx_data_qdisc']
                                 + interval['rx_data_net'])*1e-3))
                    else:
                        f.write(' '*12)
                    if 'tx_starts' in interval:
                        f.write(' %5d %5d' % (interval['tx_starts'],
                                interval['tx_live_req']
                                + interval['tx_live_resp']))
                    else:
                        f.write(' '*12)
                    f.write('\n')
                f.close()

#------------------------------------------------
# Analyzer: bpages
#------------------------------------------------
class AnalyzeBpages:
    """
    Output information about bpage usage on each of the nodes, as of the
    end of the traces. This information is only available if
    homa_rpc_log_active_tt was invoked before freezing the time traces.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        self.node_rpcs = defaultdict(lambda : 0)
        self.node_bpages = defaultdict(lambda: 0)

    def tt_bpages_alloced(self, trace: dict[str, Any], time: float, core: int,
            id: int, bpages: int):
        node = trace['node']
        self.node_rpcs[node] += 1
        self.node_bpages[node] += bpages

    def output(self) -> None:
        global traces, options
        print('\n-------------------')
        print('Analyzer: bpages')
        print('-------------------')
        print('Bpage usage at the end of the traces')
        print('Node:    Name of a node')
        print('RPCs:    Number of RPCs on that node with bpages allocated')
        print('Bpages:  Total bpages (or partial bpages) allocated on the node')
        print('')
        print('Node         RPCs  Bpages')
        for node in get_sorted_nodes():
            print('%-10s  %5d  %6d' % (node, self.node_rpcs[node],
                    self.node_bpages[node]))


#------------------------------------------------
# Analyzer: bw
#------------------------------------------------
class AnalyzeBw:
    """
    Compute the rate of bytes transmitted and received in data packets for
    each node over the time range given by the --time-range option. If the
    --nodes option in specified, then also compute bandwidth for each node
    considering only packets going to or from that set of peer nodes.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeTcppackets')
        require_options('bw', 'time_range')

    def output(self) -> None:
        global packets

        # Node -> total bytes passed to the NIC during the given time range.
        node_tx = defaultdict(lambda: 0)

        # Node -> total bytes received by GRO during the given time range.
        node_rx = defaultdict(lambda: 0)

        # Count traffic to/from these peers separately.
        peers = {}
        for node in options.nodes.split():
            peers[node] = 1

        # Node -> total bytes transmitted to nodes in peers during the
        # time range
        peer_tx = defaultdict(lambda: 0)

        # Node -> total bytes received from nodes in peers during the
        # time range
        peer_rx = defaultdict(lambda: 0)

        start, end = get_range(options.time_range,
                option_name='--time-range', parse_float=True)
        for pkt in itertools.chain(packets.values(), tcp_packets.values()):
            if 'tso_length' in pkt and 'nic' in pkt and 'tx_node' in pkt:
                nic = pkt['nic']
                tx_node = pkt['tx_node']
                tso_length = pkt['tso_length']
                if nic >= start and nic < end:
                    node_tx[tx_node] += tso_length
                    if 'rx_node' in pkt and pkt['rx_node'] in peers:
                        peer_tx[tx_node] += tso_length
            if 'gro' in pkt and 'rx_node' in pkt:
                gro = pkt['gro']
                rx_node = pkt['rx_node']
                length = pkt['length']
                if gro >= start and gro < end:
                    node_rx[rx_node] += length
                    if 'tx_node' in pkt and pkt['tx_node'] in peers:
                        peer_rx[rx_node] += length

        print('\n--------------------')
        print('Analyzer: bw')
        print('--------------------')

        print('\nInput and output bandwidth for each node in the time range from')
        print('%.3f to %.3f' % (start, end), end='')
        if peers:
            print('. For the Alt measurements below, only traffic')
            print('to/from the following nodes was considered:')
            nodes = options.nodes.split()
            for i in range(0, len(nodes), 5):
                line = ''
                for node in nodes[i:i+5]:
                   line += '%-10s' % (node)
                print(line.rstrip())
        else:
            print(':')
        print('Node:   Name of node')
        print('Tx:     Rate of message bytes passed to the NIC by Node '
                'during the')
        print('        time range (Gbps)')
        print('Rx:     Rate of message bytes received by GRO on Node '
                'during the')
        print('        time range (Gbps)')
        if peers:
            print('AltTx:  Rate of message bytes transmitted by Node to the '
                    'nodes listed above')
            print('AltRx:  Rate of message bytes received by Node from the '
                    'nodes listed above')

        alt = '    AltTx   AltRx' if peers else ''
        print('\nNode             Tx      Rx%s' % (alt))
        for node in get_sorted_nodes():
            if peers:
                peer_string = ' %7.1f %7.1f' % (
                    (peer_tx[node] * 8 / (end - start)) * 1e-3,
                    (peer_rx[node] * 8 / (end - start)) * 1e-3)
            else:
                peer_string = ''
            print(' %-9s  %7.1f %7.1f %s' % (node,
                    (node_tx[node] * 8 / (end - start)) * 1e-3,
                    (node_rx[node] * 8 / (end - start)) * 1e-3, peer_string))
            # print('node_tx[%s]: %d, end - start %.1f, bits/usec %.1f' % (node,
            #         node_tx[node], end - start,
            #         (node_tx[node] * 8 / (end - start))))

#------------------------------------------------
# Analyzer: copy
#------------------------------------------------
class AnalyzeCopy:
    """
    Measures the throughput of copies between user space and kernel space.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        return

    def init_trace(self, trace: dict[str, Any]) -> None:
        trace['copy'] = {
            # Keys are cores; values are times when most recent copy from
            # user space started on that core
            'in_start': {},

            # Total bytes of data copied from user space for large messages
            'large_in_data': 0,

            # Total microseconds spent copying data for large messages
            'large_in_time': 0.0,

            # Total number of large messages copied into kernel
            'large_in_count': 0,

            # List of copy times for messages no larger than 1200 B
            'small_in_times': [],

            # Total time spent copying in data for all messages
            'total_in_time': 0.0,

            # Keys are cores; values are times when most recent copy to
            # user space started on that core
            'out_start': {},

            # Keys are cores; values are times when most recent copy to
            # user space ended on that core
            'out_end': {},

            # Keys are cores; values are sizes of last copy to user space
            'out_size': {},

            # Total bytes of data copied to user space for large messages
            'large_out_data': 0,

            # Total microseconds spent copying data for large messages
            'large_out_time': 0.0,

            # Total microseconds spent copying data for large messages,
            # including time spent freeing skbs.
            'large_out_time_with_skbs': 0.0,

            # Total number of large messages copied out of kernel
            'large_out_count': 0,

            # List of copy times for messages no larger than 1200 B
            'small_out_times': [],

            # Total time spent copying out data for all messages
            'total_out_time': 0.0,

            # Total number of skbs freed after copying data to user space
            'skbs_freed': 0,

            # Total time spent freeing skbs after copying data
            'skb_free_time': 0.0
        }

    def tt_copy_in_start(self, trace: dict[str, Any], time: float, core: int) -> None:
        stats = trace['copy']
        stats['in_start'][core] = time

    def tt_copy_in_done(self, trace: dict[str, Any], time: float, core: int,
            id: str, num_bytes: int) -> None:
        global options
        stats = trace['copy']
        if core in stats['in_start']:
            delta = time - stats['in_start'][core]
            stats['total_in_time'] += delta
            if num_bytes <= 1000:
                stats['small_in_times'].append(delta)
            elif num_bytes >= 5000:
                stats['large_in_data'] += num_bytes
                stats['large_in_time'] += delta
                stats['large_in_count'] += 1
            if 0 and options.verbose:
                print('%9.3f Copy in finished [C%02d]: %d bytes, %.1f us, %5.1f Gbps' %
                        (time, core, num_bytes, delta, 8e-03*num_bytes/delta))

    def tt_copy_out_start(self, trace: dict[str, Any], time: float, core: int,
            id: int) -> None:
        stats = trace['copy']
        stats['out_start'][core] = time

    def tt_copy_out_done(self, trace: dict[str, Any], time: float, core: int,
            id: int, start: int, end: int) -> None:
        global options
        stats = trace['copy']
        num_bytes = end - start
        if core in stats['out_start']:
            stats['out_end'][core] = time
            stats['out_size'][core] = num_bytes
            delta = time - stats['out_start'][core]
            stats['out_start'][core] = time
            stats['total_out_time'] += delta
            if num_bytes <= 1000:
                stats['small_out_times'].append(delta)
            elif num_bytes >= 5000:
                stats['large_out_data'] += num_bytes
                stats['large_out_time'] += delta
                stats['large_out_time_with_skbs'] += delta
                stats['large_out_count'] += 1
            if 0 and options.verbose:
                print('%9.3f Copy out finished [C%02d]: %d bytes, %.1f us, %5.1f Gbps' %
                        (time, core, num_bytes, delta, 8e-03*num_bytes/delta))

    def tt_free_skbs(self, trace: dict[str, Any], time: float, core: int,
            num_skbs: int) -> None:
        stats = trace['copy']
        if core in stats['out_end']:
            delta = time - stats['out_end'][core]
            stats['skbs_freed'] += num_skbs
            stats['skb_free_time'] += delta
            if stats['out_size'][core] >= 5000:
                stats['large_out_time_with_skbs'] += delta

    def output(self) -> None:
        global traces
        print('\n---------------')
        print('Analyzer: copy')
        print('---------------')
        print('Performance of data copying between user space and kernel:')
        print('Node:     Name of node')
        print('#Short:   Number of short blocks copied (<= 1000 B)')
        print('Min:      Minimum copy time for a short block (usec)')
        print('P50:      Median copy time for short blocks (usec)')
        print('P90:      90th percentile copy time for short blocks (usec)')
        print('P99:      99th percentile copy time for short blocks (usec)')
        print('Max:      Maximum copy time for a short block (usec)')
        print('Avg:      Average copy time for short blocks (usec)')
        print('#Long:    Number of long blocks copied (>= 5000 B)')
        print('TputC:    Average per-core throughput for copying long blocks')
        print('          when actively copying (Gbps)')
        print('TputN:    Average long block copy throughput for the node (Gbps)')
        print('Cores:    Average number of cores copying long blocks')
        print('')
        print('Copying from user space to kernel:')
        print('Node       #Short   Min   P50   P90   P99   Max   Avg  #Long  '
                'TputC TputN Cores')
        print('--------------------------------------------------------------'
                '-----------------')
        for node in get_sorted_nodes():
            trace = traces[node]
            stats = trace['copy']

            num_short = len(stats['small_in_times'])
            if num_short == 0:
                min = p50 = p90 = p99 = max = avg = 0.0
            else:
                sorted_data = sorted(stats['small_in_times'])
                min = sorted_data[0]
                p50 = sorted_data[50*num_short//100]
                p90 = sorted_data[90*num_short//100]
                p99 = sorted_data[99*num_short//100]
                max = sorted_data[-1]
                avg = sum(sorted_data)/num_short

            num_long = stats['large_in_count']
            if stats['large_in_time'] == 0:
                core_tput = '   N/A'
                node_tput = '   N/A'
                cores = 0
            else:
                core_tput = '%6.1f' % (8e-03*stats['large_in_data']
                            /stats['large_in_time'])
                node_tput = '%6.1f' % (8e-03*stats['large_in_data']
                            /trace['elapsed_time'])
                cores = stats['total_in_time']/trace['elapsed_time']
            print('%-10s %6d%6.1f%6.1f%6.1f%6.1f%6.1f%6.1f  %5d %s%s %5.2f' %
                    (node, num_short, min, p50, p90, p99, max, avg, num_long,
                    core_tput, node_tput, cores))

        print('\nCopying from kernel space to user:')
        print('Node       #Short   Min   P50   P90   P99   Max   Avg  #Long  '
                'TputC TputN Cores')
        print('--------------------------------------------------------------'
                '-----------------')
        for node in get_sorted_nodes():
            trace = traces[node]
            stats = trace['copy']

            num_short = len(stats['small_out_times'])
            if num_short == 0:
                min = p50 = p90 = p99 = max = avg = 0.0
            else:
                sorted_data = sorted(stats['small_out_times'])
                min = sorted_data[0]
                p50 = sorted_data[50*num_short//100]
                p90 = sorted_data[90*num_short//100]
                p99 = sorted_data[99*num_short//100]
                max = sorted_data[-1]
                avg = sum(sorted_data)/num_short

            num_long = stats['large_out_count']
            if stats['large_out_time'] == 0:
                core_tput = '   N/A'
                node_tput = '   N/A'
                cores = 0
            else:
                core_tput = '%6.1f' % (8e-03*stats['large_out_data']
                            /stats['large_out_time'])
                node_tput = '%6.1f' % (8e-03*stats['large_out_data']
                            /trace['elapsed_time'])
                cores = stats['total_out_time']/trace['elapsed_time']
            print('%-10s %6d%6.1f%6.1f%6.1f%6.1f%6.1f%6.1f  %5d %s%s %5.2f' %
                    (node, num_short, min, p50, p90, p99, max, avg, num_long,
                    core_tput, node_tput, cores))

        print('\nImpact of freeing socket buffers while copying to user:')
        print('Node:     Name of node')
        print('#Freed:   Number of skbs freed')
        print('Time:     Average time to free an skb (usec)')
        print('Tput:     Effective kernel->user throughput per core (TputC) including')
        print('          skb freeing (Gbps)')
        print('')
        print('Node       #Freed   Time   Tput')
        print('-------------------------------')
        for node in get_sorted_nodes():
            trace = traces[node]
            stats = trace['copy']
            stats['skbs_freed']
            if stats['skbs_freed'] == 0:
                free_time = 0
                tput = 0
            else:
                free_time = stats['skb_free_time']/stats['skbs_freed']
                if stats['large_out_time_with_skbs']:
                    tput = '%6.1f' % (8e-03*stats['large_out_data']
                        /stats['large_out_time_with_skbs'])
                else:
                    tput = '   N/A'
            print('%-10s %6d %6.2f %s' % (node, stats['skbs_freed'],
                    free_time, tput))

#------------------------------------------------
# Analyzer: core
#------------------------------------------------
class AnalyzeCore:
    """
    Generates statistics about activity on a single core. Requires the --node,
    --core, and --data options.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        require_options('core', 'data', 'node')

        # List of all intervals over the life of the trace, each list entry
        # is a dictionary with the following values related to that interval:
        # time:          Ending time of the interval
        # gro_data:      Number of incoming data packets processed by GRO
        # gro_grant:     Number of incoming grant packets processed by GRO
        # softirq_data:  Number of incoming data packets processed by SoftIRQ
        # softirq_grant: Number of incoming grant packets processed by SoftIRQ
        # resends:       Number of incoming resend requests processed by SoftIRQ
        # busy:          Number of BUSY packets sent
        # grant_sends:   Number of GRANT packets sent
        self.intervals = []

    def init_trace(self, trace: dict[str, Any]) -> None:
        # Target core id -> list of times when gro chose that core but
        # SoftIRQ hasn't yet woken up
        self.gro_handoffs = defaultdict(list)

    def get_interval(self, t: float) -> dict[str, Any]:
        """
        Find the interval corresponding to time t, initializing new intervals
        when needed.
        """
        global options

        interval_length = options.interval
        while True:
            if len(self.intervals) == 0:
                end = int(t)//interval_length * interval_length
                self.intervals.append({'time': end})
                interval = self.intervals[0]
            else:
                first_end = self.intervals[0]['time']
                i = int((t - (first_end - interval_length))//interval_length)
                if i < 0:
                    raise Exception('Unexpected index %d (time %9.1f) in '
                            'AnalyzeCore.get_interval' % (i, t))
                if i < len(self.intervals):
                    return self.intervals[i]
                self.intervals.append({'time': first_end
                        + interval_length*len(self.intervals)})
                interval = self.intervals[-1]
            interval['gro_data']= 0
            interval['gro_grant']= 0
            interval['softirq_data'] = 0
            interval['softirq_grant'] = 0
            interval['resends'] = 0
            interval['busy'] = 0
            interval['grant_sends'] = 0

    def inc_counter(self, trace: dict[str, Any], time: float, core: int,
            name: str) -> None:
        """
        Does most of the work of the tt_* methods below: increment the
        counter given by name if the record is for the right core.
        """
        global options
        if (core != options.core) or (trace['node'] != options.node):
            return
        self.get_interval(time)[name] += 1

    def tt_gro_data(self, trace: dict[str, Any], time: float, core: int,
            peer: str, id: int, offset: int, prio: int) -> None:
        self.inc_counter(trace, time, core, 'gro_data')

    def tt_gro_grant(self, trace: dict[str, Any], time: float, core: int,
            peer: str, id: int, offset: int, prio: int) -> None:
        self.inc_counter(trace, time, core, 'gro_grant')

    def tt_softirq_data(self, trace: dict[str, Any], time: float, core: int,
            id: int, offset: int, msg_length: int) -> None:
        self.inc_counter(trace, time, core, 'softirq_data')

    def tt_softirq_grant(self, trace: dict[str, Any], time: float, core: int,
            id: int, offset: int, priority: int, increment: int) -> None:
        self.inc_counter(trace, time, core, 'softirq_grant')

    def tt_softirq_resend(self, trace: dict[str, Any], time: float, core: int,
            id: str, offset: int, length: int, prio: int) -> None:
        self.inc_counter(trace, time, core, 'resends')

    def tt_resend_busy(self, trace: dict[str, Any], time: float, core: int,
            id: int, state: str) -> None:
        self.inc_counter(trace, time, core, 'busy')

    def tt_send_grant(self, trace: dict[str, Any], time: float, core: int,
            id: int, offset: int, priority: int, increment: int) -> None:
        self.inc_counter(trace, time, core, 'grant_sends')

    def output(self) -> None:
        global options

        print('\n-------------------')
        print('Analyzer: core')
        print('-------------------')

        if not self.intervals:
            print('No data found for core %d on %s' % (options.core,
                    options.node))
            return

        print('\nOverall statistics:')
        print('                                      Total Avg/Interval')
        l = len(self.intervals)
        total = sum_fields(self.intervals, 'softirq_data')
        print('Data packets processed by SoftIRQ:   %6d   %6.1f' %
                (total, total/l))
        total = sum_fields(self.intervals, 'softirq_grant')
        print('Grants processed by SoftIRQ:         %6d   %6.1f' %
                (total, total/l))
        total = sum_fields(self.intervals, 'resends')
        print('Resends processed by SoftIRQ:        %6d   %6.1f' %
                (total, total/l))
        total = sum_fields(self.intervals, 'busy')
        print('BUSY packets sent:                   %6d   %6.1f' %
                (total, total/l))
        total = sum_fields(self.intervals, 'grant_sends')
        print('GRANT packets sent:                  %6d   %6.1f' %
                (total, total/l))

        f = open('%s/core_%s-%d.dat' % (options.data, options.node,
                options.core), 'w')
        f.write('# Node: %s\n' % (options.node))
        f.write('# Core: %d\n' % (options.core))
        f.write('# Generated at %s.\n' %
                (time.strftime('%I:%M %p on %m/%d/%Y')))
        f.write('#\n')
        f.write('# Statistics about activity on core %d of %s over %d usec '
                'intervals:\n' % (options.core, options.node,
                options.interval))
        f.write('# Time:      End of the time interval\n')
        f.write('# GroD:      Data packets processed by GRO\n')
        f.write('# GroG:      Grant packets processed by GRO\n')
        f.write('# SoftD:     Data packets processed by SoftIRQ\n')
        f.write('# SoftG:     Grant packets processed by SoftIRQ\n');
        f.write('# SoftR:     RESEND requests processed by SoftIRQ\n');
        f.write('# TxBusy:    BUSY packets sent\n');
        f.write('# TxGrant:   GRANT packets sent\n');

        f.write('\n    Time  GroD  GroG SoftD  SoftG SoftR TxBusy TxGrant\n')
        total = 0
        for interval in self.intervals:
            if not 'softirq_data' in interval:
                print('Interval: %s' % (interval))
            f.write('%8.1f %5d %5d %5d  %5d %5d  %5d   %5d\n'
                    % (interval['time'], interval['gro_data'],
                    interval['gro_grant'], interval['softirq_data'],
                    interval['softirq_grant'], interval['resends'],
                    interval['busy'], interval['grant_sends']))

#------------------------------------------------
# Analyzer: coregaps
#------------------------------------------------
class AnalyzeCoregaps:
    """
    Analyzes events on all cores to identify long gaps (periods of time
    where there were no trace records for an individual core).
    """

    def __init__(self, dispatcher: Dispatcher) -> None:

        # node -> dictionary mapping core -> time of most recent
        # event on that core.
        self.last_event = {}

        # node -> list of <node, core, start, length> tuples: node and core
        # identify a particular core, and start and length describe
        # a gap where that core was idle.
        self.node_gaps = {}

        self.gap_threshold = 5000

    def init_trace(self, trace: dict[str, Any]) -> None:
        self.cur_node = {}
        self.last_event[trace['node']] = self.cur_node
        self.node_gaps[trace['node']] = []

    def tt_all(self, trace: dict[str, Any], t: float, core: int, msg: str) -> None:
        if core in self.cur_node:
            gap = t - self.cur_node[core]
            if gap > self.gap_threshold:
                self.node_gaps[trace['node']].append([trace['node'], core,
                        self.cur_node[core], gap])
        self.cur_node[core] = t

    def output(self) -> None:
        global options
        max_per_node = 5

        print('\n-------------------')
        print('Analyzer: coregaps')
        print('-------------------')
        print('')
        print('Longest time intervals where no timetrace events were recorded')
        print('for a core (limit: %d gaps per node):' % (max_per_node))
        print('')

        # Identify gaps that occurred at the end of the traces (no
        # terminating record for the gap).
        for node, core_times in self.last_event.items():
            trace_last = traces[node]['last_time']
            for core in core_times.keys():
                gap = trace_last - core_times[core]
                if gap > self.gap_threshold:
                    self.node_gaps[node].append([node, core, core_times[core], gap])

        if len(self.node_gaps) == 0:
            print('There were no gaps longer than %.1f ms' %
                    (self.gap_threshold/1000))
            return

        print('Node       Core     Start   Length (ms)')
        for node in get_sorted_nodes():
            if not node in self.last_event:
                continue
            node_cores = self.last_event[node]
            gaps = sorted(self.node_gaps[node], key=lambda t : t[3],
                    reverse=True)
            count = 0
            for gap in gaps:
                if len(gap) != 4:
                    print('Bad gap: %s' % (gap))
            for gap_node, core, start, length in gaps:
                print('%-10s %4d %9.1f   %6.1f' % (gap_node, core, start,
                        length/1000))
                count += 1
                if count >= max_per_node:
                    break

#------------------------------------------------
# Analyzer: delay
#------------------------------------------------
class AnalyzeDelay:
    """
    Prints information about various delays, including delays associated
    with packets at various stages, delays in waking up threads, and elapsed
    time spent in homa_recvmsg. With --verbose, prints information about
    specific instances of long delays. If --plot is specified, plots will be
    generated for some statistics, such as delays in freeing tx packets and
    time spent in homa_recvmsg.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeIntervals')
        dispatcher.interest('AnalyzeTcppackets')

        # <delay, end time> for gro->softirq handoffs
        self.softirq_wakeups = []

        # RPC id -> time when homa_rpc_handoff handed off that RPC to a thread.
        self.rpc_handoffs = {}

        # RPC id -> time when homa_rpc_handoff queued the RPC.
        self.rpc_queued = {}

        # <delay, end time, node> for softirq->app handoffs (thread was polling)
        self.app_poll_wakeups = []

        # <delay, end time, node> for softirq->app handoffs (thread was sleeping)
        self.app_sleep_wakeups = []

        # <delay, end time, node> for softirq->app handoffs when RPC was queued
        # (for request messages, i.e. on server)
        self.app_queue_req_wakeups = []

        # <delay, end time, node> for softirq->app handoffs when RPC was queued
        # (for response messages, i.e. on client)
        self.app_queue_rsp_wakeups = []

        # Node -> dictionary: core -> most recent time when homa_recvmsg
        # was invoked on that core (nonexistent if homa_recvmsg returned
        # since the last invocation)
        self.node_core_start = defaultdict(lambda: defaultdict())

        # Node -> list of elapsed times spent in homa_recvmsg calls on that
        # node when the result was a request message.
        self.node_request_times = defaultdict(list)

        # Node -> list of elapsed times spent in homa_recvmsg calls on that
        # node when the result was a response message.
        self.node_response_times = defaultdict(list)

    def init_trace(self, trace: dict[str, Any]) -> None:
        # Target core id -> list of times when gro chose that core but
        # SoftIRQ hasn't yet woken up
        self.gro_handoffs = defaultdict(list)

    def tt_gro_handoff(self, trace: dict[str, Any], time: float, core: int,
            softirq_core: int) -> None:
        self.gro_handoffs[softirq_core].append(time)

    def tt_softirq_invoked(self, trace: dict[str, Any], time: float, core: int) -> None:
        if not self.gro_handoffs[core]:
            return
        self.softirq_wakeups.append([time - self.gro_handoffs[core][0], time,
                trace['node']])
        self.gro_handoffs[core].pop(0)

    def tt_rpc_handoff(self, trace: dict[str, Any], time: float, core: int,
            id: int, port: int) -> None:
        if id in self.rpc_handoffs:
            print('Multiple RPC handoffs for id %s on %s: %9.3f and %9.3f' %
                    (id, trace['node'], self.rpc_handoffs[id], time),
                    file=sys.stderr)
        self.rpc_handoffs[id] = time

    def tt_rpc_queued(self, trace: dict[str, Any], time: float, core: int,
            id: int, port: int) -> None:
        self.rpc_queued[id] = time

    def tt_wait_found_rpc(self, trace: dict[str, Any], time: float, core: int,
            id: int, pid: int, port: int, type: str, blocked: int) -> None:
        if id in self.rpc_handoffs:
            delay = time - self.rpc_handoffs[id]
            if blocked:
                self.app_sleep_wakeups.append([delay, time, trace['node']])
            else:
                self.app_poll_wakeups.append([delay, time, trace['node']])
            del self.rpc_handoffs[id]
        elif id in self.rpc_queued and blocked == 0:
            if id & 0x1:
                self.app_queue_req_wakeups.append([time - self.rpc_queued[id],
                        time, trace['node']])
            else:
                self.app_queue_rsp_wakeups.append([time - self.rpc_queued[id],
                        time, trace['node']])
            del self.rpc_queued[id]

    def tt_recvmsg_start(self, trace: dict[str, Any], t: float, core: int,
            port: int, pid: int):
        self.node_core_start[trace['node']][core] = t

    def tt_recvmsg_done(self, trace: dict[str, Any], t: float, core: int,
            id: int, status: int) -> None:
        start = self.node_core_start[trace['node']].get(core, None)
        if start != None:
            elapsed = t - start
            if id & 1:
                self.node_request_times[trace['node']].append(elapsed)
            else:
                self.node_response_times[trace['node']].append(elapsed)
            del self.node_core_start[trace['node']][core]

    def print_pkt_delays(self) -> None:
        """
        Prints basic packet delay info, returns verbose output for optional
        printing by caller.
        """
        global packets, grants, options

        # Each of the following lists holds <delay, pkt_id, time> tuples for
        # a particular stage of a packet's lifetime, where delay is the
        # delay through that stage, pkt_id identifies the packet (rpc_id:offset)
        # and time is when the delay ended.
        short_to_nic = []
        short_to_gro = []
        short_to_softirq = []
        short_free = []
        short_total = []

        long_to_nic = []
        long_to_gro = []
        long_to_softirq = []
        long_free = []
        long_total = []

        grant_to_nic = []
        grant_to_gro = []
        grant_to_softirq = []
        grant_free = []
        grant_total = []

        # Collect statistics about delays within individual packets.
        # short_limit = get_mtu()
        # if short_limit == 0:
        #     short_limit = 1000000
        short_limit = 1000
        for p, pkt in packets.items():
            if (pkt['msg_length'] != None) and (pkt['msg_length'] <= short_limit):
                if ('xmit' in pkt) and ('nic' in pkt):
                    delay = pkt['nic'] - pkt['xmit']
                    if delay > 0:
                        short_to_nic.append([delay, p, pkt['nic']])
                if ('nic' in pkt) and ('gro' in pkt):
                    delay = pkt['gro'] - pkt['nic']
                    if delay > 0:
                        short_to_gro.append([delay, p, pkt['gro']])
                if ('gro' in pkt) and ('softirq' in pkt):
                    delay = pkt['softirq'] - pkt['gro']
                    if delay > 0:
                        short_to_softirq.append([delay, p, pkt['softirq']])
                if ('softirq' in pkt) and ('xmit' in pkt):
                    delay = pkt['softirq'] - pkt['xmit']
                    if delay > 0:
                        short_total.append([delay, p, pkt['softirq']])
                if ('nic' in pkt) and ('free_tx_skb' in pkt):
                    delay = pkt['free_tx_skb'] - pkt['nic']
                    if delay > 0:
                        short_free.append([delay, p, pkt['free_tx_skb']])
            else:
                if 'tso_length' in pkt:
                    if 'nic' in pkt:
                        delay = -1
                        if 'qdisc_xmit' in pkt:
                            delay = pkt['nic'] - pkt['qdisc_xmit']
                        elif 'xmit' in pkt:
                            delay = pkt['nic'] - pkt['xmit']
                        if delay > 0:
                            long_to_nic.append([delay, p, pkt['nic']])
                        if 'free_tx_skb' in pkt:
                            delay = pkt['free_tx_skb'] - pkt['nic']
                            if delay > 0:
                                long_free.append([delay, p, pkt['free_tx_skb']])
                if ('nic' in pkt) and ('gro' in pkt):
                    delay = pkt['gro'] - pkt['nic']
                    if delay > 0:
                        long_to_gro.append([delay, p, pkt['gro']])
                if ('gro' in pkt) and ('softirq' in pkt):
                    delay = pkt['softirq'] - pkt['gro']
                    if delay > 0:
                        long_to_softirq.append([delay, p, pkt['softirq']])
                if ('softirq' in pkt) and ('xmit' in pkt):
                    delay = pkt['softirq'] - pkt['xmit']
                    if delay > 0:
                        long_total.append([delay, p, pkt['softirq']])

        for p, pkt in grants.items():
            if ('xmit' in pkt) and ('nic' in pkt):
                delay = pkt['nic'] - pkt['xmit']
                if delay > 0:
                    grant_to_nic.append([delay, p, pkt['nic']])
            if ('nic' in pkt) and ('gro' in pkt):
                delay = pkt['gro'] - pkt['nic']
                if delay > 0:
                    grant_to_gro.append([delay, p, pkt['gro']])
            if ('gro' in pkt) and ('softirq' in pkt):
                delay = pkt['softirq'] - pkt['gro']
                if delay > 0:
                    grant_to_softirq.append([delay, p, pkt['softirq']])
            if ('softirq' in pkt) and ('xmit' in pkt):
                delay = pkt['softirq'] - pkt['xmit']
                if delay > 0:
                    grant_total.append([delay, p, pkt['softirq']])
            if ('nic' in pkt) and ('free_tx_skb' in pkt):
                delay = pkt['free_tx_skb'] - pkt['nic']
                if delay > 0:
                    grant_free.append([delay, p, pkt['free_tx_skb']])

        print('\n----------------')
        print('Analyzer: delay')
        print('----------------')
        print('Delays in the transmission and processing of data and grant packets')
        print('(all times in usecs):')
        print('Xmit:     Time from udp_xmit call until driver queued packet for NIC')
        print('          (for grants, includes time in homa_send_grants and')
        print('          homa_xmit_control)')
        print('Net:      Time from when NIC received packet until GRO started processing')
        print('SoftIRQ:  Time from GRO until SoftIRQ started processing')
        print('Free:     Time from when NIC received packet until packet was returned')
        print('          to Linux and freed')
        print('Total:    Total time from udp_xmit call until SoftIRQ '
                'processing')

        def print_pcts(data: list[float], label: str) -> None:
            data.sort(key=lambda t : t[0])
            if not data:
                print('%-10s      0' % (label))
            else:
                print('%-10s %7d %5.1f %6.1f %6.1f %6.1f %6.1f %7.1f %6.1f' % (label,
                    len(data), data[0][0], data[10*len(data)//100][0],
                    data[50*len(data)//100][0], data[90*len(data)//100][0],
                    data[99*len(data)//100][0], data[len(data)-1][0],
                    list_avg(data, 0)))
        print('\nPhase        Count   Min    P10    P50    P90    P99     Max    Avg')
        print('-------------------------------------------------------------------')
        print('Data packets from messages <= %d bytes:' % (short_limit))
        print_pcts(short_to_nic, 'Xmit')
        print_pcts(short_to_gro, 'Net')
        print_pcts(short_to_softirq, 'SoftIRQ')
        print_pcts(short_free, 'Free')
        print_pcts(short_total, 'Total')

        print('\nData packets from messages > %d bytes:' % (short_limit))
        print_pcts(long_to_nic, 'Xmit')
        print_pcts(long_to_gro, 'Net')
        print_pcts(long_to_softirq, 'SoftIRQ')
        print_pcts(long_free, 'Free')
        print_pcts(long_total, 'Total')

        print('\nGrants:')
        print_pcts(grant_to_nic, 'Xmit')
        print_pcts(grant_to_gro, 'Net')
        print_pcts(grant_to_softirq, 'SoftIRQ')
        print_pcts(grant_free, 'Free')
        print_pcts(grant_total, 'Total')

        # Handle --verbose for packet-related delays.
        def print_worst(data: list[float], label: str) -> None:
            global rpcs

            # The goal is to print about 20 packets covering the 98th-100th
            # percentiles; we'll print one out of every "interval" packets.
            result = ''
            num_pkts = len(data)
            interval = num_pkts//(50*20)
            if interval == 0:
                interval = 1
            for i in range(num_pkts-1, num_pkts - 20*interval, -interval):
                if i < 0:
                    break
                pkt = data[i]
                recv_id = int(pkt[1].split(':')[0]) ^ 1
                dest = '      ????   ??'
                if recv_id in rpcs:
                    rpc = rpcs[recv_id]
                    if 'gro_core' in rpc:
                        dest = '%10s %4d' % (rpc['node'], rpc['gro_core'])
                    else:
                        dest = '%10s   ??' % (rpc['node'])
                result += '%-8s %6.1f  %20s %s %9.3f %5.1f\n' % (label, pkt[0],
                        pkt[1], dest, pkt[2], i*100/num_pkts)
            return result

        verbose = 'Sampled packets with outlier delays:\n'
        verbose += 'Phase:    Phase of delay: Xmit, Net, or SoftIRQ\n'
        verbose += 'Delay:    Delay for this phase\n'
        verbose += 'Packet:   Sender\'s identifier for packet: rpc_id:offset\n'
        verbose += 'Node:     Node where packet was received\n'
        verbose += 'Core:     Core where homa_gro_receive processed packet\n'
        verbose += 'EndTime:  Time when phase completed\n'
        verbose += 'Pctl:     Percentile of this packet\'s delay\n\n'
        verbose += ('Phase   Delay (us)             Packet   RecvNode Core   '
                'EndTime  Pctl\n')
        verbose += ('--------------------------------------------------------'
                '-------------\n')

        verbose += 'Data packets from messages  <= %d bytes:\n' % (short_limit)
        verbose += print_worst(short_to_nic, 'Xmit')
        verbose += print_worst(short_to_gro, 'Net')
        verbose += print_worst(short_to_softirq, 'SoftIRQ')
        verbose += print_worst(short_total, 'Total')

        verbose += '\nData packets from messages > %d bytes:\n' % (short_limit)
        verbose += print_worst(long_to_nic, 'Xmit')
        verbose += print_worst(long_to_gro, 'Net')
        verbose += print_worst(long_to_softirq, 'SoftIRQ')
        verbose += print_worst(long_total, 'Total')

        verbose += '\nGrants:\n'
        verbose += print_worst(grant_to_nic, 'Xmit')
        verbose += print_worst(grant_to_gro, 'Net')
        verbose += print_worst(grant_to_softirq, 'SoftIRQ')
        verbose += print_worst(grant_total, 'Total')

        # Redo the statistics gathering, but only include the worst packets
        # from each category.
        if short_total:
            min_short = short_total[98*len(short_total)//100][0]
            max_short = short_total[99*len(short_total)//100][0]
        else:
            min_short = 0
            max_short = 0
        if long_total:
            min_long = long_total[98*len(long_total)//100][0]
            max_long = long_total[99*len(long_total)//100][0]
        else:
            min_long = 0
            max_long = 0
        if grant_total:
            min_grant = grant_total[98*len(grant_total)//100][0]
            max_grant = grant_total[99*len(grant_total)//100][0]
        else:
            min_grant = 0
            max_grant = 0

        short_to_nic = []
        short_to_gro = []
        short_to_softirq = []
        short_free = []

        long_to_nic = []
        long_to_gro = []
        long_to_softirq = []
        long_free = []

        grant_to_nic = []
        grant_to_gro = []
        grant_to_softirq = []
        grant_free = []

        for p, pkt in packets.items():
            if (not 'softirq' in pkt) or (not 'xmit' in pkt):
                continue
            total = pkt['softirq'] - pkt['xmit']
            if (pkt['msg_length'] != None) and (pkt['msg_length'] <= short_limit):
                if (total < min_short) or (total > max_short):
                    continue
                if ('xmit' in pkt) and ('nic' in pkt):
                    short_to_nic.append(
                            [pkt['nic'] - pkt['xmit'], p, pkt['nic']])
                if ('nic' in pkt) and ('gro' in pkt):
                    short_to_gro.append(
                            [pkt['gro'] - pkt['nic'], p, pkt['gro']])
                if ('gro' in pkt) and ('softirq' in pkt):
                    short_to_softirq.append(
                            [pkt['softirq'] - pkt['gro'], p, pkt['softirq']])
                if ('nic' in pkt) and ('free_tx_skb' in pkt):
                    short_free.append(
                            [pkt['free_tx_skb'] - pkt['nic'], p, pkt['free_tx_skb']])
            else:
                if (total < min_long) or (total > max_long):
                    continue
                if 'tso_length' in pkt:
                    if ('qdisc_xmit' in pkt) and ('nic' in pkt):
                        long_to_nic.append(
                                [pkt['nic'] - pkt['qdisc_xmit'], p, pkt['nic']])
                    elif ('xmit' in pkt) and ('nic' in pkt):
                        long_to_nic.append(
                                [pkt['nic'] - pkt['xmit'], p, pkt['nic']])
                    if ('nic' in pkt) and ('free_tx_skb' in pkt):
                        long_free.append(
                                [pkt['free_tx_skb'] - pkt['nic'], p,
                                pkt['free_tx_skb']])
                if ('nic' in pkt) and ('gro' in pkt):
                    long_to_gro.append(
                            [pkt['gro'] - pkt['nic'], p, pkt['gro']])
                if ('gro' in pkt) and ('softirq' in pkt):
                    long_to_softirq.append(
                            [pkt['softirq'] - pkt['gro'], p, pkt['softirq']])

        for pkt in grants.values():
            if (not 'softirq' in pkt) or (not 'xmit' in pkt):
                continue
            total = pkt['softirq'] - pkt['xmit']
            if (total < min_grant) or (total > max_grant):
                continue;
            if ('xmit' in pkt) and ('nic' in pkt):
                grant_to_nic.append(
                        [pkt['nic'] - pkt['xmit'], p, pkt['nic']])
            if ('nic' in pkt) and ('gro' in pkt):
                grant_to_gro.append(
                        [pkt['gro'] - pkt['nic'], p, pkt['gro']])
            if ('gro' in pkt) and ('softirq' in pkt):
                grant_to_softirq.append(
                        [pkt['softirq'] - pkt['gro'], p, pkt['softirq']])
            if ('nic' in pkt) and ('free_tx_skb' in pkt):
                grant_free.append(
                        [pkt['free_tx_skb'] - pkt['nic'], p, pkt['free_tx_skb']])

        def get_slow_summary(data: list[float]) -> str:
            if not data:
                return " "*13
            data.sort(key=lambda t : t[0])
            return '%6.1f %6.1f' % (data[50*len(data)//100][0],
                    list_avg(data, 0))

        print('\nPhase breakdown for P98-P99 packets:')
        print('                          Xmit          Net         SoftIRQ         Free')
        print('               Pkts    P50    Avg    P50    Avg    P50    Avg    P50    Avg')
        print('---------------------------------------------------------------------------')
        print('Short msgs    %5d %s %s %s %s' % (len(short_to_nic),
                get_slow_summary(short_to_nic),
                get_slow_summary(short_to_gro),
                get_slow_summary(short_to_softirq),
                get_slow_summary(short_free)))
        print('Long msgs     %5d %s %s %s %s' % (len(long_to_nic),
                get_slow_summary(long_to_nic),
                get_slow_summary(long_to_gro),
                get_slow_summary(long_to_softirq),
                get_slow_summary(long_free)))
        print('Grants        %5d %s %s %s %s' % (len(grant_to_nic),
                get_slow_summary(grant_to_nic),
                get_slow_summary(grant_to_gro),
                get_slow_summary(grant_to_softirq),
                get_slow_summary(grant_free)))
        return verbose

    def print_wakeup_delays(self) -> None:
        """
        Prints basic info about thread wakeup delays, returns verbose output
        for optional printing by caller.
        """
        global options

        soft = self.softirq_wakeups
        soft.sort()
        app_poll = self.app_poll_wakeups
        app_poll.sort()
        app_sleep = self.app_sleep_wakeups
        app_sleep.sort()
        app_queue_req = self.app_queue_req_wakeups
        app_queue_req.sort()
        app_queue_rsp = self.app_queue_rsp_wakeups
        app_queue_rsp.sort()
        print('\nDelays in handing off from one core to another:')
        print('                                Count   Min    P10    P50    '
                'P90    P99    Max    Avg')
        print('-------------------------------------------------------------'
                '------------------------')

        def print_percentiles(label: str, data: list[float]):
            num = len(data)
            if num == 0:
                print('%-30s %6d' % (label, 0))
            else:
                print('%-30s %6d %5.1f %6.1f %6.1f %6.1f %6.1f %6.1f %6.1f'
                    % (label, num, data[0][0], data[10*num//100][0],
                    data[50*num//100][0], data[90*num//100][0],
                    data[99*num//100][0], data[num-1][0], list_avg(data, 0)))
        print_percentiles('GRO to SoftIRQ:', soft)
        print_percentiles('SoftIRQ to polling app:', app_poll)
        print_percentiles('SoftIRQ to sleeping app:', app_sleep)
        print_percentiles('SoftIRQ to server via queue:', app_queue_req)
        print_percentiles('SoftIRQ to client via queue:', app_queue_rsp)

        verbose = 'Worst-case handoff delays:\n'
        verbose += 'Type                       Delay (us)    End Time       Node  Pctl\n'
        verbose += '------------------------------------------------------------------\n'

        def print_worst(label: str, data: list[float]) -> None:
            # The goal is to print about 10 records covering the 98th-100th
            # percentiles; we'll print one out of every "interval" packets.
            num = len(data)
            interval = num//(50*10)
            if interval == 0:
                interval = 1
            result = ''
            for i in range(num-1, num - 10*interval, -interval):
                if i < 0:
                    break
                time, delay, node = data[i]
                result += '%-30s %6.1f   %9.3f %10s %5.1f\n' % (
                        label, time, delay, node,
                        100*i/(num-1) if num > 1 else 100)
            return result

        verbose += print_worst('GRO to SoftIRQ', soft)
        verbose += print_worst('SoftIRQ to polling app', app_poll)
        verbose += print_worst('SoftIRQ to sleeping app', app_sleep)
        verbose += print_worst('SoftIRQ to server via queue', app_queue_req)
        verbose += print_worst('SoftIRQ to client via queue', app_queue_rsp)
        return verbose

    def print_qdisc_delays(self) -> None:
        """
        Prints information about delays related to homa_qdisc.
        """
        global options, packets

        qdisc_defer_delays = []
        qdisc_pacer_to_nic = []

        for pkt in packets.values():
            if not 'tso_length' in pkt:
                continue
            if 'qdisc_defer' in pkt and 'qdisc_xmit' in pkt:
                delay = pkt['qdisc_xmit'] - pkt['qdisc_defer']
                if delay > 0:
                    qdisc_defer_delays.append([delay, pkt, pkt['qdisc_xmit']])
            if 'nic' in pkt and 'qdisc_xmit' in pkt:
                delay = pkt['nic'] - pkt['qdisc_xmit']
                if delay > 0:
                    qdisc_pacer_to_nic.append([delay, pkt, pkt['nic']])

        qdisc_defer_delays.sort(key = lambda t: t[0])
        qdisc_pacer_to_nic.sort(key = lambda t: t[0])

        print('\nDelays related to homa_qdisc:')
        print('                                Count   Min    P10    P50    '
                'P90    P99     Max    Avg')
        print('-------------------------------------------------------------'
                '------------------------')
        for data, label in [[qdisc_defer_delays, 'Time deferred in homa_qdisc'],
                [qdisc_pacer_to_nic, 'homa_qdisc pacer to NIC']]:
            num = len(data)
            if num == 0:
                print('%-30s %6d' % (label, 0))
            else:
                print('%-30s %6d %5.1f %6.1f %6.1f %6.1f %6.1f %7.1f %6.1f'
                    % (label, num, data[0][0], data[10*num//100][0],
                    data[50*num//100][0], data[90*num//100][0],
                    data[99*num//100][0], data[num-1][0], list_avg(data, 0)))

        verbose = 'Worst-case homa_qdisc delays:\n'
        verbose += 'Type                        Delay (us)    End Time       Node  Pctl\n'
        verbose += '-------------------------------------------------------------------\n'

        for data, label in [[qdisc_defer_delays, 'Time deferred in homa_qdisc'],
                [qdisc_pacer_to_nic, 'homa_qdisc pacer to NIC']]:
            # The goal is to print about 10 records covering the 98th-100th
            # percentiles; we'll print one out of every "interval" packets.
            num = len(data)
            interval = num//(50*10)
            if interval == 0:
                interval = 1
            for i in range(num-1, num - 10*interval, -interval):
                if i < 0:
                    break
                delay, pkt, t = data[i]
                verbose += '%-30s %8.1f   %10.3f %10s %5.1f\n' % (
                        label, delay, t, pkt['tx_node'],
                        100*i/(num-1) if num > 1 else 100)
        return verbose

    def print_pkts_in_nic(self) -> dict[str, list[float]]:
        """
        Print information relating to packets in the possession of the NIC.
        Returns a dictionary mapping from node name to a list of free_delays
        for packets transmitted by that node (μsecs).
        """
        global intervals, options, packets, tcp_packets

        # Node -> list of free_delays for Homa data packets and TCP packets
        # transmitted by that node.
        node_delays = defaultdict(list)

        for pkt in itertools.chain(packets.values(), tcp_packets.values()):
            if not 'tso_length' in pkt:
                continue
            if not 'nic' in pkt or not 'free_tx_skb' in pkt:
                continue
            if not 'tx_node' in pkt or not pkt['tx_node']:
                continue
            delay = pkt['free_tx_skb'] - pkt['nic']
            if delay > 0:
                node_delays[pkt['tx_node']].append(delay)

        def get_dist(values: list[float]) -> str:
            """
            Returns a string giving the P50, P90, P99, and maximum values
            from a list, or blanks if the list is empty.
            values:   Values to summarize; will be sorted
            """
            if not values:
                return ' '*28
            values.sort()
            return '%s%s%s %6.1f' % (print_pctl(values, 500, ' %6.1f'),
                    print_pctl(values, 900, ' %6.1f'),
                    print_pctl(values, 990, ' %6.1f'), values[-1])

        print('\nStatistics about packets that have been passed to the NIC '
                'but not yet returned')
        print('to the kernel after transmission. Large delays in returning '
                'packets typically')
        print('indicate that completion events are not being processed in a '
                'timely fashion')
        print('(the core is busy with other SoftIRQ events):')
        print('Node:     Node that transmitted the packets')
        print('T50:      Median delay between when the NIC received a packet '
                'and when the')
        print('          packet was freed after being returned to Linux '
                '(μsecs)')
        print('T90:      Same as T50, except 90th percentile')
        print('T99:      Same as T50, except 99th percentile')
        print('TMax:     Largest delay for any packet on this node')
        print('KB50:     Median Kbytes owned by Node\'s NIC (sampled at the '
                'end of each')
        print('          %d μsec interval (see --interval option))'
                % (options.interval))
        print('KB90:     90th percentile of Kbytes owned by NIC')
        print('KB99:     99th percentile of Kbytes owned by NIC')
        print('KBMax:    Largest Kbytes owned by NIC (at interval ends)')
        print('\nNode          T50    T90    T99   TMax   KB50   KB90   KB99  '
                'KBMax')
        print('-------------------------------------------------------------'
                '-----')
        for node in get_sorted_nodes():
            kbytes = []
            if intervals != None and node in intervals:
                for interval in intervals[node]:
                    kbytes.append(interval['tx_in_nic'] * 1e-3)
            print(('%-10s%s%s' % (node, get_dist(node_delays[node]),
                    get_dist(kbytes))).rstrip())
        return node_delays

    def plot_free_delays(self, node_delays: dict[str, list[float]]) -> None:
        """
        Generates a compound plot in the --plot directory, with one
        complementary CDF (log-scale y-axis) for each node showing the
        distribution of free_delays for packets transmitted by that node.
        All of the plots use the same x-axis range so they can be compared
        easily.

        node_delays:  Node -> list of free_delays for packets transmitted
                      by that node (μsecs)
        """
        global options

        nodes = get_sorted_nodes()
        x_max = 0
        for node in nodes:
            node_delays[node].sort()
            if node_delays[node]:
                x_max = max(x_max, node_delays[node][-1])
        if x_max == 0:
            x_max = 1

        fig, axes = plt.subplots(nrows=len(nodes), ncols=1, sharex=False,
                figsize=[8, len(nodes)*2], squeeze=False)
        for i in range(len(nodes)):
            node = nodes[i]
            ax = axes[i][0]
            ax.set_xlim(0, x_max)
            ax.set_xlabel('Free Delay (μsecs, %s)' % (node))
            ax.set_yscale("log")
            ax.set_ylim(1e-3, 1.0)
            ax.set_ylabel('Cumulative Fraction')
            ax.tick_params(top=True, which="both", direction="in", length=5)
            ax.grid(which="major", axis="y")
            ax.grid(which="major", axis="x")
            delays = node_delays[node]
            if delays:
                n = len(delays)
                y = [(n - j) / n for j in range(n)]
                ax.plot(delays, y, color=color_blue)
        plt.tight_layout()
        plt.savefig('%s/delay_free_ccdf.pdf' % (options.plot),
                bbox_inches='tight')

    def print_recvmsg_delays(self) -> tuple[list[float], list[float]]:
        """
        Print statistics about the elapsed time spent in homa_recvmsg.
        Returns a tuple <request_delays, response_delays>, where each
        element is a sorted list of the delays across all nodes for
        calls that returned requests or responses, respectively.
        """

        # Sort the data and generate aggregated lists for all nodes.
        nodes = get_sorted_nodes()
        all_request_times = []
        all_response_times = []
        for node in nodes:
            self.node_request_times[node].sort()
            self.node_response_times[node].sort()
            all_request_times += self.node_request_times[node]
            all_response_times += self.node_response_times[node]
        all_request_times.sort()
        all_response_times.sort()

        print('\nStatistics about elapsed time spent in homa_recvmsg (μsecs):')
        print('Node:      Name of node.')
        print('ReqCt:     Total number of requests returned by homa_recvmsg.')
        print('ReqP10:    10th percentile of elapsed times '
                'when a request was returned.')
        print('ReqP50:    50th percentile of elapsed times '
                'when a request was returned.')
        print('ReqP90:    90th percentile of elapsed times '
                'when a request was returned.')
        print('RespCt:    Total number of responses returned by homa_recvmsg.')
        print('RespP10:   10th percentile of elapsed times '
                'when a response was returned.')
        print('RespP50:   50th percentile of elapsed times '
                'when a response was returned.')
        print('RespP90:   90th percentile of elapsed times '
                'when a response was returned.')
        print('')
        print('Node        ReqCt ReqP10 ReqP50 ReqP90 RespCt RespP10 RespP50 '
                'RespP90')
        for node, req, resp in ([[node, self.node_request_times[node],
                self.node_response_times[node]] for node in nodes] +
                [['Total', all_request_times, all_response_times]]):
            print(' %-10s %5d %6s %6s %6s %6d %7s %7s %7s' % (node, len(req),
                    print_pctl(req, 100, '%.1f'),
                    print_pctl(req, 500, '%.1f'),
                    print_pctl(req, 900, '%.1f'),
                    len(resp),
                    print_pctl(resp, 100, '%.1f'),
                    print_pctl(resp, 500, '%.1f'),
                    print_pctl(resp, 900, '%.1f')))
        return all_request_times, all_response_times

    def plot_recvmsg_delays(self, request_delays: list[float],
            response_delays: list[float]) -> None:
        """
        Generate a reverse CDF plot of recvmsg delays in the file
        delay_recvmsg_ccdf.pdf in the --plot directory.
        request_delays:    Sorted list of delays for calls that returned
                           a request.
        response_delays:   Sorted list of delays for calls that returned
                           a response.
        """
        global options

        fig, ax = plt.subplots(figsize=[8, 4])
        ax.set_xlabel('homa_recvmsg Delay (μsecs)')
        ax.set_xscale("log")
        ax.xaxis.set_major_formatter(plt.FuncFormatter(lambda x, _: '%g' % (x)))
        ax.set_yscale("log")
        ax.set_ylim(1e-4, 1.0)
        ax.set_ylabel('Cumulative Fraction')
        ax.tick_params(top=True, which="both", direction="in", length=5)
        ax.grid(which="major", axis="y")
        ax.grid(which="major", axis="x")
        for delays, label, color in [
                [request_delays, 'Requests', color_blue],
                [response_delays, 'Responses', color_red]]:
            if delays:
                n = len(delays)
                y = [(n - j) / n for j in range(n)]
                ax.plot(delays, y, color=color, label=label)
        ax.legend()
        plt.tight_layout()
        plt.savefig('%s/delay_recvmsg_ccdf.pdf' % (options.plot),
                bbox_inches='tight')

    def output(self) -> None:
        global options

        delay_verbose = self.print_pkt_delays()
        wakeup_verbose = self.print_wakeup_delays()
        qdisc_verbose = self.print_qdisc_delays()
        node_delays = self.print_pkts_in_nic()
        if options.plot != None:
            self.plot_free_delays(node_delays)
            print('\nSee %s/delay_free_ccdf.pdf for CCDFs of free delays' %
                    (options.plot))
        request_delays, response_delays = self.print_recvmsg_delays()
        if options.plot != None:
            self.plot_recvmsg_delays(request_delays, response_delays)
            print('\nSee %s/delay_recvmsg_ccdf.pdf for a CCDF of the elapsed '
                    'time spent in homa_recvmsg' % (options.plot))
        if options.verbose:
            print('')
            print(delay_verbose, end='')
            print('')
            print(wakeup_verbose, end='')
            print('')
            print(qdisc_verbose, end='')

#------------------------------------------------
# Analyzer: filter
#------------------------------------------------
class AnalyzeFilter:
    """
    Select packets based on various criteria, then print summary statistics
    for those packets. The following command-line options are used to filter
    the packets: --tx-nodes, --rx-nodes, --tx-qid, --msglen, --grolat, --segs,
    --pkt_type, and --filter. If --verbose is specified then the matching
    packets are printed in detail. The --sort option selects a column to
    use for sorting the packets; it must be one of Xmit, Nic, Gro, SoftIRQ,
    or Free (default is Xmit).
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')
        return

    def filter_short_tcp(self, pkt: dict[str, Any]) -> bool:
        """
        Returns True if pkt is a short TCP packet: it has some data, but
        no more than 1500 bytes.
        """
        if pkt['type'] == '':
            return False
        if not 'tso_length' in pkt:
            return False
        length = pkt['tso_length']
        # print('\nLength %d: pkt %s' % (length, pkt))
        return length > 10 and length <= 1500

    def filter_packets(self, options: dict[str, Any]) -> list[dict[str, Any]]:
        """
        Returns a list containing all of the packets that match options.
        In addition, all returned packets will have valid 'xmit' and 'gro'
        fields.

        options:   A dictionary of option values (see class doc for list of
                   valid options); usually contains the command-line options.
        """
        global packets, tcp_packets, grants, rpcs

        # Set up filter information.
        filter_func = None
        if options.filter != None:
            name = 'filter_' + options.filter
            filter_func = getattr(self, name, None)
            if filter_func == None or not callable(filter_func):
                raise Exception('Couldn\'t find a filter method %s in the '
                        '%s class' % (name, self.__class__.__name__))

        if options.msglen != None:
            min_length, max_length = get_range(options.msglen,
                    option_name='--msglen', one_value=True)
            if max_length == None:
                max_length = min_length
                min_length = 0

        if options.grolat != None:
            min_gro, max_gro = get_range(options.grolat,
                    option_name='--grolat', parse_float=True, one_value=True)
            if max_gro == None:
                max_gro = 1e20

        pkt_dict = {}
        for name in options.pkt_types.split():
            if name == 'all':
                pkt_dict['data'] = packets.values()
                pkt_dict['tcp'] = tcp_packets.values()
                pkt_dict['grant'] = grants.values()
            elif name == 'data':
                pkt_dict['data'] = packets.values()
            elif name == 'tcp':
                pkt_dict['tcp'] = tcp_packets.values()
            elif name == 'grant':
                pkt_dict['grant'] = grants.values()
            else:
                raise Exception('Unknown packet type \'%s\'; must be \'data\', '
                        '\'tcp\', or \'grant\'' % (name))

        rx_nodes = {}
        if options.rx_nodes != None:
            for node in options.rx_nodes.split():
                rx_nodes[node] = 1
        else:
            for node in get_sorted_nodes():
                rx_nodes[node] = 1
        tx_nodes = {}
        if options.tx_nodes != None:
            for node in options.tx_nodes.split():
                tx_nodes[node] = 1
        else:
            for node in get_sorted_nodes():
                tx_nodes[node] = 1

        result = []
        passed = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        for pkt_list in pkt_dict.values():
            for pkt in pkt_list:
                if not 'gro' in pkt or not 'xmit' in pkt:
                    continue
                passed[0] += 1
                if not pkt['tx_node'] in tx_nodes:
                    continue
                passed[1] += 1
                if not pkt['rx_node'] in rx_nodes:
                    continue
                passed[2] += 1
                if options.tx_core != None and options.tx_core != pkt['tx_core']:
                    continue
                passed[3] += 1
                if options.rx_core != None and options.rx_core != pkt['gro_core']:
                    continue
                passed[4] += 1
                if options.tx_qid != None and (not 'tx_qid' in pkt or
                        options.tx_qid != pkt['tx_qid']):
                    continue
                passed[5] += 1
                if options.msglen != None:
                    if not 'msg_length' in pkt:
                        continue
                    length = pkt['msg_length']
                    if length < min_length or length > max_length:
                        continue
                passed[6] += 1
                if options.grolat != None:
                    latency = pkt['gro'] - pkt['xmit']
                    if latency < min_gro or latency > max_gro:
                        continue
                passed[7] += 1
                if pkt['type'] != 'grant':
                    if not options.segs and not 'tso_length' in pkt:
                        continue
                passed[8] += 1
                if filter_func != None and not filter_func(pkt):
                    continue
                result.append(pkt)
        print('passed: %s' % (passed))
        return result

    def output(self) -> None:
        global options

        pkts = self.filter_packets(options)

        print('\n----------------')
        print('Analyzer: filter')
        print('----------------\n')
        if not pkts:
            print('No packets matched filters')
            return
        print('%d packets were selected using the following filters:' %
                (len(pkts)))
        print('    --pkt_types %s' % (options.pkt_types))
        if options.tx_nodes != None:
            print('    --tx-nodes  %s' % (options.tx_nodes))
        if options.tx_core != None:
            print('    --tx-core   %d' % (options.tx_core))
        if options.tx_qid != None:
            print('    --tx-qid    %d' % (options.tx_qid))
        if options.rx_nodes != None:
            print('    --rx-nodes  %s' % (options.rx_nodes))
        if options.rx_core != None:
            print('    --rx-core   %s' % (options.rx_core))
        if options.segs:
            print('    --segs      True')
        if options.msglen:
            print('    --msglen    %s' % (options.msglen))
        if options.grolat:
            print('    --grolat    %s' % (options.grolat))
        if options.filter != None:
            print('    --filter    %s' % (options.filter))

        nic = []
        gro = []
        softirq = []
        free = []
        total = []

        for pkt in pkts:
            if 'xmit' in pkt and 'nic' in pkt:
                nic.append(pkt['nic'] - pkt['xmit'])
            if 'nic' in pkt and 'gro' in pkt:
                gro.append(pkt['gro'] - pkt['nic'])
            if 'gro' in pkt and 'softirq' in pkt:
                softirq.append(pkt['softirq'] - pkt['gro'])
            if 'softirq' in pkt and 'xmit' in pkt:
                total.append(pkt['softirq'] - pkt['xmit'])
            elif 'gro' in pkt and 'xmit' in pkt:
                total.append(pkt['gro'] - pkt['xmit'])
            if 'nic' in pkt and 'free_tx_skb' in pkt:
                free.append(pkt['free_tx_skb'] - pkt['nic'])

        print('\nDelays (in usecs) for each of the following phases of the '
                'selected packets\'')
        print('lifetimes:')
        print('Xmit:     Time from udp_xmit call until NIC handoff')
        print('Net:      Time from  NIC handoff until GRO started processing')
        print('SoftIRQ:  Time from GRO until SoftIRQ started processing')
        print('Free:     Time from NIC handoff until packet was returned to')
        print('          Linux and freed')
        print('Total:    Total time from udp_xmit call until SoftIRQ started')
        print()

        def print_pcts(data, label):
            data.sort()
            if not data:
                print('%-10s      0' % (label))
            else:
                print('%-10s %6d %6.1f %6.1f %6.1f %6.1f %6.1f %6.1f %6.1f' % (label,
                    len(data), data[0], data[10*len(data)//100],
                    data[50*len(data)//100], data[90*len(data)//100],
                    data[99*len(data)//100], data[len(data)-1],
                    sum(data)/len(data)))

        print('Phase       Count    Min    P10    P50    P90    P99    Max    Avg')
        print('------------------------------------------------------------------')
        print_pcts(nic, 'Xmit')
        print_pcts(gro, 'Net')
        print_pcts(softirq, 'SoftIRQ')
        print_pcts(free, 'Free')
        print_pcts(total, 'Total')

        if not options.verbose:
            return

        print()
        print('# Details of the selected packets, sorted by \'%s\':' %
                (options.sort))
        print(print_pkts(sort_pkts(pkts, options.sort), header=True), end='')

#------------------------------------------------
# Analyzer: grantlock
#------------------------------------------------
class AnalyzeGrantlock:
    """
    Analyzes contention for the grant lock, which controls centrally
    managed data about grantable RPCs.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:

        # Node name -> dictionary with data about that node:
        # last_block:  core -> last time that core blocked on the lock
        # block_time:  core -> total time that core was blocked on the lock
        # total_hold:  total time this core spent holding the lock
        # hold_count:  number of distinct intervals with this core held the lock
        # max_hold:    max amount of time lock was held before releasing
        # max_time:    time when lock was released after max_hold
        #
        self.nodes = {}

        # One record for each interval where a core blocked for the grant
        # lock: <time, duration, node, core> where time is when the lock was
        # finally acquired, duration is how long the core had to wait, and
        # node and core indicate where the block occurred.
        self.block_intervals = []

        # One record for each interval where it can be determined that the
        # lock was held by one core: <time, duration, node, core>, where
        # time is when the lock was acquired, duration is the elapsed time
        # until the next core got the lock, and core is the core that
        # acquired the lock.
        self.hold_times = []

        # Number of cores currently blocked on the lock.
        self.blocked_cores = 0

        # The last time that a core unblocked after waiting for the lock
        # when at least one other core was waiting for the lock (used to
        # compute hold_times).
        self.last_unblock = None

        # The core where last_unblock occurred.
        self.last_core = None

    def init_trace(self, trace: dict[str, Any]) -> None:
        self.node = {
            'last_block': {},
            'block_times': defaultdict(lambda: 0),
            'block_time': 0,
            'total_hold': 0,
            'hold_count': 0,
            'max_hold': 0,
            'max_time': 0}
        self.nodes[trace['node']] = self.node
        self.blocked_cores = 0
        self.last_unblock = None

    def tt_lock_wait(self, trace: dict[str, Any], time: float, core: int,
            event: str, lock_name: str) -> None:
        if lock_name != 'grant':
            return
        if event == 'beginning':
            # Core blocked on lock
            self.node['last_block'][core] = time
            self.blocked_cores += 1
        else:
            # Blocked core acquired lock
            if core in self.node['last_block']:
                duration = time - self.node['last_block'][core]
                self.node['block_times'][core] += duration
                self.block_intervals.append([time, duration, trace['node'],
                        core])
                if self.last_unblock != None:
                    hold = time - self.last_unblock
                    self.hold_times.append([self.last_unblock, hold,
                            trace['node'], self.last_core])
                    self.node['total_hold'] += hold
                    self.node['hold_count'] += 1
                    if hold > self.node['max_hold']:
                        self.node['max_hold'] = hold
                        self.node['max_time'] = time
                self.blocked_cores -= 1
                if self.blocked_cores > 0:
                    self.last_unblock = time
                    self.last_core = core
                else:
                    self.last_unblock = None

    def output(self) -> None:
        global traces

        print('\n-----------------------')
        print('Analyzer: grantlock')
        print('-----------------------\n')

        print('Per-node statistics on usage of the grant lock:')
        print('Node:     Name of node')
        print('Blocked:  Fraction of core(s) wasted while blocked on the lock '
                '(1.0 means')
        print('          that on average, one core was blocked on the lock)')
        print('MaxCore:  The core that spent the largest fraction of its time '
                'blocked on')
        print('          the grant lock')
        print('MaxBlk:   Fraction of time that MaxCore was blocked on the lock')
        print('HoldFrac: Fraction of time this node held the lock (note: '
                'hold times ')
        print('          can be computed only when there are 2 or more '
                  'waiting cores,')
        print('          so this is an underestimate)')
        print('AvgHold:  Average time that lock was held before releasing')
        print('MaxHold:  Largest time that lock was held before releasing')
        print('MaxTime:  Time when MaxHold ended')
        print('')

        # <node, total_block, max_block, max_core>
        data = []
        for name, node in self.nodes.items():
            total_block = 0
            max_block_time = -1
            max_block_core = -1
            for core in sorted(node['block_times']):
                t = node['block_times'][core]
                total_block += t
                if t > max_block_time:
                    max_block_time = t
                    max_block_core = core
            data.append([name, total_block, max_block_time, max_block_core])

        print('Node     Blocked MaxCore MaxBlk HoldFrac AvgHold  MaxHold    MaxTime')
        print('--------------------------------------------------------------------')
        for name, total_block, max_block, max_block_core in sorted(
                data, key=lambda t : t[1], reverse = True):
            elapsed = traces[name]['elapsed_time']
            node = self.nodes[name]
            if node['hold_count'] > 0:
                hold_info = '    %4.2f  %6.2f  %7.2f %10.3f' % (
                        node['total_hold']/elapsed,
                        node['total_hold']/node['hold_count'],
                        node['max_hold'], node['max_time'])
            else:
                hold_info = '    0.00     N/A     N/A        N/A'
            print('%-10s %5.2f     C%02d %6.3f %s' % (name, total_block/elapsed,
                    max_block_core, max_block/elapsed, hold_info))

        print('\nLongest times a core had to wait for the grant lock:')
        print('  EndTime BlockTime       Node Core')
        self.block_intervals.sort(key=lambda t : t[1], reverse=True)
        for i in range(len(self.block_intervals)):
            if i >= 10:
                break
            time, duration, node, core = self.block_intervals[i]
            print('%9.3f   %7.1f %10s %4d' % (time, duration, node, core))

        print('\nLongest periods that one core held the grant lock:')
        print('StartTime  HoldTime       Node Core')
        self.hold_times.sort(key=lambda t : t[1], reverse=True)
        for i in range(len(self.hold_times)):
            if i >= 10:
                break
            time, duration, node, core = self.hold_times[i]
            print('%9.3f   %7.1f %10s %4d' % (time, duration, node, core))

#------------------------------------------------
# Analyzer: grants
#------------------------------------------------
class AnalyzeGrants:
    """
    Generates statistics about the granting mechanism, such as the number of
    grants outstanding for incoming messages and the number of granted bytes
    available for outgoing messages. If --data is specified, then two files
    are created for each node in the data directory, with names
    "grants_rx_<node>" and "grants_tx_<node>". These files contain information
    about all incoming/outgoing RPCs with outstanding/available grants in each
    time interval. In addition, statistics are generated about the time spent
    in homa_grant_check_rpc.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzeIntervals')

    def get_events(self) -> list[list[Any]]:
        """
        Returns a list of events of interest for this analyzer. Elements
        in the list have one of the following forms:
        <time, "txdata", node, id, offset, length>
            Time is when data packet was passed to homa_udp_xmit on node.
            Id is an RPC id, offset is the offset of first data byte in packet
            and length is the number of data bytes in the packet.
        <time, "rxdata", node, id, offset, length>
            Similar to "txdata" except describes when homa_softirq processed
            the packet on the receiving node.
        <time, "txgrant", node, id, offset>
            Time is when a grant packet was created (in homa_create_grants) on
            node, id identifies the RPC for the grant, and offset is the byte
            just after the last one now granted for the RPC. Used for
            unscheduled bytes as well as actual grants.
        <time, "rxgrant", node, id, offset>
            Similar to "txgrant" except the time is when homa_grant_pkt
            processed the packet on the receiving node.
        The return value will be sorted by time.
        """
        global rpcs

        events = []
        for id, rpc in rpcs.items():
            node = rpc['node']

            if 'sendmsg' in rpc:
                if id^1 in rpcs:
                    other = rpcs[id^1]
                else:
                    other = {}
                if 'unsched' in other:
                    unsched = other['unsched']
                else:
                    unsched = max_unsched
                    if 'out_length' in rpc:
                        if rpc['out_length'] < max_unsched:
                            unsched = rpc['out_length']
                events.append([rpc['sendmsg'], 'rxgrant', node, id, unsched])

            for pkt in rpc['send_data_pkts']:
                events.append([pkt['xmit'], 'txdata', node, id, pkt['offset'],
                        pkt['tso_length']])
            for pkt in rpc['softirq_data_pkts']:
                events.append([pkt['softirq'], 'rxdata', node, id,
                        pkt['offset'],
                        get_recv_length(pkt['offset'], rpc['in_length'])])
            for grant in rpc['send_grant_pkts']:
                events.append([grant['xmit'], 'txgrant', node, id, grant['offset']])
            for grant in rpc['softirq_grant_pkts']:
                events.append([grant['softirq'], 'rxgrant', node, id,
                        grant['offset']])
        return sorted(events)

    class RpcDict(dict):
        """
        id -> dict for each RPC; dict contains any or all of:
        rx_data_offset:  Offset just after last byte received
        tx_data_offset:  Offset just after last byte sent; -1 means no data
                         was ever sent for this message, so we ignore it
                         for tx stats
        rx_grant_offset: Offset just after last incoming byte granted
        tx_grant_offset: Offset just after last outgoing byte granted
        rx_length:       Length of incoming message for this RPC, or -1 if
                         not known
        tx_length:       Length of outgoing message for this RPC, or -1 if
                         not known
        """
        def __missing__(self, key: str) -> dict[str, Any]:
            global rpcs
            self[key] = {'rx_data_offset': 0, 'tx_data_offset': -1,
                    'rx_grant_offset': 0, 'tx_grant_offset': 0}
            record = self[key]
            rpc = rpcs[key]
            if rpc['in_length'] != None:
                record['rx_length'] = rpc['in_length']
            else:
                record['rx_length'] = -1
            if 'out_length' in rpc:
                record['tx_length'] = rpc['out_length']
            else:
                record['tx_length'] = -1
            if rpc['send_data_pkts']:
                record['tx_data_offset'] = rpc['send_data_pkts'][0]['offset']
            return record

    class NodeDict(dict):
        """
        node -> dict for each node; dict contains:
        name:           Name of the node
        rx_bytes:       Total bytes across all incoming messages that
                        have been granted but not yet received
        tx_bytes:       Total bytes across all outgoing messages that
                        have been granted but not yet sent
        rx_rpcs:        Id -> True for all incoming messages with granted
                        bytes that haven't yet been received
        tx_rpcs:        Id -> True for all outgoing messages with granted
                        bytes that haven't yet been sent
        *_integral:     For each of the above, sum of value*dt
        tx_times:       Array: element n is total time when tx_msgs was n
        rx_times:       Array: element n is total time when rx_msgs was n
        prev_time:      The last time any of the stats above were changed
        rx_data:        Accumulates detailed grant info for incoming messages
                        when --data is specified; one line per interval
        tx_data:        Accumulates detailed grant info for outgoing messages
                        when --data is specified; one line per interval
        """
        def __missing__(self, key: str) -> dict[str, Any]:
            global traces
            self[key] = {'name': key, 'rx_bytes': 0, 'tx_bytes': 0,
                    'rx_rpcs': {}, 'tx_rpcs': {},
                    'rx_bytes_integral': 0, 'tx_bytes_integral': 0,
                    'rx_msgs_integral': 0, 'tx_msgs_integral': 0,
                    'tx_times': [0, 0, 0, 0], 'rx_times': [0, 0, 0, 0],
                    'prev_time': traces[key]['first_time'],
                    'rx_data': '', 'tx_data': ''}
            return self[key]

    def check_node(self, node: str, local_rpcs: RpcDict) -> None:
        """
        Check consistency of node with current state of RPCs.

        node:        Node to check (element of NodeDict).
        local_rpcs:  RpcDict containing information about RPCs.
        """

        global rpcs
        rx_bytes = 0
        rx_msgs = 0
        tx_bytes = 0
        tx_msgs = 0
        node_name = node['name']
        for id, rpc in local_rpcs.items():
            if rpcs[id]['node'] != node_name:
                continue
            delta = rpc['rx_grant_offset'] - rpc['rx_data_offset']
            if delta > 0:
                rx_msgs += 1
                rx_bytes += delta
            delta = rpc['tx_grant_offset'] - rpc['tx_data_offset']
            if delta > 0:
                tx_msgs += 1
                tx_bytes += delta
        if rx_msgs != len(node['rx_rpcs']):
            print('Error for RPC %d rx_msgs" expected %d, got %d' %
                    (id, rx_msgs, len(node['rx_rpcs'])))
        if rx_bytes != node['rx_bytes']:
            print('Error for RPC %d rx_bytes" expected %d, got %d' %
                    (id, rx_bytes, node['rx_bytes']))
        if tx_msgs != len(node['tx_rpcs']):
            print('Error for RPC %d tx_msgs" expected %d, got %d' %
                    (id, tx_msgs, len(node['tx_rpcs'])))
        if tx_bytes != node['tx_bytes']:
            print('Error for RPC %d tx_bytes" expected %d, got %d' %
                    (id, tx_bytes, node['tx_bytes']))

    def rx_info(self, node: str, local_rpcs: RpcDict) -> str:
        """
        Return a line of text describing the current state of grants for
        incoming messages for a node.

        node:        Node of interest (element of NodeDict).
        local_rpcs:  RpcDict containing information about RPCs.
        """

        records = []
        for id in node['rx_rpcs']:
            rpc = local_rpcs[id]
            length = rpc['rx_length']
            data_offset = rpc['rx_data_offset']
            grant_offset = rpc['rx_grant_offset']
            outstanding = grant_offset - data_offset
            if outstanding < 0:
                outstanding = 0
            if length >= 0:
                records.append([length - data_offset, id, outstanding])
            else:
                records.append([1e20, id, outstanding])
        records.sort(reverse=True)
        result = ''
        for remaining, id, outstanding in records:
            if remaining == 1e20:
                result += '%12d     ?? %6d' % (id, outstanding)
            else:
                result += '%12d %7d %6d' % (id, remaining, outstanding)
        return result

    def tx_info(self, node: str, local_rpcs: RpcDict):
        """
        Return a line of text describing the current state of grants for
        outgoing messages for a node.

        node:        Node of interest (element of NodeDict).
        local_rpcs:  RpcDict containing information about RPCs.
        """

        records = []
        for id in node['tx_rpcs']:
            rpc = local_rpcs[id]
            length = rpc['tx_length']
            data_offset = rpc['tx_data_offset']
            grant_offset = rpc['tx_grant_offset']
            available = grant_offset - data_offset
            if available < 0:
                available = 0
            if length >= 0:
                records.append([length - data_offset, id, available])
            else:
                records.append([1e20, id, available])
        records.sort(reverse=True)
        result = ''
        for remaining, id, available in records:
            if remaining == 1e20:
                result += '%12d    ?? %6d' % (id, available)
            else:
                result += '%12d %7d %6d' % (id, remaining, available)
        return result

    def analyze(self) -> None:
        global options, rpcs, intervals

        events = self.get_events()
        interval_end = get_first_interval_end()

        self.local_rpcs = self.RpcDict()
        self.local_nodes = self.NodeDict()

        count = 0
        for event in events:
            t, op, node_name, id, offset = event[0:5]
            rpc = self.local_rpcs[id]
            node = self.local_nodes[node_name]

            while (t > interval_end) and options.data:
                for name2, node2 in self.local_nodes.items():
                    interval = get_interval(name2, interval_end)
                    if interval == None:
                        continue
                    interval['rx_grants'] = len(node2['rx_rpcs'])
                    interval['rx_grant_bytes'] = node2['rx_bytes']
                    interval['rx_grant_info'] = self.rx_info(node2, self.local_rpcs)
                    interval['tx_grant_info'] = self.tx_info(node2, self.local_rpcs)
                interval_end += options.interval

            # Update integrals.
            delta = t - node['prev_time']
            rx_msgs = len(node['rx_rpcs'])
            tx_msgs = len(node['tx_rpcs'])
            node['rx_bytes_integral'] += node['rx_bytes'] * delta
            node['tx_bytes_integral'] += node['tx_bytes'] * delta
            node['rx_msgs_integral'] += rx_msgs * delta
            node['tx_msgs_integral'] += tx_msgs * delta
            if rx_msgs < 4:
                node['rx_times'][rx_msgs] += delta
            if tx_msgs < 4:
                node['tx_times'][tx_msgs] += delta
            node['prev_time'] = t

            # Update state
            if op == 'rxdata':
                offset += event[5]
                old_offset = rpc['rx_data_offset']
                if offset <= old_offset:
                    continue
                rpc['rx_data_offset'] = offset
                grant = rpc['rx_grant_offset']
                if old_offset < grant:
                    if offset >= grant:
                        node['rx_bytes'] -= grant - old_offset
                        del node['rx_rpcs'][id]
                    else:
                        node['rx_bytes'] -= offset - old_offset
                if 0 and node_name == 'node1':
                    print('%9.3f id %12d old_offset %7d new_offset %7d grant %7d, '
                            'rx_bytes %7d, rx_msgs %7d'
                            % (t, id, old_offset, offset, grant,
                            node['rx_bytes'], len(node['rx_rpcs'])))

            if op == 'txdata':
                offset += event[5]
                old_offset = rpc['tx_data_offset']
                if (offset < old_offset) or (old_offset < 0):
                    continue
                grant = rpc['tx_grant_offset']
                rpc['tx_data_offset'] = offset
                if old_offset < grant:
                    if offset >= grant:
                        node['tx_bytes'] -= grant - old_offset
                        del node['tx_rpcs'][id]
                    else:
                        node['tx_bytes'] -= offset - old_offset
                if 0 and node_name == 'node1':
                    print('%9.3f: data %d, state %s' % (t, offset, rpc))

            if op == 'rxgrant':
                old_grant = rpc['tx_grant_offset']
                if (offset < old_grant) or (rpc['tx_data_offset'] < 0):
                    continue
                data = rpc['tx_data_offset']
                rpc['tx_grant_offset'] = offset
                if offset > data:
                    if old_grant > data:
                        node['tx_bytes'] += offset - old_grant
                    else:
                        node['tx_bytes'] += offset - data
                        node['tx_rpcs'][id] = True

            if op == 'txgrant':
                old_grant = rpc['rx_grant_offset']
                data = rpc['rx_data_offset']
                if offset < old_grant:
                    continue
                rpc['rx_grant_offset'] = offset
                if offset > data:
                    if old_grant > data:
                        node['rx_bytes'] += offset - old_grant
                    else:
                        node['rx_bytes'] += offset - data
                        node['rx_rpcs'][id] = True
                if 0 and node_name == 'node1':
                    print('%9.3f: grant %d, state %s' % (t, offset, rpc))

            if 0 and node_name == 'node1':
                count += 1
                if (count % 10) == 0:
                    self.check_node(node, self.local_rpcs)

    def output(self) -> None:
        print('\n-------------------')
        print('Analyzer: grants')
        print('-------------------\n')

        print('Grant statistics:')
        print('Node:     Name of node')
        print('InMsgs:   Average number of incoming messages with outstanding grants')
        print('InN:      Fraction of time when N incoming messages had outstanding grants')
        print('InKB:     Average KB of outstanding grants across all incoming messages')
        print('OutMsgs:  Average number of outgoing messages with available grants')
        print('OutN:     Fraction of time when N outgoing messages had available grants')
        print('OutKB:    Average KB of available grants across all outgoing messages')
        print('')
        print('Node       InMsgs  In0  In1  In2  In3   InKB OutMsgs Out0 Out1 Out2 Out3  OutKB')
        print('-------------------------------------------------------------------------------')
        total_in_msgs = 0
        total_in_bytes = 0
        total_out_msgs = 0
        total_out_bytes = 0
        for n in get_sorted_nodes():
            node = self.local_nodes[n]
            total_time = node['prev_time'] - traces[n]['first_time']
            total_in_msgs += node['rx_msgs_integral']/total_time
            total_in_bytes += node['rx_bytes_integral']/total_time
            total_out_msgs += node['tx_msgs_integral']/total_time
            total_out_bytes += node['tx_bytes_integral']/total_time
            if total_time == 0:
                print('%-10s  No data available' % (node))
            print('%-10s %6.1f %4.2f %4.2f %4.2f %4.2f %6.1f  %6.1f %4.2f '
                    '%4.2f %4.2f %4.2f %6.1f' % (n,
                    node['rx_msgs_integral']/total_time,
                    node['rx_times'][0]/total_time,
                    node['rx_times'][1]/total_time,
                    node['rx_times'][2]/total_time,
                    node['rx_times'][3]/total_time,
                    node['rx_bytes_integral']*1e-3/total_time,
                    node['tx_msgs_integral']/total_time,
                    node['tx_times'][0]/total_time,
                    node['tx_times'][1]/total_time,
                    node['tx_times'][2]/total_time,
                    node['tx_times'][3]/total_time,
                    node['tx_bytes_integral']*1e-3/total_time))
        print('Average    %6.1f                     %6.1f  %6.1f     '
                '                %6.1f' % (
                total_in_msgs/len(self.local_nodes),
                total_in_bytes/len(self.local_nodes)*1e-3,
                total_out_msgs/len(self.local_nodes),
                total_out_bytes/len(self.local_nodes)*1e-3))

        # Create data files.
        if options.data:
            for name, node in self.local_nodes.items():
                f = open('%s/grants_rx_%s.dat' % (options.data, name), 'w')
                f.write('# Node: %s\n' % (name))
                f.write('# Generated at %s.\n' %
                        (time.strftime('%I:%M %p on %m/%d/%Y')))
                f.write('# Incoming messages with outstanding grants, as a '
                        'function of time.\n')
                f.write('# Time:    End of the time interval\n')
                f.write('# IdN:     Rpc identifier\n')
                f.write('# RemN:    Number of bytes that have not yet been '
                        'received for\n')
                f.write('#          the message\n')
                f.write('# GrantN:  Number of bytes that have been granted '
                        'but data has\n')
                f.write('#          not yet arrived\n')
                f.write('\n')
                f.write('   Time          Id1    Rem1 Grant1         '
                        'Id2    Rem2 Grant2         Id3    Rem3 Grant3\n')
                for interval in intervals[name]:
                    if not 'rx_grant_info' in interval:
                        continue
                    f.write('%7.1f %s\n' % (interval['time'],
                            interval['rx_grant_info']))
                f.close()

                f = open('%s/grants_tx_%s.dat' % (options.data, name), 'w')
                f.write('# Node: %s\n' % (name))
                f.write('# Generated at %s.\n' %
                        (time.strftime('%I:%M %p on %m/%d/%Y')))
                f.write('# Outgoing messages with available grants, as a '
                        'function of time.\n')
                f.write('# Time:    End of the time interval\n')
                f.write('# IdN:     Rpc identifier\n')
                f.write('# RemN:    Number of bytes that have not yet been '
                        'transmitted for\n')
                f.write('#          the message\n')
                f.write('# GrantN:  Number of bytes that have been granted '
                        'but data has\n')
                f.write('#          not yet been transmitted\n')
                f.write('\n')
                f.write('   Time          Id1    Rem1 Grant1         '
                        'Id2    Rem2 Grant2         Id3    Rem3 Grant3\n')
                for interval in intervals[name]:
                    if not 'tx_grant_info' in interval:
                        continue
                    f.write('%7.1f %s\n' % (interval['time'],
                            interval['tx_grant_info']))
                f.close()

#------------------------------------------------
# Analyzer: handoffs
#------------------------------------------------
class AnalyzeHandoffs:
    """
    Analyzes message handoff from SoftIRQ level to application threads.
    Outputs information about delays in the handoffs and queues of
    ready RPCs.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')

        # Node name -> Rpc id -> list of <time, event> tuples for that
        # RPC's arrival on the node, in order of time:
        # time:    time when event occurred
        # event:   name of event: handoff (to waiting thread), got_handoff,
        #          enqueue, dequeue, recvmsg_done
        self.node_rpc_events = defaultdict(lambda: defaultdict(list))
        return

    def tt_rpc_handoff(self, trace: dict[str, Any], t: float, core: int, id: int,
            port: int) -> None:
        self.node_rpc_events[trace['node']][id].append([t, 'handoff'])

    def tt_rpc_queued(self, trace: dict[str, Any], t: float, core: int, id: int,
            port: int) -> None:
        self.node_rpc_events[trace['node']][id].append([t, 'enqueue'])

    def tt_wait_found_rpc(self, trace: dict[str, Any], t: float, core: int,
                id: int, pid: int, port: int, type: str, blocked: int) -> None:
        event = 'got_handoff' if type == 'handoff' else 'dequeue'
        self.node_rpc_events[trace['node']][id].append([t, event])

    def tt_recvmsg_done(self, trace: dict[str, Any], t: float, core: int,
            id: int, status: int) -> None:
        self.node_rpc_events[trace['node']][id].append([t, 'recvmsg_done'])

    def handoff_delays(self, node: str, rpc_type: str) -> TypeToDo:
        """
        Returns <handed_off, queued, num_rpcs> tuple.
        node:       Name of node whose RPCs should be considered
        rpc_type:   'requests' or 'responses': indicates which kind of
                    RPCs should be considered

        Results:
        handed_off:    Dictionary mapping from port -> list of <time, delay>
                       tuples where time is the time when the user thread
                       received an RPC handoff (no queuing) and delay is the
                       elapsed time since homa_rpc_handoff was invoked
        queued:        same as handed_off except for situations where the
                       RPC had to be queued on the socket
        num_rpcs:      port -> number of RPCs received on that port
        """
        global rpcs

        bit = 1 if rpc_type == 'requests' else 0
        queued = defaultdict(list)
        handed_off = defaultdict(list)
        num_rpcs = defaultdict(lambda: 0)
        for id, events in self.node_rpc_events[node].items():
            if (id & 1) != bit:
                continue
            if id == 502412188:
                print('Event: %s' % (prev_event))
            prev_event = None
            prev_time = 0
            if not 'port' in rpcs[id]:
                continue
            port = rpcs[id]['port']
            num_rpcs[port] += 1
            for t, event in events:
                if prev_event == None:
                    prev_event = event
                    prev_time = t
                    continue
                if event == 'got_handoff' and prev_event == 'handoff':
                    handed_off[port].append([t, t - prev_time])
                elif event == 'dequeue' and prev_event == 'enqueue':
                    queued[port].append([t, t - prev_time])
                prev = event
                prev_time = t
        return handed_off, queued, num_rpcs

    def queue_lengths(self, node: str, rpc_type: str) -> dict[int, dict[str, Any]]:
        """
        Analyze the number of RPCs queued for each port of a node over time.
        node:       Name of node whose RPCs should be considered
        rpc_type:   'requests' or 'responses': indicates which kind of
                    RPCs should be considered

        The result is a dictionary mapping from port number to a dictionary
        with the following elements for that port (port 'all' contains totals
        for the node):
        any:        Fraction of the time when one or more RPCs were queued
        avg:        Average # RPCs queued for the port
        max:        Maximum number of RPCs queued for the port
        """
        global rpcs

        bit = 1 if rpc_type == 'requests' else 0

        # Scan the individual RPCs to produce an event list for each port
        # containing <time, event> pairs for all RPCs on that port, where
        # event is either 'enqueue' or 'dequeue'.
        port_events = defaultdict(list)
        for id, events in self.node_rpc_events[node].items():
            if (id & 1) != bit:
                continue
            if not 'port' in rpcs[id]:
                continue
            port = rpcs[id]['port']
            queued = 0
            for t, event in events:
                if event == 'enqueue':
                    port_events[port].append([t, 'enqueue'])
                    port_events['all'].append([t, 'enqueue'])
                    queued = 1
                elif event == 'dequeue':
                    if queued == 0:
                        port_events[port].append([traces[node]['first_time'],
                                'enqueue'])
                        port_events['all'].append([traces[node]['first_time'],
                                'enqueue'])
                        queued = traces[node]['first_time']
                    elif queued == 2:
                        print('Missing enqueue event for id %d, dequeued on %s at %.3f' %
                                (id, node, t), file=sys.stderr)
                    port_events[port].append([t, 'dequeue'])
                    port_events['all'].append([t, 'dequeue'])
                    queued = 2

        # Scan the events for each port
        result = {}
        result['all'] = {'any': 0, 'avg': 0, 'max': 0, 'sum': 0}
        for port, events in port_events.items():
            events.sort()
            port_info = {'any': 0, 'avg': 0, 'max': 0, 'sum': 0}
            prev_time = traces[node]['first_time']
            num_queued = 0
            for t, event in events:
                if num_queued > 0:
                    port_info['any'] += t - prev_time
                    port_info['avg'] += num_queued * (t - prev_time)
                if event == 'enqueue':
                    num_queued += 1
                    if num_queued > port_info['max']:
                        port_info['max'] = num_queued
                elif event == 'dequeue':
                    num_queued -= 1
                else:
                    raise Exception('unknown event type %s for %s at time %.3f' %
                            (event, node, t))
                prev_time = t
            port_info['any'] = port_info['any'] / traces[node]['elapsed_time']
            port_info['avg'] = port_info['avg'] / traces[node]['elapsed_time']
            result[port] = port_info
        return result

    def output(self) -> None:
        global rpcs

        print('\n------------------')
        print('Analyzer: handoffs')
        print('------------------')

        print('')
        print('Statistics about RPC handoffs (from when homa_rpc_handoff is')
        print('called at SoftIRQ level until the application receives the')
        print('RPC in homa_wait_*)')
        print('Node:         Name of node')
        print('Port:         Port of socket that received message')
        print('Handoffs:     Total number of handoffs (fast or queued)')
        print('RPCs:         Total number of RPCs with handoff events')
        print('Fast:         Fraction of handoffs that were fast (thread was '
                'waiting,')
        print('              no queuing)')
        print('FAvg:         Average delay for fast handoffs')
        print('FP50:         Median delay for fast handoffs')
        print('FP90:         90th percentile delay for fast handoffs')
        print('FP99:         99th percentile delay for fast handoffs')
        print('QAvg:         Average delay for handoffs where the message had')
        print('              to be queued (no waiting thread)')
        print('QP50:         Median delay for queued handoffs')
        print('QP90:         90th percentile delay for queued handoffs')
        print('QP99:         99th percentile delay for queued handoffs')
        print('Any:          Fraction of time that one or more RPCs were queued')
        print('Avg:          Average number of queued RPCs')
        print('Max:          Maximum number of queued RPCs')

        for rpc_type in ['requests', 'responses']:
            if rpc_type == 'requests':
                print("\nRequest messages:")
            else:
                print("\nResponse messages:")
            print('Node           Port Handoffs RPCs  Fast  Favg  FP50   '
                    'FP90   FP99   QAvg   QP50    QP90    QP99  Any    '
                    'Avg   Max')
            print('------------------------------------------------------'
                    '--------------------------------------------------'
                    '---------')

            first = True
            for node in get_sorted_nodes():
                if not first:
                    print('')
                else:
                    first = False

                handoffs, queued, num_rpcs = self.handoff_delays(node, rpc_type)
                node_handoffs = []
                node_queued = []
                node_rpcs = 0
                q_lengths = self.queue_lengths(node, rpc_type)
                ports = sorted(handoffs.keys() | queued.keys() |
                        num_rpcs.keys() | (q_lengths.keys() - {'all'}))
                for port in ports:
                    port_handoffs = [item[1] for item in handoffs[port]]
                    port_handoffs.sort()
                    port_queued = [item[1] for item in queued[port]]
                    port_queued.sort()
                    node_handoffs.extend(port_handoffs)
                    node_queued.extend(port_queued)
                    node_rpcs += num_rpcs[port]

                    line = '%-10s   %6d   %6d %4d %5.3f' % (node, port,
                            len(port_handoffs) + len(port_queued),
                            num_rpcs[port],
                            0 if len(port_handoffs) == 0 else
                            len(port_handoffs) / (len(port_handoffs) +
                                    len(port_queued)))
                    if port_handoffs:
                        line += ' %5.1f %5.1f %6.1f %6.1f' % (
                                sum(port_handoffs)/len(port_handoffs),
                                port_handoffs[(50*len(port_handoffs))//100],
                                port_handoffs[(90*len(port_handoffs))//100],
                                port_handoffs[(99*len(port_handoffs))//100])
                    else:
                        line += ' '*26
                    if port_queued:
                        line += ' %6.1f %6.1f %7.1f %7.1f' % (
                                sum(port_queued)/len(port_queued),
                                port_queued[(50*len(port_queued))//100],
                                port_queued[(90*len(port_queued))//100],
                                port_queued[(99*len(port_queued))//100])
                    else:
                        line += ' '*30
                    if port in q_lengths:
                        line += ' %6.3f %6.1f %5d' % (q_lengths[port]['any'],
                                q_lengths[port]['avg'], q_lengths[port]['max'])
                    print(line.rstrip())

                node_handoffs.sort()
                node_queued.sort()
                line = '%-10s   %6s   %6d %4d %5.3f' % (node, 'Total',
                            len(node_handoffs) + len(node_queued), node_rpcs,
                        len(node_handoffs) / (len(node_handoffs) +
                                len(node_queued)))
                if node_handoffs:
                    line += ' %5.1f %5.1f %6.1f %6.1f' % (
                            sum(node_handoffs)/len(node_handoffs),
                            node_handoffs[(50*len(node_handoffs))//100],
                            node_handoffs[(90*len(node_handoffs))//100],
                            node_handoffs[(99*len(node_handoffs))//100])
                else:
                    line += ' '*26
                if node_queued:
                    line += ' %6.1f %6.1f %7.1f %7.1f' % (
                            sum(node_queued)/len(node_queued),
                            node_queued[(50*len(node_queued))//100],
                            node_queued[(90*len(node_queued))//100],
                            node_queued[(99*len(node_queued))//100])
                else:
                    line += ' '*30
                line += ' %6.3f %6.1f %5d' % (q_lengths['all']['any'],
                        q_lengths['all']['avg'], q_lengths['all']['max'])
                print(line.rstrip())

        print('')
        print('Number of RPCs queued for each port:')
        print('Node:         Name of node')
        print('Port:         Port of socket that received message')
        print('Any:          Fraction of time that one or more RPCs were queued')
        print('Max:          Maximum number of queued RPCs')

        for rpc_type in ['requests', 'responses']:
            if rpc_type == 'requests':
                print("\nRequest messages:")
            else:
                print("\nResponse messages:")
            print('Node           Port     Any    Avg   Max')
            print('----------------------------------------')
            first = True
            for node in get_sorted_nodes():
                if not first:
                    print('')
                else:
                    first = False

                port_stats = self.queue_lengths(node, rpc_type)
                for port in sorted(p for p in port_stats if p != 'all'):
                    print('%-10s   %6d  %6.3f %6.1f %5d' % (node, port,
                            port_stats[port]['any'], port_stats[port]['avg'],
                            port_stats[port]['max']))
                print('%-10s   %6s  %6.3f %6.1f %5d' % (node, 'Total',
                        port_stats['all']['any'], port_stats['all']['avg'],
                        port_stats['all']['max']))

#------------------------------------------------
# Analyzer: incoming
#------------------------------------------------
class AnalyzeIncoming:
    """
    Generates detailed timelines of rates of incoming data and packets for
    each core of each node. Use the --data option to specify a directory for
    data files.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')
        return

    def write_node_data(self, node: str, pkts: list[list[Any]],
            max: dict[str, int | float]) -> None:
        """
        Write a data file describing incoming traffic to a given node.

        node:   Name of the node
        pkts:   List of <time, length, core, priority> tuples describing
                packets on that node.
        max:    Dictionary with values that accumulate information about the
                highest throughput seen.
        """
        global options

        interval = options.interval

        # Figure out which cores received packets on this node.
        cores = {}
        for pkt in pkts:
            cores[pkt[2]] = 1
        core_ids = sorted(cores.keys())

        pkts.sort(key=lambda t : t[0])
        start = pkts[0][0]
        interval_end = (start//interval) * interval
        if interval_end > start:
            interval_end -= interval

        core_bytes = {}
        core_pkts = {}
        min_prio = 100

        f = open('%s/incoming_%s.dat' % (options.data, node), 'w')
        f.write('# Node: %s\n' % (node))
        f.write('# Generated at %s.\n' %
                (time.strftime('%I:%M %p on %m/%d/%Y')))
        f.write('# Rate of arrival of incoming data and packets, broken down\n')
        f.write('# by core and time interval:\n')
        f.write('# Time:    End of the time interval\n')
        f.write('# GbpsN:   Data arrival rate on core N for the '
                'interval (Gbps)\n')
        f.write('# PktsN:   Total packets (grants and data) that arrived on '
                'core N in the interval\n')
        f.write('# Gbps:    Total arrival rate of data across all '
                'cores (Gbps)\n')
        f.write('# Pkts:    Total packet arrivals (grants and data) across all '
                'cores\n')
        f.write('# MinP:    Lowest priority level for any incoming packet\n')
        f.write('\nInterval')
        for c in core_ids:
            f.write(' %6s %6s' % ('Gps%d' % c, 'Pkts%d' % c))
        f.write('   Gbps   Pkts  MinP\n')

        for t, length, core, priority in pkts:
            while t >= interval_end:
                if interval_end > start:
                    f.write('%8.1f' % (interval_end))
                    total_gbps = 0
                    total_pkts = 0
                    for c in core_ids:
                        gbps = 8*core_bytes[c]/(interval*1e03)
                        f.write(' %6.1f %6d' % (gbps, core_pkts[c]))
                        total_gbps += gbps
                        total_pkts += core_pkts[c]
                        if core_pkts[c] > max['core_pkts']:
                            max['core_pkts'] = core_pkts[c]
                            max['core_pkts_time'] = interval_end
                            max['core_pkts_core'] = '%s, core %d' % (node, c)
                        if gbps > max['core_gbps']:
                            max['core_gbps'] = gbps
                            max['core_gbps_time'] = interval_end
                            max['core_gbps_core'] = '%s, core %d' % (node, c)
                    f.write('  %5.1f  %5d   %3d\n' % (total_gbps,
                            total_pkts, min_prio))
                    if total_pkts > max['node_pkts']:
                        max['node_pkts'] = total_pkts
                        max['node_pkts_time'] = interval_end
                        max['node_pkts_node'] = node
                    if total_gbps > max['node_gbps']:
                        max['node_gbps'] = total_gbps
                        max['node_gbps_time'] = interval_end
                        max['node_gbps_node'] = node
                for c in core_ids:
                    core_bytes[c] = 0
                    core_pkts[c] = 0
                    min_prio = 7
                interval_end += 20
            core_pkts[core] += 1
            core_bytes[core] += length
            if priority < min_prio:
                min_prio = priority
        f.close()

    def output(self) -> None:
        global packets, grants, options, rpcs

        # Node name -> list of packets for that node. Each packet is described
        # by a tuple <time, size, core> giving the arrival time and size of
        # the packet (size 0 means the packet was a grant) and the core where
        #it was received.
        nodes = defaultdict(list)

        if options.data == None:
            print('The incoming analyzer can\'t do anything without the '
                    '--data option')
            return

        skipped = 0
        total_pkts = 0
        for pkt in packets.values():
            if not 'gro' in pkt:
                continue
            length = get_recv_length(pkt['offset'], pkt['msg_length'])
            if not 'id' in pkt:
                print('Packet: %s' % (pkt))
            rpc = rpcs[pkt['id']^1]
            nodes[rpc['node']].append([pkt['gro'], length, rpc['gro_core'],
                    pkt['priority']])
            total_pkts += 1
        if skipped > 0:
            print('Incoming analyzer skipped %d packets out of %d (%.2f%%): '
                    'couldn\'t compute length' % (skipped, total_pkts,
                    100.0*(skipped/total_pkts)), file=sys.stderr)

        for grant in grants.values():
            if not 'gro' in grant:
                continue
            rpc = rpcs[grant['id']^1]
            nodes[rpc['node']].append([grant['gro'], 0, rpc['gro_core'], 7])

        print('\n-------------------')
        print('Analyzer: incoming')
        print('-------------------')
        if options.data == None:
            print('No --data option specified, data can\'t be written.')

        max = {
            'core_pkts': 0,    'core_pkts_time': 0,    'core_pkts_core': 0,
            'core_gbps': 0,    'core_gbps_time': 0,    'core_gbps_core': 0,
            'node_pkts': 0,    'node_pkts_time': 0,    'node_pkts_node': 0,
            'node_gbps': 0,    'node_gbps_time': 0,    'node_gbps_node': 0
        }
        for node, node_pkts in nodes.items():
              self.write_node_data(node, node_pkts, max)
        print('Maximum homa_gro_receive throughputs in a 20 usec interval:')
        print('    Packets per core: %4d (time %7.1f, %s)' % (max['core_pkts'],
                max['core_pkts_time'], max['core_pkts_core']))
        print('    Gbps per core:   %5.1f (time %7.1f, %s)' % (max['core_gbps'],
                max['core_gbps_time'], max['core_gbps_core']))
        print('    Packets per node: %4d (time %7.1f, %s)' % (max['node_pkts'],
                max['node_pkts_time'], max['node_pkts_node']))
        print('    Gbps per node:   %5.1f (time %7.1f, %s)' % (max['node_gbps'],
                max['node_gbps_time'], max['node_gbps_node']))

#------------------------------------------------
# Analyzer: intervals
#------------------------------------------------
class AnalyzeIntervals:
    """
    Populates the intervals global variable but doesn't actually print
    anything. Generates information that is used by other analyzers.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeTcppackets')
        self.tx_qid = None
        return

    def restrict_qid(self, qid: int) -> None:
        """
        Ignore all packets except thost that use the given transmit queue.
        """
        self.tx_qid = qid

    def init_intervals(self) -> None:
        global intervals, options

        # Initialize the intervals structure
        intervals = {}
        interval_length = options.interval
        for node in traces.keys():
            node_intervals = []
            t = get_first_interval_end(node)
            end = traces[node]['last_time'] + interval_length
            while t < end:
                interval = defaultdict(lambda: 0)
                interval['time'] = t
                interval['tx_max_gro_free'] = None
                interval['tx_min_gro_free'] = None
                interval['rx_grant_info'] = None
                interval['tx_grant_info'] = None
                node_intervals.append(interval)
                t += interval_length
            intervals[node] = node_intervals

    def add_grant_info(self, rpc: dict[str, Any]) -> None:
        """
        Analyzes incoming grants and outgoing packets for rpc and adds
        tx_grant_avl and rx_granted information to intervals.
        """

        # List of <time, event, offset> tuples, where event is one of:
        # grant_xmit:    time and offset describe a grant passed to udp_xmit
        #                by receiver
        # grant_softirq: time and offset describe a grant processed by
        #                SoftIRQ on sender.
        # data:          time and offset describe a data packet passed to
        #                NIC by sender (offset is the byte just after the
        #                last one in the packet).
        # end:           end of the later of the two traces; ensures that
        #                state after the last real event is recorded through
        #                the end of each node's trace.
        global rpcs, traces

        events = []
        id = rpc['id']
        grant_xmit_offset = 0
        grant_softirq_offset = 0
        data_offset = 1e20
        prev_time = 0
        tx_end = 0
        if id^1 in rpcs:
            tx_rpc = rpcs[id^1]
            tx_node = tx_rpc['node']
            tx_end = traces[tx_node]['last_time']
            for grant in tx_rpc['softirq_grant_pkts']:
                events.append([grant['softirq'], 'grant_softirq',
                        grant['offset']])
            for pkt in tx_rpc['nic_data_pkts']:
                if 'tso_length' in pkt:
                    offset = pkt['offset']
                    events.append([pkt['nic'], 'data',
                            offset + pkt['tso_length']])
                    if offset < data_offset:
                        # Computes initial data_offset, for cases where initial
                        # data packets aren't in the trace
                        data_offset = offset

        node = rpc['node']
        rx_end = traces[node]['last_time']
        for grant in rpc['send_grant_pkts']:
            events.append([grant['xmit'], 'grant_xmit', grant['offset']])
        if not events:
            return
        events.append([max(rx_end, tx_end), 'end', 0])

        for t, event, offset in sorted(events, key=lambda t : t[0]):
            if grant_xmit_offset > data_offset:
                add_to_intervals(node, prev_time, min(t, rx_end), 'rx_granted',
                                    grant_xmit_offset - data_offset)
            if grant_softirq_offset > data_offset:
                tx_t = min(t, tx_end)
                add_to_intervals(tx_node, prev_time, tx_t, 'tx_grant_avl',
                                    grant_softirq_offset - data_offset)
                add_to_intervals(tx_node, prev_time, tx_t, 'tx_grants', 1)
            if event == 'grant_xmit':
                if offset > grant_xmit_offset:
                    grant_xmit_offset = offset
            elif event == 'grant_softirq':
                if offset > grant_softirq_offset:
                    grant_softirq_offset = offset
            elif event == 'data':
                if offset > data_offset:
                    data_offset = offset
            elif event == 'end':
                break
            else:
                raise Exception('Unknown event type %s in add_grant_info' % (
                    event))
            prev_time = t

    def qlen(self, prev: int, elapsed: float):
        """
        Compute the new length of the NIC queue
        prev:     Previous length of the queue
        elapsed:  Amount of time that has passed with no new transmissions
                  added to the queue
        """
        global options
        xmit_bytes = ((elapsed) * (1000.0*options.gbps/8))
        if xmit_bytes < prev:
            new_length = prev - xmit_bytes
        else:
            new_length = 0
        return new_length

    def analyze(self) -> None:
        """
        Fill in fields of intervals related to incoming messages.
        """

        global rpcs, packets, grants, max_unsched, traces, options, intervals
        global tcp_packets

        # Node name -> list of <time, length> pairs, where time gives the
        # time when a packet was handed off to the NIC (or passed to udp_xmit)
        # and length gives the total length of the packet in bytes.
        node_xmits = defaultdict(list)

        # Total number of bytes a grant packet occupies on the wire, including
        # headers, inter-packet gap, etc.
        grant_bytes = 34 + 20 + 42

        # Total number of bytes a data packet occupies on the wire, including
        # everything *but* the actual data (headers, inter-packet gap, etc.)
        data_overhead_bytes = 60 + 20 + 42

        self.init_intervals()
        late_usecs = options.late

        qid = options.tx_qid if options.tx_qid != None else 0

        # See if packets include NIC xmit times
        nic_data = False
        for pkt in itertools.chain(packets.values(), tcp_packets.values()):
            if ('xmit' in pkt) and ('gro' in pkt):
                if 'nic' in pkt:
                    nic_data = True
                break

        # Extract information from packets
        for pkt in itertools.chain(packets.values(), tcp_packets.values()):
            if (self.tx_qid != None) and ((not 'tx_qid' in pkt)
                    or (pkt['tx_qid'] != self.tx_qid)):
                continue
            tx_node = pkt['tx_node']
            if not 'length' in pkt:
                print('Packet with no length: %s' % (pkt), file=sys.stderr)
                continue
            length = pkt['length']
            txmit = pkt['xmit'] if 'xmit' in pkt else None
            if 'nic' in pkt:
                tnic = pkt['nic']
                nic_start = tnic
                nic_interval = get_interval(tx_node, tnic)
            else:
                tnic = None
                if tx_node:
                    if not tx_node in traces:
                        print('Bogus node name %s. Packet: %s' % (tx_node, pkt))
                        print('\nTraces: %s' % (traces))
                    nic_start = traces[tx_node]['first_time']
            if 'free_tx_skb' in pkt:
                tfree = pkt['free_tx_skb']
                nic_end = tfree
                nic_end2 = tfree
            else:
                tfree = None
                nic_end = 1e20
                nic_end2 = 1e20
            if 'gro' in pkt:
                tgro = pkt['gro']
                if tgro < nic_end2:
                    nic_end2 = tgro
            else:
                tgro = None

            # For most tx statistics, process only the original TSO frame,
            # not the generated segments
            if ('tso_length' in pkt):
                tso_length = pkt['tso_length']

                if tx_node:
                    if 'nic' in pkt or 'free_tx_skb' in pkt:
                        add_to_intervals(tx_node, nic_start, nic_end,
                                'tx_in_nic', tso_length)
                    if 'nic' in pkt or nic_end2 < 1e20:
                        add_to_intervals(tx_node, nic_start, nic_end2,
                                'tx_in_nic2', tso_length)
                        add_to_intervals(tx_node, nic_start, nic_end2,
                                'pkts_in_nic2', 1)
                        if 'tx_qid' in pkt and pkt['tx_qid'] == qid:
                            add_to_intervals(tx_node, nic_start, nic_end2,
                                    'tx_in_nic_qx', tso_length)

                if txmit != None or tnic != None:
                    t1 = txmit if txmit != None else traces[tx_node]['first_time']
                    t2 = tnic if tnic != None else traces[tx_node]['last_time']
                    interval = get_interval(tx_node, t1)
                    if txmit != None:
                        interval['tx_pkts'] += 1
                        interval['tx_bytes'] += tso_length
                    add_to_intervals(tx_node, t1, t2, 'tx_qdisc', tso_length)

                if tnic != None:
                    node_xmits[tx_node].append([tnic,
                            tso_length + data_overhead_bytes])
                    nic_interval['tx_nic_pkts'] += 1
                    nic_interval['tx_nic_bytes'] += tso_length
                elif txmit != None:
                    node_xmits[tx_node].append([txmit,
                            tso_length + data_overhead_bytes])

                if tfree != None:
                    interval = get_interval(tx_node, tfree)
                    interval['tx_free_bytes'] += tso_length
                    if tnic != None:
                        delay = tfree - tnic
                        if delay > nic_interval['tx_max_free']:
                            nic_interval['tx_max_free'] = delay
                        if (nic_interval['tx_min_free'] == 0) or (delay <
                                nic_interval['tx_min_free']):
                            nic_interval['tx_min_free'] = delay
                    if tgro != None:
                        add_to_intervals(tx_node, tgro, tfree, 'tx_nic_rx',
                                tso_length)

            if tgro != None:
                interval = get_interval(tx_node, tgro)
                if interval != None:
                    interval['tx_gro_bytes'] += length

            if not pkt['rx_node']:
                continue
            rx_node = pkt['rx_node']
            if tnic != None:
                if txmit != None:
                    add_to_intervals(rx_node, txmit, tnic, 'rx_data_qdisc', length)
                else:
                    add_to_intervals(rx_node, traces[tx_node]['first_time'],
                            tnic, 'rx_data_qdisc', length)
            elif not nic_data:
                tnic = txmit
                if tnic != None:
                    nic_interval = get_interval(tx_node, tnic)
            elif txmit != None:
                    add_to_intervals(rx_node, txmit, traces[tx_node]['last_time'],
                            'rx_data_qdisc', length)

            if tgro != None:
                interval = get_interval(rx_node, tgro)
                interval['rx_pkts'] += 1
                interval['rx_bytes'] += length
                if tnic != None:
                    add_to_intervals(rx_node, tnic, tgro, 'rx_data_net', length)
                    delay = tgro - tnic
                    if delay > late_usecs:
                        add_to_intervals(rx_node, tnic+late_usecs, tgro,
                                'rx_overdue', length)

            if (tgro != None) and (tfree != None) and (tnic != None):
                delay = tgro - tfree
                if (nic_interval['tx_max_gro_free'] == None) or (delay >
                        nic_interval['tx_max_gro_free']):
                    nic_interval['tx_max_gro_free'] = delay
                if (nic_interval['tx_min_gro_free'] == None) or (delay <
                        nic_interval['tx_min_gro_free']):
                    nic_interval['tx_min_gro_free'] = delay

            if 'softirq' in pkt:
                tsoftirq = pkt['softirq']
                if tgro != None:
                    add_to_intervals(rx_node, tgro, tsoftirq, 'rx_data_gro', length)
                else:
                    add_to_intervals(rx_node, traces[rx_node]['first_time'],
                            tsoftirq, 'rx_data_gro', length)
            elif tgro != None and pkt['type'] == 'homa':
                # Note: TCP doesn't yet provide softirq times, hence the
                # exclusion above.
                add_to_intervals(rx_node, tgro, traces[rx_node]['last_time'],
                        'rx_data_gro', length)

        # Extract information from grants
        for grant in grants.values():
            offset = grant['offset']
            increment = grant['increment']
            rx_id = grant['id']^1
            if not rx_id in rpcs:
                continue

            if 'xmit' in grant:
                txmit = grant['xmit']
                get_interval(grant['tx_node'], txmit)['rx_new_grants'] += increment

            # rx_* refers to the RPC that received the grant and tx'ed data
            rx_rpc = rpcs[rx_id]
            rx_node = rx_rpc['node']
            if 'gro' in grant:
                tgro = grant['gro']
                if 'xmit' in grant:
                    add_to_intervals(rx_node, txmit, tgro, 'tx_grant_xmit',
                            increment)
            else:
                tgro = None

            if 'softirq' in grant:
                tsoftirq = grant['softirq']
                get_interval(rx_node, tsoftirq)['tx_new_grants'] += increment
                if tgro != None:
                    add_to_intervals(rx_node, tgro, tsoftirq, 'tx_grant_gro',
                            increment)
            elif tgro != None:
                add_to_intervals(rx_node, tgro, traces[rx_node]['last_time'],
                        'tx_grant_gro', increment)

            if 'nic' in grant:
                node_xmits[grant['tx_node']].append([grant['nic'], grant_bytes])
            elif 'xmit' in grant:
                node_xmits[grant['tx_node']].append([txmit, grant_bytes])

        # Extract information from RPCs
        for id, rpc in rpcs.items():
            node = rpc['node']
            if not id & 1:
                # rpcs_live
                start = None
                if 'sendmsg' in rpc:
                    start = rpc['sendmsg']
                    if 'recvmsg_done' in rpc:
                        end = rpc['recvmsg_done']
                    else:
                        end = traces[node]['last_time']
                elif 'recvmsg_done' in rpc:
                    start = traces[node]['first_time']
                    end = rpc['recvmsg_done']
                elif ('remaining' in rpc) or ('sent' in rpc):
                    start = traces[node]['first_time']
                    end =   traces[node]['last_time']
                if start != None:
                    add_to_intervals(node, start, end, 'rpcs_live', 1)

            # tx_live, rx_live
            if 'tx_live' in rpc:
                start, end = rpc['tx_live']
                if id & 1:
                    add_to_intervals(node, start, end, 'tx_live_resp', 1)
                else:
                    add_to_intervals(node, start, end, 'tx_live_req', 1)
            if 'rx_live' in rpc:
                start, end = rpc['rx_live']
                add_to_intervals(node, start, end, 'rx_live', 1)

            # tx_starts
            if 'sendmsg' in rpc:
                get_interval(node, rpc['sendmsg'])['tx_starts'] += 1

            # rx_starts
            if rpc['gro_data_pkts']:
                pkt = rpc['gro_data_pkts'][0]
                if pkt['offset'] == 0:
                    get_interval(node, pkt['gro'])['rx_starts'] += 1

            # tx_grant_avl and rx_granted
            self.add_grant_info(rpc)

            # rx_grantable
            in_length = rpc['in_length']
            if rpc['send_grant_pkts'] or (('unsched' in rpc) and
                    (in_length != None) and (in_length > rpc['unsched']) or
                    (('granted' in rpc) and (in_length != None) and
                    (rpc['granted'] < in_length))):
                start = traces[rpc['node']]['first_time']
                if rpc['softirq_data_pkts']:
                    start = rpc['softirq_data_pkts'][0]['softirq']

                end = traces[rpc['node']]['last_time']
                if 'recvmsg_done' in rpc:
                    if rpc['softirq_data_pkts']:
                        end = rpc['softirq_data_pkts'][-1]['softirq']
                    else:
                        end = rpc['recvmsg_done']
                elif 'end' in rpc:
                    end = rpc['end']
                add_to_intervals(node, start, end, 'rx_grantable', 1)

        # Compute NIC queue lengths
        for node, xmits in node_xmits.items():
            if not xmits:
                continue
            xmits.sort(key=lambda t : t[0])
            cur_queue = 0
            prev_time = min(xmits[0][0], intervals[node][0]['time'])
            i = 0
            t, bytes = xmits[i]
            for interval in intervals[node]:
                itime = interval['time']
                while itime >= t:
                    cur_queue = self.qlen(cur_queue, t - prev_time) + bytes
                    prev_time = t
                    i += 1
                    if i >= len(xmits):
                        t = 1e20
                    else:
                        t, bytes = xmits[i]
                cur_queue = self.qlen(cur_queue, itime - prev_time)
                prev_time = itime
                interval['tx_q'] = cur_queue

#------------------------------------------------
# Analyzer: longterm
#------------------------------------------------
class AnalyzeLongterm:
    """
    Uses data recorded by homa_rpc_snapshot_log_tt to analyze statistics on
    RPC progress for each node over a much longer time period than covered by
    the traces themselves. Generates data about active messages as well as
    arrival and service rates, with separate statistics for client vs. server
    RPCs and requests vs. responses. This analyzer will not work unless
    homa_rpc_snapshot_log_tt was invoked before freezing the timetraces.
    If --data is specified then more detailed node-specific files are generated
    in the data directory.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        # Node name -> list of records for that node. Each record has
        # the following fields:
        # time:      Time when the record was generated.
        # creq_start:    The client_requests_started Homa metric
        # creq_kbstart:  The client_request_bytes_started Homa metric,
        #                except units are KB, not bytes
        # creq_kbdone:   The client_request_bytes_done Homa metric,
        #                except units are KB, not bytes
        # creq_done:     The client_requests_done Homa metric
        # cresp_start:   The lient_responses_started Homa metric
        # cresp_kbstart: The client_response_bytes_started Homa metric,
        #                except units are KB, not bytes
        # cresp_kbdone:  The client_response_bytes_done Homa metric,
        #                except units are KB, not bytes
        # cresp_done:    The client_responses_done Homa metric
        # sreq_start:    The server_requests_started Homa metric
        # sreq_kbstart:  The server_request_bytes_started Homa metric,
        #                except units are KB, not bytes
        # sreq_kbdone:   The server_request_bytes_done Homa metric,
        #                except units are KB, not bytes
        # sreq_done:     The server_requests_done Homa metric
        # sresp_start:   The server_responses_started Homa metric
        # sresp_kbstart  The erver_response_bytes_started Homa metric,
        #                except units are KB, not bytes
        # sresp_kbdone:  The server_response_bytes_done Homa metric,
        #                except units are KB, not bytes
        # sresp_done:    The erver_responses_done Homa metric
        self.node_records = defaultdict(list)

        # A list with one entry for each interval of backlog data (not the
        # same intervals as the global variable "intervals"). Each entry
        # is a list with two values:
        #   time:      The time that the interval represents
        #   indexes:   A list with one entry for each element in
        #              get_sorted_nodes, which is the index of the first
        #              element in node_records whose time is at or after
        #              time, or -1 if there is no such entry or if the
        #              index would be zero (so there is no preceding entry)
        self.intervals = []

        # Elepased time between elements of self.intervals
        self.interval = None

    def init_trace(self, trace: dict[str, Any]) -> None:
        # Time of the first snapshot record encountered for this node;
        # serves as a reference point for time values in the records.
        self.ref_time = None

    def tt_snapshot_clock(self, trace: dict[str, Any], t: float,
            core: int, usecs: int) -> None:
        if self.ref_time == None:
            self.ref_time = t
        records = self.node_records[trace['node']]
        if len(records) > 0 and (not 'creq_start' in records[-1]
                or not 'cresp_start' in records[-1]
                or not 'sreq_start' in records[-1]
                or not 'sresp_start' in records[-1]):
            # Previous record was incomplete, so just remove it.
            print('Removing incomplete snapshot record for node %s at '
                    'usecs %d' % (trace['node'], usecs))
            del records[-1]
        records.append({'time': self.ref_time + usecs})

    def tt_snapshot_client_request(self, trace: dict[str, Any], t: float, core: int,
            msgs_started: int, bytes_started: int, bytes_done: int,
            msgs_done: int) -> None:
        records = self.node_records[trace['node']]
        if records:
            record = records[-1]
            if 'time' in record and not 'creq_start' in record:
                record['creq_start'] = msgs_started
                record['creq_kbstart'] = bytes_started
                record['creq_kbdone'] = bytes_done
                record['creq_done'] = msgs_done

    def tt_snapshot_client_response(self, trace: dict[str, Any], t: float, core: int,
            msgs_started: int, bytes_started: int, bytes_done: int,
            msgs_done: int) -> None:
        records = self.node_records[trace['node']]
        if records:
            record = records[-1]
            if ('creq_start' in record and
                    not 'cresp_start' in record):
                record['cresp_start'] = msgs_started
                record['cresp_kbstart'] = bytes_started
                record['cresp_kbdone'] = bytes_done
                record['cresp_done'] = msgs_done

    def tt_snapshot_server_request(self, trace: dict[str, Any], t: float, core: int,
            msgs_started: int, bytes_started: int, bytes_done: int,
            msgs_done: int) -> None:
        records = self.node_records[trace['node']]
        if records:
            record = records[-1]
            if ('cresp_start' in record and
                    not 'sreq_start' in record):
                record['sreq_start'] = msgs_started
                record['sreq_kbstart'] = bytes_started
                record['sreq_kbdone'] = bytes_done
                record['sreq_done'] = msgs_done

    def tt_snapshot_server_response(self, trace: dict[str, Any], t: float, core: int,
            msgs_started: int, bytes_started: int, bytes_done: int,
            msgs_done: int) -> None:
        records = self.node_records[trace['node']]
        if records:
            record = records[-1]
            if ('sreq_start' in record and
                    not 'sresp_start' in record):
                record['sresp_start'] = msgs_started
                record['sresp_kbstart'] = bytes_started
                record['sresp_kbdone'] = bytes_done
                record['sresp_done'] = msgs_done

    def analyze(self) -> None:
        """
        Determines the length of the intervals in the data and returns a
        list with one entry for each interval. Each entry is a list with
        two values:
            time:      The time that the interval represents
            indexes:   A list with one entry for each element in
                       get_sorted_nodes, which is the index of the first
                       element in node_records whose time is at or after
                       time, or -1 if there is no such entry or if the
                       index would be zero (so there is no preceding entry)
        """

        nodes = get_sorted_nodes()
        start = 1e20
        end = -1e20
        interval = None
        for node in nodes:
            records = self.node_records[node]
            if records[0]['time'] < start:
                start = records[0]['time']
            if records[-1]['time'] > end:
                end = records[-1]['time']

            # Figure out the interval for records on this node (round to
            # an integer that is all zeroes except the high-order digit)
            tend = records[-1]['time']
            tstart = records[0]['time']
            node_interval = (tend - tstart)  / (len(records) - 1)
            node_interval = int(float('%.0g' % (node_interval)))
            if interval == None:
                interval = node_interval
            elif interval != node_interval:
                print('%s has a different interval for rx backlog records than %s (%d vs %d)' %
                        (node, nodes[0], node_interval, interval), file=sys.stderr)

        start = int(start) // interval * interval

        # Each iteration of the following loop generates one list of indexes
        # for the result.
        next = [1] * len(nodes)
        self.intervals = []
        for t in itertools.count(start, interval):
            if t > end:
                break
            indices = []
            for i in range(0, len(nodes)):
                records = self.node_records[nodes[i]]
                if records[0]['time'] >= t or records[-1]['time'] < t:
                    indices.append(-1)
                    continue
                while records[next[i]]['time'] < t:
                    next[i] += 1
                indices.append(next[i])
                # print('Index %d for %s has interval %d, time %d, usecs %d' % (
                #         next[i], nodes[i], t, records[next[i]]['time'],
                #         records[next[i]]['usecs']))
            self.intervals.append([t, indices])

        self.interval = interval

    def output_node_client_data(self, node: str, node_index: int) -> None:
        """
        Generates a node-specific data file with time series data about
        client RPCs issued by that node.
        node:         Name of node for which to print data
        node_index:   Index of info for this node in various arrays
        """

        f = open('%s/longterm_client_%s.dat' % (options.data, node), 'w')
        f.write('# Node: %s\n' % (node))
        f.write('# Generated at %s.\n' %
                (time.strftime('%I:%M %p on %m/%d/%Y')))
        f.write('# Interval-based statistics about outgoing RPCs issued by '
                '%s\n' % (node))
        f.write('# Time:       Time in seconds. The actual interval for the '
                'data spans this\n')
        f.write('#             time and its length is approximately the same '
                'as the time between\n')
        f.write('#             consecutive lines, but its end time could be '
                'anywhere from the\n')
        f.write('#             given time up to the next time\n')
        f.write('# ActvReq:    Number of active request messages as of this interval\n')
        f.write('# ReqMB:      Pending request data as of this interval '
                '(untransmitted data in\n')
        f.write('#             active messages, Mbytes)\n')
        f.write('# ReqStart:   Rate at which new requests started in the '
                'interval (K/sec)\n')
        f.write('# ReqDStart:  Total data in new requests that started in the '
                'interval,\n')
        f.write('#             expressed as a rate (Gbps)\n')
        f.write('# ReqDDone    Rate at which request data was transmitted in the '
                'interval (Gbps)\n')
        f.write('# ReqDone:    Rate at which request messages completed in the '
                'interval (K/sec)\n')
        f.write('# ActvResp:   Number of active response messages as of this interval\n')
        f.write('# RspMB:      Unreceived response data as of this interval (MB)\n')
        f.write('# RspStart:   Rate at which new responses started in the '
                'interval (K/sec)\n')
        f.write('# RspDStart:  Total data in new responses that started in the '
                'interval,\n')
        f.write('#             expressed as a rate (Gbps)\n')
        f.write('# RspDDone    Rate at which response data was received in the '
                'interval (Gbps)\n')
        f.write('# RspDone:    Rate at which response messages completed in the '
                'interval (K/sec)\n')
        f.write('\n')
        f.write('#     Time ActvReq  ReqMB ReqStart ReqDStart ReqDDone ReqDone')
        f.write('   ActvRsp  RspMB RspStart RspDStart RspDDone RspDone\n')

        records = self.node_records[node]
        for interval in self.intervals:
            t = interval[0]
            record_index = interval[1][node_index]
            if record_index < 0:
                continue
            cur = records[record_index]
            prev = records[record_index - 1]
            elapsed_secs = 1e-6 * (cur['time'] - prev['time'])
            mpending = cur['creq_start'] - cur['creq_done']
            kbpending = cur['creq_kbstart'] - cur['creq_kbdone']
            mstarts = cur['creq_start'] - prev['creq_start']
            kbstarts = cur['creq_kbstart'] - prev['creq_kbstart']
            kbdone = cur['creq_kbdone'] - prev['creq_kbdone']
            mdone = cur['creq_done'] - prev['creq_done']
            f.write('%10.3f %7d %6.2f %8.2f %9.2f %8.2f %7.2f' % (1e-06 * t,
                mpending, 1e-3 * kbpending, 1e-3 * (mstarts / elapsed_secs),
                8e-6 * (kbstarts / elapsed_secs),
                8e-6 * (kbdone / elapsed_secs),
                1e-3 * (mdone / elapsed_secs)
            ))
            mpending = cur['cresp_start'] - cur['cresp_done']
            kbpending = cur['cresp_kbstart'] - cur['cresp_kbdone']
            mstarts = cur['cresp_start'] - prev['cresp_start']
            kbstarts = cur['cresp_kbstart'] - prev['cresp_kbstart']
            kbdone = cur['cresp_kbdone'] - prev['cresp_kbdone']
            mdone = cur['cresp_done'] - prev['cresp_done']
            f.write('   %7d %6.2f %8.2f %9.2f %8.2f %7.2f\n' % (
                mpending, 1e-3 * kbpending, 1e-3 * (mstarts / elapsed_secs),
                8e-6 * (kbstarts / elapsed_secs),
                8e-6 * (kbdone / elapsed_secs),
                1e-3 * (mdone / elapsed_secs)
            ))

    def output_node_server_data(self, node: str, node_index: int) -> None:
        """
        Generates a node-specific data file with time series data about
        server RPCs handled by that node.
        node:         Name of node for which to print data
        node_index:   Index of info for this node in various arrays
        """

        f = open('%s/longterm_server_%s.dat' % (options.data, node), 'w')
        f.write('# Node: %s\n' % (node))
        f.write('# Generated at %s.\n' %
                (time.strftime('%I:%M %p on %m/%d/%Y')))
        f.write('# Interval-based statistics about incoming RPCs served by '
                '%s\n' % (node))
        f.write('# Time:       Time in seconds. The actual interval for the '
                'data spans this\n')
        f.write('#             time and its length is approximately the same '
                'as the time between\n')
        f.write('#             consecutive lines, but its end time could be '
                'anywhere from the\n')
        f.write('#             given time up to the next time\n')
        f.write('# ActvReq:    Number of active request messages as of this interval\n')
        f.write('# ReqMB:      Pending request data as of this interval '
                '(unreceived data in\n')
        f.write('#             active messages, Mbytes)\n')
        f.write('# ReqStart:   Rate at which new requests started in the '
                'interval (K/sec)\n')
        f.write('# ReqDStart:  Total data in new requests that started in the '
                'interval,\n')
        f.write('#             expressed as a rate (Gbps)\n')
        f.write('# ReqDDone    Rate at which request data was received in the '
                'interval (Gbps)\n')
        f.write('# ReqDone:    Rate at which request messages completed in the '
                'interval (K/sec)\n')
        f.write('# ActvResp:   Number of active response messages as of this interval\n')
        f.write('# RspMB:      Untransmitted response data as of this interval (MB)\n')
        f.write('# RspStart:   Rate at which new responses started in the '
                'interval (K/sec)\n')
        f.write('# RspDStart:  Total data in new responses that started in the '
                'interval,\n')
        f.write('#             expressed as a rate (Gbps)\n')
        f.write('# RspDDone    Rate at which response data was transmitted in the '
                'interval (Gbps)\n')
        f.write('# RspDone:    Rate at which response messages completed in the '
                'interval (K/sec)\n')
        f.write('\n')
        f.write('#     Time ActvReq  ReqMB ReqStart ReqDStart ReqDDone ReqDone')
        f.write('   ActvRsp  RspMB RspStart RspDStart RspDDone RspDone\n')

        records = self.node_records[node]
        for interval in self.intervals:
            t = interval[0]
            record_index = interval[1][node_index]
            if record_index < 0:
                continue
            cur = records[record_index]
            prev = records[record_index - 1]
            elapsed_secs = 1e-6 * (cur['time'] - prev['time'])
            mpending = cur['sreq_start'] - cur['sreq_done']
            kbpending = cur['sreq_kbstart'] - cur['sreq_kbdone']
            mstarts = cur['sreq_start'] - prev['sreq_start']
            kbstarts = cur['sreq_kbstart'] - prev['sreq_kbstart']
            kbdone = cur['sreq_kbdone'] - prev['sreq_kbdone']
            mdone = cur['sreq_done'] - prev['sreq_done']
            f.write('%10.3f %7d %6.2f %8.2f %9.2f %8.2f %7.2f' % (1e-06 * t,
                mpending, 1e-3 * kbpending, 1e-3 * (mstarts / elapsed_secs),
                8e-6 * (kbstarts / elapsed_secs),
                8e-6 * (kbdone / elapsed_secs),
                1e-3 * (mdone / elapsed_secs)
            ))
            mpending = cur['sresp_start'] - cur['sresp_done']
            kbpending = cur['sresp_kbstart'] - cur['sresp_kbdone']
            mstarts = cur['sresp_start'] - prev['sresp_start']
            kbstarts = cur['sresp_kbstart'] - prev['sresp_kbstart']
            kbdone = cur['sresp_kbdone'] - prev['sresp_kbdone']
            mdone = cur['sresp_done'] - prev['sresp_done']
            f.write('   %7d %6.2f %8.2f %9.2f %8.2f %7.2f\n' % (
                mpending, 1e-3 * kbpending, 1e-3 * (mstarts / elapsed_secs),
                8e-6 * (kbstarts / elapsed_secs),
                8e-6 * (kbdone / elapsed_secs),
                1e-3 * (mdone / elapsed_secs)
            ))

    def output(self) -> None:
        print('\n--------------------')
        print('Analyzer: longterm')
        print('--------------------\n')

        nodes = get_sorted_nodes()

        print('# Activity for client requests issued by each node over the '
                'last 2 seconds:')
        print('# Node:       Name of node')
        print('# Active:     Number of active request messages at the end '
                'of the traces')
        print('# PendMB:     Pending (untransmitted) data in active messages '
                'at the')
        print('#             end of the traces (Mbytes)')
        print('# MStart:     Average rate at which new request messages '
                'started (K/sec)')
        print('# DStart:     Total data in new requests that started, '
                'expressed as a rate')
        print('#             (Gbps)')
        print('# DDone       Average rate at which request data was '
                'transmitted (Gbps)')
        print('# MDone:      Average rate at which request messages '
                'completed (K/sec)')
        print('\n# Node      Active  PendMB  MStart  DStart   DDone   MDone')

        for node in nodes:
            records = self.node_records[node]
            cur = records[-1]
            prev_index = len(records) - 1 - int(2.0 / (self.interval / 1e6))
            if prev_index < 0:
                prev_index = 0
            prev = records[prev_index]
            elapsed_secs = 1e-6 * (cur['time'] - prev['time'])
            mpending = cur['creq_start'] - cur['creq_done']
            kbpending = cur['creq_kbstart'] - cur['creq_kbdone']
            mstarts = cur['creq_start'] - prev['creq_start']
            kbstarts = cur['creq_kbstart'] - prev['creq_kbstart']
            kbdone = cur['creq_kbdone'] - prev['creq_kbdone']
            mdone = cur['creq_done'] - prev['creq_done']
            print('%-10s %7d %7.2f %7.2f %7.2f %7.2f %7.2f' % (node,
                mpending, 1e-3 * kbpending, 1e-3 * (mstarts / elapsed_secs),
                8e-6 * (kbstarts / elapsed_secs),
                8e-6 * (kbdone / elapsed_secs),
                1e-3 * (mdone / elapsed_secs)
            ))

        print()
        print('# Activity for client responses received by each node '
                'over the last 2 seconds:')
        print('# Node:       Name of node')
        print('# Active:     Number of active response messages as of the end '
                'of the traces')
        print('# PendMB:     Pending (unreceived) data in active messages '
                'at the')
        print('#             end of the traces (Mbytes)')
        print('# MStart:     Average rate at which new response messages started (K/sec)')
        print('# DStart:     Total data in new responses that started, '
                'expressed as a rate')
        print('#             (Gbps)')
        print('# DDone       Average rate at which response data was received (Gbps)')
        print('# MDone:      Average rate at which response messages completed (K/sec)')
        print('\n# Node      Active  PendMB  MStart  DStart   DDone   MDone')

        for node in nodes:
            records = self.node_records[node]
            cur = records[-1]
            prev_index = len(records) - 1 - int(2.0 / (self.interval / 1e6))
            if prev_index < 0:
                prev_index = 0
            prev = records[prev_index]
            elapsed_secs = 1e-6 * (cur['time'] - prev['time'])
            mpending = cur['cresp_start'] - cur['cresp_done']
            kbpending = cur['cresp_kbstart'] - cur['cresp_kbdone']
            mstarts = cur['cresp_start'] - prev['cresp_start']
            kbstarts = cur['cresp_kbstart'] - prev['cresp_kbstart']
            kbdone = cur['cresp_kbdone'] - prev['cresp_kbdone']
            mdone = cur['cresp_done'] - prev['cresp_done']
            print('%-10s %7d %7.2f %7.2f %7.2f %7.2f %7.2f' % (node,
                mpending, 1e-3 * kbpending, 1e-3 * (mstarts / elapsed_secs),
                8e-6 * (kbstarts / elapsed_secs),
                8e-6 * (kbdone / elapsed_secs),
                1e-3 * (mdone / elapsed_secs)
            ))

        print('\n# Activity for server requests received by each node over '
                'the last 2 seconds')
        print('# (Columns are the same as for client responses)')
        print('\n# Node      Active  PendMB  MStart  DStart   DDone   MDone')

        for node in nodes:
            records = self.node_records[node]
            cur = records[-1]
            prev_index = len(records) - 1 - int(2.0 / (self.interval / 1e6))
            if prev_index < 0:
                prev_index = 0
            prev = records[prev_index]
            elapsed_secs = 1e-6 * (cur['time'] - prev['time'])
            mpending = cur['sreq_start'] - cur['sreq_done']
            kbpending = cur['sreq_kbstart'] - cur['sreq_kbdone']
            mstarts = cur['sreq_start'] - prev['sreq_start']
            kbstarts = cur['sreq_kbstart'] - prev['sreq_kbstart']
            kbdone = cur['sreq_kbdone'] - prev['sreq_kbdone']
            mdone = cur['sreq_done'] - prev['sreq_done']
            print('%-10s %7d %7.2f %7.2f %7.2f %7.2f %7.2f' % (node,
                mpending, 1e-3 * kbpending, 1e-3 * (mstarts / elapsed_secs),
                8e-6 * (kbstarts / elapsed_secs),
                8e-6 * (kbdone / elapsed_secs),
                1e-3 * (mdone / elapsed_secs)
            ))

        print('\n# Activity for server responses transmitted by each node over '
                'the last 2 seconds')
        print('# (Columns are the same as for client requests)')
        print('\n# Node      Active  PendMB  MStart  DStart   DDone   MDone')

        for node in nodes:
            records = self.node_records[node]
            cur = records[-1]
            prev_index = len(records) - 1 - int(2.0 / (self.interval / 1e6))
            if prev_index < 0:
                prev_index = 0
            prev = records[prev_index]
            elapsed_secs = 1e-6 * (cur['time'] - prev['time'])
            mpending = cur['sresp_start'] - cur['sresp_done']
            kbpending = cur['sresp_kbstart'] - cur['sresp_kbdone']
            mstarts = cur['sresp_start'] - prev['sresp_start']
            kbstarts = cur['sresp_kbstart'] - prev['sresp_kbstart']
            kbdone = cur['sresp_kbdone'] - prev['sresp_kbdone']
            mdone = cur['sresp_done'] - prev['sresp_done']
            print('%-10s %7d %7.2f %7.2f %7.2f %7.2f %7.2f' % (node,
                mpending, 1e-3 * kbpending, 1e-3 * (mstarts / elapsed_secs),
                8e-6 * (kbstarts / elapsed_secs),
                8e-6 * (kbdone / elapsed_secs),
                1e-3 * (mdone / elapsed_secs)
            ))

        if options.data:
            for i in range(0, len(nodes)):
                self.output_node_client_data(nodes[i], i)
                self.output_node_server_data(nodes[i], i)

#------------------------------------------------
# Analyzer: lost
#------------------------------------------------
class AnalyzeLost:
    """
    Prints information about packets that appear to have been dropped
    in the network.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')

    def analyze(self) -> None:
        global packets, traces

        # Packets that appear to have been lost.
        self.lost_pkts = []

        # node -> count of lost packets transmitted from that node.
        self.tx_lost = defaultdict(lambda : 0)

        # node-> count of lost packets destined for that node.
        self.rx_lost = defaultdict(lambda : 0)

        # node -> number of packets retransmitted
        self.retransmits = defaultdict(lambda : 0)

        # RPC id -> True for all RPCs with at least one outgoing packet
        # either lost or retransmitted.
        self.lost_rpcs = {}

        # tx_node -> dict {rx_node -> core where GRO will happen for packets
        # send from tx_node to rx_node}
        self.rx_core = defaultdict(dict)

        for pkt in packets.values():
            if not 'xmit' in pkt:
                continue
            rx_node = get_rpc_node(pkt['id']^1)
            if rx_node == '':
                continue
            if 'gro' in pkt:
                if not pkt['tx_node']:
                    print('Strange packet: %s' % (pkt))
                self.rx_core[pkt['tx_node']][rx_node] = pkt['gro_core']
                continue
            if (pkt['xmit'] + 200) > traces[rx_node]['last_time']:
                continue
            if pkt['xmit'] < traces[rx_node]['first_time']:
                continue
            self.lost_pkts.append(pkt)
            self.tx_lost[pkt['tx_node']] += 1
            self.rx_lost[rx_node] += 1

        for rpc in rpcs.values():
            self.retransmits[rpc['node']] += len(rpc['retransmits'])

    def output(self) -> None:
        global packets, rpcs, options, traces

        print('\n--------------')
        print('Analyzer: lost')
        print('--------------')
        print('Packets that appear to be lost: %d/%d (%.1f%%)' % (len(self.lost_pkts),
                len(packets), 100*len(self.lost_pkts)/len(packets)))
        num_retrans = sum(self.retransmits.values())
        print('Retransmitted packets: %d/%d (%.1f%%)' % (num_retrans,
                len(packets), 100*num_retrans/len(packets)))
        print('')

        print('A packet is considered to be "lost" if it has been transmitted')
        print('but there is no evidence that it was ever received (presumably')
        print('it has not been retransmitted).')
        print('Node:      Name of a node')
        print('TxLost:    Lost packets sent from this node')
        print('RxLost:    Lost packets destined to this node')
        print('Retrans:   Number of packets retransmitted by node')

        print('\nNode      TxLost  RxLost Retrans')
        print('--------------------------------')
        for node in get_sorted_nodes():
            print('%-10s %6d %6d  %6d' % (node, self.tx_lost[node],
                    self.rx_lost[node], self.retransmits[node]))

        print('\nXmit       TxNode     RxNode    RxCore        RpcId Offset')
        print('----------------------------------------------------------')
        prev_xmit = 1e20
        prev_tx_node = ''
        prev_rx_node = ''
        prev_core = -1
        prev_id = 0
        for pkt in sorted(self.lost_pkts, key=lambda p : p['xmit']):
            xmit = pkt['xmit']
            if xmit == prev_xmit:
                xmit_info = ''
            else:
                xmit_info = '%.3f' % (xmit)
                prev_xmit = xmit

            tx_node = pkt['tx_node']
            rx_node = get_rpc_node(pkt['id']^1)
            if not rx_node in self.rx_core[tx_node]:
                core_info = "???"
                prev_core = -1
            else:
                core = self.rx_core[tx_node][rx_node]
                if core == prev_core:
                    core_info = ''
                else:
                    core_info = '%d' % (core)
                    prev_core = core

            if tx_node == prev_tx_node:
                tx_node = ''
            else:
                prev_tx_node = tx_node

            if rx_node == prev_rx_node:
                rx_node = ''
            else:
                prev_rx_node = rx_node

            id = pkt['id']
            if id == prev_id:
                id_info = ''
            else:
                id_info = '%d' % (id)
                prev_id = id

            print('%9s   %-10s %-10s %4s %12s %6d' % (xmit_info, tx_node,
                    rx_node, core_info, id_info, pkt['offset']))

#------------------------------------------------
# Analyzer: minlatency
#------------------------------------------------
class AnalyzeMinlatency:
    """
    Analyzes packet information to compute the minimum one-way latency
    between each pair of nodes.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzePackets')

    def analyze(self) -> None:
        global grants, min_latency, packets

        nodes = get_sorted_nodes()
        for src in nodes:
            min_latency[src] = {}
            for dst in nodes:
                min_latency[src][dst] = math.inf

        for pkt in itertools.chain(packets.values(), grants.values()):
            if not 'nic' in pkt or not 'gro' in pkt:
                continue
            delta = pkt['gro'] - pkt['nic']
            if delta < min_latency[pkt['tx_node']][pkt['rx_node']]:
                min_latency[pkt['tx_node']][pkt['rx_node']] = delta

    def output(self) -> None:
        global min_latency

        print('\n--------------------')
        print('Analyzer: minlatency')
        print('--------------------')

        print('\nMinimum one-way latency (microseconds) from when a packet '
                'was queued')
        print('for the NIC on a source node (rows) until it was received by '
                'GRO on')
        print('the destination node:')

        nodes = get_sorted_nodes()
        print(' '*10, end='')
        for dst in nodes:
            print('%10s' % (dst), end='')
        print('')
        for src in nodes:
            line = '%-10s' % (src)
            for dst in nodes:
                t = min_latency[src][dst]
                if t == math.inf:
                    line += ' '*10
                else:
                    line += '%10.1f' % (t)
            print(line.rstrip())

#------------------------------------------------
# Analyzer: msgrange
#------------------------------------------------
class AnalyzeMsgrange:
    """
    Selects messages within a given range of lengths (--min and --max options),
    divides those messages into a few percentile ranges, then prints statistics
    on delays for each phase of message transmission for each percentile range.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        require_options('msgrange', 'min', 'max')
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')

    def get_stats(self, tx_rpcs):
        """
        Given a collection of RPCs, returns a dictionary with the following
        elements, each of which is a list of elapsed times extracted from all
        of the messages or their packets:
        elapsed:            Times from sendmsg to recvmsg_done
        xmit:               Times from sendmsg to first packet xmit
        nic:                Times from xmit to nic for all packets
        free:               Times from nic to free for all packets
        gro:                Times from nic to gro for all packets
        softirq:            Times from gro to softirq for all packets
        notify:             Times from last softirq to recvmsg_done
        """

        global rpcs
        elapsed = []
        xmit = []
        nic = []
        free = []
        gro = []
        softirq = []
        notify = []

        for tx_rpc in tx_rpcs:
            rx_rpc = rpcs[tx_rpc['id']^1]
            max_softirq = -1e20
            elapsed.append(rx_rpc['recvmsg_done'] - tx_rpc['sendmsg'])
            xmit.append(tx_rpc['send_data_pkts'][0]['xmit'] - tx_rpc['sendmsg'])
            for pkt in tx_rpc['send_data_pkts']:
                if ('nic' in pkt) and ('xmit' in pkt):
                    nic.append(pkt['nic'] - pkt['xmit'])
                if ('free' in pkt) and ('nic' in pkt):
                    free.append(pkt['free'] - pkt['nic'])
                if ('gro' in pkt) and ('nic' in pkt):
                    gro.append(pkt['gro'] - pkt['nic'])
                if 'softirq' in pkt:
                    if 'gro' in pkt:
                        softirq.append(pkt['softirq'] - pkt['gro'])
                    max_softirq = max(max_softirq, pkt['softirq'])
            if max_softirq != -1e20:
                notify.append(rx_rpc['recvmsg_done'] - max_softirq)
        return {'elapsed': elapsed, 'xmit': xmit, 'nic': nic, 'free': free,
                'gro': gro, 'softirq': softirq, 'notify': notify}

    def output(self) -> None:
        global rpcs, packets, traces, options

        # List of <elapsed, rpc> where elapsed it time from sendmsg to
        # recvmsg_done and rpc is the RPC that sent the message.
        msgs = []

        # Collect messages within the desired range of elapsed times.
        # We must have "complete" information for each message.
        for tx_rpc in rpcs.values():
            id = tx_rpc['id']
            if id^1 not in rpcs:
                continue
            rx_rpc = rpcs[id^1]
            if not 'sendmsg' in tx_rpc:
                continue
            start = tx_rpc['sendmsg']
            if not 'recvmsg_done' in rx_rpc:
                continue
            end = rx_rpc['recvmsg_done']
            elapsed = end - start
            if traces[rx_rpc['node']]['first_time'] > start:
                continue
            if traces[tx_rpc['node']]['last_time'] < end:
                continue
            length = tx_rpc['out_length']
            if (length < options.min) or (length >= options.max):
                continue
            msgs.append([elapsed, tx_rpc])

        msgs.sort(key=lambda t: t[0])
        sorted_rpcs = list(map(lambda t : t[1], msgs))
        stats = {}
        for key, pmin, pmax in [
                ['all', 0, 100],
                ['p10', 0, 10],
                ['p50', 40, 60],
                ['p90', 90, 95],
                ['p99', 99, 100]]:
            first = pmin*len(sorted_rpcs)//100
            last = pmax*len(sorted_rpcs)//100
            stats[key] = self.get_stats(sorted_rpcs[first:last])

        print('\n------------------')
        print('Analyzer: msgrange')
        print('------------------')
        print('')
        print('Delay statistics for messages with sizes between %d and %d '
                'bytes,' % (options.min, options.max))
        print('divided into various percentile ranges by total elapsed time:')
        print('Count:    Total number of messages in this percentile range')
        print('Elapsed:  Average time from sendmsg to recvmsg_done')
        print('Xmit:     Average time from sendmsg to first NIC handoff')
        print('Gro:      Avg. time from NIC handoff to homa_gro_receive for packets')
        print('Free:     Avg. time from NIC handoff to tx packet free')
        print('Softirq:  Avg. time from homa_gro_receive to homa_softirq')
        print('Notify:   Avg. time from last homa_softirq call to recvmsg_done')
        print('')
        print('           Count Elapsed   Xmit    Nic    Gro   Free Softirq Notify')
        print('-------------------------------------------------------------------')
        for key, label in [
                ['all', 'All'],
                ['p10', 'P0-10'],
                ['p50', 'P40-60'],
                ['p90', 'P90-95'],
                ['p99', 'P99-100'],
                ]:
            s = stats[key]
            print('%-10s %5d  %6.1f %6.1f %6.1f %6.1f %6.1f  %6.1f %6.1f' % (
                    label, len(s['elapsed']),
                    sum(s['elapsed'])/len(s['elapsed']),
                    sum(s['xmit'])/len(s['xmit']),
                    sum(s['nic'])/len(s['nic']),
                    sum(s['gro'])/len(s['gro']),
                    sum(s['free'])/len(s['free']),
                    sum(s['softirq'])/len(s['softirq']),
                    sum(s['notify'])/len(s['notify']))
            )

#------------------------------------------------
# Analyzer: net
#------------------------------------------------
class AnalyzeNet:
    """
    Prints information about delays in the network including NICs, network
    delay and congestion, and receiver GRO overload. With --data, generates
    data files describing backlog and delay over time on a core-by-core
    basis.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        return

    def collect_events(self) -> dict[str, list[list[Any]]]:
        """
        Matches up packet sends and receives for all RPCs to return a
        dictionary that maps from the name for a receiving node to a
        list of events for that receiver. Each event is a
        <time, event, length, core, delay> list:
        time:      Time when the event occurred
        event:     What happened: "xmit" for packet transmission or "recv"
                   for packet reception (by GRO)
        length:    Number of message bytes in packet
        core:      Core where packet was processed by GRO
        delay:     End-to-end delay for packet; zero for xmit events
        """

        global rpcs, traces, options
        receivers = defaultdict(list)

        # Process RPCs in sender-receiver pairs to collect data
        for xmit_id, xmit_rpc in rpcs.items():
            recv_id = xmit_id ^ 1
            if not recv_id in rpcs:
                continue
            recv_rpc = rpcs[recv_id]
            receiver = receivers[recv_rpc['node']]
            if not 'gro_core' in recv_rpc:
                continue
            core = recv_rpc['gro_core']

            xmit_pkts = sorted(xmit_rpc['send_data_pkts'],
                    key=lambda pkt : pkt['offset'])
            if xmit_pkts:
                xmit_end = xmit_pkts[-1]['offset'] + xmit_pkts[-1]['tso_length']
            elif 'out_length' in xmit_rpc:
                xmit_end = xmit_rpc['out_length']
            elif 'in_length' in recv_rpc:
                xmit_end = recv_rpc['in_length']
            else:
                # Not enough info to process this RPC
                continue

            recv_pkts = sorted(recv_rpc['gro_data_pkts'],
                    key=lambda pkt : pkt['offset'])
            xmit_ix = 0
            if xmit_pkts:
                xmit_time = xmit_pkts[0]['xmit']
                xmit_offset = xmit_pkts[0]['offset']
                xmit_length = xmit_pkts[0]['tso_length']
            else:
                xmit_offset = 100000000
                xmit_length = 0
            xmit_bytes = 0
            for i in range(0, len(recv_pkts)):
                recv_time = recv_pkts[i]['gro']
                recv_offset= recv_pkts[i]['offset']
                recv_tprioime = recv_pkts[i]['priority']
                length = get_recv_length(recv_offset, xmit_end)

                while recv_offset >= (xmit_offset + xmit_length):
                    if xmit_bytes:
                        receiver.append([xmit_time, "xmit", xmit_bytes,
                                core, 0.0])
                    xmit_ix += 1
                    if xmit_ix >= len(xmit_pkts):
                        break
                    xmit_time = xmit_pkts[xmit_ix]['xmit']
                    xmit_offset = xmit_pkts[xmit_ix]['offset']
                    xmit_length = xmit_pkts[xmit_ix]['tso_length']
                    xmit_bytes = 0
                if recv_offset < xmit_offset:
                    # No xmit record; skip
                    continue
                if xmit_ix >= len(xmit_pkts):
                    # Receiver trace extends beyond sender trace; ignore extras
                    break

                # Skip retransmitted packets (too hard to account for).
                retransmit = False
                for resend in recv_rpc['resend_rx']:
                    if resend[1] == recv_offset:
                        retransmit = True
                        break
                if retransmit or (recv_offset in xmit_rpc['retransmits']):
                    continue
                receiver.append([recv_time, "recv", length, core,
                        recv_time - xmit_time])
                if recv_time < xmit_time and not options.negative_ok:
                    print('%9.3f Negative delay, xmit_time %9.3f, '
                            'xmit_node %s recv_node %s recv_offset %d '
                            'xmit_offset %d xmit_length %d'
                            % (recv_time, xmit_time, xmit_rpc['node'],
                            recv_rpc['node'], recv_offset, xmit_offset,
                            xmit_length), file=sys.stderr)
                xmit_bytes += length
            if xmit_bytes:
                receiver.append([xmit_time, "xmit", xmit_bytes, core, 0.0])

        for name, receiver in receivers.items():
            receiver.sort(key=lambda tuple : tuple[0])
        return receivers

    def summarize_events(self, events: list[list[Any]]) -> dict[str, Any]:
        """
        Given a dictionary returned by collect_events, return information
        about each GRO core as a dictionary indexed by node names. Each
        element is a dictionary indexed by cores, which in turn is a
        dictionary with the following values:
        num_packets:      Total number of packets received by the core
        avg_delay:        Average end-to-end delay for packets
        max_delay:        Worst-case end-to-end delay
        max_delay_time:   Time when max_delay occurred
        avg_backlog:      Average number of bytes of data in transit
        max_backlog:      Worst-case number of bytes of data in transit
        max_backlog_time: Time when max_backlog occurred
        """
        global options

        stats = defaultdict(lambda: defaultdict(lambda: {
            'num_packets': 0,
            'avg_delay': 0,
            'max_delay': 0,
            'max_delay_time': 0,
            'avg_backlog': 0,
            'max_backlog': 0,
            'cur_backlog': 0,
            'prev_time': 0}))

        for name, node_events in events.items():
            node = stats[name]
            for event in node_events:
                time, type, length, core, delay = event
                core_data = node[core]
                core_data['avg_backlog'] += (core_data['cur_backlog'] *
                        (time - core_data['prev_time']))
                if type == "recv":
                    core_data['num_packets'] += 1
                    core_data['avg_delay'] += delay
                    if delay > core_data['max_delay']:
                        core_data['max_delay'] = delay
                        core_data['max_delay_time'] = time
                    if core_data['cur_backlog'] == core_data['max_backlog']:
                        core_data['max_backlog_time'] = time
                    core_data['cur_backlog'] -= length
                    if (delay < 0) and not options.negative_ok:
                        print('Negative delay: %s' % (event))
                else:
                    core_data['cur_backlog'] += length
                    if core_data['cur_backlog'] > core_data['max_backlog']:
                            core_data['max_backlog'] = core_data['cur_backlog']
                core_data['prev_time'] = time
            for core_data in node.values():
                core_data['avg_delay'] /= core_data['num_packets']
                core_data['avg_backlog'] /= traces[name]['elapsed_time']
        return stats

    def generate_delay_data(self, events: dict[str, list[list[Any]]],
            dir: str) -> None:
        """
        Creates data files for the delay information in events.

        events:    List of events returned by collect_events.
        dir:       Directory in which to write data files (one file per node)
        """

        for node, node_events in events.items():
            # Core number -> list of <time, delay> tuples for that core. Each
            # tuple indicates when a packet was processed by GRO on that core,
            # and the packet's end-to-end delay. The list for each core is
            # sorted in increasing time order.
            core_data = defaultdict(list)
            for event in node_events:
                event_time, type, length, core, delay = event
                if type != "recv":
                    continue
                core_data[core].append([event_time, delay])

            cores = sorted(core_data.keys())
            max_len = 0
            for core in cores:
                length = len(core_data[core])
                if length > max_len:
                    max_len = length

            f = open('%s/net_delay_%s.dat' % (dir, node), 'w')
            f.write('# Node: %s\n' % (node))
            f.write('# Generated at %s.\n' %
                    (time.strftime('%I:%M %p on %m/%d/%Y')))
            doc = ('# Packet delay information for a single node, broken '
                'out by the core '
                'where the packet is processed by GRO. For each active core '
                'there are two columns, TimeN and '
                'DelayN. Each line corresponds to a packet that was processed '
                'by homa_gro_receive on core N at the given time with '
                'the given delay '
                '(measured end to end from udp_xmit call to homa_gro_receive '
                'call)')
            f.write('\n# '.join(textwrap.wrap(doc)))
            f.write('\n')
            for core in cores:
                t = 'Time%d' % core
                d = 'Delay%d' % core
                f.write('%8s%8s' % (t, d))
            f.write('\n')
            for i in range(0, max_len):
                for core in cores:
                    pkts = core_data[core]
                    if i >= len(pkts):
                        f.write('' * 15)
                    else:
                        f.write('%8.1f %7.1f' % (pkts[i][0], pkts[i][1]))
                f.write('\n')
            f.close()

    def generate_backlog_data(self, events: list[list[Any]], dir: str) -> None:
        """
        Creates data files for per-core backlog information

        events:    List of events returned by collect_events.
        dir:       Directory in which to write data files (one file per node)
        """
        global options

        for node, node_events in events.items():
            # Core number -> list; entry i in the list is the backlog on that
            # core at the end of interval i.
            backlogs = defaultdict(list)

            interval_length = 20.0
            start = (node_events[0][0]//interval_length) * interval_length
            interval_end = start + interval_length
            cur_interval = 0

            for event in node_events:
                event_time, type, length, core, delay = event
                while event_time >= interval_end:
                    interval_end += interval_length
                    cur_interval += 1
                    for core_intervals in backlogs.values():
                        core_intervals.append(core_intervals[-1])

                if not core in backlogs:
                    backlogs[core] = [0] * (cur_interval+1)
                if type == "recv":
                    backlogs[core][-1] -= length
                else:
                    backlogs[core][-1] += length

            cores = sorted(backlogs.keys())

            f = open('%s/net_backlog_%s.dat' % (dir, node), "w")
            f.write('# Node: %s\n' % (node))
            f.write('# Generated at %s.\n' %
                    (time.strftime('%I:%M %p on %m/%d/%Y')))
            doc = ('# Time-series history of backlog for each active '
                'GRO core on this node.  "Total" gives the total backlog '
                'across all cores, and "BackC" shows the backlog '
                'on core C at the given time (in usec). Backlog '
                'is the KB of data destined '
                'for a core that have been passed to ip*_xmit at the sender '
                'but not yet seen by homa_gro_receive on the receiver.')
            f.write('\n# '.join(textwrap.wrap(doc)))
            f.write('\n    Time   Total')
            for core in cores:
                f.write(' %7s' % ('Back%d' % core))
            f.write('\n')
            for i in range(0, cur_interval):
                f.write('%8.1f' % (start + (i+1)*interval_length))
                total = 0
                for core in cores:
                    total += backlogs[core][i] / 1000
                f.write(' %7.1f' % total)
                for core in cores:
                    f.write(' %7.1f' % (backlogs[core][i] / 1000))
                f.write('\n')
            f.close()

    def output(self) -> None:
        global rpcs, traces, options

        events = self.collect_events()

        if options.data != None:
            self.generate_delay_data(events, options.data)
            self.generate_backlog_data(events, options.data)

        stats = self.summarize_events(events)

        print('\n--------------')
        print('Analyzer: net')
        print('--------------')
        print('Network delay (including sending NIC, network, receiving NIC, and GRO')
        print('backup) for packets with GRO processing on a particular core.')
        print('Node:      Receiving node for packets')
        print('Core:      Core identifier on Node')
        print('Pkts:      Total incoming data packets processed by Core on Node')
        print('AvgDelay:  Average end-to-end delay from udp_xmit invocation to '
                'GRO (usec)')
        print('MaxDelay:  Maximum end-to-end delay, and the time when the max packet was')
        print('           processed by GRO (usec)')
        print('AvgBack:   Average backup for Core on Node (total data bytes that were')
        print('           passed to udp_xmit but not yet seen by GRO) (KB)')
        print('MaxBack:   Maximum backup for Core (KB) and the time when GRO processed')
        print('           a packet from that backup')
        print('')
        print('Node       Core   Pkts  AvgDelay     MaxDelay (Time)     '
                'AvgBack    MaxBack (Time)')
        print('---------------------------------------------------------'
                '-----------------------------', end='')
        for name in get_sorted_nodes():
            if not name in stats:
                continue
            node = stats[name]
            print('')
            for core in sorted(node.keys()):
                core_data = node[core]
                print('%-10s %4d %6d %9.1f %9.1f (%10.3f) %8.1f %8.1f (%10.3f)' % (
                        name, core, core_data['num_packets'],
                        core_data['avg_delay'], core_data['max_delay'],
                        core_data['max_delay_time'],
                        core_data['avg_backlog'] * 1e-3,
                        core_data['max_backlog'] * 1e-3,
                        core_data['max_backlog_time']))

#------------------------------------------------
# Analyzer: nicbacklog
#------------------------------------------------
class AnalyzeNicbacklog:
    """
    Prints a time-series analysis of backlog in the NIC (packets that
    have been passed to the NIC but not yet returned after transmission)
    along with information about the rate of packets flowing into the
    NIC and being returned from the NIC. Requires the --data option.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeTcppackets')
        require_options('nicbacklog', 'data')

    def output(self) -> None:
        global packets, tcp_packets, options, traces

        # Microseconds in the smallest interval we'll consider for
        # computing rates.
        base_interval = 50

        # node -> list of packets transmitted by that node
        node_pkts = defaultdict(list)

        # node -> list of interval stats for the largest size interval
        # (4*base_interval) on that node. Each list element consists of
        # <time, nic_pkts, nic_bytes, free_pkts, free_bytes>:
        # time:        End time of the interval
        # nic_pkts:    # packets owned by NIC at time
        # nic_bytes:   Bytes of data in packets owned by NIC at time
        # free_pkts:   # packets returned to Linux in the interval
        # free_bytes:  Bytes of data in free_pkts
        node_intervals = defaultdict(list)

        # node -> running sum of packets owned by NIC on that node * time.
        node_nic_pkts = defaultdict(lambda : 0)

        # node -> running sum of bytes owned by NIC on that node * time.
        node_nic_bytes = defaultdict(lambda : 0)

        # node -> total bytes passed to NIC over trace
        node_total_in = defaultdict(lambda: 0)

        # node -> total bytes freed after return from NIC over trace
        node_total_freed = defaultdict(lambda: 0)

        print('\n--------------------')
        print('Analyzer: nicbacklog')
        print('--------------------')
        print('See data files %s/nicbacklog_*.dat' % (options.data))
        print('\nSummary data for each node:')
        print('Node:     Name of node')
        print('AvgPkts:  Average # packets owned by NIC at one time')
        print('AvgKB:    Average Kbytes of data in packets owned by NIC')
        print('MaxPkts:  Maximum packets owned by NIC at one time')
        print('MaxKB:    Maximum Kbytes of data in packets owned by NIC '
                'at one time')
        print('MaxInP:   Maximum packets passed to NIC in a %d usec interval' %
                (4 * base_interval))
        print('MaxInD:   Maximum data rate from pkts passed to NIC in a %d '
                'usec interval (Gbps)' % (4 * base_interval))
        print('MaxFrP:   Maximum packets freed in a %d usec interval after '
                'return from NIC' % (4 * base_interval))
        print('MaxFrD:   Maximum data rate from pkts freed in a %d usec '
                'interval (Gbps)' % (4 * base_interval))
        print('AvgIn:    Average rate of data handed off to NIC (Gbps)')
        print('AvgFr:    Average rate of data freed after return from NIC (Gbps)')
        print()
        print('Node      AvgPkts  AvgKB MaxPkts  MaxKB MaxInP  MaxInD MaxFrP  MaxFrD   AvgIn   AvgFr')
        print('-------------------------------------------------------------------------------------')

        # Bucket all of the packets by transmitting node. Also compute
        # average backlog data (this calculation will consider packets
        # that don't have enough data to use in later calculations).
        for pkt in itertools.chain(packets.values(), tcp_packets.values()):
            if not 'tso_length' in pkt or not pkt['tx_node']:
                continue
            length = pkt['tso_length']
            node = pkt['tx_node']
            if 'nic' in pkt:
                t1 = pkt['nic']
                node_total_in[node] += length
            else:
                if not 'free_tx_skb' in pkt:
                    continue
                t1 = traces[node]['first_time']
            if 'free_tx_skb' in pkt:
                t2 = pkt['free_tx_skb']
                node_total_freed[node] += length
            else:
                t2 = traces[node]['last_time']
            delta_t = t2 - t1
            node_nic_pkts[node] += delta_t
            node_nic_bytes[node] += delta_t * length

            if 'nic' in pkt and 'free_tx_skb' in pkt:
                node_pkts[node].append(pkt)

        # Each iteration in this loops generates data for one node.
        for node in get_sorted_nodes():
            f = open('%s/nicbacklog_%s.dat' % (options.data, node), 'w')
            f.write('# Node: %s\n' % (node))
            f.write('# Generated at %s.\n\n' %
                    (time.strftime('%I:%M %p on %m/%d/%Y')))
            f.write('# NIC backlog (packets passed to the NIC but not yet '
                    'returned to the\n')
            f.write('# kernel) as a function of time\n')
            f.write('# Time:       Time of measurement (usecs)\n')
            f.write('# NicPkts:    Packets currently owned by NIC\n')
            f.write('# NicKB:      Kbytes of data in packets currently owned by NIC\n')

            f.write('# %-8s    Packets passed to NIC in last %d usecs\n' %
                    ('InP%d:' % (base_interval), base_interval))
            f.write('# %-8s    Data rate from packets passed to NIC in last %d '
                    'usecs (Gbps)\n' %
                    ('InB%d:' % (base_interval), base_interval))
            f.write('# %-8s    Packets freed in last %d usecs after return from '
                    'NIC\n' %
                    ('FrP%d:' % (base_interval), base_interval))
            f.write('# %-8s    Data rate from packets freed in last %d usecs '
                    '(Gbps)\n' %
                    ('FrB%d:' % (base_interval), base_interval))

            f.write('# %-8s    Packets passed to NIC in last %d usecs\n' %
                    ('InP%d:' % (2*base_interval), 2*base_interval))
            f.write('# %-8s    Data rate from packets passed to NIC in last %d '
                    'usecs (Gbps)\n' %
                    ('InB%d:' % (2*base_interval), 2*base_interval))
            f.write('# %-8s    Packets freed in last %d usecs after return from '
                    'NIC\n' %
                    ('FrP%d:' % (2*base_interval), 2*base_interval))
            f.write('# %-8s    Data rate from packets freed in last %d usecs '
                    '(Gbps)\n' %
                    ('FrB%d:' % (2*base_interval), 2*base_interval))

            f.write('# %-8s    Packets passed to NIC in last %d usecs (M/sec)\n' %
                    ('InP%d:' % (4*base_interval), 4*base_interval))
            f.write('# %-8s    Data rate from packets passed to NIC in last %d '
                    'usecs (Gbps)\n' %
                    ('InB%d:' % (4*base_interval), 4*base_interval))
            f.write('# %-8s    Packets freed in last %d usecs after return from '
                    'NIC (M packets/sec)\n' %
                    ('FrP%d:' % (4*base_interval), 4*base_interval))
            f.write('# %-8s    Data rate from packets freed in last %d usecs '
                    '(Gbps)\n' %
                    ('FrB%d:' % (4*base_interval), 4*base_interval))

            f.write('\nTime    NicPkts  NicKB')
            for i in [base_interval, base_interval*2, base_interval*4]:
                f.write('   %6s' % ('InP%d' % (i)))
                f.write(' %7s' % ('InB%d' % (i)))
                f.write(' %6s' % ('FrP%d' % (i)))
                f.write(' %7s' % ('FrB%d' % (i)))
            f.write('\n')

            # heapq of all active packets (those that are currently in
            # the posession of the NIC) in increasing order of free time.
            # Entries are <free, index, pkt> where free is the packet's
            # free_tx_skb time (for sorting), index is the packet's index
            # in the list of all packets (for resolving sorting ties), and
            # pkt is the packet.
            active = []

            # list of <in_pkts, in_kb, free_pkts, free_kb> for each of
            # 4 intervals, where intervals[0] is the newest interval.
            # in_pkts:      packets passed to the NIC in the interval
            # in_bytes:     bytes of data in packets passed to the NIC
            # free_pkts:    packets returned to Linux and freed in the interval
            # free_bytes:   bytes of data in packets freed in the interval
            intervals = deque()
            for _ in range(4):
                intervals.appendleft([0, 0, 0, 0])

            # End of the current interval (the next one to be added to
            # intervals)
            interval_end = 0

            # Maximum values for any of the largest size interval.
            max_pkts = 0
            max_bytes = 0
            max_in_pkts = 0
            max_in_bytes = 0
            max_free_pkts = 0
            max_free_bytes = 0

            # Bytes and packets owned by the NIC as of current time
            nic_pkts = 0
            nic_bytes = 0

            pkts = sorted(node_pkts[node], key = lambda pkt : pkt['nic'])
            interval_end = (math.ceil(pkts[0]['nic'] / base_interval) *
                    base_interval)
            interval_ix = 0
            cur = 0
            # print('\n%s: %d packets:' % (node, len(node_pkts[node])))

            # Each iteration of this loop handles a new interval.
            while cur < len(pkts) or len(active) > 0:
                in_pkts = 0
                in_bytes = 0
                free_pkts = 0
                free_bytes = 0

                while cur < len(pkts) and pkts[cur]['nic'] <= interval_end:
                    pkt = pkts[cur]
                    # print('\n%9.3f: to Nic: %s' % (pkt['nic'], pkt['free_tx_skb']))
                    cur += 1
                    in_pkts += 1
                    in_bytes += pkt['tso_length'] + get_hdr_length(pkt)
                    heapq.heappush(active, [pkt['free_tx_skb'], cur, pkt])
                while len(active) > 0 and active[0][0] < interval_end:
                    pkt = heapq.heappop(active)[2]
                    # print('\n%9.3f: freed: %s' % (pkt['free_tx_skb'], pkt))
                    free_pkts += 1
                    free_bytes += pkt['tso_length'] + get_hdr_length(pkt)

                nic_pkts += in_pkts - free_pkts
                nic_bytes += in_bytes - free_bytes
                intervals.pop()
                intervals.appendleft([in_pkts, in_bytes, free_pkts, free_bytes])

                # print('%7.1f: %8d %8d %8d %8d %8d %8d' % (interval_end,
                #         in_pkts, in_bytes, free_pkts, free_bytes,
                #         in_pkts - free_pkts, in_bytes - free_bytes))

                f.write('%7.1f   %5d %6d' % (interval_end, nic_pkts,
                        nic_bytes/1000))
                f.write('   %6d %7.2f %6d %7.2f' % (
                        in_pkts, in_bytes*8/(1000*base_interval),
                        free_pkts, free_bytes*8/(1000*base_interval)))

                interval_ix += 1
                if nic_bytes >= 200000:
                    node_intervals[node].append([interval_end, nic_pkts,
                            nic_bytes, free_pkts, free_bytes])

                in_pkts += intervals[1][0]
                in_bytes += intervals[1][1]
                free_pkts += intervals[1][2]
                free_bytes += intervals[1][3]
                f.write('   %6d %7.2f %6d %7.2f' % (
                        in_pkts, in_bytes*8/(2000*base_interval),
                        free_pkts, free_bytes*8/(2000*base_interval)))
                in_pkts += intervals[2][0] + intervals[3][0]
                in_bytes += intervals[2][1] + intervals[3][1]
                free_pkts += intervals[2][2] + intervals[3][2]
                free_bytes += intervals[2][3] + intervals[3][3]
                f.write('   %6d %7.2f %6d %7.2f' % (
                        in_pkts, in_bytes*8/(4000*base_interval),
                        free_pkts, free_bytes*8/(4000*base_interval)))
                f.write('\n')

                # Update maximum values
                if nic_pkts > max_pkts:
                    max_pkts = nic_pkts
                if nic_bytes > max_bytes:
                    max_bytes = nic_bytes
                if in_pkts > max_in_pkts:
                    max_in_pkts = in_pkts
                if in_bytes > max_in_bytes:
                    max_in_bytes = in_bytes
                if free_pkts > max_free_pkts:
                    max_free_pkts = free_pkts
                if free_bytes > max_free_bytes:
                    max_free_bytes = free_bytes

                interval_end += base_interval
            f.close()
            node_time = traces[node]['last_time'] - traces[node]['first_time']
            print('%-10s %6d %6d %7d %6d %6d %7.2f %6d %7.2f %7.2f %7.2f' % (node,
                    node_nic_pkts[node]/node_time,
                    1e-3*node_nic_bytes[node]/node_time,
                    max_pkts, max_bytes/1000,
                    max_in_pkts, max_in_bytes*8/(4000*base_interval),
                    max_free_pkts, max_free_bytes*8/(4000*base_interval),
                    node_total_in[node]*8e-3/node_time,
                    node_total_freed[node]*8e-3/node_time))

        # Output a table showing stats for the intervals with the highest
        # and lowest free_bytes.
        print()
        print('Average interval statistics for each node, measured over %d '
                'usec intervals.' % (base_interval))
        print('For each node, intervals with at least 200 Kbytes of NIC data '
                'are selected;')
        print('from this group the 10% slowest intervals (those with fewest '
                'bytes freed)')
        print('and 10% fastest intervals (those with the most NIC bytes freed)'
                ' are selected,')
        print('and the following statistics are printed from each group:')
        print('Node:     Name of node')
        print('NicPS:    Average # packets owned by NIC at the end of '
                'slow intervals')
        print('NicKbS:   Average KB of data owned by NIC at the end of '
                'slow intervals')
        print('FreePS:   Average # packets freed during slow intervals')
        print('FreeKbs:  Average KB of data freed during slow intervals')
        print('NicPS:    Average # packets owned by NIC at the end of '
                'fast intervals')
        print('NicKbS:   Average KB of data owned by NIC at the end of '
                'fast intervals')
        print('FreePS:   Average # packets freed during fast intervals')
        print('FreeKbs:  Average KB of data freed during fast intervals')
        print()
        print('Node       NicPS NicKbS FreePS  FreeKbS    NicPF NicKbF FreePF  FreeKbF')
        print('-----------------------------------------------------------------------')
        for node in get_sorted_nodes():
            intervals = sorted(node_intervals[node], key=lambda t: t[4])
            slow = intervals[0:(len(intervals)//10)]
            fast = intervals[len(9*intervals)//10:]
            if len(intervals) < 10:
                print('%s has only %d intervals' % (node, len(intervals)))
                continue
            print('%-10s %5.1f %6.1f  %5.1f   %6.1f    %5.1f %6.1f  %5.1f   %6.1f' %
                    (node,
                    sum(t[1] for t in slow)/len(slow),
                    sum(t[2] for t in slow)/(1000*len(slow)),
                    sum(t[3] for t in slow)/len(slow),
                    sum(t[4] for t in slow)/(1000*len(slow)),
                    sum(t[1] for t in fast)/len(fast),
                    sum(t[2] for t in fast)/(1000*len(fast)),
                    sum(t[3] for t in fast)/len(fast),
                    sum(t[4] for t in fast)/(1000*len(fast)),))

#------------------------------------------------
# Analyzer: nicbacklog2
#------------------------------------------------
class AnalyzeNicbacklog2:
    """
    Prints a time-series analysis of backlog in the NIC (packets that
    have been passed to the NIC but not yet returned after transmission).
    This differs from the nicbacklog analyzer in that it analyzes
    the distribution of traffic between device queues. Requires the
    --data option.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeTcppackets')
        require_options('nicbacklog2', 'data')

    def output(self) -> None:
        global packets, tcp_packets, options, traces

        # node -> list of packets transmitted by that node
        node_pkts = defaultdict(list)

        # Bucket all of the packets by transmitting node.
        for pkt in itertools.chain(packets.values(), tcp_packets.values()):
            if not 'tso_length' in pkt or not pkt['tx_node']:
                continue
            if not 'tx_qid' in pkt:
                continue
            length = pkt['tso_length']
            node = pkt['tx_node']
            if 'nic' in pkt or 'free_tx_skb' in pkt:
                node_pkts[node].append(pkt)

        # Each iteration in this loops generates data for one node.
        for node in get_sorted_nodes():
            f = open('%s/nicbacklog2_%s.dat' % (options.data, node), 'w')
            f.write('# Node: %s\n' % (node))
            f.write('# Generated at %s.\n\n' %
                    (time.strftime('%I:%M %p on %m/%d/%Y')))
            f.write('# Statistics on NIC backlog (packets handed off to the '
                    'NIC for transmission\n')
            f.write('# but not yet returned to the kernel after xmit):\n')
            f.write('# Time:       End of interval (usecs)\n')
            f.write('# Pkts:       Total # packets owned by NIC\n')
            f.write('# KB:         Total kbytes of packet data owned by NIC\n')
            f.write('# TcpKB:      Total kbytes of TCP packet data in NIC\n')
            f.write('# PktQs:      Number of queues with packets\n')
            f.write('# FreeQs:     Number of queues for which a packet was freed\n')
            f.write('#             in the interval\n')
            f.write('# Qid1:       Id of queue with the most data\n')
            f.write('# Pkts1:      Number of packets in Qid1\n')
            f.write('# KB1:        Kbytes of packet data in Qid1 (Homa and TCP)\n')
            f.write('# TcpKB1:     Kbytes of TCP packet data in Qid1\n')
            f.write('# Qid2, etc:  Info for queue with second most data\n')
            f.write('# Qid3, etc:  Info for queue with third most data\n')
            f.write('\n')
            f.write('Time     Pkts    KB TcpKB PktQs FreeQs   '
                    'Qid1 Pkts1   KB1 TcpKB1   '
                    'Qid2 Pkts2   KB2 TcpKB2   '
                    'Qid3 Pkts3   KB3 TcpKB3\n')

            # heapq of all active packets (those that are currently in
            # the posession of the NIC) in increasing order of free time.
            # Entries are <free, index, pkt> where free is the packet's
            # free_tx_skb time (for sorting), index is the packet's index
            # in the list of all packets (for resolving sorting ties), and
            # pkt is the packet.
            active = []

            # queue -> 1 for all queues for which a packet was freed (i.e.
            # transmitted) in the current interval.
            queues_freed = {}

            # queue -> count of bytes currently owned by this queue.
            queue_bytes = defaultdict(lambda: 0)

            # queue -> same as queue_bytes except count only TCP bytes.
            queue_tcp_bytes = defaultdict(lambda: 0)

            # queue -> count of packets currently owned by this queue.
            queue_packets = defaultdict(lambda: 0)

            pkts = sorted(node_pkts[node], key = lambda pkt :
                    pkt['nic'] if 'nic' in pkt else -1e20)
            cur = 0
            t = traces[node]['first_time']
            interval_end = (math.ceil(traces[node]['first_time'] /
                    options.interval) * options.interval)

            # Each iteration of this loop processes one event: either a
            # packet handed off to the NIC or a packet freed.
            while True:
                # Decide on next event
                if cur < len(pkts):
                    pkt = pkts[cur]
                    if 'nic' in pkt:
                        nic = pkt['nic']
                    else:
                        nic = traces[node]['first_time']
                else:
                    nic = None
                if nic != None and (not active or active[0][0] > nic):
                    free = False
                    t = nic
                    cur += 1
                elif active:
                    t, _, pkt = heapq.heappop(active)
                    free = True
                else:
                    break

                # Handle end of interval(s)
                while t >= interval_end:
                    # Format info for the queues with the most data.
                    details = ''
                    printed = 0
                    nonzero = 0
                    for qid, bytes in sorted(queue_bytes.items(),
                            key = lambda t: t[1], reverse = True):
                        if bytes == 0:
                            break
                        nonzero += 1
                        if printed < 3:
                            details += '   %4d %5d %5d %6d' %  (qid,
                                    queue_packets[qid], queue_bytes[qid]//1000,
                                    queue_tcp_bytes[qid]//1000)
                            printed += 1

                    # Generate output line
                    f.write('%7.1f %5d %5d %5d %5d %6d%s\n' % (
                            interval_end, sum(queue_packets.values()),
                            sum(queue_bytes.values())//1000,
                            sum(queue_tcp_bytes.values())//1000,
                            nonzero, len(queues_freed), details))

                    interval_end += options.interval
                    queues_freed.clear()

                # Update statistics with current event
                qid = pkt['tx_qid']
                if free:
                    queues_freed[qid] = 1
                    queue_packets[qid] -= 1
                    queue_bytes[qid] -= pkt['tso_length']
                    if pkt['type'] == 'tcp':
                        queue_tcp_bytes[qid] -= pkt['tso_length']
                    if queue_packets[qid] == 0:
                        if queue_bytes[qid] != 0:
                            raise Exception('%9.3f: queue_bytes[%d] is %d but '
                                    'queue_packets is 0' % (t, qid,
                                    queue_bytes[qid]))
                else:
                    queue_packets[qid] += 1
                    queue_bytes[qid] += pkt['tso_length']
                    if pkt['type'] == 'tcp':
                        queue_tcp_bytes[qid] += pkt['tso_length']
                    free = (pkt['free_tx_skb'] if 'free_tx_skb' in pkt else
                            traces[node]['last_time'])
                    heapq.heappush(active, [free, cur, pkt])

            f.close()

        print('\n---------------------')
        print('Analyzer: nicbacklog2')
        print('---------------------')
        print('See data files %s/nicbacklog2_*.dat' % (options.data))

#------------------------------------------------
# Analyzer: nicpkts
#------------------------------------------------
class AnalyzeNicpkts:
    """
    Generate a history for each node of the packets owned by the NIC
    (packets passed to the NIC but not yet returned after transmission),
    showing the state of the NIC queues at each point in time and the
    order in which packets are returned to Linux after transmission.
    Requires the --data option.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeTcppackets')
        require_options('nicpkts', 'data')

    def print_active(self, f: str, active: list[dict[str, Any]],
            free_index: int) -> None:
        """
        Print out the list of active NIC packets for a node.
        f:             File in which to print information
        active:        List of packets currently owned by NIC
        free_index:    Index in active of the next packet to be freed;
                       this packet will be highlighted in the printout
        """

        num_this_line = 0
        index = 0
        for pkt in active:
            if num_this_line == 4:
                f.write('\n')
                num_this_line = 0
            elif num_this_line > 0:
                f.write(' ')
            if index == free_index:
                f.write('%19s' % ('<Freed packet>'))
            else:
                f.write('%9.3f:%3d:%5d' % (pkt['nic'], pkt['tx_qid'],
                        pkt['tso_length']))
            num_this_line += 1
            index += 1
        if num_this_line > 0:
                f.write('\n')

    def output(self) -> None:
        global packets, tcp_packets, options, traces

        # node -> list of packets transmitted by that node
        node_pkts = defaultdict(list)

        print('\n--------------------')
        print('Analyzer: nicpkts')
        print('--------------------')
        print('See data files %s/nicpkts*.dat' % (options.data))

        # Bucket all of the packets by transmitting node.
        for pkt in itertools.chain(packets.values(), tcp_packets.values()):
            if (not 'nic' in pkt or not 'free_tx_skb' in pkt or
                    not 'tso_length' in pkt):
                continue
            node_pkts[pkt['tx_node']].append(pkt)

        # Each iteration in this loops generates data for one node.
        for node in get_sorted_nodes():
            f = open('%s/nicpkts_%s.dat' % (options.data, node), 'w')
            f.write('# Node: %s\n' % (node))
            f.write('# Generated at %s.\n\n' %
                    (time.strftime('%I:%M %p on %m/%d/%Y')))
            f.write('# Each block of lines shows the packets owned by the '
                    'NIC when the next\n')
            f.write('# packet was returned to Linux after transmission. The '
                    'first line contains\n')
            f.write('# the time when the next packet was freed, plus '
                    'information about the freed\n')
            f.write('# packet.\n')
            f.write('#\n')
            f.write('# The following lines describe each of the packets '
                    'owned by the NIC as\n')
            f.write('# a tuple <t:qid:length>:\n')
            f.write('# t:      Time when the packet was passed to the NIC\n')
            f.write('# qid:    Id of the NIC queue containing the packet\n')
            f.write('# length: Bytes in the packet\n')
            f.write('# The freed packet is not displayed in the list; '
                    '\'<Freed packet>\' is displayed\n')
            f.write('# in its place to highlight its position in the list.\n')

            # Contains all packets currently owned by the NIC, in increasing
            # order of nic time.
            active = []

            pkts = sorted(node_pkts[node], key = lambda pkt : pkt['nic'])
            cur = 0

            # Each iteration of this loop handles the next 'free_tx_skb'
            # event, which includes adding packets to the active list,
            # printing the list, and removing the next packet to be freed.
            while cur < len(pkts):
                # Find the first free time among active packets
                min_free = 1e20
                min_index = -1
                for i in range(len(active)):
                    pkt = active[i]
                    if pkt['free_tx_skb'] < min_free:
                        min_index = i
                        min_free = pkt['free_tx_skb']

                # Add more packets to the active list until the free time
                # is reached; this could cause the first free time to change.
                while cur < len(pkts):
                    pkt = pkts[cur]
                    if pkt['nic'] >= min_free:
                        break
                    cur += 1
                    active.append(pkt)
                    if pkt['free_tx_skb'] < min_free:
                        min_index = len(active) - 1
                        min_free = pkt['free_tx_skb']

                # Print information about the active list and the packet
                # that was just freed.
                pkt = active[min_index]
                f.write('\n%9.3f: qid %d, slot %d, %d bytes, queued at %.3f\n' %
                        (pkt['free_tx_skb'], pkt['tx_qid'], min_index,
                        pkt['tso_length'], pkt['nic']))
                self.print_active(f, active, min_index)

                del active[min_index]
            f.close()

#------------------------------------------------
# Analyzer: nicqueues
#------------------------------------------------
class AnalyzeNicqueues:
    """
    Prints estimates of the amount of outbound packet data queued in the
    NIC of each node, assuming that the NIC transmits at full link speed.
    The --gbps option specifies the rate at which packets are transmitted.
    With --data option, generates detailed timelines of NIC queue lengths.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzePackets')

        # Node name -> list of <time, length, queue_length, type> tuples for
        # all transmitted packets. Length is the packet length including
        # Homa/TCP header but not IP or Ethernet overheads. Queue_length is
        # the # bytes in the NIC queue as of time (includes this packet).
        # Queue_length starts off zero and is updated later. Type indicates
        # the kind of packet: "homa_data", "homa_grant", or "tcp"
        self.nodes = defaultdict(list)

    def tt_send_grant(self, trace: dict[str, Any], t: float, core: int, id: int,
            offset: int, priority: int, increment: int) -> None:
        self.nodes[trace['node']].append([t, 34, 0, "homa_grant"])

    def  tt_tcp_xmit(self, trace: dict[str, Any], t: float, core: int, source: str,
            dest: str, data_bytes: int, seq_ack: int) -> None:
        self.nodes[trace['node']].append([t, data_bytes, 0, "tcp"])

    def output(self) -> None:
        global options, traces, packets, dispatcher

        for pkt in packets.values():
            if 'tso_length' in pkt and 'nic' in pkt:
                self.nodes[pkt['tx_node']].append([pkt['nic'],
                        pkt['tso_length'] + 60, 0, "homa_data"])
            for retrans in pkt['retransmits']:
                if not 'nic' in retrans:
                    continue
                if 'tso_length' in retrans:
                    length = retrans['tso_length']
                elif 'length' in pkt:
                    length = pkt['length']
                else:
                    continue
                self.nodes[pkt['tx_node']].append([retrans['nic'],
                        length + 60, 0, "homa_data"])

        print('\n-------------------')
        print('Analyzer: nicqueues')
        print('-------------------')

        # Compute queue lengths, find maximum for each node.
        print('Worst-case length of NIC tx queue for each node, assuming a link')
        print('speed of %.1f Gbps (change with --gbps):' % (options.gbps))
        print('Node:        Name of node')
        print('MaxLength:   Highest estimated output queue length for NIC (bytes)')
        print('Time:        Time when worst-case queue length occurred')
        print('Delay:       Delay (usec until fully transmitted) experienced by packet')
        print('             transmitted at Time')
        print('P50:         Median delay experienced by Homa data packets')
        print('P90:         90th percentile delay experienced by Homa data packets')
        print('P99:         99th percentile delay experienced by Homa data packets')
        print('')
        print('Node        MaxLength        Time   Delay     P50     P90     P99')

        for node in get_sorted_nodes():
            pkts = self.nodes[node]
            if not pkts:
                continue
            pkts.sort()
            max_queue = 0
            max_time = 0
            cur_queue = 0
            prev_time = traces[node]['first_time']
            for i in range(len(pkts)):
                time, length, ignore, ignore2 = pkts[i]

                # 20 bytes for IPv4 header, 42 bytes for Ethernet overhead (CRC,
                # preamble, interpacket gap)
                total_length = length + 62

                xmit_bytes = ((time - prev_time) * (1000.0*options.gbps/8))
                if xmit_bytes < cur_queue:
                    cur_queue -= xmit_bytes
                else:
                    cur_queue = 0
                if 0 and (node == 'node6'):
                    if cur_queue == 0:
                        print('%9.3f (+%4.1f): length %6d, queue empty' %
                                (time, time - prev_time, total_length))
                    else:
                        print('%9.3f (+%4.1f): length %6d, xmit %5d, queue %6d -> %6d' %
                                (time, time - prev_time, total_length,
                                xmit_bytes, cur_queue, cur_queue + total_length))
                cur_queue += total_length
                if cur_queue > max_queue:
                    max_queue = cur_queue
                    max_time = time
                prev_time = time
                pkts[i][2] = cur_queue
            data_pkts = sorted(filter(lambda t: t[3] == 'homa_data', pkts),
                    key=lambda t: t[2])
            print('%-10s  %9d  %10.3f %7.1f %7.1f %7.1f %7.1f' % (
                    node, max_queue, max_time,
                    (max_queue*8)/(options.gbps*1000),
                    data_pkts[50*len(data_pkts)//100][2]*8/(options.gbps*1000),
                    data_pkts[90*len(data_pkts)//100][2]*8/(options.gbps*1000),
                    data_pkts[99*len(data_pkts)//100][2]*8/(options.gbps*1000)))

        if options.data:
            # Print stats for each node at regular intervals
            file = open('%s/nicqueues.dat' % (options.data), 'w')
            line = 'Interval'
            for node in get_sorted_nodes():
                line += ' %10s' % (node)
            print(line, file=file)

            interval = options.interval
            interval_end = get_first_interval_end()
            end = get_last_time()

            # Node name -> current index in that node's packets
            cur = {}
            for node in get_sorted_nodes():
                cur[node] = 0

            while True:
                line = '%8.1f' % (interval_end)
                for node in get_sorted_nodes():
                    max = -1
                    i = cur[node]
                    xmits = self.nodes[node]
                    while i < len(xmits):
                        time, ignore, queue_length, type = xmits[i]
                        if time > interval_end:
                            break
                        if queue_length > max:
                            max = queue_length
                        i += 1
                    cur[node] = i
                    if max == -1:
                        line += ' ' * 11
                    else:
                        line += '   %8d' % (max)
                print(line.rstrip(), file=file)
                if interval_end > end:
                    break
                interval_end += interval
            file.close()

#------------------------------------------------
# Analyzer: nicsnapshot
#------------------------------------------------
class AnalyzeNicsnapshot:
    """
    Print information about the state of the NIC queues on a particular
    node at a particular point in time. Requires the --time and --node
    options. Also prints all of the packets in the possession of the NIC
    at the reference time are printed. The packets will be sorted using
    the --sort option, which is a list of any of 'Qid', 'Xmit', 'Nic',
    'Gro', 'SoftIRQ', or 'Free' (default: 'Qid Xmit').
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeTcppackets')
        require_options('nicsnapshot', 'time', 'node')

    def output(self) -> None:
        global options, packets, tcp_packets

        # Queue id -> packets in queue at reference time.
        id_pkts = defaultdict(list)

        # Intervals to use for id_queued_interval and other variables.
        intervals = [10, 20, 50, 100]

        # Queue id -> dict of interval -> count, where interval is a time
        # in usecs and count is the number of bytes that were handed
        # off to the NIC for that queue in the interval preceding the
        # reference time.
        id_queued_interval = defaultdict(lambda: defaultdict(lambda: 0))

        # Queue id -> dict of interval -> count, where interval is a time
        # in usecs and count is the number of bytes in packets for that
        # queue that were freed after transmission in the interval preceding
        # the reference time.
        id_freed_interval = defaultdict(lambda: defaultdict(lambda: 0))

        # Queue id -> last packet freed for that queue before the reference
        # time
        id_last_freed = {}

        # All packets active in the NIC at the reference time
        all_active = []

        # Scan all packets and fill in the variables above.
        for pkt in itertools.chain(packets.values(), tcp_packets.values()):
            if not pkt['tx_node'] or pkt['tx_node'] != options.node:
                continue
            if not 'tso_length' in pkt:
                continue
            length = pkt['tso_length'] + get_hdr_length(pkt)
            qid = pkt['tx_qid'] if 'tx_qid' in pkt else 'unknown'
            nic = pkt['nic'] if 'nic' in pkt else None
            free = pkt['free_tx_skb'] if 'free_tx_skb' in pkt else None
            if (nic != None and free != None and nic < options.time
                    and free > options.time):
                all_active.append(pkt)
                id_pkts[qid].append(pkt)
            for i in intervals:
                if (nic != None and nic < options.time and
                        nic >= (options.time - i)):
                    id_queued_interval[qid][i] += length
                if (free != None and free < options.time and
                        free >= (options.time - i)):
                    id_freed_interval[qid][i] += length
            if free != None and free < options.time:
                if (not qid in id_last_freed or
                        id_last_freed[qid]['free_tx_skb'] < free):
                    id_last_freed[qid] = pkt

        intervals = [10, 20, 50, 100]

        print('\n---------------------')
        print('Analyzer: nicsnapshot')
        print('---------------------')
        print('Information about the state of the NIC queues on %s at time %.3f:'
                % (options.node, options.time))
        print('Qid:       Identifier of transmit queue')
        print('Pkts:      Packets in Qid at the reference time')
        print('KB:        Kbytes of packet data in Qid at the reference time')
        print('Oldest:    Time when the oldest packet in Qid was handed '
                'off to the NIC')
        print('ODiff:     Time difference between Oldest and reference time '
                '(usecs)')
        print('RecFree:   Most recent time when a packet for Qid was returned '
                'to Linux and freed')
        print('RFDiff:    Time difference between RecFree and reference time '
                '(usecs)')
        print('QXX:       Kbytes of packet data handed off to NIC for Qid '
                'in the XX usecs')
        print('           precending the reference time')
        print('FXX:       Kbytes of packet data freed after transmission '
                'in the XX usecs')
        print('           precending the reference time')
        print()
        print('  Qid Pkts     KB     Oldest   ODiff   RecFree  RFDiff', end='')
        for i in intervals:
            print('%7s' % ('Q%d' % (i)), end='')
        for i in intervals:
            print('%7s' % ('F%d' % (i)), end='')
        print()

        # Interval (usecs) -> total bytes handed off to the NIC (for any
        # queue) within that interval of the reference time.
        total_interval_bytes = defaultdict(lambda: 0)
        nic_oldest = {'nic': 1e20}
        total_bytes = 0
        total_pkts = 0

        qids = sorted(id_pkts.keys())
        for qid in qids:
            pkts = id_pkts[qid]
            oldest_queued = None
            q_bytes = 0
            total_pkts += len(pkts)

            for pkt in pkts:
                nic = pkt['nic']
                if oldest_queued == None or nic < oldest_queued['nic']:
                    oldest_queued = pkt
                if nic < nic_oldest['nic']:
                    nic_oldest = pkt
                length = pkt['tso_length'] + get_hdr_length(pkt)
                q_bytes += length
                total_bytes += length

            if qid in id_last_freed:
                t = id_last_freed[qid]['free_tx_skb']
                freed = '%.3f' % (t)
                free_diff = '%.1f' % (options.time - t)
            else:
                freed = ''
                free_diff = ''
            if oldest_queued != None:
                old_queue_time = '%.3f' % (oldest_queued['nic'])
                odiff = '%.1f' % (options.time - oldest_queued['nic'])
            else:
                old_queue_time = ''
                odiff = ''
            line = '%5d %4d %6.1f  %9s %7s %9s %7s' % (qid, len(pkts),
                    q_bytes*1e-3, old_queue_time, odiff, freed, free_diff)
            for i in intervals:
                bytes = id_queued_interval[qid][i]
                if bytes != 0:
                    msg = '%.1f' % (bytes*1e-3)
                else:
                    msg = ''
                line += '%7s' % (msg)
            for i in intervals:
                bytes = id_freed_interval[qid][i]
                if bytes != 0:
                    msg = '%.1f' % (bytes*1e-3)
                else:
                    msg = ''
                line += '%7s' % (msg)
            print(line.rstrip())
        if id_last_freed:
            rec_free = max(pkt['free_tx_skb'] for pkt in id_last_freed.values())
            freed = '%.3f' % (rec_free)
            free_diff = '%.1f' % (options.time - rec_free)
        else:
            freed = ''
            free_diff = ''
        print('Total %4d %6.1f  %9.3f %7.1f %9s %7s' % (total_pkts, total_bytes*1e-3,
                nic_oldest['nic'], options.time - nic_oldest['nic'],
                freed, free_diff), end='')
        for i in intervals:
            print('%7.1f' % (
                    sum(q[i] for q in id_queued_interval.values())*1e-3),
                    end='')
        for i in intervals:
            print('%7.1f' % (
                    sum(q[i] for q in id_freed_interval.values())*1e-3),
                    end='')
        print()

        keys = options.sort
        if not keys:
            keys = 'Qid Xmit'
        print('\nDetails for all of the packets owned by the NIC at time %.1f:'
                % (options.time))
        sort_pkts(all_active, keys)
        print(print_pkts(all_active, header=True), end='')

#------------------------------------------------
# Analyzer: nictx
#------------------------------------------------
class AnalyzeNictx:
    """
    Analyze various factors related to NIC queueing and throughput for packet
    transmission; generate graphs displaying these factors. Requires the
    --plot option.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeTcppackets')
        require_options('nictx', 'plot')

    def output(self) -> None:
        global packets, grants, tcp_packets, options, traces

        # node -> list of packets transmitted by that node
        node_pkts = defaultdict(list)

        # Bucket all of the packets by transmitting node.
        type_counts = defaultdict(lambda: 0)
        for pkt in itertools.chain(packets.values(), tcp_packets.values(),
                grants.values()):
            if not pkt['tx_node']:
                continue
            if pkt['type'] == 'grant':
                length = 0
            elif not 'tso_length' in pkt:
                continue
            node = pkt['tx_node']
            if 'xmit' in pkt or 'nic' in pkt or 'free_tx_skb' in pkt:
                node_pkts[node].append(pkt)
                type_counts[pkt['type']] += 1

        # List of <queues, bytes, pkts, freed, queued, qdisc> tuples, one for
        # each interval across all nodes:
        # queues:   The number of tx queues in the NIC with packets at the
        #           start of the interval
        # bytes:    The number of packet bytes queued in the NIC at the start
        #           of the interval
        # pkts:     The total number of queued packets at the start of the
        #           interval
        # freed:    The number of packet bytes freed after transmission during
        #           the interval
        # queued:   The number of new packet bytes queued during the interval
        # qdisc:    The number of bytes in packets that are queued in the
        #           qdisc system (they have been passed to udp_xmit but have
        #           not been handed off to the NIC)
        intervals = []

        # node -> dict containing data series for plotting:
        # t:       list of time values for the other data series
        # qdisc:   for each t, kbytes queued in qdiscs or NIC at t
        # tcp:     for each t, TCP kbytes queued in qdiscs or NIC at t
        # nic:     for each t, kbytes queued in the NIC at t
        # maxq:    for each t, kbytes queued in the longest NIC queue at t
        node_data = defaultdict(lambda: {'t': [], 'qdisc': [], 'tcp': [],
                'nic': [], 'maxq': []})

        # Process the packets in each node separately in order to populate
        # intervals and node_data.
        for node in get_sorted_nodes():
            # List of <time, type, pkt>, where time is the time when an
            # event occurred, type indicates what happened ('xmit',
            # 'nic', or 'freed'), and pkt is the packet for which the
            # particular event occurred. The list is eventually sorted
            # in time order.
            events = []

            # Generate list of interesting events.
            first_time = traces[node]['first_time']
            last_time = traces[node]['last_time']
            for pkt in node_pkts[node]:
                events.append([pkt['xmit'] if 'xmit' in pkt else first_time,
                        'xmit', pkt])
                if 'nic' in pkt:
                    events.append([pkt['nic'], 'nic', pkt])
                elif 'free_tx_skb' in pkt:
                    events.append([first_time, 'nic', pkt])
                else:
                    events.append([last_time, 'nic', pkt])
                events.append([pkt['free_tx_skb'] if 'free_tx_skb' in pkt
                        else last_time, 'freed', pkt])
            events.sort(key=lambda t: t[0])

            # Process the events in time order to generate statistics.

            # qid -> count of packets currently owned by this queue.
            qid_packets = defaultdict(lambda: 0)

            # qid -> count of bytes currently owned by this queue.
            qid_bytes = defaultdict(lambda: 0)

            # Total bytes currently owned by NIC
            nic_bytes = 0

            # Total packets currently owned by NIC
            nic_pkts = 0

            # Total bytes that have been passed to udp_xmit but have not
            # yet been queued in the NIC (they are queued in the qdisc system).
            qdisc_bytes = 0

            # Same as qdisc_bytes except only includes TCP bytes.
            tcp_bytes = 0

            # The next tuple that will be added to intervals.
            next = [0, 0, 0, 0, 0, 0]

            # True means there was at least one point in the current interval
            # where the total # of bytes queued in the NIC dropped below
            # a threshold value.
            below_threshold = False

            t = traces[node]['first_time']
            interval_end = (math.ceil(first_time / options.interval) *
                    options.interval)

            data = node_data[node]

            for t, event, pkt in events:
                # Handle end of interval(s)
                while t >= interval_end:
                    if first_time <= (interval_end - options.interval):
                        gbps_in = next[4] * 8e-3 / options.interval
                        gbps_out = next[3] * 8e-3 / options.interval
                        if 0 and gbps_in > 100:
                            print('%9.1f %s has %.1f KB queued data, tput %.1f '
                                    'Gbps, input %.1f Gbps'
                                    % (interval_end, node, nic_bytes * 1e-3,
                                    gbps_out, gbps_in))
                        if not below_threshold:
                            intervals.append(next)
                        data['t'].append(interval_end)
                        data['qdisc'].append((qdisc_bytes + nic_bytes) * 1e-3)
                        data['tcp'].append((tcp_bytes + nic_bytes) * 1e-3)
                        data['nic'].append(nic_bytes * 1e-3)
                        data['maxq'].append(max(qid_bytes.values()) * 1e-3)
                    active_queues = sum(n > 0 for n in qid_packets.values())
                    next = [active_queues, nic_bytes, nic_pkts, 0, 0,
                            qdisc_bytes]
                    below_threshold = False
                    interval_end += options.interval

                # Process event
                qid = pkt['tx_qid'] if 'tx_qid' in pkt else None
                if pkt['type'] == 'grant':
                    length = get_hdr_length(pkt)
                else:
                    length = pkt['tso_length'] + get_hdr_length(pkt)
                if event == 'xmit':
                    qdisc_bytes += length
                    if pkt['type'] == 'tcp':
                        tcp_bytes += length
                elif event == 'nic':
                    if qid != None:
                        qid_packets[qid] += 1
                        qid_bytes[qid] += length
                    nic_pkts += 1
                    nic_bytes += length
                    qdisc_bytes -= length
                    if pkt['type'] == 'tcp':
                        tcp_bytes -= length
                    if 'nic' in pkt:
                        next[4] += length
                elif event == 'freed':
                    if qid != None:
                        qid_packets[qid] -= 1
                        qid_bytes[qid] -= length
                    nic_pkts -= 1
                    nic_bytes -= length
                    # if nic_bytes < 1000000:
                    #     below_threshold = True
                    next[3] += length
                else:
                    raise Exception('unknown event type %s' % event)

        # Plot throughput vs. number of active queues
        xmax = 30
        x = range(xmax)
        buckets = [[] for _ in x]
        for queues, bytes, pkts, freed, queued, qdisc in intervals:
            if queues < xmax:
                buckets[queues].append(freed * 8e-3 / options.interval)
        y = []
        yerr = []
        for bucket in buckets:
            if not bucket:
                y.append(0)
                yerr.append(0)
                continue
            y.append(sum(bucket) / len(bucket))
            b = sorted(bucket)
            if len(bucket) >= 2:
                yerr.append(stdev(bucket))
            else:
                yerr.append(0)

        fig = plt.figure(figsize=[6,4])
        ax = fig.add_subplot(111)
        ax.set_xlim(0, xmax)
        ax.set_xlabel('# Nic Queues Occupied')
        ax.set_ylim(0, 120)
        ax.set_ylabel('Tx Completion Rate(Gbps)')
        ax.errorbar(x, y, yerr=yerr, fmt='o', capsize=4)
        plt.tight_layout()
        plt.savefig('%s/nictx_vs_queues.pdf' % (options.plot))

        # Plot throughput vs. Kbytes owned by NIC
        xmax = 2500
        bucket_size = 100
        x = range(0, xmax, bucket_size)
        buckets = [[] for _ in x]
        for queues, bytes, pkts, freed, queued, qdisc in intervals:
            kb = bytes//1000
            if kb < xmax:
                buckets[kb//bucket_size].append(freed * 8e-3 / options.interval)
        y = []
        yerr = []
        for bucket in buckets:
            if not bucket:
                y.append(0)
                yerr.append(0)
                continue
            y.append(sum(bucket) / len(bucket))
            if len(bucket) >= 2:
                yerr.append(stdev(bucket))
            else:
                yerr.append(0)

        fig = plt.figure(figsize=[6,4])
        ax = fig.add_subplot(111)
        ax.set_xlim(0, xmax)
        ax.set_xlabel('KBytes in NIC Queues')
        ax.set_ylim(0, 120)
        ax.set_ylabel('Tx Completion Rate(Gbps)')
        ax.errorbar(x, y, yerr=yerr, fmt='o', capsize=4)
        plt.tight_layout()
        plt.savefig('%s/nictx_vs_kb.pdf' % (options.plot))

        # Plot throughput vs. packets owned by NIC
        xmax = 30
        x = range(xmax)
        buckets = [[] for _ in x]
        for queues, bytes, pkts, freed, queued, qdisc in intervals:
            if pkts < xmax:
                buckets[pkts].append(freed * 8e-3 / options.interval)
        y = []
        yerr = []
        for bucket in buckets:
            if not bucket:
                y.append(0)
                yerr.append(0)
                continue
            y.append(sum(bucket) / len(bucket))
            if len(bucket) >= 2:
                yerr.append(stdev(bucket))
            else:
                yerr.append(0)

        fig = plt.figure(figsize=[6,4])
        ax = fig.add_subplot(111)
        ax.set_xlim(0, xmax)
        ax.set_xlabel('# Packets Owned by NIC')
        ax.set_ylim(0, 120)
        ax.set_ylabel('Tx Completion Rate(Gbps)')
        ax.errorbar(x, y, yerr=yerr, fmt='o', capsize=4)
        plt.tight_layout()
        plt.savefig('%s/nictx_vs_pkts.pdf' % (options.plot))

        # Generate CDF of throughput for intervals.
        tput = [(i[3] * 8e-3 / options.interval) for i in intervals]
        tput.sort()
        y = [i / len(tput) for i in range(len(tput))]
        fig = plt.figure(figsize=[6,4])
        ax = fig.add_subplot(111)
        ax.set_xlim(0, 120)
        ax.set_xlabel('Tx Completion Rate (Gbps)')
        ax.set_ylim(0, 1.0)
        ax.set_ylabel('Fraction of %d μs Intervals' % options.interval)
        plt.grid(which="major", axis="y")
        plt.grid(which="major", axis="x")
        plt.plot(tput, y)
        plt.tight_layout()
        plt.savefig('%s/nictx_tput_cdf.pdf' % (options.plot))

        # Generate CDF of active queues for intervals.
        active = [i[0] for i in intervals]
        active.sort()
        y = [i / len(active) for i in range(len(active))]
        fig = plt.figure(figsize=[6,4])
        ax = fig.add_subplot(111)
        ax.set_xlim(0, 20)
        ax.xaxis.set_major_locator(matplotlib.ticker.MultipleLocator(2))
        ax.set_xlabel('Active NIC queues')
        ax.set_ylim(0, 1.0)
        ax.set_ylabel('Fraction of %d μs Intervals' % options.interval)
        plt.grid(which="major", axis="y")
        plt.grid(which="major", axis="x")
        plt.plot(active, y)
        plt.tight_layout()
        plt.savefig('%s/nictx_queues_cdf.pdf' % (options.plot))

        # Generate CDF of KBytes in queued packets.
        kb = [i[1] * 1e-3 for i in intervals]
        kb.sort()
        y = [i / len(kb) for i in range(len(kb))]
        fig = plt.figure(figsize=[6,4])
        ax = fig.add_subplot(111)
        ax.set_xlim(0, kb[95*len(kb)//100])
        ax.set_xlabel('KBytes in Queued Packets')
        ax.set_ylim(0, 1.0)
        ax.set_ylabel('Fraction of %d μs Intervals' % options.interval)
        plt.grid(which="major", axis="y")
        plt.grid(which="major", axis="x")
        plt.plot(kb, y)
        plt.tight_layout()
        plt.savefig('%s/nictx_kb_cdf.pdf' % (options.plot))

        # Generate CDF of KBytes in packets queued in a qdisc.
        kb = [i[5] * 1e-3 for i in intervals]
        kb.sort()
        y = [i / len(kb) for i in range(len(kb))]
        fig = plt.figure(figsize=[6,4])
        ax = fig.add_subplot(111)
        ax.set_xlim(0, 5000)
        ax.set_xlabel('Kbytes in Packets Queued in a Qdisc')
        ax.set_ylim(0, 1.0)
        ax.set_ylabel('Fraction of %d μs Intervals' % options.interval)
        plt.grid(which="major", axis="y")
        plt.grid(which="major", axis="x")
        plt.plot(kb, y)
        plt.tight_layout()
        plt.savefig('%s/nictx_qdisc_cdf.pdf' % (options.plot))

        # Generate CDF of queued packets for intervals.
        pkts = [i[2] for i in intervals]
        pkts.sort()
        y = [i / len(pkts) for i in range(len(pkts))]
        fig = plt.figure(figsize=[6,4])
        ax = fig.add_subplot(111)
        ax.set_xlim(0, 50)
        ax.set_xlabel('Packets Queued in NIC')
        ax.set_ylim(0, 1.0)
        ax.set_ylabel('Fraction of %d μs Intervals' % options.interval)
        plt.grid(which="major", axis="y")
        plt.grid(which="major", axis="x")
        plt.plot(pkts, y)
        plt.tight_layout()
        plt.savefig('%s/nictx_pkts_cdf.pdf' % (options.plot))

        # Generate CDF of input to the NIC for intervals.
        input = [(i[4] * 8e-3 / options.interval) for i in intervals]
        input.sort()
        y = [i / len(input) for i in range(len(input))]
        fig = plt.figure(figsize=[6,4])
        ax = fig.add_subplot(111)
        ax.set_xlim(0, 120)
        ax.set_xlabel('Rate of New Bytes Queued in NIC (Gbps)')
        ax.set_ylim(0, 1.0)
        ax.set_ylabel('Fraction of %d μs Intervals' % options.interval)
        plt.grid(which="major", axis="y")
        plt.grid(which="major", axis="x")
        plt.plot(input, y)
        plt.tight_layout()
        plt.savefig('%s/nictx_input_cdf.pdf' % (options.plot))

        # Generate time-series plot showing queuing in the qdisc and NIC
        # for each node.
        x_min = get_first_time()
        x_max = get_last_time()
        nodes = get_sorted_nodes()
        maxy = max(max(node_data[node]['qdisc']) for node in nodes)
        fig, axes = plt.subplots(nrows=len(nodes), ncols=1, sharex=False,
                figsize=[8, len(nodes)*2])
        show_tcp = len(tcp_packets) >= 0.01 * len(packets)
        for i in range(len(nodes)):
            node = nodes[i]
            ax = axes[i]
            ax.set_xlim(x_min, x_max)
            ax.set_xlabel('Time (μsecs, %s)' % (node))
            ax.set_ylim(0, maxy)
            ax.set_ylabel('Kbytes Queued')
            ax.grid(which="major", axis="y")
            ax.plot(node_data[node]['t'], node_data[node]['qdisc'],
                    color=color_blue, label='Nic + Qdisc')
            if show_tcp:
                ax.plot(node_data[node]['t'], node_data[node]['tcp'],
                        color=color_green, label='Nic + TCP Qdisc')
            ax.plot(node_data[node]['t'], node_data[node]['nic'],
                    color=color_red, label='Nic')
        legend_handles = [matplotlib.lines.Line2D([], [], color=color_blue,
                marker='o', linestyle='None', markersize=8,
                label='Nic + Qdisc')]
        if show_tcp:
            legend_handles.append(matplotlib.lines.Line2D([], [],
                    color=color_green, marker='o', linestyle='None',
                    markersize=8, label='Nic + TCP Qdisc'))
        legend_handles.append(matplotlib.lines.Line2D([], [],
                color=color_red, marker='o', linestyle='None',
                markersize=8, label='Nic'))
        fig.legend(handles=legend_handles)
        plt.tight_layout()
        plt.savefig("%s/nictx_qtrend.pdf" % (options.plot), bbox_inches='tight')

        # Generate time-series plot showing total queuing in the NIC alone
        x_min = get_first_time()
        x_max = get_last_time()
        nodes = get_sorted_nodes()
        maxy = max(max(node_data[node]['nic']) for node in nodes)
        fig, axes = plt.subplots(nrows=len(nodes), ncols=1, sharex=False,
                figsize=[8, len(nodes)*2])
        for i in range(len(nodes)):
            node = nodes[i]
            ax = axes[i]
            ax.set_xlim(x_min, x_max)
            ax.set_xlabel('Time (μsecs, %s)' % (node))
            ax.set_ylim(0, maxy)
            ax.set_ylabel('Kbytes Queued')
            ax.grid(which="major", axis="y")
            ax.plot(node_data[node]['t'], node_data[node]['nic'],
                    color=color_red, label='Nic')
        legend_handles = [
            matplotlib.lines.Line2D([], [], color=c, marker='o',
                    linestyle='None', markersize=8, label=label)
            for c, label in [[color_red, 'Nic']]
        ]
        fig.legend(handles=legend_handles)
        plt.tight_layout()
        plt.savefig("%s/nictx_qtrend2.pdf" % (options.plot), bbox_inches='tight')

        # Generate time-series plot showing length of the longest NIC queue
        # for each node
        x_min = get_first_time()
        x_max = get_last_time()
        nodes = get_sorted_nodes()
        maxy = max(max(node_data[node]['maxq']) for node in nodes)
        fig, axes = plt.subplots(nrows=len(nodes), ncols=1, sharex=False,
                figsize=[8, len(nodes)*2])
        for i in range(len(nodes)):
            node = nodes[i]
            ax = axes[i]
            ax.set_xlim(x_min, x_max)
            ax.set_xlabel('Time (μsecs, %s)' % (node))
            ax.set_ylim(0, maxy)
            ax.set_ylabel('Longest NIC Queue (KB)')
            ax.grid(which="major", axis="y")
            ax.plot(node_data[node]['t'], node_data[node]['maxq'],
                    color=color_blue)
        plt.tight_layout()
        plt.savefig("%s/nictx_maxqtrend.pdf" % (options.plot), bbox_inches='tight')

        print('\n---------------')
        print('Analyzer: nictx')
        print('---------------')
        print('Analyzed %d Homa data packets, %d Homa grants, %d '
                'TCP packets.' % (type_counts['data'], type_counts['grant'],
                type_counts['tcp']))
        print('Analyzed %d intervals of length %d usecs (use --interval '
                'option to' % (len(intervals), options.interval))
        print('change interval length).')
        print('See files %s/nictx_*.pdf for plots.' % (options.plot))

#------------------------------------------------
# Analyzer: ooo
#------------------------------------------------
class AnalyzeOoo:
    """
    Prints statistics about out-of-order packet arrivals within a message.
    Also prints details about out-of-order packets in the RPCs that
    experienced the highest out-of-order delays (--verbose will print info
    for all OOO RPCs).
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')

    def output(self) -> None:
        global rpcs, options

        total_rpcs = 0
        total_packets = 0
        ooo_packets = 0

        # Each element of this list contains a <delay, info> tuple describing
        # all of the out-of-order packets in a single RPC: delay is the
        # maximum delay experienced by any of the out-of-order packets, and
        # info contains one or more lines of text, each line describing one
        # ooo packet.
        ooo_rpcs = []

        # Each element of this list represents one RPC whose completion
        # was delayed by ooo packets (i.e. the last packet received didn't
        # contain the last bytes of the message). Each element is a tuple
        # <delay, id, count>:
        # delay:   time between the arrival of the packet containing the
        #          last bytes of the message and the arrival of the last
        #          packet
        # id:      RPC identifier
        # count:   the number of packets that arrived after the one containing
        #          the last bytes of the message
        delayed_msgs = []

        # Scan the incoming packets in each RPC.
        for id, rpc in rpcs.items():
            if not rpc['gro_data_pkts']:
                continue
            total_rpcs += 1
            pkts = rpc['gro_data_pkts']
            total_packets += len(pkts)
            highest_index = -1
            highest_offset = -1
            highest_offset_time = 0
            last_time = 0
            packets_after_highest = 0
            highest_prio = 0
            max_delay = -1
            info = ''
            for i in range(len(pkts)):
                time = pkts[i]['gro']
                offset = pkts[i]['offset']
                prio = pkts[i]['priority']
                last_time = time
                if offset > highest_offset:
                    highest_index = i;
                    highest_offset = offset
                    highest_offset_time = time
                    highest_prio = prio
                    packets_after_highest = 0
                    continue
                else:
                    packets_after_highest += 1

                # This packet is out of order. Find the first packet received
                # with higher offset than this one so we can compute how long
                # this packet was delayed.
                ooo_packets += 1
                gap = highest_index
                while gap > 0:
                    if pkts[gap-1]['offset'] < offset:
                        break
                    gap -= 1
                gap_time = pkts[gap]['gro']
                gap_offset = pkts[gap]['offset']
                gap_prio = pkts[gap]['priority']
                delay = time - gap_time
                if max_delay == -1:
                    rpc_id = '%12d' % (id)
                else:
                    rpc_id = ' ' * 12
                info += '%s %7d %10s %9.3f %7.1f %8d  %3d  %3d\n' % (rpc_id, offset,
                        rpc['node'], time, delay, highest_offset - offset,
                        prio, highest_prio)
                if delay > max_delay:
                    max_delay = delay
            if info:
                ooo_rpcs.append([max_delay, info])
            if packets_after_highest > 0:
                delayed_msgs.append([last_time - highest_offset_time, id,
                        packets_after_highest])

        print('\n-----------------')
        print('Analyzer: ooo')
        print('-----------------')
        print('Messages with out-of-order packets: %d/%d (%.1f%%)' %
                (len(ooo_rpcs), total_rpcs, 100.0*len(ooo_rpcs)/total_rpcs))
        print('Out-of-order packets: %d/%d (%.1f%%)' %
                (ooo_packets, total_packets, 100.0*ooo_packets/total_packets))
        if delayed_msgs:
            delayed_msgs.sort()
            print('')
            print('Messages whose completion was delayed by out-of-order-packets: '
                    '%d (%.1f%%)' % (len(delayed_msgs),
                    100.0*len(delayed_msgs)/len(rpcs)))
            print('P50 completion delay: %.1f us' % (
                    delayed_msgs[len(delayed_msgs)//2][0]))
            print('P90 completion delay: %.1f us' % (
                    delayed_msgs[(9*len(delayed_msgs))//10][0]))
            print('Worst delays:')
            print('Delay (us)         RPC   Receiver  Late Pkts')
            for i in range(len(delayed_msgs)-1, len(delayed_msgs)-6, -1):
                if i < 0:
                    break;
                delay, id, pkts = delayed_msgs[i]
                print('  %8.1f  %10d %10s      %5d' %
                        (delay, id, rpcs[id]['node'], pkts))

            delayed_msgs.sort(key=lambda t : t[2])
            packets_sum = sum(i[2] for i in delayed_msgs)
            print('Late packets per delayed message: P50 %.1f, P90 %.1f, Avg %.1f' %
                    (delayed_msgs[len(delayed_msgs)//2][2],
                    delayed_msgs[(9*len(delayed_msgs))//10][2],
                    packets_sum / len(delayed_msgs)))
        else:
            print('No RPCs had their completion delayed by out-of-order packtets')

        if not ooo_rpcs:
            return
        print('')
        print('Information about out-of-order packets, grouped by RPC and sorted')
        print('so that RPCs with largest OOO delays appear first (use --verbose')
        print('to display all RPCs with OOO packets):')
        print('RPC:     Identifier for the RPC')
        print('Offset:  Offset of the out-of-order packet within the RPC')
        print('Node:    Node on which the packet was received')
        print('Time:    Time when the packet was received by homa_gro_receive')
        print('Delay:   Time - receive time for earliest packet with higher offset')
        print('Gap:     Offset of highest packet received before this one, minus')
        print('         offset of this packet')
        print('Prio:    Priority of this packet')
        print('Prev:    Priority of the highest-offset packet received before ')
        print('         this one')
        print('')
        print('         RPC  Offset       Node      Time   Delay      Gap Prio Prev')
        print('--------------------------------------------------------------------')
        ooo_rpcs.sort(key=lambda t : t[0], reverse=True)
        count = 0
        for delay, info in ooo_rpcs:
            if (count >= 20) and not options.verbose:
                break
            print(info, end='')
            count += 1

#------------------------------------------------
# Analyzer: p99short
#------------------------------------------------
class AnalyzeP99short:
    """
    Selects the 1% of short RPCs (those with single-packet request and
    response messages) with highest RTT and breaks down the delay both
    for the overall RPCs and for their constituent packets.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')

    def output(self) -> None:
        global rpcs

        # <rtt, rpc> tuples for all short rpcs.
        short_rpcs = []

        for rpc in rpcs.values():
            # Select only client RPCs, and make sure there is complete
            # information for each RPC.
            if rpc['id'] & 0x1:
                continue
            if not 'sendmsg' in rpc or not 'recvmsg_done' in rpc:
                continue
            peer = get_rpc_node(rpc['id'] ^ 1)
            if not peer:
                continue
            if rpc['sendmsg'] < traces[peer]['first_time']:
                continue
            if rpc['recvmsg_done'] > traces[peer]['last_time']:
                continue
            if len(rpc['send_data_pkts']) != 1:
                continue
            if len(rpc['softirq_data_pkts']) != 1:
                continue
            short_rpcs.append([rpc['recvmsg_done'] - rpc['sendmsg'], rpc])

        print('\n------------------')
        print('Analyzer: p99short')
        print('------------------')

        if not short_rpcs:
            print('Couldn\'t find any single-packet RPCs')
            return
        short_rpcs.sort(key=lambda t: t[0])
        packets = []
        slow_rpcs = []
        for rtt, rpc in reversed(short_rpcs[99*len(short_rpcs)//100:]):
            slow_rpcs.append(rpc)
            packets.append(rpc['send_data_pkts'][0])
            packets.append(rpc['softirq_data_pkts'][0])
        print('The slowest 1% of short RPCs (those with a single packet for '
                'request and')
        print('response):')
        print(print_rpcs(slow_rpcs, header=True), end='')
        print('\nPackets from the slow RPCs:')
        print(print_pkts(packets, header=True), end='')

#------------------------------------------------
# Analyzer: packet
#------------------------------------------------
class AnalyzePacket:
    """
    Analyzes the delay between when a particular packet was sent and when
    it was received by GRO: prints information about other packets competing
    for the same GRO core. Must specify the packet of interest with the
    '--pkt ID:offset' option: this is the packet id on the sender.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')
        return

    def output(self) -> None:
        global rpcs, traces, options, ip_to_node, packets

        print('\n-----------------')
        print('Analyzer: packet')
        print('-----------------')
        if not options.pkt:
            print('Skipping packet analyzer: --pkt not specified',
                    file=sys.stderr)
            return

        if not options.pkt in packets:
            print('Can\'t find packet %s' % (options.pkt),
                    file=sys.stderr)
            return
        pkt = packets[options.pkt]
        for field in ['gro', 'priority', 'xmit']:
            if not field in pkt:
                print('Packet %s doesn\'t have a "%s" field' % (options.pkt,
                        field), file=sys.stderr)
                return
        xmit_time = pkt['xmit']
        xmit_id = pkt['id']
        recv_time = pkt['gro']
        rx_node = pkt['rx_node']
        gro_core = pkt['gro_core']
        tx_node = pkt['tx_node']

        print('Packet: RPC id %d, offset %d, delay %6.1f us' % (xmit_id,
                options.pkt_offset, recv_time - xmit_time))
        print('%.3f: Packet passed to udp_xmit on %s, core %d' % (xmit_time,
                tx_node, pkt['tx_core']))
        if 'nic' in pkt:
            print('%.3f: Packet handed off to NIC on %s' % (pkt['nic'],
                    tx_node))
        if 'free_tx_skb' in pkt:
            print('%.3f: sk_buff returned by NIC and freed' % (
                    pkt['free_tx_skb']))
        print('%.3f: Packet received by %s on core %d with priority %d'
                % (recv_time, pkt['rx_node'], pkt['gro_core'], pkt['priority']))

        # List of packets received by rx_node whose lifetimes overlap
        # the reference packet.
        pkts = []

        # Amount of data already in transit to target at the time reference
        # packet was transmitted.
        prior_bytes = 0
        prior_pkts = 0

        for p in packets.values():
            if not 'gro' in p:
                continue
            if p['gro'] < xmit_time:
                continue
            if p['rx_node'] != rx_node:
                continue
            if p is pkt:
                continue
            if 'xmit' in p:
                if p['xmit'] >= recv_time:
                    continue
                if p['xmit'] <= xmit_time:
                    prior_bytes += p['length']
                    prior_pkts += 1
            elif p['gro'] >= recv_time:
                    continue
            pkts.append(p)

        # Amount of data transmitted after the reference packet but received
        # on the reference packet's core before the reference packet.
        after_core_bytes = 0
        after_core_pkts = 0

        # Amount of data transmitted after the reference packet but received
        # on other cores before the reference packet.
        after_other_bytes = 0
        after_other_pkts = 0

        # Create output messages grouped into categories.
        pkts.sort(key=lambda p : p['gro'])
        before_before = ''
        before_after = ''
        after_before_core = ''
        after_before_other = ''
        after_after = ''
        unknown_before = ''
        for p in pkts:
            if not 'xmit' in p:
                sender = ""
                if p['id'] in rpcs:
                    sender = rpcs[p['id']]['node']
                unknown_before += ('\n      ???  %9.3f      ??? %11d  %7d '
                        '%-10s %4s %6d    %2d  %4d' % (p['gro'], p['id'],
                        p['offset'], sender, "", p['length'],
                        p['priority'], p['gro_core']))
                continue
            msg = '\n%9.3f  %9.3f %8.1f %11d  %7d %-10s %4s %6d    %2d  %4d' %  (
                    p['xmit'], p['gro'], p['gro'] - p['xmit'], p['id'],
                    p['offset'], p['tx_node'], p['tx_core'], p['length'],
                    p['priority'], p['gro_core'])
            if p['xmit'] < xmit_time:
                if p['gro'] < recv_time:
                    before_before += msg
                else:
                    before_after += msg
            else:
                if p['gro'] < recv_time:
                    if p['gro_core'] == gro_core:
                        after_before_core += msg
                        after_core_bytes += p['length']
                        after_core_pkts += 1
                    else:
                        after_before_other += msg
                        after_other_bytes += p['length']
                        after_other_pkts += 1
                else:
                    after_after += msg

        print('%.1f KB (%d packets) already in transit to %s when packet '
                'transmitted' % (prior_bytes * 1e-3, prior_pkts, tx_node))
        print('             (%.1f us at %.0f Gbps)' % (
                bytes_to_usec(prior_bytes), options.gbps))
        print('%.1f KB (%d packets) transmitted to core %d after packet was '
                'transmitted but' % (after_core_bytes * 1e-3, after_core_pkts,
                gro_core))
        print('             received before packet (%.1f us at %.0f Gbps)'
                % (bytes_to_usec(after_core_bytes),  options.gbps))
        print('%.1f KB (%d packets) transmitted to other cores after packet '
                'was' % (after_other_bytes * 1e-3,
                after_other_pkts))
        print('             transmitted but received before packet (%.1f us '
                'at %.0f Gbps)' % (bytes_to_usec(after_other_bytes),
                options.gbps))
        print('\nOther packets whose transmission to %s overlapped this '
                'packet:' % (rx_node))
        print('Xmit:     Time packet was transmitted')
        print('Recv:     Time packet was received on core %d' % (gro_core))
        print('Delay:    End-to-end latency for packet')
        print('Rpc:      Id of packet\'s RPC (on sender)')
        print('Offset:   Offset of packet within message')
        print('Sender:   Node that sent packet')
        print('TxCore:   Core on which packet was passed to udp_xmit')
        print('Length:   Number of message bytes in packet')
        print('Prio:     Priority at which packet was transmitted')
        print('Core:     Core on which homa_gro_receive handled packet')
        hdr = '     Xmit       Recv    Delay         Rpc   Offset Sender   ' \
                'TxCore Length  Prio  Core\n' \
                '------------------------------------------------------------' \
                '-------------------------'
        if before_before:
            print('\nSent before %s, received before:\n%s\n%s' %
                    (options.pkt, hdr, before_before))
        if before_after:
            print('\nSent before %s, received after:\n%s\n%s' %
                    (options.pkt, hdr, before_after))
        if after_before_core:
            print('\nSent after %s, received on core %d before:\n%s\n%s' %
                    (options.pkt, gro_core, hdr, after_before_core))
        if after_before_other:
            print('\nSent after %s, received on other cores before:\n%s\n%s' %
                    (options.pkt, hdr, after_before_other))
        if after_after:
            print('\nSent after %s, received after:\n%s\n%s' %
                    (options.pkt, hdr, after_after))
        if unknown_before:
            print('\nSend time unknown, received before:\n%s\n%s' % (hdr,
                    unknown_before))

#------------------------------------------------
# Analyzer: packets
#------------------------------------------------
class AnalyzePackets:
    """
    Collects information about each data packet and grant but doesn't
    generate any output. The data it collects is used by other analyzers.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        return

    def init_trace(self, trace: dict[str, Any]) -> None:
        # RPC id -> list of live data packets for that RPC (packets that
        # have been received by homa_gro_receive but not yet copied to user
        # space).
        self.live = defaultdict(list)

        # Core -> list of packets that have been copied out to user space by
        # that core (but not yet freed).
        self.copied = defaultdict(list)

    def tt_udp_xmit(self, trace: dict[str, Any], t: float, core: int, peer, id: int,
            offset: int, length: int) -> None:
        global packets, rpcs
        p = packets[pkt_id(id, offset)]
        p['tx_node'] = trace['node']
        if not p['retransmits']:
            p['xmit'] = t
            p['tx_core'] = core
            p['tso_length'] = length
            rpcs[id]['send_data_pkts'].append(p)
        else:
            p['retransmits'][-1]['xmit'] = t

    def tt_nic_data(self, trace: dict[str, Any], t: float, core: int, peer,
            id: int, offset: int, tx_queue: int) -> None:
        global packets
        p = packets[pkt_id(id, offset)]
        if not 'nic' in p:
            rpcs[id]['nic_data_pkts'].append(p)
        p['tx_node'] = trace['node']
        if not p['retransmits']:
            p['nic'] = t
            p['tx_queue'] = tx_queue
        else:
            p['retransmits'][-1]['nic'] = t

    def tt_free_tx_skb(self, trace: dict[str, Any], t: float, core: int, id: int,
            offset: int, qid: int, msg_length: int) -> None:
        global packets
        p = packets[pkt_id(id, offset)]
        p['tx_node'] = trace['node']
        if not p['retransmits']:
            p['free_tx_skb'] = t
            p['tx_qid'] = qid
            p['msg_length'] = msg_length
        else:
            p = p['retransmits'][-1]
            p['free_tx_skb'] = t

    def tt_gro_data(self, trace: dict[str, Any], t: float, core: int, peer, id: int,
            offset: int, prio: int) -> None:
        global packets, recv_offsets, rpcs
        p = packets[pkt_id(id^1, offset)]
        if not 'gro' in p:
            rpcs[id]['gro_data_pkts'].append(p)
        p['gro'] = t
        p['priority'] = prio
        p['gro_core'] = core
        p['rx_node'] = trace['node']
        recv_offsets[offset] = True
        self.live[id^1].append(p)

    def tt_softirq_data(self, trace: dict[str, Any], t: float, core: int, id: int,
            offset: int, msg_length: int) -> None:
        global packets, rpcs
        p = packets[pkt_id(id^1, offset)]
        if not 'softirq' in p:
            rpcs[id]['softirq_data_pkts'].append(p)
        p['softirq'] = t
        p['softirq_core'] = core
        p['msg_length'] = msg_length
        p['rx_node'] = trace['node']

    def tt_copy_out_done(self, trace: dict[str, Any], t: float, core: int, id: int,
            start: int, end: int) -> None:
        pkts = self.live[id^1]
        for i in range(len(pkts) -1, -1, -1):
            p = pkts[i]
            if (p['offset'] >= start) and (p['offset'] < end):
                p['copied'] = t
                self.copied[core].append(p)
                pkts.pop(i)

    def tt_free_skbs(self, trace: dict[str, Any], t: float, core: int,
            num_skbs: int) -> None:
        for p in self.copied[core]:
            p['free'] = t
        self.copied[core] = []

    def tt_send_data(self, trace: dict[str, Any], t: float, core: int, id: int,
            offset: int, length: int, qid: int) -> None:
        global packets
        p = packets[pkt_id(id, offset)]
        if not p['retransmits']:
            p['tso_length'] = length
        else:
            p['retransmits'][-1]['tso_length'] = length
        p['tx_qid'] = qid

    def tt_qdisc_defer(self, trace: dict[str, Any], t: float, core: int, id: int,
            offset: int) -> None:
        global packets
        p = packets[pkt_id(id, offset)]
        p['tx_node'] = trace['node']
        if p['retransmits']:
            p = p['retransmits'][-1]
        p['qdisc_defer'] = t

    def tt_qdisc_xmit(self, trace: dict[str, Any], t: float, core: int, id: int,
            offset: int) -> None:
        global packets
        p = packets[pkt_id(id, offset)]
        p['tx_node'] = trace['node']
        if p['retransmits']:
            p = p['retransmits'][-1]
        p['qdisc_xmit'] = t

    def tt_retransmit(self, trace: dict[str, Any], t: float, core: int, id: int,
            offset: int, length: int) -> None:
        global packets
        p = packets[pkt_id(id, offset)]
        p['retransmits'].append({'retrans': t})

    def tt_send_grant(self, trace: dict[str, Any], t: float, core: int, id: int,
            offset: int, priority: int, increment: int) -> None:
        global grants, rpcs
        g = grants[pkt_id(id, offset)]
        if not 'xmit' in g:
            rpcs[id]['send_grant_pkts'].append(g)
        g['xmit'] = t
        g['tx_node'] = trace['node']
        g['increment'] = increment
        g['priority'] = priority

    def tt_nic_grant(self, trace: dict[str, Any], t: float, core: int, peer, id:
            int, offset: int, tx_queue: int) -> None:
        global grants
        g = grants[pkt_id(id, offset)]
        g['nic'] = t
        g['tx_node'] = trace['node']
        g['tx_queue'] = tx_queue

    def tt_free_grant(self, trace: dict[str, Any], t: float, core: int, id: int,
            offset: int, qid: int) -> None:
        global grants
        g = grants[pkt_id(id, offset)]
        g['free_tx_skb'] = t
        g['tx_qid'] = qid
        g['tx_node'] = trace['node']

    def tt_gro_grant(self, trace: dict[str, Any], t: float, core: int, peer, id: int,
            offset: int, priority: int) -> None:
        global grants
        g = grants[pkt_id(id^1, offset)]
        if not 'gro' in g:
            rpcs[id]['gro_grant_pkts'].append(g)
        g['gro'] = t
        g['gro_core'] = core
        g['rx_node'] = trace['node']

    def tt_softirq_grant(self, trace: dict[str, Any], t: float, core: int, id: int,
            offset: int, priority: int, increment: int) -> None:
        global grants
        g = grants[pkt_id(id^1, offset)]
        if not 'softirq' in g:
            rpcs[id]['softirq_grant_pkts'].append(g)
        g['softirq'] = t
        g['softirq_core'] = core
        # Don't set the increment here: out-of-order packet arrivals could
        # make it negative.
        g['priority'] = priority
        g['rx_node'] = trace['node']

    def analyze(self) -> None:
        """
        Try to deduce missing packet fields, such as message length.
        """
        global packets, rpcs, grants
        sync_error_printed = False

        # (offset, msg_length) -> length of the TSO packet starting at
        # offset in messages of length msg_length (the TSO layout of a
        # message depends on its length). Used to fill in missing
        # tso_length fields.
        tso_lengths = {}

        # First pass: fill in tso_lengths and any field values needed for that.
        missing_rpc = {}
        for pkt in packets.values():
            id = pkt['id']
            if id in rpcs:
                tx_rpc = rpcs[id]
            else:
                tx_rpc = missing_rpc
            if not 'msg_length' in pkt:
                pkt['msg_length'] = None
                if 'out_length' in tx_rpc:
                    pkt['msg_length'] = tx_rpc['out_length']
                elif id^1 in rpcs:
                    rx_rpc = rpcs[id^1]
                    if rx_rpc['in_length'] != None:
                        pkt['msg_length'] = rx_rpc['in_length']
            if 'tso_length' in pkt and pkt['msg_length'] != None:
                tso_lengths[(pkt['offset'], pkt['msg_length'])] = (
                        pkt['tso_length'])

        # Second pass: deduce other field values for packets.
        new_pkts = []
        for pkt in packets.values():
            id = pkt['id']
            pkt['length'] = get_recv_length(pkt['offset'], pkt['msg_length'])
            if ('xmit' in pkt) and ('gro' in pkt) and (
                    (pkt['gro'] - pkt['xmit']) < -5.0):
                if not sync_error_printed:
                    print('Timetraces don\'t appear to be synchronized '
                            '(did you run ttsync.py?); packet arrived before '
                            'transmitted: %s' % (pkt),
                            file=sys.stderr)
                    sync_error_printed = True

            if not 'tso_length' in pkt:
                key = (pkt['offset'], pkt['msg_length'])
                if key in tso_lengths:
                    pkt['tso_length'] = tso_lengths[key]

            if not 'tx_node' in pkt:
                pkt['tx_node'] = get_rpc_node(id)

            if not pkt['rx_node']:
                if not isinstance(id, int):
                    raise Exception('Bad id %s for pkt: %s' % (id, pkt))
                pkt['rx_node'] = get_rpc_node(id^1)

            if 'qdisc_xmit' in pkt:
                pkt['xmit2'] = pkt['qdisc_xmit']
            elif ('xmit' in pkt) and (not 'qdisc_defer' in pkt):
                pkt['xmit2'] = pkt['xmit']

            # Make sure that all of the smaller packets deriving from each
            # TSO packet are represented and properly populated (if one of
            # these packets is lost it won't be represented yet).
            if 'tso_length' in pkt:
                tso_length = pkt['tso_length']
                if tso_length < pkt['length']:
                    pkt['length'] = tso_length
                offset = pkt['offset']
                id = pkt['id']
                end = tso_length + offset
                offset += get_recv_length(offset, end)
                while offset < end:
                    pid = pkt_id(id, offset)
                    length = get_recv_length(offset, end)
                    if length == 0:
                        print('get_recv_length returned 0 length for offset '
                                '%d for pkt %s' % (offset, pkt), file=sys.stderr)
                        break
                    if pid in packets:
                        pkt2 = packets[pid]
                    else:
                        pkt2 = {'offset': offset, 'length': length,
                                'retransmits': []}
                        new_pkts.append([pid, pkt2])
                    for key in ['xmit', 'qdisc_xmit', 'xmit2', 'nic', 'id',
                                'msg_length', 'priority', 'tx_node', 'tx_core',
                                'free_tx_skb', 'tx_qid', 'type', 'rx_node']:
                        if key in pkt:
                            pkt2[key] = pkt[key]
                    if pkt2['msg_length'] != None and pkt2['offset'] > pkt2['msg_length']:
                        print('Bogus lengths in new packet: %s' % (pkt2))
                    offset += length
                    if not 'segments' in pkt:
                        pkt['segments'] = [pkt2]
                    else:
                        pkt['segments'].append(pkt2)
        for pid, pkt in new_pkts:
            packets[pid] = pkt

        for pkt in grants.values():
            if not 'tx_node' in pkt:
                pkt['tx_node'] = get_rpc_node(pkt['id'])
            if not 'rx_node' in pkt:
                pkt['rx_node'] = get_rpc_node(pkt['id']^1)

#------------------------------------------------
# Analyzer: pairs
#------------------------------------------------
class AnalyzePairs:
    """
    For each pair of nodes, outputs statistics about packet delays and
    backlog as of the end of the traces.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzePackets')

    def output(self) -> None:
        global traces, options, packets
        print('\n-------------------')
        print('Analyzer: pairs')
        print('-------------------')

        # node -> dictionary mapping from node to the statistics about
        # the node pair.
        pairs = {}
        backlog_time = get_first_end()

        for src in get_sorted_nodes():
            dsts = {}
            for dst in get_sorted_nodes():
                if dst == src:
                    continue
                dsts[dst] = {'delays': [], 'backlog': 0, 'xmit': 0}
            pairs[src] = dsts

        for pkt in packets.values():
            if not 'nic' in pkt:
                continue
            if not pkt['tx_node']:
                continue
            if not pkt['rx_node']:
                continue
            src = pkt['tx_node']
            dst = pkt['rx_node']
            if pkt['nic'] >= traces[dst]['last_time']:
                continue
            if pkt['nic'] < traces[dst]['first_time']:
                continue
            info = pairs[pkt['tx_node']][pkt['rx_node']]
            info['xmit'] += 1
            if 'gro' in pkt:
                info['delays'].append(pkt['gro'] - pkt['nic'])
            if not ('gro' in pkt) or (pkt['gro'] > backlog_time):
                info['backlog'] += 1

        print('Statistics about data packets sent between each distinct pair')
        print('of nodes:')
        print('Source:   Node that transmitted packets')
        print('Dest:     Node to which packets were sent')
        print('Xmits:    Total number of packets sent from Source to Dest')
        print('Backlog:  Number of packets that had been sent but not recevied')
        print('          as of the end of the traces (time %.1f)' %
                (backlog_time))
        print('DelayP50: 10th percentile delay (usec NIC to GRO) for received pakcets')
        print('DelayP50: 50th percentile delay (usec NIC to GRO) for received pakcets')
        print('DelayP90: 90th percentile delay (usec NIC to GRO) for received pakcets')
        print('DelayP99: 99th percentile delay (usec NIC to GRO) for received pakcets')
        print()
        print('Source   Dest  Xmits  Backlog DelayP10 DelayP50 DelayP90 DelayP99')
        first = True
        for src in get_sorted_nodes():
            if not first:
                print('')
            for dst in get_sorted_nodes():
                if dst == src:
                    continue
                info = pairs[src][dst]
                delays = sorted(info['delays'])
                if delays:
                    print('%6s %6s %6d   %6d  %7.1f  %7.1f  %7.1f  %7.1f' % (
                            src, dst, info['xmit'], info['backlog'],
                            delays[10*len(delays)//100],
                            delays[len(delays)//2],
                            delays[90*len(delays)//100],
                            delays[99*len(delays)//100]))
                else:
                    print('%6s %6s %6d %6d %6d' % (src, dst, info['xmit'],
                            info['backlog'], len(delays)))
            first = False

#------------------------------------------------
# Analyzer: pass
#------------------------------------------------
class AnalyzePass:
    """
    Compute statistics on "passing", where a packet A passes a packet B
    if both are sent to the same destination and B was transmitted before
    A, but A arrived before B. This information will indicate whether or
    not priority queues are being used properly. If the --same-gro-core
    option is specified, than packets must be processed by the same GRO
    core at the destination in order to be considered for passing.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzePackets')

    def output(self) -> None:
        global packets

        print('\n--------------')
        print('Analyzer: pass')
        print('--------------')
        doc = 'Statistics on passing. A packet A has passed a packet B if A '
        doc += 'and B are sent to the same destination node and A was '
        doc += 'transmitted after B but arrived at GRO before B. '
        if options.same_gro_core:
            doc += 'Since the --same-gro-core option was specified, A and B '
            doc += 'must also have been handled by the same GRO core at the '
            doc += 'destination. '
        doc += 'The term "gain" refers to the largest difference in '
        doc += 'transmission times between a packet and any of the packets '
        doc += 'it passed.'
        print(textwrap.fill(doc, width=70))
        print('Node:     Destination node for packets')
        print('Packets:  Total data packets sent to Node')
        print('PassFrac: Fraction of packets that passed a lower-priority packet')
        print('GainP50:  50th percentile gain of packets that passed a '
                'lower-priority')
        print('          packet (usecs)')
        print('GainP90:  90th percentile gain of packets that passed a '
                'lower-priority')
        print('          packet (usecs)')
        print('GainMax:  Maximum gain of any packet that passed a '
                'lower-priority')
        print('          packet (usecs)')
        print('RFrac:    Fraction of packets that passed a higher-priority '
                'packet ("reverse")')
        print('RP50:     50th percentile gain of packets that passed a '
                'higher-priority')
        print('          packet (usecs)')
        print('RP90:     90th percentile gain of packets that passed a '
                'higher-priority')
        print('          packet (usecs)')
        print('RMax:     Maximum gain of any packet that passed a '
                'higher-priority packet')
        print('\nNode        Packets PassFrac GainP50 GainP90 GainMax   RFrac  RP50  RP90   RMax')

        # Node -> list of all data packets sent to that node. The list will
        # eventually be sorted by packet transmission time (nic).
        node_pkts = defaultdict(list)

        for pkt in packets.values():
            if not 'nic' in pkt  or not 'gro' in pkt or not pkt['rx_node']:
                continue
            if not 'priority' in pkt:
                continue
            node_pkts[pkt['rx_node']].append(pkt)
        for pkts in node_pkts.values():
            pkts.sort(key=lambda d: d['nic'])
        for node in get_sorted_nodes():
            pkts = node_pkts[node]

            # Active packets (those that have been sent but have not yet been
            # discovered to have been received), sorted in order of 'nic'.
            active = deque()

            # For each packet that passed a lower-priority packet, this list
            # contains one element (the "gain"), which is the largest
            # difference in transmission times between the passing
            # packet and any of the packets it passed.
            gains = []

            # Same as gains, except when a lower-priority packet passes
            # a higher-priority one.
            lgains = []

            # Scan packets sent to the current node in order of 'nic' time,
            # gathering data about inversions
            for pkt in pkts:
                nic = pkt['nic']
                gro = pkt['gro']
                priority = pkt['priority']
                gro_core = pkt['gro_core']

                # Drop "active" packets that have completed.
                while len(active) > 0 and active[0]['gro'] <= nic:
                    active.popleft()

                have_gain = False
                have_lgain = False
                for i, p2 in enumerate(active):
                    if gro >= p2['gro']:
                        continue
                    if options.same_gro_core and gro_core != p2['gro_core']:
                        continue
                    gain = nic - p2['nic']
                    if p2['priority'] < priority:
                        if not have_gain:
                            # if node == 'node2':
                            #     print('%9.3f -> %9.3f prio %d passed %9.3f-> '
                            #             '%9.3f prio %d, gain %.3f' %
                            #             (nic, gro, priority, p2['nic'], p2['gro'],
                            #             p2['priority'], gain))
                            gains.append(gain)
                            have_gain = True
                    elif p2['priority'] > priority and not have_lgain:
                            # if gain > 89.0:
                            #     print('%9.3f -> %9.3f prio %d passed %9.3f-> '
                            #             '%9.3f prio %d, gain %.3f' %
                            #             (nic, gro, priority, p2['nic'],
                            #             p2['gro'], p2['priority'], gain))
                            lgains.append(gain)
                            have_lgain = True
                active.append(pkt)

            # Print statistics
            gains.sort()
            num_passes = len(gains)
            lgains.sort()
            num_lpasses = len(lgains)
            num_pkts = len(pkts)
            print('%-10s %8d   %6.3f %7.1f %7.1f %7.1f' % (node, num_pkts,
                    num_passes/num_pkts, gains[50*num_passes//100],
                    gains[90*num_passes//100], gains[-1]), end='')
            print('  %6.3f%6.1f%6.1f %6.1f' % (
                    num_lpasses/num_pkts, lgains[50*num_lpasses//100],
                    lgains[90*num_lpasses//100], lgains[-1]))

#------------------------------------------------
# Analyzer: pid
#------------------------------------------------
class AnalyzePid:
    """
    Extract the application-level trace records for a particular pid and
    write them to standard output.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        require_options('node', 'pid')

        # pid -> accumulates a list of trace records for user-level activity
        # (not NAPI or SoftIRQ) for that pid.
        self.pid_lines = defaultdict(list)

        # core -> current pid on that core, or 0 if none or unknown.
        self.core_pid = defaultdict(lambda: 0)

    def record(self, core: int, line: str) -> None:
        """
        Called by most of the tt_* methods below: records the current
        line if it pertains to the desired pid.
        core:      Core the record describes
        line:      Trace record from the given core
        """

        global options
        pid = self.core_pid[core]
        if pid == options.pid:
            self.pid_lines[pid].append(line)

    def tt_task_switch(self, trace: dict[str, Any], t: float, core: int,
            pid: int) -> None:
        self.core_pid[core] = pid

    def tt_sendmsg_request(self, trace: dict[str, Any], t: float, core: int,
            peer: str, id: int, length: int) -> None:
        self.record(core, trace['line'])

    def tt_sendmsg_response(self, trace: dict[str, Any], t: float, core: int,
            id: int, length: int, port: int) -> None:
        self.record(core, trace['line'])

    def tt_sendmsg_done(self, trace: dict[str, Any], t: float, core: int,
            id: int) -> None:
        self.record(core, trace['line'])

    def tt_recvmsg_start(self, trace: dict[str, Any], t: float, core: int,
            port: int, pid: int):
        self.core_pid[core] = pid
        self.record(core, trace['line'])

    def tt_recvmsg_done(self, trace: dict[str, Any], t: float, core: int, id: int,
            status: int) -> None:
        self.record(core, trace['line'])

    def tt_copy_in_start(self, trace: dict[str, Any], t: float, core: int) -> None:
        self.record(core, trace['line'])

    def tt_copy_in_done(self, trace: dict[str, Any], t: float, core: int, id: int,
            num_bytes: int) -> None:
        self.record(core, trace['line'])

    def tt_copy_out_start(self, trace: dict[str, Any], t: float, core: int,
            id: int) -> None:
        self.record(core, trace['line'])

    def tt_copy_out_done(self, trace: dict[str, Any], t: float, core: int, id: int,
            start: int, end: int) -> None:
        self.record(core, trace['line'])

    def tt_free_skbs(self, trace: dict[str, Any], t: float, core: int,
            num_skbs: int) -> None:
        self.record(core, trace['line'])

    def tt_wait_found_rpc(self, trace: dict[str, Any], t: float, core: int, id: int,
            pid: int, port: int, type: str, blocked: int) -> None:
        self.record(core, trace['line'])

    def output(self) -> None:
        global options

        prev_time = None
        if not self.pid_lines[options.pid]:
            raise Exception('no trace records found for pid %d' % (options.pid))
        for line in self.pid_lines[options.pid]:
            match = re.match(r' *([-0-9.]+) us (\(\+ *[-0-9.]+ us\)) (.*)',
                    line)
            t = float(match.group(1))
            if prev_time == None:
                prev_time = t
            print('%9.3f us (+%8.3f us) %s\n' % (t, t - prev_time, match.group(3)),
                    end='')
            prev_time = t

#------------------------------------------------
# Analyzer: qbytes
#------------------------------------------------
class AnalyzeQbytes:
    """
    Computes the amount of packet data of various kinds (Homa data, TCP
    data, etc.) queued in the network at each point in time. Requires the
    --plot option.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        require_options('qbytes', 'plot')
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeTcppackets')
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzeMinlatency')
        dispatcher.interest('AnalyzeIntervals')

    def analyze(self) -> None:
        """
        Computes interval fields related to queued data.
        """
        global packets, rpcs, minlatency, intervals, grant_pkt_length
        global tcp_packets

        for pkt_type, pkts in [['data', packets.values()],
                ['grant', grants.values()],
                ['tcp', tcp_packets.values()]]:
            for pkt in pkts:
                if not 'nic' in pkt or not 'gro' in pkt:
                    if pkt_type == 'tcp':
                        trace = None
                        if 'gro' in pkt:
                            t = pkt['gro']
                            if pkt['saddr'] in ip_to_node:
                                trace = traces[ip_to_node[pkt['saddr']]]
                        else:
                            t = pkt['nic']
                            if pkt['daddr'] in ip_to_node:
                                trace = traces[ip_to_node[pkt['daddr']]]
                        if (trace != None and trace['first_time'] < (t-1000) and
                                trace['last_time'] > (t+1000)):
                            print('%9.3f: incomplete TCP packet for %s:%d to %s:%d (peer %s, '
                                    'start %.3f, end %.3f): %s' %
                                    (t, pkt['saddr'], pkt['sport'],
                                    pkt['daddr'], pkt['dport'], trace['node'],
                                    trace['first_time'], trace['last_time'],
                                    pkt))
                    continue
                gro = pkt['gro']
                nic = pkt['nic']
                tx_node = pkt['tx_node']
                rx_node = pkt['rx_node']

                # The packet is assumed to be queued if its latency
                # exceeds min_latency for the nodes; it is assumed to be
                # queued for the last part of this time (that's not quite
                # accurate since the queuing is probably in the switch and
                # there is probably additional delay after the packet has
                # been received but before GRO gets it).
                q_start = nic + min_latency[tx_node][rx_node]
                if q_start < gro:
                    if pkt_type == 'grant':
                        add_to_intervals(rx_node, q_start, gro, 'q_homa_grant',
                                grant_pkt_length)
                    elif pkt_type == 'data':
                        rpc = rpcs[pkt['id']^1]
                        length = pkt['length'] + data_hdr_length
                        if ('unsched' in rpc and
                                pkt['offset'] < rpc['unsched']):
                            add_to_intervals(rx_node, q_start, gro,
                                    'q_homa_unsched', length)
                        else:
                            add_to_intervals(rx_node, q_start, gro,
                                    'q_homa_sched', length)
                    else:
                        add_to_intervals(rx_node, q_start, gro, 'q_tcp',
                                pkt['length'] + tcp_hdr_length)

    def init_axis(self, ax: matplotlib.axes.Axes, x_min: float, x_max: float,
            y_max: float, size: int = 10):
        """
        Initialize an axis for plotting queued bytes.
        """
        ax.set_xlim(x_min, x_max)
        ax.set_ylim(0, y_max)
        ax.tick_params(right=True, which='both', direction='in', length=5)
        ax.set_xlabel('Time (μsec)', size=size)
        ax.set_ylabel('Queued Data (KB)', size=size)

    def output(self) -> None:
        global grants, options, packets, rpcs
        nodes = get_sorted_nodes()

        print('\n----------------')
        print('Analyzer: qbytes')
        print('----------------')
        print('See qbytes.pdf in %s' % (options.plot))

        # Node -> dictionary with ready-to-plot data series for the node:
        # grant, unsched, sched, and tcp. The data are cumulative: sched
        # includes sched, unsched, and grant. Values correspond to time_data
        node_data = defaultdict(lambda: {'grant': [], 'unsched': [],
                'sched': [], 'tcp': []})

        # End-of-interval time values correspond to data points in node_data.
        time_data = []

        # node-> dictionary with maximum observed queuing across various
        # categories
        node_max = defaultdict(lambda:{'grant': 0, 'unsched': 0, 'sched': 0,
                'tcp': 0, 'total': 0})

        # Largest 'total' value in dictionary above'.
        overall_node_max = 0

        # Ready-to-plot data series that hold totals across all nodes,
        # corresponding to time_data.
        total_grant_data = []
        total_unsched_data = []
        total_sched_data = []
        total_tcp_data = []

        # Maximum values of sums across all nodes
        max_grant = 0
        max_unsched = 0
        max_sched = 0
        max_tcp = 0
        max_total = 0

        # Generate data to plot. Each iteration of this outer loop processes
        # the interval data for all nodes at a given time.
        t = options.interval * math.floor(get_last_start()/options.interval)
        end_time = get_first_end()
        while t < end_time:
            total_grant = 0
            total_unsched = 0
            total_sched = 0
            total_tcp = 0
            for node in nodes:
                data = node_data[node]
                interval = get_interval(node, t)
                max = node_max[node]

                val = interval['q_homa_grant']
                sum = val
                data['grant'].append(sum/1000)
                if val > max['grant']:
                    max['grant'] = val
                total_grant += val

                val = interval['q_homa_unsched']
                sum += val
                data['unsched'].append(sum/1000)
                if val > max['unsched']:
                    max['unsched'] = val
                total_unsched += val

                val = interval['q_homa_sched']
                sum += val
                data['sched'].append(sum/1000)
                if val > max['sched']:
                    max['sched'] = val
                total_sched += val

                val = interval['q_tcp']
                sum += val
                data['tcp'].append(sum/1000)
                if val > max['tcp']:
                    max['tcp'] = val
                total_tcp += val

                if sum > max['total']:
                    max['total'] = sum
                    if sum > overall_node_max:
                        overall_node_max = sum

            total_grant_data.append(total_grant/1000)
            if total_grant > max_grant:
                max_grant = total_grant

            sum = total_grant + total_unsched
            total_unsched_data.append(sum/1000)
            if total_unsched > max_unsched:
                max_unsched= total_unsched

            sum += total_sched
            total_sched_data.append(sum/1000)
            if total_sched > max_sched:
                max_sched= total_sched

            sum += total_tcp
            total_tcp_data.append(sum/1000)
            if total_tcp > max_tcp:
                max_tcp= total_tcp

            if sum > max_total:
                max_total = sum
            time_data.append(t)
            t += options.interval

        # Print summary statistics
        print('\nLargest observed queued incoming data (KB):')
        print('Node:    Name of node')
        print('Total:   Maximum total queued bytes for the node')
        print('Grants:  Maximum queued bytes from grant packets')
        print('Unsched: Maximum queued bytes in unscheduled data packets')
        print('Sched:   Maximum queued bytes in scheduled data packets')
        print('Tcp:     Maximum queued bytes in TCP packets\n')
        print('The Total line shows the maximum instantaneous sum across all '
                'nodes.')
        print('Node          Total   Grants  Unsched    Sched      Tcp')
        for node in nodes:
            max = node_max[node]
            print('%-10s %8d %8d %8d %8d %8d' % (node, max['total']/1000,
                    max['grant']/1000, max['unsched']/1000, max['sched']/1000,
                    max['tcp']/1000))
        print('Total      %8d %8d %8d %8d %8d' % (max_total/1000, max_grant/1000,
                max_unsched/1000, max_sched/1000, max_tcp/1000))

        # Generate a stacked graph. The top plot contains cluster-wide totals;
        # subsequent plots show data for each individual node.
        fig, axes = plt.subplots(nrows=len(nodes) + 1, ncols=1, sharex=False,
                figsize=[8, (1 + len(nodes))*2])
        ax = axes[0]
        ax.set_title("Total Across All Nodes", size=10)
        x_min = get_last_start()
        x_max = get_first_end()
        self.init_axis(ax, x_min, x_max, max_total/1000)
        ax.step(time_data, total_grant_data, where='pre',
                label='Homa grants', color=color_red)
        ax.step(time_data, total_unsched_data, where='pre',
                label='Homa unscheduled data', color=color_blue)
        ax.step(time_data, total_sched_data, where='pre',
                label='Homa scheduled data', color=color_brown)
        if max_tcp > 0:
            ax.step(time_data, total_tcp_data, where='pre',
                    label='TCP', color=color_green)
        for i in range(len(nodes)):
            node = nodes[i]
            data = node_data[node]
            ax = axes[i+1]
            self.init_axis(ax, x_min, x_max, overall_node_max/1000)
            ax.set_title(node, size=10)
            ax.step(time_data, data['grant'], where='pre', color=color_red)
            ax.step(time_data, data['unsched'], where='pre', color=color_blue)
            ax.step(time_data, data['sched'], where='pre', color=color_brown)
            if max['tcp'] > 0:
                ax.step(time_data, data['tcp'], where='pre', color=color_green)
        fig.legend(loc='lower center', ncol=4, bbox_to_anchor=(0.5, -0.02),
                frameon=False, prop={'size': 9})
        # plt.legend(loc="upper left", prop={'size': 9})
        plt.tight_layout()
        plt.savefig("%s/qbytes.pdf" % (options.plot), bbox_inches='tight')

#------------------------------------------------
# Analyzer: qdelay
#------------------------------------------------
class AnalyzeQdelay:
    """
    Generates scatter plots that show the queuing delay for each packet
    sent from (or received by) a given node. Queuing delay is the
    actual latency for a packet (from when packet is queued for the NIC
    until it is processed by GRO) minus the smallest latency observed for
    the same source-destination pair. Queuing delay can be caused by either
    queuing in the network or delays in invoking the GRO handler on the
    destination. Requires the --plot option.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        require_options('qdelay', 'plot')
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzeMinlatency')
        dispatcher.interest('AnalyzeIntervals')

    def init_qdelay_axis(self, ax: matplotlib.axes.Axes, title: str,
            x_min: float, x_max: float, max_qdelay: float,
            size: int = 10) -> None:
        """
        Initializes a pyplot axis that will be used for a scatter plot of
        queuing delay for each packet over time.

        ax:                Axis to initialize
        title:             Title for the plot; may be empty
        x_min:             Lowest value for x-axis (usecs)
        x_max:             Highest value for x-axis (usecs)
        max_qdelay:        Largest value that will be displayed as y (queuing
                           delay in usecs).
        size:              Size to use for fonts
        """
        global options

        if title != "":
            ax.set_title(title, size=size)
        ax.set_xlim(x_min, x_max)
        ax.set_ylim(2, max_qdelay)
        ax.set_yscale("log")
        ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda x, _: '%d' % (x)))
        ax.tick_params(right=True, which='both', direction='in', length=5)
        ax.set_xlabel('Time of Packet Tx (μsec)', size=size)
        ax.set_ylabel('Queuing Delay (μsec)', size=size)

        return ax

    def output(self) -> None:
        global grants, options, packets, rpcs
        nodes = get_sorted_nodes()

        # Node -> <times, qdelays, colors> for all of the data packets
        # received by the node. Time is a list of packet GRO times, qdelays
        # is a list of corresponding queuing delays, and colors is a list
        # of colors to use for each point.
        rx_delays = defaultdict(lambda: [[], [], []])

        # Same as rx_delays except that packets are those transmitted by
        # the node and times are NIC times.
        tx_delays = defaultdict(lambda: [[], [], []])

        print('\n-----------------')
        print('Analyzer: qdelay')
        print('-----------------')

        print('See graphs qdelay_tx.pdf and qdelay_rx.pdf in %s'
                % (options.plot))

        # Collect data for the scatter plots.
        overall_max_delay = 0
        for pkt_type, pkts in [['data', packets.values()],
                ['grant', grants.values()]]:
            for pkt in pkts:
                if not 'nic' in pkt or not 'gro' in pkt:
                    continue
                gro = pkt['gro']
                nic = pkt['nic']
                tx_node = pkt['tx_node']
                rx_node = pkt['rx_node']
                qdelay = (gro - nic) - min_latency[tx_node][rx_node]
                if pkt_type == 'grant':
                    color = color_brown
                else:
                    rpc = rpcs[pkt['id']]
                    if rpc['out_length'] < 1000:
                        color = color_red
                    else:
                        color = color_blue
                tx_delays[tx_node][0].append(nic)
                tx_delays[tx_node][1].append(qdelay)
                tx_delays[tx_node][2].append(color)
                rx_delays[rx_node][0].append(nic)
                rx_delays[rx_node][1].append(qdelay)
                rx_delays[rx_node][2].append(color)
                if qdelay > overall_max_delay:
                    overall_max_delay = qdelay

        # Generate scatter plots
        legend_handles = [
            matplotlib.lines.Line2D([], [], color=c, marker='o',
                    linestyle='None', markersize=8, label=label)
            for c, label in [[color_red, 'Data (messages < 1000B)'],
                    [color_blue, 'Data (other messages)'],
                    [color_brown, 'Grants']]
        ]
        x_min = get_last_start()
        x_max = get_first_end()
        fig, axes = plt.subplots(nrows=len(nodes), ncols=1, sharex=False,
                figsize=[8, len(nodes)*2])
        for i in range(len(nodes)):
            node = nodes[i]
            ax = axes[i]
            self.init_qdelay_axis(ax,
                    'Incoming Packets on %s' % node,
                    x_min, x_max, overall_max_delay)
            ax.scatter(rx_delays[node][0], rx_delays[node][1],
                    marker='o', s=1, c=rx_delays[node][2])
        fig.legend(handles=legend_handles, loc='lower center', ncol=3,
                bbox_to_anchor=(0.5, -0.03), frameon=False)
        plt.tight_layout()
        plt.savefig("%s/qdelay_rx.pdf" % (options.plot), bbox_inches='tight')

        fig, axes = plt.subplots(nrows=len(nodes), ncols=1, sharex=False,
                figsize=[8, len(nodes)*2])
        for i in range(len(nodes)):
            node = nodes[i]
            ax = axes[i]
            self.init_qdelay_axis(ax,
                    'Outgoing Packets from %s' % node,
                    x_min, x_max, overall_max_delay)
            ax.scatter(tx_delays[node][0], tx_delays[node][1],
                    marker='o', s=1, c=tx_delays[node][2])
        fig.legend(handles=legend_handles, loc='lower center', ncol=3,
                bbox_to_anchor=(0.5, -0.03), frameon=False)
        plt.tight_layout()
        plt.savefig("%s/qdelay_tx.pdf" % (options.plot), bbox_inches='tight')

#------------------------------------------------
# Analyzer: rpcs
#------------------------------------------------
class AnalyzeRpcs:
    """
    Print information about Homa RPCs. The options --msglen, --rpc-start,
    and --rtt may be used to filter the RPCs to print. By default the RPCs
    are printed in order of start time, but that may be changed with the
    --sort option. The --sort option is a list of the column names Start,
    End, and Rtt; the RPCs will be sorted by each keyword in order before
    printing. If --verbose is specified then the packets from the selected
    RPCs are also printed.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzePackets')

    def append(self, trace: dict[str, Any], id: int, t: float,
            name: str, value: Any) -> None:
        """
        Add a value to an element of an RPC's dictionary, creating the RPC
        and the list if they don't exist already

        trace:      Overall information about the trace file being parsed.
        id:         Identifier for a specific RPC; stats for this RPC are
                    initialized if they don't already exist
        t:          Time of the current event
        name:       Name of a value in the RPC's record; will be created
                    if it doesn't exist
        value:      Value to append to the list indicated by id and name
        """

        global rpcs
        rpc = rpcs[id]
        if not name in rpc:
            rpc[name] = []
        rpc[name].append(value)

    def tx_end(self, rpc: dict[str, Any]) -> float:
        """
        Returns the end of the tx_live interval for RPC; this may be the
        last_time in the trace if transmission was incomplete at the end
        of the trace, or None if there doesn't appear to be any tx activity
        for RPC during the traces.
        """
        global rpcs, traces

        if not 'sent' in rpc and (not rpc['send_data_pkts']):
            return None

        ceiling = None
        if 'end' in rpc:
            ceiling = rpc['end']
        if not (rpc['id'] & 1):
            rx_id = rpc['id']^1
            if rx_id in rpcs:
                rx_rpc = rpcs[rx_id]
            else:
                rx_rpc = {}
            if 'recvmsg_done' in rx_rpc:
                ceiling = rx_rpc['recvmsg_done']
            elif 'sendmsg' in rx_rpc:
                ceiling = rx_rpc['sendmsg']
            elif 'send_data_pkts' in rx_rpc and rx_rpc['send_data_pkts']:
                ceiling = rx_rpc['send_data_pkts'][0]['xmit']
            elif rpc['gro_data_pkts']:
                ceiling = rpc['gro_data_pkts'][0]['gro']
            elif 'recvmsg_done' in rpc:
                ceiling = rpc['recvmsg_done']
            elif 'sent' in rx_rpc:
                ceiling = traces[rx_rpc['node']]['first_time']
        if rpc['send_data_pkts']:
            if ceiling != None:
                return rpc['send_data_pkts'][-1]['xmit']
            if rpc['send_data_pkts'][-1]['tso_length'] < 1500:
                return rpc['send_data_pkts'][-1]['xmit']
            if 'out_length' in rpc:
                length = rpc['out_length']
                for pkt in rpc['send_data_pkts']:
                    if (pkt['offset'] + pkt['tso_length']) >= length:
                        return rpc['send_data_pkts'][-1]['xmit']
        if ceiling == None:
            return traces[rpc['node']]['last_time']
        return ceiling

    def set_live(self, rpc: dict[str, Any], peer: str) -> None:
        """
        Sets the rx_live and tx_live fields in the given RPC. Peer is
        the matching RPC on the peer node, or None if none.
        """

        global rpcs

        # tx_live
        node = rpc['node']
        end = self.tx_end(rpc)
        start = None
        if 'sendmsg' in rpc:
            start = rpc['sendmsg']
        elif ('sent' in rpc) or rpc['send_data_pkts']:
            start = traces[node]['first_time']
        if start != None:
            if end != None:
                rpc['tx_live'] = [start, end]
            else:
                rpc['tx_live'] = [start, traces[node]['last_time'],]
        elif end != None:
            rpc['tx_live'] = [traces[node]['first_time'], end]

        # rx_live
        start = None
        if peer and ('sendmsg' in peer):
                start = peer['sendmsg']
        else:
            if peer and ('sent' in peer):
                # Check for special case where both nodes think they are
                # sending (first response packet hasn't been sent yet).
                if (not 'sent' in rpc) or not (rpc['id'] & 1):
                    start = traces[peer['node']]['first_time']
            if rpc['gro_data_pkts']:
                pkt = rpc['gro_data_pkts'][0]
                if 'xmit' in pkt:
                    t = pkt['xmit']
                else:
                    t = pkt['gro']
                if (start == None) or (t < start):
                    start = t
            if (start == None) and ('remaining' in rpc):
                start = traces[node]['first_time']
        if 'recvmsg_done' in rpc:
            end = rpc['recvmsg_done']
        elif 'remaining' in rpc:
            end = traces[node]['last_time']
        elif (start != None) and (start >= traces[node]['first_time']):
            end = traces[node]['last_time']
        else:
            end = None
        if (start != None) and (end != None):
            rpc['rx_live'] = [start, end]

    def tt_gro_data(self, trace: dict[str, Any], t: float, core: int, peer,
            id: int, offset: int, prio: int) -> None:
        global rpcs, recv_offsets
        self.append(trace, id, t, 'gro_data', [t, offset, prio])
        rpcs[id]['peer'] = peer
        rpcs[id]['gro_core'] = core
        recv_offsets[offset] = True

    def tt_rpc_handoff(self, trace: dict[str, Any], t: float, core: int,
            id: int, port: int) -> None:
        rpc = rpcs[id]
        rpc['handoff'] = t
        rpc['port'] = port
        rpc.pop('queued', None)

    def tt_udp_xmit(self, trace: dict[str, Any], t: float, core: int, peer: str,
            id: int, offset: int, wire_bytes: int) -> None:
        global rpcs
        rpcs[id]['udp_xmits'][offset] = t

    def tt_rpc_queued(self, trace: dict[str, Any], t: float, core: int,
            id: int, port: int) -> None:
        rpc = rpcs[id]
        rpc['queued'] = t
        rpc['port'] = port
        rpc.pop('handoff', None)

    def tt_resend_rx(self, trace: dict[str, Any], t: float, core: int,
            id: int, offset: int, length: int) -> None:
        global rpcs
        rpcs[id]['resend_rx'].append([t, offset, length])

    def tt_resend_tx(self, trace: dict[str, Any], t: float, core: int,
            id: int, peer, offset: int, length: int) -> None:
        global rpcs
        rpcs[id]['resend_tx'].append([t, offset])

    def tt_retransmit(self, trace: dict[str, Any], t: float, core: int,
            id: int, offset: int, length: int) -> None:
        global rpcs
        rpcs[id]['retransmits'][offset] = [t, length]

    def tt_softirq_data(self, trace: dict[str, Any], t: float, core: int,
            id: int, offset: int, length: int) -> None:
        global rpcs
        rpcs[id]['in_length'] = length

    def tt_softirq_grant(self, trace: dict[str, Any], t: float, core: int,
            id: int, offset: int, priority: int, increment: int) -> None:
        self.append(trace, id, t, 'softirq_grant', [t, offset])

    def tt_send_data(self, trace: dict[str, Any], t: float, core: int, id: int,
            offset: int, length: int, qid: int) -> None:
        # Combine the length and other info from this record with the time
        # from the udp_xmit call. No udp_xmit call? Skip this record too.
        global rpcs
        udp_xmits = rpcs[id]['udp_xmits']
        if not offset in udp_xmits:
            return
        del udp_xmits[offset]

    def tt_send_grant(self, trace: dict[str, Any], t: float, core: int,
            id: int, offset: int, priority: int, increment: int) -> None:
        self.append(trace, id, t, 'send_grant', [t, offset, priority, increment])

    def tt_sendmsg_request(self, trace: dict[str, Any], t: float, core: int,
            peer: str, id: int, length: int):
        global rpcs
        rpcs[id]['out_length'] = length
        rpcs[id]['peer'] = peer
        rpcs[id]['sendmsg'] = t

    def tt_sendmsg_response(self, trace: dict[str, Any], t: float, core: int,
            id: int, length: int, port: int) -> None:
        global rpcs
        rpc = rpcs[id]
        rpc['sendmsg'] = t
        rpc['out_length'] = length
        rpc['port'] = port

    def tt_recvmsg_done(self, trace: dict[str, Any], t: float, core: int,
            id: int, status: int) -> None:
        global rpcs
        rpcs[id]['recvmsg_done'] = t

    def tt_wait_found_rpc(self, trace: dict[str, Any], t: float, core: int,
            id: int, pid: int, port: int, type: str, blocked: int) -> None:
        rpcs[id]['port'] = port
        rpcs[id]['found'] = t

    def tt_copy_out_start(self, trace: dict[str, Any], t: float,
            core: int, id: int) -> None:
        global rpcs
        if not 'copy_out_start' in rpcs[id]:
            rpcs[id]['copy_out_start'] = t

    def tt_copy_out_done(self, trace: dict[str, Any], t: float, core: int,
            id: int, start: int, end: int) -> None:
        global rpcs
        rpcs[id]['copy_out_done'] = t

    def tt_copy_in_done(self, trace: dict[str, Any], t: float, core: int,
            id: int, num_bytes: int) -> None:
        global rpcs
        rpcs[id]['copy_in_done'] = t

    def tt_unsched(self, trace: dict[str, Any], t: float, core: int, id: int,
            num_bytes: int) -> None:
        global rpcs, max_unsched
        rpcs[id]['unsched'] = num_bytes
        if num_bytes > max_unsched:
            max_unsched = num_bytes

    def tt_rpc_end(self, trace: dict[str, Any], t: float, core: int, id: int,
            port: int) -> None:
        global rpcs
        rpc = rpcs[id]
        rpc['end'] = t
        rpc['port'] = port

    def tt_rpc_incoming(self, trace: dict[str, Any], t: float, core: int,
            id: int, peer: str, received: int, length: int) -> None:
        global rpcs
        rpc = rpcs[id]
        rpc['peer'] = peer
        rpc['in_length'] = length
        rpc['remaining'] = length - received

    def tt_rpc_incoming2(self, trace: dict[str, Any], t: float, core: int,
            id: int, incoming: int, granted: int) -> None:
        global rpcs
        rpc = rpcs[id]
        rpc['granted'] = granted
        rpc['stats_time'] = t

    def tt_rpc_incoming3(self, trace: dict[str, Any], t: float, core: int,
            id: int, length: int, remaining: int, active_ix: int) -> None:
        global rpcs
        rpcs[id]['active_ix'] = active_ix

    def tt_rpc_outgoing(self, trace: dict[str, Any], t: float, core: int,
            id: int, peer, sent: int, length: int) -> None:
        global rpcs
        rpc = rpcs[id]
        rpc['peer'] = peer
        rpc['out_length'] = length
        rpc['sent'] = sent

    def analyze(self) -> None:
        """
        Fill in various additional information related to RPCs
        """
        global rpcs, traces, ip_to_node

        for id, rpc in rpcs.items():
            peer_id = id ^ 1
            if peer_id in rpcs:
                peer_rpc = rpcs[peer_id]
            else:
                peer_rpc = None

            # Fill in peer_nodes
            if 'peer' in rpc:
                peer = rpc['peer']
                if (not peer in ip_to_node) and peer_rpc:
                    ip_to_node[peer] = peer_rpc['node']

            # Deduce out_length if not already present.
            if not 'out_length' in rpc:
                if peer_rpc and (peer_rpc['in_length'] != None):
                    rpc['out_length'] = peer_rpc['in_length']
                else:
                    length = -1
                    for pkt in rpc['send_data_pkts']:
                        l2 = pkt['offset'] + pkt['tso_length']
                        if l2 > length:
                            length = l2
                    if 'softirq_grant_pkts' in rpc:
                        for grant in rpc['softirq_grant_pkts']:
                            offset = grant['offset']
                            if offset > length:
                                length = offset
                    if length >= 0:
                        rpc['out_length'] = length

            # Set rx_live and tx_live
            self.set_live(rpc, peer_rpc)

        # Deduce in_length if not already present.
        for id, rpc in rpcs.items():
            if rpc['in_length'] == None:
                sender_id = id^1
                if sender_id in rpcs:
                    sender = rpcs[sender_id]
                    if 'out_length' in sender:
                        rpc['in_length'] = sender['out_length']

    def output(self) -> None:
        global rpcs, options

        print('\n------------------')
        print('Analyzer: rpcs')
        print('------------------')

        rpcs_to_print = filter_rpcs(rpcs.values(), msglen=options.msglen,
                rpc_start=options.rpc_start, rtt=options.rtt)
        if (options.msglen != None or options.rpc_start != None or
                options.rtt != None):
            print('%d Homa RPCs were selected using the following filters:' %
                    (len(rpcs_to_print)))
            if options.msglen:
                print('    --msglen     %s' % (options.msglen))
            if options.rpc_start:
                print('    --rpc-start  %s' % (options.rpc_start))
            if options.rtt:
                print('    --rtt        %s' % (options.rtt))
        else:
            print('There are %d Homa RPCs in the traces' % (len(rpcs_to_print)))

        sort_keys = options.sort
        if sort_keys == None:
            sort_keys = 'Start'
        for key in sort_keys.split():
            if key == 'Start':
                rpcs_to_print = sorted(rpcs_to_print, key = lambda rpc:
                        rpc['sendmsg'] if 'sendmsg' in rpc else 1e20)
            elif key == 'End':
                rpcs_to_print = sorted(rpcs_to_print, key = lambda rpc:
                        rpc['recvmsg_done'] if 'recvmsg_done' in rpc else 1e20)
            elif key == 'Rtt':
                rpcs_to_print = sorted(rpcs_to_print, reverse = True, key = lambda rpc:
                        rpc['recvmsg_done'] - rpc['sendmsg']
                        if 'recvmsg_done' in rpc and 'sendmsg' in rpc else 0)
            else:
                raise Exception('Unknown sort key \'%s\' for tcp_rpcs '
                        'analyzer' % (key))

        # Collect and print overall statistics about the RPCs.
        xmit = []
        net = []
        free = []
        softirq = []
        recv = []
        srvc = []
        rtt = []
        for rpc in rpcs_to_print:
            sid = rpc['id'] ^ 1
            if sid in rpcs:
                srpc = rpcs[sid]
            else:
                srpc = {}
            if rpc['send_data_pkts']:
                first_req_pkt = rpc['send_data_pkts'][0]
                last_req_pkt = rpc['send_data_pkts'][-1]
            else:
                first_req_pkt = []
                last_req_pkt = []
            if rpc['gro_data_pkts']:
                first_resp_pkt = rpc['gro_data_pkts'][0]
                last_resp_pkt = rpc['gro_data_pkts'][-1]
            else:
                first_resp_pkt = []
                last_resp_pkt = []
            if 'nic' in first_req_pkt and 'sendmsg' in rpc:
                xmit.append(first_req_pkt['nic'] - rpc['sendmsg'])
            if 'nic' in first_resp_pkt and 'sendmsg' in srpc:
                xmit.append(first_resp_pkt['nic'] - srpc['sendmsg'])
            for pkt in itertools.chain(rpc['send_data_pkts'],
                    rpc['gro_data_pkts']):
                if 'gro' in pkt and 'nic' in pkt:
                    net.append(pkt['gro'] - pkt['nic'])
                if 'free_tx_skb' in pkt and 'nic' in pkt:
                    free.append(pkt['free_tx_skb'] - pkt['nic'])
                if 'softirq' in pkt and 'gro' in pkt:
                    softirq.append(pkt['softirq'] - pkt['gro'])
            if 'softirq' in last_req_pkt and 'req_recvd' in rpc:
                recv.append(rpc['req_recvd'] - last_req_pkt['softirq'])
            if 'softirq' in last_resp_pkt and 'recvmsg_done' in rpc:
                recv.append(rpc['recvmsg_done'] - last_resp_pkt['softirq'])
            if 'recvmsg_done' in srpc and 'sendmsg' in srpc:
                srvc.append(srpc['sendmsg'] - srpc['recvmsg_done'])
            if 'sendmsg' in rpc and 'recvmsg_done' in rpc:
                rtt.append(rpc['recvmsg_done'] - rpc['sendmsg'])
        for l in [xmit, net, free, recv, softirq, srvc, rtt]:
            l.sort()

        print('\nOverall statistics about the selected RPCs. Most of these '
                'statistics')
        print('combine data from request messages and response messages.')
        print('Xmit:     Time from sendmsg until driver queued first '
                'packet for NIC')
        print('Net:      Time from NIC handoff to GRO receipt for packets')
        print('Free:     Time from when NIC received packet until packet '
                'was returned')
        print('          to Linux and freed')
        print('SoftIrq:  Time from when packet was received by GRO until it '
                'was received')
        print('          by SoftIRQ')
        print('Recv:     Time from SoftIRQ for last packet in a message '
                'until recvmsg completes')
        print('Srvc:     Time from recvmsg return on server until '
                'sendmsg for response')
        print('Rtt:      Total time from request sendmsg until recvmsg '
                'completes for response\n')

        print('               Min      P10      P50      P90      P99      Max      Avg')
        pctls = [0, 100, 500, 900, 990, 1000]
        print('Xmit      %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(xmit, p, '%.1f') for p in pctls] + [avg(xmit)]))
        print('Net       %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(net, p, '%.1f') for p in pctls] + [avg(net)]))
        print('Free      %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(free, p, '%.1f') for p in pctls] + [avg(free)]))
        print('SoftIrq   %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(softirq, p, '%.1f') for p in pctls] + [avg(softirq)]))
        print('Recv      %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(recv, p, '%.1f') for p in pctls] + [avg(recv)]))
        print('Srvc      %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(srvc, p, '%.1f') for p in pctls] + [avg(srvc)]))
        print('Rtt       %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(rtt, p, '%.1f') for p in pctls] + [avg(rtt)]))

        # Print a summary line for each RPC.
        print('\nSummary information for each selected RPC:')
        print(print_rpcs(rpcs_to_print, header = True), end='')

        if options.verbose:
            first = True
            print('\nPackets from the selected RPCs (in the same RPC order as '
                    'above):')
            for rpc in rpcs_to_print:
                if not first:
                    print()
                print(print_pkts(rpc['send_data_pkts'], header=first), end='')
                print(print_pkts(rpc['gro_data_pkts'], header=False), end='')
                first = False

#------------------------------------------------
# Analyzer: rtt
#------------------------------------------------
class AnalyzeRtt:
    """
    Prints statistics about round-trip times for short RPCs and identifies
    RPCs with the longest RTTs. The --max-rtt option can be used to restrict
    the time range for the "long" RPCs to print out.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        return

    def output(self) -> None:
        global rpcs, ip_to_node, options

        # List with one entry for each short RPC, containing a tuple
        # <rtt, id, start, end, client, server> where rtt is the round-trip
        # t, id is the client's RPC id, start and end are the beginning
        # and ending times, and client and server are the names of the two
        # nodes involved.
        rtts = []

        for id, rpc in rpcs.items():
            if id & 1:
                continue
            if (not 'sendmsg' in rpc) or (not 'recvmsg_done' in rpc):
                continue
            if (not 'out_length' in rpc) or (rpc['out_length'] > 1500):
                continue
            if (rpc['in_length'] == None) or (rpc['in_length'] > 1500):
                continue
            rtts.append([rpc['recvmsg_done'] - rpc['sendmsg'], id,
                    rpc['sendmsg'], rpc['recvmsg_done'], rpc['node'],
                    ip_to_node[rpc['peer']]])

        rtts.sort(key=lambda t : t[0])

        print('\n-------------')
        print('Analyzer: rtt')
        print('-------------')
        if not rtts:
            print('Traces contained no short RPCs (<= 1500 bytes)')
            return
        print('Round-trip times for %d short RPCs (<= 1500 bytes):'
                % (len(rtts)))
        print('Min:  %6.1f' % rtts[0][0])
        print('P10:  %6.1f' % rtts[10*len(rtts)//100][0])
        print('P50:  %6.1f' % rtts[50*len(rtts)//100][0])
        print('P90:  %6.1f' % rtts[90*len(rtts)//100][0])
        print('P99:  %6.1f' % rtts[99*len(rtts)//100][0])
        print('Max:  %6.1f' % rtts[len(rtts) - 1][0])

        def get_phase(rpc1, phase1, name1, rpc2, phase2, name2):
            """
            Returns the elapsed time from <phase1, name1> in rpc1 to
            <phase2, name2> in rpc2, or None if the required data is missing.
            phase1:   Name of element to lookup in rpc1; if that element is
                      not a list, then it is used directly.
            name1:    If the named element is a list, then use this element
                      in the first dictionary of the list.
            phase2:   Similar to phase1, except for rpc2.
            name2:    Similar to name1, except for rpc2.
            """
            if phase1 not in rpc1:
                return None
            start = rpc1[phase1]
            if type(start) == list:
                if not start:
                    return None
                start = start[0][name1]
            if phase2 not in rpc2:
                return None
            end = rpc2[phase2]
            if type(end) == list:
                if not end:
                    return None
                end = end[0][name2]
            return end - start

        def get_phases(crpc: dict[str, Any], srpc: dict[str, Any]):
            """
            Returns a dictionary containing the delays for each phase in
            the RPC recorded on the client side in crpc and the server side
            in srpc. Each phase measures from the end of the previous phase;
            if data wasn't available for a phase then the value will be None.
            prep:       From sendmsg until call to udp_xmit on client
            net:        To GRO on the server
            gro:        To SoftIRQ on the server
            softirq:    To homa_rpc_handoff
            handoff:    Handoff to waiting thread
            queue:      Wait on queue for receiving thread (alternative to
                        handoff: one of these will be None)
            sendmsg:    To sendmsg call on server
            prep2:      To call to udp_xmit on server
            net2:       To GRO on the client
            gro2:       To SoftIRQ on the client
            softirq2:   To homa_rpc_handoff on client
            handoff2:   Handoff to waiting thread
            queue2:     Wait on queue for receiving thread (only one of
                        this and handoff2 will be set)
            done:       To return from sendmsg on client
            """
            global rpcs

            result = {}

            result['prep'] = get_phase(crpc, 'sendmsg', None, crpc,
                    'send_data_pkts', 'xmit')
            result['net'] =  get_phase(crpc, 'send_data_pkts', 'xmit', srpc,
                    'gro_data_pkts', 'gro')
            result['gro'] = get_phase(srpc, 'gro_data_pkts', 'gro', srpc,
                    'softirq_data_pkts', 'softirq')
            if 'queued' in srpc:
                result['softirq'] = get_phase(srpc, 'softirq_data_pkts',
                        'softirq', srpc, 'queued', None)
                if result['softirq'] < 0:
                    result['softirq'] = 0
                result['queue'] = get_phase(srpc, 'queued', None, srpc,
                        'found', None)
                result['handoff'] = None
            else:
                result['softirq'] = get_phase(srpc, 'softirq_data_pkts',
                        'softirq', srpc, 'handoff', None)
                if (result['softirq'] != None) and (result['softirq'] < 0):
                    result['softirq'] = 0
                result['handoff'] = get_phase(srpc, 'handoff', None, srpc,
                        'found', None)
                result['queue'] = None
            result['sendmsg'] = get_phase(srpc, 'found', None, srpc,
                    'sendmsg', None)
            result['prep2'] = get_phase(srpc, 'sendmsg', None, srpc,
                    'send_data_pkts', 'xmit')
            result['net2'] =  get_phase(srpc, 'send_data_pkts', 'xmit', crpc,
                    'gro_data_pkts', 'gro')
            result['gro2'] = get_phase(crpc, 'gro_data_pkts', 'gro', crpc,
                    'softirq_data_pkts', 'softirq')
            if 'queued' in crpc:
                result['softirq2'] = get_phase(crpc, 'softirq_data_pkts',
                        'softirq', crpc, 'queued', None)
                if result['softirq2'] < 0:
                    result['softirq2'] = 0
                result['queue2'] = get_phase(crpc, 'queued', None, crpc,
                        'found', None)
                result['handoff2'] = None
            else:
                result['softirq2'] = get_phase(crpc, 'softirq_data_pkts',
                        'softirq', crpc, 'handoff', None)
                if result['softirq2'] < 0:
                    result['softirq2'] = 0
                result['handoff2'] = get_phase(crpc, 'handoff', None, crpc,
                        'found', None)
                result['queue2'] = None
            result['done'] = get_phase(crpc, 'found', None, crpc,
                    'recvmsg_done', None)
            return result

        print('\nShort RPCs with the longest RTTs:')
        print('RTT:       Round-trip time (usecs)')
        print('Client Id: RPC id as seen by client')
        print('Server:    Node that served the RPC')
        print('Start:     Time of sendmsg invocation on client')
        print('Prep:      Time until request passed to udp_xmit')
        print('Net:       Time for request to reach server GRO')
        print('GRO:       Time to finish GRO and wakeup homa_softirq on server')
        print('SIRQ:      Time until server homa_softirq invokes homa_rpc_handoff')
        print('Handoff:   Time to pass RPC to waiting thread (if thread waiting)')
        print('Queue:     Time RPC is enqueued until receiving thread arrives')
        print('App:       Time until application wakes up and invokes sendmsg '
                'for response')
        print('Prep2:     Time until response passed to udp_xmit')
        print('Net2:      Time for response to reach client GRO')
        print('GRO2:      Time to finish GRO and wakeup homa_softirq on client')
        print('SIRQ2:     Time until client homa_softirq invokes homa_rpc_handoff')
        print('Hand2:     Time to pass RPC to waiting thread (if thread waiting)')
        print('Queue2:    Time RPC is enqueued until receiving thread arrives')
        print('Done:      Time until recvmsg returns on client')
        print('')
        print('   RTT    Client Id     Server     Start Prep    Net   GRO SIRQ '
                'Handoff  Queue  App Prep2   Net2   GRO2 SIRQ2  Hand2 Queue2 Done')
        print('----------------------------------------------------------------'
                '----------------------------------------------------------------')
        slow_phases = []
        slow_rtt_sum = 0
        to_print = 20
        max_rtt = 1e20
        if options.max_rtt != None:
            max_rtt = options.max_rtt
        for i in range(len(rtts)-1, -1, -1):
            rtt, id, start, end, client, server = rtts[i]
            if rtt > max_rtt:
                continue
            crpc = rpcs[id]
            server_id = id ^ 1
            if not server_id in rpcs:
                continue
            srpc = rpcs[server_id]
            phases = get_phases(crpc, srpc)
            slow_phases.append(phases)
            slow_rtt_sum += rtt

            def fmt_phase(phase, size=6):
                if (phase == None):
                    return ' '*size
                else:
                    return ('%' + str(size) + '.1f') % (phase)

            print('%6.1f %12d %10s %9.3f %s' % (rtt, id, server, start,
                    fmt_phase(phases['prep'], 4)), end='')
            print(' %s %s %s  %s' % (fmt_phase(phases['net']),
                    fmt_phase(phases['gro'], 5),
                    fmt_phase(phases['softirq'], 4),
                    fmt_phase(phases['handoff'])), end='')
            print(' %s %s %s %s' % (
                    fmt_phase(phases['queue']), fmt_phase(phases['sendmsg'], 4),
                    fmt_phase(phases['prep2'], 5), fmt_phase(phases['net2'])),
                    end='')
            print('  %s %s %s %s %s' % (fmt_phase(phases['gro2'], 5),
                    fmt_phase(phases['softirq2'], 5), fmt_phase(phases['handoff2']),
                    fmt_phase(phases['queue2'], 6), fmt_phase(phases['done'], 4)))
            to_print -= 1
            if to_print == 0:
                break

        # Print out phase averages for fast RPCs.
        fast_phases = []
        fast_rtt_sum = 0
        for i in range(len(rtts)):
            rtt, id, start, end, client, server = rtts[i]
            crpc = rpcs[id]
            server_id = id ^ 1
            if not server_id in rpcs:
                continue
            srpc = rpcs[server_id]
            fast_phases.append(get_phases(crpc, srpc))
            fast_rtt_sum += rtt
            if len(fast_phases) >= 10:
                break
        print('\nAverage times for the fastest short RPCs:')
        print('   RTT                                   Prep    Net   GRO SIRQ '
                'Handoff  Queue  App Prep2   Net2   GRO2 SIRQ2  Hand2 Queue2 Done')
        print('----------------------------------------------------------------'
                '----------------------------------------------------------------')
        print('%6.1f %33s %4.1f %6.1f %5.1f' % (
                fast_rtt_sum/len(fast_phases), '',
                dict_avg(fast_phases, 'prep'), dict_avg(fast_phases, 'net'),
                dict_avg(fast_phases, 'gro')), end='')
        print(' %4.1f %7.1f %6.1f %4.1f %5.1f' % (
                dict_avg(fast_phases, 'softirq'), dict_avg(fast_phases, 'handoff'),
                dict_avg(fast_phases, 'queue'), dict_avg(fast_phases, 'sendmsg'),
                dict_avg(fast_phases, 'prep2')), end='')
        print(' %6.1f %6.1f %5.1f %6.1f %6.1f %4.1f' % (
                dict_avg(fast_phases, 'net2'), dict_avg(fast_phases, 'gro2'),
                dict_avg(fast_phases, 'softirq2'), dict_avg(fast_phases, 'handoff2'),
                dict_avg(fast_phases, 'queue2'), dict_avg(fast_phases, 'done')))

        # Print out how much slower each phase is for slow RPCs than
        # for fast ones.
        print('\nAverage extra time spent by slow RPCs relative to fast ones:')
        print('   RTT                                   Prep    Net   GRO SIRQ '
                'Handoff  Queue  App Prep2   Net2   GRO2 SIRQ2  Hand2 Queue2 Done')
        print('----------------------------------------------------------------'
                '----------------------------------------------------------------')
        print('%6.1f %33s %4.1f %6.1f %5.1f' % (
                slow_rtt_sum/len(slow_phases) - fast_rtt_sum/len(fast_phases),
                '',
                dict_avg(slow_phases, 'prep') - dict_avg(fast_phases, 'prep'),
                dict_avg(slow_phases, 'net') - dict_avg(fast_phases, 'net'),
                dict_avg(slow_phases, 'gro') - dict_avg(fast_phases, 'gro')),
                        end='')
        print(' %4.1f %7.1f %6.1f %4.1f %5.1f' % (
                dict_avg(slow_phases, 'softirq') - dict_avg(fast_phases, 'softirq'),
                dict_avg(slow_phases, 'handoff') - dict_avg(fast_phases, 'handoff'),
                dict_avg(slow_phases, 'queue') - dict_avg(fast_phases, 'queue'),
                dict_avg(slow_phases, 'sendmsg') - dict_avg(fast_phases, 'sendmsg'),
                dict_avg(slow_phases, 'prep2') - dict_avg(fast_phases, 'prep2')),
                        end='')
        print(' %6.1f %6.1f %5.1f %6.1f %6.1f %4.1f' % (
                dict_avg(slow_phases, 'net2') - dict_avg(fast_phases, 'net2'),
                dict_avg(slow_phases, 'gro2') - dict_avg(fast_phases, 'gro2'),
                dict_avg(slow_phases, 'softirq2') - dict_avg(fast_phases, 'softirq2'),
                dict_avg(slow_phases, 'handoff2') - dict_avg(fast_phases, 'handoff2'),
                dict_avg(slow_phases, 'queue2') - dict_avg(fast_phases, 'queue2'),
                dict_avg(slow_phases, 'done') - dict_avg(fast_phases, 'done')))


#------------------------------------------------
# Analyzer: rx
#------------------------------------------------
class AnalyzeRx:
    """
    Generates one data file for each node showing various statistics
    related to incoming message reception as a function of time, including
    data rate, live messages, info about outstanding grants, and where
    incoming data packets are curently located (qdisc, net, gro). Requires
    the --data and --gbps options.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeIntervals')
        return

    def output(self) -> None:
        global intervals, options

        print('\n------------')
        print('Analyzer: rx')
        print('------------')
        if options.data == None:
            print('--data option wasn\'t specified, so no output generated.')
            return
        print('See data files rx_*.dat in %s\n' % (options.data))
        print('Average receive throughput:')

        for node in get_sorted_nodes():
            f = open('%s/rx_%s.dat' % (options.data, node), 'w')
            f.write('# Node: %s\n' % (node))
            f.write('# Generated at %s.\n' %
                    (time.strftime('%I:%M %p on %m/%d/%Y')))
            f.write('# Statistics about messages received by node ')
            f.write('%s over %d usec intervals:\n' % (node, options.interval))
            f.write('# Time:       End of the time interval\n')
            f.write('# Gbps:       Rate of data received by GRO during the interval\n')
            f.write('# Live:       Messages for which at least one packet has '
                    'been transmitted\n')
            f.write('#             by the peer, but which have not been fully '
                    'received by SoftIRQ,\n')
            f.write('#             as of the end of the interval\n')
            f.write('# Pkts:       Packets received by GRO during the interval\n')
            f.write('# Grantable:  # of incoming RPCs that are not fully '
                    'granted\n')
            f.write('# TxGrant:    KB of new grants passed to udp_xmit during '
                    'the interval\n')
            f.write('# Granted:    KB of grants that have been sent, but for '
                    'which corresponding\n')
            f.write('#             data packets have not been passed to NIC by '
                    'the peer\n')
            f.write('# IP:         KB of data that have been passed to '
                    'udp_xmit on sender but\n')
            f.write('#             not yet transmitted by NIC; large numbers '
                    'probably indicate\n')
            f.write('#             qdisc backup\n')
            f.write('# Net:        KB of data that have been passed to the '
                    'NIC but not\n')
            f.write('#             yet received by GRO\n')
            f.write('# Late:       KB of data transmitted by NIC > %d us ago '
                    '(%d is the value\n' % (options.late, options.late))
            f.write('#             of the --late option) but not yet '
                    'seen by receiver\'s GRO\n')
            f.write('# GRO:        KB of data that have been received by '
                    'GRO but not yet\n')
            f.write('#             received by SoftIRQ\n')

            f.write('\n#    Time   Gbps  Live  Pkts Grantable TxGrant Granted'
                    '    IP   Net  Late   GRO\n')
            total = 0
            for interval in intervals[node]:
                gbps = interval['rx_bytes'] * 8 / (options.interval * 1000)
                total += gbps
                f.write(' %8.1f %6.1f %5d  %4d      %4d   %5.0f   %5.0f '
                        '%5.0f %5.0f %5.0f %5.0f\n'
                        % (interval['time'], gbps,
                        interval['rx_live'],
                        interval['rx_pkts'],
                        interval['rx_grantable'],
                        interval['rx_new_grants'] * 1e-3,
                        interval['rx_granted'] * 1e-3,
                        interval['rx_data_qdisc'] * 1e-3,
                        interval['rx_data_net'] * 1e-3,
                        interval['rx_overdue'] * 1e-3,
                        interval['rx_data_gro'] * 1e-3))
            f.close()
            print('%-10s %6.1f Gbps' % (node, total/len(intervals[node])))

#------------------------------------------------
# Analyzer: rxbufs
#------------------------------------------------
class AnalyzeRxbufs:
    """
    Analyzes lifetimes of skbs for incoming packets to compute total buffer
    usage for each channel and underflows of NIC buffer caches (based on
    caching mechanism of Mellanox mlx5 driver).
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')

    def output(self) -> None:
        global packets, rpcs

        # List of <time, type, id, core, length> records, where type is
        # "alloc" or "free", id is a packet id, core is the core where
        # homa_gro_receive processed the packet (in the form "node.core"),
        # and length is the number of bytes consumed by the packet.
        events = []

        # Core number (node.core) -> total number of bytes received so far
        # by homa_gro_receive on that core.
        core_bytes = defaultdict(lambda : 0)

        # Packet id -> <gro_time, core_bytes> tuple, where gro_time is the
        # time when the packet was processed by homa_gro_receive and
        # core_bytes is the value of core_bytes just before the packet
        # was allocated.
        pkt_allocs = {}

        # Core id -> <time, active_bytes, pkid, gro_time>, where active_bytes
        # is the largest number of active skb bytes seen for that core, time
        # is the time when some of those bytes were finally freed, pid is the
        # id of the packet freed at time, and gro_time is the time when that
        # packet was processed by homa_gro_receive.
        core_max = defaultdict(lambda : [0, 0, '', 0])

        # Scan all packets to build the events list. Note: change packet
        # ids to refer to those on the receiver, not sender.
        for pkt in packets.values():
            if not 'gro' in pkt:
                continue
            rpc_id = pkt['id'] ^ 1
            pkid = '%d:%d' % (rpc_id, pkt['offset'])
            rpc = rpcs[rpc_id]
            core = '%s.%d' % (rpc['node'], rpc['gro_core'])
            events.append([pkt['gro'], 'alloc', pkid, core, pkt['length']])
            if 'free' in pkt:
                events.append([pkt['free'], 'free', pkid, core, pkt['length']])

        # Process the events in time order
        events.sort(key=lambda t : t[0])
        for time, type, pkid, core, length in events:
            if type == 'alloc':
                pkt_allocs[pkid] = [time, core_bytes[core]]
                core_bytes[core] += length
            elif type == 'free':
                if pkid in pkt_allocs:
                    active_bytes = core_bytes[core] - pkt_allocs[pkid][1]
                    if active_bytes > core_max[core][1]:
                        core_max[core] = [time, active_bytes, pkid,
                                pkt_allocs[pkid][0]]
            else:
                print('Bogus event type %s in nicbufs analzyer' % (type),
                        file=sys.stderr)


        print('\n-----------------')
        print('Analyzer: rxbufs')
        print('-----------------')
        print('Maximum active NIC buffer space used for each GRO core over the')
        print('life of the traces (assuming Mellanox mlx5 buffer cache):')
        print('Active:    Maximum bytes of NIC buffers used by the core (bytes')
        print('           allocated on Core between when PktId was received and')
        print('           when PktId was freed)')
        print('PktId:     Identifier (as seen by receiver) for the packet ')
        print('           corresponding to Active')
        print('Node:      Node where Pktid was received')
        print('Core:      Core on which Pktid was received')
        print('GRO:       Time when homa_gro_receive processed Pktid on Core')
        print('Free:      Time when packet was freed after copying to user space')
        print('Life:      Packet lifetime (Free - GRO, usecs)\n')

        maxes = []
        for core, max in core_max.items():
            time, active, pkid, gro_time = max
            maxes.append([core, time, active, pkid, gro_time])
        maxes.sort(key=lambda t : t[2], reverse = True)
        print('  Active                PktId       Node Core       GRO      '
                'Free    Life')
        print('-------------------------------------------------------------'
                '------------')
        for core, time, active, pkid, gro_time in maxes:
            node, core_id = core.split('.')
            print('%8d %20s %10s %4s %9.3f %9.3f %7.1f' % (active, pkid,
                    node, core_id, gro_time, time, time - gro_time))

#------------------------------------------------
# Analyzer: rxpkts
#------------------------------------------------
class AnalyzeRxpkts:
    """
    Generates one data file for each node showing information about every
    data packet received by that node, in time order. Requires the --data
    option. Packets will normally be sorted by the 'Xmit' column, but the
    --sort option can be used to specify a different column (or columns) to
    use for sorting.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        global options
        require_options('rxpkts', 'data')
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzeTcppackets')

    def output(self) -> None:
        global packets, options, traces

        # node -> list of packets transmitted by that node
        node_pkts = defaultdict(list)

        # Bucket all of the packets by receiving node.
        for pkt in itertools.chain(packets.values(), tcp_packets.values()):
            if not 'gro' in pkt:
                continue
            node_pkts[pkt['rx_node']].append(pkt)

        print('\n----------------')
        print('Analyzer: rxpkts')
        print('----------------')
        print('See data files rxpkts_*.dat in %s\n' % (options.data))

        sort_key = options.sort
        if not sort_key:
            sort_key = 'Nic'
        for node in get_sorted_nodes():
            pkts = node_pkts[node]
            sort_pkts(pkts, sort_key)

            f = open('%s/rxpkts_%s.dat' % (options.data, node), 'w')
            f.write('# Node: %s\n' % (node))
            f.write('# Generated at %s.\n' %
                    (time.strftime('%I:%M %p on %m/%d/%Y')))
            f.write('# Data packets received by %s:\n' % (node))
            f.write(print_pkts(pkts, comment=True))
            f.close()

#------------------------------------------------
# Analyzer: rxsnapshot
#------------------------------------------------
class AnalyzeRxsnapshot:
    """
    Prints information about the state of incoming messages to a particular
    node at a given time. Requires the --node and --time options.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        global options
        require_options('rxsnapshot', 'time', 'node')
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')

    def collect_live_rpcs(node: str, t: float,
            receive: bool) -> dict[str, dict[str, Any]]:
        """
        Collects information about RPCs that are live at a given time and
        returns a dictionary with information about each relevant RPC.

        node:      Only return RPCs that involve this node.
        t:         Time of interest
        receive:   True means only return RPCs with live messages being sent
                   to node at t; false means return RPCs with live messages
                   being sent from node at t.

        The return value is a dictionary mapping RPC id -> dictionary, where
        id is the id of the sending RPC and the dictionary contains the
        following values:
        pkts:              List of all the data packets in this RPC, sorted
                           in order of offset
        grants:            List of all the grant packets in this RPC,
                           sorted in order of offset
        unsched:           Number of bytes of unscheduled incoming data,
                           or 0 if unknown
        min_time:          Lowest "interesting" time seen in any packet
                           for this RPC
        lost:              Number of packets that appear to have been lost
                           (transmitted but not received after long delay)
        cur_prio:          Priority of most recent grant before t, or -1 if
                           none.

        pre_xmit:          Offset just after highest byte sent in a data
                           packet with 'xmit' < target time
        post_xmit:         Lowest offset contained in a data packet with
                           'xmit' >= target time
        pre_nic and post_nic:
                           Same, except measured with 'nic' instead of 'xmit'
        pre_gro and post_gro:
                           Same, except measured with 'gro' instead of 'xmit'
        pre_softirq and post_softirq:
                           Same, except measured with 'softirq' instead of 'xmit'
        pre_copied and post_copied:
                           Same, except measured with 'copied' instead of 'xmit'

        The following offsets record things that happened either before
        or after the target time.
        pre_grant_xmit:    Highest end offset seen in a grant with 'xmit'
                           < target time
        post_grant_xmit:   Lowest (starting) offset seen in a grant with
                           'xmit' >= target time
        pre_grant_gro and post_grant_gro:
                           Same, except measured with 'gro' instead of 'xmit'
        pre_grant_softirq and post_grant_softirq:
                           Same, except measured with 'softirq' instead
                           of 'xmit'

        The following offsets are derived from those above and used for
        sorting the RPCs in "closest to completion" order.
        sort_grant_xmit    pre_grant_xmit (if nonzero) else sort_grant_gro
        sort_grant_gro     pre_grant_gro (if nonzero) else sort_grant_softirq
        sort_grant_softirq pre_grant_softirq (if nonzero) else pre_xmit2
        """
        global packets, grants, rpcs, options, traces, max_unsched

        live_rpcs = defaultdict(lambda : {'pkts': [], 'grants': [],
                'pre_xmit': 0, 'post_xmit': 1e20,
                'pre_nic': 0, 'post_nic': 1e20,
                'pre_gro': 0, 'post_gro': 1e20,
                'pre_softirq': 0, 'post_softirq': 1e20,
                'pre_copied': 0, 'post_copied': 1e20,
                'pre_grant_xmit': 0, 'post_grant_xmit': 1e20,
                'pre_grant_gro': 0, 'post_grant_gro': 1e20,
                'pre_grant_softirq': 0, 'post_grant_softirq': 1e20,
                'lost': 0, 'min_time': 1e20, 'unsched': max_unsched,
                'cur_prio': -1
        })

        def check_live(tx_id: int, node: str, t: float, receive: bool) -> bool:
            """
            If receive is True, returns whether the RPC given by tx_id is live
            for receiving on node at t. Otherwise returns whether tx_id is live
            for sending on node at t. In either case, tx_id is the RPC id on
            the sender.
            """
            if receive:
                if not tx_id^1 in rpcs:
                    return False
                rx_rpc = rpcs[tx_id^1]
                if rx_rpc['node'] != node:
                    return False
                if not 'rx_live' in rx_rpc:
                    return False
                start, end = rx_rpc['rx_live']
            else:
                if not id in rpcs:
                    return False
                tx_rpc = rpcs[tx_id]
                if tx_rpc['node'] != node:
                    return False
                if not 'tx_live' in tx_rpc:
                    return False
                start, end = tx_rpc['tx_live']
            return (start <= t) and (end > t)

        # Collect info from data packets
        for pkt in packets.values():
            id = pkt['id']
            if not check_live(id, node, t, receive):
                continue

            live_rpc = live_rpcs[id]
            live_rpc['pkts'].append(pkt)

            offset = pkt['offset']
            end_offset = offset + pkt['length']

            # Collect pre and post times, but skip times related to tx if
            # the sender doesn't have trace data around the target time.
            if trace_data_avl(pkt['tx_node'], t):
                events = ['xmit', 'nic', 'gro', 'softirq', 'copied']
            else:
                events = ['gro', 'softirq', 'copied']
            for type in events:
                if type in pkt:
                    pkt_time = pkt[type]
                    if pkt_time < t:
                        if end_offset > live_rpc['pre_' + type]:
                            live_rpc['pre_' + type] = end_offset
                    else:
                        if offset < live_rpc['post_' + type]:
                            live_rpc['post_' + type] = offset

        # Collect info from grant packets
        for pkt in grants.values():
            id = pkt['id']^1
            if not check_live(id, node, t, receive):
                continue

            live_rpc = live_rpcs[id]
            live_rpc['grants'].append(pkt)

            end_offset = pkt['offset']
            offset = end_offset - pkt['increment']
            if trace_data_avl(pkt['rx_node'], t):
                events = ['xmit', 'gro', 'softirq']
            else:
                events = ['xmit']
            for type in events:
                if (type in pkt):
                    pkt_time = pkt[type]
                    if pkt_time < t:
                        if end_offset > live_rpc['pre_grant_' + type]:
                            live_rpc['pre_grant_' + type] = end_offset
                            if type == 'xmit':
                                live_rpc['cur_prio'] = pkt['priority']
                    else:
                        if offset < live_rpc['post_grant_' + type]:
                            live_rpc['post_grant_' + type] = offset

        # Collect info about RPCs for which no data or grant packets
        # were transmitted.
        for id, tx_rpc in rpcs.items():
            if id in live_rpcs:
                continue
            if not check_live(id, node, t, receive):
                continue
            if 'sent' in tx_rpc:
                live_rpcs[id]['pre_xmit'] = tx_rpc['sent']
            else:
                live_rpcs[id]['pre_xmit'] = 0

        # Deduce missing fields (or improve estimates) in RPCs where possible
        for id, live_rpc in live_rpcs.items():
            next_stage = 0
            if id^1 in rpcs:
                rx_rpc = rpcs[id^1]
            else:
                rx_rpc = {}
            live_rpc['pkts'].sort(key = lambda d : d['offset'])
            live_rpc['grants'].sort(key = lambda d : d['offset'])
            if 'remaining' in rx_rpc:
                rcvd = rx_rpc['in_length'] - rx_rpc['remaining']
                if live_rpc['post_copied'] > 1e19:
                    live_rpc['post_copied'] = rcvd
            for type in ['copied', 'softirq', 'gro', 'nic', 'xmit']:
                pre_field = 'pre_' + type
                post_field = 'post_' + type
                pre = live_rpc[pre_field]
                post = live_rpc[post_field]

                # We can correct for missing information by using packets
                # after the target time, or packets from the next stage:
                # (e.g. if a byte got to SoftIRQ it must have been received
                # by GRO).
                if post < 1e20 and post > pre:
                    pre = post
                if next_stage > pre:
                    pre = next_stage
                live_rpc[pre_field] = pre
                next_stage = pre

            # Deduce missing grant fields where possible.
            next_stage = 0
            unsched = 0
            if 'unsched' in rx_rpc:
                unsched = rx_rpc['unsched']
                live_rpc['unsched'] = unsched
            if 'granted' in rx_rpc and live_rpc['post_grant_softirq'] >= 1e19:
                live_rpc['post_grant_softirq'] = rx_rpc['granted']
            if (unsched > 0 and live_rpc['pre_xmit'] > unsched and
                    live_rpc['pre_xmit'] > live_rpc['pre_grant_softirq']):
                # We sent unscheduled packets: they must have been granted.
                live_rpc['pre_grant_softirq'] = live_rpc['pre_xmit']
            for type in ['softirq', 'gro', 'xmit']:
                pre_field = 'pre_grant_' + type
                post_field = 'post_grant_' + type
                pre = live_rpc[pre_field]
                post = live_rpc[post_field]
                if id == 999999:
                    print('Id %d before inference post_grant_%s %d, '
                            'pre_grant_%s %d, next_stage %d' % (id, type,
                            post, type, pre, next_stage))
                if post < 1e20 and post > pre:
                    pre = post
                if next_stage > pre:
                    pre = next_stage
                live_rpc[pre_field] = pre
                next_stage = pre
                if id == 999999:
                    print('Id %d after inference post_grant_%s %d, '
                            'pre_grant_%s %d, next_stage %d' % (id, type,
                            live_rpc[post_field], type, pre, next_stage))

            # Fields for sorting.
            if live_rpc['pre_grant_softirq']:
                live_rpc['sort_grant_softirq'] = live_rpc['pre_grant_softirq']
            else:
                live_rpc['sort_grant_softirq'] = live_rpc['pre_xmit']
            if live_rpc['pre_grant_gro']:
                live_rpc['sort_grant_gro'] = live_rpc['pre_grant_gro']
            else:
                live_rpc['sort_grant_gro'] = live_rpc['sort_grant_softirq']
            if live_rpc['pre_grant_xmit']:
                live_rpc['sort_grant_xmit'] = live_rpc['pre_grant_xmit']
            else:
                live_rpc['sort_grant_xmit'] = live_rpc['sort_grant_gro']

            # Count lost packets in the RPC.
            for pkt in live_rpc['pkts']:
                if (('nic' in pkt) and (not 'gro' in pkt)
                        and pkt['rx_node']
                        and (pkt['nic'] >= traces[pkt['rx_node']]['first_time'])
                        and ((options.time - pkt['nic']) > 200)
                        and (options.time < traces[pkt['rx_node']]['last_time'])):
                    live_rpc['lost'] += 1
                    print('Lost packet: %s' % (pkt))
                    print('Node %s, first_time %.1f' % (node, traces[node]['first_time']))
        return live_rpcs

    def get_sorted_ids(live_rpcs: dict[str, dict[str, Any]]):
        """
        Given the results from collect_live_rpcs, return a list of the
        ids in live_rpcs, sorted based on how nearly complete the
        messages are (most nearly complete first).
        """

        def sort_key(live_rpcs, id, field):
            if id in rpcs:
                length = rpcs[id]['out_length']
                if length == None:
                    length = 0
            else:
                length = 0
            if not field in live_rpcs[id]:
                print('Missing field %s in id %d: %s' % (field, id, live_rpcs[id]))
            return length - live_rpcs[id][field]
        sorted_ids = sorted(live_rpcs.keys(),
                key = lambda id : live_rpcs[id]['pre_copied'],
                reverse = True)
        sorted_ids = sorted(sorted_ids,
                key = lambda id : sort_key(live_rpcs, id, 'pre_copied'))
        sorted_ids = sorted(sorted_ids,
                key = lambda id : sort_key(live_rpcs, id, 'pre_softirq'))
        sorted_ids = sorted(sorted_ids,
                key = lambda id : sort_key(live_rpcs, id, 'pre_gro'))
        sorted_ids = sorted(sorted_ids,
                key = lambda id : sort_key(live_rpcs, id, 'pre_nic'))
        sorted_ids = sorted(sorted_ids,
                key = lambda id : sort_key(live_rpcs, id, 'pre_xmit'))
        sorted_ids = sorted(sorted_ids,
                key = lambda id : sort_key(live_rpcs, id, 'sort_grant_softirq'))
        sorted_ids = sorted(sorted_ids,
                key = lambda id : sort_key(live_rpcs, id, 'sort_grant_gro'))
        sorted_ids = sorted(sorted_ids,
                key = lambda id : sort_key(live_rpcs, id, 'sort_grant_xmit'))

        # Separate out messsages for which some packets have been received
        # by GRO from those that have no received packets.
        got_gro = []
        no_gro = []
        for id in sorted_ids:
            if live_rpcs[id]['pre_gro'] > 0:
                got_gro.append(id)
            else:
                no_gro.append(id)
        sorted_ids = got_gro + no_gro

        return sorted_ids

    def count_data(self, rpc: dict[str, Any], start_time: float,
            end_time: float) -> int:
        """
        Return a count of the number of message bytes present in all
        data packets received for @rpc between @start_time and @end_time.
        """

        result = 0
        for pkt in rpc['softirq_data_pkts']:
            softirq = pkt['softirq']
            if (softirq >= start_time) and (softirq < end_time):
                result += pkt['length']
        return result

    def get_priority(self, grants: list[dict[str, Any]], offset: int) -> int:
        """
            Use grant packets to determine what priority would have been
            used when sending a packet with a particular starting offset.
            grants:   List of grant packets in order of grant offset.
            offset:   Offset of a data packet.

            The return value is a priority, or -1 if we couldn't even make
            a reasonable guess about the priority.
        """
        priority = -1
        for grant in grants:
            priority = grant['priority']
            if grant['offset'] > offset:
                return priority

        # There were no grants that covered the desired offset. Use a priority
        # from an earlier grant, if available.
        return priority

    def print_softirq_backlog(self,
            live_rpcs: dict[int, dict[str, Any]]) -> None:
        """
            For each core, print how many bytes of data are ready for
            SoftIRQ processing on that core but haven't yet been processed.
            live_rpcs:   Information about RPCs that are live at the
                         current time.
        """
        global options

        core_bytes = defaultdict(lambda: 0)
        for id, live_rpc in live_rpcs.items():
            for pkt in live_rpc['pkts']:
                state = pkt_state(pkt, options.time)
                if not 'gro' in pkt or pkt['gro'] >= options.time:
                    continue
                if 'softirq' in pkt and pkt['softirq'] < options.time:
                    continue
                if 'softirq_core' in pkt:
                    core_bytes[pkt['softirq_core']] += pkt['length']
                else:
                    core_bytes['unknown'] += pkt['length']

        print('\nBacklog of bytes that have been processed by GRO but not '
                'by SoftIRQ:')
        print('Core:   Core on which SoftIRQ eventually runs')
        print('Bytes   Bytes destined for Core that have already been '
                'processed by GRO')
        print('Pct:    % of all SoftIRQ backlog destined for Core')
        print('\nCore       Bytes    Pct')
        total_bytes = sum(core_bytes.values())
        for core in sorted(core_bytes.keys()):
            print('%-7s %8d  %5.1f' % (core, core_bytes[core],
                    100 * core_bytes[core] / total_bytes))
        print('Total  %9d' % (total_bytes))

    def output(self) -> None:
        global packets, rpcs, options, traces

        live_rpcs = AnalyzeRxsnapshot.collect_live_rpcs(options.node,
                options.time, True)
        sorted_ids = AnalyzeRxsnapshot.get_sorted_ids(live_rpcs)

        print('\n--------------------')
        print('Analyzer: rxsnapshot')
        print('--------------------')
        print('A snapshot of incoming messages to %s at time %.1f' % (
                options.node, options.time))

        print('\n%d RPCs have live incoming messages:' %
                (len(live_rpcs)))
        print('Id:        RPC identifier on the receiver side')
        print('Peer:      Sending node')
        print('Start:     Time first data packet received in SoftIRQ')
        print('Length:    Length of incoming message, if known')
        print('Gxmit:     Highest offset for which grant has been passed '
                'to udp_xmit')
        print('Rem:       Bytes in message that haven\'t yet been received; '
                'smaller means')
        print('           higher SRPT priority for grants')
        print('GGro:      Highest offset in grant that has been received by GRO')
        print('GSoft:     Highest offset in grant that has been processed '
                'by SoftIRQ')
        print('Xmit:      Offset just after last byte that has been '
                'passed to udp_xmit')
        print('Nic:       Offset just after last byte that has been queued '
                'in the NIC')
        print('Gro:       Offset just after last data byte that has been '
                'processed by GRO')
        print('SoftIrq:   Offset just after last data byte that has been '
                'processed by SoftIRQ')
        print('Copied:    Offset just after last data byte that has been '
                'copied to user space')
        print('Incoming:  Gxmit - SoftIrq')
        print('Gaps:      Bytes in packets with offset < SoftIRQ that have '
                'not yet')
        print('           been processed by SoftIRQ')
        print('Lost:      Packets that appear to have been dropped in the network')
        print('Prio:      Priority in most recent grant, if any')
        print('')
        print('Id          Peer           Start  Length      Rem   GXmit    ',
                end='')
        print('GGro   GSoft    Xmit     Nic     Gro SoftIrq  ', end='')
        print('Copied Incoming   Gaps Lost Prio')

        total_incoming = 0
        total_gaps = 0
        for id in sorted_ids:
            rx_rpc = rpcs[id^1]
            live_rpc = live_rpcs[id]

            # Count gap bytes: all bytes in packets with SoftIRQ time
            # after current time, but with offset < live_rpc['pre_softirq'].
            gaps = 0
            for pkt in live_rpc['pkts']:
                if (pkt['offset'] < live_rpc['pre_softirq'] and
                    (not 'softirq' in pkt or pkt['softirq'] > options.time)):
                    gaps += pkt['length']
            if gaps == 0:
                gaps = ''
            else:
                total_gaps += gaps

            post_data = self.count_data(rx_rpc, options.time,
                    rx_rpc['stats_time'] if 'stats_time' in rx_rpc else 1e20)
            if 'remaining' in rx_rpc:
                received = rx_rpc['in_length'] - rx_rpc['remaining'] - post_data
            else:
                received = rx_rpc['in_length'] - post_data
            incoming = max(live_rpc['pre_grant_xmit'], live_rpc['unsched'])
            incoming -= received
            if incoming <= 0:
                incoming = ''
            else:
                total_incoming += incoming
            if rx_rpc['in_length']:
                remaining = rx_rpc['in_length'] - received
            else:
                remaining = ''
            if rx_rpc['softirq_data_pkts']:
                start = '%.3f' % (rx_rpc['softirq_data_pkts'][0]['softirq'])
            else:
                start = ''
            if live_rpc['cur_prio'] >= 0:
                prio = '%4d' % live_rpc['cur_prio']
            else:
                prio = ''
            print('%10d %-10s %10s %7s %8s %7s ' % (id^1,
                    rpcs[id]['node'] if id in rpcs else "", start,
                    rx_rpc['in_length'] if rx_rpc['in_length'] != None else '',
                    remaining,
                    str(live_rpc['pre_grant_xmit'])
                    if live_rpc['pre_grant_xmit'] > live_rpc['unsched'] else ''), end='')
            print('%7s %7s %7d %7d %7d %7d' % (
                    str(live_rpc['pre_grant_gro'])
                    if live_rpc['pre_grant_gro'] > live_rpc['unsched'] else '',
                    str(live_rpc['pre_grant_softirq'])
                    if live_rpc['pre_grant_softirq'] > live_rpc['unsched']
                    else '',
                    live_rpc['pre_xmit'], live_rpc['pre_nic'],
                    live_rpc['pre_gro'], live_rpc['pre_softirq']), end='')
            print('%7d  %7s %7s %4d %s' % (
                    live_rpc['pre_copied'], incoming, gaps, live_rpc['lost'],
                    prio))

        # Priority level -> incoming bytes on that priority level
        prio_bytes = defaultdict(lambda: 0)

        # Incoming bytes that were unscheduled.
        unsched = 0

        # Incoming bytes that were transmitted beyond what was granted
        # (e.g. because of rounding up to packet boundary)
        excess = 0

        # Bytes that have been passed to udp_xmit but not yet processed
        # by SoftIRQ
        total_live = 0

        # Collect information about priorities used for incoming data.
        for id, live_rpc in live_rpcs.items():
            rpc_unsched = live_rpc['unsched']
            granted_at_t = live_rpc['pre_grant_xmit']

            # Envelope of all offsets in transit at the reference time (passed
            # to udp_xmit but not processed by SoftIRQ).
            min_start = None
            max_end = 0

            for pkt in live_rpc['pkts']:
                state = pkt_state(pkt, options.time)
                if state == None or state == 'recvd':
                    continue
                start = pkt['offset']
                if min_start == None or start < min_start:
                    min_start = start
                end = start + pkt['length']
                if end > max_end:
                    max_end = end

                # Figure out the priority for this packet.
                prio = -1
                if 'priority' in pkt:
                    prio = pkt['priority']
                elif start >= rpc_unsched:
                    prio = self.get_priority(live_rpc['grants'], start)
                if prio >= 0:
                    prio_bytes[prio] += end - start

            if min_start != None:
                total_live += max_end - min_start
                if max_end > granted_at_t:
                    excess += max_end - granted_at_t
                if min_start < rpc_unsched:
                    if rpc_unsched > max_end:
                        unsched += max_end - min_start
                    else:
                        unsched += rpc_unsched - min_start

            # There may be additional bytes that were granted, but for
            # which there were no live packets. Scan the grant packets
            # to collect priority info for those bytes.
            if live_rpc['pre_xmit'] < granted_at_t:
                max_end = live_rpc['pre_xmit']
                for grant in live_rpc['grants']:
                    offset = grant['offset']
                    if offset <= max_end:
                        continue
                    if offset > granted_at_t:
                        offset = granted_at_t
                    prio_bytes[grant['priority']] += offset - max_end
                    if offset == granted_at_t:
                        break
                    max_end = offset

            # There may also be unscheduled bytes for which we have no
            # packet records.
            if granted_at_t == 0 and live_rpc['pre_xmit'] > max_end:
                num_bytes = live_rpc['pre_xmit'] - max_end
                unsched += num_bytes
                total_live += num_bytes
                excess += num_bytes

        print('')
        print('Total incoming bytes:                  %8d' % (total_incoming))
        print('Total bytes in gaps:                   %8d' % (total_gaps))
        print('Unscheduled bytes xmitted:             %8d' % (unsched))
        print('Bytes xmitted beyond grants:           %8d' % (excess))
        print('')
        print('Priorities for all xmitted packets in active RPCs:')
        print('Total xmitted bytes across all RPCs:   %8d' % (total_live))
        prio_sum = 0
        for prio in sorted(prio_bytes.keys()):
            if total_live > 0:
                percent = 100*prio_bytes[prio]/total_live
            else:
                percent = 0
            print('Xmitted bytes at P%d:                   %8d (%4.1f%%)' %
                    (prio, prio_bytes[prio], percent))
            prio_sum += prio_bytes[prio]
        if prio_sum != total_live:
            print('Xmitted bytes with unknown priorities: %8d (%4.1f%%)' %
                    (total_live - prio_sum,
                    100*(total_live - prio_sum)/total_live))
        print('Total:                                 %8d (100%%)' %
                (total_live))

        self.print_softirq_backlog(live_rpcs)

        print('\nFields in the tables below:')
        print('Offset:    Starting offset of packet data within its message')
        print('Xmit:      Time when sender passed packet to udp_xmit')
        print('TxCore:    Core where sender passed packet to udp_xmit')
        print('Nic:       Time when sender handed off packet to NIC')
        print('Gro:       Time when receiver GRO processed packet')
        print('Free:      Time when packet buffer freed after tx')
        print('GCore:     Core where receiver GRO processed packet')
        print('Prio:      Priority at which data packet was transmitted, or '
                'priority in')
        print('           grant packet')
        print('SoftIrq:   Time when receiver SoftIRQ processed packet')
        print('SCore:     Core where receiver SoftIRQ processed packet')
        print('           requeued packet after deferral, whichever is later')
        print('Numbers in parentheses give the difference between the '
                'preceding value')
        print('and the reference time')

        # Generate a line with overall info about the state of incoming
        # data for an RPC.
        trace_start = traces[options.node]['first_time']
        for tx_id in sorted_ids:
            live_rpc = live_rpcs[tx_id]
            rx_rpc = rpcs[tx_id^1]
            info = ''
            if rx_rpc['softirq_data_pkts']:
                info += ', first packet received at %.1f' % (
                        rx_rpc['softirq_data_pkts'][0]['softirq'])
            prefix = '\n('
            if rx_rpc['in_length'] != None:
                info += '%s%d bytes' % (prefix, rx_rpc['in_length'])
                prefix = ', '
            received = get_received(rx_rpc, options.time)
            if received != None:
                info += '%sreceived %d' % (prefix, received)
                prefix = ', '
            got_gro = get_granted(rx_rpc, options.time)
            if got_gro != None:
                info += '%sgranted %d' % (prefix, got_gro)
                prefix = ', '
            if 'peer' in rx_rpc:
                info += '%speer %s' % (prefix, ip_to_node[rx_rpc['peer']])
                prefix = ', '
            if prefix[0] != '\n':
                info += ')'

            stack_pkts = []
            net_pkts = []
            gro_pkts = []
            for pkt in live_rpc['pkts']:
                state = pkt_state(pkt, options.time)
                if state == 'stack' or state == 'queued':
                    stack_pkts.append(pkt)
                if state == 'net':
                    net_pkts.append(pkt)
                if state == 'gro':
                    gro_pkts.append(pkt)

            net_grants = []
            gro_grants = []
            for pkt in live_rpc['grants']:
                state = pkt_state(pkt, options.time)
                if state == 'net':
                    net_grants.append(pkt)
                if state == 'gro':
                    gro_grants.append(pkt)

            if (not stack_pkts and not net_pkts and not gro_pkts and
                    not net_grants and not gro_grants):
                continue
            print('\nRPC id %d%s:' % (tx_id^1, info))

            if stack_pkts:
                print('Incoming data packets that have not yet been passed '
                        'to the NIC:')
                print('Offset      Xmit           TxCore       Nic              '
                        'Gro             Free        GCore Prio')
                for pkt in stack_pkts:
                    print('%6d %7s   %-10s  %4s %7s %8s %7s %8s %7s %8s %5s %4s' % (
                            pkt['offset'], print_field_if(pkt, 'xmit', '%7.1f'),
                            print_field_if(pkt, 'xmit', '(%.1f)',
                                     lambda t : t - options.time ),
                            print_field_if(pkt, 'tx_core', '%d'),
                            print_field_if(pkt, 'nic', '%.1f'),
                            print_field_if(pkt, 'nic', '(%.1f)',
                                     lambda t : t - options.time),
                            print_field_if(pkt, 'gro', '%.1f'),
                            print_field_if(pkt, 'gro', '(%.1f)',
                                     lambda t : t - options.time),
                            print_field_if(pkt, 'free_tx_skb', '%.1f'),
                            print_field_if(pkt, 'free_tx_skb', '(%.1f)',
                                     lambda t : t - options.time),
                            print_field_if(pkt, 'gro_core', '%d'),
                            print_field_if(pkt, 'priority', '%d')))

            if net_pkts:
                print('Incoming data packets that have been transmitted but '
                        'not received by GRO:')
                print('Offset      Xmit           TxCore       Nic              '
                        'Gro             Free        GCore Prio')
                for pkt in net_pkts:
                    print('%6d %7s   %-10s  %4s %7s %8s %7s %8s %7s %8s %5s %4s' % (
                            pkt['offset'], print_field_if(pkt, 'xmit', '%7.1f'),
                            print_field_if(pkt, 'xmit', '(%.1f)',
                                     lambda t : t - options.time ),
                            print_field_if(pkt, 'tx_core', '%d'),
                            print_field_if(pkt, 'nic', '%.1f'),
                            print_field_if(pkt, 'nic', '(%.1f)',
                                     lambda t : t - options.time),
                            print_field_if(pkt, 'gro', '%.1f'),
                            print_field_if(pkt, 'gro', '(%.1f)',
                                     lambda t : t - options.time),
                            print_field_if(pkt, 'free_tx_skb', '%.1f'),
                            print_field_if(pkt, 'free_tx_skb', '(%.1f)',
                                     lambda t : t - options.time),
                            print_field_if(pkt, 'gro_core', '%d'),
                            print_field_if(pkt, 'priority', '%d')))

            if gro_pkts:
                print('Incoming data packets that have been seen by GRO but '
                        'not yet by SoftIRQ:')
                print('Offset        Gro         GCore     SoftIRQ        '
                        'SCore Prio')
                for pkt in gro_pkts:
                    print('%6d  %7s %9s %5s %7s %8s %7s %4s' % (
                            pkt['offset'], print_field_if(pkt, 'gro', '%.1f'),
                            print_field_if(pkt, 'gro', '(%.1f)',
                                     lambda t : t - options.time),
                            print_field_if(pkt, 'gro_core', '%d'),
                            print_field_if(pkt, 'softirq', '%.1f'),
                            print_field_if(pkt, 'softirq', '(%.1f)',
                                     lambda t : t - options.time),
                            print_field_if(pkt, 'softirq_core', '%d'),
                            print_field_if(pkt, 'priority', '%d')))

            if net_grants:
                print('Outgoing grants that have been passed to udp_xmit but '
                        'not received by GRO:')
                print('Offset      Xmit           TxCore       Gro        '
                        'GCore Prio')
                for pkt in net_grants:
                    print('%6d %7s   %-10s  %4s %7s %8s %5s %4s' % (
                            pkt['offset'], print_field_if(pkt, 'xmit', '%.1f'),
                            print_field_if(pkt, 'xmit', '(%.1f)',
                                     lambda t : t - options.time ),
                            print_field_if(pkt, 'tx_core', '%d'),
                            print_field_if(pkt, 'gro', '%.1f'),
                            print_field_if(pkt, 'gro', '(%.1f)',
                                     lambda t : t - options.time),
                            print_field_if(pkt, 'gro_core', '%d'),
                            print_field_if(pkt, 'priority', '%d')))
            if gro_grants:
                print('Outgoing grants that have been seen by GRO but not '
                        'yet by SoftIRQ:')
                print('Offset        Gro         GCore     SoftIRQ        '
                        'SCore Prio')
                for pkt in gro_grants:
                    print('%6d  %7s %9s %5s %7s %8s %7s %4s' % (
                            pkt['offset'], print_field_if(pkt, 'gro', '%.1f'),
                            print_field_if(pkt, 'gro', '(%.1f)',
                                     lambda t : t - options.time),
                            print_field_if(pkt, 'gro_core', '%d'),
                            print_field_if(pkt, 'softirq', '%.1f'),
                            print_field_if(pkt, 'softirq', '(%.1f)',
                                     lambda t : t - options.time),
                            print_field_if(pkt, 'softirq_core', '%d'),
                            print_field_if(pkt, 'priority', '%d')))

#------------------------------------------------
# Analyzer: smis
#------------------------------------------------
class AnalyzeSmis:
    """
    Prints out information about SMIs (System Management Interrupts) that
    occurred during the traces. An SMI causes all of the cores on a node
    to freeze for a significant amount of time.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        # A list of <start, end, node> tuples, each of which describes one
        # gap that looks like an SMI.
        self.smis = []

        # Time of the last trace record seen.
        self.last_time = None
        return

    def tt_all(self, trace: dict[str, Any], t: float, core: int,
            msg: str) -> None:
        if self.last_time == None:
            self.last_time = t
            return
        if (t - self.last_time) > 50:
            self.smis.append([self.last_time, t, trace['node']])
        self.last_time = t

    def output(self) -> None:
        print('\n-------------------')
        print('Analyzer: smis')
        print('-------------------')
        print('Gaps that appear to be caused by System Management '
                'Interrupts (SMIs),')
        print('which freeze all cores on a node simultaneously:')
        print('')
        print('    Start        End     Gap   Node')
        print('-----------------------------------')
        for smi in sorted(self.smis, key=lambda t : t[0]):
            start, end, node = smi
            print('%9.3f  %9.3f  %6.1f  %s' % (start, end, end - start, node))

#------------------------------------------------
# Analyzer: snapshot
#------------------------------------------------
class AnalyzeSnapshot:
    """
    Print out overall information about all of the live messages in the
    cluster at a given point in time, including allocation of grants
    across nodes.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeRpcs')
        require_options('snapshot', 'time')

    def output(self) -> None:
        global packets, rpcs, options, traces, ip_to_node

        # Node -> dict:
        # live_tx_msgs:     Number of outgoing messages from this node that
        #                   are live at the reference time.
        # live_rx_msgs:     Number of incoming messages to this node that
        #                   are live at the reference time.
        # known_tx_msgs:    Number of outgoing messages for which at least
        #                   one data packet has reached the receiver (can
        #                   be inferred if receiver has sent grant).
        # known_rx_msgs:    Number of incoming messages for which node has
        #                   received at least one data packet (can be
        #                   inferred if node has sent grant).
        # tx_grants:        Number of outgoing messages with tx bytes that
        #                   have been granted but not passed to NIC.
        # tx_grant_bytes:   Total number of bytes granted but not passed to
        #                   NIC, considering only messages in tx_grants.
        # rx_grant_nodes:   List of node names for peers to which this node
        #                   has outstanding grants for rx messages ('??' for
        #                   unknown peers).
        # rx_incoming:      Total number of incoming bytes (granted but not
        #                   yet received) at the reference time, considering
        #                   only messages for which a grant has been sent.
        # tx_bytes:         Number of message bytes that have been transmitted
        #                   by this node in the last 100 μsecs.
        # rx_bytes:         Number of message bytes that have been received by
        #                   this node in the last 100 μsecs.
        # qdisc_bytes:      Bytes in tx_grant_bytes that are queued in
        #                   homa_qdisc at the reference time (may exceed
        #                   tx_grant_bytes if a packet extends beyond granted).
        node_info = defaultdict(lambda: {'live_tx_msgs': 0, 'live_rx_msgs': 0,
                'known_tx_msgs': 0, 'known_rx_msgs': 0, 'tx_grants': 0,
                'tx_grant_bytes': 0, 'rx_grant_nodes': [], 'rx_incoming': 0,
                'tx_bytes': 0, 'rx_bytes': 0, 'qdisc_bytes': 0})

        # Collect data from RPCs.
        for rpc in rpcs.values():
            info = node_info[rpc['node']]

            # Collect information about the rx side of rpc.
            if 'rx_live' in rpc:
                start, end = rpc['rx_live']
                if end >= options.time and start < options.time:
                    info['live_rx_msgs'] += 1

                    rx_grant = 0
                    for grant in rpc['send_grant_pkts']:
                        if (grant['xmit'] < options.time and
                                grant['offset'] > rx_grant):
                            rx_grant = grant['offset']
                    rx_offset = 0
                    known = 0
                    for pkt in rpc['softirq_data_pkts']:
                        if pkt['softirq'] >= options.time:
                            break
                        tmp = pkt['offset'] + pkt['length']
                        if tmp > rx_offset:
                            rx_offset = tmp
                        known = 1
                    if rx_grant > rx_offset:
                        if 'peer' in rpc:
                            tx_node = ip_to_node.get(rpc['peer'], '??')
                        else:
                            tx_node = '??'
                        info['rx_grant_nodes'].append(tx_node)
                        info['rx_incoming'] += rx_grant - rx_offset
                    if rx_grant > 0:
                        known = 1
                    info['known_rx_msgs'] += known

            # Collect information about the tx side of rpc.
            if 'tx_live' in rpc:
                start, end = rpc['tx_live']
                if end >= options.time and start < options.time:
                    info['live_tx_msgs'] += 1

                    tx_grant = 0
                    for grant in rpc['softirq_grant_pkts']:
                        if (grant['softirq'] < options.time and
                                grant['offset'] > tx_grant):
                            tx_grant = grant['offset']
                    tx_offset = 0
                    known = 0
                    for pkt in rpc['send_data_pkts']:
                        if pkt['xmit'] >= options.time:
                            break
                        if 'nic' in pkt and pkt['nic'] < options.time:
                            tmp = pkt['offset'] + pkt['tso_length']
                            if tmp > tx_offset:
                                tx_offset = tmp
                        elif tx_grant > 0:
                            info['qdisc_bytes'] += pkt['tso_length']
                        if 'softirq' in pkt and pkt['softirq'] < options.time:
                            known = 1
                    if tx_grant > tx_offset:
                        info['tx_grants'] += 1
                        info['tx_grant_bytes'] += tx_grant - tx_offset
                    if tx_grant > 0:
                        known = 1
                    if not known:
                        rx_id = rpc['id']^1
                        if rx_id in rpcs:
                            rx_rpc = rpcs[rx_id]
                            if (rx_rpc['send_grant_pkts'] and
                                    rx_rpc['send_grant_pkts'][0]['xmit'] <
                                    options.time):
                                known = 1
                            if (rx_rpc['softirq_data_pkts'] and
                                    rx_rpc['softirq_data_pkts'][0]['softirq'] <
                                    options.time):
                                known = 1
                    info['known_tx_msgs'] += known

        # Collect data from packets.
        for pkt in packets.values():
            if ('softirq' in pkt and pkt['softirq'] >= options.time - 100 and
                    pkt['softirq'] < options.time):
                node_info[pkt['rx_node']]['rx_bytes'] += pkt['length']
            if ('tso_length' in pkt and 'nic' in pkt and
                    pkt['nic'] >= options.time - 100 and
                    pkt['nic'] < options.time):
                node_info[pkt['tx_node']]['tx_bytes'] += pkt['tso_length']

        print('\n----------------')
        print('Analyzer: snapshot')
        print('----------------')
        print('Information about messages that are live (to/from all nodes) at')
        print('time %.1f.' % (options.time))
        print('Node:     Node name')
        print('TxLive:   Number of live tx messages at reference time')
        print('TxKnown:  Number of live tx messages for which at least one '
                'packet has')
        print('          been received by the reference time')
        print('TxGrt:    Number of tx messages with bytes that have been '
                'explicitly granted')
        print('          but not yet passed to NIC at reference time')
        print('TxGKB:    KB of data that have been explicitly granted but not '
                'yet passed to')
        print('          NIC, as of the reference time')
        print('TxQdisc:  KB of TxGKB that is deferred in homa_qdisc; may '
                'exceed TxGKB')
        print('          if a packet extends past the grant')
        print('TxGbps:   Rate of bytes passed to NIC in 100 μsec preceding '
                'reference time')
        print('RxLive:   Number of live rx messages at reference time')
        print('RxKnown:  Number of rx messages for which at least one data '
                'packet was')
        print('          received by the reference time')
        print('RxGrt:    Number of rx messages with outstanding grants at '
                'reference time')
        print('RxInc:    KB of incoming (granted but not received) data in '
                'messages in')
        print('          RxGrt, as of reference time')
        print('RxGbps:   Rate of bytes received by SoftIRQ in 100 μsec '
                'preceding reference time')
        print('')
        print('Node      TxLive TxKnown TxGrt TxGKB TxQdisc TxGbps ', end='')
        print('RxLive RxKnown RxGrt RxInc RxGbps')
        for node in get_sorted_nodes():
            if not node in node_info:
                continue
            info = node_info[node]
            print(' %-10s %4d   %5d %5d %5.0f   %5.0f %6.2f  ' % (node,
                    info['live_tx_msgs'],
                    info['known_tx_msgs'],
                    info['tx_grants'],
                    info['tx_grant_bytes'] * 1e-3,
                    info['qdisc_bytes'] * 1e-3,
                    info['tx_bytes'] * 8 / 100000.0), end='')
            print('%5d   %5d %5d %5.0f %6.2f' % (info['live_rx_msgs'],
                    info['known_rx_msgs'],
                    len(info['rx_grant_nodes']),
                    info['rx_incoming'] * 1e-3,
                    info['rx_bytes'] * 8 / 100000.0))

        print('\nFor each node, the peer names for all incoming messages with '
                'outstanding grants:')
        print('')
        print('Node        RPC Peers')
        for node in get_sorted_nodes():
            if not node in node_info:
                continue
            info = node_info[node]
            print(' %-10s %s' % (node,
                    ' '.join(sort_nodes(info['rx_grant_nodes']))))

#------------------------------------------------
# Analyzer: sockqs
#------------------------------------------------
class AnalyzeSockqs:
    """
    Analyze the per-socket queues of ready RPCs and generate a file for each
    node with one record for each completed RPC handoff to a user app.
    Requires the --data option.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        require_options('sockqs', 'data')

        # node -> list of events for the node. Events are tuples containing
        # <time, type, id, ...> where type is an event type and id is an RPC
        # id. Sorted in order of time. Specific events:
        # <time, 'handoff', id>
        # <time, 'queued', id>
        # <time, 'found', id, type, blocked>
        self.node_events = {}

    def init_trace(self, trace: dict[str, Any]) -> None:
        self.cur_events = []
        self.node_events[trace['node']] = self.cur_events

    def tt_rpc_handoff(self, trace: dict[str, Any], t: float, core: int,
            id: int, port: int) -> None:
        self.cur_events.append([t, 'handoff', id])

    def tt_rpc_queued(self, trace: dict[str, Any], t: float, core: int,
            id: int, port: int) -> None:
        self.cur_events.append([t, 'queued', id])

    def tt_wait_found_rpc(self, trace: dict[str, Any], t: float, core: int,
            id: int, pid: int, port: int, type: str, blocked: int) -> None:
        self.cur_events.append([t, 'found', id, type, blocked, pid])

    def output(self) -> None:
        global rpcs, traces, options

        # node -> list of packets transmitted by that node
        node_pkts = defaultdict(list)

        print('\n----------------')
        print('Analyzer: sockqs')
        print('----------------')
        print('See data files %s/sockqs*.dat' % (options.data))

        # Each iteration in this loops generates data for one node.
        for node in get_sorted_nodes():
            f = open('%s/sockqs_%s.dat' % (options.data, node), 'w')
            f.write('# Node: %s\n' % (node))
            f.write('# Generated at %s.\n\n' %
                    (time.strftime('%I:%M %p on %m/%d/%Y')))
            f.write('# Each line represents a time when homa_wait_shared '
                    'or homa_wait_private\n')
            f.write('# received an RPC to process:\n')
            f.write('Time:     Time when the RPC was received by the user app\n')
            f.write('Id:       Identifier of the RPC\n')
            f.write('KB:       Length of RPC message (KBytes)\n')
            f.write('Port:     Port for the RPC\'s socket\n')
            f.write('Pid:      Process id of application thread\n')
            f.write('Type:     How the RPC was passed to the thread: poll, '
                    'block, or queue\n')
            f.write('Delay:    Elapsed time from when RPC was handed off '
                    'or queued\n')
            f.write('QLen:     Number of other RPCs in the socket queue when '
                    'RPC added to queue\n')
            f.write('Ahead:    Number of RPCs removed from the socket queue '
                    'after this one was\n')
            f.write('          queued but before it was removed\n')
            f.write('Final:    X means this handoff completes the message, '
                    'blank means this\n')
            f.write('          handoff was just to copy data.\n\n')

            f.write('Time              Id   Length   Port    Pid   Type   Delay QLen  Ahead  Final\n')

            # port -> cumulative count of RPCs removed from the queue for
            # that port.
            port_found = defaultdict(lambda: 0)

            # port -> dictionary of id -> 1: keeps track of all RPCs
            # currently known to be queued for port.
            port_queued = defaultdict(dict)

            # id -> <time, queued, found> tuple where time is the most recent
            # time that RPC id was either handed off or queued, queued is
            # the length of the socket queue for id's socket, and found is the
            # value of port_found for RPC's port at the time of the handoff.
            rpc_handoff = {}

            for t, event, id, *extra in self.node_events[node]:
                rpc = rpcs[id]
                try:
                    port = rpc['port']
                except KeyError:
                    print('No port in RPC id %d: %s' % (id, rpc))
                    continue
                if event == 'handoff':
                    rpc_handoff[id] = [t, len(port_queued[port]),
                            port_found[port]]
                    if 0 and port == 4000 and node == 'node5':
                        print('%9.3f handoff id %d on port %d, length %s' % (t,
                                id, port, rpc['in_length']))
                    continue
                if event == 'queued':
                    rpc_handoff[id] = [t, len(port_queued[port]),
                            port_found[port]]
                    port_queued[port][id] = 1
                    if 0 and port == 4000 and node == 'node5':
                        print('%9.3f queue id %d on port %d, length %s, others queued: %s (len %d)' % (t,
                                id, port, rpc['in_length'], port_queued[port].keys(), len(port_queued[port])))
                    continue
                if event != 'found':
                    raise Exception('unknown event type "%s"' % (event))

                # We have a 'found' event.
                if 0 and port == 4000 and node == 'node5':
                    print('%9.3f found id %d on port %d, type %s blocked %d, pid %d, length %s' % (
                            t, id, port, type, blocked, pid, rpc['in_length']))
                type, blocked, pid = extra
                length = rpc['in_length']
                if length == None:
                    length = ''
                if type == 'ready_rpcs':
                    type = 'queue'
                elif type == 'handoff':
                    type = 'block' if blocked else 'poll'
                if id in rpc_handoff:
                    handoff, queued, found = rpc_handoff[id];
                    delay_string = '%.1f' % (t - handoff)
                    ahead_string = port_found[port] - found
                else:
                    delay_string = ''
                    queued = ''
                    ahead_string = ''
                final = '    X' if t == rpc['found'] else ''

                f.write('%9.3f %10d  %7s %6d %5d  %5s %7s %4s   %4s%s\n' % (
                        t, id, length, port, pid, type, delay_string, queued,
                        ahead_string, final))
                port_found[port] += 1
                if id in port_queued[port]:
                    del port_queued[port][id]
            f.close()

#------------------------------------------------
# Analyzer: sync
#------------------------------------------------
class AnalyzeSync:
    """
    Rewrite the timetrace files so that their clocks are synchronized.
    To do this, analyze the timetstamps for packet sends and receives and
    use this information to compute clock offsets between the nodes. If
    --no-update is specified then clock offset information is printed but
    trace files are not modified.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        # rpc_id:offset[g] -> <time, node> for each Homa data packet or grant
        # transmission. rpc_id is the id on the sender and node is the node
        # that sent the packet. A 'g' suffix after the offset indicates that
        # the packet was a grant. If a packet is sent multiple times, time is
        # the earliest send time (avoids confusion caused by retransmissions)
        self.tx_pkts = {}

        # rpc_id:offset[g] -> <time, node> for each Homa data packet or grant
        # that was received. rpc_id is the id on the sender and node is the
        # node that received the packet. A 'g' suffix after the offset indicates
        # that the packet was a grant. If a packet is received multiple times,
        # time is the latest receive time.
        self.rx_pkts = {}

        # rpc_id:offset[g] -> 1 for each Homa data packet or grant that is
        # known to have been sent or received multiple times.
        self.retrans = {}

        # node -> rpc_id -> <times>. For each node number, contains a
        # dictionary mapping from RPC identifiers to a list of unadjusted
        # times when a busy or resend packet was transmitted for rpc_id.
        # Rpc_id is the id on the sender.
        self.ctl_tx = defaultdict(lambda: defaultdict(list))

        # rpc_id -> times. Times is a list of unadjusted times when resend or
        # busy packets were received for rpc_id (rpc_id is the id on the
        # receiver).
        self.ctl_rx = defaultdict(list)

        # pkt_id -> <time, node> for each TCP packet sent. pkt_id is a unique
        # identifier for the packet: source:dest:sequence:bytes. If the same id
        # is transmitted multiple times, the first time is used.
        self.tcp_tx = {}

        # pkt_id -> <time, node> for each TCP packet received. pkt_id has the
        # same structure as for tcp_tx. If the same id is received multiple
        # times, the last time is used.
        self.tcp_rx = {}

        # List of <time, snode, raddr> with one entry for each FREEZE packet
        # sent. Time is the unadjusted time on the sender when the packet was
        # sent. snode is the sending node, raddr is the receiver's IP address.
        self.freeze_tx = []

        # node -> <time, saddr>. time is the unadjusted time on node when
        # when the last freeze packet was received by it. saddr is the sender
        # IP address.
        self.freeze_rx = {}

        # Node -> dictionary with packet counts for that node:
        # homa_tx:    Homa data packets sent
        # homa_rx:    Homa data packets received
        # grant_tx:   Homa grant packets sent
        # grant_rx:   Homa grant packets received
        # ctl_tx:     Homa busy/resend packets sent
        # ctl_rx:     Homa busy/resend packets received
        # freeze_tx:  Homa freeze packets sent
        # freeze_rx:  Homa freeze packets received
        # tcp_tx:     TCP packets sent
        # tcp_rx:     TCP packets received
        self.node_pkts = defaultdict(lambda: defaultdict(lambda: 0))

        # rpc_id -> IP address of the node that processed the RPC with that id.
        # Needed to compute addr_node.
        self.id_addr = {}

        # rpc_id -> node that processed the RPC with that id. Used to compute
        # addr_node.
        self.id_node = {}

        # IP address -> node name; computed from id_addr and id_node.
        self.addr_node = {}

        # Node name -> node id (position in get_sorted_nodes()).
        self.node_id = {}

    def tt_udp_xmit(self, trace: dict[str, Any], t: float, core: int, peer,
            id: int, offset: int, length: int) -> None:
        node = trace['node']
        key = '%d:%d' % (id, offset)
        if not key in self.tx_pkts:
            self.tx_pkts[key] = [t, node]
            self.node_pkts[node]['homa_tx'] += 1
        else:
            self.retrans[key] = 1
        self.id_node[id] = node

    def tt_gro_data(self, trace: dict[str, Any], t: float, core: int,
            peer: str, id: int, offset: int, prio: int) -> None:
        node = trace['node']
        key = '%d:%d' % (id ^ 1, offset)
        if not key in self.rx_pkts:
            self.rx_pkts[key] = [t, node]
            self.node_pkts[node]['homa_rx'] += 1
        else:
            self.retrans[key] = 1
        self.id_node[id] = node
        self.id_addr[id ^ 1] = peer

    def tt_retransmit(self, trace: dict[str, Any], t: float, core: int,
            id: int, offset: int, length: int) -> None:
        key = '%d:%d' % (id, offset)
        self.retrans[key] = 1

    def tt_send_grant(self, trace: dict[str, Any], t: float, core: int,
            id: int, offset: int, priority: int, increment: int) -> None:
        node = trace['node']
        key = '%d:%dg' % (id, offset)
        if not key in self.tx_pkts:
            self.tx_pkts[key] = [t, node]
            self.node_pkts[node]['grant_tx'] += 1
        else:
            self.retrans[key] = 1

    def tt_gro_grant(self, trace: dict[str, Any], t: float, core: int,
            peer: str, id: int, offset: int, prio: int) -> None:
        node = trace['node']
        key = '%d:%dg' % (id ^ 1, offset)
        if not key in self.rx_pkts:
            self.rx_pkts[key] = [t, node]
            self.node_pkts[node]['grant_rx'] += 1
        else:
            self.retrans[key] = 1
        self.id_addr[id ^ 1] = peer

    def tt_gro_ctl(self, trace: dict[str, Any], t: float, core: int,
            peer: str, id: int, type) -> None:
        node = trace['node']
        if type == '0x16':
            self.freeze_rx[node] = [t, peer]
            self.node_pkts[node]['freeze_rx'] += 1
        elif type == '0x12' or type == '0x14':
            self.ctl_rx[id].append(t)
            self.node_pkts[node]['ctl_rx'] += 1
        self.id_node[id] = node
        self.id_addr[id ^ 1] = peer

    def tt_busy_tx(self, trace: dict[str, Any], t: float, core: int,
            id: int) -> None:
        node = trace['node']
        self.ctl_tx[node][id].append(t)
        self.node_pkts[node]['ctl_tx'] += 1
        self.id_node[id] = node

    def tt_resend_tx(self, trace: dict[str, Any], t: float, core: int,
            id: int, peer: str, offset: int, length: int) -> None:
        node = trace['node']
        self.ctl_tx[node][id].append(t)
        self.node_pkts[node]['ctl_tx'] += 1
        self.id_node[id] = node
        self.id_addr[id ^ 1] = peer

    def tt_tcp_xmit(self, trace: dict[str, Any], t: float, core: int,
            source: str, dest: str, data_bytes: int, seq_ack: int) -> None:
        node = trace['node']
        id = '%s:%s:%s:%s' % (source, dest, seq_ack, data_bytes)
        if not id in self.tcp_tx:
            self.tcp_tx[id] = [t, node]
            self.node_pkts[node]['tcp_tx'] += 1

    def tt_tcp_gro(self, trace: dict[str, Any], t: float, core: int,
            source: str, dest: str, data_bytes: int, seq_ack: int) -> None:
        node = trace['node']
        id = '%s:%s:%s:%s' % (source, dest, seq_ack, data_bytes)
        self.tcp_rx[id] = [t, node]
        self.node_pkts[node]['tcp_rx'] += 1

    def tt_freeze_tx(self, trace: dict[str, Any], t: float, core: int,
            daddr: str) -> None:
        node = trace['node']
        self.freeze_tx.append([t, node, daddr])
        self.node_pkts[node]['freeze_tx'] += 1

    def analyze(self) -> None:
        """
        Do some processing of the data collected so far.
        """

        # Compute the mapping from address to node.
        for id, addr in self.id_addr.items():
            if id in self.id_node:
                self.addr_node[addr] = self.id_node[id]

        # Compute the mapping from node name to id.
        nodes = get_sorted_nodes()
        for i in range(len(nodes)):
            self.node_id[nodes[i]] = i

    def find_delays(self) -> TypeToDo:
        """
        Returns a four-level list of delays. delays[src][dst] consists
        of a list of all data points for packets transmitted from src to
        dest, where src and dst are node indexes within the result of
        get_sorted_nodes(). Each data point is a list of [delay, tx, rx], where
        delay is the one-way delay from src to dst, as measured with the nodes'
        unadjusted clocks (this may be negative due to clock misalignment). Tx
        and rx are the times when the packet was sent and received,
        measured with unadjusted clocks.
        """

        num_nodes = len(get_sorted_nodes())
        delays = [[[] for _ in range(num_nodes)]
                for _ in range(num_nodes)]

        for key, tx_info in self.tx_pkts.items():
            if not key in self.rx_pkts:
                continue
            if key in self.retrans:
                continue
            tx_time, tx_node = tx_info
            tx_id = self.node_id[tx_node]
            rx_time, rx_node = self.rx_pkts[key]
            rx_id = self.node_id[rx_node]
            delay = rx_time - tx_time
            delays[tx_id][rx_id].append([delay, tx_time, rx_time])

        for key, tx_info in self.tcp_tx.items():
            if not key in self.tcp_rx:
                continue
            tx_time, tx_node = tx_info
            tx_id = self.node_id[tx_node]
            rx_time, rx_node = self.tcp_rx[key]
            rx_id = self.node_id[rx_node]
            delay = rx_time - tx_time
            delays[tx_id][rx_id].append([delay, tx_time, rx_time])

        return delays

    def find_delays_alt(self, delays: TypeToDo) -> None:
        """
        Add to the information in delays using resend and busy packets. This is
        useful in situations where the cluster has stalled so there aren't
        any data/grant packets.
        delays:       As returned by find_delays.

        Note: in January 2026 this method was transcribed from the old
        ttsync.py program. However, there was no trace data available at the
        time to test it, so it is probably buggy.
        """

        # Resend and busy packets are problematic because they are not unique:
        # there can be several identical packets between the same pair of nodes.
        # Here's how this function matches up sends and receives:
        # * Start from freeze packets, which are unique; use them to compute
        #   an upper bound on delays in one direction.
        # * Then scan packets flowing in the other direction: match sends and
        #   receives to pick the pair that produces the smallest positive RTT
        #   (when combined with freeze info in the other direction).
        # * Then use this minimum in the other direction to match sends and
        #   recieves in the same direction as the freeze, to get a tighter bound
        #   that the freeze could produce by itself.

        for send_time, fsend_node, raddr in self.freeze_tx:
            # Compute freeze delay.
            if not raddr in self.addr_node:
                continue
            frecv_node = self.addr_node[raddr]
            if not frecv_node in self.freeze_rx:
                continue
            recv_time, saddr = self.freeze_rx[frecv_node]
            if (not saddr in self.addr_node or
                    not self.addr_node[saddr] == fsend_node):
                continue
            freeze_delay = recv_time - send_time
            ftx_nid = self.node_id[fsend_node]
            frx_nid = self.node_id[frecv_node]
            delays[ftx_nid][frx_nid].append([freeze_delay, send_time, recv_time])

            # Scan control packets in reverse direction from freeze.
            min_reverse = 1e20
            for id, send_times in self.ctl_tx[frecv_node].items():
                rx_id = id ^ 1
                if (not rx_id in self.id_node or
                        self.id_node[rx_id] != fsend_node):
                    continue
                for send in send_times:
                    for recv in self.ctl_rx[rx_id]:
                        delay = recv - send
                        if freeze_delay + delay > 0:
                            delays[frx_nid][ftx_nid].append([delay, send, recv])
                            if delay < min_reverse:
                                min_reverse = delay;

            # Scan control packets in same direction as freeze.
            if min_reverse == 1e20:
                continue
            for id, send_times in self.ctl_tx[fsend_node].items():
                rx_id = id ^ 1
                if (not rx_id in self.id_node or
                        self.id_node[rx_id] != frecv_node):
                    continue
                for send in send_times:
                    for recv in self.ctl_rx[rx_id]:
                        delay = recv - send
                        if min_reverse + delay > 0:
                            delays[ftx_nid][frx_nid].append([delay, send, recv])

    def get_offsets(self, delays: TypeToDo) -> list[Any]:
        """
        Compute clock offsets for each node. The delays parameter is
        a four-level list as described for the delays result from
        find_delays, except that the lists of data points for each node
        pair must be in sorted order (minimum delay first). The result is a
        list with three elements:

        min_offsets: a list with one element for each node in get_sorted_nodes(),
        containing the minimum valid clock offset for that node, or None if
        no minimum offset could be computed.

        max_offsets: the maximum valid clock offset for each node, or None if
        no maximum offset could be computed. If max_offset[i] < min_offset[i]
        it means there were errors in the input data.

        stats: a list containing one element for each iteration of the
        computation, indicating how many times a min_offset or max_offset
        value was modified during that iteration.
        """

        min_offsets = [None for _ in range(len(delays))]
        max_offsets = [None for _ in range(len(delays))]
        min_offsets[0] = 0
        max_offsets[0] = 0
        stats = []

        # Each iteration of the following loop compares each node against
        # each other node to update min_offset and max_offset values. The
        # loop terminates when no more updates can be made.
        iterations = 0
        while True:
            num_updates = 0
            for i in range(len(min_offsets)):
                for j in range(1, len(min_offsets)):
                    # Given the valid range of offsets for node i, update the
                    # valid range for node j to ensure that packets between
                    # them cannot arrive before they were sent.
                    if delays[i][j]:
                        delay_from = delays[i][j][0][0]
                        if min_offsets[i] != None:
                            min = min_offsets[i] - delay_from
                            # print('  Min from %d to %d: min_offsets[%d] %.1f, delay %.1f, min %.1f, min_offsets[%d] %s'
                            #         % (i, j, i, min_offsets[i], delay_from, min,
                            #         j, min_offsets[j]))
                            if min_offsets[j] == None or min_offsets[j] < min:
                                num_updates += 1
                                min_offsets[j] = min
                                # print('  Updated min_offsets[%d] to %.1f' % (
                                #         j, min))

                    if delays[j][i]:
                        delay_to = delays[j][i][0][0]
                        if max_offsets[i] != None:
                            max = max_offsets[i] + delay_to
                            # print('  Max from %d to %d: max_offsets[%d] %.1f, delay %.1f, max %.1f, max_offsets[%d] %s'
                            #         % (i, j, i, max_offsets[i], delay_to, max,
                            #         j, max_offsets[j]))
                            if max_offsets[j] == None or max_offsets[j] > max:
                                num_updates += 1
                                max_offsets[j] = max
                                # print('  Updated max_offsets[%d] to %.1f' % (
                                #         j, max))
            stats.append(num_updates)
            if num_updates == 0:
                break
            iterations += 1
            # print('Ending iteration %d' % (iterations))
            if iterations >= 100:
                print('Offset calculation for clock sync didn\'t converge after %d iterations; aborting'
                        % (iterations))
                break
        return min_offsets, max_offsets, stats

    def output(self) -> None:
        global traces, options

        print('\n--------------')
        print('Analyzer: sync')
        print('--------------')

        print()
        print('Trace file statistics:')
        print('File:      Name of trace file')
        print('Span:      Elapsed time between first and last timetrace records (ms)')
        print('HomaTx:    Total number of Homa data packets sent')
        print('HomaRx:    Total number of Homa data packets received (there '
                'will be more')
        print('           packets received than sent due to TSO on senders)')
        print('GrTx:      Total number of Homa grant packets sent')
        print('GrRx:      Total number of Homa grant packets received')
        print('CtlTx:     Total number of Homa busy/resend packets sent')
        print('CtlRx:     Total number of Homa busy/resend packets received')
        print('FrTx:      Total number of Homa freeze packets sent')
        print('FrRx:      Total number of Homa freeze packets received')
        print('TcpTx:     Total number of TCP packets sent')
        print('TcpRx:     Total number of TCP packets received')
        print('\nFile            Span HomaTx HomaRx  GrTx  GrRx '
                'CtlTx CtlRx FrTx FrRx  TcpTx  TcpRx')

        nodes = get_sorted_nodes()
        for node in nodes:
            trace = traces[node]
            print('%-12s %7.1f %6d %6d %5d %5d %5d %5d %4d %4d %6d %6d' % (
                    trace['file'],
                    (trace['last_time'] - trace['first_time'])/1000,
                    self.node_pkts[node]['homa_tx'],
                    self.node_pkts[node]['homa_rx'],
                    self.node_pkts[node]['grant_tx'],
                    self.node_pkts[node]['grant_rx'],
                    self.node_pkts[node]['ctl_tx'],
                    self.node_pkts[node]['ctl_rx'],
                    self.node_pkts[node]['freeze_tx'],
                    self.node_pkts[node]['freeze_rx'],
                    self.node_pkts[node]['tcp_tx'],
                    self.node_pkts[node]['tcp_rx']))

        delays = self.find_delays()
        self.find_delays_alt(delays)

        # Sort the data points to in increasing order of delay.
        for i in range(len(delays)):
            for j in range(len(delays)):
                delays[i][j].sort()

        # Remove minima that lead to negative RTTs, so that we know no
        # negative RTTs will result from using the first point in each
        # list.
        for i in range(len(delays)):
            for j in range(len(delays)):
                forward = delays[i][j]
                reverse = delays[j][i]
                while forward and reverse and forward[0][0] + reverse[0][0] < 0:
                    print('Ignoring negative RTT %.1f: %s (%.3f) -> %s (%.3f), '
                            '%s (%.3f) -> %s (%.3f)' % (
                            forward[0][0] + reverse[0][0],
                            nodes[i], forward[0][1],
                            nodes[j], forward[0][2],
                            nodes[j], reverse[0][1],
                            nodes[i], reverse[0][2]), file=sys.stderr)
                    forward.pop(0)
                    reverse.pop(0)

        min_offsets, max_offsets, stats = self.get_offsets(delays)

        print('\nMin/max updates made in each round of the offset '
                'calculation:')
        print('Round  Updates')
        for i in range(len(stats)):
            print('%3d   %6d' % (i, stats[i]))

        print('\nClock offsets for each node:')
        print('Node:      Name of node')
        print('Min:       Minimum allowable Offset for Node (usecs)')
        print('Max:       Maximum allowable Offset for Node (usecs)')
        print('Range:     Max - Min (negative means error in data)')
        print('Offset:    Add this to clock values for Node')
        print('\nNode            Min      Max    Range   Offset')
        bad_nodes = []
        offsets = []
        for i in range(len(nodes)):
            min_str = 'N/A'
            max_str = 'N/A'
            rng_str = 'N/A'
            offset_str = 'None'
            offset = None
            if min_offsets[i] != None:
                min_str = '%.1f' % min_offsets[i]
            if max_offsets[i] != None:
                max_str = '%.1f' % max_offsets[i]
            if min_offsets[i] != None and max_offsets[i] != None:
                rng = max_offsets[i] - min_offsets[i]
                rng_str = '%.1f' % rng
                if rng >= 0:
                    offset = (min_offsets[i] + max_offsets[i]) / 2
                    offset_str = '%.1f' % offset
            print('%-10s %8s %8s %8s %8s' % (nodes[i], min_str, max_str,
                    rng_str, offset_str))
            offsets.append(offset)
            if offset == None:
                bad_nodes.append(nodes[i])

        if bad_nodes:
            raise Exception('Couldn\'t compute clock offsets for the '
                    'following nodes: %s' % (', '.join(bad_nodes)))

        # Rewrite traces with synchronized times
        if options.update:
            print("")
            nodes = get_sorted_nodes()
            for i in range(1, len(nodes)):
                node = nodes[i]
                offset = offsets[i]
                file = traces[node]['file']
                print("Rewriting %s with offset %.1f usec" % (file, offset),
                        file=sys.stderr)
                src = open(file)
                dst = tempfile.NamedTemporaryFile(dir=os.path.dirname(file),
                        mode='w', delete=False)
                for line in src:
                    match = re.match(r' *([-0-9.]+) us (\(\+ *[-0-9.]+ us\) \[C[0-9]+\].*)',
                            line)
                    if not match:
                        print(line, file=dst)
                    else:
                        time = float(match.group(1)) + offset
                        dst.write('%9.3f us %s\n' % (time, match.group(2)))
                dst.close()
                os.rename(dst.name, file)

#------------------------------------------------
# Analyzer: tcp_rpcs
#------------------------------------------------
class AnalyzeTcp_rpcs:
    """
    Print information about RPCs that were transmitted with TCP. The options
    --msglen, --rpc-start, and --rtt may be used to filter the RPCs to print.
    By default the RPCs are printed in order of start time, but that may be
    changed with the --sort option. The --sort option is a list of the
    column names Start, End, and Rtt; the RPCs will be sorted by each keyword
    in order before printing. If --verbose is specified then the packets from
    the selected RPCs are also printed.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeTcppackets')

        # "source dest" -> list of entries in tcp_rpcs whose client and
        # server fields match source and dest.
        self.rpcs = defaultdict(list)

        # "source dest" -> list of <time, sequence, length> tuples for
        # all of the recvmsg completions for this stream. Time is the time
        # when recvmsgc completed, sequence is the sequence number
        # just after the last one returned, and length is the number of
        # bytes returned.
        self.recvs = defaultdict(list)

    def tt_tcp_sendmsg(self, trace: dict[str, Any], t: float, core: int,
            source: str, dest: str, msg_length: int, sequence: int) -> None:
        global tcp_rpcs

        # Create a new entry in tcp_rpcs for this message. At this point
        # we don't have enough information to pair request and response
        # messages, so create separate "rpcs" for each, pretending all
        # messages are requests. The analyze method will combine requests
        # and responses into a single entry.
        rpc = {
            'client': source,
            'server': dest,
            'req_send': t,
            'req_length': msg_length,
            'req_seq': sequence,
            'req_end_seq': sequence + msg_length,
            'slot': slot,
            'req_pkts': [],
            'resp_pkts': []
        }
        if response:
            rpc['response'] = 1
        tcp_rpcs[f'{source} {dest} {sequence}'] = rpc
        self.rpcs[f'{source} {dest}'].append(rpc)

    def tt_tcp_recvmsg(self, trace: dict[str, Any], t: float, core: int,
            source: str, dest: str, msg_length: int, sequence: int) -> None:
        self.recvs[f'{source} {dest}'].append([t, sequence, msg_length])

    def del_rpc(self, rpc: dict[str, Any]) -> None:
        """
        Remove an entry from tcp_rpcs.
        msg:     Entry to remove (it's incomplete: describes either a
                 request or a response but not both)
        """
        global tcp_rpcs

        del tcp_rpcs[f"{rpc['client']} {rpc['server']} {rpc['req_seq']}"]

    def merge(self, request: dict[str, Any], response: dict[str, Any]) -> None:
        """
        Move information from an RPC that contains only a response to
        an RPC that currently contains only a request.
        request:      Entry in tcp_rpcs that describes a request message
        response:     Entry in tcp_repcs that describes the response
                      corresponding to request. This will be deleted.
        """
        request['resp_send'] = response['req_send']
        request['resp_seq'] = response['req_seq']
        request['resp_length'] = response['req_length']
        request['resp_end_seq'] = response['req_end_seq']
        request['resp_pkts'] = response['req_pkts']
        if 'req_recvd' in response:
            request['resp_recvd'] = response['req_recvd']
        self.del_rpc(response)

    def analyze(self) -> None:
        """
        Finish the creation of tcp_rpcs
        """
        global tcp_packets, tcp_rpcs

        # <source, dest> -> list of data packets (nonzero length) from
        # source to dest.
        stream_pkts = defaultdict(list)

        # Bucket TCP packets in the same way as self.messages.
        for pkt in tcp_packets.values():
            if pkt['length'] == 0:
                continue
            key = '%s %s' % (pkt['source'], pkt['dest'])
            stream_pkts[key].append(pkt)

        # Assign TCP packets to messages. Each iteration through this
        # loop processes a source-dest pair, working through messages
        # and packets in sequence order. A single packet could contain
        # parts of multiple messages.
        for key, rpcs in self.rpcs.items():
            rpcs.sort(key = lambda rpc: rpc['req_seq'])
            pkts = sorted(stream_pkts[key],
                    key = lambda pkt: pkt['seq_ack'])
            pkt_ix = 0

            for rpc in rpcs:
                rpc_start = rpc['req_seq']
                rpc_end = rpc['req_end_seq']
                while pkt_ix < len(pkts):
                    pkt = pkts[pkt_ix]
                    pkt_start = pkt['seq_ack']
                    pkt_end = pkt_start + pkt['length']
                    if pkt_end <= rpc_start:
                        pkt_ix += 1
                        continue
                    if pkt_start >= rpc_end:
                        break
                    rpc['req_pkts'].append(pkt)
                    if pkt_end <= rpc_end:
                        pkt_ix += 1
                    else:
                        break

        # Add req_gro times to RPCs.
        for key, rpcs in self.rpcs.items():
            rpcs.sort(key = lambda rpc: rpc['req_end_seq'])
            recvs = sorted(self.recvs[key], key = lambda t: t[1],
                    reverse = True)

            for rpc in rpcs:
                while recvs:
                    t, sequence, length = recvs[-1]
                    rpc_end = rpc['req_end_seq']
                    if sequence < rpc_end:
                        recvs.pop()
                        continue
                    if sequence - length < rpc_end:
                        rpc['req_recvd'] = t
                    break

        # Find matching pairs of request and response messages and merge
        # them into single (and complete) RPCs.
        for key, rpcs in list(self.rpcs.items()):
            # slot -> List of requests in the forward direction and responses
            # in the reverse direction for this slot and client-server pair,
            # sorted by sendmsg time.
            slot_rpcs = defaultdict(list)

            for rpc in rpcs:
                if 'response' in rpc:
                    continue;
                slot_rpcs[rpc['slot']].append(rpc)
            source, dest = key.split()
            for rpc in self.rpcs[f'{dest} {source}']:
                if not 'response' in rpc:
                    continue
                slot_rpcs[rpc['slot']].append(rpc)
            for rpcs in slot_rpcs.values():
                rpcs.sort(key = lambda msg: msg['req_send'])
                request = None
                for rpc in rpcs:
                    if 'response' in rpc:
                        if (request == None or
                                rpc['req_send'] <= request['req_send']):
                            # Unmatchable response
                            self.del_rpc(rpc)
                            continue
                        self.merge(request, rpc)
                        request = None
                    else:
                        if request != None:
                            # Unmatchable request
                            self.del_rpc(request)
                        request = rpc
                if request != None:
                    # Unmatchable trailing request
                    self.del_rpc(request)

    def output(self) -> None:
        global tcp_rpcs, options

        print('\n------------------')
        print('Analyzer: tcp_rpcs')
        print('------------------')

        if (options.msglen != None or options.rpc_start != None or
                options.rtt != None):
            print_rpcs = filter_tcp_rpcs(tcp_rpcs.values(),
                    msglen=options.msglen,
                    rpc_start=options.rpc_start,
                    rtt=options.rtt)
            print('%d TCP RPCs were selected using the following filters:' %
                    (len(print_rpcs)))
            if options.msglen:
                print('    --msglen     %s' % (options.msglen))
            if options.rpc_start:
                print('    --rpc-start  %s' % (options.rpc_start))
            if options.rtt:
                print('    --rtt        %s' % (options.rtt))
        else:
            print_rpcs = tcp_rpcs.values()
            print('There are %d TCP RPCs in the traces' % (len(print_rpcs)))

        sort_keys = options.sort
        if sort_keys == None:
            sort_keys = 'Start'
        for key in sort_keys.split():
            if key == 'Start':
                print_rpcs = sorted(print_rpcs, key = lambda rpc:
                        rpc['req_send'] if 'req_send' in rpc else 1e20)
            elif key == 'End':
                print_rpcs = sorted(print_rpcs, key = lambda rpc:
                        rpc['resp_recvd'] if 'resp_recvd' in rpc else 1e20)
            elif key == 'Rtt':
                print_rpcs = sorted(print_rpcs, reverse = True, key = lambda rpc:
                        rpc['resp_recvd'] - rpc['req_send']
                        if 'resp_recvd' in rpc and 'req_send' in rpc else 0)
            else:
                raise Exception('Unknown sort key \'%s\' for tcp_rpcs '
                        'analyzer' % (key))

        # Collect and print overall statistics about the RPCs.
        xmit = []
        net = []
        free = []
        softirq = []
        recv = []
        srvc = []
        rtt = []
        for rpc in print_rpcs:
            if rpc['req_pkts']:
                first_req_pkt = rpc['req_pkts'][0]
                last_req_pkt = rpc['req_pkts'][-1]
            else:
                first_req_pkt = []
                last_req_pkt = []
            if rpc['resp_pkts']:
                first_resp_pkt = rpc['resp_pkts'][0]
                last_resp_pkt = rpc['resp_pkts'][-1]
            else:
                first_resp_pkt = []
                last_resp_pkt = []
            if 'nic' in first_req_pkt:
                xmit.append(first_req_pkt['nic'] - rpc['req_send'])
            if 'nic' in first_resp_pkt:
                xmit.append(first_resp_pkt['nic'] - rpc['resp_send'])
            for pkt in itertools.chain(rpc['req_pkts'], rpc['resp_pkts']):
                if 'gro' in pkt and 'nic' in pkt:
                    net.append(pkt['gro'] - pkt['nic'])
                if 'free_tx_skb' in pkt and 'nic' in pkt:
                    free.append(pkt['free_tx_skb'] - pkt['nic'])
                if 'softirq' in pkt and 'gro' in pkt:
                    softirq.append(pkt['softirq'] - pkt['gro'])
            if 'softirq' in last_req_pkt and 'req_recvd' in rpc:
                recv.append(rpc['req_recvd'] - last_req_pkt['softirq'])
            if 'softirq' in last_resp_pkt and 'resp_recvd' in rpc:
                recv.append(rpc['resp_recvd'] - last_resp_pkt['softirq'])
            if 'req_recvd' in rpc and 'resp_send' in rpc:
                srvc.append(rpc['resp_send'] - rpc['req_recvd'])
            if 'req_send' in rpc and 'resp_recvd' in rpc:
                rtt.append(rpc['resp_recvd'] - rpc['req_send'])
        for l in [xmit, net, free, recv, srvc, rtt]:
            l.sort()

        print('\nOverall statistics about the selected RPCs. Most of these '
                'statistics')
        print('combine data from request messages and response messages.')
        print('Xmit:     Time from sendmsg until driver queued first '
                'packet for NIC')
        print('Net:      Time from NIC handoff to GRO receipt for packets')
        print('Free:     Time from when NIC received packet until packet '
                'was returned')
        print('          to Linux and freed')
        print('SoftIrq:  Time from when packet was received by GRO until it '
                'was received')
        print('          by SoftIRQ')
        print('Recv:     Time from SoftIRQ for last packet in a message '
                'until recvmsg completes')
        print('Srvc:     Time from recvmsg return on server until '
                'sendmsg for response')
        print('Rtt:      Total time from request sendmsg until recvmsg '
                'completes for response\n')

        print('               Min      P10      P50      P90      P99      Max      Avg')
        pctls = [0, 100, 500, 900, 990, 1000]
        print('Xmit      %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(xmit, p, '%.1f') for p in pctls] + [avg(xmit)]))
        print('Net       %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(net, p, '%.1f') for p in pctls] + [avg(net)]))
        print('Free      %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(free, p, '%.1f') for p in pctls] + [avg(free)]))
        print('SoftIrq   %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(softirq, p, '%.1f') for p in pctls] + [avg(softirq)]))
        print('Recv      %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(recv, p, '%.1f') for p in pctls] + [avg(recv)]))
        print('Srvc      %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(srvc, p, '%.1f') for p in pctls] + [avg(srvc)]))
        print('Rtt       %8s %8s %8s %8s %8s %8s %8.1f' % tuple(
                [print_pctl(rtt, p, '%.1f') for p in pctls] + [avg(rtt)]))

        # Print a summary line for each RPC.
        print('\nSummary information for each selected RPC:')
        print(print_tcp_rpcs(print_rpcs, header = True), end='')

        if options.verbose:
            first = True
            print('\nPackets from the selected RPCs (in the same RPC order as '
                    'above):')
            for rpc in print_rpcs:
                if not first:
                    print()
                print(print_pkts(rpc['req_pkts'], header=first), end='')
                print(print_pkts(rpc['resp_pkts'], header=False), end='')
                first = False

#------------------------------------------------
# Analyzer: tcpdelay
#------------------------------------------------
class AnalyzeTcpdelay:
    """
    Prints information about various delays in the transmission of
    TCP packets.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeTcppackets')

    def get_pkt_delays(self, pkt: dict[str, Any], delays: TypeToDo) -> None:
        """
        Extract delays from a TCP packet, add to lists in delays.
        """

        # Note: negative delays below are probably caused by retransmits;
        # ignore them.
        if 'xmit' in pkt:
            if ('nic' in pkt):
                delay = pkt['nic'] - pkt['xmit']
                if (delay >= 0):
                    delays['nic'].append(delay)
            if 'qdisc_xmit' in pkt:
                delay = pkt['qdisc_xmit'] - pkt['xmit']
                if (delay >= 0):
                    delays['qdisc'].append(delay)
        if 'nic' in pkt:
            if 'gro' in pkt:
                delay = pkt['gro'] - pkt['nic']
                if (delay >= 0):
                    delays['gro'].append(delay)
            if 'free_tx_skb' in pkt:
                delay = pkt['free_tx_skb'] - pkt['nic']
                if (delay >= 0):
                    delays['free'].append(delay)
        if 'free_tx_skb' in pkt and 'gro' in pkt:
                delay = pkt['gro'] - pkt['free_tx_skb']
                if (delay >= 0):
                    delays['net'].append(delay)
        if 'xmit' in pkt and 'gro' in pkt:
                delay = pkt['gro'] - pkt['xmit']
                if (delay >= 0):
                    delays['total'].append(delay)

    def output(self) -> None:
        global tcp_packets

        # Each of the following dictionaries holds lists of delays
        # experienced by TCP packets; each variable covers a different
        # range of packet lengths. The dictionary keys are:
        # nic:      Delay from 'xmit' to 'nic'
        # qdisc:    Delay from 'xmit' to 'qdisc_xmit' if 'qdisc_xmit' is
        #           present, else 0
        # gro:      Delay from 'nic' to 'gro'
        # free:     Delay from 'nic' to 'free_tx_skb'
        # net:      Delay from 'free_tx_skb' to 'gro'
        # total:    Delay from 'nic' to 'gro'
        short = defaultdict(list)
        medium = defaultdict(list)
        long = defaultdict(list)
        ack = defaultdict(list)

        short_limit = 1500
        medium_limit = 10000
        for pkt in tcp_packets.values():
            if not 'tso_length' in pkt:
                continue
            tso_length = pkt['tso_length']
            if tso_length == 0:
                self.get_pkt_delays(pkt, ack)
            elif tso_length <= short_limit:
                self.get_pkt_delays(pkt, short)
            elif tso_length <= medium_limit:
                self.get_pkt_delays(pkt, medium)
            else:
                self.get_pkt_delays(pkt, long)

        print('\n------------------')
        print('Analyzer: tcpdelay')
        print('------------------')
        print('Delays in the transmission of TCP packets (all times in usecs):')
        print('Xmit:     Time from udp_xmit call until driver queued packet for NIC')
        print('Qdisc:    Time from udp_xmit call until homa_qdisc released '
                'packet for')
        print('          transmission (deferred packets only)')
        print('Gro:      Time from when NIC received packet until GRO started '
                'processing')
        print('Free:     Time from when NIC received packet until packet was '
                'returned to Linux')
        print('          and freed (large values caused by queuing in NIC)')
        print('Net:      Slight underestimate of time from when NIC '
                'transmitted packet')
        print('          until GRO processing started (Gro - Free)')
        print('Total:    Time from udp_xmit call until GRO started processing')

        def print_pcts(delays: list[float]) -> None:
            if not delays:
                return '     0'
            delays.sort()
            return '%6d %6.1f %6.1f %6.1f %6.1f %6.1f %6.1f %6.1f' % (
                    len(delays), delays[0], delays[10*len(delays)//100],
                    delays[50*len(delays)//100], delays[90*len(delays)//100],
                    delays[99*len(delays)//100], delays[len(delays)-1],
                    sum(delays)/len(delays))
        print('\nPhase     Count    Min    P10    P50    P90    P99    Max    Avg')
        print('----------------------------------------------------------------')

        print('Data packets <= %d bytes:' % (short_limit))
        print('Xmit     %s' % print_pcts(short['nic']))
        print('Qdisc    %s' % print_pcts(short['qdisc']))
        print('Gro      %s' % print_pcts(short['gro']))
        print('Free     %s' % print_pcts(short['free']))
        print('Net      %s' % print_pcts(short['net']))
        print('Total    %s' % print_pcts(short['total']))

        print('\nData packets %d-%d bytes:' % (short_limit + 1, medium_limit))
        print('Xmit     %s' % print_pcts(medium['nic']))
        print('Qdisc    %s' % print_pcts(medium['qdisc']))
        print('Gro      %s' % print_pcts(medium['gro']))
        print('Free     %s' % print_pcts(medium['free']))
        print('Net      %s' % print_pcts(medium['net']))
        print('Total    %s' % print_pcts(medium['total']))

        print('\nData packets > %d bytes:' % (medium_limit))
        print('Xmit     %s' % print_pcts(long['nic']))
        print('Qdisc    %s' % print_pcts(long['qdisc']))
        print('Gro      %s' % print_pcts(long['gro']))
        print('Free     %s' % print_pcts(long['free']))
        print('Net      %s' % print_pcts(long['net']))
        print('Total    %s' % print_pcts(long['total']))

        print('\nAcks:')
        print('Xmit     %s' % print_pcts(ack['nic']))
        print('Qdisc    %s' % print_pcts(ack['qdisc']))
        print('Gro      %s' % print_pcts(ack['gro']))
        print('Free     %s' % print_pcts(ack['free']))
        print('Net      %s' % print_pcts(ack['net']))
        print('Total    %s' % print_pcts(ack['total']))

        # Print stats for P98-99 small packets
        p99 = defaultdict(list)
        delays = sorted(short['total'])
        if delays:
            min_delay = delays[98*len(delays)//100]
            max_delay = delays[99*len(delays)//100]
            for pkt in tcp_packets.values():
                if not 'tso_length' in pkt or not 'xmit' in pkt or not 'gro' in pkt:
                    continue
                if pkt['tso_length'] > short_limit:
                    continue
                delay = pkt['gro'] - pkt['xmit']
                if delay >= min_delay and delay <= max_delay:
                    self.get_pkt_delays(pkt, p99)

            print('\nP98-P99 packets <= %d bytes:' % (short_limit))
            print('Xmit     %s' % print_pcts(p99['nic']))
            print('Qdisc    %s' % print_pcts(p99['qdisc']))
            print('Gro      %s' % print_pcts(p99['gro']))
            print('Free     %s' % print_pcts(p99['free']))
            print('Net      %s' % print_pcts(p99['net']))
            print('Total    %s' % print_pcts(p99['total']))

        # Print stats for P98-99 medium packets
        p99 = defaultdict(list)
        delays = sorted(medium['total'])
        if delays:
            min_delay = delays[98*len(delays)//100]
            max_delay = delays[99*len(delays)//100]
            for pkt in tcp_packets.values():
                if not 'tso_length' in pkt or not 'xmit' in pkt or not 'gro' in pkt:
                    continue
                tso_length = pkt['tso_length']
                if tso_length <= short_limit or tso_length > medium_limit:
                    continue
                delay = pkt['gro'] - pkt['xmit']
                if delay >= min_delay and delay <= max_delay:
                    self.get_pkt_delays(pkt, p99)

            print('\nP98-P99 packets %d-%d bytes:' % (short_limit + 1, medium_limit))
            print('Xmit     %s' % print_pcts(p99['nic']))
            print('Qdisc    %s' % print_pcts(p99['qdisc']))
            print('Gro      %s' % print_pcts(p99['gro']))
            print('Free     %s' % print_pcts(p99['free']))
            print('Net      %s' % print_pcts(p99['net']))
            print('Total    %s' % print_pcts(p99['total']))

        # Print stats for P98-99 long packets
        p99 = defaultdict(list)
        delays = sorted(long['total'])
        if delays:
            min_delay = delays[98*len(delays)//100]
            max_delay = delays[99*len(delays)//100]
            for pkt in tcp_packets.values():
                if not 'tso_length' in pkt or not 'xmit' in pkt or not 'gro' in pkt:
                    continue
                tso_length = pkt['tso_length']
                if tso_length <= medium_limit:
                    continue
                delay = pkt['gro'] - pkt['xmit']
                if delay >= min_delay and delay <= max_delay:
                    self.get_pkt_delays(pkt, p99)

            print('\nP98-P99 packets > %d bytes:' % (medium_limit))
            print('Xmit     %s' % print_pcts(p99['nic']))
            print('Qdisc    %s' % print_pcts(p99['qdisc']))
            print('Gro      %s' % print_pcts(p99['gro']))
            print('Free     %s' % print_pcts(p99['free']))
            print('Net      %s' % print_pcts(p99['net']))
            print('Total    %s' % print_pcts(p99['total']))

        # Print stats for P98-99 acks
        p99 = defaultdict(list)
        delays = sorted(ack['total'])
        if delays:
            min_delay = delays[98*len(delays)//100]
            max_delay = delays[99*len(delays)//100]
            for pkt in tcp_packets.values():
                if not 'tso_length' in pkt or not 'xmit' in pkt or not 'gro' in pkt:
                    continue
                tso_length = pkt['tso_length']
                if tso_length != 0:
                    continue
                delay = pkt['gro'] - pkt['xmit']
                if delay >= min_delay and delay <= max_delay:
                    self.get_pkt_delays(pkt, p99)

            print('\nP98-P99 Acks')
            print('Xmit     %s' % print_pcts(p99['nic']))
            print('Qdisc    %s' % print_pcts(p99['qdisc']))
            print('Gro      %s' % print_pcts(p99['gro']))
            print('Free     %s' % print_pcts(p99['free']))
            print('Net      %s' % print_pcts(p99['net']))
            print('Total    %s' % print_pcts(p99['total']))

#------------------------------------------------
# Analyzer: tcppackets
#------------------------------------------------
class AnalyzeTcppackets:
    """
    Collects information about each TCP packet but doesn't generate any
    output. The data it collects is used by other analyzers.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        return

    def tt_tcp_xmit(self, trace: dict[str, Any], t: float, core: int,
            source: str, dest: str, data_bytes: int, seq_ack: int) -> None:
        global tcp_hdr_length

        tcp_pkt = get_tcp_packet(source, dest, data_bytes, seq_ack)
        # if 'xmit' in tcp_pkt:
        #     print('%9.3f: Duplicate TCP packet transmission on node %s (previous: %.3f)' % (t,
        #             trace['node'], tcp_pkt['xmit']))
        node = trace['node']
        tcp_pkt['xmit'] = t
        tcp_pkt['xmit2'] = t
        tcp_pkt['tso_length'] = data_bytes
        tcp_pkt['tx_node'] = node
        tcp_pkt['tx_core'] = core
        set_tcp_ip_node(source, node)

    def tt_tcp_qdisc(self, trace: dict[str, Any], t: float, core: int,
            source: str, dest: str, data_bytes: int, seq_ack: int) -> None:
        tcp_pkt = get_tcp_packet(source, dest, data_bytes, seq_ack)
        node = trace['node']
        tcp_pkt['qdisc_xmit'] = t
        tcp_pkt['xmit2'] = t
        tcp_pkt['tso_length'] = data_bytes
        tcp_pkt['tx_node'] = node
        set_tcp_ip_node(source, node)

    def tt_tcp_nic(self, trace: dict[str, Any], t: float, core: int,
            source: str, dest: str, data_bytes: int, seq_ack: int) -> None:
        tcp_pkt = get_tcp_packet(source, dest, data_bytes, seq_ack)
        node = trace['node']
        tcp_pkt['nic'] = t
        tcp_pkt['tso_length'] = data_bytes
        tcp_pkt['tx_node'] = node
        tcp_pkt['nic_core'] = core
        set_tcp_ip_node(source, node)

    def tt_tcp_free(self, trace: dict[str, Any], t: float, core: int,
            source: str, dest: str, data_bytes: int, seq_ack: int,
            qid: int) -> None:
        tcp_pkt = get_tcp_packet(source, dest, data_bytes, seq_ack)
        node = trace['node']
        tcp_pkt['free_tx_skb'] = t
        tcp_pkt['tso_length'] = data_bytes
        tcp_pkt['tx_qid'] = qid
        tcp_pkt['tx_node'] = node
        set_tcp_ip_node(source, node)

    def tt_tcp_gro(self, trace: dict[str, Any], t: float, core: int,
            source: str, dest: str, data_bytes: int, seq_ack: int) -> None:
        global tcp_hdr_length

        tcp_pkt = get_tcp_packet(source, dest, data_bytes, seq_ack)
        node = trace['node']
        tcp_pkt['length'] = data_bytes
        tcp_pkt['gro'] = t
        tcp_pkt['rx_node'] = node
        set_tcp_ip_node(dest, node)

    def tt_tcp_softirq(self, trace: dict[str, Any], t: float, core: int,
            source: str, dest: str, data_bytes: int, seq_ack: int) -> None:
        global tcp_hdr_length

        tcp_pkt = get_tcp_packet(source, dest, data_bytes, seq_ack)
        node = trace['node']
        tcp_pkt['length'] = data_bytes
        tcp_pkt['softirq'] = t
        tcp_pkt['rx_node'] = node
        set_tcp_ip_node(dest, node)

    def analyze(self) -> None:
        """
        This method post-processes all of the TCP packets to fill in missing
        fields.
        """
        global tcp_packets

        # <source, dest> -> list of data packets (nonzero length) from
        # source to dest, where source and dest come from fields in packets
        # with the same name.
        stream_pkts = defaultdict(list)

        # Pass 1: divide data packets into buckets for unidirectional
        # streams, and also fill in a fiew fields.
        for pkt in tcp_packets.values():
            if not pkt['tx_node']:
                node = get_tcp_node(pkt['source'])
                if node != None:
                    pkt['tx_node'] = node
            if not pkt['rx_node']:
                node = get_tcp_node(pkt['source'])
                if node != None:
                    pkt['rx_node'] = node
            if not 'length' in pkt:
                if not 'tso_length' in pkt:
                    print('No tso_length in packet: %s' % (pkt))
                pkt['length'] = pkt['tso_length']

            if pkt['length'] == 0:
                continue
            stream_pkts[f"{pkt['source']} {pkt['dest']}"].append(pkt)

        # Pass 2: process the packets in a stream in sequence order, in
        # order to copy information from a source TSO packet into each of
        # the segments generated from it.
        for pkts in stream_pkts.values():
            tso_pkt = None
            tso_end = None
            for pkt in sorted(pkts, key = lambda pkt: pkt['seq_ack']):
                if 'tso_length' in pkt:
                    tso_pkt = pkt
                    tso_end = pkt['seq_ack'] + pkt['tso_length']
                    continue
                if tso_pkt == None or pkt['seq_ack'] >= tso_end:
                    continue
                tso_pkt['segments'].append(pkt)
                for field in ['xmit', 'qdisc_xmit', 'xmit2', 'tx_qid',
                        'nic', 'free_tx_skb']:
                    if field in tso_pkt:
                        pkt[field] = tso_pkt[field]

#------------------------------------------------
# Analyzer: temp
#------------------------------------------------
class AnalyzeTemp:
    """
    This analyzer is used to implement temporary checks used during
    debugging. Consult the code to see what it does right now.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeRpcs')

    def output(self) -> None:
        global rpcs, ip_to_node

        node_events = defaultdict(list)

        events = []
        for rpc in rpcs.values():
            if not rpc['nic_data_pkts']:
                continue
            if not 'out_length' in rpc:
                continue
            pkt = rpc['nic_data_pkts'][0]
            if not 'tx_node' in pkt:
                continue
            tx_node = pkt['tx_node']
            offset = pkt['offset']
            start = pkt['nic'] if offset == 0 else traces[tx_node]['first_time']
            pkt = rpc['nic_data_pkts'][-1]
            if pkt['offset'] + pkt['tso_length'] >= rpc['out_length']:
                end = pkt['nic']
            else:
                end = traces[tx_node]['last_time']
            if start != end:
                node_events[tx_node].append([start, 'start', rpc])
                node_events[tx_node].append([end, 'end', rpc])

        for node in get_sorted_nodes():
            events = node_events[node]
            events.sort(key = lambda t: t[0])
            print('\n%s:' % (node))
            print('Time              Id       Peer  Event Active  Length')
            active = 0
            for t, type, rpc in events:
                if 'peer' in rpc and rpc['peer'] in ip_to_node:
                    peer = ip_to_node[rpc['peer']]
                else:
                    peer = ''
                length = rpc['out_length'] if 'out_length' in rpc else '??'
                if type == 'start':
                    active += 1
                elif type == 'end':
                    active -= 1
                else:
                    raise Exception('Unknown type %s' % (type))
                print('%9.3f %10d %10s %6s   %4d %7s' % (
                        t, rpc['id'], peer, type, active, length))

#------------------------------------------------
# Analyzer: temp2
#------------------------------------------------
class AnalyzeTemp2:
    """
    This analyzer is used to implement temporary checks used during
    debugging. Consult the code to see what it does right now.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')
        # dispatcher.interest('AnalyzeTcppackets')
        require_options('temp2', 'sort')

    def output(self) -> None:
        '''
        Analyze traffic between nodes that are on different switches, to
        track down slow performance for this traffic.
        '''
        global packets

        # Find all the packets that were sent from switch expt4 to expt5.
        # Also generate a list of interesting events for the selected
        # packets (nic, free, gro).
        expt4_nodes = {}
        for node in [1, 4, 8, 9, 10, 16, 17, 18, 24, 28, 32, 36, 43, 46, 47]:
            expt4_nodes['node%d' % node] = 1

        # Packets sent from expt4 to expt5.
        xpkts = []

        # List of [time, event, pkt], where event is one of 'nic', 'free', and
        # 'gro', time is the time when that event occurred, and pkt is the
        # full packet.
        events = []

        # Node -> largest free -> nic delay for packets that arrived on
        # that node with begin <= t <= end
        # begin = 26700
        # end = 27410
        # watch_node = 'node34'
        begin = 19000
        end = 19600
        watch_node = 'node26'
        max_delay = defaultdict(lambda: 0)

        for pkt in packets.values():
            if not 'tx_node' in pkt or not 'rx_node' in pkt:
                continue
            if not 'nic' in pkt or not 'gro' in pkt or not 'free_tx_skb' in pkt:
                continue
            rx_node = pkt['rx_node']
            if not pkt['tx_node'] in expt4_nodes or rx_node in expt4_nodes:
                continue
            xpkts.append(pkt)
            events.append([pkt['nic'], 'nic', pkt])
            events.append([pkt['free_tx_skb'], 'free', pkt])
            gro = pkt['gro']
            events.append([gro, 'gro', pkt])
            if gro >= begin and gro <= end and pkt['offset'] == 0 and pkt['length'] < 5000:
                delay = gro - pkt['free_tx_skb']
                if delay > max_delay[rx_node]:
                    max_delay[rx_node] = delay

        print('Worst-case delay experienced by each node for short incoming packets')
        print('with %d <= gro <= %d:' % (begin, end))
        print('Node         Max_Delay (usec)')
        for node, delay in sorted(max_delay.items(), reverse=True, key = lambda t: t[1]):
            print(' %-9s     %6.1f' % (node, delay))

        # Total bytes that have been passed to the NIC but not received.
        nic_backlog = 0

        # Total bytes that have been freed but not received.
        free_backlog = 0

        # Total bytes received in current interval.
        received = 0

        # Total bytes received on node 15 in the current interval.
        received15 = 0

        # Total bytes handed off to NICs in the current interval.
        sent = 0

        # free_backlog bytes that are destined for node15.
        backlog15 = 0

        # Largest delay from free to gro for any packet with gro in the
        # current interval.
        max_free_gro = 0

        # Node -> time of most recent arrival in GRO from a node on the
        # the expt4 switch.
        last_gro = defaultdict(lambda: None)

        # List of <t, node, gap> for long gaps between GRO arrivals on
        # a node. t is the time when GRO occurred, node is the node where
        # the gap occurred, gap is the time since the last GRO from an expt4
        # node.
        gro_gaps = []

        # Analyze the events and print information for each interval.
        events.sort(key = lambda t: t[0])
        interval_end = (math.ceil(events[0][0] / options.interval) *
                    options.interval)
        last_start = get_last_start()
        print('\nInterval data for packets passing from expt4 to expt5:')
        print('Time:      End of interval')
        print('NicBklg:   KB of data that have been handed off to NICs on '
                'expt4 but not yet')
        print('           received by GRO on expt5')
        print('FreeBklg:  KB of data that have been returned after transmission '
                'on expt4 but not')
        print('           yet received by GRO on expt5')
        print('NicGbps:   Rate of traffic from expt4 to expt5 handed off to '
                    'NIC in interval')
        print('GroGbps:   Rate of traffic from expt4 to expt5 received by '
                    'GRO in interval')
        print('BklgX:     KB of data from expt4 to %s in packets returned '
                'after transmission' % (watch_node))
        print('           but not yet received by GRO')
        print('MaxDelay:  Maximum time from free_tx_skb to gro for any packet '
                'processed by GRO')
        print('           in the interval')
        print('GbpsX:     Rate at which %s processed packets coming from expt4 '
                    'in GRO' % (watch_node))
        print('\nTime      NicBklg   FreeBklg  NicGbps GroGbps  BklgX  MaxDelay  GbpsX')
        for t, event, pkt in events:
            while t >= interval_end:
                # For plotting, ignore intervals where we don't have
                # trace data for all nodes.
                if True or t > last_start:
                    # Print interval data.
                    print('%8.1f   %6.0f     %6.0f   %6.1f  %6.1f  %6.0f  %7.1f  %6.1f' % (
                            interval_end, nic_backlog * 1e-3,
                            free_backlog * 1e-3,
                            (sent * 8 / options.interval) * 1e-3,
                            (received * 8 / options.interval) * 1e-3,
                            backlog15 * 1e-3, max_free_gro,
                            (received15 * 8 / options.interval) * 1e-3,))
                sent = 0
                received = 0
                received15 = 0
                max_free_gro = 0
                interval_end += options.interval

            length = pkt['length']
            rx_node = pkt['rx_node']
            if event == 'nic':
                nic_backlog += length
                sent += length
            elif event == 'free':
                if t < pkt['gro']:
                    free_backlog += length
                    if pkt['rx_node'] == watch_node:
                        backlog15 += length
            elif event == 'gro':
                received += length
                if rx_node == watch_node:
                    received15 += length
                nic_backlog -= length
                if t > pkt['free_tx_skb']:
                    free_backlog -= length
                    if rx_node == watch_node:
                        backlog15 -= length
                delay = t - pkt['free_tx_skb']
                if delay > max_free_gro and pkt['priority'] == 7:
                    max_free_gro = delay
                last = last_gro[rx_node]
                if last != None and t - last > 200:
                    gro_gaps.append([t, rx_node, t - last])
                last_gro[rx_node] = t

        print('\nLong GRO gaps that passed from expt4 to expt5:')
        print('Gap        Node              Time')
        for t, node, gap in sorted(gro_gaps, key=lambda t: t[2], reverse=True):
            if node in expt4_nodes:
                node += '*'
            print(' %6.1f   %-10s %9.3f' % (gap, node, t))

        # Node -> list of GRO times for packets that came from within the
        # node's switch.
        node_gros = defaultdict(list)
        for pkt in packets.values():
            if not 'gro' in pkt or not 'tx_node' in pkt or not 'rx_node' in pkt:
                continue
            tx_node = pkt['tx_node']
            rx_node = pkt['rx_node']
            if tx_node in expt4_nodes:
                if not rx_node in expt4_nodes:
                    continue
            else:
                if rx_node in expt4_nodes:
                    continue
            node_gros[rx_node].append(pkt['gro'])
        gro_gaps = []
        for node in get_sorted_nodes():
            gros = sorted(node_gros[node])
            for i in range(1, len(gros)):
                gap = gros[i] - gros[i-1]
                if gap > 50:
                    gro_gaps.append([gros[i], node, gap])
        print('\nLong GRO gaps within a switch:')
        print('Gap        Node              Time')
        for t, node, gap in sorted(gro_gaps, key=lambda t: t[2], reverse=True)[0:50]:
            if node in expt4_nodes:
                node = node + '*'
            print(' %6.1f   %-10s %9.3f' % (gap, node, t))

        # print('\nRaw packets (%d), sorted by %s:' % (len(xpkts), options.sort))
        # sort_pkts(xpkts, options.sort)
        # print(print_pkts(xpkts), end='')

        print('\nPackets to %s, sorted by %s:' % (watch_node, options.sort))
        watch_node_pkts = [pkt for pkt in xpkts if pkt['rx_node'] == watch_node]
        print(print_pkts(watch_node_pkts), end='')

#------------------------------------------------
# Analyzer: temp3
#------------------------------------------------
class AnalyzeTemp3:
    """
    This analyzer is used to implement temporary checks used during
    debugging. Consult the code to see what it does right now.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeTcppackets')

    def print_gaps(self, events: list[dict[str, Any]]) -> None:
        '''
        Process a list of events and print results.
        events:  A list of [time, event, pkt]; see events snd xevents below.
        '''

        # Node -> start time for that node: either the most recent GRO time
        # for the node, or the most recent time when the number of inbound
        # packets went from 0 to 1, whichever is latest.
        node_start = defaultdict(lambda: None)

        # Node -> number of packets inbound for the node (nic
        # has occurred but not gro).
        node_active = defaultdict(lambda: 0)

        # Node -> number of inbound packets at the most recent start time.
        node_start_active = {}

        # Node -> number of new packets passed to the NIC for the node since
        # node_start.
        node_xmits_in_gap = defaultdict(lambda: 0)

        # List of [t, node, gap, start_active, xmits_in_gap] for long GRO gaps:
        # t:              Time when GRO received a packet to end the gap.
        # node:           Node that received the packet.
        # gap:            Length of the gap (usecs).
        # start_active:   Number of inbound packets when gap started.
        # xmits_in_gap:   Number of new packets passed to nic during gap.
        gaps = []

        for t, event, pkt in sorted(events, key=lambda t: t[0]):
            node = pkt['rx_node']
            if event == 'nic':
                node_active[node] += 1
                if node_active[node] == 1:
                    node_start[node] = t
                    node_start_active[node] = 1
                    node_xmits_in_gap[node] = 0
                else:
                    node_xmits_in_gap[node] += 1
            elif event == 'gro':
                if node_start[node] != None:
                    gap = t - node_start[node]
                    if gap > 20:
                        gaps.append([t, node, gap, node_start_active[node],
                                node_xmits_in_gap[node]])
                node_active[node] -= 1
                if node_active[node] == 0:
                    node_start[node] == None
                else:
                    node_start[node] = t
                    node_start_active[node] = node_active[node]
                    node_xmits_in_gap[node] = 0

        # Print out the largest gaps.
        print('Gap          Time  Node      StartActive  GapXmits')
        gaps.sort(key=lambda t: t[2], reverse=True)
        for t, node, gap, start_active, gap_xmits in gaps[:50]:
            print('%6.1f  %9.3f  %-10s      %5d     %5d' % (gap, t, node,
                    start_active, gap_xmits))

    def output(self) -> None:
        '''
        Look for long gaps where a node has incoming packets, but no
        packets arrive from other nodes on the same switch (or on the
        other switch)
        '''
        global packets

        expt4_nodes = {}
        for node in [1, 4, 8, 9, 10, 16, 17, 18, 24, 28, 32, 36, 43, 46, 47]:
            expt4_nodes['node%d' % node] = 1

        # List of [time, event, pkt] for packets that don't only involve
        # one switch. Event is 'nic' or 'gro', time is the time when that
        # event occurred, and pkt is the full packet.
        events = []

        # Same as events except for packets that cross from one switch to
        # another.
        xevents = []

        alive = [0, 0]
        for pkt in itertools.chain(packets.values(), tcp_packets.values()):
            if not 'tx_node' in pkt or not 'rx_node' in pkt:
                drop[0] += 1
                continue
            else:
                alive[0] += 1
            if not 'gro' in pkt or not 'nic' in pkt:
                continue
            else:
                alive[1] += 1
            rx_node = pkt['rx_node']
            selected_list = events
            if pkt['tx_node'] in expt4_nodes:
                if not pkt['rx_node'] in expt4_nodes:
                    selected_list = xevents
            elif pkt['rx_node'] in expt4_nodes:
                    selected_list = xevents
            selected_list.append([pkt['nic'], 'nic', pkt])
            selected_list.append([pkt['gro'], 'gro', pkt])
        print('alive: %s' % (alive))

        print('Largest gaps for packets within a switch:')
        self.print_gaps(events)
        print('\nLargest gaps for packets that cross between switches:')
        self.print_gaps(xevents)

#------------------------------------------------
# Analyzer: timeline
#------------------------------------------------
class AnalyzeTimeline:
    """
    Prints a timeline showing how long it takes for RPCs to reach various
    interesting stages on both clients and servers. Most useful for
    benchmarks where all RPCs are the same size.
    """
    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzeRpcs')

        # event -> string message to print for that event on the client.
        self.client_msgs = {
            'first_data_xmit':        'first request packet to IP',
            'first_data_nic':         'first request packet to NIC',
            'first_grant_softirq':    'softirq gets first grant',
            'last_data_nic':          'last request packet to NIC',
            'first_gro':              'gro gets first response packet',
            'first_softirq':          'softirq gets first response pkt',
            'first_grant_xmit':       'first grant to IP',
            'first_grant_nic':        'first grant to NIC',
            'last_gro':               'gro gets last response packet',
            'recvmsg_done':           'homa_recvmsg returns response',
            'copy_out_start':         'started copying to user space',
            'copy_out_done':          'finished copying to user space',
            'copy_in_done':           'finished copying req into pkts',
        }

        # event -> string message to print for that event on the server.
        self.server_msgs = copy.deepcopy(self.client_msgs)
        self.server_msgs['first_gro'] =       'gro gets first request packet'
        self.server_msgs['first_softirq'] =   'softirq gets first request pkt'
        self.server_msgs['last_gro'] =        'gro gets last request packet'
        self.server_msgs['recvmsg_done'] =    'homa_recvmsg returns request'
        self.server_msgs['sendmsg_response'] ='homa_sendmsg response'
        self.server_msgs['first_data_xmit'] = 'first response packet to IP'
        self.server_msgs['first_data_nic'] =  'first response packet to NIC'
        self.server_msgs['last_data_nic'] =   'last response packet to NIC'

        return

    def add_pkt_event(self, events: list[list[Any]], event: str,
            pkts: list[dict[str, Any]], index: int, field: str) -> None:
        """
        Adds an event to a list of events if the necessary information is
        available (it may be missing, e.g., if NIC events weren't traced).
        events:  List of <event, time> tuples (see get_events); the new
                 event is appended here.
        event:   Name of the event to add.
        pkts:    List of packets (e.g. an RPC's send_data_pkts).
        index:   Index in pkts of the packet whose time is desired
                 (e.g. 0 for the first packet or -1 for the last).
        field:   Name of the field in the packet that holds the event
                 time (e.g. 'nic').
        """

        if pkts and field in pkts[index]:
            events.append([event, pkts[index][field]])

    def add_rpc_event(self, events: list[list[Any]], event: str,
            rpc: dict[str, Any], field: str) -> None:
        """
        Adds an event to a list of events if the RPC contains the
        necessary information.
        events:  List of <event, time> tuples (see get_events); the new
                 event is appended here.
        event:   Name of the event to add.
        rpc:     RPC that may contain information about the event.
        field:   Name of the field in rpc that holds the event time.
        """

        if field in rpc:
            events.append([event, rpc[field]])

    def get_events(self, rpc: dict[str, Any]) -> list[list[Any]]:
        """
        Extracts from rpc all relevaent events for one side of an RPC (can
        be either client or server); returns a list of <event, time> tuples
        where event is an event name and time is the absolute time when
        that event occurred. Events for which no information is available
        are omitted.
        """

        result = []
        self.add_pkt_event(result, 'first_data_xmit', rpc['send_data_pkts'],
                0, 'xmit')
        self.add_pkt_event(result, 'first_data_nic', rpc['send_data_pkts'],
                0, 'nic')
        self.add_pkt_event(result, 'first_grant_softirq',
                rpc['softirq_grant_pkts'], 0, 'softirq')
        self.add_pkt_event(result, 'last_data_nic', rpc['send_data_pkts'],
                -1, 'nic')
        self.add_pkt_event(result, 'first_gro', rpc['gro_data_pkts'], 0,
                'gro')
        self.add_pkt_event(result, 'first_softirq', rpc['softirq_data_pkts'],
                0, 'softirq')
        self.add_pkt_event(result, 'first_grant_xmit', rpc['send_grant_pkts'],
                0, 'xmit')
        self.add_pkt_event(result, 'first_grant_nic', rpc['send_grant_pkts'],
                0, 'nic')
        self.add_pkt_event(result, 'last_gro', rpc['gro_data_pkts'], -1,
                'gro')
        self.add_rpc_event(result, 'recvmsg_done', rpc, 'recvmsg_done')

        # Handle events that are unique to the server side
        if rpc['id'] & 1:
            self.add_rpc_event(result, 'sendmsg_response', rpc, 'sendmsg')

        return result

    def get_extra_events(self, rpc: dict[str, Any]) -> list[list[Any]]:
        """
        Similar to get_events, but collects additional events to be
        displayed separately from the main events (e.g. copying data).
        """

        result = []
        self.add_rpc_event(result, 'copy_in_done', rpc, 'copy_in_done')
        self.add_rpc_event(result, 'copy_out_start', rpc, 'copy_out_start')
        self.add_rpc_event(result, 'copy_out_done', rpc, 'copy_out_done')
        return result

    def accumulate_times(self, events: list[list[Any]], start: float,
            times: TypeToDo) -> None:
        """
        Add information from the events argument to the times argument.
        events:  Event list of the form returned by get_events for an
                 RPC.
        start:   Starting time for the RPC.
        times:   Dictionary with the structure of client_times (see below);
                 event information gets added here.
        """

        events.sort(key=lambda t: t[1])
        prev_time = start
        for event, t in events:
            time_entry = times[event]
            time_entry[0].append(t - start)
            time_entry[1].append(t - prev_time)
            prev_time = t

    def print_events(self, times: TypeToDo, msgs: dict[str, str]) -> None:
        """
        Print timing information.
        times: Dictionary with the structure of client_times (see below);
               contains timing information for various events.
        msgs:  Event name -> description of that event, for printing.
        """

        # List of <event, avg, P90, delta, deltaP90>, where event is
        # an event name, avg and P90 give average/P90 values for the
        # event's time relative to RPC start, and delta/deltaP90 do the
        # same for the event's time relative to the previous event.
        events = []

        # Aggregate the information for each event.
        for name, times in times.items():
            sorted_times = sorted(times[0])
            sorted_deltas = sorted(times[1])
            events.append([name, sum(sorted_times)/len(sorted_times),
                    sorted_times[len(sorted_times)*9//10],
                    sum(sorted_deltas)/len(sorted_deltas),
                    sorted_deltas[len(sorted_deltas)*9//10]])

        # Print the events in order of median time from RPC start.
        events.sort(key=lambda t: t[1])
        for name, avg, p90, delta, delta_p90 in events:
            print('%-32s Avg %7.1f us (+%7.1f us)  P90 %7.1f us (+%7.1f us)' %
                    (msgs[name], avg, delta, p90, delta_p90))

    def output(self) -> None:
        global rpcs
        num_rpcs = 0

        print('\n-------------------')
        print('Analyzer: timeline')
        print('-------------------')

        # event name -> <times, deltas> where time and deltas are lists
        # containing one element for each RPC where that client event
        # occurred. Time is the time of the event relative to the RPC
        # start, and delta is the elapsed time between the previous event
        # for the RPC and this one.
        client_times = defaultdict(lambda: [[], []])

        # Same meaning as client_times, except for server side.
        server_times = defaultdict(lambda: [[], []])

        # Same meaning, but with auxiliary data (copying to/from user space)
        client_extra_times = defaultdict(lambda: [[], []])
        server_extra_times = defaultdict(lambda: [[], []])

        # Loop over all the client-side RPCs to collect statistics.
        for id, crpc in rpcs.items():
            if id & 1:
                continue

            # Make sure that we have a matching and complete pair of
            # client-side and server-side RPCs.
            if not ((id^1) in rpcs):
                continue
            srpc = rpcs[id^1]
            if (not 'sendmsg' in crpc) or (not 'recvmsg_done' in crpc):
                continue
            if ((not crpc['gro_data_pkts']) or
                    (crpc['gro_data_pkts'][0]['offset'] != 0) or
                    (not crpc['send_data_pkts'])):
                continue
            if ((not 'sendmsg' in srpc) or (not 'recvmsg_done' in srpc) or
                    (not srpc['gro_data_pkts']) or
                    (srpc['gro_data_pkts'][0]['offset'] != 0) or
                    (not srpc['send_data_pkts'])):
                continue
            num_rpcs += 1
            start = crpc['sendmsg']
            self.accumulate_times(self.get_events(crpc), start, client_times)
            self.accumulate_times(self.get_extra_events(crpc), start,
                    client_extra_times)
            self.accumulate_times(self.get_events(srpc), start, server_times)
            self.accumulate_times(self.get_extra_events(srpc), start,
                    server_extra_times)

        print('\nTimeline for clients (%d RPCs):\n' % (num_rpcs))
        self.print_events(client_times, self.client_msgs)
        print('')
        self.print_events(client_extra_times, self.client_msgs)
        print('\nTimeline for servers (%d RPCs):\n' % (num_rpcs))
        self.print_events(server_times, self.server_msgs)
        print('')
        self.print_events(server_extra_times, self.server_msgs)

#------------------------------------------------
# Analyzer: torqs
#------------------------------------------------
class AnalyzeTorqs:
    """
    Generate graphs showing the amount of data queued in switch downlinks.
    More precisely, the graphs show data that is known to have been transmitted
    by the source (the buffers have been returned to Linux) but has not been
    seen by GRO on the destination. Thus it could include some data that
    is still in-flight through the network or has been received but not yet
    processed by GRO. Requires the --plot option. The --interval option can
    be used to change the granularity at which data is plotted.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeTcppackets')
        dispatcher.interest('AnalyzeRpcs')
        require_options('torqs', 'plot')

    def output(self) -> None:
        global packets, grants, tcp_packets, options, traces

        # List of <time, event, bytes, packet> records, eventually sorted
        # by the 'time' field:
        # time:      Time of event.
        # event:     What happened at time: 'enqueue' (estimate of when the
        #            packet was enqueued at the switch downlink; actually,
        #            the 'free_tx_skb' time for the packet) or 'dequeue'
        #            (time when packet was processed by GRO).
        # bytes:     Total length of the packet in bytes, including headers.
        # packet:    Information about the packet (a record from either
        #            packets or tcp_packets).
        events = []

        # Statistics about current state of the world (updated as events
        # are scanned). Keys are node names or 'total', values are total
        # number of bytes currently queued for that node (or all nodes, for
        # 'total').
        queued = defaultdict(lambda: 0)

        # Statistics about unscheduled Homa bytes that are queued (updated as
        # events are scanned). Keys are node names or 'total', values are
        # unscheduled bytes currently queued for that node (or all nodes,
        # for 'total').
        unsched_queued = defaultdict(lambda: 0)

        # Keys are node names or 'total', values are TCP bytes currently
        # queued for that node (or all nodes, for 'total'). Updated as
        # events are scanned.
        tcp_queued = defaultdict(lambda: 0)

        # Node -> Longest length ever seen for that node in @queued.
        max_queue = defaultdict(lambda: 0)

        # Largest value ever seen for @queued['total']
        max_total = 0

        # Create the list of events
        for pkt in itertools.chain(packets.values(), tcp_packets.values(),
                grants.values()):
            if pkt['rx_node'] == '':
                continue
            if not 'gro' in pkt or not 'free_tx_skb' in pkt:
                continue
            free = pkt['free_tx_skb']
            gro = pkt['gro']
            bytes = pkt_recv_length(pkt)
            if free < gro:
                events.append([pkt['free_tx_skb'], 'enqueue', bytes, pkt])
                events.append([pkt['gro'], 'dequeue', bytes, pkt])

        events.sort(key = lambda event: event[0])

        # List of interval end times, for plotting.
        interval_ends = []

        # node -> list of total kbytes queued for that node for each
        # time in interval_ends
        interval_queued = {}

        # node -> list of unscheduled Homa kbytes queued for that node for each
        # time in interval_ends
        interval_unsched = {}

        # node -> list of TCP kbytes queued for that node for each
        # time in interval_ends
        interval_tcp = {}

        # For each time in interval_ends, the total amount of data queued
        # for all nodes at that time.
        interval_total = []

        # For each time in interval_ends, the total amount of unscheduled
        # data queued for all nodes at that time.
        interval_total_unsched = []

        # For each time in interval_ends, the total amount of TCP data
        # queued across all nodes at that time.
        interval_total_tcp = []

        # True means there was some Homa data in the traces; false means
        # TCP only
        got_homa = False

        for node in get_sorted_nodes():
            interval_queued[node] = []
            interval_unsched[node] = []
            interval_tcp[node] = []

        # Scan events in time order to build plot datasets.
        interval_end = (math.ceil(events[0][0] / options.interval) *
                    options.interval)
        last_start = get_last_start()
        for t, event, bytes, pkt in events:
            while t >= interval_end:
                # For plotting, ignore intervals where we don't have
                # trace data for all nodes (queue sizes will be underestimated
                # for those intervals).
                if t > last_start:
                    # Create a new interval for plots.
                    interval_ends.append(interval_end)
                    interval_total.append(queued['total'] * 1e-3)
                    interval_total_unsched.append(unsched_queued['total'] * 1e-3)
                    interval_total_tcp.append(tcp_queued['total'] * 1e-3)
                    for node in get_sorted_nodes():
                        interval_queued[node].append(queued[node] * 1e-3)
                        interval_unsched[node].append(unsched_queued[node] * 1e-3)
                        interval_tcp[node].append(tcp_queued[node] * 1e-3)
                interval_end += options.interval

            unsched = 0
            if pkt['type'] == 'data':
                got_homa = True
                rpc = rpcs[pkt['id']]
                if 'unsched' in rpc and pkt['offset'] < rpc['unsched']:
                    unsched = bytes
            tcp = 0
            if pkt['type'] == 'tcp':
                tcp = bytes

            node = pkt['rx_node']
            if event == 'enqueue':
                queued[node] += bytes
                if queued[node] > max_queue[node]:
                    max_queue[node] = queued[node]
                queued['total'] += bytes
                if queued['total'] > max_total:
                    max_total = queued['total']
                unsched_queued[node] += unsched
                unsched_queued['total'] += unsched
                tcp_queued[node] += tcp
                tcp_queued['total'] += tcp
            elif event == 'dequeue':
                queued[node] -= bytes
                queued['total'] -= bytes
                unsched_queued[node] -= unsched
                unsched_queued['total'] -= unsched
                tcp_queued[node] -= tcp
                tcp_queued['total'] -= tcp

        # Generate time-series plots showing queues for each node and sums
        # across all nodes.
        x_max = get_last_time()
        y_max = max(max_queue.values()) * 1e-3
        nodes = get_sorted_nodes()
        fig, axes = plt.subplots(nrows = len(nodes) + 1, ncols = 1,
                sharex = False, figsize = [8, (1 + len(nodes)) * 2])
        show_tcp = len(tcp_packets) >= 0.01 * len(packets)
        ax = axes[0]
        ax.set_xlim(last_start, x_max)
        ax.set_xlabel('Time (μsecs)')
        ax.set_ylim(0, max_total * 1e-3)
        ax.set_ylabel('TOR Total (KB)')
        ax.grid(which="major", axis="y")
        if got_homa:
            ax.plot(interval_ends, interval_total, color=color_blue)
            ax.plot(interval_ends, list(map(add, interval_total_unsched,
                    interval_total_tcp)), color=color_red)
        ax.plot(interval_ends, interval_total_tcp, color=color_brown)
        for i in range(len(nodes)):
            node = nodes[i]
            ax = axes[i + 1]
            ax.set_xlim(last_start, x_max)
            ax.set_xlabel('Time (μsecs), %s' % node)
            ax.set_ylim(0, y_max)
            ax.set_ylabel('TOR Queues (KB)')
            ax.grid(which="major", axis="y")
            if got_homa:
                ax.plot(interval_ends, interval_queued[node], color=color_blue)
                ax.plot(interval_ends, list(map(add, interval_unsched[node],
                        interval_tcp[node])), color=color_red)
            ax.plot(interval_ends, interval_tcp[node], color=color_brown)
        legend_handles = [matplotlib.lines.Line2D([], [], color=color_blue,
                marker='o', linestyle='None', markersize=8,
                label='Total')]
        legend_handles.append(matplotlib.lines.Line2D([], [], color=color_red,
                marker='o', linestyle='None', markersize=8,
                label='Unsched'))
        legend_handles.append(matplotlib.lines.Line2D([], [],
                color=color_brown, marker='o', linestyle='None',
                markersize=8, label='TCP'))
        fig.legend(handles=legend_handles)
        plt.tight_layout()
        plt.savefig("%s/torqs.pdf" % (options.plot), bbox_inches='tight')

        print('\n---------------------')
        print('Analyzer: torqs')
        print('---------------------')
        print()
        print('Estimated buffer occupancy at TOR downlinks (packets that '
                'have been returned')
        print('to Linux on the source but not yet processed by GRO on the '
                'destination).')
        print('Note: numbers are based on buffer occupancies at the end of '
                '%.1f usec intervals' % (options.interval))
        print('except for AllMax, which considers all times, not just '
                'interval ends.')
        print('Node:     Destination node, or \'Total\' for sum across all '
                'downlinks')
        print('Tcp50:    50th percentile of TCP packets (KB)')
        print('Tcp90:    90th percentile of TCP packets (KB)')
        print('TcpMax:   Largest value seen for TCP packets (KB)')
        print('Unsch50:  50th percentile of unscheduled Homa packets (KB)')
        print('Unsch90:  90th percentile of unscheduled Homa packets (KB)')
        print('UnschMax: Largest value seen for unscheduled Homa packets (KB)')
        print('All50:    50th percentile of total for node (KB)')
        print('All90:    90th percentile of total for node (KB)')
        print('AllMax:   Largest value seen for node (KB)')
        print('\nNode        Tcp50  Tcp90 TcpMax Unsch50 Unsch90 UnschMax  All50  All90 AllMax')
        for node in get_sorted_nodes():
            tcp_sort = sorted(interval_tcp[node])
            unsched_sort = sorted(interval_unsched[node])
            total_sort = sorted(interval_queued[node])
            size = len(tcp_sort)
            print(' %-9s %6.0f %6.0f %6.0f  %6.0f  %6.0f   %6.0f %6.0f %6.0f %6.0f'
                    % (node, tcp_sort[size // 2], tcp_sort[size * 9 // 10],
                    tcp_sort[-1], unsched_sort[size // 2],
                    unsched_sort[size * 9 // 10], unsched_sort[-1],
                    total_sort[size // 2], total_sort[size * 9 // 10],
                    max_queue[node] * 1e-3))
        tcp_sort = sorted(interval_total_tcp)
        unsched_sort = sorted(interval_total_unsched)
        total_sort = sorted(interval_total)
        size = len(tcp_sort)
        print(' Total     %6.0f %6.0f %6.0f  %6.0f  %6.0f   %6.0f %6.0f %6.0f %6.0f'
                % (tcp_sort[size // 2], tcp_sort[size * 9 // 10], tcp_sort[-1],
                unsched_sort[size //2 ], unsched_sort[size * 9 // 10],
                unsched_sort[-1], total_sort[size // 2],
                total_sort[size * 9 // 10], max_total * 1e-3))

#------------------------------------------------
# Analyzer: txintervals
#------------------------------------------------
class AnalyzeTxintervals:
    """
    Computes statistics related to packet transmission over intervals,
    and generates one data file for each node showing interval data for
    that node. Requires the --data and --gbps options. Also uses the
    --interval option.  If --tx-qid is specified, then only packets transmitted
    via that qid will be considered.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        interval_analyzer = dispatcher.interest('AnalyzeIntervals')
        if options.tx_qid != None:
            interval_analyzer.restrict_qid(options.tx_qid)
        return

    def output(self) -> None:
        global intervals, options, traces

        print('\n---------------------')
        print('Analyzer: txintervals')
        print('---------------------')
        if options.data == None:
            print('--data option wasn\'t specified, so no output generated.')
            return
        print('See data files txintervals_*.dat in %s\n' % (options.data))

        print('Averages across all intervals for each node:')
        print('Node:        Name of node')
        print('Gbps:        Average rate of data passed to NIC')
        print('Reqs:        Average number of request messages that have been '
                'started but not')
        print('             fully transmitted')
        print('Resps:       Average number of response messages that have been '
                'started but not')
        print('             fully transmitted')
        print('QDisc:       Average KB of data in homa_qdisc')
        print('NQEst:       Average estimated NIC queue length, measured in '
                'μsecs to xmit')
        print('             (assumes the NIC can transmit at %.1f Gbps '
                '(--gbps option))' % (options.gbps))
        print('InNic:       Average KB of data that have been queued for the '
                'NIC but whose')
        print('             packets have not yet been returned after '
                'transmission')
        print('NicRx:       Average KB of data still in the NIC\'s possession '
                    'whose packets')
        print('             haven\'t been returned after transmission even '
                'though the data')
        print('            data has been received by the destination')
        print('GXmit:       Average KB of grants that have been sent by peer '
                    'but not yet')
        print('             received by GRO')
        print('GGro:        Average KB of grants that have been received by '
                'GRO but not')
        print('             yet received by SoftIRQ')
        print('TxGrt:       Average number of tx messages with bytes that have '
                    'been granted')
        print('             but not yet passed to NIC')
        print('GAvail:      Average KB of grants received by SoftIRQ but '
                    'data hasn\'t')
        print('             been passed to NIC yet')
        print('GNew:        Average KB of new grants received by SoftIRQ '
                    'during the interval')

        print('\nNode        Gbps  Reqs  Resps  QDisc  NQEst  InNic ', end='')
        print('NicRx GXmit  GGro TxGrt GAvail  Gnew')

        if options.tx_qid != None:
            qid_msg = ' (considers only transmit queue %d)' % (options.tx_qid)
        else:
            qid_msg = ''

        for node in get_sorted_nodes():
            f = open('%s/txintervals_%s.dat' % (options.data, node), 'w')
            f.write('# Node: %s\n' % (node))
            f.write('# Generated at %s.\n' %
                    (time.strftime('%I:%M %p on %m/%d/%Y')))
            f.write('# Statistics about message transmission from node ')
            f.write('%s over %d usec\n' % (node, options.interval))
            f.write('# intervals%s:\n' % (qid_msg))
            f.write('# Time:       End of the time interval\n')
            f.write('# Gbps:       Rate of data passed to NIC during '
                    'the interval\n')
            f.write('# TxKB:       KB of data passed to udp_xmit during '
                    'the interval\n')
            f.write('# RPCs:       Number of live client RPCs at the end '
                    'of the interval\n')
            f.write('# Reqs:       Request messages that have been started '
                    'but not fully\n')
            f.write('#             transmitted as of the end of the interval\n')
            f.write('# Resps:      Response messages that have been started '
                    'but not fully\n')
            f.write('#             transmitted as of the end of the interval\n')
            f.write('# Pkts:       Packets transmitted (forwarded by qdisc) '
                    'during the\n')
            f.write('#             interval\n')
            f.write('# QDisc:      KB of data that have been passed to '
                    'udp_xmit but not yet\n')
            f.write('#             passed to the NIC, as of the end of the '
                    'interval\n')
            f.write('# NicKB:      KB of data passed to NIC during the interval\n')
            f.write('# NQEst:      Estimate of NIC queue length at the end '
                    'of the interval,\n')
            f.write('#             measured in usecs to xmit (assumes the NIC '
                    'can transmit at\n')
            f.write('#             %.1f Gbps (--gbps option))\n' %
                    (options.gbps))
            f.write('# InNic:      KB of data that have been queued for the '
                    'NIC but whose packets\n')
            f.write('#             have not yet been returned after '
                    'transmission\n')
            f.write('# NicRx:      KB of data that are still in the NIC\'s '
                    'possession (their packets\n')
            f.write('#             haven\'t been returned after transmission) '
                    'even though the data\n')
            f.write('#             has been received by the destination, as '
                    'of the end of the\n')
            f.write('#             interval\n')
            f.write('# FreeKB:     KB of skb data freed after NIC notified '
                    'transmission complete\n')
            f.write('# MinFr:      Smallest p[\'free_tx_skb\'] - p[\'nic\'] for a '
                    'packet passed to\n')
            f.write('#             NIC in this interval\n')
            f.write('# MaxFr:      Largest p[\'free_tx_skb\'] - p[\'nic\'] for a '
                    'packet passed to\n')
            f.write('#             NIC in this interval\n')
            f.write('# MinGF:      Smallest p[\'gro\'] - p[\'free_tx_skb\'] '
                    'for any segment of a\n')
            f.write('#             packet passed to NIC in this interval\n')
            f.write('# MaxGF:      Largest p[\'gro\'] - p[\'free_tx_skb\'] '
                    'for any segment of a\n')
            f.write('#             packet passed to NIC in this interval\n')
            f.write('# GXmit:      KB of grants that have been sent by peer '
                    'but not yet\n')
            f.write('#             received by GRO\n')
            f.write('# GGro:       KB of grants that have been received by GRO '
                    'but not yet\n')
            f.write('#             received by SoftIRQ\n')
            f.write('# TxGrt:      Number of tx messages with bytes that have '
                    'been granted\n')
            f.write('#             but not yet passed to NIC\n')
            f.write('# GAvail:     KB of grants that have been received by '
                    'SoftIRQ but data hasn\'t\n')
            f.write('#             been passed to NIC yet\n')
            f.write('# GNew:       KB of new grants received by SoftIRQ '
                    'during the interval\n')

            f.write('\n#   Time   Gbps  TxKB  RPCs   Reqs  Resps')
            f.write(' Pkts Qdisc NicKB NQEst InNic NicRx FreeKB')
            f.write('  MinFr  MaxFr  MinGF  MaxGF')
            f.write(' GXmit  GGro TxGrt GAvail   GNew\n')
            total = 0
            for interval in intervals[node]:
                if not 'tx_bytes' in interval:
                    interval['tx_bytes'] = 0
                    # print('Bogus interval: %s' % (interval))
                    # print('Trace: %s' % (traces[node]))
                gbps = interval['tx_nic_bytes'] * 8 / (options.interval * 1000)
                total += gbps
                f.write('%8.1f %6.1f %5.0f %5d  %5d  %5d' %
                        (interval['time'], gbps,
                        interval['tx_bytes'] * 1e-3,
                        interval['rpcs_live'],
                        interval['tx_live_req'],
                        interval['tx_live_resp']))
                f.write(' %4d %5.0f %5.0f %5.1f %5.0f %5.0f  %5.0f' % (
                        interval['tx_pkts'], interval['tx_qdisc'] * 1e-3,
                        interval['tx_nic_bytes'] * 1e-3,
                        interval['tx_q'] * 8 / (options.gbps * 1000),
                        interval['tx_in_nic'] * 1e-3,
                        interval['tx_nic_rx'] * 1e-3,
                        interval['tx_free_bytes'] * 1e-3))
                v = interval['tx_min_free']
                min_free = '%.1f' % v if v != 0 else ''
                v = interval['tx_max_free']
                max_free = '%.1f' % v if v != 0 else ''
                v = interval['tx_min_gro_free']
                min_gro_free= '%.1f' % v if v != None else ''
                v = interval['tx_max_gro_free']
                max_gro_free = '%.1f' % v if v != None else ''
                f.write(' %6s %6s %6s %6s' % (min_free, max_free, min_gro_free,
                        max_gro_free))
                f.write(' %5.0f %5.0f %5.0f  %5.0f  %5.0f\n'
                        % (interval['tx_grant_xmit'] * 1e-3,
                        interval['tx_grant_gro'] * 1e-3,
                        interval['tx_grants'],
                        interval['tx_grant_avl'] * 1e-3,
                        interval['tx_new_grants'] * 1e-3))
            f.close()

            # Print summary information for the node
            gbps = interval_avg(node, 'tx_nic_bytes') * 8 / (options.interval *
                    1000)
            print(' %-10s %4.1f %5.1f  %5.1f %6.1f  %5.2f  %5.1f ' % (
                    node, gbps,
                    interval_avg(node, 'tx_live_req'),
                    interval_avg(node, 'tx_live_resp'),
                    interval_avg(node, 'tx_qdisc') * 1e-3,
                    interval_avg(node, 'tx_q') * 8 / (options.gbps * 1000),
                    interval_avg(node, 'tx_in_nic') * 1e-3), end='')
            print('%5.1f %5.1f %5.1f %5.1f  %5.1f %5.1f' % (
                    interval_avg(node, 'tx_nic_rx') * 1e-3,
                    interval_avg(node, 'tx_grant_xmit') * 1e-3,
                    interval_avg(node, 'tx_grant_gro') * 1e-3,
                    interval_avg(node, 'tx_grants'),
                    interval_avg(node, 'tx_grant_avl') * 1e-3,
                    interval_avg(node, 'tx_new_grants') * 1e-3))

#------------------------------------------------
# Analyzer: txpkts
#------------------------------------------------
class AnalyzeTxpkts:
    """
    Generates one data file for each node showing information about every
    data packet transmitted from that node, in time order. If either --node or
    --tx-qid is specified, only packets matching those options will be
    considered. Packets will normally be sorted by the 'Xmit' column, but the
    --sort option can be used to specify a different column to use for sorting.
    Also generates aggregate statistics for each tx queue on each node.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        global options
        require_options('txpkts', 'data')
        dispatcher.interest('AnalyzePackets')
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzeTcppackets')

    def output(self) -> None:
        global packets, tcp_packets, options, traces

        # node -> list of packets transmitted by that node
        node_pkts = defaultdict(list)

        # Bucket all of the packets by transmitting node.
        for pkt in itertools.chain(packets.values(), tcp_packets.values()):
            if not 'xmit' in pkt or not 'tso_length' in pkt:
                continue
            node_pkts[pkt['tx_node']].append(pkt)

        print('\n----------------')
        print('Analyzer: txpkts')
        print('----------------')
        print('See data files txpkts_*.dat in %s\n' % (options.data))
        print('Summary statistics on delays related to outgoing packets:')
        print('Node:      Name of node')
        print('Qid:       Identifier of transmit queue')
        print('TxQueue:   Address of netdev_queue struct for Qid')
        print('Tsos:      Total number of TSO frames transmitted by node '
                'or queue')
        print('Segs:      Total number of segments (packets received by GRO) '
                'transmitted by')
        print('           node or queue')
        print('Gbps:      Throughput of that queue')
        print('QTsos:     Total number of TSO frames that were deferred by '
                'homa_qdisc to')
        print('           limit NIC queue length')
        print('Backlog:   Average KB of tx data that were in the '
                'posession of the NIC')
        print('           (presumably without being transmitted) longer than '
                '%d usec' % (options.threshold))
        print('           (%d is the value of the --threshold option)'
                % (options.threshold))
        print('BFrac:     Fraction of all bytes passing through this queue '
                'that spent more')
        print('           than %d usec in the NIC (where %d is the value of '
                'the --threshold' % (options.threshold, options.threshold))
        print('           option)')
        print('NicP10:    10th percentile of NIC delay (time from xmit to NIC '
                'handoff)')
        print('NicP50:    Median NIC delay')
        print('NicP90:    90th percentile of NIC delay')
        print('GroP10:    10th percentile of GRO delay (time from NIC handoff '
                'to receipt by')
        print('           destination GRO)')
        print('GroP50:    Median GRO delay')
        print('GroP90:    90th percentile of GRO delay')
        print('FreP10:    10th percentile of free delay (time from NIC handoff '
                'to freeing')
        print('           transmit packet buffer)')
        print('FreP50:    Median free delay')
        print('FreP90:    90th percentile of free delay')

        first_node = True
        node_info = ''
        q_details = ''
        for node in get_sorted_nodes():
            if (options.node != None) and (node != options.node):
                continue

            # Tx queue number -> dictionary mapping from delay type to a list
            # of delays of the given type on the given transmit queue.
            # Delay types currently used:
            # nic:        delay from xmit to nic doorbell
            # gro:        delay from xmit to gro on receiver
            # free:       delay from xmit to sk_buff free on sender
            delays = defaultdict(lambda: defaultdict(list))

            # Tx queue number -> total number of TSO frames transmitted on
            # that queue
            qid_tsos = defaultdict(lambda: 0)

            # Tx queue number -> total number of packets (segments) transmitted
            # on that queue
            qid_segs = defaultdict(lambda: 0)

            # Tx queue number -> total number of bytes transmitted on that
            # queue
            qid_bytes = defaultdict(lambda: 0)

            # Tx queue number -> total number of TSO frames on that queue
            # that were deferred by homa_qdisc because of NIC queue overload
            qid_qdisc_tsos = defaultdict(lambda: 0)

            # Tx queue number -> integral of (excess time * KB) for TSO packets
            # that have spent "too much time" in the NIC.  Excess time is
            # pkt['tx_fre_skb'] - pkt['nic'] - options.threshold, and KB is
            # the length of the TSO packet.
            qid_backlog = defaultdict(lambda: 0.0)

            # Tx queue number -> total number of bytes that passed through
            # this queue.
            qid_total_bytes = defaultdict(lambda: 0)

            # Tx queue number -> total number of messages bytes that spent
            # longer than options.threshold in the NIC.
            qid_slow_bytes = defaultdict(lambda: 0)

            # Tx queue number -> hex address of netdev_queue
            qid_tx_queue = defaultdict(lambda: '')

            total_pkts = 0

            # Select packets to print for this node, plus gather statistics.
            pkts = []
            for pkt in node_pkts[node]:
                xmit = pkt['xmit']
                gro = pkt['gro'] if 'gro' in pkt else None
                free = pkt['free_tx_skb'] if 'free_tx_skb' in pkt else None
                nic = pkt['nic'] if 'nic' in pkt else None
                qdisc = pkt['qdisc_xmit'] if 'qdisc_xmit' in pkt else None
                qid = pkt['tx_qid'] if 'tx_qid' in pkt else None
                length = pkt['tso_length']

                nic_delay = None
                if nic != None:
                    nic_delay = nic - xmit

                if qid != None:
                    qid_tsos[qid] += 1
                    segs = 1
                    if 'segments' in pkt:
                        segs += len(pkt['segments'])
                    qid_segs[qid] += segs
                    if 'tso_length' in pkt:
                        qid_bytes[qid] += length
                    if qdisc != None:
                        qid_qdisc_tsos[qid] += 1
                    if 'tx_queue' in pkt:
                        qid_tx_queue[qid] = pkt['tx_queue']
                    if (options.tx_qid == None) or (qid == options.tx_qid):
                        pkts.append(pkt)
                else:
                    if options.tx_qid == None:
                        pkts.append(pkt)
                total_pkts += 1

                if (len(pkt['retransmits']) == 0 and qid != None and
                        nic_delay != None):
                    delays[qid]['nic'].append(nic_delay)
                    if gro != None:
                        delays[qid]['gro'].append(gro - nic)
                    if free != None:
                        delays[qid]['free'].append(free - nic)

                if nic != None:
                    t = free if free != None else traces[node]['last_time']
                    excess = (t - nic) - options.threshold
                    if excess > 0:
                        qid_backlog[qid] += excess * length
                        qid_slow_bytes[qid] += length
                qid_total_bytes[qid] += length

            # Create a data file for this node with packets in time order
            # (or whatever order was requested on the command line).
            key = options.sort
            if key == None:
                key = 'Xmit'
            sort_pkts(pkts, key)

            f = open('%s/txpkts_%s.dat' % (options.data, node), 'w')
            f.write('# Node: %s\n' % (node))
            f.write('# Generated at %s.\n' %
                    (time.strftime('%I:%M %p on %m/%d/%Y')))
            f.write('# Data packets transmitted from %s:\n' % (node))
            f.write(print_pkts(pkts, comment=True))
            f.close()

            def print_type(delays: list[float]) -> str:
                delays.sort()
                count = len(delays)
                if count > 0:
                    return '%6.1f %6.1f %6.1f' % (delays[10*count//100],
                            delays[50*count//100], delays[90*count//100])
                return ' '*20

            # Generate overall statistics by node and qid.
            if not first_node:
                q_details += '\n'
            q_details += 'Transmit queues for %s\n' % (node)
            q_details += 'Qid     TxQueue  Tsos  Segs   Gbps '
            q_details += 'QTsos Backlog BFrac  NicP10 NicP50 NicP90  '
            q_details += 'GroP10 GroP50 GroP90  FreP10 FreP50 FreP90\n'
            q_details += '-----------------------------------'
            q_details += '-------------------------------------------'
            q_details += '------------------------------------------\n'
            first_node = False
            totals = defaultdict(list)
            total_time = traces[node]['last_time'] - traces[node]['first_time']
            for qid in sorted(delays.keys()):
                q_delays = delays[qid]
                for type, d in q_delays.items():
                    totals[type].extend(d)
                q_details += '%4d %10s %5d %5d %6.2f ' % (
                        qid, qid_tx_queue[qid], qid_tsos[qid], qid_segs[qid],
                        8e-3 * qid_bytes[qid] / traces[node]['elapsed_time'])
                q_details += '%5d  %6.1f %5.2f  %s  %s  %s\n' % (
                        qid_qdisc_tsos[qid],
                        1e-3*qid_backlog[qid]/total_time,
                        qid_slow_bytes[qid]/qid_total_bytes[qid],
                        print_type(q_delays['nic']),
                        print_type(q_delays['gro']),
                        print_type(q_delays['free']))
            node_info += '%-10s %5d  %6.1f %5.2f  %s  %s  %s\n' % (
                    node, total_pkts,
                    1e-3*sum(qid_backlog.values())/total_time,
                    div_safe(sum(qid_slow_bytes.values()),
                    sum(qid_total_bytes.values())),
                    print_type(totals['nic']),
                    print_type(totals['gro']),
                    print_type(totals['free']))
        if not node_info:
            print('No packet data available')
        else:
            print('\nNode totals')
            print('Node        Tsos Backlog BFrac  NicP10 NicP50 NicP90  '
                    'GroP10 GroP50 GroP90  FreP10 FreP50 FreP90')
            print('------------------------------------------------------'
                    '------------------------------------------')
            print(node_info)
            print(q_details, end='')

#------------------------------------------------
# Analyzer: txqstop
#------------------------------------------------
class AnalyzeTxqstop:
    """
    Prints information about transmit queue stoppage, where netdev_tx
    refuses to transmit packets on a dev_queue because there is too much
    data that has been handed off to the NIC but not yet returned after
    transmission.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        # node -> list of events for that node. Each event is a tuple
        # <time, queue, what>, where queue is the identifier for a
        # dev_queue and what is either "stop" or "restart". Events are
        # not guaranteed to be in time order.
        self.events = defaultdict(list)

        # node -> maximum queue length limit observed for that node
        self.max_limit = defaultdict(lambda: 0)

        # node -> maximum queue length limit observed for that node
        self.min_limit = defaultdict(lambda: 1e20)

    def init_trace(self, trace: dict[str, Any]) -> None:
        # queue identifier -> 1. An entry exists for a queue if a
        # queue stoppage event has been seen for that queue (used to
        # fill in missing stop events).
        self.stopped = {}

        # Name of node for the current trace file.
        self.node = trace['node']

    def  tt_txq_stop(self, trace: dict[str, Any], t: float, core: int,
            queue: int, limit: int, queued: int) -> None:
        self.stopped[queue] = 1
        self.events[self.node].append([t, queue, 'stop'])
        if limit > self.max_limit[self.node]:
            self.max_limit[self.node] = limit
        if limit < self.min_limit[self.node]:
            self.min_limit[self.node] = limit

    def  tt_txq_restart(self, trace: dict[str, Any], t: float, core: int,
            queue: int) -> None:
        if not queue in self.stopped:
            self.events[self.node].append([trace['first_time'], queue, 'stop'])
        self.events[self.node].append([t, queue, 'restart'])

    def output(self) -> None:

        print('\n-----------------')
        print('Analyzer: txqstop')
        print('-----------------')
        print()
        print('Statistics on dev_queues that have been stopped by Linux '
                'because there')
        print('are too many bytes of packet data currently in the NIC\'s '
                'possession for')
        print('that queue:')
        print('Node:     Node whose data follows on this line')
        print('Stopped:  Fraction of time when at least one txq was stopped')
        print('Avg:      Average number of txqs stopped')
        print('Stop1:    Fraction of time when 1 txq was stopped')
        print('Stop2:    Fraction of time when 2 txqs were stopped')
        print('Stop3:    Fraction of time when 3 txqs were stopped')
        print('StopMany: Fraction of time when >3 txqs were stopped')
        print('LimitMin: Minimum observed value of length limit for a txq')
        print('LimitMax: Maximum observed value of length limit for a txq')
        print()
        print('Node    Stopped    Avg  Stop1 Stop2 Stop3 StopMany LimitMin LimitMax')

        for node in get_sorted_nodes():
            # queue identifier -> 1 if that queue is currently stopped;
            # no entry if queue is running
            stopped = {}

            # Used to compute the average number of queues stopped; sum of
            # (time_delta * stopped)
            avg_stopped = 0

            # Total time that [1, 2, 3, >3] queues were stopped.
            stop_time = [0, 0, 0, 0]

            # Time of last event processed.
            prev_t = traces[node]['first_time']

            if not self.events[node]:
                print('%-8s   No queue stoppage events detected' % (node))
                continue

            for event in sorted(self.events[node], key = lambda t: t[0]):
                t, queue, what = event

                interval = t - prev_t
                num_stopped = len(stopped)
                if num_stopped > 0:
                    avg_stopped += interval * num_stopped
                    index = num_stopped - 1 if num_stopped <= 3 else 3
                    stop_time[index] += interval
                    # if num_stopped > 3:
                    #     print('%9.3f: %d queues stopped on %s: %s' % (t,
                    #             num_stopped, node, sorted(stopped.keys())))
                if what == 'stop':
                    stopped[queue] = 1
                elif what == 'restart':
                    if queue in stopped:
                        del stopped[queue]
                else:
                    raise Exception('Bad \'what\' field in txqstop event: %s' %
                            (what))
                prev_t = t

            total_t = prev_t - traces[node]['first_time']
            print('%-8s  %5.3f %6.2f  %5.3f %5.3f %5.3f    %5.3f  %7d  %7d' % (
                    node, sum(stop_time) / total_t, avg_stopped / total_t,
                    stop_time[0] / total_t, stop_time[1] / total_t,
                    stop_time[2] / total_t, stop_time[3] / total_t,
                    self.min_limit[node], self.max_limit[node]))

#------------------------------------------------
# Analyzer: txsnapshot
#------------------------------------------------
class AnalyzeTxsnapshot:
    """
    Prints information about the state of outgoing messages from a particular
    node at a given time. Requires the --node and --time options.
    """

    def __init__(self, dispatcher: Dispatcher) -> None:
        global options
        require_options('txsnapshot', 'time', 'node')
        dispatcher.interest('AnalyzeRpcs')
        dispatcher.interest('AnalyzePackets')

    def get_sorted_ids(self, live_rpcs: dict[int, TypeToDo]) -> list[int]:
        """
        Given the results from collect_live_rpcs, return a list of the
        ids in live_rpcs, sorted based on transmission priority (how close
        each message is to fully transmitted).
        """

        def sort_key(live_rpcs: dict[int, TypeToDo], id: int,
                field: str) -> int:
            if id in rpcs:
                length = rpcs[id]['out_length']
                if length == None:
                    length = 0
            else:
                length = 0
            if not field in live_rpcs[id]:
                print('Missing field %s in id %d: %s' % (field, id, live_rpcs[id]))
            return length - live_rpcs[id][field]

        sorted_ids = sorted(live_rpcs.keys(),
                key = lambda id : live_rpcs[id]['pre_xmit'],
                reverse = True)
        sorted_ids = sorted(sorted_ids,
                key = lambda id : rpcs[id]['sendmsg']
                        if (id in rpcs) and ('sendmsg' in rpcs[id]) else 0)
        sorted_ids = sorted(sorted_ids,
                key = lambda id : sort_key(live_rpcs, id, 'pre_xmit'))
        return sorted_ids

    def output(self) -> None:
        global packets, rpcs, options, traces

        live_rpcs = AnalyzeRxsnapshot.collect_live_rpcs(options.node,
                options.time, False)
        sorted_ids = self.get_sorted_ids(live_rpcs)

        for id, rpc in rpcs.items():
            if rpc['node'] != options.node:
                continue
            if not 'tx_live' in rpc:
                continue
            start, end = rpc['tx_live']
            if (start > options.time) or (end <= options.time):
                continue
            if not id in live_rpcs:
                print('RPC id %d not in live_rpcs: %s\n' % (id, rpc))

        print('\n--------------------')
        print('Analyzer: txsnapshot')
        print('--------------------')
        print('A snapshot of outgoing messages from %s at time %.1f' % (
                options.node, options.time))

        print('\n%d RPCs have live outgoing messages:' %
                (len(live_rpcs)))
        print('Id:        RPC identifier on the sender side')
        print('Peer:      Receiving node')
        print('Length:    Length of outgoing message, if known')
        print('Window:    Bytes that have been granted but not transmitted '
                '(Gsoft - Xmit)')
        print('TxRem:     Bytes in message that have not yet been transmitted '
                '(Length - Xmit);')
        print('           smaller means higher SRPT priority for transmission')
        print('Gxmit:     Highest offset for which grant has been passed '
                'to udp_xmit')
        print('GGro:      Highest offset in grant that has been received by GRO')
        print('GSoft:     Highest offset in grant that has been processed '
                'by SoftIRQ')
        print('Xmit:      Offset just after last data byte that has been '
                'passed to udp_xmit')
        print('Nic:       Offset just after last data byte that has been '
                'queued in the NIC')
        print('Gro:       Offset just after last data byte that has been '
                'processed by GRO')
        print('SoftIrq:   Offset just after last data byte that has been '
                'processed by SoftIRQ')
        print('Copied:    Offset just after last data byte that has been '
                'copied to user space')
        print('Incoming:  Gxmit - SoftIrq')
        print('Lost:      Packets that appear to have been dropped in the network')
        print('')
        print('Id         Peer        Length  Window   TxRem   GXmit    ',
                end='')
        print('GGro   GSoft    Xmit     Nic     Gro SoftIrq  Copied Incoming Lost')

        for id in sorted_ids:
            tx_rpc = rpcs[id]
            live_rpc = live_rpcs[id]
            incoming = (live_rpc['pre_grant_xmit'] - live_rpc['pre_softirq']
                    if live_rpc['pre_grant_xmit'] > 0 else 0)
            window = live_rpc['pre_grant_softirq'] - live_rpc['pre_xmit']
            if window > 0:
                window = str(window)
            else:
                window = ""
            print('%10d %-10s %7s %7s %7s %7s ' % (id, get_rpc_node(id^1),
                    tx_rpc['out_length'] if tx_rpc['out_length'] != None else "",
                    window,
                    tx_rpc['out_length'] - live_rpc['pre_xmit']
                    if tx_rpc['out_length'] != None else "",
                    str(live_rpc['pre_grant_xmit'])
                    if live_rpc['pre_grant_xmit'] > 0 else ""), end='')
            print('%7s %7s %7d %7d %7d %7d %7d  %7d %4d' % (
                    str(live_rpc['pre_grant_gro'])
                    if live_rpc['pre_grant_gro'] > 0 else "",
                    str(live_rpc['pre_grant_softirq'])
                    if live_rpc['pre_grant_softirq'] > 0 else "",
                    live_rpc['pre_xmit'], live_rpc['pre_nic'],
                    live_rpc['pre_gro'], live_rpc['pre_softirq'],
                    live_rpc['pre_copied'], incoming, live_rpc['lost']))

# Parse command-line options.
parser = OptionParser(description=
        'Read in one or more Homa timetrace files and use one or more '
        'analyzers to print information extracted from the file(s). The '
        'trace files should be synchronized (collected at about the same '
        'time and clock-synced with ttsync.py). Command-line arguments '
        'determine which analyzers to apply and provide additional '
        'parameters for the analyzers.',
        usage='%prog [options] [trace trace ...]',
        conflict_handler='resolve')
parser.add_option('--analyzers', '-a', dest='analyzers', default='all',
        metavar='A', help='Space-separated list of analyzers to apply to '
        'the trace files (default: all)')
parser.add_option('--core', dest='core', type=int, default=None,
        metavar='C', help='Specifies the number of a particular core of '
        'interest; required by some analyzers')
parser.add_option('--data', '-d', dest='data', default=None,
        metavar='DIR', help='If this option is specified, analyzers will '
        'output data files (suitable for graphing) in the directory given '
        'by DIR. If this option is not specified, no data files will '
        'be generated')
parser.add_option('--filter', dest='filter', default=None,
        metavar='FUNC', help='\'filter_FUNC\' is the name of a function in the '
        'analyzer class; used by some analyzers as an additional filter for '
        'packets.')
parser.add_option('--gbps', dest='gbps', type=float, default=100.0,
        metavar='G', help='Link speed in Gbps (default: 100); used by some '
        'analyzers.')
parser.add_option('--grolat', dest='grolat', default=None,
        metavar='L', help='Used by some analyzers to filter packets based on '
        'the elapsed time from when the packet was passed to udp_xmit until '
        'it was received by GRO on the destination; it can contain either a '
        'single floating-point value (minimum latency) or two values (min and '
        'max, inclusive).')
parser.add_option('-h', '--help', dest='help', action='store_true',
                  help='Show this help message and exit')
parser.add_option('--interval', dest='interval', type=int, default=50,
        metavar='T', help='Specifies the length of intervals for '
        'interval-based output, in microseconds (default: 20)')
parser.add_option('--late', dest='late', type=int, default=100,
        metavar='T', help='Specifies how long a packet must be delayed '
        'before it is considered overdue, in microseconds (default: 100)')
parser.add_option('--max', dest='max', type=float, default=None,
        metavar='T', help='Upper bound to consider for some parameter; '
        'specific meaning depends on analyzer')
parser.add_option('--max-rtt', dest='max_rtt', type=float, default=None,
        metavar='T', help='Only consider RPCs with RTTs <= T usecs.  Used by '
        'rpc analyzer to select which specific RTTs to print out.')
parser.add_option('--min', dest='min', type=float, default=None,
        metavar='T', help='Lower bound to consider for some parameter; '
        'specific meaning depends on analyzer')
parser.add_option('--msglen', dest='msglen', default=None,
        metavar='L', help='Used by some analyzers to filter packets based on '
        'message length; it can contain either a single integer value '
        '(largest allowable length) or two values (min and max, inclusive).')
parser.add_option('--negative-ok', action='store_true', default=False,
        dest='negative_ok',
        help='Don\'t print warnings when negative delays are encountered')
parser.add_option('--no-update', action='store_false', default=True,
        dest='update',
        help='Used by some analyzers to control whether updates are made; '
        'if specified, updates will not be made')
parser.add_option('--node', dest='node', default=None,
        metavar='N', help='Specifies a particular node (the name of its '
        'trace file without the extension); required by some analyzers')
parser.add_option('--nodes', dest='nodes', default='',
        metavar='N', help='Used by some analyzers to focus on a subset '
        'of the nodes; consists of a list of node names (default: none)')
parser.add_option('--pid', dest='pid', type=int, default=None,
        metavar='P', help='Process identifier; used by some analyzers to '
        'select a particular process.')
parser.add_option('--pkt', dest='pkt', default=None,
        metavar='ID:OFF', help='Identifies a specific packet with ID:OFF, '
        'where ID is the RPC id on the sender (even means request message, '
        'odd means response) and OFF is an offset in the message; if this '
        'option is specified, some analyzers will output information specific '
        'to that packet.')
parser.add_option('--plot', '-p', dest='plot', default=None,
        metavar='DIR', help='Some analyzers can generate data plots, but '
        'they will do so only if this option is specified; DIR gives the '
        'directory in which to place plots.')
parser.add_option('--pkt-types', dest='pkt_types', default='data',
        metavar='T', help='Used by some analyzers to determine which types of '
        'packets to include for analysis; a list of the values \'data\' for '
        'Homa data packets, \'tcp\' for TCP packets, and \'grant\' for Homa '
        'grants, or \'all\' to select all types (default: \'data\')')
parser.add_option('--rpc-start', dest='rpc_start', default=None,
        metavar='T', help='Used by some analyzers to filter RPCs based on '
        'starting time; contains two values (min and max, inclusive).')
parser.add_option('--rtt', dest='rtt', default=None,
        metavar='T', help='Used by some analyzers to filter RPCs based on '
        'end-to-end round trip time; contains two values (min and max, '
        'inclusive).')
parser.add_option('--rx-core', dest='rx_core', type=int, default=None,
        metavar='C', help='If specified, some analyzers will ignore packets '
        'transmitted from cores other than C')
parser.add_option('--rx-nodes', dest='rx_nodes', default=None,
        metavar='N', help='A list of node names. In some cases analyzers '
        'will consider only packets received by nodes in this list '
        '(default: all nodes)')
parser.add_option('--same-gro-core', dest='same_gro_core', action="store_true",
        default=False, help='If specified, the pass analyzer will only '
        'consider passing for packets that are processed by GRO on the '
        'same core')
parser.add_option('--segs', action='store_true', default=False, dest='segs',
        help='By default some analyzers will consider only the first segment '
        'of packets that are segmented by TSO segmentation; if this option '
        'is specified then they will consider all of the derived segments')
parser.add_option('--sort', dest='sort', default=None,
        metavar='S', help='Used by some analyzers to select a field to use '
        'for sorting packets; legal values and the default depend on the'
        'analyzer')
parser.add_option('--threshold', dest='threshold', type=int, default=50,
        metavar='T', help='Used by some analyzers as a threshold time value, '
        'in microseconds (default: 100)')
parser.add_option('--time', dest='time', type=float, default=None,
        metavar='T', help='Time of interest; required by some analyzers')
parser.add_option('--time-range', dest='time_range', default=None,
        metavar='R', help='Used by some analyzers to select a range of '
        'times; contains two floating-point values giving start and end '
        'times')
parser.add_option('--tx-core', dest='tx_core', type=int, default=None,
        metavar='C', help='If specified, some analyzers will ignore packets '
        'transmitted from cores other than C')
parser.add_option('--tx-qid', dest='tx_qid', type=int, default=None,
        metavar='C', help='Specifies a transmit queue identifier; used '
        'by some anlyzers to select a specific queue.')
parser.add_option('--tx-nodes', dest='tx_nodes', default=None,
        metavar='N', help='A list of node names. In some cases analyzers '
        'will consider only packets transmitted by nodes in this list '
        '(default: all nodes)')
parser.add_option('--verbose', '-v', action='store_true', default=False,
        dest='verbose',
        help='Print additional output with more details')

(options, tt_files) = parser.parse_args()
if options.help:
    parser.print_help()
    print("\nAvailable analyzers:")
    print_analyzer_help()
    exit(0)
if not tt_files:
    print('No trace files specified', file=sys.stderr)
    exit(1)
if options.data:
    os.makedirs(options.data, exist_ok=True)
if options.plot:
    os.makedirs(options.plot, exist_ok=True)
if options.pkt:
    match = re.match('([0-9]+):([0-9]+)$', options.pkt)
    if not match:
        print('Bad value "%s" for --pkt option; must be id:offset'
                % (options.pkt), file=sys.stderr)
        exit(1)
    options.pkt_id = int(match.group(1))
    options.pkt_offset = int(match.group(2))
dispatcher = Dispatcher()
analyzer_classes = []
for name in options.analyzers.split():
    class_name = 'Analyze' + name[0].capitalize() + name[1:]
    if not hasattr(sys.modules[__name__], class_name):
        print('No analyzer named "%s"' % (name), file=sys.stderr)
        exit(1)
    dispatcher.interest(class_name)
    analyzer_classes.append(class_name)

# Parse the timetrace files; this will invoke handlers in the analyzers.
for file in tt_files:
    dispatcher.parse(file)

dispatcher.print_no_matches()

if options.verbose:
    dispatcher.print_stats()

# Invoke 'analyze' methods in each analyzer, if present, to perform
# postprocessing now that all the trace data has been read.
rpcs_invoked = False
for analyzer in dispatcher.get_analyzers():
    # Special hack: AnalyzeRpcs and AnalyzePackets are mutually dependent,
    # but we need to make sure that AnalyzeRpcs is always invoked first.
    if analyzer.__class__.__name__ == 'AnalyzePackets' and not rpcs_invoked:
        rpc_analyzer = dispatcher.get_analyzer('AnalyzeRpcs')
        if rpc_analyzer != None:
            rpc_analyzer.analyze()
            rpcs_invoked = True
    elif analyzer.__class__.__name__ == 'AnalyzeRpcs':
        if rpcs_invoked:
            continue
        rpcs_invoked = True
    if hasattr(analyzer, 'analyze'):
        # print('Calling %s.analyze' % (type(analyzer).__name__), file=sys.stderr)
        analyzer.analyze()

# Give each analyzer a chance to output its findings (includes
# printing output and generating data files).
for name in analyzer_classes:
    analyzer = dispatcher.get_analyzer(name)
    if hasattr(analyzer, 'output'):
        analyzer.output()