# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

Homa is a transport protocol (IP protocol 146) implemented as an out-of-tree
Linux kernel module (`homa.ko`). The `main` branch targets Linux 6.17.8
(it also compiles under 7.0.14); `rhel8` and `rhel_9.5` branches are
backports. A subset of the code is being upstreamed into net-next.

## Commands

Builds and tests need a kernel build tree (`KDIR`, default
`/lib/modules/$(uname -r)/build`; override with `LINUX_VERSION=` or `KDIR=`).

- Build module: `make` (top level). `make __STRIP__=1` builds the
  compile-time-stripped variant (see below).
- Unit tests: `make -C test -j10` (target `test` builds `test/unit` and runs it).
  - Single test(s): `cd test && ./unit <test_name> ...`, where the name is the
    second argument of `TEST_F` (e.g. `homa_add_packet__packet_overlaps_message_end`).
    `-v` prints each test name; `--ipv4` simulates IPv4 instead of the IPv6 default.
  - Stripped variant: `make -C test clean && make -C test __STRIP__=1 unit`
    (the two variants share object files, so clean between them).
  - `make -C test s_test` builds tests against sources run through `util/strip.py --alt`.
- Utilities/benchmarks: `make -C util -j10` (`cp_node`, `homa_prio`, etc.).
- Lint (needs a kernel source tree at `LINUX_SRC_DIR`, default `../net-next`):
  `make checkpatch` (checkpatch.pl --strict --codespell) and `make kdoc`.
- `make net-next` copies stripped sources into `$(LINUX_SRC_DIR)/net/homa`;
  `make checkpatch-net-next` checkpatches that copy.
- CI (`.github/workflows/ci.yml`, `.github/actions/build-and-test`) builds
  normal and stripped variants, runs unit tests in IPv6 and IPv4 modes, and
  runs `.github/scripts/checkpatch.sh` on the changed lines.

Testing on real hardware happens on a CloudLab cluster; `cloudlab/update`
copies sources to node0 and `cloudlab/bin` holds cluster scripts.

## Architecture

All `homa_*.c` files compile into one module; `homa_impl.h` holds the global
`struct homa` (shared across namespaces), `struct homa_net` (per network
namespace), and shared declarations. `homa.h` is the user-space UAPI;
`homa_wire.h` defines packet formats. The protocol is specified in the
Internet-Draft draft-ousterhout-tsvwg-homa; the working copy in
`~/Documents/homa-rfc/draft-ousterhout-tsvwg-homa.md` is more current than
the published version, so use it when available.
User API is documented in `man/` (sendmsg/recvmsg-based, not TCP-like).

Main pieces:
- `homa_plumbing.c`: module init, protocol registration, socket ops
  (sendmsg/recvmsg/setsockopt/ioctl), sysctls, and packet dispatch from IP.
- `homa_sock.c` / `homa_rpc.c` / `homa_peer.c`: sockets, RPCs (the core unit
  of state; each has its own lock), and per-host peer state.
- `homa_outgoing.c` / `homa_incoming.c`: transmit and receive paths.
- `homa_grant.c`: receiver-driven grant scheduling (SRPT); `homa_qdisc.c`:
  queuing discipline/pacer for coexisting with TCP.
- `homa_pool.c`: buffer pool for incoming messages (user-provided region);
  `homa_tx_pool.c`: memory for outgoing messages.
- `homa_interest.c`: threads waiting in recvmsg and RPC handoff to them.
- `homa_offload.c` (GRO/GSO), `homa_hijack.c` (sending Homa packets as TCP
  segments for TSO/RSS), `homa_timer.c` (retransmission/timeouts),
  `homa_metrics.c` (`/proc/net/homa_metrics`).
- `homa_devel.c` and `timetrace.c`: development aids (timetraces via
  `tt_record*`, analyzed with `util/tt*.py`, especially `util/tthoma.py`).

Locking rules and lock ordering are documented in "Homa Locking Strategy"
in `homa_impl.h`; read it before touching concurrency.

### Stripping for upstream

Only part of Homa goes upstream. `util/strip.py` (its header documents the
rules) removes timetrace calls, `UNIT_LOG`/`UNIT_HOOK`, `INC_METRIC`,
`IF_NO_STRIP`, `#ifdef __UNIT_TEST__` blocks, and blocks marked
`#ifndef __STRIP__ /* See strip.py */` or `__UPSTREAM__`. Building with
`__STRIP__=1` approximates the upstream code at compile time and omits
`homa_grant`, `homa_hijack`, `homa_metrics`, `homa_offload`, `homa_qdisc`.
Don't add or move strip ifdefs on your own; which code is upstreamed is the
maintainer's decision. `Makefile.upstream` is the Makefile used in the kernel tree.

### Unit tests

`test/` compiles the real Homa sources in user space (`-D__UNIT_TEST__`,
ASan) against kernel headers, with kernel functions mocked in `test/mock.c`
(which also supports error injection; extend it rather than leaving code
untested). Code under test logs via `UNIT_LOG`, checked with `unit_log_get()`.
Some kernel library code is vendored per kernel version
(`rhashtable_v*.c`, `rbtree_v*.c`, `xxhash_v*.c`, selected by `test/linux_objs`).

Tests are white-box and **isomorphic** to the code (see `test/README.md`):
`test/unit_<file>.c` per source file; tests for each function appear in the
same order as the functions, and within a function are ordered by the code
lines they exercise. Names are `<function>__<terse_case>`. If functions
move, move their tests. Every code change should update the tests.

## Conventions

- New code must follow Linux kernel style and pass checkpatch (`--strict`);
  older test code often doesn't, so don't mass-reformat it.
- kernel-doc comments for every function and struct field. Keep comments
  terse, and document each idea once, where it is defined (no call-site
  restatements, no lists of callers).
- Don't commit `timetrace.c` with `#define TT_KERNEL 1` enabled.
