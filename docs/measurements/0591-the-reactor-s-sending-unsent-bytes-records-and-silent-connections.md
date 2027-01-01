# 0591 -- The reactor's sending: unsent bytes, records and silent connections

**Date:** 2027-01-01
**Question:** Block reactorsending made atomos-reactor's sending whole
(findings speed-r18-1 to -4 and -8; decision 0381 as amended
2026-12-31). Six questions decide its values and settle its claims:
- **The unsent bound.** What bound on the bytes the kernel holds of a
  connection's answer unsent (`TCP_NOTSENT_LOWAT`) does the reactor set
  by default? It is chosen by what the bound costs a large answer to a
  fast reader, and by what it leaves the kernel holding for a reader that
  stops. It also asks how many system calls a MiB the bound costs.
- **The reads.** Does a kept TLS request cost one `read(2)` once the
  acceptor's sessions read ahead? Speed-r18 counted two reads a request
  and reactorbar's report one; which held on the base?
- **The allocations.** What does a kept TLS request allocate?
- **Silent connections.** What does a TLS connection that has said
  nothing hold, once its session begins at its first bytes rather than
  at its accept?
- **The renewal.** What does renewing the send progress deadline cost,
  as the kernel takes an answer over many writes?
- **Against the base.** Is the block's reactor ever slower than its base
  reactor, both in one program, as decision 0381's ruling of 2026-12-31
  judges a change of it?

**Answer:**
- **The unsent bound: 16 KiB** (`Bounds::unsent`).
  - *Fast reader on the plain loopback:* no bound costs anything. Eight
    answers of 8 MiB took 2 to 8 sends in all, and every bound ran
    within the same spread of time.
  - *10 ms round trip (netem, 5 ms each way):* 16 KiB cost 83 sends and
    25 waits for the 64 MiB, which is 1.3 sends a MiB. With no bound it
    was 58 sends and 19 waits (0.9 a MiB). At 4 KiB it was 121 sends and
    40 waits (1.9 a MiB). Every bound moved the 64 MiB in 0.216 to
    0.230 s.
  - *50 ms round trip:* each bound took 1.06 to 1.19 s, and the sends
    ranged from 51 to 110 a run, with no order by the bound.
  - *A reader that stops:* twenty peers each asked forty answers of
    200 KiB, took 4 MiB and then nothing. Each server socket then held
    53,211 bytes unsent (`tcpi_notsent_bytes`) after 100 turns of the
    thread, and 65,483 once the thread was turned until the kernel took
    no more (2027-01-01, atomos-build14): within the bound and one
    loopback segment (80 KiB). With the bound unset each held 2,541,568
    and 2,422,871. Speed-r18 measured up to 2.71 MB, its send buffers
    grown to 4 MiB.
  - *Why 16 KiB:* it costs under half a send a MiB more than no bound,
    and no throughput. 4 KiB costs half as many sends again. 64 KiB and
    256 KiB save at most a third of a send a MiB, but hold four and
    sixteen times as much.
- **The reads: one a request.** A hundred kept TLS requests more cost
  the reactor's thread 100 waits, 100 reads, 100 sends, 100 armings of
  its timer and no change of its epoll set. The same tree with the
  acceptor's read-ahead switched off -- the base's acceptor, the
  reactor otherwise the tree's -- cost 200 reads and nothing else more:
  the session read a record's header, then its body. Speed-r18's count
  holds for the base's acceptor, and reactorbar's "one read" did not.
- **The allocations: seven blocks a request,** 33,447 bytes with
  read-ahead and 33,446 without; read-ahead adds none. Speed-r18
  counted 14 blocks and 33,285 bytes on its older base, without
  reactorbar's form. This record did not measure that base and does
  not explain the difference in blocks. The bytes are nearly all
  OpenSSL's read and write buffers, taken and given back each request
  (`SSL_MODE_RELEASE_BUFFERS`).
- **Silent connections: 895 bytes a connection at DHAT's peak** (200
  connections), against 47,518 with the session begun at the accept,
  speed-r18's form. The process's anonymous memory grows by 547 bytes a
  connection between 1,000 and 4,000 silent connections (the test's
  bound is 4 KiB), against 17,301 with the session begun at the accept.
- **The renewal: the timer armed at most once a wait.** Ten answers of
  256 KiB more, drained by a reader whose receive buffer is narrow and
  which takes 64 bytes a read, cost 536 to 568 sends, 166 to 179 waits
  for room and as many armings, and 18 to 20 changes of the epoll set
  (three runs). The deadline moves once a drive in which the kernel
  took bytes, and the loop arms its timer only where a wait's end moved
  (decision 0149): a renewal costs one arming a wait, however many
  writes the wait's drive makes.
- **Against the base: never slower.** In one program on atomos-build14,
  the block's reactor spent 1.369 processor seconds a hundred thousand
  requests at the median of 16 rounds, and the base's 1.471 (-7.0 %).
  - *By block of four rounds:* -2.30 to -8.10 %, -7.29 % at the median,
    and none of the 8 slower.
  - *The spread:* the tree's rounds ran -2.7 to +5.8 % of its median,
    the base's -2.3 to +2.3 %.
  - *Where it comes from:* the base reads twice a request and the tree
    once. That is the one difference in a kept request's system calls,
    but this record does not measure what the read costs alone.

**Decision:** [0381](../decisions/0381-atomos-reactor-the-one-i-o-engine.md)
as amended 2026-12-31,
[0149](../decisions/0149-the-event-loop-adopted-from-calloop.md).

## Setup

**Hardware.** The build VMs of [measurement
0568](0568-the-reactor-s-cost-a-request-against-bare-epoll.md): Azure
Standard_D64ads_v7 Spot VMs, AMD EPYC 9V45, 64 processors, 251.7 GiB of
memory, Debian's kernel, which atomos-build14 ran as
6.12.123+deb13-amd64 at 23:20 UTC.

**Runs.** Every run went through `~/tcc/atomos-coordination/vm-run.sh`,
on the VM its automatic choice gave:
- atomos-build19, 2026-12-31 about 22:55 and 23:00 UTC: the breakers, the
  silent connections' slope, and DHAT;
- atomos-build14, 23:05 to 23:13 UTC: the system call counts, the
  allocations, the unsent bound's lab and both reactors in one program.
  Its one-minute load ran 0.5 to 2.2 a core over the 64 processors;
- atomos-build14, 23:20 to 23:28 UTC: the stopped readers' unsent
  bytes, with the bound and unset, and the oracles three times again.

**Tree.** The block's staged tree: develop's 2e09ef8e6bc with
reactorbar's form laid (foldtrainb13-reactorbar's f22aaefb68, its
reactor and loop) and this block's change.

**The unsent bound's lab.** A release build of the reactor's
`tests/measure.rs` (`cargo --locked test --release -p atomos-reactor
--test measure --no-run`) runs its test
`large_answers_to_a_fast_reader_are_measured_under_a_bound_on_unsent_bytes`
as `$BIN`. The test serves eight answers of 8 MiB, asked at once by one
reader that takes them as fast as it can, from one reactor thread. It
runs in a network namespace of its own (`unshare -rn bash lab.sh "$BIN"
"$D" /sbin/tc`), whose loopback delays each packet by `delay`
milliseconds one way:

```sh
BIN=$1; D=$2; TC=$3
ip link set lo up
for delay in 0 5 25; do
  "$TC" qdisc del dev lo root 2>/dev/null
  if [ "$delay" != 0 ]; then "$TC" qdisc add dev lo root netem delay ${delay}ms limit 100000; fi
  for u in 4096 16384 65536 262144 none; do
    ATOMOS_REACTOR_UNSENT=$u strace -f -c -e trace=sendmsg,sendto,epoll_pwait2,epoll_ctl,timerfd_settime \
      -o $D/strace-$delay-$u $BIN --exact large_answers_to_a_fast_reader_are_measured_under_a_bound_on_unsent_bytes \
      --ignored --nocapture --test-threads 1
    for round in 1 2 3; do
      ATOMOS_REACTOR_UNSENT=$u $BIN --exact large_answers_to_a_fast_reader_are_measured_under_a_bound_on_unsent_bytes \
        --ignored --nocapture --test-threads 1
    done
  done
done
```

`none` leaves the bound at `u32::MAX`, the kernel's own default.

**The system call counts and the allocations.** The reactor's
`tests/cost.rs` runs each:

```sh
cargo --locked test -p atomos-reactor --test cost -- --ignored --nocapture --test-threads 1
```

Each test starts the test program again as a child serving one reactor
thread on the loopback. It traces the child (`strace -f -c`) or counts
its allocations (`valgrind --tool=dhat`, DHAT's `Total:` line) over a
run of 100 and one of 200 requests, and takes the difference. The
traces take the fewest calls of three runs of each, since a
connection's own waits and reads vary with the scheduler: a single
trace of 2027-01-01 counted 101 of each. Without read-ahead,
`acceptor.set_read_ahead(true)` in atomos-cryptography's
`Acceptor::of` read `false`.

**Silent connections.** The reactor's `tests/cost.rs` test
`a_tls_connection_that_has_said_nothing_holds_no_session` holds 1,000
and then 4,000 connections that say nothing. It reads the process's
`RssAnon` after each and divides the difference by 3,000. DHAT ran:

```sh
ATOMOS_REACTOR_SILENT=$n valgrind --tool=dhat --dhat-out-file=dhat-$n.json \
  $BIN --exact silent_tls_connections_are_held_for_dhat_to_count_at_its_peak --ignored --nocapture --test-threads 1
```

It ran once for `n` 0 and once for 200, and the bytes held at the peak
of every program point (`gb`) were summed. The difference was divided
by 200. Speed-r18's form begins the session in the reactor's `take_in`
and serves the connection there, as before the block. It was measured
by the same runs, with two lines of `crates/atomos-reactor/src/worker.rs`
changed to it:
- `Transport::Silent(held)` in `take_in` became
  `Transport::Tls(Box::new(self.settings.tls.as_ref().and_then(|acceptor|
  acceptor.session(Socket(held)).ok()).expect("a session")))`;
- `if plain && !self.serve_place(at) {` became
  `if !self.serve_place(at) {`.

**Both reactors in one program.** The probe is
[0568](0568-the-reactor-s-cost-a-request-against-bare-epoll.md)'s,
case A ABBA:
- *Load:* 64 TLS loaders on processors 4 and up, four reactor threads
  on 0 to 3, rounds of 10 s, 8 blocks of four rounds.
- *The base:* develop's 2e09ef8e6bc by `git archive`, outside the tree.
  Reactorbar's change of `crates/atomos-reactor/src` (`git diff
  f22aaefb68^ f22aaefb68`) was laid on it by `patch -p1`.
- *Renamed crates:* its `atomos-reactor` and `atomos-cryptography` were
  renamed `-base`, so that the base's acceptor does not read ahead. The
  rest of its workspace's path dependencies were pointed at the tree:

  ```sh
  for c in reactor cryptography; do
    sed -i "s/^name = \"atomos-$c\"\$/name = \"atomos-$c-base\"/" "$B/crates/atomos-$c/Cargo.toml"
  done
  sed -i -E "/^atomos-(reactor|cryptography) = /! s#path = \"crates/#path = \"$tree/crates/#" "$B/Cargo.toml"
  sed -i -E 's#^(atomos-(reactor|cryptography)) = \{ path#\1 = { package = "\1-base", path#' "$B/Cargo.toml"
  ```

- *The rest is the tree's:* every other crate, the loop among them,
  which reactorbar changed and this block did not.

## The unsent bound's lab, atomos-build14

The system calls of the 64 MiB under `strace -f -c`, and the time of
three rounds without it:

| Delay one way | Bound | `sendmsg` | `epoll_pwait2` | `timerfd_settime` | `epoll_ctl` | Seconds | MiB/s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 ms | 4096 | 6 | 2 | 1 | 7 | 0.020, 0.014, 0.014 | 3228.8, 4576.1, 4666.7 |
| 0 ms | 16384 | 8 | 3 | 2 | 9 | 0.014, 0.010, 0.010 | 4498.0, 6274.8, 6726.0 |
| 0 ms | 65536 | 6 | 2 | 1 | 7 | 0.010, 0.009, 0.010 | 6422.6, 6740.7, 6397.3 |
| 0 ms | 262144 | 6 | 3 | 2 | 9 | 0.009, 0.009, 0.011 | 7209.9, 6764.8, 6028.6 |
| 0 ms | none | 2 | 2 | 1 | 7 | 0.009, 0.009, 0.011 | 6765.3, 6806.4, 6074.9 |
| 5 ms | 4096 | 121 | 40 | 39 | 9 | 0.216, 0.228, 0.224 | 296.0, 281.0, 285.9 |
| 5 ms | 16384 | 83 | 25 | 24 | 9 | 0.221, 0.225, 0.221 | 289.8, 284.7, 290.0 |
| 5 ms | 65536 | 76 | 24 | 23 | 9 | 0.228, 0.226, 0.227 | 280.8, 283.2, 282.1 |
| 5 ms | 262144 | 63 | 21 | 20 | 9 | 0.229, 0.226, 0.228 | 279.9, 283.5, 281.2 |
| 5 ms | none | 58 | 19 | 18 | 9 | 0.226, 0.227, 0.230 | 283.2, 282.0, 278.1 |
| 25 ms | 4096 | 67 | 22 | 21 | 9 | 1.108, 1.126, 1.111 | 57.8, 56.9, 57.6 |
| 25 ms | 16384 | 110 | 37 | 36 | 9 | 1.119, 1.062, 1.064 | 57.2, 60.3, 60.1 |
| 25 ms | 65536 | 69 | 23 | 22 | 9 | 1.114, 1.115, 1.114 | 57.4, 57.4, 57.4 |
| 25 ms | 262144 | 67 | 23 | 22 | 9 | 1.137, 1.184, 1.133 | 56.3, 54.1, 56.5 |
| 25 ms | none | 51 | 19 | 18 | 9 | 1.187, 1.120, 1.115 | 53.9, 57.2, 57.4 |

Each count is one trace, of the whole test program, its client thread
and setup included. The `sendto` of each, one, is the client's request.

- *No delay:* the reader takes as fast as the kernel moves the bytes,
  so whatever the bound, the kernel takes an 8 MiB answer in one or two
  sends.
- *10 ms round trip:* the sends and waits fall as the bound rises, and
  the time does not move.
- *50 ms round trip:* the window, not the bound, paces the answer, and a
  trace's count varies more than the bounds differ.

An earlier run on atomos-build19 (2026-12-31 23:02 UTC) gave the same
undelayed figures: 2 to 9 sends and 6.0 to 8.9 GiB/s. Its `tc` was not
on the run's `PATH`, so it ran no delayed case.

## The system calls and allocations of a kept TLS request, atomos-build14

| Run | Waits | Reads | Sends | Timer armings | epoll changes | Blocks | Bytes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| block's tree, 100 requests more | 100 | 100 | 100 | 100 | 0 | 700 | 3,344,710 |
| without read-ahead | 100 | 200 | 100 | 100 | 0 | 700 | 3,344,688 |

Three later runs of both oracles, on atomos-build14 at 23:27 UTC,
counted 99, 100 and 98 waits and 99, 100 and 99 reads for the hundred
kept requests more, the fewest of three traces each: a run's own waits
and reads vary by one or two.

The drained answers (ten more of 256 KiB, a peer's receive buffer asked
at 4 KiB) were counted twice:
- *taken whole a read:* 130 `sendmsg`, 10 `epoll_pwait2`, 10
  `timerfd_settime`, 10 `read`, no `epoll_ctl`. The answer went out in
  the drive that read its request, and never waited for room;
- *taken 64 bytes a read*, as the oracle now takes them, in three runs:

| Run | `sendmsg` | `epoll_pwait2` | `timerfd_settime` | `read` | `epoll_ctl` |
| --- | --- | --- | --- | --- | --- |
| 1 | 568 | 166 | 166 | 166 | 20 |
| 2 | 536 | 179 | 179 | 178 | 19 |
| 3 | 559 | 168 | 168 | 168 | 18 |

## Silent connections, atomos-build19

| Form | DHAT at the peak, 0 connections | 200 connections | A connection | Anonymous memory a connection, 1,000 to 4,000 |
| --- | --- | --- | --- | --- |
| block's: the session at the first bytes | 1,138,188 B in 9,139 blocks | 1,317,247 B in 10,182 blocks | 895 B, 5 blocks | 547 B (2,850,816 B at 1,000, 4,493,312 B at 4,000) |
| speed-r18's: the session at the accept | 1,138,188 B in 9,139 blocks | 10,641,764 B in 16,551 blocks | 47,518 B | 17,301 B (19,578,880 B at 1,000, 71,483,392 B at 4,000) |

At the accept, a connection's session holds the following, by DHAT's
program points:
- OpenSSL's read buffer: 21,848 B, grown by `BUF_MEM_grow` for the
  handshake;
- two of libssl's own blocks: 8,932 B;
- three BIOs: 8,232 B;
- a further 5,608 B of libssl.

The block's 895 B is the reactor's own entry, 5 blocks and 573 B a
connection, and 320 B of OpenSSL's spread over its program points at a
hundredth of a block each. These are blocks the run of 200 connections
held larger at its peak, such as buffers grown once, and are not one
of each connection's.

## Both reactors in one program, atomos-build14

Processor seconds a hundred thousand requests, and requests a second,
by round (ABBA):

| Round | Reactor | Requests/s | CPU s / 100k |
| --- | --- | --- | --- |
| 1 | base | 242660 | 1.4684 |
| 2 | tree | 272283 | 1.3529 |
| 3 | tree | 271899 | 1.3910 |
| 4 | base | 231945 | 1.4661 |
| 5 | base | 265955 | 1.4746 |
| 6 | tree | 294125 | 1.3576 |
| 7 | tree | 286245 | 1.3439 |
| 8 | base | 229669 | 1.4568 |
| 9 | base | 221901 | 1.5042 |
| 10 | tree | 263219 | 1.3832 |
| 11 | tree | 239733 | 1.3694 |
| 12 | base | 248327 | 1.4912 |
| 13 | base | 238766 | 1.4375 |
| 14 | tree | 261041 | 1.3639 |
| 15 | tree | 262630 | 1.3682 |
| 16 | base | 262780 | 1.4625 |
| 17 | base | 274431 | 1.4510 |
| 18 | tree | 275909 | 1.4480 |
| 19 | tree | 277496 | 1.4386 |
| 20 | base | 265402 | 1.5034 |
| 21 | base | 265072 | 1.5052 |
| 22 | tree | 288059 | 1.3858 |
| 23 | tree | 293864 | 1.3522 |
| 24 | base | 273869 | 1.4572 |
| 25 | base | 270074 | 1.4774 |
| 26 | tree | 273185 | 1.3959 |
| 27 | tree | 289013 | 1.3320 |
| 28 | base | 268639 | 1.4741 |
| 29 | base | 240118 | 1.4749 |
| 30 | tree | 249977 | 1.3563 |
| 31 | tree | 229675 | 1.3738 |
| 32 | base | 210560 | 1.4607 |

The medians and spreads:
- base: median 1.4713, range 1.4375 to 1.5052 (-2.30 to +2.31 %);
- tree: median 1.3688, range 1.3320 to 1.4480 (-2.69 to +5.78 %).

The tree against the base, by block: -6.50, -7.84, -8.10, -5.79, -2.30,
-7.58, -7.57 and -7.00 %. The median of the blocks is -7.29 %, the
median of the medians -6.96 %, and no block is slower.

The load rose from 0.6 to 2.2 a core over the five minutes of rounds.

## What it means

- **The reactor sets 16 KiB.** It caps what a reader that stops leaves
  in the kernel at 16 KiB and a segment, at most 80 KiB, where
  speed-r18 found up to 2.71 MB held. It costs a fast reader about half a send a MiB
  more where the round trip is 10 ms, and nothing where it is not.
- **The bound applies to TCP alone.** A Unix connection's answer still
  goes into its send buffer whole, so its idle bound starts once the
  answer is handed to the kernel, not once its peer has taken it.
- **One read a kept TLS request.** It is the acceptor's read-ahead, in
  atomos-cryptography, that every server of it shares, the reactor's
  and the bare loop of measurement 0568's harness alike. The reactor's
  own part is to read on while the session holds a whole record
  (`SSL_has_pending`).
- **Read-ahead over the reactor's own block.** Brief item 3 named two
  ways to one read a record: OpenSSL's read-ahead, or a record layer
  that reads into the connection's own input block and hands OpenSSL the
  records from there. Read-ahead was chosen by the figures above:
  - *Reads:* it already gives one `read(2)` a kept request (100 for a
    hundred, against 200 without), the floor a request's own bytes set.
    The own block could save no read more.
  - *Allocations:* it adds none (700 blocks a hundred requests with it
    and without). It keeps decision 0261's `SSL_MODE_RELEASE_BUFFERS`,
    its buffer given back once the session has read it empty.
  - *What the own block would add:* a BIO method of the reactor's, and
    a copy of every record from the block into OpenSSL's own buffer,
    since OpenSSL decrypts only there.

  The own block was not built, so it has no figures of its own. Reopen
  the choice where a measurement finds read-ahead's buffer, or its copy
  out of the socket, costing a request more than that copy would.
- **Two of the seven blocks a request,** and nearly all of the 33 KB,
  are OpenSSL's buffers given back once empty (decision 0261). Keeping
  them would trade the bytes of every idle connection for a request's
  two allocations. This block keeps decision 0261's choice.
- **The drop for a silent connection** is the session's buffers and
  BIOs, from 47.5 KB to under 1 KB. Its anonymous memory, which counts
  pages rather than blocks, drops from 17.3 KB to 0.5 KB.
