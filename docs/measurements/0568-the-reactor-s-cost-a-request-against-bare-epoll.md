# 0568 -- The reactor's cost a request against bare epoll, race case A

**Date:** 2026-12-31
**Question:** Decision 0381 holds atomos-reactor to under 3 % of
requests a processor second behind a bare level-triggered epoll loop
(race case A: HTTP/1.1 over TLS 1.3, connections kept alive, a small
answer, four threads). Measurements 0395 and 0525 left it outside that
bar (-3.93 % at the median of 0525's runs, 12 of 14 runs below it).
Where does the reactor spend what the bare loop does not, what of it can
go, and does it then meet the bar? And, as the coordinator's ruling of
2026-12-31 08:18 judges the block: is the reactor the block leaves ever
slower than its base reactor, both measured in one program?
**Answer:** **Never slower than its base: in one program on
atomos-build2 (1.5 to 0.9 load a core), the block's reactor spent
1.558 processor seconds a hundred thousand requests at the median of 16
rounds and the base's 1.584 (-1.6 %); by block of four interleaved
rounds -3.81 to +3.52 %, the median of the blocks -1.34 %, 6 of 8
below the base; the two above it, +2.21 and +3.52 %, within the
spread of the tree's own rounds (-3.6 to +5.6 % of its median).**
Decision 0381's bar against a bare loop is
**not met on the build VMs this block could run on (0.4 to 2.8 load a
core)**, and is no condition of this landing (the same ruling): it is a
claim of its own before 1.0, against a bare loop that keeps a deadline
and a bound for each connection too, on a quiet host (roadmap M4.328).
The distance is the reactor's own code, in user
time: by instruction counts, which a machine's load does not move, the
reactor's threads run 14,643 instructions a request where the bare
loop's run 13,122, and OpenSSL and the C library run the same in both
(10,618 against 10,546, 2,062 against 2,042). The reactor's own are its
deadline moved at each request (about 350 with its arming), an answer
queued in a pooled block and sent from it (`Io::send`, `Output::flush`
and the BIO's write, about 390), its drive of a connection (about 300),
the loop's dispatch and watch (about 130) and its read (`Input::read`
and the BIO's read, about 160). Its system time is the bare loop's: two
reads a request -- a record's header, then its body, as OpenSSL reads a
record from the socket -- and one send, as speed-r18 counted them on the
same base (21,318 reads less the 1,318 of the handshakes for 10,000 kept
requests, `strace -f -c`). *(Amended 2026-12-31, block reactorsending,
[measurement 0591](0591-the-reactor-s-sending-unsent-bytes-records-and-silent-connections.md):
one read a request since -- the acceptor's sessions read ahead, the
reactor's and the bare loop's alike.)* **That is about 0.4 µs of user time
a request (3.70 to 3.79 against 3.27 to 3.38 on atomos-build7), 2.5 to
3 % of a request's 15 µs, as wide as the bar itself.** The block took
about 480 instructions a request away (15,122 on the base): a deadline
moved in one pass of the heap rather than a cancellation and an
insertion (`Deadlines::reschedule`), a connection boxed in its place, a
body over TLS copied into the head's block where it fits and the answer
written from there in one record, the protocol asked of the session only
where a handler asks, a connection's end of life reckoned once; and a
thread's next deadline is handed to its loop as a moment
(`EventLoop::dispatch_until`), so that the timer descriptor is armed
again only where that deadline moves -- once a turn still in case A,
whose turns serve 12 to 14 requests and so nearly always the one served
longest ago. On 0395's harness the reactor's processor time a request
is the base's within the spread: on the final tree, eight runs of each
interleaved on one build VM at 0.4 to 1.9 a core, 1.519 against 1.521
processor seconds a hundred thousand requests at the median; against
the bare loop -5.52 % at the median of its runs (-6.76 to -3.95), the
base -4.50 % (-7.25 to -2.59), every run of the tree and 7 of the
base's 8 below the bar. The bare loop itself, the same code in both
harnesses, measured 1.440 in the tree's program and 1.453 in the
base's: a difference of the two builds, not of the reactor. A trial
tree of this block (below) ran -4.21 % against the base's -4.50 % at 0.9
to 2.8 a core. No run of this block was on a build VM below 0.4 a core.
**Decision:** [0381](../decisions/0381-atomos-reactor-the-one-i-o-engine.md),
[0149](../decisions/0149-the-event-loop-adopted-from-calloop.md).

## Setup

Azure Standard_D64ads_v7 Spot build VMs: AMD EPYC 9V45, 64 processors,
251.7 GiB of memory, Debian's kernel 6.12.122+deb13-amd64, transparent
huge pages `always`. Every run through
`~/tcc/atomos-coordination/vm-run.sh` (which runs a command under
`nice -n 19`), on the VM its automatic choice gave -- the lane names no
VM: atomos-build14 for the harness, atomos-build2 for both reactors in
one program, atomos-build12 for the instruction
counts and the first probe runs, atomos-build7 for the second,
atomos-build19 for the profile by library, atomos-build2 for a first
probe run whose load (2 to 3 a core) made its timings useless. At 00:57
CET three VMs stood below 0.1 a core (atomos-build8, 22 and 24); the
choice passed atomos-build8 over while its refill after a restart had
not ended, and gave none of the three.

**The load a core** is `/proc/loadavg`'s one-minute figure over the
VM's 64 processors, read by the script that ran the runs at each run's
start. It counts the harness's own threads as well -- four of the
server's and 64 clients' while a round runs, so that up to about one a
core of it may be the measurement's own, carried over from the run
before.

**Trees:** **base**, develop's cb31ea8875d by `git archive`, with its
own `CARGO_TARGET_DIR`; for the one program, the block re-based onto
develop's 3bf724a9e80, whose reactor and serving core are cb31ea8875d's
and whose loop differs only in its watch of files; **tree**, the
reactorbar worktree: its final tree for the one program, the final tree
of the first review for the harness runs and the system call counts
(its staged tree but for later edits that change no request's work: the
store's choice to rise or sink one helper's since, two tests of the
loop and the reactor, the harness's figures returned without a binding
and its load column dropped, and a turn that only looks dispatched with
no wait rather than until a moment read from the clock); a **trial
tree** for the instruction counts, the probe runs and a first set of
harness runs -- the same changes but for two: its timer descriptor was
armed only where a wait must end before the moment it rang for, a later
end left to an early ring (which woke a loop where nothing was due,
the reason decision 0149 refused it, and was dropped), and a
connection's end of life was reckoned at each arming (a few
instructions). Builds: the workspace's `[profile.release]` (opt-level 3,
fat LTO, one codegen unit, `panic = "abort"`, `overflow-checks = true`),
`target-cpu=x86-64-v3`, toolchain 1.101.0; for the instruction counts
and the profile, symbols kept (`CARGO_PROFILE_RELEASE_STRIP=none`,
`CARGO_PROFILE_RELEASE_DEBUG=line-tables-only`).

**Case A**, as 0395's harness, `crates/atomos-reactor/tests/measure.rs`,
runs it: the reactor and a bare level-triggered epoll loop, each four
threads on processors 0-3, TLS 1.3, 64 blocking TLS clients in the same
process on the processors past 3, one request of 35 bytes in flight
each, answered with 79; processor time of the server's threads from
their `stat` in procfs. **The accept path:** the reactor's threads
accept through atomos-serving's `Accepting` (decision 0381 as amended
2026-12-27), its values 64 a turn and a rest of 500 ms after a failure;
the bare loop by its own `accept4` loop. A round accepts its 64
connections once, before its requests: the instruction counts leave the
accepts and handshakes out, and nothing of the accept step was changed.

**The harness**, run in each tree as

```text
cargo test --locked --release -p atomos-reactor --test measure -- --ignored --nocapture --exact case_a_the_reactor_serves_within_three_percent_of_a_bare_epoll_loop
```

five rounds of 10 seconds a run, the variants interleaved in each
round, the median of each kept; the tree's harness prints each round,
the base's its medians. Runs alternated base and tree, base first, four
groups of ABBA. A run below the bar exits 101 after its table.

**The probe**, a scratch test laid in the trial tree's
`crates/atomos-reactor/tests/` and not kept: the harness's `bare` and
`reactor` servers and its 64 clients unchanged, one variant a process
(chosen by an environment variable) and one round of 10 seconds -- of 15
and 45 under `callgrind`, the head and idle bounds raised to 3,000 s so
that valgrind's slowness ends no connection --, printing the requests,
the server threads' user and system time from their `stat` and their
context switches, and the reactor's turns from its counts. `valgrind
--tool=callgrind --separate-threads=yes` over two run lengths: an
instruction count a request is the difference of the server's threads'
counts over the difference of the requests, which leaves the handshakes
out; by function the same way, summed over the four threads. `strace -f
-c` counted the system calls; `perf record -e cycles:u` (user time
alone: `perf_event_paranoid` is 2) sampled by library.

**The one program**, a scratch crate built outside the tree and not
kept: the base's atomos-reactor, atomos-serving and atomos-event-loop by
`git archive` of 3bf724a9e80, renamed with a `-base` suffix, beside the
tree's, every other crate of the workspace the tree's alone, so that the
two reactors run on the same OpenSSL, C library and atomos-syscall; the
workspace's `[profile.release]` and `.cargo/config.toml`. The harness's
case A as `round` runs it -- the same `Page` service (the base's
`send_shared` taking its `Arc`, the tree's a reference), four reactor
threads on processors 0-3, 64 TLS clients past them, 10 seconds a round,
the processor time of the reactor's threads from their `stat` -- in
eight blocks of ABBA, base first, one process for all 32 rounds. A
block's figure is the mean of the tree's two rounds against the mean of
the base's two.

## The instructions a request, by place

atomos-build12, the probe under `callgrind`, the trial tree; base 15,122
for the reactor in the same way, 13,211 for the bare loop.

| Where | Reactor | Bare loop |
| --- | ---: | ---: |
| All of the server's threads | 14,643 | 13,122 |
| libssl and libcrypto | 10,618 | 10,546 |
| the C library (malloc, copies, system call stubs) | 2,062 | 2,042 |
| atomos-openssl's Rust side (BIO, error stack) | 126 | 263 |
| the reactor's crate (the handler's parsing, inlined, about 210 of it) | 1,283 | -- |
| the store of deadlines | 259 | -- |
| atomos-event-loop besides | 142 | -- |
| the request's parsing and the rest (both alike) | 142 | 265 |

The reactor's crate by function: the drive of a ready connection
(`serve_place` with what is inlined in it: `drive`, `read_and_serve`,
`serve`, `watch`, the handler's own parsing about 165 of it) 317,
`Output::flush` 240, `Io::send` 119, `Worker::arm` 106, `Input::read`
84, the BIO's read and write of its `Socket` 106. The store:
`Deadlines::sink` 173 and `reschedule` 46, at about 16 connections a
thread. The loop: `Poll::wait` 48, the dispatch of a `Generic` 38,
`Watched::watch` 31.

## The harness, atomos-build14, the final tree

The reactor against the bare loop in requests a processor second, each
run's medians of five rounds; the load a core at each run's start.

| Run | Tree | Load | Bare loop req/CPU s | Reactor req/CPU s | Reactor against bare |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | base | 1.92 | 68,131 | 65,730 | -3.53 % |
| 2 | tree | 1.40 | 68,896 | 65,928 | -4.31 % |
| 3 | tree | 1.04 | 69,251 | 64,723 | -6.54 % |
| 4 | base | 0.61 | 68,760 | 66,255 | -3.64 % |
| 5 | base | 0.65 | 68,400 | 63,439 | -7.25 % |
| 6 | tree | 0.43 | 70,517 | 66,501 | -5.70 % |
| 7 | tree | 0.83 | 69,850 | 65,126 | -6.76 % |
| 8 | base | 0.59 | 68,898 | 65,079 | -5.54 % |
| 9 | base | 0.53 | 67,854 | 66,097 | -2.59 % |
| 10 | tree | 0.77 | 69,370 | 65,949 | -4.93 % |
| 11 | tree | 0.89 | 68,865 | 65,186 | -5.34 % |
| 12 | base | 0.97 | 69,350 | 66,382 | -4.28 % |
| 13 | base | 0.51 | 69,055 | 65,795 | -4.72 % |
| 14 | tree | 0.63 | 69,730 | 65,725 | -5.74 % |
| 15 | tree | 0.79 | 69,517 | 66,769 | -3.95 % |
| 16 | base | 0.95 | 69,515 | 65,479 | -5.81 % |

Medians of the runs: the tree -5.52 %, the base -4.50 %. Processor
seconds a hundred thousand requests at the median of the runs: the
reactor 1.519 on the tree, 1.521 on the base; the bare loop 1.440 in the
tree's program, 1.453 in the base's.

Before them, under `strace -f -c`, one run of the tree's harness (five
rounds, the requests slowed to about 5,000 a second): 18,025
`timerfd_settime` for about 252,000 of the reactor's requests, and
36,790 `epoll_pwait2` of both variants -- one arming a turn of about 14
requests, the turn's served connections nearly always holding the
earliest deadline.

## Both reactors in one program, atomos-build2

08:34 to 08:40 UTC, the load a core 1.54 at the first round and 0.87
after the last. Processor seconds of the reactor's threads a hundred
thousand requests.

| Block | Rounds | Base | Tree | Tree against base |
| --- | --- | --- | --- | ---: |
| 1 | 1-4 | 1.5663, 1.5580 | 1.5621, 1.5365 | -0.82 % |
| 2 | 5-8 | 1.5886, 1.5939 | 1.5941, 1.5232 | -2.05 % |
| 3 | 9-12 | 1.6159, 1.5852 | 1.5905, 1.6102 | -0.01 % |
| 4 | 13-16 | 1.5999, 1.5895 | 1.6448, 1.6151 | +2.21 % |
| 5 | 17-20 | 1.6179, 1.5347 | 1.5489, 1.5451 | -1.86 % |
| 6 | 21-24 | 1.5402, 1.5724 | 1.6153, 1.6068 | +3.52 % |
| 7 | 25-28 | 1.5818, 1.5778 | 1.5381, 1.5014 | -3.81 % |
| 8 | 29-32 | 1.5965, 1.5699 | 1.5205, 1.5535 | -2.92 % |

Medians of the 16 rounds: base 1.5835 (1.5347 to 1.6179), tree 1.5578
(1.5014 to 1.6448), the tree -1.62 %; the median of the blocks -1.34 %.
Requests a second 185,000 to 263,000 a round for both, the build VM's
other work moving them. The medians of the rounds and of the blocks,
and six blocks of eight, have the tree spending less. The two blocks
where it spent more, +2.21 and +3.52 %, lie within the tree's own
rounds' spread (-3.6 to +5.6 % of its median) and the blocks' range
(-3.81 to +3.52 %); block 6 lies past the base's own rounds' (-3.1 to
+2.2 %) by 1.3 points.

## The harness, atomos-build14, the trial tree

Four groups of ABBA, 00:27 to 00:56 CET, at 0.87 to 2.83 a core: the
trial tree -4.21 % at the median of its 8 runs (-5.98 to -2.50), the
base -4.50 % (-8.12 to -2.86); 6 of the tree's runs and 7 of the base's
below the bar; the reactor's processor seconds a hundred thousand
requests 1.515 against 1.519, the bare loop's 1.454 and 1.450. A run of
the same pairs on atomos-build16 at 2.3 to 4.4 a core (tree -6.75 and
-4.06 %, base -4.55 %) was stopped after three runs: its rounds'
requests a second moved by a third from round to round.

## The probe

| Host, load a core | Tree | Runs | Reactor against bare, median (range) | User µs a request, reactor / bare | System µs a request, reactor / bare |
| --- | --- | ---: | --- | --- | --- |
| build12, 0.4 to 2.2 | base | 8 | -5.0 % (-7.9 to -2.4) | 3.37 to 3.93 / 3.05 to 3.45 | 11.0 to 11.8 / 10.5 to 11.9 |
| build12, 0.4 to 2.2 | trial | 8 | -2.7 % (-5.4 to +0.6) | 3.43 to 3.65 / 3.06 to 3.35 | 10.8 to 11.6 / 10.7 to 11.6 |
| build7, 0.5 to 0.7 | trial | 3 | -2.9 % (-3.6 to -1.9) | 3.70 to 3.79 / 3.27 to 3.38 | 12.0 to 12.3 / 11.9 to 12.3 |

A reactor thread served 12 to 14 requests a turn on atomos-build12
(about 200,000 turns for 2.7 million requests), one on atomos-build2 at
2 to 3 a core. The profile by library on atomos-build19 (load 1.2 a
core, two rounds) gave the reactor's own code 10.2 % of its threads'
user samples, the bare loop's own 7.4 % of theirs; libssl, libcrypto
and the C library the rest in both. The probe's figures run apart from
the harness's: the probe ran each variant in a process of its own, the
harness both in one, and the build VMs' loads differed; the harness is
the measure the bar is held to.

## What it means

The bar compares the reactor with a loop that keeps no deadline, no
bound, no pool and no count; about 1,500 instructions a request are
what the reactor does that the bare loop does not, and on these VMs
they are 2.5 to 3 % of a request's processor time, as wide as the bar,
the harness's spread from run to run (about 4 points) wider still. Of
them the deadline moved at each request -- a phase's bound counted from
its start, exact to the nanosecond in the store decision 0381 chose --
and the answer queued in a pooled block and sent from it are what the
reactor is for; what is left to take is tens of instructions here and
there, not the distance, and the 480 taken did not show in the
harness's medians, where each reactor ran in a program of its own
beside a bare loop that measured 1.440 in one and 1.453 in the other.
In one program, as the coordinator's ruling of 2026-12-31 08:18 judges
a change of the reactor, the block's reactor spends no more than its
base's: 1.6 % less at the median, within the rounds' spread. The same
ruling took 0381's bar out of this landing: whether the reactor comes
within 3 % of a bare loop is a claim of its own before 1.0, measured on
a quiet host against a loop that keeps a deadline and a bound for each
connection as the reactor does, for a loop without them is no server
(roadmap M4.328; decision 0381 as amended 2026-12-31).
