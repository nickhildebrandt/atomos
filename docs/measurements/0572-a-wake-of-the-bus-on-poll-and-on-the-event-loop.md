# 0572 -- A wake of the bus's broker on poll(2) and on the event loop

**Date:** 2026-12-31, of runs on 2026-12-31 (block servingusers5, roadmap
M22.108); amended 2026-12-31 (the writes' walk, "Reading"), and again the
same day (the "after" run again on the tree the block lands; the image's
round trip, under "Not measured")

**Question:** What does one wake of `atomos-bus`'s broker cost in system
calls beside 10, 100 and 1,000 connections that say nothing, while one
other connection calls -- on `poll(2)`, as the broker waited until
roadmap M22.108, and on `atomos-event-loop`'s `epoll(7)` (decision 0149),
as it waits since? Counted, not timed (CONTRIBUTING §5d rule 45), beside
measurement [0137](0137-the-adopted-event-loop.md), which counted a
dispatch of the loop itself.

**Answer:** **On `poll(2)` every wake handed the kernel every
connection: 12.90, 103.21 and 1,002.14 descriptors a wake beside 10, 100
and 1,000 idle connections. On the event loop a wake hands it none: no
change of the epoll set, no timer armed, one wait and one write for each
call, whatever the number idle.** The wake itself, one wait for
each call answered, is the same on both: the broker answered each call in
the wake that read it. In user space, the broker's writes walked every
connection twice a wake -- 22, 202 and 2,002 flushes a wake, each but one
writing nothing -- and since the amendment of the same day write to the
connection answered alone: one a call, counted by the loop's own count of
its writes beside 10 and 100 idle connections. What still grows with the
connections is work in user space with no system call: the broker's scan
of its connections for the watch each wants, `Broker::awaiting` and
`Broker::expire`.

---

## Input

- **The program:** `crates/atomos-bus/tests/cost.rs`, its measurement
  `a_wake_of_the_bus_is_counted_beside_ten_a_hundred_and_a_thousand_idle_connections`
  (ignored, "a measurement"). The bus runs in a child process of the
  test's own program under `strace -f -e
  trace=ppoll,poll,epoll_pwait2,epoll_ctl,timerfd_settime,read,recvmsg,sendmsg`,
  on atomos-testkit's bus with a session bus's options and room for 2,048
  connections of the one user. The test opens the idle connections, each
  authenticated and greeted (`Hello`) and then silent, and one more that
  calls the bus's `GetId` and waits for each answer.
- **Two runs a number:** 100 calls and 200 calls beside the same idle
  connections. The bus's start, the connections' own and the trace's are
  in both; the difference is 100 calls' own. A "wake" is a wait
  (`ppoll`, `poll` or `epoll_pwait2`) in that difference.
- **"Descriptors":** what the waits handed the kernel -- `ppoll`'s number
  of descriptors at every wait, and one for each `epoll_ctl`, a change of
  the epoll set.
- **Before:** develop d2e9486d5de, the broker's own `EventLoop` on
  `poll(2)`, with `tests/cost.rs` laid on it. **After:** the tree this
  block lands, on develop 2e09ef8e6bc (its fix round 5, 2026-12-31 16:03),
  the broker on `atomos-event-loop` as `event_loop::Bus`. A first count,
  on the block's tree of 00:56 on d2e9486d5de, gave the same: no
  descriptor handed, one wait and one write a call. Where the broker's
  loop changes after, the oracle below holds the figures on the tree it
  judges.

## Hardware

The build VMs, which have `strace`: before on `atomos-build15`, after on
`atomos-build2` (Debian 13, Linux 6.12), both shared with other runs.
A count of system calls does not depend on the load; strace stops the
child at every call for as long as the machine makes it.

## Command lines

```
vm-run.sh <worktree> -- cargo test --locked -p atomos-bus --test cost -- \
  --ignored --exact \
  a_wake_of_the_bus_is_counted_beside_ten_a_hundred_and_a_thousand_idle_connections \
  --nocapture
```

## Results

For 100 calls, each the difference of the two runs, a wake each call:

| Idle | Wait | Descriptors handed | a wake | `epoll_ctl` | `timerfd_settime` | `recvmsg` | `sendmsg` |
|---:|---|---:|---:|---:|---:|---:|---:|
| 10, before | `ppoll` 100 | 1,290 | 12.90 | -- | -- | 110 | 100 |
| 100, before | `ppoll` 100 | 10,321 | 103.21 | -- | -- | 79 | 100 |
| 1,000, before | `ppoll` 100 | 100,214 | 1,002.14 | -- | -- | 186 | 100 |
| 10, after | `epoll_pwait2` 100 | 0 | 0 | 0 | 0 | 96 | 100 |
| 100, after | `epoll_pwait2` 102 | 0 | 0 | 0 | 0 | 184 | 100 |
| 1,000, after | `epoll_pwait2` 96 | 0 | 0 | 0 | 0 | 720 | 100 |

The test's own lines:

```
before (d2e9486d5de):
10 idle, 100 calls, 100 wakes: descriptors 1290 (12.90 a wake), ppoll 100 (1.00 a wake), recvmsg 110 (1.10 a wake), sendmsg 100 (1.00 a wake)
100 idle, 100 calls, 100 wakes: descriptors 10321 (103.21 a wake), ppoll 100 (1.00 a wake), recvmsg 79 (0.79 a wake), sendmsg 100 (1.00 a wake)
1000 idle, 100 calls, 100 wakes: descriptors 100214 (1002.14 a wake), ppoll 100 (1.00 a wake), recvmsg 186 (1.86 a wake), sendmsg 100 (1.00 a wake)
after (the tree the block lands, on 2e09ef8e6bc):
10 idle, 100 calls, 100 wakes: epoll_pwait2 100 (1.00 a wake), recvmsg 96 (0.96 a wake), sendmsg 100 (1.00 a wake)
100 idle, 100 calls, 102 wakes: epoll_pwait2 102 (1.00 a wake), recvmsg 184 (1.80 a wake), sendmsg 100 (0.98 a wake)
1000 idle, 100 calls, 96 wakes: epoll_pwait2 96 (1.00 a wake), recvmsg 720 (7.50 a wake), sendmsg 100 (1.04 a wake)
```

## Reading

- **Before**, a wake handed the kernel the listening socket, the
  supervisor's controller and every connection: 10 idle and the caller
  are 13, less a wake now and then while the idle connections were still
  being let go (12.90). The kernel walked every one of them at every
  wait, and the broker walked the answer.
- **After**, the descriptors are in the epoll set once, and a wake hands
  none. No watch changed in the measured span: the caller's answer was
  written in the wake that read its call, so its writable watch was never
  asked for, and nothing the bus would not read was watched for reading.
  No timer was armed: the broker's wait had no deadline that moved.
- **The reads and the wakes** beside the writes are not the calls' alone
  in either form: the idle connections' ends, read as they hang up when
  the test lets them go, fall into the measured difference of the two
  runs unevenly (79 to 186 reads before, 96 to 720 after; 96 to 102
  wakes after, against 100 calls). They are not counted as a wake's
  cost; the writes, one a call, are the calls' alone.
- **The writes' walk** (amended 2026-12-31, the note r106-10 of
  coretech-r106 on this block): each round wrote twice -- after the reads
  and after the supervisor's turn -- and each write walked every
  connection, copying their numbers and flushing each: 2 x (idle + 1)
  flushes a wake, 22, 202 and 2,002 beside 10, 100 and 1,000 idle
  connections, all but the caller's writing nothing and calling nothing
  of the kernel, so the trace could not count them; the figure is the
  code's (`State::write` at d2e9486d5de and at the block's first tree,
  both called twice a round over `sockets`). Since, the broker keeps the
  connections something was queued for (`Broker::queued`, filled where
  it queues a frame) and the loop those the wait told writable; a write
  takes those alone. The loop counts its writes to a connection
  (`event_loop::Bus::flushes`): beside 10 and 100 idle connections, one for
  the call answered
  (`a_wake_writes_to_the_connection_answered_alone_whatever_the_number_idle`).
- **Not measured:** a round trip on an image's system bus, which the
  brief's addendum of 2026-12-30 (acts-r7) asked for where 07-busimages1
  had put the broker on an image on this block's base, to be compared
  with busimages1's record of the broker on `poll(2)`. On this base no
  image runs the broker (busimages1 has not landed): the round trip waits
  for 07-busimages1's broker on an image, and is measured then, on the
  loop, against that record.
- **Not measured either:** the time a wake takes, and user space's share
  of a wake. The broker still looks at each connection once a round for the
  watch it wants (no system call where it did not change),
  `Broker::awaiting` and `Broker::expire`: all three grow with the
  connections, in user space.

## Conclusion

The broker's wait no longer costs the kernel anything for a connection
that says nothing: decision 0228's amendment "One wait on the event loop"
rests on it. A wake's cost in user space still grows with the
connections; a bus of thousands of connections would measure that next,
by processor time, before any of the three scans is changed.

## Held by tests since 2026-12-31

`a_call_hands_the_kernel_no_idle_connection_beside_ten_or_a_thousand_in_a_trace`
in the same file, an oracle the mechanism stage runs (`ci/oracles.tsv`,
`atomos-bus`, `_in_a_trace`): beside 10 and 1,000 idle connections, a
call hands the kernel no descriptor, waits on no `poll(2)` and is answered
by one write. Its breaker, each call on a connection of its own made and
closed in the span, is seen as at least one change of the epoll set a
call. The measurement itself stays ignored and is run again when the
broker's loop changes.
