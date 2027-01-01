# 0582 -- The libpq connection against Diesel's, on build VMs

**Date:** 2026-12-31
**Question:** Is `atomos-db`'s connection, Diesel's over atomos's own
binding of libpq (roadmap M5.29, decision 0422), as fast as Diesel's own
`PgConnection` now that every command is bounded? The binding's first
measurement, on a quiet atomos-build16 (load 0.50 of 64 cores), had `list`
-- a thousand rows read a command -- at 16 connections 6.5 % below
`PgConnection` in throughput, lower in 4 of 6 rounds, with 7.5 % more
processor time an operation. Every value's read then made two calls more
into libpq, `PQntuples()` and `PQnfields()`. Since then the result keeps
both counts, asked once when it is made or changed. Since then, too, every
command is sent without blocking and its results read under its bound
(REQ-DATABASE-211), where the first measurement's commands went through
`PQexec()`. Two runs on loaded hosts (runs 1 and 2) settled nothing; run 2
had `list` at 16 connections at x0.716, lower in 7 of 8 rounds. The review
asked for the decider: a quiet host, with the tree before the change as a
third candidate, and the cause of any deficit that holds. Its second review
asked the same of `list` at one connection, lower than `PgConnection` in
every run before.
**Answer:**
- **No deficit in throughput beyond `list` at one connection.** On the
  quietest build VM of the day (atomos-build20, load 4 to 35 on 64 cores;
  run 4), with three candidates paired and shuffled over 8 rounds, every
  other workload's median against `PgConnection` lies between x0.990 and
  x1.011, its range crossing 1. `list` at 16 connections is at x1.011,
  lower in 3 of 8 rounds; run 2's x0.716 does not hold.
- **`list` at one connection is lower,** by little and not in every set.
  - Five further sets of 12 rounds on the same host (runs 9 to 11, 13 and
    14): medians x0.974 to x1.004, 34 of 60 rounds lower, which alone
    would come of chance once in about five (one-sided sign test,
    p ≈ 0.18).
  - With runs 1 to 4: 57 of 90 rounds lower (p ≈ 0.007).
  - Its processor time is higher in every set, by 2.4 to 5.9 %.
- **More processor time per single-row command:** 3 to 7 % above
  `PgConnection` on `point` and `write` in every quiet run.
- **The cause on `point` and `write`** is the bound's wait. Each wait on the
  socket is a `ppoll()` with a timeout, which the kernel keeps with a timer of
  its own; `PQexec()`'s own wait passes none, as it has no bound.
  - A variant that waited without a timeout matched `PgConnection`
    (x0.986 to x1.045 in processor time). What it saved was mostly system
    time: 0.35 to 2.4 µs an operation on these guests.
  - A variant that kept the timeout but read the clock less cost what the
    tree with all its reads costs (x0.998 to x1.026).
  - The system calls are `PQexec()`'s: one send, one poll and one read for
    a single row, and five polls and five reads for a thousand rows, for
    all three candidates.
- **The cause on `list` at one connection is only in part the bound's.**
  - **System time, 2 to 5 µs an operation more:** the timed waits, about
    five a thousand rows. Without a timeout, the variant's system time was
    `PgConnection`'s (48.4 against 47.7 µs).
  - **User time, 2.0 to 6.5 µs an operation more** (1.3 to 4.3 %) in the
    five sets, and 0.8 µs in run 12's call graphs (158.3 against
    157.5 µs), in Diesel's decoding of the rows over `atomos-db`'s row. Its
    call graph has `PgConnection`'s shape: the exchange 31.7 % against
    32.3 % of the time, the rows' decoding 29.7 % against 27.9 %.
  - **No change to that path tried here moved it beyond the spread between
    builds of near-identical code:** `#[inline]` on the accessors, the
    bounds check of each value taken out, or made one test. Builds of this
    tree and of those variants ranged from x0.955 to x1.006 of
    `PgConnection`'s throughput, and the same tree from x0.974 to x1.004
    across sets.
- **Not mended, and accepted:** the timer is the price of every command
  having a bound, which decision 3 rules; no wait bounded by the kernel can
  do without it. The rest of `list`'s cost at one connection has no cause
  found. The coordinator accepted it as measured (2027-01-01, ruling 2 on
  decision 1 of the binding's third review). Its carrier is 47-atomosdb's
  pool bench, which repeats `list` at one connection on this connection
  and looks at the user time: the allocator, and the `Rc` and the `Vec`
  built for each row.

## Input

- The bench of the database client choice (dbclientchoice), as the
  binding's first measurement used it: a PostgreSQL 18.7 server of its own
  on the VM, reached over its direct port, no pooler, in a network
  namespace of the run's own.
- The workloads:
  - `point`: a prepared statement by key, one row.
  - `write`: an insert.
  - `list`: a thousand rows of a few columns, read whole.
- The candidates, each a release binary loading the VM's own
  `libpq.so.5`:
  - `atomos-libpq`: `atomos_db::connection::Connection`, from the tree
    under review: the bounded exchange (`PQsendQueryPrepared()` and its
    siblings, `PQflush()`, a wait on the socket under the command's bound
    through `atomos-syscall`'s `poll`, `PQconsumeInput()`, `PQisBusy()`,
    `PQgetResult()`), and the result's counts kept.
  - `atomos-before` (runs 3 to 6): the same, with `atomos-libpq` and
    `atomos-db` as at commit 83e74de9721b, before the review's round: the
    blocking `PQexec()` family, and a value's read asking libpq for the
    result's counts.
  - `b-diesel-libpq`: Diesel 2.4.1's `PgConnection` over pq-sys.
  - In runs 6 and 7, a trial of the bounded wait and two variants of it
    take `atomos-libpq`'s and `atomos-before`'s places (see "The cause").
- Each candidate works with 1 and with 16 connections, each connection a
  thread.

## Hardware

Build VMs, each a 64-core guest (AMD EPYC 9V45) with 251 GiB of memory, on
kernel 6.12.122+deb13 (`-cloud-amd64` on atomos-build20, `-amd64` on the
others):

| Run | Host | What | Load at its start | Load beside its rounds |
| --- | --- | --- | --- | --- |
| 1 | atomos-build2 | two candidates | 47.34 | 38.26 to 169.61 |
| 2 | atomos-build16 | two candidates | 63.17 | 34.17 to 122.71 |
| 3 | atomos-build3 | three candidates | 65.95 | 27.89 to 115.42 |
| 4 | atomos-build20 | three candidates | 13.34 | 4.34 to 34.64 |
| 5 | atomos-build20 | a profile, by function | 11.26 | 7.33 to 9.00 |
| 6 | atomos-build20 | three candidates, the trial for this tree | 8.64 | 5.59 to 30.62 |
| 7 | atomos-build20 | two variants of the wait | 12.36 | 7.9 to 25.9 |
| 8 | atomos-build20 | `list` at one connection, profile by function | 11.86 | 8.55 to 11.86 |
| 9 | atomos-build20 | `list` at one connection, three candidates | 8.55 | 8.6 to 38.6 |
| 10 | atomos-build20 | `list` at one connection, the untimed variant | 11.23 | 5.8 to 21.1 |
| 11 | atomos-build20 | `list` at one connection, `#[inline]` on the accessors | 9.42 | 5.8 to 15.3 |
| 12 | atomos-build20 | `list` at one connection, call graphs | 14.27 | 14.27 to 17.77 |
| 13 | atomos-build20 | `list` at one connection, no bounds check of each value | 15.62 | 5.7 to 15.1 |
| 14 | atomos-build20 | `list` at one connection, the check made one test | 6.67 | 5.4 to 21.8 |

The first measurement's atomos-build16 was at 0.50. When run 4 began,
atomos-build20 was at 4.0 and every other lane VM was at 30 to 360.

## Command lines

Through `vm-run.sh`, from the block's directory, after
`cargo xtask build sysroot`. `BEFORE_TREE` names a copy of the tree with
`crates/atomos-libpq` and `crates/atomos-db` of 83e74de9721b:

- run 1: `bash .libpqbench/vm/outer.sh compare 6 10 3`
- run 2: `bash .libpqbench/vm/outer.sh compare 8 10 3`
- runs 3, 4 and 6:
  `BEFORE_TREE=<copy> bash .libpqbench/vm/outer.sh compare3 8 10 3`.
  After the rounds, each candidate runs `point` and `list` once more under
  `strace -f -c`, at one connection for 5 s after a 1 s warm-up.
- run 5: `BEFORE_TREE=<copy> bash .libpqbench/vm/outer.sh where 10`:
  `point` and `write` at one connection for 10 s, under
  `perf record -F 1999` (the guests count no hardware events, and
  `perf_event_paranoid` 2 leaves user space alone), reported by
  `perf report --stdio -n --no-children --sort dso,symbol`
- run 7: `BEFORE_TREE=<variant> bash .libpqbench/vm/outer.sh focus 6 10 3`,
  once for each variant: `point` and `write` alone
- run 8: `BEFORE_TREE=<copy> bash .libpqbench/vm/outer.sh wherelist 10 3`:
  `list` at one connection, three times each, as run 5 profiles
- runs 9, 10, 11, 13 and 14, `list` at one connection alone, 12 rounds:

  ```sh
  BEFORE_TREE=<copy or variant> bash .libpqbench/vm/outer.sh focuslist 12 10 3
  ```

- run 12, in a target of its own, with frame pointers:

  ```sh
  RUSTFLAGS="-C force-frame-pointers=yes" bash .libpqbench/vm/outer.sh graph 10
  perf record -F 999 -e cpu-clock:u --call-graph fp --user-callchain
  perf report --stdio --children --sort symbol -g none
  ```

That is 6 or 8 rounds, each 10 s a workload after a 3 s warm-up, with the
candidates in a shuffled order within every round. The bench is kept
outside the repository and laid into the worktree only for the runs.

## Results

Medians over the rounds. The paired ratio is one candidate's throughput
over another's in the same round, given as its median, its range, and the
rounds in which the first was lower.

### Run 4, the decider (atomos-build20)

| Workload | Connections | atomos ops/s | before ops/s | `PgConnection` ops/s | atomos / `PgConnection` | atomos / before | Processor µs an op, atomos / before / `PgConnection` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| point | 1 | 34,374 | 34,289 | 34,472 | x1.011 (0.90 to 1.03, lower in 2 of 8) | x1.022 (0.94 to 1.25, lower in 2 of 8) | 13.02 / 12.70 / 12.52 |
| point | 16 | 426,785 | 439,857 | 433,017 | x0.991 (0.83 to 1.03, lower in 6 of 8) | x0.967 (0.84 to 1.03, lower in 7 of 8) | 15.69 / 14.79 / 14.75 |
| write | 1 | 5,989 | 6,064 | 6,047 | x0.990 (0.94 to 1.09, lower in 5 of 8) | x0.976 (0.95 to 1.13, lower in 5 of 8) | 63.55 / 59.94 / 60.11 |
| write | 16 | 65,189 | 64,653 | 64,377 | x1.008 (1.00 to 1.17, lower in 1 of 8) | x0.998 (0.94 to 1.05, lower in 5 of 8) | 75.45 / 72.40 / 72.53 |
| list | 1 | 2,328 | 2,501 | 2,483 | x0.949 (0.74 to 1.08, lower in 6 of 8) | x0.952 (0.72 to 1.05, lower in 5 of 8) | 213.38 / 215.19 / 200.06 |
| list | 16 | 29,728 | 28,730 | 29,765 | x1.011 (0.97 to 1.42, lower in 3 of 8) | x1.041 (0.94 to 1.14, lower in 1 of 8) | 273.29 / 285.32 / 266.94 |

System calls for each operation under `strace -c` at one connection. The
counts include the warm-up's operations, about a fifth more than those
counted, alike for all three:

| Workload | Call | atomos | before | `PgConnection` |
| --- | --- | --- | --- | --- |
| point | `sendto` / `recvfrom` / poll | 1.20 / 1.20 / 1.20 | 1.26 / 1.26 / 1.26 | 1.21 / 1.21 / 1.21 |
| list | `sendto` / `recvfrom` / poll | 1.27 / 5.48 / 5.48 | 1.15 / 5.75 / 5.75 | 1.22 / 5.13 / 5.13 |

The poll is `ppoll()` for atomos, with the command's time left as its
timeout. For the other two it is `poll()`, with no timeout.

### Run 3 (atomos-build3, loaded)

| Workload | Connections | atomos / `PgConnection` | atomos / before | Processor µs an op, atomos / before / `PgConnection` |
| --- | --- | --- | --- | --- |
| point | 1 | x1.073 (0.92 to 1.16, lower in 2 of 8) | x1.025 (0.71 to 1.22, lower in 4 of 8) | 13.79 / 13.72 / 13.52 |
| point | 16 | x0.984 (0.87 to 1.04, lower in 4 of 8) | x0.985 (0.88 to 1.20, lower in 5 of 8) | 15.25 / 14.68 / 14.67 |
| write | 1 | x0.986 (0.78 to 1.39, lower in 5 of 8) | x1.008 (0.81 to 1.28, lower in 4 of 8) | 75.43 / 72.61 / 71.40 |
| write | 16 | x0.959 (0.38 to 1.85, lower in 5 of 8) | x1.031 (0.85 to 2.05, lower in 4 of 8) | 82.58 / 76.31 / 75.22 |
| list | 1 | x0.909 (0.65 to 1.37, lower in 6 of 8) | x1.007 (0.69 to 1.38, lower in 4 of 8) | 272.96 / 299.35 / 233.62 |
| list | 16 | x1.115 (0.85 to 1.39, lower in 2 of 8) | x1.153 (0.78 to 1.34, lower in 2 of 8) | 313.76 / 339.92 / 316.62 |

### Runs 1 and 2 (two candidates, loaded)

| Workload | Connections | Run 1 (atomos-build2): atomos / `PgConnection` | Run 2 (atomos-build16): atomos / `PgConnection` |
| --- | --- | --- | --- |
| point | 1 | x0.967 (0.92 to 1.06, lower in 5 of 6) | x0.944 (0.87 to 1.17, lower in 5 of 8) |
| point | 16 | x1.119 (0.88 to 1.37, lower in 1 of 6) | x0.960 (0.82 to 1.11, lower in 5 of 8) |
| write | 1 | x0.915 (0.88 to 0.96, lower in 6 of 6) | x0.989 (0.81 to 1.25, lower in 4 of 8) |
| write | 16 | x0.778 (0.59 to 1.19, lower in 4 of 6) | x1.102 (0.57 to 1.52, lower in 4 of 8) |
| list | 1 | x0.958 (0.76 to 1.24, lower in 5 of 6) | x0.926 (0.55 to 1.06, lower in 6 of 8) |
| list | 16 | x1.028 (0.57 to 1.24, lower in 2 of 6) | x0.716 (0.53 to 1.06, lower in 7 of 8) |

No round of any run had an error.

### The cause (runs 5 to 7)

Run 5's processor time per operation, in µs of user and system time:

| Workload | atomos | before | `PgConnection` |
| --- | --- | --- | --- |
| point | 3.47 / 11.27 | 3.11 / 10.93 | 2.98 / 11.34 |
| write | 14.90 / 58.15 | 12.54 / 56.85 | 11.25 / 56.06 |

Its profiles, compared function by function, show the same libpq, libc and
Diesel functions in the same shares, with two differences:

- **The clock:** samples in `__vdso_clock_gettime` were 119 against 32
  (before) and 23 (`PgConnection`) for `point`, and 144 against 6 and 5 for
  `write`. A single-row command reads the clock four times: once for its
  deadline before the send, once for the time left before the wait, and
  twice inside `atomos-syscall`'s `poll`, which holds its timeout across a
  signal by the clock. `PQexec()`'s wait reads it not at all.
- **Allocation:** `malloc` and its kin had about 150 samples more for
  `point`, none for `write`; not traced further. `atomos-syscall`'s `poll`
  allocates the array it hands the kernel on every call.

Runs 6 and 7 took the wait apart, on a trial of this tree whose bound
counts from the command's first wait, one clock read fewer a command. In
run 6, beside the same two candidates as run 4, the trial cost what this
tree costs, within the rounds' spread: 0.4 to 6.7 % above `PgConnection`'s
processor time, against this tree's 2.4 to 6.7 % in run 4, its throughput
x0.976 to x1.014 of `PgConnection`'s. It was not kept. In run 7 two
variants of the trial took the third candidate's place:

- **timed:** the bound kept, its own clock read taken out, so that only
  `poll`'s two reads remain.
- **untimed:** the wait given no timeout at all, which leaves one read.

Processor µs an operation, trial / variant / `PgConnection`, with the
system time's share, and the paired ratio of the trial's processor time
over the variant's:

| Variant | Workload | Connections | Processor µs | System µs | Trial / variant |
| --- | --- | --- | --- | --- | --- |
| timed | point | 1 | 12.72 / 12.76 / 11.99 | 9.72 / 9.80 / 9.31 | x1.011 (lower in 2 of 6) |
| timed | point | 16 | 15.22 / 15.18 / 14.71 | 11.78 / 11.73 / 11.48 | x1.012 (lower in 1 of 6) |
| timed | write | 1 | 63.36 / 62.25 / 59.23 | 50.33 / 49.64 / 46.04 | x1.026 (lower in 2 of 6) |
| timed | write | 16 | 75.23 / 76.38 / 72.91 | 59.39 / 59.98 / 57.68 | x0.998 (lower in 4 of 6) |
| untimed | point | 1 | 12.82 / 12.28 / 11.95 | 9.81 / 9.46 / 9.38 | x1.006 (lower in 1 of 6) |
| untimed | point | 16 | 15.48 / 14.52 / 14.89 | 11.90 / 11.15 / 11.62 | x1.050 (lower in 0 of 6) |
| untimed | write | 1 | 62.05 / 58.73 / 58.56 | 49.83 / 47.44 / 47.65 | x1.045 (lower in 2 of 6) |
| untimed | write | 16 | 75.50 / 73.00 / 69.94 | 59.45 / 57.22 / 54.94 | x1.034 (lower in 1 of 6) |

The untimed variant against `PgConnection`'s processor time: x1.033,
x0.986 (lower in 6 of 6), x0.993 and x1.045. Throughput moved with none of
them beyond the rounds' spread: every median of the trial, of either
variant, and of `PgConnection`, paired, lies between x0.976 and x1.037.

### `list` at one connection (runs 8 to 14)

Each set is 12 rounds on atomos-build20. Run 11's `atomos-libpq` slot
carried the `#[inline]` trial, and this tree ran in the third slot; in the
other sets this tree ran as `atomos-libpq` and the variant in the third
slot.

| Run | Third candidate | This tree / `PgConnection` | Its processor time | User / system µs an op, this tree / `PgConnection` | Third candidate / `PgConnection`, throughput and processor time |
| --- | --- | --- | --- | --- | --- |
| 9 | the tree before | x0.993 (0.84 to 1.39, lower in 8 of 12) | x1.027 | 160.3 / 156.1, 52.2 / 49.7 | x0.917, x1.097 |
| 10 | untimed | x0.974 (0.95 to 1.08, lower in 8 of 12) | x1.059 | 158.1 / 151.7, 51.7 / 47.7 | x0.970, x1.034 |
| 11 | this tree (`#[inline]` trial as `atomos-libpq`) | x0.998 (lower in 6 of 12) | x1.024 | 156.8 / 152.6, 51.5 / 47.6 | trial x0.979, x1.051 |
| 13 | no bounds check of each value | x0.984 (0.93 to 1.04, lower in 7 of 12) | x1.054 | 158.6 / 152.1, 52.6 / 49.5 | x1.006, x1.019 |
| 14 | the check made one test | x1.004 (0.90 to 1.23, lower in 5 of 12) | x1.025 | 161.7 / 159.7, 53.2 / 47.9 | x0.955, x1.081 |

- **Run 8's profile:** per thousand operations, the samples were 345
  (this tree), 355 (the tree before) and 295 (`PgConnection`). The clock
  had 1.2 and the poll's system call site 10.3 against 10.7, so the gap is
  neither. It lies in the rows' decoding and the allocator, which the
  tree before shares.
- **Run 12's call graphs** (user time 158.3 against 157.5 µs an
  operation):
  - the exchange (`PQisBusy()` beneath it, libpq building the result):
    31.7 % against `PQgetResult()`'s 32.3 %;
  - the rows' decoding (`Vec`'s `from_iter` over Diesel's `LoadIter`):
    29.7 % against 27.9 %;
  - the allocator: 38.3 % against 38.8 %.

  `malloc`'s callers do not resolve, as libc and libpq keep no frame
  pointers.
- **The variants:**
  - Run 13's, with no bounds check of each value, matched `PgConnection`.
  - Run 14's, which checks both indices in one test before converting
    them, ran below it.
  - In the same sets this tree ran at x0.984 and x1.004.

  So the difference between builds of near-identical code is as large as
  the deficit, and none of these changes is shown to mend it.

## Conclusion

- The connection is as fast as `PgConnection` in throughput, on the
  quietest host the day had, but for `list` at one connection (below).
  Run 2's deficit was the load: on its host the
  first measurement's `list` at 16 connections ran at half its quiet rate,
  and the rounds of one candidate ranged by up to a factor of two.
- It takes 3 to 7 % more processor time per single-row command. Most of
  that is the kernel's timer of a bounded wait. The clock's reads are a
  small part, below the rounds' spread.
- `list` at one connection is the exception in throughput. It is lower in
  most rounds, by about 1 % at the median of the quiet sets and 5 % in run
  4, with 2.4 to 5.9 % more processor time:
  - the system time is the timed waits';
  - the user time lies in Diesel's decoding of the rows over `atomos-db`'s
    row, which the tree before shares.

  No cause of the latter was separated from the spread between builds,
  and none is mended: a multi-row read on one connection may cost a few
  per cent more than on Diesel's own connection. The coordinator accepted
  that cost as measured (2027-01-01). 47-atomosdb's pool bench carries it:
  it repeats `list` at one connection on this connection and looks at the
  user time -- the allocator, and the `Rc` and the `Vec` built for each
  row.
- The bound is decision 3's ruling, and a wait the kernel bounds needs a
  timer: the cost is kept, and stated here.
- The value's read now makes no call into libpq beyond `PQgetisnull()`,
  `PQgetlength()` and `PQgetvalue()`, as finding 1 of the binding's first
  review asked. atomos-libpq's test
  `raw::tests::a_result_s_counts_kept_follow_every_change` holds it.
  Against the tree before that change and the bound, `list` at 16
  connections ran at x1.041 in run 4 and x1.153 in run 3.
