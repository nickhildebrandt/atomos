# 0128 -- The start of a helper: what its confinement costs

**Date:** 2026-12-20
**Question:** A desktop program's helper confines itself before its work
([decision 0139](../decisions/0139-the-desktop-s-helpers-confine-themselves.md)):
its limits, `no_new_privs` and no dump, a Landlock domain with no path, a
seccomp allow-list. desktop-quality SE-3 gives the helper's layers a budget
of **3 ms at the 95th percentile**. How long do the layers take, and how
long does a helper take from its parent's request to its first word?
**Answer:** **The layers take 52 µs to 54 µs at the median and 61 µs to
63 µs at the 95th percentile**, the slowest of 300 runs 138 µs on the
development host and 271 µs on the build VM -- a twentieth of the budget at
p95, a tenth at the worst. A helper is started, confined and has said its
first word **0.55 ms (development host) to 0.66 ms (build VM) at the
median**, 0.59 ms and 0.77 ms at the 95th percentile. Most of that start is
the C library's spawn, the loading of the binary and Rust's runtime, not
the confinement. The crate's tests gate the layers at the 95th percentile
of 40 confinements, at most 3 ms.

---

## Input

**The helper.** The probe of `atomos-confinement`'s breaker tests
(`crates/atomos-confinement/tests/confinement.rs`): the test binary itself,
started with `probe` as its first argument, built in the release profile
(`--release`). It is started by `atomos_confinement::launch::Helper::start`
-- `pidfd_spawn(3)` with one descriptor, its end of a Unix stream pair, as
its standard input, an empty environment and clean signals -- takes its
channel, and lays its layers by `atomos_confinement::layers::confine` with
the probe's limits (address space 1.25 GiB, a file's size 0, 8 descriptors)
and the probe's blessed list (`tests/golden/probe/system-calls`: `mmap`,
`munmap`, `recvfrom`, `sendto`). The list's text is read inside the timed
span, so the number includes reading it.

**The two numbers.**

- *The layers*: in the helper, `Instant::now()` before `confine` (with the
  list's reading) and `elapsed()` after it; the helper writes the
  nanoseconds to its channel, and the parent reads them.
- *Started to its first word*: in the parent, `Instant::now()` before
  `Helper::start`, `elapsed()` once its whole first line has been read
  from the channel. This covers the spawn, the dynamic loader, Rust's
  runtime, the channel's copy, the layers and the write.

Each run is a new helper; the parent ends it by `SIGKILL` and waits on its
pidfd before the next. There are 300 runs of each kind, one after the
other.

## Hardware and software

| | Development host | Build VM (`atomos-build`) |
| --- | --- | --- |
| CPU | AMD Ryzen 7 PRO 8700G, 16 threads | AMD EPYC 9V45, 64 vCPUs (Azure Spot) |
| Memory | 60 GiB | 125 GiB |
| Kernel | Debian 6.12.121+deb13-amd64 | Debian 6.12.122+deb13-cloud-amd64 |
| C library | Debian glibc 2.41-12+deb13u6 | Debian glibc 2.41-12+deb13u6 |
| LSMs | landlock among them, ABI 6 | lockdown, capability, landlock, yama, apparmor, tomoyo, bpf, ipe, ima, evm |
| Rust | 1.100.1 | the same toolchain, from a checkout of the commit |
| Load | about 3.6 (other builds) | its own build, then idle |

SE-3 names a 4-vCPU reference guest. Neither host is that guest. The
layers are a handful of system calls on one thread, so the core count does
not enter. A slower guest's clock would; at a twentieth of the budget there
is room for that.

## Command lines

On the development host:

```
nice -n 19 timeout 900 cargo test -p atomos-confinement --release --test confinement \
  -- --ignored the_start_budget_measured --nocapture
```

On the build VM, from a checkout of the commit, the release programs
built first as [for a QEMU test](README.md#running-a-records-commands):

```
cargo test --locked -p atomos-confinement --release --test confinement \
  -- --ignored the_start_budget_measured --nocapture
```

The test `the_start_budget_measured` is ignored by default. It runs the 300
and 300 and prints the percentiles. The gated test is
`the_layers_are_laid_within_the_start_budget`: 40 runs, the 95th percentile
at most 3 ms.

## Raw numbers

Nanoseconds. Here the percentile *p* is the value at index
`n * p / 100` of the 300 sorted from fastest, counted from 0. The gate takes
index `n * 95 / 100 - 1` of its 40, the 38th fastest, so that its two
slowest runs do not decide.

| | p50 | p95 | p99 | max |
| --- | --- | --- | --- | --- |
| Layers, development host | 54,290 | 61,493 | 73,906 | 138,095 |
| Layers, build VM | 52,268 | 63,004 | 81,431 | 270,764 |
| Started to first word, development host | 546,830 | 593,595 | 635,663 | -- |
| Started to first word, build VM | 660,754 | 772,014 | 817,427 | -- |

The test printed only these percentiles; the 300 values of each run were
not kept. To keep them, change the `println!` to print `times` and `starts`
whole.

### After the review: two more calls

The review of 2026-12-20 added two calls to the layers: a fifth limit,
processor time (`RLIMIT_CPU`), and the parent-death signal
(`PR_SET_PDEATHSIG`). The same command on the development host, after
them, the load about 4 (other builds):

| | p50 | p95 | p99 | max |
| --- | --- | --- | --- | --- |
| Layers, development host | 58,719 | 64,920 | 100,495 | 200,981 |
| Started to first word, development host | 545,816 | 594,596 | 764,760 | -- |

Four microseconds more at the median and three at p95, within what the
host's load moves the numbers by; the start is unchanged. The budget holds
as before.

## Conclusion

- SE-3's budget for the layers holds with room to spare: about 62 µs at
  p95 against 3 ms. The gate at 3 ms does not fail on a busy host; the
  slowest of 600 runs was 271 µs.
- A helper per open archive (M12.26) costs well under a millisecond to
  start in this form. The archive reader's own budget is its first entry
  within 10 ms p95, so there is room left.
- Not measured here: the same on SE-3's 4-vCPU reference guest, which comes
  with the desktop's benchmark gate (SE-3's `desktop-bench`, M12.26's
  measurements), and a helper binary of a reader's size rather than a test
  binary.

## Addendum (2026-12-21, M0.115): the latency claim moves here

The crate's gate no longer holds the layers to SE-3's 3 ms on the wall
clock. `the_layers_are_laid_within_the_start_budget` failed whenever the
machine running it was loaded: effectred's stage 2 twice on atomos-build3
(load 48 on 64 processors, p95 6.2 ms), the `flakes` stage at a pressure of
67 % (three starts of 4.7 to 10.8 ms beside 0.13 to 0.23 ms), flakes2 2 of
72 runs. Reproduced on atomos-build8 with the probe and the noise pinned to
four processors: 2 of 216 runs beside 16 wakers, 90 of 216 beside 8 busy
loops and 16 wakers at nice 0, each failure 37 starts of 0.11 to 0.16 ms
and three or more of 3.4 ms to 983 ms -- a slice, or many, spent runnable
on a queue. The code's work did not change; the clock counted the queue.

So the latency is what this measurement says, taken where the machine has
room, and the gate holds what the code controls (CONTRIBUTING §5d rule 45):

- `the_layers_are_laid_in_their_order_and_nothing_in_the_start_waits`:
  the trace of the real probe, from its reading of its processor time
  before the layers to its first word, holds the twelve calls of the
  layers in their order and then the word, and beside them only calls
  that return without waiting -- so no timer and no event is waited for
  in the start. A 1 ms sleep laid into the span fails it (its breaker).
- `the_layers_take_within_the_start_budget_of_processor_time`: SE-3's
  3 ms at the 95th percentile of 40 starts, counted in the probe's
  processor time (`CLOCK_PROCESS_CPUTIME_ID`, the scheduler's exact count,
  read by the probe before its layers and by its parent once it has said
  its first word -- the filter keeps the probe from reading it after).
  Twice the budget's work laid into the span is counted (its breaker).

Under the load that failed the old test 90 times in 216, both passed 216
of 216. Together they bound the wall latency on a machine with room: a
start that waits for nothing and computes 0.27 ms (p95, debug build) is
delayed on the clock only by the run queue.

`the_start_budget_measured` now prints the layers' wall-clock and
processor-time percentiles side by side, and the start to the first word.
Run it on a quiet, reserved VM (not one running gates), release build, as
above. On atomos-build8 at a load of about 8 (other gates), debug build:
wall p50 151 us, p95 219 us, max 336 us; processor p50 185 us, p95 268 us
(the processor span also holds the word's write); started to first word
p50 1.20 ms, p95 1.57 ms.
