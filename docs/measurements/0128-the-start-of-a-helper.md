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
| Rust | 1.100.1 | the same toolchain, through `vm-qemu.sh` |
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

On the build VM, through the coordination script that copies the worktree:

```
VM_HOST=atomos-build nice -n 19 timeout 5400 \
  vm-qemu.sh <worktree> -- \
  -p atomos-confinement --release --test confinement \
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
