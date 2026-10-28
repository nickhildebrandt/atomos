# 0070 — The slowest first, by the runs that passed

**Date:** 2026-10-28
**Question:** The gate with the link's test and the shared prober passed every
test and still failed: the merge tier took 4,259.9 s, the `effect` stage
3,504.3 s of it. The tests' own times add up to 11,502 s, four at a time some
2,900 s. Where did the other ten minutes go?
**Answer:** **Into the order the tests were started in.** The stage starts the
slowest first, by what each took the run before -- and the run before was a
gate in which nine tests failed in seconds on a dangling link to the prober's
cache. The three slowest, 1,060 to 1,350 s each, were kept as 70 to 270 s and
started among the last: the tail of the stage. Ordered by the median of the
last five times each passed in the tier, the same times make 2,914 s, as a
schedule of the run's own numbers shows. And the link's test, 757 s of it,
leaves out in a merge what the router's and the desk's tests do already:
162.3 s alone, the prober found built. By the medians, the stage comes to
some 2,800 s and the tier to some 3,550 s -- under its hour, though not by
much: what the next acceptance test costs is paid for first.

---

## Input

The gate's log of the merge tier on the tree with the link's test world and
the shared prober (measurement 0069): each acceptance test's time and the
median of its last passing runs in the tier, as the `effect` stage says them,
and the times the stage ordered the tests by, kept from the run before.

## Hardware

An AMD Ryzen 7 PRO 8700G, 16 threads, 60 GB; the owner's desktop running
beside it. KVM.

## Method

The run's 25 test times, scheduled again four at a time as `xargs -P 4`
starts them -- each on the slot that frees first -- once in the order the
stage used and once by the medians of the passing runs. The link's test
alone, in the merge tier, with `--leave-out disturbing`, by
`cargo test --features qemu`.

## Raw numbers

| What | Seconds |
| --- | ---: |
| The merge tier, whole | 4,259.9 |
| `effect`, as run | 3,504.3 |
| The tests' times, one after another | 11,502 |
| The same times, slowest first by the passing medians | 2,914 |
| Without the link's test, by the medians | 2,753 |
| Kept from the failed run: the vault from the hypervisor | 267.2 (median 1,497.4) |
| Kept from the failed run: the claims answered and broken | 69.5 (median 1,310.9) |
| Kept from the failed run: the containers baked | 93.4 (median 1,083.3) |
| The link's test in the gate, every disturbance done | 757.2 |
| The link's test alone, leaving out the disturbances, the prober built | 162.3 |

## What it means

- **A failed run says nothing of how long a test takes.** The order is now
  the median of the last five passing times in the tier, read from the times
  kept under `target/test-times/`; the file that kept only the last run's is
  gone. A test not timed yet still goes first.
- **The link's test asks the link in a merge**, and what is done to a router
  once its claims held is asked of the router's own tests; the long tier
  does both (Q-189).

## What is not measured here

The merge tier whole, which the gate that commits it says.
