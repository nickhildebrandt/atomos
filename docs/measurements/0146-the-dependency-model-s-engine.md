# 0146 -- The dependency model's engine

**Date:** 2026-12-21
**Question:** Does `atomos-graph` ([decision
0159](../decisions/0159-the-dependency-model-s-engine.md)) give the answers
the dependency-model research's lab gave -- its own hand-written analyses
and the Datalog engine ascent, which agreed -- on the lab's own project, to
the byte, and how fast is it there and on a project of its own tests?
**Answer:** **Identical on every hash the lab recorded**: the order's set
and, with a cycle, its component and what waits; the level order, the same
sequence as ascent's order by level and node; 1,000 affected sets; and the
48,471 minimal cut sets of order one and two. On the lab's project of
96,460 nodes and 320,632 edges it takes **6.5 ms** for the order, **7.4 ms**
for 1,000 affected sets and **68 ms** for the cut sets (medians of five,
load 7.6), against the lab prototype's 6.3, 4.6 and 41 ms at load 4 to 11
-- the same order of magnitude, ascent's 3.4 s, 38 ms and 2.0 s two to
three orders above both.

---

## Input and hardware

- This host: AMD Ryzen 7 PRO 8700G (8 cores, 16 threads), 60 GiB of
  memory, Linux 6.12.121+deb13-amd64, Debian 13; rustc 1.100.1, release
  profile of a scratch crate (`codegen-units` 16, no LTO, as the lab's);
  every run under `nice -n 19`; the host shared, its load average logged
  with each run.
- **The lab's project**: `research/dependency-model-lab/core/src/gen.rs`,
  seed 42 -- `large` (96,460 nodes, 320,632 edges, 2,000 machines, 2,298
  top-level services), `large-cycle` (the same and a cycle of three module
  kinds) and `home` (53 nodes). Its graph was handed to `atomos-graph`
  node by node, its edge kinds as relations: `DependsOn` as
  `Requires(Hard)`, `RunsOn`, `PlacedIn` as `LocatedAt`, `PoweredBy`,
  `ConnectedVia` as `UplinkedVia`, `Member` as `HasMember`, `OrderedAfter`,
  and `ReplicatesTo` -- which no analysis of the lab follows -- as
  `Observes`. The adapter, a scratch crate outside the repository, read
  the lab's analyses' inputs (its 1,000 queries of seed 9, its candidates
  and top services) and hashed the outputs as the lab's `hashes` does:
  FNV-1a over the rows, sorted.
- **The tests' project**: `crates/atomos-graph/tests/measurement.rs`, a
  generator of the same shape written for the crate -- four sites of 700,
  500, 500 and 300 machines in racks of 20, two feeds a rack and 85 % of
  machines on both, a second top-of-rack switch in 30 % of racks, two
  spines at the first site, 60 crates, 150 module kinds, thirty modules a
  machine, 2,300 services of one to six instances needing one to all of
  them, six agents a machine -- 115,537 nodes and 276,556 edges. Since
  2026-12-23 (roadmap M3.186) it draws from the workspace's one seeded
  stream, `Seeded` (in atomos-cryptography then, in
  `atomos_syscall_process::random` since 2026-12-29), whose multiply-shift
  reduction takes the high bits of a draw where the generator's own
  remainder took the low: the same shape from the same seed is 121,183
  nodes and 294,139 edges. Of the tests' figures below, the first are
  the earlier project's and the second the current one's.

## Agreement with the lab

| Analysis | Lab (hand and ascent) | `atomos-graph` |
| --- | --- | --- |
| order, `large`: set of ordered nodes | `92155f5df24f0c65` | `92155f5df24f0c65` |
| order, `large`: the sequence by level and node (ascent's `order_hash`) | `ccf08b7f1e06fa95` | `ccf08b7f1e06fa95`, 36 levels |
| order, `large-cycle`: ordered, the component {200, 201, 202}, what waits | `1bbc273df0536006` | `1bbc273df0536006` |
| order, `home` / `home-cycle` | `d237e5319a9a0741` / `cc0c8553137211c6` | the same |
| order, `home`: the sequence (ascent) | `0b2349bc5b0b7651` | `0b2349bc5b0b7651` |
| 1,000 affected sets, `large` (113,435 rows) | `7a4a228d978643b1` | `7a4a228d978643b1` |
| cut sets, `large`: 48,471 rows, 5,520 of one | `30d6f500c3076cf1` | `30d6f500c3076cf1`, 48,471 rows, 5,520 of one |

The level order is the lab's ascent order -- the lattice of levels sorted
by level and then by node -- and not the lab's hand order, which took
the smallest ready node first (Kahn with a heap): the registry's rounds
(now its `levels()`) were levels already, and a level says what may run side by side.

## Time

The lab's project, five processes, load average 7.6 to 7.7:

| Analysis | runs (ms) | median | lab's hand engine (load 4-11) |
| --- | --- | --- | --- |
| graph made from its nodes and edges | 42.4, 36.9, 38.0, 54.3, 35.9 | 38.0 | (not measured: its arrays were the generator's) |
| order in levels | 8.52, 5.28, 7.22, 6.54, 6.07 | 6.54 | 6.3 |
| 1,000 affected sets | 8.70, 6.91, 7.11, 8.41, 7.38 | 7.38 | 4.6 |
| structure function made, and the cut sets of order one and two | 72.2, 61.7, 68.2, 75.5, 59.2 | 68.2 | 40.9 |

The tests' project, median of five in one process each, three processes
at load 7.6 to 8.5: the graph made in 69 to 74 ms, the order in 2.2 to
2.7 ms, 1,000 affected sets in 1.6 to 2.2 ms, the cut sets in 97 to 111 ms
(46,138 rows, 33,888 of two, 23,862 pairs tried), the order refused with
its cycle named in 2.2 to 2.7 ms. Run with `cargo test --release -p
atomos-graph --test measurement -- --ignored --nocapture`.

The same command on the project drawn from `Seeded` (M3.186), median of
five in one process each, two processes on atomos-build14 on 2026-12-23,
the second at a load of 0.07 a core: the graph made in 95.7 and 99.5 ms,
the order in 2.09 and 2.20 ms (20 levels), 1,000 affected sets in 1.40 and
1.47 ms, the cut sets in 77.6 and 76.8 ms (40,594 rows, 13,127 of one and
27,467 of two), the order refused with its cycle named in 2.69 and 2.63
ms; the hashes, the same in both, `bdbbd179a2bb9d54` for the order,
`7e8bdbd31b91e399` for the affected sets and `e2c57e05c1c9d995` for the
cut sets. The test prints no count of the pairs tried.

Where the library is slower than the lab's prototype, it pays for what the
prototype left out: every closure and every list of cut sets is sorted, so
that its order is the nodes' and not the walk's; nodes are any ordered
type rather than the generator's numbers; the structure function is made
from the graph inside the measured time. None of it is near a budget: a
project's whole risk analysis is a tenth of a second.

## Determinism

The order and the cut sets are the same when the tests' project is handed
over in the opposite order (the measurement's own assertion), and the
crate's property tests hold every analysis to the
same answer for any shuffle of nodes, groups and edges (`prop_shuffle`),
and to a plain fixed point -- the longest-path levels, reachability both
ways for a component, a breadth-first distance for a chain, the structure
function iterated to its fixed point and every set of one and two tried
for the cut sets -- over graphs of up to nine nodes and 24 edges of every
relation (20,000 cases each, passing, besides the tier's count).

## What this does not show

- The lab's Datalog and CP-SAT figures are the research's
  (`research/dependency-model-lab/RESULTS.md`), not repeated here.
- Scheduling (the lab's ALAP and makespan heuristics) is not in this
  crate yet (roadmap M3.109).
- Timings on a shared host vary by tens of per cent; the hashes do not.
