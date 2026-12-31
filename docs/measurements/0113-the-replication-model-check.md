# 0113 -- The replication model check

**Date:** 2026-12-20
**Question:** [Decision 0127](../decisions/0127-volumes-replicated-by-atomos.md)
proves the rules of a replicated volume's Lease by running the shipped
agent of `atomos-replication` on three machines under every fault schedule
(`crates/atomos-replication/tests/model.rs`). How large is what it
explores, does every rule taken away break what it protects, and how fast,
and is the crate's optimisation in a debug build worth its line in the
workspace's `Cargo.toml`?
**Answer:** The shipped rules hold over **832,008 runs** of thirty ticks
each, 25.3 million ticks in all, from 203,549 fault schedules, systemd's
watchdog over every agent; each of the seventeen mutants breaks its
property, the slowest found in 3.4 s. The test target takes **8.7 s** of
wall time optimised in a debug build against **35.9 s** unoptimised, and
2 min 0 s of the cores against 8 min 48 s:
`opt-level = 3` for the crate stays, its overflow checks on.
**Amended 2026-12-30:** of the superseded rules. The model it measured
-- the node agent's Lease inside a site, its takeover, confirmation and
self-fence, run as `lease::Agent` on three machines -- was removed with
`crates/atomos-replication/src/lease/` and its `tests/model.rs` by the
owner's D-20261226-1644 and D-20261227-2253 ([decision
0127](../decisions/0127-volumes-replicated-by-atomos.md), amended
2026-12-30): nothing on ordinary storage is taken over inside a site any
more. Its figures -- the 832,008 runs, the 203,549 fault schedules, the
seventeen mutants -- describe a model no longer in the tree and are no
figure of atomos's replication as it stands. What replaces it is
[measurement 0563](0563-the-planned-move-model-check.md), the planned
move's model check, which also measures the crate's `opt-level` entry
anew; this record's conclusion on that entry holds for the tree it was
taken on only.

---

## Input and hardware

- This host: AMD Ryzen 7 PRO 8700G (8 cores, 16 threads), 60 GiB of
  memory, Linux 6.12.121+deb13-amd64, Debian 13; rustc 1.100.1.
- The model as of this measurement: ticks of 500 ms, a horizon of 30
  ticks, a node verdict after 4 silent ticks, a snapshot every 2 ticks,
  clocks at plus or minus 5 % (`DRIFT` 50,000 parts per million); single
  faults of eight kinds (partition, freeze, a hung agent, a lagging copy,
  lost answers, a silent kubelet, stale reads, and for one mutant a
  stepped wall clock) beginning at ticks 1 to 8 and lasting each span to the horizon
  or for good; pairs on the grid of beginnings 1, 3, 5, 7, 9, 11 and
  spans 2, 5, 10, 20 ticks or for good; drains to either copy at ticks 1
  to 8, alone and with each fault of that grid. The explorer splits the
  schedules over every core and reports the first broken schedule in
  their order, as one thread would.

## Method

The test target in the debug profile, with and without the workspace's
`[profile.dev.package.atomos-replication] opt-level = 3`, after a build
with `--no-run`:

```console,ignore
$ time (nice -n 19 timeout 900 cargo test -p atomos-replication --test model)
```

The counts and the schedule each mutant broke under were read once from a
test added for the measurement and taken out after it, which explored each
mutant on its own and said what it found.

## Results

| Build | Wall time | Cores' time |
|---|---|---|
| debug, unoptimised | 35.9 s | 8 min 48 s |
| debug, `opt-level = 3` | 8.7 s | 2 min 0 s |

The shipped rules alone: 832,008 runs, 25,312,380 ticks, 203,549
schedules, 3.4 s optimised.

| Mutant: the rule taken away | Property broken | Found after | The first schedule that broke it |
|---|---|---|---|
| The self-fence | 8, no healthy agent killed | 0.03 s | `a` partitioned 1 to 5: it may hold no more, keeps serving, stops pinging, and its watchdog kills it -- which stops the workload all the same |
| The early fence, the pings to the belief's end | 1, one writer | 0.21 s | `a` partitioned 1 to 21, its agent hung 11 to 16 |
| The early fence (fenced at the belief's end) | 8 | 0.03 s | `a` partitioned 1 to 5 |
| The seal at a start | 9, never `zfs receive -F` | 0.04 s | `a` frozen 1 to 14 |
| The seal at a fence | 9 | 0.02 s | `a` partitioned 1 to 14 |
| The node verdict | 2, no needless failover | 0.06 s | `a`'s agent hung 1 to 12 |
| The expiry wait (successors wait 2 s) | 1 | 0.01 s | `a` partitioned 1 to 6 |
| The boot clock (a wall clock, stepped) | 1 | 0.23 s | `a` partitioned 1 to 11, `b`'s clock stepped 1 to 11 |
| Drift and margins (client-go's rule) | 1 | 0.19 s | `a` partitioned 1 to 21, its agent hung 9 to 14 |
| The compare-and-swap | 2 | 0.24 s | `a` partitioned 1 to 6, `b` reading stale 5 to 15 |
| Compare-and-swap and admission policy | 5, the token only rises | 0.02 s | `a` partitioned 1 to 14 |
| The confirmation at start | 1 | 0.24 s | `a` partitioned 1 to 21 and reading stale for good |
| The token on the data path | 6, no lower generation pulled | 0.04 s | `a` frozen 1 to 17 |
| The newest-copy rule | 3, no older copy promoted | 0.24 s | `a` partitioned 3 to 23, `b` 1 to 3 |
| The pulled final snapshot | 4, a drain loses nothing | 3.4 s | a drain to `b` at tick 1, `b`'s copy lagging 1 to 3 |
| The `renewTime` (a write that changes nothing is a no-op) | 7, progress | 0.01 s | no fault: the holder's renewals buy nothing, it fences itself, and nobody may take over |
| The `renewTime` and the check of an answered version | 1 | 0.17 s | `a`'s kubelet silent 1 to 14: its confirmation changes nothing, is believed, and `b` takes over on time |

Before the explorer, a search over the model's whole states, each state
hashed and every successor of every fault followed, grew past use: 108,000
states by the fourth tick in 3.2 s and 2.57 million by the seventh in
72 s, optimised, with thirty ticks to go.

## Conclusion

- The explorer covers every single fault at every beginning and span,
  every pair on the grid and every drain within seconds, so the check
  runs in every stage as an ordinary test; a state-space search over the
  same model does not finish.
- Every rule of decision 0127 is needed: each mutant breaks the property
  it protects, within the first second for all but the drain's. The
  holder's and the successor's sides of the timing are shown needed
  together, not each alone (decision 0127, rule 13).
- The crate's `opt-level = 3` in debug builds saves 21 s of wall time and
  four and a half minutes of the cores in every run that tests it.
