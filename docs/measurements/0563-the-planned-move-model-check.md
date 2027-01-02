# 0563 -- The planned move's model check

**Date:** 2026-12-30
**Question:** [Decision 0127](../decisions/0127-volumes-replicated-by-atomos.md),
amended 2026-12-30, proves the planned move of a volume set by running the
shipped `atomos_replication::moves` -- its record of the steps and the
target's decision -- with two executors on three machines under every
fault schedule (`crates/atomos-replication/tests/model.rs`, rule 12). How
large is what it explores, does every rule taken away break what it
protects, and how fast, and is the crate's optimisation in a debug build
still worth its line in the workspace's `Cargo.toml` now that the Lease
agent's model it was measured for ([measurement
0113](0113-the-replication-model-check.md)) is gone?
**Answer:** The shipped rules hold over **457,826 scenarios** of forty
ticks, 18.8 million worlds in all, and 20,000 drawn schedules; each of the
six mutants breaks its property, the slowest found in 0.28 s, and a
seventh -- the placement written without a second check of the record --
breaks nothing, so that check was taken out. The test target takes
**60.7 s of the cores** optimised in a debug build against **351.1 s**
unoptimised, and 4.9 to 9.9 s of wall time against 23.3 to 27.7 s on a
loaded machine: `opt-level = 3` for the crate stays, its overflow checks
on.

---

## Input and hardware

- **Tree:** develop 784b39f70f5 with the lane's (moveremoval) staged
  changes of 2026-12-30 20:55.
- **Hardware:** atomos-build10, an Azure VM of 64 processors, AMD EPYC
  9V45, 251 GiB of memory, Linux 6.12.122+deb13-amd64, Debian 13; rustc
  1.101.0. Every figure is of one run there on 2026-12-30 between 20:55
  and 21:05, the VM loaded by other lanes at 170 to 185 (each run's load
  is in the log); the cores' time is the steadier figure on a loaded
  machine.
- **The model:** machines `a` (the home of two volumes and the move's
  source), `b` (the target) and `c` (a copy pulling from the home the
  record names); two executors; a horizon of 40 ticks, progress held
  where every fault ended by tick 20, an executor's bound of 6 ticks, a
  snapshot every 3 ticks. Faults of eight kinds -- a crash, a torn order
  (the power cut inside it), a partition, lost answers, no room on the
  machine, an executor killed, paused (its order arriving late) or
  cancelled by a person -- on each machine, each executor or both
  executors.
- **Exhaustively:** no fault under both orders of the executors (2);
  every single fault beginning at ticks 1 to 24 and lasting 1, 2, 3, 5 or
  8 ticks or for good, under both orders (24 placements x 24 x 6 x 2 =
  6,912); every pair of faults on the grid of beginnings 1, 3, 5, 6, 7, 9
  and 11 and spans 1, 3, 8 ticks or for good, under both orders (672
  faults, 225,456 pairs, 450,912 scenarios). **Drawn:** seeds 0 to 19,999,
  each up to four faults, half of them settled by tick 20
  (`atomos_testkit::simulation`). The explorer splits the scenarios over
  every core and reports the first broken scenario in their order, as one
  thread would.

## Method

The test target in the debug profile, with the workspace's
`[profile.dev.package.atomos-replication] opt-level = 3` and with it
overridden to 0, after a build of each with `--no-run`, three runs of
each in turn (`run5.sh` of the lane, on the build machine):

```console,ignore
$ cargo test --locked -p atomos-replication --test model --no-run
$ cargo test --locked --config 'profile.dev.package.atomos-replication.opt-level=0' \
    -p atomos-replication --test model --no-run
$ TIMEFORMAT='%R real %U user %S sys'
$ time cargo test --locked -p atomos-replication --test model
$ time cargo test --locked --config 'profile.dev.package.atomos-replication.opt-level=0' \
    -p atomos-replication --test model
```

The counts, and the scenario and seed each mutant broke under first, were
read once, optimised, from a test added to the end of `tests/model.rs`
for the measurement and taken out after it:

```rust,ignore
#[test]
fn measured_once() {
    let at = std::time::Instant::now();
    match explore(Mutant::Shipped, &[]) {
        Ok(explored) => println!(
            "MEASURE shipped {} scenarios, {} ran, {} ticks, {:?}",
            explored.of, explored.ran, explored.counted, at.elapsed()
        ),
        Err((broken, index)) => println!("MEASURE SHIPPED BROKEN {broken} at {index}"),
    }
    let at = std::time::Instant::now();
    match simulated(Mutant::Shipped, &[]) {
        Ok(ticks) => println!("MEASURE drawn shipped {ticks} ticks, {:?}", at.elapsed()),
        Err(failure) => println!("MEASURE DRAWN SHIPPED BROKEN {}", atomos_error::said(&failure)),
    }
    for (mutant, _, _) in MUTANTS {
        let at = std::time::Instant::now();
        match explore(mutant, &[]) {
            Ok(explored) => println!("MEASURE {mutant:?} nothing, {explored}"),
            Err((broken, index)) => println!(
                "MEASURE {mutant:?} property {} at scenario {index} tick {}: {} -- {:?}; {:?}",
                broken.property, broken.tick, broken.what, scenarios()[index], at.elapsed()
            ),
        }
        let at = std::time::Instant::now();
        match simulated(mutant, &[]) {
            Ok(ticks) => println!("MEASURE drawn {mutant:?} nothing, {ticks}"),
            Err(failure) => println!(
                "MEASURE drawn {mutant:?} {}; {:?}",
                atomos_error::said(&failure),
                at.elapsed()
            ),
        }
    }
}
```

```console,ignore
$ cargo test --locked -p atomos-replication --test model measured_once -- --exact --nocapture
```

The seventh mutant, the placement written whatever the record says, was
explored the same way one run before (atomos-build2, 20:50), with the
version fence in place: it broke nothing in all 457,826 scenarios and
20,000 seeds, and was taken out with the check it removed.

## Results

| Build | Wall time, three runs | Cores' time (user and system), three runs |
|---|---|---|
| debug, `opt-level = 3` | 6.73 s, 4.92 s, 9.92 s | 60.8 s, 61.1 s, 60.2 s |
| debug, unoptimised | 23.33 s, 27.75 s, 23.73 s | 351.4 s, 352.3 s, 349.5 s |

Every run passed its eleven tests. The shipped rules alone: 457,826
scenarios, 18,770,866 worlds (41 a run, tick 0 among them), 5.26 s; the
drawn schedules 820,000 worlds, 0.48 s -- optimised, each with every core.

| Mutant: the rule taken away | Property broken | Exhaustively: found after | The first scenario that broke it | Drawn: first seed |
|---|---|---|---|---|
| The release before the take | 1, one home | 0.09 s | none: the target takes while the source is still the home, tick 6 | 2 |
| The final snapshot awaited (by the move and by the target) | 2, nothing lost | 0.13 s | `a` without power 5 to 6: the pull is recorded though the target could pull nothing, and the target takes what it holds, tick 7 | 1,390 |
| The target's word before the way back | 1 | 0.12 s | `b` without power 7 to 12: once it is back, one executor's take reaches it in the tick the other turns the move back without its word and makes the source the home again, tick 13 | 10 |
| The take before the placement | 1 | 0.08 s | none: the workload starts on `b`, which the record does not name, tick 7 | 2 |
| The take's first snapshot | 8, the copy follows the home | 0.05 s | none: the copy's pull from `b` is refused, its list at 0.1 below the record's 0.2, tick 8 | 2 |
| The order fenced by the record's version | 5, nothing received into a home | 0.28 s | executor 0 paused 2 to 7, executor 1 first: its seed of tick 2 reaches `b` after `b` took the volumes, tick 7 | 331 |
| The placement written only at the order's version | none | -- | -- | none |

## Conclusion

- The explorer covers every single fault at every beginning a move and
  its way back pass through, every pair on the grid and 20,000 drawn
  schedules in seconds, so the check runs in every stage as an ordinary
  test.
- Every rule of the planned move in decision 0127 rule 8 is needed: each
  mutant breaks the property it protects within the first 0.3 s. The
  final snapshot is awaited twice, by the move and by the target, and the
  mutant takes both away: either alone keeps property 2. A second check
  of the record where the placement is written is not needed beside the
  version fence, for every way back from a stop reinstates the source by
  an order of a later version before it places the workload there; it
  was taken out.
- Properties 3, 4 and 6 are broken by no mutant and stand as guards: the
  generation a take writes is the one `Move::asked` computed, a copy's
  floor is `copies::plan`'s own refusal, and where the workload may run is
  read from the same recorded step the orders are given by -- no rule of
  the order of steps stands in for them.
- The crate's `opt-level = 3` in debug builds saves 290 s of the cores
  -- about 4 min 50 s -- and 14 to 23 s of wall time in every run that
  tests it, a factor of 5.8 in the cores' time: it stays.
