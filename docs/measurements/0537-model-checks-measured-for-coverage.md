# 0537 -- The model checks measured for coverage

**Date:** 2026-12-29
**Question:** Two coverage runs of 2026-12-29 -- develop f5500f95ea8 on
atomos-build23 and foldtrainsys2's pin 0bf725de1b3 on atomos-build15 --
ended past the half hour a program never measured is given (1,800 s,
decision 0144 point 4; the coverage step's own deadline is far longer)
with no line uncovered, still running the cluster's turn's model
(`crates/atomos-etcd/tests/model.rs`), whose tests the plain build runs in
seconds. Why is the build measured for coverage so much slower, what of it
is the models' own waste, and what makes a model check end in time there
without cutting the plain run?
**Answer:** **Threads, not the models.** The build measured for coverage
adds every line it runs to a counter that every thread of the process
adds to atomically (rustc's `-C instrument-coverage`, measurement 0180),
so that threads running the same lines wait on each other's counters: on
one VM, the turn's drawn schedules took 17.4 s of the processor plain and,
measured for coverage, 107.3 s on one thread (6.2 times), 423.9 s on
eight, 1,299.2 s on thirty-two and 2,602.8 s on sixty-four -- their clock
109, 63, 98 and 98 s: past eight threads, more only cost more. The models do waste too,
and the turn's model was mended where it did (its exhaustive exploration
179.1 s of the processor before, 85.3 s after), but no mending of a model
brings sixty-four contending threads near two minutes: measured for
coverage the turn's exhaustive exploration took 1,020 s before, and every
rule taken away ran past the 1,800 s it was given. A model check measured
for coverage now runs on one thread a drawn share of its cases, one in
fifty, with each planted fault's first breach kept: the turn's slowest
test there takes 16.3 s, every assertion the plain build makes holding
the same, and the plain build explores every case.

---

## Input and hardware

- **Tree:** before, develop f5500f95ea8; after, the lane's staged tree
  (modelcoverage) of 2026-12-29 22:00, the counting patch below applied.
- **Hardware:** atomos-build16, an Azure VM of 64 processors, AMD EPYC
  9V45, every figure below of one run there on 2026-12-29 from 21:57 to
  23:08, the VM loaded by other lanes at 110 to 222 (each row's load is in
  the log); the processor time is the steadier figure on a loaded machine.
- **QA's repetition** (unit qa-modelrule-alone on atomos-build14, at
  f5500f95ea8; its log, 5,758 bytes, SHA-256
  `8b92922e51ebd4e7af519993d818cfe3d5e2bed6501672e33962ab488b144e61`, is
  not in the repository): the turn's
  `every_rule_taken_away_breaks_what_it_protects` alone, measured for
  coverage on sixty-four threads, 1,525 s, its host loaded at 147.
- **Log:** the run's output, every `ROW` line, is kept beside this record
  ([m0537.log](0537-model-checks-measured-for-coverage/m0537.log)).

## How

Every test of both models' programs alone (`--exact`, one libtest thread),
on one VM, in one run of the script below from the tree's root (on the
build machine): plain and measured for coverage, the tree before the change
(develop f5500f95ea8) and after it, the four runs of a test one after the
other so that each pair shares its load; bash's `time` gives the clock and
the processor (user and system); each run ends at 1,800 s, the bound it
ran under. Every test's program builds as the stages build it: plain, the
workspace's test profile; measured for coverage, as the coverage stage
does (`coverage_measure` in `ci/legacy.sh`). The tree after runs with the
patch below, which counts the states every run follows and says their
sum (`VISITED`) where an exploration or a simulation ends: one atomic add
a run, and a print the workspace's lints refuse in a test, so it is no
part of the tree. The tree before is not counted.

```sh
set -u
record=docs/measurements/0537-model-checks-measured-for-coverage.md
base=f5500f95ea8
work=$PWD/target/m0537
rm -rf -- "$work"
mkdir -p "$work/before" "$work/after" "$work/profiles"
git archive "$base" | tar -x -C "$work/before"
git checkout-index -a --prefix="$work/after/"
awk '/^```diff$/ {inside = 1; next} /^```$/ {inside = 0} inside' "$record" \
  | GIT_CEILING_DIRECTORIES="$work" git -C "$work/after" apply -p1 || exit 1
echo "host $(hostname), $(nproc) processors,$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2)"
# The two model programs of a tree's build, plain or measured for coverage
# as the coverage stage builds it (ci/legacy.sh, coverage_measure).
built() {
  (
    cd "$work/$1" || exit 1
    export CARGO_TARGET_DIR="$work/target-$1-$2"
    if [ "$2" = coverage ]; then
      eval "$(cargo llvm-cov show-env --sh)"
      export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'-C$'\x1f'llvm-args=-runtime-counter-relocation
      export LLVM_PROFILE_FILE="$work/profiles/building-%p-%m%c.profraw"
    fi
    cargo test --locked -p atomos-etcd -p atomos-replication --test model --no-run \
      --message-format=json 2>"$work/build-$1-$2.err" \
      | grep -o '"executable":"[^"]*/model-[^"]*"' | cut -d'"' -f4
  )
}
declare -A program
for tree in before after; do
  for build in plain coverage; do
    for path in $(built $tree $build); do
      case $path in
        */atomos-etcd/*) program[$tree.$build.atomos-etcd]=$path ;;
        */atomos-replication/*) program[$tree.$build.atomos-replication]=$path ;;
      esac
    done
  done
done
# One test alone on `cores` processors: its clock, user and system
# seconds, its exit status, and the states it followed (the patch's
# VISITED, the tree after only; libtest may print it after a test's name).
TIMEFORMAT='%R %U %S'
measured() { # label program test cores
  rm -rf -- "$work/profiles"; mkdir -p "$work/profiles"
  local load times
  load=$(cut -d' ' -f1 /proc/loadavg)
  times=$( { time LLVM_PROFILE_FILE="$work/profiles/m-%p-%m%c.profraw" timeout 1800 \
    taskset -c "0-$(($4 - 1))" "$2" --exact "$3" --test-threads=1 --nocapture \
    >"$work/out" 2>&1; echo "rc=$?" >>"$work/out"; } 2>&1 )
  echo "ROW $1 $3 cores=$4 load=$load $times $(grep -o '^rc=[0-9]*' "$work/out" | tail -1) visited=$(grep -o 'VISITED [0-9]*' "$work/out" | tail -1 | cut -d' ' -f2)"
}
cores=$(nproc)
for crate in atomos-etcd atomos-replication; do
  for test in $("${program[after.plain.$crate]}" --list --format terse | sed -n 's/: test$//p'); do
    for build in plain coverage; do
      for tree in before after; do
        if "${program[$tree.$build.$crate]}" --list --format terse | grep -qx "$test: test"; then
          measured "$crate $build $tree" "${program[$tree.$build.$crate]}" "$test" "$cores"
        fi
      done
    done
  done
done
# The contention: the turn's drawn schedules measured for coverage before
# the change, on one to all processors.
for n in 1 8 32 "$cores"; do
  measured "atomos-etcd coverage before" "${program[before.coverage.atomos-etcd]}" \
    the_shipped_turn_keeps_every_property_through_every_drawn_schedule "$n"
done
rm -rf -- "$work"
echo END
```

The counting patch, which the script reads from this record:

```diff
--- a/crates/atomos-etcd/tests/model.rs
+++ b/crates/atomos-etcd/tests/model.rs
@@ -617,8 +617,10 @@
         let mut states = vec![Self::start()];
         let mut tick = 0;
         let mut followed = 0;
+        let mut visited = Visited(0);
         while tick < HORIZON {
             followed += states.len();
+            visited.0 += states.len();
             if let [state] = states.as_mut_slice()
                 && let Some(until) = self.idle_until(state, tick)
             {
@@ -1493,8 +1495,11 @@
 /// scenario's index and the scenario.
 fn explore(mutant: Mutant, kept: &[usize]) -> Result<Explored, (Broken, usize, Scenario)> {
     let scenarios = scenarios();
-    simulation::explore(&scenarios, kept, |scenario| Run::of(mutant, scenario).run())
-        .map_err(|(index, broken)| (broken, index, scenarios[index].clone()))
+    let explored =
+        simulation::explore(&scenarios, kept, |scenario| Run::of(mutant, scenario).run())
+            .map_err(|(index, broken)| (broken, index, scenarios[index].clone()));
+    said_visited();
+    explored
 }
 
 /// How many scenarios the exhaustive exploration runs: the faultless run
@@ -1533,7 +1538,7 @@
 /// `ATOMOS_SIMULATION_SEED` names -- on the build's threads: how many seeds
 /// ran, or the first seed whose run broke a property.
 fn simulated(mutant: Mutant) -> Result<usize, Failure<Found>> {
-    simulation::simulate(SEEDS, &[], |seed| {
+    let simulated = simulation::simulate(SEEDS, &[], |seed| {
         let scenario = drawn(seed);
         Run::of(mutant, &scenario)
             .run()
@@ -1542,7 +1547,9 @@
                 broken,
                 scenario: Box::new(scenario.clone()),
             })
-    })
+    });
+    said_visited();
+    simulated
 }
 
 /// Each rule taken away, the property the exhaustive exploration finds it
@@ -1725,3 +1732,20 @@
         }
     }
 }
+
+/// Measurement 0537: the states every run of this process followed.
+static VISITED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
+
+/// A run's states, added to [`VISITED`] as the run ends, however it ends.
+struct Visited(usize);
+
+impl Drop for Visited {
+    fn drop(&mut self) {
+        VISITED.fetch_add(self.0, std::sync::atomic::Ordering::Relaxed);
+    }
+}
+
+/// Says the states every run of this process followed so far.
+fn said_visited() {
+    eprintln!("VISITED {}", VISITED.load(std::sync::atomic::Ordering::Relaxed));
+}
--- a/crates/atomos-replication/tests/model.rs
+++ b/crates/atomos-replication/tests/model.rs
@@ -1402,16 +1402,18 @@
         .into_iter()
         .map(|index| scenarios[index].1.len())
         .sum();
-    simulation::explore(&scenarios, kept, |(scenario, rates)| {
+    let explored = simulation::explore(&scenarios, kept, |(scenario, rates)| {
         let run = Run { mutant, scenario };
-        let mut ticks = 0;
+        let mut ticks = Visited(0);
         for &rates in rates {
-            run.run(run.start(rates), &mut |_| ticks += 1)?;
+            run.run(run.start(rates), &mut |_| ticks.0 += 1)?;
         }
-        Ok(ticks)
+        Ok(ticks.0)
     })
     .map(|explored| (explored, runs))
-    .map_err(|(index, broken)| (broken, index, scenarios[index].0.clone()))
+    .map_err(|(index, broken)| (broken, index, scenarios[index].0.clone()));
+    said_visited();
+    explored
 }
 
 /// The scenario and the rates `seed` draws for a run under `mutant`: half
@@ -1446,20 +1448,22 @@
 /// the one `ATOMOS_SIMULATION_SEED` names -- on the build's threads: how
 /// many ticks, or the first seed whose run broke a property.
 fn simulated(mutant: Mutant, kept: &[Seed]) -> Result<usize, Failure<Found>> {
-    simulation::simulate(SEEDS, kept, |seed| {
+    let simulated = simulation::simulate(SEEDS, kept, |seed| {
         let (scenario, rates) = drawn(mutant, seed);
         let run = Run {
             mutant,
             scenario: &scenario,
         };
-        let mut ticks = 0;
-        let outcome = run.run(run.start(rates), &mut |_| ticks += 1);
-        outcome.map(|()| ticks).map_err(|broken| Found {
+        let mut ticks = Visited(0);
+        let outcome = run.run(run.start(rates), &mut |_| ticks.0 += 1);
+        outcome.map(|()| ticks.0).map_err(|broken| Found {
             broken,
             scenario: Box::new(scenario),
             rates,
         })
-    })
+    });
+    said_visited();
+    simulated
 }
 
 /// The history of the shipped rules' run on the scenario `seed` draws:
@@ -2045,3 +2049,20 @@
         proptest::prop_assert_eq!(history(Seed(seed)), history(Seed(seed)));
     }
 }
+
+/// Measurement 0537: the states every run of this process followed.
+static VISITED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
+
+/// A run's states, added to [`VISITED`] as the run ends, however it ends.
+struct Visited(usize);
+
+impl Drop for Visited {
+    fn drop(&mut self) {
+        VISITED.fetch_add(self.0, std::sync::atomic::Ordering::Relaxed);
+    }
+}
+
+/// Says the states every run of this process followed so far.
+fn said_visited() {
+    eprintln!("VISITED {}", VISITED.load(std::sync::atomic::Ordering::Relaxed));
+}
```

## Raw numbers

Each cell is the test alone: clock / processor, sixty-four processors.
States: those the tree after followed, plain (every case) and measured
for coverage (the share); a test that ends at its first breach follows
as many as its threads reached before they stopped, a few more or fewer
each run.

atomos-etcd:

| Test | Plain before | Plain after | Coverage before | Coverage after | States after, plain / coverage |
| --- | ---: | ---: | ---: | ---: | ---: |
| `every_rule_taken_away_breaks_what_it_protects` | 21.6 s / 273.0 s | 9.2 s / 120.2 s | past 1,800 s (42,675 s) | 16.3 s / 16.2 s | 213,125,760 / 4,253,029 |
| `the_known_violation_is_a_voter_down_whose_k3s_answers_again_before_its_stop` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | - |
| `the_known_violation_s_pass_covers_no_look_after_a_clean_stop` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | - |
| `the_shipped_turn_keeps_every_property_through_every_drawn_schedule` | 1.0 s / 17.4 s | 0.4 s / 6.0 s | 98.5 s / 2,602.8 s | 0.8 s / 0.7 s | 8,561,113 / 179,174 |
| `the_shipped_turn_keeps_every_property_through_every_fault` | 14.3 s / 179.1 s | 7.2 s / 85.3 s | 1,020.4 s / 32,553.4 s | 12.1 s / 12.0 s | 160,886,831 / 3,256,637 |
| `the_turn_outlasts_a_pause_of_its_holder_whose_stop_precedes_the_next_look_after_its_lease` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.1 s / 0.1 s | 0.1 s / 0.1 s | - |

atomos-replication:

| Test | Plain before | Plain after | Coverage before | Coverage after | States after, plain / coverage |
| --- | ---: | ---: | ---: | ---: | ---: |
| `a_copy_that_receives_between_its_answer_and_the_takeover_leaves_it_behind` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | - |
| `a_holder_killed_and_started_anew_quiesces_its_volume_before_it_serves_again` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | - |
| `a_majority_cut_off_from_the_api_never_takes_the_volume_from_the_holder_left_with_it` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | - |
| `a_seed_draws_the_same_history_twice` | 0.1 s / 0.0 s | 0.1 s / 0.1 s | 0.1 s / 0.1 s | 0.2 s / 0.1 s | - |
| `a_successor_weighing_the_copies_its_watches_held_takes_the_volume_over_behind_a_newer_one` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | - |
| `a_successor_whose_watch_stopped_takes_no_volume_over_behind_a_newer_copy` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | - |
| `an_answer_keeps_its_machine_from_the_holder_until_the_takeover_is_applied` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | - |
| `every_rule_taken_away_breaks_what_it_protects` | 6.4 s / 129.1 s | 14.8 s / 129.3 s | 203.2 s / 5,205.6 s | 9.4 s / 9.3 s | 53,218,086 / 1,065,424 |
| `the_drawn_schedules_find_a_fence_without_quiescing` | 0.1 s / 0.1 s | 0.0 s / 0.1 s | 0.0 s / 0.2 s | 0.0 s / 0.0 s | 10,443 / 3,090 |
| `the_drawn_schedules_find_a_handover_to_an_unpulled_target` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.1 s | 0.0 s / 0.0 s | 2,143 / 2,023 |
| `the_drawn_schedules_find_a_holder_without_its_own_fence` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 703 / 189 |
| `the_drawn_schedules_find_a_late_fence` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 468 / 189 |
| `the_drawn_schedules_find_a_no_op_answer_believed` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.2 s | 0.0 s / 0.0 s | 3,208 / 634 |
| `the_drawn_schedules_find_a_promotion_before_confirming` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.1 s | 0.0 s / 0.0 s | 2,302 / 202 |
| `the_drawn_schedules_find_a_pull_from_anyone` | 0.0 s / 0.1 s | 0.0 s / 0.0 s | 0.1 s / 0.7 s | 0.0 s / 0.0 s | 8,660 / 2,726 |
| `the_drawn_schedules_find_a_restart_without_quiescing` | 0.0 s / 0.1 s | 0.0 s / 0.1 s | 0.1 s / 0.7 s | 0.1 s / 0.1 s | 11,359 / 8,329 |
| `the_drawn_schedules_find_a_shorter_wait_than_the_lease` | 0.1 s / 0.2 s | 0.1 s / 0.2 s | 0.1 s / 0.3 s | 0.0 s / 0.0 s | 51,917 / 3,020 |
| `the_drawn_schedules_find_a_stepped_wall_clock` | 0.3 s / 1.0 s | 0.2 s / 0.7 s | 1.0 s / 10.5 s | 0.1 s / 0.1 s | 214,317 / 12,446 |
| `the_drawn_schedules_find_a_successor_weighing_its_own_copy_only` | 0.1 s / 0.1 s | 0.1 s / 0.2 s | 0.3 s / 0.9 s | 0.1 s / 0.1 s | 69,236 / 12,072 |
| `the_drawn_schedules_find_a_takeover_without_the_verdict` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 634 / 197 |
| `the_drawn_schedules_find_unguarded_writes` | 0.1 s / 0.1 s | 0.0 s / 0.1 s | 0.1 s / 0.2 s | 0.0 s / 0.0 s | 23,841 / 1,762 |
| `the_drawn_schedules_find_writes_without_compare_and_swap` | 0.1 s / 0.3 s | 0.1 s / 0.2 s | 0.4 s / 2.0 s | 0.1 s / 0.1 s | 51,266 / 12,114 |
| `the_drawn_schedules_find_writes_without_renew_time` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 120 / 60 |
| `the_machine_left_with_the_api_takes_the_volume_over_from_a_majority_cut_off` | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | 0.0 s / 0.0 s | - |
| `the_shipped_rules_keep_every_property_through_every_drawn_schedule` | 0.3 s / 1.9 s | 0.2 s / 1.9 s | 3.1 s / 35.0 s | 0.1 s / 0.1 s | 606,317 / 12,100 |
| `the_shipped_rules_keep_every_property_through_every_fault` | 5.8 s / 100.8 s | 5.6 s / 100.1 s | 157.3 s / 3,917.7 s | 4.8 s / 4.7 s | 41,328,178 / 822,120 |

The turn's drawn schedules before the change, measured for coverage, on
one to sixty-four processors (`taskset`, which the kit's
`available_parallelism` reads):

| Processors | Clock | Processor |
| ---: | ---: | ---: |
| 1 | 108.8 s | 107.3 s |
| 8 | 62.8 s | 423.9 s |
| 32 | 98.2 s | 1,299.2 s |
| 64 | 98.5 s; 135.8 s | 2,602.8 s; 1,970.9 s |

The turn's model's cuts: the turn kept as its holder and its lease's
end, not its value's bytes and an index into a list of every grant -- a
grant no turn is put under no longer tells two states apart, and no state
clones a list; the holder compared by its place, not by formatting each
member's value at every tick; every order of a tick's looks made once a
run, not at every tick; the members' views at a tick in arrays, not
vectors. The verdicts -- every property of every scenario, each rule
taken away's first breach -- are the same. The volume's model has no cut:
a breadth-first form that follows alike worlds once was measured at no
gain on atomos-build21 (its exhaustive exploration 105.4 s of the
processor before, 115.2 s after) -- writes in one tick are rare there --
and is not kept; its `every_rule` above spent the same processor before
and after, its clock the load's.

Before the change the turn's program had no run measured for coverage
that passed anywhere: the machines' histories (each build VM's
`/srv/work/history/*/<host>/programs.tsv`, read 2026-12-29 on 19 of the 21
lane VMs; atomos-build9 refuses a lane's key, atomos-build22 did not
answer) hold one run of it, on atomos-build23, hung at 1,800.1 s, so that
its deadline was decision 0144's bound of a program never measured, half
an hour, and no history could have lengthened it. The volume's program
measured for coverage passed in 137 to 754 s in the last runs each
machine kept, keeping 14 to 62 processors busy -- the contention again.

## What follows

- `atomos_testkit::simulation` runs a model check measured for coverage on
  one thread, one case in `COVERAGE_SHARE` (50) of an exploration drawn by
  one fixed seed and the first fiftieth of the seeds, rounded up, with
  each case and seed a test keeps (REQ-SIMULATION-9; roadmap M0.637).
- Each rule taken away's first breach -- its scenario's index, or its
  seed -- is named beside the property it breaks, and kept in the share,
  so that both builds find the same breach under the same assertions.
- Measured for coverage, the turn's tests now take 16.3, 12.1 and 0.8 s
  alone where they took more than 1,800, 1,020 and 98.5 s: 110, 84 and
  130 times less of the clock, about two orders of magnitude; the slowest,
  16.3 s, is a 110th of the 1,800 s a program never measured is given.
- The rule of a program's deadline is unchanged here; that a machine
  without the tree's runs reads no other build VM's history is the
  follow-up `sharedhistory` (roadmap M0.637).
