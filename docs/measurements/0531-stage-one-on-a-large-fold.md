# 0531 — Stage 1 on a large fold

**Date:** 2026-12-29
**Question:** The fold S -- 135 commits, 2,683 paths and 1,252 of the
tree's 7,473 Rust files since its base -- spent 255.3 and 267.2 s of the
processor in stage 1 against its bound of 230 s, every job green, where
develop with an empty change spent 159.3 s. In both runs the `deps`
stage ran a second time. Why did it run twice, and can one run go
without losing a check? And where does stage 1's time grow with the size
of a change?
**Answer:** **The second `deps` was decision 0358's run again of a stage
that took more than twice its level, and the stage was slow because its
job of the generated bindings laid the sysroot itself**, on a VM where
the block's target was new: cargo's build of `atomos-manual-build`, the
program that lays it -- the job 486 to 859 s of the processor in one to
two minutes, the stage 544 to 1,117 s --, beside the tier's other jobs.
The run now lays the sysroot before its first job wherever a job reads
it, as it already did for a stage that compiles, within the check's and
the laying's deadlines, and keeps what that took as a line of its own
outside the bound (roadmap M0.630, REQ-CI-6186). With the base's driver
on a new target the tier ran `deps` twice and spent 209.1 and 223.7 s,
or failed by its time at 676.2 and 808.7 s where the history already
held a slow run of the same tree; with this block's on a new target
`deps` ran once and the tier spent 163.0, 192.3 and 199.0 s. On a
sysroot already laid, where the driver's change changes no job, the
base's driver spent 196.2 and 199.0 s and this block's 214.1 and 261.3
s, the last over the bound at a load rising to 1.5 a core. A commit of
one file spent 184.9 and 214.5 s on the same VM under its neighbours'
load: the room under the bound is the VMs' load's more than the
change's, and **this block does not show a fold of S's size under the
bound** -- the time debt stays open. What grows with a change is
`lint/rules`: its rules that judge file by file, 15.6 to 26.3 s over S's
1,252 Rust files and about nothing over one, and its reading of the
change commit by commit, 9.6 to 11.8 s over S's 43 steps against 2.8 to
3.5 s over one.

---

## Input

- **S:** the tree of 6034478090f, the change since bac338b08a0 (the
  fold folds2 landed), as its gates judged it.
- **One file:** the tree of 0e140f4e16a, develop's commit of one file,
  the change since its parent 1840491dfa1.
- **The drivers:** each tree's own (the base's), and the same tree with
  this block's driver -- `crates/atomos-ci/src` of the staged block --
  staged over it, a part of the change.
- **The machines:** build VMs of Azure's pool, atomos-build3 and
  atomos-build10, each 64 cores of an AMD EPYC 9V45, 251.7 GiB of memory
  (the run's memory bound 256,735,719,424 bytes, as each run's banner
  said), the blocks on XFS over a software RAID of four local NVMe disks
  of 880 GB (3.4 TB), Debian 13 with Linux 6.12.122+deb13-cloud-amd64 --
  the processor, memory, storage and kernel read on atomos-build18 of
  the same pool on 2026-12-29 after the runs, the cores and memory bound
  in each run's own banner --, shared with other lanes' work; the load a
  core at each run's start and end is said with it. Each tree in a clone
  of its own beside the block, with a target of its own: a new target
  has no sysroot (`target/sysroot`) and no built `atomos-manual-build`,
  as on a VM a lane's block was never built on. Each run read a copy of
  the slot's history on that VM, so that no measured run changed the
  levels the next was judged by, and every level was the one a gate
  there met.
- **The command:** `cargo xtask ci --keep-going --tier commit` with
  `ATOMOS_AFFECTED_BASE` the change's base, the driver built before.
  Processor time is the jobs' own, from their control groups, as the
  driver sums it against the bound.

## Why `deps` ran twice

The gates' own runs of S (folds2, 2026-12-29, `stage1` by the recording
wrapper):

| VM | Tier | First `deps` | Then | `deps/binding` first |
| --- | ---: | ---: | ---: | --- |
| atomos-build10 | 255.3 s | 1,117.2 s | 66.1 s | (not kept) |
| atomos-build19 | 267.2 s | 757.6 s | 70.6 s | 686.3 s of the processor in 121.9 s |

Every other job of `deps` took what it takes on a sysroot already laid;
the job of the generated bindings took the processor of a build. Its
log says only that each binding is what the generator writes: the
build is in the program it asks. The job asks the sysroot only where the
change moved what a binding of the sysroot's is generated from -- the
binding's inputs, the generator's own code, the component's pin or the
program that answers it (REQ-CI-30) -- and S moved them. On a target
where the sysroot was not laid, the job then ran `cargo xtask sysroot
lay`, which builds `atomos-manual-build` and lays the sysroot from the
facility's results. That build made `deps` more than twice its level,
and the driver ran the stage again at once on the same tree (decision
0358); the tier's figure took the second run's times, and the first
run's other jobs had shared the machine with the build.

## Each check of both runs, and where it runs now

Decision 0358's run again repeats a stage whole, on the same tree, in a
directory of the run's own (`again/`): the second run held the same ten
jobs as the first. With this block's driver each runs once, in `deps`,
as the first run ran it.

| Job | Before: first run | Before: run again | Now |
| --- | --- | --- | --- |
| `deps/legacy` | ran | ran again | once, in `deps`, unchanged |
| `deps/rules` | ran | ran again | once, in `deps`, unchanged |
| `deps/graph` | ran | ran again | once, in `deps`, unchanged |
| `deps/shipped` | ran | ran again | once, in `deps`, unchanged |
| `deps/deny` | ran | ran again | once, in `deps`, unchanged |
| `deps/deny-fuzz` | ran | ran again | once, in `deps`, unchanged |
| `deps/audit` | ran | ran again | once, in `deps`, unchanged |
| `deps/machete` | ran | ran again | once, in `deps`, unchanged |
| `deps/derived` | ran | ran again | once, in `deps`, unchanged |
| `deps/binding` | laid the sysroot, then asked it and generated every binding again | asked the laid sysroot and generated again | once, in `deps`: asks the sysroot the run laid before its first job, and generates every binding again over the same headers |

The laying itself is no check: it is the check of the sysroot against
its pins by `atomos-sysroot-check` and, where it is not its pins, `cargo
xtask sysroot lay`, both now run by the driver before the first job,
within the deadlines the job held them to (30 and 60 minutes), what they
took kept as a line of the run's events and a note of its times, outside
the bound.

## The base's driver and this block's

S's tier, each run on a new target unless said "laid":

| Run | VM | Load a core, start/end | Driver | `deps` | Tier | Its clock | `lint/rules` |
| --- | --- | --- | --- | --- | ---: | ---: | ---: |
| 1 | build3 | 1.84/0.90 | base | twice (916.5 s, then 63.1) | 209.1 s | 128.8 s | 88.7 s |
| 2 | build3 | 1.06/0.96 | base | twice (586.1 s, then 59.9) | 223.7 s | 100.4 s | 99.1 s |
| 3 | build3 | 0.96/0.63 | block | once | 199.0 s | 82.4 s | 79.9 s |
| 4 | build3 | 0.63/1.53, laid | base | once | 196.2 s | 86.1 s | 84.9 s |
| 5 | build3 | 1.53/1.23, laid | block | once | 261.3 s | 117.6 s | 104.6 s |
| 6 | build3 | 1.23/0.64, laid | base | once | 199.0 s | 80.2 s | 78.5 s |
| 7 | build3 | 0.64/1.45, laid | block | once | 214.1 s | 102.0 s | 100.9 s |
| 8 | build10 | 0.71/0.56 | block | once | 192.3 s | 72.4 s | 71.4 s |
| 9 | build10 | 0.55/1.99 | base | failed by its time (639.9 s) | 808.7 s | 101.8 s | 95.7 s |
| 10 | build10 | 1.99/0.81 | base | failed by its time (544.0 s) | 676.2 s | 75.2 s | 73.1 s |
| 11 | build10 | 0.83/0.39 | block | once | 163.0 s | 66.6 s | 65.9 s |

Runs 8 to 11 took the two drivers in turn, A B B A, each on a new
target.

- **With the base's driver, a new target makes `deps` run twice**, its
  first run 586 to 916 s of the processor, of which the bindings' job
  858.9 s in 128.2 s of the clock in run 1. Runs 9 and 10 failed: the
  copied history held a slow `deps` of the same tree already (the gate's
  run of S on build10), so the stage was slow "in two runs of this tree
  on this machine" (decision 0358) and the tier counted the first run
  whole, the bindings' job 574.9 and 485.7 s of it.
- **With this block's, the driver lays the sysroot before the first job**
  ("laying openzfs: there is no sysroot ...", "laid the sysroot"), the
  bindings' job asks it and takes 1.8 to 2.4 s of the processor, and
  `deps` runs once.
- **No check goes:** the second run ran the same ten jobs of `deps` again;
  every job runs once now (below).
- **The neighbours' load moves the tier by as much as the change:** runs
  5 and 7, with this block's driver on a laid sysroot, spent 261.3 and
  214.1 s at a load rising to 1.5 a core, runs 4 and 6 of the base's
  196.2 and 199.0 s; the driver's change touches no job of a laid
  sysroot (`lint/rules` read the same 2,694 and 2,695 paths, the 2,695th
  the block's own file). Runs 3, 5 and 7 failed their `deps/rules` and
  `deps/derived` on findings of that patch alone -- the crate's
  description in its manifest, and the derived features' hash of the
  manifests -- whose jobs ran whole; the staged block carries both, and
  runs 8 and 11 took the driver's code alone.
- The run's clock without the second `deps`: 66.6 to 82.4 s against
  100.4 to 128.8 s.

A commit of one file, the base's driver on a laid sysroot, on build3:

| Run | Load a core, start/end | Tier | Its clock | `lint/rules` | `format/rustfmt` |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 | 1.44/1.64 | 214.5 s | 76.1 s | 73.4 s | 42.7 s |
| 2 | 1.63/1.42 | 184.9 s | 61.3 s | 60.4 s | 31.5 s |

At a load of 1.4 to 1.6 a core a change of one file came within 15.5 s
of the bound, as S did; develop's empty change spent 159.3 s on
atomos-build18. Its runs with this block's driver were not measured: the
clone that was to carry the driver under the commit failed. For a
change that moves no binding of the sysroot's, the driver's change costs
two Git questions before the first job (`binding::reads_the_sysroot`),
outside any job's time.

## Where `lint/rules` grows with the change

`cargo xtask ci lint` alone, S and the commit of one file in turn on
atomos-build10, with a scratch timing of the job's parts (not staged):
the index read, the change read from Git commit by commit, the rules
over it, and each rule's time.

| Run | Load a core, start | Job | Rules | Rules that judge file by file | Other rules | Change read | Rules over the change |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| S 1 | 0.76 | 102.2 s | 85.9 s | 26.0 s | 59.9 s | 11.8 s | 2.6 s |
| one 1 | 1.68 | 47.3 s | 41.5 s | 0.0 s | 41.2 s | 2.9 s | 0.1 s |
| S 2 | 0.76 | 95.8 s | 81.4 s | 26.3 s | 55.0 s | 10.1 s | 2.6 s |
| one 2 | 1.09 | 50.9 s | 44.4 s | 0.0 s | 44.1 s | 3.5 s | 0.1 s |
| S 3 | 0.85 | 68.0 s | 53.9 s | 15.6 s | 38.2 s | 9.6 s | 2.6 s |
| one 3 | 0.62 | 49.4 s | 43.7 s | 0.0 s | 43.4 s | 2.8 s | 0.0 s |

"Rules that judge file by file" are the 60 rules that spent under
0.05 s over the commit of one file: over S they read 2,694 paths, 1,252
of them Rust, and four of them every file. Their dearest over S were
C-TESTCODE-4 (2.7 to 5.0 s), C-PROCESS-2 (2.9 s) and C-MACROS-1 (2.4
to 2.8 s), each walking every token tree of every file it reads -- the
copy of proc-macro2's tokens roadmap M0.524 is to take away by one flat
reading of each file's tokens. The change read lists each of S's 43
steps' trees whole and reads the files of the rules over the change, 490
to 502 a step, again at every step (13,553 in all).

## What follows

- **The one walk over each file's tokens (M0.524)** is where the rules'
  time over a large change goes, and where the whole tree's goes in
  every run: the other rules, 38 to 60 s, are the same for any change.
  It changes the functions stage1clock (M0.576) changed -- the rules'
  threads, their readings -- which is not yet on develop; its brief,
  onewalk, stands on it.
- **The change read** could be read once by its differences: the first
  step's tree whole, then each commit's differences from the one before,
  every object Git is asked for once.
- **Develop's stage 1 is measured again with a small change after S's
  landing**, as its time debt asks; at the VMs' load the bound's room is
  thin for any change.

## Reproduce

Each run is the script below, on a build VM, in the block of a tree that
holds the commits named (`vm-run.sh <block> -- bash -c ...`, the script
handed inline). It clones each tree beside the block with a target of
its own, stages the driver's patch where asked, copies the slot's
history, builds the driver outside the measured run and runs the tier;
its arguments are the gzipped patch in base64 and the runs in order, a
word each, `label:clone:tree:base:patched`:

- **The driver's patch:** `git diff --cached 921fb0daf43 --
  crates/atomos-ci/src` of the staged block, gzipped and in base64; its
  manifest and derived files left out, so that a run judges the driver's
  code alone (runs 8 and 11).
- **S's runs:** `<label>:<clone>:6034478090f:bac338b08a0:no` for the
  base's driver and `...:yes` for this block's; a clone name not used
  before in the same directory where its target is to be new (runs 1 to
  3 and 8 to 11: Sb-cold, Sa-cold, Sb-coldA and so on), the same clone
  again where its sysroot is to be laid (runs 4 to 7: Sb-warm1,
  Sa-warm1, Sb-warm2, Sa-warm2).
- **The commit of one file:** `Db1:<clone>:0e140f4e16a:1840491dfa1:no`,
  then `Db2` on the same clone.

```bash
#!/bin/bash
# stage1twice: the commit tier measured on S's landed range and on a develop
# commit of one file, with the base's driver and with this block's, each run
# in a clone of its own beside the block, its own target and a copy of the
# slot's history (so that no measured run writes the slot's levels).
# Usage (on the VM, in the block): measure.sh <base64 of the gzipped patch> <plan>
#   <plan>: words label:kind:tree:base:patched, run in order.
set -u
B=$PWD
G=$(git rev-parse --path-format=absolute --git-common-dir)
M=/srv/work/blocks/atomos-stage1twice-m-$(date +%Y%m%dT%H%M%S)
mkdir -p "$M"
echo "MEASURE_DIR $M"
H=$HOME/.local/state/atomos-ci/$(uname -n)
echo "HISTORY $H $(du -sh "$H" 2>/dev/null | cut -f1)"
printf '%s' "$1" | base64 -d | gunzip > "$M/p.diff"
shift
# patched: no -- the tree as it is; yes -- the patch staged over it, part of
# the change; under -- the patch committed on the base, the tree's one
# commit picked over it, so that the change is that commit alone.
clone() { # dir commit patched base
    if [ ! -d "$1" ]; then
        git clone -q --shared --no-checkout "$G" "$1" || return 1
        case "$3" in
        no) git -C "$1" checkout -q --detach "$2" || return 1 ;;
        yes)
            git -C "$1" checkout -q --detach "$2" || return 1
            git -C "$1" apply --index "$M/p.diff" || return 1
            ;;
        under)
            git -C "$1" checkout -q --detach "$4" || return 1
            git -C "$1" apply --index "$M/p.diff" || return 1
            git -C "$1" -c user.name=measure -c user.email= -c commit.gpgsign=false commit -q -m "perf(ci): the driver measured" || return 1
            git -C "$1" -c user.name=measure -c user.email= -c commit.gpgsign=false cherry-pick -q "$2" || return 1
            git -C "$1" rev-parse HEAD~1 > "$1.base" || return 1
            ;;
        esac
    fi
}
n=0
for word in "$@"; do
    IFS=: read -r label clonename tree base patched <<<"$word"
    n=$((n + 1))
    dir=$M/$clonename
    clone "$dir" "$tree" "$patched" "$base" || { echo "RUN $label: clone failed"; continue; }
    [ "$patched" = under ] && base=$(cat "$dir.base")
    cp -a "$H" "$M/h-$n-$label"
    load0=$(cut -d' ' -f1-3 /proc/loadavg)
    # The driver built first, outside the measured run.
    (cd "$dir" && CARGO_TARGET_DIR="$dir/target" timeout 1800 cargo build --locked -q -p atomos-xtask) > "$M/$n-$label.build.log" 2>&1
    echo "BUILT $label rc=$?"
    t0=$(date +%s.%N)
    (cd "$dir" && export CARGO_TARGET_DIR="$dir/target" ATOMOS_CI_HISTORY="$M/h-$n-$label" ATOMOS_AFFECTED_BASE="$base" && timeout 2400 cargo xtask ci --keep-going --tier commit) > "$M/$n-$label.log" 2>&1
    rc=$?
    t1=$(date +%s.%N)
    echo "RUN $n $label tree=$tree base=$base patched=$patched rc=$rc wall=$(awk "BEGIN{print $t1-$t0}") load_before=[$load0] load_after=[$(cut -d' ' -f1-3 /proc/loadavg)] cores=$(nproc)"
    grep -E '^[^ -~]|^note: the run itself|run again|the rules took|^error: the (run|pipeline)|sysroot|^vm' "$M/$n-$label.log" | cut -c1-400 | sed "s/^/[$n $label] /"
    latest=$(ls -td "$dir"/target/ci/*/ 2>/dev/null | head -1)
    for ev in "$latest" "${latest}again"; do
        [ -f "$ev/events.jsonl" ] || continue
        echo "[$n $label] events $ev"
        grep '"ended"' "$ev/events.jsonl" | sed -E 's/.*"job":"([^"]*)".*"at":([0-9.]+).*"seconds":([0-9.]+),"processor":([0-9.]+).*/\1 at=\2 s=\3 cpu=\4/' | sed "s/^/[$n $label]   /"
        grep '"started"' "$ev/events.jsonl" | sed -E 's/.*"job":"([^"]*)".*"at":([0-9.]+).*/\1 start=\2/' | sed "s/^/[$n $label]   /"
    done
done
echo "MEASURE_DONE $M"
```

The `lint/rules` table is the same script with `cargo xtask ci lint` in
place of the tier, its directory's letter `l`, and as its patch this
timing patch of `crates/atomos-ci/src/rules.rs` (scratch, never staged),
staged over each tree -- `S1:<clone>:6034478090f:bac338b08a0:yes`, then
`D1:<clone>:0e140f4e16a:1840491dfa1:yes`, S and D in turn three times
-- which says the index read, the change read from Git, the rules over
the change and each rule's time as `SCRATCH` lines of the job's log.

```diff
--- a/crates/atomos-ci/src/rules.rs
+++ b/crates/atomos-ci/src/rules.rs
@@ -94,6 +94,7 @@
     if set == Set::Docs {
         places.push(crate::skips::LIST);
     }
+    let scratch_index = std::time::Instant::now();
     let tree = match crate::repository::index(root, &places) {
         Ok(tree) => tree,
         Err(error) => {
@@ -111,7 +112,10 @@
         let lines = unread.iter().map(|why| format!("  FAIL  {why}")).collect();
         return (lines, Outcome::Failed(unread.join("; ")));
     }
+    let scratch_indexed = scratch_index.elapsed();
+    let scratch_read = std::time::Instant::now();
     let read = read_of_the_change_against(root, set, tier, &rules, based, today);
+    let scratch_reading = scratch_read.elapsed();
     let (touched, change) = match read {
         Ok(read) => read,
         Err(error) => {
@@ -136,11 +140,13 @@
     // process, leave their small trees' reading to it as well.
     let checked = atomos_conformance::check_costed(&rules, &tree, scope, Ending::WithTheProcess);
     let mut findings: Vec<String> = checked.findings.iter().map(ToString::to_string).collect();
+    let scratch_history = std::time::Instant::now();
     let introduced = change.as_ref().map_or_else(Vec::new, |(_, history)| {
         let judged = atomos_conformance::check_history(CHANGE_RULES, history);
         findings.extend(judged.findings.iter().map(ToString::to_string));
         judged.introduced
     });
+    let scratch_historied = scratch_history.elapsed();
     let mut lines: Vec<String> = findings
         .iter()
         .map(|finding| format!("  FAIL  {finding}"))
@@ -179,6 +185,10 @@
     lines.extend(said.iter().map(|judged| format!("  {judged}")));
     lines.extend(summary(&rules, tree.len(), findings.len()));
     lines.push(costliest(&checked.spent));
+    lines.push(format!("SCRATCH index {:.3} change-read {:.3} history-rules {:.3}", scratch_indexed.as_secs_f64(), scratch_reading.as_secs_f64(), scratch_historied.as_secs_f64()));
+    for (id, took) in &checked.spent {
+        lines.push(format!("SCRATCH rule {id} {:.3}", took.as_secs_f64()));
+    }
     if let Some((base, touched)) = &touched {
         lines.push(read_of_the_change(&rules, base.compared(), touched));
     }
```
