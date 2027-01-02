# 0243 -- A killed process's coverage counts: wrong both ways, and settled per process

**Date:** 2026-12-23
**Question:** A process ended inside a function counts LLVM's derived
regions wrongly (measurement 0210, section 5: the reaper's orphan line
cancelled by the reapers its tests kill). Can it also make a line that
nobody reached read as covered -- a false green? How can the coverage
stage judge a line only by what one process's own counts show, so that a
killed process contributes only what is certain, and what does that cost?
**Answer:** **Yes, both ways, and the false green also without any trace in
the profile. The stage now settles every run before it reports it: each
profile read as its process's alone, each function counted from that
process's counters by its program's mapping, and a function that any
region counts below zero has its counts in that process set aside, in
7.5 s and no disk. It closes the red, and the false green within the one
function whose counts show the process was cut off inside it. Only that
function is set aside: the process's other frames -- the callers below
it, which count the regions after the call they never returned from --
stay in, and may still read a line as reached that the process never
ran; so may a process cut off without any count below zero. Neither can
be told from a profile, and no counter placement without derived counts
exists on the stable toolchain. What remains is to be measured on the
machines' run, whose daemons all end by `SIGKILL` (roadmap M0.286).**
- The red, settled: the reaper's orphan line, -2 unsettled in each of 20
  rounds once flakes4's exclusion of the killing runs is removed, is 1 in
  each settled round (section 3).
- The false green, settled where it shows: the line "the driver was ended
  by signal" read 5 unsettled and 2 settled in each round -- the 2 the runs
  that really reach it (section 3); on stage 2's whole run, 11 lines read
  as reached only by processes cut off inside them (section 4).
- Not settled, and not settleable from a profile: a process held in the
  call of an `if`'s condition when it is killed reads the `else` as reached
  with no count below zero anywhere; and the callers of a function set
  aside keep their counts of what follows the call (section 2).
- Built in Rust (decision 0200): a reader of LLVM's raw profile (version
  11) and one of rustc's `__llvm_covfun` mapping, each a `read` with a
  fuzz target (`read_coverage`), and the settlement, which the coverage
  stage runs on each run -- the host's and, in the release tier, the
  machines' -- before anything reports it. Since 2026-12-24 it is
  `atomos_ci::conservation`'s one step, `cargo xtask conservation <run>`,
  in place of line K's evaluation of each profile by LLVM's tools
  (measurement 0180, section 8; the coordinator's ruling of 2026-12-23
  22:42), which kept the false green inside the cut-off function; one
  stored set of profiles judged both ways is section 9.
- Cost on stage 2's whole run: 7.46 s and 192 MB for 3,077 profiles of 923
  programs, about 2 % of the coverage stage's 420 s on a quiet VM; no disk
  beyond a record of a few kilobytes: the profiles are settled in place
  (section 4).

## 1. Why a killed process's counts are wrong

LLVM gives a function as few counters as its control flow allows -- the
cyclomatic number -- and every other region's count is an expression of
them, derived by flow conservation: what enters a block leaves it. rustc
writes the expressions into the program's `__llvm_covfun` section, the
counters into the process's profile. The `else` of an `if` is the
condition's count less the `then`'s; the code after a loop is what entered
the loop less what went round again.

That holds for a process that left each function it entered. One that did
not -- killed by `SIGKILL` or another signal, ended by `exit` below a
function that does not know it diverges, ended while another of its
threads still ran a function, or a forked child that ran a new program --
entered a block and never left it. Every count derived across that block
is off by one for each such frame, and the sign depends on the
derivation: one below what it ran, even below zero, or one above what it
ran, on a region it never reached.

## 2. Both ways, on programs of the measurement's own

A program of the measurement, built with `-C instrument-coverage -C
llvm-args=-runtime-counter-relocation`, profiles in continuous mode (`%c`),
read with the pinned toolchain's `llvm-profdata` and `llvm-cov` (1.100.1).

**A reaper's loop in small** (the fixture of `atomos-ci`'s
`tests/coverage.rs`): it reads a line a look -- `orphan`, `end`, or
anything else -- and counts orphans until the end, then says so.

| process | the orphan's arm | "ended after N orphan(s)" |
| --- | --- | --- |
| ended after one orphan | 1 | 1 |
| killed while it waits for a line | **-1** (`18.4E`) | **1** -- never said |
| both, summed | **0** -- the reached arm unreached | 1 |

The killed process alone reads the end of the loop, its `if ended` and its
message as reached; it never ran them.

**A condition that waits**: `decide`'s `if ready()`, `ready` blocked in
`read` on standard input when the process is killed (`SIGKILL`), built
alone as a crate of its own with the flags above:

```rust
use std::io::Read;

// Blocks until stdin has a byte or ends: the process is killed while inside.
fn ready() -> bool {
    let mut byte = [0u8; 1];
    std::io::stdin().read(&mut byte).map(|n| n == 1).unwrap_or(false)
}

fn decide() -> u32 {
    if ready() {
        println!("then");
        1
    } else {
        println!("else");
        2
    }
}

fn after_join() -> u32 {
    let value = decide();
    let doubled = value * 2;
    doubled + 1
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode == "join" {
        std::process::exit(after_join() as i32);
    }
    std::process::exit(decide() as i32);
}
```

| region | count, killed in `ready` |
| --- | --- |
| `ready`'s line after the read | 1 -- never ran |
| the `then` | 0 |
| the `else`, its `println!` and the function's end | **1** -- never ran |
| a caller's lines after the call | 1 -- never ran |

No count of that profile is below zero, and none differs from a process
that ran the `else` and was killed just after: two processes of different
histories, one profile. The `else` is the condition's counter less the
`then`'s, and the condition's counter counts the block's start. So a
profile alone cannot tell a cut-off process whose counts stayed at zero
or above, and the lines after a call that never returned, within the
block that made it, read as reached by any profile at all -- for a
process ended by a panic too, which is llvm-cov's standing imprecision.

What the settlement leaves, and why:

- **The frames below the one set aside.** A process killed inside
  `reaping` is also inside its caller, which called `reaping` from a loop:
  the caller's region after the loop is its entry less the loop's way
  back, and reads 1 with no count below zero. Only the function with the
  count below zero is set aside; the caller's counts stay, and a line after
  the call can read as reached that the process never ran. Setting the
  whole process aside instead loses 10,455 lines stage 2 needs (section 4);
  telling which frames were open takes the call stack at the process's
  end, which no profile holds.
- **A child forked without a new program** counts into its parent's mapped
  file in continuous mode: the two are one profile, and a child that ends
  inside a function is a frame of that profile never left.
- **No increment is lost** between threads: rustc 1.100.1 adds to every
  counter with `lock incq` (measurement 0180, section 1), so a count below
  zero is a frame never left and nothing else.

And setting a process aside is no proof the rest is exact: a process's
count below zero can have cancelled another's unwitnessed one above what
it ran, so that a line nobody ran read as unreached by chance. Set aside,
the other's count stands. The settlement removes what a profile proves
wrong; what no profile shows it leaves as it was.

## 3. The reaper's orphan line, 20 rounds

On atomos-build5, the tree of this block: `atomos-ci`'s and
`atomos-xtask`'s tests built as the coverage stage builds them; each round
ran `atomos-ci`'s `an_orphan_that_ends_while_the_driver_runs_is_reaped_at_once`
and `atomos-xtask`'s `a_driver_killed_outright_leaves_no_job_behind`,
`a_reaper_killed_outright_ends_the_run_through_its_driver` and
`a_kill_to_the_reaper_s_group_ends_the_run_through_its_driver`, with
flakes4's exclusion of the killing runs removed, into a run of its own;
reported, settled, reported again (the commands: section 8).

| rounds | profiles a round | reaper.rs:144, the orphan arm | reaper.rs:153, "ended by signal" | set aside a round |
| --- | --- | --- | --- | --- |
| 20, unsettled | 12 | **-2** in each | 5 in each | -- |
| the same 20, settled | 12 | **1** in each | 2 in each | 5 |

Set aside in each round: `reaping` in the three reapers the tests kill
(its orphan arm at -1 each), and the driver's scheduling loop
(`run.rs:306`) in the two drivers killed outright. The settled 2 at line
153 are the runs that end the driver by a signal for real
(`a_driver_killed_outright_leaves_no_job_behind`, measured as flakes4
kept it). flakes4's own copies of polkitenv2's red profiles
(kept outside the repository with that lane's report) settle the same way: the three
killed reapers' `reaping` set aside, line 144 1 (was `18.4E`), 153 0 (was
3).

## 4. Stage 2's whole run, before and after

The coverage stage of this block's tree on atomos-build5 (its tests'
profiles complete; the run failed afterwards on a rule of this block's
own, since mended), copied, reported, settled, reported again.

| | value |
| --- | --- |
| profiles, programs | 3,077 of 923 programs |
| function counts read (a function a process, any counter above zero) | 1,296,943 |
| set aside: a region below zero | 58, in 54 processes |
| unmapped (a program the run did not build, as llvm-cov passes over too) | 265 |
| settlement | 7.46 s, 192 MB |
| `llvm-profdata merge` + `llvm-cov export`, unsettled | 7.10 s + 26.86 s |
| the same, settled | 5.41 s + 20.97 s |
| workspace lines measured | 864,950 |
| covered unsettled, settled | 810,900, 810,889 |
| reached unsettled only | 11: 8 in tests' own files, 3 in `crates/atomos-keyring/src/early.rs` (273, 274, 276) |
| reached settled only | none (flakes4's exclusion still kept the reapers out of this run) |

The three lines of `early.rs` say which secret nobody asked for before the
patience ran out. `serve_from`, their function, is counted in the
keyring's test programs also by threads its tests leave waiting in it, so
that process's `serve_from` counts below zero and is set aside whole: the
reaching of the sealed key's line that one test really made goes with it.
A unit test now reaches each of the three, in a process that leaves the
function (`what_is_given_to_nobody_once_the_patience_is_spent_is_named_first_held_first`).

**Whole processes set aside** instead of functions, for each process with
any region below zero: 10,455 more lines unreached. A test program that
leaves one thread in one function would lose everything it proves; the
settlement sets aside the function alone.

## 5. The options, by their cost

| option | what it costs | what it leaves | chosen |
| --- | --- | --- | --- |
| (a) per process, each function alone, from the profile and the program's mapping (this settlement) | 7.46 s, 192 MB, no disk, no tool run (section 4); 11 lines lost, 3 of product code, now reached by a unit test | the frames below the function set aside; a process cut off without a count below zero (section 2) | **yes** |
| (a) per process, each profile alone through `llvm-profdata merge` and `llvm-cov export`, a profile with a region below zero set apart and its lines above zero joined (measurement 0180, line K's `atomos_ci::conservation` until 2026-12-24) | 20 to 30 s of a 263 to 270 s stage (0180) | every line the cut-off process counted above zero, the false green within the cut-off function among them: line 153 of reaper.rs reads 5, not 2 (section 3) | no: replaced by the settlement |
| (a) per process, whole processes set aside | 10,455 lines more unreached (section 4): stage 2 cannot pass | nothing such a process counted, also what it really reached | no |
| (a) per binary: each program's processes summed, then evaluated | not measured | processes of one program are still added before the expressions are evaluated, which is where the cancellation happens | no |
| (b) the summed report as before, single profiles read for lines in doubt | the summed report's own cost, and a profile's evaluation per doubtful line | the false green: a line read as reached is never in doubt in the sum | no |
| (c) counters without derived counts | none to pay: not on the stable toolchain (below) | -- | not available |

The settlement is the cheapest of the sound ones, and it reads every
profile once, in the workspace's own code, with nothing to start.

## 6. Counters without derived counts

Looked up, not assumed. rustc 1.100.1's driver has one option for the
counters' placement, `-Z coverage-options`, which takes `block`, `branch`
and `condition` (the strings of `librustc_driver`); `-Z` is the nightly
compiler's alone ("the option `Z` is only accepted on the nightly
compiler"), which CONTRIBUTING §2 rules out, and none of the three puts a
counter on every region: rustc derives counts whatever the level. LLVM's
`-runtime-counter-relocation`, which the stage passes, moves counters; its
`-conditional-counter-update` belongs to single-byte counters, which
rustc does not use. LLVM's runtime writes nothing at a process's end in
continuous mode (`__llvm_profile_write_file` returns at once), so no
profile says how its process ended.

## 7. Lines hit in some runs only

Stage 2's logs of 2026-12-21 to 23 (2,625 of them) name, by file, every
file short of its list by one line in some lanes' runs and not in others.
No lcov file of those runs is kept, so the lines were measured anew where
a file still varies on a recent base:

| file | lanes | its remedy |
| --- | --- | --- |
| `crates/atomos-ci/src/reaper.rs` (144) | 45 | the settlement (section 3); flakes4's exclusion removed |
| `crates/atomos-secret-service/src/unlock.rs` | 27 | a test of the race's fixed order: cc2b9d7209 (line I) already reached it every run, and every red since was on a base without it; its test now holds the whole order (one key file, the first start's, never replaced, the store opened with it) |
| `crates/atomos-scand/src/service.rs` | 20 | 15-netflakes' a8644c5eb (a full pipe brings the cancelled arm about), not yet on develop |
| `crates/atomos-system-monitor-model/src/reader.rs` (549) | 17 | a test of the reading split from the listing: `a_descriptor_closed_between_the_listing_and_the_reading_is_left_out` |
| `crates/atomos-files/src/browser/mod.rs` | 8 | flakes4's (measurement 0210, section 3); every red since was on a base without it |
| `crates/atomos-polkit-agent/src/agent.rs` | 20 | no longer varies to zero, measured: 52 rounds on atomos-build3 (8 alone, 12 four at once, 32 sixteen at once, load 42 to 64), every line's count above zero in each, settled as unsettled, nothing set aside. The least, line 310, is reached once in every round by the second watch of `a_polkitd_restarted_is_registered_with_again`, which always reports the owner the agent is registered with; the race of the first watch adds at most one (218-221, 308-310, 321). Red last 2026-12-22 20:22, before ea4b699394 gave every D-Bus test a private bus |
| `crates/atomos-network-manager/src/supplicant/mod.rs` (427) | 12 | a test of the order: the bus routes a stranger's signal before the supplicant's real one only by chance; foreignreds3's ecfa183ec9 (line K, 7a6ed5a1e6) makes the stranger wait for a reply the bus sends only once it routed the signal. 24 rounds here (8 alone or in pairs on atomos-build3, 16 four at once on atomos-build11): hit once each, nothing set aside |
| `crates/atomos-wayland/src/clients/mod.rs` (569) | 10 | a test of the order: the line runs only where a watched dispatch's last sample finds the thread on another processor than its first, which the test machine `Stalling` made a coin toss (16 rounds on atomos-build: 1 to 4 hits). Now `a_processor_the_thread_moved_to_within_a_watched_dispatch_has_its_steal_left_out` moves the thread in a handler, and without the line it fails (no steal left out instead of 50 ms) |
| `crates/atomos-compositor/src/desktop/mod.rs` | 4 | not reproduced: 31 rounds on atomos-build5, up to eight at once, no line at 0; only the deadline thread's `keep` set aside. Its programs' tests end the compositor by `SIGKILL` when they drop it, which the settlement meets; the stage-2 logs do not name the line |
| `crates/atomos-ci/src/task.rs` | 4 | not reproduced and the line not named by any log; the one line this block found unreached there was its own new arm, now tested |
| `crates/atomos-testd/src/running.rs`, `crates/atomos-config/src/traffic.rs`, `crates/atomos-ci/src/deps/mod.rs` | 13 | the same 13 lanes red on all three at once: one base's gap, not a varying line |

## 8. How it was measured

The task was named `cargo xtask coverage settle <run>` when these ran; it
is `cargo xtask conservation <run>` since 2026-12-24, the same settlement.

On atomos-build5: AMD EPYC 9V45, 64 processors, 251 GiB memory, a 3.5 TB
NVMe array under `/srv/work`, Linux 6.12.122+deb13-cloud-amd64; the
toolchain the repository pins (rustc 1.100.1, its LLVM's `llvm-profdata`
and `llvm-cov`), cargo-llvm-cov as the coverage stage uses it. Each run
on the build machine, from the root of a copy of this block's tree, as
`bash -c` of the following.

The 20 rounds (section 3):

```sh
set -u
cd "$PWD"
B=$PWD/target/cm-loop
rm -rf "$B/rounds"; mkdir -p "$B/rounds"
L=$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
nice -n 19 cargo build -q --profile tooling -p atomos-xtask || exit 1
TASK=$PWD/target/tooling/atomos-xtask
(
  export CARGO_TARGET_DIR="$B/build"
  eval "$(cargo llvm-cov show-env --export-prefix)" || exit 1
  export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
  nice -n 19 cargo test -q -p atomos-ci --test reaper --no-run --message-format=json-render-diagnostics > "$B/messages.json" || exit 1
  nice -n 19 cargo test -q -p atomos-xtask --test ci --no-run --message-format=json-render-diagnostics >> "$B/messages.json" || exit 1
) || exit 1
python3 -I -c '
import json,sys
for line in open(sys.argv[1]):
    m=json.loads(line)
    if m.get("reason")=="compiler-artifact" and m.get("executable"): print(m["executable"])
' "$B/messages.json" | sort -u > "$B/programs"
cat "$B/programs"
REAPER=$(grep '/reaper-' "$B/programs"); CI=$(grep '/ci-' "$B/programs")
lines() {  # $1 run, $2 label
  ls "$1"/*.profraw > "$1/list"
  "$L/llvm-profdata" merge -sparse -f "$1/list" -o "$1/p.profdata" || return 1
  objs=(); first=; while read -r p; do if [ -z "$first" ]; then first=$p; else objs+=(-object "$p"); fi; done < "$B/programs"
  "$L/llvm-cov" export -format=lcov -instr-profile="$1/p.profdata" "$first" "${objs[@]}" > "$1/$2.lcov" || return 1
  awk -v label="$2" '/^SF:/ {here = ($0 ~ /atomos-ci\/src\/reaper.rs$/)} here && /^DA:(144|153),/ {split(substr($0,4),f,","); printf "%s line %s = %s; ", label, f[1], f[2]}' "$1/$2.lcov"
}
for i in $(seq 1 20); do
  run="$B/rounds/$i"; mkdir -p "$run/debug"
  n=0; while read -r p; do n=$((n+1)); mkdir "$run/debug/$n"; ln -s "$p" "$run/debug/$n/"; done < "$B/programs"
  export LLVM_PROFILE_FILE="$run/atomos-%p-%m%c.profraw"
  ( cd crates/atomos-ci && nice -n 19 timeout 600 "$REAPER" --exact an_orphan_that_ends_while_the_driver_runs_is_reaped_at_once ) > "$run/tests.log" 2>&1 || { echo "round $i: reaper test failed"; cat "$run/tests.log"; exit 1; }
  ( cd crates/atomos-xtask && nice -n 19 timeout 900 "$CI" --exact a_driver_killed_outright_leaves_no_job_behind a_reaper_killed_outright_ends_the_run_through_its_driver a_kill_to_the_reaper_s_group_ends_the_run_through_its_driver ) >> "$run/tests.log" 2>&1 || { echo "round $i: xtask tests failed"; tail -40 "$run/tests.log"; exit 1; }
  unset LLVM_PROFILE_FILE
  printf 'round %s: %s profiles; ' "$i" "$(ls "$run" | grep -c profraw)"
  lines "$run" unsettled
  "$TASK" coverage settle "$run" > "$run/settle.log" 2>&1 || { cat "$run/settle.log"; exit 1; }
  printf 'set aside %s; ' "$(($(wc -l < "$run/settled.tsv") - 1))"
  lines "$run" settled
  echo
done
cut -f1-6 "$B/rounds/1/settled.tsv"
rm -rf "$B/rounds"
```

Stage 2's whole run before and after (section 4), on the run the coverage
stage left in its build directory:

```sh
set -u
SRC=$PWD/target/llvm-cov-continuous/deeper-than-a-socket-s-address-holds-deeper-than-a-socket-s-address-holds/measured
S=$PWD/target/cm-measure
rm -rf "$S"; mkdir -p "$S/debug" || exit 1
start=$(date +%s)
cp "$SRC"/*.profraw "$S"/ || exit 1
for d in "$SRC"/debug/*; do n=$(basename "$d"); mkdir "$S/debug/$n"; cp -L "$d"/* "$S/debug/$n/" || exit 1; done
echo "copied in $(( $(date +%s) - start )) s: $(ls "$S" | grep -c profraw) profiles, $(ls "$S/debug" | wc -l) programs, $(du -sh "$S" | cut -f1)"
L=$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
objects=(); for p in "$S"/debug/*/*; do objects+=(-object "$p"); done
report() {
  ls "$S"/*.profraw > "$S/list"
  /usr/bin/time -f "$1 merge %e s %M KB" "$L/llvm-profdata" merge -sparse -num-threads=16 -f "$S/list" -o "$S/$1.profdata" || exit 1
  /usr/bin/time -f "$1 export %e s %M KB" "$L/llvm-cov" export -format=lcov -num-threads=16 -instr-profile="$S/$1.profdata" "${objects[@]:1}" > "$S/$1.lcov" || exit 1
}
report before
cargo build -q --profile tooling -p atomos-xtask || exit 1
sync; /usr/bin/time -f "settle %e s %M KB" ./target/tooling/atomos-xtask coverage settle "$S" || exit 1
report after
mkdir "$S/aside"; for f in $(cut -f1 "$S/settled.tsv" | tail -n +2 | sort -u); do mv "$S/$f" "$S/aside/"; done
report whole
python3 -I - "$S/before.lcov" "$S/after.lcov" "$S/whole.lcov" <<'PY'
import sys, collections
def read(p):
    d = {}
    sf = None
    for line in open(p):
        if line.startswith("SF:"): sf = line[3:].strip()
        elif line.startswith("DA:"):
            l, c = line[3:].split(",")[:2]
            d[(sf, int(l))] = int(c)
    return d
b, a, w = read(sys.argv[1]), read(sys.argv[2]), read(sys.argv[3])
ws = lambda k: "/crates/" in k[0]
lost = sorted(k for k in b if ws(k) and b[k] != 0 and a.get(k, 0) == 0)
gained = sorted(k for k in a if ws(k) and a[k] != 0 and b.get(k, 0) == 0)
measured = sum(1 for k in b if ws(k)); covered = sum(1 for k in b if ws(k) and b[k] != 0)
print(f"workspace lines measured {measured}, covered before {covered}, after {sum(1 for k in a if ws(k) and a[k] != 0)}")
print(f"reached before, not after (summed counts relied on a cut-off process): {len(lost)}")
for k in lost[:200]: print("  lost", k[0].split('/crates/')[-1], k[1], b[k])
print(f"reached after, not before (a cut-off process had cancelled them): {len(gained)}")
for k in gained[:200]: print("  gained", k[0].split('/crates/')[-1], k[1], a[k])
wl = sorted(k for k in a if ws(k) and a[k] != 0 and w.get(k, 0) == 0)
print(f"reached with the functions set aside, not with their whole processes set aside: {len(wl)}")
for k in wl[:300]: print("  whole", k[0].split('/crates/')[-1], k[1], a[k])
PY
echo "settled.tsv: $(($(wc -l < "$S/settled.tsv") - 1)) function counts set aside in $(cut -f1 "$S/settled.tsv" | tail -n +2 | sort -u | wc -l) profiles"
cp "$S/settled.tsv" "$S/../cm-settled.tsv"; cp "$S/before.lcov" "$S/../cm-before.lcov"; cp "$S/after.lcov" "$S/../cm-after.lcov"
rm -rf "$S"
```

## 9. One stored set of profiles, judged both ways (2026-12-24)

The coordinator's ruling of 2026-12-23 22:42 made the settlement
`atomos_ci::conservation`'s one step, in place of line K's evaluation of
each profile by LLVM's tools (measurement 0180, sections 4 and 8), and asked
for proof, on one stored set of profiles, that no line that line K's reader
reported as reached is lost by the settlement, with every line that differs
named.

On atomos-build11 (AMD EPYC 9V45, 64 processors, 251 GiB memory, Linux
6.12.122+deb13-cloud-amd64), the tree of this block on tornprofile's
commit 105b89373d: the workspace's tests built and run once as
`coverage_measure` runs them -- continuous mode, the build scripts' counts
apart -- every test run, the property tests too, none failing (status 0,
3,279 s). The run's profiles were copied twice; line K's driver, built
from 105b89373d, judged one copy (`cargo xtask conservation <run> <lcov>
<tools>`, its set-apart profiles' lines joined as `ci/coverage.py` joins
them), this block's driver the other (`cargo xtask conservation <run>`);
each copy was reported as `coverage_report` reports a run, and the lines
of the workspace's own sources (`crates/*/src/`) compared.

| | line K's reader | the settlement |
| --- | --- | --- |
| profiles, programs | 3,840 of 1,018 | the same |
| what it set aside | 616 profiles, whole, their lines above zero joined | 646 function counts in the same 616 processes |
| time | 35 s | 13 s |
| lines judged | 637,495 | 637,495 |
| lines reached | 618,425 | 618,425 |
| a summed count below zero in the report | 0 | 0 |
| reached by line K's reader, not by the settlement | -- | **none** |
| reached by the settlement, not by line K's reader | **none** | -- |

No line differs, either way. Every line the processes cut off inside a
function counted above zero is reached by another process too, in this
run: what line K joined and the settlement leaves out -- the regions of the
cut-off function itself, the false green of section 3 among them -- added
no line of its own. The settlement keeps the rest of each such process's
counts, which line K joined as lines; the two meet line for line. A first
run of the same comparison, stopped by `cargo test` at the first failing
test program (a rule this block's tree then broke, since mended), held
1,914 profiles: 578 set apart by line K, 608 function counts in the same
578 by the settlement, 21 s against 9 s, and no line differing either.

The commands, on the build machine from the tree's root, as `bash -c` of:

```sh
set -u
cd "$PWD"
B=$PWD/target/cm-compare
rm -rf "$B"; mkdir -p "$B" || exit 1
L=$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
# The settlement's driver (this tree) and line K's (tornprofile's commit, 105b89373d).
nice -n 19 cargo build -q --locked --profile tooling -p atomos-xtask || exit 1
S_DRIVER=$PWD/target/tooling/atomos-xtask
mkdir -p "$B/k-src" && git archive 105b89373d | tar -x -C "$B/k-src" || exit 1
( cd "$B/k-src" && CARGO_TARGET_DIR="$B/k-target" nice -n 19 cargo build -q --locked --profile tooling -p atomos-xtask ) || exit 1
K_DRIVER=$B/k-target/tooling/atomos-xtask
# One stored set of profiles: the workspace's tests, built and run as coverage_measure does.
BUILD=$PWD/target/llvm-cov-continuous/deeper-than-a-socket-s-address-holds-deeper-than-a-socket-s-address-holds
RUN=$B/raw
mkdir -p "$RUN/debug"
(
  export CARGO_TARGET_DIR="$BUILD"
  eval "$(cargo llvm-cov show-env --export-prefix)" || exit 1
  export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
  export LLVM_PROFILE_FILE="$RUN/building/atomos-%p-%m%c.profraw"
  nice -n 19 cargo test --locked --workspace --tests --no-run --message-format=json-render-diagnostics > "$RUN/messages.json" || exit 1
  python3 -I -c '
import json,sys
for line in open(sys.argv[1]):
    m=json.loads(line)
    if m.get("reason")=="compiler-artifact" and m.get("executable"): print(m["executable"])
' "$RUN/messages.json" | sort -u > "$RUN/programs"
  n=0; while read -r p; do n=$((n+1)); mkdir "$RUN/debug/$n"; ln -s "$p" "$RUN/debug/$n/"; done < "$RUN/programs"
  export LLVM_PROFILE_FILE="$RUN/atomos-%p-%m%c.profraw"
  start=$(date +%s)
  nice -n 19 timeout 5400 cargo test --locked --no-fail-fast --workspace --tests > "$RUN/tests.log" 2>&1
  echo "tests: status $? in $(( $(date +%s) - start )) s"
) || exit 1
rm -rf "$RUN/building"
echo "stored: $(ls "$RUN" | grep -c profraw) profiles, $(ls "$RUN/debug" | wc -l) programs, $(du -sh "$RUN" | cut -f1)"
grep -E "^test result: FAILED|^---- " "$RUN/tests.log" | head -20
# Two copies of the one set; each judged by its reader.
for side in k s; do mkdir -p "$B/$side/measured"; cp -a "$RUN"/*.profraw "$B/$side/measured/"; cp -a "$RUN/debug" "$B/$side/measured/"; done
start=$(date +%s)
"$K_DRIVER" conservation "$B/k/measured" "$B/k/apart.lcov" "$L" > "$B/k/said" 2>&1 || { echo "K's conservation failed"; cat "$B/k/said"; exit 1; }
echo "K: $(( $(date +%s) - start )) s: $(head -1 "$B/k/said")"
start=$(date +%s)
"$S_DRIVER" conservation "$B/s/measured" > "$B/s/said" 2>&1 || { echo "the settlement failed"; cat "$B/s/said"; exit 1; }
echo "settlement: $(( $(date +%s) - start )) s: $(head -1 "$B/s/said")"
report() {  # $1 run, $2 lcov
  ( cd "$PWD" && CARGO_LLVM_COV_TARGET_DIR="$1" CARGO_LLVM_COV_BUILD_DIR="$1" nice -n 19 cargo llvm-cov report --lcov --ignore-filename-regex "^$BUILD/" --output-path "$2" ) > "$2.said" 2>&1 || { echo "report of $1 failed"; tail -20 "$2.said"; return 1; }
}
report "$B/k/measured" "$B/k/report.lcov" || exit 1
report "$B/s/measured" "$B/s/report.lcov" || exit 1
python3 -I - "$PWD" "$B/k/report.lcov" "$B/k/apart.lcov" "$B/s/report.lcov" "$B/s/measured/settled.tsv" <<'PY'
import sys, re
root, k_report, k_apart, s_report, settled = sys.argv[1:6]
TOP = 1 << 63
def read(path):
    lines = {}
    source = None
    for line in open(path, encoding="utf-8", errors="replace"):
        if line.startswith("SF:"):
            source = line[3:].strip()
        elif line.startswith("DA:") and source:
            number, count = line[3:].strip().split(",")[:2]
            lines[(source, int(number))] = int(count)
    return lines
def own(source):
    return re.match(re.escape(root) + r"/crates/[^/]+/src/", source)
k, apart, s = read(k_report), read(k_apart), read(s_report)
def k_reached(key):
    return (0 < k.get(key, 0) < TOP) or (0 < apart.get(key, 0) < TOP)
measured = [key for key in k if own(key[0])]
print(f"judged lines (crates/*/src): K {len(measured)}, settlement {sum(1 for key in s if own(key[0]))}")
print(f"reached: K {sum(1 for key in measured if k_reached(key))}, settlement {sum(1 for key in s if own(key[0]) and 0 < s[key] < TOP)}")
print(f"below zero in a report: K {sum(1 for key in measured if k[key] >= TOP)}, settlement {sum(1 for key in s if own(key[0]) and s[key] >= TOP)}")
lost = sorted(key for key in measured if k_reached(key) and not (0 < s.get(key, 0) < TOP))
gained = sorted(key for key in s if own(key[0]) and 0 < s[key] < TOP and not k_reached(key))
rel = lambda source: source[len(root) + 1:]
print(f"reached by K's reader, not by the settlement: {len(lost)}")
for key in lost:
    print(f"  lost\t{rel(key[0])}:{key[1]}\tK report {k.get(key)}\tK apart {apart.get(key)}\tsettled {s.get(key)}")
print(f"reached by the settlement, not by K's reader: {len(gained)}")
for key in gained:
    print(f"  gained\t{rel(key[0])}:{key[1]}\tsettled {s[key]}\tK report {k.get(key)}\tK apart {apart.get(key)}")
rows = open(settled).read().splitlines()[1:]
print(f"settled.tsv: {len(rows)} function count(s) set aside in {len(set(r.split(chr(9))[0] for r in rows))} profile(s)")
PY
echo "K apart: $(ls "$B/k/measured.apart" | wc -l) profiles set apart"
echo done
```
