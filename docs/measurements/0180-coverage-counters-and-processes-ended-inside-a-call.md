# 0180 -- Coverage counters, and processes that end inside a call

**Date:** 2026-12-22
**Question:** bluetooth1's stage 2 failed on one uncovered line,
`crates/atomos-dbus/src/connection.rs:497`: the `continue` that passes
over a stranger's answer in `Wire::answer`, which its own test runs. One
process of atomos-console-host's `tests/service.rs` left a profile whose
counts "no single consistent run can" hold, and it took the summed count
of that line to zero. The report put this down to counters that lose
increments between threads, and proposed atomic counters,
`-Cllvm-args=-instrprof-atomic-counter-update-all`.

Are the coverage build's counters non-atomic, and do they lose increments?
If not, what makes a profile's counts inconsistent? What does the coverage
stage do about it, and at what cost?

**Answer:** The counters are atomic already and lose nothing. The
inconsistent counts come from processes that end inside a call. Setting
those profiles apart removes the cancellation between processes, for about
25 s of a stage of about 4.5 minutes. It does not make the measurement
wholly deterministic. Two sources stay, and neither can be told from the
counters:

- a process that ended inside a call still counts the regions after the
  call, and where it stopped depends on timing;
- two processes of one program under one process ID, in PID namespaces of
  their own, share a profile, and within it a minus one can still cancel.

- **Atomic already.** rustc 1.100.1 lowers every increment of
  `-C instrument-coverage` as `lock incq`, with and without `-O` and
  `-runtime-counter-relocation`.
- **The flag changes nothing.** The probe built with it and the probe
  built without it are the same file (SHA-256 `d80a4840...`).
- **Racing threads count exactly.** Thirty-two threads calling one
  function 200,000 times each counted exactly in **50 of 50** runs, with
  the flag and without it.
- **The cause is a process that ends inside a call.** rustc gives most
  regions no counter of their own. It states their counts as expressions
  over a few counters, by flow conservation, and flow conservation holds
  only where every call returned. A process that ends with a call still
  open breaks it, and counts a region it never left **below zero** (minus
  one, which LLVM prints as 18.4E). The report adds every process's
  counters before it evaluates the expressions, so that minus one cancels
  another test's plus one.
- **Reproduced without a thread.** A fixture of `Wire::answer`'s shape
  shows the effect. Summed, its line reads as never run in **50 of 50**
  runs. Each profile evaluated alone, with the one below zero set apart,
  covers every line in **50 of 50**.
- **The workspace.** In stage-2 runs of the whole workspace, **46 to 57 of
  2359** profiles are of such a process. One of them has its region below
  zero hidden inside a line's count.
- **The cost.** Evaluating every profile alone and setting those apart
  adds **20 to 30 s** to a warm coverage stage of 263 to 270 s on a
  64-core VM.

---

## Input and hardware

- **Probes:** the development machine, AMD Ryzen 7 PRO 8700G, 16
  threads, 60 GiB, Debian 13, Linux 6.12. Each probe is a single file,
  given below, compiled with the toolchain's rustc alone.
- **The workspace's runs:** `atomos-build3`, Standard_D64ads_v7 (AMD EPYC
  9V45, 64 vCPUs, 251 GiB), Linux 6.12, the Debian 13 cloud kernel. The
  VM is shared with other lanes' gates.
- **What was run:** the coverage stage, `vm-gate.sh <tree> -- coverage`,
  of `develop` at b38da90c7. Then the same tree with this change, on the
  same warm build directory.
- **Toolchain:** rustc 1.100.1 with LLVM 23.1.5 (`rust-toolchain.toml`),
  cargo-llvm-cov 0.9.1, and the llvm-profdata, llvm-cov and llvm-readobj
  of `llvm-tools-preview`.
- **The coverage stage's flags:**
  - cargo-llvm-cov's `-C instrument-coverage --cfg=coverage`;
  - the stage's `-C llvm-args=-runtime-counter-relocation`;
  - `LLVM_PROFILE_FILE=<run>/atomos-%p-%m%c.profraw`, which is continuous
    mode (decision 0139).
- **bluetooth1's capture:** `refusals-atomos-dbus.profraw` and
  `service-atomos-console-host.profraw`, which its block kept outside the
  repository.

## 1. Are the counters atomic?

`probe.rs` is a function with two arms. Its assembly
(`rustc -Cinstrument-coverage [-O] [-Cllvm-args=-runtime-counter-relocation]
--emit asm`) was read for each combination of flags:

```rust
pub fn arm(n: u64) -> u64 { if n % 7 == 0 { n / 7 } else { n + 1 } }
fn main() { println!("{}", arm(std::env::args().count() as u64)); }
```

| Flags | Counter updates |
| --- | --- |
| `-Cinstrument-coverage` | 3 × `lock incq .L__profc_...(%rip)` |
| `-O -Cinstrument-coverage` | 3 × `lock incq .L__profc_...(%rip)` |
| `... -Cllvm-args=-runtime-counter-relocation` (the stage's) | 3 × `lock incq (%rcx,%rdx)`, with the bias added |
| the same with `-Cllvm-args=-instrprof-atomic-counter-update-all` | identical |

`race.rs` makes the threads race on purpose. Each of 32 threads, started
together at a barrier, calls `classify` 200,000 times. The odd arm runs
once per thread, so it must count 32, and the function's closing line
must count 6,400,000:

```rust
const THREADS: u64 = 32;
const CALLS: u64 = 200_000;
#[inline(never)]
fn classify(i: u64) -> u64 {
    if i % CALLS != CALLS - 1 { i.wrapping_mul(3) } else { i.wrapping_add(7) }
}
fn main() {
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(THREADS as usize));
    let threads: Vec<_> = (0..THREADS).map(|_| {
        let barrier = barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            (0..CALLS).fold(0u64, |sum, i| sum.wrapping_add(std::hint::black_box(classify(std::hint::black_box(i)))))
        })
    }).collect();
    let sum = threads.into_iter().map(|t| t.join().unwrap()).fold(0u64, u64::wrapping_add);
    println!("{sum}");
}
```

```sh
rustc -Ctarget-cpu=x86-64-v3 -Cinstrument-coverage -Cllvm-args=-runtime-counter-relocation race.rs -o race-default
rustc -Ctarget-cpu=x86-64-v3 -Cinstrument-coverage -Cllvm-args=-runtime-counter-relocation \
      -Cllvm-args=-instrprof-atomic-counter-update-all race.rs -o race-flag
# 50 times each:
LLVM_PROFILE_FILE="$PWD/r-%p-%m%c.profraw" ./race-$v
llvm-profdata merge -sparse r-*.profraw -o r.profdata
llvm-cov export -format=lcov -instr-profile=r.profdata race-$v | grep -E '^DA:(10|12),'
```

| Build | SHA-256 of the program | Runs with the odd arm at 32 and the end at 6,400,000 |
| --- | --- | --- |
| without the flag | `d80a4840c174...9306` | **50 of 50** |
| with the flag | `d80a4840c174...9306` (the same file) | **50 of 50** |

So there is no "before" to show, and no increment is lost.

## 2. What makes counts inconsistent

bluetooth1's capture holds the counters of `Wire::answer`:

- The refusals process entered the function 29 times, with block counts
  `[294, 0, 0, 30, 30, 3]`.
- The console-host process entered it twice, with block counts
  `[3, 0, 0, 1, 1, 0]`. Its loop was entered three times, and one of those
  entries never left through a counted edge.

`flow.rs` has `Wire::answer`'s shape: the let-else on `next()?`, the
`matches!` of the kinds, the queue and its `continue`, the stranger's
`continue`, the error, and the answer.

```rust
use std::sync::mpsc::{channel, Receiver};
#[derive(Clone, Copy, PartialEq)]
enum Kind { Return, Error, Signal }
struct Message { kind: Kind, reply: u32, sender: &'static str }
struct Wire { incoming: Receiver<Message>, queued: Vec<Message> }
impl Wire {
    fn next(&mut self) -> Result<Option<Message>, ()> { Ok(self.incoming.recv().ok()) }
    fn queue(&mut self, message: Message) { self.queued.push(message); }
    fn answer(&mut self, serial: u32, callee: Option<&str>) -> Result<u32, ()> {
        loop {
            let Some(message) = self.next()? else {
                return Err(());
            };
            let answers = matches!(message.kind, Kind::Return | Kind::Error)
                && message.reply == serial;
            if !answers {
                self.queue(message);
                continue;
            }
            let from = message.sender;                                                   // line 20
            let stranger = callee.is_some_and(|callee| from != callee && from != "bus");
            if stranger {
                continue;                                                                // line 23
            }
            if message.kind == Kind::Error {
                return Err(());                                                          // line 26
            }
            return Ok(message.reply);                                                    // line 28
        }
    }
}
// main: "stranger" sends a stranger's answer and the callee's, and calls
// answer(1, Some("callee")); "in-flight" sends a signal, and a thread calls
// answer while main sleeps 200 ms and exits (or, single-threaded, next()
// calls std::process::exit(0) once nothing is left).
```

```sh
rustc -Cinstrument-coverage -Cllvm-args=-runtime-counter-relocation flow.rs -o flow
LLVM_PROFILE_FILE="$PWD/$mode-%p-%m%c.profraw" ./flow $mode
llvm-profdata merge -sparse <the mode's profiles> -o m.profdata
llvm-cov export -format=lcov -instr-profile=m.profdata flow
```

The program runs in two modes:

- **stranger:** a stranger's answer, then the callee's;
- **in-flight:** a signal, then the process ends while `answer` waits in
  `next()`.

A process ends inside the call in either of two ways, with the same
counts. A thread blocked in `recv` when `main` exits is one. A `next()`
that calls `std::process::exit` once nothing is left is the other, and it
is single-threaded and deterministic. The lcov line counts of lines 20 to
28:

| Profiles evaluated | 20 to 22 | 23 (`continue`) | 24, 25 | 26 | 27, 28 |
| --- | --- | --- | --- | --- | --- |
| stranger alone | 2 | 1 | 1 | 0 | 1 |
| in-flight alone | 0 | **18446744073709551615** (minus one) | 1 (never run) | 0 | 1 (never run) |
| stranger + in-flight, summed | 2 | **0** | 2 | 0 | 2 |

This is the defect exactly. A line one process ran reads as never run
once another process's profile is added. Nothing is lost between threads.
The counters are exact, and the expressions are evaluated over a process
that broke flow conservation.

The same process also counts lines 24, 25, 27 and 28 once, though it
never reached them. That error goes the other way: a line no test reaches
can read as covered.

## 3. A whole workspace's run

The stage's run directory after `vm-gate.sh <tree> -- coverage` on
develop (cold) held 2425 profiles from 709 programs, 2.3 GB in all. Each
profile was evaluated alone by the program its binary ID names, and the
results were held against the stage's summed export:

| | Count |
| --- | --- |
| Profiles | 2425 |
| Of a process with a **line** below zero (lcov) | 21: 13 of atomos-files-thumbnailer's helper at `lib.rs:134`; atomos-ci's reaper and run; atomos-keyring's early start; atomos-config's edit; atomos-cache's collection |
| Of a program the run does not name | 66, every one a build script cargo ran as it built |
| Lines the sum reads as uncovered that some process reached | 0 in this run |
| Lines the sum reads as covered that no process reached | 0 in this run |

A line's count in lcov is the largest count of the regions that start on
it. Regions with one span in a generic's instantiations are added together
first. So a region below zero can hide inside a line that reads zero or
more.

In a warm run of the same tree, reading every function's regions (the
JSON export, where LLVM prints a count below zero as 2^63 - 1) found **46**
such profiles, against **45** by lines. The one more is a test process of
atomos-config. Its instantiation of
`edit::replace::put_in_place::<tests::Stopping>` has regions 473:25-42
and 480:25-45 below zero, while the lines read zero or more. The stage
therefore reads regions.

Build scripts run only where what they read has changed. In the warm run,
one build script ran: atomos-version's, which reads the revision. Build
scripts link workspace crates, so their counts reached those crates' lines
in one run and not in the next. They now count into a directory of their
own, which no report reads.

## 4. The change, and the proof

The check is the CI driver's, in Rust, as decision 0200 asks of every new
check: `atomos_ci::conservation`, which the coverage stage starts as
`cargo xtask conservation <run> <lcov> <tools>`
(`coverage_set_apart`). It evaluates each profile alone, as many at once as
the process may run on:

1. It merges the profile into a profdata file of its own.
2. It runs `llvm-cov export -format=text` against the program the
   profile's binary ID names (`llvm-profdata show --binary-ids`,
   `llvm-readobj --notes`), leaving out the standard library, and reads
   the export as it is written, never whole: any element of a region's or
   a branch's array of 9 × 10^18 or more is a count below zero.
3. A profile with such a count is moved to `<run>.apart/`. Its lcov
   export, read the same way for the lines it counted, is written as an
   export of its own.
4. The rest are summed and reported as before.

ci/coverage.py joins the set-apart export to the summed one, marking lines
reached as it does for the machines' export. A summed count of 2^63 or
more fails the stage, as a profile the evaluation missed. A profile whose
binary ID names no program of the run also fails it, and so does a program
without a binary ID.

`coverage_measure` gives the build its own `LLVM_PROFILE_FILE`, under
`<run>/building/`.

The breaker is the check's own test, atomos-ci's `tests/conservation.rs`.
It builds a planted program with this toolchain's `-C instrument-coverage`
and runs it three times, each process's profile in the test's own
directory: once through `answer`; once ending inside it, as `next()` exits
when nothing has been sent; and once racing eight threads, let go at once
at a barrier, through `classify` 200,000 times each. It holds four things:

- summed, the stranger's `continue` reads as never run, where the first
  process alone ran it once: the planted fall in a counter cancels it;
- the racing arms count exactly 8 and 1,599,992, so that a toolchain that
  stopped updating the counters atomically fails here, not in a gate's
  flake;
- exactly one profile, the one that ended inside the call, is set apart,
  with the lines it counted;
- with it set apart, the rest, summed, reach the stranger's `continue`.

The check's first form was a Python script, and its breaker a crate of
`ci/legacy.sh`'s that ran the same shape as three tests of one test
program before every measurement; both were replaced by the Rust form
before the block landed. The first form's runs:

The first form's fixture was built once with the stage's flags and run
50 times through the script:

| | Runs |
| --- | --- |
| Summed as before: line 43 alone uncovered | **50 of 50** |
| Exactly one profile set apart | **50 of 50** |
| With it set apart: every line covered | **50 of 50** |

## 5. Cost

All runs were on atomos-build3 (64 vCPUs), on a warm build directory,
one after another. The figure is the stage's own time, as it says it:

| Coverage stage | Run 1 | Run 2 | Run 3 |
| --- | --- | --- | --- |
| develop (b38da90c7) | 369.2 s (units rebuilt after the change's runs) | 269.8 s | 263.4 s |
| with this change | 303.0 s | 290.7 s | 283.3 s |
| profiles set apart | 57 of 2359 | 48 of 2359 | 46 of 2359 |

All six runs measured the same 5144 lines short, in 128 files on the list
of gaps. No entry of the list is made unnecessary by the change.

The set-apart pass was also timed alone over one run's 2361 profiles, with
64 threads:

| Variant | Wall | Processor | Largest process |
| --- | --- | --- | --- |
| lcov read whole in Python | 61.0 s, 68.7 s | 525 s, 567 s | 1.5 GB |
| lcov, grep beside each export | 12.0 s, 12.2 s | 595 s, 601 s | 115 MB |
| JSON regions and grep, then lcov for those set apart (as built) | 30.4 s (with lcov for every profile, an upper bound) | | |
| The script as built, 1780 profiles, VM load 60 to 90 | 48.7 s, 31.5 s | 1099 s, 1131 s | 81 MB, 80 MB |
| The first form, the script, 2466 profiles, VM load 210 to 235 | 41.2 s, 57.9 s | 1337 s, 1210 s | 82 MB, 85 MB |
| The Rust form as built, the same 2466 profiles, alternating with it | 22.1 s, 26.1 s | 929 s, 899 s | 81 MB, 84 MB |

The Rust form reads each export in the driver, as it is written, where
the script read it through grep in a process beside each export; the
processor time left is llvm-cov's. Over the same run -- copied afresh for
each, two rounds, on atomos-build3 -- both set apart the same 45 of the
2466 profiles, and wrote the same export, byte for byte (45,949 lines,
859 source records).

The breaker, the check's own test, builds and runs the planted program in
0.6 s; it held in 50 of 50 runs on atomos-build3.

The processor time is llvm-cov's, about 0.25 s per profile at rest, most
of it spent reading the coverage mapping of the profile's program.
"Largest process" is GNU time's `%M`, the largest resident set of the
script or any one of its children.

What the pass holds at once is larger, as up to one export per processor
runs at a time. The script as built ran in a cgroup of its own
(`systemd-run --user --scope`), its processes' resident sets summed every
0.2 s, over the 1780 profiles of a run, 64 at once:

| | Run 1 | Run 2 |
| --- | --- | --- |
| The cgroup's `memory.peak`, page cache included | 4064 MiB | 4503 MiB |
| The largest sum of resident sets (shared pages counted for each process) | 4860 MiB | 5688 MiB |

That is about 70 MiB per export at once. The coverage stage asks the
machine for 16 GiB, and a runner with fewer processors runs fewer at once.

## 6. The release tier

The release tier's machines run through the same step: their profiles,
copied off the machines' shares, name the release programs the images were
built from. On atomos-build3 (2026-12-22) all 305 profiles of a release-tier
run, 118 of them off the shares, named one of its 23 programs by binary ID,
and 10 of atomos-init were set apart. The release tier's coverage took
30 min there under a load of 15 to 100: the host's half 16 min, the
machines' 14.

## Conclusions

- **No atomic-counter flag.** The coverage build's counters are atomic
  without it, and the flag changes no program. A flag that only looks like
  a fix would also have cost a whole new build directory, because
  cargo-llvm-cov's wrapper flags miss cargo's fingerprints.
- **A count below zero comes from a process that ended inside a call.**
  It is common: 46 to 57 profiles a run, from processes that tests,
  confinements and deadlines end. Summed, such a count cancels a line that
  other tests cover. Which process ends where depends on timing, so a line
  covered in one run can read as uncovered in the next.
- **Each profile is evaluated alone first, by its regions.** One with a
  region below zero is set apart, and joins the report only by the lines
  it counted. A summed count below zero fails the stage. The proof holds
  both ways, in 50 of 50 runs.
- **Build scripts no longer count.** Whether they ran depended on whether
  the build was warm.
- **What stays.** Neither error below can be told from the counters. Both
  would need rustc to count every region, which no stable option asks for.
  - A process that ended inside a call still counts the regions after the
    call once more than they ran, and those counts are joined (§2, lines
    24 to 28).
  - Two processes of one program with one process ID share a profile, and
    are evaluated as one. Processes in PID namespaces of their own are the
    usual case: 18 profiles of the first run were written under PIDs
    below 1000.

## 7. A profile its process's end tore (2026-12-23)

**Question:** cirust5a's stage 2 on 40a239265a (atomos-build11, 21:13)
ran every test, and then the evaluation stopped: `llvm-profdata show
--binary-ids` refused `atomos-2430058-7511624116766293976_0.profraw` with
"invalid instrumentation profile data (file header is corrupt)". What
leaves such a file, and what should the stage do with it?

**Answer:** a process ended while the profiling runtime writes its
profile, before `main`. Such a profile counted nothing. It is set apart
and said, and the run goes on.

- **How the runtime makes the file.** In compiler-rt's
  `InstrProfilingFile.c` of LLVM 23.1.5, `initializeProfileForContinuousMode`
  runs with `%m` (merging) as follows:
  - it opens the file with `O_RDWR | O_CREAT` and locks it;
  - finding it empty, it writes the whole profile through `stdio`
    (`writeFile`, `fwrite` per section; an `fseek` over padding flushes
    the buffer);
  - only then it maps the counters.

  A process ended before the mapping leaves what was written so far.
- **What LLVM's reader says of it** (`InstrProfReader.cpp`):
  - a file of no bytes is "empty raw profile file";
  - a file that starts with the magic but holds less than its header
    states, whether binary IDs or sections, is `bad_header`, which is
    "file header is corrupt".
- **Reproduced by `SIGKILL`.** A program of 3,000 functions was built with
  the stage's flags and run with the stage's `LLVM_PROFILE_FILE`. Its whole
  profile is 271,576 bytes, written as seven `write(2)` calls of 4,096,
  208,896, 4,096, 45,056, 2,128, 4,096 and 3,208 bytes, as gdb traced them on an
  undisturbed run. gdb then sent `SIGKILL` at its k-th stop at a
  `write(2)`, where each call stops at its entry and at its return:

  | Killed at stop | Left | `llvm-profdata show` |
  | --- | --- | --- |
  | 1 | 0 bytes | empty raw profile file |
  | 2, 3 | 4,096 bytes | file header is corrupt |
  | 4, 5 | 212,992 bytes | file header is corrupt |
  | 6 | 217,088 bytes | file header is corrupt |

  So a torn profile has a whole header and a short body. That is exactly
  what a kill leaves, so it is not a sign of damage. Its length does not
  have to be a multiple of a block, because the 2,128-byte flush is not
  one.
- **Ruled out.**
  - A full disk: /srv/work was 33 % full.
  - Two processes on one name. `%p` and `%m` share a file only between
    processes of one program under one process ID. Those take it under the
    runtime's lock, and a merge refuses a file shorter than its header
    states (`__llvm_profile_check_compatibility`), so a second process
    neither writes nor maps it.
- **How it is told.** A kill leaves only the two refusals above
  (`KILLED`). So a refused profile is torn only where LLVM says one of
  them, and only where the profile is shorter than its program's whole
  profiles.
  - Every process of one program writes the same sections, so its whole
    profiles are equally long.
  - The stage names a profile `atomos-%p-%m%c.profraw`, and a machine's
    `machine-<share>-%p-%m%c.profraw`. `%m` is the runtime's signature of
    the program's instrumentation (`lprofGetLoadModuleSignature`). So the
    run's whole profiles of the same signature name the program, and the
    longest of them is the length to compare with.
  - Where the run holds no whole profile of the signature, the torn
    profile is said as one of a program no whole profile names.
  - Any other refused profile is damage, and fails the run with the tool's
    words. That is one refused for anything else, such as a version
    mismatch, or one as long as its program's whole profiles.
  - A refusal is LLVM's own, status 1. A tool that crashed or was killed
    on a profile fails the run with its status, and the profile is not
    judged.
- **Not as the brief asked.** The brief (2026-12-23, 21:36) had a profile
  whose header is whole and whose body is not still fail the run as
  damage. A kill leaves exactly that shape: the table above shows it, and
  the red was one. That rule would have stopped the stage on the very red
  it was to mend. Damage is therefore told by a refusal no kill leaves, or
  by a length no kill leaves. The coordinator accepted this in the
  block's review.
- **How often.** 19 stage-2 runs of about 2,500 to 3,700 profiles each are
  in the offload logs of 2026-12-22 and 23. They held one torn profile,
  this one. The 95 % upper bound of a Poisson rate with one event is 4.74
  in 19 runs, which is 0.25 a run. At that rate, four or more torn
  profiles in one run come by chance once in about 7,500 runs; at the
  observed rate, once in three million. So a run fails on more than three
  (`TORN_BOUND`). Many torn profiles point to a cause that is not chance:
  a full disk, or a program that its test or its confinement ends as it
  starts, every time.
- **What it costs.** The lines that only such processes reached are
  lost.
  - The process ended before its counters were mapped, so it had counted
    nothing.
  - A later process of the same program under the same process ID, in a
    PID namespace of its own, opens the torn file. The runtime refuses to
    merge with it (`__llvm_profile_check_compatibility`), so that process
    maps nothing and counts nothing either. The runtime warns only on that
    process's own standard error ("Unable to merge profile data: source
    profile file is not compatible", `mmapProfileForMerging`), which the
    stage does not read. It is as rare as the kill itself, and on top of
    it needs the same program under a reused process ID.
  - A file of no bytes does not stop it: the runtime takes an empty file
    for a new one and writes it whole.
- **Machine shares.** A guest process ended before its first write, or a
  machine powered off before its file system wrote the data out, leaves a
  record of no bytes on its share. `cargo xtask shares`
  (`atomos_ci::shares`), which the release tier's machines start, reads
  every record off with `debugfs`, each whole: of the length the share's
  directory states, so a record of no bytes is read as it is, and a copy
  that failed or came out short fails the run. The evaluation then judges
  the empty record as torn. Before, the stage's shell read a record of no
  bytes as one not read off its share, and stopped.
- **The breaker** is atomos-ci's `tests/conservation.rs`. It builds a
  program as the stage does and runs it once whole. It then runs it twice
  under `prlimit --fsize` of 0 and 1,024 bytes, where the kernel ends it by
  `SIGXFSZ` at the write that crosses the limit, a kill at the runtime's
  write. The second leaves the header whole and the body short, as the
  red's did. LLVM refuses those two profiles as it refused the red's. The
  stage sets both apart and names the program. A copy of the whole
  profile with its version changed fails the run as damage. A second test
  lays a machine's share with `mkfs.ext4 -d`, holding a whole record and
  one of no bytes. It reads both off with the real `debugfs` and sees the
  empty one set apart as torn, of the planted program. The unit tests hold
  the other cases with the tools faked:
  - two programs of one signature, and a torn profile no whole one names;
  - one as long as a whole one, a refusal no kill leaves, and a tool that
    crashed;
  - the bound;
  - a share's record read short or not at all, and a share `debugfs`
    cannot list.
- **A whole run, planted.** The brief's third check ran on atomos-build15
  on 2026-12-23, in a full coverage stage of the workspace: 3,233 profiles
  left in the run, and 919 whole profiles of `atomos`, each 2,518,688
  bytes.
  - Planted: prefixes of 4,096 and 0 bytes of one of them, and a file of
    no bytes of a signature no whole profile shares.
  - `llvm-profdata merge` of the run failed while the torn profiles were
    in it, which is why they are moved out.
  - `cargo xtask conservation` set all three apart, each said with its
    program or as of none, and ended 0. The merge of what stayed passed.
  - The same whole profile with its version changed failed the run (exit
    1, a refusal no kill leaves). Four torn failed it on the bound.

## 8. The evaluation replaced by the settlement (2026-12-24)

Sections 4 and 5 describe an evaluation of each profile by LLVM's tools,
one `llvm-profdata merge` and two `llvm-cov export`s a profile, and a
profile with a region below zero set apart whole and joined by the lines
it counted. That joining kept the false green this measurement names
among what stays: a process cut off inside a function counts the regions
after its open call once more than they ran, and those lines were joined
as reached. Measurement 0243 replaces the evaluation, in the same module
and the same task (`atomos_ci::conservation`, `cargo xtask conservation
<run>`, the coordinator's ruling of 2026-12-23 22:42):

- each profile and each program is read in Rust, once -- the raw profile
  and the program's `__llvm_covfun` section, the binary IDs and the GNU
  build ID -- and no tool is run;
- only the function with a region below zero is set aside, its counters
  set to zero in its profile in place; every profile stays in the run, and
  nothing is joined;
- every profile still names a program of the run, and a torn profile is
  set apart and named as section 7 says, judged by this reader: empty, or
  its header whole and the file shorter than it states, and shorter than
  its program's whole profiles; any other unreadable profile, or more than
  three torn, fails the run;
- the settlement of a whole run of 3,840 profiles took 13 s, where
  this measurement's evaluation of the same profiles took 35 s (0243,
  section 9).

Sections 1 to 3 and 7 stand: the counters are atomic, the cause is a
process that ends inside a call, and what a kill tears is what section 7
proves. One stored set of profiles judged both ways is 0243's section 9.

