# 0498 -- The counted suite: callgrind's counts of atomos's scenarios on the build VMs

**Date:** 2026-12-28
**Question:** Are callgrind's counts of atomos's own scenarios the same
from run to run and from build VM to build VM, threads, hash maps and
helpers included, so that a count of the change's base and one of the
candidate can gate a landing (roadmap M0.569, the brief countedsuite,
study qualityconcept E3)? Which of the first scenarios the study named
can be counted at all, and what does counting them cost?
**Answer:** **Exactly for single-threaded work that allocates little;
within a stated spread for the rest; not at all for a confined helper.**

- **Exact or nearly:** the JPEG decoder's scales differ by 50 instructions
  in 3,067,872 (0.0016 %), the tar reader's formats by 0.027 %, the ci
  example's `validate --plan` by 0.024 %, over nine runs on three VMs.
- **Moved by the allocator:** the template engine's matrix spreads over
  0.50 % (eighteen runs), every instruction of the difference in glibc's
  `malloc` -- `_int_malloc`, `unlink_chunk`, `malloc_consolidate` -- and
  five in hashbrown's rehash: a hash map's seed, random in every process,
  hands the allocator its blocks in another order. Neither laying the
  address space out alike (`setarch --addr-no-randomize`) nor one arena
  (`GLIBC_TUNABLES=glibc.malloc.arena_max=1`) holds it on every VM; std
  takes the seed from the kernel and offers no way to fix it for a run.
  So its row is held at four times its spread, `+2 %`.
- **Moved by time:** the camera's conversion counts one 1080p frame's
  4,147,200 instructions more or less as its live pipeline stops, and its
  first run on a VM also scans GStreamer's plugins (a second process of
  2.0 G instructions); `validate` of every example spreads 0.18 %, its run
  that took 136 s the highest, and one run in twenty-four failed past its
  test's one-minute bound under callgrind; the synthetic project's plan
  failed that bound in all nine runs. None of these is a first row.
- **Not countable under valgrind:** the archive reader's first entry, the
  confinement's start and the picture loader's first frame run their work
  in a confined helper. valgrind does not implement the call the reader
  ends its helper with ("Function not implemented"), the confinement's
  probe says nothing, and the picture helper cannot set its
  `RLIMIT_NOFILE` beside valgrind's own descriptors (exit 71). Their
  workloads are counted in-process instead: the tar reader's reading and
  the JPEG decoder's scales.
- **Cost:** under callgrind a scenario took 0.3 to 1.9 s (tar, JPEG,
  template engine) and 3.2 to 9.8 s (`validate --plan`); building the
  four scenarios' test programs in the profile `counted` took 0 to 2 s
  warm and 75 to 141 s for atomos-cli's `validate` target cold. The
  stage itself, on the tree of this block against develop on
  atomos-build21 (release tier, all four rows): 305 s cold -- the
  candidate's build 172 s, the base's 118 s, the eight runs about ten
  seconds side by side on sixteen processors -- and 6 s warm, both
  builds then nothing.
- **Two trees, one code:** the same code built in two directories
  counts alike but for what the trees' paths move: the ci example's plan
  by -0.003 %, tar by +0.007 %, JPEG by +0.153 % -- 4,687 instructions,
  every one but a few hundred in glibc's `malloc` (`malloc_consolidate`,
  `_int_malloc`), whose blocks the paths' lengths lay out otherwise --
  the same in a second run to the instruction. It stands inside each
  row's shift, and is one more reason a shift is not set below a
  per cent.

## Method

Three build VMs, each a Standard_D64ads_v7 of 64 vCPU, AMD EPYC 9V45
96-Core Processor, Debian 13, valgrind 3.24.0, rustc 1.101.0 (commit
4fe83d837d4f), the tree of block countedsuite on develop 0e1ce673f80:
atomos-build10, atomos-build12 and atomos-build20, each loaded by the
other lanes as it was (load 20 to 158 at the starts). On each, by
`vm-run.sh` with the VM named, a probe script:

- built each scenario's test program in the profile the stage builds in,
  defined on cargo's command line:

  ```sh
  cargo test --locked --profile counted \
    --config 'profile.counted.inherits="release"' --config 'profile.counted.lto=false' \
    --config 'profile.counted.codegen-units=16' --config 'profile.counted.strip="none"' \
    --config 'profile.counted.panic="unwind"' --config 'profile.counted.incremental=false' \
    -p <crate> <target> --no-run --message-format=json
  ```

  (the stage writes `profile.counted.debug=false` besides, the release
  profile's own value, so the programs are the same);

- ran each scenario three times, in its crate's directory, as the stage
  runs it:

  ```sh
  ATOMOS_BUDGET_RUN=1 taskset --cpu-list 7 valgrind --tool=callgrind --trace-children=yes \
    --callgrind-out-file=<dir>/cg.%p --log-file=<dir>/vg.%p <program> --exact <test> --test-threads=1
  ```

  and summed the `totals:` line of every process's file. Round 2 ran the
  same under `setarch --addr-no-randomize`, and the template engine and
  `validate` once more with `GLIBC_TUNABLES=glibc.malloc.arena_max=1`.
- compared two runs of one scenario function by function with
  `callgrind_annotate --auto=no --threshold=100` of each.

## Results

Instructions (Ir), each run; three runs a VM.

| Scenario | build10 | build12 | build20 | Spread |
| --- | --- | --- | --- | --- |
| `validate --plan` of the ci runner (round 3) | 1,425,891,010 · 1,425,582,758 · 1,425,575,129 | 1,425,573,840 · 1,425,553,758 · 1,425,561,429 | 1,425,611,061 · 1,425,612,079 · 1,425,590,884 | 0.024 % |
| JPEG scales (round 2) | 3,067,922 · 3,067,884 · 3,067,922 | 3,067,884 · 3,067,884 · 3,067,884 | 3,067,910 · 3,067,872 · 3,067,872 | 0.0016 % |
| tar formats (round 2) | 4,185,948 · 4,185,986 · 4,186,975 | 4,185,986 · 4,185,960 · 4,185,960 | 4,185,940 · 4,187,023 · 4,185,908 | 0.027 % |
| template engine's matrix (round 1) | 119,053,204 · 119,638,213 · 119,148,991 | 119,464,413 · 119,053,223 · 119,191,058 | 119,141,038 · 119,637,721 · 119,446,255 | 0.49 % |
| the same, round 2 (address space alike) | 119,438,781 · 119,098,071 · 119,578,776 | 119,056,307 · 119,038,629 · 119,186,969 | 119,060,881 · 119,614,730 · 119,187,258 | 0.48 % |
| the same, one arena | 117,677,286 · 117,935,053 · 117,777,861 | 118,083,867 · 118,083,928 · 118,084,025 | 117,726,779 · 118,083,891 · 118,083,995 | 0.35 % |
| camera's conversion, 1080p (round 1) | 6,460,076,394 · 4,380,494,077 · 4,380,484,725 | 6,460,063,144 · 4,380,526,101 · 4,380,527,105 | 4,374,985,313 · 4,374,983,978 · 4,380,576,283 | a frame's steps, and the first run's plugin scan |
| `validate` of every example (round 1) | 7,007,456,964 · 7,007,085,522 · 7,006,507,060 | 7,008,723,454 · 7,010,033,404 · 7,008,235,176 | 7,010,899,500 · 7,008,673,708 · 7,009,276,699 | 0.06 % |
| the same, round 2 | 7,006,707,710 · 7,005,597,032 · 7,018,509,082 | failed · 7,006,385,577 · 7,005,618,975 | 7,010,680,614 · 7,008,876,953 · 7,007,185,542 | 0.18 %, one failed |

The template engine's runs 1 and 2 on build10 differ by 585,009
instructions: 402,812 in `_int_malloc`, 105,208 in `unlink_chunk`,
23,073 in `_int_free_chunk`, 16,692 in `malloc_consolidate` and the rest
in `realloc` and `free`; five in hashbrown's `reserve_rehash`. The
camera's runs 1 and 3 on build20 differ by 4,147,200 instructions in an
ORC-generated function -- 1920 × 1080 × 2, one frame -- and 1,425,600 in
another, a frame's other plane.

What failed, and why, by each run's own output:

- the archive reader's first entry (exit 101, all nine runs): "the
  archive reader could not be waited for or ended: the helper could not
  be ended: Function not implemented (os error 38)";
- the confinement's start (exit 101, all nine): "the budget's probe said
  None";
- the picture loader's first frame (exit 101, all nine): "the limit of
  RLIMIT_NOFILE could not be set: Operation not permitted (os error 1)",
  the helper ended with exit 71;
- the synthetic project's plan (exit 101, all nine): `atomos validate
  ... --plan` ran past `Timeout::Start`'s minute;
- `validate` of every example, once in twenty-four: past its minute,
  after 133 s.

The stage on the tree (atomos-build21, 2026-12-28, `cargo xtask ci
--tier release counts`, develop 0e1ce673f80 the base), each row's two
runs, cold then warm:

| Row | Base | Candidate | Shift |
| --- | --- | --- | --- |
| `counted-plan-runner` | 1,426,499,024 · 1,425,655,556 | 1,426,457,933 · 1,425,619,430 | -0.003 % · -0.003 % |
| `counted-template-matrix` | 119,161,337 · 119,157,006 | 119,451,858 · 119,644,161 | +0.244 % · +0.409 % |
| `counted-jpeg-scales` | 3,068,679 · 3,068,679 | 3,073,366 · 3,073,366 | +0.153 % · +0.153 % |
| `counted-tar-formats` | 4,191,201 · 4,191,129 | 4,191,465 · 4,191,427 | +0.006 % · +0.007 % |

R61-8's kind replayed: on the build VM's copy of the same tree, a loop
of seven million rounds planted at the start of `atomos validate`
(`atomos_cli::validate::planted_slowdown`, about 2 % of the plan
scenario's instructions), `cargo xtask ci --tier feature counts` against
develop failed in 268 s, its builds cold:

```
FAIL  ci/budgets.tsv:109: counted-plan-runner: atomos-cli test/validate
      the_plan_shows_the_beginning_of_each_key, instructions: 1426548146 on
      the base, 1454504705 on the candidate, +1.960 %, above its +1 %
      the functions whose instructions changed most ...:
      +28000005 ???:atomos_cli::validate::planted_slowdown
      -48078 ???:0x00000000003a0c40
      ...
```

the other three rows within their shifts, and the planted function first
by a factor of five hundred over the next.

The live run also showed that `callgrind_annotate` names each function
with its object's path, `[<the tree's target>/...]`, which differs
between the two trees: a difference by those names lists every function
twice, once grown and once gone. The stage names a function by its file
and name alone.

## Conclusions

- A count is a gate where its spread is far below its bound: the first
  rows of `ci/budgets.tsv` are `counted-jpeg-scales` and
  `counted-tar-formats` at `+1 %` (forty times their spread and more) and
  `counted-template-matrix` at `+2 %` (four times its spread). The plan's
  scenario, counted above and in the replay, is no row: `atomos
  validate`'s gathering and deriving is counted once, by
  `validate-instructions-reference` over the whole reference project in
  the build a release ships (measurement 0492), an absolute bound the
  release tier's bench stage holds and, until 1.0, counted by hand before
  every landing by the same command; a second count of the same work over
  a smaller project is not kept.
- A scenario counted is a test that runs its work in-process, on the
  thread that asks for it, within a bound callgrind's slowdown of 25 to
  50 times leaves: the camera's live pipeline, the confined helpers and
  the tests run against a minute's bound of a program's run are not.
- What would make the template engine exact is a hash seed fixed for the
  run, which std does not offer; it is named in its row.
- The study's further first scenarios come as their rows, and this
  record's method holds for them: one pass over each fuzz corpus (16,190
  inputs of 519 targets, a process each) waits for no block and is
  roadmap M0.587, which needs a scope kind of its own and measures its
  cost; the picture and PDF labs' decodes wait for their labs
  (01-picturebench, 04-pdfperformance).
