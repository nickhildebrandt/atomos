# 0249 -- The one fixed stack every fuzz target's input runs on

**Date:** 2026-12-24
**Question:** On how small a stack can every fuzz target run its input, so
that a recursion a reader does not count is a crash the fuzzer finds
(CONTRIBUTING.md §7, C-FUZZ-1 and C-DEPTH-1), while every committed input
and every reader's input at its depth bound still passes -- in both builds
the targets run in: the instrumented one AFL runs, and the one the `replay`
stage runs? Where should the stack be set, and what does it cost AFL?
**Answer:** **512 KiB (`atomos_fuzz::STACK_BYTES`), the process's own
`RLIMIT_STACK`, which the harness lowers before the input runs on the main
thread, with the replay's build optimised at level 1
(`fuzz/Cargo.toml`).** Unoptimised, the replay's frames are about four times
the instrumented build's, and the template engine at its bound needs 1,156
KiB; at level 1 it needs 336 KiB, the instrumented build 292 KiB, so one
size holds both with half again to spare. Reader by reader, AFL's build
needs from a third less stack than the replay's to a quarter more (section
2), so a crash AFL saves at the margin may pass the replay and is
reproduced with AFL's own build. A cold build of the replay's targets takes 15 s more
(24.7 to 39.8 s). On the main thread the harness costs AFL nothing
measurable; on a thread of its own it cost a reader that allocates much a
quarter to a half of AFL's executions, the C library's heap arena of a
second thread (section 4). AFL saves a recursion past the limit as a crash,
`SIGSEGV`. Three readers recursed without a bound and are bounded in
the same block; a fourth, the template engine's chains, is its owner's
(section 3). The calculator's readers need more than any small stack at
their bounds by design and run on the stack its program declares
(section 2).

## 1. How it was measured

- **Machine:** atomos-build2, Standard_D64ads_v7, AMD EPYC 9V45, 64 vCPU,
  Debian 13, other lanes' work beside (load 40 to 105). Rust 1.100.1,
  cargo-afl 0.18.2 with AFL++ 4.40c.
- **Tree:** refs/qa/final-wip-17becce47 (17becce470) with this block's
  harness, every target moved onto it.
- **When:** 2026-12-24, 01:10 to 03:40.
- **The size of the stack** was read from an environment variable by a
  patch made on the build machine only, so that one build measures every
  size: sections 2 and 3 ran on the harness's first form, each input on a
  thread of that size (`.stack_size(bytes)` read from `FUZZSTACK`). A
  thread's stack holds what the main thread's holds less the program's
  arguments and environment, a few KiB, against the half and more the
  limit leaves to spare.
- **For each input, the smallest stack it passes on:** a bisection between
  4 KiB and 16 MiB in steps of 4 KiB, each run the target's program with
  the input on standard input, `timeout 120`; "passes" is an exit with
  status 0. 16 MiB was enough for every input measured.
- **Builds:** the replay's, `cargo build --locked --manifest-path
  fuzz/Cargo.toml --bins` with `CARGO_PROFILE_DEV_OPT_LEVEL` 0, 1, 2 and 3,
  each cold into a target directory of its own and timed; and AFL's,
  `cargo afl build --locked` (level 3, as `cargo afl` sets it).
- **Inputs:** every file of every committed corpus (16,252, 310 targets);
  105 inputs at the depth bounds a survey of the readers found, one below
  each, at it and one past it (the input at the bound of each is now
  committed, `at-the-depth-bound-*` in its target's corpus); and a sweep of nestings for every target -- eleven
  shapes (`[`, `(`, `{`, `<a>`, `- `, `{"a":`, `sin(`, `-`, `0 if 0 else`,
  `{% if a %}x{% elif b %}`, D-Bus's `a`), 32, 128, 512 and 2,048 deep,
  behind no byte, a 0 and a 1 for the targets a first byte selects in
  (40,920 inputs).

## 2. The stack each build needs

At the readers' depth bounds, the most each target needed, in KiB:

| Target | Bound | Level 0 | Level 1 | Level 2 | Level 3 | AFL's |
| --- | --- | --- | --- | --- | --- | --- |
| `render_template` | atomos-jinja's 1,000 links of an expression | 1,152 | 336 | 288 | 288 | 292 |
| `render_operator_template` | the same | 1,156 | 336 | 292 | 292 | 292 |
| `read_jsonpath` | atomos-jsonpath's `MOST_DEPTH`, 64 | 792 | 204 | 208 | 208 | 188 |
| `read_yaml` | atomos-yaml's `MOST_DEPTH`, 64 (flow tables) | 588 | 132 | 124 | 124 | 88 |
| `read_json_schema` | CycloneDX's chain of 32, JSON's 128 | 496 | 48 | 32 | 36 | 60 |
| `read_dbus_values` | atomos-dbus's 64 containers | 492 | 76 | 68 | 68 | 60 |
| `edit` | atomos-yaml's 64 | 396 | 76 | 64 | 64 | 80 |
| `read_iregexp` | atomos-jsonpath's 64 groups | 308 | 76 | 64 | 68 | 68 |
| `read_portal_input` | GVariant's 128 | 280 | 52 | 56 | 60 | 52 |
| `read_editorconfig`, `read_escl_capabilities`, `read_threat_collection`, `read_xml` | 32, 32, 8, 16 | at most 88 | 8 | 8 | 8 | at most 32 |
| `evaluate_expression` | the calculator's `depth`, 1,000 | 6,288 | 988 | 972 | 972 | 1,096 |
| `read_giac_answer` | the Giac reader's `DEEPEST`, 2,048 | 5,600 | 1,228 | 1,228 | 1,244 | 1,308 |

Over every committed input, the calculator's two targets aside: at level 0,
7 inputs need more than 512 KiB (the template engine's, up to 736 KiB) and
16 more than 128 KiB; at levels 1 to 3 and in AFL's build none needs more
than 216 KiB (`render_template`, 2026-12-22-2143). The calculator's
committed inputs need up to 2,448 KiB unoptimised and 500 KiB in AFL's
build.

So the replay's build, unoptimised, sets the size: four times the stack of
AFL's at the same depth. At level 1 the two builds are near each other --
AFL's needs from a third less (`read_yaml`, 88 against 132 KiB) to a
quarter more (`read_json_schema`, 60 against 48 KiB; `evaluate_expression`
1,096 against 988) -- so an input at the margin may cross the limit in one
build and not in the other, and a crash AFL saves that the replay passes is
reproduced with AFL's own build; and the smallest of the usual sizes that holds every input at
its bound in both is 512 KiB: 256 KiB does not hold the template engine's
chain (292 and 336 KiB). The calculator's bounds -- a chain of a thousand
operators, 2,048 levels of Giac's answers -- need about 1.0 to 1.3 MiB
optimised and 6.3 MiB unoptimised; its program evaluates on a thread of 16
MiB (`budget::STACK_BYTES`, measured 2026-12-18), and its two targets run on
that stack, through the harness's `run_on`, a grant of the owner table.
Fitting it into the fixed stack would take an evaluator that does not
recurse per operator, or a lower bound -- the owner's to weigh.

| Build of the replay's targets | Cold | After the harness changed | Target directory |
| --- | --- | --- | --- |
| level 0 | 24.7 s | 5.4 s | 19 GiB |
| level 1 | 39.8 s | 5.8 s | 23 GiB |
| level 2 | 54.0 s | 5.4 s | 24 GiB |
| level 3 | 85.5 s | 6.5 s | 25 GiB |

(48 jobs; one run each.) Level 1 is chosen: it costs a cold build 15 s and
a rebuild nothing measurable, and levels 2 and 3 bring the frames no closer
to AFL's.

## 3. What the sweep found

At level 0 the sweep found one reader whose need grows with the input's
depth past any bound: atomos-ci's SPDX licence expressions, through
`read_deps_inputs`, 1,100 KiB at 512 parentheses and 4,364 KiB at 2,048.
Every other shape's need stops growing at its reader's bound; the most of
them, unoptimised, were the template engine's `{% if %}` blocks opened in
`elif` (1,004 KiB, `render_template`; refused at the block bound) and a
JSON object 128 deep (588 to 680 KiB, `check_machine`, `read_project`,
`read_settings`, `read_yaml`, `render_config`). The 34 targets whose sweep
needed the most were swept again at levels 1 and 3, the licence reader
bounded by then: no input of it needs more than 284 KiB
(`render_config`'s `elif` blocks), so every one passes on 512 KiB.

The readers that recurse without a bound: the licence reader, which the
sweep found, and three no shape of it reached, which reading found (the
survey of the readers):

| Reader | Recursion | Need, level 0 | In this block |
| --- | --- | --- | --- |
| atomos-ci's SPDX licence expressions (`deps::licences`), through `read_deps_inputs` | three frames a parenthesis | 4,364 KiB at 2,048 | bounded: `DEEPEST`, 32 parentheses, refused past it; 8 KiB at 2,048 |
| atomos-jinja, a chain of `elif` and the chained `a if b else ...` | a frame a link, outside the parser's guard | not swept (the sweep's `elif` opened blocks; found by reading) | jinjasound's (archreview-r30 R30-6, running) |
| atomos-pgwire's classifier, `PREPARE ... AS` and `EXPLAIN` (`lex_sql`, `drive_pooler_engine`, the pooler's client SQL) | a frame a statement | not swept (found by reading) | bounded: `DEEPEST`, one statement held in another, as PostgreSQL's grammar has it; `EXPLAIN` taken off in a loop |
| atomos-kernel-modules' walk of soft dependencies (`read_module_tree`) | two frames a module of a chain | not swept (found by reading) | walked from a stack of its own |

The calculator's sweep (`-` and `sin(` 512 deep: 2,052 KiB unoptimised) is
within its bounds and its program's stack.

## 4. AFL over the harness

The brief named two places for the stack: (a) the runner sets
`RLIMIT_STACK` before it starts a target, or (b) a function of the
harness's. (a) was not measured: what it costs AFL is the same limit
lowered by another process, and the chosen form lowers that very limit,
so the figures below hold for it too. The form was taken all the same for
where the limit is set, not for its cost: under (a) every runner sets it
-- the fuzz stage, the replay, AFL's minimisation -- and a crash a person
reproduces by hand, `cargo run ... < crash`, runs on whatever stack the
shell gives, 8 MiB, where the crash passes; in the harness, every run of
every target is on the one stack, and the owner table can refuse every
other way in. The two forms of (b) were measured:

Each of `read_tar` and `read_yaml` was fuzzed 60 s from its committed
corpus through the harness and through a copy with the former `main`, AFL's
loop on the process's main thread with no limit lowered, the two at once,
each on a core of its own (AFL's binding), the order swapped from round to
round, on a machine other lanes loaded. Executions a second (`execs_per_sec`
of `fuzzer_stats`):

| Harness | Target | Through the harness | Former `main` |
| --- | --- | --- | --- |
| first form: the input on a thread of 512 KiB | `read_tar` | 19,904; 19,726; 19,673 | 19,990; 19,691; 20,078 |
| | `read_yaml` | 6,589; 7,101; 5,238 | 9,298; 8,009; 8,393 |
| | `read_yaml`, again | 6,795; 3,802 | 7,156; 7,801 |
| | `read_yaml`, the C library's arenas held to one (`GLIBC_TUNABLES=glibc.malloc.arena_max=1`) | 8,492; 10,557 | (the row above) |
| chosen: `RLIMIT_STACK` lowered, the main thread | `read_tar` | 18,214; 18,442 | 18,271; 18,860 |
| | `read_yaml` | 7,618; 4,649 | 5,844; 6,425 |

On a thread of its own, `read_yaml` -- a reader that allocates a tree an
input -- ran at three quarters of the former speed and, once, at half;
`read_tar` lost nothing. With the C library's arenas held to one, the
thread's own speed came back: a second thread allocates from a heap arena
of its own, which glibc grows and shrinks around executions, where the main
thread's arena keeps its memory. On the main thread, with the limit, the
two are within the machine's spread of each other. AFL found the binary
persistent and its fork server deferred in every run.

**Detection:** a target that recurses a kibibyte a level, one level an
input byte, seeded with 4,096 bytes -- which the default limit of 8 MiB
holds -- and run as the fuzz stage runs AFL (`AFL_NO_STARTUP_CALIBRATION`):
through the harness on a thread of its own, AFL saved 2 crashes in 20 s,
signal 6, "thread 'fuzz-input' has overflowed its stack"; through the
chosen harness, 2 crashes, signal 11, and the instrumented program run with
one on standard input ended by `SIGSEGV` (status 139), with the one-byte
seed 0. Rust's handler names an overflow only at the guard page it placed
for the limit the program started under, so the lowered limit is a plain
`SIGSEGV`.

## 5. Reproducing it

The scripts were scratch files run on a build machine from a checkout of
the tree; their steps are section 1's. The figures are read from the
programs' exits alone, so any build of the targets at this tree reproduces
them with the harness's size made a variable, as above.
