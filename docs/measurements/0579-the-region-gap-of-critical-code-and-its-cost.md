# 0579 -- The region gap of critical code, measured on develop, and its cost

**Date:** 2026-12-31 (block regiongap; roadmap M0.132; decision 0259 §6;
the coordinator's ruling region-1 of norms-r15)
**Question:** CONTRIBUTING §7a rule 11 holds critical code to every
region -- every operand, every arm, every `?`'s error -- and rule 12
sets region coverage beside the MC/DC tables as a proxy. Nothing measures
regions yet: the coverage judge reads lcov's line records alone
(`crates/atomos-ci/src/coverage/lcov.rs`). M0.132 asks the region gap
measured first and its cost put to the owner. Measurement 0182 found 16
regions not run in three crates, 7 of them in files whose every line is
covered; measurement 0223 counted regions by level on 2026-12-23 and
assumed a rate for closing them. On `develop` as it stands, how many
regions of each critical file are not run, how many of those lie on
lines that run -- where line coverage cannot see them -- what are they,
what would closing them cost, estimated from a sample of them read one
by one rather than from an assumed rate, and what does a region-judged
coverage stage cost against today's line-judged one?
**Answer:** **Of the 446,205 regions of critical code (1,979 files, test
code left out), 17,361 are not run (96.11 % run); 10,300 of them lie on
lines that run, in 1,137 files -- the gap line coverage cannot see.**
9,591 of the 10,300 (93.1 %) are a `?` whose error no test takes, 524 the
body of a closure (405 of them an error's: `map_err`, `unwrap_or_else`,
`with_context`, `ok_or_else`), 123 a short-circuit operand never
evaluated; 19 are match arms, 19 `if` branches and 10 `else` arms on a
line that runs, 14 other. 1,787 critical files have every line run; 981
of them still hold a region not run, 8,194 in all. Of 20 of the 10,300
drawn by seed and read one by one, 16 are run by a test written as their
requirement says and **4 can be reached by no input at all**: the code
around them makes their error impossible, and a change of the code that
takes the `?` away, not a test, closes them. On the reader's estimate the
20 take **31 minutes each on the mean** (95 % interval 23 to 39); with the
regions of one function sharing a test or a change, **the 10,300 cost
about 357 work-days** (285 to 429), each alone 671. A region-judged stage
needs the JSON export, which took **244 s against the lcov's 261 s** (the
means of two rounds each, on a shared host) on a run whose measurement
took 2,451 s: about 8 % more where both exports are made. Three critical
crates measured alone give the same regions, span for span, as the
workspace's export.

---

## Input

- The tree: `develop` at `d2e9486d5de` (2026-12-30 21:54), in the block's
  worktree `atomos-regiongap`, no file changed (`git status` empty in the
  run that measured).
- The levels: `docs/specification/README.md`'s table of levels at that
  commit, 3,058 rows; each file at the level of the longest path that
  holds it (§7a rule 10).
- The measurement: the coverage stage named alone, `cargo --locked xtask
  ci coverage` (`ci/legacy.sh`'s `stage_coverage`): the breaker, every
  test but the 2,408 property tests (as the stage skips them), the oracle
  groups `COVERAGE_ORACLES` names, continuous counters (decision 0139),
  the build directory `target/llvm-cov-continuous/deeper-than-...`.
- What the export reads: llvm-cov's code regions (kind 0) of
  `data[0].functions[].regions`, each **counted once by its file and
  span** -- `(file, line, column, end line, end column)` -- across every
  function record that holds it (a generic function's instances, the same
  function in several test programs), and **run where any record ran it**
  (the reason `lcov.rs` gives for reading lcov holds for regions too).
  Test code is left out as the coverage judge leaves it out: the files
  `atomos_ci::coverage::is_measured` accepts, and in them the lines
  `atomos_conformance::coverage::Marking::test_lines` marks -- a region
  whose first line is test code is not counted. A region **lies on lines
  that run** where every line of its span that the lcov export of the
  same run measures has a count above nought, and at least one does; 65
  critical regions not run have no measured line in their span and are
  counted apart.
- The kinds: read from the source at the region's span and what precedes
  it -- `?` alone; an operand after `&&` or `||`; after `else`; after
  `=>`; a block after `if`/`while` or `for`; on a line that opens a
  closure in a call's arguments; a function body.
- A function is a function record's name, demangled by binutils'
  `c++filt` with the crate's hash left out, a closure counted with the
  function that holds it.
- The scripts ran under Python 3.13.5; each is given whole in
  [`method.md`](0579-the-region-gap-of-critical-code-and-its-cost/method.md).

## Hardware

`atomos-build5` (picked by `vm-run.sh`, `VM_HOST=auto`): 64 vCPU, AMD EPYC
9V45, 251 GiB, Debian 13, Linux 6.12.122; the work directory on a RAID
of the VM's local NVMe disks (`/dev/md127`, 3.5 TB); shared with other
lanes' work (a one-minute load of 74 and of 190, read over ssh at two
moments of the run). Rust 1.101.0, cargo 1.101.0,
cargo-llvm-cov 0.9.1 (`ci/tools.tsv`). Run 2 of the same script, on
`atomos-build8` (the same size), gave the stage's measurement 2,608 s and
the same three failed tests.

## Command lines

The script, through `vm-run.sh <worktree> -- bash -c "$script"`
(`VM_RUN_TIMEOUT=21000`); its text, given whole in
[`method.md`](0579-the-region-gap-of-critical-code-and-its-cost/method.md)
with the scripts that read its export, is the verbatim record of every
command, each under `nice -n 19` and most under `timeout`; the outline
below names its steps. It ran twice on the same block: the first time
(06:15 to 07:13 UTC) to the settling, where its first reading of the
build IDs went wrong and the run was stopped before any profile was
moved; the second time (07:15 to 07:42) it found the measurement standing
and went on from the settling. Its steps:

```sh
cargo --locked xtask sysroot lay        # where the block had none
cargo --locked xtask ci coverage        # the stage named alone
# The stage stops after its measurement where a test fails (below), so
# the steps it leaves are run as ci/legacy.sh runs them:
cargo xtask suites feature-gated        # 26 units, each:
cargo test -p <crate> --features <f> <targets> --no-run --message-format=json-render-diagnostics
cargo test -p <crate> --features <f> <targets> -- --skip <each property test>
#   (in `cargo llvm-cov show-env --export-prefix`'s environment, with
#    -C llvm-args=-runtime-counter-relocation and
#    LLVM_PROFILE_FILE=<run>/atomos-%p-%m%c.profraw, programs hard-linked
#    into <run>/debug/<n>/ as coverage_linked does)
cargo xtask conservation <run>          # the settling
CARGO_LLVM_COV_TARGET_DIR=<run> CARGO_LLVM_COV_BUILD_DIR=<run> \
  cargo llvm-cov report --lcov --ignore-filename-regex '^<build>/' --output-path lcov.info
CARGO_LLVM_COV_TARGET_DIR=<run> CARGO_LLVM_COV_BUILD_DIR=<run> \
  cargo llvm-cov report --json --ignore-filename-regex '^<build>/' --output-path export.json
```

Each report was made twice, for its time. The export was reduced on the
VM by `reduce.py` (regions by span) and the test lines read by a scratch
example of `atomos-ci` written there after the stage and removed
(`regiongap_marking.rs`: `repository::working`, `Marking::of`,
`test_lines` over every file `is_measured` accepts); the levels and kinds
by `analyse.py` and `levels.py`. The sample: `atomos-append`,
`atomos-cbor` and `atomos-revocation` measured alone in the same build
directory and mode (`cargo test --locked -p <crate> ... --tests`), settled and
exported the same way.

**What the run met on `develop`.** The stage failed its measurement on
three tests, each a red of `develop` in the coordinator's register of
open reds: atomos-cli `documented::every_transcript_the_documentation_shows_is_run_or_named`
and `manual::every_block_the_manual_shows_is_run_or_read` (a count the
pages show that cut 3 moved) and atomos-config `--test expectations
system::every_image_asks_its_openssl_what_a_program_that_says_nothing_offers`
(the stand-in `openssl s_server` does not start). Their lines are counted
as far as they ran. The settling then refused the run: **10 of 8,041
profiles name no program of the run by their binary IDs** -- two
programs, build IDs `e7907fecc2ad00449c856e95bde3de8f220b36cc` (9
processes, 504 bytes each) and `7cf8f65fe6a1a63f49540a3718a221b04dfd4e9d`
(1, 320 bytes), written within 2 s during the stage's own tests. Neither
ID is that of any of 2,522 executable files of 4 KiB or more under the
block's `target/` after the run (the sysroot and the run directory left
out of the search). The same script on `atomos-build8` met 10 such
profiles too, one of the two module signatures the same. They were moved
out of the run directory by their exact names; the settling then passed
(8,031 profiles, 2,027 programs, 480 function counts set aside in 474
processes). What wrote them is not identified, and no run that passed
every test was made, so whether a green run writes them too is not
known.

## Results

### The gap by level

| Level | Files | Lines | Lines not run | Regions | Not run | Run | Not run on lines that run | Files with every line run | of them with a region not run | Regions not run there |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| critical | 1,979 | 402,454 | 5,392 | 446,205 | 17,361 | 96.11 % | 10,300 | 1,787 | 981 | 8,194 |
| major | 2,547 | 348,108 | 3,682 | 390,310 | 11,682 | 97.01 % | 6,824 | 2,417 | 990 | 6,174 |
| minor | 161 | 24,227 | 1,275 | 27,043 | 1,891 | 93.01 % | 553 | 146 | 70 | 386 |

Lines are the lcov export's, test code left out; regions as the input
says. The 7,061 critical regions not run that do not lie on lines that
run (65 of them on no measured line) are on lines §7 already owes, as the
coverage gaps' list does; the cost below counts only the 10,300 that line
coverage cannot see, of the 17,361 rule 11 asks. 33 critical files hold
no region: they only declare (modules, a trait, foreign functions in
`atomos-pam`'s and `atomos-zfs`'s `src/raw/ffi.rs`) or hold constant
tables (six `cases.rs` of `atomos-conformance`, `atomos-syscall`'s
`src/seccomp/table.rs`); the list is kept with the data.
llvm-cov's own file summaries, which count test code too, give 811,728
critical regions against 812,867 spans with test code: a generic
function's instances do not swell the summary here, and test code is 45 %
of the regions of critical files.

Measurement 0223 (`0442d3ba5`, 2026-12-23, levels as amended 2026-12-25)
counted otherwise: regions from llvm-cov's file summaries, test code in,
and a region not run on a line that runs as one whose first line runs.
On its counting the critical regions are 811,728 now against its
314,636, and those not run on a line that runs 10,301 (the first line
alone; this record's rule gives 10,300) against its 5,135. The levels
have since named 1,979 measured files critical where 810 were.

### What the 10,300 are

| Kind | Regions | In files with every line run |
| --- | --- | --- |
| `?`'s error arm | 9,591 | 7,729 |
| a closure's body: 405 an error's (`map_err` 333, `unwrap_or_else` 28, `with_context` 25, `ok_or_else` 19), 119 of other adaptors or not placed | 524 | 331 |
| a short-circuit operand | 123 | 84 |
| a match arm | 19 | 15 |
| an `if` branch | 19 | 17 |
| an `else` arm | 10 | 9 |
| other (a macro's argument, a constant or an empty block in a branch the reading did not name) | 14 | 9 |
| **all** | **10,300** | **8,194** |

They lie in 4,185 functions, a closure counted with the function that
holds it: 2,105 hold one, 891 two, 437 three; the most, 31 each,
`atomos-cli`'s `admin::recovery::rotated_with`, `atomos-cryptography`'s
`certificate::issue` and `atomos-manual-build`'s `site::written`, then 30
in `atomos-quic`'s frame reader (`Iter::try_next`).

### The gap by crate

Each crate's critical files, below; every critical file, 1,979 rows, in
[`per-file.tsv`](0579-the-region-gap-of-critical-code-and-its-cost/per-file.tsv)
beside this record. Each region not run in a critical file whose every
line runs -- its file, line and column, end, kind and text, 8,194 rows --
is kept with the data (`critical-all-lines-unrun.tsv`; "The data").

| Crate | Critical files | of them every line run | Regions | Not run | Not run on lines that run | Lines not run |
| --- | --- | --- | --- | --- | --- | --- |
| `atomos-cli` | 74 | 53 | 25,468 | 2,595 | 1,117 | 986 |
| `atomos-ci` | 143 | 136 | 43,218 | 1,010 | 982 | 19 |
| `atomos-cryptography` | 55 | 46 | 8,767 | 870 | 749 | 64 |
| `atomos-engine` | 80 | 66 | 21,113 | 968 | 715 | 209 |
| `atomos-modules` | 71 | 51 | 20,906 | 516 | 430 | 54 |
| `atomos-openssl` | 49 | 45 | 6,300 | 348 | 326 | 18 |
| `atomos-ruleset` | 7 | 3 | 4,384 | 324 | 282 | 42 |
| `atomos-config` | 177 | 167 | 44,490 | 318 | 236 | 17 |
| `atomos-quic` | 37 | 37 | 7,820 | 206 | 206 | 0 |
| `atomos-conformance` | 162 | 155 | 40,641 | 252 | 205 | 39 |
| `atomos-hardware-harness` | 31 | 30 | 8,998 | 411 | 199 | 169 |
| `atomos-update` | 21 | 19 | 6,025 | 200 | 195 | 9 |
| `atomos-manual-build` | 20 | 18 | 5,432 | 173 | 164 | 9 |
| `atomos-syscall` | 71 | 66 | 7,769 | 273 | 164 | 76 |
| `atomos-vault` | 24 | 22 | 3,619 | 162 | 153 | 5 |
| `atomos-image` | 33 | 30 | 7,320 | 160 | 150 | 13 |
| `atomos-intrusion-rules` | 14 | 14 | 4,609 | 146 | 146 | 0 |
| `atomos-operations` | 11 | 7 | 3,423 | 143 | 134 | 5 |
| `atomos-archive-manager-model` | 9 | 9 | 2,964 | 133 | 133 | 0 |
| `atomos-network-manager` | 29 | 25 | 7,288 | 146 | 130 | 12 |
| `atomos-init` | 23 | 19 | 4,840 | 1,524 | 111 | 1,225 |
| `atomos-archive-read` | 9 | 9 | 1,788 | 110 | 110 | 0 |
| `atomos-pooler` | 8 | 8 | 2,274 | 107 | 107 | 0 |
| `atomos-keyring` | 17 | 10 | 3,023 | 329 | 101 | 171 |
| `atomos-yaml-edit` | 9 | 9 | 3,316 | 99 | 99 | 0 |
| `atomos-bluetooth` | 4 | 4 | 1,913 | 95 | 95 | 0 |
| `atomos-files-model` | 5 | 5 | 2,482 | 95 | 95 | 0 |
| `atomos-dbus` | 8 | 6 | 2,870 | 100 | 93 | 3 |
| `atomos-elf` | 9 | 9 | 1,809 | 93 | 93 | 0 |
| `atomos-compositor` | 20 | 19 | 5,294 | 86 | 81 | 7 |
| `atomos-installer` | 14 | 8 | 2,881 | 213 | 80 | 101 |
| `atomos-secret-service` | 6 | 6 | 2,178 | 79 | 79 | 0 |
| `atomos-settingsd` | 5 | 5 | 1,496 | 77 | 77 | 0 |
| `atomos-graphics` | 5 | 4 | 1,863 | 225 | 72 | 164 |
| `atomos-bus` | 17 | 17 | 3,789 | 67 | 67 | 0 |
| `atomos-tpm` | 11 | 8 | 1,345 | 81 | 65 | 16 |
| `atomos-pools-model` | 15 | 13 | 2,649 | 97 | 64 | 32 |
| `atomos-openraster` | 6 | 6 | 1,755 | 63 | 63 | 0 |
| `atomos-pgwire` | 6 | 6 | 1,695 | 63 | 63 | 0 |
| `atomos-ledger` | 10 | 10 | 1,704 | 61 | 61 | 0 |
| `atomos-pdf-syntax` | 10 | 10 | 2,395 | 60 | 60 | 0 |
| `atomos-fat` | 6 | 4 | 2,006 | 59 | 57 | 2 |
| `atomos-testd` | 11 | 6 | 2,632 | 136 | 57 | 69 |
| `atomos-node` | 14 | 14 | 2,524 | 54 | 54 | 0 |
| `atomos-attestation` | 5 | 4 | 798 | 56 | 53 | 1 |
| `atomos-hotplug` | 6 | 6 | 1,132 | 53 | 53 | 0 |
| `atomos-pipewire` | 8 | 8 | 2,240 | 53 | 53 | 0 |
| `atomos-time` | 14 | 13 | 3,471 | 54 | 53 | 1 |
| `atomos-syscall-process` | 15 | 15 | 1,251 | 51 | 51 | 0 |
| `atomos-feeds` | 18 | 18 | 3,288 | 50 | 50 | 0 |
| `atomos-hardware` | 5 | 5 | 1,326 | 50 | 50 | 0 |
| `atomos-trusted-list` | 4 | 2 | 1,298 | 52 | 50 | 2 |
| `atomos-zfs-model` | 11 | 11 | 1,376 | 47 | 47 | 0 |
| `atomos-acme` | 7 | 7 | 1,398 | 46 | 46 | 0 |
| `atomos-oci` | 10 | 9 | 2,753 | 43 | 41 | 2 |
| `atomos-authority-model` | 5 | 5 | 885 | 36 | 36 | 0 |
| `atomos-confinement` | 5 | 5 | 1,004 | 34 | 34 | 0 |
| `atomos-s3` | 12 | 12 | 1,155 | 33 | 33 | 0 |
| `atomos-bus-policy` | 4 | 4 | 1,112 | 27 | 27 | 0 |
| `atomos-ntp` | 18 | 18 | 2,523 | 27 | 27 | 0 |
| `atomos-revocation` | 5 | 5 | 563 | 27 | 27 | 0 |
| `atomos-intrusion-detection` | 14 | 12 | 2,184 | 38 | 26 | 12 |
| `atomos-portal` | 5 | 4 | 626 | 31 | 26 | 5 |
| `atomos-signer` | 4 | 4 | 354 | 25 | 25 | 0 |
| `atomos-printd` | 3 | 3 | 1,608 | 24 | 24 | 0 |
| `atomos-project-ledger` | 4 | 2 | 759 | 32 | 24 | 11 |
| `atomos-cyclonedx` | 4 | 4 | 1,823 | 22 | 22 | 0 |
| `atomos-qemu` | 3 | 3 | 702 | 21 | 21 | 0 |
| `atomos-ingress` | 7 | 6 | 1,653 | 342 | 20 | 248 |
| `atomos-recipe-runner` | 3 | 3 | 624 | 20 | 20 | 0 |
| `atomos-register` | 7 | 7 | 1,651 | 20 | 20 | 0 |
| `atomos-console-host` | 2 | 2 | 136 | 19 | 19 | 0 |
| `atomos-modulekit` | 22 | 21 | 4,050 | 20 | 19 | 1 |
| `atomos-composition` | 8 | 7 | 2,169 | 19 | 18 | 1 |
| `atomos-metadata` | 5 | 5 | 600 | 18 | 18 | 0 |
| `atomos-search-feed` | 2 | 2 | 363 | 18 | 18 | 0 |
| `atomos-http-agent` | 3 | 3 | 940 | 17 | 17 | 0 |
| `atomos-location` | 8 | 7 | 1,187 | 21 | 17 | 2 |
| `atomos-files-thumbnailer` | 2 | 2 | 303 | 15 | 15 | 0 |
| `atomos-document-scanner-model` | 1 | 1 | 273 | 14 | 14 | 0 |
| `atomos-instance-channel` | 4 | 4 | 381 | 13 | 13 | 0 |
| `atomos-peer` | 8 | 8 | 1,073 | 13 | 13 | 0 |
| `atomos-testkit` | 14 | 11 | 2,133 | 53 | 13 | 29 |
| `atomos-device-signer` | 2 | 2 | 262 | 12 | 12 | 0 |
| `atomos-epoch` | 5 | 5 | 1,265 | 12 | 12 | 0 |
| `atomos-https` | 4 | 3 | 566 | 13 | 12 | 1 |
| `atomos-login` | 8 | 7 | 982 | 14 | 12 | 2 |
| `atomos-sound-recorder` | 1 | 1 | 557 | 12 | 12 | 0 |
| `atomos-grafana` | 3 | 3 | 1,064 | 11 | 11 | 0 |
| `atomos-kubernetes` | 7 | 7 | 732 | 11 | 11 | 0 |
| `atomos-migrate` | 9 | 8 | 2,323 | 18 | 11 | 6 |
| `atomos-scand` | 3 | 3 | 894 | 11 | 11 | 0 |
| `atomos-trial-generator` | 1 | 1 | 192 | 11 | 11 | 0 |
| `atomos-db` | 6 | 6 | 738 | 10 | 10 | 0 |
| `atomos-polkit-agent` | 9 | 9 | 1,035 | 10 | 10 | 0 |
| `atomos-test-image` | 3 | 3 | 704 | 10 | 10 | 0 |
| `atomos-archive-decoder` | 5 | 5 | 935 | 9 | 9 | 0 |
| `atomos-cargo-workspace` | 5 | 4 | 1,348 | 10 | 9 | 1 |
| `atomos-instance-listener` | 2 | 2 | 242 | 9 | 9 | 0 |
| `atomos-journal` | 4 | 4 | 1,036 | 9 | 9 | 0 |
| `atomos-picture-loader` | 2 | 2 | 196 | 9 | 9 | 0 |
| `atomos-recovery` | 8 | 8 | 800 | 9 | 9 | 0 |
| `atomos-secret-patterns` | 1 | 1 | 489 | 9 | 9 | 0 |
| `atomos-setup` | 3 | 2 | 569 | 13 | 9 | 6 |
| `atomos-time-record` | 1 | 1 | 297 | 9 | 9 | 0 |
| `atomos-archive-reader` | 2 | 2 | 144 | 8 | 8 | 0 |
| `atomos-cache` | 2 | 2 | 642 | 8 | 8 | 0 |
| `atomos-desktop-entry` | 1 | 1 | 285 | 8 | 8 | 0 |
| `atomos-forecasts` | 2 | 2 | 845 | 8 | 8 | 0 |
| `atomos-graph` | 2 | 2 | 366 | 8 | 8 | 0 |
| `atomos-kms` | 3 | 3 | 280 | 8 | 8 | 0 |
| `atomos-packet` | 9 | 9 | 708 | 8 | 8 | 0 |
| `atomos-picture` | 2 | 2 | 545 | 8 | 8 | 0 |
| `atomos-tui` | 1 | 0 | 191 | 55 | 8 | 29 |
| `atomos-brake` | 9 | 9 | 1,447 | 7 | 7 | 0 |
| `atomos-ipp` | 1 | 1 | 201 | 7 | 7 | 0 |
| `atomos-pdf-image` | 5 | 5 | 400 | 7 | 7 | 0 |
| `atomos-monitor` | 3 | 3 | 461 | 6 | 6 | 0 |
| `atomos-publicsuffix` | 1 | 1 | 203 | 6 | 6 | 0 |
| `atomos-text-editor` | 3 | 3 | 1,658 | 6 | 6 | 0 |
| `atomos-wayland` | 4 | 4 | 788 | 6 | 6 | 0 |
| `atomos-archive` | 5 | 5 | 525 | 5 | 5 | 0 |
| `atomos-ingress-definition` | 3 | 2 | 142 | 5 | 5 | 0 |
| `atomos-release-index` | 2 | 2 | 213 | 5 | 5 | 0 |
| `atomos-statement` | 3 | 3 | 244 | 5 | 5 | 0 |
| `atomos-wayland-scanner` | 1 | 1 | 471 | 5 | 5 | 0 |
| `atomos-zfs` | 7 | 0 | 1,704 | 1,302 | 5 | 1,035 |
| `atomos-calculator-model` | 1 | 1 | 425 | 4 | 4 | 0 |
| `atomos-roadmap` | 1 | 1 | 271 | 4 | 4 | 0 |
| `atomos-yaml` | 3 | 3 | 711 | 4 | 4 | 0 |
| `atomos-append` | 1 | 1 | 76 | 3 | 3 | 0 |
| `atomos-arguments` | 7 | 7 | 1,722 | 3 | 3 | 0 |
| `atomos-ccitt` | 2 | 2 | 296 | 3 | 3 | 0 |
| `atomos-giac` | 2 | 2 | 146 | 3 | 3 | 0 |
| `atomos-intake` | 3 | 3 | 385 | 3 | 3 | 0 |
| `atomos-secret` | 3 | 3 | 429 | 3 | 3 | 0 |
| `atomos-template` | 1 | 1 | 137 | 3 | 3 | 0 |
| `atomos-xml` | 9 | 8 | 1,308 | 6 | 3 | 2 |
| `atomos-jpeg` | 2 | 2 | 394 | 2 | 2 | 0 |
| `atomos-unit-file` | 4 | 4 | 661 | 2 | 2 | 0 |
| `atomos-cargo` | 3 | 3 | 135 | 1 | 1 | 0 |
| `atomos-desktop-testkit` | 1 | 1 | 313 | 1 | 1 | 0 |
| `atomos-dhcp` | 3 | 3 | 524 | 1 | 1 | 0 |
| `atomos-ecosystem` | 3 | 3 | 306 | 1 | 1 | 0 |
| `atomos-jbig2` | 3 | 3 | 284 | 1 | 1 | 0 |
| `atomos-jpeg2000` | 1 | 1 | 101 | 1 | 1 | 0 |
| `atomos-network-plan` | 2 | 2 | 44 | 1 | 1 | 0 |
| `atomos-pam` | 2 | 2 | 215 | 1 | 1 | 0 |
| `atomos-permissions` | 8 | 8 | 956 | 1 | 1 | 0 |
| `atomos-pools` | 8 | 0 | 732 | 692 | 1 | 459 |
| `atomos-protobuf` | 1 | 1 | 239 | 1 | 1 | 0 |
| `atomos-session-manager` | 1 | 1 | 61 | 1 | 1 | 0 |
| `atomos-terminal-text` | 2 | 2 | 335 | 1 | 1 | 0 |
| `atomos-tsv` | 3 | 3 | 426 | 1 | 1 | 0 |
| `atomos-access` | 2 | 2 | 123 | 0 | 0 | 0 |
| `atomos-accounts` | 1 | 1 | 42 | 0 | 0 | 0 |
| `atomos-budget` | 1 | 1 | 206 | 0 | 0 | 0 |
| `atomos-camera` | 1 | 1 | 56 | 0 | 0 | 0 |
| `atomos-cbor` | 6 | 6 | 675 | 0 | 0 | 0 |
| `atomos-checksum` | 2 | 2 | 128 | 0 | 0 | 0 |
| `atomos-clubcard` | 2 | 2 | 89 | 0 | 0 | 0 |
| `atomos-console-model` | 2 | 2 | 32 | 0 | 0 | 0 |
| `atomos-database-terms` | 1 | 1 | 36 | 0 | 0 | 0 |
| `atomos-debian` | 3 | 3 | 110 | 0 | 0 | 0 |
| `atomos-diff` | 1 | 1 | 189 | 0 | 0 | 0 |
| `atomos-dns` | 1 | 1 | 106 | 0 | 0 | 0 |
| `atomos-dyndns` | 1 | 1 | 60 | 0 | 0 | 0 |
| `atomos-identity` | 3 | 3 | 483 | 0 | 0 | 0 |
| `atomos-image-names` | 1 | 1 | 23 | 0 | 0 | 0 |
| `atomos-image-viewer-model` | 1 | 1 | 63 | 0 | 0 | 0 |
| `atomos-ip-address` | 2 | 2 | 274 | 0 | 0 | 0 |
| `atomos-multiprecision` | 1 | 1 | 777 | 0 | 0 | 0 |
| `atomos-network-pppoe` | 3 | 3 | 964 | 0 | 0 | 0 |
| `atomos-objects` | 2 | 2 | 407 | 0 | 0 | 0 |
| `atomos-password-policy` | 4 | 4 | 578 | 0 | 0 | 0 |
| `atomos-polkit-agent-model` | 4 | 4 | 296 | 0 | 0 | 0 |
| `atomos-port-access` | 1 | 1 | 547 | 0 | 0 | 0 |
| `atomos-pppoe` | 3 | 3 | 124 | 0 | 0 | 0 |
| `atomos-program-manifest` | 8 | 8 | 1,216 | 0 | 0 | 0 |
| `atomos-recipe` | 2 | 2 | 98 | 0 | 0 | 0 |
| `atomos-removal` | 1 | 1 | 58 | 0 | 0 | 0 |
| `atomos-replication` | 10 | 10 | 1,106 | 0 | 0 | 0 |
| `atomos-setting-lines` | 1 | 1 | 102 | 0 | 0 | 0 |
| `atomos-settings` | 5 | 5 | 1,101 | 0 | 0 | 0 |
| `atomos-sound-recorder-model` | 2 | 2 | 120 | 0 | 0 | 0 |
| `atomos-test-world` | 1 | 1 | 109 | 0 | 0 | 0 |
| `atomos-toolchain-file` | 1 | 1 | 77 | 0 | 0 | 0 |
| `atomos-tpm-model` | 1 | 1 | 79 | 0 | 0 | 0 |
| `atomos-tree-digest` | 1 | 1 | 80 | 0 | 0 | 0 |
| `atomos-unbound-control` | 1 | 1 | 78 | 0 | 0 | 0 |
| `atomos-wayland-protocols` | 1 | 1 | 29 | 0 | 0 | 0 |
| `atomos-xtask` | 1 | 1 | 3 | 0 | 0 | 0 |

### What closing them would cost, estimated from 20

Twenty of the 10,300 critical regions not run on lines that run, drawn
by `random.Random(20261231).sample` over them sorted by file and span.
Each was read at its line and column with the code around it. For each,
what closes it is named -- the test that runs it, written as its
requirement says (§7a rule 6's technique, rule 7's oracle), or the change
that takes it away where no input reaches it -- with the minutes a person
who knows the crate would take: the reader's estimate, nothing written.

| # | Region | What it is | What closes it | Minutes |
| --- | --- | --- | --- | --- |
| 1 | `atomos-engine` `src/build/mod.rs:1703:45` | the closure making `Error::Overran` | a step held past its bound under the test's clock: the build ends with `Overran` naming it (fault-injection; specification) | 45 |
| 2 | `atomos-engine` `src/deliver.rs:1273:60` | `?` of the PCR policy's signature | a policy signer that refuses: delivery fails and lays nothing (fault-injection; specification) | 60 |
| 3 | `atomos-archive-manager-model` `src/writing/sink.rs:96:95` | `?` of the codec's encoder made | an encoder that cannot be made: the write refused, the archive untouched (fault-injection; specification) | 60 |
| 4 | `atomos-ntp` `src/server/request.rs:242:92` | `?` of the session's client-to-server key | no input: `Session::of` admits only keys of the algorithm's length, so `Key::new` cannot refuse them; a key made infallibly where the length is checked | 20 |
| 5 | `atomos-elf` `src/section.rs:198:51` | `?` of the header's `address` | no input: the header is cut to exactly 64 bytes before, so no field read of it fails; the header read as a fixed array, which takes its eight sibling `?`s away too | 30 |
| 6 | `atomos-ci` `src/flakes/mod.rs:1265:66` | `?` of the round's admission | a job server the environment names wrongly: the command refused, said (partition; specification) | 30 |
| 7 | `atomos-testd` `src/answer/mod.rs:1022:48` | `?` of the account database read | a database that cannot be read: no name (fault-injection; specification) | 30 |
| 8 | `atomos-engine` `src/world.rs:167:41` | `?` of the test world's clock certificate | fixed seeds: only a failing key or certificate call reaches it; a seam first, then fault-injection (specification) | 60 |
| 9 | `atomos-conformance` `src/documents/runtime.rs:957:32` | `?` of a check's absent text | a check whose text expression is absent: no text (partition; specification) | 15 |
| 10 | `atomos-cli` `src/material.rs:529:72` | `?` of the key file's read | a key path that opens and cannot be read: the error names it (fault-injection; specification) | 20 |
| 11 | `atomos-cli` `src/install/beside/mod.rs:645:72` | `?` of the ESP's volume opened | an ESP that holds no FAT volume: refused, said (partition; specification) | 30 |
| 12 | `atomos-archive-read` `src/zip/mod.rs:583:28` | `?` of a central entry's compression method | a central directory cut within that field: refused as cut, one row of a table of cuts at each field (boundary; specification) | 15 |
| 13 | `atomos-elf` `src/lib.rs:877:28` | `?` of a GNU property's value end | no input on a 64-bit target: a `u32` size and an offset within the note cannot overflow `usize`; the end reckoned so that no failure is written | 20 |
| 14 | `atomos-init` `src/machine_id.rs:1086:85` | the closure naming a malformed `modules.dep` | a malformed `modules.dep`: `Unformed` naming its path (partition; specification) | 15 |
| 15 | `atomos-quic` `src/crypto/mod.rs:84:32` | `?` of a buffer with no room for the tag | a buffer one byte short of header and tag, and the two beside it (boundary; specification) | 10 |
| 16 | `atomos-pools-model` `src/labels.rs:544:33` | `?` of opening a device for its markers | a device path that cannot be opened: `Unread` naming it (fault-injection; specification) | 20 |
| 17 | `atomos-time` `src/key_exchange.rs:94:49` | `?` of the key exchange with a nearby server | a nearby server whose certificate the machine's own trust refuses (fault-injection; specification) | 45 |
| 18 | `atomos-cryptography` `src/tpm/nv.rs:452:23` | the closure of the NV public area's `build()` | no input: tss-esapi 7.7.0's builder fails only on a field not set or a size past `u16::MAX`, and every field is set from a `u16`; the area built so that no failure is written, or the region excepted with why | 30 |
| 19 | `atomos-files-model` `src/operation.rs:1430:71` | `?` of a copied folder's metadata set | a target whose metadata cannot be set: the operation refused with its path (fault-injection; specification) | 60 |
| 20 | `atomos-quic` `src/frame/mod.rs:691:45` | `?` of `CONNECTION_CLOSE`'s error code | a frame cut after its type: refused (syntax; specification) | 10 |

The mean is 31.25 minutes, the standard deviation 17.6, the 95 % interval
of the mean 23.0 to 39.5 (Student's t, 19 degrees of freedom). Four kinds
of work show: five regions a row in a table of inputs (10 to 15
minutes); ten a failure injected where the code already takes the
failing thing as an argument, a path or a stand-in (20 to 60); one a seam
first, a dependency handed in that today is called directly (60); and
four no test at all, since no input reaches them -- the `?` stands where
the code around it already makes the error impossible, and closing the
region is a change that writes no failure there (20 to 30). Rule 11 has
no exception for such a region, as `.cargo/mutants.toml` is for a
mutant; where a foreign library's signature forces the `?` (#18), either
the call is made another way or an exception is needed. Seven of the
twenty are failures of I/O, which rule 11 asks injected at critical depth
anyway: the region and the fault injection are one piece of work, not
two.

The regions of one function often fall to one test or change: a reader's
table takes another row for each `?` of the same function, and #5's
change takes nine regions at once. A closure is counted with the
function that holds it: an error's closure mostly feeds a `?` of that
function on the same line, and one test runs both. Counted so -- a
function's first region at the 20's mean, each further one at 3 minutes
where the drawn region was a row of a table, 10 where it was an injected
failure or a seam, 2 where it was a change (6.65 on the 20's mix) -- the
10,300 cost 4,185 times 31.25 plus 6,115 times 6.65 minutes, **about 357
work-days** of eight hours (285 to 429 over the interval), 16.6 minutes
a region; each region on its own, 671 (494 to 847). Counted with each
closure a function of its own (4,543 functions), they would be 376.
Every region for every level would add about 246 work-days for major
code (6,824 regions in 2,954 functions) and 20 for minor (553 in 234) on
the same reading: the figure M0.132 is to put to the owner. These are
one reader's estimates, not times measured writing tests; the first
blocks that close regions measure them. Measurement 0223 assumed 10
minutes a region; read, the shared figure is 16.6.

### A region-judged stage against today's

| Step, on atomos-build5 | Seconds |
| --- | --- |
| the stage's measurement (build and every test; `the run itself took` 2,443.3 s, 23,262.7 s of processor) | 2,451.2 |
| the 26 feature-gated units | 326.2 |
| the settling (8,031 profiles) | 106.5 |
| `cargo llvm-cov report --lcov`, two rounds | 284.1, 238.2 |
| `cargo llvm-cov report --json`, two rounds | 253.0, 235.0 |
| reading the JSON export (515 MB) into regions by span (`reduce.py`) | 29.3 |

Today's stage makes the lcov export. A region-judged stage needs the
JSON beside it: about 244 s more on some 3,150 s, 8 %, and the judge's
reading of it, which took 29 s here. The two exports took about the same
time (two rounds each, the lcov first each time, under `nice` on a
shared host): whether the judge could derive its lines from the JSON's
segments as llvm-cov derives the lcov, and save the second export, is
not tested here. The JSON is 515 MB (46.7 MB as zstd at level 12, 1.8 s),
the lcov 198 MB. The daily job on the release VM
(`atomos_ci::schedule::COVERAGE`) runs the same stage and could keep its
JSON at no further run, for one report's time; it keeps date, commit and
exit status today, so this measurement could not read it.

### The export reproduced on three crates

`atomos-append`, `atomos-cbor` and `atomos-revocation` (14 files, every
one critical but `atomos-cbor`'s and `atomos-revocation`'s `lib.rs`),
measured alone on the same tree, in the same build directory with the
same counters (`cargo test --locked -p ... --tests`: no property test
skipped and no oracle group run, which changes what is run, not which
regions exist), settled and exported: **the same regions, span for span
in every file** -- 1,998 with test code, 1,325 without -- and the same of
them run, every file; llvm-cov's file summaries of the two exports agree
too.

## The data

Kept outside the repository, in `~/tcc/offload-logs/regiongap-data/` and
`~/tcc/offload-logs/regiongap-analysis/` on the coordinator's
workstation (sha256):

| File | What | sha256 |
| --- | --- | --- |
| `export.json.zst` | the JSON export, regions and segments (514,620,084 bytes unpacked, sha256 `ace4358027b914c958226f8e67521789f2de5375a0d31272738c5965f49f7746`) | `c9f46e86d5fb9ddeca2ca040a57ed8c100752090ffb58d68ea581beba0b00fed` |
| `lcov.info.gz` | the lcov export of the same run (197,602,299 bytes unpacked) | of the unpacked file `e103ca738bbbf6a411327e1c564626b71d464820d41a29c7d3b996eb8a25cedc` |
| `regions.tsv.gz` | every code region by span: its highest count, its records, a function's name where not run | `0750bcc8696963b74b9bf929b9356faed129f8c83071dcb55794677f825b6278` |
| `marking.tsv.gz` | each measured file's test lines, as the judge marks them | `7a235100157dbf2343334ba7542770e37e8494645345366b350a7830eb7272f4` |
| `sample.json.zst` | the three crates' export | `7ba8b838442c0553fd589b6fa1e38ae0c1534132c504f38e916afd265e4c821e` |
| `per-file.tsv.gz` | every measured file: level, lines, regions, not run, on lines that run | `273d5c11d7ed79721c07aad588e70623756b07c1b8eb24e3479b019f7f21837d` |
| `critical-all-lines-unrun.tsv.gz` | each of the 8,194: file, line, column, end, kind, text | `1caf07299b243e5daae02a8e5ff34a57b0fb2087c355818fbe00a068c782f36c` |
| `critical-beyond-lines.tsv.gz` | each of the 10,300, the same way | `33c82b6ed67f4e6c59eaf8b0f8147b43734e4b457edfaa52af1e32131c0e9a24` |
| `drawn.tsv` | the 20 drawn | `ef52810815df3abc587faffad20cb7582552648daec9735e04a0dfa95d69430c` |

In the repository, beside this record: the scripts, whole, in
[`method.md`](0579-the-region-gap-of-critical-code-and-its-cost/method.md),
and the table of every critical file,
[`per-file.tsv`](0579-the-region-gap-of-critical-code-and-its-cost/per-file.tsv).
To regenerate the data: `measure3.sh` on `d2e9486d5de` on a build VM,
then `analyse.py` on what it brings back.

## Conclusion

Critical code runs 96.11 % of its regions. Of what it does not run,
10,300 regions are invisible to line coverage, a `?` whose error no test
takes in 93 % of them, in 1,137 of 1,979 critical files. Closing them,
as rule 11 asks beside the 7,061 that line coverage already owes, is
about 357 work-days on this reading, much of it the fault injection rule
11 asks at critical depth anyway; one region in five of the sample is
closed by a change of the code rather than a test, which rule 11 does not
yet say. A region judge costs the stage one export of about four
minutes. M0.132's judge (47-integritydepth) is to read this export; this
record's counts are what it should find on the same tree. Every region
for every level would add about 266 work-days on the same reading -- the
owner's question. And the stage on `develop` met two programs that no
build of the run made writing profiles during its tests, which its
settling refuses.
