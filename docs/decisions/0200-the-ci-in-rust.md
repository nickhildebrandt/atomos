# 0200 -- The CI is a Rust program of the workspace's own, `cargo xtask ci`

**Date:** 2026-12-20 · **Status:** amended; accepted 2026-12-20: the CI rebuilt in
Rust, by the owner's voice ("priority zero"); the §15 exception limited to
one module (the owner's answer Q2), the read-only rules into stage 1 (Q1),
stages 1 and 2 offline against an advisory snapshot (Q3), the one-step
setup and the preflight, the hardware-adaptive ledger and the portability
to any Debian 13 (the owner's additions of the same evening); the crate
cut, the names, the `tooling` profile, the history's place, nextest, a
stage 2 across VMs and sccache not taken, and the order of the slices, the
coordinator's, as consequences of the owner's decision. Built: slices CI-1
and CI-2 and the setup (M0.79 to M0.81); CI-3 to CI-8 planned ·
**Supersedes:** Q-005's "one staged script", roadmap M0.38 and M3.94, the
regex walk of M14.7 · **Amends:** Q-516 and
[decision 0059](0059-the-test-strategy.md) (where the read-only rules run),
[decision 0070](0070-the-manual-built-by-mdbook-as-a-library.md) (the
manual's program is `atomos-manual-build`, started by `cargo xtask`) ·
**Paragraphs:** §2, §5, §10, §15.15 · roadmap M0.79 to M0.89 ·
[the CI](../ci.md) · [the host's tools](../host-tools.md) · **Amended
by:** [0273](0273-debian-s-formats-read-once.md), proposed (what the CI's
driver links); [0271](0271-dns-s-wire-format-read-once.md), 2026-12-24
(`atomos-dns` among the driver's leaves);
[0307](0307-atomos-ledger-the-one-log-engine.md), 2026-12-23 (the
driver's allotment, not its ledger); [0358](0358-what-stops-a-landing.md), 2026-12-25
(a time fails only above twice its level in a second run of one tree);
the amendment of 2026-12-29 below (every fetch through the one HTTPS
client)

> **Amended 2026-12-23** ([decision 0307](0307-atomos-ledger-the-one-log-engine.md)):
> "ledger" names the one log engine's logs alone, so the driver's record of
> what the running jobs hold of the machine is its **allotment**
> (`atomos_ci::allotment::Allotment`); "the ledger" below reads so.

> **Amended 2026-12-25** ([decision 0358](0358-what-stops-a-landing.md)): the judge
> of times fails a run only where it is more than twice its level and a run
> before of the same tree was too; one such run, and one more than three
> spreads above, is said. Six spreads and a minute fail nothing any more.

## Context

The pipeline was one shell script, `ci/run-all.sh`: 9,049 lines, 166
functions, about 2,000 lines of Python in 38 inline blocks and twenty
Python programs beside it, about 90 checks, one stage after another. A research of the whole (the coordinator's, 2026-12-20)
read it on develop and found seventeen defects, most of them classes a
typed program with one parser and checked processes does not have: an
Argon2 floor check that had been dead for months (it looked for names the
code no longer had and discarded its own exit code), a secrets scan that
read only the end state of a block, a locale under which the ASCII and
invisible-character checks passed everything, a check of §3's ban on
external commands that a renamed import evaded, a dependency direction
read with awk, a link checker whose crash read as success, silent
self-disabling, a gate of the working tree rather than of the commit, a
history kept in `target/` under the wrong tier and lost with it, a stage 1
that needed the network, and eleven hand-written Rust lexers of which a
fix reached one. Of 479 commits that touched `ci/`, 37 fixed defects of the
CI itself, and about 22 of those fall into the classes above. The script
ran its stages one after another on a 64-core machine: stage 2 took 2,857 s
as the VMs' median, its three largest parts each using a few cores.

## Decision

**The CI is a Rust program of the workspace, run as `cargo xtask ci`.** The
stage names, the tiers and the exit codes stay; what runs them changes.

### Crates

| Crate | Holds | Links |
| --- | --- | --- |
| `atomos-xtask` | the one entry, `cargo xtask <task>`: `ci`, `judge`, `adopted`, `setup`, and `manual`, `desktop`, `site` and `oracles` handed on | `atomos-ci` |
| `atomos-ci` | the driver: the model of stages and tiers, the planner, the ledger, the supervision of programs, the reaper, the history, the judge, the report, the host's tools, the fold, the resolved features' generator; and the checks written new since CI-2 that a legacy stage asks, as tasks (adopted code's record and advisories, decision 0125); every fetch over the network, through the one HTTPS client (amendment of 2026-12-29) | `atomos-archive-decoder`, `atomos-cargo`, `atomos-cargo-workspace`, `atomos-conformance`, `atomos-cryptography`, `atomos-debian`, `atomos-diff`, `atomos-directories`, `atomos-dns`, `atomos-elf`, `atomos-error`, `atomos-example-operation`, `atomos-frametrace`, `atomos-http`, `atomos-http-agent`, `atomos-https`, `atomos-intake`, `atomos-json`, `atomos-output`, `atomos-programs`, `atomos-secret-patterns`, `atomos-statistics`, `atomos-synthetic`, `atomos-syscall-process`, `atomos-test-world`, `atomos-toolchain-file`, `atomos-tsv`; `jiff`, `jobserver`, `serde`, `tempfile`, `thiserror`, `toml` |
| `atomos-archive-decoder` | each compression a stream is read in, decoded by Debian's libraries within a bound of what it expands to: the gzip of a kept run's consoles, which `cargo xtask claims` reads; one decoder for the whole tree, for which the driver pays its C libraries' build, about six seconds cold (amendment of 2026-12-28) | `bzip2`, `flate2`, `liblzma`, `thiserror`, `zstd` |
| `atomos-cargo` | Cargo's files read -- the resolved features, Cargo's configuration (amendment of 2026-12-24) -- the resolved features written (FNV-1a moved to `atomos-crc`, amendment of 2026-12-26); a manifest and the lock moved to `atomos-cargo-workspace` (amendment of 2026-12-28) | `atomos-crc`, `atomos-json`, `atomos-tsv`; `thiserror` |
| `atomos-cargo-workspace` | a manifest, the lock and the members read on the `toml` crate's document, which no shipped program links (amendment of 2026-12-28) | `atomos-cargo`; `thiserror`, `toml` |
| `atomos-conformance` | the repository's rules as pure functions over the tree a commit holds, read from the syntax tree, each with breakers and passers a registry test holds | `atomos-cargo`, `atomos-cargo-workspace`, `atomos-error`, `atomos-roadmap`, `atomos-tsv`, `atomos-xml`; `jiff`, `memchr`, `proc-macro2`, `pulldown-cmark`, `regex`, `syn`, `thiserror`, `toml`, `unicode-normalization` |
| `atomos-debian` | Debian's own formats, read once: dpkg's status among them, which the host's tools are read from ([decision 0273](0273-debian-s-formats-read-once.md)) | `thiserror` |
| `atomos-diff` | the difference of two sequences and the unified format of two texts' ([decision 0387](0387-one-difference-of-sequences-atomos-diff.md)), by whose longest common subsequence a fold's merge matches each side's rows to the base's | nothing |
| `atomos-directories` | a person's directories, read once: the XDG Base Directory places and the user directories of `user-dirs.dirs` (amendment of 2026-12-27; roadmap M22.621) | `thiserror` |
| `atomos-dns` | DNS's wire format and a host name's text, read once: the machine's host name, which a machine's key is made of ([decision 0271](0271-dns-s-wire-format-read-once.md)) | `thiserror` |
| `atomos-elf` | the one reader of ELF files, by which the host's tools are told apart from what they load: an interpreter, its libraries and where the loader looks for them | `atomos-json`; `thiserror` |
| `atomos-error` | `said`: an error said whole (§5d rule 39), named there by every caller; what kind a JSON parser's fault is, its feature of 2026-12-26, said by `atomos-json`'s own error since the amendment of 2026-12-27 (block jsonadopt) | nothing |
| `atomos-example-operation` | how each example project that builds only with an administrator is operated to its first build, one data and the one loop, which the bench operates its copies by | `thiserror` |
| `atomos-frametrace` | the desktop's fluidity harness, whose commands the driver's `frametrace` task gives their grammar ([decision 0225](0225-the-fluidity-harness.md)) | `atomos-compositor-interface`, `atomos-output`, `atomos-statistics`; `thiserror` |
| `atomos-intake` | the intake rule of the one upstream watch (roadmap M24.9), one pure function, by which the watch, the snapshot and the toolchain's pin judge an upstream's release | `jiff`, `thiserror` |
| `atomos-json` | atomos's one JSON, read and written (roadmap M3.104): the records, the verdicts and the history the driver keeps, and what Cargo and the bench say | `atomos-error`, `atomos-text-location`; `itoa`, `memchr`, `serde`, `thiserror`, `zmij` |
| `atomos-output` | the one way every tool of ours speaks to a terminal (§6b): the route, its steps, the log and the summary; its I/O is its purpose | `atomos-catalogue`, `atomos-error`, `atomos-json`, `atomos-syscall-process`, `atomos-terminal-text`; `serde`, `thiserror`, `tracing`, `tracing-subscriber` |
| `atomos-programs` | atomos's own programs, each declared once with its crate, and the sets the release and the bench derive from that one table | `atomos-namespace` |
| `atomos-secret-patterns` | the secrets scan of one file and the one redaction of evidence (decision 0059), which the secrets stage and the admission run | `regex` |
| `atomos-statistics` | the statistics every measurement atomos judges is said in, by which the judge of times, the bench and the hardware's records judge | `thiserror` |
| `atomos-synthetic` | the synthetic heavy user project (decision 0279 section 4), a pure function of its scale, which the bench plans | nothing |
| `atomos-syscall-process` | a process's own system calls, moved beneath `atomos-syscall`, named by each caller there: the error number, signals noted and sent, process groups, `waitid`, the subreaper, the parent's death signal, the mask, the terminal, and `openat2` (amendment of 2026-12-23); the XDG Base Directory places moved to `atomos-directories` (amendment of 2026-12-27); a process's limits, `getrlimit`, `setrlimit`, `prlimit`, `Resource` and `Rlimit` (amendment of 2026-12-28) | `bitflags`, `libc`, `thiserror` |
| `atomos-test-world` | the line formats `atomos test` and the prober share, the audit record, and the archive a run is handed, unpacked by the one decoder: one definition for both sides, which `cargo xtask claims` reads a run's answers with | `atomos-archive-decoder`; `hex`, `thiserror` |
| `atomos-toolchain-file` | the one reader of the toolchain's pin, `rust-toolchain.toml`: rustup's file, not Cargo's (amendment of 2026-12-24) | `atomos-cargo`; `thiserror` |
| `atomos-tsv` | tab-separated values, read once: a table's form, the columns its reader declares once, its rows read and written by it, and the repository's lists' declaration and rows (amendment of 2026-12-26) | `thiserror` |
| `atomos-crc` | the one CRC-32 and the one FNV-1a, its 64 bits and its 128, which the resolved features' inputs are hashed by (amendment of 2026-12-26) | nothing |
| `atomos-roadmap` | the one reader of the roadmap, by whose rows the repository's rules end a list's debt and date its grants | `jiff` |
| `atomos-xml` | the one XML reader, by which the repository's rules read the XML files they hold, the settings' and the search's | `atomos-text-location`; `memchr`, `thiserror` |
| `atomos-compositor-interface` | the compositor's frame records ([decision 0225](0225-the-fluidity-harness.md)), which the fluidity harness reads | `atomos-json`; `serde`, `thiserror` |
| `atomos-text-location` | where something is in a text, the one place type every reader of a text format names (C-REFUSALS-1) | nothing |
| `atomos-catalogue` | the shape of the catalogue of findings and the one severity ([decision 0154](0154-one-taxonomy-of-findings.md)), which `atomos-output` says every finding as an entry of | nothing |
| `atomos-terminal-text` | text as a terminal shows it, escaped so that what others wrote cannot drive it, by which `atomos-output` writes | nothing |
| `atomos-namespace` | the one namespace every name atomos coins is in (decision 0319), whose names the table of programs is spelled with | nothing |
| `atomos-https` | the one HTTPS client (Q-237): the one client's driver over its own TCP and atomos-cryptography's TLS, the machine's trust store, through the proxies it is handed -- every fetch of the driver's (amendment of 2026-12-29) | `atomos-cryptography`, `atomos-http`, `atomos-http-agent`, `atomos-ip-address`, `atomos-secret`, `atomos-syscall`, `atomos-syscall-process`, `atomos-uri`; `thiserror` |
| `atomos-http-agent` | the one client's driver ([decision 0405](0405-the-one-https-client-drives-atomos-http-s-client-machine.md)): its policies, every one in the register, the bounded read of an answer's body and its failures | `atomos-http`, `atomos-secret`, `atomos-uri`; `jiff`, `thiserror` |
| `atomos-http` | HTTP/1.1 read and written without input or output (decisions 0336 and [0395](0395-http-1-1-s-messages-adopted-from-ureq-proto.md)): the server machine the bench's archive answers by, and the one reader of a request's range | `thiserror` |
| `atomos-cryptography` | the one TLS client and the machine's trust store, which the one HTTPS client connects with (decision 0074); `Uninterrupted`, which the bench's archive reads each socket through (§5d rule 38) | `atomos-error`, `atomos-openssl`, `atomos-secret`; `hex`, `thiserror`; `tss-esapi` behind its feature tpm, which the driver does not turn on |
| `atomos-openssl` | the one binding of OpenSSL ([decision 0261](0261-atomos-openssl-the-one-openssl-boundary.md)), beneath `atomos-cryptography` alone | `bitflags`, `libc`, `thiserror` |
| `atomos-secret` | the box a secret is held in, wiped and never printed (decision 0156): a proxy's credentials, a key | `thiserror`, `zeroize` |
| `atomos-syscall` | the kernel's interface as atomos calls it: the machine's resolver and the socket options of the one client's connections (decision 0125) | `atomos-syscall-process`; `bitflags`, `libc`, `thiserror` |
| `atomos-ip-address` | an IP address's prefix and scope, said one way (decision 0364): a `no_proxy` network | `serde`, `thiserror` |
| `atomos-uri` | the one reader of URI references (RFC 3986): a redirect's `Location`, a proxy's credentials | `thiserror` |

*Amended 2026-12-22 ([decision 0273](0273-debian-s-formats-read-once.md)):*
the driver links three leaves beyond the table's first list --
`atomos-frametrace` (decision 0225), `atomos-epoch`, whose reader of a lock
a fold's merge of one reads each side with (decision 0252), and
`atomos-debian` (decision 0273) -- each depending on nothing of the
product's programs, so that what follows still holds.
*Amended 2026-12-24 ([decision 0271](0271-dns-s-wire-format-read-once.md);
block codecresidue, roadmap M3.240):* a fourth, `atomos-dns`, whose reader
of a host name's text the machine's key is read with (`machine::key`). It
depends on nothing of this project but `thiserror`. Unlike the other
three, a dozen product crates depend on it, so a work-in-progress edit of
it can keep the driver from building; it is a leaf all the same, and the
driver builds whenever `atomos-dns` itself does.
*Amended 2026-12-28 (M0.369, block cargoleaf):* the table is the driver's
closure: a row for every crate of the workspace a build of `atomos-xtask`
links -- its dependencies and its build dependencies, through every crate
between -- and in its `Links` every package that crate's own build links,
of the workspace and of crates.io. The `deps` stage's rule C-CRATES-5
holds the table and the manifests equal, so a leaf that takes on a crate
of the product is refused however far from the driver it is. Two rows
left it: `atomos-epoch`, which the driver no longer links since a fold
reads a lock by `atomos-cargo-workspace`, and which only build scripts
link; and `atomos-manual-build`, which `cargo xtask` starts as a program
of its own and never links, so that the product it builds stays out of
the driver.

**The driver links nothing of the product**, so that a change of the
product leaves it compiled: after any edit of the engine, stage 1 starts
in a fraction of a second rather than recompiling mdBook and the engine.
And so that the commit-msg hook, which builds the driver from the tree it
commits, commits a tree whose product does not build -- which a commit may
be ([decision 0059](0059-the-test-strategy.md): a commit need not hold
working code). The first build of this driver linked `atomos-syscall`,
`atomos-journal`, `atomos-cryptography` and `atomos-output` for a handful
of functions, and a commit that broke any of them could not be made (the
independent review of 2026-12-21, finding 3). The functions are not
written twice; each moved where both sides reach it:

- **`atomos-syscall-process`**, beneath `atomos-syscall`: the calls the
  driver and `atomos-output` make -- `Errno`, `Pid` and `Signal`, `kill`
  of a process and of a group, the noted signals, `waitid`, `umask`, the
  terminal's settings and size, and two calls added for the reaper,
  `PR_SET_CHILD_SUBREAPER` and `PR_SET_PDEATHSIG`; and a process's limits,
  `getrlimit`, `setrlimit`, `prlimit`, `Resource` and `Rlimit` (amendment
  of 2026-12-28), by which the driver sets every test job's soft limit of
  open descriptors. Its `raw` module is
  `atomos-syscall`'s, moved with its SAFETY comments unchanged, and every
  caller names its items there: a crate does not hand on another workspace
  crate's item (§5d rule 11), so `atomos-syscall` re-exports none of them,
  and the crates that match an `Errno` or send a signal depend on
  `atomos-syscall-process` themselves. §3's exception moved in part,
  and did not grow (the coordinator's decision of 2026-12-21, as nothing
  widens). A test holds the count of `unsafe` sites under both `raw`
  modules to the 121 before the move, and names the five it added: the
  crate's own `zeroed` and `Zeroable` (the orphan rule gives each crate
  its own), the ID `waitid` reads, and the two calls. Rejected: `nix`,
  which the lock has under calloop, a second wrapper of the same calls;
  a design of cgroup files alone, which can send `SIGKILL` but not
  `SIGTERM` first, so that a job's traps would never clean up.
- **`atomos-error`**: `said`, which `atomos-journal` held. Every caller
  names it as `atomos_error::said` (§5d rule 11 forbids the re-export that
  would have left the calls as they were), and a crate that depended on
  `atomos-journal` for `said` alone depends on `atomos-error` instead.
- **`atomos-output` stays the driver's**: §6b makes it the one crate every
  tool prints through, and the contract refuses printing anywhere else; a
  driver with output of its own would be a second way of showing
  progress. Its one crate of the product, `atomos-syscall` for a
  terminal's size, is now `atomos-syscall-process`.
- **The history's key is the host name**, not a digest of the machine ID
  -- no `atomos-cryptography` (below).
- **`atomos-cargo`** (amended 2026-12-22, the architecture review's R9-4;
  2026-12-28, a manifest and the lock moved to `atomos-cargo-workspace`):
  the readings of Cargo's files -- a manifest and the lock, on a small
  reading of TOML -- the resolved features' form, its writer and the hash
  of their inputs, and FNV-1a, which `atomos-epoch` held. A fold reads a
  lock with it and `cargo xtask features` writes the cache epochs' file
  with it; `atomos-epoch` builds its closures on it beneath
  `atomos-graph`, a crate of the product the driver no longer reaches.
  A leaf, so that one reader, one writer and one hash serve both sides.

A test commits the tree the index holds through the hook, with
`atomos-syscall`, `atomos-journal` and `atomos-cryptography` broken in it,
and holds that the commit is made; broken `atomos-output` instead, the hook
refuses, which shows the test can fail. The direction table of the `deps`
stage holds `atomos-ci` to its four crates.
`cargo xtask manual ...`, `desktop ...`, `site ...` and `oracles ...`
stay the commands; the driver starts `atomos-manual-build` in the
product's own debug profile, where the crates
it links are built already, rather than in the `tooling` profile, which
would compile them a second time. The alias is
`xtask = "run --quiet --profile tooling --package atomos-xtask --"`, the
profile `[profile.tooling] inherits = "dev", opt-level = 1`: the full parse
of the repository's Rust takes 0.39 s at opt-level 1 against 1.70 s in dev
(measured for the research). (*Amended 2026-12-24*, block oneparse,
roadmap M0.213: `syn` and `proc-macro2`, the parser the rules read Rust
with, at opt-level 3 in the profile, the rules' own crate at its 1.
Measured warm over nine rounds, the processor time of the driver's build
after a rule's one line changed plus stage 1's two rules jobs, against
opt-level 1: a lane that edits no rule spends 2.8 s less (4.1 s against
develop's merge base), a lane that edits a rule 0.9 s more, within the
spread of 2.9 s; the rules' crate at 3 as well would cost that lane 13 to
15 s more at every gate, its rebuild 51.7 s against 33.9 s, more than any
lane gains -- [measurement
0220](../measurements/0220-the-processor-time-of-stage-1.md), "One
reading, and what a change touched". And in the commit tier a rule that
judges file by file reads the files a change touched, every rule every
file in the feature and release tiers, CONTRIBUTING §10.)
(*Amended 2026-12-25*, block slowesttests, roadmap M0.425: the debug
profile takes `opt-level = 3` for `atomos-conformance`, syn, proc-macro2 and
the regular expressions' three crates, which the rules' run over the working
tree needs -- 219 s against 55 s, [measurement 0387](../measurements/0387-the-slowest-test-programs-of-stage-2.md)
--. The tooling profile inherits the parser's and the regular expressions'
level from it, but keeps the rules' own crate at its 1, as oneparse measured
for a lane that edits a rule (the two met at train J's fold of 2026-12-27).
Accepted by the coordinator, 2026-12-25, on the whole sum of a cold stage 2
in that record: 129 s more building in the four build directories, 328 s
less running.)

### A run

- **A plan before anything starts.** The tier and the named stages become
  jobs; each names what it needs of the machine -- cores, memory, whether
  it runs test programs -- and why it runs. `cargo xtask ci --plan` says
  the jobs in order and the stages left out and why, deterministically,
  and starts nothing. A stage not yet ported is one job,
  `bash ci/legacy.sh <stage>`; `lint` has a second, the conformance rules
  run in the driver. (*Amended 2026-12-23*, block stage1cpugate, roadmap
  M0.212: every job of the driver's own -- stage 1's and the replay -- run
  by the driver's own program, `cargo xtask job <stage>/<name>`, a job in
  a process group of its own: every job a program, so that every job can be ended and what it spent of the
  processor is its own, read as the driver reaps it; accepted by the
  coordinator, 2026-12-23.)
- **The machine measured, never assumed.** Its cores as the scheduler
  gives them to the process, lowered by `CARGO_BUILD_JOBS` or set by
  `ATOMOS_CI_CORES`; its memory from `/proc/meminfo`, under the cgroup's
  `memory.max` where that is lower, walked up the hierarchy; four
  gigabytes kept for the machine, half of a small one. No host name and
  no machine's size is written anywhere: the planner's tests plan the same
  stages on 8 cores and 16 GiB and on 64 cores and 128 GiB.
- **One jobserver.** The driver owns a GNU make jobserver of a token a core
  (the `jobserver` crate, in the lock already through `cc`), and every
  cargo it starts inherits it, so that concurrent builds share the cores
  instead of each taking all of them. A running job holds one token -- the
  one a client counts as its own, make's rule for a recipe -- and its cargo
  draws the rest. The crate answers a pipe's `try_acquire` with
  `Unsupported`, so tokens are waited for on the crate's helper thread.
- **The ledger.** A job starts, in the plan's order, where its cores and
  memory fit beside the running ones, no other job runs test programs
  -- each test runner of today admits its programs by the whole machine's
  load, and two side by side would each take it all -- and no other job
  builds into its build directory (review finding 4): docbuild and the
  affected tests both built `target/debug/atomos`, side by side, the one
  waiting on cargo's lock with its cores held and then overwriting what
  the other ran. A build directory is a resource of the ledger, one job
  at a time, named per stage as `ci/legacy.sh` builds -- cargo's target
  directory, or coverage's, fuzzing's and the mutants' own -- rather than
  a target directory per job, which would build everything twice. One
  job always runs.
  The memory a job is given is an estimate until CI-7 reads each job's
  peak from cgroup v2's `memory.peak`.
- **Supervision, in one module.** `atomos_ci::process` starts every
  program: a process group of its own, standard input closed, `LC_ALL` of
  `C.UTF-8` and `TZ` of `UTC` over the caller's locale, the variables
  `cargo run` set for the driver removed (cargo-machete took itself for a
  package's program under them) and `LD_LIBRARY_PATH`, which `cargo run`
  points at the driver's own build, mask `022`, a deadline after which the
  group is sent TERM and, ten seconds later, KILL (*Amended 2026-12-22 by
  the coordinator*, roadmap M0.159: a job's deadline is drawn as it starts
  by decision 0144's rule, point 4, from its stage's runs on the machine
  in the run's tier, between bounds each stage declares -- a floor, a
  bound of the never measured and a ceiling for a run that hung, raised
  by the work a person asks -- sized from 5 608 stage runs, where a test
  step's bounds for every stage would have ended 17 healthy ones
  ([measurement 0194](../measurements/0194-stage-durations-and-the-bounds-of-a-job.md));
  the driver's own work on a thread is given up on past it, as decision
  0051's watchdog ends work it cannot interrupt (*Amended 2026-12-23*,
  M0.212: no job runs on a thread of the driver any more; the driver's own
  work is a program, ended with its group past its deadline as every job
  is); the job fails, named
  with its deadline, how long it ran and its log, and its stage is kept
  as `hung`. No fixed limit holds a stage or a tier, as the owner's F14 of
  2026-12-08 dropped the acceptance tests' 3 600 s: a deadline follows the
  stage's own history. The tests' own deadlines inside a stage -- each
  test step's, each acceptance test's -- are the first line, which names
  a hung test; the stage's deadline is the backstop, its floor above
  theirs, which ends what they do not reach: a test that started late in
  its stage, the stage's own work between its tests. Its price is a hung
  stage held to its bound -- affected two hours, coverage an hour and a
  quarter, effect nine -- which is never killing a healthy run; the bounds
  are checked against the machines' runs again with
  `cargo xtask deadlines --replay`, roadmap M0.179). A program's end is
  learnt without reaping it (`waitid` with `WNOWAIT`); its group is
  signalled, then it is reaped, so that a signal to the group can never
  reach a group whose ID was given to another process meanwhile. The
  driver catches INT, TERM and HUP with a handler that only notes the
  number (`atomos_syscall_process::process::note_signals`); a signal ends
  every job's group, and the run ends with `128 + n`, so vm-gate's TERM to
  the group still ends everything. A signal noted while the driver waits
  for a program of its own -- the sweep, the hold, the revision's
  statement, up to twenty minutes before the first job -- ends that
  program and the run at once. Caught, never blocked: the standard library
  passes a blocked signal on to every child it starts, and the first
  build of this driver, which blocked them to wait for them on a thread,
  left every job deaf to TERM -- a test of `atomos-syscall` that ends a
  child with TERM waited out its sleep under it; a caught signal is reset
  to its default across `execve(2)`. The integration tests read a job's
  mask.
- **No job outlives the run: a reaper.** Each job leads a process group
  of its own, which neither `Ctrl-C` nor a signal to the driver reaches,
  so a driver that is `SIGKILL`ed, or ends on an error, would leave its
  jobs running. `cargo xtask ci` is therefore two processes: the process
  started is the **reaper**, made the subreaper of its descendants
  (`PR_SET_CHILD_SUBREAPER`), which starts the driver as its child and
  hands it every signal it notes; once the driver ended, everything
  handed to the reaper -- a job whose driver was killed is -- is sent TERM
  with its group, KILL ten seconds later, and reaped, and the reaper ends
  with the driver's status. The driver hears its reaper's end as TERM
  (`PR_SET_PDEATHSIG`), and a driver whose reaper ended before it set
  that does not run. The driver leads a process group of its own: in the
  reaper's, a `SIGKILL` to that group -- `timeout -k`, a shell's
  `kill -9 -<group>` -- ended both at once and left every job running
  (found in the second review). Integration tests `SIGKILL` the driver,
  the reaper and the reaper's group each while a job sleeps, and see
  every job's process end. Not covered: the reaper and the driver both
  `SIGKILL`ed, each by a signal of its own, before the driver heard the
  reaper's end; the jobs then run on beneath the init process. One
  control group per run, which the kernel ends as one, was the
  alternative where systemd delegates one; on the build VMs a gate runs
  in an SSH session's scope, which is root's and not delegated.
- **Who ended a job decides its outcome.** A job the driver ended -- on a
  signal to the run, or on another job's failure -- is cancelled (*Amended
  2026-12-22 by the coordinator*, roadmap M0.159: one it ended at its
  deadline failed, as `overran`); a job
  ended by a signal the driver did not send -- the kernel's out-of-memory
  killer, a person's `kill` -- failed. A run with no signal and no failure
  in which a job was cancelled or never ran ends with 1, never 0.
- **What it says.** Each job's lines are shown in the plan's order, once
  those before it ended, and at the run's end every job that ran is shown
  whole, past any that never started. They are kept: `target/ci/<run>/`
  holds the plan, each job's log and `events.jsonl`, each job's start and
  end; the newest fifty runs are kept, the older removed as a run starts
  -- a run's directory was 16 to 60 KiB on build5, fifty at most 3 MiB.
  A failure ends the others and names `cargo xtask ci <stage>` to run it
  alone.
- **The history out of `target/`.** Under
  `$XDG_STATE_HOME/atomos-ci/<machine>/` (`~/.local/state` where unset,
  `ATOMOS_CI_HISTORY` where named; *Amended 2026-12-22*, roadmap M0.125:
  first `$XDG_STATE_HOME/atomos/ci/`, where a fresh machine's first run
  made atomos's own state directory at `0755` before atomos did, and
  atomos, which keeps its journal key there in a directory at `0700`
  (decision 0101), refused it -- every `atomos admin init` failed; the
  CI's directory is its own now, made at `0700` before any job runs): a
  sweep or `cargo clean` empties `target/`, and a Spot VM's `/srv/work`
  does not survive an eviction where its system disk does. The machine's
  key is its host name, as the kernel says it
  (`/proc/sys/kernel/hostname`), held to RFC 1123 so that it names one
  directory: the state directory is the machine's own by the XDG Base
  Directory specification, so a digest that hid the machine ID kept
  nothing apart that the directory does not, and a name is no secret where
  the ID is (machine-id(5)). A host renamed starts a history afresh, which
  before 1.0 is no loss to migrate (the coordinator, 2026-12-21).
  `ATOMOS_CI_HISTORY` is the person's alone: `vm-gate.sh` hands every
  other `ATOMOS_*` variable to the VM, and no longer this one, which names
  a directory of the machine it was set on. A run is kept under the tier
  that ran: `--tier`'s, or else the cheapest tier that runs every stage
  named -- a stage of stage 2 named alone is held to stage 2's times
  (D10). The formats, a tab-separated line a run, stay. No history is
  moved from the old place (decision 0082): a machine's judge starts
  again, five runs to its first verdict.
- **The judge in Rust.** `ci/judge-times.py` is `atomos_ci::judge`, word
  for word in what it says. Replayed over every history the four build VMs
  kept -- 301 files, each in the three tiers -- the two answered
  identically in 717 cases; in the other 186 the Python stopped with a
  domain error on a time written as `0.0`, and the Rust answered as the
  Python does once such a time is taken as half a tenth of a second
  (`SHORTEST`), which it now is. The Python file is removed.
- **The tree a commit holds.** The rules read the index (`git ls-files
  --stage` and `git cat-file --batch`), never the working tree, so that
  after `git add -p` the verdict is the commit's (D9's foundation; the
  stages still in the script read the working tree until they are
  ported). An empty tree where the rules read is a failure, never a pass.
- **Exit codes**: 0 everything passed, 2 something skipped, 1 a failure or
  a tool missing, 3 a usage error -- now also a second stage given
  arguments, which only `commit` takes -- and `128 + n` for a signal.

### The host, set up in one step and checked before every run

`ci/tools.tsv` is the one list of what a machine needs to develop and test
atomos: every Debian package, cargo tool, program, device and setting of
the kernel, each with its version where one is pinned, the stages that
need it and why. `docs/host-tools.md` is written from it, held by a golden
test. `cargo xtask setup` installs what is missing -- the packages, Vale,
the subordinate IDs, vhost-net and perf through one `sudo bash
ci/host-setup.sh`, which reads its packages from the list; the cargo tools
as the person, at their versions -- and only where something is missing;
`--check` only says. A device only the machine can offer is said, not
failed: a machine without KVM runs every stage but those that boot one.
Before a run's first job the driver checks every row the planned stages
need and stops at once, naming each missing item, what was found and the
command. Compiling the driver needs Git, a C toolchain, rustup and
OpenSSL's headers with pkg-config, which the README's first step now
installs. Two tools named on the evening of this decision as missing on a
VM, `publicsuffix` and `sqlite3`, are named by no stage of this tree, so
the list carries no row for them: a row is a stage's need.

### The fifteenth exception (§15.15)

A pipeline is programs run in order, and §3 forbids starting one. The
exception is one module, `atomos_ci::process`, starting the tools of
`ci/tools.tsv`, cargo, git and the stages; `atomos-conformance`'s rule of
§15.15 reads every other file of the four tooling crates from its syntax
tree -- a renamed import, a glob, an `extern crate` alias, a path through
`std::os::unix::process::CommandExt`, `libc`'s and `nix`'s starters, a
macro's tokens -- and fails on any that names one. The `contract` stage's
check of §3 holds the rest of the workspace as before and names the module
in its allowlist. (*Amended 2026-12-23*, roadmap M0.85, by decision 0259
§14 and measurement 0182: both scans gave way to one construction over
every crate -- Clippy's `disallowed-methods` refuses `Command::new`, the C
library's and `atomos-syscall`'s starters by their resolved paths, and
cargo-deny refuses `nix`, each a row of the one owner table
`ci/owners.tsv` (CONTRIBUTING §7a rule 17), which grants this module, as
every other place of §15, the one lift of the refusal.)

### The owner's answers

- **Q1, yes.** About 45 of the 59 `contract` checks only read the tree; in
  Rust they cost under a second together. They move into stage 1 as each
  is ported (CI-3, CI-5), so a violation is caught at the commit; stage 2
  loses nothing. This amends Q-516 and decision 0059.
- **Q2, yes**: the one exception above, limited to one module, tools from
  `ci/tools.tsv`, with a conformance rule.
- **Q3, yes.** Stages 1 and 2 judge advisories against a local snapshot of
  the database no older than 24 hours, refreshed by a scheduled job at
  least daily; an older one fails, naming the refresh. Stage 3 and every
  release refresh first. The risk accepted: an advisory published within
  the day is caught at the next refresh rather than at the commit. Built
  with CI-4 (M0.83).
- **Every scheduled job of the CI is defined once**, as a portable job: a
  systemd user timer today, the same definition a GitLab or GitHub
  schedule tomorrow ([the CI](../ci.md#scheduled-jobs)).

### The slices

Each slice ports whole stages, shows that the new finds what the old found
on develop and on the old breakers, and deletes the old in the same
commit; new checks are written only in Rust from CI-2 on. CI-1 and CI-2
(M0.79, M0.80) and the setup (M0.81) are this decision's first block;
CI-3 stage 1 (M0.82), CI-4 `deps` (M0.83), CI-5a to c the `contract` rules
(M0.84 to M0.86), CI-6 the tests (M0.87), CI-7 the release stages (M0.88)
and CI-8, the script and its shim deleted and the gates calling `cargo
xtask` directly (M0.89), follow; CI-3 to CI-5 touch disjoint modules and
run as parallel lanes.

## Alternatives not taken

- **Python, or the script split into stage files** (M3.94's plan): no types,
  no coverage, and a second language beside the product's; the defect
  classes stay.
- **just, Buck2 or Bazel, Dagger, a hosted CI's definition**: no types
  (just), a second build system for 65 crates (Buck2, Bazel), an
  experimental Rust SDK (Dagger), a check that lives only in a provider
  (§10).
- **nextest**: decision 0144's reasons hold -- a desktop test binary with
  one compositor is no set of independent processes, `harness = false`
  targets fall outside its model, and it would be a second runner beside
  cargo's. Its per-program deadlines and its portable list of programs are
  taken into CI-6 anyway.
- **Stage 2 across VMs**: its CPU fits one 64-core VM in about three
  minutes; syncing a tree took 63 to 357 s. The VMs serve more blocks
  instead; stage 3's acceptance tests are where several VMs pay.
- **sccache**: builds are 4 % of a warm stage 2, and §13 would first ask
  for proof that it changes no output.
- **The driver linking the product**, as `atomos-xtask` did: every product
  edit would recompile mdBook and the engine before stage 1.

## Consequences

- `ci/run-all.sh` is a shim that hands its arguments to `cargo xtask ci`
  until CI-8; `ci/legacy.sh` is the script, run by stage, refusing to run
  but under the driver (*Amended 2026-12-23*: and one check's breakers
  alone, `--breakers`, see the amendment of that day); vm-gate, vm-qemu
  and the commit hook are unchanged.
- The first run on a machine compiles the driver once -- 12.5 s cold for a
  light crate, as the research measured -- and every run after that starts
  in a fraction of a second; [the CI](../ci.md) says what this block
  measured.
- A machine's history starts anew in its new place.
- §5 counts sixty-five crates; §10 describes the driver; §15 grants twelve
  exceptions.

## Amendment of 2026-12-22: CI-4, the `deps` stage in Rust (M0.83)

The `deps` stage runs in the driver. Each check of the script is ported
or constructed, and deleted from the script in the same block:

- **Rules of the index** (`atomos-conformance`, stage set `DEPS`, each
  with breakers and passers): §4 every external dependency with its
  decision record -- now including target tables and a dependency
  renamed with `package =`, which the script missed; §5 the crate table
  and the members as one list; §5d.1 every dependency `{ workspace = true
  }` and the fuzz lock at the workspace's versions; §5d.2 one manifest
  shape; §11 the fence around the manual's toolchain. Manifests are read
  as TOML by the `toml` crate -- the reading Cargo itself uses -- in
  place of the script's line patterns; the `toml` crate joins the
  workspace's dependencies for it (§4: Cargo's own reader, no format of
  atomos's).
- **The graph job** (`atomos-ci::deps`): `cargo metadata --locked
  --offline` of both workspaces, then the licence boundary (decision
  0103, the SPDX evaluator ported with the script's fixed cases as
  tests), every package published or adopted (decision 0149) and every C
  library Debian's.
- **Constructions in place of absence scans** (decision 0259 §14):
  tracing without `log` is a `[[bans.features]]` of `deny.toml`; clap
  without `color` in a shipped program is `ci/deny-shipped.toml`, which
  the shipped job runs `cargo deny --exclude-dev` with for each program a
  release ships, since a whole-workspace run counts libtest-mimic's test
  edge.
- **The index, never the working tree.** The rules read the index
  through Git; Cargo and the tools read files, so each job writes the
  index's manifests, locks, configurations and Rust sources to a
  directory of its own out of the repository, in the person's own
  cache, and hands them that: what is staged is what is judged, and a
  change not staged, a file not tracked or a configuration of Cargo's in
  the working tree -- or above the shared `/tmp` -- reaches no job.
- **The tools side by side**, each its own job: `cargo deny --frozen` over
  the workspace and over the fuzz targets, `cargo audit --no-fetch`
  against the snapshot, `cargo machete` without `--with-metadata`. Every
  run of Cargo is locked: an unlocked one rewrites a lock that no longer
  fits its manifests while the stage judges it, which the script did.
- **The snapshots** are jobs of one definition, `atomos_ci::schedule`,
  every six hours: the advisories and, by the same age rule, Rust's
  current stable release, which the `contract` stage's toolchain check
  now reads offline -- in the release tier alone since 2026-12-24, by the
  intake's rule (roadmap M24.9; the coordinator's ruling of 2026-12-23
  22:09 on archreview-r41 R41-7, block onewatch). `cargo xtask
  schedule` lists, runs, checks and installs them; docs/ci.md's table is written from the definition;
  `ci/advisory-snapshot.py` and its units are gone, and the install
  removes the script's installed copy. The index entries of the crates
  adopted code follows, which the script had kept for the yanked check
  since block laneuids, are the advisories' refresh's in Rust
  (`atomos_ci::snapshot::adopted`): recorded from every checkout a refresh
  is given, or a lock handed over, fetched with the Rust release it pins,
  one refresh at a time. The toolchain's snapshot is kept
  under `$RUSTUP_HOME`, beside the toolchains every user of the machine
  shares, so that a gate host's slots read the one the person refreshes;
  `schedule check` holds the program a timer runs to the one checking.

Still in the script: the call of adopted code's checks, which are the
driver's own `adopted` job (block adoptedwatch, decision 0125 §6). The dependency direction (D6 -- an edge renamed, or under
`[target.*]`, which the script's parser lets through) is no longer
CI-4's proof: it is a `contract` rule read from `cargo metadata`, and
moves to CI-5c (M0.86), which reads the metadata rules from it (the
coordinator, 2026-12-22), so that one row owns it.

## Amendment of 2026-12-23: what chooses a job's programs, and the fix's writes (M0.83, block toolchainpin)

- **The toolchain's pin is read before any job starts a program, and
  names the release every job runs.** rustup's proxies run the toolchain
  of the nearest toolchain file above the directory they run in -- of
  `rust-toolchain` and `rust-toolchain.toml` in one directory, the first
  -- and the deps jobs run in the index's files: a `[toolchain] path`
  there makes `cargo deny` and `cargo metadata` run that directory's
  `bin/cargo` (rustup 1.29.3, tried). The pin is held by one reader,
  `atomos-toolchain-file`, a leaf the driver and the image programs' build
  both link -- moved out of `atomos-engine` as the reader of Cargo's
  configuration was: a release by its whole version, the components,
  targets and profile rustup installs from it, every other line refused.
  A pin refused, or none, or any other toolchain file the index holds, is
  the graph job's finding and every other job's reason not to begin.
- **Every job's cargo runs under the release the pin names**, handed
  `RUSTUP_TOOLCHAIN` with that release and `RUSTUP_AUTO_INSTALL=0`, as the
  advisories' refresh runs cargo-audit (`Program::under_release`, the one
  way both take). rustup hands the driver it started `RUSTUP_TOOLCHAIN`,
  which outranks every toolchain file: without the release handed on,
  every job would run whatever toolchain started the driver, the index's
  pin read and obeyed by none. A release the machine does not hold fails
  the job rather than being fetched. **What it does not cover:** the
  driver's own start. `cargo xtask ci` started through rustup's proxy runs
  the driver under whatever toolchain the working tree's pin, or the
  caller's `RUSTUP_TOOLCHAIN`, chose -- a `path` there runs its `bin/cargo`
  as the driver's build before any line of the driver runs, so no check of
  the driver's can come first. That is the person's own working tree on
  their own machine, as every program `cargo` builds from it is; the
  index's pin, which a commit carries to everyone, is what the stage
  holds.
- **`openat2` moved beneath `atomos-syscall`**, into
  `atomos-syscall-process`, with its `unsafe` unchanged: `cargo xtask ci
  --fix` opens each file it writes beneath the repository's root through
  no symbolic link, and the driver links no `atomos-syscall`.
  `atomos-syscall`'s typed `fs::openat2` makes the call there. The move
  adds one `unsafe` site, the descriptor the call returns owned in the
  crate beneath (`owned_long`), which the count of sites names.
- **The fix looks at every link first.** Every symbolic link of the working
  tree beneath the crates and the fuzz targets, or above them, whatever its
  name and whether Git tracks it, ignores it or neither -- the file system
  walked, never Git's listing alone, which leaves the ignored out -- is put
  to the `unsafe` rule's own function (`atomos_conformance::linked_sources`);
  one ends the fix before it writes anything or starts rustfmt. Every file
  is read before one is written, each opened beneath the root through no
  link, to be read and again to be written.
- **A fold compares links too**: `repository::files` lists each link with
  the files, its object the path it points at.

## Amendment of 2026-12-23: one check's breakers alone (M0.222)

`bash ci/legacy.sh --breakers <check>` asks one check's breakers as its
stage asks them first, and nothing of the check over the tree: the entry
the driver's tests prove the breakers' closed environment through
(atomos-xtask's `tests/breakers.rs`, REQ-CI-586), and the one a check's
mender runs. It runs under the driver alone, as a stage: without
`ATOMOS_CI_DRIVER` it refuses with a usage error, since the test steps'
breakers ask the driver and would otherwise say their check cannot fail.
It is the only entry besides the stages and the sweep, and goes with the
port of the shell's breaker runner (CI-5, the contract stage's rules, at
the latest with the script at CI-8, M0.89), where its test becomes one of
the driver's own (the coordinator, 2026-12-23, review of breakerenv).

## Amendment of 2026-12-23: a release of Rust as a planned commit (M0.279)

Q3's trade -- a release published within the day caught at the next
refresh, not at the commit -- made every release of Rust a red on every
line within six hours, with no commit to blame, until the pin commit had
landed and each lane had rebased onto it (rustbump's report §4,
2026-12-23). The coordinator took options 1 to 3 of that report; §2 stays
as it is (its option 4, judging the pin by a snapshot dated in the tree,
was not taken):

- **The candidate recorded.** The toolchain snapshot's refresh believes
  each manifest of Rust's only by the Rust project's signature (Q-283),
  through the engine's reader. The driver links none of the product, so
  the reader runs as a program of its own: `cargo xtask rust verify`, a
  task of `atomos-manual-build`, which says the release as one line of JSON
  that the driver reads by its own copy of the format, as it reads the
  hardware harness's records (decision 0263). The scheduled job, which
  keeps no checkout, runs the copy `cargo xtask schedule install` builds
  and lays beside the task program; the release tier's refresh, the
  checkout's own. Beside `stable`, each refresh -- one at a time,
  under the snapshot's lock -- records the candidate of the release that
  follows from dev-static.rust-lang.org as `next`: the next point release
  where one is staged, else the next minor release. What a
  person must act on is said beginning with `attention:`; nothing about a
  candidate fails the refresh or moves `stable`, so it never turns a gate
  red.
- **The tree under it.** The stage `candidate`, which no tier runs, takes
  the record, as the account whose timer refreshes the snapshot and never
  in a lane: rustup installs the candidate into
  `target/candidate/<version>/rustup` from dev-static.rust-lang.org with
  the components the pin names, every artefact rustup installed is held to
  the hash the record names, and the feature tier runs under it -- the
  release tier where `ATOMOS_CANDIDATE_TIER=release` asks -- cargo, rustc
  and rustdoc the candidate's by their paths, into a target directory, the
  stages' own builds and a history of its own -- what QA's hand-made trial of the
  same day did with a private toolchain home, snapshot, history and Git,
  as an input of the job. Where the tree pins the candidate, the stage
  judges the pin by it, so the pin commit is gated under it too; a pass
  is left beside the record as the candidate's digest (`gated`). The job
  is the driver's own program, as every such job is since block
  toolchainpin, and reads the pin by its one reader,
  `atomos-toolchain-file`; the jobs held to the pin keep running under the
  release it names, the machine's toolchain of it lent to the candidate's
  home by a link under its name where the tree pins another release than
  the candidate.
- **The flip in one act.** The refresh that first sees the release
  compares its artefacts with the candidate's and names the digest the
  stage passed under: the same bytes, and the pin commit gated under the
  candidate may land with the snapshot refreshed on every gate machine;
  other bytes, or no pass under them, and the gates run again first.
  Refreshing every gate machine and landing the commit stay the
  coordinator's act, by hand, until roadmap M0.290 builds it (the review
  of 2026-12-24, the coordinator's ruling).

## Amendment of 2026-12-24: the one replacement beneath `atomos-syscall`

The one replacement of a file's content, the one move of a name and the
temporary directory (CONTRIBUTING §5d rule 52) moved into
`atomos-syscall-process`, with the calls they make (`openat`, `mkdirat`,
`linkat`, `unlinkat`, `renameat2`, `fstatfs`, `syncfs`, `getrandom`),
which `atomos-syscall`'s functions of those names hand on: the reason of
this decision -- the driver links no `atomos-syscall`, so that it builds
while `atomos-syscall` does not -- stays met, and the driver and
`atomos-removal` replace and move as every program does, with no `expect`
of their own (review filereplace-1 finding 4; the coordinator, 2026-12-24).

## Amendment of 2026-12-24: the reader of Cargo's configuration joins atomos-cargo (M0.347, block onecargocrate)

The reader of Cargo's configuration, `.cargo/config.toml`, is the module
`configuration` of `atomos-cargo`, and the crate
`atomos-cargo-configuration` is gone: both were leaves on `thiserror`
alone, linked by the driver and by the product, and justified by the one
rule of one reader of each file -- one job. Its behaviour is unchanged:
its refusals are kept, stricter on purpose than the crate's reading of
the manifests and the lock, though its line reader is not to stay, and
its caller still hands it the processor baseline, so that the driver
links nothing of the product. That is the second reading of TOML in one
crate, a step that M0.369 (block cargoleaf) ends by putting every
refusal on the one reading.
`atomos-toolchain-file` stays a crate of its own: `rust-toolchain.toml` is
rustup's file, not Cargo's. M0.369 puts its reading, too, on the one
reading of TOML (the coordinator, 2026-12-24).

## Amendment of 2026-12-24: the snapshot follows the line it judges (M0.337, block snapshotowner)

Line G's landing gate went red on a gate host after 146 s: the program
the host's timers ran was older than the line, could not read the line's
record of adopted code, said so in a note, ended 0, and the snapshot's
check called it current without the line's new crates. Three changes,
each the program's own:

- **A checkout that cannot be read fails the refresh**, before anything
  is fetched; the refresh is never a pass beside a note.
- **The check takes the checkout it serves:** `schedule check
  advisory-snapshot <checkout>` is current only where the snapshot is and
  an index entry holds every release the checkout's adopted code follows
  (the register its members' manifests declare, decision 0125 §6 as
  amended on 2026-12-24), each named. Kept is judged once, in
  `atomos_ci::snapshot::index::unkept`, by the entry in cargo's layout
  holding the version (not the crate's name alone): the deps stage's
  skip, the check and the refresh of what it fetched all ask it.
- **The installed program follows the schedule's code:** it holds the
  files of that code as it was built from them
  (`atomos_ci::schedule::CODE`) -- the readers of other crates it reads a
  checkout with among them: the register's in `atomos-conformance`, the
  pin's in `atomos-toolchain-file` and `atomos-cargo-configuration`, each
  handed over by its crate -- and `schedule code <checkout>` compares them
  with the checkout's, byte for byte -- the files themselves, so no
  digest, date or version stands between -- so that a gate host installs
  the program anew where the line it judges changed them. The driver's
  shared modules and the crates beneath every program of it are not the
  schedule's own; a test holds every path the code takes into another
  crate to that.

The lock handed over with a release (`run advisory-snapshot --adopted
<lock> <release>`) goes: a gate host hands another user's tree as a
directory of its members' manifests (`crates/*/Cargo.toml`) and its
`rust-toolchain.toml`, read as data by the program's one reader of the
declarations (`atomos_conformance::origin`, through `atomos_ci::adopted`),
so that the coordination's own parser of adopted code goes with it.

**Whose program judges a slot's gate** (the coordinator's ruling of
2026-12-25 on the review of block snapshotowner, option (a)): the program
a gate host installs from the live head -- develop, or the newest line QA
has pinned -- never one built from a slot's own tree, which the host's
admin does not build. A line that changes how the declarations are read
is therefore judged by the reader it replaces until it lands, and where
that reader refuses the line's manifests, the gate ends 75, the refusal
said with its cause. Building each slot line's own program (a build per
slot, the admin building a tree it does not own) and letting QA's lines
install from their own pin were weighed and not taken: such a change of
the grammar is rare, the refusal is said, and the admin never builds a
tree it does not own.

## Amendment of 2026-12-26: what both need, written once in a leaf beneath both (M0.296, block sharedleaves)

The owner's "no separate worlds, shared code" (D-20261224-0250) as a
rule, now CONTRIBUTING §5a's "What the driver and the product both
need": a function both the driver and the product need lives in a leaf
this decision names, never twice. This decision forbade the driver to
link the product and moved three functions into leaves itself, but
stated no rule for what came later, and every block since that needed
a row reader, a date, a cache directory or a JSON parser's fault in the
driver wrote its own (QA's audit of the CI's duplicates, findings 7 and
9 to 17; the study cioneworld, R2 and D1 to D6). The copies go, onto
four leaves:

- **`atomos-tsv`**, a new leaf on `thiserror` alone: every table of
  tab-separated values the driver, the rules and the product read --
  a form its reader declares once, by name and in order, each row read
  into the reader's own row type and refused at its line, written by
  the same form; and the repository's lists' declaration and rows
  (CONTRIBUTING §10), moved out of `atomos-conformance`, which reads
  them with it.
- **`atomos-syscall-process`** gains `xdg`, the XDG Base Directory
  places (the cache's and the state's): an absolute `XDG_*_HOME`, else
  under an absolute `HOME`, else refused. The driver's hardware
  captures and trend leave `$XDG_STATE_HOME/atomos/`, atomos's own
  state, for the driver's own `atomos-ci/`, where its history is.
- **`atomos-error`** gains, behind its feature `serde_json`, the one
  saying of what kind a JSON parser's fault is; it stays a leaf of
  nothing by default.
- **`atomos-crc`**, a leaf on nothing, the one CRC-32's, holds the one
  FNV-1a now, with its 128 bits beside its 64, moved out of
  `atomos-cargo`, which hashes the resolved features' inputs with it:
  so that a service of the product (the USB service's device marks, the
  cache's root files) names a thing by it without linking a reader of
  Cargo's files (the owner's one job per crate). 06-checksumleaf names
  the crate for what it holds. `atomos-ci`'s `deps::metadata` is the
  one reader of `cargo metadata`. The calendar is `jiff`'s, the workspace's one library of
  time: the engine's `moment` and the driver's hardware records compute
  no date by hand any more; the driver's release provenance and the
  product's other hand calendars are 30-httpsread's to move (its r64
  addendum).

Not taken here: **SHA-256 in the driver.** The study's way -- a digest
over `atomos-openssl` the driver links -- makes a second dependent of
OpenSSL's binding, which [decision 0261](0261-atomos-openssl-the-one-openssl-boundary.md)
§5 (the owner's) and its rule C-CRYPTO-1 refuse; linking
`atomos-cryptography` instead is what this decision took out of the
driver. The driver's `sha256sum`, coreutils' program as `ci/tools.tsv`
lists it, stays until the owner rules (the block's report, its question
1); no crate of SHA-2 of the driver's own is in the lock.

## Amendment of 2026-12-27: a person's directories in their own leaf (M22.621, block directories)

The XDG Base Directory places leave `atomos-syscall-process` for
`atomos-directories`, a leaf on `thiserror` alone that reads a person's
directories once for every program -- the driver, the command line, the
services and the desktop's programs alike (D-20261226-2153, "each core
technology once"): every base directory and the runtime directory by the
specification's rules, the search lists, and the user directories of
`user-dirs.dirs`. The 2026-12-26 amendment's `xdg` and its callers -- the
driver's index export, hardware captures and trend, history and password
lists' cache, the command line's cache and the configuration's journal
key -- read their places from it, and `xdg` is gone: one reader, as the
amendment of 2026-12-26 asked of every function both sides need. The
order is the coordinator's (ruling on the review of block directories,
2026-12-27, finding 2 (b)): the block widened past its brief to take
`xdg`'s callers once block sharedleaves had landed it. The driver's
captures and trend stay in its own `atomos-ci/`, as before.

## Amendment of 2026-12-27: a JSON fault said by the one JSON (M3.104, block jsonadopt)

serde_json is adopted as `atomos-json`, the one JSON every crate reads
and writes (decision 0007 as amended 2026-12-27), so the saying of what
kind a JSON parser's fault is moves into it: `atomos_json::Error::fault`,
in the same four wordings the 2026-12-26 amendment gave `atomos-error`'s
feature `serde_json`. The feature and its module are gone, and
`atomos-error` is a leaf of nothing again. `ci/owners.tsv` holds
`atomos_json::Error::classify` to its own crate and its tests, as it held serde_json's
to `atomos-error`. The driver and the product still say a fault by one
function, now beside the reader whose fault it is.

## Amendment of 2026-12-28: a manifest and the lock read on TOML's document, apart from what ships (M0.369, block cargoleaf)

A manifest and the lock are read on the `toml` crate's document, which
Cargo reads them with, where a hand-written reading of a part of TOML
stood: any spelling TOML has of a statement is the statement, and what a
reader cannot place is refused by its line, as before. The readers move
out of `atomos-cargo` into `atomos-cargo-workspace`, beside the members
Cargo finds from the workspace's manifest. `atomos-cargo` is linked by
shipped programs -- the image programs' build reads Cargo's configuration
with it, the recipes `cargo tree`'s answer, the recipe runner a directory
source's checksum file -- and none of them reads a manifest or the lock,
so a reading of TOML there would be code they carry and never run, ten
crates of another's in their closure. The coordinator's ruling of
2026-12-28 (neither the closure grown nor a feature giving the crate two
shapes): two crates by what they read. `atomos-cargo-workspace` is linked
by the driver, the repository's rules, `atomos-epoch` -- a build
dependency alone -- and tests, so `toml` stays a crate of the development
tools (`ci/dependencies.tsv`). Cargo's configuration keeps its strict line
reader in `atomos-cargo`, and that is the way decided, not a step (the
coordinator, 2026-12-28): the image programs' build reads it, a shipped
program links no reading of TOML, and the line reader refuses every line it
does not read, so nothing it passes over is read as absent. The `deps`
stage's rule C-CRATES-4 holds it: no program a release ships reaches
`atomos-epoch`, `atomos-cargo-workspace` or `toml`, through whatever crate
between, where `ci/legacy.sh`'s `check_epoch_unshipped` held the first
alone.

## Amendment of 2026-12-28: a process's limits beneath `atomos-syscall`

A process's limits -- `getrlimit`, `setrlimit` and `prlimit`, with
`Resource` and `Rlimit` -- moved from `atomos-syscall` into
`atomos-syscall-process`'s `limit`, the call `prlimit64` and the
`rlimit64` it writes with their SAFETY comments unchanged, so that the
driver sets every test job's soft limit of open descriptors: 1024, the
one systemd starts every service with (`DefaultLimitNOFILE=1024:524288`),
whatever limit the run was started under, so that a lane's gate, the
release lane and a run by hand judge a test alike (`atomos_ci::process`;
[the CI](../ci.md), "Supervision"). atomos-bus' policy tests failed 5 of 10 under
1024 and passed under the 524288 a gate's wrapper gave, which hid the red.
As at the move, `atomos-syscall` hands none of them on (§5d rule 11):
every caller names them in `atomos-syscall-process`, and a crate whose
tests lower a limit depends on it. The count of `unsafe` sites under the
`raw` modules does not change: one call and one `Zeroable` moved, none
added.

## Amendment of 2026-12-29: every fetch of the driver's through the one HTTPS client (block cifetch)

The owner's one HTTP library (D-20261225-0902) and his "each core
technology exists once" (D-20261226-2153) reach the driver: by the
coordinator's ruling of 2026-12-26 (coretech-r1, ruling 12), the driver
links `atomos-https` -- and through it `atomos-http-agent`, `atomos-http`
and `atomos-cryptography`'s TLS -- as leaves beneath it and the product
both, by this decision's own reasoning of 2026-12-26 for what both sides
need (D-20261224-0250). Six invocations of `curl`, each its own --
the lists of compromised passwords' sources, the list of Rust's manifests,
a release's manifest and its signature, the bench's copy of Debian's
archive, and the watch's index, downloads and where a repository answers
from -- become one fetch, `atomos_ci::fetch`, over the one client by two
policies of its register, `atomos_http_agent::policy::DRIVER` (HTTPS
alone, a redirect followed to HTTPS alone, as curl's `--proto-redir =https`
did for one of them and none of the others) and `BENCH_ARCHIVE` (Debian's
archive over plain HTTP, as every build asks it, no redirect). The status,
the address an answer came from after its redirects, a bound of the body
and a time for the whole are each fetch's own; a `404` and a `410` are
answers, told apart from a fetch that failed. The bench's archive reads
each request and writes each answer by `atomos-http`'s server machine,
and a request's range by its one reader, where it read and wrote them by
hand, each socket through `atomos-cryptography`'s `Uninterrupted` within
five minutes of silence (§5d rule 38), where no timeout bounded a client
that said nothing. A fetch is stopped as curl was by its job's end: the
one client hears a stop handed to its request within each step it waits
in -- connecting, the handshake, sending, the answer and the body -- each
wait cut to 50 milliseconds while a stop is held, for every user of the
client (the coordinator's ruling on the review of block cifetch, decision
1 (a)); and since a job killed outright cleans nothing up, the lists'
job removes a fetch an earlier run left, under its lock, before it takes
the sources. The driver starts `curl` nowhere; `ci/tools.tsv` keeps the package
for Vale's installer and the test daemon's oracle groups alone.

**The cost, named.** The table above is the driver's closure, and grows
by nine crates: `atomos-https`, `atomos-http-agent`, `atomos-http`,
`atomos-cryptography`, `atomos-openssl`, `atomos-secret`,
`atomos-syscall`, `atomos-ip-address` and `atomos-uri`. A change of any of
them that does not build stops the driver -- the commit-msg hook among
its users -- as a broken leaf it linked already did; they are foundation
crates, which the whole product builds on, so the driver builds whenever
the one client does. So a commit that leaves `atomos-syscall` or
`atomos-cryptography` broken no longer passes the hook: what the review of
2026-12-21 (finding 3) won is narrowed to the product beyond these nine
(REQ-CI-348), and the hook's test breaks `atomos-journal`,
`atomos-config` and `atomos-engine` where it broke `atomos-syscall` and
`atomos-cryptography` beside `atomos-journal`. The driver now links OpenSSL's libraries through
`atomos-openssl`, which decision 0261 keeps beneath `atomos-cryptography`
alone, and compiles them cold once. This takes back the amendment of
2026-12-26's "linking `atomos-cryptography` ... is what this decision
took out of the driver" for the one client's sake; whether the driver's
`sha256sum` now goes onto `atomos-cryptography`'s digest is that
amendment's open question, the owner's. It takes back as well the
reason the moves of `openat2` and of the replacement's calls into
`atomos-syscall-process` gave -- "the driver links no `atomos-syscall`, so
that it builds while `atomos-syscall` does not": the one client links it,
and the driver with it; the moves stand for their own sake, every caller
replacing a file one way. A machine builds the driver with OpenSSL's
headers and libraries (`libssl-dev`, `ci/tools.tsv`) beside Git, a C
compiler and rustup, which it did not need before: the bootstrap's one
command names the package (`docs/host-tools.md`).
