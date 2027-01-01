# 0213 -- Mutants of a block's own diff in critical code: what they cost, and what they find

**Date:** 2026-12-23
**Question:** Mutation testing runs in no stage, only on the router's VM
([decision 0059](../decisions/0059-the-test-strategy.md); [decision
0259](../decisions/0259-the-test-strategy-requirements-traced-designed-judged.md)
§6, §13: "mutation still runs in no stage"), and a survivor of critical
code is the next task with a red stage-3 run's priority. cargo-mutants'
`--in-diff` tests only the mutants whose spans overlap a unified diff
([mutants.rs, "Testing code changed in a diff"](https://mutants.rs/in-diff.html)).
Run over a block's own diff, restricted to critical code, it would find a
weak test in the block that wrote it rather than on the router. What
would that cost per block, beside stage 2, and what would it have found
in blocks that passed stage 2 and landed? Whether such a job joins a
stage departs from 0059 and is the owner's question; this record gives
the figures.
**Answer:** **The first step is cheap for most blocks and finds real
gaps; its scope must be the critical modules, not whole crates.** Over
eight commits of 2026-12-22 (seven lanes) that changed the five crates
taken as critical here, the diffs gave **0 to 709 mutants; testing them
four at a time against the mutated crate's own tests took 0 to 6,286
processor-seconds and 0 to 33 minutes** on 64-vCPU build VMs that other
lanes' gates loaded (one-minute loads 16 to 266). Seven of the eight
stayed under 1,800 processor-seconds; the eighth, the fold tools'
`atomos-ci` code, is developer tooling that a crate-wide scope swept in.
For comparison, the processor time of stage 2's three test-running steps
was about 11,150 s in [measurement 0133](0133-where-stage-2-s-time-goes.md).
**Of the 29 survivors in the four critical blocks with any (the fold
tools apart), 12 were caught by the tests of the crate that depends on
the mutated one, 5 are equivalent, and 12 are real** -- 8 distinct gaps
in `atomos-vault` and `atomos-ci`, among them a certificate's backdating
and line limit, and a stage history's replay -- **all still open at QA's
line F**. A **second step**, the survivors against the dependents'
tests, is what separates the first and the last of those; it cost 839,
3,584 and 7,971 processor-seconds for the three blocks measured, the last
about seven tenths of stage 2's tests (7,971 of 11,150 s). **Four
defects of method** bear on any such job, in a stage or on the router:
cargo-mutants 27.1.0's baseline and its automatic timeout follow only
the mutated package, even under `--test-package`; its copies leave
`.git` out unless `--copy-vcs=true`, and one `atomos-cli` test needs it;
`/var/tmp` on the build VMs is XFS, on which one `atomos-syscall` test
cannot make its link; and a lane's intermediate commit can be red where
its tip is not.

*Amended 2026-12-31 (diffmutants, its review's first round):* the owner
answered this measurement's question on 2026-12-23 (D-20261223-0803;
[decision 0059](../decisions/0059-the-test-strategy.md) as amended that
day; roadmap M0.220): mutation runs in stage 2 over each commit's lines
of the core with the mutated crate's own tests, in stage 3 over the
whole core, and continuously over every crate, toward 100 %; the
dependents' tests as a second step stay out of it ([`docs/ci.md`,
"Mutation"](../ci.md)). The twelve real survivors were killed on
2026-12-23 (`77c1176b3b6`, criticalsurvivors; REQ-VAULT-13 and 14,
REQ-CI-66 to 68; roadmap M0.10's amendment of that day). The same commit
made the keyring's equivalent guard a type of its own, held by a test of
its own (REQ-SECRETS-1): the empty and partial-block ciphertexts the
guard refuses are now tested, not left to OpenSSL. Of the defects of
method, the second and the third no longer meet the stage: it mutates a
clone of its own in place (`--in-place`), not cargo-mutants' copies, and
`atomos-syscall`'s longest-link test makes its directory in `/dev/shm`.
"Still open" below, and the keyring paragraph's "no test holds on its
own", are the state at QA's line F, `8557aecb0`, when this was measured.

---

## Input

Eight commits of 2026-12-22 that QA landed (ancestors of QA's line F,
`refs/qa/line-f-8557aecb0`), each changing code -- not only comments or
tests -- in one or more of the five crates the brief names as critical:
`atomos-syscall`, `atomos-cryptography`, `atomos-vault`, `atomos-ci` and
`atomos-keyring`. Integrity levels are not yet recorded by path (roadmap
M0.129), so these five crates stand for 0259 §6's critical level: each
holds code whose failure breaches a secret's or an artefact's integrity,
or lets a gate pass that should fail. The first six were picked from
`git log` to cover each crate and a spread of sizes; the independent
review of this record found that they left out the day's largest
critical diff (`f57ffd202`) and the keyring's own first slice
(`73472ece6`), and both were added. sshrotate is the fix commit of the
sshcerts lane, so the eight commits are seven lanes.

| Block | Commit | Subject | Critical diff, lines added | Mutants, critical / whole diff |
| --- | --- | --- | ---: | ---: |
| pam | `7e45caff0` | fix(syscall): the PAM example compiles, and runs on a stack of its own | 24 | 0 / 0 |
| sshrotate | `ba77f2b9a` | fix(ssh): a removed holder rotates the authority at once; true overlap | 314 | 30 / 47 |
| sshcerts | `0fca4a9cf` | feat(ssh): SSH host certificates signed by the project | 1,624 | 112 / 328 |
| deadlines | `cce54a152` | feat(ci): every job the driver starts has a deadline | 3,517 | 123 / 125 |
| peerjudge | `fb4749364` | feat(peer): atomos-peer as the only judge of a caller | 492 | 19 / 188 |
| dmabuf | `e7d9178b1` | feat(graphics): import clients' DMA-BUFs | 307 | 19 / not listed |
| foldtools | `f57ffd202` | feat(ci): the fold tools as project tools, in Rust | 5,188 | 709 / not listed |
| keyring | `73472ece6` | feat(keyring): atomos's own Secret Service, its first slice | 453 | 42 / not listed |

"Lines added" counts the added lines of the critical diff, tests and
comments included, without the `+++` headers; the PAM commit changed a
doc comment's example only, and cargo-mutants mutates no comment. The
whole diff's count is what a scope of every integrity level would have
tested (`--list`, not run).

For each block, at its own commit, on a build VM through `vm-run.sh`:

```sh
git archive "$c" | tar -x -C "$tree"
git diff --no-ext-diff "$c^" "$c" -- crates/atomos-syscall crates/atomos-cryptography \
    crates/atomos-vault crates/atomos-ci crates/atomos-keyring > critical.diff
cd "$tree"
unset CARGO_TARGET_DIR
export CARGO_BUILD_JOBS=16
work=$(mktemp -d /var/tmp/mutants-XXXXXXXX)
systemd-run --user --scope -q --unit="dm-$n-$$" -p MemoryMax=96G -p MemorySwapMax=0 \
    -p OOMPolicy=continue -- \
  env HOME="$home" XDG_CONFIG_HOME="$home/.config" XDG_CACHE_HOME="$home/.cache" \
    XDG_DATA_HOME="$home/.local/share" CARGO_HOME="$CARGO_HOME" RUSTUP_HOME="$RUSTUP_HOME" \
    TMPDIR="$work" \
  cargo mutants --workspace --in-diff ../critical.diff -j 4 --output "$out"
```

as the `mutation` stage of `ci/legacy.sh` runs it (a scope of the user's
own, a home and a temporary directory of the run's own, four mutants at
a time), each mutant tested by its own crate's tests, cargo-mutants'
default. dmabuf ran with `work` under `/tmp` and with
`--cargo-test-arg=--lib --cargo-test-arg=--tests`, for the reasons under
"Defects of method". The diff is taken against the commit's parent and
the mutants made in the commit's tree: `--in-diff` matches the diff's new
side, so a job would take a block's diff against its base and run in the
block's tree. Processor time is the shell's `time` over the whole run,
user plus system, its children included.

Then, for the blocks with survivors in critical code, the survivors
again, against the tests of the mutated crate **and of the crates that
depend on it directly**, after a baseline of exactly those tests run by
hand, since cargo-mutants' own does not (below). For deadlines and
sshcerts in place, one at a time, in a tree made a Git repository:

```sh
git init -q . && git add -A && git commit -q -m tree
cargo test --package atomos-vault --package atomos-cryptography --package atomos-cli \
    --package atomos-config --package atomos-keyring --package atomos-modules \
    --package atomos-node --package atomos-update --package atomos-brake \
    -- --skip every_atomos_a_test_starts_keeps_its_state_in_the_tests_own_directory
cargo mutants --workspace --in-diff ../critical.diff --iterate --in-place --timeout=900 \
    --test-package=atomos-vault --test-package=atomos-cryptography --test-package=atomos-cli \
    --test-package=atomos-config --test-package=atomos-keyring --test-package=atomos-modules \
    --test-package=atomos-node --test-package=atomos-update --test-package=atomos-brake \
    --cargo-test-arg=-- --cargo-test-arg=--skip \
    --cargo-test-arg=every_atomos_a_test_starts_keeps_its_state_in_the_tests_own_directory \
    --output "$out"
```

with `CARGO_BUILD_JOBS=64`; for deadlines the same with
`--test-package=atomos-ci --test-package=atomos-xtask` (`atomos-xtask` is
the one crate that depends on `atomos-ci`), no test skipped and
cargo-mutants' own timeout. For foldtools, four at a time in copies that
keep `.git`: `--iterate --copy-vcs=true -j 4 --timeout=300
--test-package=atomos-ci --test-package=atomos-xtask`. dmabuf's and
keyring's survivors were judged by reading only.

Last, the critical survivors by name at the lane base, QA's line F
`8557aecb0`, in place in a Git-initialised tree after a green baseline of
the same tests, with `TMPDIR` under `/tmp`:

```sh
cargo mutants --workspace --in-place --file crates/atomos-ci/src/deadline.rs \
    --file crates/atomos-ci/src/run.rs --test-package atomos-ci --test-package atomos-xtask \
    --timeout 600 --re 'replace > with >= in drawn$|replace && with \|\| in replay$|replace > with >= in replay$|replace \|\| with && in execute$|replace == with != in execute$'
cargo mutants --workspace --in-place --file crates/atomos-vault/src/ssh/certificate.rs \
    --test-package atomos-vault --timeout 300 \
    --re 'replace \* with [+/]$|replace > with >= in HostCertificate::read$'
```

## Hardware

Azure build VMs atomos-build, -build2, -build5, -build12 and -build13:
each 64 vCPUs of an AMD EPYC 9V45, 251 GiB (atomos-build 125 GiB), Debian
13 with Linux 6.12.122+deb13-cloud-amd64; `/srv/work` and `/var/tmp` on
one XFS file system over an md RAID of the VMs' local NVMe disks, `/tmp`
a tmpfs. cargo-mutants 27.1.0, Rust 1.100.1. Other lanes' gates ran
beside every run; the one-minute load averages at each run's start and
end are in the table, so the wall times are a busy machine's and
processor time is the figure to compare.

## Raw numbers

### The first step: the mutated crate's own tests

| Block | VM, load start -> end | Mutants | Caught | Missed | Timed out | Unviable | Wall | Processor | Baseline build + test |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| pam | -- | 0 | -- | -- | -- | -- | 0 s | 0 s | none needed |
| sshrotate | build13, 125 -> 266 | 30 | 27 | 0 | 2 | 1 | 195 s | 892 s | 13 s + 14 s |
| sshcerts | build12, 44 -> 84 | 112 | 74 | 4 | 0 | 34 | 254 s | 1,707 s | 14 s + 12 s |
| deadlines | build2, 59 -> 41 | 123 | 83 | 20 | 4 | 16 | 838 s | 1,797 s | 21 s + 41 s |
| peerjudge | build, 84 -> 104 | 19 | 16 | 0 | 0 | 3 | 123 s | 817 s | 24 s + 16 s |
| dmabuf | build5, 53 -> 129 | 19 | 13 | 4 | 0 | 2 | 60 s | 235 s | 11 s + 3 s |
| foldtools | build12, 36 -> 31 | 709 | 531 | 124 | 8 | 46 | 1,982 s | 6,286 s | 9 s + 10 s |
| keyring | build5, 20 -> 16 | 42 | 24 | 1 | 0 | 17 | 37 s | 270 s | 7 s + 1 s |
| **All** | | **1,054** | **768** | **153** | **14** | **119** | | **12,004 s** | |

The lanes' own stage 2 (`contract clippy docbuild coverage affected`)
took, in their green runs on the build VMs (vm-gate.sh's "exited 0
after" lines in the lanes' gate logs): sshcerts 1,324 to 1,795 s (the
sshrotate fix is that lane's), cijobdeadlines 901 to 938 s, peerjudge
1,606 to 2,888 s, dmabuf 1,562 s, foldtools 2,345 to 3,174 s,
secretservice (keyring) 1,282 s, stage2kinds (pam) 1,653 to 2,346 s.

### The second step: the survivors against the dependents' tests

| Block | Tests | Baseline, by hand | Retried | Caught | Still missed | Timed out | Wall | Processor |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| deadlines | `atomos-ci`, `atomos-xtask` | green, 97 s, 176 s processor | 24 | 12 | 8 | 4 | 2,238 s | 839 s |
| sshcerts | `atomos-vault`, `atomos-cryptography` and the vault's 7 direct dependents | green, 445 to 591 s, 1,804 to 2,020 s processor, one test skipped (below) | 4 | 0 | 4 | 0 | 2,314 s | 7,971 s |
| foldtools | `atomos-ci`, `atomos-xtask`, copies with `.git` | green, 48 s, 114 s processor | 132 | 90 | 34 | 8 | 1,532 s | 3,584 s |

`--iterate` retries the timeouts too: deadlines' four timed out again at
205 s each, 820 s of its 2,238. sshcerts' mutants took 471 to 620 s of
tests each.

### The survivors at the lane base

At `8557aecb0` every critical survivor of the second step survives
again: deadlines' eight (the lines moved: `deadline.rs` 470, 475 and 477
are 475, 480 and 482 there, `run.rs` 254 is 257), each after 102 to
111 s of tests, and sshcerts' four, after 10 to 16 s. The deadlines
run's pattern also matched three mutants of `execute` outside the
block's diff (`run.rs:272` twice, `:296`); the first of them timed out
at 600 s, and the run was stopped there, the other two untested.

## Each survivor, read

Each survivor was read in the block's tree against what the code is for.
"Real" means a test could tell the mutant from the code; "equivalent"
that no input can.

**sshcerts** (`crates/atomos-vault/src/ssh/certificate.rs`), all four
**real**, with the dependents' tests too:

- `:61 replace * with +` and `replace * with /` in `BACKDATED = 60 * 60`:
  a certificate is valid from an hour before it is issued, "so that a
  client whose clock is behind the build's still takes it". No test holds
  a certificate's start to its issue time less an hour; two minutes or
  one second pass as well. The tests compute with the constant itself, so
  they cannot tell its value.
- `:65 replace * with +` in `LONGEST = 64 * 1024`, and `:184 replace >
  with >=` in `HostCertificate::read`: the line limit's value and its
  boundary. No test reads a line of exactly the limit and one byte over
  (0259 §6: critical code takes three-value boundaries).

**deadlines** (`crates/atomos-ci`), after the dependents' tests:

- Caught by `atomos-xtask`'s tests, not by `atomos-ci`'s own (12): every
  entry of `task.rs` (`main`, `usage`, `pipeline`, `deadlines`,
  `replayed`, its sum and its verdict), `Replay::passed_ended`'s filter,
  and `run.rs`'s `stop_overdue`. These are the commands `cargo xtask ci`
  runs, tested through the binary the other crate builds.
- `deadline.rs:470 replace && with ||` in `replay`: a history row of a
  negative or infinite duration is replayed instead of passed over. No
  test feeds the replay a row outside the valid partition. **Real.**
- `deadline.rs:475 replace > with >=` in `replay`: a run that took exactly
  its deadline counts as ended. The boundary is the deadline rule's own
  (measurement 0194) and untested. **Real.**
- `deadline.rs:477 replace && with ||` in `replay`: a failed run's room
  below its deadline is counted in the least room a stage had. **Real.**
- `deadline.rs:230 replace > with >=` in `drawn`: at a measured time
  equal to the ceiling, the deadline is the same and its stated basis
  differs (`hung` for `measured`). **Real**, a boundary of what the run
  says.
- `run.rs:254 replace || with &&` and `replace == with !=` in `execute`:
  a failed job is shown done in the run's route, or every job that passed
  shown failed; the run's exit status stays right. **Real**: what a gate
  shows of a failure is part of its verdict to whoever reads it.
- `deadline.rs:224 replace > with >=` in `drawn`: where `3 x ended` equals
  the ceiling, both branches give the ceiling as long as the ceiling is a
  whole number of seconds; with a fractional ceiling they differ. Every
  ceiling the workspace defines is whole hours, but `Bounds` is public and
  a test can make one. **Real** by the definition above, reachable only by
  an input the workspace never makes.
- `deadline.rs:477 replace > with >=` in `replay`: a passed run of zero
  seconds gives an infinite room, which the least room never takes once a
  finite one is there. Reachable only for a stage whose every passed run
  took zero seconds. **Real** by the definition, as the one before.
- The four timeouts, `Started::hold_to` and `supervised` made to return
  `Ok(())` and the two `!` deleted in `hold_to`: no deadline is enforced,
  so the tests that wait for a job to be ended past its deadline wait for
  ever. Genuine detections, but by a hang that costs 205 s each, twice;
  a test that bounds its own wait and fails would catch them at once.
  cargo-mutants and the `mutation` stage count a timeout as caught;
  M0.133's score counts it against the module.

**dmabuf** (`crates/atomos-syscall`), all four **equivalent**: `| with ^`
in `length` (`AtFlags::EMPTY_PATH | AtFlags::STATX_DONT_SYNC`) and three
in `UDMABUF_CREATE`'s ioctl number, `(1 << 30) | (size << 16) | (0x75 <<
8) | 0x42`: disjoint bit fields, where or and exclusive or are one.

**keyring** (`crates/atomos-cryptography/src/secret_service.rs:219`,
`replace || with &&` in `TransferKey::decrypt`): the guard `iv.len() !=
IV || sealed.is_empty() || !sealed.len().is_multiple_of(IV)` loses its
refusal of an empty or partial-block ciphertext, which OpenSSL's CBC
decryption then refuses at its final block, as `Undecrypted` too.
**Equivalent** in what the function returns, given OpenSSL's contract;
the guard is a defence in depth that no test holds on its own.

**sshrotate**: its two timeouts are genuine detections. `closed` adds the
position after every `*` of a glob pattern until none is new; `== with
!=` and `&& with ||` add one after every position that is not a `*`, so
the set grows without end.

**foldtools** (`crates/atomos-ci/src/{bless.rs, fold/*}` and four of
`task.rs`): 124 survivors, 42 in `fold/check.rs`, 39 in `bless.rs`, 16
in `fold/mod.rs`, 10 in `fold/diff.rs`, 5 in `fold/locks.rs`, the rest
in `fold/rows.rs` and `task.rs`. Three read: `bless.rs:84` and
`fold/mod.rs:114`, a command line's flag guard made `true`
(`read_command`), and `fold/check.rs:498`, `texts` made to return a map
of one empty entry -- the command lines are tested through
`atomos-xtask`'s `tests/fold.rs`, as deadlines' were. Against
`atomos-xtask`'s tests too, 90 of the 132 retried (the 124 and the 8
timeouts) were caught, `bless.rs:84` and `fold/check.rs:498` among them;
34 survive and the 8 time out again. Of the three read, `fold/mod.rs:114`
survives: `check <commit> <flag> <onto>` takes any flag in the middle for
`--onto`, and no test gives it another. **Real**, in a developer's tool,
which 0259 §6 would rank minor or major, not critical: these survivors
show what a crate-wide scope sweeps in, and are not counted below.

Over the four critical blocks with survivors, sshcerts, deadlines, dmabuf
and keyring: 29 survivors, 12 caught by the dependents' tests, 5
equivalent, 12 real. The 12 real are 8 distinct gaps, each closed by a
test that kills every mutant listed with it (each was, on 2026-12-23:
the amendment above):

| Gap | What no test pins | Its mutants |
| --- | --- | --- |
| 1 | `BACKDATED`: a certificate valid from an hour before its issue | `certificate.rs:61` `replace * with +`, `replace * with /` |
| 2 | `LONGEST`: the line limit's value | `certificate.rs:65` `replace * with +` |
| 3 | The line limit's boundary in `HostCertificate::read` | `certificate.rs:184` `replace > with >=` |
| 4 | `drawn` where its compared quantity equals the ceiling: the stated basis, and the deadline under a fractional ceiling | `deadline.rs:224` and `:230` `replace > with >=` |
| 5 | `replay`'s rows outside the valid partition (negative or infinite durations) | `deadline.rs:470` `replace && with \|\|` |
| 6 | `replay`'s deadline boundary: a run of exactly its deadline | `deadline.rs:475` `replace > with >=` |
| 7 | `replay`'s least room: a failed run counted, and a passed run of zero seconds | `deadline.rs:477` `replace && with \|\|`, `replace > with >=` |
| 8 | `execute`'s route of a failed or cancelled job | `run.rs:254` `replace \|\| with &&`, `replace == with !=` |

## Defects of method

1. **cargo-mutants 27.1.0's baseline ignores `--test-package`.** The
   unmutated baseline ran `cargo test --package=atomos-vault` alone while
   every mutant ran the tests of nine packages, and the automatic timeout
   was drawn from that baseline: 59 s, where the nine packages' tests take
   8 to 10 minutes. The first retry of sshcerts' four survivors therefore
   reported four catches -- each a test of `atomos-cli` failing without
   any mutant (2. below) -- and the second four timeouts; with a green
   baseline run by hand and `--timeout=900`, four survivors. A job must
   run its own baseline over exactly its test set, refuse to start on a
   red one, and set `--timeout` from it.
2. **Without `.git`, one `atomos-cli` test fails.**
   `git_signing::tests::a_worktree_s_configuration_is_its_repository_s`
   asserts that the crate's own directory lies in a Git repository. The
   trees here were `git archive` extracts, and cargo-mutants copies a tree
   without `.git` unless `--copy-vcs=true` is given, so the test failed
   both ways; it fails in any checkout that is not a Git one (a source
   archive, a Debian source package). The second step ran in place in a
   tree made a repository, and foldtools' in copies with
   `--copy-vcs=true`. The test's dependence on its surroundings is a
   hermeticity defect of its own; a job in a Git checkout passes
   `--copy-vcs=true`. The router's `mutation` stage runs `--workspace`
   over every file without it: any of its runs whose baseline reaches
   `atomos-cli` meets this test.
3. **`/var/tmp` on the build VMs is XFS**, whose symbolic links hold at
   most 1,024 bytes. `atomos-syscall`'s
   `fs::tests::a_target_of_the_longest_path_is_read_whole` makes one of
   `PATH_MAX - 1` bytes in its temporary directory and failed there with
   `ENAMETOOLONG` (`linked: Errno(36)`), so dmabuf's first baseline
   failed before any mutant. The `mutation` stage puts the mutants'
   `TMPDIR` under `/var/tmp` by design, so it cannot run
   `atomos-syscall`'s tests on a build VM as it stands; the test depends
   on the file system its temporary directory happens to be on.
4. **A commit can be red where its lane's tip is not.** At `e7d9178b1`
   the doc example of `crates/atomos-syscall/src/pam.rs` did not compile
   (doc tests joined stage 2 later, `6247ecb9d`; `7e45caff0` mended the
   example). At `0fca4a9cf`, `atomos-cli`'s
   `every_atomos_a_test_starts_keeps_its_state_in_the_tests_own_directory`
   fails on the commit's own `tests/ssh_hosts.rs`, which the lane's next
   commit, `ba77f2b9a`, mends; stage 2 gated the lane's tip. A job over a
   block takes the lane's whole diff against its base, at its tip.

## What it decides

What the figures imply for a job over a block's diff, wherever it runs;
whether it runs in stage 2 is the owner's (0059), and a processor-time
bound looser than measured is the owner's grant (0279 §4).

- **The first step is cheap where the scope is critical code.** Seven
  of eight blocks took at most 1,797 processor-seconds and 14 minutes,
  four at a time, against the 11,150 s of stage 2's test steps; the
  eighth, 6,286 s and 33 minutes, was developer tooling a crate-wide
  scope swept in. The scope must be the critical modules that M0.129
  records by path, not a list of crates.
- **The second step is what tells a gap from a test elsewhere, and it is
  dear where a crate has many dependents.** Retrying the survivors
  against the direct dependents' tests caught 12 of deadlines' 20, at 839
  processor-seconds, 90 of foldtools' 132, at 3,584, and none of
  sshcerts' 4, at 7,971 -- about 2,000 processor-seconds and 10 minutes
  a mutant for the vault's nine packages. Its cost grows with the
  survivors, not with the diff, so a bound on it is a bound per survivor
  times the survivors.
- **Equivalent mutants are few and of known kinds** (5 of 29): disjoint
  bit fields, and a guard before a library that refuses the same input.
  `.cargo/mutants.toml` holds such cases with a reason each, by name;
  excluding one of two mutants of one name at different places (such as
  `drawn`'s two `>` boundaries above) needs an entry anchored by its
  column, as the file's `sandbox/tree.rs` entry is.
- **The gaps were open.** Every real survivor survived again at QA's
  line F. The router's mutation had finished no run since 2026-12-13
  (M0.10 at 0 %), so nothing else would have found them; they were
  closed the next day (the amendment above).

## What is not measured here

- Such a job inside stage 2, beside its other jobs: these runs were each
  alone in their unit, on VMs other lanes loaded.
- The second step four at a time in copies for the vault's dependents
  (foldtools' ran so, with `--copy-vcs=true`), and `--copy-target=true`,
  which would start each copy from the tree's warm build.
- Blocks of other crates, and the mutants of every integrity level (the
  whole diffs' counts are listed, not run).
