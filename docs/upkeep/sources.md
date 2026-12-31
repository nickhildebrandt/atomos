# Sources: what atomos takes from outside

The runbook of the kind *source* ([decision
0412](../decisions/0412-upkeep-the-record-beside-every-part-one-watch-one-runbook-per-kind.md),
[the maintainers' part](README.md)): every recipe of the base line,
every adopted, ported and generated crate, every crate of the two locks,
the Rust toolchain and the base line's own, the data sets, the makers'
finished images and the CI's host tools. Every component follows the
newest stable version with its fixes -- watched, built, all of atomos
tested, migrated where needed, released (D-20261224-0130-2); where its
project offers a long-term series, that series (D-20261223-0713); minor
versions and security fixes are taken automatically and never wait for an
atomos release (D-20261222-2140).

## Trigger

- **A newer release** of an upstream a crate follows, as its manifest's
  `[package.metadata.atomos.origin]` declares it -- a crates.io release, a
  Git tag, or the commits after a Git commit that change a file followed
  -- said as a work item by the job `upstream-watch` (opened once, raised,
  overdue, closed or withdrawn, in its journal).
- **A crate of either lock** whose newest release is past the intake's
  week, said by the same job; a pinned release its upstream yanked fails
  the `deps` stage at once (`yanked = "deny"` in `deny.toml`).
- **An advisory**: a new RustSec advisory in the snapshot stages 1 and 2
  judge against (`cargo-deny`; for adopted code `cargo xtask __adopted
  advisories . <report.json>` over cargo audit's report on the lock
  `cargo xtask __adopted lock .` writes), or a
  change in a followed file or changelog that speaks of security
  (measurement 0178), which makes the item urgent.
- **A new stable Rust release**, as the machine's toolchain snapshot says
  it: due a week after it came out (CONTRIBUTING §2).
- **A newer release of a recipe's project** (`watch:` of each recipe in
  `crates/atomos-base-line/data/recipes/`), of the base line's toolchain
  (`crates/atomos-base-line/data/toolchain.yaml`), of a data set (the
  release a row of `ci/generated.tsv` names by `source:`), or of firmware:
  read by nothing today; the block watchall makes them items.
- **A series' end** a year ahead, and **an upstream gone quiet** -- no
  release for a year and an advisory open: date items of the block
  watchall.
- **A defect of an upstream found by us**: proven three times to be the
  upstream's, unreported, unmended in every newer version, with a mend
  (D-20261227-1526-35).
- **A fix without an advisory** in a library a shipped program links:
  a fix merged upstream since the locked version -- a panic, a bound, a
  parser's change -- that neither a release nor an advisory names
  (CONTRIBUTING C-UPKEEP-1; archreview-r80 R80-2): read by nothing today;
  roadmap M0.705 (the block fixesread) makes them items.

## Roles

- **The watch**, the scheduled job `upstream-watch`, daily on the router's
  VM: finds, dates and says the item; it changes nothing.
- **The roll** (the block autoroll, not built): carries out an item of a
  part whose record says `update: automatic`.
- **A lane**: carries out an item as a brief -- every item today -- and
  takes it through stage 1 and stage 2.
- **The coordinator**: turns an item into a brief with this page's steps
  and the record's points, sets its order (D-20261227-1555-2), and asks
  the owner where a decision says so.
- **QA**: folds the change onto its line, runs stage 2 in a clean tree,
  moves `develop`, and runs stage 3.
- **The owner**: decides a hole that is exploited and has no fix
  (D-20261223-0556-4), and sends a report to an upstream that we prepared
  (D-20261227-1526-35).

## Before

1. Read the item: the part, the version found, the day it came out, its
   due day and deadline, and whether it is urgent.
2. Read the part's record: a crate's `[package.metadata.atomos.origin]`
   (`kind`, and per upstream `name`, `source`, `version`, `follows`,
   `checksum`) and its `ATTRIBUTION.md`; a recipe's `version`, `tag`,
   `released`, `source` (its `url`, `sha256`, `size` and `signature` with
   its pinned key's `sha256`), `watch` and `limited_by`; a lock's entry.
3. Read what the upstream says of the release: its notes or changelog,
   its advisories, and its difference from what is followed; for a
   library a shipped program links, also its fixes merged since the
   locked version -- a panic, a bound, a parser's change -- read in its
   history, since the `deps` stage knows a defect of a locked version only
   by its advisory, and a remote panic so found is a proven security
   defect once a run shows it (CONTRIBUTING C-UPKEEP-1).
4. Search every decision on the part before choosing (D-20261227-1526-7):
   [the records](../decisions/README.md), [the settled
   questions](../QUESTIONS.md), CONTRIBUTING §4 and §5d rule 47.
5. Read what the update must mind: a ceiling (the kernel by OpenZFS's
   `Linux-Maximum`, the recipe's `limited_by`), an ABI floor (the host
   program's glibc floor, D-20261223-2358), a group updated together
   (Mesa with LLVM), a stored format and its migration ([the
   migrations](../build/migrations.md)), an interface it carries
   ([interfaces.md](interfaces.md)).
6. For a new series (a kernel longterm, an OpenSSL LTS, a PostgreSQL major,
   a GNOME or Mesa series, a Rust edition): the old series' end, which
   becomes a date item a year ahead.

## Steps

### A crate of either lock

1. Update it alone, in each lock that holds it: `cargo update -p <crate>
   --precise <version>`, and for the fuzz targets' lock `cargo update
   --manifest-path fuzz/Cargo.toml -p <crate> --precise <version>`; a
   dependency's update is a commit of its own (CONTRIBUTING §2, §4).
2. Where the crate is a direct dependency, its row of
   `ci/dependencies.tsv` judges the locked version (C-DEPS-1): change its
   judged version and its health, then `cargo xtask build generated
   dependencies` writes [the dependency tables](../dependencies.md).
3. Read the diff of both locks: every package the update adds is a
   dependency change with its reason (CONTRIBUTING §4).
4. `cargo check --locked --all-targets`, then the gates (Checks after).

### An adopted crate

1. Read the upstream's difference between the version followed and the
   new one, file by file, through `ATTRIBUTION.md`'s `## Files`, which
   names each upstream file and the file that follows it, and its
   `## Names`, which names each item whose name the crate changed; the
   watch's work item quotes the lines upstream's diff removes and adds in
   each file followed and names the files and items that follow it
   (CONTRIBUTING §5d rule 47).
2. Take or decline each change, with its reason in `ATTRIBUTION.md` -- a
   change taken beyond the version followed a line of `## Changes taken`,
   a mend of upstream's logic said forwarded, not forwarded or not needed
   in its line of `## Files`; a change taken is written as atomos writes,
   optimised again (adopted code is ours, and always optimised: Q-596,
   D-20261226-1648) and held to every rule.
3. Raise the manifest's `version`, `follows` and `checksum`, and
   `ci/adopted/<upstream>.sha256` and `.units` with it; C-ORIGIN-1 holds
   the three to each other. A crates.io upstream's release followed, and a
   Git upstream's release `published`, is a pin of the tree: `cargo xtask
   build generated pins` writes `ci/pins.tsv` again, which C-PINS-1 holds
   to the manifests.
4. Test the crate in full, every target (D-20261225-0414-8: code adopted
   into the repository is tested in full); a parser changed is fuzzed:
   `cd fuzz && cargo build --locked`, its targets run on a build VM.

### A generated crate or file

1. Run the command `ci/generated.tsv` names for its files: `cargo xtask
   build generated <name>`, or for a table of a published source its generator
   with the new release, and raise the row's `source:` to it.
2. `cargo xtask validate generated <name>` passes, and the generated file
   names the release beside its table (§5d rule 7).

### A recipe of the base line

1. Raise the recipe's `version`, `tag` and `released`, and its `source`:
   `url`, `sha256` and `size` of the release's file, and its signature's
   `url`; a key changed upstream is a new file in
   `crates/atomos-base-line/data/keys/` with its `sha256` in the recipe
   (a changed signing key is always a person's: the intake's rule 6).
2. Check the ceiling before a kernel's new series (`limited_by:
   openzfs`): a series above OpenZFS's `Linux-Maximum` waits for it, and
   a severe fix above it is a person's with an alarm each day.
3. Build and test the line as its recipes' page says ([the
   recipes](../build/recipes.md)); the bump from an item, the reverse
   closure rebuilt and tested and the emergency wave are the block
   patchpipeline's (roadmap M24.12), not built.

### A source pinned at a commit before its release

One source is: edk2, which atomos's OVMF is built from
(`crates/atomos-modules/src/ovmf.rs`), at the main branch's commit
`60c71ec6935d309e7fb85b0ec2342cc44046840a`, by decision 0300 §1's
exception of 2026-12-30 (the coordinator's ruling D-20261229-1353-2):
the three commits of edk2's PR #13164, `e49e1842c3`, `48a80b65d6` and
`60c71ec693`, which resend a start-up IPI a processor missed, are in no
release yet.

1. **Watch for edk2-stable202702**, the first tag due to hold all three
   (February 2027): edk2's tags at <https://github.com/tianocore/edk2/tags>;
   a tag holds them when each of the three hashes is its ancestor.
2. Then move the module to that tag: `VERSION` and edk2's pin (its
   archive, tree and content, proven as the module's documentation
   says), each submodule's pin at the commit the tag's tree names, and
   the citations of the recipe (`atomos_modulekit::recipes::Ovmf`) read
   again at the tag; build the sysroot anew and write its pins
   (`cargo xtask sysroot update`) and test as every pin change is.
3. The exception ends with that move: decision 0300 §1's amendment
   stays as history, and this section goes.

### The Rust toolchain

The move from 1.100.1 to 1.101.0 on 2026-12-24 made this procedure; the
steps the block snapshotsigned makes needless are marked.

1. **The night before the release**, a lane prepares the pin: the commit
   that changes `rust-toolchain.toml`'s `channel`, the workspace's
   `rust-version` in `Cargo.toml`, and what the release forces besides --
   the locks written anew without moving a package, the resolved features
   (`cargo xtask build features` writes
   `crates/atomos-epoch/data/resolved-features.tsv`), Clippy's
   configuration, the coverage's gaps, the tree's pins (`cargo xtask
   build generated pins` writes `ci/pins.tsv`) (CONTRIBUTING §2, `FORCED`). A lint
   the new release brings is mended in commits of their own on the line
   before the pin, so that the pin's commit holds nothing else; its type
   is `build`, its subject names the release, its body says why.
2. **The candidate is tried the same night** on a build VM kept for it:
   the candidate toolchain Rust publishes before the release, installed
   in a toolchain home of the trial's own after its signature and the
   hashes of its components were checked; `develop` with the pin through
   the feature tier (`cargo xtask test`), the effect stage,
   the fuzz targets' build and the address sanitizer's run; the trial's
   directories removed by their paths afterwards. *This trial by hand is
   a stopgap (2026-12-23), ended by the block rustrelease: a job of the
   driver then reads the signed candidate and runs the tree under it in a
   toolchain home of its own.*
3. **Before the release**, the toolchain snapshot's timers are stopped on
   every machine that runs stages 1 and 2 (`systemctl --user stop
   atomos-toolchain-snapshot.timer`), after their last run that still
   saw the old release: the snapshot's fetch verifies nothing on
   `develop` and would take the new release by itself. *The block
   snapshotsigned makes the fetch verify the manifest by its signature;
   once it lands this step and step 5's refresh by hand go, and the
   refresh is the job's own.*
4. **At the release**, its manifest's signature is checked against Rust's
   release key, whose fingerprint the engine pins
   (`crates/atomos-engine/src/programs/toolchain.rs`), and each
   component's hash is held to the candidate's of step 2. *Today by hand,
   with a verifier that is no tool of `ci/tools.tsv` (2026-12-24: `sqv`):
   a hand step that goes when the block snapshotsigned lands (the refresh
   checks the signature with atomos's own OpenPGP reader) and the block
   rustrelease compares the hashes in its one act.*
5. **Then the snapshot is refreshed** on each machine that runs stages 1
   and 2 (`cargo xtask schedule run toolchain-snapshot`), its timer
   started again, and `cargo xtask validate schedule toolchain-snapshot`
   run; a machine that restarts brings its timer back, and is checked
   again. Only then does a tree pinned to the new release run there, since
   the gate tools install a tree's pinned toolchain by themselves.
6. **The pin lands first and alone** on `develop`: its stage 2 and the
   effect stage end 0 on the very commit; a red only by a cause proven
   foreign, with its capture, is the coordinator's to judge.
7. **After the landing** every line and lane moves onto the pin and runs
   `cargo xtask build features`; the new release's Clippy judges
   them. A tree still on the old release may finish the stages it runs
   until its machine's snapshot of the old release is older than a day,
   after which its `contract` stage is red; no stage 2 is started on it in
   the last hours before that.
8. **The router's VM** rebuilds the fuzzing runtime for the new release
   (`cargo afl config --build`) before its next campaign.
9. **The base line's toolchain** (`crates/atomos-base-line/data/toolchain.yaml`,
   LLVM and Clang from their official releases) is a source of its own,
   taken as a recipe is; the watch reads it once the block watchall lands.

### A new series

1. The intake takes a new series of a project that maintains its series
   no sooner than 56 days after it opened (`atomos_intake::rule`): the
   item becomes a brief then, never by the roll.
2. The brief reads every `mind` point (Before, 5), and changes what the
   series changes: a configuration's keys through
   [interfaces.md](interfaces.md), a stored format through its migration,
   a ceiling, a group updated together.
3. The old series' end is written as a date item a year ahead, so that
   the move is never forced by it.

### An upstream gone quiet

1. Read the coretech map and the decisions on the part: adopt it, replace
   it by a part atomos has, or keep it -- each building block once
   (D-20261226-2153).
2. The choice is a block of its own, with its record.

### A defect of an upstream found by us

1. Prove it three times to be the upstream's, against its newest
   version, unreported and unmended there, and write the mend.
2. Prepare the report for the owner to send, by e-mail or on the
   upstream's tracker as the upstream asks (D-20261227-1526-35); atomos
   reports nothing itself, and mends it in its own code meanwhile.

### The security path

A fix is an ordinary atomos update: no delegated signing role and no
second key, and the way is quick (D-20261222-2237).

1. **Match**: the advisory names the part by its identity (a crates.io
   name and version range today; OSV's Git ranges and the base line's
   feeds are the block basefeed's, roadmap M24.10).
2. **Urgent item**: a fix of an advisory that a source other than the
   project rates severe -- KEV, NVD, or a numbering authority not the
   project's own -- is due at once (the intake's rule 2,
   `atomos_intake::rule`), skipping the waiting alone; one the project
   alone rates severe waits its week. An item that speaks of security --
   the project's own word -- is urgent, opened the day it is found, and
   its release is due as every release, its deadline two days after that
   (`URGENT_DAYS` of `atomos_watch::items`; decision 0125's amendment
   of 2026-12-30); it is to be read within two days of the day it is
   found (`READ_DAYS`), `cargo xtask component confirm` saying it read,
   and one unread past that day is said once, `READ-OVERDUE`.
3. **Not affected?** A statement that atomos is not affected is written as
   a VEX statement (decision 0281); a supplier's "not affected" only
   proposes it, and a person confirms it with one line (D-20261222-2027;
   the form is the block securityvex's).
4. **Carry it out** as the part's case above, through the gates, the
   waves (roadmap M24.12, not built) and a release -- the intake's verdict
   marks nothing on the version; what reaches machines is what the owner
   signs into the release index (D-20261229-2350-5) --
   ([releases.md](releases.md)); machines take it automatically (Q-620).
5. **Exploited, and no fix released**: the owner is asked each time
   (D-20261223-0556-4); nothing is switched off by itself.
6. **A weakness not yet public** -- reported to atomos ([the security
   policy](../../SECURITY.md)), or told to it by an upstream before its
   disclosure -- is mended on a branch under `embargo/`, which the public
   mirror never publishes, nor anything that reaches it, and lands with its
   advisory on the date agreed with the reporter or set by the upstream
   ([releases.md](releases.md#a-reported-weakness)).
7. **A drill twice a year**: an advisory planted on a part kept for the
   drill is taken through to a signed release of a drill line and timed
   (the block releasegate).

## Checks after

- `cargo check --locked --all-targets`, then stage 1 and stage 2
  (`cargo xtask validate`, `cargo xtask test`), each exit 0 on the
  tree; a check that changed a lock is red (`--locked`).
- The `deps` stage: the licences and advisories over both locks
  (cargo-deny, cargo-audit), the dependency rows (C-DEPS-1), the
  declarations of origin (C-ORIGIN-1).
- `cargo xtask __adopted unjudged . <index>` (`<index>` the advisory
  snapshot's registry) names, version by version, what the
  advisory snapshot could not judge: each is a skip, never a pass.
- For a parser changed: `cd fuzz && cargo build --locked`, and its
  targets run.
- For the toolchain: `cargo xtask validate fold --onto <stack> <commit>` at
  the landing, the release tier's `contract` in stage 3.
- The watch closes the item at its next run, when the version followed is
  the one found.

## Automatic or a person's

| What | Today | Once built |
| --- | --- | --- |
| finding a newer release, a yanked crate, a security change | automatic, for adopted and generated crates and both locks | automatic for every source (watchall) |
| an advisory of a lock's crate | automatic, in stages 1 and 2 | automatic for the base line too (basefeed) |
| carrying out a point release | a lane's, from a brief | the roll's, for parts marked `automatic` (autoroll) |
| a new series, adopted code with conflicts, a signature that did not hold, a part marked `manual` | a lane's, from a brief | the same |
| an exploited hole without a fix; a report to an upstream | the owner's | the same |

## Undo

A source's update is a commit of its own, reverted alone: the revert
restores the version, the locks and the records together, and the gates
judge the revert as any change. On a machine the A/B slot falls back to
the version before (decision 0067). An update that changes a stored
format or a pool's features is one-way where its record says so, and is
taken only with its migration proven ([the
migrations](../build/migrations.md)).

## Records written

- the locks, and `ci/dependencies.tsv` with
  [the dependency tables](../dependencies.md) generated from it;
- a crate's origin, `ATTRIBUTION.md` and `ci/adopted/<upstream>.sha256`
  and `.units`;
- a recipe's version, source, signature and key;
- a generated file and its row's `source:` in `ci/generated.tsv`;
- for the toolchain: `rust-toolchain.toml`, `Cargo.toml`'s
  `rust-version`, `crates/atomos-epoch/data/resolved-features.tsv`;
- an advisory cleared: a row of `ci/adopted-advisories.tsv` (`taken` or
  `absent`), or a VEX statement;
- a defect that escaped its stage: an entry of [the escape
  ledger](../escapes.md).

## Signs of failure

- The watch's run fails: a source it could not read for two days is
  stale (decision 0147); its journal names the source and the day it was
  last read.
- An item falls overdue: the journal says it once, with its deadline.
- Stages 1 and 2 fail on an advisory, or on a snapshot older than a day:
  the advisory snapshot's timer has stopped (`cargo xtask validate
  schedule advisory-snapshot`).
- `cargo xtask validate fold` says the pin "must have moved" by a day: the
  toolchain is due.
- A gate machine's toolchain snapshot names the new release before the
  pin moved: its timer ran by itself (step 3 of the toolchain).
- C-ORIGIN-1 fails: the manifest, `ci/adopted/<upstream>.sha256` and its
  `.units` do not hold to each other, or a unit is not recorded.
- `cargo xtask component verify --upstream <upstream> --checksums
  <release.sha256>` says `FAIL`: a kept file is not as the upstream has it
  at that release (`sha256sum` over the upstream's tree writes
  `<release.sha256>`); the upstream watch holds the same files to each
  release.

## Deadlines

- A release of the series followed: due a week after it came out; a new
  series of a project that maintains its series: no sooner than 56 days
  after it opened; a fix of an advisory a source other than the project
  rates severe: due at once (`atomos_intake::rule`).
- An item's deadline: 14 days after it is due, 2 where it speaks of
  security (`atomos_watch::items`).
- The Rust toolchain: a week after its release, judged at the landing and
  in the release tier (CONTRIBUTING §2).
- A series' end: its date item opens a year ahead.

## Examples

- **Rust 1.101.0**, 2026-12-24: the pin `c533a1e053e` ("build(toolchain):
  Rust 1.101.0") landed first and alone, after a night's trial of the
  candidate, the snapshot timers stopped by hand on every gate machine,
  the manifest checked by `sqv` and eight hashes, and the snapshot
  refreshed by hand; Clippy's new lints were mended in commits of their
  own (`chore(fuzz): the fuzz targets pass Rust 1.101's clippy`).
- **ureq-proto 0.7.2** adopted into `atomos-http` ([decision
  0395](../decisions/0395-http-1-1-s-messages-adopted-from-ureq-proto.md)):
  an adopted crate's record, `follows` and `checksum` in its manifest.
- **OpenSSL 3.5.10**: a recipe of the long-term series, its source signed
  and its key pinned (`crates/atomos-base-line/data/recipes/openssl.yaml`).
