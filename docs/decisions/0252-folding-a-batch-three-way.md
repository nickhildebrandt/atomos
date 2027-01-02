# 0252 -- Folding a batch: three-way merges of whole files, and a check after every pick

**Date:** 2026-12-22 · **Status:** amended; accepted (the coordinator's brief of
2026-12-21, block `foldtools`; the owner's rule that every tool of the
project lives in the repository) · **Paragraphs:** §5, §8, §9, §10 ·
decisions 0059, 0200 · measurement [0177](../measurements/0177-the-fold-check-over-landed-picks.md) ·
**Amended by:** [0424](0424-how-a-change-lands.md), 2026-12-28 (the batch folded by hand goes
when the landing queue stands; the owner's rule that every tool lives
in the repository kept: the queue is `cargo xtask land`)

## Context

QA lands blocks by folding them onto a batch: each block's commit is
cherry-picked onto the stack, the conflicts resolved, the stack gated
once (CONTRIBUTING §9, "Batch gate landings"). Until this decision it
did so with six helpers outside the repository: `rowmerge.py` and its
test, `fold.py`, `lockmerge.py`, `nummerge.py` and `stackcheck.sh`. On
2026-12-21 two of them hid a deletion and broke a restack:

- `fold.py` resolved a conflict in an index by keeping both sides' lines.
  It reads no base, so it cannot tell a row one side deleted from one the
  other added: a removed block's rows came back.
- `rowmerge.py` read the base, but resolved only inside the conflict's
  hunks; a row deleted on one side stood elsewhere in the file, outside
  any hunk, and its fix had to read each side's whole file beside it.
- `lockmerge.py` kept a package of a version only one side carried, but
  dropped the second version of a package locked twice (`io-lifetimes` 1
  and 2), which Cargo then had to resolve again.
- Git itself applied a block (`deliveryunify`) without a conflict and kept
  a dependency the block deleted, because the stack had re-sorted the list
  around it: both sides deleted the line where it stood, the stack added
  it two lines further down, and Git took both. QA found it by reading.

## Decision

1. **The tools are the CI's, in Rust: `cargo xtask fold rows|locks|numbers
   <path>...` and `cargo xtask fold check --onto <stack> <commit>`**, in
   `atomos-ci`'s module `fold`, beside the driver (decision 0200), with
   unit, property, end-to-end and fuzz tests. The six helpers are retired;
   `fold.py` has no successor, `rows` replaces it.
2. **One way for the three merges: three-way, from whole files, read from
   Git's index.** While a pick stops, a conflicted path's index holds the
   base, ours and theirs whole as its stages 1, 2 and 3. Each merge reads
   those, never the conflict's hunks, and a path whose ours or theirs is
   not there -- one side deleted it, or nothing is in conflict -- is
   refused. A merge that resolves everything writes and stages the file;
   one that leaves a conflict writes Git's markers around each place,
   says why, and leaves it unstaged. A lock that does not merge is not
   written at all: Cargo makes it again from the manifests.
3. **The merge is diff3's, aligned by key.** The base is matched to each
   side by a longest common subsequence of the elements' keys (Myers'
   O(ND) algorithm in its linear-space form) and the three walked
   together (Khanna, Kunal and Pierce, 2007). What one side left as the
   base had it takes the other's; what both changed alike, once; what
   both changed apart goes to the kind of file:
   - **rows** -- a table row is keyed by its first cell where that cell
     names one row in every version, a line of a `.tsv` the same way.
     A row deleted on one side and left on the other is deleted; deleted
     on one side and changed on the other is a conflict; a row the base
     never had is an addition, placed after the row it follows on its
     side; a row both changed is merged cell by cell, a cell both changed
     sentence by sentence -- item by item where it is a list of names --
     and never word by word (amended 2026-12-27, below); a table ordered by
     its keys on every side stays
     ordered; lines both sides inserted at one place the base held nothing
     at are kept, ours first; a row the merge would leave in two places is
     a conflict, and so is a row of the base neither side kept where each
     side put a row of its own (amended 2026-12-28, below).
   - **numbers** -- a line is keyed by its skeleton, its digits one
     placeholder, where no version holds that skeleton twice, and by its
     text otherwise, so that two lines alike but for their numbers are
     never taken for each other; a line both changed only in its numbers
     becomes `ours + (theirs - base)`, number for number -- a count both
     raised alike is raised twice, each side having added its own -- and
     is said, since a date is no count.
   - **locks** -- a package is its name, version and source, so every
     version of a name is kept; a package is merged field by field, its
     dependencies as a set of the packages they name, written back as
     Cargo names them for the packages the merged lock holds: a
     dependency each side added to one package is kept, where taking one
     side's block lost the other's (QA's fold of 2026-12-22 lost a
     dependency of the fuzz targets that way). A version one side moved
     stands where the other left the base's, which goes: the base's own
     version, held by one side alone, is the only one dropped (QA's merge
     of 2026-12-22 dropped `zeroize` 1.9.2, which one side had moved to).
     A name both sides moved from one version to versions apart, and a
     package depended on that the merge took out, are conflicts. The
     merged lock is written, and staged only once `cargo metadata
     --locked` takes it for the workspace of the manifest beside it;
     refused, the fold fails. Each side is read with `atomos_cargo::lock`,
     the workspace's one reader of a lock, which the driver, shipping
     nothing, links (§5; amended below).
4. **`fold check` after every pick, not only after a conflict.** The
   result is the index; the check refuses a work tree that is not it. It
   holds:
   - **no deletion is lost**: each line a file loses in the commit --
     deleted, or moved to another file -- is counted across the whole
     tree, as `ours + theirs - base`; a deletion both
     sides made in one file counts once, unless ours added the line
     elsewhere between the neighbours it had there -- a move. A lock is
     left to Cargo.
   - **no line both sides added stands twice**: a line of more than
     twelve characters each side added once to a file whose base lacked
     it. Rust is left to the compiler, which refuses an item defined twice.
   - **the repository's rules** over the index, conflict markers among them,
     each finding the stack before the pick did not have (amended below);
   - **both locks current**, the fuzz targets' by `cargo metadata
     --locked`;
   - **the whole workspace compiles**: `cargo check --workspace
     --all-targets --all-features --locked`.
   Every check runs, so one run names everything; the whole-workspace
   compile last, so the cheap findings come first. The brief asked for
   the compile first; the coordinator accepted this order on 2026-12-22.
5. **Two rules every commit holds, in stage 1's `lint`**
   (`atomos-conformance`): §9, no file holds a conflict's marker
   (`<<<<<<<`, `|||||||`, `>>>>>>>` at a line's start, or the old row
   merge's `<<<CONFLICT`); §8, an index's id names one row -- the
   questions, the decisions' and measurements' indices and the roadmap's
   milestones -- which the docs stage's `check_unique_ids` held for two of
   the four and now leaves. The lint stage fails a rule that reads no
   file, each rule on its own.
6. **The rest of `stackcheck.sh` already ran at every commit**: the crate
   count is derived (cratecount), both locks are read `--locked` by the
   deps stage, dead links are the docs stage's, the bounded programs the
   contract stage's. The crate-count merge is dropped.
7. **`cargo xtask bless <package> <test> [<filter>...]`** runs a test with
   `ATOMOS_BLESS=1` and lists every file the run changed, made or took
   away, a line each with its Git object, in `target/bless/written.tsv`;
   **`bless --verify <list>`** holds the files where they arrived to the
   list. A build VM blesses, and exactly the listed files come back,
   verified.

## Alternatives not taken

- **Resolving inside conflict hunks** (`rowmerge.py`): a hunk is only
  what Git could not place, and says nothing of a line Git placed wrongly
  beside it.
- **Git's `merge=union` driver for the indices**: a union, with no base,
  is `fold.py`'s blind spot made permanent.
- **A custom merge driver in `.gitattributes`**: it would run in every
  person's merges and rebases, not only QA's folds, and Git hands a driver
  no way to say "this row is a conflict" but its exit code for the whole
  file.
- **Choosing a deleted line by the whole tree's count**: a line the block
  moved from one file to another holds its count across the tree, so it
  was never checked -- the `deliveryunify` case with the line moved rather
  than deleted, where Git keeps it in the file the stack re-sorted and adds
  it in the other (the review of 2026-12-22). A line is chosen where any
  one file loses it; whether the pick kept it is the whole tree's count.
- **Counting deleted lines per file only**: a line the stack moved to
  another file and the block deleted would survive unseen. **Crediting a
  deletion both made only as far as ours's whole tree lost the line**:
  the first form, measured over 111 landed picks, called a deletion lost
  where the stack deleted a line in one file and wrote it anew in another
  (measurement 0177); the neighbours tell the two apart.
- **A doubled-line check on Rust, on a lock, and on lines of twelve
  characters**: over the 111 landed picks its first form flagged six,
  four of them a statement each block wrote in a function of its own, one
  a lock and one 111 lines `msgstr[0] ""` of new catalogues; the compiler
  refuses what matters in Rust, an item defined twice, and Cargo holds the
  lock.

## Consequences

- QA folds with `cargo xtask fold`, as [the CI's page](../ci.md#folding-a-batch)
  says; the helpers in the coordination folder are retired.
- A conflict's marker or a doubled id fails stage 1 at every commit.
- The bless of a test whose program needs what this machine lacks runs on
  a build VM and brings back only what it wrote.

## Amended 2026-12-22: atomos-epoch is never linked into anything shipped

The rule that `atomos-epoch` is "only ever a build dependency" stated a
means, not what it protects. What it protects: the build scripts' shared
code -- and with this decision the workspace's one reader of a lock -- is
never part of a program a release ships. The CI's driver, which ships
nothing, reads a fold's locks with that reader (§5d rule 28, one reader),
and was let do so first by an exception for that one pair in the
contract stage's check. A rule with a named exception invites the next
one (the coordinator's decision of 2026-12-22, on the review of the
block). The rule now says its purpose, and the check holds it: the
programs a release ships -- the Debian package's and the atomos Desktop's,
as `ci/release-flags.sh` names them -- and every crate of the workspace
they link through normal dependencies, whatever crate stands between, do
not include `atomos-epoch` (`check_epoch_unshipped`, with a breaker that
links it through a crate between). The build scripts keep taking it as a
build dependency, which links it into the script alone. `atomos-revision`
stays held to `[build-dependencies]` (decision 0068). This goes to the
owner in the block's report.

## Amended 2026-12-22: the rules judge what the pick brought

The fold check ran every rule of `atomos-conformance` over the index and
failed on any finding. Since stage 1 became the CI's driver's own (CI-3,
roadmap M0.82), the rules that read named files say when one is missing --
the warnings catalogue, the API standard, the gtk-rs macros' list -- as the
shell's checks they replaced did (a check with nothing to read holds
nothing). Over a tree that never held those files, as a fold's own test
repository, every pick then failed for what the stack lacked, not for what
the pick did. The check now runs the rules over the stack before the pick
as well, and fails on each finding the stack did not have: a pick that
takes a catalogue out, or leaves a conflict's marker, is still found; a
rule the stack already broke is the stack's, which its own gate judges.

## Amended 2026-12-22: the reader of a lock is in a leaf

The architecture review's R9-4. Since M15.76, `atomos-epoch` builds its
closures on `atomos-graph`, a crate of the product, so the driver could no
longer link it and still build while the product does not (decision
0200). The workspace's one reader of a lock, with the reader of a manifest,
the resolved features' form and FNV-1a, moved into `atomos-cargo`, a leaf
that `atomos-epoch` and the driver both link; a fold reads each side of a
lock with `atomos_cargo::lock`. The rule of the amendment above stands as
it is: no program a release ships links `atomos-epoch`
(`check_epoch_unshipped`), and now nothing but the build scripts does.
*(2026-12-28: `check_epoch_unshipped` is gone with the shell's checks; the
`deps` stage's rule C-CRATES-4 holds the same rule, for `atomos-epoch`,
`atomos-cargo-workspace` and `toml` alike, and a fold still reads each side
of a lock with `atomos_cargo::lock`, its one reader -- decision 0200 as
amended 2026-12-28.)*

## Amended 2026-12-27: a cell is merged sentence by sentence, never word by word

A cell both sides changed was merged word by word against the base. Two
blocks that each appended a sentence to one cell share words -- "And",
"the", "by", "of" -- and the longest common subsequence of the three
versions aligns them: each sentence kept only the words the other did not
match. Train C's fold of 2026-12-26 (21:10 to 21:25, picks `ac75b093ab`,
`cd8789057a`, `4dcafd5ef0`, `981c3fca97` and `d42118447e`) left seven rows
of `ci/dependency-direction.tsv` ending in words without sentences; the
merge called them resolved, `fold check` passed, and QA found them by
reading (mended in `8c095e280f`; escape ESC-10 of [the
ledger](../escapes.md#the-entries)). A word is no unit of meaning; a
sentence is the smallest text a person writes whole.

- **The unit is the sentence** (`atomos_ci::fold::cell`). A cell is
  sentences, bounded as Unicode's sentence boundaries bound them (UAX #29,
  rules SB8 to SB11: after `.`, `!` or `?`, the marks closing it and the
  space after them, unless a small letter comes next) -- or, where every
  version is names separated by commas or spaces, each one token with a
  digit or a mark no word of prose holds, the items of a list. Where a
  side holds the whole base cell and then, after white space, more, the
  base's end bounds a sentence as well: most amendment notes of the
  questions and the roadmap follow a source with no full stop (`Owner,
  voice 2026-12-12 **Amended 2026-12-24** ...`), and each such note is a
  sentence of its own, not the base's last one grown.
- **The merge.** The cell is merged by the same three-way merge, over
  its units keyed by their text: what one side left takes the other's;
  units both inserted at one place the base held nothing at are a union,
  ours then theirs, each side's run of sentences kept whole and in its
  order (a run both inserted alike, or one the other's holds, once; where
  theirs' run ends with what ours' begins with, joined there, theirs'
  first); a list's union is ours' items then each of theirs' ours' did
  not insert. Units both changed or deleted apart, one side's deletion of
  what the other changed among them, sentences both inserted that no
  union keeps whole, and a unit both inserted at places of their own are
  a conflict, both rows whole, left to a person. A cell read again, with
  the base's end as a bound, must be the units merged, so a sentence a
  side left unended within what it wrote, or one a small letter begins,
  never runs into its neighbour.
- **What holds.** Every unit of the result stands whole in the base,
  ours or theirs, and every unit a side inserted stands in it as often as
  that side holds it (property tests, on bases ended and unended, and the
  seven rows as the fold read them: six merge into QA's mend exactly, and
  the seventh, whose one sentence both sides changed, is a conflict that
  QA resolved by hand).

The other unions of the fold keep whole lines -- a row by its key; lines
that are no rows both sides inserted at one place, each side's run whole
as a cell's sentences are, a run both inserted alike once, runs that end
and begin alike joined there, and any other two ours then theirs -- and
the counts are `numbers`'s; none of them merges inside a line any more.
Lines that are no rows keep both runs where a cell's sentences would be
a conflict, because a manifest's stanzas both sides appended share their
header line (`[[bin]]`) and must both stand. What guards a line so kept
twice is `fold check`'s rule of doubled lines: a line of more than 12
characters each side added once to a file other than Rust's, which the
result holds twice, stops the fold (`atomos_ci::fold::check::doubled`);
a shorter line -- a header, a blank -- may stand twice, as a stanza's
does.

The sweep that served this amendment's block read each sentence of the
tables on develop and on every train's newest pin with the merge's own
reader, and said those a pick's merge made in a cell both sides changed
apart. The program ran once and is not kept in the tree; its findings
stand in the block's report, and those of develop were mended there.

## Amended 2026-12-28: the merges are Git's own merge drivers, and a derived file is derived where a tree is put together

The test and landing system is the coordinator's since the owner's
D-20261227-1953-6, with leave to change earlier decisions on it; its design
(the study landingdesign, section 3.8; block `mergedrivers`, roadmap
M0.538) takes the alternative this decision left. A week of landings
(2026-12-21 to 2026-12-27, measurement 0471) had 95 % of blocks edit the
roadmap, 59 % `CONTRIBUTING.md`, 50 % the resolved features and 43 %
`Cargo.lock`: the same files were the textual conflicts of every fold,
13 to 360 files a re-lay, and the fold's merges ran only where a person or
a fold lane called them after Git had stopped. And the deps stage's check
of the resolved features reddened 105 stage-2 runs in 94 lanes, nearly
all a lane that had changed a manifest and not written the file again.

The two reasons given above against a custom merge driver, read again:
that it "would run in every person's merges and rebases, not only QA's
folds" is now its purpose -- every lane's rebase and every candidate of the
landing meets the same conflicts, and one step of Git's own replaces a
second step of a person's; and that Git "hands a driver no way to say
'this row is a conflict' but its exit code for the whole file" asks
nothing more of it -- the driver writes the file with Git's markers at
each place still in conflict and the rest merged, exits 1, and Git leaves
the path in conflict with its three stages, which the index form reads as
before.

1. **`.gitattributes` is the one table** of how a shared file is merged:
   `merge=atomos-rows` (the indices, the specification's tables, the
   lists of `ci/`, `CONTRIBUTING.md`), `merge=atomos-numbers` (the
   command reference, whose transcripts' counts each block raises),
   `merge=atomos-locks` (both locks) and `merge=atomos-derived`. Git
   reads it to choose the driver, and `cargo xtask fold` reads it, by `git
   check-attr`, to merge a path only as it says: a path it names another
   merge for, or none, is refused.
2. **The drivers are the fold's own task**, `cargo --locked xtask fold
   <rows|locks|numbers|derived> --driver %O %A %B %P` (gitattributes(5),
   "Defining a custom merge driver"), run by Cargo from the tree being
   merged, so that a merge never runs an older build of the merges than
   the tree's, under `timeout` -- Git waits on a driver without a deadline
   of its own. A clone carries no configuration over, and Git merges a
   file whose driver is undefined as text without a word. **A clone is set
   up for the drivers only where Cargo builds** (the coordinator's ruling
   of 2026-12-28): `cargo xtask setup` writes the four into the
   repository's own configuration, which every worktree of it reads;
   vm-gate's checkouts and the folds on a build machine are to write them
   at their start, the coordinator's part, not built with this amendment;
   the workstation's clones stay on Git's text merge and the index form,
   and `cargo xtask fold` says in one line where a driver is lacking or
   another command, and goes on.
3. **What a driver cannot merge, it leaves as Git would**: rows and counts
   are written with the markers at each place still in conflict; a lock
   whose packages do not merge, and a version the fold cannot read -- no
   text, no lock -- are left as Git's own text merge leaves them (`git
   merge-file`). A driver sees one file, so whether Cargo takes a merged
   lock is judged after the whole merge, by the tree's commit tier, which
   reads every lock `--locked`, never inside the driver; the index form
   keeps its `cargo metadata --locked` before it stages a lock. A driver
   that never ran -- no Cargo, a task that does not build, its deadline
   passed -- leaves ours's text in conflict without markers, as Git leaves
   any failed driver's; `fold check` after the pick finds each row of the
   block's that a `git add` of that text lost: no row is lost silently.
4. **A derived file is derived where a tree is put together.** A row of
   `ci/generated.tsv` marked `derived:` -- a file no person reads as a
   statement, written from the tree's own files alone, whose stale copy is
   sound -- is kept as ours at a merge (`merge=atomos-derived`, the same
   set, which the deps stage's job `derived` and `cargo xtask derive`
   hold equal), and derived again by `cargo xtask derive`: a fold runs it
   as its last step, and the landing queue is to run it on each candidate
   before its run (01-landqueue, not built yet). Its generator is one of
   the commands `derive` runs (`atomos_conformance::generated::DERIVATIONS`,
   which C-GENERATED-1 holds the rows to): to start, the resolved
   features. A test's golden file is a reviewed expectation, and a page a
   change of meaning alters is read by its reviewer: neither is derived.
5. **The check stays a failure until the landing derives.** The deps
   stage fails a commit whose derived file is not as derived (decision
   0159 for the resolved features), in every tier, with the change and
   the command that writes it. Saying such a file rather than failing it
   -- a stale copy in a lane is no fault of the change's content, and the
   landing derives each candidate -- waits for the landing queue's derive
   step, which relaxes the check in the same commit (the coordinator's
   ruling of 2026-12-28): a check relaxed before the step that makes up
   for it would land a stale file green. That relaxation is to judge
   C-CRYPTO-3, which reads the resolved features for the `fuzzing-only`
   fences, over the features derived afresh, so that a stale copy never
   hides a fence opened.

Not taken:

- **A driver that runs a program built once and installed beside the
  repository**: faster to start, and a build of the merges other than the
  tree's own, stale the moment the merges change.
- **A derived file merged row by row**: a merge of text no one reads,
  which still stops a pick where both sides changed one row.
- **Git's `merge=union`** for the prose of `CONTRIBUTING.md`: no base, the
  blind spot given above; the rows merge keeps both sides' lines inserted
  at one place, ours first, only where the base held nothing there, and
  `fold check` names a line both added that stands twice.

## Amended 2026-12-28: a row whose first cell both sides changed is a conflict

A row is keyed by its first cell, so a row whose first cell both sides
changed is three keys: the base's, which neither side holds any more, and
one row each side added. Train T's fold of 2026-12-26 merged
`docs/unassertable-schema-fields.md` so: R inserted the observation's
fields into the first cell of the `workloads` row, siteobjectives1
appended the continuity objectives' fields to it, and `fold rows` deleted
the base's row, kept both sides' rows, said "merged and staged" and
exited 0. The fold's own reader merged the two rows by hand. A doubled
row can pass unseen: `fold check` holds no line lost and none both sides
added twice, and two rows that differ are neither.

- **The rule.** A row of the base that neither side kept, where each side
  holds a row of its own -- one the base and the other side lack --
  between the rows before and after it that the side kept, is one row
  changed twice as likely as two rows, and no key tells which. It is a
  conflict: the fold writes ours' rows, the base's after `||||||| base`
  as Git's `diff3` style writes it, and theirs', exits 1 and leaves the
  file unstaged for a person. Rows side by side so replaced are one
  conflict. No merge is guessed -- not by the cells the rows share, nor by
  their likeness, which a person reads at once and a rule would only
  approximate.
- **What stays.** A row deleted on one side beside a row added on the
  other stays a deletion and an addition: the side that deleted put
  nothing at its place. A row both sides deleted, where only one side put
  a row of its own, is deleted, and that row added. A row both sides put
  there alike is merged as a row both added, and tells nothing of the rows
  each put there alone: where each also put one, the base's row is still
  changed twice.
- **Where it ends, and the gap that is open.** The place of a row is the
  stretch between the rows before and after it that a side kept. A side
  that gave a row a new first cell and also moved it past a row it kept --
  to keep a table in the order of its keys, as most lists under `ci/` are
  -- put nothing at the row's place, and the merge keeps both sides' rows
  as additions without a conflict; `fold check` does not see it either.
  That is a doubled row the rule does not yet stop, not a choice: roadmap
  M0.552 carries the check that closes it -- a row of the base both sides
  deleted that shares every cell but the first with a row each side added
  anywhere stops the fold, which only stops and never merges.
- **What holds.** No merge without a conflict holds a row of the base
  twice -- as it was, changed, or under a first cell a side changed at its
  place -- and rows no side changed both of merge without one (a property
  test); the real row of train T, as the fold read it, stops the fold end
  to end.

## Amended 2026-12-31: a file derived in part

A derived file whose derivation keeps a part written by hand is derived
in part (roadmap M0.798): `part:` beside `derived:` in `ci/generated.tsv`,
saying which part is derived. The test kinds' page keeps the why of each
kind a crate has none of, the inventory of sources the why of each source
that yields none, and the fuzz targets' lock what cargo resolved for the
packages the workspace's lock does not hold. Keeping ours's copy would
drop theirs's written part, so such a file is merged by the driver of its
form -- the rows' or the locks' -- and derived again after;
`merge=atomos-derived` names the wholly derived files alone, and `cargo
xtask build derived` refuses a table and attributes that say otherwise.
The two pages are held to their derivations by the rules of the lint
stage that read what they are derived from (C-INVENTORY-3, C-SPEC-2), the
lock by the deps stage's job `derived`. No command of their own writes
the three: their rows name `cargo xtask build derived`, which writes each
with every other derived file, and `cargo xtask validate derived` holds
them.
