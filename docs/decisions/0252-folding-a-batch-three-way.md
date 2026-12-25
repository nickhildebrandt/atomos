# 0252 -- Folding a batch: three-way merges of whole files, and a check after every pick

**Date:** 2026-12-22 · **Status:** accepted (the coordinator's brief of
2026-12-21, block `foldtools`; the owner's rule that every tool of the
project lives in the repository) · **Paragraphs:** §5, §8, §9, §10 ·
decisions 0059, 0200 · measurement [0177](../measurements/0177-the-fold-check-over-landed-picks.md)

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
     word by word; a table ordered by its keys on every side stays
     ordered; lines both sides inserted at one place the base held nothing
     at are kept, ours first; a row the merge would leave in two places is
     a conflict.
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

## Amended 2026-12-25: atomos-epoch a build dependency alone again (M0.369, block cargoleaf)

The purpose of the first amendment of 2026-12-22 stands: the build
scripts' shared code is never part of anything a release ships. Its
means changes back to a positive rule, as the coordinator's later ruling
on R9-4 and the owner's rule of positive checks (2026-12-22) have it.
Since the reader of a lock moved into the leaf `atomos-cargo` (the
amendment above), nothing but a build script needs `atomos-epoch`, so it
is again what CONTRIBUTING §5d rule 8 made it: a build dependency alone.
The deps stage's rule of §5's direction (`atomos-conformance`'s
`direction`) holds `atomos-epoch` and `atomos-revision` to
`[build-dependencies]` in every manifest of the workspace, and what a
build script links is linked into the build script, never into the
program it builds. The CI's driver, which reads a fold's locks with
`atomos-cargo`, links the leaf alone; that it reaches nothing of the
product through any crate between is held by the deps stage's rule of
the driver's closure (`closure`, decision 0200's amendment of
2026-12-25), which computes the crates a build of `atomos-xtask` links
and holds them equal to decision 0200's table. `check_epoch_unshipped`,
the contract stage's check over the programs a release ships by
`cargo metadata` and a script of Python, and its breaker are gone: the
rule and the closure hold the same property by construction and by an
equality of two enumerations, and neither runs a program.
