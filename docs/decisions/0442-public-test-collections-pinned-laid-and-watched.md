# 0442 -- Public test collections: pinned, laid before the tests, and their newest version tried daily

**Date:** 2026-12-29 · **Status:** accepted, the record of the owner's
decision D-20261229-1109 (Nick, dictated in chat, 2026-12-29 11:08, in
German; in English: "The W3C's XML test collection, yes, by all means --
and in general, wherever there are public test collections, see to it
that our CI pulls the current version and then always tests against it.
That matters a great deal for everything, especially where one exists
this officially."),
written by the block publicsuites · **Stands beside:**
D-20261225-0414-8 (foreign projects' own source test suites are not run;
recorded in [0125](0125-atomos-syscall.md)'s amendment of 2026-12-28),
[0254](0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
section 8 (the PDF corpus, pinned file by file), [0200](0200-the-ci-in-rust.md)
(the driver links no crate of the product), [0125](0125-atomos-syscall.md)
§6 (one watcher of upstreams) · **Amends:** CONTRIBUTING §5d rule 47 and
the roadmap's dropped table, A-3, for the public collections that judge
atomos's own code (below, "What it does not change") · **Paragraphs:**
CONTRIBUTING §5d rule 33, §5d rule 47 · roadmap M0.626 · REQ-CI-6180,
REQ-CI-6181, REQ-FORMAT-285

## Context

Where a format, a protocol or an algorithm has an official or commonly
recognised public collection of cases -- the W3C's XML Conformance Test
Suite, Wycheproof, the JSON parsing suite, the PDF Association's files --
that collection is the shared measure every implementation is compared
by, and its newer versions carry the cases its maintainers learned of
since. Before this decision atomos ran some of them, each its own way:
part of a collection committed beside a test (JSONTestSuite, the JSONPath
Compliance Test Suite, the JSON Schema Test Suite's keywords, CycloneDX's
examples, the W3C suite's Edinburgh cases), the whole of one read by a
measurement by hand (the W3C suite, measurement 0490), the PDF corpus
fetched by its own store ([0254](0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
section 8). None was watched for a newer version, and most collections
for what atomos parses, speaks, signs, compresses or draws were not run at
all (`docs/public-suites.md` lists them).

The owner's words ask two things that pull apart: the current version,
always, and a verdict that can be repeated. A test that fetches the
newest version as it runs judges a different collection from one run to
the next, depends on a foreign server's day, and cannot be repeated on
the commit it judged (corpuslaid, M0.608: no test fetches).

## Decision

1. **One table.** Every public test collection atomos runs is a row of
   `crates/atomos-suites/data/suites.tsv`, read by `atomos-suites` alone:
   its name, its publisher, its terms and whether they let its files be
   committed, the version it is pinned at, the archive that version is
   fetched from (`{version}` standing in its URL), the archive's SHA-256
   and size, how its newest version is found (`listed <page>`, `tags
   <repository> [<prefix>]`, `commits <repository>`), the test targets of
   atomos it judges, and what it is. `atomos-suites` is a leaf on the one
   reader of tab-separated values, so that the CI's driver reads the table
   by the same reader as the tests ([0200](0200-the-ci-in-rust.md)).
2. **The gate runs the pinned version, always, offline.** The stage's
   preparation lays every pinned archive before its tests
   (`cargo xtask setup corpora`), through the workspace's one fetch
   scheduler into the one store that keeps each file by its SHA-256
   (`atomos-corpora`), within a bound the bytes it lacks give, saying
   where it stands while it is slow. The store is one a host keeps across
   checkouts -- `corpora` in atomos's own directory of the user's cache --
   and every file is checked by its hash when it is read, so that a
   publisher's outage reaches only a file the store lacks, and that
   failure is named as the source's, not the tree's (the coordinator's
   ruling of 2026-12-29 on the review of this block). One store serves
   every pinned corpus: the PDF engine's corpus (corpuslaid, M0.608) and
   the public collections are laid by one lay into it, whichever of the
   two blocks lands second carrying the fold (the same ruling). This block
   landed second and carries it: `atomos-corpora` holds the one store --
   a file fetched whole or read out of a ZIP or tar archive, as the PDF
   corpus's are -- which `atomos-pdf-lab` keeps its files in and its gates
   read; `cargo xtask setup corpora` lays the collections and the PDF parse
   gate's files of the run's tier (`--tier`) together; the CI's driver
   lays it once as it lists the network's suite, for every crate whose
   tests take `atomos-corpora` as Cargo says -- the one source of its
   readers --, within a deadline of its own and its time kept in the run's
   history, and every reader is named it in `ATOMOS_CORPORA`. A test
   reads its collection from that store by the collection's name (`atomos_corpora::laid`), held to the
   pin, in a network of its own without a way out: a file not laid is a
   failure that names the lay, a damaged one names its place, and nothing
   is fetched and nothing skipped.
3. **Where it runs.** A collection's test is behind the feature `network`
   (CONTRIBUTING §5d rule 33): stage 3 runs every one whole, and a block's
   stage 2 those of the crates its change reaches (`affected`). No tier
   grows past its bound by a collection: one too large for stage 2's share
   is judged whole in stage 3 alone, by its row's tests. A collection whose
   terms let it be committed and that is small may be kept in the
   repository as well and judged in every gate (the Edinburgh cases of the
   W3C suite); its row still pins the release it is cut from.
4. **The newest version, daily.** The upstream watch (`upstream-watch`,
   [0125](0125-atomos-syscall.md) §6, one watcher) reads each row's way to
   its newest version every day; a source that no longer names the
   version pinned is read wrong or has withdrawn it, and is a source not
   read, never "nothing newer". A newer version is fetched and held to the
   digest it is taken at -- the item says where that digest was taken over
   plain HTTP, the server's word alone, to be held to the publisher's own
   before it is pinned -- and tried: the archive fetched is handed to the
   lay, which keeps it in its place rather than fetching it again, and the
   row's tests run against it in a checkout of the job's own whose table
   pins it, every one but the test of the pinned version's counts, which
   are the old version's (`atomos_suites::PINNED_COUNTS`), on the job's
   network (the
   job's unit is the trial's bound: a run's trials share ninety minutes,
   and one past them is a source not read, said, and tried the next run;
   the trial is made again each day its item stays open, on the job's
   commit of that day, so that its verdict follows a mend). The table with the row so
   pinned is kept beside the watch's items -- the proposal -- and a work
   item of the crates whose tests it judges is opened, due the day it is
   found, its work the pin and the trial's verdict. Its deadline is the
   routine one, fourteen days; past it the item is said overdue. A red of
   the new version is that item's finding: the crate is mended, or the
   case is set aside in the test by the clause of its standard that lets a
   processor of atomos's kind differ, written beside it -- never a silent
   stay on the old version. The item closes when the table pins that
   version or a later one.
5. **Terms.** A collection whose terms do not let it be redistributed
   (`redistributed` is `no`) is never committed: it lives in the store
   alone. A collection behind an account, a payment, or terms somebody
   must accept or ask leave for (the Ghent Workgroup's suite, the full
   Altona Test Suite 2.0) is listed in `docs/public-suites.md` and not
   fetched; the owner is asked first (D-20261229-1109's own condition).
   A fetch a tool refused stays refused.
6. **Every collection one way.** The collections run today in another form
   -- committed beside a test without a row, or read by a measurement by
   hand -- move into the table, each in its own commit, so that each is
   watched for its newer version; until then each is listed with its form
   in `docs/public-suites.md`. The PDF corpus keeps its own table of
   sources, file by file ([0254](0254-atomos-reads-edits-and-signs-pdf-with-its-own-engine-adopted-from-hayro.md)
   section 8), laid into the same store.

## What it does not change

- **Foreign projects' own test suites** stay unrun (D-20261225-0414-8):
  OpenZFS's ztest, libnm's tests, a library's own unit tests judge that
  project's code, which its releaser has tested. A public collection that
  judges a format, protocol or algorithm *atomos's own code* implements --
  written by atomos or adopted into its repository, which "is tested in
  full" by the same decision -- is what this decision runs.
- **The official public collections that judge the finished system** are
  no foreign project's own tests: they run always, also against the
  finished system (D-20261229-2346, the coordinator's ruling from the
  owner's D-20261229-1109). The Kubernetes conformance tests judge the
  cluster an image sets up, and pjdfstest the file systems of its pools;
  both are rows of `docs/public-suites.md` to be laid by the publicsuites
  lane's brief, never listed as unrun.
- **CONTRIBUTING §5d rule 47 and A-3** said of an adopted crate's
  conformance suite "read, never run as a standing gate". For a public
  collection that judges atomos's own code, D-20261229-1109 is the newer
  word: such a collection is run, always. Whether it reaches a harness
  that drives a whole program of a kind -- Mir's wlcs for a Wayland
  compositor, which A-3 named -- is the owner's to say (pq-1 in the block's
  report); until then wlcs stays as A-3 has it, and is listed.

## Alternatives not taken

- **Fetching the newest version in the test.** The current version always,
  but no verdict repeats, a foreign server's outage fails every gate, and a
  test that reaches past its machine fails by CONTRIBUTING §5d rule 33.
- **Pinning without a watcher.** Repeatable, but the current version only
  when somebody remembers: the owner's "das Aktuelle" lost.
- **A second watcher for collections.** [0125](0125-atomos-syscall.md) §6
  keeps one watcher of everything atomos follows; a collection is one more
  kind of upstream there, its items in the same list and attention log.
- **Taking a newer version by itself where its tests pass.** A version
  that changes what a gate judges is a change of the tree, reviewed and
  gated as every change is; the watch proposes it with its verdict.
