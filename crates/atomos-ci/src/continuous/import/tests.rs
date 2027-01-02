// SPDX-License-Identifier: Apache-2.0

//! The import's tests: what a campaign's results become in the tables,
//! the plan of an import and its verdicts, in a file of their own beside
//! the import they hold.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use proptest::prelude::*;

use super::{
    Closed, Error, Held, Judge, Plan, Repository, Selection, Verdict, apply, critical, holdable,
    missed_off_the_table, packages, plan, strike, taken_off, write_survivors,
};
use crate::continuous::campaigns::Ended;
use crate::continuous::results::{self, SanitizerRun, Snapshot, Unjudged};
use crate::continuous::runs;
use crate::continuous::sanitizer_record::Recorded;
use crate::continuous::tables::Second;
use crate::continuous::tables::crashes::{self, Crash};
use crate::continuous::tables::sanitizers::{Code, Find};
use crate::continuous::tables::survivors::{self, Survivor};
use crate::sanitizers::selection::Sanitizer;

/// A stand-in for the targets (an oracle by construction): an input
/// crashes its target where it holds `crash` -- or `breaks`, which AFL's
/// minimisation does not see, as a run that crashes only now and then
/// --, is past the budget where
/// it holds `slow`, and adds no coverage where it holds `same`; AFL's
/// minimisation sets apart one that holds `crash` or `timeout`, as AFL
/// sets apart a hang that a run within the import's longer ceiling
/// passes; each word `edge:<n>` of an input is an edge it reaches, and
/// one that names edges adds coverage, as AFL's selection takes them in
/// the order given, only where it reaches an edge those before it did
/// not. Every input it is given is kept, to be asked what it was given.
#[derive(Default)]
struct Stand {
    /// Every input it was given, judged or to select among.
    given: Vec<Vec<u8>>,
}

/// Whether `bytes` hold `word`.
fn holds(bytes: &[u8], word: &[u8]) -> bool {
    bytes.windows(word.len()).any(|window| window == word)
}

impl Stand {
    /// The bytes of `inputs`, kept as given.
    fn read(&mut self, inputs: &[PathBuf]) -> Vec<Vec<u8>> {
        let read: Vec<Vec<u8>> = inputs
            .iter()
            .map(|input| std::fs::read(input).expect("an input"))
            .collect();
        self.given.extend(read.iter().cloned());
        read
    }
}

impl Judge for Stand {
    fn judge(&mut self, target: &str, inputs: &[PathBuf]) -> Result<Vec<Verdict>, Error> {
        Ok(self
            .read(inputs)
            .iter()
            .map(|bytes| {
                if holds(bytes, b"crash") || holds(bytes, b"breaks") {
                    Verdict::Crashes(format!("panicked at {target}.rs:1:1:\tboom"))
                } else if holds(bytes, b"slow") {
                    Verdict::NoSeed
                } else {
                    Verdict::Passes
                }
            })
            .collect())
    }

    fn select(&mut self, _: &str, candidates: &[PathBuf]) -> Result<Selection, Error> {
        let mut selection = Selection::default();
        let mut reached: BTreeSet<String> = BTreeSet::new();
        for (index, bytes) in self.read(candidates).iter().enumerate() {
            let text = String::from_utf8_lossy(bytes);
            let edges: BTreeSet<String> = text
                .split_whitespace()
                .filter(|word| word.starts_with("edge:"))
                .map(str::to_owned)
                .collect();
            if holds(bytes, b"crash") || holds(bytes, b"timeout") {
                selection.crashing.insert(index);
            } else if edges.is_empty() && !holds(bytes, b"same") || !edges.is_subset(&reached) {
                reached.extend(edges);
                selection.adding.push(index);
            }
        }
        Ok(selection)
    }
}

fn put(root: &Path, path: &str, bytes: &[u8]) {
    let path = root.join(path);
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
    std::fs::write(path, bytes).expect("written");
}

fn day(text: &str) -> jiff::civil::Date {
    text.parse().expect("a day")
}

/// A second of the fixtures read from its RFC 3339 text: the end of a
/// campaign's run, which the scoring's tests beside the import stamp theirs
/// with too.
pub(super) fn second(text: &str) -> Second {
    Second::read(text).expect("a second")
}

fn crash(target: &str, input: &str) -> Crash {
    Crash {
        target: target.to_owned(),
        input: format!("crashes/{target}/{input}"),
        seen: day("2026-12-18"),
        revision: "d6f42adc".to_owned(),
        says: "panicked".to_owned(),
    }
}

/// The repository of the crash and seed tests: two targets, a seed,
/// and four open crashes -- one still crashing, one fixed, one of a
/// target gone, one the results no longer hold.
fn repository() -> Repository {
    let mut corpus = BTreeMap::new();
    corpus.insert("edit".to_owned(), vec![("a".to_owned(), b"seed".to_vec())]);
    Repository {
        revision: "73472ece".to_owned(),
        targets: ["edit".to_owned(), "read_tar".to_owned()].into(),
        corpus,
        crashes: vec![
            crash("edit", "x"),
            crash("edit", "y"),
            crash("gone", "z"),
            crash("edit", "lost"),
        ],
        ..Repository::default()
    }
}

fn planned(snapshot: &Snapshot, repository: &Repository) -> Plan {
    plan(
        snapshot,
        repository,
        &mut Stand::default(),
        day("2026-12-22"),
    )
    .expect("planned")
}

fn added(plan: &Plan) -> Vec<&str> {
    plan.added.iter().map(|(path, _)| path.as_str()).collect()
}

/// A crash's row as the tests compare it: its input, revision, what it
/// says and its day.
fn row(crash: &Crash) -> (String, String, String, String) {
    (
        crash.input.clone(),
        crash.revision.clone(),
        crash.says.clone(),
        crash.seen.to_string(),
    )
}

/// The same, from its parts.
fn parts(input: &str, revision: &str, says: &str, seen: &str) -> (String, String, String, String) {
    (
        input.to_owned(),
        revision.to_owned(),
        says.to_owned(),
        seen.to_owned(),
    )
}

/// Partition of what the repository can hold as a corpus's file: bytes
/// with a nought byte, bytes that are no UTF-8, and ASCII text, yes; a
/// UTF-8 text with any character beyond ASCII, no (§1).
#[test]
fn a_corpus_holds_bytes_and_ascii_text_alone() {
    assert!(holdable(b"seed"));
    assert!(holdable(b""));
    assert!(holdable(b"\xc3\xa4\x00"));
    assert!(holdable(b"\xff\xfe"));
    assert!(!holdable("Gr\u{fc}\u{df}e".as_bytes()));
    assert!(!holdable("\u{200b}".as_bytes()));
    // A conflict's marker as C-COMMIT-1 reads it, in a text or in
    // bytes that are no UTF-8; none in bytes with a nought byte, which
    // the rule reads as no text.
    assert!(!holdable(b"a\n||||||| base\nb"));
    assert!(!holdable(b"\xff\n>>>>>>>"));
    assert!(holdable(b"||||||| base\x00"));
    assert!(holdable(b"|||||| six\n<<<<<<<<eight"));
    assert_eq!(super::plain("id:000001,src:000000"), "id-000001-src-000000");
    assert_eq!(super::plain("f5347270daaa0ccb"), "f5347270daaa0ccb");
}

/// Requirement (decision 0059: every crash becomes a regression test
/// and the next task; §7: replayed in stage 2): state transitions of a
/// crash -- new and crashing (a row and a find), open and crashing (its
/// row kept, its day too, at the new revision), open and fixed (a
/// regression, its row gone), of a target gone (said), open and not in
/// the results (kept) -- and an input the corpus holds is not taken
/// again.
#[test]
fn each_crash_becomes_a_task_or_a_regression() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    put(root, "crashes/edit/x", b"crash still");
    put(root, "crashes/edit/y", b"fixed now");
    put(root, "crashes/edit/new1", b"crash new");
    put(root, "crashes/edit/dup", b"seed");
    put(root, "crashes/removed/q", b"crash");
    put(root, "crashes/open.tsv", b"a list of the router's own");
    let snapshot = results::read(root).expect("read");
    let plan = planned(&snapshot, &repository());
    let rows: Vec<_> = plan.crashes.iter().map(row).collect();
    assert_eq!(
        rows,
        [
            parts(
                "crashes/edit/new1",
                "73472ece",
                "panicked at edit.rs:1:1: boom",
                "2026-12-22"
            ),
            parts(
                "crashes/edit/x",
                "73472ece",
                "panicked at edit.rs:1:1: boom",
                "2026-12-18"
            ),
            parts("crashes/edit/lost", "d6f42adc", "panicked", "2026-12-18"),
        ]
    );
    assert_eq!(added(&plan), ["fuzz/corpus/edit/crash-y"]);
    assert_eq!(
        plan.found,
        ["crashes/edit/new1, at 73472ece: panicked at edit.rs:1:1: boom"]
    );
    let said = plan.said.join("\n");
    for line in [
        "crashes/edit/lost: not in the results, and kept as it was",
        "crashes/gone/z: its target is gone",
        "crashes/removed/q: a crash of a target the repository no longer has",
        "passed over: ",
        "crashes/edit/y: crashes its target no longer, and joins its corpus as crash-y",
        "crashes/edit/dup: its target's corpus holds its bytes already",
    ] {
        assert!(said.contains(line), "{line} in {said}");
    }
}

/// Requirement (archreview, the coordinator 2026-12-22: a crash whose
/// regression is a unit test closes only once that test is there):
/// state transitions of a fixed crash the corpus cannot take -- a text
/// beyond ASCII (§1), an input past a seed's budget (§7) -- named in
/// `ci/fuzz-regressions.tsv` by no test (a row and a find), by a test
/// not there (a row), by a test there (closed, no row).
#[test]
fn a_crash_whose_regression_is_a_unit_test_closes_once_its_test_is_there() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    put(
        root,
        "crashes/edit/text",
        "fixed, Gr\u{fc}\u{df}e".as_bytes(),
    );
    put(root, "crashes/edit/slow2", b"slow");
    put(root, "crashes/edit/text3", "fixed, \u{3c0}".as_bytes());
    let snapshot = results::read(root).expect("read");
    let mut repository = repository();
    repository.crashes.clear();
    let plan = planned(&snapshot, &repository);
    assert_eq!(added(&plan), Vec::<&str>::new());
    let inputs: Vec<&str> = plan.crashes.iter().map(|row| row.input.as_str()).collect();
    assert_eq!(
        inputs,
        [
            "crashes/edit/slow2",
            "crashes/edit/text",
            "crashes/edit/text3"
        ]
    );
    assert!(plan.crashes[0].says.starts_with(
        "passes now, but the fuzz stage's measurement takes it for no seed (CONTRIBUTING 7)"
    ));
    assert!(plan.crashes[1].says.ends_with(
        "its regression is a unit test, its bytes escaped, named in ci/fuzz-regressions.tsv"
    ));
    assert_eq!(plan.found.len(), 3, "{:?}", plan.found);

    let held = |test: &str, there: bool| Held {
        test: test.to_owned(),
        there,
    };
    repository.regressions = [
        (
            "crashes/edit/text".to_owned(),
            held("crates/a/src/b.rs::gross", true),
        ),
        (
            "crashes/edit/slow2".to_owned(),
            held("crates/a/src/b.rs::slow", false),
        ),
        (
            "crashes/edit/text3".to_owned(),
            held(
                "crates/atomos-update/src/push.rs::a_writer_s_refusal_with_a_control_\
                 character_in_other_scripts_is_relayed_to_no_one",
                false,
            ),
        ),
    ]
    .into();
    let plan = planned(&snapshot, &repository);
    let inputs: Vec<&str> = plan.crashes.iter().map(|row| row.input.as_str()).collect();
    assert_eq!(inputs, ["crashes/edit/slow2", "crashes/edit/text3"]);
    assert!(
        plan.crashes[0]
            .says
            .ends_with("its test crates/a/src/b.rs::slow (ci/fuzz-regressions.tsv) is not there")
    );
    // Boundary: what a row says is a field of the table, 200 characters
    // at most, however long the test's name.
    assert_eq!(plan.crashes[1].says.chars().count(), crashes::SAYS);
    let said = plan.said.join("\n");
    assert!(
        said.contains(
            "crashes/edit/text: passes now, but is a text no file may be: beyond ASCII \
             (CONTRIBUTING 1), or with a conflict's marker (§9), and is held by \
             crates/a/src/b.rs::gross"
        ),
        "{said}"
    );
}

/// Requirement (fuzz/README: promote only what found something; §7:
/// each seed within the budget; archreview: no target starves):
/// partitions of a target's new inputs -- held already (no candidate),
/// a text beyond ASCII (no candidate, said, and never run), adding no
/// coverage (out), adding coverage and within the budget (a seed),
/// adding coverage past it (said, out), crashing (a row and a find) --
/// with no bound on how many, so that what is out never keeps another
/// out; and a corpus of a target gone.
#[test]
fn only_inputs_that_add_coverage_join_the_corpus() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    put(root, "corpus/read_tar/a-dup", b"seed");
    put(root, "corpus/read_tar/b-slow", b"slow");
    put(root, "corpus/read_tar/c-same", b"the same edges");
    put(root, "corpus/read_tar/f-timeout", b"timeout");
    put(
        root,
        "corpus/read_tar/text-crash",
        "crash \u{2212}".as_bytes(),
    );
    for index in 0..70 {
        put(
            root,
            &format!("corpus/read_tar/text{index:02}"),
            format!("{index} \u{2212}").as_bytes(),
        );
    }
    for index in 0..12 {
        put(
            root,
            &format!("corpus/read_tar/id:{index:06},src:000000"),
            &vec![b'x'; 20 + index],
        );
    }
    put(root, "corpus/edit/c", b"crash in a corpus");
    put(root, "corpus/edit/d", b"new for edit");
    put(root, "corpus/removed/e", b"anything");
    let snapshot = results::read(root).expect("read");
    let mut repository = repository();
    repository.crashes.clear();
    repository.corpus.insert(
        "read_tar".to_owned(),
        vec![("2026-12-22".to_owned(), b"seed".to_vec())],
    );
    let mut stand = Stand::default();
    let plan = plan(&snapshot, &repository, &mut stand, day("2026-12-22")).expect("planned");
    // A text beyond ASCII is run through its target, and never given to
    // select among.
    assert_eq!(
        stand.given.iter().filter(|bytes| !holdable(bytes)).count(),
        71
    );
    let read_tar: Vec<(&str, usize)> = plan
        .added
        .iter()
        .filter(|(path, _)| path.starts_with("fuzz/corpus/read_tar/"))
        .map(|(path, bytes)| (path.as_str(), bytes.len()))
        .collect();
    assert_eq!(read_tar.len(), 12, "every one that adds coverage");
    assert_eq!(read_tar[0], ("fuzz/corpus/read_tar/2026-12-22-2", 20));
    assert_eq!(read_tar[11], ("fuzz/corpus/read_tar/2026-12-22-13", 31));
    assert_eq!(added(&plan)[0], "fuzz/corpus/edit/2026-12-22");
    assert_eq!(
        plan.found,
        [
            "corpus/edit/c, at 73472ece: panicked at edit.rs:1:1: boom",
            "corpus/read_tar/text-crash, at 73472ece: panicked at read_tar.rs:1:1: boom",
        ]
    );
    assert_eq!(plan.crashes.len(), 2, "a crash of the corpus is a row");
    let said = plan.said.join("\n");
    for line in [
        "corpus/read_tar/b-slow: adds coverage, but the fuzz stage's measurement takes it \
         for no seed, and stays out",
        "corpus/read_tar: 71 input(s) are texts no file of the repository may be",
        "corpus/read_tar: of 15 new input(s), 13 add coverage over the committed corpus, 12 \
         joined it",
        "corpus/read_tar/f-timeout: AFL's minimisation set it apart, a crash or a hang, and a \
         run of it passes",
        "corpus/removed: a corpus of a target the repository no longer has",
    ] {
        assert!(said.contains(line), "{line} in {said}");
    }
}

/// Requirement (the second review of 2026-12-22: what is out keeps no
/// other out): of three inputs reaching one edge, the smallest past
/// the budget, the selection takes the smallest first; refused, a round
/// without it takes the next, which joins, and not the third -- each
/// judged once. Without the rounds the edge would have no seed. So for
/// an input that crashes the target only as it is judged: a row.
#[test]
fn a_candidate_the_stage_refuses_keeps_no_other_out() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    put(root, "corpus/read_tar/a", b"slow edge:9");
    put(root, "corpus/read_tar/c", b"fine edge:9 xy");
    put(root, "corpus/read_tar/d", b"late edge:9 xyz");
    put(root, "corpus/edit/a", b"breaks edge:7");
    put(root, "corpus/edit/b", b"fine edge:7 xy");
    let snapshot = results::read(root).expect("read");
    let mut repository = repository();
    repository.crashes.clear();
    let mut stand = Stand::default();
    let plan = plan(&snapshot, &repository, &mut stand, day("2026-12-22")).expect("planned");
    assert_eq!(
        plan.added,
        [
            (
                "fuzz/corpus/edit/2026-12-22".to_owned(),
                b"fine edge:7 xy".to_vec()
            ),
            (
                "fuzz/corpus/read_tar/2026-12-22".to_owned(),
                b"fine edge:9 xy".to_vec()
            ),
        ]
    );
    // One that crashes the target as it is judged is a row and a find,
    // and keeps no other out either.
    assert_eq!(
        plan.found,
        ["corpus/edit/a, at 73472ece: panicked at edit.rs:1:1: boom"]
    );
    let said = plan.said.join("\n");
    for line in [
        "corpus/read_tar/a: adds coverage, but the fuzz stage's measurement takes it for no \
         seed, and stays out",
        "corpus/read_tar: of 3 new input(s), 2 add coverage over the committed corpus, 1 \
         joined it",
    ] {
        assert!(said.contains(line), "{line} in {said}");
    }
}

/// Requirement (archreview: an open row closes once its input passes,
/// however full the corpus): an input of an open row is run through
/// its target first, whether or not it would be a candidate --
/// crashing still, its row stays at the new revision; past the budget,
/// a row whose regression is a unit test; passing, a regression named
/// for it -- and is never a candidate besides. An open row whose input
/// is gone from a corpus the results hold goes (a campaign minimised it
/// away, which the `fuzz` stage runs only once every seed passed); one
/// of a target whose corpus they do not hold is kept.
#[test]
fn an_open_row_s_input_is_tried_first_and_closes_when_it_passes() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    put(root, "corpus/read_tar/still", b"crash still");
    put(root, "corpus/read_tar/b-slow", b"slow");
    put(root, "corpus/read_tar/id:000007,src:000001", b"fixed");
    put(root, "corpus/read_tar/same", b"the same edges");
    let snapshot = results::read(root).expect("read");
    let mut repository = repository();
    repository.crashes = ["still", "b-slow", "id:000007,src:000001", "minimised"]
        .into_iter()
        .map(|name| Crash {
            input: format!("corpus/read_tar/{name}"),
            ..crash("read_tar", "x")
        })
        .collect();
    // A row of a target whose corpus the results do not hold: kept.
    repository.crashes.push(Crash {
        input: "corpus/edit/kept".to_owned(),
        ..crash("edit", "x")
    });
    let plan = planned(&snapshot, &repository);
    let rows: Vec<_> = plan.crashes.iter().map(row).collect();
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(rows[2].0, "corpus/edit/kept");
    assert_eq!(rows[0].0, "corpus/read_tar/b-slow");
    assert_eq!(
        rows[1],
        parts(
            "corpus/read_tar/still",
            "73472ece",
            "panicked at read_tar.rs:1:1: boom",
            "2026-12-18"
        )
    );
    assert_eq!(
        added(&plan),
        ["fuzz/corpus/read_tar/crash-id-000007-src-000001"]
    );
    assert_eq!(plan.found, Vec::<String>::new());
    let said = plan.said.join("\n");
    for line in [
        "corpus/read_tar: of 1 new input(s), 0 add coverage",
        "corpus/read_tar/minimised: gone from its target's corpus, which a campaign \
         minimised once it passed, and the row with it",
        "corpus/edit/kept: not in the results, and kept as it was",
    ] {
        assert!(said.contains(line), "{line} in {said}");
    }
}

/// A mutation run's directory of the fixtures.
pub(super) fn run(
    root: &Path,
    name: &str,
    baseline: &str,
    ended: &str,
    missed: &str,
    caught: &str,
) {
    put(
        root,
        &format!("mutants/{name}/outcomes.json"),
        format!(
            r#"{{"outcomes":[{{"scenario":"Baseline","summary":"{baseline}"}}],"end_time":"{ended}"}}"#
        )
        .as_bytes(),
    );
    put(
        root,
        &format!("mutants/{name}/missed.txt"),
        missed.as_bytes(),
    );
    put(
        root,
        &format!("mutants/{name}/caught.txt"),
        caught.as_bytes(),
    );
}

/// The sources of a repository: each file's text, none where it is gone.
fn sources(files: &[(&str, Option<&str>)]) -> BTreeMap<String, Option<String>> {
    files
        .iter()
        .map(|(path, text)| ((*path).to_owned(), text.map(str::to_owned)))
        .collect()
}

fn survivor(path: &str, mutation: &str, count: u32, seen: &str) -> Survivor {
    Survivor {
        path: path.to_owned(),
        mutation: mutation.to_owned(),
        count,
        at: (1..=count).map(|line| (line, 1)).collect(),
        seen: day(seen),
        revision: "0349a0d1".to_owned(),
    }
}

/// The runs of the survivors' test: part 0 at two revisions, the newer
/// catching what the older found; part 1 at a baseline that failed;
/// and a run of the changed code alone.
fn four_runs(root: &Path) {
    run(
        root,
        "00-d3e45266-20261209T0606",
        "Success",
        "2026-12-09T07:00:00Z",
        "crates/a/src/x.rs:1:1: replace + with -\n",
        "",
    );
    run(
        root,
        "00-0349a0d1-20261212T0606",
        "Success",
        "2026-12-12T07:00:00Z",
        "crates/a/src/x.rs:9:2: replace * with /\ncrates/a/src/x.rs:3:1: replace * with /\ncrates/b/src/y.rs:2:2: replace f -> bool with true\ncrates/g/src/old.rs:1:1: replace + with -\n",
        "crates/a/src/x.rs:1:1: replace + with -\n",
    );
    run(
        root,
        "01-73472ece-20261222T0921",
        "Failure",
        "2026-12-22T09:30:00Z",
        "crates/c/src/z.rs:1:1: replace a with b\n",
        "",
    );
    run(
        root,
        "diff-0349a0d1-73472ece-20261222T1000",
        "Success",
        "2026-12-22T10:30:00Z",
        "crates/d/src/w.rs:1:1: replace a with b\n",
        "crates/a/src/x.rs:3:1: replace * with /\n",
    );
}

/// Requirement (decision 0059: surviving mutants listed per crate;
/// the coordinator, 2026-12-22: a new row is the find, each row a
/// task): state transitions of a row -- caught
/// by its part's newer run, it goes; new, it comes; found again, it
/// keeps its first day; untested since a part ran last, it stays;
/// untested though every part has run since it was found, its file
/// gone from the checkout, or its function gone from its file, it goes,
/// and a survivor a run finds of code that is gone is no row -- a run
/// whose baseline failed and a run of the changed code alone count for
/// nothing.
#[test]
fn each_part_s_newest_tested_run_decides_its_survivors() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    four_runs(root);
    let snapshot = results::read(root).expect("read");
    let repository = Repository {
        survivors: vec![
            survivor("crates/a/src/x.rs", "replace + with -", 1, "2026-12-01"),
            Survivor {
                revision: "d3e45266".to_owned(),
                ..survivor(
                    "crates/a/src/x.rs",
                    "replace < with > in renamed",
                    1,
                    "2026-12-01",
                )
            },
            survivor(
                "crates/b/src/y.rs",
                "replace f -> bool with true",
                1,
                "2026-12-02",
            ),
            survivor("crates/e/src/v.rs", "replace a with b", 2, "2026-12-03"),
            survivor(
                "crates/e/src/u.rs",
                "replace g -> u8 with 0",
                1,
                "2026-12-03",
            ),
            survivor(
                "crates/f/src/removed.rs",
                "replace a with b",
                1,
                "2026-12-03",
            ),
        ],
        sources: sources(&[
            ("crates/a/src/x.rs", Some("fn renamed() {}")),
            ("crates/b/src/y.rs", Some("fn f() -> bool { true }")),
            ("crates/e/src/u.rs", Some("fn g_renamed() -> u8 { 1 }")),
            ("crates/e/src/v.rs", Some("fn a() {}")),
            ("crates/f/src/removed.rs", None),
            ("crates/g/src/old.rs", None),
        ]),
        ..Repository::default()
    };
    let plan = planned(&snapshot, &repository);
    let rows: Vec<(&str, u32, &str, &str)> = plan
        .survivors
        .iter()
        .map(|row| {
            (
                row.path.as_str(),
                row.count,
                row.revision.as_str(),
                row.mutation.as_str(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("crates/a/src/x.rs", 2, "0349a0d1", "replace * with /"),
            (
                "crates/b/src/y.rs",
                1,
                "0349a0d1",
                "replace f -> bool with true"
            ),
            ("crates/e/src/v.rs", 2, "0349a0d1", "replace a with b"),
        ]
    );
    assert_eq!(plan.survivors[0].at, [(3, 1), (9, 2)]);
    assert_eq!(
        plan.survivors[0].seen,
        day("2026-12-22"),
        "new: the day it entered, the import's"
    );
    assert_eq!(
        plan.survivors[1].seen,
        day("2026-12-02"),
        "found again: its first day"
    );
    // `*` in crates/a is new; `f` in crates/b was listed.
    assert_eq!(
        plan.found,
        [
            "crates/a: 1 mutation(s) survive that the table did not list, the first \
             `replace * with /` in crates/a/src/x.rs"
        ]
    );
    let said = plan.said.join("\n");
    for line in [
        "`replace < with > in renamed` in crates/a/src/x.rs, found at d3e45266, is found by no part, and every part has run since",
        "crates/f/src/removed.rs: 1 survivor(s) of code that is gone, no row: the checkout no longer has the file",
        "crates/g/src/old.rs: 1 survivor(s) of code that is gone, no row: the checkout no longer has the file",
        "crates/e/src/u.rs: 1 survivor(s) of code that is gone, no row: the file no longer names the function it was made in",
    ] {
        assert!(said.contains(line), "{line} in {said}");
    }
}

/// Requirement (decision 0059: a new find as loud as a red test): a
/// mutation the table did not list is a find, said once its crate; one
/// more instance of a listed one is none.
#[test]
fn a_mutation_the_table_did_not_list_is_a_find() {
    assert_eq!(super::crate_of("crates/a/src/x.rs"), "crates/a");
    // After the move, a crate's directory under its place.
    assert_eq!(
        super::crate_of("crates/foundation/atomos-a/src/x.rs"),
        "crates/foundation/atomos-a"
    );
    assert_eq!(
        super::crate_of("crates/desktop/apps/clocks/atomos-clocks/src/x.rs"),
        "crates/desktop/apps/clocks/atomos-clocks"
    );
    assert_eq!(super::crate_of("xtask/src/main.rs"), "xtask");
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    run(
        root,
        "00-d3e45266-20261209T0606",
        "Success",
        "2026-12-09T07:00:00Z",
        "crates/a/src/x.rs:1:1: replace + with -\ncrates/a/src/x.rs:4:1: replace + with -\ncrates/a/src/x.rs:2:1: replace - with +\n",
        "",
    );
    let snapshot = results::read(root).expect("read");
    let repository = Repository {
        survivors: vec![survivor(
            "crates/a/src/x.rs",
            "replace + with -",
            1,
            "2026-12-01",
        )],
        sources: sources(&[("crates/a/src/x.rs", Some(""))]),
        ..Repository::default()
    };
    assert_eq!(
        planned(&snapshot, &repository).found,
        [
            "crates/a: 1 mutation(s) survive that the table did not list, the first \
             `replace - with +` in crates/a/src/x.rs"
        ]
    );
}

/// State transitions across parts: each part's newest run counts the
/// instances of a mutation it tested -- at two revisions, the one that
/// moved between the parts counting twice until its older part runs
/// again; at one revision, each part its own -- the row at the newest
/// part's revision; and a part that catches its instances takes them
/// off.
#[test]
fn a_mutation_s_instances_are_counted_by_each_part_that_tested_them() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    let mutation = "crates/a/src/x.rs:{}:1: replace + with -\n";
    run(
        root,
        "01-0349a0d1-20261212T0606",
        "Success",
        "2026-12-12T07:00:00Z",
        &(mutation.replace("{}", "8") + &mutation.replace("{}", "5")),
        "",
    );
    run(
        root,
        "00-d3e45266-20261209T0606",
        "Success",
        "2026-12-09T07:00:00Z",
        &mutation.replace("{}", "2"),
        "",
    );
    let snapshot = results::read(root).expect("read");
    let repository = Repository {
        sources: sources(&[("crates/a/src/x.rs", Some(""))]),
        ..Repository::default()
    };
    let plan = planned(&snapshot, &repository);
    assert_eq!(plan.survivors.len(), 1);
    assert_eq!(plan.survivors[0].count, 3);
    assert_eq!(plan.survivors[0].at, [(2, 1), (5, 1), (8, 1)]);
    assert_eq!(plan.survivors[0].revision, "0349a0d1");
    assert_eq!(plan.survivors[0].seen, day("2026-12-22"));

    // Part 0 runs at part 1's revision: its run counts for it.
    run(
        root,
        "00-0349a0d1-20261212T0506",
        "Success",
        "2026-12-12T06:00:00Z",
        &mutation.replace("{}", "12"),
        "",
    );
    let snapshot = results::read(root).expect("read");
    let plan = planned(&snapshot, &repository);
    assert_eq!(plan.survivors[0].count, 3);
    assert_eq!(plan.survivors[0].at, [(5, 1), (8, 1), (12, 1)]);

    // Part 1 runs again and catches its two: part 0's one stays.
    run(
        root,
        "01-0349a0d1-20261212T0606",
        "Success",
        "2026-12-12T07:00:00Z",
        "",
        &(mutation.replace("{}", "8") + &mutation.replace("{}", "5")),
    );
    let snapshot = results::read(root).expect("read");
    let plan = planned(&snapshot, &repository);
    assert_eq!(plan.survivors.len(), 1);
    assert_eq!(plan.survivors[0].at, [(12, 1)]);
}

/// The results of [`a_scoped_run_decides_the_rows_of_the_files_it_tested_whole`]
/// written under `root`: a crate's two parts and a block's scoped run
/// between them; and the table they are imported over.
fn a_scoped_run_among_parts(root: &Path) -> Repository {
    run(
        root,
        "atomos-a.1of2-0349a0d1-20261212T0606",
        "Success",
        "2026-12-12T07:00:00Z",
        "crates/a/src/x.rs:3:1: replace * with / in f\n",
        "",
    );
    run(
        root,
        "scoped-d2e9486d-20261231T0406",
        "Success",
        "2026-12-31T05:00:00Z",
        "crates/a/src/x.rs:7:1: replace == with != in f\n",
        "crates/a/src/x.rs:3:1: replace * with / in f\ncrates/a/src/x.rs:1:1: replace + with - in f\n",
    );
    // A mutant whose tests ran past their time is caught by nobody: its
    // row stays (M0.133).
    put(
        root,
        "mutants/scoped-d2e9486d-20261231T0406/timeout.txt",
        b"crates/a/src/x.rs:9:1: replace / with * in f\n",
    );
    run(
        root,
        "atomos-a.0of2-d2e9486d-20261231T0606",
        "Success",
        "2026-12-31T07:00:00Z",
        "crates/a/src/x.rs:5:1: replace - with + in f\n",
        "",
    );
    Repository {
        survivors: vec![
            survivor(
                "crates/a/src/x.rs",
                "replace + with - in f",
                1,
                "2026-12-01",
            ),
            survivor(
                "crates/a/src/x.rs",
                "replace < with <= in f",
                1,
                "2026-12-01",
            ),
            survivor(
                "crates/a/src/x.rs",
                "replace / with * in f",
                1,
                "2026-12-01",
            ),
            survivor(
                "crates/b/src/y.rs",
                "replace a with b in g",
                1,
                "2026-12-02",
            ),
        ],
        sources: sources(&[
            ("crates/a/src/x.rs", Some("fn f() {}")),
            ("crates/b/src/y.rs", Some("fn g() {}")),
        ]),
        ..Repository::default()
    }
}

/// Verifies: REQ-CI-440. Technique: state transitions of a row under a
/// block's scoped run (`scoped-<revision>-<time>`, archreview-r48's
/// addendum to 02-survivors) among a crate's parts, in the order of their
/// end -- a row the scoped run caught goes; a row of a file it tested whole
/// that it never made (its code gone) goes; an older part's survivor it
/// caught goes; a survivor it found is a find; a part that ended after it
/// and found one keeps it; a row whose mutant ran past its time stays; a
/// row of a file it did not test stays -- and the
/// mutation job's state, which a block's run is no run of. Oracle: the
/// import's rule in survivors' documentation: the newest verdict on a file
/// tested whole decides each of its rows.
#[test]
fn a_scoped_run_decides_the_rows_of_the_files_it_tested_whole() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    let repository = a_scoped_run_among_parts(root);
    let snapshot = results::read(root).expect("read");
    let plan = plan(
        &snapshot,
        &repository,
        &mut Stand::default(),
        day("2026-12-31"),
    )
    .expect("planned");
    let rows: Vec<(&str, &str, String)> = plan
        .survivors
        .iter()
        .map(|row| {
            (
                row.path.as_str(),
                row.mutation.as_str(),
                row.seen.to_string(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (
                "crates/a/src/x.rs",
                "replace - with + in f",
                "2026-12-31".to_owned()
            ),
            (
                "crates/a/src/x.rs",
                "replace / with * in f",
                "2026-12-01".to_owned()
            ),
            (
                "crates/a/src/x.rs",
                "replace == with != in f",
                "2026-12-31".to_owned()
            ),
            (
                "crates/b/src/y.rs",
                "replace a with b in g",
                "2026-12-02".to_owned()
            ),
        ]
    );
    // Each row a scoped run closes is said, as every row that goes is.
    for mutation in ["replace + with - in f", "replace < with <= in f"] {
        assert!(
            plan.said.contains(&format!(
                "ci/mutants-survived.tsv: `{mutation}` in crates/a/src/x.rs, found at 0349a0d1, \
                 survives no scoped run of its file: the row goes"
            )),
            "{mutation}: {:?}",
            plan.said
        );
    }
    let scoped = runs::read("scoped-d2e9486d-20261231T0406").expect("a scoped run's name");
    assert_eq!(scoped.revision(), "d2e9486d");
    assert_eq!(scoped.said(), "the files scoped at 2026-12-31T04:06:00Z");
}

/// A row of the table at `revision`, as [`survivor`] makes one.
fn survivor_at(path: &str, mutation: &str, seen: &str, revision: &str) -> Survivor {
    Survivor {
        revision: revision.to_owned(),
        ..survivor(path, mutation, 1, seen)
    }
}

/// The rows a plan keeps, each by its mutation.
fn kept(plan: &Plan) -> Vec<&str> {
    plan.survivors
        .iter()
        .map(|row| row.mutation.as_str())
        .collect()
}

/// Verifies: REQ-CI-440. Technique: equivalence classes of a row of a file
/// a scoped run tested whole, by when it was written against the run's end
/// -- entered days before; entered days before at a revision whose only
/// part, of another file, ended after it: held by that part; entered on
/// its day at a revision no part ran at; entered on its day at a revision
/// whose part ended after it; entered days after, a shard's find the
/// shard's newer run no longer holds (the survivors block's reviews,
/// finding 1 of each).
/// Oracle: the rule in survivors' documentation -- a scoped run closes
/// only the rows written before it ended; a row found after it keeps its
/// row until a run tests it.
#[test]
fn a_scoped_run_closes_only_the_rows_written_before_it_ended() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    run(
        root,
        "scoped-d2e9486d-20261220T0406",
        "Success",
        "2026-12-20T05:00:00Z",
        "",
        "crates/a/src/x.rs:1:1: replace + with - in f\n",
    );
    // A part of another file, which tells when its revision's runs ended.
    run(
        root,
        "atomos-a.0of1-5e5e5e5e-20261220T0606",
        "Success",
        "2026-12-20T07:00:00Z",
        "",
        "crates/a/src/y.rs:1:1: replace a with b in g\n",
    );
    let x = "crates/a/src/x.rs";
    let repository = Repository {
        survivors: vec![
            survivor_at(x, "replace < with <= in f", "2026-12-10", "0349a0d1"),
            // A row of the base at a revision whose only part, of y.rs
            // alone, ended after the scoped run of x.rs: a part of another
            // file at the row's revision holds it (the survivors block's
            // second and third reviews, finding 1).
            survivor_at(x, "replace - with + in f", "2026-12-10", "5e5e5e5e"),
            survivor_at(x, "replace * with / in f", "2026-12-20", "0349a0d1"),
            survivor_at(x, "replace == with != in f", "2026-12-20", "5e5e5e5e"),
            survivor_at(x, "replace > with < in f", "2026-12-28", "5e5e5e5e"),
        ],
        sources: sources(&[
            (x, Some("fn f() {}")),
            ("crates/a/src/y.rs", Some("fn g() {}")),
        ]),
        ..Repository::default()
    };
    let snapshot = results::read(root).expect("read");
    let plan = plan(
        &snapshot,
        &repository,
        &mut Stand::default(),
        day("2026-12-31"),
    )
    .expect("planned");
    assert_eq!(
        kept(&plan),
        [
            "replace - with + in f",
            "replace == with != in f",
            "replace > with < in f"
        ]
    );
    for gone in ["replace < with <= in f", "replace * with / in f"] {
        assert!(
            plan.said
                .iter()
                .any(|line| line.contains(&format!("`{gone}`"))
                    && line.ends_with("survives no scoped run of its file: the row goes")),
            "{gone}: {:?}",
            plan.said
        );
    }
}

/// Verifies: REQ-CI-440. Technique: decision table of a scoped run by its
/// revision -- one `HEAD` holds, one it lacks (a block's tests, never
/// landed: decision 1 (a) of the survivors block's second review) -- over
/// a row whose mutant it caught and a survivor the table lacks. Oracle: the
/// rule in survivors' documentation -- a scoped run at a revision `HEAD`
/// holds closes the row and brings its find; one at a revision `HEAD`
/// lacks closes nothing, finds nothing, and is said.
#[test]
fn a_scoped_run_at_a_revision_head_lacks_closes_nothing() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    let x = "crates/a/src/x.rs";
    let (caught, missed) = ("replace < with <= in f", "replace / with * in f");
    run(
        root,
        "scoped-0c0c0c0c-20261220T0406",
        "Success",
        "2026-12-20T05:00:00Z",
        &format!("{x}:1:1: {missed}\n"),
        &format!("{x}:2:1: {caught}\n"),
    );
    let snapshot = results::read(root).expect("read");
    let held = Repository {
        survivors: vec![survivor_at(x, caught, "2026-12-10", "0349a0d1")],
        sources: sources(&[(x, Some("fn f() {}"))]),
        ..Repository::default()
    };
    let lacked = Repository {
        unheld: BTreeSet::from(["0c0c0c0c".to_owned()]),
        ..held.clone()
    };
    let at = |repository: &Repository| {
        plan(
            &snapshot,
            repository,
            &mut Stand::default(),
            day("2026-12-31"),
        )
        .expect("planned")
    };
    let closing = at(&held);
    assert_eq!(kept(&closing), [missed]);
    let lacking = at(&lacked);
    assert_eq!(kept(&lacking), [caught]);
    assert!(
        lacking.said.iter().any(|line| line
            == "ci/mutants-survived.tsv: the files scoped at 2026-12-20T04:06:00Z of 0c0c0c0c, \
                a revision `HEAD` does not hold, closes no row and finds none"),
        "{:?}",
        lacking.said
    );
}

/// Verifies: REQ-CI-440. Technique: decision table of a part's survivor of
/// a row a commit took off the table -- the part's revision without that
/// commit, though the part ended after it; the part's revision holding it
/// (decision 2 (b) of the survivors block's review). Oracle: the rule in
/// survivors' documentation -- a survivor of code without the closing test
/// enters no row and is said; one of code with it is a find.
#[test]
fn a_part_without_the_commit_that_closed_a_row_opens_it_not_again() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    let (older, newer) = ("replace + with - in f", "replace - with + in f");
    run(
        root,
        "atomos-a.0of2-0a0a0a0a-20261231T0606",
        "Success",
        "2027-01-02T07:00:00Z",
        &format!("crates/a/src/x.rs:1:1: {older}\n"),
        "",
    );
    run(
        root,
        "atomos-a.1of2-0b0b0b0b-20261231T0606",
        "Success",
        "2027-01-02T07:00:00Z",
        &format!("crates/a/src/x.rs:2:1: {newer}\n"),
        "",
    );
    let snapshot = results::read(root).expect("read");
    let mut repository = Repository {
        sources: sources(&[("crates/a/src/x.rs", Some("fn f() {}"))]),
        ..Repository::default()
    };
    let key = |mutation: &str| ("crates/a/src/x.rs".to_owned(), mutation.to_owned());
    assert_eq!(
        missed_off_the_table(&snapshot, &repository),
        BTreeMap::from([
            (key(older), BTreeSet::from(["0a0a0a0a".to_owned()])),
            (key(newer), BTreeSet::from(["0b0b0b0b".to_owned()])),
        ])
    );
    let closed = |lacking: &[&str]| Closed {
        commit: "c1c1c1c1".to_owned(),
        lacking: lacking
            .iter()
            .map(|revision| (*revision).to_owned())
            .collect(),
    };
    repository.closed = BTreeMap::from([
        (key(older), closed(&["0a0a0a0a"])),
        (key(newer), closed(&[])),
    ]);
    let plan = plan(
        &snapshot,
        &repository,
        &mut Stand::default(),
        day("2027-01-02"),
    )
    .expect("planned");
    assert_eq!(kept(&plan), [newer]);
    assert!(
        plan.said.contains(&format!(
            "ci/mutants-survived.tsv: `{older}` in crates/a/src/x.rs, found at 0a0a0a0a, a \
             revision without c1c1c1c1, which took its row off: no row"
        )),
        "{:?}",
        plan.said
    );
    assert_eq!(plan.found.len(), 1, "{:?}", plan.found);
}

/// Verifies: REQ-CI-440. Technique: equivalence classes of a row in the
/// table's history, newest first -- taken off and never put back; changed
/// in place, then taken off by an older commit; a header line; a row never
/// taken off. Oracle: Git's patch format (`-` a line removed, `+` one
/// added): the newest commit that removes the row and adds none took it off.
#[test]
fn the_commit_that_took_a_row_off_is_read_from_the_table_s_history() {
    let row = |sign: char, mutation: &str, count: u32| {
        format!("{sign}crates/a/src/x.rs\t{mutation}\t{count}\t1:1\t2026-12-01\t0349a0d1\n")
    };
    let header = "--- a/ci/mutants-survived.tsv\n+++ b/ci/mutants-survived.tsv\n@@ -3 +3 @@\n";
    let said = format!(
        "\0c3\n\n{header}{}-# the header\n+# the header anew\n\0c2\n\n{header}{}{}\0c1\n\n{header}{}",
        row('-', "replace + with - in f", 2),
        row('-', "replace + with - in f", 1),
        row('+', "replace + with - in f", 2),
        row('-', "replace - with + in f", 1),
    );
    let key = |mutation: &str| ("crates/a/src/x.rs".to_owned(), mutation.to_owned());
    let wanted = BTreeSet::from([
        key("replace + with - in f"),
        key("replace - with + in f"),
        key("replace * with / in f"),
    ]);
    assert_eq!(
        taken_off(&said, &wanted),
        BTreeMap::from([
            (key("replace + with - in f"), "c3".to_owned()),
            (key("replace - with + in f"), "c1".to_owned()),
        ])
    );
}

/// Verifies: REQ-CI-440. Technique: equivalence classes of the history's
/// entries the reading passes over -- an entry with no commit's name; a
/// row removed that no one asked after; a row an older commit removed
/// again after a newer one took it off. Oracle: the documented rule -- the
/// newest commit that removes a wanted row and adds none took it off, and
/// an older removal of it changes nothing.
#[test]
fn the_history_s_empty_entries_unwanted_rows_and_older_removals_change_nothing() {
    let row =
        |mutation: &str| format!("-crates/a/src/x.rs\t{mutation}\t1\t1:1\t2026-12-01\t0349a0d1\n");
    let header = "--- a/ci/mutants-survived.tsv\n+++ b/ci/mutants-survived.tsv\n@@ -3 +3 @@\n";
    let (wanted_row, unwanted_row) = ("replace + with - in f", "replace / with * in f");
    let said = format!(
        "\0\0c2\n\n{header}{}{}\0c1\n\n{header}{}",
        row(wanted_row),
        row(unwanted_row),
        row(wanted_row),
    );
    let key = |mutation: &str| ("crates/a/src/x.rs".to_owned(), mutation.to_owned());
    assert_eq!(
        taken_off(&said, &BTreeSet::from([key(wanted_row)])),
        BTreeMap::from([(key(wanted_row), "c2".to_owned())])
    );
}

/// Verifies: REQ-CI-440. Technique: equivalence classes of a part's
/// survivor -- one the table holds; one it lacks, found by two parts at
/// the same revision without the commit that took its row off. Oracle:
/// the documented rules -- a survivor the table holds is no row a commit
/// may have taken off; a survivor kept off is said once for its revision,
/// however many parts there found it.
#[test]
fn a_held_survivor_is_not_missed_and_one_kept_off_is_said_once_a_revision() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    let x = "crates/a/src/x.rs";
    let (held, off) = ("replace * with / in f", "replace + with - in f");
    for part in ["atomos-a.0of2", "atomos-a.1of2"] {
        run(
            root,
            &format!("{part}-0a0a0a0a-20261231T0606"),
            "Success",
            "2027-01-02T07:00:00Z",
            &format!("{x}:1:1: {held}\n{x}:2:1: {off}\n"),
            "",
        );
    }
    let snapshot = results::read(root).expect("read");
    let key = |mutation: &str| (x.to_owned(), mutation.to_owned());
    let mut repository = Repository {
        survivors: vec![survivor_at(x, held, "2026-12-10", "0a0a0a0a")],
        sources: sources(&[(x, Some("fn f() {}"))]),
        ..Repository::default()
    };
    assert_eq!(
        missed_off_the_table(&snapshot, &repository),
        BTreeMap::from([(key(off), BTreeSet::from(["0a0a0a0a".to_owned()]))])
    );
    repository.closed = BTreeMap::from([(
        key(off),
        Closed {
            commit: "c1c1c1c1".to_owned(),
            lacking: BTreeSet::from(["0a0a0a0a".to_owned()]),
        },
    )]);
    let plan = plan(
        &snapshot,
        &repository,
        &mut Stand::default(),
        day("2027-01-02"),
    )
    .expect("planned");
    assert_eq!(kept(&plan), [held]);
    assert_eq!(
        plan.said
            .iter()
            .filter(|line| line.contains(&format!("`{off}`")))
            .count(),
        1,
        "{:?}",
        plan.said
    );
}

/// Partition of the runs whose mutants name files: one that tested,
/// one whose baseline failed, one that has not ended. Oracle: the
/// import's definition -- the files read are those of the runs that
/// tested.
#[test]
fn the_files_named_are_those_of_the_runs_that_tested() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    run(
        root,
        "00-d3e45266-20261209T0606",
        "Success",
        "2026-12-09T07:00:00.999999999Z",
        "a.rs:1:1: x\n",
        "a.rs:2:1: y\n",
    );
    run(
        root,
        "01-73472ece-20261222T0921",
        "Failure",
        "2026-12-22T09:30:00Z",
        "",
        "",
    );
    std::fs::create_dir_all(root.join("mutants/02-73472ece-20261222T1021")).expect("made");
    let snapshot = results::read(root).expect("read");
    assert_eq!(super::named(&snapshot), ["a.rs"].into());
}

/// Verifies: REQ-CI-328. Technique: state transitions of a crate's
/// cut -- two parts, then one after its mutants were cut anew. Oracle:
/// the import's definition: a crate's parts are those of its newest
/// cut, so a survivor only an older cut's part found is found by none.
#[test]
fn a_crate_s_parts_are_those_of_its_newest_cut() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    run(
        root,
        "atomos-dhcp.1of2-d3e45266-20261223T0700",
        "Success",
        "2026-12-23T07:10:00Z",
        "crates/atomos-dhcp/src/a.rs:2:1: replace + with - in add\n",
        "",
    );
    // The checkout holds the code the survivor was made of.
    let repository = Repository {
        sources: sources(&[(
            "crates/atomos-dhcp/src/a.rs",
            Some("fn add(a: u8) -> u8 { a + 1 }"),
        )]),
        ..Repository::default()
    };
    let snapshot = results::read(root).expect("read");
    assert_eq!(planned(&snapshot, &repository).survivors.len(), 1);
    run(
        root,
        "atomos-dhcp.0of1-73472ece-20261223T0800",
        "Success",
        "2026-12-23T08:10:00Z",
        "",
        "crates/atomos-dhcp/src/b.rs:4:1: replace f -> u8 with 0\n",
    );
    let snapshot = results::read(root).expect("read");
    assert_eq!(planned(&snapshot, &repository).survivors, Vec::new());
}

/// The record's line of a part of `package` at `key` that tested
/// `caught` and `missed`, ended at `ended`.
fn part(package: &str, key: &str, ended: &str, caught: usize, missed: usize) -> String {
    format!("{ended}\t{package}\t{key}\t0/1\td3e45266\ttested\t{caught}\t{missed}\t0\t1\n")
}

/// Verifies: REQ-CI-329. Technique: equivalence partitioning of a
/// pass's crate -- one the workspace holds, one it does not. Oracle:
/// foldq's note of 2026-12-24 -- a row of the record, which the router's
/// VM writes, is a crate's score only where the crate is the
/// workspace's.
#[test]
fn a_pass_of_no_crate_of_the_workspace_is_a_find_and_no_score() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    std::fs::create_dir_all(root.join("mutants")).expect("made");
    let workspace = Repository {
        revision: "d3e45266".to_owned(),
        packages: ["atomos-a".to_owned()].into(),
        ..Repository::default()
    };
    let record = [
        part("atomos-a", "k1", "2026-12-23T07:00:00Z", 9, 1),
        part("atomos-forged", "k1", "2026-12-23T07:00:00Z", 1, 0),
    ]
    .concat();
    put(root, "mutation.tsv", record.as_bytes());
    let snapshot = results::read(root).expect("read");
    let refused = planned(&snapshot, &workspace);
    assert_eq!(
        refused.found,
        [
            "mutation.tsv: the mutation record holds a pass of \"atomos-forged\", which is \
             no crate of the workspace at d3e45266: a crate since gone or renamed, or a wrong \
             or forged row, written into no score"
        ]
    );
    assert_eq!(
        refused
            .scores
            .iter()
            .map(|row| row.package.as_str())
            .collect::<Vec<_>>(),
        ["atomos-a"]
    );
}

/// Verifies: REQ-CI-329. Technique: state transitions of a crate's
/// score -- new, risen, equal, fallen, an older pass than the row's.
/// Oracle: roadmap M0.220 -- a score only ever rises, as coverage is
/// held: a fall keeps the row and is a find.
#[test]
fn a_crate_s_score_only_ever_rises_and_a_fall_is_a_find() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    std::fs::create_dir_all(root.join("mutants")).expect("made");
    let record = [
        part("atomos-a", "k1", "2026-12-23T07:00:00Z", 9, 1),
        part("atomos-b", "k1", "2026-12-23T07:00:00Z", 5, 5),
        part("atomos-c", "k1", "2026-12-23T07:00:00Z", 3, 0),
        // A pass that tested no mutant, every one unviable: no score.
        part("atomos-d", "k1", "2026-12-23T07:00:00Z", 0, 0),
    ]
    .concat();
    let workspace = Repository {
        revision: "d3e45266".to_owned(),
        packages: ["atomos-a", "atomos-b", "atomos-c", "atomos-d"]
            .map(str::to_owned)
            .into(),
        ..Repository::default()
    };
    put(root, "mutation.tsv", record.as_bytes());
    let snapshot = results::read(root).expect("read");
    let first = planned(&snapshot, &workspace);
    let scored: Vec<(&str, u32)> = first
        .scores
        .iter()
        .map(|row| (row.package.as_str(), row.hundredths))
        .collect();
    assert_eq!(
        scored,
        [("atomos-a", 9000), ("atomos-b", 5000), ("atomos-c", 10_000)]
    );
    assert!(first.found.is_empty(), "{:?}", first.found);
    assert!(
        first.said.iter().any(|said| said
            == "ci/mutation-scores.tsv: atomos-a: 90.00 % (9 caught, 1 \
                                 survived, 0 timed out, 1 unviable) at d3e45266"),
        "{:?}",
        first.said
    );
    // A newer pass: a rises, b falls, c stays; an older pass of a
    // changes nothing.
    let newer = [
        record,
        part("atomos-a", "k2", "2026-12-23T08:00:00Z", 10, 0),
        part("atomos-b", "k2", "2026-12-23T08:00:00Z", 4, 6),
        part("atomos-c", "k2", "2026-12-23T08:00:00Z", 4, 0),
    ]
    .concat();
    put(root, "mutation.tsv", newer.as_bytes());
    let snapshot = results::read(root).expect("read");
    let repository = Repository {
        scores: first.scores.clone(),
        ..workspace.clone()
    };
    let second = planned(&snapshot, &repository);
    let scored: Vec<(&str, u32, usize)> = second
        .scores
        .iter()
        .map(|row| (row.package.as_str(), row.hundredths, row.caught))
        .collect();
    assert_eq!(
        scored,
        [
            ("atomos-a", 10_000, 10),
            ("atomos-b", 5000, 5),
            ("atomos-c", 10_000, 4)
        ]
    );
    assert_eq!(
        second.found,
        [
            "atomos-b: its mutation score fell from 50.00 % at d3e45266 to 40.00 % at d3e45266: \
          its tests let through mutants they caught (roadmap M0.220); its survivors are rows \
          of ci/mutants-survived.tsv"
        ]
    );
    // The table written reads back as the plan's rows.
    assert_eq!(
        crate::continuous::tables::scores::read(
            &crate::continuous::tables::scores::write(&second.scores).expect("written")
        )
        .expect("its form"),
        second.scores
    );
}

/// Property (metamorphic): an import of results the checkout already
/// holds -- the same results imported twice -- finds nothing, adds
/// nothing, and writes the same tables.
#[test]
fn the_same_results_imported_twice_change_nothing_the_second_time() {
    let directory = tempfile::tempdir().expect("a directory");
    let checkout = directory.path().join("checkout");
    let results = directory.path().join("results");
    put(&checkout, "fuzz/src/bin/edit.rs", b"");
    put(&checkout, "fuzz/corpus/edit/a", b"seed");
    std::fs::create_dir_all(checkout.join("ci")).expect("made");
    put(&results, "crashes/edit/c1", b"crash one");
    put(&results, "crashes/edit/c2", b"passes now");
    put(&results, "corpus/edit/s1", b"new seed");
    put(
        &results,
        "corpus/edit/id:000002,src:000001",
        b"a crash in the corpus",
    );
    run(
        &results,
        "00-d3e45266-20261209T0606",
        "Success",
        "2026-12-09T07:00:00Z",
        "crates/a/src/x.rs:1:1: replace + with -\n",
        "crates/a/src/x.rs:2:1: replace - with +\n",
    );
    put(&checkout, "crates/a/src/x.rs", b"");
    let snapshot = results::read(&results).expect("read");
    let named = super::named(&snapshot);
    let read = || Repository::read(&checkout, "73472ece".to_owned(), &named).expect("read");
    let first = planned(&snapshot, &read());
    assert_eq!(first.found.len(), 3, "{:?}", first.found);
    apply(&checkout, &first).expect("applied");
    let second = planned(&snapshot, &read());
    assert_eq!(second.found, Vec::<String>::new());
    assert_eq!(second.added, []);
    assert_eq!(second.survivors, first.survivors);
    assert_eq!(second.crashes, first.crashes);
}

/// Verifies: REQ-CI-6263. Technique: partition. Oracle: specification
/// (C-OWNERS-1's one form of a target): the targets the import reads are
/// the Rust files directly in `fuzz/src/bin/`, named by the file; a
/// folder's `main.rs`, which cargo would build and the fuzz stage never
/// runs, and a file that is no Rust are none.
#[test]
fn the_targets_read_are_the_rust_files_directly_in_the_targets_folder() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    put(root, "fuzz/src/bin/edit.rs", b"");
    put(root, "fuzz/src/bin/nested/main.rs", b"");
    put(root, "fuzz/src/bin/README.md", b"");
    put(root, "fuzz/corpus/edit/a", b"seed");
    let repository = Repository::read(root, "73472ece".to_owned(), &BTreeSet::new()).expect("read");
    assert_eq!(repository.targets, BTreeSet::from(["edit".to_owned()]));
}

/// Verifies: REQ-CI-792. Technique: equivalence partitioning of a row
/// of `ci/sanitizer-regressions.tsv` -- its test there, its test not
/// there. Oracle: the list's form: each find's key, and whether the
/// test it names is defined under `#[test]` in its file.
#[test]
fn the_sanitizers_regressions_are_read_with_whether_their_tests_are_there() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    put(root, "fuzz/src/bin/edit.rs", b"");
    put(root, "fuzz/corpus/edit/a", b"seed");
    put(root, "crates/a/tests/t.rs", b"#[test]\nfn held() {}\n");
    put(
        root,
        "ci/sanitizer-regressions.tsv",
        b"# kind: data\n\
          thread\tdata race\tcrates/a/src/x.rs:3\tatomos-a\tcrates/a/tests/t.rs::held\ta race\n\
          address\tSEGV\tcrates/a/src/x.rs:4\tatomos-a\tcrates/a/tests/t.rs::gone\ta read\n",
    );
    let repository = Repository::read(root, "73472ece".to_owned(), &BTreeSet::new()).expect("read");
    let held = |test: &str, there| Held {
        test: test.to_owned(),
        there,
    };
    assert_eq!(
        repository.sanitizer_regressions,
        [
            (
                (
                    Sanitizer::Thread,
                    "data race".to_owned(),
                    "crates/a/src/x.rs:3".to_owned(),
                    "atomos-a".to_owned()
                ),
                held("crates/a/tests/t.rs::held", true)
            ),
            (
                (
                    Sanitizer::Address,
                    "SEGV".to_owned(),
                    "crates/a/src/x.rs:4".to_owned(),
                    "atomos-a".to_owned()
                ),
                held("crates/a/tests/t.rs::gone", false)
            ),
        ]
        .into()
    );
}

/// Writes the checkout the read-back specification reads under `root`:
/// a target beside a file that is none, its corpus with a nested file
/// and a stray one, a source file and a test, the fuzz regressions
/// naming a held, a gone and a missing test, the survivors naming a
/// present and a gone source, the crashes, and a manifest.
fn put_checkout(root: &Path) {
    put(root, "fuzz/src/bin/edit.rs", b"");
    put(root, "fuzz/src/bin/README", b"");
    put(root, "fuzz/corpus/edit/a", b"seed");
    put(root, "fuzz/corpus/edit/sub/deeper", b"no seed");
    put(root, "fuzz/corpus/stray", b"no target's");
    put(root, "crates/a/src/x.rs", b"");
    put(root, "crates/a/tests/t.rs", b"#[test]\nfn held() {}\n");
    put(
        root,
        "ci/fuzz-regressions.tsv",
        b"# kind: data\n\
          crashes/edit/a1\tcrates/a/tests/t.rs::held\tbeyond ASCII\n\
          crashes/edit/a2\tcrates/a/tests/t.rs::gone\tbeyond ASCII\n\
          crashes/edit/a3\tcrates/a/tests/none.rs::held\tbeyond ASCII\n",
    );
    put(
        root,
        survivors::PATH,
        survivors::write(&[
            survivor("crates/a/src/x.rs", "replace + with -", 1, "2026-12-01"),
            survivor("crates/a/src/gone.rs", "replace + with -", 1, "2026-12-01"),
        ])
        .expect("written")
        .as_bytes(),
    );
    put(
        root,
        crashes::PATH,
        crashes::write(&[crash("edit", "x")])
            .expect("written")
            .as_bytes(),
    );
    put(root, "crates/a/Cargo.toml", b"replace");
}

/// Specification of the checkout's side: the repository read from its
/// files -- its targets, its corpora, its tables, the files its rows
/// name that it no longer has -- and a plan applied, read back as the
/// plan.
#[test]
fn a_plan_applied_reads_back_from_the_checkout() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    put_checkout(root);
    let named = [
        "../outside",
        "crates",
        "crates/a/src/x.rs/y",
        "crates/a/Cargo.toml",
    ]
    .into();
    let long = format!("{}.rs", "x".repeat(300));
    let refused = Repository::read(root, String::new(), &[long.as_str()].into())
        .expect_err("a name no file system takes");
    assert!(atomos_error::said(&refused).contains(" could not be read or written"));
    let repository = Repository::read(root, "73472ece".to_owned(), &named).expect("read");
    assert_eq!(repository.packages, ["a".to_owned()].into());
    assert_eq!(repository.targets, ["edit".to_owned()].into());
    assert_eq!(
        repository.corpus["edit"],
        [("a".to_owned(), b"seed".to_vec())]
    );
    assert_eq!(repository.crashes, [crash("edit", "x")]);
    let held = |test: &str, there| Held {
        test: test.to_owned(),
        there,
    };
    assert_eq!(
        repository.regressions,
        [
            (
                "crashes/edit/a1".to_owned(),
                held("crates/a/tests/t.rs::held", true)
            ),
            (
                "crashes/edit/a2".to_owned(),
                held("crates/a/tests/t.rs::gone", false)
            ),
            (
                "crashes/edit/a3".to_owned(),
                held("crates/a/tests/none.rs::held", false)
            ),
        ]
        .into()
    );
    assert_eq!(
        repository.sources,
        sources(&[
            ("../outside", None),
            ("crates", None),
            ("crates/a/Cargo.toml", None),
            ("crates/a/src/gone.rs", None),
            ("crates/a/src/x.rs", Some("")),
            ("crates/a/src/x.rs/y", None),
        ])
    );

    let mut plan = planned(&Snapshot::default(), &repository);
    plan.added
        .push(("fuzz/corpus/read_tar/new".to_owned(), b"new".to_vec()));
    apply(root, &plan).expect("applied");
    assert_eq!(
        std::fs::read(root.join("fuzz/corpus/read_tar/new")).expect("written"),
        b"new"
    );
    let again = Repository::read(root, "73472ece".to_owned(), &named).expect("read");
    assert_eq!(again.crashes, plan.crashes);
    assert_eq!(again.survivors, plan.survivors);
    assert_eq!(again.sanitizer_finds, plan.sanitizer_finds);
}

/// Verifies: REQ-CI-329. Technique: equivalence partitioning of what
/// is under `crates/` -- a crate's manifest, one further in, a file that
/// is no manifest, a link to a crate elsewhere, nothing at all. Oracle:
/// atomos-conformance's domains -- a crate is a directory its manifest
/// is directly in; an import reads nothing through a link.
#[test]
fn the_workspace_s_crates_are_the_manifests_directly_in_their_directories() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    assert_eq!(packages(root).expect("none"), BTreeSet::new());
    put(root, "crates/a/Cargo.toml", b"");
    put(root, "crates/a/tests/fixture/Cargo.toml", b"");
    put(root, "crates/b/README.md", b"");
    put(root, "elsewhere/c/Cargo.toml", b"");
    std::os::unix::fs::symlink(root.join("elsewhere/c"), root.join("crates/c")).expect("linked");
    assert_eq!(packages(root).expect("read"), ["a".to_owned()].into());
}

fn sanitizer_find(sanitizer: Sanitizer, place: &str, code: Code, seen: &str) -> Find {
    Find {
        sanitizer,
        kind: "heap-use-after-free".to_owned(),
        place: place.to_owned(),
        code,
        unit: "atomos-syscall".to_owned(),
        seen: day(seen),
        revision: "46b25c9926".to_owned(),
        says: "heap-use-after-free in f".to_owned(),
    }
}

fn sanitizer_run(
    sanitizer: Sanitizer,
    run: &str,
    ended: &str,
    finds: Result<Vec<Find>, Unjudged>,
) -> SanitizerRun {
    SanitizerRun {
        record: Recorded {
            ended_at: second(ended).instant(),
            revision: "46b25c9926".to_owned(),
            sanitizer,
            run: run.to_owned(),
            ended: if finds == Err(Unjudged::Stopped) {
                Ended::Failed
            } else {
                Ended::Completed
            },
        },
        finds,
    }
}

/// The sanitizers' runs of the import's tests, and the table they are
/// imported over: AddressSanitizer's older run that completed, its
/// newest that completed and a newer that failed; ThreadSanitizer's
/// older run that judged its reports and a newer that left no finds;
/// and a row the newest reports again, one it reports no more, and one
/// of ThreadSanitizer's.
fn sanitizers_runs() -> (Snapshot, Repository) {
    let (address, thread) = (Sanitizer::Address, Sanitizer::Thread);
    let snapshot = Snapshot {
        sanitizer_runs: vec![
            sanitizer_run(
                address,
                "address-new",
                "2026-12-25T03:00:00Z",
                Ok(vec![
                    sanitizer_find(address, "again.rs:1", Code::Rust, "2026-12-25"),
                    sanitizer_find(address, "new.rs:2", Code::Rust, "2026-12-25"),
                    sanitizer_find(address, "libgiac.so.0", Code::Foreign, "2026-12-25"),
                ]),
            ),
            // Older, though read after: the newer says the rows.
            sanitizer_run(
                address,
                "address-old",
                "2026-12-24T01:00:00Z",
                Ok(vec![sanitizer_find(
                    address,
                    "old.rs:1",
                    Code::Rust,
                    "2026-12-24",
                )]),
            ),
            sanitizer_run(
                address,
                "address-stopped",
                "2026-12-25T04:00:00Z",
                Err(Unjudged::Stopped),
            ),
            sanitizer_run(
                thread,
                "thread-old",
                "2026-12-24T02:00:00Z",
                Ok(vec![
                    sanitizer_find(thread, "kept.rs:4", Code::Rust, "2026-12-24"),
                    sanitizer_find(thread, "race.rs:7", Code::Rust, "2026-12-24"),
                    sanitizer_find(thread, "turned.rs:5", Code::Rust, "2026-12-24"),
                ]),
            ),
            sanitizer_run(
                thread,
                "thread-unjudged",
                "2026-12-25T02:00:00Z",
                Err(Unjudged::Unwritten),
            ),
        ],
        ..Snapshot::default()
    };
    let repository = Repository {
        sanitizer_finds: vec![
            sanitizer_find(address, "again.rs:1", Code::Rust, "2026-12-20"),
            sanitizer_find(address, "fixed.rs:3", Code::Rust, "2026-12-20"),
            sanitizer_find(address, "unheld.rs:5", Code::Rust, "2026-12-20"),
            sanitizer_find(address, "untested.rs:6", Code::Rust, "2026-12-20"),
            sanitizer_find(address, "libgone.so.1", Code::Foreign, "2026-12-20"),
            sanitizer_find(thread, "kept.rs:4", Code::Rust, "2026-12-21"),
            sanitizer_find(thread, "turned.rs:5", Code::Foreign, "2026-12-20"),
        ],
        sanitizer_regressions: [("fixed.rs:3", true), ("untested.rs:6", false)]
            .into_iter()
            .map(|(place, there)| {
                (
                    (
                        address,
                        "heap-use-after-free".to_owned(),
                        place.to_owned(),
                        "atomos-syscall".to_owned(),
                    ),
                    Held {
                        test: format!("crates/atomos-syscall/src/lib.rs::{}", &place[..5]),
                        there,
                    },
                )
            })
            .collect(),
        ..Repository::default()
    };
    (snapshot, repository)
}

/// Verifies: REQ-CI-792. Technique: state transition of a row of
/// `ci/sanitizer-finds.tsv` -- listed and reported again, listed as a C
/// library's and reported as Rust's, listed and reported no more (of
/// Rust's code held by a test that is there, by one that is not, by
/// none; of a C library's), listed and reported by an older run where the
/// newest left no finds, listed of a sanitizer with no run, new in
/// Rust's code, new in a C library's -- over each sanitizer's runs
/// (`sanitizers_runs`). Oracle: the module's rules --
/// the newest judged run says its sanitizer's rows, a new row of Rust's
/// code a find and one of a C library's said, a row of Rust's code
/// reported no more gone only once its regression test is there, a row
/// reported again keeping its first day.
#[test]
fn a_sanitizer_s_newest_judged_run_says_its_rows_and_a_new_one_of_rust_is_a_find() {
    let (snapshot, repository) = sanitizers_runs();
    let plan = planned(&snapshot, &repository);
    let rows: Vec<(&str, &str, String)> = plan
        .sanitizer_finds
        .iter()
        .map(|row| {
            (
                row.sanitizer.word(),
                row.place.as_str(),
                row.seen.to_string(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("address", "again.rs:1", "2026-12-20".to_owned()),
            ("address", "libgiac.so.0", "2026-12-25".to_owned()),
            ("address", "new.rs:2", "2026-12-25".to_owned()),
            ("address", "unheld.rs:5", "2026-12-20".to_owned()),
            ("address", "untested.rs:6", "2026-12-20".to_owned()),
            ("thread", "kept.rs:4", "2026-12-21".to_owned()),
            ("thread", "race.rs:7", "2026-12-24".to_owned()),
            ("thread", "turned.rs:5", "2026-12-20".to_owned()),
        ]
    );
    assert_eq!(
        plan.found,
        [
            "AddressSanitizer: heap-use-after-free at new.rs:2 in atomos-syscall, reported by \
             address-new: heap-use-after-free in f",
            "ThreadSanitizer: heap-use-after-free at race.rs:7 in atomos-syscall, reported by \
             thread-old: heap-use-after-free in f",
            "ThreadSanitizer: heap-use-after-free at turned.rs:5 in atomos-syscall, reported by \
             thread-old: heap-use-after-free in f"
        ]
    );
    let said = plan.said.join("\n");
    assert!(
        said.contains(
            "ci/sanitizer-finds.tsv: address heap-use-after-free at fixed.rs:3 in \
             atomos-syscall, found at 46b25c9926, is reported by address-new no more; held \
             by crates/atomos-syscall/src/lib.rs::fixed, the row goes"
        ),
        "{said}"
    );
    // Of Rust's code and reported no more, a row stays until the test
    // that holds it is there; a C library's goes.
    for (place, why) in [
        (
            "unheld.rs:5",
            "no test holds it in ci/sanitizer-regressions.tsv: the row stays",
        ),
        (
            "untested.rs:6",
            "its test crates/atomos-syscall/src/lib.rs::untes \
             (ci/sanitizer-regressions.tsv) is not there: the row stays",
        ),
        ("libgone.so.1", "the row goes"),
    ] {
        assert!(
            said.contains(&format!(
                "address heap-use-after-free at {place} in atomos-syscall, found at \
                 46b25c9926, is reported by address-new no more; {why}"
            )),
            "{said}"
        );
    }
    assert!(
        said.contains(
            "AddressSanitizer: heap-use-after-free at libgiac.so.0 in atomos-syscall, in a C \
             library's code, no verdict (decision 0259 §10)"
        ),
        "{said}"
    );
    assert!(
        said.contains(
            "thread-unjudged: it left no finds.tsv; its sanitizer's rows are as its newest \
             judged run left them"
        ),
        "{said}"
    );

    // Imported again: nothing new, the rows as they were.
    let again = Repository {
        sanitizer_finds: plan.sanitizer_finds.clone(),
        ..Repository::default()
    };
    let second = planned(&snapshot, &again);
    assert_eq!(second.found, Vec::<String>::new());
    assert_eq!(second.sanitizer_finds, plan.sanitizer_finds);

    // No run at all: the rows stay.
    let none = planned(&Snapshot::default(), &again);
    assert_eq!(none.sanitizer_finds, plan.sanitizer_finds);
}

/// Partition of what keeps a checkout from being read or a plan from
/// being applied: no targets, a table out of form or unreadable, no
/// corpora, a file where a directory belongs.
#[test]
fn what_cannot_be_read_or_written_is_said() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    let said = |error: Error| atomos_error::said(&error);
    assert!(
        said(Repository::read(root, String::new(), &BTreeSet::new()).expect_err("no targets"))
            .contains("fuzz/src/bin could not be read")
    );
    put(root, "fuzz/src/bin/edit.rs", b"");
    put(root, survivors::PATH, b"x\n");
    assert!(
        said(Repository::read(root, String::new(), &BTreeSet::new()).expect_err("a bad table"))
            .contains("ci/mutants-survived.tsv is out of its form: line 1")
    );
    std::fs::remove_file(root.join(survivors::PATH)).expect("removed");
    std::fs::create_dir_all(root.join(survivors::PATH)).expect("made");
    assert!(
        said(Repository::read(root, String::new(), &BTreeSet::new()).expect_err("a directory"))
            .contains("ci/mutants-survived.tsv could not be read")
    );
    std::fs::remove_dir(root.join(survivors::PATH)).expect("removed");
    put(root, "crates", b"a file");
    assert!(
        said(Repository::read(root, String::new(), &BTreeSet::new()).expect_err("no crates"))
            .contains("crates could not be read or written")
    );
    std::fs::remove_file(root.join("crates")).expect("removed");
    // A file a row names, a link: refused, the file it points at
    // read by no part (review of 2026-12-22, finding 8).
    put(root, "elsewhere", b"a host's secret");
    put(root, "crates/a/src/x.rs", b"");
    std::os::unix::fs::symlink(root.join("elsewhere"), root.join("crates/a/src/link.rs"))
        .expect("linked");
    let error = Repository::read(root, String::new(), &["crates/a/src/link.rs"].into())
        .expect_err("a link");
    assert!(
        said(error)
            .ends_with("crates/a/src/link.rs is a link, which an import reads no file through")
    );
    assert!(
        said(Repository::read(root, String::new(), &BTreeSet::new()).expect_err("no corpora"))
            .contains("fuzz/corpus could not be read")
    );
    put(root, "fuzz/corpus", b"a file");
    let blocked = Plan {
        added: vec![("fuzz/corpus/edit/a".to_owned(), b"seed".to_vec())],
        ..Plan::default()
    };
    assert!(
        said(apply(root, &blocked).expect_err("a file in the way"))
            .contains("fuzz/corpus/edit could not be read or written")
    );
    assert!(
        said(apply(&root.join("absent"), &Plan::default()).expect_err("no ci"))
            .contains("ci/mutants-survived.tsv could not be read or written")
    );
    // A row no line of its table may hold is refused, never written.
    let unwritable = Plan {
        crashes: vec![Crash {
            says: String::new(),
            ..crash("edit", "x")
        }],
        ..Plan::default()
    };
    assert!(
        said(apply(root, &unwritable).expect_err("an empty column"))
            .contains("ci/fuzz-crashes.tsv could not be written: a row is no line of it")
    );
}

/// Verifies: REQ-FILE-1, REQ-FILE-6. Technique: fault injection -- a
/// crash before each step of the one replacement's commit, as a cut
/// power stops an import. Oracle: the invariant -- every table and every
/// corpus file the import writes reads as before it or as it wrote it,
/// whole, and the import run again writes them all.
#[test]
fn a_crash_at_any_step_of_an_import_leaves_each_file_as_before_or_whole() {
    use atomos_syscall_process::replacement::{Step, injected};

    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    std::fs::create_dir_all(root.join("ci")).expect("made");
    let planned = |input: &str, seed: &[u8]| Plan {
        crashes: vec![crash("edit", input)],
        added: vec![("fuzz/corpus/edit/a".to_owned(), seed.to_vec())],
        ..Plan::default()
    };
    let files = [
        survivors::PATH,
        crashes::PATH,
        crate::continuous::tables::sanitizers::PATH,
        "fuzz/corpus/edit/a",
    ];
    let read = || files.map(|file| std::fs::read(root.join(file)).expect("whole"));
    let (before, after) = (planned("before", b"one"), planned("after", b"two, longer"));
    apply(root, &after).expect("applied");
    let written = read();
    for step in Step::ALL {
        apply(root, &before).expect("applied");
        let old = read();
        {
            let _crash = injected::crash_before(step);
            // Stopped, but where the commit stages under a name of its
            // own from the start, and so links none.
            assert!(apply(root, &after).is_err() || step == Step::Link);
        }
        for ((file, now), (old, new)) in files.iter().zip(read()).zip(old.iter().zip(&written)) {
            assert!(now == *old || now == *new, "{step:?}: {file} torn");
        }
        apply(root, &after).expect("applied again");
        assert_eq!(read(), written, "{step:?}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CI-6185. Technique: property-based over tables of
    /// kept rows and rows of gone code -- a file the checkout lacks, a
    /// function its file no longer names -- in any order. Oracle: the
    /// table's own rule in its header (a survivor of code that is gone is
    /// no row): exactly the n rows of gone code are struck, said once a
    /// file, and every other row is written byte for byte as it stood.
    #[test]
    fn strike_takes_exactly_the_rows_of_gone_code(
        rows in proptest::collection::vec((0_u8..3, "[a-z]{1,6}", 1_u32..99), 0..24),
    ) {
        let mut repository = Repository::default();
        repository
            .sources
            .insert("crates/k/src/lib.rs".to_owned(), Some("fn kept() {}".to_owned()));
        let mut gone = 0;
        let mut files = BTreeSet::new();
        for (fate, name, line) in &rows {
            let (path, function) = match fate {
                0 => ("crates/k/src/lib.rs".to_owned(), "kept".to_owned()),
                1 => ("crates/k/src/lib.rs".to_owned(), format!("gone_{name}")),
                _ => (format!("crates/gone-{name}/src/lib.rs"), "kept".to_owned()),
            };
            if *fate != 0 {
                gone += 1;
                files.insert(path.clone());
            }
            repository.survivors.push(Survivor {
                path,
                mutation: format!("replace < with <= in {function}"),
                count: 1,
                at: vec![(*line, 1)],
                seen: "2026-12-09".parse().expect("a day"),
                revision: "d3e45266".to_owned(),
            });
        }
        let (left, said) = strike(&repository, "2026-12-31".parse().expect("a day"));
        prop_assert_eq!(left.len() + gone, repository.survivors.len());
        prop_assert_eq!(said.len(), files.len());
        let kept: Vec<String> = repository
            .survivors
            .iter()
            .filter(|row| row.path == "crates/k/src/lib.rs" && row.mutation.ends_with(" in kept"))
            .map(|row| row.line().expect("a line"))
            .collect();
        let mut written: Vec<String> = left
            .iter()
            .map(|row| row.line().expect("a line"))
            .collect();
        written.sort();
        let mut expected = kept;
        expected.sort();
        prop_assert_eq!(written, expected);
    }
}

/// Verifies: REQ-CI-6185. Technique: error guessing, the two ways the
/// survivors' table is not written. Oracle: specification -- a row no line
/// may hold is refused before a byte is written, and a checkout whose
/// `ci/` cannot take the file names the file.
#[test]
fn the_survivors_table_is_written_whole_or_refused_with_why() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let mut row = Survivor {
        path: "crates/a/src/lib.rs".to_owned(),
        mutation: "delete ! in f".to_owned(),
        count: 1,
        at: vec![(1, 1)],
        seen: "2026-12-09".parse().expect("a day"),
        revision: "d3e45266".to_owned(),
    };
    let lacking = write_survivors(directory.path(), std::slice::from_ref(&row))
        .expect_err("no ci/ to write into");
    assert!(matches!(lacking, Error::File { .. }), "{lacking:?}");
    std::fs::create_dir(directory.path().join("ci")).expect("made");
    write_survivors(directory.path(), std::slice::from_ref(&row)).expect("written");
    let written =
        std::fs::read_to_string(directory.path().join(survivors::PATH)).expect("read back");
    assert!(written.starts_with(survivors::HEADER), "{written}");
    row.mutation = "delete !\tin f".to_owned();
    let refused = write_survivors(directory.path(), &[row]).expect_err("a tab in a column");
    assert!(
        matches!(refused, Error::Unwritable { path, .. } if path == survivors::PATH),
        "{refused:?}"
    );
    assert_eq!(
        std::fs::read_to_string(directory.path().join(survivors::PATH)).expect("read back"),
        written
    );
}

/// A table of levels: `crates/v/` major, its `src/key.rs` and `src/seal/`
/// critical, `crates/w/` minor.
fn levelled() -> atomos_conformance::specification::Levels {
    let mut book = atomos_conformance::Tree::new();
    book.insert(
        atomos_conformance::specification::Levels::PATH,
        "| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
         | crates/v/ | major | Q-1 | x |\n\
         | crates/v/src/key.rs | critical | Q-1 | x |\n\
         | crates/v/src/seal/ | critical | Q-1 | x |\n\
         | crates/w/ | minor | Q-1 | x |\n",
    );
    atomos_conformance::specification::Levels::read(&book)
}

/// Verifies: REQ-CI-441. Technique: partition of a survivor by its file's
/// level -- critical, major, minor, of no row -- and by whether the table
/// before the import listed it; the boundary of none and one new critical
/// survivor. Oracle: CONTRIBUTING section 7a rule 11, the mutants' row:
/// in critical code none survives, a survivor the next task with a red
/// stage-3 run's priority; major and minor survivors are tasks, no
/// threshold of rule 11's breached.
#[test]
fn a_survivor_of_critical_code_new_to_the_table_is_a_find_of_its_own() {
    let standing = survivor(
        "crates/v/src/key.rs",
        "replace == with != in open",
        2,
        "2026-12-01",
    );
    let repository = Repository {
        survivors: vec![standing.clone()],
        levels: levelled(),
        ..Repository::default()
    };
    // None new: the standing row said by its file and count, no find.
    let mut kept = Plan {
        survivors: vec![standing.clone()],
        ..Plan::default()
    };
    critical(&repository, &mut kept);
    assert_eq!(kept.found, Vec::<String>::new());
    assert_eq!(
        kept.said,
        [format!(
            "crates/v/src/key.rs: 2 survivor(s) of critical code stand in {}, each the next task \
             with the priority of a red stage-3 run (\u{a7}7a rule 11)",
            survivors::PATH
        )]
    );
    // One new in a critical directory's file, one in a major file, one in
    // a minor crate, one of no row: the critical one alone a find.
    let mut found = Plan {
        survivors: vec![
            standing,
            Survivor {
                at: vec![(41, 9)],
                ..survivor(
                    "crates/v/src/seal/wire.rs",
                    "replace && with || in sealed",
                    1,
                    "2026-12-31",
                )
            },
            survivor("crates/v/src/lib.rs", "replace + with -", 1, "2026-12-31"),
            survivor("crates/w/src/lib.rs", "replace + with -", 1, "2026-12-31"),
            survivor("crates/x/src/lib.rs", "replace + with -", 1, "2026-12-31"),
        ],
        ..Plan::default()
    };
    critical(&repository, &mut found);
    assert_eq!(
        found.found,
        [
            "crates/v/src/seal/wire.rs:41:9: `replace && with || in sealed` survives in critical \
          code (\u{a7}7a rule 11): the next task, with the priority of a red stage-3 run -- a \
          test that tells it from the code, or its exclusion in .cargo/mutants.toml with why no \
          test can"
        ]
    );
    assert_eq!(found.said.len(), 1, "{:?}", found.said);
    // A checkout without the book rates nothing critical.
    let unlevelled = Repository {
        levels: atomos_conformance::specification::Levels::default(),
        ..repository
    };
    let mut none = Plan {
        survivors: found.survivors.clone(),
        ..Plan::default()
    };
    critical(&unlevelled, &mut none);
    assert_eq!((none.found.len(), none.said.len()), (0, 0));
}

/// `critical` over a plan whose one survivor row, `replace == with != in
/// open` in the critical `crates/v/src/key.rs`, counts `count` at `at`,
/// against a table before whose row of it counts `before`, a place a line
/// from `1:1` on.
fn standing(before: u32, count: u32, at: Vec<(u32, u32)>) -> Plan {
    let (path, mutation) = ("crates/v/src/key.rs", "replace == with != in open");
    let repository = Repository {
        survivors: vec![survivor(path, mutation, before, "2026-12-01")],
        levels: levelled(),
        ..Repository::default()
    };
    let mut plan = Plan {
        survivors: vec![Survivor {
            count,
            at,
            ..survivor(path, mutation, 1, "2026-12-01")
        }],
        ..Plan::default()
    };
    critical(&repository, &mut plan);
    plan
}

/// The first find of `plan`, or nothing.
fn first_find(plan: &Plan) -> String {
    plan.found.first().cloned().unwrap_or_default()
}

/// Verifies: REQ-CI-441. Technique: boundary of a standing row of a
/// critical file's survivors, counted by their distinct places: kept with
/// its places moved, risen by one at a new place -- which is also what a
/// place the code moved between two parts' revisions reads as -- risen
/// with every place moved, and risen where it names no place. Oracle:
/// CONTRIBUTING section 7a rule 11 and the table's form (a row holds every
/// survivor of one mutation of one file): in critical code a new survivor
/// is a find of its own, never lost in a standing row's count; a place
/// moved between two parts' revisions is a false find, the cost the
/// coordinator accepted for critical code (interdiff 5, decision 1 (a)).
#[test]
fn a_standing_row_of_critical_code_that_gains_a_survivor_is_a_find_by_its_new_places() {
    // A third survivor, at a new place: a find by that place, the two
    // before still said as standing. These are also what a place the code
    // moved between two parts' revisions reads as -- `2:1` found again at
    // `3:1`, one survivor at both -- the accepted false find.
    let third = standing(2, 3, vec![(1, 1), (2, 1), (3, 1)]);
    assert_eq!(
        third.found,
        [
            "crates/v/src/key.rs:3:1 (1 more than the 2 the table held): `replace == with != in \
             open` survives in critical code (\u{a7}7a rule 11): the next task, with the priority \
             of a red stage-3 run -- a test that tells it from the code, or its exclusion in \
             .cargo/mutants.toml with why no test can"
        ]
    );
    assert_eq!(
        third.said,
        [format!(
            "crates/v/src/key.rs: 2 survivor(s) of critical code stand in {}, each the next task \
             with the priority of a red stage-3 run (\u{a7}7a rule 11)",
            survivors::PATH
        )]
    );
    // Its places all moved, as a run at another revision finds them: each
    // place is named.
    assert!(
        first_find(&standing(2, 4, vec![(5, 1), (6, 1), (7, 1), (8, 1)])).starts_with(
            "crates/v/src/key.rs:5:1 (and 6:1 7:1 8:1) (2 more than the 2 the table held): "
        )
    );
    // A rise that names no place says only how many more.
    assert!(
        first_find(&standing(2, 3, Vec::new()))
            .starts_with("crates/v/src/key.rs (1 more than the 2 the table held): ")
    );
    // As many as before, moved: no find.
    assert_eq!(
        standing(2, 2, vec![(9, 1), (10, 1)]).found,
        Vec::<String>::new()
    );
}

/// Verifies: REQ-CI-441. Technique: boundary of a standing row of a
/// critical file's survivors read twice at one place: a count risen by a
/// place two parts both tested, a new place tested twice, and the pass
/// after a moved place's false find, judged against the row that find's
/// import wrote. Oracle: the coordinator's ruling of 2026-12-22 (a count
/// moves as the parts run at their revisions) and its exception for
/// critical code (interdiff 4 and 5, decision 1 (a)): a place two parts
/// tested is one survivor, no find; a new one is named once; and the next
/// pass at one revision clears a moved place's false find.
#[test]
fn a_place_two_parts_tested_is_one_survivor_and_the_next_pass_clears_a_moved_one() {
    // A place two parts both tested raises the count, not the survivors:
    // no find, the count said as standing.
    let twice = standing(2, 3, vec![(1, 1), (1, 1), (2, 1)]);
    assert_eq!(twice.found, Vec::<String>::new());
    assert_eq!(twice.said.len(), 1, "{:?}", twice.said);
    // A new place, tested twice besides one tested twice before: one more,
    // named once.
    assert!(
        first_find(&standing(
            2,
            5,
            vec![(1, 1), (1, 1), (2, 1), (3, 1), (3, 1)]
        ))
        .starts_with("crates/v/src/key.rs:3:1 (1 more than the 2 the table held): ")
    );
    // The next pass at one revision, its two survivors at `2:1 3:1`,
    // judged against the row the false find's import wrote, count 3 at
    // `1:1 2:1 3:1`: fewer distinct places, no find -- it clears it.
    let next = standing(3, 2, vec![(2, 1), (3, 1)]);
    assert_eq!(next.found, Vec::<String>::new());
    assert_eq!(next.said.len(), 1, "{:?}", next.said);
}

/// Verifies: REQ-CI-441. Technique: fault injection -- the table of
/// levels a link, a directory, and absent. Oracle: the import's rule that no file of
/// the checkout is read through a link; a checkout with no book rates
/// nothing critical.
#[test]
fn the_table_of_levels_is_read_from_the_checkout_and_never_through_a_link() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    std::fs::create_dir_all(root.join("fuzz/src/bin")).expect("made");
    std::fs::create_dir_all(root.join("fuzz/corpus")).expect("made");
    let absent = Repository::read(root, "0349a0d1".to_owned(), &BTreeSet::new()).expect("read");
    assert_eq!(absent.levels.of("crates/v/src/key.rs"), None);
    let book = root.join(atomos_conformance::specification::Levels::PATH);
    std::fs::create_dir_all(book.parent().expect("a parent")).expect("made");
    std::fs::write(
        &book,
        "| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
         | crates/v/src/key.rs | critical | Q-1 | x |\n",
    )
    .expect("written");
    let read = Repository::read(root, "0349a0d1".to_owned(), &BTreeSet::new()).expect("read");
    assert_eq!(
        read.levels.of("crates/v/src/key.rs"),
        Some(atomos_conformance::specification::Level::Critical)
    );
    let elsewhere = root.join("elsewhere.md");
    std::fs::copy(&book, &elsewhere).expect("copied");
    std::fs::remove_file(&book).expect("removed");
    std::os::unix::fs::symlink(&elsewhere, &book).expect("linked");
    assert!(matches!(
        Repository::read(root, "0349a0d1".to_owned(), &BTreeSet::new()),
        Err(Error::Link { path }) if path == book
    ));
    // A README that is there and does not read ends the import, named.
    std::fs::remove_file(&book).expect("removed");
    std::fs::create_dir(&book).expect("made");
    assert!(matches!(
        Repository::read(root, "0349a0d1".to_owned(), &BTreeSet::new()),
        Err(Error::File { path, .. }) if path == book
    ));
}

/// A table of levels of a crate `crates/v/` with critical code: its
/// `wire/` major, its `key.rs` critical, its `text.rs` and `bits.rs`
/// minor, its crate's own row major; and a crate `crates/u/` whose
/// `lib.rs` is a module apart.
pub(super) fn levelled_modules() -> atomos_conformance::specification::Levels {
    let mut book = atomos_conformance::Tree::new();
    book.insert(
        atomos_conformance::specification::Levels::PATH,
        "| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
         | crates/v/ | major | Q-1 | x |\n\
         | crates/v/src/lib.rs | major | Q-1 | x |\n\
         | crates/v/src/wire/ | major | Q-1 | x |\n\
         | crates/v/src/key.rs | critical | Q-1 | x |\n\
         | crates/v/src/text.rs | minor | Q-1 | x |\n\
         | crates/v/src/bits.rs | minor | Q-1 | x |\n\
         | crates/u/ | major | Q-1 | x |\n\
         | crates/u/src/lib.rs | major | Q-1 | x |\n",
    );
    atomos_conformance::specification::Levels::read(&book)
}

/// A module's row.
pub(super) fn module_row(
    module: &str,
    level: atomos_conformance::specification::Level,
    killed: usize,
    missed: usize,
    ended: &str,
) -> crate::continuous::tables::modules::ModuleScore {
    crate::continuous::tables::modules::ModuleScore {
        module: module.to_owned(),
        level,
        hundredths: crate::continuous::tables::scores::of(killed, missed, 0).expect("tested"),
        killed,
        missed,
        unviable: 0,
        revision: "0349a0d1".to_owned(),
        ended: second(ended),
    }
}

/// The two parts of `crates/v/`'s cut at 0442d3ba, each run once: part
/// 0 with `wire/a.rs` three caught and one missed, `key.rs` one caught,
/// `lib.rs` one caught and `main.rs`, levelled by the crate's own row, one
/// caught, and a mutant of another crate's module, `crates/u/src/lib.rs`,
/// which no pass of v's scores; part 1 with `wire/b.rs` one caught, one unviable, `text.rs` one
/// missed and `bits.rs` one unviable alone. Beside them, runs no pass at
/// 0442d3ba reads: part 1 at an older revision, and again after the
/// record's end.
pub(super) fn two_parts(root: &Path, with_second: bool) {
    run(
        root,
        "v.0of2-0442d3ba-20261230T0600",
        "Success",
        "2026-12-30T07:00:00Z",
        "crates/v/src/wire/a.rs:4:1: replace + with -\n",
        "crates/v/src/wire/a.rs:1:1: replace a -> u8 with 0\n\
         crates/v/src/wire/a.rs:2:1: replace a -> u8 with 1\n\
         crates/v/src/wire/a.rs:3:1: replace < with >\n\
         crates/v/src/key.rs:1:1: replace == with !=\n\
         crates/v/src/lib.rs:1:1: replace f -> bool with true\n\
         crates/v/src/main.rs:1:1: replace main with ()\n\
         crates/u/src/lib.rs:1:1: replace u -> bool with true\n",
    );
    if with_second {
        for (name, ended) in [
            ("v.1of2-0349a0d1-20261229T0700", "2026-12-29T08:00:00Z"),
            ("v.1of2-0442d3ba-20261230T0900", "2026-12-30T10:00:00Z"),
        ] {
            run(
                root,
                name,
                "Success",
                ended,
                "crates/v/src/wire/b.rs:1:1: replace && with ||\n",
                "",
            );
        }
        run(
            root,
            "v.1of2-0442d3ba-20261230T0700",
            "Success",
            "2026-12-30T08:00:00Z",
            "crates/v/src/text.rs:2:1: replace s -> String with String::new()\n",
            "crates/v/src/wire/b.rs:1:1: replace && with ||\n",
        );
        put(
            root,
            "mutants/v.1of2-0442d3ba-20261230T0700/unviable.txt",
            b"crates/v/src/wire/b.rs:2:1: replace b -> Box<u8> with Default::default()\n\
              crates/v/src/bits.rs:1:1: replace c -> u8 with 0\n",
        );
    }
}

/// The mutation record of `crates/v/`'s parts `parts` at 0442d3ba, each
/// ended as its run in [`two_parts`] did.
pub(super) fn recorded_parts(root: &Path, parts: &[usize]) {
    let record: Vec<String> = parts
        .iter()
        .map(|index| {
            format!(
                "2026-12-30T0{}:00:00Z\tv\tk1\t{index}/2\t0442d3ba\ttested\t1\t1\t0\t0\n",
                7 + index
            )
        })
        .collect();
    put(root, "mutation.tsv", record.concat().as_bytes());
}

/// Verifies: REQ-CI-441. Technique: decision-table, exhaustive, each
/// condition shown to decide alone (MC/DC, a pair per condition). Oracle:
/// specification -- CONTRIBUTING section 7a rule 11: in critical code no
/// survivor; a survivor of critical code new to the table is a find of
/// its own, one the table listed before a task said by its file; a
/// survivor of major or minor code, or of code no row levels, no
/// threshold of the rule's.
#[test]
fn a_survivor_is_a_find_exactly_where_it_is_critical_and_new() {
    use atomos_testkit::decision_table::{Condition, judge};
    const LEVEL: [&str; 4] = ["critical", "major", "minor", "none"];
    const LISTED: [&str; 2] = ["new", "listed before"];
    let paths = [
        "crates/v/src/key.rs",
        "crates/v/src/lib.rs",
        "crates/w/src/lib.rs",
        "crates/x/src/lib.rs",
    ];
    let conditions = [
        Condition {
            name: "level",
            levels: &LEVEL,
        },
        Condition {
            name: "listed",
            levels: &LISTED,
        },
    ];
    let judged = judge(
        &conditions,
        |rule: &[usize]| {
            let row = survivor(paths[rule[0]], "replace == with !=", 1, "2026-12-31");
            let repository = Repository {
                survivors: if rule[1] == 1 {
                    vec![row.clone()]
                } else {
                    Vec::new()
                },
                levels: levelled(),
                ..Repository::default()
            };
            let mut plan = Plan {
                survivors: vec![row],
                ..Plan::default()
            };
            critical(&repository, &mut plan);
            (plan.found.len(), plan.said.len())
        },
        |rule: &[usize]| match (LEVEL[rule[0]], LISTED[rule[1]]) {
            ("critical", "new") => (1, 0),
            ("critical", _) => (0, 1),
            _ => (0, 0),
        },
    )
    .expect("the import agrees with the rule on every rule");
    assert_eq!(judged.rules(), 8);
    assert_eq!(
        judged.pairs().expect("each condition decides alone").len(),
        2
    );
}

/// Verifies: REQ-CI-441. Technique: scenario through the import whole --
/// `Repository::read` of a checkout with its table of levels, `plan`,
/// `apply`, and the checkout read and planned again: a survivor of
/// critical code new to the table, then listed; the modules' scores
/// written and read back. Oracle: CONTRIBUTING section 7a rule 11 -- a
/// new survivor of critical code a find of its own, a listed one a task
/// said by its file -- and the table's definition, written and read by
/// one pair.
#[test]
fn the_import_holds_a_levelled_checkout_to_its_levels_end_to_end() {
    let directory = tempfile::tempdir().expect("a directory");
    let checkout = directory.path().join("checkout");
    let results = directory.path().join("results");
    put(&checkout, "fuzz/src/bin/edit.rs", b"");
    put(&checkout, "fuzz/corpus/edit/a", b"seed");
    put(
        &checkout,
        "crates/v/Cargo.toml",
        b"[package]\nname = \"v\"\n",
    );
    put(&checkout, "crates/v/src/key.rs", b"");
    std::fs::create_dir_all(checkout.join("ci")).expect("made");
    put(
        &checkout,
        atomos_conformance::specification::Levels::PATH,
        b"| Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
          | crates/v/ | major | Q-1 | x |\n\
          | crates/v/src/key.rs | critical | Q-1 | x |\n\
          | crates/v/src/wire/ | major | Q-1 | x |\n",
    );
    two_parts(&results, true);
    recorded_parts(&results, &[0, 1]);
    // A shard of the workspace's mutants, in which a mutant of the
    // critical file survives.
    run(
        &results,
        "00-0442d3ba-20261230T0500",
        "Success",
        "2026-12-30T05:30:00Z",
        "crates/v/src/key.rs:9:1: replace < with <=\n",
        "",
    );
    let snapshot = results::read(&results).expect("read");
    let named = super::named(&snapshot);
    let read = || Repository::read(&checkout, "0442d3ba".to_owned(), &named).expect("read");
    let first = planned(&snapshot, &read());
    let critical_find = "crates/v/src/key.rs:9:1: `replace < with <=` survives in critical code \
                         (\u{a7}7a rule 11): the next task, with the priority of a red stage-3 \
                         run -- a test that tells it from the code, or its exclusion in \
                         .cargo/mutants.toml with why no test can";
    assert!(
        first.found.iter().any(|found| found == critical_find),
        "{:?}",
        first.found
    );
    let modules: Vec<(&str, u32)> = first
        .module_scores
        .iter()
        .map(|row| (row.module.as_str(), row.hundredths))
        .collect();
    assert_eq!(
        modules,
        [
            ("crates/v/src/key.rs", 10_000),
            ("crates/v/src/wire/", 8000)
        ]
    );
    apply(&checkout, &first).expect("applied");
    let again = read();
    assert_eq!(again.module_scores, first.module_scores);
    let second = planned(&snapshot, &again);
    assert!(
        !second.found.iter().any(|found| found == critical_find),
        "{:?}",
        second.found
    );
    assert!(
        second.said.iter().any(|said| said
            == "crates/v/src/key.rs: 1 survivor(s) of critical code stand in \
                ci/mutants-survived.tsv, each the next task with the priority of a red stage-3 \
                run (\u{a7}7a rule 11)"),
        "{:?}",
        second.said
    );
    assert_eq!(second.module_scores, first.module_scores);
}
