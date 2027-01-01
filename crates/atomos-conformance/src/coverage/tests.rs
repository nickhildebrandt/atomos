// SPDX-License-Identifier: Apache-2.0

//! The tests of what the coverage reads of a tree: the test code it leaves
//! out, the lists it holds a run to, and the gaps written from a
//! measurement, each against CONTRIBUTING §7's text as the oracle.

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;

use super::{
    CORE, EXCEPTIONS, Excepted, GAPS, Gap, Lists, MACHINES, Machine, Marking, REGIONS, TestLines,
    numbers, ranges, written_gaps, written_regions,
};
use crate::Tree;

/// The gaps' header.
const GAPS_HEADER: &str = "# kind: exceptions\n# columns:\tpath\t#lines\t[varies:]\t[open:]\n";

/// The exceptions' header.
const EXCEPTIONS_HEADER: &str =
    "# kind: exceptions\n# whole: #lines\n# columns:\tpath\t[lines:]\twhy\n";

/// The machines' header.
const MACHINES_HEADER: &str =
    "# kind: data\n# columns:\tpath\ttests\t#lines\t[lines:]\twhy\t[varies:]\n";

/// The core's header.
const CORE_HEADER: &str = "# kind: data\n# columns:\tpath\twhy\n";

/// The lines of `text`, a file of `crates/a/src/`, that are test code.
fn marked(text: &str) -> TestLines {
    let mut tree = Tree::new();
    tree.insert("crates/a/src/lib.rs", text);
    Marking::of(&tree)
        .test_lines("crates/a/src/lib.rs", text.as_bytes())
        .expect("Rust that reads")
}

/// The lines `lines` as a set.
fn set(lines: &[usize]) -> BTreeSet<usize> {
    lines.iter().copied().collect()
}

/// Verifies: REQ-CI-778. Technique: equivalence partitioning over what a
/// test's attributes mark -- a module, a test function, a field, a match
/// arm, a statement, a predicate that holds only in tests, one that holds
/// outside them, and braces in strings and comments the marking must not
/// count. Oracle: specification -- CONTRIBUTING §7, a crate's lines but
/// its test code.
#[test]
fn code_is_marked_by_its_attributes_as_the_compiler_reads_them() {
    let text = "fn a() {}\n\
                #[cfg(test)]\n\
                mod t {\n\
                \x20   fn b() { c(\"}\"); }\n\
                \x20   // }\n\
                }\n\
                struct S {\n\
                \x20   x: u8,\n\
                \x20   #[cfg(test)]\n\
                \x20   y: u8,\n\
                }\n\
                fn g(x: u8) -> u8 {\n\
                \x20   match x {\n\
                \x20       #[cfg(test)]\n\
                \x20       0 if x < 1 => 5,\n\
                \x20       _ => 6,\n\
                \x20   }\n\
                }\n\
                #[cfg(all(test, unix))]\n\
                fn h() {}\n\
                #[cfg(not(test))]\n\
                fn i() {}\n\
                fn j() {\n\
                \x20   #[cfg(test)]\n\
                \x20   let k = 1;\n\
                }\n\
                #[test]\n\
                fn l() {}\n";
    assert_eq!(
        marked(text),
        TestLines::Lines(set(&[2, 3, 4, 5, 6, 9, 10, 14, 15, 19, 20, 24, 25, 27, 28]))
    );
}

/// Verifies: REQ-CI-778. Technique: partition -- a file the compiler takes
/// into a test build alone, a file of the product, a file that is no Rust.
/// Oracle: specification -- the one predicate of test code (decision 0200).
#[test]
fn a_file_only_a_test_build_takes_is_test_code_whole_and_one_that_does_not_read_is_said() {
    let mut tree = Tree::new();
    tree.insert(
        "crates/a/src/lib.rs",
        "#[cfg(test)]\nmod tests;\nfn a() {}\n",
    );
    tree.insert("crates/a/src/tests.rs", "fn helper() {}\n");
    let marking = Marking::of(&tree);
    let tests = marking
        .test_lines("crates/a/src/tests.rs", b"fn helper() {}\n")
        .expect("read");
    assert_eq!(tests, TestLines::File);
    assert!(tests.holds(1) && tests.holds(1000));
    let product = marking
        .test_lines(
            "crates/a/src/lib.rs",
            b"#[cfg(test)]\nmod tests;\nfn a() {}\n",
        )
        .expect("read");
    assert_eq!(product, TestLines::Lines(set(&[1, 2])));
    assert!(!product.holds(3));
    let unread = marking
        .test_lines("crates/a/src/broken.rs", b"fn a( {")
        .expect_err("no Rust");
    let said = atomos_error::said(&unread);
    assert!(said.contains("is no Rust the rule can read"), "{said}");
}

/// A tree of the four lists, each after its header.
fn lists(gaps: &str, exceptions: &str, machines: &str, core: &str) -> (Lists, Vec<String>) {
    let mut tree = Tree::new();
    tree.insert(GAPS, format!("{GAPS_HEADER}{gaps}"));
    tree.insert(EXCEPTIONS, format!("{EXCEPTIONS_HEADER}{exceptions}"));
    tree.insert(MACHINES, format!("{MACHINES_HEADER}{machines}"));
    tree.insert(CORE, format!("{CORE_HEADER}{core}"));
    Lists::read(&tree)
}

/// Verifies: REQ-CI-417, REQ-CI-779. Technique: equivalence partitioning
/// over each list's rows -- a gap that varies, one with its row and a
/// grant, an exception whole and of lines, one whose lines are written
/// wrongly, one that names no scope, a file listed twice, a machine's row
/// of its whole file, one of named lines, one of named lines short and one
/// that names them wrongly (Q-708), a core file. Oracle: specification -- each list's header and
/// CONTRIBUTING §7's reading of it.
#[test]
fn the_lists_are_read_by_their_one_reader_and_a_wrong_row_is_said_by_its_line() {
    let (read, wrong) = lists(
        "crates/a/src/x.rs\t3\tvaries: a timer\ncrates/a/src/y.rs\t2\topen: M1.2, a machine\tgranted: Q-1\n",
        "crates/a/src/z.rs\twhole\twhy\ncrates/a/src/w.rs\tlines: 3-4,9\twhy\ncrates/a/src/v.rs\tlines: 4-3\twhy\n\
         crates/a/src/u.rs\twhy\n",
        "crates/a/src/m.rs\ta/qemu::t\t7\twhy\tvaries: its timing\ncrates/a/src/m.rs\ta/qemu::t\t1\twhy\n\
         crates/a/src/n.rs\ta/qemu::t\t0\tlines: 5-6\twhy\ncrates/a/src/o.rs\ta/qemu::t\t3\tlines: 2\twhy\n\
         crates/a/src/p.rs\ta/qemu::t\t0\tlines: 9-8\twhy\n",
        "crates/a/src/core.rs\tthe planner\n",
    );
    assert_eq!(
        read.gaps.get("crates/a/src/x.rs"),
        Some(&Gap {
            lines: 3,
            varies: true,
            kept: vec!["varies: a timer".to_owned()],
        })
    );
    assert_eq!(
        read.gaps.get("crates/a/src/y.rs"),
        Some(&Gap {
            lines: 2,
            varies: false,
            kept: vec![
                "open: M1.2, a machine".to_owned(),
                "granted: Q-1".to_owned()
            ],
        })
    );
    assert_eq!(
        read.exceptions.get("crates/a/src/z.rs"),
        Some(&Excepted::File)
    );
    assert_eq!(
        read.exceptions.get("crates/a/src/w.rs"),
        Some(&Excepted::Lines(set(&[3, 4, 9])))
    );
    assert_eq!(read.exceptions.get("crates/a/src/v.rs"), None);
    assert_eq!(read.exceptions.get("crates/a/src/u.rs"), None);
    assert_eq!(
        read.machines.get("crates/a/src/m.rs"),
        Some(&Machine {
            lines: 1,
            varies: false,
            named: None,
        })
    );
    assert_eq!(
        read.machines.get("crates/a/src/n.rs"),
        Some(&Machine {
            lines: 0,
            varies: false,
            named: Some(set(&[5, 6])),
        })
    );
    assert_eq!(read.machines.get("crates/a/src/o.rs"), None);
    assert_eq!(read.machines.get("crates/a/src/p.rs"), None);
    assert_eq!(read.core, ["crates/a/src/core.rs".to_owned()].into());
    assert_eq!(
        wrong,
        [
            "ci/coverage-exceptions.tsv:6: the exception crates/a/src/v.rs names its lines \
             wrongly: write `lines: <a>-<b>,<c>`, each from one, a range rising",
            "ci/coverage-exceptions.tsv:7: the exception crates/a/src/u.rs names no scope: write \
             `whole` for its whole file, or `lines: <a>-<b>,<c>` for the lines it excepts",
            "ci/coverage-machines.tsv:4: crates/a/src/m.rs is listed twice: a file is one row",
            "ci/coverage-machines.tsv:6: the row of crates/a/src/o.rs names its lines and allows 3 \
             of them short: a row of named lines has each run by its machines, its figure 0",
            "ci/coverage-machines.tsv:7: the row of crates/a/src/p.rs names its lines wrongly: \
             write `lines: <a>-<b>,<c>`, each from one, a range rising",
        ]
    );
    // A list that is not there is one of none.
    assert_eq!(Lists::read(&Tree::new()), (Lists::default(), Vec::new()));
    // A row out of its list's form, said by its line.
    let (_, wrong) = lists("crates/a/src/x.rs\tmany\n", "", "", "");
    assert_eq!(wrong.len(), 1);
    assert!(
        wrong[0].starts_with("ci/coverage-gaps.tsv:3: "),
        "{wrong:?}"
    );
    // A list that declares no kind and no columns: said, and none of its
    // rows read.
    let mut tree = Tree::new();
    tree.insert(GAPS, "crates/a/src/x.rs\t3\n");
    let (read, wrong) = Lists::read(&tree);
    assert_eq!(read.gaps.len(), 0);
    assert!(
        wrong
            .iter()
            .any(|said| said.starts_with("ci/coverage-gaps.tsv:")),
        "{wrong:?}"
    );
}

/// Verifies: REQ-CI-779. Technique: boundary -- a line, a range, a range
/// of one, nought, a range falling, a word. Oracle: specification -- `lines:
/// <a>-<b>,<c>`, each from one, a range rising.
#[test]
fn an_exception_s_lines_are_read_as_written_and_said_as_runs() {
    assert_eq!(
        numbers("130-134,140"),
        Some(set(&[130, 131, 132, 133, 134, 140]))
    );
    assert_eq!(numbers("48"), Some(set(&[48])));
    assert_eq!(numbers("7-7"), Some(set(&[7])));
    assert_eq!(numbers("0"), None);
    assert_eq!(numbers("3-2"), None);
    assert_eq!(numbers("three"), None);
    assert_eq!(numbers("+3"), None);
    assert_eq!(ranges(&set(&[3, 7, 8, 9, 12])), "3, 7-9, 12");
    assert_eq!(ranges(&BTreeSet::new()), "");
}

/// Verifies: REQ-CI-779. Technique: partition -- a file short and on no
/// list, one whose row varies and is measured short by fewer, one of the
/// exceptions, of the machines and of the core, one covered whole.
/// Oracle: specification -- the gaps as measured, what varies and what is
/// open kept.
#[test]
fn the_gaps_are_written_as_measured_keeping_what_varies_and_what_is_open() {
    let (read, wrong) = lists(
        "crates/a/src/x.rs\t9\tvaries: a timer\ncrates/a/src/y.rs\t2\topen: M1.2, a machine\n",
        "crates/a/src/z.rs\twhole\twhy\n",
        "crates/a/src/m.rs\ta/qemu::t\t1\twhy\n",
        "crates/a/src/core.rs\tthe planner\n",
    );
    assert!(wrong.is_empty(), "{wrong:?}");
    let measured: BTreeMap<String, u64> = [
        ("crates/a/src/x.rs", 4),
        ("crates/a/src/y.rs", 1),
        ("crates/a/src/z.rs", 5),
        ("crates/a/src/m.rs", 5),
        ("crates/a/src/core.rs", 1),
        ("crates/a/src/whole.rs", 0),
        ("crates/a/src/new.rs", 3),
    ]
    .into_iter()
    .map(|(path, lines)| (path.to_owned(), lines))
    .collect();
    let written = written_gaps(&measured, &read);
    let rows: Vec<&str> = written
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(
        rows,
        [
            "crates/a/src/new.rs\t3",
            "crates/a/src/x.rs\t9\tvaries: a timer",
            "crates/a/src/y.rs\t1\topen: M1.2, a machine",
        ]
    );
    // What it writes reads as the gaps again, by the lists' one reader.
    let mut tree = Tree::new();
    tree.insert(GAPS, written);
    let (again, wrong) = Lists::read(&tree);
    assert!(wrong.is_empty(), "{wrong:?}");
    assert_eq!(again.gaps.len(), 3);
}

/// Verifies: REQ-CI-425. Technique: partition of what is written --
/// files short of regions, one short of none -- then a round trip
/// through the lists' one reader, and a file listed twice. Oracle:
/// specification -- the regions' list a critical file's measured count of
/// unrun regions, a file run in every region on no row, read back as
/// written.
#[test]
fn the_regions_are_written_as_measured_and_read_back_by_the_one_reader() {
    let measured: BTreeMap<String, u64> = [
        ("crates/a/src/x.rs", 4),
        ("crates/a/src/whole.rs", 0),
        ("crates/b/src/y.rs", 1),
    ]
    .into_iter()
    .map(|(path, regions)| (path.to_owned(), regions))
    .collect();
    let written = written_regions(&measured);
    assert!(
        written
            .contains("# kind: exceptions\n# columns:\tpath\t#regions\n# subjects:\tpath: path\n"),
        "{written}"
    );
    let rows: Vec<&str> = written
        .lines()
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert_eq!(rows, ["crates/a/src/x.rs\t4", "crates/b/src/y.rs\t1"]);
    let mut tree = Tree::new();
    tree.insert(REGIONS, written.clone());
    let (again, wrong) = Lists::read(&tree);
    assert!(wrong.is_empty(), "{wrong:?}");
    assert_eq!(
        again.regions,
        [
            ("crates/a/src/x.rs".to_owned(), 4),
            ("crates/b/src/y.rs".to_owned(), 1)
        ]
        .into()
    );
    tree.insert(REGIONS, format!("{written}crates/a/src/x.rs\t2\n"));
    let (_, twice) = Lists::read(&tree);
    assert_eq!(twice.len(), 1, "{twice:?}");
    assert!(
        twice[0].contains("crates/a/src/x.rs is listed twice"),
        "{twice:?}"
    );
    // No list: no row, nothing wrong -- the driver says a list it needs
    // and cannot read.
    assert_eq!(Lists::read(&Tree::new()).0.regions, BTreeMap::new());
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-CI-779. Technique: property -- any set of lines said
    /// as runs reads back as the same set. Oracle: invariant -- `numbers`
    /// inverts `ranges`.
    #[test]
    fn lines_said_as_runs_read_back_as_the_same_lines(
        lines in proptest::collection::btree_set(1usize..500, 1..40),
    ) {
        let said = ranges(&lines).replace(' ', "");
        prop_assert_eq!(numbers(&said), Some(lines));
    }
}
