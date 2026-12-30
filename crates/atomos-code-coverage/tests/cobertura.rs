// SPDX-License-Identifier: Apache-2.0

//! Cobertura's XML, held to its document type (roadmap M3.155, decision
//! 0277 §9).
//!
//! `fixtures/cobertura/coverage-04.dtd` is Cobertura's own,
//! `htdocs/xml/coverage-04.dtd` of the project's `web` repository, pinned
//! below by its SHA-256; its notice permits copies that keep it.

mod common;

use std::path::Path;

use atomos_code_coverage::{Branch, Coverage, File, Function, cobertura, lcov};

use common::line;

/// The DTD, as vendored.
const DTD: &str = "tests/fixtures/cobertura/coverage-04.dtd";

/// A coverage of a file at the top, one in a directory -- a line with two
/// branches, one taken -- and three functions: one called whose lines hold
/// that line, one without an end starting on it, and one not called whose
/// line no branch leaves.
fn coverage() -> Coverage {
    let mut server = File::default();
    server.lines.insert(line(1), 1);
    server.lines.insert(line(2), 3);
    server.lines.insert(line(3), 0);
    for (branch, taken) in [("0", Some(3)), ("1", None)] {
        server.branches.insert(
            Branch {
                line: line(2),
                block: 0,
                exception: false,
                branch: branch.to_owned(),
            },
            taken,
        );
    }
    server.functions.insert(
        "answer".to_owned(),
        Function {
            line: line(1),
            end: Some(line(3)),
            count: 1,
        },
    );
    server.functions.insert(
        "handle".to_owned(),
        Function {
            line: line(2),
            end: None,
            count: 3,
        },
    );
    server.functions.insert(
        "a<b>&\"c\"".to_owned(),
        Function {
            line: line(3),
            end: None,
            count: 0,
        },
    );
    let mut top = File::default();
    top.lines.insert(line(1), 0);
    Coverage {
        files: [
            ("app/handlers/server.py".to_owned(), server),
            ("main.py".to_owned(), top),
        ]
        .into(),
    }
}

#[test]
fn the_vendored_dtd_is_cobertura_s_own_as_pinned() {
    // Technique: a pin. Oracle: the SHA-256 of Cobertura's own file, taken
    // when it was vendored (2026-12-24).
    let bytes = std::fs::read(DTD).expect("vendored");
    assert_eq!(
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)),
        "61fbbc0a260337fe9ad59bd671b52e5f2677978a41e1e5bb7ae594fa01252d06"
    );
}

#[test]
fn the_document_says_each_directory_file_function_and_line_with_its_rates() {
    // Technique: a golden of a coverage holding every element. Oracle:
    // Cobertura's DTD for the elements, coverage.py's writer for their
    // meaning: 3 of 4 lines, 1 of 2 branches, `50% (1/2)` on the line
    // they leave, the directory as a dotted package and `.` for the top;
    // a method's branch rate that of the branches leaving its lines -- 1 of
    // 2 for one whose lines run past them and for one without an end that
    // starts where they leave, and the share of nothing for one whose line
    // none leaves.
    let document =
        cobertura::document(&coverage(), "atomos 0.1.0", 1_766_620_800_000).expect("writable");
    assert_eq!(
        document,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <coverage line-rate=\"0.5\" branch-rate=\"0.5\" lines-covered=\"2\" lines-valid=\"4\" \
         branches-covered=\"1\" branches-valid=\"2\" complexity=\"0\" version=\"atomos 0.1.0\" \
         timestamp=\"1766620800000\">\n\
         \x20 <sources>\n    <source>.</source>\n  </sources>\n  <packages>\n\
         \x20   <package name=\".\" line-rate=\"0\" branch-rate=\"1\" complexity=\"0\">\n      <classes>\n\
         \x20       <class name=\"main.py\" filename=\"main.py\" line-rate=\"0\" branch-rate=\"1\" complexity=\"0\">\n\
         \x20         <methods>\n          </methods>\n          <lines>\n\
         \x20           <line number=\"1\" hits=\"0\"/>\n\
         \x20         </lines>\n        </class>\n      </classes>\n    </package>\n\
         \x20   <package name=\"app.handlers\" line-rate=\"0.6667\" branch-rate=\"0.5\" complexity=\"0\">\n      <classes>\n\
         \x20       <class name=\"server.py\" filename=\"app/handlers/server.py\" line-rate=\"0.6667\" branch-rate=\"0.5\" complexity=\"0\">\n\
         \x20         <methods>\n\
         \x20           <method name=\"answer\" signature=\"\" line-rate=\"1\" branch-rate=\"0.5\">\n\
         \x20             <lines>\n                <line number=\"1\" hits=\"1\"/>\n              </lines>\n            </method>\n\
         \x20           <method name=\"handle\" signature=\"\" line-rate=\"1\" branch-rate=\"0.5\">\n\
         \x20             <lines>\n                <line number=\"2\" hits=\"3\"/>\n              </lines>\n            </method>\n\
         \x20           <method name=\"a&lt;b&gt;&amp;&quot;c&quot;\" signature=\"\" line-rate=\"0\" branch-rate=\"1\">\n\
         \x20             <lines>\n                <line number=\"3\" hits=\"0\"/>\n              </lines>\n            </method>\n\
         \x20         </methods>\n          <lines>\n\
         \x20           <line number=\"1\" hits=\"1\"/>\n\
         \x20           <line number=\"2\" hits=\"3\" branch=\"true\" condition-coverage=\"50% (1/2)\"/>\n\
         \x20           <line number=\"3\" hits=\"0\"/>\n\
         \x20         </lines>\n        </class>\n      </classes>\n    </package>\n\
         \x20 </packages>\n</coverage>\n"
    );
}

#[test]
fn branch_rates_are_0_where_no_branch_is_counted_anywhere() {
    // Technique: equivalence partitioning over branch data: none in the
    // whole coverage. Oracle: what coverage.py writes when it measures no
    // branch -- every branch rate 0, never a full share of nothing.
    let mut coverage = coverage();
    for file in coverage.files.values_mut() {
        file.branches.clear();
    }
    let document = cobertura::document(&coverage, "v", 0).expect("writable");
    assert!(
        document.contains("branch-rate=\"0\" lines-covered"),
        "{document}"
    );
    assert!(!document.contains("branch-rate=\"1\""), "{document}");
}

#[test]
fn a_path_holding_a_character_xml_cannot_hold_is_refused() {
    // Technique: equivalence partitioning over a path: a control character
    // XML 1.0 has no place for. Oracle: XML 1.0, production 2.
    let coverage = Coverage {
        files: [("a\u{1}.py".to_owned(), File::default())].into(),
    };
    let error = cobertura::document(&coverage, "v", 0).expect_err("refused");
    assert_eq!(error.text, "a\u{1}.py");
}

#[test]
#[ignore = "an oracle: needs xmllint, and the mechanism stage runs it"]
fn every_document_written_is_valid_against_cobertura_s_dtd() {
    // Technique: a reference implementation as the oracle: libxml2's
    // xmllint validating against Cobertura's DTD, over the golden's
    // coverage, an empty one and coverage.py's own tracefile read.
    let directory = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let python = lcov::read(include_str!("fixtures/lcov/coverage-py-7.6.info")).expect("read");
    for (name, coverage) in [
        ("golden", coverage()),
        ("empty", Coverage::default()),
        ("python", python),
    ] {
        let file = directory.path().join(format!("{name}.xml"));
        let document = cobertura::document(&coverage, "atomos", 0).expect("writable");
        std::fs::write(&file, document).expect("written");
        let out = atomos_testkit::run::Run::new("xmllint")
            .args(["--noout", "--dtdvalid"])
            .args([Path::new(DTD), &file])
            .output()
            .expect("xmllint runs");
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
