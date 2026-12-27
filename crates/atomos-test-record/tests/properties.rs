// SPDX-License-Identifier: Apache-2.0

//! The readers held to every input: any bytes read or refused, never a
//! panic; the format told by the first meaningful byte whatever follows;
//! each report a suite could write read back as the cases written; and
//! every TAP document atomos's strict reader of TAP 14 takes read alike.

use std::fmt::Write as _;
use std::time::Duration;

use atomos_test_record::Status;
use atomos_test_record::suite::{Case, Format, MOST_CASES, Report};
use proptest::prelude::*;

/// One case a generated report says.
#[derive(Debug, Clone)]
struct Said {
    /// Its name.
    name: String,
    /// What became of it: 0 passed, 1 failed, 2 errored or pending, 3
    /// skipped or other.
    kind: u8,
    /// Its message, empty for none.
    message: String,
    /// Its duration, in milliseconds.
    milliseconds: u32,
}

/// A case a suite may report.
fn said() -> impl Strategy<Value = Said> {
    (
        "[A-Za-z0-9_][A-Za-z0-9_ .:/-]{0,12}[A-Za-z0-9_]",
        0..4_u8,
        prop_oneof![
            Just(String::new()),
            "[a-z0-9<>&\"'#]([a-z0-9 <>&\"'#]{0,10}[a-z0-9])?"
        ],
        0..10_000_000_u32,
    )
        .prop_map(|(name, kind, message, milliseconds)| Said {
            name,
            kind,
            message,
            milliseconds,
        })
}

/// `text` escaped for an attribute's value.
fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
}

/// `message`, said with `prefix` before it where it is not empty.
fn prefixed(prefix: &str, message: &str) -> String {
    if message.is_empty() {
        prefix.to_owned()
    } else {
        format!("{prefix}: {message}")
    }
}

/// The cases of a report read, which says its run was complete, by their
/// name, outcome, message and duration.
fn complete_cases(document: &[u8], format: Format) -> Vec<Case> {
    let Report {
        format: read,
        cases,
        incomplete,
    } = atomos_test_record::suite::read(document).expect("a report");
    assert_eq!(read, format);
    assert_eq!(incomplete, None);
    cases
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: decision 0277 §5 (every reader is total). Technique:
    /// property. Oracle: invariant (no panic; a report read is of the
    /// format its first byte says and within its bound).
    #[test]
    fn any_bytes_are_read_or_refused(
        start in prop_oneof![
            Just(&b""[..]),
            Just(&b"<testsuite>"[..]),
            Just(&b"<testsuites><testsuite><testcase name=\"a\" "[..]),
            Just(&b"{\"reportFormat\":\"CTRF\",\"specVersion\":\"0.4.0\",\"results\":"[..]),
            Just(&b"TAP version 14\n1..2\nok 1 - a\n  ---\n"[..]),
        ],
        bytes in proptest::collection::vec(any::<u8>(), 0..1024),
    ) {
        let document = [start, &bytes].concat();
        let lengths = [
            atomos_test_record::suite::read(&document).map(|report| report.cases.len()),
            atomos_test_record::suite::junit::read(&document).map(|cases| cases.len()),
            atomos_test_record::suite::ctrf::read(&document).map(|cases| cases.len()),
        ];
        for length in lengths.into_iter().flatten() {
            prop_assert!(length <= MOST_CASES);
        }
        if let Ok(report) = atomos_test_record::suite::read(&document) {
            prop_assert_eq!(Some(report.format), Format::of(&document));
        }
        if let Ok(text) = std::str::from_utf8(&document) {
            let _ = atomos_test_record::suite::tap::read(text);
        }
    }

    /// Verifies: decision 0277 §5 (a report's format is what the document
    /// is, never its name). Technique: property. Oracle: specification
    /// (`<` begins XML, `{` a JSON object, and TAP is anything else).
    #[test]
    fn the_format_is_told_by_the_first_meaningful_byte_whatever_follows(
        marked in any::<bool>(),
        whitespace in "[ \t\r\n]{0,8}",
        first in any::<u8>().prop_filter("meaningful", |byte| !b" \t\r\n".contains(byte)),
        rest in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let mark: &[u8] = if marked { b"\xef\xbb\xbf" } else { b"" };
        let document = [mark, whitespace.as_bytes(), &[first], &rest].concat();
        let format = match first {
            b'<' => Format::Junit,
            b'{' => Format::Ctrf,
            _ => Format::Tap,
        };
        prop_assert_eq!(Format::of(&document), Some(format));
        let blank = [mark, whitespace.as_bytes()].concat();
        prop_assert_eq!(Format::of(&blank), None);
    }

    /// Verifies: decision 0277 §5 (a JUnit report read as its suite wrote
    /// it). Technique: property. Oracle: relation (each case written as
    /// Ant's schema has it, read back).
    #[test]
    fn a_junit_report_is_read_as_written(
        cases in proptest::collection::vec(said(), 0..12),
        classed in any::<bool>(),
    ) {
        let mut document = String::from("<testsuites><testsuite name=\"s\">");
        let mut expected = Vec::new();
        for case in &cases {
            let class = if classed { " classname=\"c.d\"" } else { "" };
            let seconds = format!("{}.{:03}", case.milliseconds / 1000, case.milliseconds % 1000);
            let message = escaped(&case.message);
            let inner = match case.kind {
                0 => String::new(),
                1 => format!("<failure message=\"{message}\">trace</failure>"),
                2 => format!("<error message=\"{message}\"/>"),
                _ => format!("<skipped message=\"{message}\"/>"),
            };
            let _ = write!(
                document,
                "<testcase name=\"{}\"{class} time=\"{seconds}\">{inner}</testcase>",
                escaped(&case.name)
            );
            let (outcome, message) = match case.kind {
                0 => (Status::Passed, String::new()),
                1 if case.message.is_empty() => (Status::Failed, "trace".to_owned()),
                1 => (Status::Failed, case.message.clone()),
                2 => (Status::Failed, prefixed("error", &case.message)),
                _ => (Status::Skipped, case.message.clone()),
            };
            expected.push(Case {
                name: if classed { format!("c.d.{}", case.name) } else { case.name.clone() },
                outcome,
                message,
                duration: Some(Duration::from_millis(u64::from(case.milliseconds))),
            });
        }
        document.push_str("</testsuite></testsuites>");
        prop_assert_eq!(complete_cases(document.as_bytes(), Format::Junit), expected);
    }

    /// Verifies: decision 0277 §5 (a CTRF report read as its reporter
    /// wrote it). Technique: property. Oracle: relation (each test written
    /// as CTRF 0.4 has it, read back by its status's outcome).
    #[test]
    fn a_ctrf_report_is_read_as_written(
        cases in proptest::collection::vec(said(), 0..12),
        skipped in any::<bool>(),
    ) {
        let mut tests = Vec::new();
        let mut expected = Vec::new();
        for case in &cases {
            let status = match case.kind {
                0 => "passed",
                1 => "failed",
                2 => "pending",
                _ if skipped => "skipped",
                _ => "other",
            };
            let mut test = atomos_json::json!({
                "name": case.name,
                "status": status,
                "duration": case.milliseconds,
            });
            if !case.message.is_empty() {
                test["message"] = atomos_json::Value::from(case.message.clone());
            }
            tests.push(test);
            let (outcome, message) = match status {
                "passed" => (Status::Passed, case.message.clone()),
                "failed" => (Status::Failed, case.message.clone()),
                "pending" => (Status::Skipped, prefixed("pending", &case.message)),
                "skipped" => (Status::Skipped, case.message.clone()),
                _ => (Status::Other, prefixed("other", &case.message)),
            };
            expected.push(Case {
                name: case.name.clone(),
                outcome,
                message,
                duration: Some(Duration::from_millis(u64::from(case.milliseconds))),
            });
        }
        let document = atomos_json::json!({
            "reportFormat": "CTRF",
            "specVersion": "0.4.0",
            "results": {
                "tool": {"name": "generated"},
                "summary": {"tests": cases.len()},
                "tests": tests,
            },
        });
        prop_assert_eq!(complete_cases(document.to_string().as_bytes(), Format::Ctrf), expected);
    }

    /// Verifies: decision 0277 §5 (TAP 14 read for its points).
    /// Technique: differential. Oracle: reference (atomos-report-oracles'
    /// strict reader of TAP 14's grammar: every document it takes is read
    /// alike, point for point).
    #[test]
    fn every_document_the_strict_reader_takes_is_read_alike(
        points in proptest::collection::vec(
            (
                any::<bool>(),
                "[a-z#\\\\]([a-z #\\\\]{0,10}[a-z#\\\\])?",
                0..3_u8,
                "[a-z]{1,8}( [a-z]{1,8})?",
                // A message every reader of YAML reads as text: never a
                // truth value, a null or a word another reader takes for
                // one, which the strict reader refuses where it reads any
                // value.
                proptest::option::of("[a-z]{1,8}".prop_filter("text", |word| {
                    atomos_yaml::resolution(word) == atomos_yaml::Resolution::Text
                        && atomos_yaml::elsewhere(word).is_none()
                })),
            ),
            0..8,
        ),
        plan_last in any::<bool>(),
    ) {
        let mut document = String::from("TAP version 14\n");
        let plan = format!("1..{}\n", points.len());
        if !plan_last {
            document.push_str(&plan);
        }
        for (index, (ok, description, directive, reason, message)) in points.iter().enumerate() {
            let verdict = if *ok { "ok" } else { "not ok" };
            let description = description.replace('\\', "\\\\").replace('#', "\\#");
            let directive = match directive {
                0 => String::new(),
                1 => format!(" # SKIP {reason}"),
                _ => format!(" # TODO {reason}"),
            };
            let _ = writeln!(document, "{verdict} {} - {description}{directive}", index + 1);
            if let Some(message) = message {
                let _ = writeln!(document, "  ---\n  message: {message}\n  ...");
            }
        }
        if plan_last {
            document.push_str(&plan);
        }
        let strict = atomos_report_oracles::tap::read(&document);
        let report = atomos_test_record::suite::tap::read(&document);
        prop_assert!(strict.is_ok(), "the strict reader: {document:?}: {strict:?}");
        prop_assert!(report.is_ok(), "{document:?}: {report:?}");
        let (Ok(strict), Ok(report)) = (strict, report) else {
            return Ok(());
        };
        prop_assert_eq!(report.incomplete, None);
        prop_assert_eq!(report.cases.len(), strict.points.len());
        for (case, point) in report.cases.iter().zip(&strict.points) {
            prop_assert_eq!(&case.name, &point.description);
            let said = point
                .block
                .as_ref()
                .map_or_default(|block| block["message"].as_str().expect("text"));
            let (outcome, message) = match (&point.directive, point.ok) {
                (Some((word, why)), _) if word == "SKIP" => (Status::Skipped, why.clone()),
                (Some((_, why)), true) => (Status::Passed, format!("todo: {why}")),
                (Some((_, why)), false) => (Status::Skipped, format!("todo: {why}")),
                (None, true) => (Status::Passed, said.to_owned()),
                (None, false) => (Status::Failed, said.to_owned()),
            };
            prop_assert_eq!(case.outcome, outcome);
            prop_assert_eq!(&case.message, &message);
        }
    }
}
