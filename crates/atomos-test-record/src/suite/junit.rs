// SPDX-License-Identifier: Apache-2.0

//! JUnit's XML, read for its cases. JUnit has no specification: what is
//! read is the shape Ant's schema (`JUnit.xsd`) gives it and the flat
//! variant the forges read, as Ant, Surefire, pytest, Playwright, go-junit-
//! report and node:test's JUnit reporter write it.
//!
//! - The root is `<testsuites>` -- its suites, which may nest suites -- or
//!   one `<testsuite>`; any other root is refused. Every `<testcase>` that
//!   stands directly in the root or in a suite at any depth is a case, in
//!   the document's order; every other element -- `<properties>`,
//!   `<system-out>`, `<system-err>`, any element of a namespace -- is passed
//!   over with what it holds.
//! - A case's name is `<classname>.<name>` where its `classname` is written
//!   and not empty, else its `name`. A case without a `name`, or with an
//!   empty one, is refused: a case that says nothing to find it by.
//! - A `<failure>` or an `<error>` makes the case failed, a `<skipped>`
//!   skipped where it has neither, and nothing passed. The message is the
//!   element's `message`, else the first line of its text that is not
//!   blank, else its `type`. An `<error>` -- JUnit's word for an exception
//!   the test did not expect, where a `<failure>` is an assertion that did
//!   not hold -- says `error: ` before its message, so that the distinction
//!   the three outcomes have no word for is still read, as TAP's `todo: ` and
//!   CTRF's `pending` and `other` are.
//! - Surefire's `<flakyFailure>`, `<flakyError>`, `<rerunFailure>` and
//!   `<rerunError>` change nothing: a flaky one stands beside no `<failure>`
//!   because the case passed when it was run again, which is the suite's
//!   own verdict, and a rerun one stands beside the `<failure>` or
//!   `<error>` that already decides it.
//! - The case's `time` is seconds, as Ant's schema says, an `xs:decimal`
//!   of nought or more; a case without one took a time the report does not
//!   say, and one whose `time` is no such number is refused, naming the
//!   case. A suite's own `time` is not read.
//!
//! The document is read under [`BOUNDS`]: its bytes the crate's
//! [`LONGEST`](super::LONGEST), elements nested at most 64 deep, at most
//! sixteen elements a case on average, an element of at most 64
//! attributes, 16 namespace declarations in scope, and the text of an
//! element -- a suite's captured output among them -- as long as the
//! document may be.

use std::time::Duration;

use atomos_xml::{Bounds, Element, Spaces};

use super::{Case, Error, MOST_CASES, abridged, added};
use crate::Status;

/// The bounds a JUnit report is read under.
pub const BOUNDS: Bounds = Bounds {
    bytes: super::LONGEST,
    depth: 64,
    elements: 16 * MOST_CASES,
    attributes: 64,
    declarations: 16,
    text: super::LONGEST,
    namespaces: 16,
    // A report declares no document type.
    definitions: 0,
};

/// The namespaces the reader tells apart: JUnit's elements are in none,
/// and an element in any is none of JUnit's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    /// No namespace: JUnit's.
    Plain,
    /// Any namespace.
    Namespaced,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            None => Self::Plain,
            Some(_) => Self::Namespaced,
        }
    }
}

/// The cases of the JUnit report `document`.
///
/// # Errors
///
/// [`Error`]: what the crate refuses of every report; XML that is not
/// read; a root that is not JUnit's; a case without its name, or whose
/// time is no number of seconds.
pub fn read(document: &[u8]) -> Result<Vec<Case>, Error> {
    cases(super::text(document)?)
}

/// The cases of the JUnit report `text`, checked as text.
pub(crate) fn cases(text: &str) -> Result<Vec<Case>, Error> {
    let root: Element<Space> = atomos_xml::read(text.as_bytes(), &BOUNDS).map_err(Error::Xml)?;
    if !(root.is(Space::Plain, "testsuites") || root.is(Space::Plain, "testsuite")) {
        return Err(Error::Root {
            name: abridged(&root.name),
        });
    }
    let mut cases = Vec::new();
    gathered(&root, &mut cases)?;
    Ok(cases)
}

/// `cases` with every case of `suite` added: its own and its suites',
/// in order.
fn gathered(suite: &Element<Space>, cases: &mut Vec<Case>) -> Result<(), Error> {
    for child in &suite.children {
        if child.is(Space::Plain, "testsuite") {
            gathered(child, cases)?;
        } else if child.is(Space::Plain, "testcase") {
            let case = case(child, cases.len() + 1)?;
            added(cases, case)?;
        }
    }
    Ok(())
}

/// The case `element` is, the `number`th of its report.
fn case(element: &Element<Space>, number: usize) -> Result<Case, Error> {
    let name = element
        .attribute("name")
        .filter(|name| !name.is_empty())
        .ok_or(Error::Unnamed { case: number })?;
    let name = match element
        .attribute("classname")
        .filter(|class| !class.is_empty())
    {
        Some(class) => format!("{class}.{name}"),
        None => name.to_owned(),
    };
    let duration = match element.attribute("time") {
        Some(time) => Some(seconds(time).ok_or_else(|| Error::Time {
            case: abridged(&name),
            time: abridged(time),
        })?),
        None => None,
    };
    let failed = element
        .children
        .iter()
        .find(|child| child.is(Space::Plain, "failure") || child.is(Space::Plain, "error"));
    let (outcome, message) = match (failed, element.child(Space::Plain, "skipped")) {
        (Some(failure), _) if failure.name == "error" => {
            let said = said(failure);
            let message = if said.is_empty() {
                "error".to_owned()
            } else {
                format!("error: {said}")
            };
            (Status::Failed, message)
        }
        (Some(failure), _) => (Status::Failed, said(failure)),
        (None, Some(skipped)) => (Status::Skipped, said(skipped)),
        (None, None) => (Status::Passed, String::new()),
    };
    Ok(Case {
        name,
        outcome,
        message,
        duration,
    })
}

/// What `element` -- a failure, an error or a skip -- says: its `message`,
/// else the first line of its text that is not blank, else its `type`,
/// else nothing.
fn said(element: &Element<Space>) -> String {
    let message = element
        .attribute("message")
        .map(str::trim)
        .filter(|message| !message.is_empty());
    let line = || {
        element
            .text
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
    };
    let kind = || {
        element
            .attribute("type")
            .map(str::trim)
            .filter(|kind| !kind.is_empty())
    };
    message
        .or_else(line)
        .or_else(kind)
        .unwrap_or_default()
        .to_owned()
}

/// The duration `time` says in seconds, where it is an `xs:decimal` of
/// nought or more -- digits with a point among or around them, a `+`
/// before them -- and within what a duration holds: read exactly, to the
/// nanosecond, the digits beyond it cut off.
fn seconds(time: &str) -> Option<Duration> {
    let time = time.trim();
    let unsigned = time.strip_prefix('+').unwrap_or(time);
    let (whole, fraction) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    if whole.len() + fraction.len() == 0 || !digits(whole) || !digits(fraction) {
        return None;
    }
    let whole = whole.trim_start_matches('0');
    let seconds = if whole.is_empty() {
        0
    } else {
        whole.parse::<u64>().ok()?
    };
    let nanoseconds = fraction
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(9)
        .fold(0, |nanoseconds, digit| {
            nanoseconds * 10 + u32::from(digit - b'0')
        });
    Some(Duration::new(seconds, nanoseconds))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{read, seconds};
    use crate::Status;
    use crate::suite::{Case, Error, MOST_CASES};

    /// A case of `name` with `outcome`, `message` and no duration.
    fn case(name: &str, outcome: Status, message: &str) -> Case {
        Case {
            name: name.to_owned(),
            outcome,
            message: message.to_owned(),
            duration: None,
        }
    }

    /// Verifies: decision 0277 §5 (a JUnit case's outcome is its
    /// elements'). Technique: decision-table. Oracle: specification (Ant's
    /// schema: `failure`, `error` and `skipped` in a `testcase`).
    #[test]
    fn a_case_s_outcome_is_its_failure_error_or_skip() {
        let document = br#"<testsuite name="s">
            <testcase name="held"/>
            <testcase name="assertion"><failure message="1 != 2" type="AssertionError">trace</failure></testcase>
            <testcase name="lined"><failure>

              first line
            second</failure></testcase>
            <testcase name="typed"><failure type="AssertionError"/></testcase>
            <testcase name="thrown"><error message="boom" type="RuntimeError"/></testcase>
            <testcase name="unsaid"><error/></testcase>
            <testcase name="later"><skipped message="not yet"/></testcase>
            <testcase name="skipped and failed"><skipped/><failure message="no"/></testcase>
            <testcase name="bare skip"><skipped/></testcase>
        </testsuite>"#;
        assert_eq!(
            read(document).expect("JUnit"),
            [
                case("held", Status::Passed, ""),
                case("assertion", Status::Failed, "1 != 2"),
                case("lined", Status::Failed, "first line"),
                case("typed", Status::Failed, "AssertionError"),
                case("thrown", Status::Failed, "error: boom"),
                case("unsaid", Status::Failed, "error"),
                case("later", Status::Skipped, "not yet"),
                case("skipped and failed", Status::Failed, "no"),
                case("bare skip", Status::Skipped, ""),
            ]
        );
    }

    /// Verifies: decision 0277 §5 (Surefire's reruns leave the suite's
    /// verdict standing). Technique: partition. Oracle: specification
    /// (Surefire's report: a flaky case passed when run again).
    #[test]
    fn a_rerun_leaves_the_case_s_own_outcome() {
        let document = br#"<testsuite name="s">
            <testcase name="flaky" classname="a.B"><flakyFailure message="once"/><flakyError/></testcase>
            <testcase name="broken" classname="a.B"><failure message="always"/><rerunFailure message="again"/></testcase>
        </testsuite>"#;
        assert_eq!(
            read(document).expect("JUnit"),
            [
                case("a.B.flaky", Status::Passed, ""),
                case("a.B.broken", Status::Failed, "always"),
            ]
        );
    }

    /// Verifies: decision 0277 §5 (every case of a report, wherever it
    /// stands under a suite). Technique: partition. Oracle: specification
    /// (Ant's schema and the flat variant: suites in `testsuites`, nested).
    #[test]
    fn cases_are_read_from_every_suite_at_every_depth() {
        let document = br#"<?xml version="1.0" encoding="UTF-8"?>
            <testsuites name="all" time="3">
              <testsuite name="outer">
                <properties><property name="p" value="v"/></properties>
                <testcase name="one"/>
                <testsuite name="inner">
                  <testcase name="two"/>
                  <testsuite name="innermost"><testcase name="three"/></testsuite>
                </testsuite>
                <system-out>out <testcase name="not a case"/></system-out>
              </testsuite>
              <testcase name="four"/>
              <x:testcase xmlns:x="urn:other" name="namespaced"/>
              <testsuite name="empty"/>
            </testsuites>"#;
        let names: Vec<String> = read(document)
            .expect("JUnit")
            .into_iter()
            .map(|case| case.name)
            .collect();
        assert_eq!(names, ["one", "two", "three", "four"]);
        assert_eq!(read(b"<testsuites/>").expect("JUnit"), []);
    }

    /// Verifies: decision 0277 §5 (a case's name is the suite's own).
    /// Technique: partition. Oracle: specification (the class and the
    /// name, as pytest and Surefire write them).
    #[test]
    fn a_case_is_named_by_its_class_and_name() {
        let document = br#"<testsuite>
            <testcase classname="tests.test_login" name="test_ok"/>
            <testcase classname="" name="classless"/>
            <testcase name="test_ok" classname="tests.test_login"/>
            <testcase name=" spaced &amp; escaped "/>
        </testsuite>"#;
        let names: Vec<String> = read(document)
            .expect("JUnit")
            .into_iter()
            .map(|case| case.name)
            .collect();
        assert_eq!(
            names,
            [
                "tests.test_login.test_ok",
                "classless",
                "tests.test_login.test_ok",
                " spaced & escaped "
            ]
        );
    }

    /// Verifies: decision 0277 §5 (a case without its name is refused,
    /// naming the case). Technique: partition. Oracle: specification (Ant's
    /// schema: `name` is required).
    #[test]
    fn a_case_without_a_name_is_refused_by_its_place() {
        for document in [
            &b"<testsuite><testcase name=\"a\"/><testcase/></testsuite>"[..],
            b"<testsuite><testcase name=\"a\"/><testcase classname=\"c\" name=\"\"/></testsuite>",
        ] {
            let error = read(document).expect_err("refused");
            assert!(matches!(error, Error::Unnamed { case: 2 }));
            assert_eq!(
                error.to_string(),
                "the JUnit report's test case 2 has no name"
            );
        }
    }

    /// Verifies: decision 0277 §5 (a case's time is seconds, read or
    /// refused). Technique: boundary, partition. Oracle: specification
    /// (Ant's schema: `time` is an `xs:decimal` of seconds).
    #[test]
    fn a_case_s_time_is_seconds_of_nought_or_more() {
        for (time, duration) in [
            ("0", Duration::ZERO),
            ("0.000", Duration::ZERO),
            ("1.5", Duration::from_millis(1500)),
            (" 2 ", Duration::from_secs(2)),
            ("+3.25", Duration::from_millis(3250)),
            (".5", Duration::from_millis(500)),
            ("7.", Duration::from_secs(7)),
            ("1.005", Duration::from_millis(1005)),
            ("0.1234567891", Duration::from_nanos(123_456_789)),
            ("0018446744073709551615.999999999", Duration::MAX),
        ] {
            assert_eq!(seconds(time), Some(duration), "{time:?}");
        }
        for time in [
            "", " ", ".", "-1", "-0", "1e3", "1,5", "1.2.3", "NaN", "inf", "0x10", "++1", "1 s",
            "1e400",
        ] {
            assert_eq!(seconds(time), None, "{time:?}");
        }
        assert_eq!(seconds(&"9".repeat(400)), None);
        let read_one = |time: &str| {
            read(format!("<testsuite><testcase name=\"t\" {time}/></testsuite>").as_bytes())
                .map(|cases| cases[0].duration)
        };
        assert_eq!(read_one("").ok(), Some(None));
        assert_eq!(
            read_one("time=\"0.25\"").ok(),
            Some(Some(Duration::from_millis(250)))
        );
        let error = read_one("time=\"-0.5\"").expect_err("refused");
        assert!(matches!(&error, Error::Time { case, time } if case == "t" && time == "-0.5"));
    }

    /// Verifies: decision 0277 §5 (a report is JUnit's or refused).
    /// Technique: partition. Oracle: specification (the roots Ant's schema
    /// and the flat variant have).
    #[test]
    fn a_root_other_than_junit_s_or_no_xml_is_refused() {
        for (document, root) in [
            (&b"<html><testcase name=\"a\"/></html>"[..], "html"),
            (b"<testcase name=\"a\"/>", "testcase"),
            (b"<j:testsuite xmlns:j=\"urn:junit\"/>", "testsuite"),
        ] {
            let error = read(document).expect_err("refused");
            assert!(matches!(&error, Error::Root { name } if name == root));
        }
        for document in [
            &b"<testsuite>"[..],
            b"<testsuite/><testsuite/>",
            b"<!DOCTYPE testsuite [<!ENTITY a \"b\">]><testsuite/>",
            b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><testsuite/>",
        ] {
            assert!(matches!(read(document), Err(Error::Xml(_))), "{document:?}");
        }
        assert!(matches!(read(b"  "), Err(Error::Empty)));
        assert!(matches!(
            read(b"<a>\xff</a>"),
            Err(Error::Encoding { at: 3 })
        ));
    }

    /// Verifies: decision 0277 §5 (a report holds at most its bound of
    /// cases). Technique: boundary. Oracle: specification
    /// ([`MOST_CASES`]).
    #[test]
    fn a_report_of_more_cases_than_its_bound_is_refused() {
        let report = |cases: usize| {
            format!(
                "<testsuite>{}</testsuite>",
                "<testcase name=\"c\"/>".repeat(cases)
            )
        };
        assert_eq!(
            read(report(MOST_CASES).as_bytes())
                .map(|cases| cases.len())
                .ok(),
            Some(MOST_CASES)
        );
        assert!(matches!(
            read(report(MOST_CASES + 1).as_bytes()),
            Err(Error::Crowded { limit: MOST_CASES })
        ));
    }
}
