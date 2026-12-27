// SPDX-License-Identifier: Apache-2.0

//! The Common Test Report Format, 0.4 (<https://ctrf.io>, `spec/ctrf.md`),
//! read for its tests.
//!
//! What 0.4 requires of a report is required: `reportFormat` is `"CTRF"`,
//! `specVersion` a version `MAJOR.MINOR.PATCH`, `results.tool.name` a
//! string, `results.summary` an object and `results.tests` an array; each
//! test an object whose `name` is a string of a character at least,
//! `status` one of CTRF's five and `duration` milliseconds, nought or
//! more. A field the reader takes that is missing or of another type is
//! refused, naming where it is as a path from the root --
//! `results.tests[3].status`. Every field it does not take is passed over,
//! whatever it holds: a consumer reads what it needs, and CTRF's own
//! extension points, `extra` and the fields of later versions, are for
//! other readers. A `duration` with a fraction is taken, though 0.4's
//! schema says an integer, as reporters write one.
//!
//! - `passed` is passed, `failed` failed.
//! - `skipped` and `pending` are skipped, a pending one's message saying
//!   `pending` before what the test says.
//! - `other` is read as `other` ([`crate::Status::Other`], decision 0277
//!   §5 as amended 2026-12-26): CTRF's word for a test that neither
//!   passed, failed nor was skipped, it says neither that it held nor that
//!   it failed -- no pass, and never a failure it did not say. The test
//!   daemon says it `skipped`, as JUnit and TAP, which have no such word,
//!   say it, and as atomos's own reports write its `not_breakable`. Its
//!   message says `other` before what the test says.
//!
//! A test's message is its `message`, a string where it is written, or
//! nothing (`null` included). Its name is its `name`: CTRF has no class.

use std::time::Duration;

use atomos_json::{Map, Value};

use super::{Case, Error, MOST_CASES, added, milliseconds};
use crate::Status;

/// The cases of the CTRF report `document`.
///
/// # Errors
///
/// [`Error`]: what the crate refuses of every report; JSON that is not
/// read; a field the reader takes, missing or of another type.
pub fn read(document: &[u8]) -> Result<Vec<Case>, Error> {
    cases(super::text(document)?)
}

/// The cases of the CTRF report `text`, checked as text.
pub(crate) fn cases(text: &str) -> Result<Vec<Case>, Error> {
    let document: Value = atomos_json::from_str(text).map_err(Error::Json)?;
    let report = object(&document, "")?;
    match field(report, "", "reportFormat")? {
        Value::String(format) if format == "CTRF" => {}
        _ => return Err(mistyped("", "reportFormat", "\"CTRF\"")),
    }
    if !field(report, "", "specVersion")?
        .as_str()
        .is_some_and(version)
    {
        return Err(mistyped("", "specVersion", "a version MAJOR.MINOR.PATCH"));
    }
    let results = object(field(report, "", "results")?, "results")?;
    let tool = object(field(results, "results", "tool")?, "results.tool")?;
    if !field(tool, "results.tool", "name")?.is_string() {
        return Err(mistyped("results.tool", "name", "a string"));
    }
    object(field(results, "results", "summary")?, "results.summary")?;
    let Value::Array(tests) = field(results, "results", "tests")? else {
        return Err(mistyped("results", "tests", "an array"));
    };
    if tests.len() > MOST_CASES {
        return Err(Error::Crowded { limit: MOST_CASES });
    }
    let mut cases = Vec::with_capacity(tests.len());
    for (index, test) in tests.iter().enumerate() {
        let case = case(test, &format!("results.tests[{index}]"))?;
        added(&mut cases, case)?;
    }
    Ok(cases)
}

/// The case the test `test`, at `at`, is.
fn case(test: &Value, at: &str) -> Result<Case, Error> {
    let test = object(test, at)?;
    let name = match field(test, at, "name")? {
        Value::String(name) if !name.is_empty() => name.clone(),
        _ => return Err(mistyped(at, "name", "a string of a character at least")),
    };
    let status = field(test, at, "status")?;
    let duration = field(test, at, "duration")?;
    let duration = match duration.as_u64() {
        Some(whole) => Some(Duration::from_millis(whole)),
        None => duration.as_f64().and_then(milliseconds),
    }
    .ok_or_else(|| mistyped(at, "duration", "milliseconds, nought or more"))?;
    let said = match test.get("message") {
        None | Some(Value::Null) => "",
        Some(Value::String(message)) => message.as_str(),
        Some(_) => return Err(mistyped(at, "message", "a string")),
    };
    let prefixed = |status: &str| {
        if said.is_empty() {
            status.to_owned()
        } else {
            format!("{status}: {said}")
        }
    };
    let (outcome, message) = match status.as_str() {
        Some("passed") => (Status::Passed, said.to_owned()),
        Some("failed") => (Status::Failed, said.to_owned()),
        Some("skipped") => (Status::Skipped, said.to_owned()),
        Some("pending") => (Status::Skipped, prefixed("pending")),
        Some("other") => (Status::Other, prefixed("other")),
        _ => {
            return Err(mistyped(
                at,
                "status",
                "passed, failed, skipped, pending or other",
            ));
        }
    };
    Ok(Case {
        name,
        outcome,
        message,
        duration: Some(duration),
    })
}

/// `value`, at `at`, as an object.
fn object<'a>(value: &'a Value, at: &str) -> Result<&'a Map<String, Value>, Error> {
    value.as_object().ok_or_else(|| Error::Mistyped {
        field: if at.is_empty() {
            "$".to_owned()
        } else {
            at.to_owned()
        },
        expected: "an object",
    })
}

/// The field `key` of the object at `at`.
fn field<'a>(object: &'a Map<String, Value>, at: &str, key: &str) -> Result<&'a Value, Error> {
    object.get(key).ok_or_else(|| Error::Missing {
        field: path(at, key),
    })
}

/// The refusal of the field `key` of the object at `at`, which is not
/// `expected`.
fn mistyped(at: &str, key: &str, expected: &'static str) -> Error {
    Error::Mistyped {
        field: path(at, key),
        expected,
    }
}

/// The path of the field `key` of the object at `at`.
fn path(at: &str, key: &str) -> String {
    if at.is_empty() {
        key.to_owned()
    } else {
        format!("{at}.{key}")
    }
}

/// Whether `text` is a version `MAJOR.MINOR.PATCH`: three numbers of
/// decimal digits, apart by points.
fn version(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{read, version};
    use crate::Status;
    use crate::suite::{Case, Error, MOST_CASES};

    /// A CTRF report of `tests`, each a JSON object's text.
    fn report(tests: &[&str]) -> String {
        format!(
            r#"{{"reportFormat": "CTRF", "specVersion": "0.4.0", "results": {{"tool": {{"name": "t"}},
            "summary": {{"tests": 0}}, "tests": [{}]}}}}"#,
            tests.join(",")
        )
    }

    /// A case of `name`, `outcome`, `message` and `milliseconds`.
    fn case(name: &str, outcome: Status, message: &str, milliseconds: u64) -> Case {
        Case {
            name: name.to_owned(),
            outcome,
            message: message.to_owned(),
            duration: Some(Duration::from_millis(milliseconds)),
        }
    }

    /// Verifies: decision 0277 §5 (a CTRF test's outcome is its status,
    /// never a pass for one that says nothing held). Technique:
    /// decision-table. Oracle: specification (CTRF 0.4 §10.4's five
    /// statuses).
    #[test]
    fn every_status_has_its_outcome() {
        let document = report(&[
            r#"{"name": "p", "status": "passed", "duration": 1}"#,
            r#"{"name": "f", "status": "failed", "duration": 2, "message": "expected 1"}"#,
            r#"{"name": "s", "status": "skipped", "duration": 0, "message": "no browser"}"#,
            r#"{"name": "w", "status": "pending", "duration": 0}"#,
            r#"{"name": "w2", "status": "pending", "duration": 0, "message": "later"}"#,
            r#"{"name": "o", "status": "other", "duration": 3}"#,
            r#"{"name": "o2", "status": "other", "duration": 3, "message": "interrupted"}"#,
            r#"{"name": "n", "status": "failed", "duration": 4, "message": null}"#,
        ]);
        assert_eq!(
            read(document.as_bytes()).expect("CTRF"),
            [
                case("p", Status::Passed, "", 1),
                case("f", Status::Failed, "expected 1", 2),
                case("s", Status::Skipped, "no browser", 0),
                case("w", Status::Skipped, "pending", 0),
                case("w2", Status::Skipped, "pending: later", 0),
                case("o", Status::Other, "other", 3),
                case("o2", Status::Other, "other: interrupted", 3),
                case("n", Status::Failed, "", 4),
            ]
        );
    }

    /// Verifies: decision 0277 §5 (a duration is milliseconds, nought or
    /// more). Technique: boundary. Oracle: specification (CTRF 0.4's
    /// `duration`).
    #[test]
    fn a_duration_is_milliseconds_of_nought_or_more() {
        let duration = |milliseconds: &str| {
            read(
                report(&[&format!(
                    r#"{{"name": "t", "status": "passed", "duration": {milliseconds}}}"#
                )])
                .as_bytes(),
            )
            .map(|cases| cases[0].duration)
        };
        assert_eq!(duration("0").ok(), Some(Some(Duration::ZERO)));
        assert_eq!(
            duration("1500").ok(),
            Some(Some(Duration::from_millis(1500)))
        );
        assert_eq!(duration("0.5").ok(), Some(Some(Duration::from_micros(500))));
        assert_eq!(
            duration("18446744073709551615").ok(),
            Some(Some(Duration::from_millis(u64::MAX)))
        );
        for refused in ["-1", "-0.5", "\"5\"", "null", "true", "{}"] {
            let error = duration(refused).expect_err(refused);
            assert_eq!(
                error.to_string(),
                "the CTRF report's `results.tests[0].duration` is not milliseconds, nought or more",
                "{refused}"
            );
        }
    }

    /// Verifies: decision 0277 §5 (what 0.4 requires is required, named
    /// where it is). Technique: partition. Oracle: specification (CTRF
    /// 0.4's required fields).
    #[test]
    fn a_required_field_missing_or_mistyped_is_refused_where_it_is() {
        let good = report(&[r#"{"name": "t", "status": "passed", "duration": 1}"#]);
        assert!(read(good.as_bytes()).is_ok());
        for (from, to, said) in [
            (
                r#""reportFormat": "CTRF""#,
                r#""reportFormat": "ctrf""#,
                "the CTRF report's `reportFormat` is not \"CTRF\"",
            ),
            (
                r#""reportFormat": "CTRF","#,
                "",
                "the CTRF report has no `reportFormat`",
            ),
            (
                r#""specVersion": "0.4.0""#,
                r#""specVersion": "0.4""#,
                "the CTRF report's `specVersion` is not a version MAJOR.MINOR.PATCH",
            ),
            (
                r#""specVersion": "0.4.0""#,
                r#""specVersion": 4"#,
                "the CTRF report's `specVersion` is not a version MAJOR.MINOR.PATCH",
            ),
            (
                r#"{"name": "t"}"#,
                r#"{"name": 7}"#,
                "the CTRF report's `results.tool.name` is not a string",
            ),
            (
                r#""tool": {"name": "t"}"#,
                r#""tool": []"#,
                "the CTRF report's `results.tool` is not an object",
            ),
            (
                r#""summary": {"tests": 0}"#,
                r#""summary": 0"#,
                "the CTRF report's `results.summary` is not an object",
            ),
            (
                r#""summary": {"tests": 0},"#,
                "",
                "the CTRF report has no `results.summary`",
            ),
            (r#""tests": [{"#, r#""tests": {"a": [{"#, ""),
            (
                r#"{"name": "t", "status""#,
                r#"{"status""#,
                "the CTRF report has no `results.tests[0].name`",
            ),
            (
                r#""name": "t", "status""#,
                r#""name": "", "status""#,
                "the CTRF report's `results.tests[0].name` is not a string of a character at least",
            ),
            (
                r#""status": "passed""#,
                r#""status": "broken""#,
                "the CTRF report's `results.tests[0].status` is not passed, failed, skipped, \
                 pending or other",
            ),
            (
                r#", "duration": 1"#,
                "",
                "the CTRF report has no `results.tests[0].duration`",
            ),
            (
                r#""duration": 1"#,
                r#""duration": 1, "message": ["a"]"#,
                "the CTRF report's `results.tests[0].message` is not a string",
            ),
        ] {
            let broken = good.replacen(from, to, 1);
            assert_ne!(broken, good, "{from}");
            let error = read(broken.as_bytes()).expect_err(from);
            if !said.is_empty() {
                assert_eq!(error.to_string(), said);
            }
        }
    }

    /// Verifies: decision 0277 §5 (what 0.4 requires is of its type,
    /// named where it is). Technique: partition. Oracle: specification
    /// (CTRF 0.4's objects and arrays).
    #[test]
    fn a_report_not_of_ctrf_s_shape_is_refused_where_it_is() {
        for (document, said) in [
            ("[]", "the CTRF report's `$` is not an object"),
            (
                r#"{"reportFormat": "CTRF", "specVersion": "0.4.0", "results": 1}"#,
                "the CTRF report's `results` is not an object",
            ),
            (
                r#"{"reportFormat": "CTRF", "specVersion": "0.4.0", "results": {"tool": {"name": "t"}, "summary": {}, "tests": 1}}"#,
                "the CTRF report's `results.tests` is not an array",
            ),
            (
                r#"{"reportFormat": "CTRF", "specVersion": "0.4.0", "results": {"tool": {"name": "t"}, "summary": {}, "tests": [1]}}"#,
                "the CTRF report's `results.tests[0]` is not an object",
            ),
        ] {
            assert_eq!(
                read(document.as_bytes()).expect_err(document).to_string(),
                said
            );
        }
        for document in [&b"{"[..], b"{\"a\": 1} 2", b"{\"a\": 01}"] {
            assert!(
                matches!(read(document), Err(Error::Json(_))),
                "{document:?}"
            );
        }
    }

    /// Verifies: decision 0277 §5 (a consumer reads the fields it takes).
    /// Technique: partition. Oracle: specification (CTRF 0.4: `extra` and
    /// every optional field).
    #[test]
    fn fields_the_reader_does_not_take_are_passed_over() {
        let document = r#"{"reportFormat": "CTRF", "specVersion": "1.0.0", "extra": {"a": [1]},
            "futureField": null, "results": {"tool": {"name": "t", "version": 3},
            "summary": {"tests": "many"}, "environment": 5,
            "tests": [{"name": "t", "status": "passed", "duration": 1, "suite": "s", "flaky": "yes",
            "retryAttempts": 2, "extra": []}]}}"#;
        assert_eq!(
            read(document.as_bytes()).expect("CTRF"),
            [case("t", Status::Passed, "", 1)]
        );
        assert_eq!(read(report(&[]).as_bytes()).expect("CTRF"), []);
    }

    /// Verifies: decision 0277 §5 (a report holds at most its bound of
    /// cases). Technique: boundary. Oracle: specification
    /// ([`MOST_CASES`]).
    #[test]
    fn a_report_of_more_tests_than_its_bound_is_refused() {
        let test = r#"{"name": "t", "status": "passed", "duration": 1}"#;
        assert_eq!(
            read(report(&vec![test; MOST_CASES]).as_bytes())
                .map(|cases| cases.len())
                .ok(),
            Some(MOST_CASES)
        );
        assert!(matches!(
            read(report(&vec![test; MOST_CASES + 1]).as_bytes()),
            Err(Error::Crowded { limit: MOST_CASES })
        ));
    }

    /// Verifies: decision 0277 §5 (`specVersion` is a version).
    /// Technique: syntax. Oracle: specification (CTRF 0.4:
    /// `MAJOR.MINOR.PATCH`).
    #[test]
    fn a_version_is_three_numbers_apart_by_points() {
        for taken in ["0.4.0", "10.20.30", "0.0.0"] {
            assert!(version(taken), "{taken}");
        }
        for refused in ["", "0.4", "0.4.0.1", "0..4", "v0.4.0", "0.4.0-rc1", "0.4.x"] {
            assert!(!version(refused), "{refused}");
        }
    }
}
