// SPDX-License-Identifier: Apache-2.0

//! A CTRF 0.4.0 document held to the specification's normative schema
//! (<https://github.com/ctrf-io/ctrf>, `spec/ctrf.md` Appendix A), written
//! out: every field's type, which are required, and every object closed but
//! for its `extra` (§4.6, §22.1). What atomos never writes -- `insights`,
//! `baseline`, `provenance`, `labels`' values -- is held to its type alone.
//!
//! The schema is JSON Schema, and the one checker of JSON Schema atomos has,
//! `atomos-cyclonedx`'s, takes the keywords CycloneDX uses and refuses every
//! other (decision 0119): so the schema is written out here as `Shape`s,
//! and held to CTRF's own examples (`tests/fixtures/ctrf/`).

use atomos_json::Value;

use self::Shape::{
    Boolean, Count, Filled, Format, Free, Integer, List, Moment, Named, Object, Ordinal, Status,
    Text, Uuid, Version,
};
use crate::Breach;

/// What a value of a CTRF document must be: the specification's
/// normative schema (`spec/ctrf.md` Appendix A, 0.4.0), written out --
/// every object closed but for its `extra`, as §4.6 and §22.1 ask.
/// What atomos never writes -- `insights`, `baseline`, `provenance`,
/// `labels`' values -- is held to its type alone.
#[derive(Clone, Copy)]
pub(crate) enum Shape {
    /// A string.
    Text,
    /// A string of one character or more.
    Named,
    /// An integer.
    Integer,
    /// An integer of nought or more: a count or a duration.
    Count,
    /// An integer of one or more: an attempt's number.
    Ordinal,
    Boolean,
    /// One of the five statuses (§10.4).
    Status,
    /// `"CTRF"`.
    Format,
    /// `MAJOR.MINOR.PATCH`.
    Version,
    /// RFC 3339's `date-time`.
    Moment,
    /// A UUID.
    Uuid,
    /// Any object: an extension point, or what atomos never writes.
    Free,
    /// Any object of one field at least.
    Filled,
    /// An object of these fields -- each required or not -- and no
    /// other, of one field at least where it says so.
    Object(&'static [(&'static str, bool, Shape)], bool),
    /// An array of these, of at least so many.
    List(&'static Shape, usize),
}

const TOOL: Shape = Object(
    &[
        ("name", true, Named),
        ("version", false, Text),
        ("extra", false, Free),
    ],
    false,
);

const SUMMARY: Shape = Object(
    &[
        ("tests", true, Count),
        ("passed", true, Count),
        ("failed", true, Count),
        ("skipped", true, Count),
        ("pending", true, Count),
        ("other", true, Count),
        ("flaky", false, Count),
        ("suites", false, Count),
        ("start", true, Integer),
        ("stop", true, Integer),
        ("duration", false, Integer),
        ("extra", false, Free),
    ],
    false,
);

const ATTACHMENT: Shape = Object(
    &[
        ("attachmentId", false, Named),
        ("name", true, Text),
        ("contentType", true, Text),
        ("path", true, Text),
        ("extra", false, Free),
    ],
    false,
);

const ASSERTION: Shape = Object(
    &[
        ("message", false, Text),
        ("trace", false, Text),
        ("expected", false, Text),
        ("actual", false, Text),
        ("extra", false, Free),
    ],
    true,
);

const ERROR: Shape = Object(
    &[
        ("message", false, Text),
        ("trace", false, Text),
        ("extra", false, Free),
    ],
    true,
);

const STEP: Shape = Object(
    &[
        ("name", true, Text),
        ("status", true, Status),
        ("extra", false, Free),
    ],
    false,
);

const RETRY: Shape = Object(
    &[
        ("attempt", true, Ordinal),
        ("attemptId", false, Named),
        ("status", true, Status),
        ("rawStatus", false, Text),
        ("duration", false, Count),
        ("message", false, Text),
        ("trace", false, Text),
        ("assertionFailures", false, List(&ASSERTION, 1)),
        ("line", false, Integer),
        ("snippet", false, Text),
        ("stdout", false, List(&Text, 0)),
        ("stderr", false, List(&Text, 0)),
        ("start", false, Integer),
        ("stop", false, Integer),
        ("threadId", false, Text),
        ("attachments", false, List(&ATTACHMENT, 0)),
        ("extra", false, Free),
    ],
    false,
);

const TEST: Shape = Object(
    &[
        ("id", false, Uuid),
        ("testId", false, Named),
        ("executionId", false, Named),
        ("attemptId", false, Named),
        ("name", true, Named),
        ("description", false, Text),
        ("status", true, Status),
        ("duration", true, Integer),
        ("start", false, Integer),
        ("stop", false, Integer),
        ("suite", false, List(&Text, 1)),
        ("message", false, Text),
        ("trace", false, Text),
        ("assertionFailures", false, List(&ASSERTION, 1)),
        ("snippet", false, Text),
        ("ai", false, Text),
        ("line", false, Integer),
        ("rawStatus", false, Text),
        ("tags", false, List(&Text, 0)),
        ("labels", false, Free),
        ("type", false, Text),
        ("filePath", false, Text),
        ("retries", false, Count),
        ("retryAttempts", false, List(&RETRY, 1)),
        ("flaky", false, Boolean),
        ("stdout", false, List(&Text, 0)),
        ("stderr", false, List(&Text, 0)),
        ("threadId", false, Text),
        ("browser", false, Text),
        ("device", false, Text),
        ("screenshot", false, Text),
        ("attachments", false, List(&ATTACHMENT, 0)),
        ("parameters", false, Free),
        ("steps", false, List(&STEP, 0)),
        ("insights", false, Free),
        ("extra", false, Free),
    ],
    false,
);

/// A run's environment: the build, the repository and the machine it ran
/// on, each optional.
pub(crate) const ENVIRONMENT: Shape = Object(
    &[
        ("reportName", false, Text),
        ("appName", false, Text),
        ("appVersion", false, Text),
        ("buildId", false, Text),
        ("buildName", false, Text),
        ("buildNumber", false, Integer),
        ("buildUrl", false, Text),
        ("repositoryName", false, Text),
        ("repositoryUrl", false, Text),
        ("commit", false, Text),
        ("branchName", false, Text),
        ("osPlatform", false, Text),
        ("osRelease", false, Text),
        ("osVersion", false, Text),
        ("testEnvironment", false, Text),
        ("shardId", false, Named),
        ("healthy", false, Boolean),
        ("extra", false, Free),
    ],
    false,
);

const RESULTS: Shape = Object(
    &[
        ("tool", true, TOOL),
        ("summary", true, SUMMARY),
        ("tests", true, List(&TEST, 0)),
        ("environment", false, ENVIRONMENT),
        ("errors", false, List(&ERROR, 1)),
        ("extra", false, Free),
    ],
    false,
);

/// A CTRF document.
const REPORT: Shape = Object(
    &[
        ("reportFormat", true, Format),
        ("specVersion", true, Version),
        ("reportId", false, Uuid),
        ("runId", false, Named),
        ("timestamp", false, Moment),
        ("generatedBy", false, Text),
        ("provenance", false, Free),
        ("extra", false, Free),
        ("results", true, RESULTS),
        ("insights", false, Free),
        ("baseline", false, Free),
    ],
    false,
);

/// Whether `document` is a CTRF 0.4.0 document, and if not, where and
/// why: the path to the first value that breaks the schema, `$` its root.
///
/// # Errors
///
/// The first breach of the schema, said with where it is.
pub fn report(document: &Value) -> Result<(), Breach> {
    conforms(document, REPORT, "$")
}

/// Whether `text` is `digits` decimal digits.
fn digits(text: &str, digits: usize) -> bool {
    text.len() == digits && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Whether `text` is an RFC 3339 `date-time` (§5.6): a full date, `T`,
/// a time with an optional fraction, and `Z` or an offset.
pub(crate) fn moment(text: &str) -> bool {
    let Some((date, time)) = text.split_once(['T', 't']) else {
        return false;
    };
    let date: Vec<&str> = date.split('-').collect();
    let (time, offset) = match time.find(['Z', 'z', '+', '-']) {
        Some(at) => time.split_at(at),
        None => return false,
    };
    let (time, fraction) = time.split_once('.').unwrap_or((time, "0"));
    let time: Vec<&str> = time.split(':').collect();
    let offset_ok = matches!(offset, "Z" | "z")
        || offset.get(1..).is_some_and(|offset| {
            offset
                .split_once(':')
                .is_some_and(|(hours, minutes)| digits(hours, 2) && digits(minutes, 2))
        });
    matches!(date.as_slice(), [year, month, day]
        if digits(year, 4) && digits(month, 2) && digits(day, 2))
        && matches!(time.as_slice(), [hour, minute, second]
        if digits(hour, 2) && digits(minute, 2) && digits(second, 2))
        && !fraction.is_empty()
        && fraction.bytes().all(|byte| byte.is_ascii_digit())
        && offset_ok
}

/// Whether `value` is of `shape`, and if not, where and why, `at` the
/// path to it.
pub(crate) fn conforms(value: &Value, shape: Shape, at: &str) -> Result<(), Breach> {
    let wrong = |what: &str| Err(Breach(format!("{at}: not {what}: {value}")));
    let integer = value.as_i64().is_some() || value.as_u64().is_some();
    match shape {
        Text if value.is_string() => Ok(()),
        Named if value.as_str().is_some_and(|text| !text.is_empty()) => Ok(()),
        Integer if integer => Ok(()),
        Count if value.as_u64().is_some() => Ok(()),
        Ordinal if value.as_u64().is_some_and(|number| number >= 1) => Ok(()),
        Boolean if value.is_boolean() => Ok(()),
        Status
            if value.as_str().is_some_and(|status| {
                ["passed", "failed", "skipped", "pending", "other"].contains(&status)
            }) =>
        {
            Ok(())
        }
        Format if value == "CTRF" => Ok(()),
        Version
            if value.as_str().is_some_and(|version| {
                let parts: Vec<&str> = version.split('.').collect();
                parts.len() == 3
                    && parts.iter().all(|part| {
                        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                    })
            }) =>
        {
            Ok(())
        }
        Moment if value.as_str().is_some_and(moment) => Ok(()),
        Uuid if value.as_str().is_some_and(|uuid| {
            let groups: Vec<&str> = uuid.split('-').collect();
            groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12])
                && groups
                    .iter()
                    .all(|group| group.bytes().all(|byte| byte.is_ascii_hexdigit()))
        }) =>
        {
            Ok(())
        }
        Free if value.is_object() => Ok(()),
        Filled if value.as_object().is_some_and(|object| !object.is_empty()) => Ok(()),
        Object(fields, one_at_least) => {
            let Some(object) = value.as_object() else {
                return wrong("an object");
            };
            if one_at_least && object.is_empty() {
                return wrong("an object of one field at least");
            }
            for key in object.keys() {
                if !fields.iter().any(|(known, ..)| known == key) {
                    return Err(Breach(format!("{at}: {key} is no field of it")));
                }
            }
            for (key, required, shape) in fields {
                match object.get(*key) {
                    Some(field) => conforms(field, *shape, &format!("{at}.{key}"))?,
                    None if *required => return Err(Breach(format!("{at}: {key} is missing"))),
                    None => {}
                }
            }
            Ok(())
        }
        List(shape, least) => {
            let Some(items) = value.as_array() else {
                return wrong("an array");
            };
            if items.len() < least {
                return wrong(&format!("{least} items at least"));
            }
            items
                .iter()
                .enumerate()
                .try_for_each(|(index, item)| conforms(item, *shape, &format!("{at}[{index}]")))
        }
        Text => wrong("a string"),
        Named => wrong("a string of a character at least"),
        Integer => wrong("an integer"),
        Count => wrong("an integer of nought or more"),
        Ordinal => wrong("an integer of one or more"),
        Boolean => wrong("a boolean"),
        Status => wrong("a status"),
        Format => wrong("\"CTRF\""),
        Version => wrong("MAJOR.MINOR.PATCH"),
        Moment => wrong("an RFC 3339 date-time"),
        Uuid => wrong("a UUID"),
        Free => wrong("an object"),
        Filled => wrong("an object of one field at least"),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_json::{Value, json};

    use super::Shape::{
        Boolean, Count, Filled, Format, Free, Integer, List, Moment, Named, Object, Ordinal,
        Status, Text, Uuid, Version,
    };
    use super::{Shape, conforms, moment, report};
    use crate::Breach;

    /// A breach of the schema, and what makes it of a valid document.
    type Breaking = (&'static str, fn(&mut Value));

    /// The fixtures' directory: CTRF 0.4.0's own examples.
    fn fixtures() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ctrf")
    }

    /// A fixture, read as JSON.
    fn example(name: &str) -> Value {
        let text = std::fs::read_to_string(fixtures().join(name)).expect("vendored");
        atomos_json::from_str(&text).expect("JSON")
    }

    #[test]
    fn the_examples_are_ctrf_s_own_as_pinned() {
        let sums = std::fs::read_to_string(fixtures().join("SHA256SUMS")).expect("vendored");
        let mut pinned = 0;
        for line in sums.lines() {
            let (sum, name) = line.split_once("  ").expect("a sum and a name");
            let bytes = std::fs::read(fixtures().join(name)).expect("vendored");
            assert_eq!(
                atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes)),
                sum,
                "{name}"
            );
            pinned += 1;
        }
        assert_eq!(pinned, 9);
    }

    #[test]
    fn the_checker_takes_every_example_of_the_specification_s_and_refuses_each_breach() {
        for name in [
            "minimal.json",
            "with-diagnostics.json",
            "comprehensive.json",
        ] {
            assert_eq!(report(&example(name)), Ok(()), "{name}");
        }
        // Each breach of the schema, made of the smallest example: the
        // checker is no checker unless it refuses them.
        let breaches: [Breaking; 16] = [
            ("no reportFormat", |document| {
                document
                    .as_object_mut()
                    .map(|root| root.remove("reportFormat"));
            }),
            ("another format", |document| {
                document["reportFormat"] = json!("ctrf");
            }),
            ("a short version", |document| {
                document["specVersion"] = json!("0.4");
            }),
            ("a field of nobody's", |document| {
                document["atomos"] = json!(1);
            }),
            ("a test's field of nobody's", |document| {
                document["results"]["tests"][0]["claim"] = json!("x");
            }),
            ("a summary's field of nobody's", |document| {
                document["results"]["summary"]["held"] = json!(1);
            }),
            ("a status of nobody's", |document| {
                document["results"]["tests"][0]["status"] = json!("held");
            }),
            ("a duration as text", |document| {
                document["results"]["tests"][0]["duration"] = json!("100");
            }),
            ("a nameless test", |document| {
                document["results"]["tests"][0]["name"] = json!("");
            }),
            ("an empty suite", |document| {
                document["results"]["tests"][0]["suite"] = json!([]);
            }),
            ("no errors in errors", |document| {
                document["results"]["errors"] = json!([]);
            }),
            ("an empty assertion", |document| {
                document["results"]["tests"][0]["assertionFailures"] = json!([{}]);
            }),
            ("a moment of nobody's calendar", |document| {
                document["timestamp"] = json!("2026-12-22 13:00");
            }),
            ("an attachment without its path", |document| {
                document["results"]["tests"][0]["attachments"] =
                    json!([{ "name": "a", "contentType": "text/plain" }]);
            }),
            ("a negative count", |document| {
                document["results"]["summary"]["failed"] = json!(-1);
            }),
            ("no tool", |document| {
                document["results"]
                    .as_object_mut()
                    .map(|results| results.remove("tool"));
            }),
        ];
        for (what, breach) in breaches {
            let mut document = example("minimal.json");
            breach(&mut document);
            assert!(report(&document).is_err(), "{what} taken");
        }
        // Where the breach is, by its path from the root.
        let mut nameless = example("minimal.json");
        nameless["results"]["tests"][0]["name"] = json!("");
        assert_eq!(
            report(&nameless),
            Err(Breach(
                "$.results.tests[0].name: not a string of a character at least: \"\"".to_owned()
            ))
        );
        for (said, holds) in [
            ("2026-12-22T13:00:00Z", true),
            ("2026-12-22t13:00:00z", true),
            ("2026-12-22T13:00:00.25+01:00", true),
            ("2026-12-22T13:00:00", false),
            ("2026-12-22 13:00:00Z", false),
            ("2026-12-22T13:00Z", false),
            ("2026-12-22T13:00:00.Z", false),
            ("2026-12-22T13:00:00+0100", false),
            ("2026-12T13:00:00Z", false),
        ] {
            assert_eq!(moment(said), holds, "{said}");
        }
    }

    #[test]
    fn every_shape_takes_its_values_and_refuses_another_saying_what_it_is_not() {
        // Technique: equivalence partitions of each shape, one value taken
        // and one refused; oracle: the schema's type of each (Appendix A).
        const FIELDS: Shape = Object(&[("a", true, Text), ("b", false, Count)], false);
        const ONE_AT_LEAST: Shape = Object(&[("a", false, Text)], true);
        const TWO: Shape = List(&Text, 2);
        let cases: [(Shape, Value, Value, &str); 19] = [
            (Text, json!(""), json!(1), "a string"),
            (
                Named,
                json!("a"),
                json!(""),
                "a string of a character at least",
            ),
            (Integer, json!(-1), json!(1.5), "an integer"),
            (Count, json!(0), json!(-1), "an integer of nought or more"),
            (Ordinal, json!(1), json!(0), "an integer of one or more"),
            (Boolean, json!(false), json!("false"), "a boolean"),
            (Status, json!("other"), json!("held"), "a status"),
            (Format, json!("CTRF"), json!("ctrf"), "\"CTRF\""),
            (Version, json!("0.4.0"), json!("0.4.x"), "MAJOR.MINOR.PATCH"),
            (
                Version,
                json!("10.20.30"),
                json!("1..0"),
                "MAJOR.MINOR.PATCH",
            ),
            (
                Moment,
                json!("2026-12-22T13:00:00Z"),
                json!(1),
                "an RFC 3339 date-time",
            ),
            (
                Uuid,
                json!("0f8fad5b-d9cb-469f-a165-70867728950e"),
                json!("0f8fad5b-d9cb-469f-a165-70867728950g"),
                "a UUID",
            ),
            (
                Uuid,
                json!("00000000-0000-0000-0000-000000000000"),
                json!("0-0-0-0-0"),
                "a UUID",
            ),
            (Free, json!({}), json!([]), "an object"),
            (
                Filled,
                json!({ "a": 1 }),
                json!({}),
                "an object of one field at least",
            ),
            (FIELDS, json!({ "a": "x", "b": 1 }), json!([]), "an object"),
            (
                ONE_AT_LEAST,
                json!({ "a": "x" }),
                json!({}),
                "an object of one field at least",
            ),
            (TWO, json!(["a", "b"]), json!(["a"]), "2 items at least"),
            (TWO, json!(["a", "b", "c"]), json!({}), "an array"),
        ];
        for (shape, taken, refused, what) in cases {
            assert_eq!(conforms(&taken, shape, "$"), Ok(()), "{taken}");
            assert_eq!(
                conforms(&refused, shape, "$"),
                Err(Breach(format!("$: not {what}: {refused}")))
            );
        }
        // An object's fields: one of nobody's, one missing, one of the
        // wrong type -- each said where it is.
        assert_eq!(
            conforms(&json!({ "a": "x", "c": 1 }), FIELDS, "$"),
            Err(Breach("$: c is no field of it".to_owned()))
        );
        assert_eq!(
            conforms(&json!({ "b": 1 }), FIELDS, "$"),
            Err(Breach("$: a is missing".to_owned()))
        );
        assert_eq!(
            conforms(&json!({ "a": "x", "b": "1" }), FIELDS, "$"),
            Err(Breach(
                "$.b: not an integer of nought or more: \"1\"".to_owned()
            ))
        );
        assert_eq!(
            conforms(&json!(["a", 1]), TWO, "$"),
            Err(Breach("$[1]: not a string: 1".to_owned()))
        );
    }
}
