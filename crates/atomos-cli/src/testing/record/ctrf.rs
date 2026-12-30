// SPDX-License-Identifier: Apache-2.0

//! The record as a CTRF document: the Common Test Report Format 0.4.0
//! (<https://github.com/ctrf-io/ctrf>, `spec/ctrf.md`), the open JSON format
//! whose `testId` is stable across runs.
//!
//! Each entry is a test object: `testId` `<machine>/<claim id>` (and
//! `@<phase>` after a first round), its name the claim's id, its suite the
//! machine and the claim's family, `filePath` and `line` where the claim
//! was declared, `status` mapped from the outcome
//! ([`super::Outcome::status`]) and `rawStatus` the outcome's own word,
//! `message` the reason, CTRF's `assertionFailures` for the values expected
//! and found, its `attachments` for the evidence kept, `parameters` the
//! phase, and the rest under `extra`, in the key `de.ts13.atomos.test` (§4.6.1:
//! a namespace of the producer's own) -- what a machine's host took while a
//! claim was asked among it, `host_took`. The run's host's own load
//! ([`super::HostLoad`]) is the run's environment's, under the same key of
//! its `extra`, as `host`. A test whose duration was not
//! measured -- one nobody asked, the run's own, the breaking run's -- has a
//! `duration` of 0, which CTRF requires present.

use atomos_json::{Map, Value, json};

use super::{Entry, Record};

/// The version of CTRF the document declares.
pub(super) const VERSION: &str = "0.4.0";

/// The key of atomos's own fields in each `extra` (CTRF §4.6.1).
pub(super) const EXTRA: &str = atomos_namespace::reverse_domain!("test");

/// The tool that wrote it, as CTRF's `results.tool` and CTRF Stream's
/// `tool` name it.
pub(super) fn tool() -> Value {
    json!({ "name": "atomos test", "version": atomos_version::STATED })
}

/// The record as a CTRF document, its text ended by a newline.
pub(super) fn document(record: &Record) -> String {
    let tests: Vec<Value> = record.entries.iter().map(test).collect();
    let count = |status: &str| {
        record
            .entries
            .iter()
            .filter(|entry| entry.outcome.status() == status)
            .count()
    };
    let suites: std::collections::BTreeSet<&str> = record
        .entries
        .iter()
        .map(|entry| entry.machine.as_str())
        .collect();
    let mut results = Map::new();
    results.insert("tool".to_owned(), tool());
    results.insert(
        "summary".to_owned(),
        json!({
            "tests": record.entries.len(),
            "passed": count("passed"),
            "failed": count("failed"),
            "skipped": count("skipped"),
            "pending": 0,
            "other": count("other"),
            "suites": suites.len(),
            "start": record.started_ms,
            "stop": record.stopped_ms,
            "duration": record.stopped_ms.saturating_sub(record.started_ms),
        }),
    );
    results.insert("tests".to_owned(), Value::Array(tests));
    if let Some(host) = record
        .host
        .and_then(|host| atomos_json::to_value(host).ok())
    {
        results.insert(
            "environment".to_owned(),
            json!({ "extra": { EXTRA: { "host": host } } }),
        );
    }
    if !record.faults.is_empty() {
        results.insert(
            "errors".to_owned(),
            record
                .faults
                .iter()
                .map(|fault| {
                    json!({
                        "message": format!("{}: {}", fault.machine, fault.message),
                        "extra": { EXTRA: { "machine": fault.machine } },
                    })
                })
                .collect(),
        );
    }
    let document = json!({
        "reportFormat": "CTRF",
        "specVersion": VERSION,
        "runId": record.run,
        "timestamp": atomos_engine::moment::recorded(
            std::time::UNIX_EPOCH + std::time::Duration::from_millis(record.stopped_ms)
        ),
        "generatedBy": "atomos",
        "results": results,
    });
    let mut text = atomos_json::to_string_pretty(&document).unwrap_or_default();
    text.push('\n');
    text
}

/// One entry as a CTRF test object.
pub(super) fn test(entry: &Entry) -> Value {
    let mut test = Map::new();
    let mut put = |key: &str, value: Value| {
        test.insert(key.to_owned(), value);
    };
    put("testId", Value::from(entry.test_id()));
    put("name", Value::from(entry.name()));
    put("status", Value::from(entry.outcome.status()));
    put("rawStatus", Value::from(entry.outcome.word()));
    put("duration", Value::from(entry.duration_ms.unwrap_or(0)));
    put("suite", json!([entry.machine.as_str(), entry.family()]));
    if !entry.reason.is_empty() {
        put("message", Value::from(entry.reason.as_str()));
    }
    if let Some(failure) = assertion_failure(entry) {
        put("assertionFailures", json!([failure]));
    }
    if let Some(file) = &entry.place.file {
        put("filePath", Value::from(file.as_str()));
    }
    if let Some(line) = entry.place.line {
        put("line", Value::from(line));
    }
    if !entry.evidence.is_empty() {
        put("attachments", attachments(entry));
    }
    put("parameters", json!({ "phase": entry.phase.word() }));
    put("extra", json!({ EXTRA: extra(entry) }));
    Value::Object(test)
}

/// CTRF's assertion failure of an entry that did not pass and has values:
/// the reason, and the values expected and found as CTRF's `expected` and
/// `actual` (§12).
pub(super) fn assertion_failure(entry: &Entry) -> Option<Value> {
    if entry.outcome.status() != "failed" || (entry.expected.is_none() && entry.found.is_none()) {
        return None;
    }
    let mut failure = Map::new();
    if !entry.reason.is_empty() {
        failure.insert("message".to_owned(), Value::from(entry.reason.as_str()));
    }
    if let Some(expected) = &entry.expected {
        failure.insert("expected".to_owned(), Value::from(expected.as_str()));
    }
    if let Some(found) = &entry.found {
        failure.insert("actual".to_owned(), Value::from(found.as_str()));
    }
    Some(Value::Object(failure))
}

/// CTRF's attachments of an entry: each file kept, by its name, its media
/// type and its path (§14).
pub(super) fn attachments(entry: &Entry) -> Value {
    entry
        .evidence
        .iter()
        .map(|kept| {
            let name = kept
                .path
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            json!({
                "name": name,
                "contentType": kept.what.media_type(),
                "path": kept.path.display().to_string(),
            })
        })
        .collect()
}

/// What of an entry CTRF has no field of its own for: the record's own
/// words, under atomos's key.
pub(super) fn extra(entry: &Entry) -> Value {
    let mut fields: Map<String, Value> = atomos_json::to_value(entry)
        .and_then(atomos_json::from_value)
        .unwrap_or_default();
    // What CTRF's own fields say already.
    for said in ["reason", "duration_ms", "evidence"] {
        fields.remove(said);
    }
    Value::Object(fields)
}

#[cfg(test)]
mod tests {
    use atomos_json::Value;
    use proptest::prelude::proptest;

    use super::document;
    use crate::testing::record::tests::records;

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_record_is_a_ctrf_document_whose_summary_counts_its_tests(record in records()) {
            let text = document(&record);
            let written: Value = atomos_json::from_str(&text).expect("JSON");
            proptest::prop_assert_eq!(atomos_report_oracles::ctrf::report(&written), Ok(()));
            let summary = &written["results"]["summary"];
            let tests = written["results"]["tests"].as_array().expect("tests");
            proptest::prop_assert_eq!(summary["tests"].as_u64(), u64::try_from(tests.len()).ok());
            for status in ["passed", "failed", "skipped", "pending", "other"] {
                let counted = tests.iter().filter(|test| test["status"] == status).count();
                proptest::prop_assert_eq!(summary[status].as_u64(), u64::try_from(counted).ok());
            }
            proptest::prop_assert!(summary["stop"].as_u64() >= summary["start"].as_u64());
            // An assertion failure only where a test failed, with a value.
            for test in tests {
                if test.get("assertionFailures").is_some() {
                    proptest::prop_assert_eq!(&test["status"], "failed");
                }
            }
            proptest::prop_assert!(text.ends_with("}\n"), "{text}");
        }
    }
}
