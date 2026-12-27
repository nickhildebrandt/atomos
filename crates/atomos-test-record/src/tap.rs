// SPDX-License-Identifier: Apache-2.0

//! The record in the Test Anything Protocol, version 14
//! (<https://testanything.org/tap-version-14-specification.html>): the
//! version line, the plan, and a test point per entry -- `ok` for what
//! passed, `not ok` for what failed or lets no run pass otherwise (not
//! judged, or measured by what could not be trusted), and `ok` with the
//! `SKIP` directive and the reason for what was skipped or neither and
//! fails nothing -- each described as
//! `<machine>/<claim id>` (and `@<phase>` after a first round), `#` and `\`
//! in it escaped as the specification asks, and each followed by its YAML
//! diagnostic block: the claim, the machine, the phase, the verdict, the
//! file, the line and the column, the values where there are any, and the
//! evidence, the requirements and the measures where there are any, each a
//! sequence -- a sentence of evidence each, as the record holds them, never
//! joined. Every text in the block is a double-quoted scalar, written by
//! atomos's one YAML writer (`atomos_yaml::write::double_quoted`), every
//! character a YAML stream may not hold as it is escaped, so that no text of
//! a machine's can end the block or be read as anything but text. What
//! stopped a machine's test before it answered ends it, as `Bail out!` and
//! why.

use std::fmt::Write as _;

use atomos_yaml::write::double_quoted;

use crate::{Entry, Record, Status};

/// The record as a TAP 14 document, ended by a newline.
#[must_use]
pub fn document(record: &Record) -> String {
    let mut out = format!("TAP version 14\n1..{}\n", record.entries.len());
    for (number, entry) in (1..).zip(&record.entries) {
        point(&mut out, number, entry);
    }
    // What stopped a machine's test before it answered stopped the run.
    for fault in &record.faults {
        let _ = writeln!(
            out,
            "Bail out! {}",
            escaped(&one_line(&format!("{}: {}", fault.machine, fault.message)))
        );
    }
    out
}

/// One entry's test point and its diagnostic block, written to `out`.
fn point(out: &mut String, number: usize, entry: &Entry) {
    let verdict = entry.verdict();
    let reason = entry.conclusion.reason();
    // TAP has a pass and a failure: what lets no run pass is `not ok`,
    // whatever else it is ([`crate::Verdict::passes`]).
    let (status, directive) = match (verdict.status(), verdict.passes()) {
        (Status::Passed, true) => ("ok", String::new()),
        (Status::Failed, _) | (Status::Passed | Status::Skipped | Status::Other, false) => {
            ("not ok", String::new())
        }
        (Status::Skipped | Status::Other, true) => {
            let why = match reason.as_str() {
                "" => verdict.said(),
                reason => format!("{}: {reason}", verdict.said()),
            };
            ("ok", format!(" # SKIP {}", escaped(&one_line(&why))))
        }
    };
    // Into a string, which cannot fail to be written to.
    let _ = writeln!(
        out,
        "{status} {number} - {}{directive}",
        escaped(&one_line(&entry.test_id()))
    );
    out.push_str("  ---\n");
    let mut field = |key: &str, value: &str| {
        let _ = writeln!(out, "  {key}: {}", double_quoted(value));
    };
    field("claim", &entry.conclusion.claim);
    field("machine", &entry.machine);
    field("phase", &entry.phase.word());
    field("verdict", verdict.word());
    if let Some(file) = &entry.place.file {
        field("file", file);
    }
    field("field", &entry.place.field);
    if let Some(expected) = &entry.expected {
        field("expected", expected);
    }
    if let Some(found) = &entry.found {
        field("found", found);
    }
    // The answer's evidence (roadmap M0.268): what was asked and the raw
    // answer, each whole or by its digest under a key of its own.
    for (key, said) in [("asked", &entry.asked), ("raw", &entry.raw)] {
        match said {
            Some(said) if said.is_digest() => field(&format!("{key}_digest"), &said.written()),
            Some(said) => field(key, &said.written()),
            None => {}
        }
    }
    for (key, value) in [
        ("line", entry.place.line),
        ("column", entry.place.column),
        ("at_ms", entry.at_ms),
    ] {
        if let Some(value) = value {
            let _ = writeln!(out, "  {key}: {value}");
        }
    }
    for (key, texts) in [
        ("evidence", &entry.conclusion.evidence),
        ("requirements", &entry.conclusion.requirements),
    ] {
        if !texts.is_empty() {
            let _ = writeln!(out, "  {key}:");
            for text in texts {
                let _ = writeln!(out, "    - {}", double_quoted(text));
            }
        }
    }
    if !entry.conclusion.measures.is_empty() {
        out.push_str("  measures:\n");
        for measure in &entry.conclusion.measures {
            let _ = writeln!(
                out,
                "    - name: {}\n      value: {}\n      unit: {}",
                double_quoted(&measure.name),
                measure.value,
                double_quoted(measure.unit.word())
            );
        }
    }
    out.push_str("  ...\n");
}

/// Text as a test point's description or a directive's reason holds it:
/// `\` and `#` escaped by a backslash (TAP 14, "Escaping").
fn escaped(text: &str) -> String {
    text.replace('\\', "\\\\").replace('#', "\\#")
}

/// Text on one line, every control character a space: a test point is one
/// line, and a line break in a reason would end it -- another control
/// character, a reader's line break or a byte a terminal acts on.
fn one_line(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_json::Value;
    use atomos_report_oracles::tap::read;
    use proptest::prelude::proptest;

    use super::{document, escaped, one_line};
    use crate::Status;
    use crate::tests::records;

    #[test]
    fn every_text_is_a_scalar_yaml_reads_back_as_written() {
        // The characters a YAML stream may not hold, or reads as its own,
        // each escaped -- and read back by a YAML 1.2 reader as they were.
        let odd = "\u{feff}a\"b\\c\u{1}\u{85}\u{fffe}\u{ffff}\n# d: e caf\u{e9}";
        let said = atomos_yaml::write::double_quoted(odd);
        assert_eq!(
            said,
            "\"\\uFEFFa\\\"b\\\\c\\u0001\\u0085\\uFFFE\\uFFFF\\n# d: e caf\u{e9}\""
        );
        let read: Value = atomos_yaml::read(&format!("text: {said}")).expect("YAML");
        assert_eq!(read["text"], odd);
        assert_eq!(one_line("a\nb\rc\u{0}d\u{85}e"), "a b c d e");
        assert_eq!(escaped("a#b\\c"), "a\\#b\\\\c");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_record_is_a_tap_14_document_of_a_point_each(record in records()) {
            let written = document(&record);
            let read = read(&written).map_err(|why| {
                proptest::test_runner::TestCaseError::fail(format!("{why}\n{written}"))
            })?;
            proptest::prop_assert_eq!(read.planned, record.entries.len());
            proptest::prop_assert_eq!(read.points.len(), record.entries.len());
            for (point, entry) in read.points.iter().zip(&record.entries) {
                let (status, passes) = (entry.verdict().status(), entry.verdict().passes());
                proptest::prop_assert_eq!(point.ok, passes);
                proptest::prop_assert_eq!(&point.description, &entry.test_id());
                let skipped = passes && matches!(status, Status::Skipped | Status::Other);
                proptest::prop_assert_eq!(
                    point.directive.as_ref().map(|(word, _)| word.as_str()),
                    skipped.then_some("SKIP")
                );
                let block = point.block.as_ref().expect("a block each");
                proptest::prop_assert_eq!(&block["verdict"], entry.verdict().word());
                proptest::prop_assert_eq!(&block["claim"], entry.conclusion.claim.as_str());
                let phase = entry.phase.word();
                proptest::prop_assert_eq!(&block["phase"], phase.as_str());
            }
            proptest::prop_assert_eq!(read.bailed.len(), record.faults.len());
        }
    }
}
