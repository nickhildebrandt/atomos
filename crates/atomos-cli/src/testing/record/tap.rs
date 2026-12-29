// SPDX-License-Identifier: Apache-2.0

//! The record in the Test Anything Protocol, version 14
//! (<https://testanything.org/tap-version-14-specification.html>): the
//! version line, the plan, and a test point per entry -- `ok` for what
//! passed, `not ok` for what failed, and `ok` with the `SKIP` directive and
//! the reason for what nobody asked, is not built or cannot be broken --
//! each described as `<machine>/<claim id>` (and `@<phase>` after a first
//! round) -- the description, a skip's reason and a bail-out's each one
//! quoted value on its line, as every text of another is (CONTRIBUTING.md
//! §6b, `Foreign::quoted`), then `#` and `\` in it escaped as the
//! specification asks -- and each
//! followed by its YAML diagnostic block: the id, the machine, the phase,
//! the outcome, the file, the line and the column, and the reason and the
//! values where there are any. Every text in the block is a double-quoted
//! scalar, every character a YAML stream may not hold as it is escaped, so
//! that no text of a machine's can end the block or be read as anything but
//! text. What stopped a machine's test before it answered ends it, as
//! `Bail out!` and why.

use std::fmt::Write as _;

use atomos_terminal_text::Foreign;

use super::{Entry, Outcome, Record};

/// The record as a TAP 14 document, ended by a newline.
pub(super) fn document(record: &Record) -> String {
    let mut out = format!("TAP version 14\n1..{}\n", record.entries.len());
    for (number, entry) in (1..).zip(&record.entries) {
        point(&mut out, number, entry);
    }
    // What stopped a machine's test before it answered stopped the run.
    for fault in &record.faults {
        let _ = writeln!(
            out,
            "Bail out! {}",
            escaped(&one_value(&format!("{}: {}", fault.machine, fault.message)))
        );
    }
    out
}

/// One entry's test point and its diagnostic block, written to `out`.
fn point(out: &mut String, number: usize, entry: &Entry) {
    let status = if entry.outcome.status() == "failed" {
        "not ok"
    } else {
        "ok"
    };
    let directive = match entry.outcome {
        Outcome::NotAsked | Outcome::NotBuilt | Outcome::NotBreakable => {
            let why = match entry.reason.as_str() {
                "" => entry.outcome.word().replace('_', " "),
                reason => format!("{}: {reason}", entry.outcome.word().replace('_', " ")),
            };
            format!(" # SKIP {}", escaped(&one_value(&why)))
        }
        Outcome::Held | Outcome::Failed | Outcome::HeldWhileBroken => String::new(),
    };
    // Into a string, which cannot fail to be written to. The test's id is
    // atomos's own -- a machine's name and a claim's, both checked where
    // the configuration is read -- in TAP's own escape; what others wrote,
    // a reason and a bail-out's message, is one quoted value inside it.
    let _ = writeln!(
        out,
        "{status} {number} - {}{directive}",
        escaped(&entry.test_id())
    );
    out.push_str("  ---\n");
    let mut field = |key: &str, value: &str| {
        let _ = writeln!(out, "  {key}: {}", quoted(value));
    };
    field("id", &entry.id);
    field("machine", &entry.machine);
    field("phase", &entry.phase.word());
    field("outcome", entry.outcome.word());
    if let Some(file) = &entry.place.file {
        field("file", file);
    }
    field("field", &entry.place.field);
    if !entry.reason.is_empty() {
        field("reason", &entry.reason);
    }
    if let Some(expected) = &entry.expected {
        field("expected", expected);
    }
    if let Some(found) = &entry.found {
        field("found", found);
    }
    // The answer's evidence (roadmap M0.268): what was asked and the raw
    // answer, each whole or by its digest under a key of its own.
    for (key, said) in [("asked", &entry.asked), ("raw", &entry.raw)] {
        if let Some(said) = said {
            match said.written() {
                (whole, false) => field(key, &whole),
                (digest, true) => field(&format!("{key}_digest"), &digest),
            }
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
    out.push_str("  ...\n");
}

/// Text as a test point's description or a directive's reason holds it:
/// `\` and `#` escaped by a backslash (TAP 14, "Escaping").
fn escaped(text: &str) -> String {
    text.replace('\\', "\\\\").replace('#', "\\#")
}

/// Text as one quoted value on a test point's line (`Foreign::quoted`):
/// a test point is one line, and a line break in a reason would end it --
/// every control is escaped, a reader's line break and a byte a terminal
/// acts on among them, and the text reads back whole (`unquoted`).
fn one_value(text: &str) -> String {
    Foreign::new(text.as_bytes()).quoted()
}

/// A string as a YAML 1.2 double-quoted scalar: `"` and `\` escaped, and
/// every character a YAML stream may not hold as it is -- the control
/// characters, `U+FFFE` and `U+FFFF` -- or that a reader takes for the
/// stream's own byte order mark, `U+FEFF`, as a `\u` escape, which JSON
/// shares.
fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            unprintable
                if unprintable.is_control()
                    || matches!(unprintable, '\u{feff}' | '\u{fffe}' | '\u{ffff}') =>
            {
                let _ = write!(out, "\\u{:04X}", u32::from(unprintable));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use atomos_json::Value;
    use atomos_report_oracles::tap::read;
    use atomos_terminal_text::unquoted;
    use proptest::prelude::proptest;

    use super::{document, escaped, one_value, quoted};
    use crate::testing::record::tests::records;

    #[test]
    fn every_text_is_a_scalar_yaml_reads_back_as_written() {
        // The characters a YAML stream may not hold, or reads as its own,
        // each escaped -- and read back by a YAML 1.2 reader as they were.
        let odd = "\u{feff}a\"b\\c\u{1}\u{85}\u{fffe}\u{ffff}\n# d: e caf\u{e9}";
        let said = quoted(odd);
        assert_eq!(
            said,
            "\"\\uFEFFa\\\"b\\\\c\\u0001\\u0085\\uFFFE\\uFFFF\\u000A# d: e caf\u{e9}\""
        );
        let read: Value = atomos_yaml::read(&format!("text: {said}")).expect("YAML");
        assert_eq!(read["text"], odd);
        assert_eq!(
            one_value("a\nb\rc\u{0}d\u{85}e"),
            "\"a\\nb\\rc\\x00d\\u{85}e\""
        );
        assert_eq!(
            unquoted(&one_value("a\nb\rc\u{0}d\u{85}e")),
            Some("a\nb\rc\u{0}d\u{85}e".as_bytes().to_vec())
        );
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
                proptest::prop_assert_eq!(point.ok, entry.outcome.status() != "failed");
                proptest::prop_assert_eq!(&point.description, &entry.test_id());
                let skipped = matches!(entry.outcome.status(), "skipped" | "other");
                proptest::prop_assert_eq!(
                    point.directive.as_ref().map(|(word, _)| word.as_str()),
                    skipped.then_some("SKIP")
                );
                let block = point.block.as_ref().expect("a block each");
                proptest::prop_assert_eq!(&block["outcome"], entry.outcome.word());
                proptest::prop_assert_eq!(&block["id"], entry.id.as_str());
                let phase = entry.phase.word();
                proptest::prop_assert_eq!(&block["phase"], phase.as_str());
            }
            proptest::prop_assert_eq!(read.bailed.len(), record.faults.len());
        }
    }
}
