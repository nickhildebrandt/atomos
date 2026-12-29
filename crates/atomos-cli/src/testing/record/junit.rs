// SPDX-License-Identifier: Apache-2.0

//! The record as JUnit's XML, in the flat form forges read (GitLab's and
//! GitHub's test reports, Jenkins' JUnit plug-in): `testsuites`, a
//! `testsuite` per machine, a `testcase` per entry -- its `classname` the
//! machine and the claim's family, its `name` the claim's id (and the phase
//! after a first round), its `file` and `line` where the claim was declared,
//! its `time` how long asking took -- with a `failure` for what did not
//! hold, a `skipped` for what nobody asked, is not built or cannot be
//! broken, and each file kept as evidence as `[[ATTACHMENT|<path>]]` in its
//! `system-out`, the form Jenkins' attachments and GitLab's read. What
//! stopped a machine's test is a case of its suite's named after the
//! machine, with an `error` -- counted among the suite's errors, so that a
//! CI reading the report alone does not take a machine that never answered
//! for one that passed. A case's name stays the same from one run to the
//! next while the line it was declared on moves: a CI keeps a test's
//! history by its name.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::{Entry, Fault, Outcome, Record};

/// The record as JUnit's XML, ended by a newline.
pub(super) fn document(record: &Record) -> String {
    let mut machines: BTreeMap<&str, Vec<&Entry>> = BTreeMap::new();
    for entry in &record.entries {
        machines.entry(&entry.machine).or_default().push(entry);
    }
    // A machine whose test stopped before it answered has a suite too.
    for fault in &record.faults {
        machines.entry(&fault.machine).or_default();
    }
    let took = record.stopped_ms.saturating_sub(record.started_ms);
    let all: Vec<&Entry> = record.entries.iter().collect();
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites name=\"atomos test\" {}>\n",
        counts(&all, record.faults.len(), took)
    );
    for (machine, entries) in &machines {
        let took: u64 = entries.iter().filter_map(|entry| entry.duration_ms).sum();
        let stopped: Vec<&Fault> = record
            .faults
            .iter()
            .filter(|fault| fault.machine == *machine)
            .collect();
        // Into a string, which cannot fail to be written to.
        let _ = writeln!(
            out,
            "  <testsuite name=\"{}\" {}>",
            escaped(machine),
            counts(entries, stopped.len(), took)
        );
        for entry in entries {
            case(&mut out, entry);
        }
        // What stopped it: a case of the machine's own, an error -- no
        // claim's, whose ids each have a family.
        for fault in stopped {
            let _ = writeln!(
                out,
                "    <testcase classname=\"{machine}\" name=\"{machine}\">\n      \
                 <error message=\"{}\" type=\"stopped\"/>\n    </testcase>",
                escaped(&fault.message),
                machine = escaped(machine),
            );
        }
        out.push_str("  </testsuite>\n");
    }
    out.push_str("</testsuites>\n");
    out
}

/// The counts of `entries` and of `errors`, each a case, and the `time`
/// they took, as a suite's attributes.
fn counts(entries: &[&Entry], errors: usize, took: u64) -> String {
    let count =
        |kind: fn(Outcome) -> bool| entries.iter().filter(|entry| kind(entry.outcome)).count();
    format!(
        "tests=\"{}\" failures=\"{}\" errors=\"{errors}\" skipped=\"{}\" time=\"{}\"",
        entries.len() + errors,
        count(failure),
        count(skipped),
        seconds(took)
    )
}

/// Whether an outcome is a JUnit failure.
fn failure(outcome: Outcome) -> bool {
    matches!(outcome, Outcome::Failed | Outcome::HeldWhileBroken)
}

/// Whether an outcome is skipped: JUnit has no other word for what nobody
/// asked, what is not built and what cannot be broken.
fn skipped(outcome: Outcome) -> bool {
    matches!(
        outcome,
        Outcome::NotAsked | Outcome::NotBuilt | Outcome::NotBreakable
    )
}

/// Milliseconds as JUnit's seconds.
fn seconds(milliseconds: u64) -> String {
    format!("{}.{:03}", milliseconds / 1000, milliseconds % 1000)
}

/// One entry's `testcase`, written to `out`.
fn case(out: &mut String, entry: &Entry) {
    let mut attributes = format!(
        "classname=\"{}\" name=\"{}\"",
        escaped(&format!("{}.{}", entry.machine, entry.family())),
        escaped(&entry.name())
    );
    if let Some(file) = &entry.place.file {
        let _ = write!(attributes, " file=\"{}\"", escaped(file));
    }
    if let Some(line) = entry.place.line {
        let _ = write!(attributes, " line=\"{line}\"");
    }
    if let Some(took) = entry.duration_ms {
        let _ = write!(attributes, " time=\"{}\"", seconds(took));
    }
    let mut inside = Vec::new();
    let reason = || match (entry.outcome, entry.reason.is_empty()) {
        (_, true) => entry.outcome.word().replace('_', " "),
        (outcome, false) => format!("{}: {}", outcome.word().replace('_', " "), entry.reason),
    };
    if failure(entry.outcome) {
        let mut said = format!("declared at {}", declared(entry));
        for (word, value) in [("expected", &entry.expected), ("found", &entry.found)] {
            if let Some(value) = value {
                let _ = write!(said, "\n{word}: {value}");
            }
        }
        inside.push(format!(
            "<failure message=\"{}\" type=\"{}\">{}</failure>",
            escaped(&reason()),
            entry.outcome.word(),
            escaped(&said)
        ));
    } else if skipped(entry.outcome) {
        inside.push(format!("<skipped message=\"{}\"/>", escaped(&reason())));
    }
    // The answer's evidence (roadmap M0.268), a line each -- what was asked,
    // the raw answer, each whole or by its digest, and when -- then each
    // file kept, as an attachment.
    let mut out_lines: Vec<String> = [("asked", &entry.asked), ("raw", &entry.raw)]
        .into_iter()
        .filter_map(|(key, said)| {
            let (written, digest) = said.as_ref()?.written();
            Some(if digest {
                format!("{key} digest: {written}")
            } else {
                format!("{key}: {written}")
            })
        })
        .chain(entry.at_ms.map(|at| format!("at_ms: {at}")))
        .collect();
    out_lines.extend(
        entry
            .evidence
            .iter()
            .map(|kept| format!("[[ATTACHMENT|{}]]", kept.path.display())),
    );
    if !out_lines.is_empty() {
        inside.push(format!(
            "<system-out>{}</system-out>",
            escaped(&out_lines.join("\n"))
        ));
    }
    if inside.is_empty() {
        let _ = writeln!(out, "    <testcase {attributes}/>");
    } else {
        let _ = writeln!(
            out,
            "    <testcase {attributes}>\n      {}\n    </testcase>",
            inside.join("\n      ")
        );
    }
}

/// Where an entry's claim was declared, as a person reads it.
fn declared(entry: &Entry) -> String {
    let place = &entry.place;
    let mut said = place
        .file
        .as_ref()
        .map_or_else(String::new, |file| format!("{file}: "));
    said.push_str(&place.field);
    // A place is read whole or not at all (`Origin`'s one reader); a text
    // no origin is, never as a default.
    match (place.line, place.column) {
        (Some(line), Some(column)) => {
            let _ = write!(said, ":{line}:{column}");
        }
        _ if place.unread => said.push_str(" (no origin)"),
        _ => said.push_str(" (default)"),
    }
    said
}

/// Text as XML holds it in an attribute or between tags: the five that mean
/// something escaped, and what XML 1.0 cannot hold at all -- a control
/// character but the tab and the line breaks -- as the replacement character.
pub(super) fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => {
                let _ = write!(out, "&#{};", u32::from(character));
            }
            // What XML 1.0 has no character for.
            control if control.is_control() || matches!(control, '\u{fffe}' | '\u{ffff}') => {
                out.push('\u{fffd}');
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use super::{declared, document, escaped, seconds};
    use crate::testing::record::tests::{answered, kept_run, least, records, subject};
    use crate::testing::record::{Entry, Fault, Outcome, Phase, Record};
    use crate::testing::report;

    /// A run's record made from the daemons' lines: the first round, the
    /// breaking run, a round after a disturbance, a machine that never
    /// answered, and a reason of every character XML must escape or cannot
    /// hold.
    fn recorded(run: &Path) -> Record {
        let subject = subject(run);
        let mut entries = subject.first(&answered());
        let breaking = report::every_broken(
            "TESTD broken held system:hostname/live [hostname:4:11]\tgiven back\n\
             TESTD broken none time:servers/0 [atomos.project.yaml: time.servers:3:5]\tnothing\n",
        );
        entries.extend(subject.broken(&breaking, &std::collections::BTreeMap::new(), &[]));
        let first = entries.clone();
        entries.extend(subject.after(
            "reset",
            &first,
            (&BTreeSet::from(["system:hostname/live".to_owned()]), ""),
        ));
        if let Some(odd) = entries
            .iter_mut()
            .find(|entry| entry.id == "dns:reaches/9.9.9.9")
        {
            odd.reason = "<&\"'>\t\u{1}\u{ffff} caf\u{e9}".to_owned();
        }
        Record {
            run: "atomos-test-1-1".to_owned(),
            started_ms: 1_000,
            stopped_ms: 4_500,
            entries,
            faults: vec![Fault {
                machine: "dmz".to_owned(),
                message: "it did not start: no console".to_owned(),
            }],
        }
    }

    #[test]
    fn a_case_says_where_it_was_declared_and_text_is_held_as_xml_holds_it() {
        let place = |file: Option<&str>, line, column| Entry {
            place: crate::testing::record::Place {
                file: file.map(str::to_owned),
                field: "tests.a".to_owned(),
                line,
                column,
                unread: false,
            },
            ..subject(Path::new("/run/x")).first(&answered())[0].clone()
        };
        assert_eq!(
            declared(&place(Some("gw.yaml"), Some(3), Some(5))),
            "gw.yaml: tests.a:3:5"
        );
        assert_eq!(declared(&place(None, None, None)), "tests.a (default)");
        // A text no origin is: said as none, never as a default.
        let mut unread = place(None, None, None);
        unread.place.unread = true;
        assert_eq!(declared(&unread), "tests.a (no origin)");
        assert_eq!(
            escaped("<a href=\"x\">&'\t\n\r\u{0}\u{1b}\u{fffe}\u{ffff}caf\u{e9}</a>"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&apos;&#9;&#10;&#13;\u{fffd}\u{fffd}\u{fffd}\u{fffd}\
             caf\u{e9}&lt;/a&gt;"
        );
        assert_eq!(seconds(0), "0.000");
        assert_eq!(seconds(12_345), "12.345");
    }

    #[test]
    fn each_machine_is_a_suite_and_each_outcome_its_element() {
        let run = kept_run();
        let record = recorded(run.path());
        let xml = document(&record);
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuites "));
        // Every entry a case, and each fault; the first round's held claim
        // with nothing in it, the failed one with its place and values, the
        // skipped one with why.
        assert_eq!(
            xml.matches("<testcase ").count(),
            record.entries.len() + record.faults.len()
        );
        assert!(
            xml.contains(
                "<testcase classname=\"gw.system\" name=\"system:hostname/live\" file=\"/srv/gw \
                 config.yaml\" line=\"4\" time=\"0.001\"/>"
            ),
            "{xml}"
        );
        assert!(
            xml.contains(
                "<failure message=\"failed: /proc/sys/net/ipv4/ip_forward holds &quot;1&quot;\" \
                 type=\"failed\">declared at /srv/gw config.yaml: tests.forwarding-off:14:7&#10;\
                 expected: 0&#10;found: 1</failure>"
            ),
            "{xml}"
        );
        assert!(
            xml.contains(
                "<skipped message=\"not built: the TPM&apos;s seal waits for the installer\"/>"
            ),
            "{xml}"
        );
        assert!(
            xml.contains(
                "<failure message=\"held while broken: given back\" type=\"held_while_broken\">"
            ),
            "{xml}"
        );
        assert!(
            xml.contains("<skipped message=\"not breakable: nothing\"/>"),
            "{xml}"
        );
        assert!(
            xml.contains(&format!(
                "<system-out>[[ATTACHMENT|{}]]&#10;[[ATTACHMENT|{}]]</system-out>",
                run.path().join("image.testd.log").display(),
                run.path().join("image.serial.log").display()
            )),
            "{xml}"
        );
        // The machine that never answered: a suite of its own, its one
        // case an error saying why.
        assert!(
            xml.contains(
                "<testsuite name=\"dmz\" tests=\"1\" failures=\"0\" errors=\"1\" skipped=\"0\" \
                 time=\"0.000\">\n    <testcase classname=\"dmz\" name=\"dmz\">\n      \
                 <error message=\"it did not start: no console\" type=\"stopped\"/>\n    \
                 </testcase>\n  </testsuite>"
            ),
            "{xml}"
        );
        assert_eq!(
            xml.matches("errors=\"1\"").count(),
            2,
            "the suite's and the run's"
        );
        assert!(xml.contains("time=\"3.500\""), "the run's time: {xml}");
        let outcomes: BTreeSet<Outcome> =
            record.entries.iter().map(|entry| entry.outcome).collect();
        assert_eq!(outcomes, BTreeSet::from(Outcome::ALL));
        assert!(
            record
                .entries
                .iter()
                .any(|entry| entry.phase == Phase::After("reset"))
        );
    }

    /// What libxml2's `xmllint` says of `file`, asked with `arguments`:
    /// started as a test starts a program (`atomos_testkit::run`), or why it
    /// could not be.
    fn xmllint(arguments: &[&str], file: &Path) -> Result<std::process::Output, String> {
        atomos_testkit::run::Run::new("xmllint")
            .args(arguments)
            .args([file])
            .output()
            .map_err(|error| atomos_error::said(&error))
    }

    /// What `xmllint` finds in `file` for the path expression `expression`,
    /// its last line break taken off.
    fn xpath(file: &Path, expression: &str) -> String {
        let out = xmllint(&["--xpath", expression], file).expect("xmllint runs");
        assert!(
            out.status.success(),
            "{expression}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .expect("UTF-8, as the report declares")
            .trim_end_matches('\n')
            .to_owned()
    }

    /// `text` as an `XPath` 1.0 string literal: between apostrophes, or
    /// quotation marks where it holds an apostrophe, or -- holding both --
    /// the pieces between them joined by `concat`.
    fn literal(text: &str) -> String {
        if !text.contains('\'') {
            return format!("'{text}'");
        }
        if !text.contains('"') {
            return format!("\"{text}\"");
        }
        let pieces: Vec<String> = text.split('\'').map(|piece| format!("'{piece}'")).collect();
        format!("concat({}, '')", pieces.join(", \"'\", "))
    }

    /// Each entry of `record` one case of the report `file`, as xmllint reads
    /// it: by its machine and name, at its place, of its outcome, with its
    /// evidence.
    fn every_case_where_its_entry_says(record: &Record, file: &Path) {
        let asked = |expression: &str| xpath(file, expression);
        for entry in &record.entries {
            let case = format!(
                "/testsuites/testsuite[@name={}]/testcase[@name={}]",
                literal(&entry.machine),
                literal(&entry.name())
            );
            assert_eq!(asked(&format!("count({case})")), "1", "{case}");
            assert_eq!(
                asked(&format!("string({case}/@classname)")),
                format!("{}.{}", entry.machine, entry.family())
            );
            assert_eq!(
                asked(&format!("string({case}/@file)")),
                entry.place.file.clone().unwrap_or_default()
            );
            assert_eq!(
                asked(&format!("string({case}/@line)")),
                entry
                    .place
                    .line
                    .map_or_else(String::new, |line| line.to_string())
            );
            let element = match entry.outcome {
                Outcome::Failed | Outcome::HeldWhileBroken => "failure",
                Outcome::NotAsked | Outcome::NotBuilt | Outcome::NotBreakable => "skipped",
                Outcome::Held => "*[self::failure or self::skipped]",
            };
            let expected = if entry.outcome == Outcome::Held {
                "0"
            } else {
                "1"
            };
            assert_eq!(
                asked(&format!("count({case}/{element})")),
                expected,
                "{case}"
            );
            for kept in &entry.evidence {
                assert_eq!(
                    asked(&format!(
                        "count({case}/system-out[contains(., {})])",
                        literal(&format!("[[ATTACHMENT|{}]]", kept.path.display()))
                    )),
                    "1",
                    "{case}"
                );
            }
        }
    }

    #[test]
    #[ignore = "an oracle: needs xmllint, and the mechanism stage runs it"]
    fn xmllint_reads_the_junit_report_as_it_was_meant() {
        // What a CI's reader finds in it: libxml2, the reference parser,
        // holds it to be well-formed XML, and its XPath asks for the counts,
        // every case's place and outcome, the evidence and a message given
        // back as it was written -- the same ids, outcomes and places the
        // record holds.
        let run = kept_run();
        let record = recorded(run.path());
        let report = document(&record);
        let file = run.path().join("junit.xml");
        std::fs::write(&file, &report).expect("written");
        let well_formed = |path: &Path| xmllint(&["--noout"], path).expect("xmllint runs");
        let read = well_formed(&file);
        assert!(
            read.status.success() && read.stderr.is_empty(),
            "{}\n{report}",
            String::from_utf8_lossy(&read.stderr)
        );
        // The breaker: the same report with one ampersand left unescaped is
        // refused, so a reader that took anything would not pass for this one.
        assert!(report.contains("&amp;"), "{report}");
        let broken = run.path().join("junit-broken.xml");
        std::fs::write(&broken, report.replacen("&amp;", "&", 1)).expect("written");
        let refused = well_formed(&broken);
        assert!(
            !refused.status.success() && !refused.stderr.is_empty(),
            "{refused:?}"
        );
        let asked = |expression: &str| xpath(&file, expression);
        let total = |outcomes: &[Outcome]| {
            record
                .entries
                .iter()
                .filter(|entry| outcomes.contains(&entry.outcome))
                .count()
        };
        assert_eq!(
            asked(
                "concat(/testsuites/@tests, ' ', /testsuites/@failures, ' ', \
                 /testsuites/@errors, ' ', /testsuites/@skipped)"
            ),
            format!(
                "{} {} 1 {}",
                record.entries.len() + 1,
                total(&[Outcome::Failed, Outcome::HeldWhileBroken]),
                total(&[Outcome::NotAsked, Outcome::NotBuilt, Outcome::NotBreakable])
            )
        );
        assert_eq!(asked("count(/testsuites/testsuite)"), "2");
        assert_eq!(
            asked(
                "string(/testsuites/testsuite[@name='dmz']/testcase[@name='dmz']/error/@message)"
            ),
            "it did not start: no console"
        );
        every_case_where_its_entry_says(&record, &file);
        // The odd message, given back as written but for what XML 1.0
        // cannot hold.
        assert_eq!(
            asked(
                "string(/testsuites/testsuite/testcase[@name='dns:reaches/9.9.9.9']/failure/@message)"
            ),
            "failed: <&\"'>\t\u{fffd}\u{fffd} caf\u{e9}"
        );
    }

    /// What a fault's message is in the report: as written, but for what
    /// XML 1.0 has no character for.
    fn held(message: &str) -> String {
        message
            .chars()
            .map(|character| match character {
                '\t' | '\n' | '\r' => character,
                '\u{fffe}' | '\u{ffff}' => '\u{fffd}',
                control if control.is_control() => '\u{fffd}',
                other => other,
            })
            .collect()
    }

    /// `record`'s report, written in `directory`, read by xmllint: well-formed
    /// XML, its counts the record's, every entry a case where the entry
    /// says, and every fault an error of its machine's, its message as
    /// written.
    fn read_by_xmllint_as_recorded(record: &Record, directory: &Path) -> Result<(), String> {
        let report = document(record);
        let file = directory.join("junit.xml");
        std::fs::write(&file, &report).map_err(|error| atomos_error::said(&error))?;
        let read = xmllint(&["--noout"], &file)?;
        if !read.status.success() || !read.stderr.is_empty() {
            return Err(format!(
                "{}\n{report}",
                String::from_utf8_lossy(&read.stderr)
            ));
        }
        let asked = |expression: &str| xpath(&file, expression);
        let total = |outcomes: &[Outcome]| {
            record
                .entries
                .iter()
                .filter(|entry| outcomes.contains(&entry.outcome))
                .count()
        };
        let counted = asked(
            "concat(/testsuites/@tests, ' ', /testsuites/@failures, ' ', \
             /testsuites/@errors, ' ', /testsuites/@skipped)",
        );
        let counts = format!(
            "{} {} {} {}",
            record.entries.len() + record.faults.len(),
            total(&[Outcome::Failed, Outcome::HeldWhileBroken]),
            record.faults.len(),
            total(&[Outcome::NotAsked, Outcome::NotBuilt, Outcome::NotBreakable])
        );
        if counted != counts {
            return Err(format!("counted {counted}, recorded {counts}\n{report}"));
        }
        every_case_where_its_entry_says(record, &file);
        if asked("count(//error)") != record.faults.len().to_string() {
            return Err(format!("not every fault an error\n{report}"));
        }
        for fault in &record.faults {
            let error = format!(
                "count(/testsuites/testsuite[@name={machine}]/testcase[@name={machine}]\
                 /error[@message={}])",
                literal(&held(&fault.message)),
                machine = literal(&fault.machine),
            );
            if asked(&error) == "0" {
                return Err(format!("{fault:?} is no error of its machine's\n{report}"));
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "an oracle: needs xmllint, and the mechanism stage runs it"]
    fn xmllint_reads_the_junit_report_of_any_record_as_its_record_says() {
        // Technique: random testing over the generator every format's
        // property draws from (`records`), a bounded sample -- each case
        // asks xmllint some forty times -- and the boundary values the
        // property reaches only by chance (`least`). Oracle: libxml2, the
        // reader a CI's tools are built on, not a reader of atomos's own.
        let run = kept_run();
        read_by_xmllint_as_recorded(&least(run.path()), run.path()).expect("as recorded");
        let config = atomos_testkit::properties::with_cases(
            64,
            "a bounded sample, not the tier's count: each case starts xmllint some forty times",
        );
        let mut runner = proptest::test_runner::TestRunner::new(config);
        let read = runner.run(&records(), |record| {
            read_by_xmllint_as_recorded(&record, run.path())
                .map_err(proptest::test_runner::TestCaseError::fail)
        });
        assert!(
            read.is_ok(),
            "{}",
            read.map_or_else(|failed| atomos_error::said(&failed), |()| String::new())
        );
        // The quoting the reading relies on, each way.
        assert_eq!(literal("a"), "'a'");
        assert_eq!(literal("a'b"), "\"a'b\"");
        assert_eq!(literal("a'b\"c"), "concat('a', \"'\", 'b\"c', '')");
    }
}
