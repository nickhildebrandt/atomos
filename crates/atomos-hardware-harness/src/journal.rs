// SPDX-License-Identifier: Apache-2.0

//! Each record said to the machine's journal as one structured entry, so
//! that the machine's own log holds what was measured on it, beside what
//! its services said at the time (decision 0263), held to the standard of
//! every atomos program's entries (decision 0256): an
//! [`atomos_journal::entry::Entry`] of the catalogue's message
//! [`HARDWARE_CLAIM`], encoded in journald's native protocol by
//! atomos-journal's one encoder ([`Entry::native`]). Its fields:
//!
//! - `MESSAGE`, the record's sentence; `MESSAGE_ID`, that message's,
//!   the one kind of entry this program writes, which `journalctl
//!   MESSAGE_ID=7d7c86db3e4546c5a5ce95cbb7efa89f` lists whole and
//!   `journalctl -x` explains;
//! - `PRIORITY`: info for a claim that held, was recorded or could not be
//!   broken; warning for one unmet, not asked, not built or invalid; error
//!   for one that failed or held while broken;
//! - `SYSLOG_IDENTIFIER`, the program's name; `CODE_FILE` and `CODE_LINE`;
//! - `ATOMOS_CLAIM`, `ATOMOS_VERDICT`, `ATOMOS_REQUIREMENTS` (the
//!   requirements apart by spaces), and a field per measure,
//!   `ATOMOS_MEASURE_<NAME>`, its value and unit;
//! - `ATOMOS_RECORD`, the record's JSON line whole.
//!
//! The harness sends the entry itself, to journald's socket
//! ([`atomos_journal::SOCKET`]) under the root the controller names, so
//! that a send that fails is said to the controller: the harness is a
//! measurement, not a service, and its record must not be lost unseen.
//! The record goes whole, as every field of a program's own does; a record
//! too large for the socket is refused, and said so.
//!
//! A step of a run said as it happens -- a recording's start and its end --
//! is an entry of the catalogue's message [`HARDWARE_STEP`] of its own: its
//! sentence, said as information under the program's name ([`note`]).

use std::os::unix::net::UnixDatagram;
use std::path::Path;

use atomos_journal::Priority;
use atomos_journal::entry::{Entry, FieldName};
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::hardware_harness::{HARDWARE_CLAIM, HARDWARE_STEP};
use atomos_test_record::{Conclusion, Verdict};

/// The program's name in the journal.
pub const IDENTIFIER: &str = "atomos-hardware-harness";

/// The claim's name.
const CLAIM: FieldName = FieldName::new("ATOMOS_CLAIM");

/// The verdict's word.
const VERDICT: FieldName = FieldName::new("ATOMOS_VERDICT");

/// The requirements the claim verifies, apart by spaces.
const REQUIREMENTS: FieldName = FieldName::new("ATOMOS_REQUIREMENTS");

/// The prefix of a measure's field, its name after it.
const MEASURE: FieldName = FieldName::new("ATOMOS_MEASURE_");

/// The record's JSON line whole.
const RECORD: FieldName = FieldName::new("ATOMOS_RECORD");

/// The journal's priority of a verdict.
#[must_use]
pub const fn priority(verdict: Verdict) -> Priority {
    match verdict {
        Verdict::Held | Verdict::Recorded | Verdict::NotBreakable => Priority::Info,
        Verdict::Unmet
        | Verdict::NotAsked
        | Verdict::NotBuilt
        | Verdict::Invalid
        | Verdict::Unjudged
        | Verdict::Undecided => Priority::Warning,
        Verdict::Failed | Verdict::HeldWhileBroken => Priority::Error,
    }
}

/// The record's sentence: its claim, its verdict as a person reads it
/// (`not applicable`, docs/cli/standard.md "Outcomes"; the record's own
/// word is the VERDICT field's) and its measures.
#[must_use]
pub fn message(record: &Conclusion) -> String {
    let mut message = format!("hardware claim {} {}", record.claim, record.verdict.told());
    let measures: Vec<String> = record
        .measures
        .iter()
        .map(|measure| format!("{} {} {}", measure.name, measure.value, measure.unit.word()))
        .collect();
    if !measures.is_empty() {
        message.push_str(": ");
        message.push_str(&measures.join(", "));
    }
    message
}

/// `record`'s entry, as the datagram journald reads.
#[must_use]
pub fn entry(record: &Conclusion) -> Vec<u8> {
    let sentence = message(record);
    let requirements = record.requirements.join(" ");
    let line = record.line();
    // A claim's record is the harness's own measures and verdicts: technical
    // text, naming nobody.
    let mut fields = vec![
        Field::new(CLAIM, &Technical(&record.claim)),
        Field::new(VERDICT, &Technical(record.verdict.word())),
        Field::new(REQUIREMENTS, &Technical(&requirements)),
    ];
    fields.extend(record.measures.iter().map(|measure| {
        Field::new(
            FieldName::derived(&MEASURE, &measure.name),
            &Technical(&format!("{} {}", measure.value, measure.unit.word())),
        )
    }));
    fields.push(Field::new(RECORD, &Technical(&line)));
    Entry::new(priority(record.verdict), &HARDWARE_CLAIM, &sentence)
        .with(&fields)
        .native(IDENTIFIER)
}

/// The entry that says the step `message` as it happens.
#[must_use]
pub fn step_entry(message: &str) -> Vec<u8> {
    Entry::new(Priority::Info, &HARDWARE_STEP, message).native(IDENTIFIER)
}

/// The step `message` said to the journal listening at `socket`.
///
/// # Errors
///
/// Where the socket cannot be reached, or the journal refused the
/// datagram.
#[expect(
    clippy::disallowed_methods,
    reason = "the harness says its records as entries on the journal's native socket it is handed, a hand form of journal logging that review holds (ci/datagram-senders.tsv)"
)]
pub fn note(socket: &Path, message: &str) -> Result<(), std::io::Error> {
    let sender = UnixDatagram::unbound()?;
    sender.send_to(&step_entry(message), socket).map(drop)
}

/// `record` said to the journal listening at `socket`.
///
/// # Errors
///
/// Where the socket cannot be reached, or the journal refused the
/// datagram.
#[expect(
    clippy::disallowed_methods,
    reason = "the harness says its records as entries on the journal's native socket it is handed, a hand form of journal logging that review holds (ci/datagram-senders.tsv)"
)]
pub fn say(socket: &Path, record: &Conclusion) -> Result<(), std::io::Error> {
    let sender = UnixDatagram::unbound()?;
    sender.send_to(&entry(record), socket).map(drop)
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use atomos_journal::{Priority, identity};
    use atomos_journal_export::Exported;
    use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

    use super::{HARDWARE_CLAIM, HARDWARE_STEP, entry, message, note, priority, say, step_entry};

    fn record() -> Conclusion {
        Conclusion {
            claim: "suspend".to_owned(),
            requirements: vec!["R22.55".to_owned(), "M22.33".to_owned()],
            verdict: Verdict::Held,
            measures: vec![
                Measure::new("resume-p95", 812_000, Unit::Microseconds),
                Measure::new("hardware sleep", 991, Unit::PerMille),
            ],
            evidence: vec!["slept\nthree times".to_owned()],
        }
    }

    /// The entry a native datagram holds, as journald reads it: one entry,
    /// whole, framed as the export format frames an entry's fields, read by
    /// the journal's one reader of it.
    fn read_back(datagram: &[u8]) -> Exported {
        let read = atomos_journal_export::native::read(datagram);
        read.unwrap_or_else(|error| panic!("one entry, whole: {}", atomos_error::said(&error)))
    }

    #[test]
    fn an_entry_carries_the_record_s_fields_and_its_json_whole() {
        let written = read_back(&entry(&record()));
        let value = |name| {
            let field = written.text(name);
            field.unwrap_or_else(|| panic!("{name}: {written:?}"))
        };
        assert_eq!(
            value("MESSAGE"),
            "hardware claim suspend held: resume-p95 812000 microseconds, hardware sleep 991 per-mille"
        );
        assert_eq!(value("MESSAGE_ID"), "7d7c86db3e4546c5a5ce95cbb7efa89f");
        assert_eq!(
            atomos_journal::message::id(&HARDWARE_CLAIM),
            "7d7c86db3e4546c5a5ce95cbb7efa89f"
        );
        // As a reader of the journal finds it: by the one judge of an
        // entry's identity.
        let (id, identifier, text) = (
            value("MESSAGE_ID"),
            value("SYSLOG_IDENTIFIER"),
            value("MESSAGE"),
        );
        assert!(identity::is(
            &identity::Read {
                id: Some(id),
                identifier: Some(identifier),
                text,
            },
            &HARDWARE_CLAIM
        ));
        assert_eq!(value("PRIORITY"), "6");
        assert_eq!(value("SYSLOG_IDENTIFIER"), "atomos-hardware-harness");
        assert_eq!(value("ATOMOS_CLAIM"), "suspend");
        assert_eq!(value("ATOMOS_VERDICT"), "held");
        assert_eq!(value("ATOMOS_REQUIREMENTS"), "R22.55 M22.33");
        assert_eq!(value("ATOMOS_MEASURE_RESUME_P95"), "812000 microseconds");
        assert_eq!(value("ATOMOS_MEASURE_HARDWARE_SLEEP"), "991 per-mille");
        assert_eq!(value("CODE_FILE"), file!());
        // The record's evidence holds a line end, so its JSON is written
        // escaped and the field stays plain.
        assert_eq!(value("ATOMOS_RECORD"), record().line());
    }

    /// A record longer than the message's limit (48 KiB; boundary: a
    /// record past it) reaches the journal whole, its JSON still a record
    /// (oracle: the record read back from its field).
    #[test]
    fn a_record_longer_than_a_message_may_be_goes_whole() {
        let mut long = record();
        long.evidence = vec!["slept".repeat(12_000)];
        let written = read_back(&entry(&long));
        let kept = written.text("ATOMOS_RECORD").expect("the record's field");
        assert!(kept.len() > atomos_journal::entry::LONGEST_VALUE);
        assert_eq!(kept, long.line());
        let read: atomos_json::Value = atomos_json::from_str(kept).expect("a record");
        assert_eq!(read["claim"], "suspend");
    }

    #[test]
    fn a_failure_is_an_error_and_what_says_nothing_of_the_machine_a_warning() {
        // Technique: exhaustive partition over the one vocabulary. Oracle:
        // a failure an error, what says nothing of the machine a warning.
        for verdict in Verdict::ALL {
            let expected = match verdict {
                Verdict::Held | Verdict::Recorded | Verdict::NotBreakable => Priority::Info,
                Verdict::Unmet
                | Verdict::NotAsked
                | Verdict::NotBuilt
                | Verdict::Invalid
                | Verdict::Unjudged
                | Verdict::Undecided => Priority::Warning,
                Verdict::Failed | Verdict::HeldWhileBroken => Priority::Error,
            };
            assert_eq!(priority(verdict), expected, "{verdict:?}");
        }
        let mut bare = record();
        bare.measures.clear();
        assert_eq!(message(&bare), "hardware claim suspend held");
    }

    /// Requirement: the journal's sentence says a verdict in the one
    /// vocabulary a person reads, the record's own word kept in its
    /// VERDICT field (docs/cli/standard.md, "Outcomes"; the review of
    /// outcomewords, finding 5). Technique: decision table over the
    /// verdicts whose words differ, and one that does not. Oracle:
    /// `Verdict::told`.
    #[test]
    fn the_journal_s_sentence_says_the_person_s_word_and_its_field_the_record_s() {
        for (verdict, said, word) in [
            (
                Verdict::Unmet,
                "hardware claim suspend not applicable",
                "unmet",
            ),
            (Verdict::Held, "hardware claim suspend held", "held"),
        ] {
            let mut bare = record();
            bare.measures.clear();
            bare.verdict = verdict;
            assert_eq!(message(&bare), said);
            let written = read_back(&entry(&bare));
            assert_eq!(written.text("ATOMOS_VERDICT"), Some(word), "{written:?}");
        }
    }

    #[test]
    fn an_entry_is_one_datagram_to_the_journal_s_socket() {
        // The code under test sends to a path it is given, so the
        // directory is the kit's (§5d rule 31), whose path is short wherever
        // it lies.
        let directory = atomos_testkit::shallow::directory("journal").expect("a directory");
        let socket = directory.path().join("socket");
        let journal = UnixDatagram::bind(&socket).expect("bound");
        say(&socket, &record()).expect("said");
        let mut received = vec![0; 4096];
        let length = journal.recv(&mut received).expect("received");
        assert_eq!(&received[..length], entry(&record()).as_slice());
        let missing = directory.path().join("none");
        assert!(say(&missing, &record()).is_err());
        // A step: its own message, its sentence, said as information.
        note(&socket, "recording").expect("said");
        let length = journal.recv(&mut received).expect("received");
        let written = read_back(&received[..length]);
        let value = |name: &str| written.text(name);
        assert_eq!(value("MESSAGE"), Some("recording"));
        assert_eq!(
            value("MESSAGE_ID"),
            Some(atomos_journal::message::id(&HARDWARE_STEP).as_str())
        );
        assert_eq!(
            atomos_journal::message::id(&HARDWARE_STEP),
            "45442b8452934b0ba8f91088937db3d3"
        );
        assert!(identity::is(
            &identity::Read {
                id: value("MESSAGE_ID"),
                identifier: value("SYSLOG_IDENTIFIER"),
                text: value("MESSAGE").unwrap_or_default(),
            },
            &HARDWARE_STEP
        ));
        assert_eq!(value("PRIORITY"), Some("6"));
        assert_eq!(value("SYSLOG_IDENTIFIER"), Some("atomos-hardware-harness"));
        assert_eq!(&received[..length], step_entry("recording").as_slice());
        assert!(note(&missing, "recording").is_err());
    }
}
