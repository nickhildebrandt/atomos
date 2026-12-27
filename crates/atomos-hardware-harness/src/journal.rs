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
    let measures: Vec<(FieldName, String)> = record
        .measures
        .iter()
        .map(|measure| {
            (
                FieldName::derived(&MEASURE, &measure.name),
                format!("{} {}", measure.value, measure.unit.word()),
            )
        })
        .collect();
    let mut fields = vec![
        (CLAIM, record.claim.as_str()),
        (VERDICT, record.verdict.word()),
        (REQUIREMENTS, requirements.as_str()),
    ];
    fields.extend(
        measures
            .iter()
            .map(|(name, value)| (name.clone(), value.as_str())),
    );
    fields.push((RECORD, line.as_str()));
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
pub fn say(socket: &Path, record: &Conclusion) -> Result<(), std::io::Error> {
    let sender = UnixDatagram::unbound()?;
    sender.send_to(&entry(record), socket).map(drop)
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use atomos_journal::{Priority, identity};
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

    /// The fields of a native entry, each a name and its value.
    fn fields(mut entry: &[u8]) -> Vec<(String, String)> {
        let mut fields = Vec::new();
        while !entry.is_empty() {
            let end = entry
                .iter()
                .position(|byte| *byte == b'\n')
                .expect("a line end");
            let line = std::str::from_utf8(&entry[..end]).expect("text");
            if let Some((name, value)) = line.split_once('=') {
                fields.push((name.to_owned(), value.to_owned()));
                entry = &entry[end + 1..];
            } else {
                let length = u64::from_le_bytes(entry[end + 1..end + 9].try_into().expect("eight"));
                let length = usize::try_from(length).expect("a length");
                let value = &entry[end + 9..end + 9 + length];
                fields.push((
                    line.to_owned(),
                    String::from_utf8(value.to_vec()).expect("text"),
                ));
                assert_eq!(entry[end + 9 + length], b'\n');
                entry = &entry[end + 10 + length..];
            }
        }
        fields
    }

    #[test]
    fn an_entry_carries_the_record_s_fields_and_its_json_whole() {
        let written = fields(&entry(&record()));
        let value = |name: &str| {
            let found = written.iter().find(|(field, _)| field == name);
            assert!(found.is_some(), "{name} missing from {written:?}");
            found.map_or_else(String::new, |(_, value)| value.clone())
        };
        assert_eq!(
            value("MESSAGE"),
            "hardware claim suspend held: resume-p95 812000 microseconds, hardware sleep 991 per-mille"
        );
        assert_eq!(value("MESSAGE_ID"), "7d7c86db3e4546c5a5ce95cbb7efa89f");
        assert_eq!(HARDWARE_CLAIM.id(), "7d7c86db3e4546c5a5ce95cbb7efa89f");
        // As a reader of the journal finds it: by the one judge of an
        // entry's identity.
        let (id, identifier, text) = (
            value("MESSAGE_ID"),
            value("SYSLOG_IDENTIFIER"),
            value("MESSAGE"),
        );
        assert!(identity::is(
            &identity::Read {
                id: Some(&id),
                identifier: Some(&identifier),
                text: &text,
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
        let written = fields(&entry(&long));
        let kept = written
            .iter()
            .find(|(name, _)| name == "ATOMOS_RECORD")
            .map(|(_, value)| value.clone())
            .expect("the record's field");
        assert!(kept.len() > atomos_journal::entry::LONGEST_VALUE);
        assert_eq!(kept, long.line());
        let read: atomos_json::Value = atomos_json::from_str(&kept).expect("a record");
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
            let written = fields(&entry(&bare));
            assert!(
                written
                    .iter()
                    .any(|(name, value)| name == "ATOMOS_VERDICT" && value == word),
                "{written:?}"
            );
        }
    }

    #[test]
    fn an_entry_is_one_datagram_to_the_journal_s_socket() {
        // The code under test sends to a path it is given, so the
        // directory is a shallow one (§5d rule 31).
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
        let written = fields(&received[..length]);
        let value = |name: &str| {
            written
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value.clone())
        };
        assert_eq!(value("MESSAGE").as_deref(), Some("recording"));
        assert_eq!(value("MESSAGE_ID"), Some(HARDWARE_STEP.id()));
        assert_eq!(HARDWARE_STEP.id(), "45442b8452934b0ba8f91088937db3d3");
        assert!(identity::is(
            &identity::Read {
                id: value("MESSAGE_ID").as_deref(),
                identifier: value("SYSLOG_IDENTIFIER").as_deref(),
                text: value("MESSAGE").as_deref().unwrap_or_default(),
            },
            &HARDWARE_STEP
        ));
        assert_eq!(value("PRIORITY").as_deref(), Some("6"));
        assert_eq!(
            value("SYSLOG_IDENTIFIER").as_deref(),
            Some("atomos-hardware-harness")
        );
        assert_eq!(&received[..length], step_entry("recording").as_slice());
        assert!(note(&missing, "recording").is_err());
    }
}
