// SPDX-License-Identifier: Apache-2.0

//! Each record said to the machine's journal as one structured entry, so
//! that the machine's own log holds what was measured on it, beside what
//! its services said at the time (decision 0263).
//!
//! The entry is written in journald's native protocol (systemd's
//! `JOURNAL_NATIVE_PROTOCOL`): one datagram to `/run/systemd/journal/socket`,
//! a field a line, `NAME=value`, or -- for a value with a line end in it --
//! the name, a line end, the value's length as 64 bits little-endian, the
//! value and a line end. Its fields:
//!
//! - `MESSAGE`, the record's sentence; `MESSAGE_ID`, [`MESSAGE_ID`], the
//!   kind of entry every record is, which `journalctl
//!   MESSAGE_ID=7d7c86db3e4546c5a5ce95cbb7efa89f` lists whole;
//! - `PRIORITY`: 6 (info) for a claim that held or was recorded, 4
//!   (warning) for one unmet or invalid, 3 (err) for one that failed;
//! - `SYSLOG_IDENTIFIER`, the program's name;
//! - `ATOMOS_CLAIM`, `ATOMOS_VERDICT`, `ATOMOS_REQUIREMENTS` (the
//!   requirements apart by spaces), and a field per measure,
//!   `ATOMOS_MEASURE_<NAME>`, its value and unit;
//! - `ATOMOS_RECORD`, the record's JSON line whole.
//!
//! A step of a run said as it happens -- a recording's start and its end --
//! is an entry of its own kind, [`STEP_MESSAGE_ID`]: its sentence, priority
//! 6 and the program's name ([`note`]).

use std::os::unix::net::UnixDatagram;
use std::path::Path;

use crate::record::{Record, Verdict};

/// The entry's kind: every record of this program.
pub const MESSAGE_ID: &str = "7d7c86db3e4546c5a5ce95cbb7efa89f";

/// The kind of entry that says a step of a run as it happens.
pub const STEP_MESSAGE_ID: &str = "45442b8452934b0ba8f91088937db3d3";

/// Where journald reads its native protocol.
pub const SOCKET: &str = "/run/systemd/journal/socket";

/// The program's name in the journal.
pub const IDENTIFIER: &str = "atomos-hardware-harness";

/// The journal's priority of a verdict, as syslog(3) numbers them.
#[must_use]
pub const fn priority(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Held | Verdict::Recorded => 6,
        Verdict::Unmet | Verdict::Invalid => 4,
        Verdict::Failed => 3,
    }
}

/// A measure's field name: `ATOMOS_MEASURE_` and its name in upper case,
/// each character journald does not take in a name made `_`.
#[must_use]
pub fn measure_field(name: &str) -> String {
    let mut field = String::from("ATOMOS_MEASURE_");
    field.extend(name.chars().map(|character| {
        if character.is_ascii_alphanumeric() {
            character.to_ascii_uppercase()
        } else {
            '_'
        }
    }));
    // journald takes a name of at most 64 bytes.
    field.truncate(64);
    field
}

/// `name` and `value` appended to `entry` as the native protocol writes a
/// field: plain where the value has no line end, by its length where it
/// has.
fn field(entry: &mut Vec<u8>, name: &str, value: &str) {
    entry.extend_from_slice(name.as_bytes());
    if value.contains('\n') {
        entry.push(b'\n');
        entry.extend_from_slice(&(value.len() as u64).to_le_bytes());
    } else {
        entry.push(b'=');
    }
    entry.extend_from_slice(value.as_bytes());
    entry.push(b'\n');
}

/// The record's sentence: its claim, its verdict and its measures.
#[must_use]
pub fn message(record: &Record) -> String {
    let mut message = format!("hardware claim {} {}", record.claim, record.verdict.word());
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
pub fn entry(record: &Record) -> Vec<u8> {
    let mut entry = Vec::new();
    field(&mut entry, "MESSAGE", &message(record));
    field(&mut entry, "MESSAGE_ID", MESSAGE_ID);
    field(
        &mut entry,
        "PRIORITY",
        &priority(record.verdict).to_string(),
    );
    field(&mut entry, "SYSLOG_IDENTIFIER", IDENTIFIER);
    field(&mut entry, "ATOMOS_CLAIM", &record.claim);
    field(&mut entry, "ATOMOS_VERDICT", record.verdict.word());
    field(
        &mut entry,
        "ATOMOS_REQUIREMENTS",
        &record.requirements.join(" "),
    );
    for measure in &record.measures {
        field(
            &mut entry,
            &measure_field(&measure.name),
            &format!("{} {}", measure.value, measure.unit.word()),
        );
    }
    field(&mut entry, "ATOMOS_RECORD", &record.line());
    entry
}

/// The entry that says the step `message` as it happens.
#[must_use]
pub fn step_entry(message: &str) -> Vec<u8> {
    let mut entry = Vec::new();
    field(&mut entry, "MESSAGE", message);
    field(&mut entry, "MESSAGE_ID", STEP_MESSAGE_ID);
    field(&mut entry, "PRIORITY", "6");
    field(&mut entry, "SYSLOG_IDENTIFIER", IDENTIFIER);
    entry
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
pub fn say(socket: &Path, record: &Record) -> Result<(), std::io::Error> {
    let sender = UnixDatagram::unbound()?;
    sender.send_to(&entry(record), socket).map(drop)
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::{
        MESSAGE_ID, STEP_MESSAGE_ID, entry, measure_field, message, note, priority, say, step_entry,
    };
    use crate::record::{Measure, Record, Unit, Verdict};

    fn record() -> Record {
        Record {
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
        assert_eq!(value("MESSAGE_ID"), MESSAGE_ID);
        assert_eq!(value("PRIORITY"), "6");
        assert_eq!(value("SYSLOG_IDENTIFIER"), "atomos-hardware-harness");
        assert_eq!(value("ATOMOS_CLAIM"), "suspend");
        assert_eq!(value("ATOMOS_VERDICT"), "held");
        assert_eq!(value("ATOMOS_REQUIREMENTS"), "R22.55 M22.33");
        assert_eq!(value("ATOMOS_MEASURE_RESUME_P95"), "812000 microseconds");
        assert_eq!(value("ATOMOS_MEASURE_HARDWARE_SLEEP"), "991 per-mille");
        // The record's evidence holds a line end, so its JSON is written
        // escaped and the field stays plain.
        assert_eq!(value("ATOMOS_RECORD"), record().line());
    }

    #[test]
    fn a_value_with_a_line_end_is_written_by_its_length() {
        let mut written = Vec::new();
        super::field(&mut written, "NOTE", "two\nlines");
        assert_eq!(
            fields(&written),
            [("NOTE".to_owned(), "two\nlines".to_owned())]
        );
        assert_eq!(&written[..5], b"NOTE\n");
    }

    #[test]
    fn a_measure_s_field_is_a_name_journald_takes() {
        assert_eq!(measure_field("resume-p95"), "ATOMOS_MEASURE_RESUME_P95");
        let long = measure_field(&"x".repeat(80));
        assert_eq!(long.len(), 64);
        assert!(
            long.bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte == b'_')
        );
    }

    #[test]
    fn a_failure_is_an_error_and_what_says_nothing_of_the_machine_a_warning() {
        assert_eq!(priority(Verdict::Held), 6);
        assert_eq!(priority(Verdict::Recorded), 6);
        assert_eq!(priority(Verdict::Unmet), 4);
        assert_eq!(priority(Verdict::Invalid), 4);
        assert_eq!(priority(Verdict::Failed), 3);
        let mut bare = record();
        bare.measures.clear();
        assert_eq!(message(&bare), "hardware claim suspend held");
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
        // A step: its own kind, its sentence, said as information.
        note(&socket, "recording").expect("said");
        let length = journal.recv(&mut received).expect("received");
        assert_eq!(
            fields(&received[..length]),
            [
                ("MESSAGE".to_owned(), "recording".to_owned()),
                ("MESSAGE_ID".to_owned(), STEP_MESSAGE_ID.to_owned()),
                ("PRIORITY".to_owned(), "6".to_owned()),
                (
                    "SYSLOG_IDENTIFIER".to_owned(),
                    "atomos-hardware-harness".to_owned()
                ),
            ]
        );
        assert_eq!(&received[..length], step_entry("recording").as_slice());
        assert!(note(&missing, "recording").is_err());
    }
}
