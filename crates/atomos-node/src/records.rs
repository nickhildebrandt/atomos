// SPDX-License-Identifier: Apache-2.0

//! A journal's entries as OpenTelemetry's log records, the mapping
//! OpenTelemetry's own journald receiver and the logs data model's
//! appendix keep (<https://opentelemetry.io/docs/specs/otel/logs/data-model-appendix/>):
//!
//! | The entry's | The record's |
//! | --- | --- |
//! | `_SOURCE_REALTIME_TIMESTAMP`, or when journald received it | `time_unix_nano` |
//! | when journald received it (`__REALTIME_TIMESTAMP`) | `observed_time_unix_nano` |
//! | `PRIORITY` | `severity_number` and `severity_text` ([`crate::otlp::severity_of_priority`]) |
//! | `MESSAGE` | `body` |
//! | every other field, by its own name | an attribute |
//! | its sequence and number (`seqnum_id`, `seqnum`) | the attribute `log.record.uid` |
//! | a security event's class, where it is one ([`crate::security`]) | attributes `ocsf.` and the class's path |
//!
//! `log.record.uid` (OpenTelemetry's semantic conventions, "General
//! log identification") names the entry wherever it lies: a receiver that
//! was sent it twice -- delivery is at least once -- knows it for one.
//!
//! The resource is the machine: `host.name`, and `host.id`, the machine's
//! ID, as the conventions name it for a machine that is no container's. The
//! scope is the shipper and its version.

use atomos_journal::directory::file::Entry;

use crate::otlp::{Record, Request, Scope, Value, severity_of_priority};

/// The field journald keeps the message in.
pub const MESSAGE: &str = "MESSAGE";

/// The field journald keeps the priority in.
pub const PRIORITY: &str = "PRIORITY";

/// The field a client's own time of the event is in, in microseconds.
pub const SOURCE_REALTIME: &str = "_SOURCE_REALTIME_TIMESTAMP";

/// The attribute that names an entry wherever it lies.
pub const UID: &str = "log.record.uid";

/// The shipper's name, as the scope of what it sends.
pub const SCOPE: &str = "atomos-node";

/// The machine the records come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    /// Its name (`host.name`).
    pub name: String,
    /// Its ID, as `/etc/machine-id` holds it (`host.id`).
    pub id: String,
}

/// A value: a string where it is UTF-8, bytes where it is not.
fn value(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text) => Value::String(text.to_owned()),
        Err(_) => Value::Bytes(bytes.to_vec()),
    }
}

/// Microseconds as a field says them, as nanoseconds: nothing where the
/// field says no number, or one past what nanoseconds since 1970 hold.
fn nanoseconds(field: &[u8]) -> Option<u64> {
    std::str::from_utf8(field)
        .ok()?
        .parse::<u64>()
        .ok()?
        .checked_mul(1000)
}

/// The name of `entry` wherever it lies ([`UID`]): its sequence's
/// identity in hexadecimal, and its number in sixteen hexadecimal digits.
#[must_use]
pub fn uid(entry: &Entry) -> String {
    format!(
        "{}-{:016x}",
        atomos_hexadecimal::encode(entry.sequence),
        entry.seqnum
    )
}

/// The record of `entry`.
#[must_use]
pub fn record(entry: &Entry) -> Record {
    let observed = entry.realtime.saturating_mul(1000);
    let (severity_number, severity_text) = entry
        .field(PRIORITY)
        .and_then(|field| std::str::from_utf8(field).ok())
        .and_then(|priority| priority.parse::<u8>().ok())
        .map_or(
            (crate::otlp::Severity::Unspecified, ""),
            severity_of_priority,
        );
    let mut attributes: Vec<(String, Value)> = entry
        .fields
        .iter()
        .filter(|(name, _)| name != MESSAGE && name != PRIORITY)
        .map(|(name, bytes)| (name.clone(), value(bytes)))
        .collect();
    let named = uid(entry);
    let time_unix_nano = entry
        .field(SOURCE_REALTIME)
        .and_then(nanoseconds)
        .unwrap_or(observed);
    attributes.extend(crate::security::attributes(entry, time_unix_nano, &named));
    attributes.push((UID.to_owned(), Value::String(named)));
    Record {
        time_unix_nano,
        observed_time_unix_nano: observed,
        severity_number,
        severity_text: severity_text.to_owned(),
        body: entry
            .field(MESSAGE)
            .map_or_else(|| Value::String(String::new()), value),
        attributes,
    }
}

/// The request that ships `entries` of `machine`.
#[must_use]
pub fn request(machine: &Machine, entries: &[Entry]) -> Request {
    Request {
        resource: vec![
            ("host.name".to_owned(), Value::String(machine.name.clone())),
            ("host.id".to_owned(), Value::String(machine.id.clone())),
        ],
        scope: Scope {
            name: SCOPE.to_owned(),
            version: atomos_version::STATED.to_owned(),
        },
        records: entries.iter().map(record).collect(),
    }
}

#[cfg(test)]
mod tests {
    use atomos_journal::directory::file::Entry;

    use super::{Machine, UID, record, request};
    use crate::otlp::{Severity, Value};

    fn entry(fields: &[(&str, &[u8])]) -> Entry {
        Entry {
            sequence: [0xab; 16],
            seqnum: 42,
            realtime: 1_700_000_000_000_000,
            monotonic: 5,
            boot_id: [1; 16],
            fields: fields
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.to_vec()))
                .collect(),
            unread: Vec::new(),
        }
    }

    #[test]
    fn an_entry_becomes_a_record_with_its_message_priority_and_fields() {
        let record = record(&entry(&[
            ("MESSAGE", b"hello"),
            ("PRIORITY", b"3"),
            ("_SYSTEMD_UNIT", b"ssh.service"),
            ("_SOURCE_REALTIME_TIMESTAMP", b"1699999999999999"),
        ]));
        assert_eq!(record.body, Value::String("hello".to_owned()));
        assert_eq!(record.severity_number, Severity::Error);
        assert_eq!(record.severity_text, "err");
        assert_eq!(record.time_unix_nano, 1_699_999_999_999_999_000);
        assert_eq!(record.observed_time_unix_nano, 1_700_000_000_000_000_000);
        assert_eq!(
            record.attributes,
            vec![
                (
                    "_SYSTEMD_UNIT".to_owned(),
                    Value::String("ssh.service".to_owned())
                ),
                (
                    "_SOURCE_REALTIME_TIMESTAMP".to_owned(),
                    Value::String("1699999999999999".to_owned())
                ),
                (
                    UID.to_owned(),
                    Value::String(format!("{}-000000000000002a", "ab".repeat(16)))
                ),
            ]
        );
    }

    #[test]
    fn an_entry_without_priority_message_or_its_own_time_says_none() {
        let record = record(&entry(&[
            ("PRIORITY", b"high"),
            ("_SOURCE_REALTIME_TIMESTAMP", b"soon"),
            ("BINARY", &[0xff, 0x00]),
        ]));
        assert_eq!(record.severity_number, Severity::Unspecified);
        assert_eq!(record.severity_text, "");
        assert_eq!(record.body, Value::String(String::new()));
        assert_eq!(record.time_unix_nano, record.observed_time_unix_nano);
        assert_eq!(
            record.attributes[1],
            ("BINARY".to_owned(), Value::Bytes(vec![0xff, 0x00]))
        );
    }

    #[test]
    fn a_source_time_past_what_nanoseconds_hold_is_not_taken() {
        let record = record(&entry(&[(
            "_SOURCE_REALTIME_TIMESTAMP",
            u64::MAX.to_string().as_bytes(),
        )]));
        assert_eq!(record.time_unix_nano, 1_700_000_000_000_000_000);
    }

    #[test]
    fn a_request_names_the_machine_and_the_shipper() {
        let machine = Machine {
            name: "desk".to_owned(),
            id: "0123".to_owned(),
        };
        let request = request(&machine, &[entry(&[("MESSAGE", b"one")])]);
        assert_eq!(
            request.resource,
            vec![
                ("host.name".to_owned(), Value::String("desk".to_owned())),
                ("host.id".to_owned(), Value::String("0123".to_owned())),
            ]
        );
        assert_eq!(request.scope.name, "atomos-node");
        assert_eq!(request.scope.version, atomos_version::STATED);
        assert_eq!(request.records.len(), 1);
        let written = request.written();
        assert_eq!(
            crate::otlp::request::read(&written).map_err(|error| error.to_string()),
            Ok(request)
        );
    }
}
