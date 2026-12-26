// SPDX-License-Identifier: Apache-2.0

//! OpenTelemetry's logs and metrics as OTLP/HTTP carries them: protocol
//! buffers' binary encoding, `Content-Type: application/x-protobuf`, posted
//! to `/v1/logs` and `/v1/metrics`
//! (<https://opentelemetry.io/docs/specs/otlp/#otlphttp>).
//!
//! Written by hand, as the wire format is a structure, not cryptography:
//! the crates that generate it (`prost`, `opentelemetry-proto`) bring a code
//! generator and `tonic` for a dozen messages. What is modelled is what the
//! shipper sends -- for logs one resource, one scope, its records; for
//! metrics each resource with one scope and its gauges and sums -- of the
//! messages opentelemetry-proto defines
//! (<https://github.com/open-telemetry/opentelemetry-proto>, the field
//! numbers cited from `collector/logs/v1/logs_service.proto`,
//! `logs/v1/logs.proto`, `collector/metrics/v1/metrics_service.proto`,
//! `metrics/v1/metrics.proto`, `common/v1/common.proto` and
//! `resource/v1/resource.proto`):
//!
//! ```text
//! ExportLogsServiceRequest
//! `-- resource_logs = 1: ResourceLogs              (one)
//!     |-- resource = 1: Resource
//!     |   `-- attributes = 1: KeyValue             (many)
//!     `-- scope_logs = 2: ScopeLogs                (one)
//!         |-- scope = 1: InstrumentationScope { name = 1, version = 2 }
//!         `-- log_records = 2: LogRecord           (many)
//!             |-- time_unix_nano = 1 (fixed64)
//!             |-- severity_number = 2, severity_text = 3
//!             |-- body = 5: AnyValue
//!             |-- attributes = 6: KeyValue         (many)
//!             `-- observed_time_unix_nano = 11 (fixed64)
//!
//! ExportMetricsServiceRequest
//! `-- resource_metrics = 1: ResourceMetrics        (many)
//!     |-- resource = 1: Resource
//!     |   `-- attributes = 1: KeyValue             (many)
//!     `-- scope_metrics = 2: ScopeMetrics          (one)
//!         |-- scope = 1: InstrumentationScope { name = 1, version = 2 }
//!         `-- metrics = 2: Metric                  (many)
//!             |-- name = 1, description = 2, unit = 3
//!             |-- gauge = 5: Gauge | sum = 7: Sum
//!             |   |-- data_points = 1: NumberDataPoint  (many)
//!             |   |   |-- time_unix_nano = 3 (fixed64)
//!             |   |   |-- as_double = 4 (double) | as_int = 6 (sfixed64)
//!             |   |   `-- attributes = 7: KeyValue      (many)
//!             |   `-- Sum only: aggregation_temporality = 2 (CUMULATIVE),
//!             |       is_monotonic = 3
//!             `-- metadata = 12: KeyValue          (many)
//!
//! KeyValue { key = 1, value = 2: AnyValue }
//! AnyValue { string_value = 1 | int_value = 3 | bytes_value = 7 }
//! ```
//!
//! - [`Request::written`] writes a request of logs; [`request::read`] reads
//!   one back, for a test's receiver and the round trip.
//! - [`metrics::Request::written`] writes a request of metrics;
//!   [`metrics::read`] reads one back, alike.
//! - [`answer::read`] reads what a receiver answers: the records it
//!   refused, if any ([`Answer`]).
//! - [`severity_of_priority`] maps a syslog priority as the logs data model
//!   does.
//!
//! The readers are pure, bounded and fuzzed (§7): the schema fixes the
//! depth, so nothing recurses, and every length is held to what remains
//! before anything is taken.

pub mod answer;
pub mod metrics;
pub mod request;
mod wire;

/// The media type OTLP/HTTP's binary encoding is sent as, and answered in.
pub const CONTENT_TYPE: &str = "application/x-protobuf";

/// A log record's severity: the numbers of the logs data model's
/// `SeverityNumber` (`logs.proto`) that syslog's eight priorities map to,
/// and the one for none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Severity {
    /// `SEVERITY_NUMBER_UNSPECIFIED`, 0: no severity said.
    #[default]
    Unspecified,
    /// `SEVERITY_NUMBER_DEBUG`, 5: syslog's `debug`.
    Debug,
    /// `SEVERITY_NUMBER_INFO`, 9: syslog's `info`.
    Info,
    /// `SEVERITY_NUMBER_INFO2`, 10: syslog's `notice`.
    Info2,
    /// `SEVERITY_NUMBER_WARN`, 13: syslog's `warning`.
    Warn,
    /// `SEVERITY_NUMBER_ERROR`, 17: syslog's `err`.
    Error,
    /// `SEVERITY_NUMBER_ERROR2`, 18: syslog's `crit`.
    Error2,
    /// `SEVERITY_NUMBER_ERROR3`, 19: syslog's `alert`.
    Error3,
    /// `SEVERITY_NUMBER_FATAL`, 21: syslog's `emerg`.
    Fatal,
}

impl Severity {
    /// Every severity, in the order of its number.
    pub const ALL: [Self; 9] = [
        Self::Unspecified,
        Self::Debug,
        Self::Info,
        Self::Info2,
        Self::Warn,
        Self::Error,
        Self::Error2,
        Self::Error3,
        Self::Fatal,
    ];

    /// The severity's `SeverityNumber`.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::Unspecified => 0,
            Self::Debug => 5,
            Self::Info => 9,
            Self::Info2 => 10,
            Self::Warn => 13,
            Self::Error => 17,
            Self::Error2 => 18,
            Self::Error3 => 19,
            Self::Fatal => 21,
        }
    }
}

/// A journal's priority (syslog's severity, 0 `emerg` to 7 `debug`) as the
/// logs data model maps it: its `SeverityNumber` by the syslog column of
/// the table "Appendix B: `SeverityNumber` example mappings", and its
/// keyword as the severity text, as that appendix's systemd-journald
/// section keeps it
/// (<https://opentelemetry.io/docs/specs/otel/logs/data-model-appendix/#appendix-b-severitynumber-example-mappings>).
/// A priority above 7 has no severity and no text.
#[must_use]
pub fn severity_of_priority(priority: u8) -> (Severity, &'static str) {
    // Syslog             SeverityNumber
    // Emergency (0)      FATAL (21)
    // Alert (1)          ERROR3 (19)
    // Critical (2)       ERROR2 (18)
    // Error (3)          ERROR (17)
    // Warning (4)        WARN (13)
    // Notice (5)         INFO2 (10)
    // Informational (6)  INFO (9)
    // Debug (7)          DEBUG (5)
    match priority {
        0 => (Severity::Fatal, "emerg"),
        1 => (Severity::Error3, "alert"),
        2 => (Severity::Error2, "crit"),
        3 => (Severity::Error, "err"),
        4 => (Severity::Warn, "warning"),
        5 => (Severity::Info2, "notice"),
        6 => (Severity::Info, "info"),
        7 => (Severity::Debug, "debug"),
        _ => (Severity::Unspecified, ""),
    }
}

/// A value a record carries, as its body or an attribute's (`AnyValue` of
/// `common.proto`): a journal's field that is UTF-8 is a string, any other
/// is bytes; a number of a security event's class (`crate::security`) is
/// an integer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Value {
    /// `string_value`, field 1.
    String(String),
    /// `int_value`, field 3: an `int64`, written as protocol buffers write
    /// one, a negative number in ten bytes.
    Int(i64),
    /// `bytes_value`, field 7.
    Bytes(Vec<u8>),
}

/// One log record (`LogRecord` of `logs.proto`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Record {
    /// When the event happened, in nanoseconds since the Unix epoch; 0 for
    /// unknown (`time_unix_nano`, field 1, `fixed64`).
    pub time_unix_nano: u64,
    /// When it was observed -- for an entry of the journal, when journald
    /// received it -- in nanoseconds since the Unix epoch
    /// (`observed_time_unix_nano`, field 11, `fixed64`).
    pub observed_time_unix_nano: u64,
    /// Its severity (`severity_number`, field 2).
    pub severity_number: Severity,
    /// Its severity as its source says it (`severity_text`, field 3).
    pub severity_text: String,
    /// What it says (`body`, field 5).
    pub body: Value,
    /// What else is known of it, in order (`attributes`, field 6).
    pub attributes: Vec<(String, Value)>,
}

/// An instrumentation scope (`InstrumentationScope` of `common.proto`): the
/// program that produced the records -- the shipper, for a journal.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Scope {
    /// Its name (`name`, field 1).
    pub name: String,
    /// Its version (`version`, field 2).
    pub version: String,
}

/// One export (`ExportLogsServiceRequest` of `logs_service.proto`) as the
/// shipper sends it: one resource, one scope, the records.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Request {
    /// The resource the records come from -- the machine -- by its
    /// attributes (`Resource.attributes`, field 1).
    pub resource: Vec<(String, Value)>,
    /// The scope that produced them.
    pub scope: Scope,
    /// The records, in order.
    pub records: Vec<Record>,
}

/// What a receiver answers an export with (`ExportLogsServiceResponse` of
/// `logs_service.proto`), by its `partial_success` (field 1). An answer
/// without one, empty bytes, accepted every record; one with a message
/// and no records rejected is a warning.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Answer {
    /// How many records the receiver rejected (`rejected_log_records`,
    /// field 1).
    pub rejected_log_records: u64,
    /// Why, in English, for a developer (`error_message`, field 2).
    pub error_message: String,
}

/// Why bytes are no request or answer the readers take. Each says where,
/// as the message it is in and the byte it begins at, counted from 0 at the
/// start of the input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The input ends inside a field.
    #[error("{within} ends inside {inside} begun at byte {at}")]
    Truncated {
        /// The message the field is in.
        within: &'static str,
        /// Where the cut part begins.
        at: usize,
        /// What it is: a varint, eight fixed bytes, four fixed bytes.
        inside: &'static str,
    },
    /// A varint is longer than ten bytes or 64 bits.
    #[error("{within} has a varint at byte {at} longer than ten bytes or 64 bits")]
    Overlong {
        /// The message the varint is in.
        within: &'static str,
        /// Where it begins.
        at: usize,
    },
    /// A length reaches past the end of the message it is in.
    #[error("{within} has a length of {length} bytes at byte {at}, where {remaining} remain")]
    Beyond {
        /// The message the length is in.
        within: &'static str,
        /// Where the length begins.
        at: usize,
        /// The length it says.
        length: u64,
        /// The bytes left in the message after it.
        remaining: usize,
    },
    /// A field's number is 0 or above 2^29 - 1, which protobuf does not
    /// allow.
    #[error("{within} has field number {number} at byte {at}, outside 1 to 536870911")]
    FieldNumber {
        /// The message the field is in.
        within: &'static str,
        /// Where its key begins.
        at: usize,
        /// The number.
        number: u64,
    },
    /// A field is a group's start or end (wire types 3 and 4), which proto3
    /// does not write.
    #[error(
        "{within} has a group at byte {at} (wire type {wire_type}), which proto3 does not write"
    )]
    Group {
        /// The message the field is in.
        within: &'static str,
        /// Where its key begins.
        at: usize,
        /// 3 or 4.
        wire_type: u64,
    },
    /// A field's wire type is 6 or 7, which protobuf does not define.
    #[error("{within} has wire type {wire_type} at byte {at}, which protobuf does not define")]
    UndefinedWireType {
        /// The message the field is in.
        within: &'static str,
        /// Where its key begins.
        at: usize,
        /// 6 or 7.
        wire_type: u64,
    },
    /// A known field has a wire type its schema does not give it.
    #[error("{within} has field {number} at byte {at} as {found}, where its schema has {expected}")]
    Mistyped {
        /// The message the field is in.
        within: &'static str,
        /// Where its key begins.
        at: usize,
        /// The field's number.
        number: u32,
        /// What it is on the wire.
        found: &'static str,
        /// What its schema says it is.
        expected: &'static str,
    },
    /// A string field's bytes are not UTF-8.
    #[error("{within} is not UTF-8 from byte {at}")]
    NotUtf8 {
        /// The field.
        within: &'static str,
        /// Where its first byte that is not UTF-8 is.
        at: usize,
    },
    /// A value is of a kind atomos does not send: a bool, a double, an
    /// array, a list of keys and values, a string by its index.
    #[error("{within} at byte {at} is {kind}, where atomos sends a string, an integer or bytes")]
    UnheldKind {
        /// The value: a record's body, an attribute's value.
        within: &'static str,
        /// Where the field of its kind begins.
        at: usize,
        /// The kind.
        kind: &'static str,
    },
    /// A record has no body, an attribute no value, or a data point no
    /// number.
    #[error("{within} at byte {at} holds no value")]
    Valueless {
        /// The record, the attribute or the data point.
        within: &'static str,
        /// Where it begins.
        at: usize,
    },
    /// A record's severity number is none that syslog's priorities map to.
    #[error(
        "a log record has severity number {number} at byte {at}, none that syslog's priorities \
         map to"
    )]
    UnheldSeverity {
        /// Where the field begins.
        at: usize,
        /// The number, as the varint carries it.
        number: u64,
    },
    /// A request has a second resource or scope, where the shipper writes
    /// one.
    #[error("the request has a second {what} at byte {at}, where the shipper writes one")]
    Second {
        /// The resource's logs, the scope's logs or a resource's scope's
        /// metrics.
        what: &'static str,
        /// Where the field begins.
        at: usize,
    },
    /// A metric holds neither a gauge nor a sum.
    #[error("a metric at byte {at} holds neither a gauge nor a sum")]
    Dataless {
        /// Where the metric begins.
        at: usize,
    },
    /// A metric is of a type atomos does not send: a histogram, an
    /// exponential histogram, a summary.
    #[error("a metric at byte {at} is {kind}, where atomos sends a gauge or a sum")]
    UnheldData {
        /// Where the field of its type begins.
        at: usize,
        /// The type.
        kind: &'static str,
    },
    /// A sum's aggregation temporality is other than cumulative, the one
    /// atomos sends -- absent, it is 0, unspecified.
    #[error(
        "a sum has aggregation temporality {number} at byte {at}, where atomos sends cumulative \
         (2)"
    )]
    UnheldTemporality {
        /// Where the field begins, or the sum where it has none.
        at: usize,
        /// The number, as the varint carries it.
        number: u64,
    },
    /// An answer says a negative number of records were rejected.
    #[error("the answer says {count} log records were rejected at byte {at}, a negative count")]
    NegativeCount {
        /// Where the field begins.
        at: usize,
        /// The count.
        count: i64,
    },
}

impl Value {
    /// How many bytes the value takes as an `AnyValue`, without its own key
    /// and length.
    fn len(&self) -> usize {
        match self {
            // AnyValue.string_value = 1; a member of a oneof is written
            // even when empty.
            Self::String(text) => wire::delimited_len(1, text.len()),
            // AnyValue.int_value = 3, an int64: its two's complement as a
            // varint.
            Self::Int(number) => wire::key_len(3) + wire::varint_len(number.cast_unsigned()),
            // AnyValue.bytes_value = 7.
            Self::Bytes(bytes) => wire::delimited_len(7, bytes.len()),
        }
    }

    /// The value appended as field `number`, an `AnyValue`.
    fn put(&self, out: &mut Vec<u8>, number: u32) {
        wire::put_delimited_head(out, number, self.len());
        match self {
            Self::String(text) => wire::put_delimited(out, 1, text.as_bytes()),
            Self::Int(number) => wire::put_varint_field(out, 3, number.cast_unsigned()),
            Self::Bytes(bytes) => wire::put_delimited(out, 7, bytes),
        }
    }
}

/// How many bytes an attribute takes as a `KeyValue`, without its own key
/// and length.
fn attribute_len(key: &str, value: &Value) -> usize {
    // KeyValue.key = 1, omitted when empty as proto3 omits it; KeyValue.value
    // = 2.
    text_len(1, key) + wire::delimited_len(2, value.len())
}

/// An attribute appended as field `number`, a `KeyValue`.
fn put_attribute(out: &mut Vec<u8>, number: u32, key: &str, value: &Value) {
    wire::put_delimited_head(out, number, attribute_len(key, value));
    put_text(out, 1, key);
    value.put(out, 2);
}

/// How many bytes `attributes` take, each as field `number`, a `KeyValue`
/// with its key and length.
fn attributes_len(number: u32, attributes: &[(String, Value)]) -> usize {
    attributes
        .iter()
        .map(|(key, value)| wire::delimited_len(number, attribute_len(key, value)))
        .sum()
}

/// `attributes` appended, each as field `number`, in order.
fn put_attributes(out: &mut Vec<u8>, number: u32, attributes: &[(String, Value)]) {
    for (key, value) in attributes {
        put_attribute(out, number, key, value);
    }
}

/// How many bytes a resource of `attributes` takes as `resource = 1` of a
/// `ResourceLogs` or `ResourceMetrics`, its key and length with it: none
/// where it has no attributes, as the shipper then leaves it unset.
fn resource_len(attributes: &[(String, Value)]) -> usize {
    match attributes_len(1, attributes) {
        0 => 0,
        len => wire::delimited_len(1, len),
    }
}

/// A resource of `attributes` appended as `resource = 1`, unless it has
/// none.
fn put_resource(out: &mut Vec<u8>, attributes: &[(String, Value)]) {
    let len = attributes_len(1, attributes);
    if len != 0 {
        // ResourceLogs.resource = 1, ResourceMetrics.resource = 1;
        // Resource.attributes = 1.
        wire::put_delimited_head(out, 1, len);
        put_attributes(out, 1, attributes);
    }
}

/// How many bytes a string field `number` takes, none when it is empty.
fn text_len(number: u32, text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        wire::delimited_len(number, text.len())
    }
}

/// A string appended as field `number`, unless it is empty.
fn put_text(out: &mut Vec<u8>, number: u32, text: &str) {
    if !text.is_empty() {
        wire::put_delimited(out, number, text.as_bytes());
    }
}

/// How many bytes a `fixed64` field `number` takes, none when it is 0.
fn fixed64_len(number: u32, value: u64) -> usize {
    if value == 0 {
        0
    } else {
        wire::key_len(number) + 8
    }
}

/// A `fixed64` appended as field `number`, unless it is 0.
fn put_fixed64(out: &mut Vec<u8>, number: u32, value: u64) {
    if value != 0 {
        wire::put_fixed64(out, number, value);
    }
}

impl Scope {
    /// How many bytes the scope takes as `scope = 1` of a `ScopeLogs` or
    /// `ScopeMetrics`, its key and length with it: none where its name and
    /// version are empty, as the shipper then leaves it unset.
    fn len(&self) -> usize {
        match self.inner_len() {
            0 => 0,
            len => wire::delimited_len(1, len),
        }
    }

    /// How many bytes the `InstrumentationScope` takes, without its key
    /// and length.
    fn inner_len(&self) -> usize {
        text_len(1, &self.name) + text_len(2, &self.version)
    }

    /// The scope appended as `scope = 1`, unless it is empty.
    fn put(&self, out: &mut Vec<u8>) {
        let len = self.inner_len();
        if len != 0 {
            // ScopeLogs.scope = 1, ScopeMetrics.scope = 1;
            // InstrumentationScope.name = 1, .version = 2.
            wire::put_delimited_head(out, 1, len);
            put_text(out, 1, &self.name);
            put_text(out, 2, &self.version);
        }
    }
}

impl Record {
    /// How many bytes the record takes in a request: its key, its length
    /// and the `LogRecord`. What a batcher adds up to stay under a bound;
    /// the lengths of the scope's and the resource's logs around the
    /// records grow by a byte now and then as records are added, which
    /// [`Request::written_len`] counts.
    #[must_use]
    pub fn written_len(&self) -> usize {
        // ScopeLogs.log_records = 2.
        wire::delimited_len(2, self.len())
    }

    /// How many bytes the `LogRecord` takes, without its key and length.
    fn len(&self) -> usize {
        let severity = match self.severity_number.number() {
            0 => 0,
            number => wire::key_len(2) + wire::varint_len(u64::from(number)),
        };
        fixed64_len(1, self.time_unix_nano)
            + severity
            + text_len(3, &self.severity_text)
            + wire::delimited_len(5, self.body.len())
            + attributes_len(6, &self.attributes)
            + fixed64_len(11, self.observed_time_unix_nano)
    }

    /// The record appended as a `LogRecord`, its fields in the order of
    /// their numbers as protobuf's own writers write them.
    fn put(&self, out: &mut Vec<u8>) {
        wire::put_delimited_head(out, 2, self.len());
        // LogRecord.time_unix_nano = 1.
        put_fixed64(out, 1, self.time_unix_nano);
        // LogRecord.severity_number = 2, omitted when unspecified.
        let severity = self.severity_number.number();
        if severity != 0 {
            wire::put_varint_field(out, 2, u64::from(severity));
        }
        // LogRecord.severity_text = 3.
        put_text(out, 3, &self.severity_text);
        // LogRecord.body = 5.
        self.body.put(out, 5);
        // LogRecord.attributes = 6.
        put_attributes(out, 6, &self.attributes);
        // LogRecord.observed_time_unix_nano = 11.
        put_fixed64(out, 11, self.observed_time_unix_nano);
    }
}

impl Request {
    /// The request in protobuf's binary encoding: the body of a `POST` to
    /// `/v1/logs` with `Content-Type: application/x-protobuf`.
    #[must_use]
    pub fn written(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.written_len());
        // ExportLogsServiceRequest.resource_logs = 1.
        wire::put_delimited_head(&mut out, 1, self.resource_logs_len());
        // ResourceLogs.resource = 1.
        put_resource(&mut out, &self.resource);
        // ResourceLogs.scope_logs = 2.
        wire::put_delimited_head(&mut out, 2, self.scope_logs_len());
        // ScopeLogs.scope = 1.
        self.scope.put(&mut out);
        for record in &self.records {
            record.put(&mut out);
        }
        out
    }

    /// How many bytes [`Request::written`] gives, counted without writing.
    #[must_use]
    pub fn written_len(&self) -> usize {
        wire::delimited_len(1, self.resource_logs_len())
    }

    /// How many bytes the `ResourceLogs` takes, without its key and length.
    fn resource_logs_len(&self) -> usize {
        resource_len(&self.resource) + wire::delimited_len(2, self.scope_logs_len())
    }

    /// How many bytes the `ScopeLogs` takes, without its key and length.
    fn scope_logs_len(&self) -> usize {
        self.scope.len() + self.records.iter().map(Record::written_len).sum::<usize>()
    }
}

#[cfg(test)]
mod tests {

    use super::{Record, Request, Scope, Severity, Value, severity_of_priority};

    /// A small request: every field the shipper writes, once.
    fn small() -> Request {
        Request {
            resource: vec![("host.name".to_owned(), Value::String("gw".to_owned()))],
            scope: Scope {
                name: "atomos-node".to_owned(),
                version: "1".to_owned(),
            },
            records: vec![Record {
                time_unix_nano: 0x0102_0304_0506_0708,
                observed_time_unix_nano: 0x1112_1314_1516_1718,
                severity_number: Severity::Info,
                severity_text: "info".to_owned(),
                body: Value::String("hi".to_owned()),
                attributes: vec![
                    ("_PID".to_owned(), Value::String("1".to_owned())),
                    ("raw".to_owned(), Value::Bytes(vec![0xff])),
                ],
            }],
        }
    }

    #[test]
    fn every_priority_maps_as_the_data_model_table_says() {
        assert_eq!(severity_of_priority(0), (Severity::Fatal, "emerg"));
        assert_eq!(severity_of_priority(1), (Severity::Error3, "alert"));
        assert_eq!(severity_of_priority(2), (Severity::Error2, "crit"));
        assert_eq!(severity_of_priority(3), (Severity::Error, "err"));
        assert_eq!(severity_of_priority(4), (Severity::Warn, "warning"));
        assert_eq!(severity_of_priority(5), (Severity::Info2, "notice"));
        assert_eq!(severity_of_priority(6), (Severity::Info, "info"));
        assert_eq!(severity_of_priority(7), (Severity::Debug, "debug"));
        let numbers: Vec<u8> = (0..8)
            .map(|priority| severity_of_priority(priority).0.number())
            .collect();
        assert_eq!(numbers, [21, 19, 18, 17, 13, 10, 9, 5]);
    }

    #[test]
    fn a_priority_above_seven_has_no_severity() {
        assert_eq!(severity_of_priority(8), (Severity::Unspecified, ""));
        assert_eq!(severity_of_priority(u8::MAX), (Severity::Unspecified, ""));
        assert_eq!(Severity::default().number(), 0);
        let numbers: Vec<u8> = Severity::ALL
            .iter()
            .map(|severity| severity.number())
            .collect();
        assert_eq!(numbers, [0, 5, 9, 10, 13, 17, 18, 19, 21]);
    }

    #[test]
    fn a_small_request_is_written_byte_for_byte() {
        // Derived by hand from the encoding guide: a key is (number << 3) |
        // wire type, 0x0a field 1 length-delimited, 0x12 field 2, 0x09
        // field 1 fixed64, 0x59 field 11 fixed64; a length is the varint
        // of the bytes that follow.
        let expected: &[u8] = &[
            0x0a, 0x64, // ExportLogsServiceRequest.resource_logs = 1, 100 bytes
            0x0a, 0x13, // ResourceLogs.resource = 1, 19 bytes
            0x0a, 0x11, // Resource.attributes = 1, 17 bytes
            0x0a, 0x09, b'h', b'o', b's', b't', b'.', b'n', b'a', b'm', b'e', // key = 1
            0x12, 0x04, 0x0a, 0x02, b'g', b'w', // value = 2: string_value = 1
            0x12, 0x4d, // ResourceLogs.scope_logs = 2, 77 bytes
            0x0a, 0x10, // ScopeLogs.scope = 1, 16 bytes
            0x0a, 0x0b, b'a', b't', b'o', b'm', b'o', b's', b'-', b'n', b'o', b'd',
            b'e', // name
            0x12, 0x01, b'1', // version = 2
            0x12, 0x39, // ScopeLogs.log_records = 2, 57 bytes
            0x09, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, // time_unix_nano = 1, LE
            0x10, 0x09, // severity_number = 2: INFO, 9
            0x1a, 0x04, b'i', b'n', b'f', b'o', // severity_text = 3
            0x2a, 0x04, 0x0a, 0x02, b'h', b'i', // body = 5: string_value = 1
            0x32, 0x0b, // attributes = 6, 11 bytes
            0x0a, 0x04, b'_', b'P', b'I', b'D', // key = 1
            0x12, 0x03, 0x0a, 0x01, b'1', // value = 2: string_value = 1
            0x32, 0x0a, // attributes = 6, 10 bytes
            0x0a, 0x03, b'r', b'a', b'w', // key = 1
            0x12, 0x03, 0x3a, 0x01, 0xff, // value = 2: bytes_value = 7 (0x3a)
            0x59, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11, // observed = 11, LE
        ];
        let request = small();
        assert_eq!(request.written(), expected);
        assert_eq!(request.written_len(), expected.len());
        assert_eq!(request.records[0].written_len(), 2 + 0x39);
    }

    #[test]
    fn what_proto3_omits_is_not_written() {
        // An empty request is one resource's logs holding one empty scope's
        // logs: no resource, no scope, no records.
        assert_eq!(Request::default().written(), [0x0a, 0x02, 0x12, 0x00]);
        // A record with nothing but an empty body: no times, no severity,
        // no text -- and the body's string, a member of a oneof, written
        // although empty.
        let request = Request {
            records: vec![Record {
                time_unix_nano: 0,
                observed_time_unix_nano: 0,
                severity_number: Severity::Unspecified,
                severity_text: String::new(),
                body: Value::String(String::new()),
                attributes: vec![(String::new(), Value::Bytes(Vec::new()))],
            }],
            ..Request::default()
        };
        let expected = [
            0x0a, 0x0e, 0x12, 0x0c, 0x12, 0x0a, // the request, the scope's logs, a record
            0x2a, 0x02, 0x0a, 0x00, // body = 5: string_value = 1, empty
            0x32, 0x04, 0x12, 0x02, 0x3a, 0x00, // an attribute: no key, empty bytes
        ];
        assert_eq!(request.written(), expected);
        assert_eq!(request.written_len(), expected.len());
    }
}
