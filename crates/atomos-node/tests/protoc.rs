// SPDX-License-Identifier: Apache-2.0

//! The OpenTelemetry requests atomos-node writes, held to Google's own
//! protobuf runtime: Debian's `protoc` (`protobuf-compiler`), given
//! opentelemetry-proto's own schema, decodes each request field by field
//! as the shipper's model says it, encodes that text again to exactly the
//! bytes the shipper wrote, and reads the bytes without a schema to the
//! same numbers -- over the requests of logs of journald's own files and
//! one made of every edge the writer of logs has: no field, every severity,
//! the largest times, integers at an int64's edges, text that is not ASCII
//! and bytes that are not UTF-8; and over a request of metrics made of every
//! edge its writer has: no field, a gauge, both sums and a histogram, the
//! extreme integers, NaN, both infinities and both zeros, the largest times,
//! a histogram's sum said as 0 and not said, its buckets and bounds none and
//! many, text that is not ASCII, no attributes and many.
//!
//! The schema is `collector/logs/v1/logs_service.proto`,
//! `logs/v1/logs.proto`, `collector/metrics/v1/metrics_service.proto`,
//! `metrics/v1/metrics.proto`, `common/v1/common.proto` and
//! `resource/v1/resource.proto` of
//! <https://github.com/open-telemetry/opentelemetry-proto> at the tag
//! `v1.12.0` (commit `ecc4a208ffff407fe3d29740ae7cc7f998e4a9d0`), unchanged
//! (Apache-2.0), each checked against the Git object it is there when it
//! was taken; `SHA256SUMS` beside them holds them to that, before protoc
//! reads them. The writer's field numbers are its own reading of those
//! files; the oracle's are protoc's, so that the two share nothing.

mod common;

use std::io::Write as _;
use std::process::Stdio;

use atomos_journal::directory::file::File;
use atomos_node::otlp::metrics::{
    self, Data, DataPoint, HistogramDataPoint, Metric, Number, Resource,
};
use atomos_node::otlp::{Record, Request, Scope, Severity, Value};
use atomos_node::records::{self, Machine};
use atomos_testkit::journal_files::{ARCHIVED, UNSEALED, WIDE};

/// Where the schema is: protoc's import path.
const SCHEMA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/opentelemetry-proto"
);

/// A signal's export as protoc knows it.
#[derive(Clone, Copy)]
struct Service {
    /// The file that defines its request, under [`SCHEMA`].
    file: &'static str,
    /// Its request's message, by its full name.
    request: &'static str,
}

/// The export of logs.
const LOGS: Service = Service {
    file: "opentelemetry/proto/collector/logs/v1/logs_service.proto",
    request: "opentelemetry.proto.collector.logs.v1.ExportLogsServiceRequest",
};

/// The export of metrics.
const METRICS: Service = Service {
    file: "opentelemetry/proto/collector/metrics/v1/metrics_service.proto",
    request: "opentelemetry.proto.collector.metrics.v1.ExportMetricsServiceRequest",
};

/// The schema's files held to `SHA256SUMS`: every file it names is the one
/// opentelemetry-proto published, and every `.proto` beside them is named.
fn pinned() {
    let sums = std::fs::read_to_string(format!("{SCHEMA}/SHA256SUMS")).expect("SHA256SUMS");
    let mut named = Vec::new();
    for line in sums.lines() {
        let (hash, name) = line
            .split_once("  ")
            .unwrap_or_else(|| panic!("not a line of SHA256SUMS: {line}"));
        let bytes = std::fs::read(format!("{SCHEMA}/{name}"))
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        assert_eq!(
            common::sha256(&bytes),
            hash,
            "{name} is not the file opentelemetry-proto published"
        );
        named.push(name.to_owned());
    }
    named.sort();
    let mut found = Vec::new();
    let mut directories = vec![std::path::PathBuf::from(SCHEMA)];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).expect("the schema's directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                directories.push(path);
            } else if path
                .extension()
                .is_some_and(|extension| extension == "proto")
            {
                let relative = path.strip_prefix(SCHEMA).expect("under the schema");
                found.push(relative.to_string_lossy().into_owned());
            }
        }
    }
    found.sort();
    assert_eq!(found, named, "every file of the schema is pinned");
}

#[test]
fn the_schema_is_the_one_opentelemetry_proto_published() {
    pinned();
}

/// What protoc writes, run with `arguments` and given `input`, after the
/// schema is held to its pins.
///
/// # Panics
///
/// Where protoc is not there, or fails.
fn protoc(arguments: &[&str], input: &[u8]) -> Vec<u8> {
    pinned();
    let mut child = atomos_testkit::run::command("protoc")
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| {
            panic!(
                "protoc (is protobuf-compiler installed?): {}",
                atomos_error::said(&error)
            )
        });
    let mut stdin = child.stdin.take().expect("its input");
    let input = input.to_vec();
    let writing = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output().expect("protoc ran");
    writing
        .join()
        .expect("the input written")
        .expect("protoc took its input");
    assert!(
        output.status.success(),
        "protoc {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// A request's bytes decoded by the schema of `service`, as protobuf's
/// text format.
fn decoded(service: Service, written: &[u8]) -> Vec<u8> {
    protoc(
        &[
            &format!("--proto_path={SCHEMA}"),
            &format!("--decode={}", service.request),
            service.file,
        ],
        written,
    )
}

/// The text format encoded by the schema of `service`.
fn encoded(service: Service, text: &[u8]) -> Vec<u8> {
    protoc(
        &[
            &format!("--proto_path={SCHEMA}"),
            &format!("--encode={}", service.request),
            service.file,
        ],
        text,
    )
}

/// One field of protobuf's text format: a scalar, its bytes as the text
/// says them -- a string's unescaped -- or a message of fields.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Scalar(Vec<u8>),
    Message(Vec<(String, Item)>),
}

/// A quoted string of the text format, its escapes undone: `\n`, `\r`,
/// `\t`, `\"`, `\'`, `\\`, `\` and up to three octal digits, `\x` and up
/// to two hexadecimal ones -- what protobuf's `CEscape` writes.
fn unescaped(quoted: &[u8]) -> Vec<u8> {
    assert!(
        quoted.len() >= 2 && quoted.starts_with(b"\"") && quoted.ends_with(b"\""),
        "not a quoted string: {}",
        String::from_utf8_lossy(quoted)
    );
    let inner = &quoted[1..quoted.len() - 1];
    let mut out = Vec::with_capacity(inner.len());
    let mut at = 0;
    while at < inner.len() {
        if inner[at] != b'\\' {
            out.push(inner[at]);
            at += 1;
            continue;
        }
        let escape = inner[at + 1];
        at += 2;
        match escape {
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'"' | b'\'' | b'\\' => out.push(escape),
            b'0'..=b'7' => {
                let mut value = u32::from(escape - b'0');
                for _ in 0..2 {
                    match inner.get(at) {
                        Some(digit @ b'0'..=b'7') => {
                            value = value * 8 + u32::from(digit - b'0');
                            at += 1;
                        }
                        _ => break,
                    }
                }
                out.push(u8::try_from(value).expect("an octal escape of one byte"));
            }
            b'x' => {
                let mut value = 0u32;
                for _ in 0..2 {
                    match inner
                        .get(at)
                        .and_then(|digit| char::from(*digit).to_digit(16))
                    {
                        Some(digit) => {
                            value = value * 16 + digit;
                            at += 1;
                        }
                        None => break,
                    }
                }
                out.push(u8::try_from(value).expect("a hexadecimal escape of one byte"));
            }
            other => panic!("an escape protobuf does not write: \\{}", char::from(other)),
        }
    }
    out
}

/// Protobuf's text format as protoc writes it, a field to a line: `name {`
/// opens a message, `}` closes it, `name: value` is a scalar.
fn parsed(text: &[u8]) -> Vec<(String, Item)> {
    let mut open: Vec<(String, Vec<(String, Item)>)> = vec![(String::new(), Vec::new())];
    for line in text.split(|byte| *byte == b'\n') {
        let line = line.trim_ascii();
        if line.is_empty() {
            continue;
        }
        if line == b"}" {
            let (name, fields) = open.pop().expect("a message to close");
            open.last_mut()
                .expect("a message around it")
                .1
                .push((name, Item::Message(fields)));
        } else if let Some(name) = line.strip_suffix(b" {") {
            open.push((String::from_utf8_lossy(name).into_owned(), Vec::new()));
        } else {
            let at = line
                .windows(2)
                .position(|pair| pair == b": ")
                .unwrap_or_else(|| panic!("not a field: {}", String::from_utf8_lossy(line)));
            let value = &line[at + 2..];
            let value = if value.starts_with(b"\"") {
                unescaped(value)
            } else {
                value.to_vec()
            };
            open.last_mut().expect("a message").1.push((
                String::from_utf8_lossy(&line[..at]).into_owned(),
                Item::Scalar(value),
            ));
        }
    }
    assert_eq!(open.len(), 1, "every message closed");
    open.pop().expect("the request").1
}

fn scalar(name: &str, value: impl AsRef<[u8]>) -> (String, Item) {
    (name.to_owned(), Item::Scalar(value.as_ref().to_vec()))
}

fn message(name: &str, fields: Vec<(String, Item)>) -> (String, Item) {
    (name.to_owned(), Item::Message(fields))
}

/// `AnyValue` as the schema names its members.
fn any(name: &str, value: &Value) -> (String, Item) {
    message(
        name,
        vec![match value {
            Value::String(text) => scalar("string_value", text),
            // protoc's text format writes an int64 in decimal.
            Value::Int(number) => scalar("int_value", number.to_string()),
            Value::Bytes(bytes) => scalar("bytes_value", bytes),
        }],
    )
}

/// A `KeyValue`: a key, where it is not empty, and its value.
fn key_value(name: &str, (key, value): &(String, Value)) -> (String, Item) {
    let mut fields = Vec::new();
    if !key.is_empty() {
        fields.push(scalar("key", key));
    }
    fields.push(any("value", value));
    message(name, fields)
}

/// The severity's name in the schema's `SeverityNumber`.
fn severity_name(severity: Severity) -> String {
    format!("SEVERITY_NUMBER_{severity:?}").to_uppercase()
}

/// A record as protoc names it: its fields by number, those proto3 omits
/// -- a zero, an empty text -- left out, the body always there, a member
/// of a `oneof`.
fn record_named(record: &Record) -> (String, Item) {
    let mut fields = Vec::new();
    if record.time_unix_nano != 0 {
        fields.push(scalar("time_unix_nano", record.time_unix_nano.to_string()));
    }
    if record.severity_number != Severity::Unspecified {
        fields.push(scalar(
            "severity_number",
            severity_name(record.severity_number),
        ));
    }
    if !record.severity_text.is_empty() {
        fields.push(scalar("severity_text", &record.severity_text));
    }
    fields.push(any("body", &record.body));
    for attribute in &record.attributes {
        fields.push(key_value("attributes", attribute));
    }
    if record.observed_time_unix_nano != 0 {
        fields.push(scalar(
            "observed_time_unix_nano",
            record.observed_time_unix_nano.to_string(),
        ));
    }
    message("log_records", fields)
}

/// A resource as protoc names it: there where it has attributes, the
/// shipper leaving it unset otherwise.
fn resource_named(attributes: &[(String, Value)]) -> Option<(String, Item)> {
    (!attributes.is_empty()).then(|| {
        message(
            "resource",
            attributes
                .iter()
                .map(|attribute| key_value("attributes", attribute))
                .collect(),
        )
    })
}

/// A scope as protoc names it: there where it has a name or a version.
fn scope_named(scope: &Scope) -> Option<(String, Item)> {
    let mut fields = Vec::new();
    if !scope.name.is_empty() {
        fields.push(scalar("name", &scope.name));
    }
    if !scope.version.is_empty() {
        fields.push(scalar("version", &scope.version));
    }
    (!fields.is_empty()).then(|| message("scope", fields))
}

/// The request of logs as protoc names it, field by field, from the
/// shipper's own model of it.
fn logs_named(request: &Request) -> Vec<(String, Item)> {
    let mut resource_logs = Vec::from_iter(resource_named(&request.resource));
    let mut scope_logs = Vec::from_iter(scope_named(&request.scope));
    scope_logs.extend(request.records.iter().map(record_named));
    resource_logs.push(message("scope_logs", scope_logs));
    vec![message("resource_logs", resource_logs)]
}

/// The fields of the metrics' messages that are doubles.
const DOUBLES: [&str; 3] = ["as_double", "sum", "explicit_bounds"];

/// A double as the oracle compares it: its bits, in hexadecimal, as
/// protoc's raw decoding writes eight fixed bytes.
fn double_named(value: f64) -> String {
    fixed64_raw(value.to_bits())
}

/// The fields with every double protoc wrote as text -- a data point's
/// `as_double`, a histogram's `sum` and `explicit_bounds`: the shortest
/// decimal that reads back as the same double, `nan`, `inf`, `-inf`, `-0`
/// -- read back and given by its bits, as [`double_named`] gives the
/// model's.
fn doubles_as_bits(fields: Vec<(String, Item)>) -> Vec<(String, Item)> {
    fields
        .into_iter()
        .map(|(name, item)| match item {
            Item::Message(inner) => (name, Item::Message(doubles_as_bits(inner))),
            Item::Scalar(text) if DOUBLES.contains(&name.as_str()) => {
                let text = String::from_utf8_lossy(&text).into_owned();
                let value = text
                    .parse::<f64>()
                    .unwrap_or_else(|_| panic!("not a double: {text}"));
                (name, Item::Scalar(double_named(value).into_bytes()))
            }
            scalar @ Item::Scalar(_) => (name, scalar),
        })
        .collect()
}

/// A data point as protoc names it: its time, where it is not 0, its
/// value, a member of a `oneof`, always, and its attributes.
fn data_point_named(data_point: &DataPoint) -> (String, Item) {
    let mut fields = Vec::new();
    if data_point.time_unix_nano != 0 {
        fields.push(scalar(
            "time_unix_nano",
            data_point.time_unix_nano.to_string(),
        ));
    }
    fields.push(match data_point.value {
        Number::Double(value) => scalar("as_double", double_named(value)),
        Number::Int(value) => scalar("as_int", value.to_string()),
    });
    fields.extend(
        data_point
            .attributes
            .iter()
            .map(|attribute| key_value("attributes", attribute)),
    );
    message("data_points", fields)
}

/// A histogram's data point as protoc names it: its time and count where
/// they are not 0, its sum where it is said, each bucket's count and each
/// bound, and its attributes.
fn histogram_data_point_named(data_point: &HistogramDataPoint) -> (String, Item) {
    let mut fields = Vec::new();
    for (name, value) in [
        ("time_unix_nano", data_point.time_unix_nano),
        ("count", data_point.count),
    ] {
        if value != 0 {
            fields.push(scalar(name, value.to_string()));
        }
    }
    fields.extend(data_point.sum.map(|sum| scalar("sum", double_named(sum))));
    fields.extend(
        data_point
            .bucket_counts
            .iter()
            .map(|count| scalar("bucket_counts", count.to_string())),
    );
    fields.extend(
        data_point
            .explicit_bounds
            .iter()
            .map(|bound| scalar("explicit_bounds", double_named(*bound))),
    );
    fields.extend(
        data_point
            .attributes
            .iter()
            .map(|attribute| key_value("attributes", attribute)),
    );
    message("data_points", fields)
}

/// A metric as protoc names it: its texts, where they are not empty, its
/// gauge, sum or histogram, a member of a `oneof`, always, and its
/// metadata.
fn metric_named(metric: &Metric) -> (String, Item) {
    let mut fields = Vec::new();
    for (name, text) in [
        ("name", &metric.name),
        ("description", &metric.description),
        ("unit", &metric.unit),
    ] {
        if !text.is_empty() {
            fields.push(scalar(name, text));
        }
    }
    fields.push(match &metric.data {
        Data::Gauge(data_points) => {
            message("gauge", data_points.iter().map(data_point_named).collect())
        }
        Data::Sum {
            monotonic,
            data_points,
        } => {
            let mut sum: Vec<_> = data_points.iter().map(data_point_named).collect();
            sum.push(scalar(
                "aggregation_temporality",
                "AGGREGATION_TEMPORALITY_CUMULATIVE",
            ));
            if *monotonic {
                sum.push(scalar("is_monotonic", "true"));
            }
            message("sum", sum)
        }
        Data::Histogram(data_points) => {
            let mut histogram: Vec<_> =
                data_points.iter().map(histogram_data_point_named).collect();
            histogram.push(scalar(
                "aggregation_temporality",
                "AGGREGATION_TEMPORALITY_CUMULATIVE",
            ));
            message("histogram", histogram)
        }
    });
    fields.extend(
        metric
            .metadata
            .iter()
            .map(|attribute| key_value("metadata", attribute)),
    );
    message("metrics", fields)
}

/// The request of metrics as protoc names it, field by field, from the
/// shipper's own model of it.
fn metrics_named(request: &metrics::Request) -> Vec<(String, Item)> {
    request
        .resources
        .iter()
        .map(|resource| {
            let mut resource_metrics = Vec::from_iter(resource_named(&resource.attributes));
            let mut scope_metrics = Vec::from_iter(scope_named(&resource.scope));
            scope_metrics.extend(resource.metrics.iter().map(metric_named));
            resource_metrics.push(message("scope_metrics", scope_metrics));
            message("resource_metrics", resource_metrics)
        })
        .collect()
}

/// The fields named `name` of `fields`.
fn all<'a>(fields: &'a [(String, Item)], name: &str) -> Vec<&'a Item> {
    fields
        .iter()
        .filter(|(field, _)| field == name)
        .map(|(_, item)| item)
        .collect()
}

/// The one message named `name` of `fields`.
fn one<'a>(fields: &'a [(String, Item)], name: &str) -> &'a [(String, Item)] {
    match all(fields, name).as_slice() {
        [Item::Message(inner)] => inner,
        other => panic!("not one message {name}: {other:?}"),
    }
}

/// The messages named `name` of `fields`, as protoc's raw decoding gives
/// them: an empty one is empty bytes, which nothing tells from an empty
/// string without a schema.
fn messages<'a>(fields: &'a [(String, Item)], name: &str) -> Vec<&'a [(String, Item)]> {
    all(fields, name)
        .into_iter()
        .map(|item| match item {
            Item::Message(inner) => inner.as_slice(),
            Item::Scalar(bytes) if bytes.is_empty() => &[],
            Item::Scalar(bytes) => panic!(
                "field {name} not read as a message: {}",
                String::from_utf8_lossy(bytes)
            ),
        })
        .collect()
}

/// The scalars named `name` of `fields`, as text.
fn scalars(fields: &[(String, Item)], name: &str) -> Vec<String> {
    all(fields, name)
        .into_iter()
        .map(|item| match item {
            Item::Scalar(bytes) => String::from_utf8_lossy(bytes).into_owned(),
            Item::Message(_) => panic!("field {name} a message"),
        })
        .collect()
}

/// Eight fixed bytes as protoc's raw decoding writes them.
fn fixed64_raw(value: u64) -> String {
    format!("0x{value:016x}")
}

/// The requests of logs the oracle holds: those of journald's own files, as
/// the shipper makes them, and one of every edge the writer has.
fn logs_requests() -> Vec<(&'static str, Request)> {
    let machine = Machine {
        name: "desk".to_owned(),
        id: "0123456789abcdef0123456789abcdef".to_owned(),
    };
    let mut requests: Vec<(&str, Request)> = [
        ("archived", ARCHIVED),
        ("unsealed", UNSEALED),
        ("wide", WIDE),
    ]
    .into_iter()
    .map(|(name, bytes)| {
        let mut file = File::open(bytes).expect("a journal");
        let entries: Vec<_> = (0..file.entries())
            .map(|index| file.entry(index).expect("an entry"))
            .collect();
        assert!(!entries.is_empty(), "{name} holds entries");
        (name, records::request(&machine, &entries))
    })
    .collect();
    let edges = Severity::ALL
        .iter()
        .enumerate()
        .map(|(at, severity)| Record {
            time_unix_nano: if at == 0 {
                0
            } else {
                u64::MAX - u64::try_from(at).expect("small")
            },
            observed_time_unix_nano: if at == 1 { 0 } else { 1 << at },
            severity_number: *severity,
            severity_text: if at == 2 {
                String::new()
            } else {
                format!("{severity:?} \u{e9}\u{1f600}\t\"quoted\"\\")
            },
            body: if at % 2 == 0 {
                Value::Bytes(vec![
                    0x00,
                    0xff,
                    0x80,
                    b'\n',
                    b'"',
                    b'\\',
                    0x7f,
                    u8::try_from(at).expect("a byte"),
                ])
            } else {
                Value::String(String::new())
            },
            attributes: vec![
                (String::new(), Value::Bytes(Vec::new())),
                ("_PID".to_owned(), Value::String(at.to_string())),
                (
                    "raw\u{e9}".to_owned(),
                    Value::Bytes(vec![0xc3, 0x28, 0x5c, 0x30]),
                ),
                // An integer at each of an int64's edges, and a class's
                // number as a security event carries it.
                (
                    "ocsf.class_uid".to_owned(),
                    Value::Int([i64::MIN, -1, 0, 1, 3002, i64::MAX][at % 6]),
                ),
            ],
        })
        .collect();
    requests.push((
        "edges",
        Request {
            resource: vec![("host.name".to_owned(), Value::String("gw".to_owned()))],
            scope: Scope {
                name: "atomos-node".to_owned(),
                version: String::new(),
            },
            records: edges,
        },
    ));
    requests.push(("empty", Request::default()));
    requests
}

/// Many attributes: an empty key and empty bytes, text that is not ASCII
/// and needs escaping, bytes that are not UTF-8.
fn many_attributes() -> Vec<(String, Value)> {
    vec![
        (String::new(), Value::Bytes(Vec::new())),
        (
            "device\u{e9}".to_owned(),
            Value::String("sda \u{1f600}\t\"quoted\"\\".to_owned()),
        ),
        (
            "raw".to_owned(),
            Value::Bytes(vec![0xc3, 0x28, 0x00, 0xff, 0x5c, 0x30]),
        ),
    ]
}

/// A data point of every edge of a value -- 0, the extreme integers, both
/// zeros, NaN, both infinities, the largest double, the least normal and
/// subnormal ones, one no binary fraction holds -- with no time, the
/// largest and others, and no attributes, one and many.
fn edge_data_points() -> Vec<DataPoint> {
    let values = [
        Number::Int(0),
        Number::Int(i64::MIN),
        Number::Int(i64::MAX),
        Number::Int(-1),
        Number::Double(0.0),
        Number::Double(-0.0),
        Number::Double(f64::NAN),
        Number::Double(f64::INFINITY),
        Number::Double(f64::NEG_INFINITY),
        Number::Double(f64::MAX),
        Number::Double(f64::MIN_POSITIVE),
        // The least subnormal.
        Number::Double(f64::from_bits(1)),
        Number::Double(0.1),
    ];
    values
        .into_iter()
        .enumerate()
        .map(|(at, value)| DataPoint {
            attributes: match at % 3 {
                0 => Vec::new(),
                1 => vec![("cpu".to_owned(), Value::String(at.to_string()))],
                _ => many_attributes(),
            },
            time_unix_nano: match at {
                0 => 0,
                1 => u64::MAX,
                _ => (1 << 60) + u64::try_from(at).expect("small"),
            },
            value,
        })
        .collect()
}

/// A histogram's data point of every edge: none of its fields; a sum said
/// as 0 and as -0, NaN and both infinities, the largest counts and times,
/// no bucket and many, bounds of every edge of a double, no attributes and
/// many.
fn edge_histogram_data_points() -> Vec<HistogramDataPoint> {
    let bounds = vec![
        f64::NEG_INFINITY,
        -0.0,
        0.0,
        f64::from_bits(1),
        0.1,
        1e6,
        f64::MAX,
        f64::INFINITY,
        f64::NAN,
    ];
    let sums = [
        None,
        Some(0.0),
        Some(-0.0),
        Some(f64::NAN),
        Some(f64::INFINITY),
        Some(f64::NEG_INFINITY),
        Some(7.25),
    ];
    let every = HistogramDataPoint {
        attributes: Vec::new(),
        time_unix_nano: 1,
        count: 1,
        sum: Some(1.0),
        bucket_counts: vec![0, 1],
        explicit_bounds: bounds.clone(),
    };
    sums.into_iter()
        .enumerate()
        .map(|(at, sum)| HistogramDataPoint {
            attributes: match at % 3 {
                0 => Vec::new(),
                1 => vec![("route".to_owned(), Value::String("/\u{e9}".to_owned()))],
                _ => many_attributes(),
            },
            time_unix_nano: match at {
                0 => 0,
                1 => u64::MAX,
                _ => (1 << 60) + u64::try_from(at).expect("small"),
            },
            count: match at {
                0 => 0,
                1 => u64::MAX,
                _ => u64::try_from(at).expect("small"),
            },
            sum,
            bucket_counts: match at {
                0 => Vec::new(),
                1 => vec![u64::MAX; 10],
                _ => (0..u64::try_from(at).expect("small")).collect(),
            },
            explicit_bounds: bounds[..at].to_vec(),
        })
        .chain([every])
        .collect()
}

/// The requests of metrics the oracle holds: one of every edge the writer
/// has, and the empty one.
fn metrics_requests() -> Vec<(&'static str, metrics::Request)> {
    let data_points = edge_data_points();
    let edges = vec![
        // No field: no texts, an empty gauge, no metadata.
        Metric {
            name: String::new(),
            description: String::new(),
            unit: String::new(),
            data: Data::Gauge(Vec::new()),
            metadata: Vec::new(),
        },
        Metric {
            name: "load".to_owned(),
            description: "Last minute's load \u{e9}\u{1f600}".to_owned(),
            unit: "1".to_owned(),
            data: Data::Gauge(data_points.clone()),
            metadata: vec![(
                "prometheus.type".to_owned(),
                Value::String("gauge".to_owned()),
            )],
        },
        Metric {
            name: "received".to_owned(),
            description: String::new(),
            unit: "By".to_owned(),
            data: Data::Sum {
                monotonic: true,
                data_points: data_points.clone(),
            },
            metadata: many_attributes(),
        },
        Metric {
            name: "balance".to_owned(),
            description: String::new(),
            unit: String::new(),
            data: Data::Sum {
                monotonic: false,
                data_points: data_points[..3].to_vec(),
            },
            metadata: Vec::new(),
        },
        Metric {
            name: "unsampled".to_owned(),
            description: String::new(),
            unit: String::new(),
            data: Data::Sum {
                monotonic: true,
                data_points: Vec::new(),
            },
            metadata: Vec::new(),
        },
        Metric {
            name: "de.ts13.atomos.Example.Duration".to_owned(),
            description: "How long a request took".to_owned(),
            unit: "s".to_owned(),
            data: Data::Histogram(edge_histogram_data_points()),
            metadata: vec![(
                "io.systemd.metrics.type".to_owned(),
                Value::String("histogram".to_owned()),
            )],
        },
        Metric {
            name: "unobserved".to_owned(),
            description: String::new(),
            unit: "{count}".to_owned(),
            data: Data::Histogram(Vec::new()),
            metadata: Vec::new(),
        },
    ];
    vec![
        (
            "edges",
            metrics::Request {
                resources: vec![
                    Resource {
                        attributes: vec![
                            ("host.name".to_owned(), Value::String("gw".to_owned())),
                            (
                                "host.id".to_owned(),
                                Value::String("0123456789abcdef0123456789abcdef".to_owned()),
                            ),
                        ],
                        scope: Scope {
                            name: "atomos-node".to_owned(),
                            version: "1".to_owned(),
                        },
                        metrics: edges,
                    },
                    Resource::default(),
                    Resource {
                        attributes: Vec::new(),
                        scope: Scope {
                            name: String::new(),
                            version: "\u{e9}".to_owned(),
                        },
                        metrics: Vec::new(),
                    },
                ],
            },
        ),
        ("empty", metrics::Request::default()),
    ]
}

/// One request the oracle holds: its name, its signal's export, the bytes
/// the shipper wrote and its fields as protoc names them.
struct Case {
    name: &'static str,
    service: Service,
    written: Vec<u8>,
    named: Vec<(String, Item)>,
}

/// Every request the oracle holds, of logs and of metrics.
fn cases() -> Vec<Case> {
    let logs = logs_requests().into_iter().map(|(name, request)| Case {
        name,
        service: LOGS,
        written: request.written(),
        named: logs_named(&request),
    });
    let metrics = metrics_requests().into_iter().map(|(name, request)| Case {
        name,
        service: METRICS,
        written: request.written(),
        named: metrics_named(&request),
    });
    logs.chain(metrics).collect()
}

/// Technique: differential (every edge of both writers). Oracle: reference
/// -- protoc, decoding by opentelemetry-proto's schema.
#[test]
#[ignore = "an oracle: needs protoc, and the mechanism stage runs it"]
fn protoc_decodes_every_request_field_by_field_as_the_shipper_wrote_it() {
    for case in cases() {
        let text = decoded(case.service, &case.written);
        assert_eq!(
            doubles_as_bits(parsed(&text)),
            case.named,
            "{}: protoc read\n{}",
            case.name,
            String::from_utf8_lossy(&text)
        );
    }
}

/// Technique: differential (every edge of both writers). Oracle: reference
/// -- protoc's own encoding of what it decoded.
#[test]
#[ignore = "an oracle: needs protoc, and the mechanism stage runs it"]
fn protoc_encodes_what_it_decoded_to_the_bytes_the_shipper_wrote() {
    for case in cases() {
        assert_eq!(
            encoded(case.service, &decoded(case.service, &case.written)),
            case.written,
            "{}: protoc's encoding and the shipper's differ",
            case.name
        );
    }
}

/// Technique: differential (every edge of the writer of metrics). Oracle:
/// reference -- protoc's decoding without a schema, which shares no field
/// number with the writer.
#[test]
#[ignore = "an oracle: needs protoc, and the mechanism stage runs it"]
fn protoc_reads_every_request_of_metrics_without_a_schema_to_the_same_numbers() {
    for (name, request) in metrics_requests() {
        let raw = parsed(&protoc(&["--decode_raw"], &request.written()));
        // resource_metrics = 1, scope_metrics = 2, metrics = 2; gauge = 5
        // and sum = 7, data_points = 1 of each; a sum's temporality = 2 and
        // monotonic = 3 as numbers; a data point's time = 3, as_double = 4
        // and as_int = 6 as hexadecimal.
        let resources = messages(&raw, "1");
        assert_eq!(resources.len(), request.resources.len(), "{name}");
        for (resource, fields) in request.resources.iter().zip(resources) {
            let scope_metrics = messages(fields, "2");
            let [scope_metrics] = scope_metrics.as_slice() else {
                panic!("{name}: not one scope's metrics: {scope_metrics:?}");
            };
            let metrics = messages(scope_metrics, "2");
            assert_eq!(metrics.len(), resource.metrics.len(), "{name}");
            for (metric, fields) in resource.metrics.iter().zip(metrics) {
                let (number, data_points) = match &metric.data {
                    Data::Gauge(data_points) => ("5", data_points),
                    Data::Sum { data_points, .. } => ("7", data_points),
                    Data::Histogram(data_points) => {
                        histogram_raw(name, fields, data_points);
                        continue;
                    }
                };
                let data = messages(fields, number);
                let [data] = data.as_slice() else {
                    panic!("{name}: not one field {number}: {data:?}");
                };
                if let Data::Sum { monotonic, .. } = metric.data {
                    assert_eq!(scalars(data, "2"), ["2"], "{name}: a sum's temporality");
                    assert_eq!(
                        scalars(data, "3"),
                        Vec::from_iter(monotonic.then_some("1")),
                        "{name}: a sum's monotonic"
                    );
                }
                let found = messages(data, "1");
                assert_eq!(found.len(), data_points.len(), "{name}");
                for (data_point, fields) in data_points.iter().zip(found) {
                    assert_eq!(
                        scalars(fields, "3"),
                        Vec::from_iter(
                            (data_point.time_unix_nano != 0)
                                .then(|| fixed64_raw(data_point.time_unix_nano))
                        ),
                        "{name}: a data point's time"
                    );
                    let (number, other) = match data_point.value {
                        Number::Double(_) => ("4", "6"),
                        Number::Int(_) => ("6", "4"),
                    };
                    let bits = match data_point.value {
                        Number::Double(value) => value.to_bits(),
                        Number::Int(value) => value.cast_unsigned(),
                    };
                    assert_eq!(
                        scalars(fields, number),
                        [fixed64_raw(bits)],
                        "{name}: a data point's value"
                    );
                    assert!(scalars(fields, other).is_empty(), "{name}: one value");
                }
            }
        }
    }
}

/// A histogram's fields as protoc reads them without a schema, held to
/// `data_points`: histogram = 9, its temporality = 2 as a number, each data
/// point = 1, its time = 3, count = 4 and sum = 5 as hexadecimal, and its
/// packed bucket counts = 6 and bounds = 7 one run each where there are
/// any, which protoc cannot tell from a message or a string without a
/// schema.
fn histogram_raw(name: &str, fields: &[(String, Item)], data_points: &[HistogramDataPoint]) {
    let histogram = messages(fields, "9");
    let [histogram] = histogram.as_slice() else {
        panic!("{name}: not one histogram: {histogram:?}");
    };
    assert_eq!(scalars(histogram, "2"), ["2"], "{name}: its temporality");
    let found = messages(histogram, "1");
    assert_eq!(found.len(), data_points.len(), "{name}");
    for (data_point, fields) in data_points.iter().zip(found) {
        let fixed = |value: u64| Vec::from_iter((value != 0).then(|| fixed64_raw(value)));
        assert_eq!(
            scalars(fields, "3"),
            fixed(data_point.time_unix_nano),
            "{name}: time"
        );
        assert_eq!(
            scalars(fields, "4"),
            fixed(data_point.count),
            "{name}: count"
        );
        assert_eq!(
            scalars(fields, "5"),
            Vec::from_iter(data_point.sum.map(|sum| fixed64_raw(sum.to_bits()))),
            "{name}: sum"
        );
        for (number, count) in [
            ("6", data_point.bucket_counts.len()),
            ("7", data_point.explicit_bounds.len()),
        ] {
            assert_eq!(
                all(fields, number).len(),
                usize::from(count != 0),
                "{name}: field {number}, packed"
            );
        }
    }
}

/// Technique: differential (the requests of journald's files, every edge of
/// the writer of logs). Oracle: reference -- protoc's decoding without a
/// schema, which shares no field number with the writer.
#[test]
#[ignore = "an oracle: needs protoc, and the mechanism stage runs it"]
fn protoc_reads_every_request_of_logs_without_a_schema_to_the_same_numbers() {
    for (name, request) in logs_requests() {
        let raw = parsed(&protoc(&["--decode_raw"], &request.written()));
        // resource_logs = 1, scope_logs = 2, log_records = 2: each record's
        // fixed64 times as hexadecimal, its severity as a number.
        let resource_logs = one(&raw, "1");
        if request.records.is_empty() && request.scope == Scope::default() {
            // An empty scope's logs is empty bytes, which nothing tells
            // from an empty string without a schema.
            assert_eq!(
                all(resource_logs, "2"),
                [&Item::Scalar(Vec::new())],
                "{name}"
            );
            continue;
        }
        let scope_logs = one(resource_logs, "2");
        let records = all(scope_logs, "2")
            .into_iter()
            .map(|item| match item {
                Item::Message(fields) => fields,
                Item::Scalar(_) => panic!("{name}: a record not read as a message"),
            })
            .collect::<Vec<_>>();
        assert_eq!(records.len(), request.records.len(), "{name}");
        for (record, fields) in request.records.iter().zip(records) {
            let expected = |number: &str, value: Option<String>| {
                assert_eq!(
                    scalars(fields, number),
                    Vec::from_iter(value),
                    "{name}: field {number}"
                );
            };
            expected(
                "1",
                (record.time_unix_nano != 0).then(|| fixed64_raw(record.time_unix_nano)),
            );
            expected(
                "2",
                (record.severity_number != Severity::Unspecified)
                    .then(|| record.severity_number.number().to_string()),
            );
            expected(
                "11",
                (record.observed_time_unix_nano != 0)
                    .then(|| fixed64_raw(record.observed_time_unix_nano)),
            );
        }
    }
}
