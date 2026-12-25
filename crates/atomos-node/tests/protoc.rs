// SPDX-License-Identifier: Apache-2.0

//! The OpenTelemetry requests atomos-node writes, held to Google's own
//! protobuf runtime: Debian's `protoc` (`protobuf-compiler`), given
//! opentelemetry-proto's own schema, decodes each request field by field
//! as the shipper's model says it, encodes that text again to exactly the
//! bytes the shipper wrote, and reads the bytes without a schema to the
//! same numbers -- over the requests of journald's own files and one made
//! of every edge the writer has: no field, every severity, the largest
//! times, integers at an int64's edges, text that is not ASCII and bytes
//! that are not UTF-8.
//!
//! The schema is `collector/logs/v1/logs_service.proto`,
//! `logs/v1/logs.proto`, `common/v1/common.proto` and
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

use atomos_node::journal::file::File;
use atomos_node::otlp::{Record, Request, Scope, Severity, Value};
use atomos_node::records::{self, Machine};
use atomos_testkit::journal_files::{ARCHIVED, UNSEALED, WIDE};

/// Where the schema is: protoc's import path.
const SCHEMA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/opentelemetry-proto"
);

/// The file that defines the request, under [`SCHEMA`].
const SERVICE: &str = "opentelemetry/proto/collector/logs/v1/logs_service.proto";

/// The request's message, by its full name.
const REQUEST: &str = "opentelemetry.proto.collector.logs.v1.ExportLogsServiceRequest";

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
    let output = atomos_testkit::run::finished(child, atomos_testkit::timeout::Timeout::Answer)
        .expect("protoc ran");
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

/// The request's bytes decoded by the schema, as protobuf's text format.
fn decoded(written: &[u8]) -> Vec<u8> {
    protoc(
        &[
            &format!("--proto_path={SCHEMA}"),
            &format!("--decode={REQUEST}"),
            SERVICE,
        ],
        written,
    )
}

/// The text format encoded by the schema.
fn encoded(text: &[u8]) -> Vec<u8> {
    protoc(
        &[
            &format!("--proto_path={SCHEMA}"),
            &format!("--encode={REQUEST}"),
            SERVICE,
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

/// The request as protoc names it, field by field, from the shipper's own
/// model of it.
fn named(request: &Request) -> Vec<(String, Item)> {
    let mut resource_logs = Vec::new();
    if !request.resource.is_empty() {
        resource_logs.push(message(
            "resource",
            request
                .resource
                .iter()
                .map(|attribute| key_value("attributes", attribute))
                .collect(),
        ));
    }
    let mut scope_logs = Vec::new();
    let mut scope = Vec::new();
    if !request.scope.name.is_empty() {
        scope.push(scalar("name", &request.scope.name));
    }
    if !request.scope.version.is_empty() {
        scope.push(scalar("version", &request.scope.version));
    }
    if !scope.is_empty() {
        scope_logs.push(message("scope", scope));
    }
    scope_logs.extend(request.records.iter().map(record_named));
    resource_logs.push(message("scope_logs", scope_logs));
    vec![message("resource_logs", resource_logs)]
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

/// The requests the oracle holds: those of journald's own files, as the
/// shipper makes them, and one of every edge the writer has.
fn requests() -> Vec<(&'static str, Request)> {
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

#[test]
#[ignore = "an oracle: needs protoc, and the mechanism stage runs it"]
fn protoc_decodes_every_request_field_by_field_as_the_shipper_wrote_it() {
    for (name, request) in requests() {
        let written = request.written();
        let text = decoded(&written);
        assert_eq!(
            parsed(&text),
            named(&request),
            "{name}: protoc read\n{}",
            String::from_utf8_lossy(&text)
        );
    }
}

#[test]
#[ignore = "an oracle: needs protoc, and the mechanism stage runs it"]
fn protoc_encodes_what_it_decoded_to_the_bytes_the_shipper_wrote() {
    for (name, request) in requests() {
        let written = request.written();
        assert_eq!(
            encoded(&decoded(&written)),
            written,
            "{name}: protoc's encoding and the shipper's differ"
        );
    }
}

#[test]
#[ignore = "an oracle: needs protoc, and the mechanism stage runs it"]
fn protoc_reads_every_request_without_a_schema_to_the_same_numbers() {
    for (name, request) in requests() {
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
                let found: Vec<_> = all(fields, number)
                    .into_iter()
                    .map(|item| match item {
                        Item::Scalar(bytes) => String::from_utf8_lossy(bytes).into_owned(),
                        Item::Message(_) => panic!("{name}: field {number} a message"),
                    })
                    .collect();
                assert_eq!(found, Vec::from_iter(value), "{name}: field {number}");
            };
            expected(
                "1",
                (record.time_unix_nano != 0).then(|| format!("0x{:016x}", record.time_unix_nano)),
            );
            expected(
                "2",
                (record.severity_number != Severity::Unspecified)
                    .then(|| record.severity_number.number().to_string()),
            );
            expected(
                "11",
                (record.observed_time_unix_nano != 0)
                    .then(|| format!("0x{:016x}", record.observed_time_unix_nano)),
            );
        }
    }
}
