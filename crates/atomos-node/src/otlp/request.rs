// SPDX-License-Identifier: Apache-2.0

//! An export's request read back, as a test's receiver reads what the
//! shipper sent, and the round trip holds the writer to: one resource, one
//! scope, the records, each field where `logs_service.proto`,
//! `logs.proto`, `common.proto` and `resource.proto` number it.
//!
//! A field the schema does not know, or that the shipper does not write, is
//! read past, of any wire type but a group, as protobuf requires; a field
//! of a message given twice is merged as protobuf merges it -- the last of
//! a scalar, both of a repeated field. A second resource's or scope's logs
//! is refused, as is a value of a kind other than a string or bytes, and a
//! record or attribute without one: what the shipper does not send.

use atomos_protobuf::{Field, Fields};

use super::{Error, Record, Request, Scope, Severity, Value};

/// The bytes as a request.
///
/// # Errors
///
/// [`Error`] where the bytes are no protobuf -- cut, a varint too long, a
/// length past its message, a group, an undefined wire type, a field of the
/// wrong wire type, a string not UTF-8 -- or a request other than the
/// shipper writes: a second resource's or scope's logs, a value neither a
/// string nor bytes, a record without a body, an attribute without a
/// value, or a severity number syslog's priorities do not map to.
pub fn read(bytes: &[u8]) -> Result<Request, Error> {
    let mut request = Request::default();
    let mut fields = Fields::of(bytes, "the request");
    let mut seen = false;
    while let Some(field) = fields.next_field()? {
        // ExportLogsServiceRequest.resource_logs = 1.
        if field.number() == 1 {
            if seen {
                return Err(Error::Second {
                    what: "resource's logs",
                    at: field.at(),
                });
            }
            seen = true;
            read_resource_logs(field.message("a resource's logs")?, &mut request)?;
        }
    }
    Ok(request)
}

/// A `ResourceLogs` read into `request`.
fn read_resource_logs(mut fields: Fields<'_>, request: &mut Request) -> Result<(), Error> {
    let mut seen = false;
    while let Some(field) = fields.next_field()? {
        match field.number() {
            // ResourceLogs.resource = 1.
            1 => read_resource(&field, &mut request.resource)?,
            // ResourceLogs.scope_logs = 2.
            2 => {
                if seen {
                    return Err(Error::Second {
                        what: "scope's logs",
                        at: field.at(),
                    });
                }
                seen = true;
                read_scope_logs(field.message("a scope's logs")?, request)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// A `ScopeLogs` read into `request`.
fn read_scope_logs(mut fields: Fields<'_>, request: &mut Request) -> Result<(), Error> {
    while let Some(field) = fields.next_field()? {
        match field.number() {
            // ScopeLogs.scope = 1.
            1 => read_scope(field.message("the scope")?, &mut request.scope)?,
            // ScopeLogs.log_records = 2.
            2 => request
                .records
                .push(read_record(field.message("a log record")?)?),
            _ => {}
        }
    }
    Ok(())
}

/// A `Resource`'s attributes appended to `attributes`, as a resource given
/// twice is merged.
pub(super) fn read_resource(
    field: &Field<'_>,
    attributes: &mut Vec<(String, Value)>,
) -> Result<(), Error> {
    let mut resource = field.message("the resource")?;
    while let Some(attribute) = resource.next_field()? {
        // Resource.attributes = 1.
        if attribute.number() == 1 {
            attributes.push(read_attribute(&attribute, "a resource's attribute")?);
        }
    }
    Ok(())
}

/// An `InstrumentationScope` read into `scope`.
pub(super) fn read_scope(mut fields: Fields<'_>, scope: &mut Scope) -> Result<(), Error> {
    while let Some(field) = fields.next_field()? {
        match field.number() {
            // InstrumentationScope.name = 1.
            1 => scope.name = field.text("the scope's name")?,
            // InstrumentationScope.version = 2.
            2 => scope.version = field.text("the scope's version")?,
            _ => {}
        }
    }
    Ok(())
}

/// A `LogRecord`.
fn read_record(mut fields: Fields<'_>) -> Result<Record, Error> {
    let start = fields.start();
    let mut time_unix_nano = 0;
    let mut observed_time_unix_nano = 0;
    let mut severity_number = Severity::Unspecified;
    let mut severity_text = String::new();
    let mut body = None;
    let mut attributes = Vec::new();
    while let Some(field) = fields.next_field()? {
        match field.number() {
            // LogRecord.time_unix_nano = 1, fixed64.
            1 => time_unix_nano = field.fixed64()?,
            // LogRecord.severity_number = 2, an enum as a varint.
            2 => {
                let number = field.varint()?;
                severity_number = Severity::ALL
                    .into_iter()
                    .find(|severity| u64::from(severity.number()) == number)
                    .ok_or(Error::UnheldSeverity {
                        at: field.at(),
                        number,
                    })?;
            }
            // LogRecord.severity_text = 3.
            3 => severity_text = field.text("a log record's severity text")?,
            // LogRecord.body = 5; a body given twice is merged, the later
            // member of its oneof winning.
            5 => body = read_value(&field, "a log record's body")?.or(body),
            // LogRecord.attributes = 6.
            6 => attributes.push(read_attribute(&field, "a log record's attribute")?),
            // LogRecord.observed_time_unix_nano = 11, fixed64.
            11 => observed_time_unix_nano = field.fixed64()?,
            _ => {}
        }
    }
    Ok(Record {
        time_unix_nano,
        observed_time_unix_nano,
        severity_number,
        severity_text,
        body: body.ok_or(Error::Valueless {
            within: "a log record",
            at: start,
        })?,
        attributes,
    })
}

/// A `KeyValue`, which `within` names.
pub(super) fn read_attribute(
    field: &Field<'_>,
    within: &'static str,
) -> Result<(String, Value), Error> {
    let mut fields = field.message(within)?;
    let mut key = String::new();
    let mut value = None;
    while let Some(field) = fields.next_field()? {
        match field.number() {
            // KeyValue.key = 1.
            1 => key = field.text("an attribute's key")?,
            // KeyValue.value = 2.
            2 => value = read_value(&field, "an attribute's value")?.or(value),
            _ => {}
        }
    }
    let value = value.ok_or(Error::Valueless {
        within,
        at: fields.start(),
    })?;
    Ok((key, value))
}

/// An `AnyValue`, which `within` names: `None` where it holds none.
fn read_value(field: &Field<'_>, within: &'static str) -> Result<Option<Value>, Error> {
    let mut fields = field.message(within)?;
    let mut value = None;
    while let Some(field) = fields.next_field()? {
        let kind = match field.number() {
            // AnyValue.string_value = 1.
            1 => {
                value = Some(Value::String(field.text(within)?));
                continue;
            }
            // AnyValue.int_value = 3, an int64: the varint's two's
            // complement.
            3 => {
                value = Some(Value::Int(field.varint()?.cast_signed()));
                continue;
            }
            // AnyValue.bytes_value = 7.
            7 => {
                value = Some(Value::Bytes(field.bytes()?));
                continue;
            }
            // The other members of AnyValue's oneof.
            2 => "a bool",
            4 => "a double",
            5 => "an array",
            6 => "a list of keys and values",
            8 => "a string by its index",
            _ => continue,
        };
        return Err(Error::UnheldKind {
            within,
            at: field.at(),
            kind,
        });
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use atomos_error::said;
    use proptest::collection::vec;
    use proptest::prelude::{Just, Strategy, any, prop_oneof, proptest};

    use super::read;
    use crate::otlp::{Error, Record, Request, Scope, Severity, Value};

    /// A length-delimited field: its key, its length, `inner`.
    fn run(key: u8, inner: &[u8]) -> Vec<u8> {
        let len = u8::try_from(inner.len()).expect("a length of one byte");
        assert!(len < 0x80, "a length of one byte");
        [&[key, len][..], inner].concat()
    }

    /// A request of one record of `fields`, which begin at byte 6.
    fn record(fields: &[u8]) -> Vec<u8> {
        run(0x0a, &run(0x12, &run(0x12, fields)))
    }

    /// A record holding `body` and nothing else.
    fn bare(body: Value) -> Record {
        Record {
            time_unix_nano: 0,
            observed_time_unix_nano: 0,
            severity_number: Severity::Unspecified,
            severity_text: String::new(),
            body,
            attributes: Vec::new(),
        }
    }

    /// The words `bytes` are refused with.
    fn refusal(bytes: &[u8]) -> String {
        said(&read(bytes).expect_err("refused"))
    }

    #[test]
    fn no_bytes_read_as_an_empty_request() {
        assert_eq!(read(&[]), Ok(Request::default()));
        assert_eq!(read(&[0x0a, 0x00]), Ok(Request::default()));
        assert_eq!(read(&Request::default().written()), Ok(Request::default()));
    }

    #[test]
    fn an_integer_is_written_as_an_int64_varint_and_read_back() {
        // AnyValue.int_value = 3, an int64 (`common.proto`): its two's
        // complement as a varint -- 3002 in two bytes, -1 in ten, as
        // protocol buffers' encoding guide writes a negative int64.
        for (number, varint) in [
            (0, &[0x00][..]),
            (3002, &[0xba, 0x17]),
            (
                -1,
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
            ),
        ] {
            let body = [&[0x18][..], varint].concat();
            let bytes = record(&run(0x2a, &body));
            let request = read(&bytes).expect("read");
            assert_eq!(
                request.records[0].body,
                Value::Int(number),
                "{number}: {bytes:02x?}"
            );
            assert_eq!(request.written(), bytes, "{number}");
        }
        // An int_value that is no varint is refused as mistyped.
        assert_eq!(
            refusal(&record(&run(0x2a, &[0x1a, 0x00]))),
            "a log record's body has field 3 at byte 8 as a length-delimited run, where its \
             schema has a varint"
        );
    }

    #[test]
    fn unknown_fields_of_every_wire_type_are_read_past() {
        // Field 2 of the request in each wire type protobuf defines but a
        // group: a varint, eight fixed bytes, a run, four fixed bytes.
        let unknown = [
            0x10, 0x96, 0x01, // varint 150
            0x11, 1, 2, 3, 4, 5, 6, 7, 8, // fixed64
            0x12, 0x02, 0xff, 0xfe, // a run of two bytes, not UTF-8
            0x15, 1, 2, 3, 4, // fixed32
        ];
        let record_fields = [
            // A body whose field 9, no member of AnyValue's oneof, is read
            // past.
            &run(0x2a, &[0x48, 0x01, 0x0a, 0x01, b'x'])[..],
            &[0x38, 0x03],       // LogRecord.dropped_attributes_count = 7
            &[0x45, 0, 0, 0, 1], // LogRecord.flags = 8, fixed32
            &run(0x62, b"e"),    // LogRecord.event_name = 12
            // An attribute k = "v", and its KeyValue.key_strindex = 3.
            &run(
                0x32,
                &[0x0a, 0x01, b'k', 0x12, 0x03, 0x0a, 0x01, b'v', 0x18, 0x05],
            ),
        ]
        .concat();
        let resource_logs = [
            &run(0x1a, b"s")[..],      // ResourceLogs.schema_url = 3
            &run(0x0a, &[0x10, 0x01]), // Resource.dropped_attributes_count = 2
            &run(
                0x12,
                &[
                    &run(0x0a, &[0x20, 0x01])[..], // scope: dropped count = 4
                    &run(0x12, &record_fields),
                    &run(0x1a, b"u"), // ScopeLogs.schema_url = 3
                ]
                .concat(),
            ),
        ]
        .concat();
        let bytes = [&unknown[..], &run(0x0a, &resource_logs)].concat();
        assert_eq!(
            read(&bytes),
            Ok(Request {
                records: vec![Record {
                    attributes: vec![("k".to_owned(), Value::String("v".to_owned()))],
                    ..bare(Value::String("x".to_owned()))
                }],
                ..Request::default()
            })
        );
    }

    #[test]
    fn a_field_given_twice_is_merged_as_protobuf_merges() {
        let attribute = |key: u8, value: u8| {
            run(
                0x0a,
                &run(0x0a, &[0x0a, 0x01, key, 0x12, 0x03, 0x0a, 0x01, value]),
            )
        };
        let scope_logs = [
            &run(0x0a, &run(0x0a, b"n"))[..], // the scope: its name
            &run(0x0a, &run(0x12, b"v")),     // the scope again: its version
            &run(
                0x12,
                &[
                    &run(0x2a, &[0x3a, 0x01, 0x01])[..], // body: bytes
                    &[0x2a, 0x00],                       // body again, empty: the bytes stay
                    &run(0x1a, b"t"),                    // severity text
                ]
                .concat(),
            ),
        ]
        .concat();
        let bytes = run(
            0x0a,
            &[
                &attribute(b'a', b'1')[..],
                &attribute(b'b', b'2'),
                &run(0x12, &scope_logs),
            ]
            .concat(),
        );
        assert_eq!(
            read(&bytes),
            Ok(Request {
                resource: vec![
                    ("a".to_owned(), Value::String("1".to_owned())),
                    ("b".to_owned(), Value::String("2".to_owned())),
                ],
                scope: Scope {
                    name: "n".to_owned(),
                    version: "v".to_owned(),
                },
                records: vec![Record {
                    severity_text: "t".to_owned(),
                    ..bare(Value::Bytes(vec![1]))
                }],
            })
        );
    }

    #[test]
    fn what_is_no_protobuf_is_refused_where_it_is() {
        assert_eq!(
            refusal(&[0x0a]),
            "the request ends inside a varint begun at byte 1"
        );
        assert_eq!(
            refusal(&[0x0a, 0x02, 0x12, 0x00, 0x09, 1, 2]),
            "the request ends inside eight fixed bytes begun at byte 5"
        );
        assert_eq!(
            refusal(&[0x0d, 1, 2, 3]),
            "the request ends inside four fixed bytes begun at byte 1"
        );
        let mut eleven = vec![0x08];
        eleven.extend_from_slice(&[0x80; 10]);
        assert_eq!(
            refusal(&eleven),
            "the request has a varint at byte 1 longer than ten bytes or 64 bits"
        );
        let mut past_64_bits = vec![0x08];
        past_64_bits.extend_from_slice(&[0x80; 9]);
        past_64_bits.push(0x02);
        assert_eq!(
            refusal(&past_64_bits),
            "the request has a varint at byte 1 longer than ten bytes or 64 bits"
        );
        assert_eq!(
            refusal(&[0x0a, 0x03, 0x12, 0x05, 0x00]),
            "a resource's logs has a length of 5 bytes at byte 3, where 1 remain"
        );
        let mut huge = vec![0x0a];
        huge.extend_from_slice(&[0xff; 9]);
        huge.push(0x01);
        assert_eq!(
            refusal(&huge),
            format!(
                "the request has a length of {} bytes at byte 1, where 0 remain",
                u64::MAX
            )
        );
        assert_eq!(
            refusal(&[0x00]),
            "the request has field number 0 at byte 0, outside 1 to 536870911"
        );
        assert_eq!(
            refusal(&[0xf8, 0xff, 0xff, 0xff, 0x7f]),
            "the request has field number 4294967295 at byte 0, outside 1 to 536870911"
        );
        assert_eq!(
            refusal(&[0x80, 0x80, 0x80, 0x80, 0x10]),
            "the request has field number 536870912 at byte 0, outside 1 to 536870911"
        );
        assert_eq!(
            refusal(&[0x0a, 0x02, 0x13, 0x14]),
            "a resource's logs has a group at byte 2 (wire type 3), which proto3 does not write"
        );
        assert_eq!(
            refusal(&[0x0c]),
            "the request has a group at byte 0 (wire type 4), which proto3 does not write"
        );
        assert_eq!(
            refusal(&[0x0e]),
            "the request has wire type 6 at byte 0, which protobuf does not define"
        );
        assert_eq!(
            refusal(&[0x0f]),
            "the request has wire type 7 at byte 0, which protobuf does not define"
        );
    }

    #[test]
    fn a_field_of_the_wrong_wire_type_is_refused() {
        assert_eq!(
            refusal(&[0x08, 0x01]),
            "the request has field 1 at byte 0 as a varint, where its schema has a \
             length-delimited run"
        );
        assert_eq!(
            refusal(&record(&[0x0a, 0x00])),
            "a log record has field 1 at byte 6 as a length-delimited run, where its schema \
             has eight fixed bytes"
        );
        assert_eq!(
            refusal(&record(&[0x5d, 1, 2, 3, 4])),
            "a log record has field 11 at byte 6 as four fixed bytes, where its schema has \
             eight fixed bytes"
        );
        assert_eq!(
            refusal(&record(&[0x11, 1, 2, 3, 4, 5, 6, 7, 8])),
            "a log record has field 2 at byte 6 as eight fixed bytes, where its schema has a \
             varint"
        );
        assert_eq!(
            refusal(&record(&[0x10, 0x04])),
            "a log record has severity number 4 at byte 6, none that syslog's priorities map to"
        );
        assert_eq!(
            read(&record(&[0x10, 0x04])),
            Err(Error::UnheldSeverity { at: 6, number: 4 })
        );
    }

    #[test]
    fn a_string_that_is_not_utf8_is_refused_where_it_breaks() {
        assert_eq!(
            refusal(&record(&[0x1a, 0x03, b'o', b'k', 0xc3])),
            "a log record's severity text is not UTF-8 from byte 10"
        );
        assert_eq!(
            refusal(&record(&[0x2a, 0x03, 0x0a, 0x01, 0x80])),
            "a log record's body is not UTF-8 from byte 10"
        );
        assert_eq!(
            refusal(&record(&[0x32, 0x03, 0x0a, 0x01, 0xff])),
            "an attribute's key is not UTF-8 from byte 10"
        );
        assert_eq!(
            refusal(&[0x0a, 0x07, 0x12, 0x05, 0x0a, 0x03, 0x0a, 0x01, 0xfe]),
            "the scope's name is not UTF-8 from byte 8"
        );
        assert_eq!(
            refusal(&[0x0a, 0x07, 0x12, 0x05, 0x0a, 0x03, 0x12, 0x01, 0xfe]),
            "the scope's version is not UTF-8 from byte 8"
        );
    }

    #[test]
    fn what_the_shipper_does_not_send_is_refused() {
        assert_eq!(
            refusal(&[0x0a, 0x00, 0x0a, 0x00]),
            "the request has a second resource's logs at byte 2, where the shipper writes one"
        );
        assert_eq!(
            refusal(&[0x0a, 0x04, 0x12, 0x00, 0x12, 0x00]),
            "the request has a second scope's logs at byte 4, where the shipper writes one"
        );
        assert_eq!(
            refusal(&record(&[0x10, 0x09])),
            "a log record at byte 6 holds no value"
        );
        assert_eq!(
            refusal(&record(&[0x32, 0x03, 0x0a, 0x01, b'k'])),
            "a log record's attribute at byte 8 holds no value"
        );
        assert_eq!(
            refusal(&run(
                0x0a,
                &run(0x0a, &run(0x0a, &[0x0a, 0x01, b'a', 0x12, 0x00]))
            )),
            "a resource's attribute at byte 6 holds no value"
        );
        for (number, kind) in [
            (2, "a bool"),
            (4, "a double"),
            (5, "an array"),
            (6, "a list of keys and values"),
            (8, "a string by its index"),
        ] {
            assert_eq!(
                refusal(&record(&[0x2a, 0x02, number << 3, 0x00])),
                format!(
                    "a log record's body at byte 8 is {kind}, where atomos sends a string, an \
                     integer or bytes"
                )
            );
        }
    }

    /// Any value: a string or bytes.
    fn any_value() -> impl Strategy<Value = Value> {
        prop_oneof![
            any::<String>().prop_map(Value::String),
            any::<i64>().prop_map(Value::Int),
            vec(any::<u8>(), 0..8).prop_map(Value::Bytes),
        ]
    }

    /// Any attributes.
    fn any_attributes() -> impl Strategy<Value = Vec<(String, Value)>> {
        vec((any::<String>(), any_value()), 0..4)
    }

    /// Any record.
    fn any_record() -> impl Strategy<Value = Record> {
        (
            any::<u64>(),
            any::<u64>(),
            (0..Severity::ALL.len()).prop_map(|index| Severity::ALL[index]),
            prop_oneof![Just(String::new()), any::<String>()],
            any_value(),
            any_attributes(),
        )
            .prop_map(
                |(
                    time_unix_nano,
                    observed_time_unix_nano,
                    severity_number,
                    severity_text,
                    body,
                    attributes,
                )| Record {
                    time_unix_nano,
                    observed_time_unix_nano,
                    severity_number,
                    severity_text,
                    body,
                    attributes,
                },
            )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_request_written_reads_back_as_itself(
            resource in any_attributes(),
            name in any::<String>(),
            version in prop_oneof![Just(String::new()), any::<String>()],
            records in vec(any_record(), 0..6),
        ) {
            let request = Request {
                resource,
                scope: Scope { name, version },
                records,
            };
            let written = request.written();
            proptest::prop_assert_eq!(written.len(), request.written_len());
            proptest::prop_assert_eq!(read(&written), Ok(request));
        }

        #[test]
        fn any_bytes_read_as_a_request_or_are_refused(bytes in vec(any::<u8>(), 0..256)) {
            // §7: a reader panics on nothing, and what it reads, the writer
            // writes to bytes it reads again as the same.
            if let Ok(request) = read(&bytes) {
                proptest::prop_assert_eq!(read(&request.written()), Ok(request));
            }
        }
    }
}
