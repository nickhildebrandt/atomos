// SPDX-License-Identifier: Apache-2.0

//! IPP's encoding, read and written (RFC 8010 section 3): every value type
//! by its octets, collections, additional values, the document after the
//! attributes, every refusal and every bound; and, by property, every
//! message written read back as itself and any bytes read to a message or
//! a refusal.

use atomos_ipp::message::{
    self, Attribute, DEEPEST, DateTime, Group, LONGEST, MOST_VALUES, Malformed, Message, OutOfBand,
    Resolution, Tag, Value, Version,
};
use proptest::prelude::*;

/// A message's header: version 2.0, `code`, request 7.
fn header(code: u16) -> Vec<u8> {
    let mut bytes = vec![2, 0];
    bytes.extend_from_slice(&code.to_be_bytes());
    bytes.extend_from_slice(&7_u32.to_be_bytes());
    bytes
}

/// A value of `tag` under `name` with `octets`, as the encoding frames it.
fn framed(tag: u8, name: &[u8], octets: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    for part in [name, octets] {
        bytes.extend_from_slice(&u16::try_from(part.len()).expect("short").to_be_bytes());
        bytes.extend_from_slice(part);
    }
    bytes
}

/// A message of one operation group holding `values`, and ended.
fn operation_group(values: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = header(0x000B);
    bytes.push(0x01);
    for value in values {
        bytes.extend_from_slice(value);
    }
    bytes.push(0x03);
    bytes
}

/// The one value `bytes` holds, read.
fn value_of(bytes: &[u8]) -> Result<Value, Malformed> {
    let message = message::read(&operation_group(&[bytes.to_vec()]))?;
    Ok(message.groups[0].attributes[0].values[0].clone())
}

/// A value of every type, framed, and the value it reads as.
fn every_value_type() -> Vec<(Vec<u8>, Value)> {
    let date = [0x07, 0xEA, 12, 21, 22, 59, 60, 9, b'-', 14, 59];
    vec![
        (
            framed(0x21, b"a", &(-5_i32).to_be_bytes()),
            Value::Integer(-5),
        ),
        (framed(0x22, b"a", &[1]), Value::Boolean(true)),
        (framed(0x22, b"a", &[0]), Value::Boolean(false)),
        (framed(0x23, b"a", &3_i32.to_be_bytes()), Value::Enum(3)),
        (
            framed(0x30, b"a", &[0, 255]),
            Value::OctetString(vec![0, 255]),
        ),
        (
            framed(0x31, b"a", &date),
            Value::DateTime(DateTime {
                year: 2026,
                month: 12,
                day: 21,
                hour: 22,
                minute: 59,
                second: 60,
                decisecond: 9,
                ahead: false,
                offset_hours: 14,
                offset_minutes: 59,
            }),
        ),
        (
            framed(0x32, b"a", &[0, 0, 2, 88, 0, 0, 2, 88, 3]),
            Value::Resolution(Resolution {
                across: 600,
                along: 600,
                unit: 3,
            }),
        ),
        (
            framed(0x33, b"a", &[0, 0, 0, 1, 0, 0, 0, 99]),
            Value::Range(1, 99),
        ),
        (
            framed(0x35, b"a", b"\x00\x02de\x00\x05B\xc3\xbcro"),
            Value::Text {
                text: "B\u{fc}ro".to_owned(),
                language: Some("de".to_owned()),
            },
        ),
        (
            framed(0x36, b"a", b"\x00\x00\x00\x01x"),
            Value::Name {
                name: "x".to_owned(),
                language: Some(String::new()),
            },
        ),
        (framed(0x41, b"a", b"Room 2"), Value::text("Room 2")),
        (framed(0x42, b"a", b"Office"), Value::name("Office")),
        (
            framed(0x44, b"a", b"one-sided"),
            Value::keyword("one-sided"),
        ),
        (
            framed(0x45, b"a", b"ipps://p/"),
            Value::Uri("ipps://p/".to_owned()),
        ),
        (
            framed(0x46, b"a", b"ipps"),
            Value::UriScheme("ipps".to_owned()),
        ),
        (
            framed(0x47, b"a", b"utf-8"),
            Value::Charset("utf-8".to_owned()),
        ),
        (
            framed(0x48, b"a", b"en"),
            Value::NaturalLanguage("en".to_owned()),
        ),
        (
            framed(0x49, b"a", b"text/plain; charset=utf-8"),
            Value::MimeMediaType("text/plain; charset=utf-8".to_owned()),
        ),
        (
            framed(0x38, b"a", b"\x01\x02"),
            Value::Other {
                tag: 0x38,
                octets: vec![1, 2],
            },
        ),
        (
            framed(0x14, b"a", b""),
            Value::Other {
                tag: 0x14,
                octets: Vec::new(),
            },
        ),
    ]
}

#[test]
fn every_value_type_is_read_by_its_octets() {
    for (bytes, expected) in every_value_type() {
        assert_eq!(value_of(&bytes), Ok(expected.clone()), "{bytes:02x?}");
        // Written again, the same bytes.
        let mut message = Message::new(0x000B, 7);
        message.groups.push(Group {
            tag: Tag::Operation,
            attributes: vec![Attribute::new("a", vec![expected])],
        });
        assert_eq!(
            message.bytes().expect("written"),
            operation_group(std::slice::from_ref(&bytes)),
            "{bytes:02x?}"
        );
    }
}

#[test]
fn an_out_of_band_value_is_read_and_its_octets_passed_over() {
    for out_of_band in OutOfBand::ALL {
        assert_eq!(
            value_of(&framed(out_of_band.byte(), b"a", b"ignored")),
            Ok(Value::OutOfBand(out_of_band))
        );
    }
    let mut message = Message::new(0, 1);
    message.groups.push(Group {
        tag: Tag::Printer,
        attributes: vec![Attribute::new(
            "printer-state-message",
            vec![Value::OutOfBand(OutOfBand::NoValue)],
        )],
    });
    let bytes = message.bytes().expect("written");
    assert_eq!(
        bytes[8..],
        framed_group(0x04, &[framed(0x13, b"printer-state-message", b"")])
    );
}

/// A group of `tag` holding `values`, and the end of the attributes.
fn framed_group(tag: u8, values: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![tag];
    for value in values {
        bytes.extend_from_slice(value);
    }
    bytes.push(0x03);
    bytes
}

#[test]
fn a_message_s_groups_values_and_document_are_read_in_order() {
    let mut bytes = header(0x0002);
    bytes.push(0x01);
    bytes.extend(framed(0x47, b"attributes-charset", b"utf-8"));
    bytes.push(0x02);
    bytes.extend(framed(0x44, b"sides", b"one-sided"));
    bytes.extend(framed(0x44, b"", b"two-sided-long-edge"));
    bytes.extend(framed(0x21, b"copies", &2_i32.to_be_bytes()));
    // A group opened twice, and one of every kind.
    for tag in Tag::ALL {
        bytes.push(tag.byte());
    }
    bytes.push(0x03);
    bytes.extend_from_slice(b"%PDF-1.7");
    let message = message::read(&bytes).expect("read");
    assert_eq!(message.version, Version::TWO);
    assert_eq!(message.version.to_string(), "2.0");
    assert_eq!(message.code, 0x0002);
    assert_eq!(message.request, 7);
    assert_eq!(message.document, b"%PDF-1.7");
    assert_eq!(message.groups.len(), 2 + Tag::ALL.len());
    let job = message.group(Tag::Job).expect("a job group");
    assert_eq!(
        job.get("sides").map(|sides| sides.values.len()),
        Some(2),
        "an additional value"
    );
    assert_eq!(
        job.get("copies")
            .and_then(|copies| copies.values[0].number()),
        Some(2)
    );
    assert_eq!(job.get("media"), None);
    assert_eq!(
        message
            .group(Tag::System)
            .map(|group| group.attributes.len()),
        Some(0)
    );
    assert_eq!(message.bytes().expect("written"), bytes);
    for tag in Tag::ALL {
        assert_eq!(Tag::of(tag.byte()), Some(tag));
        assert!(tag.word().ends_with("-attributes-tag"), "{}", tag.word());
    }
    assert_eq!(Tag::of(0x03), None);
    assert_eq!(Tag::of(0x0B), None);
}

#[test]
fn a_collection_is_read_member_by_member_and_written_the_same() {
    let mut bytes = header(0);
    bytes.push(0x04);
    bytes.extend(framed(0x34, b"media-col-database", b""));
    bytes.extend(framed(0x4A, b"", b"media-size"));
    bytes.extend(framed(0x34, b"", b""));
    bytes.extend(framed(0x4A, b"", b"x-dimension"));
    bytes.extend(framed(0x21, b"", &21000_i32.to_be_bytes()));
    bytes.extend(framed(0x4A, b"", b"y-dimension"));
    bytes.extend(framed(0x21, b"", &29700_i32.to_be_bytes()));
    bytes.extend(framed(0x37, b"", b""));
    bytes.extend(framed(0x4A, b"", b"media-type"));
    bytes.extend(framed(0x44, b"", b"stationery"));
    bytes.extend(framed(0x44, b"", b"photographic"));
    bytes.extend(framed(0x37, b"", b""));
    // An additional collection, empty.
    bytes.extend(framed(0x34, b"", b""));
    bytes.extend(framed(0x37, b"", b""));
    bytes.push(0x03);
    let message = message::read(&bytes).expect("read");
    let database = &message.groups[0].attributes[0];
    assert_eq!(database.name, "media-col-database");
    let Value::Collection(members) = &database.values[0] else {
        panic!("a collection: {database:?}");
    };
    assert_eq!(members[0].name, "media-size");
    assert_eq!(
        members[0].values,
        [Value::Collection(vec![
            Attribute::new("x-dimension", vec![Value::Integer(21000)]),
            Attribute::new("y-dimension", vec![Value::Integer(29700)]),
        ])]
    );
    assert_eq!(members[1].values.len(), 2);
    assert_eq!(database.values[1], Value::Collection(Vec::new()));
    assert_eq!(message.bytes().expect("written"), bytes);
}

#[test]
fn a_value_s_accessors_say_its_string_or_its_number() {
    assert_eq!(Value::keyword("idle").string(), Some("idle"));
    assert_eq!(Value::text("t").string(), Some("t"));
    assert_eq!(Value::name("n").string(), Some("n"));
    for string in [
        Value::Uri("u".to_owned()),
        Value::UriScheme("u".to_owned()),
        Value::Charset("u".to_owned()),
        Value::NaturalLanguage("u".to_owned()),
        Value::MimeMediaType("u".to_owned()),
    ] {
        assert_eq!(string.string(), Some("u"));
        assert_eq!(string.number(), None);
    }
    assert_eq!(Value::Integer(3).string(), None);
    assert_eq!(Value::Integer(3).number(), Some(3));
    assert_eq!(Value::Enum(4).number(), Some(4));
    assert_eq!(Value::Boolean(true).number(), None);
}

/// Each of `cases` refused by its reason, which says itself in words.
fn each_refused(cases: &[(Vec<u8>, Malformed)]) {
    for (bytes, expected) in cases {
        assert_eq!(message::read(bytes), Err(expected.clone()), "{bytes:02x?}");
        let said = expected.to_string();
        assert!(said.starts_with(char::is_alphabetic), "{said}");
    }
}

#[test]
fn a_message_whose_header_names_or_lengths_break_the_encoding_is_refused_by_why() {
    each_refused(&[
        (vec![2, 0, 0], Malformed::Truncated { at: 3 }),
        (
            {
                let mut bytes = vec![2, 0, 0, 0, 0x80, 0, 0, 0];
                bytes.push(0x03);
                bytes
            },
            Malformed::Request,
        ),
        (header(0), Malformed::Truncated { at: 8 }),
        (
            [header(0), vec![0x0B, 0x03]].concat(),
            Malformed::Group { tag: 0x0B },
        ),
        (
            [header(0), framed(0x44, b"a", b"b"), vec![0x03]].concat(),
            Malformed::Ungrouped,
        ),
        (
            operation_group(&[framed(0x44, b"", b"b")]),
            Malformed::Unnamed,
        ),
        (
            operation_group(&[framed(0x44, b"a b", b"b")]),
            Malformed::Name,
        ),
        (
            [header(0), vec![0x01, 0x44, 0x80, 0x00]].concat(),
            Malformed::Long,
        ),
        (
            [header(0), vec![0x01, 0x44, 0x00, 0x05, b'a']].concat(),
            Malformed::Truncated { at: 13 },
        ),
    ]);
}

#[test]
fn a_value_that_breaks_its_type_is_refused_by_why() {
    each_refused(&[
        (
            operation_group(&[framed(0x21, b"a", b"\x00\x01")]),
            Malformed::Length {
                tag: 0x21,
                length: 2,
            },
        ),
        (
            operation_group(&[framed(0x23, b"a", b"")]),
            Malformed::Length {
                tag: 0x23,
                length: 0,
            },
        ),
        (
            operation_group(&[framed(0x22, b"a", b"\x00\x00")]),
            Malformed::Length {
                tag: 0x22,
                length: 2,
            },
        ),
        (
            operation_group(&[framed(0x22, b"a", b"\x02")]),
            Malformed::Boolean,
        ),
        (
            operation_group(&[framed(
                0x31,
                b"a",
                b"\x07\xea\x0d\x01\x00\x00\x00\x00+\x00\x00",
            )]),
            Malformed::DateTime,
        ),
        (
            operation_group(&[framed(
                0x31,
                b"a",
                b"\x07\xea\x01\x01\x00\x00\x00\x00*\x00\x00",
            )]),
            Malformed::DateTime,
        ),
        (
            operation_group(&[framed(0x31, b"a", b"")]),
            Malformed::Length {
                tag: 0x31,
                length: 0,
            },
        ),
        (
            operation_group(&[framed(0x32, b"a", b"")]),
            Malformed::Length {
                tag: 0x32,
                length: 0,
            },
        ),
        (
            operation_group(&[framed(0x33, b"a", &[0, 0, 0, 2, 0, 0, 0, 1])]),
            Malformed::Range,
        ),
        (
            operation_group(&[framed(0x33, b"a", b"")]),
            Malformed::Length {
                tag: 0x33,
                length: 0,
            },
        ),
        (
            operation_group(&[framed(0x44, b"a", b"caf\xc3\xa9")]),
            Malformed::Ascii { tag: 0x44 },
        ),
        (
            operation_group(&[framed(0x41, b"a", b"\xff")]),
            Malformed::Utf8 { tag: 0x41 },
        ),
        (
            operation_group(&[framed(0x42, b"a", b"\xff")]),
            Malformed::Utf8 { tag: 0x42 },
        ),
        (
            operation_group(&[framed(0x35, b"a", b"\x00\x02de\x00\x09short")]),
            Malformed::Language,
        ),
        (
            operation_group(&[framed(0x35, b"a", b"\x00")]),
            Malformed::Language,
        ),
        (
            operation_group(&[framed(0x35, b"a", b"\x00\x00\x00\x01xx")]),
            Malformed::Language,
        ),
        (
            operation_group(&[framed(0x36, b"a", b"\x00\x01\xff\x00\x00")]),
            Malformed::Ascii { tag: 0x36 },
        ),
    ]);
}

#[test]
fn a_collection_or_a_tag_out_of_its_place_is_refused_by_why() {
    each_refused(&[
        (
            operation_group(&[framed(0x7F, b"a", b"")]),
            Malformed::Extension,
        ),
        (
            operation_group(&[framed(0x4A, b"a", b"m")]),
            Malformed::Misplaced { tag: 0x4A },
        ),
        (
            operation_group(&[framed(0x37, b"a", b"")]),
            Malformed::Misplaced { tag: 0x37 },
        ),
        (
            operation_group(&[framed(0x34, b"a", b"x")]),
            Malformed::Length {
                tag: 0x34,
                length: 1,
            },
        ),
        (
            operation_group(&[framed(0x34, b"a", b""), framed(0x4A, b"", b"m")]),
            Malformed::Unended,
        ),
        (
            operation_group(&[framed(0x34, b"a", b""), framed(0x4A, b"n", b"m")]),
            Malformed::Member,
        ),
        (
            operation_group(&[framed(0x34, b"a", b""), framed(0x44, b"", b"v")]),
            Malformed::Member,
        ),
        (
            operation_group(&[
                framed(0x34, b"a", b""),
                framed(0x4A, b"", b"m"),
                framed(0x37, b"", b""),
            ]),
            Malformed::Valueless,
        ),
        (
            operation_group(&[
                framed(0x34, b"a", b""),
                framed(0x4A, b"", b"m"),
                framed(0x4A, b"", b"n"),
            ]),
            Malformed::Valueless,
        ),
        (
            operation_group(&[
                framed(0x34, b"a", b""),
                framed(0x4A, b"", b"m"),
                framed(0x44, b"", b"v"),
                framed(0x37, b"", b"x"),
            ]),
            Malformed::Length {
                tag: 0x37,
                length: 1,
            },
        ),
        (
            operation_group(&[framed(0x34, b"a", b""), framed(0x4A, b"", b"")]),
            Malformed::Name,
        ),
    ]);
}

#[test]
fn the_reader_s_bounds_hold() {
    // Collections nested one deeper than they may.
    let mut nested = vec![framed(0x34, b"a", b"")];
    for _ in 0..DEEPEST {
        nested.push(framed(0x4A, b"", b"m"));
        nested.push(framed(0x34, b"", b""));
    }
    assert_eq!(
        message::read(&operation_group(&nested)),
        Err(Malformed::Deep)
    );
    // As deep as they may, each with a member, and ended, is read.
    let mut ended = vec![framed(0x34, b"a", b"")];
    for _ in 1..DEEPEST {
        ended.push(framed(0x4A, b"", b"m"));
        ended.push(framed(0x34, b"", b""));
    }
    for _ in 0..DEEPEST {
        ended.push(framed(0x37, b"", b""));
    }
    assert!(message::read(&operation_group(&ended)).is_ok());
    // One value more than a message may hold.
    let crowded: Vec<Vec<u8>> = (0..=MOST_VALUES)
        .map(|index| framed(0x10, if index == 0 { b"a" } else { b"" }, b""))
        .collect();
    assert_eq!(
        message::read(&operation_group(&crowded)),
        Err(Malformed::Crowded)
    );
    // Attributes longer than they may be, and a document of any length.
    let field = vec![0_u8; 0x7FFF];
    let long: Vec<Vec<u8>> = (0..=LONGEST / 0x7FFF)
        .map(|index| framed(0x30, if index == 0 { b"a" } else { b"" }, &field))
        .collect();
    assert_eq!(
        message::read(&operation_group(&long)),
        Err(Malformed::Oversized)
    );
    let mut documented = operation_group(&[framed(0x44, b"a", b"b")]);
    documented.extend(std::iter::repeat_n(0_u8, LONGEST + 1));
    assert_eq!(
        message::read(&documented).map(|message| message.document.len()),
        Ok(LONGEST + 1)
    );
}

#[test]
fn the_writer_refuses_what_the_reader_would_not_read_back() {
    let written = |values: Vec<Value>| {
        let mut message = Message::new(0, 1);
        message.groups.push(Group {
            tag: Tag::Job,
            attributes: vec![Attribute::new("a", values)],
        });
        message.bytes()
    };
    assert_eq!(written(Vec::new()), Err(Malformed::Valueless));
    assert_eq!(
        written(vec![Value::Text {
            text: "x".to_owned(),
            language: Some("d\u{e9}".to_owned()),
        }]),
        Err(Malformed::Ascii { tag: 0x35 })
    );
    assert_eq!(
        written(vec![Value::Keyword("caf\u{e9}".to_owned())]),
        Err(Malformed::Ascii { tag: 0x44 })
    );
    assert_eq!(
        written(vec![Value::OctetString(vec![0; 0x8000])]),
        Err(Malformed::Long)
    );
    assert_eq!(
        written(vec![Value::Text {
            text: "x".repeat(0x1_0000),
            language: Some("en".to_owned()),
        }]),
        Err(Malformed::Long)
    );
    assert_eq!(
        written(vec![Value::DateTime(DateTime {
            year: 2026,
            month: 13,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            decisecond: 0,
            ahead: true,
            offset_hours: 0,
            offset_minutes: 0,
        })]),
        Err(Malformed::DateTime)
    );
    assert_eq!(written(vec![Value::Range(2, 1)]), Err(Malformed::Range));
    // A known type's tag carried as another value: the reader's own
    // refusal of its octets, or the value it reads, which is not this one.
    assert_eq!(
        written(vec![Value::Other {
            tag: 0x21,
            octets: Vec::new(),
        }]),
        Err(Malformed::Length {
            tag: 0x21,
            length: 0
        })
    );
    for tag in [0x01, 0x10, 0x34, 0x37, 0x41, 0x4A, 0x7F] {
        assert_eq!(
            written(vec![Value::Other {
                tag,
                octets: Vec::new(),
            }]),
            Err(Malformed::Tag { tag }),
            "{tag:#x}"
        );
    }
    assert_eq!(
        written(vec![Value::Collection(vec![Attribute::new(
            "m",
            Vec::new()
        )])]),
        Err(Malformed::Valueless)
    );
    assert_eq!(
        written(vec![Value::Collection(vec![Attribute::new(
            "",
            vec![Value::Integer(1)]
        )])]),
        Err(Malformed::Name)
    );
    let mut unnamed = Message::new(0, 1);
    unnamed.groups.push(Group {
        tag: Tag::Job,
        attributes: vec![Attribute::new("", vec![Value::Integer(1)])],
    });
    assert_eq!(unnamed.bytes(), Err(Malformed::Name));
}

#[test]
fn the_writer_holds_the_whole_message_to_the_reader_s_bounds() {
    let with = |values: Vec<Value>| {
        let mut message = Message::new(0, 1);
        message.groups.push(Group {
            tag: Tag::Job,
            attributes: vec![Attribute::new("a", values)],
        });
        message
    };
    let mut numbered = with(vec![Value::Integer(1)]);
    numbered.request = 0x8000_0000;
    assert_eq!(numbered.bytes(), Err(Malformed::Request));
    let mut nested = Value::Integer(1);
    for _ in 0..DEEPEST {
        nested = Value::Collection(vec![Attribute::new("m", vec![nested])]);
    }
    assert!(with(vec![nested.clone()]).bytes().is_ok());
    let deeper = Value::Collection(vec![Attribute::new("m", vec![nested])]);
    assert_eq!(with(vec![deeper]).bytes(), Err(Malformed::Deep));
    assert_eq!(
        with(vec![Value::Boolean(true); MOST_VALUES + 1]).bytes(),
        Err(Malformed::Crowded)
    );
    let field = Value::OctetString(vec![0; 0x7FFF]);
    assert_eq!(
        with(vec![field; LONGEST / 0x7FFF + 1]).bytes(),
        Err(Malformed::Oversized)
    );
    // The document is no attribute, and of any length.
    let mut documented = with(vec![Value::Integer(1)]);
    documented.document = vec![0; LONGEST + 1];
    assert_eq!(
        documented.bytes().map(|bytes| bytes.len()),
        Ok(8 + 1 + 3 + 1 + 2 + 4 + 1 + LONGEST + 1)
    );
}

/// A keyword of a few printable characters.
fn any_keyword() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9-]{0,12}"
}

/// Any value but a collection.
fn scalars() -> impl Strategy<Value = Value> {
    prop_oneof![
        prop::sample::select(OutOfBand::ALL.to_vec()).prop_map(Value::OutOfBand),
        any::<i32>().prop_map(Value::Integer),
        any::<bool>().prop_map(Value::Boolean),
        any::<i32>().prop_map(Value::Enum),
        prop::collection::vec(any::<u8>(), 0..32).prop_map(Value::OctetString),
        (
            any::<u16>(),
            1..=12_u8,
            1..=31_u8,
            0..=23_u8,
            0..=59_u8,
            0..=60_u8,
            0..=9_u8,
            any::<bool>(),
            0..=14_u8,
            0..=59_u8
        )
            .prop_map(
                |(
                    year,
                    month,
                    day,
                    hour,
                    minute,
                    second,
                    decisecond,
                    ahead,
                    offset_hours,
                    offset_minutes,
                )| {
                    Value::DateTime(DateTime {
                        year,
                        month,
                        day,
                        hour,
                        minute,
                        second,
                        decisecond,
                        ahead,
                        offset_hours,
                        offset_minutes,
                    })
                }
            ),
        (any::<i32>(), any::<i32>(), any::<u8>()).prop_map(|(across, along, unit)| {
            Value::Resolution(Resolution {
                across,
                along,
                unit,
            })
        }),
        (any::<i32>(), any::<i32>())
            .prop_map(|(one, two)| Value::Range(one.min(two), one.max(two))),
        (".{0,16}", proptest::option::of("[a-z-]{0,5}"))
            .prop_map(|(text, language)| Value::Text { text, language }),
        (".{0,16}", proptest::option::of("[a-z-]{0,5}"))
            .prop_map(|(name, language)| Value::Name { name, language }),
        any_keyword().prop_map(Value::Keyword),
        "[ -~]{0,24}".prop_map(Value::Uri),
        any_keyword().prop_map(Value::UriScheme),
        any_keyword().prop_map(Value::Charset),
        any_keyword().prop_map(Value::NaturalLanguage),
        "[ -~]{0,24}".prop_map(Value::MimeMediaType),
        (
            prop::sample::select(vec![0x14_u8, 0x18, 0x20, 0x24, 0x38, 0x40, 0x4B, 0x60]),
            prop::collection::vec(any::<u8>(), 0..8)
        )
            .prop_map(|(tag, octets)| Value::Other { tag, octets }),
    ]
}

/// Any value, collections nested a few deep.
fn values() -> impl Strategy<Value = Value> {
    scalars().prop_recursive(3, 24, 4, |inner| {
        prop::collection::vec(
            (any_keyword(), prop::collection::vec(inner, 1..3))
                .prop_map(|(name, values)| Attribute { name, values }),
            0..4,
        )
        .prop_map(Value::Collection)
    })
}

/// Any message the writer writes.
fn messages() -> impl Strategy<Value = Message> {
    (
        any::<u16>(),
        0..=0x7FFF_FFFF_u32,
        prop::collection::vec(
            (
                prop::sample::select(Tag::ALL.to_vec()),
                prop::collection::vec(
                    (any_keyword(), prop::collection::vec(values(), 1..4))
                        .prop_map(|(name, values)| Attribute { name, values }),
                    0..5,
                ),
            )
                .prop_map(|(tag, attributes)| Group { tag, attributes }),
            0..4,
        ),
        prop::collection::vec(any::<u8>(), 0..16),
    )
        .prop_map(|(code, request, groups, document)| Message {
            version: Version { major: 1, minor: 1 },
            code,
            request,
            groups,
            document,
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn every_message_written_is_read_back_as_itself(message in messages()) {
        let bytes = message.bytes().expect("a message of the writer's own");
        prop_assert_eq!(message::read(&bytes), Ok(message));
    }

    #[test]
    fn any_bytes_are_read_to_a_message_or_a_refusal(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(message) = message::read(&bytes) {
            // What was read is written again to bytes that read the same.
            let again = message.bytes().expect("written");
            prop_assert_eq!(message::read(&again), Ok(message));
        }
    }

    #[test]
    fn a_written_message_cut_anywhere_is_refused_as_cut(message in messages(), cut in any::<prop::sample::Index>()) {
        let mut bytes = message.bytes().expect("written");
        let end = bytes.len() - message.document.len() - 1;
        let at = cut.index(end);
        bytes.truncate(at);
        // Every cut ends before the end of the attributes' tag: cut,
        // and refused as cut, not for another reason.
        let refused_as_cut = matches!(message::read(&bytes), Err(Malformed::Truncated { .. }));
        prop_assert!(refused_as_cut, "a cut message refused for another reason than its cut");
    }

    /// Verifies: RFC 8010 section 3.1.1 (the attributes end at their end
    /// tag, and the document follows): a message read from a stream as far
    /// as its attributes is read whole, its document left unread; cut
    /// before the attributes' end, it is refused as cut. Technique:
    /// property, round trip. Oracle: the written message's bytes.
    #[test]
    fn a_message_s_attributes_are_read_from_a_stream_up_to_their_end(
        message in messages(),
        cut in any::<prop::sample::Index>(),
    ) {
        let bytes = message.bytes().expect("written");
        let end = bytes.len() - message.document.len();
        let mut stream = bytes.as_slice();
        let attributes = message::attributes(&mut stream).expect("read");
        prop_assert_eq!(attributes.as_slice(), &bytes[..end]);
        prop_assert_eq!(stream, message.document.as_slice());
        let mut cut_off = &bytes[..cut.index(end)];
        prop_assert_eq!(
            message::attributes(&mut cut_off).map_err(|error| error.kind()),
            Err(std::io::ErrorKind::UnexpectedEof)
        );
    }
}

/// Verifies: the reader's bound (attributes of [`LONGEST`] at most) held
/// by the streaming reader before it reads past it, and a failing stream's
/// error handed on. Technique: boundary value analysis, fault injection.
/// Oracle: `InvalidData` naming the bound, the stream's own error.
#[test]
fn a_stream_s_attributes_are_held_to_the_reader_s_bound() {
    /// A stream that fails.
    struct Broken;
    impl std::io::Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("the caller went"))
        }
    }
    // Values of the longest name and value a field holds, until past the
    // bound: never an end.
    let mut long = header(0x0002);
    long.push(0x01);
    while long.len() <= LONGEST {
        long.extend(framed(0x44, b"", &vec![b'a'; 0xFFFF]));
    }
    let refused = message::attributes(&mut long.as_slice()).expect_err("refused");
    assert_eq!(refused.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(refused.to_string(), Malformed::Oversized.to_string());
    // One up to the bound is read whole.
    let mut exact = header(0x0002);
    exact.push(0x01);
    let field = framed(0x44, b"", &[]).len();
    while exact.len() + field < LONGEST {
        let room = (LONGEST - 1 - exact.len() - field).min(0xFFFF);
        exact.extend(framed(0x44, b"", &vec![b'a'; room]));
    }
    exact.push(0x03);
    assert_eq!(
        message::attributes(&mut exact.as_slice())
            .ok()
            .map(|read| read.len()),
        Some(exact.len())
    );
    assert_eq!(
        message::attributes(&mut Broken).map_err(|error| error.to_string()),
        Err("the caller went".to_owned())
    );
}
