// SPDX-License-Identifier: Apache-2.0

//! A printer's answers read: its description from Get-Printer-Attributes
//! and a job from Print-Job or Get-Job-Attributes, every attribute they
//! require missing in turn, of another type, or out of range; a refusal
//! said by its status; and, by property, any bytes read to an answer or a
//! refusal.

use atomos_ipp::Unusable;
use atomos_ipp::job::{self, State as JobState};
use atomos_ipp::message::{Attribute, Group, Message, OutOfBand, Tag, Value};
use atomos_ipp::printer::{self, State};
use atomos_ipp::status::Status;
use proptest::prelude::*;

/// An answer of `status` whose group of `tag` holds `attributes`, and an
/// unsupported-attributes group holding `ignored`.
fn answer(status: u16, tag: Tag, attributes: Vec<Attribute>, ignored: &[&str]) -> Vec<u8> {
    let mut message = Message::new(status, 1);
    message.groups.push(Group {
        tag: Tag::Operation,
        attributes: vec![
            Attribute::new(
                "attributes-charset",
                vec![Value::Charset("utf-8".to_owned())],
            ),
            Attribute::new(
                "attributes-natural-language",
                vec![Value::NaturalLanguage("en".to_owned())],
            ),
        ],
    });
    if !ignored.is_empty() {
        message.groups.push(Group {
            tag: Tag::Unsupported,
            attributes: ignored
                .iter()
                .map(|name| Attribute::new(name, vec![Value::keyword("x")]))
                .collect(),
        });
    }
    message.groups.push(Group { tag, attributes });
    message.bytes().expect("written")
}

/// Keywords as values.
fn keywords(values: &[&str]) -> Vec<Value> {
    values.iter().map(|value| Value::keyword(value)).collect()
}

/// What a printer that says the least a description requires says.
fn least() -> Vec<Attribute> {
    vec![
        Attribute::new(
            "printer-uri-supported",
            vec![
                Value::Uri("ipps://p/ipp/print".to_owned()),
                Value::Uri("ipp://p/ipp/print".to_owned()),
            ],
        ),
        Attribute::new("uri-security-supported", keywords(&["tls", "none"])),
        Attribute::new("uri-authentication-supported", keywords(&["none", "none"])),
        Attribute::new("printer-name", vec![Value::name("p")]),
        Attribute::new("printer-state", vec![Value::Enum(4)]),
        Attribute::new("printer-state-reasons", keywords(&["none"])),
        Attribute::new("printer-is-accepting-jobs", vec![Value::Boolean(true)]),
        Attribute::new("ipp-versions-supported", keywords(&["2.0"])),
        Attribute::new(
            "operations-supported",
            vec![Value::Enum(2), Value::Enum(11)],
        ),
        Attribute::new(
            "document-format-supported",
            vec![Value::MimeMediaType("image/pwg-raster".to_owned())],
        ),
        Attribute::new(
            "printer-state-message",
            vec![Value::OutOfBand(OutOfBand::NoValue)],
        ),
    ]
}

/// `attributes` with the one of `name` replaced by `values`, or taken out
/// where `values` is empty.
fn with(attributes: Vec<Attribute>, name: &str, values: Vec<Value>) -> Vec<Attribute> {
    let mut changed: Vec<Attribute> = attributes
        .into_iter()
        .filter(|attribute| attribute.name != name)
        .collect();
    if !values.is_empty() {
        changed.push(Attribute::new(name, values));
    }
    changed
}

#[test]
fn the_least_a_printer_says_is_a_description_with_nothing_else() {
    let described = printer::read(&answer(0, Tag::Printer, least(), &[])).expect("a description");
    assert_eq!(described.name, "p");
    assert_eq!(described.state, State::Processing);
    assert_eq!(described.state.word(), "processing");
    assert_eq!(described.reasons, [] as [String; 0]);
    assert_eq!(described.message, None);
    assert_eq!(described.endpoints.len(), 2);
    assert_eq!(described.endpoints[1].security, "none");
    assert_eq!(described.operations, [2, 11]);
    assert_eq!(described.copies, None);
    assert_eq!(described.media.supported, [] as [String; 0]);
    assert_eq!(described.media.default, None);
    assert_eq!(described.creation, [] as [String; 0]);
    assert_eq!(State::of(3), Some(State::Idle));
    assert_eq!(State::Idle.word(), "idle");
    assert_eq!(State::of(6), None);
}

/// The least description with `attribute` left out, and its refusal.
fn missing(attribute: &'static str) -> (Vec<Attribute>, Unusable) {
    (
        with(least(), attribute, Vec::new()),
        Unusable::Missing { attribute },
    )
}

/// The least description with `attribute` given `values`, and its refusal.
fn invalid(attribute: &'static str, values: Vec<Value>) -> (Vec<Attribute>, Unusable) {
    (
        with(least(), attribute, values),
        Unusable::Invalid { attribute },
    )
}

#[test]
fn a_description_lacking_what_it_requires_or_of_another_type_is_refused_by_what() {
    let cases = [
        missing("printer-uri-supported"),
        // One security and one authentication for each URI.
        invalid("uri-security-supported", keywords(&["tls"])),
        invalid("uri-authentication-supported", keywords(&["none"])),
        missing("printer-state"),
        invalid("printer-state", vec![Value::Enum(9)]),
        invalid("printer-state", vec![Value::Enum(3), Value::Enum(4)]),
        invalid("printer-state", keywords(&["idle"])),
        missing("printer-state-reasons"),
        missing("printer-is-accepting-jobs"),
        invalid("printer-is-accepting-jobs", vec![Value::Integer(1)]),
        missing("operations-supported"),
        missing("printer-name"),
        invalid("printer-name", vec![Value::name("a"), Value::name("b")]),
        invalid("printer-name", vec![Value::Integer(1)]),
        invalid("copies-supported", vec![Value::Range(0, 9)]),
        invalid("copies-supported", vec![Value::Integer(9)]),
        missing("document-format-supported"),
        missing("ipp-versions-supported"),
        invalid(
            "pwg-raster-document-resolution-supported",
            vec![Value::Integer(300)],
        ),
    ];
    for (attributes, expected) in cases {
        let read = printer::read(&answer(0, Tag::Printer, attributes, &[]));
        assert_eq!(read.err(), Some(expected));
    }
    assert!(matches!(
        printer::read(&answer(0, Tag::Job, least(), &[])),
        Err(Unusable::Missing {
            attribute: "printer-attributes-tag"
        })
    ));
    assert!(matches!(
        printer::read(&answer(0x0400, Tag::Printer, least(), &[])),
        Err(Unusable::Refused {
            status: Status(0x0400)
        })
    ));
    assert!(matches!(
        printer::read(b"<html>"),
        Err(Unusable::Malformed(_))
    ));
}

/// What a printer says of a job it took.
fn taken() -> Vec<Attribute> {
    vec![
        Attribute::new("job-id", vec![Value::Integer(12)]),
        Attribute::new(
            "job-uri",
            vec![Value::Uri("ipps://p/ipp/print/12".to_owned())],
        ),
        Attribute::new("job-state", vec![Value::Enum(3)]),
        Attribute::new("job-state-reasons", keywords(&["job-incoming"])),
        Attribute::new("job-state-message", vec![Value::text("Waiting")]),
    ]
}

#[test]
fn a_job_is_read_with_what_the_printer_ignored_of_it() {
    let read = job::read(&answer(0x0001, Tag::Job, taken(), &["sides", "media"])).expect("a job");
    assert_eq!(read.id, 12);
    assert_eq!(read.uri.as_deref(), Some("ipps://p/ipp/print/12"));
    assert_eq!(read.state, JobState::Pending);
    assert_eq!(read.reasons, ["job-incoming"]);
    assert_eq!(read.message.as_deref(), Some("Waiting"));
    assert_eq!(read.impressions, None);
    assert_eq!(read.ignored, ["sides", "media"]);
    assert_eq!(read.status, Status(0x0001));
    // Whether it began, as time-at-processing says (RFC 8011 section
    // 5.3.14.2): a time, no-value, unknown, or nothing said.
    assert_eq!(read.began, None);
    for (value, began) in [
        (Value::Integer(4), Some(true)),
        (Value::OutOfBand(OutOfBand::NoValue), Some(false)),
        (Value::OutOfBand(OutOfBand::Unknown), None),
    ] {
        let said = with(taken(), "time-at-processing", vec![value]);
        let read = job::read(&answer(0, Tag::Job, said, &[])).expect("a job");
        assert_eq!(read.began, began);
    }
    for (number, state, word, over) in [
        (3, JobState::Pending, "pending", false),
        (4, JobState::Held, "pending-held", false),
        (5, JobState::Processing, "processing", false),
        (6, JobState::Stopped, "processing-stopped", false),
        (7, JobState::Cancelled, "canceled", true),
        (8, JobState::Aborted, "aborted", true),
        (9, JobState::Completed, "completed", true),
    ] {
        assert_eq!(JobState::of(number), Some(state));
        assert_eq!(state.word(), word);
        assert_eq!(state.is_over(), over);
    }
    assert_eq!(JobState::of(10), None);
}

#[test]
fn a_job_lacking_its_number_or_state_or_with_one_out_of_range_is_refused() {
    let cases: Vec<(Vec<Attribute>, Unusable)> = vec![
        (
            with(taken(), "job-id", Vec::new()),
            Unusable::Missing {
                attribute: "job-id",
            },
        ),
        (
            with(taken(), "job-id", vec![Value::Integer(0)]),
            Unusable::Invalid {
                attribute: "job-id",
            },
        ),
        (
            with(taken(), "job-state", Vec::new()),
            Unusable::Missing {
                attribute: "job-state",
            },
        ),
        (
            with(taken(), "job-state", vec![Value::Enum(2)]),
            Unusable::Invalid {
                attribute: "job-state",
            },
        ),
        (
            with(taken(), "job-state-reasons", vec![Value::Integer(1)]),
            Unusable::Invalid {
                attribute: "job-state-reasons",
            },
        ),
        (
            with(taken(), "job-impressions-completed", keywords(&["one"])),
            Unusable::Invalid {
                attribute: "job-impressions-completed",
            },
        ),
        (
            with(taken(), "time-at-processing", keywords(&["soon"])),
            Unusable::Invalid {
                attribute: "time-at-processing",
            },
        ),
    ];
    for (attributes, expected) in cases {
        let read = job::read(&answer(0, Tag::Job, attributes, &[]));
        assert_eq!(read.err(), Some(expected));
    }
    assert!(matches!(
        job::read(&answer(0, Tag::Printer, taken(), &[])),
        Err(Unusable::Missing {
            attribute: "job-attributes-tag"
        })
    ));
    assert!(matches!(
        job::read(&answer(0x0406, Tag::Job, taken(), &[])),
        Err(Unusable::Refused {
            status: Status(0x0406)
        })
    ));
}

#[test]
fn an_attribute_said_to_have_no_value_is_read_as_absent_by_every_reader() {
    let unknown = || vec![Value::OutOfBand(OutOfBand::Unknown)];
    // Where it may be absent, it is none: a range, a string.
    let optional = with(
        with(least(), "copies-supported", unknown()),
        "printer-info",
        vec![Value::OutOfBand(OutOfBand::NoValue)],
    );
    let described = printer::read(&answer(0, Tag::Printer, optional, &[]))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(described.copies, None);
    assert_eq!(described.info, None);
    // Where it is required, it is missing: a number, numbers, a boolean,
    // strings.
    for required in [
        "printer-state",
        "operations-supported",
        "printer-is-accepting-jobs",
        "printer-name",
    ] {
        assert_eq!(
            printer::read(&answer(
                0,
                Tag::Printer,
                with(least(), required, unknown()),
                &[]
            ))
            .err(),
            Some(Unusable::Missing {
                attribute: required
            }),
            "{required}"
        );
    }
    // A job whose impressions the printer does not know yet is the job.
    let unknowing = with(taken(), "job-impressions-completed", unknown());
    let job = job::read(&answer(0, Tag::Job, unknowing, &[]))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(job.id, 12);
    assert_eq!(job.impressions, None);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn an_answer_with_any_byte_changed_is_read_with_what_it_requires_or_refused(at in any::<prop::sample::Index>(), byte in any::<u8>()) {
        let mut described = answer(0, Tag::Printer, least(), &[]);
        let index = at.index(described.len());
        described[index] = byte;
        if let Ok(read) = printer::read(&described) {
            prop_assert!(!read.endpoints.is_empty() && !read.formats.is_empty());
        }
        let mut said = answer(0, Tag::Job, taken(), &[]);
        let index = at.index(said.len());
        said[index] = byte;
        if let Ok(read) = job::read(&said) {
            prop_assert!(read.id >= 1);
        }
    }

    #[test]
    fn a_description_with_any_attribute_taken_out_is_read_or_refused_for_it(index in 0..11_usize) {
        let mut attributes = least();
        let taken = attributes.remove(index);
        match printer::read(&answer(0, Tag::Printer, attributes, &[])) {
            Ok(_) => prop_assert_eq!(taken.name.as_str(), "printer-state-message"),
            Err(Unusable::Missing { attribute } | Unusable::Invalid { attribute }) => {
                prop_assert!(
                    attribute == taken.name
                        || (taken.name == "printer-uri-supported"
                            && attribute.starts_with("uri-")),
                    "{} for {}", attribute, taken.name
                );
            }
            Err(other) => prop_assert!(false, "{}", atomos_error::said(&other)),
        }
    }
}
