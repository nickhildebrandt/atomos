// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz targets `read_ipp_message` and `read_ipp_answer`,
//! each written by the writers of the crate that reads them and held to
//! what they write now; `ATOMOS_BLESS=1 cargo test -p atomos-ipp --test
//! seeds` writes them again. Each is read as what it is, so that a run
//! starts deep in its reader.

use std::path::{Path, PathBuf};

use atomos_ipp::message::{Attribute, Group, Message, Tag, Value};
use atomos_ipp::{job, printer};

/// The seeds' directory of `target`.
fn corpus(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target)
}

/// `bytes` held to the seed `name` of `target`, or written there under
/// `ATOMOS_BLESS=1`.
fn held(target: &str, name: &str, bytes: &[u8]) {
    let path = corpus(target).join(name);
    if atomos_testkit::golden::Mode::asked().blesses() {
        std::fs::write(&path, bytes).expect("the seed written");
    }
    let kept = std::fs::read(&path).expect("the seed");
    assert_eq!(kept, bytes, "{} is what the writer writes", path.display());
}

/// The attributes every message opens with.
fn opened() -> Vec<Attribute> {
    vec![
        Attribute::new(
            "attributes-charset",
            vec![Value::Charset("utf-8".to_owned())],
        ),
        Attribute::new(
            "attributes-natural-language",
            vec![Value::NaturalLanguage("en".to_owned())],
        ),
    ]
}

/// A message of `code` and `request` holding `groups`.
fn message(code: u16, request: u32, groups: Vec<(Tag, Vec<Attribute>)>) -> Message {
    let mut message = Message::new(code, request);
    message.groups = groups
        .into_iter()
        .map(|(tag, attributes)| Group { tag, attributes })
        .collect();
    message
}

/// The printer's address the seeds name.
const URI: &str = "ipps://printer.local:631/ipp/print";

/// A Print-Job request with its document.
fn print_job() -> Message {
    let mut operation = opened();
    operation.extend([
        Attribute::new("printer-uri", vec![Value::Uri(URI.to_owned())]),
        Attribute::new("requesting-user-name", vec![Value::name("person")]),
        Attribute::new("job-name", vec![Value::name("A page")]),
        Attribute::new(
            "document-format",
            vec![Value::MimeMediaType("application/pdf".to_owned())],
        ),
    ]);
    let mut print_job = message(
        0x0002,
        3,
        vec![
            (Tag::Operation, operation),
            (
                Tag::Job,
                vec![
                    Attribute::new("copies", vec![Value::Integer(2)]),
                    Attribute::new("sides", vec![Value::keyword("two-sided-long-edge")]),
                ],
            ),
        ],
    );
    print_job.document = b"%PDF-1.4\n%%EOF\n".to_vec();
    print_job
}

/// A printer's answer to Get-Printer-Attributes.
fn described() -> Message {
    let size = |x: i32, y: i32| {
        Value::Collection(vec![Attribute::new(
            "media-size",
            vec![Value::Collection(vec![
                Attribute::new("x-dimension", vec![Value::Integer(x)]),
                Attribute::new("y-dimension", vec![Value::Integer(y)]),
            ])],
        )])
    };
    message(
        0,
        1,
        vec![
            (Tag::Operation, opened()),
            (
                Tag::Printer,
                vec![
                    Attribute::new("printer-uri-supported", vec![Value::Uri(URI.to_owned())]),
                    Attribute::new("uri-security-supported", vec![Value::keyword("tls")]),
                    Attribute::new("uri-authentication-supported", vec![Value::keyword("none")]),
                    Attribute::new("printer-name", vec![Value::name("Office")]),
                    Attribute::new(
                        "printer-location",
                        vec![Value::Text {
                            text: "Raum 2.14".to_owned(),
                            language: Some("de".to_owned()),
                        }],
                    ),
                    Attribute::new("printer-state", vec![Value::Enum(3)]),
                    Attribute::new("printer-state-reasons", vec![Value::keyword("none")]),
                    Attribute::new("printer-is-accepting-jobs", vec![Value::Boolean(true)]),
                    Attribute::new("ipp-versions-supported", vec![Value::keyword("2.0")]),
                    Attribute::new(
                        "operations-supported",
                        vec![Value::Enum(2), Value::Enum(11)],
                    ),
                    Attribute::new(
                        "document-format-supported",
                        vec![Value::MimeMediaType("application/pdf".to_owned())],
                    ),
                    Attribute::new("copies-supported", vec![Value::Range(1, 99)]),
                    Attribute::new(
                        "media-col-database",
                        vec![size(21000, 29700), size(21590, 27940)],
                    ),
                ],
            ),
        ],
    )
}

/// A printer's answer to Print-Job, an attribute ignored.
fn job_taken() -> Message {
    message(
        0x0001,
        2,
        vec![
            (Tag::Operation, opened()),
            (
                Tag::Unsupported,
                vec![Attribute::new(
                    "sides",
                    vec![Value::keyword("two-sided-short-edge")],
                )],
            ),
            (
                Tag::Job,
                vec![
                    Attribute::new("job-id", vec![Value::Integer(1)]),
                    Attribute::new("job-uri", vec![Value::Uri(format!("{URI}/1"))]),
                    Attribute::new("job-state", vec![Value::Enum(5)]),
                    Attribute::new("job-state-reasons", vec![Value::keyword("job-printing")]),
                    Attribute::new("job-state-message", vec![Value::text("Printing")]),
                ],
            ),
        ],
    )
}

#[test]
fn the_message_fuzzer_s_seeds_are_written_by_the_writer() {
    held(
        "read_ipp_message",
        "print-job.bin",
        &print_job().bytes().expect("written"),
    );
    held(
        "read_ipp_message",
        "printer-attributes.bin",
        &described().bytes().expect("written"),
    );
}

#[test]
fn the_answer_fuzzer_s_seeds_are_written_by_the_writer_and_read_as_answers() {
    let described = described().bytes().expect("written");
    let taken = job_taken().bytes().expect("written");
    // The first byte chooses the reader: even a printer's, odd a job's.
    held(
        "read_ipp_answer",
        "printer.bin",
        &[&[0][..], &described].concat(),
    );
    held("read_ipp_answer", "job.bin", &[&[1][..], &taken].concat());
    assert_eq!(
        printer::read(&described).map(|printer| printer.name).ok(),
        Some("Office".to_owned())
    );
    assert_eq!(
        job::read(&taken).map(|job| job.ignored).ok(),
        Some(vec!["sides".to_owned()])
    );
}
