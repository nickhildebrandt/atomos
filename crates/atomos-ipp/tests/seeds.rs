// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz targets `read_ipp_message`, `read_ipp_answer` and
//! `read_ipp_advertisement`, each written by the writers of the crates
//! that read them and held to what they write now; `ATOMOS_BLESS=1 cargo
//! test -p atomos-ipp --test seeds` writes them again. Each is read as what
//! it is, so that a run starts deep in its reader.

use std::path::{Path, PathBuf};

use atomos_dns::message::{CLASS_IN, Data, Flag, Flags, Message as Answer, Record};
use atomos_dns::name::Name;
use atomos_ipp::dnssd::{self, SECURE};
use atomos_ipp::message::{Attribute, Group, Message, Tag, Value};
use atomos_ipp::{job, printer};
use atomos_mdns::admission;
use atomos_mdns::{browse, message as mdns};

/// The seeds' directory of `target`.
fn corpus(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus")
        .join(target)
}

/// `bytes` held to the seed `name` of `target`, or written there where
/// `ATOMOS_BLESS=1` asks it.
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

#[test]
fn the_advertisement_fuzzer_s_seed_is_written_by_the_mdns_writer_and_read_as_a_printer() {
    let name = |text: &str| text.parse::<Name>().expect("a name");
    let record = |owner: &Name, data: Data| Record {
        name: owner.clone(),
        class: CLASS_IN,
        ttl: 4500,
        data,
    };
    let service = name(SECURE);
    let office = Name::below(b"Office", &service).expect("an instance");
    let host = name("office.local");
    let text = [
        "txtvers=1",
        "rp=ipp/print",
        "ty=Example Laser 1",
        "pdl=application/pdf,image/pwg-raster",
        "UUID=4d2a6c4e-1f0b-4c7d-9a51-0e2f3b6d7c81",
        "Color=T",
        "TLS=1.3",
    ]
    .map(|pair| pair.as_bytes().to_vec())
    .to_vec();
    let answer = Answer {
        id: 7,
        // A response, authoritative as every mDNS response is (RFC 6762
        // section 18.4).
        flags: Flags::default()
            .with(Flag::Response, true)
            .with(Flag::Authoritative, true),
        answers: vec![
            record(&service, Data::Pointer(office.clone())),
            record(
                &office,
                Data::Service {
                    priority: 0,
                    weight: 0,
                    port: 631,
                    target: host.clone(),
                },
            ),
            record(&office, Data::Text(text)),
            record(&host, Data::Address4([192, 168, 1, 20].into())),
        ],
        ..Answer::default()
    }
    .bytes()
    .expect("written");
    held("read_ipp_advertisement", "ipps-printer.bin", &answer);
    let read = mdns::read(&answer).expect("read");
    let printers = dnssd::printers(
        &browse::instances(&[read], &[service]),
        &admission::is_local,
    );
    assert_eq!(printers.len(), 1);
    assert!(printers[0].secure);
}
