// SPDX-License-Identifier: Apache-2.0

//! The seeds of the fuzz targets `read_print_request` and
//! `read_print_directory`, written by the writers the service and the
//! directory are held to, and held to what they write now; `ATOMOS_BLESS=1
//! cargo test -p atomos-printd --test seeds` writes them again. Each is
//! read as what it is, so that a run starts deep in the reader.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use atomos_ipp::message::{self, Attribute, Group, Message, Tag, Value};
use atomos_printd::directory;
use atomos_printd::http::{self, Body, Framing};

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

/// A Print-Job of a page, as libcups writes one.
fn print_job_request() -> Vec<u8> {
    let mut request = Message::new(0x0002, 1);
    request.groups.push(Group {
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
            Attribute::new(
                "printer-uri",
                vec![Value::Uri("ipp://localhost/printers/office".to_owned())],
            ),
            Attribute::new("requesting-user-name", vec![Value::name("alice")]),
            Attribute::new("job-name", vec![Value::name("Report")]),
            Attribute::new(
                "document-format",
                vec![Value::MimeMediaType("application/pdf".to_owned())],
            ),
        ],
    });
    request.groups.push(Group {
        tag: Tag::Job,
        attributes: vec![Attribute::new("copies", vec![Value::Integer(2)])],
    });
    request.document = b"%PDF-1.4\n%%EOF\n".to_vec();
    request.bytes().expect("a request")
}

/// Verifies: the seeds are what the writers write, and each reads as
/// what it is. Technique: golden files, blessed. Oracle: the readers.
#[test]
fn the_fuzzer_s_seeds_are_written_by_the_writers() {
    let ipp = print_job_request();
    let mut length = format!(
        "POST /printers/office HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\r\n",
        ipp.len()
    )
    .into_bytes();
    length.extend_from_slice(&ipp);
    let mut chunked = b"POST /printers/office HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/ipp\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n".to_vec();
    for piece in ipp.chunks(64) {
        chunked.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
        chunked.extend_from_slice(piece);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    for (name, sent, framing) in [
        (
            "print-job-by-length.bin",
            &length,
            Framing::Length(u64::try_from(ipp.len()).expect("a length")),
        ),
        ("print-job-in-chunks.bin", &chunked, Framing::Chunked),
    ] {
        let mut reader = &sent[..];
        let head = http::read_head(&mut reader).expect("read").expect("a head");
        assert_eq!(head.framing, framing);
        let mut body = Vec::new();
        Body::new(&mut reader, head.framing, 4096)
            .read_to_end(&mut body)
            .expect("the body");
        assert_eq!(message::read(&body).expect("a request").code, 0x0002);
        held("read_print_request", name, sent);
    }
    let printers = "office 4d2a6c4e-1f0b-4c7d-9a51-0e2f3b6d7c81 SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU default\n\
                    lab 00000000-0000-1000-8000-000000000002 SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU\n";
    assert_eq!(
        directory::Printers::read(printers)
            .expect("read")
            .entries()
            .len(),
        2
    );
    let rights = "office alice\nlab alice\nlab bob\n";
    assert!(
        directory::Rights::read(rights)
            .expect("read")
            .may_print("bob", "lab")
    );
    held(
        "read_print_directory",
        "printers.bin",
        &[[0].as_slice(), printers.as_bytes()].concat(),
    );
    held(
        "read_print_directory",
        "rights.bin",
        &[[1].as_slice(), rights.as_bytes()].concat(),
    );
}
