// SPDX-License-Identifier: Apache-2.0

//! The reader of `multipart/form-data` (RFC 7578, RFC 2046 section 5.1)
//! over bodies as browsers and clients send them, over every refusal the
//! module names, and over generated bodies (§7, property tests): a body
//! read in runs of any length reads as it reads whole, its parts' contents
//! are the bytes their writer wrote, it is never held whole, and no input
//! makes the reader panic. And its speed, measured.

use std::time::Instant;

use atomos_http::multipart::{Boundary, Error, Found, Limits, Reader, Undeclared};
use atomos_http::{Limits as HeadLimits, MediaType, Unreadable};
use proptest::prelude::*;

/// Room for every body the tests write but the limits' own.
const ROOMY: Limits = Limits {
    parts: 16,
    head: HeadLimits {
        line: 1024,
        fields: 4,
        head: 4096,
    },
    name: 128,
    value: 1 << 16,
    file: 1 << 20,
};

/// A part as it was read: its name, its file's name, its media type as
/// written, and its content.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Read {
    name: String,
    filename: Option<String>,
    media_type: Option<String>,
    content: Vec<u8>,
}

/// The parts `body`, under the content type `content_type`, reads to when
/// handed to the reader in runs of `run` bytes, and the most bytes the
/// reader left untaken at once.
fn read_in_runs(
    content_type: &str,
    body: &[u8],
    limits: Limits,
    run: usize,
) -> Result<(Vec<Read>, usize), Error> {
    let boundary = Boundary::read(content_type).expect("a test's content type declares a boundary");
    let mut reader = Reader::new(&boundary, limits);
    let mut held = Vec::new();
    let mut parts: Vec<Read> = Vec::new();
    let mut most_held = 0;
    let mut given = 0;
    loop {
        let step = reader.read(&held)?;
        let wanting = step.found == Found::Wanting;
        match step.found {
            Found::Part(part) => parts.push(Read {
                name: part.name().to_owned(),
                filename: part.filename().map(str::to_owned),
                media_type: part.media_type().map(|media_type| {
                    format!("{}/{}", media_type.top_level(), media_type.subtype())
                }),
                content: Vec::new(),
            }),
            Found::Content(range) => parts
                .last_mut()
                .expect("content follows a part's head")
                .content
                .extend_from_slice(&held[range]),
            Found::Wanting | Found::Closed => {}
        }
        held.drain(..step.taken);
        if wanting {
            if given == body.len() {
                reader.end(&held)?;
                return Ok((parts, most_held));
            }
            let next = (given + run).min(body.len());
            held.extend_from_slice(&body[given..next]);
            given = next;
            most_held = most_held.max(held.len());
        }
    }
}

/// The parts `body` reads to whole, under the boundary `boundary`.
fn read_whole(boundary: &str, body: &[u8]) -> Result<Vec<Read>, Error> {
    read_in_runs(
        &format!("multipart/form-data; boundary={boundary}"),
        body,
        ROOMY,
        body.len().max(1),
    )
    .map(|(parts, _)| parts)
}

/// A part read: a field's value, or a file of a media type.
fn part(name: &str, filename: Option<&str>, media_type: Option<&str>, content: &[u8]) -> Read {
    Read {
        name: name.to_owned(),
        filename: filename.map(str::to_owned),
        media_type: media_type.map(str::to_owned),
        content: content.to_vec(),
    }
}

/// Verifies: REQ-FORMAT-274. Technique: boundary, a fault beside a limit,
/// in runs of every length. Oracle: specification, a body is refused alike
/// whatever runs it comes in.
#[test]
fn a_fault_beside_a_limit_is_named_alike_whatever_runs() {
    let limits = Limits {
        value: 64,
        head: HeadLimits {
            line: 96,
            fields: 4,
            head: 4096,
        },
        ..ROOMY
    };
    let mut value = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n".to_vec();
    value.extend_from_slice(&[b'a'; 63]);
    value.extend_from_slice(b"\xe2\x82A\r\n--b--");
    let mut head = b"--b\r\n".to_vec();
    head.extend_from_slice(&[b'A'; 100]);
    head.extend_from_slice(b"\n\r\n\r\n1\r\n--b--");
    for (body, refusal) in [
        (value, Error::Long { at: 49, most: 64 }),
        // The head's line is past its limit at its 97th byte, before the
        // line feed alone that ends it shows: the fault its first bytes
        // show, as a head is judged however it comes (grammar's Lines).
        (
            head,
            Error::Head {
                at: 5,
                source: atomos_http::Error::Long { line: 1, most: 96 },
            },
        ),
    ] {
        for run in 1..=body.len() {
            assert_eq!(
                read_in_runs("multipart/form-data; boundary=b", &body, limits, run)
                    .map(|(parts, _)| parts),
                Err(refusal.clone()),
                "runs of {run}"
            );
        }
    }
}

/// Chromium 131's body of a form with a text field, a text area with two
/// lines, a file and an empty file input, its boundary its own.
const CHROMIUM: &[u8] = b"------WebKitFormBoundaryJ3qVz8a1Xk7cQ2bW\r\n\
Content-Disposition: form-data; name=\"title\"\r\n\r\n\
R\xc3\xa9sum\xc3\xa9 & \"quotes\"\r\n\
------WebKitFormBoundaryJ3qVz8a1Xk7cQ2bW\r\n\
Content-Disposition: form-data; name=\"notes\"\r\n\r\n\
line one\r\nline two\r\n\
------WebKitFormBoundaryJ3qVz8a1Xk7cQ2bW\r\n\
Content-Disposition: form-data; name=\"upload\"; filename=\"report (final).pdf\"\r\n\
Content-Type: application/pdf\r\n\r\n\
%PDF-1.7\r\n\x00\xff--\r\n-\r\n\
------WebKitFormBoundaryJ3qVz8a1Xk7cQ2bW\r\n\
Content-Disposition: form-data; name=\"optional\"; filename=\"\"\r\n\
Content-Type: application/octet-stream\r\n\r\n\
\r\n\
------WebKitFormBoundaryJ3qVz8a1Xk7cQ2bW--\r\n";

/// Firefox 133's body of a form with a field and a file, its boundary its
/// own.
const FIREFOX: &[u8] = b"----geckoformboundary4c2b6f0d9e8a7f1b3c5d\r\n\
Content-Disposition: form-data; name=\"q\"\r\n\r\n\
SELECT 1\r\n\
----geckoformboundary4c2b6f0d9e8a7f1b3c5d\r\n\
Content-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\
Content-Type: text/plain\r\n\r\n\
hello\n\r\n\
----geckoformboundary4c2b6f0d9e8a7f1b3c5d--\r\n";

/// curl 8.14's body of `-F a=1 -F b=@x.bin`, which ends its closing
/// delimiter with a line's end too.
const CURL: &[u8] = b"--------------------------Yx2ZhW9oQm7Bv3Nc5Tk1Lp\r\n\
Content-Disposition: form-data; name=\"a\"\r\n\r\n\
1\r\n\
--------------------------Yx2ZhW9oQm7Bv3Nc5Tk1Lp\r\n\
Content-Disposition: form-data; name=\"b\"; filename=\"x.bin\"\r\n\
Content-Type: application/octet-stream\r\n\r\n\
\x01\x02\r\n\
--------------------------Yx2ZhW9oQm7Bv3Nc5Tk1Lp--\r\n";

/// Verifies: REQ-FORMAT-274. Technique: scenario, each browser's and
/// client's body. Oracle: specification, RFC 7578 and the WHATWG HTML
/// Standard's `multipart/form-data` encoding algorithm.
#[test]
fn bodies_as_browsers_and_clients_send_them_read_part_by_part() {
    assert_eq!(
        read_whole("----WebKitFormBoundaryJ3qVz8a1Xk7cQ2bW", CHROMIUM),
        Ok(vec![
            part(
                "title",
                None,
                None,
                "R\u{e9}sum\u{e9} & \"quotes\"".as_bytes()
            ),
            part("notes", None, None, b"line one\r\nline two"),
            part(
                "upload",
                Some("report (final).pdf"),
                Some("application/pdf"),
                b"%PDF-1.7\r\n\x00\xff--\r\n-",
            ),
            part("optional", Some(""), Some("application/octet-stream"), b""),
        ])
    );
    assert_eq!(
        read_whole("--geckoformboundary4c2b6f0d9e8a7f1b3c5d", FIREFOX),
        Ok(vec![
            part("q", None, None, b"SELECT 1"),
            part("f", Some("a.txt"), Some("text/plain"), b"hello\n"),
        ])
    );
    assert_eq!(
        read_whole("------------------------Yx2ZhW9oQm7Bv3Nc5Tk1Lp", CURL),
        Ok(vec![
            part("a", None, None, b"1"),
            part(
                "b",
                Some("x.bin"),
                Some("application/octet-stream"),
                b"\x01\x02"
            ),
        ])
    );
}

/// Verifies: REQ-FORMAT-274. Technique: partition, the body's end and an
/// empty form. Oracle: specification, RFC 2046 section 5.1.1.
#[test]
fn a_body_ends_at_its_closing_delimiter_with_its_line_s_end_or_at_once() {
    let one = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--";
    assert_eq!(read_whole("b", one), Ok(vec![part("a", None, None, b"1")]));
    assert_eq!(
        read_whole("b", b"--b--\r\n"),
        Ok(Vec::new()),
        "a form with no field"
    );
    assert_eq!(read_whole("b", b"--b--"), Ok(Vec::new()));
}

/// Verifies: REQ-FORMAT-274. Technique: state-transition, each reading's
/// finding in turn. Oracle: specification, the reader's contract.
#[test]
fn each_reading_says_what_it_took_and_found() {
    let boundary = Boundary::read("multipart/form-data; boundary=b").expect("a boundary");
    let mut reader = Reader::new(&boundary, ROOMY);
    let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nxy\r\n--b--\r\n";
    let head = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n".len();
    let step = reader.read(&body[..3]).expect("a beginning");
    assert_eq!((step.taken, step.found), (0, Found::Wanting));
    let step = reader.read(body).expect("a head");
    assert_eq!(step.taken, head);
    let Found::Part(part) = step.found else {
        panic!("a part's head, not {:?}", step.found);
    };
    assert_eq!(part.head().len(), 1);
    assert_eq!(part.media_type(), None);
    let step = reader.read(&body[head..head + 2]).expect("no content yet");
    assert_eq!(
        (step.taken, step.found),
        (0, Found::Wanting),
        "xy may begin a delimiter"
    );
    let rest = &body[head..];
    let step = reader.read(rest).expect("content");
    assert_eq!((step.taken, step.found), (2, Found::Content(0..2)));
    let step = reader.read(&rest[2..]).expect("the close");
    assert_eq!((step.taken, step.found), (7, Found::Closed));
    let step = reader.read(&rest[9..]).expect("the line's end");
    assert_eq!((step.taken, step.found), (2, Found::Wanting));
    assert_eq!(reader.end(b""), Ok(()));
    assert_eq!(reader.read(b"x"), Err(Error::After { at: 60 }));
    assert_eq!(
        reader.read(b""),
        Err(Error::After { at: 60 }),
        "refused for good"
    );
    assert_eq!(reader.end(b""), Err(Error::After { at: 60 }));
}

/// Verifies: REQ-FORMAT-274. Technique: boundary, the end of a body at
/// each state. Oracle: specification, RFC 2046 section 5.1.1.
#[test]
fn a_body_that_ends_early_or_runs_on_is_refused_at_its_end() {
    let boundary = Boundary::read("multipart/form-data; boundary=b").expect("a boundary");
    let fresh = Reader::new(&boundary, ROOMY);
    assert_eq!(fresh.end(b""), Err(Error::Unclosed { at: 0 }));
    assert_eq!(fresh.end(b"--b"), Err(Error::Unclosed { at: 3 }));
    let mut closed = Reader::new(&boundary, ROOMY);
    let step = closed.read(b"--b--\r").expect("the close");
    assert_eq!((step.taken, step.found), (5, Found::Closed));
    assert_eq!(
        closed.end(b"\r\n"),
        Ok(()),
        "a line's end not handed to a reading"
    );
    assert_eq!(closed.end(b"\r"), Err(Error::After { at: 5 }));
    assert_eq!(closed.end(b"x"), Err(Error::After { at: 5 }));
    assert_eq!(closed.end(b"\r\nx"), Err(Error::After { at: 7 }));
    let mut short = Reader::new(&boundary, ROOMY);
    let step = short
        .read(b"-")
        .expect("what may begin the first delimiter");
    assert_eq!((step.taken, step.found), (0, Found::Wanting));
    assert_eq!(
        Reader::new(&boundary, ROOMY)
            .read(b"x")
            .map(|step| step.taken),
        Err(Error::Preamble)
    );
    let mut ended = Reader::new(&boundary, ROOMY);
    let step = ended
        .read(b"--b--\r\n")
        .expect("the close and its line's end");
    assert_eq!((step.taken, step.found), (5, Found::Closed));
    assert_eq!(ended.read(b"\r\n").map(|step| step.taken), Ok(2));
    assert_eq!(ended.end(b"\r\n"), Err(Error::After { at: 7 }));
}

/// The body `--b`, one part whose head is `head` and whose content is
/// `content`, and the close.
fn one_part(head: &str, content: &[u8]) -> Vec<u8> {
    let mut body = format!("--b\r\n{head}\r\n\r\n").into_bytes();
    body.extend_from_slice(content);
    body.extend_from_slice(b"\r\n--b--\r\n");
    body
}

/// Verifies: REQ-FORMAT-275. Technique: partition, each form of the body's
/// framing two readers read differently. Oracle: specification, RFC 2046
/// section 5.1.1 and the module's list.
#[test]
fn a_framing_two_readers_read_differently_is_refused_where_it_stands() {
    let field = "Content-Disposition: form-data; name=\"a\"";
    for (body, refusal) in [
        (b"preamble\r\n--b--\r\n".to_vec(), Error::Preamble),
        (b"\r\n--b--\r\n".to_vec(), Error::Preamble),
        (b"--c--\r\n".to_vec(), Error::Preamble),
        (
            b"--b\r\n\r\n1\r\n--b--".to_vec(),
            Error::Disposition { at: 5 },
        ),
        (b"--b \r\n--b--".to_vec(), Error::Delimiter { at: 3 }),
        (b"--b\n\r\n".to_vec(), Error::Delimiter { at: 3 }),
        (b"--b--\r\nepilogue".to_vec(), Error::After { at: 7 }),
        (b"--b--epilogue".to_vec(), Error::After { at: 5 }),
        (
            format!("--b\r\n{field}\r\n\r\n1\r\n--b \r\n--b--").into_bytes(),
            Error::Delimiter { at: 55 },
        ),
        (
            format!("--b\r\n{field}\r\n\r\n1\r\n--bx\r\n--b--").into_bytes(),
            Error::Delimiter { at: 55 },
        ),
        (
            format!("--b\r\n{field}\r\n\r\n1\n--b\r\n--b--").into_bytes(),
            Error::Stray { at: 51 },
        ),
        (
            format!("--b\r\n{field}\r\n\r\n1--b\r\n--b--").into_bytes(),
            Error::Stray { at: 50 },
        ),
        (
            format!("--b\r\n{field}\r\n\r\n--b\r\n--b--").into_bytes(),
            Error::Stray { at: 49 },
        ),
        (
            format!("--b\r\n{field}; filename=\"--b\"\r\n\r\n1\r\n--b--").into_bytes(),
            Error::Stray { at: 57 },
        ),
        (
            format!("--b\r\n{field}\r\n\r\n1").into_bytes(),
            Error::Unclosed { at: 50 },
        ),
        (
            format!("--b\r\n{field}\r\n\r\n1\r\n--b").into_bytes(),
            Error::Unclosed { at: 55 },
        ),
    ] {
        assert_eq!(
            read_whole("b", &body).map(|_| ()),
            Err(refusal),
            "{}",
            body.escape_ascii()
        );
    }
}

/// Verifies: REQ-FORMAT-275. Technique: partition, each head two readers
/// read differently. Oracle: specification, RFC 7578 sections 4.2 to 4.7,
/// RFC 9112 section 5 and the module's list.
#[test]
fn a_head_two_readers_read_differently_is_refused() {
    let name = "Content-Disposition: form-data; name=\"a\"";
    let head = |error: atomos_http::Error| Error::Head {
        at: 5,
        source: error,
    };
    for (head_text, refusal) in [
        (
            format!("{name}\nX: y"),
            head(atomos_http::Error::BareLineFeed { line: 1 }),
        ),
        (
            format!("{name}\r\n continued"),
            head(atomos_http::Error::Folded { line: 2 }),
        ),
        (
            "Content-Disposition : form-data; name=\"a\"".to_owned(),
            head(atomos_http::Error::FieldName { line: 1 }),
        ),
        (
            "Content-Disposition: form-data; name=\"a\x00\"".to_owned(),
            head(atomos_http::Error::FieldValue { line: 1 }),
        ),
        (
            format!("{name}\r\nContent-Disposition: form-data; name=\"b\""),
            Error::Disposition { at: 5 },
        ),
        (
            "Content-Type: text/plain".to_owned(),
            Error::Disposition { at: 5 },
        ),
        (
            "Content-Disposition: attachment; name=\"a\"".to_owned(),
            Error::Disposition { at: 5 },
        ),
        (
            format!("{name}\r\nContent-Type: text/plain\r\nContent-Type: text/html"),
            Error::Types { at: 5 },
        ),
        (
            format!("{name}\r\nContent-Transfer-Encoding: base64"),
            Error::TransferEncoding { at: 5 },
        ),
        (
            format!("{name}\r\nX-Note: 1"),
            Error::Field {
                at: 5,
                name: "X-Note".to_owned(),
            },
        ),
    ] {
        assert_eq!(
            read_whole("b", &one_part(&head_text, b"1")),
            Err(refusal),
            "{}",
            head_text.escape_debug()
        );
    }
    let mut unreadable = b"--b\r\nContent-Disposition: form-data; name=\"\xff\"\r\n\r\n".to_vec();
    unreadable.extend_from_slice(b"1\r\n--b--");
    assert_eq!(
        read_whole("b", &unreadable),
        Err(Error::Escaped { at: 5 }),
        "a value not UTF-8"
    );
}

/// Verifies: REQ-FORMAT-275. Technique: partition, each disposition two
/// readers read differently. Oracle: specification, RFC 7578 section 4.2,
/// RFC 9110 section 5.6.6 and the module's list.
#[test]
fn a_disposition_two_readers_read_differently_is_refused() {
    let name = "Content-Disposition: form-data; name=\"a\"";
    for (head_text, refusal) in [
        (
            "Content-Disposition: form-data; name=\"a\"; name=\"b\"".to_owned(),
            Error::Parameters {
                at: 5,
                source: Unreadable::Twice {
                    name: "name".to_owned(),
                },
            },
        ),
        (
            "Content-Disposition: form-data; name=\"a\" ; filename=x\"".to_owned(),
            Error::Parameters {
                at: 5,
                source: Unreadable::Separator { at: 32 },
            },
        ),
        (
            "Content-Disposition: form-data; name = \"a\"".to_owned(),
            Error::Parameters {
                at: 5,
                source: Unreadable::Token { at: 11 },
            },
        ),
        (
            "Content-Disposition: form-data; name=\"a\\\"b\"".to_owned(),
            Error::Escaped { at: 5 },
        ),
        (
            format!("{name}; filename=\"report %22final%22.pdf\""),
            Error::Escaped { at: 5 },
        ),
        (
            "Content-Disposition: form-data; name=\"a%0db\"".to_owned(),
            Error::Escaped { at: 5 },
        ),
        (
            "Content-Disposition: form-data; name=\"a%0Ab\"".to_owned(),
            Error::Escaped { at: 5 },
        ),
        (
            format!("{name}; filename*=UTF-8''a.php"),
            Error::Extended { at: 5 },
        ),
        (format!("{name}; filename*0=a"), Error::Extended { at: 5 }),
        (
            format!("{name}; size=3"),
            Error::Parameter {
                at: 5,
                name: "size".to_owned(),
            },
        ),
        (
            "Content-Disposition: form-data".to_owned(),
            Error::Unnamed { at: 5 },
        ),
        (
            "Content-Disposition: form-data; name=\"\"".to_owned(),
            Error::Unnamed { at: 5 },
        ),
        (
            "Content-Disposition: form-data; filename=\"a\"".to_owned(),
            Error::Unnamed { at: 5 },
        ),
        (
            format!("{name}; filename=\"../a\""),
            Error::Filename { at: 5 },
        ),
        (
            format!("{name}; filename=\"a.php.\""),
            Error::Filename { at: 5 },
        ),
        (
            format!("{name}; filename=\"a.php:.jpg\""),
            Error::Filename { at: 5 },
        ),
        (
            "Content-Disposition: form-data; name='a'".to_owned(),
            Error::Escaped { at: 5 },
        ),
        (
            format!("{name}; filename='shell.php'"),
            Error::Escaped { at: 5 },
        ),
        (
            format!("{name}; filename=\"a.asp::$DATA\""),
            Error::Filename { at: 5 },
        ),
    ] {
        assert_eq!(
            read_whole("b", &one_part(&head_text, b"1")),
            Err(refusal),
            "{}",
            head_text.escape_debug()
        );
    }
}

/// Verifies: REQ-FORMAT-275. Technique: partition, an empty parameter of a
/// disposition where it can stand, and a `;` quoted. Oracle: reference, Go
/// refuses the part and the others read it (the recorded readings).
#[test]
fn an_empty_parameter_of_a_disposition_is_refused() {
    let name = "Content-Disposition: form-data; name=\"a\"";
    for head_text in [
        "Content-Disposition: form-data;; name=\"a\"".to_owned(),
        format!("{name};"),
        format!("{name}; filename=\"x\" ;"),
    ] {
        assert_eq!(
            read_whole("b", &one_part(&head_text, b"1")),
            Err(Error::Empty { at: 5 }),
            "{head_text}"
        );
    }
    assert_eq!(
        read_whole(
            "b",
            &one_part("Content-Disposition: form-data; name=\";;\" ", b"1")
        ),
        Ok(vec![part(";;", None, None, b"1")]),
        "a `;` quoted is no parameter's end"
    );
}

/// Verifies: REQ-FORMAT-275. Technique: partition, each part's type two
/// readers read differently. Oracle: specification, RFC 7578 sections 4.3
/// and 4.4, RFC 9110 section 8.3.1.
#[test]
fn a_part_s_type_two_readers_read_differently_is_refused() {
    let name = "Content-Disposition: form-data; name=\"a\"";
    for (head_text, refusal) in [
        (
            format!("{name}\r\nContent-Type: multipart/mixed; boundary=c"),
            Error::Nested { at: 5 },
        ),
        (
            format!("{name}\r\nContent-Type: text/plain; charset=ibm037"),
            Error::Charset { at: 5 },
        ),
        (
            format!("{name}\r\nContent-Type: text/plain; charset=\"UTF-16\""),
            Error::Charset { at: 5 },
        ),
        (
            format!("{name}\r\nContent-Type: text"),
            Error::Parameters {
                at: 5,
                source: Unreadable::Separator { at: 4 },
            },
        ),
    ] {
        assert_eq!(
            read_whole("b", &one_part(&head_text, b"1")),
            Err(refusal),
            "{}",
            head_text.escape_debug()
        );
    }
}

/// Verifies: REQ-FORMAT-275. Technique: partition, each content two readers
/// read differently. Oracle: specification, RFC 7578 sections 4.2 and 4.6
/// and the module's list.
#[test]
fn a_content_two_readers_read_differently_is_refused() {
    let name = "Content-Disposition: form-data; name=\"a\"";
    for (head, content, refusal) in [
        (name.to_owned(), &b"x\x00y"[..], Error::Zero { at: 50 }),
        (name.to_owned(), b"\xc3(", Error::Utf8 { at: 49 }),
        (name.to_owned(), b"ok\xe2\x82", Error::Utf8 { at: 51 }),
        (name.to_owned(), b"\xc0\xaf", Error::Utf8 { at: 49 }),
        (
            "Content-Disposition: form-data; name=\"_charset_\"".to_owned(),
            b"ibm037",
            Error::Charset { at: 57 },
        ),
        (
            "Content-Disposition: form-data; name=\"_charset_\"".to_owned(),
            b"utf-8 but a long run past it",
            Error::Charset { at: 57 },
        ),
        (
            format!("{name}; filename=\"\""),
            b"payload",
            Error::Unchosen { at: 62 },
        ),
    ] {
        assert_eq!(
            read_whole("b", &one_part(&head, content)),
            Err(refusal),
            "{head} {}",
            content.escape_ascii()
        );
    }
    let charset = "Content-Disposition: form-data; name=\"_charset_\"";
    for plain in [&b"UTF-8"[..], b"us-ascii"] {
        assert_eq!(
            read_whole("b", &one_part(charset, plain)).map(|parts| parts.len()),
            Ok(1)
        );
    }
    assert_eq!(
        read_whole(
            "b",
            &one_part(&format!("{name}; filename=\"a\""), b"x\x00\xff")
        ),
        Ok(vec![part("a", Some("a"), None, b"x\x00\xff")]),
        "a file's bytes are its own"
    );
}

/// Verifies: REQ-FORMAT-275. Technique: partition, each content type a
/// body's reader is refused. Oracle: specification, RFC 7578 section 4.1,
/// RFC 2046 section 5.1.1.
#[test]
fn a_body_s_content_type_declares_one_boundary_or_is_refused() {
    for good in [
        "multipart/form-data; boundary=b",
        "Multipart/Form-Data;boundary=\"----WebKitFormBoundaryJ3qVz8a1Xk7cQ2bW\"",
        "multipart/form-data; charset=UTF-8; boundary=\"a'()+_,-./:=?Z\"",
        "multipart/form-data; boundary=1234567890123456789012345678901234567890123456789012345678901234567890",
    ] {
        assert!(Boundary::read(good).is_ok(), "{good}");
    }
    for (bad, refusal) in [
        (
            "multipart/form-data; boundary=\"a\\b\"",
            Undeclared::Escaped,
        ),
        (
            "multipart",
            Undeclared::Type(Unreadable::Separator { at: 9 }),
        ),
        ("multipart/mixed; boundary=b", Undeclared::Form),
        ("application/x-www-form-urlencoded", Undeclared::Form),
        (
            "multipart/form-data; boundary=a; boundary=b",
            Undeclared::Type(Unreadable::Twice {
                name: "boundary".to_owned(),
            }),
        ),
        (
            "multipart/form-data; boundary=b; type=x",
            Undeclared::Parameter {
                name: "type".to_owned(),
            },
        ),
        (
            "multipart/form-data; boundary=b; charset=utf-16",
            Undeclared::Charset,
        ),
        ("multipart/form-data;; boundary=b", Undeclared::Empty),
        ("multipart/form-data; boundary=b;", Undeclared::Empty),
        ("multipart/form-data; boundary=b ; \t", Undeclared::Empty),
        ("multipart/form-data", Undeclared::Boundary),
        ("multipart/form-data; boundary=\"\"", Undeclared::Boundary),
        (
            "multipart/form-data; boundary=\"a b\"",
            Undeclared::Boundary,
        ),
        (
            "multipart/form-data; boundary=\"a;b\"",
            Undeclared::Boundary,
        ),
        (
            "multipart/form-data; boundary=12345678901234567890123456789012345678901234567890123456789012345678901",
            Undeclared::Boundary,
        ),
    ] {
        assert_eq!(Boundary::read(bad), Err(refusal), "{bad}");
    }
}

/// Verifies: REQ-FORMAT-276. Technique: boundary, each limit met and
/// passed. Oracle: specification, the caller's limits.
#[test]
fn each_limit_is_taken_up_to_its_value_and_refused_past_it() {
    let two = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n\
--b\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--b--";
    let ct = "multipart/form-data; boundary=b";
    let parts = |most| Limits {
        parts: most,
        ..ROOMY
    };
    assert_eq!(
        read_in_runs(ct, two, parts(2), 64).map(|(read, _)| read.len()),
        Ok(2)
    );
    assert_eq!(
        read_in_runs(ct, two, parts(1), 64),
        Err(Error::Parts { most: 1 })
    );
    let field = "Content-Disposition: form-data; name=\"abc\"";
    let named = |most| Limits {
        name: most,
        ..ROOMY
    };
    assert!(read_in_runs(ct, &one_part(field, b"1"), named(3), 64).is_ok());
    assert_eq!(
        read_in_runs(ct, &one_part(field, b"1"), named(2), 64),
        Err(Error::Name { at: 5, most: 2 })
    );
    let file = "Content-Disposition: form-data; name=\"a\"; filename=\"abcd\"";
    assert_eq!(
        read_in_runs(ct, &one_part(file, b"1"), named(3), 64),
        Err(Error::Name { at: 5, most: 3 })
    );
    let valued = |most| Limits {
        value: most,
        ..ROOMY
    };
    assert!(read_in_runs(ct, &one_part(field, b"12345"), valued(5), 1).is_ok());
    assert_eq!(
        read_in_runs(ct, &one_part(field, b"123456"), valued(5), 1),
        Err(Error::Long { at: 51, most: 5 })
    );
    let filed = |most| Limits {
        file: most,
        ..ROOMY
    };
    assert!(read_in_runs(ct, &one_part(file, b"12345"), filed(5), 3).is_ok());
    assert!(
        read_in_runs(ct, &one_part(field, b"12345"), filed(4), 3).is_ok(),
        "a field's value is no file"
    );
    assert_eq!(
        read_in_runs(ct, &one_part(file, b"123456"), filed(5), 3),
        Err(Error::Long { at: 66, most: 5 })
    );
    let head = |line, fields, bytes| Limits {
        head: HeadLimits {
            line,
            fields,
            head: bytes,
        },
        ..ROOMY
    };
    let typed = "Content-Disposition: form-data; name=\"a\"\r\nContent-Type: text/plain";
    assert!(read_in_runs(ct, &one_part(typed, b"1"), head(40, 2, 70), 64).is_ok());
    for (limits, source) in [
        (
            head(39, 2, 70),
            atomos_http::Error::Long { line: 1, most: 39 },
        ),
        (head(40, 1, 70), atomos_http::Error::Crowded { most: 1 }),
        (head(40, 2, 69), atomos_http::Error::Large { most: 69 }),
    ] {
        assert_eq!(
            read_in_runs(ct, &one_part(typed, b"1"), limits, 64),
            Err(Error::Head { at: 5, source })
        );
    }
}

/// Verifies: REQ-FORMAT-275. Technique: partition, each refusal said.
/// Oracle: specification, the refusal's words.
#[test]
fn a_refusal_says_where_it_stands_and_why() {
    assert_eq!(
        atomos_error::said(&Error::Head {
            at: 5,
            source: atomos_http::Error::Folded { line: 2 }
        }),
        "the head of the part at byte 5 does not read as fields: line 2 begins with white space, a field folded over lines, which RFC 9112 sections 2.2 and 5.2 refuse"
    );
    for (refusal, said) in [
        (
            Error::Preamble,
            "the body does not begin with its first delimiter",
        ),
        (
            Error::Stray { at: 9 },
            "byte 9 begins the boundary where no delimiter stands",
        ),
        (
            Error::Unclosed { at: 12 },
            "the body ends at byte 12 before its closing delimiter",
        ),
        (
            Error::Unchosen { at: 3 },
            "byte 3 is content of a part whose file's name is empty",
        ),
        (
            Error::Long { at: 4, most: 1 },
            "the part whose content begins at byte 4 holds more than 1 bytes",
        ),
        (
            Error::Empty { at: 5 },
            "the head of the part at byte 5 holds an empty parameter, which some readers refuse and others pass over",
        ),
    ] {
        assert_eq!(refusal.to_string(), said);
    }
    assert_eq!(
        atomos_error::said(&Undeclared::Type(Unreadable::Token { at: 0 })),
        "the content type does not read as a media type: byte 0 begins no token"
    );
}

/// Verifies: REQ-FORMAT-277. Technique: partition, each part of a media
/// type. Oracle: specification, RFC 9110 section 8.3.1.
#[test]
fn a_media_type_reads_as_its_type_subtype_and_parameters() {
    let media_type = MediaType::read("Text/HTML;Charset=\"utf-8\" ; q=1").expect("a media type");
    assert_eq!(
        (media_type.top_level(), media_type.subtype()),
        ("Text", "HTML")
    );
    assert!(media_type.is("text", "html"));
    assert!(!media_type.is("text", "plain"));
    assert_eq!(media_type.parameter("charset"), Some("utf-8"));
    assert_eq!(media_type.parameters().len(), 2);
    assert_eq!(media_type.parameter("boundary"), None);
    for (text, refusal) in [
        ("", Unreadable::Token { at: 0 }),
        ("/html", Unreadable::Token { at: 0 }),
        ("text", Unreadable::Separator { at: 4 }),
        ("text/", Unreadable::Token { at: 5 }),
        ("text/html x", Unreadable::Separator { at: 10 }),
        ("text/html;a", Unreadable::Token { at: 10 }),
    ] {
        assert_eq!(MediaType::read(text), Err(refusal), "{text}");
    }
}

/// A field's name: letters, digits and what PHP and Rails read as nesting.
fn field_name() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_.\\[\\] -]{1,12}"
}

/// A part a body is written from: its name, its file's name if it is a
/// file, and its content -- a value's UTF-8 without a zero byte, a file's
/// any bytes, the boundary's own characters and line ends among them.
fn written_part() -> impl Strategy<Value = Read> {
    prop_oneof![
        (field_name(), "[^\u{0}]{0,24}").prop_map(|(name, value)| part(
            &name,
            None,
            None,
            value.as_bytes()
        )),
        (
            field_name(),
            "[A-Za-z0-9_ -]{0,8}[A-Za-z0-9_]\\.[a-z]{1,4}",
            proptest::collection::vec(
                prop_oneof![any::<u8>(), Just(b'\r'), Just(b'\n'), Just(b'-')],
                0..64
            ),
        )
            .prop_map(|(name, filename, content)| part(
                &name,
                Some(&filename),
                Some("application/octet-stream"),
                &content
            )),
    ]
}

/// The body `parts` are written as under the boundary `boundary`, as a
/// browser writes it.
fn browser_body(boundary: &str, parts: &[Read]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"",
                part.name
            )
            .as_bytes(),
        );
        if let Some(filename) = &part.filename {
            body.extend_from_slice(format!("; filename=\"{filename}\"").as_bytes());
        }
        if let Some(media_type) = &part.media_type {
            body.extend_from_slice(format!("\r\nContent-Type: {media_type}").as_bytes());
        }
        body.extend_from_slice(b"\r\n\r\n");
        body.extend_from_slice(&part.content);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    body
}

/// The boundary a browser would choose for a body: one its parts' bytes
/// never hold after two dashes.
const WRITTEN_BOUNDARY: &str = "----WebKitFormBoundaryP7mQ2xZ9";

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-FORMAT-274. Technique: property, any parts written
    /// and read in runs of any length. Oracle: relation, the reading
    /// equals the parts written, and a run's length changes nothing.
    #[test]
    fn any_parts_written_read_back_in_runs_of_any_length(
        parts in proptest::collection::vec(written_part(), 0..6),
        run in 1_usize..80,
    ) {
        let body = browser_body(WRITTEN_BOUNDARY, &parts);
        let content_type = format!("multipart/form-data; boundary={WRITTEN_BOUNDARY}");
        let (read, most_held) = read_in_runs(&content_type, &body, ROOMY, run)
            .map_err(|error| TestCaseError::fail(atomos_error::said(&error)))?;
        prop_assert_eq!(read, parts);
        // Never held whole: at most a head that has not ended, or the
        // bytes that may begin a delimiter, beside a run.
        prop_assert!(most_held < 200 + run, "{} bytes held", most_held);
    }

    /// Verifies: REQ-FORMAT-275. Technique: property, any bytes in runs of
    /// any length. Oracle: relation, a body is read or refused alike
    /// whatever its runs, never a panic.
    #[test]
    fn any_bytes_read_or_refused_alike_in_runs_of_any_length(
        body in proptest::collection::vec(
            prop_oneof![
                any::<u8>(),
                Just(b'\r'),
                Just(b'\n'),
                Just(b'-'),
                Just(b'b'),
            ],
            0..160,
        ),
        run in 1_usize..40,
    ) {
        let content_type = "multipart/form-data; boundary=b";
        let mut prefixed = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n".to_vec();
        prefixed.extend_from_slice(&body);
        let whole = read_in_runs(content_type, &prefixed, ROOMY, prefixed.len().max(1));
        let runs = read_in_runs(content_type, &prefixed, ROOMY, run);
        prop_assert_eq!(whole.map(|(read, _)| read), runs.map(|(read, _)| read));
    }
}

/// Verifies: REQ-FORMAT-274. Technique: scenario, a form's fields and an
/// upload's file. Oracle: none, a measurement of bytes per second.
#[test]
#[ignore = "a measurement: run it with --ignored when this reader changes"]
fn the_reader_s_speed_is_measured_in_bytes_per_second() {
    let fields: Vec<Read> = (0..200)
        .map(|index| {
            part(
                &format!("field{index}"),
                None,
                None,
                "a value of words, UTF-8: \u{e9}t\u{e9} "
                    .repeat(8)
                    .as_bytes(),
            )
        })
        .collect();
    let mut file = Vec::with_capacity(16 << 20);
    for index in 0..(16_u32 << 20) {
        file.push(index.wrapping_mul(2_654_435_761).to_le_bytes()[3]);
    }
    let upload = vec![part(
        "upload",
        Some("disk.img"),
        Some("application/octet-stream"),
        &file,
    )];
    let limits = Limits {
        parts: 255,
        file: 32 << 20,
        ..ROOMY
    };
    let content_type = format!("multipart/form-data; boundary={WRITTEN_BOUNDARY}");
    for (what, parts, rounds) in [("fields", fields, 400_u32), ("upload", upload, 8)] {
        let body = browser_body(WRITTEN_BOUNDARY, &parts);
        let boundary = Boundary::read(&content_type).expect("a boundary");
        let started = Instant::now();
        for _ in 0..rounds {
            // The reader alone, over the body in place: no copy of a run.
            let body = std::hint::black_box(&body[..]);
            let mut reader = Reader::new(&boundary, limits);
            let (mut at, mut heads) = (0, 0);
            loop {
                let step = reader.read(&body[at..]).expect("a body written to be read");
                at += step.taken;
                match step.found {
                    Found::Part(_) => heads += 1,
                    Found::Wanting => break,
                    Found::Content(_) | Found::Closed => {}
                }
            }
            assert_eq!((reader.end(&body[at..]), heads), (Ok(()), parts.len()));
        }
        let taken = started.elapsed();
        let bytes =
            f64::from(u32::try_from(body.len()).expect("at most 17 MiB")) * f64::from(rounds);
        println!(
            "multipart, {what}: {:.0} MiB/s over {} bytes a body",
            bytes / taken.as_secs_f64() / f64::from(1_u32 << 20),
            body.len()
        );
    }
}
