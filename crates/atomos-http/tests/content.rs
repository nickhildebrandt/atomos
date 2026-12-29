// SPDX-License-Identifier: Apache-2.0

//! A message's content read and written by its framing (RFC 9112 sections
//! 6 and 7), held to what the reader and the writer promise: a length is
//! one field of digits alone and chunked alone the one coding; the reader
//! takes a chunk's line only once it has ended, hands each piece of content
//! on where it lies in its input, keeps the trailers apart, holds every
//! limit at its boundary and refuses each malformed framing by its own
//! variant, for good; the writer frames what it is given and never past its
//! length; and whatever the writer writes, the reader reads back the same,
//! however its input is split. Its upstream's tests of framing, chunks,
//! the head's parser and lists are ported here (ureq-proto 0.7.2), and each
//! of hyper 1.13.1's rules of a content's decoding is held to what atomos
//! makes of its trigger.

mod common;

use atomos_error::said;
use atomos_http::{
    Authority, Decoder, Delimitation, Encoder, Error, Fields, Framing, Head, Hostless, Invalid,
    Limits, Malformed, MessageLimits, Piece, Request, RequestLine, Response, Scheme, Target,
    Unframed, Unwritten,
};
use proptest::prelude::*;

use common::{LIMITS, token, value};

/// Chunks, to the last, and a trailer section.
const CHUNKED: Delimitation = Delimitation::Framed(Framing::Chunked);

/// The content `parts` hold, given one after another to one reader held to
/// `limits` as a driver gives them -- each reading's content taken where it
/// says, the bytes not taken held for the next part: the content, the
/// reader, and the bytes it left.
fn fed<'part>(
    delimitation: Delimitation,
    limits: MessageLimits,
    parts: impl IntoIterator<Item = &'part [u8]>,
) -> Result<(Vec<u8>, Decoder, Vec<u8>), Malformed> {
    let mut decoder = Decoder::new(delimitation, limits);
    let mut held = Vec::new();
    let mut content = Vec::new();
    for part in parts {
        held.extend_from_slice(part);
        loop {
            let Piece {
                taken,
                content: range,
            } = decoder.read(&held)?;
            content.extend_from_slice(&held[range]);
            held.drain(..taken);
            if taken == 0 {
                break;
            }
        }
    }
    Ok((content, decoder, held))
}

/// The content `input` holds, read whole, and its connection closed after
/// it: the content, and its trailers.
fn closed(
    delimitation: Delimitation,
    limits: MessageLimits,
    input: &[u8],
) -> Result<(Vec<u8>, Fields), Malformed> {
    let (content, mut decoder, _) = fed(delimitation, limits, [input])?;
    decoder.close()?;
    Ok((content, decoder.trailers().clone()))
}

/// The content of a chunked `input`, read whole and closed after it.
fn dechunked(input: &[u8]) -> Result<Vec<u8>, Malformed> {
    closed(CHUNKED, LIMITS, input).map(|(content, _)| content)
}

/// How a request with the field lines `lines` after its Host frames its
/// content, read as a server reads its head.
fn framing_of(lines: &[&str]) -> Result<Framing, Unframed> {
    let lines: Vec<String> = lines.iter().map(|line| format!("{line}\r\n")).collect();
    let head = format!("POST / HTTP/1.1\r\nHost: a.test\r\n{}\r\n", lines.concat());
    Request::read(head.as_bytes(), &Limits::STANDARD)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .expect("a whole head")
        .head
        .framing(u64::MAX)
}

/// The fields `lines` name.
fn fields_of(lines: &[(&str, &str)]) -> Fields {
    lines
        .iter()
        .try_fold(Fields::default(), |fields, (name, value)| {
            fields.with(name, value)
        })
        .expect("fields of the grammar")
}

// Ports ureq-proto 0.7.2: body.rs content_length_single_values, content_length_must_be_digits, content_length_repeats_must_agree
/// Verifies: REQ-HTTP-8. Technique: partition, boundary. Oracle: specification.
#[test]
fn a_length_is_one_field_of_decimal_digits_alone_leading_zeros_and_all() {
    // Partition: no field; one number -- zero, with leading zeros, with
    // white space around it, the largest of 64 bits; every other spelling
    // refused, equal lengths repeated too, which upstream merges (RFC 9110
    // section 8.6's MAY).
    assert_eq!(framing_of(&[]), Ok(Framing::Empty));
    for (line, length) in [
        ("Content-Length: 0", 0),
        ("Content-Length: 42", 42),
        ("Content-Length: 042", 42),
        ("Content-Length:  42 ", 42),
        ("Content-Length: 18446744073709551615", u64::MAX),
    ] {
        assert_eq!(framing_of(&[line]), Ok(Framing::Length(length)), "{line}");
    }
    for lines in [
        &["Content-Length: +42"][..],
        &["Content-Length: -1"],
        &["Content-Length: 4 2"],
        &["Content-Length: 42abc"],
        &["Content-Length: 0x2a"],
        &["Content-Length: "],
        &["Content-Length:   "],
        &["Content-Length: 42,"],
        &["Content-Length: 42,,42"],
        &["Content-Length: 42", "Content-Length: "],
        &["Content-Length: 18446744073709551616"],
        &["Content-Length: 99999999999999999999999"],
        &["Content-Length: 42", "Content-Length: 42"],
        &["Content-Length: 42, 42"],
        &["Content-Length: 42", "Content-Length: 042"],
        &["Content-Length: 42,42", "Content-Length: 42"],
        &["Content-Length: 42", "Content-Length: 43"],
        &["Content-Length: 42, 43"],
        &["Content-Length: 43", "Content-Length: 42, 42"],
    ] {
        assert_eq!(framing_of(lines), Err(Unframed::Length), "{lines:?}");
    }
}

// Ports ureq-proto 0.7.2: body.rs request_reader_rejects_codings_other_than_chunked
/// Verifies: REQ-HTTP-8. Technique: partition. Oracle: specification.
#[test]
fn chunked_alone_is_the_one_coding_that_frames_a_request() {
    // Partition: chunked in any case alone; a coding before it, after it,
    // or in a field of its own.
    assert_eq!(
        framing_of(&["Transfer-Encoding:  ChUnKeD "]),
        Ok(Framing::Chunked)
    );
    for lines in [
        &["Transfer-Encoding: gzip, chunked"][..],
        &["Transfer-Encoding: chunked, gzip"],
        &["Transfer-Encoding: gzip", "Transfer-Encoding:  ChUnKeD "],
    ] {
        assert_eq!(framing_of(lines), Err(Unframed::Coding), "{lines:?}");
    }
}

// Ports ureq-proto 0.7.2: chunk.rs test_dechunk_size, test_dechunk_size_meta, test_dechunk_size_not_meta
/// Verifies: REQ-HTTP-11. Technique: boundary. Oracle: specification.
#[test]
fn a_chunk_s_line_is_taken_only_once_it_has_ended() {
    // Boundary: every beginning of a chunk's line, with an extension or
    // without, takes nothing; its end takes it whole. A ';' in the data is
    // data. Upstream takes the data's line end with the data; here the next
    // reading takes it.
    let waiting = Piece {
        taken: 0,
        content: 0..0,
    };
    for (input, piece) in [
        (&b""[..], waiting.clone()),
        (b"2", waiting.clone()),
        (b"2\r", waiting.clone()),
        (
            b"2\r\n",
            Piece {
                taken: 3,
                content: 3..3,
            },
        ),
        (b"2;meta\r", waiting),
        (
            b"2;meta\r\n",
            Piece {
                taken: 8,
                content: 8..8,
            },
        ),
        (
            b"9\r\nnot meta;\r\n",
            Piece {
                taken: 12,
                content: 3..12,
            },
        ),
    ] {
        let mut decoder = Decoder::new(CHUNKED, LIMITS);
        assert_eq!(decoder.read(input), Ok(piece), "{input:?}");
    }
}

// Ports ureq-proto 0.7.3: chunk.rs test_dechunk_size_padding
/// Verifies: REQ-HTTP-11. Technique: syntax, partition. Oracle: specification.
///
/// Partition of the padding around a chunk's size: none, leading zeros, an
/// extension, white space before an extension's `;` (RFC 9112 section
/// 7.1.1's BWS) -- read -- and white space before the size, after it
/// without an extension, or both -- refused. Upstream's client reads the
/// second class too, for servers that pad; atomos has one decoder for both
/// sides and refuses it (decision 0395 point 4), as upstream's server does,
/// so the port asserts the refusal: its client's case of commit 074f1a9,
/// `" 5\t"` and `" 0 "`, among them.
#[test]
fn a_chunk_s_size_is_read_from_its_line_s_start_and_white_space_only_before_a_semicolon() {
    for line in ["5", "05", "5;a=b", "5 ;a=b", "5 \t; a"] {
        assert_eq!(
            dechunked(format!("{line}\r\nhello\r\n0\r\n\r\n").as_bytes()),
            Ok(b"hello".to_vec()),
            "{line:?}"
        );
    }
    for line in [" 5", "\t5", "5 ", "5\t", " 5 ;a=b"] {
        assert_eq!(
            dechunked(format!("{line}\r\nhello\r\n0\r\n\r\n").as_bytes()),
            Err(Malformed::ChunkLine),
            "{line:?}"
        );
    }
    assert_eq!(
        dechunked(b" 5\t\r\nhello\r\n 0 \r\n\r\n"),
        Err(Malformed::ChunkLine)
    );
}

// Ports ureq-proto 0.7.3: chunk.rs test_dechunk_size_malformed
/// Verifies: REQ-HTTP-11. Technique: syntax, partition. Oracle: specification.
///
/// Partition of the lines that are no chunk size, each refused for its
/// own reason: nothing, white space or an extension where the digits
/// belong, a sign, a radix's prefix, a second number, a byte past ASCII
/// before the digits -- no size -- and a line feed alone anywhere in the
/// line.
#[test]
fn a_chunk_s_line_without_a_size_of_digits_at_its_start_is_refused() {
    for line in ["", " ", ";a", "+5", "-5", "0x5", "5 5", "\u{a0}5"] {
        assert_eq!(
            dechunked(format!("{line}\r\nhello\r\n0\r\n\r\n").as_bytes()),
            Err(Malformed::ChunkLine),
            "{line:?}"
        );
    }
    for line in ["\n5", "5\n", "5;a\nb"] {
        assert_eq!(
            dechunked(format!("{line}\r\nhello\r\n0\r\n\r\n").as_bytes()),
            Err(Malformed::BareLineFeed),
            "{line:?}"
        );
    }
}

// Ports ureq-proto 0.7.2: chunk.rs test_dechunk_data, test_dechunk_one_chunk_at_a_time
/// Verifies: REQ-HTTP-11, REQ-HTTP-13. Technique: state-transition. Oracle: specification.
#[test]
fn a_chunk_s_data_and_its_end_are_read_as_they_come_one_chunk_at_a_time() {
    // State transition per reading: data, the data's end, the last chunk,
    // the empty trailer section that ends the content.
    let mut decoder = Decoder::new(CHUNKED, LIMITS);
    for (input, taken, content, ended) in [
        (&b"2\r\nOK"[..], 5, 3..5, false),
        (b"\r\n", 2, 2..2, false),
        (b"0\r\n", 3, 3..3, false),
        (b"\r\n", 2, 2..2, true),
    ] {
        assert_eq!(
            decoder.read(input),
            Ok(Piece { taken, content }),
            "{input:?}"
        );
        assert_eq!(decoder.ended(), ended, "{input:?}");
    }
    let input = b"4\r\ndata\r\n4\r\nmoar\r\n";
    let mut decoder = Decoder::new(CHUNKED, LIMITS);
    let first = decoder.read(input).expect("a chunk");
    assert_eq!(&input[first.content.clone()], b"data");
    assert_eq!(first.taken, 7);
    let rest = &input[first.taken..];
    let second = decoder.read(rest).expect("a chunk");
    assert_eq!(&rest[second.content.clone()], b"moar");
    assert_eq!(second.taken, 9);
    assert_eq!(
        decoder.read(&rest[second.taken..]),
        Ok(Piece {
            taken: 2,
            content: 2..2
        })
    );
    assert!(!decoder.ended());
}

// Ports ureq-proto 0.7.2: body.rs chunked_finish_requires_buffer_capacity
/// Verifies: REQ-HTTP-13. Technique: boundary. Oracle: specification.
#[test]
fn an_empty_piece_ends_no_chunked_content_and_its_end_is_written_once() {
    // Upstream writes the end by an empty piece, given room for it; here an
    // empty piece writes nothing and finish, which consumes the writer,
    // writes the end once.
    let mut encoder = Encoder::new(Framing::Chunked);
    let mut out = Vec::new();
    encoder.write(b"", &mut out).expect("nothing");
    assert_eq!(out, b"");
    encoder
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    assert_eq!(out, b"0\r\n\r\n");
}

// Ports ureq-proto 0.7.2: parser.rs ensure_no_half_response
/// Verifies: REQ-HTTP-2, REQ-HTTP-14. Technique: boundary. Oracle: specification.
#[test]
fn a_head_past_its_limit_of_fields_is_refused_and_never_read_in_part() {
    // Boundary: room for none, one, and both fields.
    let input = b"HTTP/1.1 200 OK\r\nA: 1\r\nB: 2\r\n\r\n";
    for most in [0, 1] {
        let limits = Limits {
            fields: most,
            ..Limits::STANDARD
        };
        assert_eq!(Response::read(input, &limits), Err(Error::Crowded { most }));
    }
    let both = Limits {
        fields: 2,
        ..Limits::STANDARD
    };
    let whole = Response::read(input, &both)
        .expect("a head")
        .expect("a whole head");
    assert_eq!((whole.head.fields().len(), whole.length), (2, input.len()));
}

// Ports ureq-proto 0.7.2: parser.rs error_on_invalid_status_code, boundary_status_codes_parse
/// Verifies: REQ-HTTP-1. Technique: boundary. Oracle: specification.
#[test]
fn a_status_from_one_hundred_to_five_hundred_and_ninety_nine_is_read_and_no_other() {
    // Boundary: the first and last status RFC 9110 section 15 defines, one
    // outside each; upstream reads up to 999, atomos refuses past 599.
    for (line, status) in [
        ("HTTP/1.1 100 Continue", Ok(100)),
        ("HTTP/1.1 599 Whatever", Ok(599)),
        ("HTTP/1.1 000 NOK", Err(Error::Status)),
        ("HTTP/1.1 099 NOK", Err(Error::Status)),
        ("HTTP/1.1 600 Whatever", Err(Error::Status)),
        ("HTTP/1.1 999 Whatever", Err(Error::Status)),
    ] {
        let input = format!("{line}\r\n\r\n");
        let read = Response::read(input.as_bytes(), &Limits::STANDARD)
            .map(|whole| whole.expect("a whole head").head.status());
        assert_eq!(read, status, "{line}");
    }
}

// Ports ureq-proto 0.7.2: parser.rs error_on_too_long_header_name
/// Verifies: REQ-HTTP-2. Technique: boundary. Oracle: specification.
#[test]
fn a_field_s_name_is_read_to_its_line_s_limit_and_refused_one_byte_past_it() {
    // Boundary: a name that fills its line, and one a byte longer; upstream
    // bounds a name alone at 64 KiB, atomos the whole line.
    for line in [64, Limits::STANDARD.line] {
        let limits = Limits {
            line,
            ..Limits::STANDARD
        };
        let at = format!("GET / HTTP/1.1\r\n{}:\r\n\r\n", "A".repeat(line - 1));
        let read = Request::read(at.as_bytes(), &limits).expect("a head");
        assert_eq!(read.map(|whole| whole.length), Some(at.len()), "{line}");
        let past = format!("GET / HTTP/1.1\r\n{}:\r\n\r\n", "A".repeat(line));
        assert_eq!(
            Request::read(past.as_bytes(), &limits).err(),
            Some(Error::Long {
                line: 2,
                most: line
            })
        );
    }
}

// Ports ureq-proto 0.7.2: parser.rs error_on_invalid_authority
/// Verifies: REQ-HTTP-3, REQ-HTTP-5, REQ-HTTP-15. Technique: partition. Oracle: specification.
#[test]
fn a_target_with_a_byte_no_uri_holds_is_refused_and_no_form_its_method_takes_either() {
    // Partition: a `"` -- no byte of a URI (RFC 3986 section 2) -- refused
    // by the head's reader and by the line's builder; a target of a form
    // its method does not take, and an authority that is no host, refused
    // by their readers, as the server judges them.
    let input = b"GET example\".com HTTP/1.1\r\nHost: a.test\r\n\r\n";
    assert_eq!(Request::read(input, &Limits::STANDARD), Err(Error::Target));
    assert_eq!(
        RequestLine::new("GET", "example\".com"),
        Err(Invalid::Target)
    );
    assert_eq!(Target::read("GET", "example.com"), Err(Hostless::Form));
    assert_eq!(
        Authority::read(b"example\".com", Scheme::Http),
        Err(Hostless::Malformed(atomos_uri::Error {
            fault: atomos_uri::Fault::LabelByte(b'"'),
            offset: 7,
        }))
    );
}

// Ports ureq-proto 0.7.2: ext.rs has_is_case_insensitive, has_finds_element_in_list, has_across_repeated_lines, has_no_partial_or_wrong_header_match, has_expect_100_is_case_insensitive
/// Verifies: REQ-HTTP-7. Technique: partition. Oracle: specification.
#[test]
fn a_listed_element_is_found_in_any_case_in_any_field_of_its_name_and_nowhere_else() {
    // Partition of RFC 9110 section 5.6.1's lists: one element in another
    // case, several in one field with and without white space, several
    // fields; a near miss, another element, another field, an empty value.
    for (lines, name, element, listed) in [
        (&[("Connection", "Close")][..], "Connection", "close", true),
        (
            &[("Connection", "Keep-Alive")],
            "Connection",
            "keep-alive",
            true,
        ),
        (
            &[("Connection", "keep-alive, close")],
            "Connection",
            "close",
            true,
        ),
        (
            &[("Connection", "keep-alive, close")],
            "connection",
            "keep-alive",
            true,
        ),
        (
            &[("Connection", "close,Upgrade")],
            "Connection",
            "close",
            true,
        ),
        (
            &[("Connection", "close,Upgrade")],
            "Connection",
            "upgrade",
            true,
        ),
        (
            &[("Connection", "keep-alive"), ("connection", "close")],
            "Connection",
            "close",
            true,
        ),
        (&[("Connection", "closed")], "Connection", "close", false),
        (
            &[("Connection", "keep-alive")],
            "Connection",
            "close",
            false,
        ),
        (&[("Upgrade", "close")], "Connection", "close", false),
        (&[("Connection", "")], "Connection", "close", false),
        (
            &[("Expect", "100-Continue")],
            "Expect",
            "100-continue",
            true,
        ),
        (
            &[("Expect", "100-continue")],
            "Expect",
            "100-continue",
            true,
        ),
    ] {
        assert_eq!(
            fields_of(lines).lists(name, element),
            listed,
            "{lines:?} lists {element}"
        );
    }
}

/// Verifies: REQ-HTTP-13. Technique: partition, metamorphic.
/// Oracle: relation (a byte at a time reads as the whole).
#[test]
fn a_content_reads_the_same_whole_and_a_byte_at_a_time_by_each_framing() {
    // Partition of the delimitations; metamorphic over the input's
    // splitting: given whole, and a byte at a time as a slow peer sends it,
    // the same content, the same end, the same bytes left after it.
    for (delimitation, input, content, ended, left) in [
        (
            Delimitation::Framed(Framing::Length(5)),
            &b"helloNEXT"[..],
            &b"hello"[..],
            true,
            &b"NEXT"[..],
        ),
        (
            CHUNKED,
            b"4\r\nWiki\r\n5;a=b\r\npedia\r\n0\r\nX: y\r\n\r\nNEXT",
            b"Wikipedia",
            true,
            b"NEXT",
        ),
        (Delimitation::Close, b"all of it", b"all of it", false, b""),
        (
            Delimitation::Framed(Framing::Empty),
            b"NEXT",
            b"",
            true,
            b"NEXT",
        ),
        (
            Delimitation::Framed(Framing::Length(0)),
            b"NEXT",
            b"",
            true,
            b"NEXT",
        ),
    ] {
        let whole = fed(delimitation, LIMITS, [input]);
        let trickled = fed(delimitation, LIMITS, input.chunks(1));
        for read in [whole, trickled] {
            let (read, decoder, held) = read.unwrap_or_else(|why| panic!("{}", said(&why)));
            assert_eq!(
                (read.as_slice(), decoder.ended(), held.as_slice()),
                (content, ended, left),
                "{delimitation:?}"
            );
        }
    }
}

/// Verifies: REQ-HTTP-8, REQ-HTTP-11, REQ-HTTP-13. Technique: partition. Oracle: specification.
#[test]
fn a_reading_names_where_its_content_lies_in_its_input_and_copies_nothing() {
    // Each piece's range lies within the bytes it took, past the framing
    // before it: what a driver hands on is the input's own bytes.
    let input = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
    let mut decoder = Decoder::new(CHUNKED, LIMITS);
    let mut at = 0;
    let mut ranges = Vec::new();
    loop {
        let piece = decoder.read(&input[at..]).expect("content");
        if piece.taken == 0 {
            break;
        }
        assert!(piece.content.end <= piece.taken, "{piece:?}");
        ranges.push(at + piece.content.start..at + piece.content.end);
        at += piece.taken;
    }
    assert_eq!(ranges, [3..7, 12..17, 24..24]);
    assert_eq!(&input[3..7], b"Wiki");
    assert_eq!(&input[12..17], b"pedia");

    let mut close = Decoder::new(Delimitation::Close, LIMITS);
    assert_eq!(
        close.read(b"all"),
        Ok(Piece {
            taken: 3,
            content: 0..3
        })
    );
    let mut length = Decoder::new(Delimitation::Framed(Framing::Length(2)), LIMITS);
    assert_eq!(
        length.read(b"abc"),
        Ok(Piece {
            taken: 2,
            content: 0..2
        })
    );
    assert_eq!(
        length.read(b"c"),
        Ok(Piece {
            taken: 0,
            content: 0..0
        })
    );
}

/// Verifies: REQ-HTTP-12. Technique: partition. Oracle: specification.
#[test]
fn trailers_are_kept_apart_from_the_content_and_frame_nothing() {
    // Fields of a trailer section are never merged into the head (RFC 9110
    // section 6.5.1): they are the reader's own, in their order, the
    // content unchanged, and what follows the section is not taken.
    let input = b"3\r\nabc\r\n0\r\nExpires: never\r\nX-Checksum: 5\r\n\
                  x-checksum: 6\r\n\r\nNEXT";
    let (content, decoder, left) = fed(CHUNKED, LIMITS, [&input[..]]).expect("a content");
    assert_eq!(
        (content.as_slice(), left.as_slice()),
        (&b"abc"[..], &b"NEXT"[..])
    );
    let trailers = decoder.trailers();
    assert_eq!(
        trailers,
        &fields_of(&[
            ("Expires", "never"),
            ("X-Checksum", "5"),
            ("x-checksum", "6")
        ])
    );

    let (_, early, _) =
        fed(CHUNKED, LIMITS, [&b"3\r\nabc\r\n0\r\nExpires"[..]]).expect("a beginning");
    assert!(!early.ended());
    assert!(early.trailers().is_empty());
    let (_, none) = closed(CHUNKED, LIMITS, b"0\r\n\r\n").expect("a content");
    assert_eq!(none, Fields::default());
}

/// Verifies: REQ-HTTP-12. Technique: partition. Oracle: specification.
#[test]
fn a_trailer_that_frames_routes_or_rules_the_connection_is_refused_read_or_written() {
    // Partition: each field that frames a message, rules its connection or
    // routes it (RFC 9110 section 6.5.1), after a trailer that may be one,
    // in any case -- refused by the reader for good, and by the writer with
    // nothing of the end written.
    for name in [
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Upgrade",
        "Expect",
        "TE",
        "Trailer",
        "Keep-Alive",
        "Proxy-Connection",
        "Host",
    ] {
        for spelt in [name.to_owned(), name.to_ascii_uppercase()] {
            let input = format!("3\r\nabc\r\n0\r\nExpires: never\r\n{spelt}: 5\r\n\r\n");
            let mut decoder = Decoder::new(CHUNKED, LIMITS);
            let first = decoder.read(input.as_bytes()).expect("a chunk");
            let refused = Some(Malformed::Untrailed { name });
            assert_eq!(
                decoder.read(&input.as_bytes()[first.taken..]).err(),
                refused,
                "{spelt}"
            );
            assert_eq!(decoder.read(b"").err(), refused, "{spelt}");
            assert!(decoder.trailers().is_empty(), "{spelt}");

            let trailers = fields_of(&[("Expires", "never"), (&spelt, "5")]);
            let mut out = Vec::new();
            assert_eq!(
                Encoder::new(Framing::Chunked).finish(&trailers, &mut out),
                Err(Unwritten::Untrailed { name }),
                "{spelt}"
            );
            assert_eq!(out, b"", "{spelt}");
        }
    }
}

/// Verifies: REQ-HTTP-11, REQ-HTTP-12, REQ-HTTP-14. Technique: boundary. Oracle: specification.
#[test]
fn the_content_s_limits_hold_at_their_boundaries() {
    // Boundary of each limit: at it read, one past it refused -- a length
    // as the chunk that would pass it is announced, the extensions over the
    // whole content, the trailer section with its empty line.
    let limits = MessageLimits {
        length: 8,
        extension: 6,
        trailers: 12,
        ..LIMITS
    };
    let read = |input: &[u8]| closed(CHUNKED, limits, input).map(|(content, _)| content);
    assert_eq!(
        read(b"4\r\n1234\r\n4\r\n5678\r\n0\r\n\r\n"),
        Ok(b"12345678".to_vec())
    );
    assert_eq!(
        read(b"4\r\n1234\r\n5\r\n"),
        Err(Malformed::Long { most: 8 })
    );
    assert_eq!(read(b"9\r\n"), Err(Malformed::Long { most: 8 }));
    let unbounded = MessageLimits {
        length: u64::MAX,
        ..LIMITS
    };
    assert_eq!(
        closed(CHUNKED, unbounded, b"1\r\nx\r\nffffffffffffffff\r\n").err(),
        Some(Malformed::Long { most: u64::MAX })
    );
    assert_eq!(
        read(b"1;a=b\r\nx\r\n1;c\r\ny\r\n0\r\n\r\n"),
        Ok(b"xy".to_vec())
    );
    let extensions = Err(Malformed::Extensions { most: 6 });
    assert_eq!(read(b"1;a=b\r\nx\r\n1;cc\r\n"), extensions);
    assert_eq!(read(b"1;aaaaaaaaaaaaaaaaaaaaaaaaa"), extensions);
    assert_eq!(read(b"0\r\nA: 12345\r\n\r\n"), Ok(Vec::new()));
    assert_eq!(
        read(b"0\r\nA: 123456\r\n\r\n"),
        Err(Malformed::Trailers(Error::Large { most: 12 }))
    );
}

/// Verifies: REQ-HTTP-9, REQ-HTTP-11, REQ-HTTP-12, REQ-HTTP-14. Technique: partition, syntax.
/// Oracle: specification.
#[test]
fn every_malformed_framing_is_refused_by_its_own_variant_wherever_it_stands() {
    // Partition of RFC 9112 section 7's faults, a line ended or not yet,
    // each named by its variant; the input is all that came before the
    // connection closed.
    for (input, why) in [
        (&b"x\r\n"[..], Malformed::ChunkLine),
        (b"\r\n", Malformed::ChunkLine),
        (b"4;\r\nWiki\r\n", Malformed::ChunkLine),
        (b"4;a=\r\nWiki\r\n", Malformed::ChunkLine),
        (b"4;a=\"b\r\nWiki\r\n", Malformed::ChunkLine),
        (b"4;a=\"b\x01\"\r\nWiki\r\n", Malformed::ChunkLine),
        (b"4;a=\"b\\\x01\"\r\nWiki\r\n", Malformed::ChunkLine),
        (b"4;a=\"b\\\r\nWiki\r\n", Malformed::ChunkLine),
        (b"4;a=\"b\"c\r\nWiki\r\n", Malformed::ChunkLine),
        (b"4;a=b c\r\nWiki\r\n", Malformed::ChunkLine),
        (b"4;=b\r\nWiki\r\n", Malformed::ChunkLine),
        (b"00000000000000001\r\n", Malformed::ChunkSize),
        (b"00000000000000001", Malformed::ChunkSize),
        (b"4\r\nWikiX\r\n", Malformed::ChunkEnd),
        (b"4\r\nWiki\n", Malformed::ChunkEnd),
        (b"4\n", Malformed::BareLineFeed),
        (b"0\r\nX: y\n\r\n", Malformed::BareLineFeed),
        (b"4\rx", Malformed::BareCarriageReturn),
        (b"4;a\r=b\r\n", Malformed::BareCarriageReturn),
        (b"0\r\nX: y\rz\r\n\r\n", Malformed::BareCarriageReturn),
        (
            b"1;aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            Malformed::Extensions { most: 64 },
        ),
        (b"ffffffffffffffff\r\n", Malformed::Long { most: 1 << 20 }),
        (
            b"0\r\n X: y\r\n\r\n",
            Malformed::Trailers(Error::Folded { line: 1 }),
        ),
        (
            b"0\r\nX y\r\n\r\n",
            Malformed::Trailers(Error::FieldLine { line: 1 }),
        ),
        (b"4\r\nWi", Malformed::Truncated),
        (b"4\r\nWiki\r\n0\r\nX: y\r\n", Malformed::Truncated),
    ] {
        assert_eq!(
            dechunked(input),
            Err(why),
            "{:?}",
            String::from_utf8_lossy(input)
        );
    }
    // Refused once, refused for good.
    let mut decoder = Decoder::new(CHUNKED, LIMITS);
    assert_eq!(decoder.read(b"x\r\n"), Err(Malformed::ChunkLine));
    assert_eq!(decoder.read(b"4\r\nWiki\r\n"), Err(Malformed::ChunkLine));
    let mut cut = Decoder::new(Delimitation::Framed(Framing::Length(4)), LIMITS);
    assert_eq!(cut.close(), Err(Malformed::Truncated));
    assert_eq!(cut.read(b"Wiki"), Err(Malformed::Truncated));
}

/// Verifies: REQ-HTTP-11. Technique: syntax, partition. Oracle: specification.
#[test]
fn a_chunk_s_size_is_read_in_either_case_and_its_extensions_by_their_grammar() {
    // Partition of RFC 9112 section 7.1.1's extensions: a name alone, white
    // space around `;` and `=`, a token's value, a quoted string's -- empty,
    // with escapes, white space and obs-text -- several in a row; and the
    // size's digits of either case, with leading zeros.
    for input in [
        &b"a\r\n0123456789\r\n0\r\n\r\n"[..],
        b"A\r\n0123456789\r\n0\r\n\r\n",
        b"000000000000000a\r\n0123456789\r\n0\r\n\r\n",
        b"a;name\r\n0123456789\r\n0\r\n\r\n",
        b"a ; name = value\r\n0123456789\r\n0\r\n\r\n",
        b"a;name=\"\"\r\n0123456789\r\n0\r\n\r\n",
        b"a;name=\"\\\"quoted\\\" \t\xff\"\r\n0123456789\r\n0\r\n\r\n",
        b"a;one;two=2;three=\"3\"\r\n0123456789\r\n0;last\r\n\r\n",
    ] {
        assert_eq!(
            dechunked(input),
            Ok(b"0123456789".to_vec()),
            "{:?}",
            String::from_utf8_lossy(input)
        );
    }
    let mut digits = Vec::new();
    for size in [b"9", b"F", b"f"] {
        digits.push(
            dechunked(&[&size[..], b"\r\n", &[b'.'; 15], b"\r\n0\r\n\r\n"].concat())
                .map(|content| content.len()),
        );
    }
    assert_eq!(digits, [Err(Malformed::ChunkEnd), Ok(15), Ok(15)]);
}

/// Verifies: REQ-HTTP-8, REQ-HTTP-12, REQ-HTTP-13. Technique: partition. Oracle: specification.
#[test]
fn content_is_written_as_its_framing_frames_it_and_never_past_its_length() {
    // Partition of the writer's framings and ends: chunks with trailers,
    // a length written whole, past it, short of it, with trailers; no
    // framing at all.
    let mut out = Vec::new();
    let mut chunked = Encoder::new(Framing::Chunked);
    chunked.write(b"Wiki", &mut out).expect("a chunk");
    chunked.write(b"", &mut out).expect("nothing");
    chunked.write(&[b'p'; 26], &mut out).expect("a chunk");
    chunked.write(&[b'q'; 4096], &mut out).expect("a chunk");
    let trailers = fields_of(&[("Expires", "never"), ("X-Sum", "1")]);
    chunked.finish(&trailers, &mut out).expect("its end");
    let expected = [
        &b"4\r\nWiki\r\n1a\r\n"[..],
        &[b'p'; 26],
        b"\r\n1000\r\n",
        &[b'q'; 4096],
        b"\r\n0\r\nExpires: never\r\nX-Sum: 1\r\n\r\n",
    ]
    .concat();
    assert_eq!(out, expected);

    let mut out = Vec::new();
    let mut length = Encoder::new(Framing::Length(5));
    length.write(b"hel", &mut out).expect("a part");
    assert_eq!(
        length.write(b"lo!", &mut out),
        Err(Unwritten::Excess { length: 5 })
    );
    length.write(b"lo", &mut out).expect("the rest");
    length
        .finish(&Fields::default(), &mut out)
        .expect("its end");
    assert_eq!(out, b"hello");
    let mut short = Encoder::new(Framing::Length(5));
    short.write(b"hel", &mut out).expect("a part");
    assert_eq!(
        short.finish(&Fields::default(), &mut out),
        Err(Unwritten::Short { left: 2 })
    );
    let mut whole = Encoder::new(Framing::Length(1));
    whole.write(b"x", &mut out).expect("the whole");
    assert_eq!(whole.finish(&trailers, &mut out), Err(Unwritten::Trailers));
    let mut empty = Encoder::new(Framing::Empty);
    assert_eq!(
        empty.write(b"x", &mut out),
        Err(Unwritten::Excess { length: 0 })
    );
    assert_eq!(empty.finish(&Fields::default(), &mut out), Ok(()));
    assert_eq!(out, b"hellohelx");
}

/// Verifies: REQ-HTTP-31. Technique: partition. Oracle: specification.
#[test]
fn every_refusal_says_what_it_refuses() {
    for (why, says) in [
        (
            Malformed::ChunkLine,
            "a chunk's line is no size of hexadecimal digits with extensions and its end (RFC 9112 section 7.1)",
        ),
        (
            Malformed::ChunkSize,
            "a chunk's size is written with more than 16 digits",
        ),
        (
            Malformed::ChunkEnd,
            "a chunk's data is not followed by its line's end (RFC 9112 section 7.1)",
        ),
        (
            Malformed::BareLineFeed,
            "a line of the content's framing ends in a line feed alone (RFC 9112 section 2.2)",
        ),
        (
            Malformed::BareCarriageReturn,
            "a line of the content's framing holds a carriage return that no line feed follows (RFC 9112 section 2.2)",
        ),
        (
            Malformed::Extensions { most: 64 },
            "the chunks' extensions hold more than 64 bytes",
        ),
        (
            Malformed::Long { most: 8 },
            "the content is longer than 8 bytes",
        ),
        (
            Malformed::Trailers(Error::Folded { line: 1 }),
            "the trailer section is no fields",
        ),
        (
            Malformed::Untrailed { name: "Host" },
            "the trailer section holds Host, which is never a trailer (RFC 9110 section 6.5.1)",
        ),
        (
            Malformed::Truncated,
            "the connection closed before the content's end",
        ),
    ] {
        assert_eq!(why.to_string(), says);
    }
    let folded = Error::Folded { line: 1 };
    assert_eq!(
        said(&Malformed::Trailers(folded)),
        format!("the trailer section is no fields: {folded}")
    );
    for (why, says) in [
        (
            Unwritten::Excess { length: 5 },
            "the content is longer than the 5 bytes its Content-Length said",
        ),
        (
            Unwritten::Short { left: 2 },
            "the content ended 2 bytes short of its Content-Length",
        ),
        (
            Unwritten::Trailers,
            "trailers end a chunked content alone (RFC 9112 section 7.1.2)",
        ),
        (
            Unwritten::Untrailed { name: "Host" },
            "the trailers hold Host, which is never a trailer (RFC 9110 section 6.5.1)",
        ),
    ] {
        assert_eq!(why.to_string(), says);
    }
}

/// One of hyper's rules of a content's decoding: its H-id, the content's
/// delimitation, the bytes that came before the connection closed, and
/// what atomos reads of them.
type ContentRule = (
    &'static str,
    Delimitation,
    &'static [u8],
    Result<&'static [u8], Malformed>,
);

/// hyper 1.13.1's rules of a side B, each row named by its H-id.
const CONTENT_RULES: &[ContentRule] = &[
    (
        "H-65",
        CHUNKED,
        b" 5\r\nhello\r\n0\r\n\r\n",
        Err(Malformed::ChunkLine),
    ),
    (
        "H-65",
        CHUNKED,
        b"\r\nhello\r\n0\r\n\r\n",
        Err(Malformed::ChunkLine),
    ),
    (
        "H-66",
        CHUNKED,
        b"10000000000000000\r\n",
        Err(Malformed::ChunkSize),
    ),
    (
        "H-66",
        CHUNKED,
        b"ffffffffffffffff\r\n",
        Err(Malformed::Long { most: 1 << 20 }),
    ),
    (
        "H-66",
        CHUNKED,
        b"0000000000000005\r\nhello\r\n0\r\n\r\n",
        Ok(b"hello"),
    ),
    (
        "H-67",
        CHUNKED,
        b"5 \r\nhello\r\n0\r\n\r\n",
        Err(Malformed::ChunkLine),
    ),
    (
        "H-67",
        CHUNKED,
        b"5 5\r\nhello\r\n0\r\n\r\n",
        Err(Malformed::ChunkLine),
    ),
    ("H-67", CHUNKED, b"5 ;a\r\nhello\r\n0\r\n\r\n", Ok(b"hello")),
    (
        "H-68",
        CHUNKED,
        b"5\nhello\r\n0\r\n\r\n",
        Err(Malformed::BareLineFeed),
    ),
    (
        "H-68",
        CHUNKED,
        b"5\rhello\r\n0\r\n\r\n",
        Err(Malformed::BareCarriageReturn),
    ),
    (
        "H-69",
        CHUNKED,
        b"5;a\nb\r\nhello\r\n0\r\n\r\n",
        Err(Malformed::BareLineFeed),
    ),
    (
        "H-71",
        CHUNKED,
        b"5;\x00\x01\r\nhello\r\n0\r\n\r\n",
        Err(Malformed::ChunkLine),
    ),
    (
        "H-71",
        CHUNKED,
        b"5;a=\"b c\"\r\nhello\r\n0\r\n\r\n",
        Ok(b"hello"),
    ),
    (
        "H-72",
        CHUNKED,
        b"5\r\nhelloX\r\n",
        Err(Malformed::ChunkEnd),
    ),
    ("H-72", CHUNKED, b"5\r\nhello\rX", Err(Malformed::ChunkEnd)),
    (
        "H-73",
        Delimitation::Framed(Framing::Length(5)),
        b"hel",
        Err(Malformed::Truncated),
    ),
    ("H-73", CHUNKED, b"5\r\nhel", Err(Malformed::Truncated)),
    ("H-73", CHUNKED, b"5", Err(Malformed::Truncated)),
    ("H-74", CHUNKED, b"0\r\n\n", Err(Malformed::BareLineFeed)),
    (
        "H-74",
        CHUNKED,
        b"0\r\n\rX",
        Err(Malformed::BareCarriageReturn),
    ),
    (
        "H-75",
        CHUNKED,
        b"0\r\nA: b\n\r\n",
        Err(Malformed::BareLineFeed),
    ),
    (
        "H-77",
        CHUNKED,
        b"0\r\nA : b\r\n\r\n",
        Err(Malformed::Trailers(Error::FieldName { line: 1 })),
    ),
    (
        "H-78",
        CHUNKED,
        b"3\r\nabc\r\n0\r\nContent-Length: 5\r\n\r\n",
        Err(Malformed::Untrailed {
            name: "Content-Length",
        }),
    ),
    (
        "H-78",
        CHUNKED,
        b"3\r\nabc\r\n0\r\nHost: a.test\r\n\r\n",
        Err(Malformed::Untrailed { name: "Host" }),
    ),
    (
        "H-78",
        CHUNKED,
        b"3\r\nabc\r\n0\r\nExpires: never\r\n\r\n",
        Ok(b"abc"),
    ),
];

/// Verifies: REQ-HTTP-9, REQ-HTTP-11, REQ-HTTP-12, REQ-HTTP-14. Technique: syntax, partition.
/// Oracle: specification.
#[test]
fn hyper_s_rules_of_decoding_a_content_are_held_to_the_strict_reading() {
    for &(id, delimitation, input, expected) in CONTENT_RULES {
        assert_eq!(
            closed(delimitation, LIMITS, input).map(|(content, _)| content),
            expected.map(<[u8]>::to_vec),
            "{id}: {:?}",
            String::from_utf8_lossy(input)
        );
    }
}

/// Verifies: REQ-HTTP-11, REQ-HTTP-12, REQ-HTTP-14. Technique: boundary. Oracle: specification.
#[test]
fn hyper_s_limits_of_a_content_are_held_by_atomos_s_own() {
    // Boundary of each limit, at it and one past it: the extensions over
    // the whole content (H-70), the trailers' fields (H-75), the trailer
    // section's bytes (H-76).
    let chunk = b"1;abcdefg\r\nx\r\n";
    let chunks = |count: usize| [chunk.repeat(count), b"0\r\n\r\n".to_vec()].concat();
    let trailer_lines = |count: usize| {
        [
            b"0\r\n".to_vec(),
            b"A: 12345\r\n".repeat(count),
            b"\r\n".to_vec(),
        ]
        .concat()
    };
    let few_fields = MessageLimits {
        head: Limits {
            fields: 2,
            ..Limits::STANDARD
        },
        ..LIMITS
    };
    let rows = [
        ("H-70", LIMITS, chunks(8), Ok(b"xxxxxxxx".to_vec())),
        (
            "H-70",
            LIMITS,
            chunks(9),
            Err(Malformed::Extensions { most: 64 }),
        ),
        (
            "H-75",
            few_fields,
            b"0\r\nA: 1\r\nB: 2\r\n\r\n".to_vec(),
            Ok(Vec::new()),
        ),
        (
            "H-75",
            few_fields,
            b"0\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n".to_vec(),
            Err(Malformed::Trailers(Error::Crowded { most: 2 })),
        ),
        ("H-76", LIMITS, trailer_lines(25), Ok(Vec::new())),
        (
            "H-76",
            LIMITS,
            trailer_lines(26),
            Err(Malformed::Trailers(Error::Large { most: 256 })),
        ),
    ];
    for (id, limits, input, expected) in rows {
        assert_eq!(
            closed(CHUNKED, limits, &input).map(|(content, _)| content),
            expected,
            "{id}"
        );
    }
}

/// Verifies: REQ-HTTP-14. Technique: boundary. Oracle: specification.
#[test]
fn a_content_to_the_close_is_held_to_the_length_limit() {
    // MessageLimits::length bounds every content: a length and chunks, and
    // a content read to the connection's close as well, so that a server
    // that never closes cannot send a client content without bound; and a
    // decoder made for a length past it refuses at once.
    let limits = MessageLimits {
        length: 8,
        ..LIMITS
    };
    assert_eq!(
        closed(Delimitation::Close, limits, b"12345678").map(|(content, _)| content),
        Ok(b"12345678".to_vec())
    );
    assert_eq!(
        closed(Delimitation::Close, limits, b"123456789").map(|(content, _)| content),
        Err(Malformed::Long { most: 8 })
    );
    let mut long = Decoder::new(Delimitation::Framed(Framing::Length(9)), limits);
    assert_eq!(long.read(b"x"), Err(Malformed::Long { most: 8 }));
}

/// Verifies: REQ-HTTP-11, REQ-HTTP-14. Technique: boundary. Oracle: specification.
#[test]
fn a_chunk_s_extensions_are_counted_from_its_size_s_last_digit() {
    // MessageLimits::extension counts each chunk's extensions from its
    // size's last digit to its line's end, the white space before the
    // first `;` with them: `1 ;a` is three bytes past a limit of two.
    let limits = MessageLimits {
        extension: 2,
        ..LIMITS
    };
    assert_eq!(
        closed(CHUNKED, limits, b"1;a\r\nx\r\n0\r\n\r\n").map(|(content, _)| content),
        Ok(b"x".to_vec())
    );
    assert_eq!(
        closed(CHUNKED, limits, b"1 ;a\r\nx\r\n0\r\n\r\n").map(|(content, _)| content),
        Err(Malformed::Extensions { most: 2 })
    );
}

/// A token (RFC 9110 section 5.6.2) that may name a trailer: none of the
/// fields that frame a message, rule its connection or route it.
fn trailer_name() -> impl Strategy<Value = String> {
    const NEVER: [&str; 10] = [
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Upgrade",
        "Expect",
        "TE",
        "Trailer",
        "Keep-Alive",
        "Proxy-Connection",
        "Host",
    ];
    token().prop_filter("a field that is never a trailer", |name| {
        !NEVER.iter().any(|never| never.eq_ignore_ascii_case(name))
    })
}

/// A refusal as a failed case, said.
fn failed(why: &dyn std::error::Error) -> TestCaseError {
    TestCaseError::fail(said(why))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    // Ports ureq-proto 4c4ba58 (main, after 0.7.3): its client's and server's
    // tests of a chunked body written while the output was full.
    /// Verifies: REQ-HTTP-13. Technique: property, metamorphic. Oracle: relation (a
    /// round trip, the same whatever the cuts).
    ///
    /// Upstream's encoder, writing into a caller's slice, ended a chunked
    /// body with its last chunk when the slice was full and data still
    /// came; atomos's writes into a growing `Vec` and writes nothing for no
    /// data, so a content written in any pieces -- empty ones drawn as
    /// often as others -- reads back whole.
    #[test]
    fn any_content_written_by_its_framing_reads_back_the_same_in_any_splits(
        pieces in proptest::collection::vec(
            prop_oneof![Just(Vec::new()), proptest::collection::vec(any::<u8>(), 1..64)],
            0..8,
        ),
        trailers in proptest::collection::vec((trailer_name(), value()), 0..4),
        chunked in any::<bool>(),
        cuts in proptest::collection::vec(any::<proptest::sample::Index>(), 0..8),
    ) {
        // Round trip of the writer and the reader; metamorphic over the
        // splits: the same content and trailers whatever the cuts.
        let whole = pieces.concat();
        let (framing, trailers) = if chunked {
            let trailers = trailers
                .iter()
                .try_fold(Fields::default(), |fields, (name, value)| fields.with(name, value))
                .map_err(|why| failed(&why))?;
            (Framing::Chunked, trailers)
        } else {
            let length = u64::try_from(whole.len()).expect("a length of 64 bits");
            (Framing::Length(length), Fields::default())
        };
        let mut encoder = Encoder::new(framing);
        let mut out = Vec::new();
        for piece in &pieces {
            encoder.write(piece, &mut out).map_err(|why| failed(&why))?;
        }
        encoder.finish(&trailers, &mut out).map_err(|why| failed(&why))?;
        let mut ends: Vec<usize> = cuts.iter().map(|cut| cut.index(out.len() + 1)).collect();
        ends.push(out.len());
        ends.sort_unstable();
        let parts = ends.iter().scan(0, |start, &end| {
            let part = &out[*start..end];
            *start = end;
            Some(part)
        });
        let (content, decoder, left) =
            fed(Delimitation::Framed(framing), LIMITS, parts).map_err(|why| failed(&why))?;
        prop_assert_eq!(content, whole);
        prop_assert!(decoder.ended());
        prop_assert!(left.is_empty());
        prop_assert_eq!(decoder.trailers(), &trailers);
    }
}
