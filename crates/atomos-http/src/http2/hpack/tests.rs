// SPDX-License-Identifier: Apache-2.0
//
// From h2 0.4.21's src/hpack/test/mod.rs, src/hpack/test/fixture.rs and
// src/hpack/test/fuzz.rs by the h2 authors (Carl Lerche, Sean McArthur and
// contributors), under the MIT licence, whose notice is in this crate's
// ATTRIBUTION.md: the tests of the decoder and the encoder together, each
// hpack-test-case story decoded case by case to its fields and its field
// lists encoded and decoded back, and blocks of fields drawn from a pool of
// names and values, the peer's table resized between them, encoded and
// decoded by one pair, are theirs. Their stories carried in a plain
// form of lines, read with no JSON reader; the blocks drawn by
// proptest, the sizes acknowledged to the decoder one by one, and the
// decoder held to its bounds over any octets; and RFC 7541 Appendix C's
// examples are atomos's own.

//! The decoder and the encoder held together: to RFC 7541 Appendix C's
//! examples, to hpack-test-case's stories, and to their laws over any
//! fields and any octets.

use proptest::prelude::*;

use super::{Decoder, Encoder, Undecodable};

/// A field as the tests hold it: its name's and its value's octets.
type Field = (Vec<u8>, Vec<u8>);

/// The fields of `block`, decoded by `decoder`, or its refusal.
fn decoded(decoder: &mut Decoder, block: &[u8]) -> Result<Vec<Field>, Undecodable> {
    let mut fields = Vec::new();
    decoder
        .decode(block, |name, value| {
            fields.push((name.to_vec(), value.to_vec()));
        })
        .map(|()| fields)
}

/// One block of `fields`, as `encoder` writes it.
fn encoded(encoder: &mut Encoder, fields: &[Field]) -> Vec<u8> {
    let mut out = Vec::new();
    encoder.encode(
        fields
            .iter()
            .map(|(name, value)| (name.as_slice(), value.as_slice())),
        &mut out,
    );
    out
}

/// The octets hexadecimal digits write, white space between them passed
/// over.
fn octets(hexadecimal: &str) -> Vec<u8> {
    let digits: Vec<u8> = hexadecimal
        .bytes()
        .filter(|digit| !digit.is_ascii_whitespace())
        .collect();
    digits
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ASCII digits");
            u8::from_str_radix(pair, 16).expect("two hexadecimal digits")
        })
        .collect()
}

// RFC 7541 Appendix C's examples: each block of C.2 to C.6 decoded to the
// RFC's fields and its dynamic table, entry by entry and in size, and
// written by the encoder where its choices are the RFC's.
//
// The encoder writes C.2.4 and the requests of C.4 as the RFC does. Not
// the rest: it Huffman-encodes every string, where C.2.1 to C.2.3, C.3
// and C.5 write them plain; it never indexes a `location`'s value, as h2
// and nghttp2 do not, where C.6.1 inserts one, and never a `set-cookie`,
// where C.6.3 does; and a `password` is no credential by its name, where
// C.2.3 writes it never indexed. Those field lists are written and read
// back instead.

/// A field of the RFC's.
fn rfc(name: &str, value: &str) -> Field {
    (name.as_bytes().to_vec(), value.as_bytes().to_vec())
}

/// The dynamic table's entries, newest first, as fields, and its size.
fn table_of(decoder: &Decoder) -> (Vec<Field>, usize) {
    let (entries, size) = decoder.table();
    let entries = entries
        .into_iter()
        .map(|(name, value)| (name.to_vec(), value.to_vec()))
        .collect();
    (entries, size)
}

/// Each block of `examples` decoded by one decoder of `size`, to its
/// fields and the table after it.
fn held(size: usize, examples: &[(&str, Vec<Field>, Vec<Field>, usize)]) {
    let mut decoder = Decoder::new(size);
    for (hexadecimal, fields, table, table_size) in examples {
        assert_eq!(
            decoded(&mut decoder, &octets(hexadecimal)).as_ref(),
            Ok(fields),
            "{hexadecimal}"
        );
        assert_eq!(
            table_of(&decoder),
            (table.clone(), *table_size),
            "{hexadecimal}"
        );
    }
}

/// Each field list of `examples` written by one encoder for a peer of
/// `size` and read back by one decoder: as `bytes` says, the RFC's octets
/// where they are the encoder's.
fn written(size: usize, examples: &[(&str, Vec<Field>)], bytes: bool) {
    let mut encoder = Encoder::with_size(size);
    let mut decoder = Decoder::new(size);
    for (hexadecimal, fields) in examples {
        let block = encoded(&mut encoder, fields);
        if bytes {
            assert_eq!(block, octets(hexadecimal));
        }
        assert_eq!(decoded(&mut decoder, &block).as_ref(), Ok(fields));
    }
}

/// C.3's and C.4's requests.
fn requests() -> [Vec<Field>; 3] {
    [
        vec![
            rfc(":method", "GET"),
            rfc(":scheme", "http"),
            rfc(":path", "/"),
            rfc(":authority", "www.example.com"),
        ],
        vec![
            rfc(":method", "GET"),
            rfc(":scheme", "http"),
            rfc(":path", "/"),
            rfc(":authority", "www.example.com"),
            rfc("cache-control", "no-cache"),
        ],
        vec![
            rfc(":method", "GET"),
            rfc(":scheme", "https"),
            rfc(":path", "/index.html"),
            rfc(":authority", "www.example.com"),
            rfc("custom-key", "custom-value"),
        ],
    ]
}

/// The dynamic table after each of C.3's and C.4's requests.
fn requests_tables() -> [(Vec<Field>, usize); 3] {
    let authority = rfc(":authority", "www.example.com");
    let cache = rfc("cache-control", "no-cache");
    [
        (vec![authority.clone()], 57),
        (vec![cache.clone(), authority.clone()], 110),
        (
            vec![rfc("custom-key", "custom-value"), cache, authority],
            164,
        ),
    ]
}

/// C.5's and C.6's responses.
fn responses() -> [Vec<Field>; 3] {
    let private = rfc("cache-control", "private");
    let location = rfc("location", "https://www.example.com");
    [
        vec![
            rfc(":status", "302"),
            private.clone(),
            rfc("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            location.clone(),
        ],
        vec![
            rfc(":status", "307"),
            private.clone(),
            rfc("date", "Mon, 21 Oct 2013 20:13:21 GMT"),
            location.clone(),
        ],
        vec![
            rfc(":status", "200"),
            private,
            rfc("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
            location,
            rfc("content-encoding", "gzip"),
            rfc(
                "set-cookie",
                "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
            ),
        ],
    ]
}

/// The dynamic table after each of C.5's and C.6's responses.
fn responses_tables() -> [(Vec<Field>, usize); 3] {
    let location = rfc("location", "https://www.example.com");
    let date = rfc("date", "Mon, 21 Oct 2013 20:13:21 GMT");
    let private = rfc("cache-control", "private");
    [
        (
            vec![
                location.clone(),
                date.clone(),
                private.clone(),
                rfc(":status", "302"),
            ],
            222,
        ),
        (vec![rfc(":status", "307"), location, date, private], 222),
        (
            vec![
                rfc(
                    "set-cookie",
                    "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
                ),
                rfc("content-encoding", "gzip"),
                rfc("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
            ],
            215,
        ),
    ]
}

/// `blocks` beside `fields` and `tables`, as `held` takes them.
fn examples(
    blocks: [&str; 3],
    fields: [Vec<Field>; 3],
    tables: [(Vec<Field>, usize); 3],
) -> Vec<(&str, Vec<Field>, Vec<Field>, usize)> {
    blocks
        .into_iter()
        .zip(fields)
        .zip(tables)
        .map(|((block, fields), (table, size))| (block, fields, table, size))
        .collect()
}

/// C.3's blocks: requests without Huffman coding.
const C3: [&str; 3] = [
    "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
    "8286 84be 5808 6e6f 2d63 6163 6865",
    "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
];

/// C.4's blocks: the same requests with Huffman coding.
const C4: [&str; 3] = [
    "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
    "8286 84be 5886 a8eb 1064 9cbf",
    "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
];

/// C.5's blocks: responses without Huffman coding, a table of 256 bytes.
const C5: [&str; 3] = [
    "4803 3330 3258 0770 7269 7661 7465 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 \
     2032 303a 3133 3a32 3120 474d 546e 1768 7474 7073 3a2f 2f77 7777 2e65 7861 6d70 \
     6c65 2e63 6f6d",
    "4803 3330 37c1 c0bf",
    "88c1 611d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133 2032 303a 3133 3a32 3220 474d \
     54c0 5a04 677a 6970 7738 666f 6f3d 4153 444a 4b48 514b 425a 584f 5157 454f 5049 \
     5541 5851 5745 4f49 553b 206d 6178 2d61 6765 3d33 3630 303b 2076 6572 7369 6f6e \
     3d31",
];

/// C.6's blocks: the same responses with Huffman coding.
const C6: [&str; 3] = [
    "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 \
     2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
    "4883 640e ffc1 c0bf",
    "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab \
     77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f \
     9587 3160 65c0 03ed 4ee5 b106 3d50 07",
];

// Specification: RFC 7541 Appendix C.2's four representations, each
// alone -- a literal with indexing, without, never indexed, an index.
#[test]
fn appendix_c_2_s_representations_decode_as_the_rfc_says() {
    let examples = [
        (
            "400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572",
            rfc("custom-key", "custom-header"),
            vec![rfc("custom-key", "custom-header")],
            55,
        ),
        (
            "040c 2f73 616d 706c 652f 7061 7468",
            rfc(":path", "/sample/path"),
            Vec::new(),
            0,
        ),
        (
            "1008 7061 7373 776f 7264 0673 6563 7265 74",
            rfc("password", "secret"),
            Vec::new(),
            0,
        ),
        ("82", rfc(":method", "GET"), Vec::new(), 0),
    ];
    for (hexadecimal, field, table, size) in examples {
        held(4096, &[(hexadecimal, vec![field.clone()], table, size)]);
        written(4096, &[(hexadecimal, vec![field])], hexadecimal == "82");
    }
}

// Specification: RFC 7541 Appendix C.3, three requests on one connection
// without Huffman coding, the table after each.
#[test]
fn appendix_c_3_s_requests_decode_as_the_rfc_says() {
    held(4096, &examples(C3, requests(), requests_tables()));
    let lists: Vec<(&str, Vec<Field>)> = C3.into_iter().zip(requests()).collect();
    written(4096, &lists, false);
}

// Specification: RFC 7541 Appendix C.4, the same requests with Huffman
// coding -- the encoder writes them octet for octet.
#[test]
fn appendix_c_4_s_requests_decode_and_encode_as_the_rfc_says() {
    held(4096, &examples(C4, requests(), requests_tables()));
    let lists: Vec<(&str, Vec<Field>)> = C4.into_iter().zip(requests()).collect();
    written(4096, &lists, true);
    let mut encoder = Encoder::new();
    assert_eq!(encoded(&mut encoder, &requests()[0]), octets(C4[0]));
}

// Specification: RFC 7541 Appendix C.5, three responses without Huffman
// coding in a table of 256 bytes, its evictions.
#[test]
fn appendix_c_5_s_responses_decode_as_the_rfc_says() {
    held(256, &examples(C5, responses(), responses_tables()));
    let lists: Vec<(&str, Vec<Field>)> = C5.into_iter().zip(responses()).collect();
    written(256, &lists, false);
}

// Specification: RFC 7541 Appendix C.6, the same responses with Huffman
// coding, the same evictions.
#[test]
fn appendix_c_6_s_responses_decode_as_the_rfc_says() {
    held(256, &examples(C6, responses(), responses_tables()));
    let lists: Vec<(&str, Vec<Field>)> = C6.into_iter().zip(responses()).collect();
    written(256, &lists, false);
}

// hpack-test-case's stories (github.com/http2jp/hpack-test-case, MIT
// licence), as h2 carries them: header lists of real requests and
// responses, encoded by other implementations of HPACK, each story one
// connection's blocks in order. Every story h2 tests is carried, of all
// twelve implementations it tests, converted to lines
// (`tests/fixtures/hpack/`, whose heads say how): a story's fields are the
// same in all twelve and stand once, in `stories.txt`; each
// implementation's file holds what is its own, each story's name and the
// SHA-256 of its JSON file, each case's table size and wire. Stories 00 to
// 31 of ten, 00 to 30 of `nghttp2-16384-4096` and
// `nghttp2-change-table-size`, which have no story 31. The six of
// haskell-http2 write plain strings (`-huffman`, Huffman-encoded ones)
// as literals alone (`naive`), with the static table (`static`) or with
// both tables (`linear`); the other six are the blocks of nghttp2,
// node-http2-hpack, python-hpack and Go's hpack, nghttp2's three times:
// as it is, with the table's size changed between blocks
// (`nghttp2-change-table-size`), and allowed 16384 bytes but updating the
// table to 4096 in its first block (`nghttp2-16384-4096`).
//
// Each case is decoded by one decoder a story, the setting acknowledged
// before it where the case names one, to the case's fields; then the
// story's field lists are written by one encoder and read back by a fresh
// decoder, the same settings given to both -- as h2's fixture.rs does,
// whose decoder is told each setting and whose encoder is updated to it.

/// One case of a story: the setting acknowledged before it, its block, and
/// its fields.
#[derive(Debug)]
struct Case {
    size: Option<usize>,
    block: Vec<u8>,
    fields: Vec<Field>,
}

/// The text of a field as the fixtures write it, its escapes undone: `\\`
/// a backslash, `\x` and two hexadecimal digits an octet.
fn unescaped(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((&first, after)) = rest.split_first() {
        match (first, after) {
            (b'\\', [b'\\', after @ ..]) => {
                out.push(b'\\');
                rest = after;
            }
            (b'\\', [b'x', high, low, after @ ..]) => {
                out.extend(octets(
                    std::str::from_utf8(&[*high, *low]).expect("hex digits"),
                ));
                rest = after;
            }
            _ => {
                out.push(first);
                rest = after;
            }
        }
    }
    out
}

/// The lines of the fixture `name` below its head, each split at its tabs.
fn lines(name: &str) -> Vec<Vec<String>> {
    let path = format!(
        "{}/tests/fixtures/hpack/{name}.txt",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).expect("the fixture");
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('\t').map(String::from).collect())
        .collect()
}

/// The fields of every case of every story, `story_00` to `story_31`, as
/// `stories.txt` holds them once for all twelve implementations.
fn fields() -> Vec<Vec<Vec<Field>>> {
    let mut stories: Vec<Vec<Vec<Field>>> = Vec::new();
    for parts in lines("stories") {
        match parts.as_slice() {
            [kind, name] if kind == "story" => {
                assert_eq!(*name, format!("story_{:02}.json", stories.len()));
                stories.push(Vec::new());
            }
            [kind, seqno] if kind == "case" => {
                let story = stories.last_mut().expect("a story");
                assert_eq!(*seqno, story.len().to_string());
                story.push(Vec::new());
            }
            [kind, name, value] if kind == "field" => stories
                .last_mut()
                .and_then(|story| story.last_mut())
                .expect("a case")
                .push((unescaped(name), unescaped(value))),
            _ => panic!("{parts:?}"),
        }
    }
    assert_eq!(stories.len(), 32);
    stories
}

/// The stories of `implementation`, `story_00` to the last of `count` in
/// order: each story's cases, its own blocks and settings from its file,
/// their fields from `stories.txt`, the same story and case.
fn stories(implementation: &str, count: usize) -> Vec<Vec<Case>> {
    let mut stories: Vec<Vec<Case>> = Vec::new();
    for parts in lines(implementation) {
        match parts.as_slice() {
            [kind, name, digest] if kind == "story" => {
                assert_eq!(
                    *name,
                    format!("story_{:02}.json", stories.len()),
                    "{implementation}"
                );
                assert_eq!(digest.len(), 64, "{implementation} {name}");
                stories.push(Vec::new());
            }
            [kind, size, block] if kind == "block" => {
                stories.last_mut().expect("a story").push(Case {
                    size: (!size.is_empty()).then(|| size.parse().expect("a size")),
                    block: octets(block),
                    fields: Vec::new(),
                });
            }
            _ => panic!("{implementation}: {parts:?}"),
        }
    }
    assert_eq!(stories.len(), count, "{implementation}");
    for (number, (story, fields)) in stories.iter_mut().zip(fields()).enumerate() {
        assert_eq!(story.len(), fields.len(), "{implementation} story {number}");
        for (case, fields) in story.iter_mut().zip(fields) {
            case.fields = fields;
        }
    }
    stories
}

/// Every story of `implementation`, `count` of them, decoded case by case,
/// then its field lists written and read back.
fn told(implementation: &str, count: usize) {
    for (number, cases) in stories(implementation, count).iter().enumerate() {
        let mut decoder = Decoder::new(4096);
        for (seqno, case) in cases.iter().enumerate() {
            if let Some(size) = case.size {
                decoder.resize(size);
            }
            assert_eq!(
                decoded(&mut decoder, &case.block).as_ref(),
                Ok(&case.fields),
                "{implementation} story {number} case {seqno}"
            );
        }
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(4096);
        for (seqno, case) in cases.iter().enumerate() {
            if let Some(size) = case.size {
                encoder.resize(size);
                decoder.resize(size);
            }
            let block = encoded(&mut encoder, &case.fields);
            assert_eq!(
                decoded(&mut decoder, &block).as_ref(),
                Ok(&case.fields),
                "{implementation} story {number} case {seqno}, encoded"
            );
        }
    }
}

// Ports h2 0.4.21: src/hpack/test/fixture.rs haskell_http2_linear_huffman::story_00 to story_31
// Reference: haskell-http2's blocks, Huffman-encoded, both tables used.
#[test]
fn haskell_http2_linear_huffman_s_stories_decode_and_encode_back() {
    told("haskell-http2-linear-huffman", 32);
}

// Ports h2 0.4.21: src/hpack/test/fixture.rs python_hpack::story_00 to story_31
// Reference: python-hpack's blocks, Huffman-encoded.
#[test]
fn python_hpack_s_stories_decode_and_encode_back() {
    told("python-hpack", 32);
}

// Ports h2 0.4.21: src/hpack/test/fixture.rs nghttp2_16384_4096::story_00 to story_30
// Reference: nghttp2's blocks, a table of 16384 bytes allowed and the first
// block updating it to 4096.
#[test]
fn nghttp2_s_stories_under_a_larger_allowance_decode_and_encode_back() {
    told("nghttp2-16384-4096", 31);
}

// Ports h2 0.4.21: src/hpack/test/fixture.rs node_http2_hpack::story_00 to story_31
// Reference: node-http2-hpack's blocks.
#[test]
fn node_http2_hpack_s_stories_decode_and_encode_back() {
    told("node-http2-hpack", 32);
}

// Ports h2 0.4.21: src/hpack/test/fixture.rs nghttp2_change_table_size::story_00 to story_30
// Reference: nghttp2's blocks, the table's size lowered and raised
// between them.
#[test]
fn nghttp2_s_resized_stories_decode_and_encode_back() {
    told("nghttp2-change-table-size", 31);
}

// Ports h2 0.4.21: src/hpack/test/fixture.rs haskell_http2_static_huffman::story_00 to story_31
// Reference: haskell-http2's blocks, Huffman-encoded, the static table
// alone.
#[test]
fn haskell_http2_static_huffman_s_stories_decode_and_encode_back() {
    told("haskell-http2-static-huffman", 32);
}

// Ports h2 0.4.21: src/hpack/test/fixture.rs haskell_http2_naive_huffman::story_00 to story_31
// Reference: haskell-http2's blocks, Huffman-encoded literals, no table
// used.
#[test]
fn haskell_http2_naive_huffman_s_stories_decode_and_encode_back() {
    told("haskell-http2-naive-huffman", 32);
}

// Ports h2 0.4.21: src/hpack/test/fixture.rs haskell_http2_naive::story_00 to story_31
// Reference: haskell-http2's blocks, plain literals, no table used.
#[test]
fn haskell_http2_naive_s_stories_decode_and_encode_back() {
    told("haskell-http2-naive", 32);
}

// Ports h2 0.4.21: src/hpack/test/fixture.rs haskell_http2_static::story_00 to story_31
// Reference: haskell-http2's blocks, plain strings, the static table alone.
#[test]
fn haskell_http2_static_s_stories_decode_and_encode_back() {
    told("haskell-http2-static", 32);
}

// Ports h2 0.4.21: src/hpack/test/fixture.rs nghttp2::story_00 to story_31
// Reference: nghttp2's blocks, Huffman-encoded where shorter.
#[test]
fn nghttp2_s_stories_decode_and_encode_back() {
    told("nghttp2", 32);
}

// Ports h2 0.4.21: src/hpack/test/fixture.rs haskell_http2_linear::story_00 to story_31
// Reference: haskell-http2's blocks, plain strings, both tables used.
#[test]
fn haskell_http2_linear_s_stories_decode_and_encode_back() {
    told("haskell-http2-linear", 32);
}

// Ports h2 0.4.21: src/hpack/test/fixture.rs go_hpack::story_00 to story_31
// Reference: Go's blocks (Jxck's hpack), Huffman-encoded literals, no
// table used.
#[test]
fn go_hpack_s_stories_decode_and_encode_back() {
    told("go-hpack", 32);
}

// Partition of the fixtures' escapes: a backslash, an octet, plain text.
#[test]
fn the_fixtures_escapes_are_undone() {
    assert_eq!(unescaped(r"a\\b\x00\xffc"), b"a\\b\x00\xffc");
}

// The laws of the decoder and the encoder over any fields and any octets:
// what the encoder writes, block after block and whatever the peer's
// table's size, the decoder reads back as itself; and the decoder reads
// any octets to fields or a refusal, never panicking, its table never
// above the size the setting allows.

/// The names a field is mostly drawn from: the static table's, the
/// pseudo-header fields', the ones never indexed, and a few others.
const NAMES: &[&str] = &[
    ":authority",
    ":method",
    ":path",
    ":scheme",
    ":status",
    ":protocol",
    "accept",
    "accept-encoding",
    "age",
    "authorization",
    "cache-control",
    "content-length",
    "content-type",
    "cookie",
    "date",
    "etag",
    "location",
    "proxy-authorization",
    "set-cookie",
    "te",
    "user-agent",
    "x-forwarded-for",
];

/// A field's name: a known one, or any token of lower case.
fn names() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::sample::select(NAMES).prop_map(|name| name.as_bytes().to_vec()),
        "[a-z][a-z0-9-]{0,24}".prop_map(String::into_bytes),
    ]
}

/// A field's value: text of h2's pool, a static entry's, or any octets.
fn values() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        "[A-Za-z0-9 -]{0,70}".prop_map(String::into_bytes),
        proptest::sample::select(&["GET", "/", "http", "200", "gzip, deflate"][..])
            .prop_map(|value| value.as_bytes().to_vec()),
        proptest::collection::vec(any::<u8>(), 0..70),
    ]
}

/// A block's fields, drawn from a pool small enough that many repeat, and
/// the peer's table's sizes acknowledged before it.
fn blocks() -> impl Strategy<Value = Vec<(Vec<usize>, Vec<Field>)>> {
    proptest::collection::vec((names(), values()), 1..40).prop_flat_map(|pool| {
        let field = proptest::sample::select(pool);
        let sizes = prop_oneof![
            8 => Just(Vec::new()),
            1 => proptest::collection::vec(0..5000_usize, 1..3),
        ];
        proptest::collection::vec((sizes, proptest::collection::vec(field, 0..20)), 1..30)
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    // Ports h2 0.4.21: src/hpack/test/fuzz.rs hpack_fuzz
    // Property (relation): blocks written by one encoder, the peer's table
    // resized between them, read back by one decoder as the fields
    // written, in order.
    #[test]
    fn any_blocks_encode_and_decode_back(blocks in blocks()) {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(4096);
        for (sizes, fields) in &blocks {
            for &size in sizes {
                encoder.resize(size);
                decoder.resize(size);
            }
            let block = encoded(&mut encoder, fields);
            let read = decoded(&mut decoder, &block);
            prop_assert_eq!(read.as_ref(), Ok(fields));
            let (_, size) = decoder.table();
            prop_assert!(size <= decoder.max_size() && decoder.max_size() <= 4096);
        }
    }

    // Property (invariant): any octets, cut into blocks a decoder reads in
    // turn, each read to fields or refused, never a panic, the table never
    // above the size the setting allows; and what is read, written by an
    // encoder, reads back as itself.
    #[test]
    fn any_octets_decode_within_the_table_s_bounds(
        size in 0..5000_usize,
        blocks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 1..8),
    ) {
        let mut decoder = Decoder::new(size);
        let mut encoder = Encoder::new();
        let mut again = Decoder::new(4096);
        for block in &blocks {
            if let Ok(fields) = decoded(&mut decoder, block) {
                let written = encoded(&mut encoder, &fields);
                prop_assert_eq!(decoded(&mut again, &written), Ok(fields));
            }
            let (_, held) = decoder.table();
            prop_assert!(held <= decoder.max_size() && decoder.max_size() <= size);
        }
    }
}
