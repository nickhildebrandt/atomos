// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-9.
//!
//! A stream's data through one filter of ISO 32000-2 section 7.4, or
//! BrotliDecode, and its predictor, as atomos-pdf-syntax decodes it: the
//! first byte chooses the filter (ASCIIHex, ASCII85, LZW, Flate,
//! RunLength, Brotli), LZW's `/EarlyChange` and whether a predictor
//! follows; with one, the next four bytes choose `/Predictor`, `/Colors`,
//! `/BitsPerComponent` and `/Columns`, out-of-range values among them;
//! the rest is the stream's data, placed as object 4 of a one-page file.
//! The decode ends in bytes, never in a panic or a loop; the bytes and
//! their reservation stay within the stream's limit and the document's
//! budget of 4 MiB; and every byte drawn from the budget comes back once
//! everything is dropped.
//!
//! Checksums: none: a Flate stream is inflated raw, its zlib Adler-32 not
//! read, as PDF readers do.

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::{ObjectIdentifier, Stream};

/// The document's budget of one run.
const BYTES: u64 = 4 << 20;

/// The limits of one run: a stream may decode to 1 MiB, or 1,100 bytes
/// per encoded byte, and never past 2 MiB.
const LIMITS: Limits = Limits {
    stream_bytes: 2 << 20,
    stream_ratio: 1100,
    stream_floor: 1 << 20,
    ..Limits::DEFAULT
};

/// The filters the first byte chooses from.
const FILTERS: [&str; 6] = [
    "ASCIIHexDecode",
    "ASCII85Decode",
    "LZWDecode",
    "FlateDecode",
    "RunLengthDecode",
    "BrotliDecode",
];

/// The stream dictionary's entries the first bytes of `data` choose --
/// the filter by the first byte's low four bits, `/EarlyChange 0` by its
/// bit 6, a predictor by its bit 7 -- and the rest of `data`, the
/// stream's own.
fn dictionary(data: &[u8]) -> Option<(String, &[u8])> {
    let (&choice, rest) = data.split_first()?;
    let filter = FILTERS[usize::from(choice & 0x0f) % FILTERS.len()];
    let mut params = String::new();
    if choice & 0x40 != 0 {
        params.push_str("/EarlyChange 0 ");
    }
    let rest = if choice & 0x80 == 0 {
        rest
    } else {
        let ([predictor, colours, bits, columns], rest) = rest.split_first_chunk::<4>()?;
        let predictor = [1, 2, 3, 10, 11, 12, 14, 15][usize::from(*predictor) % 8];
        let bits = [1, 2, 3, 4, 8, 16][usize::from(*bits) % 6];
        params.push_str(&format!(
            "/Predictor {predictor} /Colors {} /BitsPerComponent {bits} /Columns {}",
            colours % 5,
            u16::from(*columns) + 1,
        ));
        rest
    };
    Some((
        format!("/Filter /{filter} /DecodeParms << {params} >>"),
        rest,
    ))
}

/// A one-page file whose object 4 is the stream of `dict` and `data`.
fn file(dict: &str, data: &[u8]) -> Vec<u8> {
    let mut bytes = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    for (number, body) in [
        (1, "<< /Type /Catalog /Pages 2 0 R >>"),
        (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        (3, "<< /Type /Page /Parent 2 0 R >>"),
    ] {
        offsets.push(bytes.len());
        bytes.extend_from_slice(format!("{number} 0 obj\n{body}\nendobj\n").as_bytes());
    }
    offsets.push(bytes.len());
    bytes.extend_from_slice(
        format!("4 0 obj\n<< {dict} /Length {} >>\nstream\n", data.len()).as_bytes(),
    );
    bytes.extend_from_slice(data);
    bytes.extend_from_slice(b"\nendstream\nendobj\n");
    let table = bytes.len();
    bytes.extend_from_slice(b"xref\n0 5\n0000000000 65535 f \n");
    for offset in offsets {
        bytes.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    bytes.extend_from_slice(
        format!("trailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n{table}\n%%EOF\n").as_bytes(),
    );
    bytes
}

/// One run: the bytes as a filter's choice and its data.
fn exercise(data: &[u8]) {
    let Some((dict, data)) = dictionary(data) else {
        return;
    };
    let budget = Budget::new(BudgetLimits {
        bytes: BYTES,
        work: 100_000,
    });
    {
        let Ok(document) = Document::read(file(&dict, data), Context::new(budget.clone(), LIMITS))
        else {
            return;
        };
        let Some(stream) = document
            .xref()
            .get::<Stream<'_>>(ObjectIdentifier::new(4, 0))
        else {
            return;
        };
        let decoded = stream.decode(document.context(), None);
        let limit = LIMITS.stream_limit(data.len()).min(BYTES);
        let length = u64::try_from(decoded.bytes().len()).unwrap_or(u64::MAX);
        assert!(length <= decoded.reserved(), "the bytes are reserved");
        assert!(decoded.reserved() <= limit, "within the stream's limit");
        assert!(budget.drawn(Resource::Bytes) <= BYTES);
    }
    assert_eq!(budget.drawn(Resource::Bytes), 0, "every byte given back");
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("decode_pdf_filter: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
