// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-PDF-9.
//!
//! A stream's data through a chain of one to three filters of ISO 32000-2
//! section 7.4, or BrotliDecode, each with its predictor, as
//! atomos-pdf-syntax decodes it (decision 0254): the first byte chooses
//! the first filter (ASCIIHex, ASCII85, LZW, Flate, RunLength, Brotli) by
//! its low four bits, LZW's `/EarlyChange` by bit 6, whether a predictor
//! follows by bit 7, and by bits 4 and 5 how many filters follow it, two
//! at most; with a predictor, the next four bytes choose `/Predictor`,
//! `/Colors`, `/BitsPerComponent` and `/Columns`, out-of-range values
//! among them; each further filter is chosen so by a byte of its own and
//! its four, its bits 4 and 5 unread. One filter is written as a name and
//! its parameters as a dictionary, a chain as the arrays `/Filter [...]`
//! and `/DecodeParms [...]`, a filter without parameters given `null`. The
//! rest is the stream's data, placed as object 4 of a one-page file. The
//! stream names the filters chosen, in their order; the decode ends in
//! bytes, never in a panic or a loop; the bytes and their reservation stay
//! within the stream's limit and the document's budget of 2 MiB; and every
//! byte drawn from the budget comes back once everything is dropped.
//!
//! Dictionary: `fuzz/dict/pdf.dict`, PDF's keywords, keys and filter names,
//! given to AFL with `-x`.
//!
//! Checksums: none: a Flate stream is inflated raw, its zlib Adler-32 not
//! read, as PDF readers do.

use atomos_budget::{Budget, Limits as BudgetLimits, Resource};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::filter::Filter;
use atomos_pdf_syntax::object::{ObjectIdentifier, Stream};

/// The document's budget of one run: a stream decodes to at most 1,100
/// bytes per encoded byte, at least 1 MiB (`Limits::DEFAULT`), and never
/// past this budget, which a decode of more refuses.
const BYTES: u64 = 2 << 20;

/// The limits of one run: those a document is read with by default, a
/// stream decoding to at most the budget.
const LIMITS: Limits = Limits::DEFAULT.with_stream_bytes(2 << 20);

/// The filters a choice byte chooses from.
const FILTERS: [&str; 6] = [
    "ASCIIHexDecode",
    "ASCII85Decode",
    "LZWDecode",
    "FlateDecode",
    "RunLengthDecode",
    "BrotliDecode",
];

/// The most filters a stream is given: the two real files chain most
/// (`[/ASCII85Decode /FlateDecode]`), and one more.
const MOST_FILTERS: usize = 3;

/// One filter of a chain: its name and its parameters' entries.
struct Link {
    name: &'static str,
    parameters: String,
}

/// The filter the first bytes of `data` choose -- by the first byte's low
/// four bits, `/EarlyChange 0` by its bit 6, a predictor by its bit 7 and
/// the four bytes after it -- and the rest of `data`.
fn link(data: &[u8]) -> Option<(Link, &[u8])> {
    let (&choice, rest) = data.split_first()?;
    let name = FILTERS[usize::from(choice & 0x0f) % FILTERS.len()];
    let mut parameters = String::new();
    if choice & 0x40 != 0 {
        parameters.push_str("/EarlyChange 0 ");
    }
    let rest = if choice & 0x80 == 0 {
        rest
    } else {
        let ([predictor, colours, bits, columns], rest) = rest.split_first_chunk::<4>()?;
        let predictor = [1, 2, 3, 10, 11, 12, 14, 15][usize::from(*predictor) % 8];
        let bits = [1, 2, 3, 4, 8, 16][usize::from(*bits) % 6];
        parameters.push_str(&format!(
            "/Predictor {predictor} /Colors {} /BitsPerComponent {bits} /Columns {}",
            colours % 5,
            u16::from(*columns) + 1,
        ));
        rest
    };
    Some((Link { name, parameters }, rest))
}

/// The chain the first bytes of `data` choose -- as many filters after the
/// first as its choice byte's bits 4 and 5 say, two at most -- and the
/// rest of `data`, the stream's own.
fn chain(data: &[u8]) -> Option<(Vec<Link>, &[u8])> {
    let &first = data.first()?;
    let count = 1 + usize::from((first >> 4) & 0x03).min(MOST_FILTERS - 1);
    let mut links = Vec::with_capacity(count);
    let mut rest = data;
    for _ in 0..count {
        let (link, after) = link(rest)?;
        links.push(link);
        rest = after;
    }
    Some((links, rest))
}

/// The stream dictionary's entries that name `links`: one filter as a
/// name with its parameters as a dictionary, a chain as two arrays.
fn entries(links: &[Link]) -> String {
    if let [one] = links {
        return format!(
            "/Filter /{} /DecodeParms << {} >>",
            one.name, one.parameters
        );
    }
    let names: Vec<String> = links.iter().map(|link| format!("/{}", link.name)).collect();
    let parameters: Vec<String> = links
        .iter()
        .map(|link| {
            if link.parameters.is_empty() {
                "null".to_owned()
            } else {
                format!("<< {} >>", link.parameters)
            }
        })
        .collect();
    format!(
        "/Filter [{}] /DecodeParms [{}]",
        names.join(" "),
        parameters.join(" ")
    )
}

/// A one-page file whose object 4 is the stream of `dictionary` and `data`.
fn file(dictionary: &str, data: &[u8]) -> Vec<u8> {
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
        format!(
            "4 0 obj\n<< {dictionary} /Length {} >>\nstream\n",
            data.len()
        )
        .as_bytes(),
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

/// One run: the bytes as a chain of filters and its data.
fn exercise(data: &[u8]) {
    let Some((links, data)) = chain(data) else {
        return;
    };
    let budget = Budget::new(BudgetLimits {
        bytes: BYTES,
        work: 100_000,
    });
    {
        let Ok(document) = Document::read(
            file(&entries(&links), data),
            Context::new(budget.clone(), LIMITS),
        ) else {
            return;
        };
        let Some(stream) = document
            .cross_reference()
            .get::<Stream<'_>>(ObjectIdentifier::new(4, 0))
        else {
            return;
        };
        let chosen = links
            .iter()
            .filter_map(|link| Filter::from_name(link.name.as_bytes()));
        assert!(
            stream.filters().eq(chosen),
            "the stream names the filters chosen, in their order"
        );
        let decoded = stream.decode(document.context(), None);
        let limit = LIMITS.stream_limit(data.len()).min(BYTES);
        let length = u64::try_from(decoded.bytes().len()).unwrap_or(u64::MAX);
        assert!(length <= decoded.reserved(), "the bytes are reserved");
        assert!(decoded.reserved() <= limit, "within the stream's limit");
        assert!(budget.drawn(Resource::Bytes) <= BYTES);
    }
    assert_eq!(budget.drawn(Resource::Bytes), 0, "every byte given back");
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
