// SPDX-License-Identifier: Apache-2.0

//! What the image filters' tests share: an image stream decoded through the
//! syntax with the crate's adapter, as the interpreter decodes one, and the
//! files and pictures the tests are held to.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_image::{Decoder, ImageAttributes};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::filter::{Decoded, DecodedImage};
use atomos_pdf_syntax::object::{Dictionary, ObjectIdentifier, Stream};

/// The bytes of `tests/fixtures/<path>`.
pub(crate) fn fixture(path: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{path}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("a fixture")
}

/// A context with no limit of its budget's own.
pub(crate) fn context() -> Context {
    context_with(BudgetLimits::UNLIMITED)
}

/// A context whose budget is held to `limits`.
pub(crate) fn context_with(limits: BudgetLimits) -> Context {
    Context::new(Budget::new(limits), Limits::DEFAULT)
}

/// The inline image whose dictionary's entries are `entries` -- written as
/// an inline image writes them, abbreviations and all -- and whose data is
/// `data`, decoded with the crate's adapter made for `attributes` and drawn
/// at `drawn`; with the codes the decode recorded.
pub(crate) fn decode_inline(
    context: &Context,
    entries: &str,
    data: &[u8],
    attributes: ImageAttributes,
    drawn: Option<(u32, u32)>,
) -> (Decoded, Vec<Code>) {
    let written = format!("{entries} ID ");
    // The dictionary read of a document of its own, without a limit: its
    // index and its walks are the syntax's to bound (REQ-PDF-5), and the
    // budget under test is the decode's.
    let reading = self::context();
    let (dictionary, _) = Dictionary::read_inline(written.as_bytes(), &reading)
        .expect("an inline image's dictionary");
    let stream = Stream::new(data, dictionary);
    let adapter = Decoder::new(context, attributes);
    let adapter = match drawn {
        Some((width, height)) => adapter.drawn_at(width, height),
        None => adapter,
    };
    let decoded = stream.decode(context, Some(&adapter));
    let codes = context
        .diagnostics()
        .kept()
        .iter()
        .map(|diagnostic| diagnostic.code)
        .collect();
    (decoded, codes)
}

/// The image a decode gave, which it must have.
pub(crate) fn image(decoded: Decoded) -> DecodedImage {
    decoded.into_image().expect("the adapter's image")
}

/// A file of one page and the indirect objects `objects`, numbered from 4
/// in their order, each written as given.
pub(crate) fn file(objects: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = b"%PDF-1.7\n".to_vec();
    let mut offsets = Vec::new();
    let mut bodies: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R >>".to_vec(),
    ];
    bodies.extend(objects.iter().cloned());
    for (index, body) in bodies.iter().enumerate() {
        offsets.push(bytes.len());
        bytes.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
        bytes.extend_from_slice(body);
        bytes.extend_from_slice(b"\nendobj\n");
    }
    let table = bytes.len();
    bytes.extend_from_slice(
        format!("xref\n0 {}\n0000000000 65535 f \n", bodies.len() + 1).as_bytes(),
    );
    for offset in offsets {
        bytes.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    bytes.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{table}\n%%EOF\n",
            bodies.len() + 1
        )
        .as_bytes(),
    );
    bytes
}

/// A stream object of `dictionary`'s entries and `data`.
pub(crate) fn stream_object(dictionary: &str, data: &[u8]) -> Vec<u8> {
    let mut bytes = format!("<< {dictionary} /Length {} >>\nstream\n", data.len()).into_bytes();
    bytes.extend_from_slice(data);
    bytes.extend_from_slice(b"\nendstream");
    bytes
}

/// Object `number` of `document`, a stream.
pub(crate) fn stream(document: &Document, number: u32) -> Stream<'_> {
    document
        .cross_reference()
        .get::<Stream<'_>>(ObjectIdentifier::new(number, 0))
        .expect("the object is a stream")
}

/// `document`'s stream `number`, decoded with the crate's adapter made for
/// the image its dictionary describes; with the codes the document and the
/// decode recorded.
pub(crate) fn decode_object(document: &Document, number: u32) -> (Decoded, Vec<Code>) {
    let stream = stream(document, number);
    let attributes = ImageAttributes::read(stream.dictionary());
    decode_stream(document, &stream, attributes, None)
}

/// `document`'s stream `number`, decoded with the crate's adapter made for
/// `attributes` -- as the interpreter sets them, its colour space read --
/// and drawn at `drawn`; with the codes the document and the decode
/// recorded.
pub(crate) fn decode_object_as(
    document: &Document,
    number: u32,
    attributes: ImageAttributes,
    drawn: Option<(u32, u32)>,
) -> (Decoded, Vec<Code>) {
    decode_stream(document, &stream(document, number), attributes, drawn)
}

/// `stream`, of `document`, decoded as [`decode_object_as`] decodes one.
fn decode_stream(
    document: &Document,
    stream: &Stream<'_>,
    attributes: ImageAttributes,
    drawn: Option<(u32, u32)>,
) -> (Decoded, Vec<Code>) {
    let adapter = Decoder::new(document.context(), attributes);
    let adapter = match drawn {
        Some((width, height)) => adapter.drawn_at(width, height),
        None => adapter,
    };
    let decoded = stream.decode(document.context(), Some(&adapter));
    let codes = document
        .context()
        .diagnostics()
        .kept()
        .iter()
        .map(|diagnostic| diagnostic.code)
        .collect();
    (decoded, codes)
}

/// A document read from `bytes` with a budget of no limit of its own.
pub(crate) fn open(bytes: Vec<u8>) -> Document {
    Document::read(bytes, context()).expect("the file opens")
}

/// An image dictionary of `width` by `height`, `components` of
/// `bits` bits each.
pub(crate) fn picture(width: u32, height: u32, components: u8, bits: u8) -> ImageAttributes {
    ImageAttributes {
        width,
        height,
        bits_per_component: Some(bits),
        components: Some(components),
        ..ImageAttributes::default()
    }
}

/// The segment of `number` and type `kind` on page 1 holding `data`,
/// referring to none (ITU-T T.88 7.2).
pub(crate) fn segment(number: u8, kind: u8, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0, 0, 0, number, kind, 0, 1];
    bytes.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}
