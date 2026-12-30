// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: a writer of small PDF files
//! byte by byte, so that each test states the file it reads -- its
//! objects, its cross-reference sections and its revisions -- and knows
//! every offset in it.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Zlib;
use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::ObjectIdentifier;
use atomos_pdf_syntax::{Error, diagnostic::Code};

/// Object `number` of generation 0.
pub(crate) fn identifier(number: u32) -> ObjectIdentifier {
    ObjectIdentifier::new(number, 0)
}

/// A context with no budget of its own and the default limits.
pub(crate) fn context() -> Context {
    Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT)
}

/// `data` opened with a fresh context.
pub(crate) fn open(data: &[u8]) -> Result<Document, Error> {
    Document::read(data.to_vec(), context())
}

/// The codes `document` recorded, in their order.
pub(crate) fn codes(document: &Document) -> Vec<Code> {
    document
        .context()
        .diagnostics()
        .kept()
        .iter()
        .map(|diagnostic| diagnostic.code)
        .collect()
}

/// Where an entry of a cross-reference section says an object is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// Uncompressed, at the offset the writer recorded for it.
    Written,
    /// Uncompressed, at this offset (a wrong one, for repair tests).
    At(usize),
    /// The `member`th object of object stream `stream`.
    Member { stream: u32, member: u32 },
    /// Free.
    Free,
}

/// A PDF file written byte by byte.
#[derive(Debug, Default)]
pub(crate) struct Writer {
    pub(crate) bytes: Vec<u8>,
    /// Where each object's `N G obj` starts, by number (the latest).
    pub(crate) offsets: BTreeMap<u32, usize>,
}

impl Writer {
    /// A file with the header `%PDF-<version>` and a binary comment.
    pub(crate) fn new(version: &str) -> Self {
        let mut writer = Self::default();
        writer.raw(format!("%PDF-{version}\n%\u{e2}\u{e3}\n").as_bytes());
        writer
    }

    /// Appends `bytes` as they are.
    pub(crate) fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.bytes.extend_from_slice(bytes);
        self
    }

    /// Appends object `number` 0 with `body`; returns its offset.
    pub(crate) fn object(&mut self, number: u32, body: &str) -> usize {
        let offset = self.bytes.len();
        self.offsets.insert(number, offset);
        self.raw(format!("{number} 0 obj\n{body}\nendobj\n").as_bytes());
        offset
    }

    /// Appends object `number` 0 as a stream of `data` with `dictionary` entries
    /// beside its `/Length`.
    pub(crate) fn stream(&mut self, number: u32, dictionary: &str, data: &[u8]) -> usize {
        let offset = self.bytes.len();
        self.offsets.insert(number, offset);
        self.raw(
            format!(
                "{number} 0 obj\n<< {dictionary} /Length {} >>\nstream\n",
                data.len()
            )
            .as_bytes(),
        );
        self.raw(data);
        self.raw(b"\nendstream\nendobj\n");
        offset
    }

    /// The offset of an entry's object.
    fn offset_of(&self, number: u32, place: Place) -> usize {
        match place {
            Place::At(offset) => offset,
            _ => self.offsets.get(&number).copied().unwrap_or(0),
        }
    }

    /// Appends a cross-reference table with one subsection per run of
    /// consecutive numbers in `entries`, each entry `length` bytes long
    /// (19, 20 or 21), then the trailer with `trailer`'s entries, then
    /// `startxref` and `%%EOF`; returns the table's offset.
    pub(crate) fn table(
        &mut self,
        entries: &[(u32, Place)],
        trailer: &str,
        length: usize,
    ) -> usize {
        let offset = self.bytes.len();
        let end = match length {
            19 => "\n",
            21 => " \r\n",
            _ => " \n",
        };
        let mut text = String::from("xref\n");
        let mut sorted = entries.to_vec();
        sorted.sort_by_key(|(number, _)| *number);
        let runs = runs(sorted);
        for run in runs {
            writeln!(text, "{} {}", run[0].0, run.len()).expect("write to a string");
            for (number, place) in run {
                if place == Place::Free {
                    write!(text, "{:010} {:05} f{end}", 0, 65535).expect("write to a string");
                } else {
                    let at = self.offset_of(number, place);
                    write!(text, "{at:010} {:05} n{end}", 0).expect("write to a string");
                }
            }
        }
        write!(
            text,
            "trailer\n<< {trailer} >>\nstartxref\n{offset}\n%%EOF\n"
        )
        .expect("write to a string");
        self.raw(text.as_bytes());
        offset
    }

    /// Appends a cross-reference stream numbered `number` holding
    /// `entries` with field widths 1, 4 and 2, its dictionary holding
    /// `trailer`'s entries; returns its offset. [`Self::end`] closes the
    /// revision.
    pub(crate) fn cross_reference_stream(
        &mut self,
        number: u32,
        entries: &[(u32, Place)],
        trailer: &str,
    ) -> usize {
        let offset = self.bytes.len();
        let mut sorted = entries.to_vec();
        sorted.push((number, Place::At(offset)));
        sorted.sort_by_key(|(number, _)| *number);
        let mut data = Vec::new();
        let mut index = String::new();
        let runs = runs(sorted);
        for run in &runs {
            write!(index, "{} {} ", run[0].0, run.len()).expect("write to a string");
            for (number, place) in run {
                match *place {
                    Place::Free => data.extend_from_slice(&[0, 0, 0, 0, 0, 0xff, 0xff]),
                    Place::Member { stream, member } => {
                        data.push(2);
                        data.extend_from_slice(&stream.to_be_bytes());
                        data.extend_from_slice(&u16::try_from(member).unwrap_or(0).to_be_bytes());
                    }
                    place => {
                        data.push(1);
                        let at = u32::try_from(self.offset_of(*number, place)).unwrap_or(0);
                        data.extend_from_slice(&at.to_be_bytes());
                        data.extend_from_slice(&[0, 0]);
                    }
                }
            }
        }
        self.offsets.insert(number, offset);
        let dictionary = format!(
            "/Type /XRef /W [1 4 2] /Index [{}] {trailer}",
            index.trim_end()
        );
        self.stream(number, &dictionary, &data);
        offset
    }

    /// Appends `startxref` naming `offset`, and `%%EOF`.
    pub(crate) fn end(&mut self, offset: usize) -> &mut Self {
        self.raw(format!("startxref\n{offset}\n%%EOF\n").as_bytes())
    }

    /// Appends object stream `number` holding `members` (number, body);
    /// returns its offset.
    pub(crate) fn object_stream(&mut self, number: u32, members: &[(u32, &str)]) -> usize {
        let mut header = String::new();
        let mut body = String::new();
        for (member, text) in members {
            write!(header, "{member} {} ", body.len()).expect("write to a string");
            body.push_str(text);
            body.push(' ');
        }
        let first = header.len();
        let data = format!("{header}{body}");
        self.stream(
            number,
            &format!("/Type /ObjStm /N {} /First {first}", members.len()),
            data.as_bytes(),
        )
    }

    /// The file, written.
    pub(crate) fn finish(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

/// `sorted` entries grouped into runs of consecutive numbers, as a
/// subsection of a table or a pair of `/Index` holds them.
fn runs(sorted: Vec<(u32, Place)>) -> Vec<Vec<(u32, Place)>> {
    let mut runs: Vec<Vec<(u32, Place)>> = Vec::new();
    for entry in sorted {
        match runs.last_mut() {
            Some(run) if run.last().is_some_and(|last| last.0 + 1 == entry.0) => run.push(entry),
            _ => runs.push(vec![entry]),
        }
    }
    runs
}

/// A one-page document's objects: catalogue 1, page tree 2, page 3.
pub(crate) fn one_page(writer: &mut Writer) {
    writer.object(1, "<< /Type /Catalog /Pages 2 0 R >>");
    writer.object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    writer.object(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>");
}

/// A whole one-page file with a 20-byte table.
pub(crate) fn one_page_file() -> Vec<u8> {
    let mut writer = Writer::new("1.7");
    one_page(&mut writer);
    writer.table(
        &[
            (0, Place::Free),
            (1, Place::Written),
            (2, Place::Written),
            (3, Place::Written),
        ],
        "/Size 4 /Root 1 0 R",
        20,
    );
    writer.finish()
}

/// `data` deflated with a zlib header, at zlib's default level, 6.
pub(crate) fn deflated(data: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new(Encoding::Zlib(Zlib(6)), Vec::new()).expect("a zlib encoder");
    encoder.write_all(data).expect("deflate into memory");
    encoder.finish().expect("deflate into memory")
}

/// Object `identifier` of `document` in PDF syntax, as its `Display`
/// writes it; a stream, whose own `Display` gives only its length, as its
/// dictionary and its bytes. None where the object is not read.
pub(crate) fn syntax_of(document: &Document, identifier: ObjectIdentifier) -> Option<String> {
    document
        .cross_reference()
        .get::<atomos_pdf_syntax::object::Object<'_>>(identifier)
        .map(|object| match object {
            atomos_pdf_syntax::object::Object::Stream(stream) => {
                format!("{} stream {:?}", stream.dictionary(), stream.raw_data())
            }
            object => object.to_string(),
        })
}

/// A cross-reference table of `numbers`, each written, object 0 free,
/// then the trailer of `trailer`'s entries.
pub(crate) fn indexed(writer: &mut Writer, numbers: &[u32], trailer: &str) {
    let mut entries = vec![(0, Place::Free)];
    entries.extend(numbers.iter().map(|number| (*number, Place::Written)));
    writer.table(&entries, trailer, 20);
}

/// Where and of which object the document said `code`, each time.
pub(crate) fn said(
    document: &Document,
    code: Code,
) -> Vec<(Option<ObjectIdentifier>, Option<u64>)> {
    document
        .context()
        .diagnostics()
        .kept()
        .into_iter()
        .filter(|diagnostic| diagnostic.code == code)
        .map(|diagnostic| (diagnostic.object, diagnostic.offset))
        .collect()
}
