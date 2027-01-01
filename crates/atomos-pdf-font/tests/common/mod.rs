// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: a writer of small PDF files
//! -- objects written as text, streams with their exact `/Length`, a
//! correct cross-reference table -- so that each test states the font
//! dictionary it reads; the document opened with a budget of no limit;
//! and the machine's font directory a test writes its faces into
//! ([`sfnt`]), with the font index of them the image builder would write
//! ([`indexed`]).

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

pub(crate) mod cff;
pub(crate) mod sfnt;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_budget::{Budget, Limits as BudgetLimits};
use atomos_geometry::{Rect, Shape};
use atomos_pdf_font::cmap::BfString;
use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_font::{CharacterCode, Font, FontGlyph, Fonts, OutlineGlyph};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::Dictionary;
use tempfile::TempDir;

/// A PDF file being written: its objects by number.
#[derive(Debug, Clone, Default)]
pub(crate) struct Pdf {
    objects: BTreeMap<u32, Vec<u8>>,
}

impl Pdf {
    /// A document of one page whose resources' font dictionary is
    /// `fonts`, `/F1 4 0 R` say; the objects from 4 on are the test's.
    pub(crate) fn page(fonts: &str) -> Self {
        Self::default()
            .object(1, "<< /Type /Catalog /Pages 2 0 R >>")
            .object(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
            .object(
                3,
                &format!(
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
                     /Resources << /Font << {fonts} >> >> >>"
                ),
            )
    }

    /// A document of one page whose resources name the font dictionary
    /// `font`, object 4, `/F1`; the objects from 5 on are the test's.
    pub(crate) fn with_font(font: &str) -> Self {
        Self::page("/F1 4 0 R").object(4, font)
    }

    /// The file with object `number` of generation 0, `body` its text.
    pub(crate) fn object(mut self, number: u32, body: &str) -> Self {
        self.objects.insert(number, body.as_bytes().to_vec());
        self
    }

    /// The file with object `number` a stream of `data`, its dictionary
    /// `entries` and the exact `/Length` of `data`.
    pub(crate) fn stream(mut self, number: u32, entries: &str, data: &[u8]) -> Self {
        let length = data.len();
        let mut body = format!("<< {entries} /Length {length} >>\nstream\n").into_bytes();
        body.extend_from_slice(data);
        body.extend_from_slice(b"\nendstream");
        self.objects.insert(number, body);
        self
    }

    /// The file's bytes: header, objects, cross-reference table, trailer
    /// (ISO 32000-2 sections 7.5.2 to 7.5.5).
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut file = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets = BTreeMap::new();
        for (number, body) in &self.objects {
            offsets.insert(*number, file.len());
            file.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
            file.extend_from_slice(body);
            file.extend_from_slice(b"\nendobj\n");
        }
        let size = self.objects.keys().last().map_or(1, |last| last + 1);
        let table = file.len();
        file.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
        for number in 0..size {
            let entry = match offsets.get(&number) {
                Some(offset) => format!("{offset:010} 00000 n\r\n"),
                None => "0000000000 65535 f\r\n".to_owned(),
            };
            file.extend_from_slice(entry.as_bytes());
        }
        file.extend_from_slice(
            format!("trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{table}\n%%EOF\n")
                .as_bytes(),
        );
        file
    }

    /// The file, opened.
    pub(crate) fn open(&self) -> Document {
        open(self.bytes())
    }
}

/// The code of one byte.
pub(crate) fn byte(value: u8) -> CharacterCode {
    CharacterCode::single_byte(value)
}

/// The code of two bytes.
pub(crate) fn pair(value: u32) -> CharacterCode {
    CharacterCode { value, length: 2 }
}

/// A font descriptor of `name` and `flags`, ending in `entries`.
pub(crate) fn descriptor(name: &str, flags: u32, entries: &str) -> String {
    format!(
        "<< /Type /FontDescriptor /FontName /{name} /Flags {flags} /FontBBox [0 -200 1000 800] \
         /ItalicAngle 0 /Ascent 800 /Descent -200 /CapHeight 700 /StemV 80 {entries} >>"
    )
}

/// A context with a budget of no limit and the default limits.
pub(crate) fn context() -> Context {
    Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT)
}

/// `data` opened with a fresh context.
pub(crate) fn open(data: Vec<u8>) -> Document {
    Document::read(data, context()).unwrap()
}

/// The font `/name` of the first page's resources.
pub(crate) fn font_dict<'a>(document: &'a Document, name: &str) -> Dictionary<'a> {
    let page = document.page(0).unwrap();
    let fonts = page.resources().get::<Dictionary<'_>>(b"Font").unwrap();
    fonts
        .get::<Dictionary<'_>>(name.as_bytes())
        .unwrap_or_else(|| panic!("the page names no font {name}"))
}

/// The fonts of `document`, substitutes drawn from `system`.
pub(crate) fn fonts_of(document: &Document, system: SystemFonts) -> Fonts {
    Fonts::new(document.context().clone(), Arc::new(system))
}

/// The codes of what `document` recorded, in their order.
pub(crate) fn codes(document: &Document) -> Vec<Code> {
    document
        .context()
        .diagnostics()
        .kept()
        .into_iter()
        .map(|diagnostic| diagnostic.code)
        .collect()
}

/// The character codes of `bytes`, as `font` reads them one after the
/// other until they end or one cannot be read.
pub(crate) fn codes_of(font: &Font<'_>, bytes: &[u8]) -> Vec<CharacterCode> {
    let mut codes = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty()
        && let Some(code) = font.read_code(rest)
    {
        codes.push(code);
        let length = usize::from(code.length).max(1).min(rest.len());
        rest = &rest[length..];
    }
    codes
}

/// The text `font` gives the codes of `bytes`, one after the other; a code
/// of no text is U+FFFD.
pub(crate) fn text_of(font: &Font<'_>, bytes: &[u8]) -> String {
    let mut text = String::new();
    for code in codes_of(font, bytes) {
        match font.unicode(code) {
            Some(BfString::Char(c)) => text.push(c),
            Some(BfString::String(string)) => text.push_str(&string),
            None => text.push('\u{FFFD}'),
        }
    }
    text
}

/// The glyph `font` draws for `code`, an outline.
pub(crate) fn drawn(font: &Font<'_>, code: CharacterCode) -> OutlineGlyph {
    match font.glyph(font.map_code(code), code) {
        FontGlyph::Outline(glyph) => glyph,
        FontGlyph::Type3(_) => panic!("an outline font draws an outline"),
    }
}

/// The box of the outline `font` draws for `code`; none where it draws
/// nothing.
pub(crate) fn drawn_box(font: &Font<'_>, code: CharacterCode) -> Option<Rect> {
    let outline = drawn(font, code).outline();
    (!outline.elements().is_empty()).then(|| outline.bounding_box())
}

/// Whether the boxes `a` and `b` lie within a thousandth of a unit of each
/// other.
pub(crate) fn same_box(a: Rect, b: Rect) -> bool {
    [(a.x0, b.x0), (a.y0, b.y0), (a.x1, b.x1), (a.y1, b.y1)]
        .iter()
        .all(|(a, b)| (a - b).abs() < 1e-3)
}

/// A directory of the test's own, beneath the target's temporary one.
pub(crate) fn directory() -> TempDir {
    tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
}

/// Writes `bytes` to `name` beneath `directory`.
pub(crate) fn write(directory: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = directory.join(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&path, bytes).unwrap();
    path
}

/// The machine's fonts of the faces of every font file beneath
/// `directory` (`.ttf`, `.otf`, `.ttc`), each read as the image builder
/// reads it into the font index, the index written beside them.
pub(crate) fn indexed(directory: &Path) -> SystemFonts {
    let mut files = Vec::new();
    font_files(directory, &mut files);
    files.sort();
    let faces = files
        .iter()
        .flat_map(|path| {
            let bytes = std::fs::read(path).unwrap();
            atomos_font::facts::faces(path.to_str().unwrap(), &bytes).unwrap()
        })
        .collect();
    let index = atomos_font_index::Index::new(faces, Vec::new()).unwrap();
    let path = directory.join("atomos-font-index");
    std::fs::write(&path, atomos_font_index::write(&index)).unwrap();
    SystemFonts::read(&path)
}

/// Collects the font files beneath `directory` into `files`.
fn font_files(directory: &Path, files: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            font_files(&path, files);
        } else if path.extension().is_some_and(|extension| {
            ["ttf", "otf", "ttc"]
                .map(std::ffi::OsStr::new)
                .contains(&extension)
        }) {
            files.push(path);
        }
    }
}

/// A directory holding the face of each of `designs`, one file each, and
/// the machine's fonts of their index: the fonts read a face's file when
/// a choice first needs it, so the directory is kept as long as they are.
pub(crate) fn machine(designs: &[&sfnt::Design]) -> (TempDir, SystemFonts) {
    let fonts = directory();
    for (place, design) in designs.iter().enumerate() {
        write(
            fonts.path(),
            &format!("{place}.ttf"),
            &sfnt::font_file(design),
        );
    }
    let system = indexed(fonts.path());
    (fonts, system)
}
