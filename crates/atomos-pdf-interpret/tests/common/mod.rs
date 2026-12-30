// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: a writer of one-page PDF
//! files, so that each test states its page's content and objects, and
//! the page interpreted with a context of its own.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::fmt::Write as _;
use std::sync::Arc;

use atomos_budget::{Budget, Limits as BudgetLimits, Resource, Stored};
use atomos_paint::list::{Item, Kind};
use atomos_pdf_font::Fonts;
use atomos_pdf_font::substitute::SystemFonts;
use atomos_pdf_interpret::{Interpretation, Purpose, interpret};
use atomos_pdf_syntax::context::{Context, Limits};
use atomos_pdf_syntax::document::Document;

/// A one-page PDF: the catalogue (1), the page tree (2), the page (3), its
/// content stream (4) and the further objects from 5 on.
#[derive(Debug, Default)]
pub(crate) struct Pdf {
    /// What the page's dictionary says beside its type, parent, media box
    /// and content: its resources, its annotations.
    pub(crate) page: String,
    /// What the catalogue says beside its type and pages.
    pub(crate) catalogue: String,
    /// The content stream's data.
    pub(crate) content: Vec<u8>,
    /// Objects 5 on, each its body: `<< ... >>`, or a dictionary followed
    /// by `stream` data.
    pub(crate) objects: Vec<Vec<u8>>,
}

impl Pdf {
    /// A page of `content`, its dictionary saying `page` besides.
    pub(crate) fn page(content: &[u8], page: &str) -> Self {
        Self {
            page: page.to_owned(),
            content: content.to_vec(),
            ..Self::default()
        }
    }

    /// Adds an object, and gives its number.
    pub(crate) fn object(&mut self, body: &[u8]) -> u32 {
        self.objects.push(body.to_vec());
        u32::try_from(self.objects.len() + 4).expect("a test's objects are few")
    }

    /// Adds a stream of `dictionary`'s entries and `data`, its length
    /// written, and gives its number.
    pub(crate) fn stream(&mut self, dictionary: &str, data: &[u8]) -> u32 {
        let mut body = format!("<< {dictionary} /Length {} >>\nstream\n", data.len()).into_bytes();
        body.extend_from_slice(data);
        body.extend_from_slice(b"\nendstream");
        self.object(&body)
    }

    /// The file's bytes.
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut file = b"%PDF-1.7\n".to_vec();
        let mut offsets = Vec::new();
        let mut content = format!("<< /Length {} >>\nstream\n", self.content.len()).into_bytes();
        content.extend_from_slice(&self.content);
        content.extend_from_slice(b"\nendstream");
        let bodies: Vec<Vec<u8>> = [
            format!("<< /Type /Catalog /Pages 2 0 R {} >>", self.catalogue).into_bytes(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R {} >>",
                self.page
            )
            .into_bytes(),
            content,
        ]
        .into_iter()
        .chain(self.objects.iter().cloned())
        .collect();
        for (index, body) in bodies.iter().enumerate() {
            offsets.push(file.len());
            file.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
            file.extend_from_slice(body);
            file.extend_from_slice(b"\nendobj\n");
        }
        let start = file.len();
        let mut table = format!("xref\n0 {}\n0000000000 65535 f \n", bodies.len() + 1);
        for offset in &offsets {
            let _ = writeln!(table, "{offset:010} 00000 n ");
        }
        let _ = write!(
            table,
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n",
            bodies.len() + 1
        );
        file.extend_from_slice(table.as_bytes());
        file
    }
}

/// A context with no budget of its own and the default limits.
pub(crate) fn context() -> Context {
    Context::new(Budget::new(BudgetLimits::UNLIMITED), Limits::DEFAULT)
}

/// `pdf`'s page interpreted for `purpose` on `context`.
pub(crate) fn interpreted_with(
    pdf: &Pdf,
    purpose: Purpose,
    context: Context,
) -> Arc<Stored<Interpretation>> {
    let fonts = Fonts::new(context.clone(), Arc::new(SystemFonts::empty()));
    let document = Arc::new(Document::read(pdf.bytes(), context).expect("the test's file reads"));
    interpret(&document, &fonts, 0, purpose).expect("the file has its page")
}

/// `pdf`'s page interpreted for the screen, with its document, which its
/// images' sources decode from while it lives.
pub(crate) fn interpreted_document(pdf: &Pdf) -> (Arc<Document>, Arc<Stored<Interpretation>>) {
    let context = context();
    let fonts = Fonts::new(context.clone(), Arc::new(SystemFonts::empty()));
    let document = Arc::new(Document::read(pdf.bytes(), context).expect("the test's file reads"));
    let interpretation =
        interpret(&document, &fonts, 0, Purpose::Display).expect("the file has its page");
    (document, interpretation)
}

/// `pdf`'s page interpreted for the screen.
pub(crate) fn interpreted(pdf: &Pdf) -> Arc<Stored<Interpretation>> {
    interpreted_with(pdf, Purpose::Display, context())
}

/// The items of a list, depth first, each with how deep it lies.
pub(crate) fn walk(items: &[Item]) -> Vec<(usize, &Item)> {
    let mut walked = Vec::new();
    let mut stack: Vec<(usize, &Item)> = items.iter().rev().map(|item| (0, item)).collect();
    while let Some((depth, item)) = stack.pop() {
        walked.push((depth, item));
        let inner = match &item.kind {
            Kind::Clip { items, .. } => items.as_slice(),
            Kind::Group(group) => group.items.as_slice(),
            _ => &[],
        };
        stack.extend(inner.iter().rev().map(|inner| (depth + 1, inner)));
    }
    walked
}

/// What an item is, in a word.
pub(crate) fn kind(item: &Item) -> &'static str {
    match &item.kind {
        Kind::Fill { .. } => "fill",
        Kind::Stroke { .. } => "stroke",
        Kind::Image(_) => "image",
        Kind::Glyphs(_) => "glyphs",
        Kind::Clip { .. } => "clip",
        Kind::Group(_) => "group",
    }
}

/// The items of `interpretation` inside the page's crop clip, each a word
/// and the bytes of its source it was made from.
pub(crate) fn shape(
    interpretation: &Interpretation,
) -> Vec<(usize, &'static str, std::ops::Range<u64>)> {
    walk(&interpretation.list.items)
        .into_iter()
        .skip(1)
        .map(|(depth, item)| (depth - 1, kind(item), item.provenance.bytes.clone()))
        .collect()
}

/// `data` run-length encoded for `RunLengthDecode`, in runs of up to 128
/// bytes written as they are: a stream whose decode holds its bytes of
/// the document's budget.
pub(crate) fn run_length(data: &[u8]) -> Vec<u8> {
    let mut written = Vec::with_capacity(data.len() + data.len() / 128 + 2);
    for run in data.chunks(128) {
        written.push(u8::try_from(run.len() - 1).expect("a run of at most 128"));
        written.extend_from_slice(run);
    }
    written.push(128);
    written
}

/// `pdf`'s page interpreted with `left` of `resource` left of its
/// document's budget once the file is read; none where so little is left
/// that its page cannot be read.
pub(crate) fn interpreted_within(
    pdf: &Pdf,
    resource: Resource,
    left: u64,
) -> Option<Arc<Stored<Interpretation>>> {
    let budget = Budget::new(BudgetLimits {
        bytes: 1 << 40,
        work: 1 << 40,
    });
    let context = Context::new(budget.clone(), Limits::DEFAULT);
    let fonts = Fonts::new(context.clone(), Arc::new(SystemFonts::empty()));
    let document = Arc::new(Document::read(pdf.bytes(), context).expect("the test's file reads"));
    let spent = budget.available(resource) - left;
    let _held = match resource {
        Resource::Bytes => Some(budget.reserve(spent).expect("the bytes the test holds")),
        Resource::Work => {
            budget.spend(spent).expect("the work the test spends");
            None
        }
    };
    interpret(&document, &fonts, 0, Purpose::Display)
}
