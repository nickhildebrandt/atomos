// SPDX-License-Identifier: Apache-2.0
//
// From hayro-interpret's `interpret_page` and its annotations at upstream
// commit abc33a272 by Laurenz Stampfl and the hayro authors, under
// Apache-2.0 OR MIT (ATTRIBUTION.md); the interpretation kept in the
// document's store per page and purpose, the content streams joined with
// their places, and the annotations drawn by their flags for the purpose
// are atomos's own.

//! A page interpreted: its content streams joined and interpreted, its
//! annotations' appearances drawn by their flags for the purpose, all
//! within the page's crop box, and the interpretation kept in the
//! document's store under the page and the purpose, made again when the
//! store evicted it.

use std::sync::Arc;

use atomos_budget::{EntryKind, Held, Key};
use atomos_paint::kurbo::{Affine, Rect, Shape as _};
use atomos_paint::list::{DisplayList, Provenance};
use atomos_pdf_font::Fonts;
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::{
    Array, Dictionary, Name, Object, ObjectIdentifier, Rectangle, Stream,
};
use atomos_pdf_syntax::page::Page;

use crate::finding::{Decoding, Findings};
use crate::interpreter::Interpreter;
use crate::provenance::{Source, SourceKind, Tag};

/// What a page is drawn for (D-20261227-2102): the one switch of the
/// interpreter's output beside the page, applied as ISO 32000-2 defines
/// it -- an annotation's flags (section 12.5.3) and optional content's
/// usage (section 8.11.4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// A screen: annotations `NoView` leaves out are left out, optional
    /// content by its `View` usage.
    Display,
    /// Paper: only annotations `Print` marks are drawn, optional content
    /// by its `Print` usage.
    Print,
}

impl Purpose {
    /// The purpose's part of a store key.
    pub(crate) fn part(self) -> u64 {
        match self {
            Self::Display => 0,
            Self::Print => 1,
        }
    }
}

/// A page interpreted for a purpose: its display list, what of it was not
/// drawn as written, and what its items' provenance numbers name. A
/// record.
#[derive(Debug)]
pub struct Interpretation {
    /// The page's place in the document, from nought.
    pub page: usize,
    /// What it was drawn for.
    pub purpose: Purpose,
    /// The display list, in the page's default user space.
    pub list: DisplayList,
    /// What was not drawn as written, met while the page was interpreted.
    pub findings: Findings,
    /// What of its images was not drawn as written, met when the list is
    /// drawn and they are decoded (see the crate's image rule).
    pub decoding: Arc<Decoding>,
    /// The sources an item's `provenance.source` numbers.
    pub sources: Vec<Source>,
    /// The marked-content sequences an item's `provenance.tag` numbers,
    /// one more than their place.
    pub tags: Vec<Tag>,
    /// Whether the interpretation ran to the page's end: false where the
    /// document's budget stopped it.
    pub complete: bool,
}

impl Interpretation {
    /// The marked-content sequence `tag` numbers; none for nought.
    #[must_use]
    pub fn tag(&self, tag: u64) -> Option<&Tag> {
        let place = usize::try_from(tag.checked_sub(1)?).ok()?;
        self.tags.get(place)
    }
}

/// The flags of an annotation (section 12.5.3, Table 167).
const HIDDEN: u32 = 1 << 1;
const PRINT: u32 = 1 << 2;
const NO_VIEW: u32 = 1 << 5;

/// The page `page` of `document` interpreted for `purpose`, its fonts
/// read by `fonts`: the document's store's, or made and kept there, its
/// list's bytes the entry's; none where the document has no such page.
#[must_use]
pub fn interpret(
    document: &Arc<Document>,
    fonts: &Fonts,
    page: usize,
    purpose: Purpose,
) -> Option<Arc<Held<Interpretation>>> {
    let context = document.context();
    let key = Key {
        kind: EntryKind::DisplayList,
        object: page as u64,
        part: purpose.part(),
    };
    if let Some(kept) = context.store().get::<Interpretation>(&key) {
        return Some(kept);
    }
    let read = document.page(page)?;
    let budget = context.budget();
    let mut interpreter = Interpreter::new(
        document,
        page,
        fonts,
        purpose,
        budget.nothing(),
        budget.nothing(),
    );
    draw(&mut interpreter, &read);
    let complete = !interpreter.stopped;
    let findings = std::mem::take(&mut interpreter.findings);
    let decoding = interpreter.decoding();
    let provenances = std::mem::take(&mut interpreter.provenances);
    let (list, reservation) = interpreter.finish();
    let interpretation = Interpretation {
        page,
        purpose,
        list,
        findings,
        decoding,
        sources: provenances.sources,
        tags: provenances.tags,
        complete,
    };
    Some(
        context
            .store()
            .adopt(key, Held::new(interpretation, reservation)),
    )
}

/// Draws `page`: within its crop box, its content, then its annotations.
fn draw<'a>(interpreter: &mut Interpreter<'a>, page: &Page<'a>) {
    let media = page.media_box().map(rectangle);
    let crop = match (page.crop_box().map(rectangle), media) {
        (Some(crop), Some(media)) => Some(crop.intersect(media)),
        (crop, media) => crop.or(media),
    };
    if let Some(crop) = crop {
        interpreter.clip_page(crop.to_path(0.1));
    }
    // A clip the content set outside any `q` ends with it: the
    // annotations are drawn within the page's box alone (section 12.5.5).
    let depth = interpreter.scopes();
    content(interpreter, page);
    interpreter.close_scopes(depth);
    annotations(interpreter, page);
}

/// A rectangle of the file as the list's.
fn rectangle(rectangle: Rectangle) -> Rect {
    Rect::new(rectangle.x0, rectangle.y0, rectangle.x1, rectangle.y1).abs()
}

/// The page's content streams, decoded and joined by a line feed each
/// (section 7.8.2: a page's content is their concatenation, and a token
/// may not, but an operation may, span two), interpreted as one source.
fn content<'a>(interpreter: &mut Interpreter<'a>, page: &Page<'a>) {
    let context = interpreter.context();
    let mut joined = Vec::new();
    // The joined bytes, held of the budget while they are interpreted.
    let mut held = context.budget().nothing();
    let mut streams = Vec::new();
    let mut broken = Vec::new();
    let refusals = context.refusals();
    for stream in page.contents() {
        let decoded = stream.decode(context, None);
        let bytes = decoded.bytes();
        if decoded.is_exhausted() || held.grow(bytes.len() as u64 + 1).is_err() {
            interpreter.exhausted(&Provenance::default());
            return;
        }
        let start = joined.len() as u64;
        joined.extend_from_slice(bytes);
        streams.push((stream.object_identifier(), start..joined.len() as u64));
        if !decoded.is_complete() {
            broken.push((stream.object_identifier(), start..joined.len() as u64));
        }
        joined.push(b'\n');
    }
    // A content stream the budget refused to read is no stream the page
    // lacks: the page stops there, said.
    if refused(interpreter, refusals) {
        return;
    }
    let source = interpreter.provenances.source(Source {
        kind: SourceKind::Page { streams },
        object: None,
    });
    // A stream whose filters broke off is drawn as far as it was decoded,
    // and said with the bytes it was decoded to.
    for (object, bytes) in broken {
        let at = Provenance {
            source,
            bytes,
            tag: 0,
        };
        interpreter.finding(Code::ContentBroken, &at, object);
    }
    let resources = page.resources().clone();
    interpreter.run(&joined, &resources, source);
}

/// Whether the document's budget refused a read since `refusals` were
/// counted -- an object of the page's the syntax could not read for it --:
/// the interpretation then stops, said.
fn refused(interpreter: &mut Interpreter<'_>, refusals: u64) -> bool {
    let refused = interpreter.context().refusals() != refusals;
    if refused {
        interpreter.exhausted(&Provenance::default());
    }
    refused
}

/// The page's annotations whose flags draw them for the purpose, each by
/// its appearance (section 12.5.5).
fn annotations<'a>(interpreter: &mut Interpreter<'a>, page: &Page<'a>) {
    let refusals = interpreter.context().refusals();
    let Some(annotations) = page.dictionary().get::<Array<'a>>(b"Annots") else {
        refused(interpreter, refusals);
        return;
    };
    let resources = page.resources().clone();
    for annotation in annotations.iter::<Dictionary<'a>>() {
        // An annotation, or the appearance of the one before, the budget
        // refused to read stops the page, said, before a later one is
        // drawn over it.
        if interpreter.stopped || refused(interpreter, refusals) {
            return;
        }
        let flags = annotation.get::<u32>(b"F").unwrap_or(0);
        if !drawn(flags, interpreter.purpose) {
            continue;
        }
        if let Some(group) = annotation.reference(b"OC")
            && !interpreter.visible(group)
        {
            continue;
        }
        let Some((stream, identifier)) = appearance(&annotation) else {
            continue;
        };
        let Some(place) = annotation.get::<Rectangle>(b"Rect").map(rectangle) else {
            continue;
        };
        let dictionary = stream.dictionary();
        let matrix = dictionary
            .get::<[f64; 6]>(b"Matrix")
            .filter(|matrix| matrix.iter().all(|value| value.is_finite()))
            .map_or(Affine::IDENTITY, Affine::new);
        let bounds = dictionary
            .get::<[f64; 4]>(b"BBox")
            .map_or(Rect::ZERO, |[x0, y0, x1, y1]| {
                Rect::new(x0, y0, x1, y1).abs()
            });
        let placed = matrix.transform_rect_bbox(bounds);
        let source = interpreter.provenances.source(Source {
            kind: SourceKind::Appearance,
            object: identifier,
        });
        let provenance = Provenance {
            source,
            bytes: 0..stream.raw_data().len() as u64,
            tag: 0,
        };
        if placed.width() == 0.0 || placed.height() == 0.0 {
            continue;
        }
        // Algorithm 8.1: the appearance's box, after its matrix, mapped
        // onto the annotation's rectangle.
        let fitting = Affine::new([
            place.width() / placed.width(),
            0.0,
            0.0,
            place.height() / placed.height(),
            place.x0 - place.width() / placed.width() * placed.x0,
            place.y0 - place.height() / placed.height() * placed.y0,
        ]);
        interpreter.annotation(&stream, identifier, fitting, &resources, &provenance);
    }
    if !interpreter.stopped {
        refused(interpreter, refusals);
    }
}

/// Whether an annotation of `flags` is drawn for `purpose` (section
/// 12.5.3): `Hidden` never; on paper only with `Print`; on a screen
/// unless `NoView`.
pub(crate) fn drawn(flags: u32, purpose: Purpose) -> bool {
    if flags & HIDDEN != 0 {
        return false;
    }
    match purpose {
        Purpose::Print => flags & PRINT != 0,
        Purpose::Display => flags & NO_VIEW == 0,
    }
}

/// An annotation's normal appearance (`/AP /N`), the stream itself or the
/// one its appearance state `/AS` names among its states.
fn appearance<'a>(annotation: &Dictionary<'a>) -> Option<(Stream<'a>, Option<ObjectIdentifier>)> {
    let appearances = annotation.get::<Dictionary<'a>>(b"AP")?;
    let identifier = appearances.reference(b"N");
    match appearances.get::<Object<'a>>(b"N")? {
        Object::Stream(stream) => Some((stream, identifier)),
        Object::Dictionary(states) => {
            let state = annotation.get::<Name<'_>>(b"AS")?;
            let identifier = states.reference(state.as_ref());
            states
                .get::<Stream<'a>>(state.as_ref())
                .map(|stream| (stream, identifier))
        }
        _ => None,
    }
}
