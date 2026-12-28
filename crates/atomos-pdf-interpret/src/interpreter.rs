// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-interpret`: `hayro-interpret/src/context.rs`,
//! `hayro-interpret/src/interpret/mod.rs`,
//! `hayro-interpret/src/interpret/stack.rs`,
//! `hayro-interpret/src/x_object/mod.rs`,
//! `hayro-interpret/src/x_object/form.rs`; the operations built into the one
//! display list with their provenance, every operation's work spent of the
//! document's budget, the saved states' bytes reserved of it, and each
//! construct not drawn as written said as a finding are atomos's own.
//!
//! The interpreter of content streams (ISO 32000-2 clauses 8 and 9): each
//! operation of a stream read by `atomos_pdf_syntax::content` and carried
//! out on the graphics state and the display list being built.

use std::collections::HashMap;
use std::sync::{Arc, Weak};

use atomos_budget::Reservation;
use atomos_paint::kurbo::{Affine, BezPath, Point, Rect, Shape as _};
use atomos_paint::list::colour::Colour;
use atomos_paint::list::glyph::{GlyphRun, Rendering};
use atomos_paint::list::paint::Paint;
use atomos_paint::list::{Blend, DisplayList, FillRule, Group, Item, Kind, Provenance};
use atomos_paint::raster::PATTERN_DEPTH;
use atomos_pdf_font::{FontGlyph, Fonts, GlyphId};
use atomos_pdf_syntax::content::{Operation, Operations, Operator, Stop};
use atomos_pdf_syntax::context::Context;
use atomos_pdf_syntax::diagnostic::Code;
use atomos_pdf_syntax::document::Document;
use atomos_pdf_syntax::object::{Array, Dictionary, Name, Object, ObjectIdentifier, Stream};

use crate::builder::{Builder, GroupHeader};
use crate::colour::{Space, Spaces};
use crate::finding::{Decoding, Finding, Findings};
use crate::optional::Configuration;
use crate::path::CurrentPath;
use crate::provenance::{Provenances, Source, SourceKind, Tag, provenance};
use crate::state::{self, GraphicsState, Painting};
use crate::text::{self, Outlines, RenderMode, TextFont};
use crate::{FORM_DEPTH, Purpose};

/// How an operation leaves its stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    /// The next operation follows.
    Next,
    /// The stream ends here: a path operator it cannot read (upstream's
    /// rule: a path with a segment left out is another shape).
    End,
}

/// Which colour a colour operator sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    Fill,
    Stroke,
}

/// What a stream being interpreted is: what its colour operators do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Colouring {
    /// Its own colours.
    Coloured,
    /// A Type 3 glyph of `d1` or an uncoloured pattern's cell: its colour
    /// operators are ignored (sections 9.6.4, 8.7.3.3).
    Uncoloured,
}

/// One interpretation of a page: its state, the list being built and what
/// it met.
pub(crate) struct Interpreter<'a> {
    document: &'a Document,
    /// The document as its image sources hold it: they decode when the
    /// list is drawn, after the interpretation.
    owner: Weak<Document>,
    /// The page's place in the document.
    pub(crate) page: usize,
    /// The findings of the page's images, met when they are decoded.
    decoding: Arc<Decoding>,
    context: &'a Context,
    optional: Configuration,
    fonts: &'a Fonts,
    pub(crate) purpose: Purpose,
    pub(crate) builder: Builder,
    pub(crate) findings: Findings,
    pub(crate) provenances: Provenances,
    spaces: Spaces<'a>,
    state: GraphicsState<'a>,
    saved: Vec<(GraphicsState<'a>, usize)>,
    saved_bytes: Reservation,
    path: CurrentPath,
    /// Where the current path's first operation began in its source: a
    /// painted path's items are made by its construction and its painting
    /// together, so that removing their bytes removes the item and no
    /// segment of it is left to the next painting operator.
    path_start: Option<u64>,
    clip: Option<FillRule>,
    /// The outlines of glyphs a clipping text rendering mode added within
    /// the text object, in the list's space.
    text_clip: BezPath,
    /// The marked-content sequences open, innermost last: each its tag's
    /// number and whether it hides what it holds.
    marked: Vec<(u64, bool)>,
    /// How many of `marked` the streams around the one being run began:
    /// its `EMC`s end none of them.
    marked_floor: usize,
    /// How many open sequences hide what they hold (optional content).
    hidden: usize,
    /// The streams being interpreted, outermost first: a form, pattern or
    /// glyph met again among them draws itself.
    active: Vec<ObjectIdentifier>,
    forms: usize,
    fonts_read: HashMap<ObjectIdentifier, Option<TextFont<'a>>>,
    colouring: Colouring,
    /// The matrix of the stream being interpreted at its start: a
    /// pattern's space is its parent stream's default space taken by the
    /// pattern's matrix (section 8.7.3.1).
    pub(crate) base: Affine,
    /// The page's crop box in the list's space -- within a pattern's cell
    /// or a Type 3 glyph, the region of that list's own space the sublist
    /// is given --: what `sh` paints, within the clip (section 8.7.4.2), and
    /// what a tiling pattern counts its cells over.
    pub(crate) page_box: Rect,
    /// How many patterns, soft masks and Type 3 glyphs are being
    /// interpreted within one another.
    pub(crate) nested: usize,
    /// While a Type 3 glyph's list is made: the marks its inherited fill
    /// and stroke paint with.
    pub(crate) inherit: Option<crate::type3::Marks>,
    /// How many refusals of the budget the document had met when the
    /// operation being carried out began.
    refusals: u64,
    /// Whether the budget stopped the interpretation.
    pub(crate) stopped: bool,
    /// How many constructs were met not drawn as written ([`Self::met`]).
    met: u64,
}

impl<'a> Interpreter<'a> {
    /// An interpretation for `purpose` of the page `page` of `document`, whose
    /// fonts are `fonts`, its list's bytes held by `list`, its saved
    /// states' by `saved`.
    pub(crate) fn new(
        document: &'a Arc<Document>,
        page: usize,
        fonts: &'a Fonts,
        purpose: Purpose,
        list: Reservation,
        saved: Reservation,
    ) -> Self {
        let context = document.context();
        Self {
            document,
            owner: Arc::downgrade(document),
            page,
            decoding: Arc::default(),
            context,
            optional: Configuration::read(document.cross_reference(), purpose),
            fonts,
            purpose,
            builder: Builder::new(list),
            findings: Findings::default(),
            provenances: Provenances::default(),
            spaces: Spaces::new(context),
            state: GraphicsState::new(Affine::IDENTITY),
            saved: Vec::new(),
            saved_bytes: saved,
            path: CurrentPath::default(),
            path_start: None,
            clip: None,
            text_clip: BezPath::new(),
            marked: Vec::new(),
            marked_floor: 0,
            hidden: 0,
            active: Vec::new(),
            forms: 0,
            fonts_read: HashMap::new(),
            colouring: Colouring::Coloured,
            base: Affine::IDENTITY,
            page_box: Rect::new(-1.0e6, -1.0e6, 1.0e6, 1.0e6),
            nested: 0,
            inherit: None,
            refusals: context.refusals(),
            stopped: false,
            met: 0,
        }
    }

    /// Records a finding of `code` for the operation of `provenance`; a
    /// resource, a space, a shading or a pattern found unreadable where
    /// the budget refused its reading since the operation began is the
    /// budget's stop, said as that.
    pub(crate) fn finding(
        &mut self,
        code: Code,
        provenance: &Provenance,
        object: Option<ObjectIdentifier>,
    ) {
        self.met += 1;
        let unread = matches!(
            code,
            Code::ResourceMissing
                | Code::ColourSpaceUnreadable
                | Code::ShadingUnreadable
                | Code::PatternUnreadable
                | Code::FontTypeUnknown
                | Code::ImageRefused
        );
        if unread && self.context.refusals() != self.refusals {
            self.exhausted(provenance);
            return;
        }
        self.findings.record(Finding {
            code,
            provenance: provenance.clone(),
            object,
        });
    }

    /// Something drawn past the list's nesting or [`PATTERN_DEPTH`]: said
    /// once a page, and counted each time.
    fn too_deep(&mut self, provenance: &Provenance) {
        if self.findings.contains(Code::DrawingTooDeep) {
            self.met += 1;
        } else {
            self.finding(Code::DrawingTooDeep, provenance, None);
        }
    }

    /// How many constructs were not drawn as written so far, each finding
    /// counted, a finding said once a page included: a list built while
    /// it grew is no list of the construct's alone.
    pub(crate) fn met(&self) -> u64 {
        self.met
    }

    /// Stops the interpretation where the budget refused, said once.
    pub(crate) fn exhausted(&mut self, provenance: &Provenance) {
        if !self.stopped {
            self.stopped = true;
            self.finding(Code::InterpretationExhausted, provenance, None);
        }
    }

    /// The tag of the innermost marked-content sequence, nought outside
    /// any.
    fn tag(&self) -> u64 {
        self.marked.last().map_or(0, |(tag, _)| *tag)
    }

    /// Draws `item` unless optional content hides it; a scope past the
    /// list's nesting or the budget's refusal said.
    pub(crate) fn draw(&mut self, item: Item) {
        if self.hidden > 0 || self.stopped {
            return;
        }
        let provenance = item.provenance.clone();
        if self.builder.too_deep() {
            self.too_deep(&provenance);
            return;
        }
        if self.builder.push(item).is_err() {
            self.exhausted(&provenance);
        }
    }

    /// Draws `items`, painted by one object of the graphics state: within
    /// a group of the state's blend mode and soft mask where either is
    /// set (`atomos-paint`'s terms for a single object's), and for a fill
    /// and stroke of `B` under transparency within one knockout group, so
    /// that they composite once (section 11.7.4.4).
    pub(crate) fn paint_object(&mut self, items: Vec<Item>, provenance: &Provenance) {
        let items: Vec<Item> = items
            .into_iter()
            .flat_map(|item| self.opaque(item))
            .collect();
        let blended = self.state.blend != Blend::Normal || self.state.mask.is_some();
        let translucent = self.state.fill.alpha < 1.0 || self.state.stroke.alpha < 1.0;
        if items.len() > 1 && (blended || translucent) {
            let mut header = GroupHeader::object(self.state.blend, 1.0, self.state.mask.clone());
            header.knockout = true;
            self.grouped(header, items, provenance);
        } else if blended {
            let header = GroupHeader::object(self.state.blend, 1.0, self.state.mask.clone());
            self.grouped(header, items, provenance);
        } else {
            for item in items {
                self.draw(item);
            }
        }
    }

    /// `item` as it composites with its painting's alpha: a colour carries
    /// its alpha itself, a pattern or a shading does not, so a fill or a
    /// stroke of one under a constant alpha below one is a group of that
    /// opacity around it (section 11.6.4.4). A glyph run whose fill or
    /// stroke is such a paint is two runs, its fill and its stroke, each
    /// with its own alpha ([`Interpreter::paint_object`] knocks them out
    /// as one object).
    fn opaque(&self, item: Item) -> Vec<Item> {
        let alpha = match &item.kind {
            Kind::Fill { paint, .. } if !matches!(paint, Paint::Solid(_)) => self.state.fill.alpha,
            Kind::Stroke { paint, .. } if !matches!(paint, Paint::Solid(_)) => {
                self.state.stroke.alpha
            }
            Kind::Glyphs(run) if self.glyphs_translucent(&run.rendering) => {
                return self.split_run(run, &item.provenance);
            }
            _ => 1.0,
        };
        vec![translucent(item, alpha)]
    }

    /// Whether a run's fill or stroke is a pattern or a shading drawn under
    /// a constant alpha below one.
    fn glyphs_translucent(&self, rendering: &Rendering) -> bool {
        let fill = rendering
            .fill
            .as_ref()
            .is_some_and(|paint| !matches!(paint, Paint::Solid(_)));
        let stroke = rendering
            .stroke
            .as_ref()
            .is_some_and(|(_, paint)| !matches!(paint, Paint::Solid(_)));
        (fill && self.state.fill.alpha < 1.0) || (stroke && self.state.stroke.alpha < 1.0)
    }

    /// `run` as its fill and its stroke, each in a group of its alpha
    /// where its paint does not carry it.
    fn split_run(&self, run: &GlyphRun, provenance: &Provenance) -> Vec<Item> {
        let mut items = Vec::with_capacity(2);
        if let Some(paint) = &run.rendering.fill {
            let alpha = if matches!(paint, Paint::Solid(_)) {
                1.0
            } else {
                self.state.fill.alpha
            };
            let rendering = Rendering {
                fill: Some(paint.clone()),
                stroke: None,
            };
            let fill = GlyphRun {
                rendering,
                ..run.clone()
            };
            items.push(translucent(
                Item {
                    kind: Kind::Glyphs(fill),
                    provenance: provenance.clone(),
                },
                alpha,
            ));
        }
        if let Some((pen, paint)) = &run.rendering.stroke {
            let alpha = if matches!(paint, Paint::Solid(_)) {
                1.0
            } else {
                self.state.stroke.alpha
            };
            let rendering = Rendering {
                fill: None,
                stroke: Some((pen.clone(), paint.clone())),
            };
            let stroke = GlyphRun {
                rendering,
                ..run.clone()
            };
            items.push(translucent(
                Item {
                    kind: Kind::Glyphs(stroke),
                    provenance: provenance.clone(),
                },
                alpha,
            ));
        }
        items
    }

    /// Draws an image of its own colours, `item`: within a group of the
    /// state's blend mode, soft mask and fill opacity where any is set, an
    /// image's opacity being the fill's (section 11.6.4.4).
    pub(crate) fn paint_image(&mut self, item: Item, provenance: &Provenance) {
        let opacity = self.state.fill.alpha;
        if self.state.blend != Blend::Normal || self.state.mask.is_some() || opacity < 1.0 {
            let header = GroupHeader::object(self.state.blend, opacity, self.state.mask.clone());
            self.grouped(header, vec![item], provenance);
        } else {
            self.draw(item);
        }
    }

    /// Draws `items` within a group of `header`.
    fn grouped(&mut self, header: GroupHeader, items: Vec<Item>, provenance: &Provenance) {
        if self.hidden > 0 || self.stopped {
            return;
        }
        let depth = self.builder.depth();
        // A group the budget refused stopped the page: its items are
        // drawn into nothing.
        self.open_group(header, provenance);
        for item in items {
            self.draw(item);
        }
        self.builder.close_to(depth);
    }

    /// Opens a transparency group of `header`, the budget's refusal of its
    /// bytes said.
    fn open_group(&mut self, header: GroupHeader, provenance: &Provenance) {
        if self.builder.open_group(header, provenance.clone()).is_err() {
            self.exhausted(provenance);
        }
    }

    /// The decoded bytes of the content stream `stream` -- a form's, a
    /// pattern's cell, a glyph's procedure --; none, the budget's refusal
    /// said, where it stopped the decode, so that no part of a stream is
    /// drawn or kept as the whole.
    pub(crate) fn content_of(
        &mut self,
        stream: &Stream<'a>,
        provenance: &Provenance,
    ) -> Option<Vec<u8>> {
        let decoded = stream.decode(self.context, None);
        if decoded.is_exhausted() {
            self.exhausted(provenance);
            return None;
        }
        // A stream whose filters broke off is drawn as far as it was
        // decoded, said.
        if !decoded.is_complete() {
            self.finding(Code::ContentBroken, provenance, stream.object_identifier());
        }
        Some(decoded.into_bytes())
    }

    /// Opens a clip to `path` by `rule` in the space `transform` takes to
    /// the list's, until the graphics state is restored.
    fn open_clip(
        &mut self,
        path: BezPath,
        rule: FillRule,
        transform: Affine,
        provenance: &Provenance,
    ) {
        match self
            .builder
            .open_clip(path, rule, transform, provenance.clone())
        {
            Ok(true) => {}
            Ok(false) => self.too_deep(provenance),
            Err(_) => self.exhausted(provenance),
        }
    }

    /// `q`: saves the graphics state, its bytes reserved first.
    pub(crate) fn save(&mut self, provenance: &Provenance) -> bool {
        let bytes = self.state.bytes();
        if self.saved_bytes.grow(bytes).is_err() {
            self.exhausted(provenance);
            return false;
        }
        self.saved.push((self.state.clone(), self.builder.depth()));
        true
    }

    /// `Q`: restores the graphics state saved last, the clips set since
    /// closed; none past `floor` saved states, which a stream's own `q`s
    /// did not save.
    pub(crate) fn restore(&mut self, floor: usize) {
        let restored = (self.saved.len() > floor)
            .then(|| self.saved.pop())
            .flatten();
        let Some((state, depth)) = restored else {
            return;
        };
        let bytes = state.bytes();
        let held = self.saved_bytes.bytes();
        self.saved_bytes.shrink_to(held.saturating_sub(bytes));
        self.builder.close_to(depth);
        self.state = state;
    }

    /// Interprets the content stream `bytes` of `source`, its resources
    /// `resources`: every operation in turn, each spending a unit of the
    /// document's work; the states it saved and did not restore restored
    /// at its end, and a path it left pending let go (section 7.8.2).
    pub(crate) fn run(&mut self, bytes: &[u8], resources: &Dictionary<'a>, source: u64) {
        let floor = self.saved.len();
        let marked = self.marked.len();
        let marked_floor = std::mem::replace(&mut self.marked_floor, marked);
        let base = std::mem::replace(&mut self.base, self.state.ctm);
        let mut compatibility = 0_usize;
        // A path is no stream's but the one it was built in (section
        // 8.5.2): one left pending around a form is let go.
        self.path.take();
        self.path_start = None;
        let mut operations = Operations::new(bytes, self.context);
        while let Some(operation) = operations.next() {
            let provenance = provenance(source, operation.bytes(), self.tag());
            if self.stopped {
                break;
            }
            if self.context.budget().spend(1).is_err() {
                self.exhausted(&provenance);
                break;
            }
            self.refusals = self.context.refusals();
            match operation.operator() {
                Operator::BeginCompatibility => compatibility = compatibility.saturating_add(1),
                Operator::EndCompatibility => compatibility = compatibility.saturating_sub(1),
                Operator::Unknown if compatibility > 0 => {}
                _ => {
                    if self.operate(&operation, resources, &provenance, floor) == Flow::End {
                        break;
                    }
                }
            }
            // An object of the document the budget refused to read for
            // the operation -- a glyph's procedure, a resource -- left it
            // drawn otherwise than written: the page stops there, said.
            if self.context.refusals() != self.refusals {
                self.exhausted(&provenance);
                break;
            }
        }
        if let Some(stop) = operations.stop() {
            let start = match stop {
                Stop::Unreadable { offset } | Stop::ImageUnterminated { offset } => offset,
            };
            let at = provenance(source, start..bytes.len(), self.tag());
            self.finding(Code::ContentBroken, &at, None);
        }
        self.path.take();
        self.path_start = None;
        self.clip = None;
        while self.saved.len() > floor {
            self.restore(floor);
        }
        while self.marked.len() > marked {
            self.end_marked();
        }
        self.marked_floor = marked_floor;
        self.base = base;
    }

    /// Carries out one operation.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm an operator of Annex A, each a line or two: the table read in one place"
    )]
    fn operate(
        &mut self,
        operation: &Operation<'_, '_>,
        resources: &Dictionary<'a>,
        provenance: &Provenance,
        floor: usize,
    ) -> Flow {
        let operator = operation.operator();
        if self.colouring == Colouring::Uncoloured && operator.sets_colour() {
            return Flow::Next;
        }
        if operator.constructs_path() && self.path_start.is_none() {
            self.path_start = Some(provenance.bytes.start);
        }
        let read = match operator {
            Operator::SaveState => {
                self.save(provenance);
                Some(())
            }
            Operator::RestoreState => {
                self.restore(floor);
                Some(())
            }
            Operator::ConcatenateMatrix => operation.numbers::<6>().map(|matrix| {
                self.state.ctm *= Affine::new(matrix);
            }),
            Operator::LineWidth => operation.numbers::<1>().map(|[width]| {
                self.state.pen.width = width.abs();
            }),
            Operator::LineCap => operation
                .numbers::<1>()
                .and_then(|[value]| whole(value))
                .and_then(state::cap)
                .map(|cap| self.state.pen.cap = cap),
            Operator::LineJoin => operation
                .numbers::<1>()
                .and_then(|[value]| whole(value))
                .and_then(state::join)
                .map(|join| self.state.pen.join = join),
            Operator::MiterLimit => operation.numbers::<1>().map(|[limit]| {
                self.state.pen.miter_limit = limit.max(1.0);
            }),
            Operator::DashPattern => self.dash(operation),
            // Every colour is converted relative colorimetric (REQ-PDF-89);
            // the intent is read and set aside until `atomos-paint`'s items
            // carry one (roadmap M22.727).
            Operator::RenderingIntent => name(operation).map(|_| ()),
            Operator::Flatness => operation.numbers::<1>().map(|_| ()),
            Operator::GraphicsState => {
                self.graphics_state(operation, resources, provenance);
                Some(())
            }
            Operator::MoveTo => {
                let read = operation.numbers::<2>().map(|[x, y]| {
                    self.path.move_to(Point::new(x, y));
                });
                return self.path_operation(read, provenance);
            }
            Operator::LineTo => {
                let read = operation.numbers::<2>().map(|[x, y]| {
                    self.path.line_to(Point::new(x, y));
                });
                return self.path_operation(read, provenance);
            }
            Operator::CurveTo => {
                let read = operation.numbers::<6>().map(|[x1, y1, x2, y2, x3, y3]| {
                    self.path
                        .curve_to(Point::new(x1, y1), Point::new(x2, y2), Point::new(x3, y3));
                });
                return self.path_operation(read, provenance);
            }
            Operator::CurveToInitialReplicated => {
                let read = operation.numbers::<4>().map(|[x2, y2, x3, y3]| {
                    self.path
                        .curve_from_current(Point::new(x2, y2), Point::new(x3, y3));
                });
                return self.path_operation(read, provenance);
            }
            Operator::CurveToFinalReplicated => {
                let read = operation.numbers::<4>().map(|[x1, y1, x3, y3]| {
                    self.path
                        .curve_to_end(Point::new(x1, y1), Point::new(x3, y3));
                });
                return self.path_operation(read, provenance);
            }
            Operator::ClosePath => {
                self.path.close();
                Some(())
            }
            Operator::Rectangle => {
                let read = operation.numbers::<4>().map(|[x, y, width, height]| {
                    self.path.rectangle(x, y, width, height);
                });
                return self.path_operation(read, provenance);
            }
            Operator::Clip => {
                self.clip = Some(FillRule::NonZero);
                Some(())
            }
            Operator::ClipEvenOdd => {
                self.clip = Some(FillRule::EvenOdd);
                Some(())
            }
            Operator::Fill | Operator::FillObsolete => {
                self.paint_path(Some(FillRule::NonZero), false, provenance);
                Some(())
            }
            Operator::FillEvenOdd => {
                self.paint_path(Some(FillRule::EvenOdd), false, provenance);
                Some(())
            }
            Operator::Stroke => {
                self.paint_path(None, true, provenance);
                Some(())
            }
            Operator::CloseStroke => {
                self.path.close();
                self.paint_path(None, true, provenance);
                Some(())
            }
            Operator::FillStroke => {
                self.paint_path(Some(FillRule::NonZero), true, provenance);
                Some(())
            }
            Operator::FillStrokeEvenOdd => {
                self.paint_path(Some(FillRule::EvenOdd), true, provenance);
                Some(())
            }
            Operator::CloseFillStroke => {
                self.path.close();
                self.paint_path(Some(FillRule::NonZero), true, provenance);
                Some(())
            }
            Operator::CloseFillStrokeEvenOdd => {
                self.path.close();
                self.paint_path(Some(FillRule::EvenOdd), true, provenance);
                Some(())
            }
            Operator::EndPath => {
                self.paint_path(None, false, provenance);
                Some(())
            }
            Operator::StrokeColourSpace => {
                self.colour_space(operation, resources, Target::Stroke, provenance)
            }
            Operator::FillColourSpace => {
                self.colour_space(operation, resources, Target::Fill, provenance)
            }
            Operator::StrokeColour | Operator::StrokeColourNamed => {
                self.colour(operation, Target::Stroke, resources, provenance)
            }
            Operator::FillColour | Operator::FillColourNamed => {
                self.colour(operation, Target::Fill, resources, provenance)
            }
            Operator::StrokeGrey => {
                self.device_colour::<1>(operation, b"DeviceGray", resources, Target::Stroke)
            }
            Operator::FillGrey => {
                self.device_colour::<1>(operation, b"DeviceGray", resources, Target::Fill)
            }
            Operator::StrokeRgb => {
                self.device_colour::<3>(operation, b"DeviceRGB", resources, Target::Stroke)
            }
            Operator::FillRgb => {
                self.device_colour::<3>(operation, b"DeviceRGB", resources, Target::Fill)
            }
            Operator::StrokeCmyk => {
                self.device_colour::<4>(operation, b"DeviceCMYK", resources, Target::Stroke)
            }
            Operator::FillCmyk => {
                self.device_colour::<4>(operation, b"DeviceCMYK", resources, Target::Fill)
            }
            Operator::XObject => self.external_object(operation, resources, provenance),
            Operator::BeginText => {
                self.state.text.matrix = Affine::IDENTITY;
                self.state.text.line_matrix = Affine::IDENTITY;
                Some(())
            }
            Operator::EndText => {
                self.end_text(provenance);
                Some(())
            }
            Operator::CharacterSpacing => operation.numbers::<1>().map(|[value]| {
                self.state.text.character_spacing = value;
            }),
            Operator::WordSpacing => operation.numbers::<1>().map(|[value]| {
                self.state.text.word_spacing = value;
            }),
            Operator::HorizontalScaling => operation.numbers::<1>().map(|[value]| {
                self.state.text.horizontal_scaling = value / 100.0;
            }),
            Operator::Leading => operation.numbers::<1>().map(|[value]| {
                self.state.text.leading = value;
            }),
            Operator::RenderMode => operation
                .numbers::<1>()
                .and_then(|[value]| whole(value))
                .map(|value| self.state.text.mode = RenderMode::from_value(value)),
            Operator::Rise => operation.numbers::<1>().map(|[value]| {
                self.state.text.rise = value;
            }),
            Operator::Font => self.font(operation, resources, provenance),
            Operator::MoveText => operation.numbers::<2>().map(|[tx, ty]| {
                self.state.text.move_line(tx, ty);
            }),
            Operator::MoveTextSetLeading => operation.numbers::<2>().map(|[tx, ty]| {
                self.state.text.leading = -ty;
                self.state.text.move_line(tx, ty);
            }),
            Operator::TextMatrix => operation.numbers::<6>().map(|matrix| {
                self.state.text.matrix = Affine::new(matrix);
                self.state.text.line_matrix = self.state.text.matrix;
            }),
            Operator::NextLine => {
                self.state.text.next_line();
                Some(())
            }
            Operator::ShowText => string(operation).map(|bytes| {
                self.show(&[Shown::Text(bytes)], provenance);
            }),
            Operator::NextLineShowText => string(operation).map(|bytes| {
                self.state.text.next_line();
                self.show(&[Shown::Text(bytes)], provenance);
            }),
            Operator::NextLineShowTextSpacing => {
                let spacing = operation.last(3).and_then(|operands| match operands {
                    [
                        Object::Number(word),
                        Object::Number(character),
                        Object::String(text),
                    ] => Some((word.as_f64(), character.as_f64(), text.as_bytes().to_vec())),
                    _ => None,
                });
                spacing.map(|(word, character, bytes)| {
                    self.state.text.word_spacing = word;
                    self.state.text.character_spacing = character;
                    self.state.text.next_line();
                    self.show(&[Shown::Text(bytes)], provenance);
                })
            }
            Operator::ShowTextAdjusted => adjusted(operation).map(|parts| {
                self.show(&parts, provenance);
            }),
            Operator::GlyphWidth => operation.numbers::<2>().map(|_| ()),
            // `d1` makes a Type 3 glyph uncoloured; elsewhere it sets
            // nothing (section 9.6.4).
            Operator::GlyphWidthBounds => operation.numbers::<6>().map(|_| {
                if self.inherit.is_some() {
                    self.colouring = Colouring::Uncoloured;
                }
            }),
            // A marked-content point marks no sequence (section 14.6), and
            // a compatibility section's bounds are counted where the
            // stream is run.
            Operator::MarkedContentPoint
            | Operator::MarkedContentPointProperties
            | Operator::BeginCompatibility
            | Operator::EndCompatibility => Some(()),
            Operator::BeginMarkedContent => name(operation).map(|tag| {
                self.begin_marked(tag.as_ref(), None, resources);
            }),
            Operator::BeginMarkedContentProperties => {
                let operands = operation.last(2);
                match operands {
                    Some([Object::Name(tag), properties]) => {
                        let tag = tag.as_ref().to_vec();
                        self.begin_marked(&tag, Some(properties), resources);
                        Some(())
                    }
                    _ => None,
                }
            }
            // An `EMC` ends a sequence its own stream began: one of a
            // stream around it is the stream's to end.
            Operator::EndMarkedContent => {
                if self.marked.len() > self.marked_floor {
                    self.end_marked();
                }
                Some(())
            }
            Operator::Shading | Operator::InlineImage => {
                crate::paint::operate(self, operation, resources, provenance)
            }
            Operator::Unknown => {
                self.finding(Code::OperatorUnknown, provenance, None);
                Some(())
            }
        };
        if read.is_none() {
            self.finding(Code::OperandsUnreadable, provenance, None);
        }
        Flow::Next
    }

    /// A path construction operator read, or the stream ended where its
    /// operands cannot be read.
    fn path_operation(&mut self, read: Option<()>, provenance: &Provenance) -> Flow {
        if read.is_some() {
            return Flow::Next;
        }
        self.finding(Code::OperandsUnreadable, provenance, None);
        Flow::End
    }

    /// `d`: the dash array and phase.
    fn dash(&mut self, operation: &Operation<'_, '_>) -> Option<()> {
        let [Object::Array(lengths), Object::Number(phase)] = operation.last(2)? else {
            return None;
        };
        let lengths: Vec<f64> = lengths.iter::<f64>().collect();
        self.state.pen.dash = state::dash(lengths, phase.as_f64());
        Some(())
    }

    /// `gs`: the parameters of a graphics state parameter dictionary of
    /// the resources (section 8.4.5, Table 57).
    fn graphics_state(
        &mut self,
        operation: &Operation<'_, '_>,
        resources: &Dictionary<'a>,
        provenance: &Provenance,
    ) {
        let Some(name) = name(operation) else {
            self.finding(Code::OperandsUnreadable, provenance, None);
            return;
        };
        let Some(parameters) = resources
            .get::<Dictionary<'a>>(b"ExtGState")
            .and_then(|states| states.get::<Dictionary<'a>>(name.as_ref()))
        else {
            self.finding(Code::ResourceMissing, provenance, None);
            return;
        };
        if let Some(width) = parameters.get::<f64>(b"LW") {
            self.state.pen.width = width.abs();
        }
        if let Some(cap) = parameters.get::<i64>(b"LC").and_then(state::cap) {
            self.state.pen.cap = cap;
        }
        if let Some(join) = parameters.get::<i64>(b"LJ").and_then(state::join) {
            self.state.pen.join = join;
        }
        if let Some(limit) = parameters.get::<f64>(b"ML") {
            self.state.pen.miter_limit = limit.max(1.0);
        }
        if let Some(dash) = parameters.get::<Array<'_>>(b"D") {
            let mut items = dash.items();
            if let (Some(lengths), Some(phase)) =
                (items.next_as::<Array<'_>>(), items.next_as::<f64>())
            {
                self.state.pen.dash = state::dash(lengths.iter::<f64>().collect(), phase);
            }
        }
        if let Some(alpha) = parameters.get::<f32>(b"CA") {
            self.state.stroke.alpha = alpha.clamp(0.0, 1.0);
        }
        if let Some(alpha) = parameters.get::<f32>(b"ca") {
            self.state.fill.alpha = alpha.clamp(0.0, 1.0);
        }
        match parameters.get::<Object<'_>>(b"BM") {
            Some(Object::Name(name)) => {
                self.state.blend = state::blend(name.as_ref()).unwrap_or(Blend::Normal);
            }
            Some(Object::Array(names)) => {
                self.state.blend = names
                    .iter::<Name<'_>>()
                    .find_map(|name| state::blend(name.as_ref()))
                    .unwrap_or(Blend::Normal);
            }
            _ => {}
        }
        if parameters.contains_key(b"SMask") {
            crate::paint::soft_mask(self, &parameters, resources, provenance);
        }
        if let Some(font) = parameters.get::<Array<'a>>(b"Font") {
            let mut items = font.items();
            let reference = items.next().and_then(|item| item.reference());
            if let (Some(reference), Some(size)) = (reference, items.next_as::<f64>()) {
                let dictionary = font.items().next_as::<Dictionary<'a>>();
                self.state.text.font = dictionary
                    .and_then(|dictionary| self.text_font(reference, &dictionary, provenance));
                self.state.text.size = size;
            }
        }
    }

    /// Paints the current path: filled by `fill`'s rule where it is
    /// given, stroked where `stroke`, then made the clip where `W` or `W*`
    /// came before, and begun anew.
    fn paint_path(&mut self, fill: Option<FillRule>, stroke: bool, provenance: &Provenance) {
        let path = self.path.take();
        let mut provenance = provenance.clone();
        if let Some(start) = self.path_start.take() {
            provenance.bytes.start = provenance.bytes.start.min(start);
        }
        let provenance = &provenance;
        let transform = self.state.ctm;
        let mut items = Vec::new();
        if let Some(rule) = fill
            && let Some(paint) = self.paint(Target::Fill, provenance)
        {
            items.push(Item {
                kind: Kind::Fill {
                    path: path.clone(),
                    rule,
                    paint,
                    transform,
                },
                provenance: provenance.clone(),
            });
        }
        if stroke && let Some(paint) = self.paint(Target::Stroke, provenance) {
            items.push(Item {
                kind: Kind::Stroke {
                    path: path.clone(),
                    stroke: self.state.pen.clone(),
                    paint,
                    transform,
                },
                provenance: provenance.clone(),
            });
        }
        if !items.is_empty() {
            self.paint_object(items, provenance);
        }
        if let Some(rule) = self.clip.take() {
            self.open_clip(path, rule, transform, provenance);
        }
    }

    /// What `target`'s colour paints with: its colour in its source space
    /// with its alpha, or its pattern; none where it marks nothing.
    pub(crate) fn paint(&mut self, target: Target, _provenance: &Provenance) -> Option<Paint> {
        let painting = match target {
            Target::Fill => &self.state.fill,
            Target::Stroke => &self.state.stroke,
        };
        if painting.inherited {
            return self.inherit.as_ref().map(|marks| marks.paint(target));
        }
        if !painting.space.marks() {
            return None;
        }
        if painting.space.is_pattern() {
            return painting.pattern.clone();
        }
        let space = painting.space.paint()?.clone();
        Some(Paint::Solid(Colour {
            space,
            components: Arc::clone(&painting.colour),
            alpha: painting.alpha,
        }))
    }

    /// `CS` and `cs`: the space a name names, at its initial colour; one
    /// that cannot be read is `DeviceGray`, said.
    fn colour_space(
        &mut self,
        operation: &Operation<'_, '_>,
        resources: &Dictionary<'a>,
        target: Target,
        provenance: &Provenance,
    ) -> Option<()> {
        let name = name(operation)?;
        let space = self
            .spaces
            .named(name.as_ref(), resources)
            .unwrap_or_else(|_| {
                self.finding(Code::ColourSpaceUnreadable, provenance, None);
                Space::grey()
            });
        self.painting(target).set_space(space);
        Some(())
    }

    /// `SC`, `sc`, `SCN` and `scn`: the colour's components, and a
    /// pattern's name where the space is `Pattern`.
    fn colour(
        &mut self,
        operation: &Operation<'_, '_>,
        target: Target,
        resources: &Dictionary<'a>,
        provenance: &Provenance,
    ) -> Option<()> {
        let mut numbers = Vec::new();
        let mut pattern = None;
        for operand in operation.operands() {
            match operand {
                Object::Number(number) => numbers.push(number.as_f32()),
                Object::Name(name) => pattern = Some(name.as_ref().to_vec()),
                _ => return None,
            }
        }
        let painting = self.painting(target);
        painting.inherited = false;
        let is_pattern = painting.space.is_pattern();
        if let Some(space) = painting.space.underlying().cloned() {
            let count = space.components();
            let start = numbers.len().saturating_sub(count);
            painting.colour = space.normalise(numbers.get(start..).unwrap_or_default());
        }
        if is_pattern {
            let painting = self.painting(target).clone();
            let paint = match pattern {
                Some(name) => crate::paint::pattern(self, &name, &painting, resources, provenance),
                None => None,
            };
            self.painting(target).pattern = paint;
        }
        Some(())
    }

    /// `G`, `g`, `RG`, `rg`, `K` and `k`: a device space, or the `Default`
    /// space standing for it, and its colour.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a colour component, held from nought to one, which an f32 holds as precisely as a colour is drawn"
    )]
    fn device_colour<const N: usize>(
        &mut self,
        operation: &Operation<'_, '_>,
        device: &[u8],
        resources: &Dictionary<'a>,
        target: Target,
    ) -> Option<()> {
        let numbers = operation.numbers::<N>()?;
        // The device space the operator selects, or the resources'
        // `Default` space standing for it (section 8.6.5.6).
        let space = self.spaces.named(device, resources).ok()?;
        let values: Vec<f32> = numbers.iter().map(|value| *value as f32).collect();
        let painting = self.painting(target);
        painting.colour = space.normalise(&values);
        painting.space = space;
        painting.pattern = None;
        painting.inherited = false;
        Some(())
    }

    /// The painting of `target`.
    fn painting(&mut self, target: Target) -> &mut Painting {
        match target {
            Target::Fill => &mut self.state.fill,
            Target::Stroke => &mut self.state.stroke,
        }
    }

    /// `Do`: a form or an image of the resources' `/XObject`.
    fn external_object(
        &mut self,
        operation: &Operation<'_, '_>,
        resources: &Dictionary<'a>,
        provenance: &Provenance,
    ) -> Option<()> {
        let name = name(operation)?;
        // An external object is a stream, and so an indirect object
        // (section 7.3.8.1): its reference and the stream it names.
        let found = resources
            .get::<Dictionary<'a>>(b"XObject")
            .and_then(|objects| {
                Some((
                    objects.reference(name.as_ref())?,
                    objects.get::<Stream<'a>>(name.as_ref())?,
                ))
            });
        let Some((identifier, stream)) = found else {
            self.finding(Code::ResourceMissing, provenance, None);
            return Some(());
        };
        // An object of an optional-content group that is off is not drawn
        // (section 8.11.3.3).
        if let Some(group) = stream.dictionary().reference(b"OC")
            && !self.visible(group)
        {
            return Some(());
        }
        let subtype = stream.dictionary().get::<Name<'_>>(b"Subtype");
        match subtype.as_ref().map(AsRef::as_ref) {
            Some(b"Form") => self.form(&stream, Some(identifier), resources, provenance),
            Some(b"Image") => {
                crate::image::object(self, &stream, identifier, resources, provenance);
            }
            // A PostScript XObject is never drawn (section 8.8.2).
            Some(b"PS") => {}
            _ => self.finding(Code::ResourceMissing, provenance, Some(identifier)),
        }
        Some(())
    }

    /// Draws the form `stream` (section 8.10): its matrix concatenated,
    /// clipped to its bounding box, within a transparency group where it
    /// is one; past [`FORM_DEPTH`] forms, or drawing itself, it is left
    /// out and said.
    pub(crate) fn form(
        &mut self,
        stream: &Stream<'a>,
        identifier: Option<ObjectIdentifier>,
        resources: &Dictionary<'a>,
        provenance: &Provenance,
    ) {
        if self.forms >= FORM_DEPTH {
            self.finding(Code::FormTooDeep, provenance, identifier);
            return;
        }
        if let Some(identifier) = identifier
            && self.active.contains(&identifier)
        {
            self.finding(Code::ContentSelfInvoking, provenance, Some(identifier));
            return;
        }
        let dictionary = stream.dictionary();
        let Some(bytes) = self.content_of(stream, provenance) else {
            return;
        };
        let matrix = dictionary
            .get::<[f64; 6]>(b"Matrix")
            .filter(|matrix| matrix.iter().all(|value| value.is_finite()))
            .map_or(Affine::IDENTITY, Affine::new);
        let bounds = dictionary
            .get::<[f64; 4]>(b"BBox")
            .map(|[x0, y0, x1, y1]| Rect::new(x0, y0, x1, y1).abs());
        let own = dictionary.get::<Dictionary<'a>>(b"Resources");
        let group = dictionary.get::<Dictionary<'a>>(b"Group").filter(|group| {
            group
                .get::<Name<'_>>(b"S")
                .is_some_and(|kind| kind.as_ref() == b"Transparency")
        });
        if !self.save(provenance) {
            return;
        }
        let floor = self.saved.len();
        self.state.ctm *= matrix;
        if let Some(bounds) = bounds {
            self.open_clip(
                bounds.to_path(0.1),
                FillRule::NonZero,
                self.state.ctm,
                provenance,
            );
        }
        if let Some(group) = group {
            let space = group
                .get::<Object<'_>>(b"CS")
                .and_then(|object| self.spaces.object(&object, resources).ok())
                .and_then(|space| space.paint().cloned());
            let header = GroupHeader {
                blend: self.state.blend,
                opacity: self.state.fill.alpha,
                mask: self.state.mask.take(),
                isolated: group.get::<bool>(b"I").unwrap_or(false),
                knockout: group.get::<bool>(b"K").unwrap_or(false),
                space,
            };
            self.open_group(header, provenance);
            // The group's content starts from the state's initial
            // transparency (section 11.6.6).
            self.state.blend = Blend::Normal;
            self.state.fill.alpha = 1.0;
            self.state.stroke.alpha = 1.0;
        }
        let source = self.provenances.source(Source {
            kind: SourceKind::Form,
            object: identifier,
        });
        let active = self.active.len();
        self.active.extend(identifier);
        self.forms += 1;
        let resources = own.unwrap_or_else(|| resources.clone());
        self.run(&bytes, &resources, source);
        self.forms -= 1;
        self.active.truncate(active);
        self.restore(floor - 1);
    }

    /// `Tf`: the font of the resources' `/Font` and its size.
    fn font(
        &mut self,
        operation: &Operation<'_, '_>,
        resources: &Dictionary<'a>,
        provenance: &Provenance,
    ) -> Option<()> {
        let [Object::Name(name), Object::Number(size)] = operation.last(2)? else {
            return None;
        };
        self.state.text.size = size.as_f64();
        let fonts = resources.get::<Dictionary<'a>>(b"Font");
        let reference = fonts
            .as_ref()
            .and_then(|fonts| fonts.reference(name.as_ref()));
        let dictionary = fonts.and_then(|fonts| fonts.get::<Dictionary<'a>>(name.as_ref()));
        let Some(dictionary) = dictionary else {
            self.finding(Code::ResourceMissing, provenance, None);
            self.state.text.font = None;
            return Some(());
        };
        let font = match reference {
            Some(reference) => self.text_font(reference, &dictionary, provenance),
            None => self.read_font(&dictionary, provenance),
        };
        self.state.text.font = font;
        Some(())
    }

    /// The font of `dictionary`, the object `reference`, read once per
    /// interpretation.
    fn text_font(
        &mut self,
        reference: ObjectIdentifier,
        dictionary: &Dictionary<'a>,
        provenance: &Provenance,
    ) -> Option<TextFont<'a>> {
        if let Some(read) = self.fonts_read.get(&reference) {
            return read.clone();
        }
        let read = self.read_font(dictionary, provenance).map(|mut font| {
            font.indirect = dictionary.object_identifier() == Some(reference);
            font
        });
        self.fonts_read.insert(reference, read.clone());
        read
    }

    /// The font `dictionary` describes, with its outlines' handle; none,
    /// said, where the font layer reads none.
    fn read_font(
        &mut self,
        dictionary: &Dictionary<'a>,
        provenance: &Provenance,
    ) -> Option<TextFont<'a>> {
        let Some(font) = self.fonts.read(dictionary) else {
            self.finding(
                Code::FontTypeUnknown,
                provenance,
                dictionary.object_identifier(),
            );
            return None;
        };
        let identity = match font.glyph(GlyphId::NOTDEF, atomos_pdf_font::CharacterCode::default())
        {
            FontGlyph::Outline(glyph) => glyph.identity(),
            FontGlyph::Type3(_) => 0,
        };
        Some(TextFont {
            font,
            outlines: Arc::new(Outlines::new(identity)),
            indirect: false,
        })
    }

    /// `Tj`, `TJ`, `'` and `"`: the glyphs of the strings, drawn by the
    /// text rendering mode, the positions adjusted between them.
    fn show(&mut self, parts: &[Shown<Vec<u8>>], provenance: &Provenance) {
        let mut glyphs = text::Glyphs::default();
        for part in parts {
            match part {
                Shown::Text(bytes) => {
                    text::show(&mut self.state.text, self.state.ctm, bytes, &mut glyphs);
                }
                Shown::Adjustment(adjustment) => self.state.text.adjust(*adjustment),
            }
        }
        crate::type3::show(self, &glyphs.type3, provenance);
        let Some(font) = self.state.text.font.clone() else {
            return;
        };
        if glyphs.glyphs.is_empty() {
            return;
        }
        let mode = self.state.text.mode;
        let fill = if mode.fills() {
            self.paint(Target::Fill, provenance)
        } else {
            None
        };
        let stroke = if mode.strokes() {
            self.paint(Target::Stroke, provenance)
                .map(|paint| (self.state.pen.clone(), paint))
        } else {
            None
        };
        if mode.clips() {
            let outlines = text::outlines(&font.outlines, &glyphs.glyphs);
            self.text_clip.extend(outlines);
        }
        let run = GlyphRun {
            font: font.outlines.clone(),
            glyphs: glyphs.glyphs,
            rendering: Rendering { fill, stroke },
        };
        let item = Item {
            kind: Kind::Glyphs(run),
            provenance: provenance.clone(),
        };
        self.paint_object(vec![item], provenance);
    }

    /// `ET`: the clip a clipping text rendering mode added, set.
    fn end_text(&mut self, provenance: &Provenance) {
        let clip = std::mem::take(&mut self.text_clip);
        if !clip.elements().is_empty() {
            self.open_clip(clip, FillRule::NonZero, Affine::IDENTITY, provenance);
        }
    }

    /// `BMC` and `BDC`: a marked-content sequence, its tag and what its
    /// properties say; one of optional content hidden for the purpose
    /// hides what it holds.
    fn begin_marked(
        &mut self,
        tag: &[u8],
        properties: Option<&Object<'_>>,
        resources: &Dictionary<'a>,
    ) {
        let parent = self.tag();
        let dictionary = match properties {
            Some(Object::Dictionary(dictionary)) => Some(dictionary.clone()),
            Some(Object::Name(name)) => resources
                .get::<Dictionary<'a>>(b"Properties")
                .and_then(|properties| properties.get::<Dictionary<'_>>(name.as_ref())),
            _ => None,
        };
        let optional = if tag == b"OC" {
            match properties {
                Some(Object::Name(name)) => resources
                    .get::<Dictionary<'a>>(b"Properties")
                    .and_then(|properties| properties.reference(name.as_ref())),
                _ => None,
            }
        } else {
            None
        };
        let text = |key: &[u8]| {
            dictionary
                .as_ref()
                .and_then(|dictionary| dictionary.get::<atomos_pdf_syntax::object::String<'_>>(key))
                .and_then(|string| string.text().ok())
                .map(|text| Arc::from(text.as_str()))
        };
        let entry = Tag {
            parent,
            name: Arc::from(String::from_utf8_lossy(tag).as_ref()),
            mcid: dictionary
                .as_ref()
                .and_then(|dictionary| dictionary.get::<i64>(b"MCID")),
            actual_text: text(b"ActualText"),
            alternate: text(b"Alt"),
            optional_content: optional,
        };
        let hides = optional.is_some_and(|group| {
            !self
                .optional
                .visible(self.document.cross_reference(), group)
        });
        let number = self.provenances.tag(entry);
        if hides {
            self.hidden += 1;
        }
        self.marked.push((number, hides));
    }

    /// `EMC`: the innermost sequence ends; an `EMC` without a sequence is
    /// none to end.
    fn end_marked(&mut self) {
        if let Some((_, hides)) = self.marked.pop()
            && hides
        {
            self.hidden = self.hidden.saturating_sub(1);
        }
    }

    /// Confines everything drawn to the page's crop box `clip`, in the
    /// page's default user space, until the interpretation ends.
    pub(crate) fn clip_page(&mut self, clip: BezPath) {
        self.page_box = clip.bounding_box();
        self.open_clip(
            clip,
            FillRule::NonZero,
            Affine::IDENTITY,
            &Provenance::default(),
        );
    }

    /// Whether the optional content group or membership `group` shows its
    /// content for the purpose.
    pub(crate) fn visible(&self, group: ObjectIdentifier) -> bool {
        self.optional
            .visible(self.document.cross_reference(), group)
    }

    /// Draws an annotation's appearance `stream`, a form, from the
    /// initial graphics state, `fitting` taking its box onto the
    /// annotation's rectangle (section 12.5.5).
    pub(crate) fn annotation(
        &mut self,
        stream: &Stream<'a>,
        identifier: Option<ObjectIdentifier>,
        fitting: Affine,
        resources: &Dictionary<'a>,
        provenance: &Provenance,
    ) {
        if !self.save(provenance) {
            return;
        }
        let floor = self.saved.len();
        self.state = GraphicsState::new(fitting);
        self.form(stream, identifier, resources, provenance);
        self.restore(floor - 1);
    }

    /// How many clips and groups are open in the list.
    pub(crate) fn scopes(&self) -> usize {
        self.builder.depth()
    }

    /// Closes the clips and groups opened past `depth`.
    pub(crate) fn close_scopes(&mut self, depth: usize) {
        self.builder.close_to(depth);
    }

    /// The list, every scope closed, and the reservation of its bytes; the
    /// saved states' bytes given back.
    pub(crate) fn finish(self) -> (atomos_paint::list::DisplayList, Reservation) {
        self.builder.finish()
    }

    /// The document's context.
    pub(crate) fn context(&self) -> &'a Context {
        self.context
    }

    /// Interprets what `draw` draws into a list of its own, from `state`,
    /// its colour operators by `colouring`, outside the page's clips,
    /// groups and pending path: a soft mask's group, a pattern's cell, a
    /// Type 3 glyph. None, said, within more than [`PATTERN_DEPTH`] of
    /// them, or where the budget refused the list's bytes.
    pub(crate) fn sublist(
        &mut self,
        state: GraphicsState<'a>,
        colouring: Colouring,
        bounds: Rect,
        provenance: &Provenance,
        draw: impl FnOnce(&mut Self),
    ) -> Option<DisplayList> {
        let (list, reservation) =
            self.sublist_reserved(state, colouring, bounds, provenance, draw)?;
        if self.builder.hold(reservation.bytes()).is_err() {
            self.exhausted(provenance);
            return None;
        }
        Some(list)
    }

    /// [`Interpreter::sublist`]'s list with the reservation of its bytes,
    /// for a list kept apart from the page's: a Type 3 glyph's, which the
    /// store keeps.
    pub(crate) fn sublist_reserved(
        &mut self,
        state: GraphicsState<'a>,
        colouring: Colouring,
        bounds: Rect,
        provenance: &Provenance,
        draw: impl FnOnce(&mut Self),
    ) -> Option<(DisplayList, Reservation)> {
        if self.nested >= PATTERN_DEPTH {
            self.too_deep(provenance);
            return None;
        }
        let builder = std::mem::replace(
            &mut self.builder,
            Builder::new(self.context.budget().nothing()),
        );
        let outer = std::mem::replace(&mut self.state, state);
        let colouring = std::mem::replace(&mut self.colouring, colouring);
        let text_clip = std::mem::take(&mut self.text_clip);
        let path = std::mem::take(&mut self.path);
        let path_start = self.path_start.take();
        let clip = self.clip.take();
        // A list of its own is drawn whole wherever it is used: optional
        // content around its use hides its use, not its items.
        let hidden = std::mem::take(&mut self.hidden);
        let page_box = std::mem::replace(&mut self.page_box, bounds);
        self.nested += 1;
        draw(self);
        self.nested -= 1;
        self.page_box = page_box;
        self.hidden = hidden;
        self.clip = clip;
        self.path_start = path_start;
        self.path = path;
        self.text_clip = text_clip;
        self.colouring = colouring;
        self.state = outer;
        Some(std::mem::replace(&mut self.builder, builder).finish())
    }

    /// The streams being interpreted, outermost first.
    pub(crate) fn active(&mut self) -> &mut Vec<ObjectIdentifier> {
        &mut self.active
    }

    /// The document, as a source that outlives the interpretation holds it.
    pub(crate) fn owner(&self) -> Weak<Document> {
        Weak::clone(&self.owner)
    }

    /// The findings of the page's images, shared with their sources.
    pub(crate) fn decoding(&self) -> Arc<Decoding> {
        Arc::clone(&self.decoding)
    }

    /// The colour spaces read.
    pub(crate) fn spaces(&mut self) -> &mut Spaces<'a> {
        &mut self.spaces
    }

    /// The graphics state.
    pub(crate) fn state(&mut self) -> &mut GraphicsState<'a> {
        &mut self.state
    }
}

/// A part of a string shown: text, or a `TJ` adjustment.
#[derive(Debug, Clone)]
pub(crate) enum Shown<T> {
    /// Text.
    Text(T),
    /// An adjustment, in thousandths of an em.
    Adjustment(f64),
}

/// `value` as an integer, where it is a whole number within `i64`'s
/// range: the operand of an operator that takes an integer.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a whole number within i64's range, checked before the cast"
)]
fn whole(value: f64) -> Option<i64> {
    (value.fract() == 0.0 && value.abs() < 9.0e15).then_some(value as i64)
}

/// The name nearest the operator.
fn name<'o, 'b>(operation: &Operation<'o, 'b>) -> Option<&'o Name<'b>> {
    match operation.last(1)? {
        [Object::Name(name)] => Some(name),
        _ => None,
    }
}

/// The string nearest the operator, its bytes.
fn string(operation: &Operation<'_, '_>) -> Option<Vec<u8>> {
    match operation.last(1)? {
        [Object::String(string)] => Some(string.as_bytes().to_vec()),
        _ => None,
    }
}

/// `TJ`'s array: its strings and adjustments.
fn adjusted(operation: &Operation<'_, '_>) -> Option<Vec<Shown<Vec<u8>>>> {
    let [Object::Array(array)] = operation.last(1)? else {
        return None;
    };
    Some(
        array
            .iter::<Object<'_>>()
            .filter_map(|item| match item {
                Object::String(string) => Some(Shown::Text(string.as_bytes().to_vec())),
                Object::Number(number) => Some(Shown::Adjustment(number.as_f64())),
                _ => None,
            })
            .collect(),
    )
}

/// `item` in a group of opacity `alpha`, or itself where `alpha` is one.
fn translucent(item: Item, alpha: f32) -> Item {
    if alpha >= 1.0 {
        return item;
    }
    let provenance = item.provenance.clone();
    Item {
        kind: Kind::Group(Group {
            items: vec![item],
            blend: Blend::Normal,
            opacity: alpha,
            mask: None,
            isolated: false,
            knockout: false,
            space: None,
        }),
        provenance,
    }
}
