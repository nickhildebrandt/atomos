// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-font`: `hayro-font/src/program/mod.rs`; the program's
//! identity by a serial number in place of a SipHash-128 of its bytes, the
//! repaired `loca` drawn from the document's budget and each glyph's length
//! read from its own data, the checked offsets, the values of `head` the
//! specification rules out refused, a Type 1 program's clear text held to
//! what its reader holds, the glyphs that break their table's rules drawn as
//! nothing, every choice and every refusal said, and the absence of hinting
//! are atomos's own.
//!
//! A font program -- the bytes of a Type 1, CFF, TrueType or OpenType font
//! (ISO 32000-2 section 9.9) -- read by `skrifa`, its glyphs drawn
//! unhinted at one thousand units to the em (decision 0254 section 5).
//!
//! Two repairs of what real files embed, both upstream's: a TrueType
//! program whose `loca` table's offsets are out of order, or past its
//! `glyf` table, is rewritten with its glyphs in order, each glyph's length
//! read from its own `glyf` data and no further than a next offset that
//! follows its own (the copy, and the walks that measure it, bounded by
//! twice the table and drawn from the document's budget), and an
//! OpenType program without a `maxp` table, which `skrifa` reads as holding
//! no glyphs, is read by its `CFF ` table alone. A program whose `post`
//! table has a version the specification does not define is read as of
//! version 3.0, without glyph names, as pdf.js reads it. A program of
//! TrueType outlines whose `head` gives an `indexToLocFormat` other than 0
//! or 1 has its `loca` read by its length, by the lengths pdf.js guesses
//! the format by -- real files carry such a value (pdf.js issue 2537
//! (<https://github.com/mozilla/pdf.js/issues/2537>)) --,
//! and is refused where the length fits neither format, or where its long
//! offsets cannot be rewritten; a `unitsPerEm` outside 16 to 16384 is
//! refused, as FreeType refuses the face. A Type 1 program whose clear
//! text holds a value its reader cannot hold is refused before the reader
//! is given it ([`cleartext`]). A refused program's font is substituted.
//! Each TrueType glyph is judged once, as its program is read, and one that
//! breaks its table's rules is drawn as nothing ([`glyf`]). No glyph is
//! hinted, a program FreeType names hint-reliant neither: its instructions
//! are never run.
//! Every repair, every glyph left out, and every glyph `skrifa` cannot
//! prepare or breaks off is said ([`DiagnosticSink`]); a program names a
//! few glyphs of each kind and counts the rest ([`MOST_GLYPHS_SAID`]).

mod cleartext;
mod glyf;
mod pen;

use std::fmt::{Debug, Formatter};
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use atomos_budget::{Reservation, Stored};
use atomos_geometry::BezPath;
use atomos_pdf_syntax::diagnostic::{Code, Diagnostic};
use skrifa::font::{Error as OutlineError, Format, Kind};
use skrifa::raw::model::charmap::Encoding;
use skrifa::raw::ps::cff::CffFontRef;
use skrifa::raw::tables::gsub::{SingleSubst, SubstitutionSubtables};
use skrifa::raw::tables::loca::Loca;
use skrifa::raw::{FontRef, ReadError, TableProvider};
use skrifa::{DrawMemory, Font, GlyphSource, GlyphSourceOrder, ScalerFont, Tag};

use crate::font::{DiagnosticSink, FontData, GlyphId, Shared, UNITS_PER_EM};
use crate::tables::glyph_names;

pub(crate) use pen::OutlinePath;

/// The next program's identity.
static NEXT_IDENTITY: AtomicU64 = AtomicU64::new(1);

/// A font program, read; cheap to clone and shared between threads. A
/// program read from a document's bytes holds them of its budget for as
/// long as any clone lives ([`Shared::Stored`]).
#[derive(Clone)]
pub(crate) struct FontProgram(Shared<Program>);

/// A font program as `skrifa` reads it, its identity, and where it says
/// what it meets when its glyphs are drawn.
pub(crate) struct Program {
    identity: u64,
    font: Font,
    scaler: ScalerFont,
    /// Whether its outlines are TrueType's.
    true_type: bool,
    /// Whether each TrueType glyph breaks its table's rules, judged once as
    /// the program is read ([`judged`]); none for a program of other
    /// outlines.
    broken: Box<[bool]>,
    sink: Option<DiagnosticSink>,
}

/// What reading a TrueType glyph's data and its components' found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Judged {
    /// It keeps the table's rules -- or is left to `skrifa`, which judges
    /// it as it draws --, its components nesting `depth` deep below it and
    /// drawing it reading `records` component records through every level.
    Keeps {
        /// How deep its components nest below it.
        depth: usize,
        /// The component records drawing it reads, its own and its
        /// components' through every level.
        records: usize,
    },
    /// The first rule of the table it or a component of it breaks: it is
    /// drawn as nothing.
    Breaks(glyf::Fault),
}

/// Where the judging of one glyph stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Judging {
    /// Not reached yet.
    Unjudged,
    /// Its components being judged: a component met again here names one
    /// of the glyphs that name it.
    Open,
    /// Judged.
    Done(Judged),
}

/// A composite glyph whose components are being judged.
struct Frame {
    glyph: usize,
    components: Vec<u32>,
    next: usize,
    depth: usize,
    /// The records drawing it reads so far: its own, and its judged
    /// components'.
    records: usize,
}

/// The most glyphs of one program each kind of diagnostic says one by one:
/// enough to find the program's defects by, and few beside the document's
/// [`atomos_pdf_syntax::diagnostic::MOST_DIAGNOSTICS`] -- a subset of 5,000
/// CJK glyphs whose `loca` descends would fill them alone, and every later
/// diagnostic of the document would be counted, never kept. Past them, one
/// diagnostic counts the rest ([`Diagnostic::glyphs`]).
const MOST_GLYPHS_SAID: usize = 16;

/// What kind of program it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProgramKind {
    /// An SFNT: TrueType, or OpenType with TrueType or CFF outlines.
    Sfnt,
    /// A bare CFF program (`FontFile3` of subtype `Type1C` or
    /// `CIDFontType0C`).
    Cff,
    /// A Type 1 program (PFA or PFB).
    Type1,
}

/// The platform of a TrueType `cmap` subtable (ISO 32000-2 section 9.6.5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmapPlatform {
    /// Platform 0, Unicode.
    Unicode,
    /// Platform 1, Macintosh.
    Macintosh,
    /// Platform 3, Microsoft.
    Windows,
    /// Any other.
    Other,
}

/// One `cmap` subtable of a program, with its platform and encoding.
pub(crate) struct CmapSubtable<'a> {
    font: &'a Font,
    platform: CmapPlatform,
    encoding_id: u16,
    encoding: Encoding,
}

/// The fewest units to the em `head` may give (ISO/IEC 14496-22 section
/// 5.2.4, `unitsPerEm`).
const FEWEST_UNITS_PER_EM: u16 = 16;

/// The most units to the em `head` may give.
const MOST_UNITS_PER_EM: u16 = 16384;

/// The most component records drawing one glyph may read, its own and its
/// components' through every level: `read-fonts`'s bound on the
/// components it follows to draw one composite, past which `skrifa` draws
/// none ([`FontProgram::outline`]). `skrifa` counts only the components
/// that have an outline, and reads every record of a composite each time
/// it is drawn; a composite whose records the bound passes is drawn as
/// nothing ([`glyf::Fault::RecordsPastBound`]), so that no glyph costs a
/// drawing more than the bound's records (attack-r30's F12: 2,048
/// components of a composite of two million records each, some 6 x 10^9
/// records a drawing). A composite's walk stops there too, so that one of
/// millions of records costs no more to judge.
const MOST_RECORDS_DRAWN: usize = skrifa::raw::limits::MAX_COMPOSITE_EDGES;

atomos_error::error! {
    /// Why a font program is not read, each condition a variant; its words
    /// ([`Error::cause`]) are the cause its diagnostic says, naming nothing of
    /// the document.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Error {
        /// The document's budget stopped the decode of the program's stream.
        DecodeStopped,
        /// `skrifa` reads no font in the bytes: why, by the format their first
        /// bytes give ([`unread_cause`]).
        Unread(&'static str),
        /// `head`'s `unitsPerEm` lies outside 16 to 16384.
        UnitsPerEm,
        /// `head`'s `indexToLocFormat` is neither 0 nor 1, and `loca`'s length
        /// fits neither format ([`loca_is_long`]).
        LocaFitsNoFormat,
        /// `head`'s `indexToLocFormat` is neither 0 nor 1, and `maxp`, whose
        /// count of glyphs `loca`'s length is judged by, cannot be read.
        LocaUnmeasured,
        /// `head`'s `indexToLocFormat` is neither 0 nor 1, `loca` holds long
        /// offsets, and the repair could not rewrite them.
        LocaUnrewritten,
        /// A TrueType font's program is no SFNT.
        NoSfnt,
        /// A Type 1 program's clear text holds a value its reader cannot hold
        /// ([`cleartext::refusal`]).
        Type1(cleartext::Refusal),
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DecodeStopped
            | Self::Unread(..)
            | Self::UnitsPerEm
            | Self::LocaFitsNoFormat
            | Self::LocaUnmeasured
            | Self::LocaUnrewritten
            | Self::NoSfnt
            | Self::Type1(..) => write!(formatter, "{}", self.cause()),
        }
    }
}

impl Error {
    /// The error's words, the cause its diagnostic says.
    pub(crate) fn cause(self) -> &'static str {
        match self {
            Self::DecodeStopped => "the document's budget stopped its decode",
            Self::Unread(words) => words,
            Self::UnitsPerEm => "head's unitsPerEm lies outside 16 to 16384",
            Self::LocaFitsNoFormat => {
                "head's indexToLocFormat is neither 0 nor 1, and loca fits neither format"
            }
            Self::LocaUnmeasured => {
                "head's indexToLocFormat is neither 0 nor 1, and maxp, which loca's length is judged by, cannot be read"
            }
            Self::LocaUnrewritten => {
                "head's indexToLocFormat is neither 0 nor 1, and its long loca could not be rewritten"
            }
            Self::NoSfnt => "a TrueType font's program is no SFNT",
            Self::Type1(refusal) => refusal.words(),
        }
    }
}

impl Program {
    /// The program in `data`, its face `index` of a collection; what it
    /// meets is said into `sink`, the document's diagnostics. A repair of
    /// its `loca` table grows `reservation` by the bytes of the copy;
    /// without a reservation -- the compiled-in faces, which are whole --
    /// no copy is made.
    ///
    /// # Errors
    ///
    /// Why the program is not read: `skrifa`'s cause where it reads no font
    /// in `data`, a value of `head` the specification rules out, or a value
    /// of a Type 1 program's clear text its reader cannot hold.
    pub(crate) fn read(
        data: FontData,
        index: u32,
        reservation: Option<&mut Reservation>,
        sink: Option<DiagnosticSink>,
    ) -> Result<Self, Error> {
        let bytes = data.as_ref().as_ref();
        if matches!(Format::new(bytes), Some(Format::Type1))
            && let Some(refusal) = cleartext::refusal(bytes)
        {
            return Err(Error::Type1(refusal));
        }
        if let Some(error) = head_refusal(&data, index) {
            return Err(error);
        }
        let (repaired, mut said) = reservation
            .and_then(|reservation| repaired_loca(&data, index, reservation, sink.as_ref()))
            .map_or((None, Vec::new()), |(data, said)| (Some(data), said));
        let undefined_format = undefined_loca_format(&data, index, repaired.is_some())?;
        let data = repaired.unwrap_or(data);
        let mut font = Font::new(data.clone(), index)
            .ok_or_else(|| Error::Unread(unread_cause(&data, index)))?;
        if undefined_format {
            said.insert(0, Diagnostic::new(Code::FontLocaFormatUndefined));
        }

        // Some embedded OpenType programs lack `maxp`, so skrifa finds no
        // glyphs in them.
        if matches!(font.kind(), Kind::Sfnt(..))
            && font.num_glyphs() == 0
            && let Some(cff) = cff_table_font(&data, index)
        {
            font = cff;
        }

        // A `post` version the specification does not define names no
        // glyph (read-fonts reads names of versions 1.0 and 2.0 alone): the
        // program is read as of version 3.0, as pdf.js reads it.
        if matches!(font.kind(), Kind::Sfnt(..))
            && font.tables().post().is_ok_and(|post| {
                !matches!(post.version().to_major_minor(), (1 | 3, 0) | (2, 0 | 5))
            })
            && let Some(sink) = &sink
        {
            sink.say(Diagnostic::new(Code::FontPostVersionUndefined));
        }

        let true_type = matches!(font.kind(), Kind::Sfnt(..)) && font.tables().glyf().is_ok();
        let broken = if true_type {
            let (broken, invalid) = judged(&font);
            said.extend(invalid);
            broken
        } else {
            Box::default()
        };
        if let Some(sink) = &sink {
            for diagnostic in said_once_each(said) {
                sink.say(diagnostic);
            }
        }
        // Unhinted whatever the program: `unhinted` hints a program FreeType
        // names hint-reliant all the same, by its name, and so would run
        // a document's TrueType instructions (attack-r30's F15). The cost,
        // decision 0254 section 5's: such a program puts its glyphs
        // together by its instructions, and a glyph of it drawn unhinted
        // may stand with parts out of place.
        let scaler = ScalerFont::force_unhinted(font.clone(), Some(UNITS_PER_EM));
        Ok(Self {
            // Ordering: Relaxed -- a sequence that makes identities unique; the
            // read-modify-write alone yields distinct values, and no other data is
            // published through it.
            identity: NEXT_IDENTITY.fetch_add(1, Ordering::Relaxed),
            font,
            scaler,
            true_type,
            broken,
            sink,
        })
    }

    /// Whether `glyph` or a component of it breaks its table's rules, as
    /// the program's reading judged it ([`judged`]); never a glyph of no
    /// TrueType outline, or one the judging left to `skrifa`.
    fn breaks(&self, glyph: GlyphId) -> bool {
        usize::try_from(glyph.to_u32())
            .ok()
            .and_then(|glyph| self.broken.get(glyph))
            .is_some_and(|broken| *broken)
    }

    /// Says `diagnostic` of the program into its document's diagnostics.
    fn say(&self, diagnostic: Diagnostic) {
        if let Some(sink) = &self.sink {
            sink.say(diagnostic);
        }
    }
}

/// The glyphs of `font`'s TrueType outlines judged once, as the program is
/// read: each glyph's own data walked ([`glyf::walk`]) and its components'
/// judgements taken, so that a glyph is drawn as nothing where it or a
/// component breaks the table's rules, where its components nest deeper
/// than [`glyf::DEEPEST_COMPONENT`], or where one of them names a glyph
/// that names it (FreeType's `TT_Load_Simple_Glyph` and
/// `TT_Load_Composite_Glyph`, decision 0254 section 8); beside them, each
/// glyph so judged, a `pdf-font-glyph-invalid` with its fault. The walks
/// read no more than twice the `glyf` table between them -- a glyph past
/// that is [`glyf::Fault::SharedPastBound`] --, and a composite whose
/// drawing would read more than [`MOST_RECORDS_DRAWN`] component records
/// through every level is [`glyf::Fault::RecordsPastBound`]. The work is
/// one walk of each glyph's own data, its components' judgements taken as
/// they stand; what is kept, one flag a glyph. None for a font of no
/// TrueType outlines.
fn judged(font: &Font) -> (Box<[bool]>, Vec<Diagnostic>) {
    let tables = font.tables();
    let (Ok(loca), Ok(glyf)) = (tables.loca(None), tables.glyf()) else {
        return (Box::default(), Vec::new());
    };
    let glyf = glyf.offset_data().as_bytes();
    let count = font.num_glyphs();
    let mut judging = vec![Judging::Unjudged; usize::try_from(count).unwrap_or(0)];
    let mut room = glyf.len().saturating_mul(2);
    let mut said = Vec::new();
    // Glyph by glyph, each composite's components judged before it, on a
    // stack of its own: a chain of components is no recursion.
    for root in 0..judging.len() {
        if judging.get(root) != Some(&Judging::Unjudged) {
            continue;
        }
        let mut stack = Vec::new();
        let mut next = Some(root);
        loop {
            if let Some(glyph) = next.take() {
                // A glyph `loca` gives no data, or data past the table,
                // has no outline to judge: skrifa draws it, or says why
                // it cannot.
                let judged = match own_data(&loca, glyf, glyph) {
                    None => Some(KEEPS_ALONE),
                    Some(data) => {
                        let within = data.get(..data.len().min(room)).unwrap_or_default();
                        let (walk, read) = glyf::walk(within, count, MOST_RECORDS_DRAWN);
                        room = room.saturating_sub(read);
                        match walk {
                            glyf::Walk::Whole(walked) if !walked.components.is_empty() => {
                                mark(&mut judging, glyph, Judging::Open);
                                stack.push(Frame {
                                    glyph,
                                    records: walked.components.len(),
                                    components: walked.components,
                                    next: 0,
                                    depth: 0,
                                });
                                None
                            }
                            glyf::Walk::Broken(fault) => Some(Judged::Breaks(
                                fault.within_bound(within.len() < data.len()),
                            )),
                            glyf::Walk::Unjudged => {
                                Some(Judged::Breaks(glyf::Fault::RecordsPastBound))
                            }
                            glyf::Walk::Whole(_) => Some(KEEPS_ALONE),
                        }
                    }
                };
                if let Some(judged) = judged {
                    settle(&mut judging, &mut said, glyph, judged);
                }
            }
            let Some(frame) = stack.last_mut() else {
                break;
            };
            let Some(&component) = frame.components.get(frame.next) else {
                let (glyph, depth, records) = (frame.glyph, frame.depth, frame.records);
                stack.pop();
                settle(
                    &mut judging,
                    &mut said,
                    glyph,
                    Judged::Keeps { depth, records },
                );
                continue;
            };
            // Every component names one of the program's glyphs, which
            // the walk held it to.
            let component = usize::try_from(component).unwrap_or(usize::MAX);
            let fault = match judging
                .get(component)
                .copied()
                .unwrap_or(Judging::Done(KEEPS_ALONE))
            {
                Judging::Unjudged => {
                    next = Some(component);
                    continue;
                }
                Judging::Open => Some(glyf::Fault::ComponentsTooDeep),
                Judging::Done(Judged::Breaks(fault)) => Some(fault),
                Judging::Done(Judged::Keeps { depth, records }) => {
                    frame.next += 1;
                    frame.depth = frame.depth.max(depth + 1);
                    frame.records = frame.records.saturating_add(records);
                    if frame.depth > glyf::DEEPEST_COMPONENT {
                        Some(glyf::Fault::ComponentsTooDeep)
                    } else {
                        (frame.records > MOST_RECORDS_DRAWN)
                            .then_some(glyf::Fault::RecordsPastBound)
                    }
                }
            };
            if let Some(fault) = fault {
                let glyph = frame.glyph;
                stack.pop();
                settle(&mut judging, &mut said, glyph, Judged::Breaks(fault));
            }
        }
    }
    let broken = judging
        .into_iter()
        .map(|state| matches!(state, Judging::Done(Judged::Breaks(_))))
        .collect();
    (broken, said)
}

/// The judgement of a glyph of no components: a simple glyph, or one of no
/// data.
const KEEPS_ALONE: Judged = Judged::Keeps {
    depth: 0,
    records: 0,
};

/// The data `loca` gives `glyph` in `glyf`, cut at the table's end; none
/// for a glyph of no data, or one `loca` cannot place.
fn own_data<'a>(loca: &Loca<'_>, glyf: &'a [u8], glyph: usize) -> Option<&'a [u8]> {
    let start = usize::try_from(loca.get_raw(glyph)?).ok()?;
    let end = usize::try_from(loca.get_raw(glyph.checked_add(1)?)?).ok()?;
    glyf.get(start..end.min(glyf.len()))
        .filter(|data| !data.is_empty())
}

/// Puts `glyph`'s place in `judging` at `state`: every glyph the judging
/// reaches is one of the program's.
fn mark(judging: &mut [Judging], glyph: usize, state: Judging) {
    judging
        .get_mut(glyph)
        .into_iter()
        .for_each(|place| *place = state);
}

/// Records `glyph`'s judgement, and says a glyph that breaks a rule.
fn settle(judging: &mut [Judging], said: &mut Vec<Diagnostic>, glyph: usize, judged: Judged) {
    mark(judging, glyph, Judging::Done(judged));
    if let Judged::Breaks(fault) = judged {
        said.push(
            Diagnostic::new(Code::FontGlyphInvalid)
                .of_glyph(u32::try_from(glyph).unwrap_or(u32::MAX))
                .because(fault.words()),
        );
    }
}

/// `said` with each code's glyphs said one by one to [`MOST_GLYPHS_SAID`],
/// and the rest of a code's counted in one diagnostic of it: what a
/// program's reading says of its glyphs.
fn said_once_each(said: Vec<Diagnostic>) -> Vec<Diagnostic> {
    let mut each: Vec<Diagnostic> = Vec::new();
    let mut counted: Vec<(Code, u32)> = Vec::new();
    for diagnostic in said {
        let earlier = each
            .iter()
            .filter(|kept| kept.code == diagnostic.code && kept.glyph.is_some())
            .count();
        if diagnostic.glyph.is_none() || earlier < MOST_GLYPHS_SAID {
            each.push(diagnostic);
        } else if let Some((_, count)) = counted
            .iter_mut()
            .find(|(code, _)| *code == diagnostic.code)
        {
            *count = count.saturating_add(1);
        } else {
            counted.push((diagnostic.code, 1));
        }
    }
    each.extend(
        counted
            .into_iter()
            .map(|(code, count)| Diagnostic::new(code).of_glyphs(count)),
    );
    each
}

/// The value of an SFNT's `head` the specification rules out and the
/// program cannot be read past, as its refusal: a `unitsPerEm`
/// outside 16 to 16384, and an `indexToLocFormat` other than 0 or 1 in a
/// program of TrueType outlines whose `loca` is too short for either format
/// ([`loca_is_long`]), or whose `maxp`, which that length is judged by,
/// cannot be read. None for a program of no `head`, whose reading `skrifa`
/// judges.
fn head_refusal(data: &FontData, index: u32) -> Option<Error> {
    let font = FontRef::from_index(data.as_ref().as_ref(), index).ok()?;
    let head = font.head().ok()?;
    let units = head.units_per_em();
    if !(FEWEST_UNITS_PER_EM..=MOST_UNITS_PER_EM).contains(&units) {
        return Some(Error::UnitsPerEm);
    }
    if font.glyf().is_err() || matches!(head.index_to_loc_format(), 0 | 1) {
        return None;
    }
    if font.maxp().is_err() {
        return Some(Error::LocaUnmeasured);
    }
    loca_is_long(&font)
        .is_none()
        .then_some(Error::LocaFitsNoFormat)
}

/// Whether the program in `data`, of TrueType outlines, has a `head` whose
/// `indexToLocFormat` is neither 0 nor 1, its `loca` read by its length
/// ([`loca_is_long`]): said once the program is read. `skrifa` reads every
/// value but 1 as short offsets, so a `loca` of long ones is read only as
/// `rewritten` by the repair, which writes it with format 1.
///
/// # Errors
///
/// [`Error::LocaUnrewritten`]: a program of long offsets the repair did
/// not rewrite -- the budget refused the copy, or the program is one of a
/// collection -- is not read.
fn undefined_loca_format(data: &FontData, index: u32, rewritten: bool) -> Result<bool, Error> {
    let Some(long) = FontRef::from_index(data.as_ref().as_ref(), index)
        .ok()
        .filter(|font| {
            font.glyf().is_ok()
                && font
                    .head()
                    .is_ok_and(|head| !matches!(head.index_to_loc_format(), 0 | 1))
        })
        .and_then(|font| loca_is_long(&font))
    else {
        return Ok(false);
    };
    if long && !rewritten {
        return Err(Error::LocaUnrewritten);
    }
    Ok(true)
}

/// Whether the `loca` table of `font` holds long offsets: as `head`'s
/// `indexToLocFormat` says where it is 0 or 1; for any other value, by the
/// table's length, long where it holds at least one long offset more than
/// `maxp.numGlyphs`, short where it holds at least that many short ones --
/// the lengths pdf.js's `sanitizeHead` guesses the format by, there exact
/// (a longer table is read, as FreeType reads one). None where `head` or
/// `maxp` cannot be read, or where the length fits neither.
fn loca_is_long(font: &FontRef<'_>) -> Option<bool> {
    match font.head().ok()?.index_to_loc_format() {
        0 => Some(false),
        1 => Some(true),
        _ => {
            let entries = usize::from(font.maxp().ok()?.num_glyphs()) + 1;
            let length = font
                .table_data(Tag::new(b"loca"))
                .map_or(0, |loca| loca.len());
            if length >= 4 * entries {
                Some(true)
            } else {
                (length >= 2 * entries).then_some(false)
            }
        }
    }
}

/// Why `skrifa` reads no font in `data`, in words naming nothing of it:
/// read by the format its first bytes give, as `skrifa` chose.
fn unread_cause(data: &FontData, index: u32) -> &'static str {
    let bytes = data.as_ref().as_ref();
    match Format::new(bytes) {
        None => "its bytes are no SFNT, CFF or Type 1 program",
        Some(Format::Sfnt(_)) => FontRef::from_index(bytes, index)
            .err()
            .map_or("its SFNT holds no font at its index", |error| {
                read_error_words(&error)
            }),
        Some(Format::Type1) => "its Type 1 program is malformed",
        Some(Format::Cff(_)) => "its CFF program holds no font at its index, or is malformed",
    }
}

/// The words of a read-fonts error reading an SFNT, naming nothing of the
/// document.
fn read_error_words(error: &ReadError) -> &'static str {
    match error {
        ReadError::OutOfBounds => "its SFNT's tables run past its bytes",
        ReadError::InvalidFormat(_) => "its SFNT has a table of an undefined format",
        ReadError::InvalidSfnt(_) => "its SFNT's version is undefined",
        ReadError::InvalidTtc(_) => "its font collection's header is undefined",
        ReadError::InvalidCollectionIndex(_) => "its font collection has no face at its index",
        ReadError::InvalidArrayLen => "its SFNT has an array of a length its items do not fill",
        ReadError::ValidationError => "its SFNT fails a check of its structure",
        ReadError::NullOffset => "its SFNT has a required offset of zero",
        ReadError::TableIsMissing(_) => "its SFNT lacks a table it requires",
        ReadError::MalformedData(words) => words,
    }
}

/// Why `skrifa` broke a glyph off where it was drawn, in words naming
/// nothing of the document.
fn broken_words(kind: OutlineError) -> &'static str {
    match kind {
        OutlineError::Malformed => "its data is malformed",
        OutlineError::MissingResource => "a part it requires is missing",
        OutlineError::InvalidOperation => "its charstring or program did something invalid",
        OutlineError::LimitExceeded => "it exceeds a limit of the reader's",
        // The memory a caller supplies (never: the outlines are drawn into
        // the reader's own), and what a later reader adds.
        _ => "the reader stopped it",
    }
}

impl FontProgram {
    /// A program compiled into atomos, `data` its face `index`: the
    /// process's own, read once and shared by every document, no budget's
    /// ([`Shared::Process`]); none where `skrifa` cannot read it.
    pub(crate) fn compiled(data: FontData, index: u32) -> Option<Self> {
        Program::read(data, index, None, None)
            .ok()
            .map(|program| Self(Shared::Process(Arc::new(program))))
    }

    /// The program `held` holds, its bytes held of a document's budget
    /// by the reservation beside it -- the very value the document's store
    /// keeps, where it keeps it.
    pub(crate) fn held(held: Arc<Stored<Program>>) -> Self {
        Self(Shared::Stored(held))
    }

    /// The program's identity in this process: two programs read from the
    /// same bytes twice have two.
    pub(crate) fn identity(&self) -> u64 {
        self.0.identity
    }

    /// What kind of program it is.
    pub(crate) fn kind(&self) -> ProgramKind {
        match self.font().kind() {
            Kind::Sfnt(..) => ProgramKind::Sfnt,
            Kind::Cff(..) => ProgramKind::Cff,
            Kind::Type1(_) => ProgramKind::Type1,
        }
    }

    /// Whether its outlines are CFF's, an OpenType program's included.
    pub(crate) fn has_cff_outlines(&self) -> bool {
        self.cff().is_some()
    }

    /// Whether its glyphs are named by CID (a CID-keyed CFF program).
    pub(crate) fn is_cid_keyed(&self) -> bool {
        self.font().is_cid_keyed()
    }

    /// The glyph the program names `name`.
    pub(crate) fn glyph_by_name(&self, name: &str) -> Option<GlyphId> {
        self.font()
            .glyph_by_name(name)
            .map(|glyph| GlyphId::new(glyph.to_u32()))
    }

    /// The name the program gives `glyph`, where it has one of its own
    /// (a name skrifa makes up, `gid12`, is none).
    pub(crate) fn glyph_name(&self, glyph: GlyphId) -> Option<String> {
        let name = self.font().glyph_name(glyph.to_skrifa())?;
        if name.is_synthesized() {
            return None;
        }
        Some(name.as_str().to_owned())
    }

    /// The glyph of a CID-keyed program for `cid`.
    pub(crate) fn glyph_by_cid(&self, cid: u32) -> Option<GlyphId> {
        self.font()
            .glyph_by_cid(cid)
            .map(|glyph| GlyphId::new(glyph.to_u32()))
    }

    /// The glyph the program's own encoding gives `code`: a Type 1
    /// program's `/Encoding`, a CFF program's encoding, an OpenType
    /// program's CFF table's.
    pub(crate) fn builtin_encoding_glyph(&self, code: u8) -> Option<GlyphId> {
        let font = self.font();
        let glyph = match font.kind() {
            Kind::Type1(program) => program.encoding()?.map(code),
            Kind::Cff(cff, _) => cff.encoding()?.map(code),
            Kind::Sfnt(..) => self.cff()?.encoding()?.map(code),
        };
        glyph.map(|glyph| GlyphId::new(glyph.to_u32()))
    }

    /// The name the program's own encoding gives `code`.
    pub(crate) fn builtin_encoding_glyph_name(&self, code: u8) -> Option<&str> {
        let font = self.font();
        match font.kind() {
            Kind::Type1(program) => program.encoding()?.glyph_name(code),
            Kind::Cff(cff, _) => cff_glyph_name(&cff, cff.encoding()?.map(code)?),
            Kind::Sfnt(..) => {
                let cff = self.cff()?;
                cff_glyph_name(cff, cff.encoding()?.map(code)?)
            }
        }
    }

    /// The glyph for the character `c`: by the `cmap` of an SFNT program,
    /// by the glyph list's name for `c` in a Type 1 or CFF program.
    pub(crate) fn char_glyph(&self, c: char) -> Option<GlyphId> {
        match self.kind() {
            ProgramKind::Sfnt => self.cmap_glyph(c),
            ProgramKind::Cff | ProgramKind::Type1 => {
                glyph_names::get_reverse(c).and_then(|name| self.glyph_by_name(name))
            }
        }
    }

    /// The glyph the program's `cmap` gives the character `c`.
    pub(crate) fn cmap_glyph(&self, c: char) -> Option<GlyphId> {
        self.font()
            .charmap()
            .map_unicode(c)
            .map(|glyph| GlyphId::new(glyph.to_u32()))
    }

    /// The glyph for `c` followed by the variation selector `selector`.
    pub(crate) fn cmap_variant_glyph(&self, c: char, selector: char) -> Option<GlyphId> {
        self.font()
            .charmap()
            .map_unicode_variant(c, selector)
            .map(|glyph| GlyphId::new(glyph.to_u32()))
    }

    /// The vertical form of `glyph`, by the program's `vert` feature's
    /// single substitutions.
    pub(crate) fn vertical_glyph(&self, glyph: GlyphId) -> Option<GlyphId> {
        let gsub = self.font().tables().gsub().ok()?;
        let features = gsub.feature_list().ok()?;
        let lookups = gsub.lookup_list().ok()?.lookups();
        let glyph = glyph.to_skrifa();
        features
            .feature_records()
            .iter()
            .filter(|record| record.feature_tag() == Tag::new(b"vert"))
            .filter_map(|record| record.feature(features.offset_data()).ok())
            .flat_map(|feature| feature.lookup_list_indices())
            .filter_map(|index| lookups.get(usize::from(index.get())).ok()?.subtables().ok())
            .filter_map(|subtables| match subtables {
                SubstitutionSubtables::Single(subtables) => Some(subtables),
                _ => None,
            })
            .flat_map(|subtables| subtables.iter().flatten())
            .find_map(|subtable| single_substitute(&subtable, glyph))
            .map(|glyph| GlyphId::new(u32::from(glyph)))
    }

    /// The program's `cmap` subtables, in its order.
    pub(crate) fn cmap_subtables(&self) -> Vec<CmapSubtable<'_>> {
        let charmap = self.font().charmap();
        charmap
            .encodings()
            .filter_map(|encoding| {
                let (platform, encoding_id) = encoding.sfnt_ids()?;
                Some(CmapSubtable {
                    font: self.font(),
                    platform: match platform {
                        0 => CmapPlatform::Unicode,
                        1 => CmapPlatform::Macintosh,
                        3 => CmapPlatform::Windows,
                        _ => CmapPlatform::Other,
                    },
                    encoding_id,
                    encoding,
                })
            })
            .collect()
    }

    /// The advance of `glyph`, in units of a thousand to the em: an SFNT
    /// program's `hmtx`, a Type 1 or CFF program's charstring width.
    pub(crate) fn advance_width(&self, glyph: GlyphId) -> Option<f32> {
        let font = self.font();
        if glyph.to_u32() >= font.num_glyphs() {
            return None;
        }
        let advance = font.glyph_metrics().h_advance(glyph.to_skrifa());
        let units = f32::from(font.units_per_em());
        (units > 0.0).then_some(advance * UNITS_PER_EM / units)
    }

    /// The outline of `glyph`, a thousand units to the em, unhinted; an
    /// empty path for a glyph without one, and for one that breaks its
    /// table's rules, said as the program was read ([`judged`]). A glyph
    /// that breaks off where it is drawn keeps what it drew, said, and so is
    /// a TrueType glyph of the program `skrifa` cannot prepare to draw: each
    /// once for the program and the glyph.
    pub(crate) fn outline(&self, glyph: GlyphId) -> BezPath {
        if self.0.breaks(glyph) {
            return BezPath::new();
        }
        let mut path = OutlinePath::default();
        let cause = match self.0.scaler.outline(glyph.to_skrifa()) {
            Some(outline) => outline
                .draw(DrawMemory::Scratch, &mut path)
                .err()
                .map(|error| broken_words(error.kind())),
            // skrifa has every glyph of a CFF or Type 1 program, and every
            // glyph of TrueType outlines it can read and that keeps its
            // limits; a glyph past the program's count is none of its.
            None => (self.0.true_type && glyph.to_u32() < self.font().num_glyphs()).then_some(
                "its data lies outside the glyf table, or it exceeds a limit of the reader's",
            ),
        };
        if let Some(cause) = cause {
            self.0.say(
                Diagnostic::new(Code::FontGlyphBroken)
                    .of_glyph(glyph.to_u32())
                    .because(cause),
            );
        }
        path.into_path()
    }

    fn font(&self) -> &Font {
        &self.0.font
    }

    fn cff(&self) -> Option<&CffFontRef<'_>> {
        self.font()
            .outline_glyphs_with(GlyphSourceOrder::new(&[GlyphSource::Cff]))
            .cff_font()
    }
}

impl Debug for FontProgram {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FontProgram")
            .field("identity", &self.0.identity)
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

impl CmapSubtable<'_> {
    /// The subtable's platform.
    pub(crate) fn platform(&self) -> CmapPlatform {
        self.platform
    }

    /// The subtable's encoding of its platform.
    pub(crate) fn encoding_id(&self) -> u16 {
        self.encoding_id
    }

    /// The glyph the subtable gives `code`.
    pub(crate) fn map(&self, code: u32) -> Option<GlyphId> {
        self.font
            .charmap()
            .map_code(self.encoding, code)
            .map(|glyph| GlyphId::new(glyph.to_u32()))
    }
}

/// The program in an SFNT's `CFF ` table alone, where it is a CFF program:
/// `skrifa` reads a table's bytes by the format their first bytes give,
/// and a Type 1 program there would reach its reader past the guard of
/// [`Program::read`].
fn cff_table_font(data: &FontData, index: u32) -> Option<Font> {
    let bytes = data.as_ref().as_ref();
    let record = *FontRef::from_index(bytes, index)
        .ok()?
        .table_directory()
        .table_records()
        .iter()
        .find(|record| record.tag() == Tag::new(b"CFF "))?;
    let start = usize::try_from(record.offset()).ok()?;
    let range = start..start.checked_add(usize::try_from(record.length()).ok()?)?;
    if !matches!(Format::new(bytes.get(range.clone())?), Some(Format::Cff(_))) {
        return None;
    }
    let table: FontData = Arc::new(TableData {
        font: data.clone(),
        range,
    });
    Font::new(table, 0)
}

/// A TrueType program's bytes rewritten with its glyphs in the order of
/// its `loca` table and long offsets, where the offsets are out of order,
/// one lies past the `glyf` table, or `head`'s format is none the
/// specification defines and the table, read by its length
/// ([`loca_is_long`]), holds long offsets ([`copied_glyphs`]); beside them,
/// what the copy says of its glyphs, said once the program is read. The
/// copy's bytes are drawn from `reservation`, and a refusal of the budget
/// said into `sink`. None where the program needs no repair or cannot have
/// one.
fn repaired_loca(
    data: &FontData,
    index: u32,
    reservation: &mut Reservation,
    sink: Option<&DiagnosticSink>,
) -> Option<(FontData, Vec<Diagnostic>)> {
    let font = FontRef::from_index(data.as_ref().as_ref(), index).ok()?;
    if font.ttc_index().is_some() {
        return None;
    }
    let long = loca_is_long(&font)?;
    // skrifa reads short offsets for every format but 1.
    let read_as_written = matches!(font.head().ok()?.index_to_loc_format(), 0 | 1) || !long;
    let glyph_count = font.maxp().ok()?.num_glyphs();
    let entries = usize::from(glyph_count).checked_add(1)?;
    let loca = font.loca(long).ok()?;
    let glyf = font.table_data(Tag::new(b"glyf"))?.as_bytes();
    let offsets = (0..entries)
        .map(|i| usize::try_from(loca.get_raw(i)?).ok())
        .collect::<Option<Vec<_>>>()?;
    if read_as_written
        && loca.all_offsets_are_ascending()
        && offsets.last().is_some_and(|&last| last <= glyf.len())
    {
        return None;
    }

    // Glyphs may share data, so the copy is bounded by twice the table.
    let bound = glyf.len().checked_mul(2)?;
    let grown = u64::try_from(bound.checked_add(entries.checked_mul(4)?)?).ok()?;
    if reservation.grow(grown).is_err() {
        exhausted(sink);
        return None;
    }

    let (new_glyf, new_loca, said) = copied_glyphs(glyf, &offsets, glyph_count, bound)?;

    let mut new_head = font.table_data(Tag::new(b"head"))?.as_bytes().to_vec();
    // indexToLocFormat, at byte 50 of `head`: long offsets.
    new_head
        .get_mut(50..52)?
        .copy_from_slice(&1_u16.to_be_bytes());

    let tables = font
        .table_directory()
        .table_records()
        .iter()
        .map(|record| {
            let tag = record.tag();
            let table = match &tag.to_be_bytes() {
                b"head" => &new_head,
                b"loca" => &new_loca,
                b"glyf" => new_glyf.as_slice(),
                _ => font.table_data(tag)?.as_bytes(),
            };
            Some((tag, table))
        })
        .collect::<Option<Vec<_>>>()?;

    // The other tables are the file's own, which a font lays out apart:
    // records that point at the same bytes again are refused, before
    // their copy is asked of the budget.
    let bytes = font.data().as_bytes();
    let kept = tables
        .iter()
        .filter(|(tag, _)| !matches!(&tag.to_be_bytes(), b"head" | b"loca" | b"glyf"))
        .try_fold(0_usize, |sum, (_, table)| sum.checked_add(table.len()))?;
    if kept > bytes.len() {
        return None;
    }
    // A sum past the address space saturates, and the budget refuses it.
    let total = tables.iter().fold(
        tables.len().saturating_mul(16).saturating_add(12),
        |sum, (_, table)| sum.saturating_add(table.len().next_multiple_of(4)),
    );
    if reservation.grow(u64::try_from(total).ok()?).is_err() {
        exhausted(sink);
        return None;
    }

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(bytes.get(..12)?);
    let mut offset = tables.len().checked_mul(16)?.checked_add(12)?;
    for (tag, table) in &tables {
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&u32::try_from(offset).ok()?.to_be_bytes());
        out.extend_from_slice(&u32::try_from(table.len()).ok()?.to_be_bytes());
        offset = offset.checked_add(table.len().next_multiple_of(4))?;
    }
    for (_, table) in &tables {
        out.extend_from_slice(table);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    Some((Arc::new(out), said))
}

/// The glyphs of `glyf` at `offsets`, a program of `glyph_count`
/// glyphs, copied in order: the new `glyf` and long `loca`, and what the
/// copy says once it stands. Each glyph takes the length its own data
/// gives ([`glyf::walk`]): read no further than its next offset where that
/// follows its own within the table, as FreeType reads it -- a glyph its
/// pair cuts short is cut alike in the program read as written --, and to
/// the table's end where the next offset lies before its own or past the
/// table, so that a stray entry cuts no other glyph, said as relocated.
/// None of a glyph's bytes past its own data are copied: no drawing reads
/// them, and a shuffled table's ascending pairs span other glyphs. A glyph
/// whose data breaks the table's rules is left empty, as it is drawn as
/// nothing, said as invalid, and so is one whose offset lies past the
/// table. The copy is held to `bound` bytes, and the walks read no more
/// than it either: each glyph is charged the bytes it copies, or the bytes
/// its walk read.
fn copied_glyphs(
    glyf: &[u8],
    offsets: &[usize],
    glyph_count: u16,
    bound: usize,
) -> Option<(Vec<u8>, Vec<u8>, Vec<Diagnostic>)> {
    let mut new_glyf = Vec::with_capacity(glyf.len());
    let mut new_loca = Vec::with_capacity(offsets.len().checked_mul(4)?);
    let mut said = Vec::new();
    let mut room = bound;
    for (glyph, pair) in (0_u32..).zip(offsets.windows(2)) {
        let (start, next) = (*pair.first()?, *pair.get(1)?);
        new_loca.extend_from_slice(&u32::try_from(new_glyf.len()).ok()?.to_be_bytes());
        // A pair of equal offsets is a glyph of no outline (section
        // 5.3.2); an offset past the table names no data, said.
        if next == start {
            continue;
        }
        let invalid = |cause| {
            Diagnostic::new(Code::FontGlyphInvalid)
                .of_glyph(glyph)
                .because(cause)
        };
        let Some(rest) = glyf.get(start..).filter(|rest| !rest.is_empty()) else {
            said.push(invalid("its loca offset lies past the glyf table"));
            continue;
        };
        // A glyph whose next offset follows its own within the table is
        // read no further than it, as FreeType reads it; a stray pair
        // gives no end, and the glyph is read to its own data's.
        let ascends = start < next && next <= glyf.len();
        let data = if ascends {
            rest.get(..next - start)?
        } else {
            rest
        };
        let within = data.get(..data.len().min(room))?;
        let (walk, read) = glyf::walk(within, u32::from(glyph_count), MOST_RECORDS_DRAWN);
        match walk {
            glyf::Walk::Whole(walked) => {
                room = room.saturating_sub(walked.length);
                new_glyf.extend_from_slice(within.get(..walked.length)?);
                if !ascends {
                    said.push(Diagnostic::new(Code::FontGlyphRelocated).of_glyph(glyph));
                }
            }
            glyf::Walk::Broken(fault) => {
                room = room.saturating_sub(read);
                said.push(invalid(
                    fault.within_bound(within.len() < data.len()).words(),
                ));
            }
            // A composite of more records than a drawing reads, whose
            // length its walk did not reach: left empty, as it is drawn as
            // nothing.
            glyf::Walk::Unjudged => {
                room = room.saturating_sub(read);
                said.push(invalid(glyf::Fault::RecordsPastBound.words()));
            }
        }
    }
    new_loca.extend_from_slice(&u32::try_from(new_glyf.len()).ok()?.to_be_bytes());
    Some((new_glyf, new_loca, said))
}

/// Says the budget's refusal of a repair's copy: the program is read
/// without the repair.
fn exhausted(sink: Option<&DiagnosticSink>) {
    if let Some(sink) = sink {
        sink.say(Diagnostic::new(Code::BudgetExhausted));
    }
}

/// A range of another program's bytes: an SFNT's `CFF ` table.
struct TableData {
    font: FontData,
    range: Range<usize>,
}

impl AsRef<[u8]> for TableData {
    fn as_ref(&self) -> &[u8] {
        // The range was checked against the bytes when it was made.
        self.font
            .as_ref()
            .as_ref()
            .get(self.range.clone())
            .unwrap_or_default()
    }
}

/// The glyph a single substitution gives `glyph`.
fn single_substitute(subtable: &SingleSubst<'_>, glyph: skrifa::GlyphId) -> Option<u16> {
    match subtable {
        SingleSubst::Format1(table) => {
            table.coverage().ok()?.get(glyph)?;
            let substitute = i64::from(glyph.to_u32()) + i64::from(table.delta_glyph_id());
            // The delta is taken modulo 65536 (OpenType, GSUB lookup type 1).
            u16::try_from(substitute.rem_euclid(65536)).ok()
        }
        SingleSubst::Format2(table) => {
            let index = table.coverage().ok()?.get(glyph)?;
            let substitute = table
                .substitute_glyph_ids()
                .get(usize::try_from(index).ok()?)?;
            Some(substitute.get().to_u16())
        }
        SingleSubst::Format3(_) | SingleSubst::Format4(_) => None,
    }
}

/// The name a non-CID CFF program's charset gives `glyph`.
fn cff_glyph_name<'a>(cff: &CffFontRef<'a>, glyph: skrifa::GlyphId) -> Option<&'a str> {
    if cff.is_cid() {
        return None;
    }
    let sid = cff.charset()?.string_id(glyph)?;
    std::str::from_utf8(cff.string(sid)?).ok()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use atomos_budget::{Budget, Limits};
    use atomos_geometry::BezPath;
    use skrifa::Tag;
    use skrifa::font::Error as OutlineError;
    use skrifa::raw::ReadError;

    use super::{Error, FontProgram, Program, broken_words, read_error_words, repaired_loca};
    use crate::font::{FontData, GlyphId};
    use crate::standard::StandardFont;

    /// An SFNT of the tables `tables`, each record pointing at the bytes
    /// of the table `region` names in `regions`, sorted by tag.
    fn sfnt(regions: &[&[u8]], tables: &[([u8; 4], usize)]) -> Vec<u8> {
        let count = u16::try_from(tables.len()).unwrap();
        let mut file = vec![0, 1, 0, 0];
        file.extend_from_slice(&count.to_be_bytes());
        file.extend_from_slice(&[0; 6]);
        let mut offsets = Vec::new();
        let mut offset = 12 + 16 * tables.len();
        for region in regions {
            offsets.push(offset);
            offset += region.len().next_multiple_of(4);
        }
        for (tag, region) in tables {
            file.extend_from_slice(tag);
            file.extend_from_slice(&[0; 4]);
            file.extend_from_slice(&u32::try_from(offsets[*region]).unwrap().to_be_bytes());
            file.extend_from_slice(&u32::try_from(regions[*region].len()).unwrap().to_be_bytes());
        }
        for region in regions {
            file.extend_from_slice(region);
            file.resize(file.len().next_multiple_of(4), 0);
        }
        file
    }

    /// Verifies: REQ-PDF-46. Technique: boundary. Oracle: specification
    /// (OpenType's table directory: tables lie apart within the file; a
    /// directory whose other tables add up to more than the file points
    /// at the same bytes again, and its copy is refused).
    #[test]
    fn a_repair_copies_tables_that_lie_apart_and_refuses_records_of_the_same_bytes() {
        let mut head = vec![0; 54];
        head[50..52].copy_from_slice(&0_u16.to_be_bytes());
        let maxp = [0, 0, 0x50, 0, 0, 1];
        // Two short offsets, descending: 4 then 0.
        let loca = [0, 2, 0, 0];
        let glyf = [1, 2, 3, 4];
        let other = [7; 1000];
        let regions: [&[u8]; 5] = [&glyf, &head, &loca, &maxp, &other];
        let apart = sfnt(
            &regions,
            &[
                (*b"glyf", 0),
                (*b"head", 1),
                (*b"loca", 2),
                (*b"maxp", 3),
                (*b"zzz1", 4),
            ],
        );
        let overlapping = sfnt(
            &regions,
            &[
                (*b"glyf", 0),
                (*b"head", 1),
                (*b"loca", 2),
                (*b"maxp", 3),
                (*b"zzz1", 4),
                (*b"zzz2", 4),
            ],
        );
        let budget = Budget::new(Limits::UNLIMITED);

        let data: FontData = Arc::new(apart.clone());
        let mut reservation = budget.nothing();
        let (repaired, _) = repaired_loca(&data, 0, &mut reservation, None).unwrap();
        let repaired = repaired.as_ref().as_ref();
        // Five records; the tables padded: glyf 0 (the one glyph starts
        // at the table's end, so it has no bytes), head 56, loca 8 (two
        // long offsets), maxp 8, the other 1000.
        assert_eq!(repaired.len(), 12 + 5 * 16 + 56 + 8 + 8 + 1000);
        assert_eq!(repaired.get(..4), apart.get(..4));

        // A budget that grants no copy refuses the repair; with no
        // document's diagnostics, there is nowhere to say it.
        let none = Budget::new(Limits {
            bytes: 0,
            work: u64::MAX,
        });
        let mut reservation = none.nothing();
        assert!(repaired_loca(&data, 0, &mut reservation, None).is_none());

        let data: FontData = Arc::new(overlapping);
        let mut reservation = budget.nothing();
        assert!(repaired_loca(&data, 0, &mut reservation, None).is_none());
    }

    /// Verifies: REQ-PDF-211, REQ-PDF-46. Technique: partition (a program
    /// read with no document's diagnostics, as the compiled-in faces are),
    /// boundary (the glyph just past the count). Oracle: specification
    /// (ISO/IEC 14496-22 section 5.3.3: a glyph whose contour ends do not
    /// increase is drawn as nothing, whether or not a document hears of it;
    /// a glyph number at or past `maxp.numGlyphs` names no glyph, and
    /// `loca` no data for it).
    #[test]
    fn a_program_without_a_document_draws_a_faulty_glyph_and_one_past_its_count_as_nothing() {
        let mut head = vec![0; 54];
        // unitsPerEm 1000; short offsets.
        head[18..20].copy_from_slice(&1000_u16.to_be_bytes());
        let maxp = [0, 0, 0x50, 0, 0, 1];
        // Two contours, both ending at point 1, no instructions.
        let glyph = [0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0];
        // Short offsets, halved: 0 and 16.
        let loca = [0, 0, 0, 8];
        let regions: [&[u8]; 4] = [&glyph, &head, &loca, &maxp];
        let file = sfnt(
            &regions,
            &[(*b"glyf", 0), (*b"head", 1), (*b"loca", 2), (*b"maxp", 3)],
        );
        let program = FontProgram::compiled(Arc::new(file), 0).unwrap();
        assert_eq!(program.outline(GlyphId::new(0)), BezPath::new());
        assert_eq!(program.outline(GlyphId::new(1)), BezPath::new());
    }

    /// Verifies: REQ-PDF-213, REQ-PDF-46. Technique: partition (a program
    /// of a `glyf` table and no `loca`). Oracle: specification (ISO/IEC
    /// 14496-22 section 5.3.2: `loca` places every glyph of `glyf`; without
    /// it no glyph is judged, and each is left to the reader, which draws
    /// none -- said where a document hears of it).
    #[test]
    fn a_program_of_glyf_without_loca_judges_no_glyph_and_draws_none() {
        let mut head = vec![0; 54];
        // unitsPerEm 1000; short offsets.
        head[18..20].copy_from_slice(&1000_u16.to_be_bytes());
        let maxp = [0, 0, 0x50, 0, 0, 1];
        // One contour of one point, on the curve.
        let glyph = [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x31];
        let regions: [&[u8]; 3] = [&glyph, &head, &maxp];
        let file = sfnt(&regions, &[(*b"glyf", 0), (*b"head", 1), (*b"maxp", 2)]);
        let program = FontProgram::compiled(Arc::new(file), 0).unwrap();
        assert!(program.0.broken.is_empty());
        assert_eq!(program.outline(GlyphId::new(0)), BezPath::new());
    }

    /// Verifies: REQ-PDF-211, REQ-PDF-46. Technique: boundary (glyphs
    /// sharing one glyph's 300 bytes in a program no repair rewrites, until
    /// their walks pass twice the table). Oracle: specification (decision
    /// 0254 section 1: the walks that judge a program's glyphs read no more
    /// than twice its `glyf` table; a glyph past that is drawn as nothing,
    /// and those before it are drawn).
    #[test]
    fn the_walks_that_judge_a_program_s_glyphs_read_no_more_than_twice_its_glyf_table() {
        let mut head = vec![0; 54];
        // unitsPerEm 1000; short offsets.
        head[18..20].copy_from_slice(&1000_u16.to_be_bytes());
        // Five glyphs.
        let maxp = [0, 0, 0x50, 0, 0, 5];
        // One contour of 286 points, each on the curve at the point before
        // (flag 0x31, no coordinates): 300 bytes, 292 of them read.
        let mut glyph = vec![0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        glyph.extend_from_slice(&285_u16.to_be_bytes());
        glyph.extend_from_slice(&[0, 0]);
        glyph.extend_from_slice(&[0x31; 286]);
        assert_eq!(glyph.len(), 300);
        // Short offsets, halved: glyphs 0, 2 and 4 from 0 to 300, glyphs 1
        // and 3 descending from 300 to 0.
        let loca: Vec<u8> = [0_u16, 150, 0, 150, 0, 150]
            .iter()
            .flat_map(|offset| offset.to_be_bytes())
            .collect();
        let regions: [&[u8]; 4] = [&glyph, &head, &loca, &maxp];
        let file = sfnt(
            &regions,
            &[(*b"glyf", 0), (*b"head", 1), (*b"loca", 2), (*b"maxp", 3)],
        );
        let program = FontProgram::compiled(Arc::new(file), 0).unwrap();
        // 292 bytes read for glyph 0 and 292 for glyph 2 leave 16 of the
        // 600: glyph 4 runs past them. Glyphs 1 and 3, whose pairs
        // descend, skrifa cannot place: they too are drawn as nothing.
        for glyph in [0, 2] {
            assert_ne!(program.outline(GlyphId::new(glyph)), BezPath::new());
        }
        for glyph in [1, 3, 4] {
            assert_eq!(program.outline(GlyphId::new(glyph)), BezPath::new());
        }
    }

    /// Verifies: REQ-PDF-46. Technique: boundary. Oracle: specification
    /// (OpenType: `loca` holds one offset more than `maxp` counts glyphs,
    /// and every table record lies within the file; a program short of
    /// either has no repair, which reads past neither).
    #[test]
    fn a_repair_refuses_a_loca_short_of_its_glyphs_and_a_record_past_the_file() {
        let head = vec![0; 54];
        // Two short offsets, descending: 4 then 0.
        let loca = [0, 2, 0, 0];
        let glyf = [1, 2, 3, 4];
        let budget = Budget::new(Limits::UNLIMITED);
        let mut reservation = budget.nothing();

        // Three glyphs want four offsets; the table gives two.
        let maxp = [0, 0, 0x50, 0, 0, 3];
        let regions: [&[u8]; 4] = [&glyf, &head, &loca, &maxp];
        let short: FontData = Arc::new(sfnt(
            &regions,
            &[(*b"glyf", 0), (*b"head", 1), (*b"loca", 2), (*b"maxp", 3)],
        ));
        assert!(repaired_loca(&short, 0, &mut reservation, None).is_none());

        // One glyph, its offsets descending as a repair wants, and a fifth
        // record whose table runs past the file's end.
        let maxp = [0, 0, 0x50, 0, 0, 1];
        let other = [7; 4];
        let regions: [&[u8]; 5] = [&glyf, &head, &loca, &maxp, &other];
        let tables = [
            (*b"glyf", 0),
            (*b"head", 1),
            (*b"loca", 2),
            (*b"maxp", 3),
            (*b"zzz1", 4),
        ];
        let whole: FontData = Arc::new(sfnt(&regions, &tables));
        assert!(repaired_loca(&whole, 0, &mut reservation, None).is_some());
        let mut beyond = sfnt(&regions, &tables);
        // The fifth record's length: 12 bytes of header, four records of
        // 16 before it, 12 into its own.
        let length = 12 + 4 * 16 + 12;
        beyond[length..length + 4].copy_from_slice(&0x0001_0000_u32.to_be_bytes());
        let beyond: FontData = Arc::new(beyond);
        assert!(repaired_loca(&beyond, 0, &mut reservation, None).is_none());
    }

    /// Verifies: REQ-PDF-45, REQ-PDF-213. Technique: partition (every
    /// error read-fonts gives an SFNT, every outline error skrifa gives).
    /// Oracle: specification (CONTRIBUTING section 5d rule 39: each cause
    /// in words of its own, naming nothing of the document).
    #[test]
    fn every_cause_of_an_unread_sfnt_and_of_a_broken_glyph_has_its_words() {
        let read = [
            ReadError::OutOfBounds,
            ReadError::InvalidFormat(3),
            ReadError::InvalidSfnt(7),
            ReadError::InvalidTtc(Tag::new(b"ttcx")),
            ReadError::InvalidCollectionIndex(2),
            ReadError::InvalidArrayLen,
            ReadError::ValidationError,
            ReadError::NullOffset,
            ReadError::TableIsMissing(Tag::new(b"head")),
            ReadError::MalformedData("a range runs backwards"),
        ];
        assert_eq!(
            read.iter().map(read_error_words).collect::<Vec<_>>(),
            [
                "its SFNT's tables run past its bytes",
                "its SFNT has a table of an undefined format",
                "its SFNT's version is undefined",
                "its font collection's header is undefined",
                "its font collection has no face at its index",
                "its SFNT has an array of a length its items do not fill",
                "its SFNT fails a check of its structure",
                "its SFNT has a required offset of zero",
                "its SFNT lacks a table it requires",
                "a range runs backwards",
            ]
        );
        let drawn = [
            OutlineError::Malformed,
            OutlineError::MissingResource,
            OutlineError::InvalidOperation,
            OutlineError::LimitExceeded,
            OutlineError::InsufficientMemory,
        ];
        assert_eq!(
            drawn.map(broken_words),
            [
                "its data is malformed",
                "a part it requires is missing",
                "its charstring or program did something invalid",
                "it exceeds a limit of the reader's",
                "the reader stopped it",
            ]
        );
    }

    /// Verifies: REQ-PDF-45. Technique: partition (a collection read past
    /// its faces, a Type 1 and a CFF program of no font, bytes of no
    /// format). Oracle: specification (the cause names the format the
    /// bytes begin as -- skrifa's own choice of reader -- and why it reads
    /// no font there).
    #[test]
    fn a_program_skrifa_reads_no_font_in_is_refused_with_the_cause_of_its_format() {
        let read = |bytes: &[u8], index| {
            let data: FontData = Arc::new(bytes.to_vec());
            Program::read(data, index, None, None)
                .err()
                .map(Error::cause)
        };
        let mut collection = b"ttcf".to_vec();
        collection.extend_from_slice(&0x0001_0000_u32.to_be_bytes());
        collection.extend_from_slice(&1_u32.to_be_bytes());
        collection.extend_from_slice(&16_u32.to_be_bytes());
        collection.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            read(&collection, 3),
            Some("its font collection has no face at its index")
        );
        assert_eq!(
            read(b"%!PS-AdobeFont-1.0: Broken\n", 0),
            Some("its Type 1 program is malformed")
        );
        // A CFF program of one font, read at the index of a second.
        assert_eq!(
            read(StandardFont::Courier.face(), 1),
            Some("its CFF program holds no font at its index, or is malformed")
        );
        assert_eq!(
            read(b"nothing", 0),
            Some("its bytes are no SFNT, CFF or Type 1 program")
        );
    }

    /// Verifies: REQ-PDF-249, REQ-PDF-45, REQ-PDF-46. Technique:
    /// equivalence partitioning (a matrix its reader cannot hold, one it
    /// holds). Oracle: specification (a Type 1 program's clear text is held
    /// before `skrifa` is given it, so that attack-r30's matrix, which
    /// aborts the shipped profile inside `read-fonts`, is a refusal with
    /// its cause; a program whose values are held is read, here refused
    /// by `skrifa` for its missing glyphs).
    #[test]
    fn a_type1_program_whose_clear_text_its_reader_cannot_hold_is_refused_before_it_is_read() {
        let read = |matrix: &str| {
            let program = format!(
                "%!PS-AdobeFont-1.0: X 001.000\n/FontMatrix [{matrix}] readonly def\n\
                 currentfile eexec\n0000"
            );
            Program::read(Arc::new(program.into_bytes()), 0, None, None)
                .err()
                .map(Error::cause)
        };
        assert_eq!(
            read("32.768 0 0 0.001 0 0"),
            Some(
                "its Type 1 program's /FontMatrix holds a value 16.16 fixed point cannot hold at a thousand times its size"
            )
        );
        assert_eq!(
            read("0.001 0 0 0.001 0 0"),
            Some("its Type 1 program is malformed")
        );
    }

    /// Verifies: REQ-PDF-249. Technique: fault-injection (an OpenType
    /// program without `maxp` whose `CFF ` table holds a Type 1 program of
    /// attack-r30's matrix). Oracle: specification (only a CFF program is
    /// read from an SFNT's `CFF ` table: `skrifa` reads the table by its
    /// first bytes, and would give the Type 1 program to the reader whose
    /// sum overflows, past the guard of the program's own bytes).
    #[test]
    fn a_cff_table_that_holds_no_cff_program_is_not_read() {
        let mut head = vec![0; 54];
        head[18..20].copy_from_slice(&1000_u16.to_be_bytes());
        let type1: &[u8] = b"%!PS-AdobeFont-1.0: X 001.000\n\
            /FontMatrix [32.768 0 0 0.001 0 0] readonly def\n\
            currentfile eexec\n0000";
        let regions: [&[u8]; 2] = [type1, &head];
        let data: FontData = Arc::new(sfnt(&regions, &[(*b"CFF ", 0), (*b"head", 1)]));
        assert!(super::cff_table_font(&data, 0).is_none());
        // Read whole, the program is the SFNT's, which holds no glyph.
        let _ = Program::read(data, 0, None, None);
    }

    /// A program of TrueType outlines of one glyph, a contour of three
    /// points, whose `name` table gives the family `family` on the
    /// Macintosh platform, and whose `fpgm` and `prep` tables hold a
    /// program of one instruction each.
    fn named_program(family: &str) -> Vec<u8> {
        let mut head = vec![0; 54];
        // unitsPerEm 1000; short offsets.
        head[18..20].copy_from_slice(&1000_u16.to_be_bytes());
        let maxp = [0, 0, 0x50, 0, 0, 1];
        // One contour of three points on the curve, each a byte's step from
        // the one before, and a byte of padding: 24 bytes.
        let glyph = [
            0, 1, 0, 0, 0, 0, 0, 20, 0, 10, 0, 2, 0, 0, 0x37, 0x37, 0x37, 0, 10, 10, 0, 0, 10, 0,
        ];
        let loca = [0, 0, 0, 12];
        let mut name = Vec::new();
        for field in [0_u16, 1, 18, 1, 0, 0, 1] {
            name.extend_from_slice(&field.to_be_bytes());
        }
        name.extend_from_slice(&u16::try_from(family.len()).unwrap().to_be_bytes());
        name.extend_from_slice(&0_u16.to_be_bytes());
        name.extend_from_slice(family.as_bytes());
        // PUSHB[0] 0, POP: a program the interpreter would run.
        let instructions = [0xB0, 0, 0x21];
        let regions: [&[u8]; 7] = [
            &instructions,
            &glyph,
            &head,
            &loca,
            &maxp,
            &name,
            &instructions,
        ];
        sfnt(
            &regions,
            &[
                (*b"fpgm", 0),
                (*b"glyf", 1),
                (*b"head", 2),
                (*b"loca", 3),
                (*b"maxp", 4),
                (*b"name", 5),
                (*b"prep", 6),
            ],
        )
    }

    /// Verifies: REQ-PDF-250. Technique: equivalence partitioning (a
    /// program whose family FreeType lists among the hint-reliant, behind a
    /// subset's tag, and one it does not). Oracle: specification (decision
    /// 0254 section 5: every glyph drawn unhinted; `read-fonts` 0.47.0
    /// `src/tables/glyf/hint_reliant.rs:134-182` names a family ending in
    /// `DLC` hint-reliant, and `skrifa` 0.50.0's `ScalerFont::unhinted`
    /// hints such a program at a size, `scaler/mod.rs:141-151`), so that no
    /// document's TrueType instructions are run.
    #[test]
    fn a_program_freetype_names_hint_reliant_is_drawn_unhinted() {
        for (family, reliant) in [("ABCDEF+DLCx", true), ("ABCDEF+Plain", false)] {
            let program = FontProgram::compiled(Arc::new(named_program(family)), 0).unwrap();
            assert_eq!(program.font().is_hint_reliant(), reliant, "{family}");
            assert!(!program.0.scaler.is_hinted(), "{family}");
            assert_eq!(program.0.scaler.hint_options(), None, "{family}");
            assert!(program.0.scaler.hinting_error().is_none(), "{family}");
            assert_ne!(program.outline(GlyphId::new(0)), BezPath::new(), "{family}");
        }
    }

    /// Verifies: REQ-PDF-46. Technique: boundary. Oracle: specification (a
    /// glyph number at or past the program's count of glyphs names none:
    /// it has no advance and draws nothing).
    #[test]
    fn a_glyph_past_the_program_s_count_has_no_advance_and_no_outline() {
        let program = StandardFont::Helvetica.program().unwrap();
        let past = GlyphId::new(u32::from(u16::MAX));
        assert_eq!(program.advance_width(past), None);
        assert_eq!(program.outline(past), BezPath::new());
        assert!(program.advance_width(GlyphId::new(1)).is_some());
        assert_ne!(program.outline(GlyphId::new(1)), BezPath::new());
    }

    /// Verifies: REQ-PDF-46. Technique: equivalence (a refusal of the
    /// crate's own words, one of the words a reading gave). Oracle:
    /// specification -- a refusal says its cause's words alone.
    #[test]
    fn a_refusal_says_its_cause_s_words() {
        assert_eq!(
            Error::DecodeStopped.to_string(),
            "the document's budget stopped its decode"
        );
        assert_eq!(
            Error::Unread("a table that ends early").to_string(),
            "a table that ends early"
        );
    }
}
