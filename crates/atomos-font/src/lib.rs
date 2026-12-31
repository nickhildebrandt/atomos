// SPDX-License-Identifier: Apache-2.0

//! The typefaces atomos's documents are set in, and what a text set in one
//! of them measures (decision 0314 section 5): Liberation Sans, regular
//! and bold, with Arial's widths, and Liberation Mono, with Courier New's,
//! taken whole from the Liberation project's own release 2.1.5
//! (`liberation-fonts-ttf-2.1.5.tar.gz`, SHA-256
//! `7191c669bf38899f73a2094ed00f7b800553364f90e2637010a69c0e268f25d0`),
//! licensed under the SIL Open Font License 1.1 (`data/liberation/LICENSE`,
//! the project's own notice; the licence's text is the repository's
//! `LICENSES/OFL-1.1.txt`): the faces' terms, beside the crate's own code's
//! Apache-2.0.
//!
//! One copy of each face, for everything that sets or measures text in it:
//! a diagram measures each label from the [`Face::program`] the page that
//! shows it embeds, so the width a layout reserves is the width a browser
//! draws -- with kerning and ligatures off, which the page's style sheet
//! says -- by construction, and never by a second table of widths that
//! could drift from the font. Every font file atomos writes -- a program
//! a PDF document's font layer repairs -- is laid out by the one writer of
//! the format, [`sfnt`].
//!
//! Reading a font is decision 0254's reader's, `skrifa` over `read-fonts`
//! -- the one reader of TrueType and OpenType that decision names for
//! every font atomos reads -- and nothing here parses a table itself. [`read`] takes any font
//! program, the faces' own and whatever a caller is handed, and answers
//! its [`Metrics`]: the em, the line's extent above and below the
//! baseline, and the advance of each character's glyph.
//! [`facts::faces`] reads every face of a font file for the font index the
//! image builder writes (`atomos-font-index`): its names, style, class and
//! coverage.
//!
//! The licence reserves the name "Liberation" (and "Arimo", "Tinos",
//! "Cousine"): a subset of a face, which is a modified version under the
//! licence, is published under another family name.
//!
//! ```
//! use atomos_font::Face;
//!
//! let metrics = Face::SansRegular.metrics();
//! // Arial's widths: a 1139, t 569, o 1139, m 1706, s 1024 units of 2048.
//! let width = metrics.width("atomos").expect("Liberation Sans draws every letter");
//! assert_eq!(width, 6716);
//! assert_eq!(metrics.units_per_em(), 2048);
//! ```

#![forbid(unsafe_code)]

pub mod facts;
pub mod sfnt;

use std::fmt;
use std::sync::OnceLock;

use atomos_error::said;
use skrifa::charmap::Charmap;
use skrifa::raw::TableProvider;
use skrifa::raw::tables::hmtx::Hmtx;
use skrifa::{FontRef, MetadataProvider};

/// A face of the documents' typefaces, compiled in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Face {
    /// Liberation Sans Regular: a label's detail, a line's label.
    SansRegular,
    /// Liberation Sans Bold: a title.
    SansBold,
    /// Liberation Mono Regular: a name or an address, set as code.
    MonoRegular,
}

impl Face {
    /// Every face, in the order of [`Face`]'s variants.
    pub const ALL: [Self; 3] = [Self::SansRegular, Self::SansBold, Self::MonoRegular];

    /// The face's font program: the release's file, byte for byte.
    #[must_use]
    pub fn program(self) -> &'static [u8] {
        match self {
            Self::SansRegular => include_bytes!("../data/liberation/LiberationSans-Regular.ttf"),
            Self::SansBold => include_bytes!("../data/liberation/LiberationSans-Bold.ttf"),
            Self::MonoRegular => include_bytes!("../data/liberation/LiberationMono-Regular.ttf"),
        }
    }

    /// The SHA-256 of [`Face::program`] as the release publishes the file,
    /// in lower-case hexadecimal: what the file is pinned by.
    #[must_use]
    pub const fn digest(self) -> &'static str {
        match self {
            Self::SansRegular => "76d04c18ea243f426b7de1f3ad208e927008f961dc5945e5aad352d0dfde8ee8",
            Self::SansBold => "788abee4c806d660e8aee46689dd8540cd4bb98da03dcc9d171ce3efd99a9173",
            Self::MonoRegular => "f2b83c763e8afd21709333370bed4774337fae82267937e2b5aea7e2fbd922c1",
        }
    }

    /// The family the face belongs to, as its name table says it.
    #[must_use]
    pub const fn family(self) -> &'static str {
        match self {
            Self::SansRegular | Self::SansBold => "Liberation Sans",
            Self::MonoRegular => "Liberation Mono",
        }
    }

    /// The face's weight, as CSS names a weight: 400 regular, 700 bold.
    #[must_use]
    pub const fn weight(self) -> u16 {
        match self {
            Self::SansRegular | Self::MonoRegular => 400,
            Self::SansBold => 700,
        }
    }

    /// The face's metrics, read once from its program.
    ///
    /// # Panics
    ///
    /// Never: each program is the release's file, which [`read`] reads,
    /// as the crate's tests hold for every face.
    #[must_use]
    pub fn metrics(self) -> &'static Metrics<'static> {
        static READ: [OnceLock<Metrics<'static>>; 3] =
            [OnceLock::new(), OnceLock::new(), OnceLock::new()];
        let index = match self {
            Self::SansRegular => 0,
            Self::SansBold => 1,
            Self::MonoRegular => 2,
        };
        READ[index].get_or_init(|| read_face(self, self.program()))
    }
}

/// The metrics of `program`, the face `face`'s own.
///
/// # Panics
///
/// Where `program` is no font [`read`] reads: never for a face's own
/// program, as the crate's tests hold for every face.
fn read_face(face: Face, program: &'static [u8]) -> Metrics<'static> {
    match read(program) {
        Ok(metrics) => metrics,
        Err(malformed) => {
            unreachable!(
                "the release's {face:?} is a font skrifa reads: {}",
                said(&malformed)
            )
        }
    }
}

/// What a text set in a font measures, in the font's own units: the em,
/// the line's extent above and below the baseline, and each character's
/// advance.
#[derive(Clone)]
pub struct Metrics<'a> {
    units_per_em: u16,
    ascender: i16,
    descender: i16,
    line_gap: i16,
    glyph_count: u32,
    charmap: Charmap<'a>,
    advances: Hmtx<'a>,
}

impl fmt::Debug for Metrics<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Metrics")
            .field("units_per_em", &self.units_per_em)
            .field("ascender", &self.ascender)
            .field("descender", &self.descender)
            .field("line_gap", &self.line_gap)
            .field("glyph_count", &self.glyph_count)
            .finish_non_exhaustive()
    }
}

impl Metrics<'_> {
    /// The units the em is divided into (`head`'s `unitsPerEm`), at least
    /// 16 and at most 16384, as OpenType bounds it.
    #[must_use]
    pub const fn units_per_em(&self) -> u16 {
        self.units_per_em
    }

    /// How far the line reaches above the baseline: `hhea`'s ascender,
    /// which a browser's line box takes from a font that does not ask for
    /// its typographic metrics, as none of the faces does.
    #[must_use]
    pub const fn ascender(&self) -> i16 {
        self.ascender
    }

    /// How far the line reaches below the baseline, as `hhea` states it:
    /// below nought for a line that reaches below the baseline.
    #[must_use]
    pub const fn descender(&self) -> i16 {
        self.descender
    }

    /// The gap `hhea` asks for between one line's descender and the next
    /// line's ascender.
    #[must_use]
    pub const fn line_gap(&self) -> i16 {
        self.line_gap
    }

    /// The advance of the glyph `character` maps to, in the font's units,
    /// as `hmtx` states it; `None` where the font maps no glyph to it, and
    /// so cannot draw it -- a browser would draw it from another font, of
    /// other widths -- or maps one beyond its glyphs.
    #[must_use]
    pub fn advance(&self, character: char) -> Option<u16> {
        let glyph = self.charmap.map(character)?;
        if glyph.to_u32() >= self.glyph_count {
            return None;
        }
        self.advances.advance(glyph)
    }

    /// The advance of `text`, set without kerning and without ligatures:
    /// the sum of its characters' advances, in the font's units.
    ///
    /// # Errors
    ///
    /// [`Undrawn`], naming the first character of `text` the font maps no
    /// glyph to.
    pub fn width(&self, text: &str) -> Result<u64, Undrawn> {
        text.chars().try_fold(0_u64, |width, character| {
            self.advance(character)
                .map(|advance| width + u64::from(advance))
                .ok_or(Undrawn { character })
        })
    }
}

/// A character a font maps no glyph to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the font has no glyph for {character:?} (U+{code:04X})", code = u32::from(*character))]
pub struct Undrawn {
    /// The character.
    pub character: char,
}

/// Why a font program could not be read for its metrics.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// The bytes are no font the reader knows: no table directory of
    /// TrueType's or OpenType's, or one that points past the bytes.
    #[error("the bytes are no TrueType or OpenType font: {reason}")]
    NoFont {
        /// What the reader found wrong, in its words.
        reason: String,
    },
    /// A table the metrics are read from is missing or cannot be read.
    #[error("the font's `{table}` table is missing or unreadable")]
    Table {
        /// The table's tag.
        table: &'static str,
    },
    /// A collection holds more faces than the reader reads of one file.
    #[error(
        "the collection holds {count} faces, more than the {} read of one file",
        facts::MOST_FACES
    )]
    Faces {
        /// The faces its header counts.
        count: u32,
    },
    /// A face of the file cannot be read.
    #[error("its face {index}")]
    Face {
        /// The face's place in its file.
        index: u32,
        /// Why.
        #[source]
        cause: Box<Malformed>,
    },
    /// A face breaks a rule of the font index: a name longer than it
    /// holds, more axes than it holds, an axis whose default lies outside
    /// its range.
    #[error("the face breaks a rule of the font index")]
    Unindexable(#[source] atomos_font_index::Fault),
    /// The em is outside OpenType's bounds, 16 to 16384 units.
    #[error("the font's em is {units} units, outside OpenType's 16 to 16384")]
    Em {
        /// The units per em the font states.
        units: u16,
    },
}

/// The metrics of the font `program`, read by decision 0254's reader.
///
/// # Errors
///
/// [`Malformed`] where `program` is no TrueType or OpenType font, lacks a
/// table the metrics are read from (`head`, `hhea`, `hmtx`, `maxp`,
/// `cmap`), or states an em outside OpenType's bounds.
pub fn read(program: &[u8]) -> Result<Metrics<'_>, Malformed> {
    let font = FontRef::new(program).map_err(|error| Malformed::NoFont {
        reason: said(&error),
    })?;
    let table = |table: &'static str| move |_| Malformed::Table { table };
    let head = font.head().map_err(table("head"))?;
    let hhea = font.hhea().map_err(table("hhea"))?;
    let advances = font.hmtx().map_err(table("hmtx"))?;
    let maxp = font.maxp().map_err(table("maxp"))?;
    font.cmap().map_err(table("cmap"))?;
    let units_per_em = head.units_per_em();
    if !(16..=16384).contains(&units_per_em) {
        return Err(Malformed::Em {
            units: units_per_em,
        });
    }
    Ok(Metrics {
        units_per_em,
        ascender: hhea.ascender().to_i16(),
        descender: hhea.descender().to_i16(),
        line_gap: hhea.line_gap().to_i16(),
        glyph_count: u32::from(maxp.num_glyphs()),
        charmap: font.charmap(),
        advances,
    })
}

#[cfg(test)]
mod tests {
    use super::{Face, Malformed, read};

    /// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: specification.
    #[test]
    fn each_face_s_metrics_are_read_from_its_own_program() {
        for face in Face::ALL {
            let read = read(face.program())
                .unwrap_or_else(|malformed| panic!("{face:?}: {}", atomos_error::said(&malformed)));
            let held = face.metrics();
            assert_eq!(format!("{read:?}"), format!("{held:?}"), "{face:?}");
            assert_eq!(read.advance('r'), held.advance('r'), "{face:?}");
        }
        // Arial's `r`: 682 units regular, 797 bold; Courier New's 1229.
        let r = Face::ALL.map(|face| face.metrics().advance('r'));
        assert_eq!(r, [Some(682), Some(797), Some(1229)]);
        // Read once: the same metrics each time asked.
        assert!(std::ptr::eq(
            Face::SansBold.metrics(),
            Face::SansBold.metrics()
        ));
    }

    /// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: specification.
    #[test]
    #[should_panic(expected = "the release's MonoRegular is a font skrifa reads: ")]
    fn a_face_whose_program_did_not_read_halts_naming_it() {
        let _ = super::read_face(Face::MonoRegular, b"no font");
    }

    /// Verifies: REQ-DIAGRAM-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_refusal_says_what_is_missing_or_wrong() {
        assert_eq!(
            Malformed::Table { table: "cmap" }.to_string(),
            "the font's `cmap` table is missing or unreadable"
        );
        let refused = read(b"OTTO").map_or_else(
            |malformed| atomos_error::said(&malformed),
            |_| String::new(),
        );
        assert!(
            refused.starts_with("the bytes are no TrueType or OpenType font: "),
            "{refused}"
        );
    }
}
