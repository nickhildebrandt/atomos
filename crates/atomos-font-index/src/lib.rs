// SPDX-License-Identifier: Apache-2.0

//! The font index (decision 0393 point 9): what every face the image
//! carries says of itself, and the order in which faces stand in for one
//! another by script and language, written once by the image builder onto
//! the verity-protected image and read by every program of atomos's that
//! draws text -- in place of fontconfig, its XML configuration and its
//! cache, so that no program scans the fonts at its start, no cache program
//! of ours runs and no C library is linked (D-20261224-1356: caches shipped
//! ready). Chromium keeps its own fontconfig.
//!
//! # What it holds
//!
//! - **Faces** ([`Face`]): each face's file on the image and its place in
//!   the file, its family, style and other names, its weight, width and
//!   slant, whether it is of fixed pitch, its PANOSE classification, IBM
//!   class and code pages, its variation axes and the characters it covers
//!   -- read through `atomos-font`, the one reader of TrueType and
//!   OpenType, by the image builder.
//! - **Fallback chains** ([`Chain`]): for a generic family, a script and a
//!   language, the families asked in order before the faces are searched
//!   by coverage, a face of the generic family first -- the one table of
//!   the faces' order, which the image's fontconfig file is written from
//!   too.
//!
//! # Asking it
//!
//! [`read`] takes the index's bytes, a file mapped or read, checks every
//! count, length, offset and order in them, and answers a [`View`] that
//! borrows them: [`View::face`] answers the face of a family nearest a
//! [`Style`], as CSS Fonts Level 4 matches one (§5.2), and
//! [`View::fallback`] the face that draws a character of a script and a
//! language. Each answers the file to map and the face's place in it.
//!
//! # The form
//!
//! A number is LEB128 in its fewest bytes (`atomos-leb128`, the one
//! encoding of atomos's formats), a signed one zigzagged; a text its
//! length and its UTF-8 bytes; a coverage's group table eight fixed bytes a
//! group, little-endian, so that a lookup binary-searches the groups where
//! the file lies and decodes [`GROUP`] ranges at most. In order:
//!
//! ```text
//! index    = "atomosFI" version count face* count chain*
//! face     = text(path) number(place) text(family) text(style) count text*
//!            number(weight) number(width) slant fixed panose(10 bytes)
//!            signed(class) number(code pages) count axis* coverage
//! axis     = tag(4 bytes) signed(least) signed(default) signed(greatest)
//! coverage = count(ranges) number(bytes) (first(4) offset(4))* group*
//! group    = span (gap span)*            (GROUP ranges, the last group fewer)
//! chain    = generic script(4 bytes) text(language) count text*
//! ```
//!
//! A range is a run of code points, `first` to `first + span`; within a
//! group each range after the first is `gap + 2` past the last of the one
//! before, so that no two ranges touch. The faces are ordered by their
//! file and place, the chains by their generic, script and language, and
//! nothing follows the last chain: the reader takes only what the writer
//! writes, and an index read and written again is the same bytes.
//!
//! ```
//! use atomos_font_index::{
//!     Axis, Chain, Coverage, Face, Generic, Index, Request, Script, Slant, Style, read, write,
//! };
//!
//! let face = Face {
//!     path: "/usr/share/fonts/noto/NotoSansThai.ttf".to_owned(),
//!     index: 0,
//!     family: "Noto Sans Thai".to_owned(),
//!     style: "Regular".to_owned(),
//!     names: Vec::new(),
//!     weight: 400,
//!     width: 100,
//!     slant: Slant::Upright,
//!     fixed_pitch: false,
//!     panose: [0; 10],
//!     family_class: 0,
//!     code_pages: 0,
//!     axes: vec![Axis { tag: *b"wght", least: 100 << 16, default: 400 << 16, greatest: 900 << 16 }],
//!     coverage: Coverage::new(vec![(0x20, 0x7e), (0x0e01, 0x0e5b)])?,
//! };
//! let chain = Chain {
//!     generic: Generic::SansSerif,
//!     script: Script::new(*b"Thai")?,
//!     language: "th".to_owned(),
//!     families: vec!["Noto Sans Thai".to_owned()],
//! };
//! let bytes = write(&Index::new(vec![face], vec![chain])?);
//! let index = read(&bytes)?;
//! let request = Request {
//!     generic: Generic::SansSerif,
//!     script: Script::new(*b"Thai")?,
//!     language: "th-TH",
//!     style: Style::NORMAL,
//! };
//! let found = index.fallback('\u{0e01}', &request).expect("a face draws it");
//! assert_eq!((found.path(), found.index()), ("/usr/share/fonts/noto/NotoSansThai.ttf", 0));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod error;
pub mod order;
mod query;
mod read;
mod write;

pub use error::{Error, Fault};
pub use query::{Request, Style};
pub use read::{FaceView, View, read};
pub use write::write;

/// Where the image carries the index: beside the faces it describes, on
/// the verity-protected image.
pub const PATH: &str = "/usr/share/fonts/atomos-font-index";

/// What the index's bytes begin with.
pub const MAGIC: [u8; 8] = *b"atomosFI";

/// The version of the form this crate writes and reads. Before 1.0 a
/// change of the form changes this number, and an index of another is
/// refused, never translated (decision 0082).
pub const VERSION: u64 = 1;

/// The most faces an index holds: Debian 13's every font package together
/// brings about six thousand.
pub const MOST_FACES: usize = 65_536;

/// The most chains an index holds.
pub const MOST_CHAINS: usize = 65_536;

/// The most other names a face holds.
pub const MOST_NAMES: usize = 16;

/// The most variation axes a face holds.
pub const MOST_AXES: usize = 64;

/// The most families a chain names.
pub const MOST_FAMILIES: usize = 256;

/// The longest text, in bytes: a path as long as Linux allows one.
pub const LONGEST_TEXT: usize = 4096;

/// The last code point of Unicode.
pub const LAST_CODE_POINT: u32 = 0x10_ffff;

/// The most ranges a coverage holds: every other code point of Unicode,
/// as no two ranges touch.
pub const MOST_RANGES: usize = 0x11_0000 / 2;

/// The ranges of a coverage's group: a lookup decodes this many at most.
pub const GROUP: usize = 32;

/// How a face slants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Slant {
    /// Upright: roman.
    Upright,
    /// Italic: its own, often cursive, forms.
    Italic,
    /// Oblique: the upright forms slanted.
    Oblique,
}

impl Slant {
    /// The three, in the order of their bytes.
    pub const ALL: [Self; 3] = [Self::Upright, Self::Italic, Self::Oblique];
}

/// A generic family a program asks for, as CSS and fontconfig name them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Generic {
    /// `sans-serif`: the interface's, and a page's default.
    SansSerif,
    /// `serif`.
    Serif,
    /// `monospace`.
    Monospace,
}

impl Generic {
    /// The three, in the order of their bytes.
    pub const ALL: [Self; 3] = [Self::SansSerif, Self::Serif, Self::Monospace];

    /// Its word, as CSS and fontconfig write it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::SansSerif => "sans-serif",
            Self::Serif => "serif",
            Self::Monospace => "monospace",
        }
    }
}

/// A script, by its ISO 15924 code of four letters, the first capital
/// (`Latn`, `Hani`, `Thai`); `Zyyy`, the code of the characters common to
/// every script, stands for any.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Script([u8; 4]);

impl Script {
    /// The script of the characters common to every script: a chain of it
    /// is asked for any.
    pub const ANY: Self = Self(*b"Zyyy");

    /// The script of `code`.
    ///
    /// # Errors
    ///
    /// [`Fault::Script`] where `code` is not a capital and three small
    /// ASCII letters.
    pub const fn new(code: [u8; 4]) -> Result<Self, Fault> {
        let [first, second, third, fourth] = code;
        if first.is_ascii_uppercase()
            && second.is_ascii_lowercase()
            && third.is_ascii_lowercase()
            && fourth.is_ascii_lowercase()
        {
            Ok(Self(code))
        } else {
            Err(Fault::Script)
        }
    }

    /// Its four letters.
    #[must_use]
    pub const fn code(self) -> [u8; 4] {
        self.0
    }
}

/// A variation axis of a face, its range as `fvar` holds it: numbers of
/// 16.16 fixed point, exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Axis {
    /// Its tag: `wght`, `wdth`, `slnt`, `ital`, `opsz` or a face's own.
    pub tag: [u8; 4],
    /// Its least value.
    pub least: i32,
    /// Its default value.
    pub default: i32,
    /// Its greatest value.
    pub greatest: i32,
}

/// The characters a face covers: sorted, disjoint inclusive ranges of
/// code points, none of which touches the next, within Unicode.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Coverage(Vec<(u32, u32)>);

impl Coverage {
    /// The coverage of `ranges`.
    ///
    /// # Errors
    ///
    /// [`Fault::CodePoint`] for a range past Unicode or whose last lies
    /// before its first, [`Fault::Touching`] for two that overlap, touch
    /// or are out of order, and [`Fault::TooMany`] for more than
    /// [`MOST_RANGES`].
    pub fn new(ranges: Vec<(u32, u32)>) -> Result<Self, Fault> {
        if ranges.len() > MOST_RANGES {
            return Err(Fault::TooMany {
                what: "ranges",
                most: MOST_RANGES,
            });
        }
        let mut last: Option<u32> = None;
        for &(first, end) in &ranges {
            if end < first || end > LAST_CODE_POINT {
                return Err(Fault::CodePoint);
            }
            if last.is_some_and(|last| first <= last.saturating_add(1)) {
                return Err(Fault::Touching);
            }
            last = Some(end);
        }
        Ok(Self(ranges))
    }

    /// The coverage of the code points `points`, in any order and any of
    /// them more than once: a run of successive points one range, and a
    /// point past Unicode's last left out, as it names no character.
    #[must_use]
    pub fn of_points(mut points: Vec<u32>) -> Self {
        points.retain(|point| *point <= LAST_CODE_POINT);
        points.sort_unstable();
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for point in points {
            match ranges.last_mut() {
                Some((_, last)) if point <= *last + 1 => *last = point,
                _ => ranges.push((point, point)),
            }
        }
        Self(ranges)
    }

    /// Its ranges.
    #[must_use]
    pub fn ranges(&self) -> &[(u32, u32)] {
        &self.0
    }

    /// Whether it covers `character`.
    #[must_use]
    pub fn covers(&self, character: char) -> bool {
        let c = u32::from(character);
        let after = self.0.partition_point(|(first, _)| *first <= c);
        after
            .checked_sub(1)
            .and_then(|range| self.0.get(range))
            .is_some_and(|(_, last)| c <= *last)
    }
}

/// A face the image carries: where it is, and what it says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Face {
    /// Its file's absolute path on the image.
    pub path: String,
    /// Its place in the file: `0` for a lone face.
    pub index: u32,
    /// Its family: the typographic family, else the family.
    pub family: String,
    /// Its style within the family: the typographic subfamily, else the
    /// subfamily.
    pub style: String,
    /// Every other name a document or a program may call it by, each once
    /// and none its family: its family where the typographic family
    /// differs, its full name and its PostScript name.
    pub names: Vec<String>,
    /// Its weight, 1 to 1000.
    pub weight: u16,
    /// Its width in per cent of the normal, 50 to 200.
    pub width: u16,
    /// How it slants.
    pub slant: Slant,
    /// Whether every glyph advances alike.
    pub fixed_pitch: bool,
    /// Its PANOSE classification.
    pub panose: [u8; 10],
    /// Its IBM font class and subclass.
    pub family_class: i16,
    /// The code pages it says it is made for, `ulCodePageRange1` low.
    pub code_pages: u64,
    /// Its variation axes, in `fvar`'s order.
    pub axes: Vec<Axis>,
    /// The characters it covers.
    pub coverage: Coverage,
}

/// The families asked, in order, for a character of a script and a
/// language under a generic family, before the faces are searched by
/// coverage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    /// The generic family it is for.
    pub generic: Generic,
    /// The script it is for: [`Script::ANY`] for any.
    pub script: Script,
    /// The language it is for, a BCP 47 tag in small letters as fontconfig
    /// writes one (`ja`, `zh-hant-hk`): empty for any.
    pub language: String,
    /// The families, each a family of a face of the index.
    pub families: Vec<String>,
}

impl Face {
    /// Whether the face holds to the index's rules for one face: its
    /// texts no longer than [`LONGEST_TEXT`], its names, its weight, width
    /// and axes within their bounds -- so that a writer of an index can
    /// say which file's face breaks one before it puts the faces together.
    ///
    /// # Errors
    ///
    /// The [`Fault`] of the first rule it breaks.
    pub fn check(&self) -> Result<(), Fault> {
        rules::face(self)
    }
}

/// The index: its faces in the order of their files and places, its
/// chains in the order of their generic, script and language.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Index {
    faces: Vec<Face>,
    chains: Vec<Chain>,
}

impl Index {
    /// The index of `faces` and `chains`, each put in its order.
    ///
    /// # Errors
    ///
    /// [`Fault`] where a face or a chain breaks a rule of the index: more
    /// than its bounds, a text too long, a weight outside 1 to 1000 or a
    /// width outside 50 to 200, an axis whose default lies outside its
    /// range, a name given twice or the face's family, two faces of one
    /// file and place or two chains of one generic, script and language, a
    /// language that is no tag in small letters, or a chain naming a family
    /// no face has.
    pub fn new(mut faces: Vec<Face>, mut chains: Vec<Chain>) -> Result<Self, Fault> {
        faces.sort_by(|a, b| (&a.path, a.index).cmp(&(&b.path, b.index)));
        chains.sort_by(|a, b| {
            (a.generic, a.script, &a.language).cmp(&(b.generic, b.script, &b.language))
        });
        let index = Self { faces, chains };
        index.check()?;
        Ok(index)
    }

    /// Its faces, in the order of their files and places.
    #[must_use]
    pub fn faces(&self) -> &[Face] {
        &self.faces
    }

    /// Its chains, in the order of their generic, script and language.
    #[must_use]
    pub fn chains(&self) -> &[Chain] {
        &self.chains
    }

    /// Every rule of the index, the writer's and the reader's alike.
    fn check(&self) -> Result<(), Fault> {
        rules::counted(self.faces.len(), MOST_FACES, "faces")?;
        rules::counted(self.chains.len(), MOST_CHAINS, "chains")?;
        for face in &self.faces {
            rules::face(face)?;
        }
        rules::ordered(self.faces.iter().map(|face| (&face.path, face.index)))?;
        let mut families: Vec<&str> = self.faces.iter().map(|face| face.family.as_str()).collect();
        families.sort_unstable();
        families.dedup();
        for chain in &self.chains {
            rules::chain(
                &chain.language,
                chain.families.iter().map(String::as_str),
                |family| families.binary_search(&family).is_ok(),
            )?;
        }
        rules::ordered(
            self.chains
                .iter()
                .map(|chain| (chain.generic, chain.script, &chain.language)),
        )
    }
}

/// The rules every index keeps, held by [`Index::new`] and by the reader.
mod rules {
    use super::{Axis, Face, Fault, LONGEST_TEXT, MOST_AXES, MOST_FAMILIES, MOST_NAMES};

    /// `count` no more than `most`.
    pub(crate) const fn counted(
        count: usize,
        most: usize,
        what: &'static str,
    ) -> Result<(), Fault> {
        if count > most {
            Err(Fault::TooMany { what, most })
        } else {
            Ok(())
        }
    }

    /// A text no longer than [`LONGEST_TEXT`].
    pub(crate) const fn text(text: &str) -> Result<(), Fault> {
        if text.len() > LONGEST_TEXT {
            Err(Fault::TooLong)
        } else {
            Ok(())
        }
    }

    /// Keys strictly ascending: none twice, none out of order.
    pub(crate) fn ordered<K: Ord>(keys: impl Iterator<Item = K>) -> Result<(), Fault> {
        let mut before: Option<K> = None;
        for key in keys {
            if before.as_ref().is_some_and(|before| *before >= key) {
                return Err(Fault::OutOfOrder);
            }
            before = Some(key);
        }
        Ok(())
    }

    /// A face's own rules.
    pub(crate) fn face(face: &Face) -> Result<(), Fault> {
        for text in [&face.path, &face.family, &face.style] {
            self::text(text)?;
        }
        names(&face.family, face.names.iter().map(String::as_str))?;
        measures(face.weight, face.width, &face.axes)
    }

    /// A face's other names: no more than [`MOST_NAMES`], each a text,
    /// none twice and none its `family`.
    pub(crate) fn names<'a>(
        family: &str,
        names: impl ExactSizeIterator<Item = &'a str>,
    ) -> Result<(), Fault> {
        counted(names.len(), MOST_NAMES, "names")?;
        let mut seen: Vec<&str> = Vec::new();
        for name in names {
            text(name)?;
            if name == family || seen.contains(&name) {
                return Err(Fault::NameTwice);
            }
            seen.push(name);
        }
        Ok(())
    }

    /// A face's weight, width and axes.
    pub(crate) fn measures(weight: u16, width: u16, axes: &[Axis]) -> Result<(), Fault> {
        if !(1..=1000).contains(&weight) {
            return Err(Fault::Weight);
        }
        if !(50..=200).contains(&width) {
            return Err(Fault::Width);
        }
        counted(axes.len(), MOST_AXES, "axes")?;
        if axes
            .iter()
            .any(|axis| !(axis.least <= axis.default && axis.default <= axis.greatest))
        {
            return Err(Fault::AxisRange);
        }
        Ok(())
    }

    /// A chain's own rules, and that each family it names is a face's
    /// (`has`).
    pub(crate) fn chain<'a>(
        language: &str,
        families: impl ExactSizeIterator<Item = &'a str>,
        has: impl Fn(&str) -> bool,
    ) -> Result<(), Fault> {
        self::language(language)?;
        counted(families.len(), MOST_FAMILIES, "families")?;
        for family in families {
            text(family)?;
            if !has(family) {
                return Err(Fault::NoSuchFamily);
            }
        }
        Ok(())
    }

    /// A language: empty, or subtags of ASCII small letters and digits
    /// joined by `-`, no longer than BCP 47's longest useful tag.
    pub(crate) fn language(language: &str) -> Result<(), Fault> {
        let well_formed = language.len() <= 35
            && (language.is_empty()
                || language.split('-').all(|subtag| {
                    (1..=8).contains(&subtag.len())
                        && subtag
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
                }));
        if well_formed {
            Ok(())
        } else {
            Err(Fault::Language)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{
        Axis, Chain, Coverage, Face, Fault, Generic, Index, LAST_CODE_POINT, MOST_RANGES, Script,
        Slant,
    };

    /// A face of `family` in `path`, upright and of weight 400, covering
    /// `ranges`.
    pub(crate) fn face(path: &str, family: &str, ranges: Vec<(u32, u32)>) -> Face {
        Face {
            path: path.to_owned(),
            index: 0,
            family: family.to_owned(),
            style: "Regular".to_owned(),
            names: Vec::new(),
            weight: 400,
            width: 100,
            slant: Slant::Upright,
            fixed_pitch: false,
            panose: [0; 10],
            family_class: 0,
            code_pages: 0,
            axes: Vec::new(),
            coverage: Coverage::new(ranges).expect("a coverage"),
        }
    }

    /// A chain of `generic`, `script` and `language` naming `families`.
    pub(crate) fn chain(
        generic: Generic,
        script: [u8; 4],
        language: &str,
        families: &[&str],
    ) -> Chain {
        Chain {
            generic,
            script: Script::new(script).expect("a script"),
            language: language.to_owned(),
            families: families.iter().map(|family| (*family).to_owned()).collect(),
        }
    }

    /// Verifies: REQ-FONTINDEX-5. Technique: boundary. Oracle:
    /// specification (Unicode's last code point; ranges that touch are
    /// one range).
    #[test]
    fn a_coverage_is_sorted_disjoint_ranges_that_touch_none_within_unicode() {
        assert_eq!(
            Coverage::new(vec![(0, LAST_CODE_POINT)]).map(|c| c.ranges().len()),
            Ok(1)
        );
        assert_eq!(Coverage::new(vec![(5, 4)]), Err(Fault::CodePoint));
        assert_eq!(
            Coverage::new(vec![(0, LAST_CODE_POINT + 1)]),
            Err(Fault::CodePoint)
        );
        assert_eq!(Coverage::new(vec![(0, 4), (5, 6)]), Err(Fault::Touching));
        assert_eq!(Coverage::new(vec![(7, 9), (0, 4)]), Err(Fault::Touching));
        let coverage = Coverage::new(vec![(0x41, 0x5a), (0x61, 0x7a)]).expect("a coverage");
        assert!(coverage.covers('A') && coverage.covers('Z') && coverage.covers('a'));
        assert!(!coverage.covers('@') && !coverage.covers('[') && !coverage.covers('{'));
        assert!(!Coverage::default().covers('A'));
        assert_eq!(
            Coverage::of_points(vec![
                5,
                3,
                4,
                4,
                9,
                10,
                12,
                LAST_CODE_POINT,
                LAST_CODE_POINT + 1
            ]),
            Coverage::new(vec![
                (3, 5),
                (9, 10),
                (12, 12),
                (LAST_CODE_POINT, LAST_CODE_POINT)
            ])
            .expect("a coverage")
        );
        assert_eq!(Coverage::of_points(Vec::new()), Coverage::default());
        let most: Vec<(u32, u32)> = (0..=u32::try_from(MOST_RANGES).expect("small"))
            .map(|n| (2 * n, 2 * n))
            .collect();
        assert_eq!(
            Coverage::new(most),
            Err(Fault::TooMany {
                what: "ranges",
                most: MOST_RANGES
            })
        );
    }

    /// Verifies: REQ-FONTINDEX-5. Technique: partition. Oracle:
    /// specification (ISO 15924's codes: a capital and three small
    /// letters).
    #[test]
    fn a_script_is_a_capital_and_three_small_letters() {
        assert_eq!(Script::new(*b"Hani").map(Script::code), Ok(*b"Hani"));
        assert_eq!(Script::ANY.code(), *b"Zyyy");
        for code in [b"hani", b"HANI", b"Han1", b"Ha i"] {
            assert_eq!(Script::new(*code), Err(Fault::Script), "{code:?}");
        }
        assert_eq!(
            Generic::ALL.map(Generic::word),
            ["sans-serif", "serif", "monospace"]
        );
        assert_eq!(Slant::ALL, [Slant::Upright, Slant::Italic, Slant::Oblique]);
    }

    /// Verifies: REQ-FONTINDEX-4, REQ-FONTINDEX-5. Technique:
    /// decision-table. Oracle: specification (the rules of the index's
    /// faces and chains, each broken alone).
    #[test]
    fn an_index_is_put_in_order_and_refused_where_it_breaks_a_rule() {
        let a = face("/a.ttf", "A", vec![(0x41, 0x5a)]);
        let b = face("/b.ttf", "B", vec![(0x61, 0x7a)]);
        let latin = chain(Generic::SansSerif, *b"Latn", "", &["B", "A"]);
        let any = chain(Generic::SansSerif, *b"Zyyy", "de", &["A"]);
        let index = Index::new(vec![b.clone(), a.clone()], vec![any.clone(), latin.clone()])
            .expect("an index");
        assert_eq!(index.faces(), [a.clone(), b.clone()]);
        assert_eq!(index.chains(), [latin.clone(), any.clone()]);
        assert_eq!(
            refused(vec![a.clone(), a.clone()], vec![]),
            Some(Fault::OutOfOrder)
        );
        assert_eq!(
            refused(vec![a.clone()], vec![any.clone(), any.clone()]),
            Some(Fault::OutOfOrder)
        );
        assert_eq!(
            refused(vec![a.clone()], vec![latin.clone()]),
            Some(Fault::NoSuchFamily)
        );
        assert_eq!(broken(|face| face.weight = 0), Some(Fault::Weight));
        assert_eq!(broken(|face| face.weight = 1001), Some(Fault::Weight));
        assert_eq!(broken(|face| face.width = 49), Some(Fault::Width));
        assert_eq!(broken(|face| face.width = 201), Some(Fault::Width));
        assert_eq!(
            broken(|face| face.names = vec!["A".to_owned()]),
            Some(Fault::NameTwice)
        );
        assert_eq!(
            broken(|face| face.names = vec!["A-Regular".to_owned(), "A-Regular".to_owned()]),
            Some(Fault::NameTwice)
        );
        assert_eq!(
            broken(|face| face.names = vec!["n".to_owned(); 17]),
            Some(Fault::TooMany {
                what: "names",
                most: 16
            })
        );
        assert_eq!(
            broken(|face| face.path = "/".repeat(4097)),
            Some(Fault::TooLong)
        );
    }

    /// The fault `Index::new` refuses `faces` and `chains` for, if any.
    fn refused(faces: Vec<Face>, chains: Vec<Chain>) -> Option<Fault> {
        Index::new(faces, chains).err()
    }

    /// The fault an index of one face, changed by `change`, is refused for.
    fn broken(change: fn(&mut Face)) -> Option<Fault> {
        let mut face = face("/a.ttf", "A", vec![(0x41, 0x5a)]);
        change(&mut face);
        let alone = face.check().err();
        let refused = refused(vec![face], vec![]);
        assert_eq!(alone, refused, "the face's own check and the index's");
        refused
    }

    /// Verifies: REQ-FONTINDEX-4, REQ-FONTINDEX-5. Technique: boundary.
    /// Oracle: specification (a face's axes, a chain's language and its
    /// families, each held to its bound or its form).
    #[test]
    fn a_face_s_axes_and_a_chain_s_language_and_families_are_held_to_their_rules() {
        let a = face("/a.ttf", "A", vec![(0x41, 0x5a)]);
        let any = chain(Generic::SansSerif, *b"Zyyy", "de", &["A"]);
        assert_eq!(
            broken(|face| face.axes = vec![Axis {
                tag: *b"wght",
                least: 2,
                default: 1,
                greatest: 3
            }]),
            Some(Fault::AxisRange)
        );
        assert_eq!(
            broken(|face| face.axes = vec![Axis {
                tag: *b"wght",
                least: 1,
                default: 4,
                greatest: 3
            }]),
            Some(Fault::AxisRange)
        );
        assert_eq!(
            broken(|face| face.axes = vec![
                Axis {
                    tag: *b"wght",
                    least: 0,
                    default: 0,
                    greatest: 0
                };
                65
            ]),
            Some(Fault::TooMany {
                what: "axes",
                most: 64
            })
        );
        for language in [
            "DE",
            "de_DE",
            "-de",
            "de-",
            "de--at",
            "toolongsubtag",
            "ja-a-b-c-d-e-f-g-h-i-j-k-l-m-n-o-p-q",
        ] {
            let mut chain = any.clone();
            chain.language = language.to_owned();
            assert_eq!(
                refused(vec![a.clone()], vec![chain]),
                Some(Fault::Language),
                "{language}"
            );
        }
        let mut wide = any.clone();
        wide.families = vec!["A".to_owned(); 257];
        assert_eq!(
            refused(vec![a.clone()], vec![wide]),
            Some(Fault::TooMany {
                what: "families",
                most: 256
            })
        );
        let mut long = any;
        long.families = vec!["A".repeat(4097)];
        assert_eq!(refused(vec![a], vec![long]), Some(Fault::TooLong));
    }
}
