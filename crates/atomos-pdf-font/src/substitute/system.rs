// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The machine's fonts: an index of the faces under one directory, and the
//! choice of one for a request.

use std::cmp::Reverse;
use std::fmt;
use std::fs::{File, FileType};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use skrifa::MetadataProvider;
use skrifa::attribute::Style;
use skrifa::raw::tables::os2::Os2;
use skrifa::raw::{FontRef, TableProvider};
use skrifa::string::StringId;

use crate::substitute::sfnt;
use crate::substitute::{Face, Request, Script};

/// How deep the walk goes below the directory it is given: a package's
/// faces nest three deep in `/usr/share/fonts` (`truetype/dejavu/DejaVuSans.ttf`).
const MOST_DEPTH: usize = 8;

/// The most font files the index reads: a machine with Debian's
/// `fonts-noto-core` and `fonts-noto-cjk` has about two thousand.
const MOST_FILES: usize = 16_384;

/// The most candidates whose coverage is weighed for characters a request
/// needs, beyond its script.
const MOST_TRIES: usize = 16;

/// The faces of a directory of font files: an index, shared by every
/// document of the process.
///
/// [`SystemFonts::read`] keeps only the directory; the faces are read the
/// first time a choice is asked for, so that a document whose fonts are
/// all embedded never reads the machine's. The index holds each face's
/// facts and coverage, read from a few of its tables, so a choice reads
/// no file. The bytes of a chosen face are none of the index's: the
/// document that draws from the face reads them into its own store,
/// against its own budget.
pub struct SystemFonts {
    directory: Option<PathBuf>,
    index: OnceLock<Index>,
}

/// What the walk found: every readable face, in the order of their paths
/// and indices, and the number of font files that held none.
#[derive(Debug, Default)]
struct Index {
    faces: Vec<Facts>,
    unreadable: usize,
}

/// What the index knows of a face.
#[derive(Debug, Clone)]
struct Facts {
    path: PathBuf,
    index: u32,
    family: String,
    /// Every name a document may call the face by, as [`key`]s: its
    /// family and typographic family, its full and its PostScript name.
    names: Vec<String>,
    weight: u16,
    italic: bool,
    serif: bool,
    monospace: bool,
    scripts: Vec<Script>,
    region: Option<Script>,
    /// The characters the face's map maps, as sorted, disjoint inclusive
    /// ranges of code points none of which touches the next.
    coverage: Vec<(u32, u32)>,
}

impl Facts {
    /// Whether the face's map maps `c`.
    fn covers(&self, c: char) -> bool {
        let c = u32::from(c);
        let after = self.coverage.partition_point(|(first, _)| *first <= c);
        after
            .checked_sub(1)
            .and_then(|range| self.coverage.get(range))
            .is_some_and(|(_, last)| c <= *last)
    }
}

impl SystemFonts {
    /// The faces of the font files beneath `directory` (`.ttf`, `.otf`,
    /// `.ttc`, `.otc`), read when a choice is first asked for.
    ///
    /// The walk is bounded (eight directories deep, 16,384 files); it follows
    /// no link to a directory, and a link to a file only where the file
    /// lies beneath `directory` too. A file that holds no readable face is
    /// counted ([`Self::unreadable`]) and passed over.
    #[must_use]
    pub fn read(directory: &Path) -> Self {
        Self {
            directory: Some(directory.to_path_buf()),
            index: OnceLock::new(),
        }
    }

    /// No faces at all: every font a document does not embed is drawn
    /// from the standard 14.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            directory: None,
            index: OnceLock::new(),
        }
    }

    /// The number of faces the directory holds.
    #[must_use]
    pub fn faces(&self) -> usize {
        self.index().faces.len()
    }

    /// The number of font files beneath the directory that held no face
    /// that could be read.
    #[must_use]
    pub fn unreadable(&self) -> usize {
        self.index().unreadable
    }

    /// The face that best draws what `request` asks for, among those that
    /// cover its script; `None` where none does.
    ///
    /// The best is decided in this order: a face a name of the request
    /// names; for the Han scripts, a face of the request's region; a face
    /// of the request's class, monospace first, then serif; the weight
    /// nearest the request's; the request's posture. Faces alike in all of
    /// that are taken in the order of their paths, so the same directory
    /// always gives the same face.
    #[must_use]
    pub fn find(&self, request: &Request) -> Option<Face> {
        self.find_covering(request, &[])
    }

    /// As [`Self::find`], but among the best sixteen candidates
    /// the first whose map covers every one of `characters` (the letters
    /// of the text beyond the script's samples: a Polish `l` with a stroke
    /// in a Latin font), else the one that covers the most of them. The
    /// coverage is the index's: no file is read.
    #[must_use]
    pub fn find_covering(&self, request: &Request, characters: &[char]) -> Option<Face> {
        let wanted: Vec<(String, String)> = request
            .names
            .iter()
            .map(|name| (key(name), family_part(name)))
            .filter(|(name, _)| !name.is_empty())
            .collect();
        let mut candidates: Vec<(usize, &Facts)> = self
            .index()
            .faces
            .iter()
            .enumerate()
            .filter(|(_, facts)| facts.scripts.contains(&request.script))
            .collect();
        candidates.sort_by_key(|(_, facts)| rank(facts, request, &wanted));
        let mut best: Option<(usize, usize, &Facts)> = None;
        for (place, facts) in candidates.into_iter().take(MOST_TRIES) {
            let covered = characters.iter().filter(|c| facts.covers(**c)).count();
            if covered == characters.len() {
                return Some(face(place, facts));
            }
            if best.is_none_or(|(most, _, _)| covered > most) {
                best = Some((covered, place, facts));
            }
        }
        best.map(|(_, place, facts)| face(place, facts))
    }

    /// The index, read on its first use.
    fn index(&self) -> &Index {
        self.index.get_or_init(|| {
            self.directory
                .as_deref()
                .map_or_else(Index::default, Index::read)
        })
    }
}

impl fmt::Debug for SystemFonts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemFonts")
            .field("directory", &self.directory)
            .field("index", &self.index.get())
            .finish()
    }
}

/// The face `facts` describes, the `place`th of the index.
fn face(place: usize, facts: &Facts) -> Face {
    Face {
        path: facts.path.clone(),
        index: facts.index,
        family: facts.family.clone(),
        weight: facts.weight,
        italic: facts.italic,
        place,
    }
}

impl Index {
    /// The faces of the font files beneath `directory`.
    fn read(directory: &Path) -> Self {
        let root = directory.canonicalize().ok();
        let mut paths = Vec::new();
        walk(directory, root.as_deref(), 0, &mut paths);
        paths.sort();
        let mut index = Self::default();
        for path in paths {
            let faces = read_file(&path);
            if faces.is_empty() {
                index.unreadable = index.unreadable.saturating_add(1);
            }
            index.faces.extend(faces);
        }
        index
    }
}

/// Collects the font files beneath `directory`, `depth` levels below the
/// walk's start, into `paths`.
fn walk(directory: &Path, root: Option<&Path>, depth: usize, paths: &mut Vec<PathBuf>) {
    if depth > MOST_DEPTH {
        return;
    }
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    // An entry's own type, as the directory gives it: a link is a link,
    // whatever it names.
    let mut entries: Vec<(PathBuf, FileType)> = entries
        .filter_map(|entry| {
            let entry = entry.ok()?;
            Some((entry.path(), entry.file_type().ok()?))
        })
        .collect();
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));
    for (path, kind) in entries {
        if paths.len() >= MOST_FILES {
            return;
        }
        if kind.is_dir() {
            walk(&path, root, depth.saturating_add(1), paths);
        } else if is_font_file(&path) && (kind.is_file() || links_within(&path, root)) {
            paths.push(path);
        }
    }
}

/// Whether the link at `path` names a file beneath `root`.
fn links_within(path: &Path, root: Option<&Path>) -> bool {
    let (Some(root), Ok(target)) = (root, path.canonicalize()) else {
        return false;
    };
    target.starts_with(root) && target.is_file()
}

/// Whether `path` names a font file by its extension, one of the font
/// reader's one list of them ([`atomos_font::EXTENSIONS`]), which a
/// project's font is named by too.
fn is_font_file(path: &Path) -> bool {
    path.extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| {
            atomos_font::EXTENSIONS
                .iter()
                .any(|known| extension.eq_ignore_ascii_case(known))
        })
}

/// The facts of every face of the file at `path` that could be read.
fn read_file(path: &Path) -> Vec<Facts> {
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let Some(offsets) = sfnt::faces(&mut file) else {
        return Vec::new();
    };
    offsets
        .into_iter()
        .zip(0_u32..)
        .filter_map(|(offset, index)| {
            let tables = sfnt::tables(&mut file, offset)?;
            facts(&tables, path, index)
        })
        .collect()
}

/// A face's facts from the font `tables` holds.
fn facts(tables: &[u8], path: &Path, index: u32) -> Option<Facts> {
    let font = FontRef::new(tables).ok()?;
    let string = |id: StringId| -> Option<String> {
        let name: String = font
            .localized_strings(id)
            .english_or_first()?
            .chars()
            .collect();
        (!name.is_empty()).then_some(name)
    };
    let typographic = string(StringId::TYPOGRAPHIC_FAMILY_NAME);
    let family = typographic
        .clone()
        .or_else(|| string(StringId::FAMILY_NAME))?;
    let names = [
        typographic,
        string(StringId::FAMILY_NAME),
        string(StringId::FULL_NAME),
        string(StringId::POSTSCRIPT_NAME),
    ]
    .into_iter()
    .flatten()
    .map(|name| key(&name))
    .filter(|name| !name.is_empty())
    .collect();
    let attributes = font.attributes();
    let weight = weight(attributes.weight.value());
    let charmap = font.charmap();
    let scripts = Script::ALL
        .into_iter()
        .filter(|script| {
            script
                .samples()
                .iter()
                .all(|sample| charmap.map(*sample).is_some())
        })
        .collect();
    let os2 = font.os2().ok();
    let os2 = os2.as_ref();
    let panose = os2.map_or_else(Default::default, Os2::panose_10);
    Some(Facts {
        path: path.to_path_buf(),
        index,
        serif: serif(panose, os2.map(Os2::s_family_class), &family),
        monospace: monospace(&font, panose),
        region: region(&family, os2.and_then(Os2::ul_code_page_range_1)),
        italic: attributes.style != Style::Normal,
        family,
        names,
        weight,
        scripts,
        coverage: ranges(charmap.mappings().map(|(c, _)| c).collect()),
    })
}

/// `points` as sorted, disjoint inclusive ranges, a range ending where the
/// next point is not its last's successor.
fn ranges(mut points: Vec<u32>) -> Vec<(u32, u32)> {
    points.sort_unstable();
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    for point in points {
        match ranges.last_mut() {
            Some((_, last)) if point <= last.saturating_add(1) => *last = point.max(*last),
            _ => ranges.push((point, point)),
        }
    }
    ranges.shrink_to_fit();
    ranges
}

/// A weight of 1 to 1000 from the style's (the `OS/2` table's
/// `usWeightClass`, or the font's other sources where it has none); a
/// weight that is no number is the normal one, 400.
fn weight(value: f32) -> u16 {
    let rounded = if value.is_nan() {
        400.0
    } else {
        value.round().clamp(1.0, 1000.0)
    };
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to 1 to 1000 just above"
    )]
    let weight = rounded as u16;
    weight
}

/// Whether a face's letters have serifs: by its PANOSE classification
/// where it is of the Latin text kind (family type 2, serif styles 2 to 10
/// serifed, 11 to 15 sans), else by its IBM family class (classes 1 to 5
/// and 7 serifed, 8 sans), else by its family's name.
fn serif(panose: &[u8], class: Option<i16>, family: &str) -> bool {
    if let [2, style, ..] = panose
        && (2..=15).contains(style)
    {
        return *style <= 10;
    }
    if let Some(class) = class.map(|class| class >> 8)
        && class != 0
    {
        return matches!(class, 1..=5 | 7);
    }
    let words: Vec<&str> = family.split_whitespace().collect();
    let serif = words.iter().any(|word| {
        ["serif", "mincho", "ming", "song", "myeongjo", "batang"]
            .iter()
            .any(|serifed| word.eq_ignore_ascii_case(serifed))
    });
    serif && !words.iter().any(|word| word.eq_ignore_ascii_case("sans"))
}

/// Whether every glyph of a face advances alike: its `post` table's
/// `isFixedPitch`, or its PANOSE proportion (9, monospaced).
fn monospace(font: &FontRef<'_>, panose: &[u8]) -> bool {
    font.post().is_ok_and(|post| post.is_fixed_pitch() != 0) || matches!(panose, [2, _, _, 9, ..])
}

/// The region a Han face is made for: by the suffix its family ends in, as
/// Noto's and Source Han's CJK families name it (`JP`, `KR`, `SC`, `TC`,
/// `HK`), else by its `OS/2` code pages where exactly one of the four
/// regions' is set (bits 17 JIS, 18 Chinese simplified, 19 Korean
/// Wansung, 20 Chinese traditional).
fn region(family: &str, code_pages: Option<u32>) -> Option<Script> {
    let suffix = family.rsplit(' ').next().unwrap_or_default();
    let by_name = match suffix {
        "JP" => Some(Script::Japanese),
        "KR" => Some(Script::Korean),
        "SC" => Some(Script::ChineseSimplified),
        "TC" | "HK" => Some(Script::ChineseTraditional),
        _ => None,
    };
    by_name.or_else(|| {
        let regions: Vec<Script> = [
            (17, Script::Japanese),
            (18, Script::ChineseSimplified),
            (19, Script::Korean),
            (20, Script::ChineseTraditional),
        ]
        .into_iter()
        .filter(|(bit, _)| code_pages.is_some_and(|pages| pages & (1 << bit) != 0))
        .map(|(_, region)| region)
        .collect();
        match regions.as_slice() {
            [only] => Some(*only),
            _ => None,
        }
    })
}

/// A face's rank for a request: whether no name of the request names it,
/// its region's distance, whether its class differs (monospace, serif),
/// its weight's distance, whether it lies on the side of the request's
/// weight CSS prefers, and whether its posture differs.
type Rank = (bool, u8, bool, bool, u16, Reverse<bool>, bool);

/// How well `facts` answers `request`, the lower the better, in the
/// order [`SystemFonts::find`] states; ties fall to the index's order,
/// which the stable sort keeps.
fn rank(facts: &Facts, request: &Request, wanted: &[(String, String)]) -> Rank {
    let named = wanted.iter().any(|(name, family)| {
        facts
            .names
            .iter()
            .any(|own| own == name || (!family.is_empty() && own == family))
    });
    let region = if request.script.is_han() {
        match facts.region {
            Some(region) if region == request.script => 0,
            None => 1,
            Some(_) => 2,
        }
    } else {
        0
    };
    // Lighter faces win a tie in distance below the request's weight,
    // heavier ones above it, as CSS's font matching does.
    let heavier = facts.weight > request.weight;
    (
        !named,
        region,
        facts.monospace != request.monospace,
        facts.serif != request.serif,
        facts.weight.abs_diff(request.weight),
        Reverse(heavier == (request.weight > 500)),
        facts.italic != request.italic,
    )
}

/// A name as names are compared: its ASCII letters and digits alone, in
/// lower case, so that `Times New Roman`, `TimesNewRoman` and
/// `times-new-roman` are one name.
fn key(name: &str) -> String {
    name.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The family a document's name for a font names, as [`key`]: the part
/// before its style, which a `BaseFont` writes after a comma or a hyphen
/// (`Arial,Bold`, `Arial-BoldMT`).
fn family_part(name: &str) -> String {
    key(&name
        .chars()
        .take_while(|c| !matches!(c, ',' | '-'))
        .collect::<String>())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::substitute::Script;
    use crate::substitute::system::{Facts, family_part, key, ranges, region, serif, weight};

    /// Verifies: REQ-PDF-42. Technique: boundary. Oracle: specification
    /// (a face's coverage is the code points its map maps, as ranges that
    /// join successive points and part at a gap; a character is covered
    /// exactly where a range holds it, its ends included).
    #[test]
    fn a_face_s_coverage_holds_the_characters_its_map_maps_and_no_other() {
        assert_eq!(
            ranges(vec![0x43, 0x41, 0x42, 0x41, 0x45, u32::MAX, u32::MAX - 1]),
            [(0x41, 0x43), (0x45, 0x45), (u32::MAX - 1, u32::MAX)]
        );
        assert_eq!(ranges(Vec::new()), []);
        let facts = Facts {
            path: PathBuf::from("any.ttf"),
            index: 0,
            family: "Any".to_owned(),
            names: Vec::new(),
            weight: 400,
            italic: false,
            serif: false,
            monospace: false,
            scripts: Vec::new(),
            region: None,
            coverage: ranges(vec![0x41, 0x42, 0x43, 0x45]),
        };
        for (c, covered) in [
            ('@', false),
            ('A', true),
            ('B', true),
            ('C', true),
            ('D', false),
            ('E', true),
            ('F', false),
        ] {
            assert_eq!(facts.covers(c), covered, "{c}");
        }
    }

    /// Verifies: REQ-PDF-42. Technique: partition.
    /// Oracle: specification (ISO 32000-2 section 9.6.2.2: a `BaseFont`
    /// names a style after a comma or a hyphen).
    #[test]
    fn a_name_is_compared_by_its_letters_and_digits_and_its_family_before_its_style() {
        assert_eq!(key("Times New Roman"), "timesnewroman");
        assert_eq!(key("times-new-roman"), "timesnewroman");
        assert_eq!(family_part("Arial,Bold"), "arial");
        assert_eq!(family_part("Arial-BoldMT"), "arial");
        assert_eq!(family_part("Arial"), "arial");
    }

    /// Verifies: REQ-PDF-42. Technique: decision-table.
    /// Oracle: specification (PANOSE 2.0's serif styles, the `OS/2`
    /// table's IBM family classes).
    #[test]
    fn serifs_are_read_from_panose_then_the_family_class_then_the_name() {
        assert!(serif(&[2, 2, 5, 3, 0, 0, 0, 0, 0, 0], None, "Any"));
        assert!(!serif(
            &[2, 11, 5, 3, 0, 0, 0, 0, 0, 0],
            Some(0x0100),
            "Any Serif"
        ));
        assert!(serif(&[0; 10], Some(0x0105), "Any"));
        assert!(!serif(&[0; 10], Some(0x0800), "Any Serif"));
        assert!(serif(&[0; 10], Some(0), "Noto Serif CJK JP"));
        assert!(!serif(&[], None, "Noto Sans"));
        assert!(!serif(&[], None, "Liberation Sans Serif"));
    }

    /// Verifies: REQ-PDF-42. Technique: decision-table.
    /// Oracle: specification (the `OS/2` table's code page bits 17 to 20).
    #[test]
    fn a_han_face_s_region_is_its_family_s_suffix_or_its_one_code_page() {
        assert_eq!(region("Noto Sans CJK JP", None), Some(Script::Japanese));
        assert_eq!(region("Noto Serif CJK KR", Some(!0)), Some(Script::Korean));
        assert_eq!(
            region("Noto Sans CJK SC", None),
            Some(Script::ChineseSimplified)
        );
        assert_eq!(
            region("Noto Sans CJK HK", None),
            Some(Script::ChineseTraditional)
        );
        assert_eq!(
            region("Fallback", Some(1 << 20)),
            Some(Script::ChineseTraditional)
        );
        assert_eq!(region("Fallback", Some((1 << 17) | (1 << 18))), None);
        assert_eq!(region("Noto Sans", None), None);
    }

    /// Verifies: REQ-PDF-42. Technique: boundary.
    /// Oracle: specification (`usWeightClass` lies within 1 to 1000).
    #[test]
    fn a_weight_is_rounded_into_one_to_a_thousand() {
        assert_eq!(weight(400.4), 400);
        assert_eq!(weight(0.0), 1);
        assert_eq!(weight(5000.0), 1000);
        assert_eq!(weight(f32::NAN), 400);
    }
}
