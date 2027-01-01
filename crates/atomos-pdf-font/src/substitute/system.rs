// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The machine's fonts: the font index the image builder wrote of them
//! (`atomos-font-index`, decision 0393 point 9), and the choice of one face
//! for a request.

use std::cmp::Reverse;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use atomos_font_index::{Face as Known, Slant};

use crate::substitute::{Face, Request, Script};

/// The most bytes of an index read: an index of 2,000 faces and their
/// coverage takes under a megabyte (measured 2026-12-30), a machine's
/// faces far fewer.
pub const MOST_INDEX_BYTES: u64 = 64 * 1024 * 1024;

/// The most candidates whose coverage is weighed for characters a request
/// needs, beyond its script.
const MOST_TRIES: usize = 16;

/// The faces of the machine, as its font index says them: shared by every
/// document of the process.
///
/// [`SystemFonts::read`] keeps only the index's path; the index is read
/// the first time a choice is asked for, so that a document whose fonts
/// are all embedded never reads it. The index holds each face's facts and
/// coverage, so a choice reads no font file. The bytes of a chosen face
/// are none of the index's: the document that draws from the face reads
/// them into its own store, against its own budget.
pub struct SystemFonts {
    path: Option<PathBuf>,
    index: OnceLock<Index>,
}

/// Why the machine's index gave no faces.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The file could not be opened or read.
    #[error("the font index {} cannot be read", path.display())]
    Read {
        /// The index's path.
        path: PathBuf,
        /// What the read answered.
        #[source]
        cause: std::io::Error,
    },
    /// The file is longer than [`MOST_INDEX_BYTES`].
    #[error("the font index {} is longer than {most} bytes", path.display(), most = MOST_INDEX_BYTES)]
    TooLong {
        /// The index's path.
        path: PathBuf,
    },
    /// The file is no index of the version read.
    #[error("the font index {} is refused", path.display())]
    Refused {
        /// The index's path.
        path: PathBuf,
        /// Where and why the reader refused it.
        #[source]
        cause: atomos_font_index::Error,
    },
}

/// What the index gave: its faces with what a choice weighs of each, in
/// the index's order, or why it gave none.
#[derive(Debug, Default)]
struct Index {
    faces: Vec<Facts>,
    unread: Option<Unread>,
}

/// A face of the index and what the choice weighs of it.
#[derive(Debug)]
struct Facts {
    known: Known,
    /// Every name a document may call the face by, as [`key`]s: its
    /// family and every other name the index holds of it.
    names: Vec<String>,
    serif: bool,
    scripts: Vec<Script>,
    region: Option<Script>,
}

impl Facts {
    /// What the choice weighs of `known`.
    fn of(known: Known) -> Self {
        let names = std::iter::once(&known.family)
            .chain(&known.names)
            .map(|name| key(name))
            .filter(|name| !name.is_empty())
            .collect();
        let scripts = Script::ALL
            .into_iter()
            .filter(|script| {
                script
                    .samples()
                    .iter()
                    .all(|sample| known.coverage.covers(*sample))
            })
            .collect();
        Self {
            names,
            serif: known.serif(),
            scripts,
            region: region(&known.family, known.code_pages),
            known,
        }
    }

    /// Whether the face slants, italic or oblique.
    fn italic(&self) -> bool {
        self.known.slant != Slant::Upright
    }
}

impl SystemFonts {
    /// The faces the font index at `path` holds (on the image,
    /// [`atomos_font_index::PATH`]), read when a choice is first asked for.
    ///
    /// An index that cannot be read, is longer than [`MOST_INDEX_BYTES`]
    /// or is refused gives no faces, and [`Self::unread`] says why.
    #[must_use]
    pub fn read(path: &Path) -> Self {
        Self {
            path: Some(path.to_path_buf()),
            index: OnceLock::new(),
        }
    }

    /// No faces at all: every font a document does not embed is drawn
    /// from the standard 14.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            path: None,
            index: OnceLock::new(),
        }
    }

    /// The number of faces the index holds.
    #[must_use]
    pub fn faces(&self) -> usize {
        self.index().faces.len()
    }

    /// Why the index gave no faces; `None` where it was read, or where
    /// there is none to read ([`Self::empty`]).
    #[must_use]
    pub fn unread(&self) -> Option<&Unread> {
        self.index().unread.as_ref()
    }

    /// The face that best draws what `request` asks for, among those that
    /// cover its script; `None` where none does.
    ///
    /// The best is decided in this order: a face a name of the request
    /// names; for the Han scripts, a face of the request's region; a face
    /// of the request's class, monospace first, then serif; the weight
    /// nearest the request's; the request's posture. Faces alike in all of
    /// that are taken in the index's order, that of their paths, so the
    /// same index always gives the same face.
    #[must_use]
    pub fn find(&self, request: &Request) -> Option<Face> {
        self.find_covering(request, &[])
    }

    /// As [`Self::find`], but among the best sixteen candidates
    /// the first whose map covers every one of `characters` (the letters
    /// of the text beyond the script's samples: a Polish `l` with a stroke
    /// in a Latin font); where none does, the best face of any script that
    /// covers them all (a Bengali text whose font names no script the
    /// samples know); else the candidate that covers the most of them. The
    /// coverage is the index's: no file is read.
    #[must_use]
    pub fn find_covering(&self, request: &Request, characters: &[char]) -> Option<Face> {
        let wanted: Vec<(String, String)> = request
            .names
            .iter()
            .map(|name| (key(name), family_part(name)))
            .filter(|(name, _)| !name.is_empty())
            .collect();
        let count = |facts: &Facts| {
            characters
                .iter()
                .filter(|c| facts.known.coverage.covers(**c))
                .count()
        };
        let mut best: Option<(usize, usize, &Facts)> = None;
        let of_script = self.ranked(request, &wanted, |facts| {
            facts.scripts.contains(&request.script)
        });
        for (place, facts) in of_script.into_iter().take(MOST_TRIES) {
            let covered = count(facts);
            if covered == characters.len() {
                return Some(face(place, facts));
            }
            if best.is_none_or(|(most, _, _)| covered > most) {
                best = Some((covered, place, facts));
            }
        }
        if !characters.is_empty()
            && let Some((place, facts)) = self
                .ranked(request, &wanted, |facts| count(facts) == characters.len())
                .into_iter()
                .next()
        {
            return Some(face(place, facts));
        }
        best.map(|(_, place, facts)| face(place, facts))
    }

    /// The faces `keep` keeps, each with its place in the index, in the
    /// order of their [`rank`] for `request`.
    fn ranked(
        &self,
        request: &Request,
        wanted: &[(String, String)],
        keep: impl Fn(&Facts) -> bool,
    ) -> Vec<(usize, &Facts)> {
        let mut kept: Vec<(usize, &Facts)> = self
            .index()
            .faces
            .iter()
            .enumerate()
            .filter(|(_, facts)| keep(facts))
            .collect();
        kept.sort_by_key(|(_, facts)| rank(facts, request, wanted));
        kept
    }

    /// The index, read on its first use.
    fn index(&self) -> &Index {
        self.index.get_or_init(|| {
            self.path
                .as_deref()
                .map_or_else(Index::default, Index::read)
        })
    }
}

impl fmt::Debug for SystemFonts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemFonts")
            .field("path", &self.path)
            .field("index", &self.index.get())
            .finish()
    }
}

/// The face `facts` describes, the `place`th of the index.
fn face(place: usize, facts: &Facts) -> Face {
    Face {
        path: PathBuf::from(&facts.known.path),
        index: facts.known.index,
        family: facts.known.family.clone(),
        weight: facts.known.weight,
        italic: facts.italic(),
        place,
    }
}

impl Index {
    /// The faces of the index at `path`.
    fn read(path: &Path) -> Self {
        match Self::bytes(path).and_then(|bytes| {
            atomos_font_index::read(&bytes)
                .map(|view| {
                    view.faces()
                        .iter()
                        .map(|face| Facts::of(face.face()))
                        .collect::<Vec<_>>()
                })
                .map_err(|cause| Unread::Refused {
                    path: path.to_path_buf(),
                    cause,
                })
        }) {
            Ok(faces) => Self {
                faces,
                unread: None,
            },
            Err(unread) => Self {
                faces: Vec::new(),
                unread: Some(unread),
            },
        }
    }

    /// The bytes of the index at `path`, at most [`MOST_INDEX_BYTES`].
    fn bytes(path: &Path) -> Result<Vec<u8>, Unread> {
        let failed = |cause| Unread::Read {
            path: path.to_path_buf(),
            cause,
        };
        let mut bytes = Vec::new();
        File::open(path)
            .and_then(|file| {
                file.take(MOST_INDEX_BYTES.saturating_add(1))
                    .read_to_end(&mut bytes)
            })
            .map_err(failed)?;
        if u64::try_from(bytes.len()).is_ok_and(|length| length > MOST_INDEX_BYTES) {
            return Err(Unread::TooLong {
                path: path.to_path_buf(),
            });
        }
        Ok(bytes)
    }
}

/// The region a Han face is made for: by the suffix its family ends in, as
/// Noto's and Source Han's CJK families name it (`JP`, `KR`, `SC`, `TC`,
/// `HK`), else by its `OS/2` code pages where exactly one of the four
/// regions' is set (bits 17 JIS, 18 Chinese simplified, 19 Korean
/// Wansung, 20 Chinese traditional).
fn region(family: &str, code_pages: u64) -> Option<Script> {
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
        .filter(|(bit, _)| code_pages & (1 << bit) != 0)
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
    let weight = facts.known.weight;
    let heavier = weight > request.weight;
    (
        !named,
        region,
        facts.known.fixed_pitch != request.monospace,
        facts.serif != request.serif,
        weight.abs_diff(request.weight),
        Reverse(heavier == (request.weight > 500)),
        facts.italic() != request.italic,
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
    use crate::substitute::Script;
    use crate::substitute::system::{family_part, key, region};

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
    /// Oracle: specification (the `OS/2` table's code page bits 17 to 20).
    #[test]
    fn a_han_face_s_region_is_its_family_s_suffix_or_its_one_code_page() {
        assert_eq!(region("Noto Sans CJK JP", 0), Some(Script::Japanese));
        assert_eq!(region("Noto Serif CJK KR", !0), Some(Script::Korean));
        assert_eq!(
            region("Noto Sans CJK SC", 0),
            Some(Script::ChineseSimplified)
        );
        assert_eq!(
            region("Noto Sans CJK HK", 0),
            Some(Script::ChineseTraditional)
        );
        assert_eq!(
            region("Fallback", 1 << 20),
            Some(Script::ChineseTraditional)
        );
        assert_eq!(region("Fallback", (1 << 17) | (1 << 18)), None);
        assert_eq!(region("Noto Sans", 0), None);
    }
}
