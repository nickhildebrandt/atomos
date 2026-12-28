// SPDX-License-Identifier: Apache-2.0

//! The faces a font file holds, and what each may be used for, read as a
//! project hands one to an image (D-20261227-1526-29): a TrueType or
//! OpenType font, or a collection of them (`.ttc`, `.otc`), each face read
//! by the same reader as [`crate::read`] -- the one reader of TrueType and
//! OpenType decision 0254 names -- for its metrics, its family and style
//! by its `name` table, and its embedding right by its `OS/2` table's
//! `fsType` (OpenType 1.9.1, "OS/2 -- fsType").
//!
//! A face [`faces`] answers is one every program of an image can measure
//! and draw: the tables [`crate::read`] reads metrics from are there and
//! sound, its em within OpenType's bounds. A file that is not a font, a
//! face of a collection that does not read, or a face without a family or
//! an `OS/2` table -- whose embedding right nobody could name -- is
//! refused, naming the face. A web font's WOFF or WOFF2 is not read: it
//! is a compressed wrapping of such a file, to be unpacked first.
//!
//! ```
//! use atomos_font::{Face, Permission, faces};
//!
//! let held = faces(Face::SansRegular.program()).expect("a face skrifa reads");
//! assert_eq!(held.len(), 1);
//! assert_eq!(held[0].family, "Liberation Sans");
//! assert_eq!(held[0].style, "Regular");
//! assert_eq!(held[0].embedding.permission, Permission::Installable);
//! ```

use std::fmt;

use atomos_error::said;
use skrifa::MetadataProvider;
use skrifa::raw::{FileRef, FontRef, TableProvider};
use skrifa::string::StringId;

use crate::Malformed;

/// The most faces a file may hold: collections ship tens of them -- Noto
/// Sans CJK's ten, Source Han's ten -- and a count past this is a
/// collection's header that would have every face read again and again.
pub const MOST_FACES: u32 = 256;

/// The endings of a font file's name, in any case: a font's (`ttf`, `otf`)
/// and a collection's (`ttc`, `otc`). What every reader of a directory of
/// fonts atomos has takes for a font -- the PDF engine's index of the
/// machine's faces -- and what a project's font is named by, so that each
/// is one the index finds.
pub const EXTENSIONS: [&str; 4] = ["ttf", "otf", "ttc", "otc"];

/// Whether the file name `name` is a font file's: a name before a dot, and
/// one of [`EXTENSIONS`] after the last, in any case. A hidden file's name,
/// a dot first and nothing else before the ending, is none.
#[must_use]
pub fn is_font_file_name(name: &str) -> bool {
    name.rsplit_once('.').is_some_and(|(stem, extension)| {
        !stem.is_empty()
            && EXTENSIONS
                .iter()
                .any(|known| extension.eq_ignore_ascii_case(known))
    })
}

/// What a face may be used for beyond the screen of the machine that
/// holds it, as its maker states it in its `OS/2` table's `fsType`: the
/// usage permission of its bits 1 to 3 (bit 0 is reserved).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Permission {
    /// Installable embedding (no bit set): the face may be embedded in a
    /// document and installed from it on the machine that receives it.
    Installable,
    /// Restricted license embedding (bit 1): the face may not be embedded
    /// in a document at all.
    Restricted,
    /// Preview and print embedding (bit 2): the face may be embedded in a
    /// document that is opened read-only to be viewed or printed.
    PreviewAndPrint,
    /// Editable embedding (bit 3): the face may be embedded in a document
    /// that is opened to be edited, and its text changed.
    Editable,
}

impl Permission {
    /// Every permission, from the most restrictive to the least.
    pub const ALL: [Self; 4] = [
        Self::Restricted,
        Self::PreviewAndPrint,
        Self::Editable,
        Self::Installable,
    ];

    /// The permission bits 1 to 3 of `fs_type` state. Where more than one
    /// of bits 1 to 3 is set, which OpenType's version 3 and later forbid
    /// and older fonts did, the least restrictive of them stands, as the
    /// specification tells a program reading such a font.
    #[must_use]
    pub const fn of(fs_type: u16) -> Self {
        // Bit 0 is reserved and read by no one, as every reserved bit is.
        if fs_type & 0x0008 != 0 {
            Self::Editable
        } else if fs_type & 0x0004 != 0 {
            Self::PreviewAndPrint
        } else if fs_type & 0x0002 != 0 {
            Self::Restricted
        } else {
            Self::Installable
        }
    }

    /// The permission whose [`word`](Self::word) `word` is, if any.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|permission| permission.word() == word)
    }

    /// Its name in the words OpenType gives it, in lower case and joined by
    /// underscores, as a configuration and a bill of materials write it:
    /// `installable`, `restricted`, `preview_and_print`, `editable`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Installable => "installable",
            Self::Restricted => "restricted",
            Self::PreviewAndPrint => "preview_and_print",
            Self::Editable => "editable",
        }
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A face's embedding right: its usage permission and the two conditions
/// `fsType` may set on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Embedding {
    /// What a document may do with the face (bits 0 to 3).
    pub permission: Permission,
    /// Whether a document may embed only the face whole, never a subset of
    /// its glyphs (bit 8, "No subsetting").
    pub whole_only: bool,
    /// Whether a document may embed only the face's bitmaps, never its
    /// outlines (bit 9, "Bitmap embedding only").
    pub bitmaps_only: bool,
}

impl Embedding {
    /// The right `fs_type` states.
    #[must_use]
    pub const fn of(fs_type: u16) -> Self {
        Self {
            permission: Permission::of(fs_type),
            whole_only: fs_type & 0x0100 != 0,
            bitmaps_only: fs_type & 0x0200 != 0,
        }
    }
}

/// A face of a font file, as [`faces`] reads it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Held {
    /// Its family, as a program asks for it by name: the typographic
    /// family (`name` ID 16) where the face states one, its family (ID 1)
    /// otherwise; in English where the table has it, else as first stated.
    pub family: String,
    /// Its style within the family, the same way: the typographic
    /// subfamily (ID 17), or the subfamily (ID 2) -- `Regular`, `Bold
    /// Italic`; empty where the face states neither.
    pub style: String,
    /// Its embedding right.
    pub embedding: Embedding,
}

/// The faces of the font file `program`, in the order the file holds them:
/// one for a font, each of a collection's for a collection.
///
/// # Errors
///
/// [`Malformed`] where `program` is neither a TrueType or OpenType font nor
/// a collection of them, holds no face or more than [`MOST_FACES`], or
/// where a face is one [`crate::read`] refuses or lacks its family or its
/// `OS/2` table -- a collection's face named by its place in the
/// collection ([`Malformed::Face`]).
pub fn faces(program: &[u8]) -> Result<Vec<Held>, Malformed> {
    let file = FileRef::new(program).map_err(|error| Malformed::NoFont {
        reason: said(&error),
    })?;
    match file {
        FileRef::Font(font) => Ok(vec![held(&font)?]),
        FileRef::Collection(collection) => {
            let count = collection.len();
            if count == 0 || count > MOST_FACES {
                return Err(Malformed::Faces { count });
            }
            collection
                .iter()
                .zip(0_u32..)
                .map(|(font, index)| {
                    font.map_err(|error| Malformed::NoFont {
                        reason: said(&error),
                    })
                    .and_then(|font| held(&font))
                    .map_err(|why| Malformed::Face {
                        index,
                        why: Box::new(why),
                    })
                })
                .collect()
        }
    }
}

/// One face: its metrics read as [`crate::read`] reads them, then its
/// names and its embedding right.
fn held(font: &FontRef<'_>) -> Result<Held, Malformed> {
    crate::measured(font)?;
    let named = |ids: [StringId; 2]| {
        ids.into_iter().find_map(|id| {
            font.localized_strings(id)
                .english_or_first()
                .map(|name| name.to_string())
                .filter(|name| !name.trim().is_empty())
        })
    };
    let family = named([StringId::TYPOGRAPHIC_FAMILY_NAME, StringId::FAMILY_NAME])
        .ok_or(Malformed::Table { table: "name" })?;
    let style = named([
        StringId::TYPOGRAPHIC_SUBFAMILY_NAME,
        StringId::SUBFAMILY_NAME,
    ])
    .unwrap_or_default();
    let os2 = font.os2().map_err(|_| Malformed::Table { table: "OS/2" })?;
    Ok(Held {
        family,
        style,
        embedding: Embedding::of(os2.fs_type()),
    })
}

#[cfg(test)]
mod tests {
    use super::{Embedding, Permission, is_font_file_name};

    /// Verifies: REQ-IMAGE-358. Technique: partition, boundary. Oracle:
    /// specification (a name before the last dot, one of the four endings
    /// after it, in any case).
    #[test]
    fn a_font_file_s_name_ends_in_one_of_the_four_endings() {
        for name in ["A.ttf", "B.OTF", "C.Ttc", "D.otc", "a.b.ttf", ".a.ttf"] {
            assert!(is_font_file_name(name), "{name}");
        }
        for name in [
            "",
            "ttf",
            ".ttf",
            "A.",
            "A",
            "A.woff2",
            "A.ttf.txt",
            "A.pfb",
            "A-ttf",
        ] {
            assert!(!is_font_file_name(name), "{name}");
        }
    }

    /// Verifies: REQ-IMAGE-359. Technique: exhaustive. Oracle:
    /// specification (OpenType 1.9.1, OS/2 fsType).
    #[test]
    fn every_fs_type_reads_as_the_least_restrictive_permission_it_sets() {
        // The specification's bits of the usage permission, the least
        // restrictive first: the first one set decides; none, installable.
        let bits = [
            (3, Permission::Editable),
            (2, Permission::PreviewAndPrint),
            (1, Permission::Restricted),
        ];
        for fs_type in 0..=u16::MAX {
            let expected = bits
                .iter()
                .find(|(bit, _)| fs_type >> bit & 1 == 1)
                .map_or(Permission::Installable, |(_, permission)| *permission);
            let read = Embedding::of(fs_type);
            assert_eq!(read.permission, expected, "{fs_type:#06x}");
            assert_eq!(read.whole_only, fs_type & 0x100 != 0, "{fs_type:#06x}");
            assert_eq!(read.bitmaps_only, fs_type & 0x200 != 0, "{fs_type:#06x}");
        }
        // The four the specification names, each alone; the reserved bit 0
        // alone, which says nothing; and several set, the least restrictive.
        assert_eq!(
            [0x0, 0x2, 0x4, 0x8, 0x1, 0xE, 0x6, 0x3].map(|fs_type| Permission::of(fs_type).word()),
            [
                "installable",
                "restricted",
                "preview_and_print",
                "editable",
                "installable",
                "editable",
                "preview_and_print",
                "restricted"
            ]
        );
        assert_eq!(Permission::PreviewAndPrint.to_string(), "preview_and_print");
        for permission in Permission::ALL {
            assert_eq!(Permission::from_word(permission.word()), Some(permission));
        }
        assert_eq!(Permission::from_word("Installable"), None);
        assert_eq!(Permission::from_word(""), None);
        assert_eq!(
            Permission::ALL.map(Permission::word),
            ["restricted", "preview_and_print", "editable", "installable"]
        );
    }
}
