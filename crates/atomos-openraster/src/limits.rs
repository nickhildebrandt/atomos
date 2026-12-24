// SPDX-License-Identifier: Apache-2.0

//! The bounds a project file is read under, each with its reason: what a
//! small hostile file may make its reader count, hold and decode. A
//! project is read in the sandboxed helper, whose memory is bounded too
//! (`RLIMIT_AS`); these bounds refuse a file by name before that bound
//! ends the process without one.

use atomos_archive_read::limits::{DEFLATE_RATIO, Limits as Archive};

/// What a project file may make its reader count, hold and decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most layers and groups its stack may hold together. 2,000:
    /// Krita's and GIMP's documents of a working artist stay in the low
    /// hundreds, and a stack of more is a list nobody scrolls; each costs
    /// its reader a decoded picture.
    pub layers: usize,
    /// How deep its documents' elements may nest: 64. A group in a group
    /// in a group 60 deep is no document a person makes, and a reader's
    /// recursion over the tree is bounded by it.
    pub depth: usize,
    /// The most pixels a side of a picture -- the canvas, a layer, its
    /// mask, the composite -- may have: 65,535, what every decoder the
    /// helper uses and GTK's textures take.
    pub side: u32,
    /// The most bytes every picture of the project together may decode
    /// to, as [`crate::png::Header::decoded_bytes`] counts it: 4 GiB by
    /// default, sixteen layers of a 64-megapixel photograph. The helper
    /// sets its own from its memory budget.
    pub pixel_bytes: u64,
    /// The most bytes a document -- the layer stack, a drawing -- may
    /// have: 8 MiB. A stack of 2,000 layers takes about half a megabyte,
    /// and a drawing of the longest pen strokes a few. It bounds what a
    /// deflated document expands to as well: its size is held before it
    /// is expanded, and the ZIP reader holds the expansion to it.
    pub document_bytes: usize,
    /// The most bytes all documents together -- the stack and every
    /// drawing -- may have: 32 MiB, the stack of the most layers and the
    /// drawings of a busy project many times over. What the drawings are
    /// read into is bounded by [`Limits::figures`], not by their bytes.
    pub documents_bytes: usize,
    /// The most figures, path segments and lines of text all drawings
    /// together may hold: 1,000,000. A busy drawing holds a few thousand,
    /// and a pen's longest stroke, smoothed, a few hundred segments. Each
    /// costs its reader at most some 350 bytes, a vector's spare room
    /// counted, so that every drawing of a project costs under 400 MB.
    pub figures: usize,
    /// The most bytes one entry -- a layer's PNG, its original -- may
    /// expand to: 2 GiB, a 16-bit layer at the largest side that still
    /// compresses.
    pub entry_bytes: u64,
    /// The most bytes all entries together may expand to: 8 GiB, the
    /// pixels' budget twice over, since a layer's original and its
    /// rendered pixels are both kept.
    pub expanded_bytes: u64,
    /// The most entries the archive may hold: 10,000, four files a layer
    /// -- its pixels, its original, its mask and its drawing -- for the
    /// most layers, and the four of the file itself.
    pub entries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            layers: 2_000,
            depth: 64,
            side: 65_535,
            pixel_bytes: 4 << 30,
            document_bytes: 8 << 20,
            documents_bytes: 32 << 20,
            figures: 1_000_000,
            entry_bytes: 2 << 30,
            expanded_bytes: 8 << 30,
            entries: 10_000,
        }
    }
}

impl Limits {
    /// The bounds the ZIP reader holds the archive to: the entries, a
    /// name of a kibibyte -- `data/` and a layer's name of a few dozen are
    /// what any writer writes -- a central directory of 4 MiB, which ten
    /// thousand such names fill, each entry's expansion and all of
    /// theirs, and deflate's own ratio, which is all a ratio bounds that
    /// the sizes do not; a decoder's memory and a set's volumes, which a
    /// ZIP reader has none of, as the reader's own.
    #[must_use]
    pub fn archive(&self) -> Archive {
        Archive {
            entries: self.entries,
            name_bytes: 1024,
            metadata_bytes: 4 << 20,
            entry_bytes: self.entry_bytes,
            expanded_bytes: self.expanded_bytes,
            ratio: DEFLATE_RATIO,
            ..Archive::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_archive_read::limits::DEFLATE_RATIO;

    use super::Limits;

    #[test]
    fn the_archive_is_held_to_the_project_s_bounds_and_deflate_s_ratio() {
        let limits = Limits {
            entries: 7,
            entry_bytes: 11,
            expanded_bytes: 13,
            ..Limits::default()
        };
        let archive = limits.archive();
        assert_eq!(
            (archive.entries, archive.entry_bytes, archive.expanded_bytes),
            (7, 11, 13)
        );
        assert_eq!(archive.ratio, DEFLATE_RATIO);
        assert_eq!(archive.name_bytes, 1024);
        assert_eq!(archive.metadata_bytes, 4 << 20);
    }

    #[test]
    fn the_default_bounds_are_the_stated_ones() {
        let limits = Limits::default();
        assert_eq!(
            (limits.layers, limits.depth, limits.side),
            (2_000, 64, 65_535)
        );
        assert_eq!(
            (limits.document_bytes, limits.documents_bytes),
            (8 << 20, 32 << 20)
        );
        assert_eq!(limits.figures, 1_000_000);
        assert_eq!(limits.entries, 10_000);
        assert_eq!(
            (
                limits.pixel_bytes,
                limits.entry_bytes,
                limits.expanded_bytes
            ),
            (4 << 30, 2 << 30, 8 << 30)
        );
    }
}
