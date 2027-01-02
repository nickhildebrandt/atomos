// SPDX-License-Identifier: Apache-2.0

//! The bounds a project file is read under, each with its reason: what a
//! small hostile file may make its reader count, hold and decode.
//!
//! **One figure bounds what the reading holds** ([`Limits::memory_bytes`]),
//! set by its caller from what it has: the helper that reads a project
//! gives it its address space (`RLIMIT_AS`, decision 0247) less its own
//! frames. Charged to it, each before it is held: the file, from which
//! every stored entry is borrowed; every entry expanded -- a deflated
//! picture, original or document -- at the size its directory names,
//! which its data is held to; and every picture's pixels as a decoder will
//! hold them ([`crate::png::Header::decoded_bytes`]). What one entry, and
//! what every entry together, may expand to is that figure too
//! ([`Limits::archive`]): an archive that says it holds more than its
//! reading may hold is refused before any of it is read. So the file is
//! refused by name, at the first entry or picture that would pass the
//! figure, before the address space's bound ends the helper without a
//! word. A picture is judged by its header first, whatever is left of the
//! figure: it may be no larger than atomos reads a picture of that header
//! to ([`crate::png::Header::file_bytes`]).
//!
//! The reading's own frame lies beside the figure, bounded by the other
//! limits: the central directory of 4 MiB, the entries' names, the
//! documents read into their trees -- at most [`Limits::documents_bytes`]
//! of text, and [`Limits::figures`] figures of some 350 bytes -- and the
//! one decoder's state of an entry being inflated.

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
    /// The most bytes reading the project may hold: its file, every entry
    /// it expands, and every picture decoded -- the one figure of the
    /// module's paragraph, its caller's to set ([`Limits::new`]).
    pub memory_bytes: u64,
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
    /// The most entries the archive may hold: 10,000, four files a layer
    /// -- its pixels, its original, its mask and its drawing -- for the
    /// most layers, and the four of the file itself.
    pub entries: usize,
}

impl Limits {
    /// The bounds of a reading that may hold `memory_bytes`, every other
    /// at the figure its field says: there is no default, since only the
    /// caller knows what it has.
    #[must_use]
    pub const fn new(memory_bytes: u64) -> Self {
        Self {
            layers: 2_000,
            depth: 64,
            side: 65_535,
            memory_bytes,
            document_bytes: 8 << 20,
            documents_bytes: 32 << 20,
            figures: 1_000_000,
            entries: 10_000,
        }
    }

    /// The bounds the ZIP reader holds the archive to: the entries, a
    /// name of a kibibyte -- `data/` and a layer's name of a few dozen are
    /// what any writer writes -- a central directory of 4 MiB, which ten
    /// thousand such names fill; what one entry, and what every entry
    /// together, may expand to, [`Limits::memory_bytes`] each, since the
    /// stored ones lie in the file and the deflated ones are expanded, all
    /// of it held; and deflate's own ratio, which is all a ratio bounds
    /// that the sizes do not. A decoder's memory and a set's volumes,
    /// which a ZIP reader has none of, are the reader's own.
    #[must_use]
    pub fn archive(&self) -> Archive {
        Archive {
            entries: self.entries,
            name_bytes: 1024,
            metadata_bytes: 4 << 20,
            entry_bytes: self.memory_bytes,
            expanded_bytes: self.memory_bytes,
            ratio: DEFLATE_RATIO,
            ..Archive::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_archive_read::limits::DEFLATE_RATIO;

    use super::Limits;

    /// Verifies: REQ-FORMAT-71. Technique: partition. Oracle: specification.
    #[test]
    fn the_archive_is_held_to_the_project_s_bounds_and_deflate_s_ratio() {
        let limits = Limits {
            entries: 7,
            ..Limits::new(11)
        };
        let archive = limits.archive();
        assert_eq!(
            (archive.entries, archive.entry_bytes, archive.expanded_bytes),
            (7, 11, 11)
        );
        assert_eq!(archive.ratio, DEFLATE_RATIO);
        assert_eq!(archive.name_bytes, 1024);
        assert_eq!(archive.metadata_bytes, 4 << 20);
    }

    /// Verifies: REQ-FORMAT-71. Technique: partition. Oracle: specification.
    #[test]
    fn the_bounds_beside_the_figure_are_the_stated_ones() {
        let limits = Limits::new(5 << 30);
        assert_eq!(limits.memory_bytes, 5 << 30);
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
    }
}
