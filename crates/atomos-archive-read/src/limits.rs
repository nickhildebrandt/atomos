// SPDX-License-Identifier: Apache-2.0

//! Follows `rar-reader`: `src/limits.rs`; one set of bounds for every reader of
//! the crate, of which `memory` and `volumes` are rar-reader's.
//!
//! The bounds every reader of an archive is held to (roadmap M4.80: one
//! type for every reader, not one per reader): what an archive may make a
//! reader count, hold in memory and hand on, so that a small hostile file
//! cannot become a large demand -- an archive bomb, by its entries, its
//! names, its metadata, its expansion or its ratio.

/// What an archive may make its reader count, hold and hand on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most entries an archive may hold: a tar's members, a ZIP's
    /// central directory's records.
    pub entries: usize,
    /// The most bytes a name or a link's target may have; by default
    /// [`atomos_archive::name::NAME_BYTES`], the bound atomos's writers write
    /// within.
    pub name_bytes: usize,
    /// The most bytes one structure of metadata may have, read into
    /// memory whole: a pax header, a GNU long name, a sparse map, a ZIP's
    /// central directory.
    pub metadata_bytes: u64,
    /// The most bytes one entry's data may expand to.
    pub entry_bytes: u64,
    /// The most bytes every entry's data together may expand to.
    pub expanded_bytes: u64,
    /// The most bytes a compressed entry may expand to per byte it stores,
    /// whatever its method: a ZIP entry, a deflated one held to
    /// [`DEFLATE_RATIO`] besides, and a RAR entry, or a RAR solid stream
    /// as a whole, by the bytes its volumes hold of it. bzip2, LZMA,
    /// Zstandard and RAR's LZSS and PPMd expand further than deflate can,
    /// so the default -- deflate's -- refuses such an entry that does; a
    /// caller that reads them raises it and holds the expansion by
    /// [`Limits::entry_bytes`] and [`Limits::expanded_bytes`].
    pub ratio: u64,
    /// The most bytes a decoder may hold at once for one entry: a RAR
    /// archive's dictionary -- RAR 5 states its own, up to 4 GiB -- its
    /// filters' blocks, or its PPMd model, which RAR 4 sizes up to 256 MiB.
    pub memory: u64,
    /// The most volumes a set may span: a multi-volume RAR archive's.
    pub volumes: usize,
}

impl Limits {
    /// Whether `bytes` of a name or a link's target are within the bound.
    #[must_use]
    pub fn holds_name(&self, bytes: &[u8]) -> bool {
        bytes.len() <= self.name_bytes
    }
}

/// The most deflate expands: 258 bytes from a code of a bit, 1032 from a
/// byte (RFC 1951's longest match by its shortest code). No deflated stream
/// expands further, so a ZIP entry that says it does is a lie, whatever
/// [`Limits::ratio`] allows.
pub const DEFLATE_RATIO: u64 = 1032;

impl Default for Limits {
    /// A million entries; names as long as Linux's `PATH_MAX`, the one
    /// bound every member's name is read within and atomos's writers write
    /// within ([`atomos_archive::name::NAME_BYTES`]); metadata of sixteen
    /// mebibytes, which a central directory of two hundred thousand short
    /// names fills; an entry, and the archive, of a tebibyte; deflate's own
    /// ratio, for every method; 320 mebibytes for a decoder, which hold RAR
    /// 4's largest PPMd model with its window and filters, and RAR 5's
    /// dictionaries up to 256 MiB -- eight times the 32 MiB WinRAR writes by
    /// default; and a thousand volumes, RAR's old names `.r00` to `.z99`
    /// among them.
    fn default() -> Self {
        Self {
            entries: 1_000_000,
            name_bytes: atomos_archive::name::NAME_BYTES,
            metadata_bytes: 16 << 20,
            entry_bytes: 1 << 40,
            expanded_bytes: 1 << 40,
            ratio: DEFLATE_RATIO,
            memory: 320 << 20,
            volumes: 1000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DEFLATE_RATIO, Limits};

    #[test]
    fn a_name_is_held_to_its_bound_and_no_further() {
        let limits = Limits {
            name_bytes: 3,
            ..Limits::default()
        };
        assert!(limits.holds_name(b"abc"));
        assert!(!limits.holds_name(b"abcd"));
    }

    #[test]
    fn the_default_ratio_is_deflate_s_own() {
        assert_eq!(Limits::default().ratio, DEFLATE_RATIO);
        assert_eq!(
            Limits::default().name_bytes,
            atomos_archive::name::NAME_BYTES
        );
    }
}
