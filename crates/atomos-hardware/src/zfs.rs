// SPDX-License-Identifier: Apache-2.0

//! OpenZFS's adaptive replacement cache, the ARC, as its own statistics say
//! it: `/proc/spl/kstat/zfs/arcstats`, a named kstat of OpenZFS's SPL -- a
//! line of the kstat's header, a line naming the columns (`name type
//! data`), then a line a statistic, its name, its type and its value apart
//! by blanks (OpenZFS 2.4.5, `module/os/linux/spl/spl-kstat.c`,
//! `kstat_seq_show_headers` and `kstat_seq_show_named`).
//!
//! The one reader of the file in atomos: the test daemon's `arc-limits`
//! holds the cache's bounds to what the image gave it by [`statistic`], and
//! the memory's account ([`crate::usage`]) counts what the cache would give
//! back to programs as the page cache is counted ([`Arc::shrinkable`]).
//! The file is every reader's (mode 0444): a person's program reads it as
//! root's does.

use std::path::Path;

use crate::inventory::{Unread, malformed};

/// Where OpenZFS says what its cache holds and may hold, under the root.
pub const ARCSTATS: &str = "proc/spl/kstat/zfs/arcstats";

/// The cache's size and bounds, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arc {
    /// What it holds now (`size`).
    pub size: u64,
    /// The least it shrinks to when the kernel asks memory of it
    /// (`c_min`).
    pub least: u64,
    /// The most it grows to (`c_max`).
    pub most: u64,
    /// What of it the kernel's slab caches hold, which the kernel counts
    /// as its own (`SUnreclaim`): its buffers' headers, its data buffers'
    /// own (`dbuf`), its dnodes and their bonus buffers ([`SLAB`]). Its
    /// data and metadata are pages of their own, which no counter of the
    /// kernel's names (OpenZFS 2.4.5, `module/os/linux/zfs/abd_os.c`).
    pub slab: u64,
}

/// The statistics that say what of the cache the slab caches hold: the
/// SPL's kmem caches, which the kernel's slab backs.
pub const SLAB: [&str; 5] = [
    "hdr_size",
    "l2_hdr_size",
    "dbuf_size",
    "dnode_size",
    "bonus_size",
];

impl Arc {
    /// What the cache gives back when programs need the memory: what it
    /// holds above its least, nought where it holds no more. The kernel's
    /// `MemAvailable` does not count it, as it counts the page cache, so a
    /// machine with a pool would read as full; htop 3.2.1 counts it so
    /// (`linux/LinuxProcessTable.c`, "shrinkable ARC").
    #[must_use]
    pub const fn shrinkable(self) -> u64 {
        self.size.saturating_sub(self.least)
    }

    /// What of the cache given back ([`Arc::shrinkable`]) the kernel
    /// counts as its own: the given back's share of the slab's, as the
    /// slab holds the cache's share ([`Arc::slab`]) -- a buffer given back
    /// takes its header with it.
    #[must_use]
    pub fn shrinkable_in_slab(self) -> u64 {
        if self.size == 0 {
            return 0;
        }
        let share = u128::from(self.shrinkable()) * u128::from(self.slab.min(self.size))
            / u128::from(self.size);
        u64::try_from(share).unwrap_or(u64::MAX)
    }
}

/// The value of `name` among OpenZFS's kernel statistics `statistics`: a
/// line of its name, its type and its value, apart by blanks, and nothing
/// after them.
#[must_use]
pub fn statistic(statistics: &str, name: &str) -> Option<u64> {
    statistics.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        match (fields.next(), fields.next(), fields.next(), fields.next()) {
            (Some(said), Some(_), Some(value), None) if said == name => value.parse().ok(),
            _ => None,
        }
    })
}

/// The cache `statistics` says: none where it says no `size`, `c_min` or
/// `c_max` as one whole number. A statistic of [`SLAB`] it does not say is
/// nought.
#[must_use]
pub fn read(statistics: &str) -> Option<Arc> {
    Some(Arc {
        size: statistic(statistics, "size")?,
        least: statistic(statistics, "c_min")?,
        most: statistic(statistics, "c_max")?,
        slab: SLAB
            .iter()
            .filter_map(|name| statistic(statistics, name))
            .fold(0, u64::saturating_add),
    })
}

/// The cache of the machine whose root is `root`: none where it has none
/// -- OpenZFS not loaded, no file.
///
/// # Errors
///
/// [`Unread`] where the file is there and cannot be read, or does not say
/// the cache's size and bounds.
pub fn of(root: &Path) -> Result<Option<Arc>, Unread> {
    let path = root.join(ARCSTATS);
    let Some(bytes) = crate::inventory::bytes(&path)? else {
        return Ok(None);
    };
    let said = String::from_utf8_lossy(&bytes);
    read(&said).map(Some).ok_or_else(|| malformed(&path, &said))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::{ARCSTATS, Arc, SLAB, of, read, statistic};

    /// OpenZFS's statistics as `kstat` writes them, abridged: the header,
    /// the columns' names, and the lines around the three read.
    const ARCSTATS_TEXT: &str = "13 1 0x01 147 39984 3316307203 57393842129\n\
                                 name                            type data\n\
                                 hits                            4    1873\n\
                                 c                               4    1073741824\n\
                                 c_min                           4    1015468544\n\
                                 c_max                           4    16247356416\n\
                                 size                            4    3221225472\n\
                                 hdr_size                        4    52428800\n\
                                 dbuf_size                       4    104857600\n\
                                 dnode_size                      4    209715200\n\
                                 bonus_size                      4    52428800\n";

    /// Verifies: M22.828. Technique: partition. Oracle: specification.
    /// The kstat's named lines read by name, in the form OpenZFS 2.4.5's
    /// `kstat_seq_show_named` writes.
    #[test]
    fn the_cache_is_its_size_and_bounds_by_their_names() {
        assert_eq!(
            read(ARCSTATS_TEXT),
            Some(Arc {
                size: 3_221_225_472,
                least: 1_015_468_544,
                most: 16_247_356_416,
                slab: 400 << 20,
            })
        );
        // `c` is a line of its own, never `c_min`'s or `c_max`'s start.
        assert_eq!(statistic(ARCSTATS_TEXT, "c"), Some(1_073_741_824));
        // A line with more than three fields, or a value no number, says
        // nothing; nor does the header.
        assert_eq!(statistic("size 4 1 2\n", "size"), None);
        assert_eq!(statistic("size 4 many\n", "size"), None);
        assert_eq!(statistic(ARCSTATS_TEXT, "name"), None);
        for missing in ["size", "c_min", "c_max"] {
            let without: String = ARCSTATS_TEXT
                .lines()
                .filter(|line| !line.starts_with(&format!("{missing} ")))
                .flat_map(|line| [line, "\n"])
                .collect();
            assert_eq!(read(&without), None, "{missing}");
        }
    }

    /// Verifies: M22.828. Technique: boundary. Oracle: specification.
    /// What the cache gives back is what it holds above its least, as
    /// htop 3.2.1 counts the shrinkable ARC.
    #[test]
    fn the_cache_gives_back_what_it_holds_above_its_least() {
        let arc = |size, least| Arc {
            size,
            least,
            most: u64::MAX,
            slab: size / 4,
        };
        assert_eq!(arc(3 << 30, 1 << 30).shrinkable(), 2 << 30);
        assert_eq!(arc(1 << 30, 1 << 30).shrinkable(), 0);
        // Below its least -- a cache still filling after the start --
        // nothing is given back.
        assert_eq!(arc(1 << 20, 1 << 30).shrinkable(), 0);
        // Of what it gives back, its slab's share: a quarter of 2 GiB.
        assert_eq!(arc(4 << 30, 2 << 30).shrinkable_in_slab(), 512 << 20);
        assert_eq!(arc(1 << 30, 1 << 30).shrinkable_in_slab(), 0);
        // An empty cache gives back nothing; a slab said beyond the cache
        // is the whole of what it gives back.
        assert_eq!(arc(0, 0).shrinkable_in_slab(), 0);
        let beyond = Arc {
            slab: u64::MAX,
            ..arc(4 << 30, 1 << 30)
        };
        assert_eq!(beyond.shrinkable_in_slab(), 3 << 30);
    }

    /// Verifies: M22.828. Technique: partition. Oracle: specification.
    /// A machine without OpenZFS has no cache, and one whose file says no
    /// cache is said with the file.
    #[test]
    fn a_machine_without_the_file_has_no_cache_and_a_file_without_one_is_said() {
        let root = tempfile::tempdir().expect("a directory");
        assert_eq!(of(root.path()).expect("no file is no cache"), None);
        let path = root.path().join(ARCSTATS);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(&path, ARCSTATS_TEXT).expect("written");
        assert_eq!(
            of(root.path()).expect("a cache").map(Arc::shrinkable),
            Some(3_221_225_472 - 1_015_468_544)
        );
        std::fs::write(&path, "name type data\n").expect("written");
        let error = of(root.path()).expect_err("no cache said");
        assert!(
            atomos_error::said(&error).contains("arcstats"),
            "{}",
            atomos_error::said(&error)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: M22.828. Technique: property. Oracle: relation.
        /// Any text is read or refused, never a panic; the size and bounds
        /// read back from any lines that say them, whatever else is around,
        /// and the slab's lines summed; what is given back of the slab is
        /// never more than what is given back.
        #[test]
        fn any_statistics_read_or_are_refused(
            text in "\\PC{0,200}",
            size: u64,
            least: u64,
            most: u64,
            slab in proptest::collection::vec(0_u64..=u64::MAX / 8, 5),
        ) {
            let _ = read(&text);
            let lines = SLAB.iter().zip(&slab).fold(String::new(), |mut lines, (name, value)| {
                writeln!(lines, "{name} 4 {value}").expect("written to a string");
                lines
            });
            let written = format!(
                "1 1 0x01\nname type data\nsize 4 {size}\nc_min 4 {least}\n{lines}c_max 4 {most}\n"
            );
            let arc = Arc { size, least, most, slab: slab.iter().sum() };
            prop_assert_eq!(read(&written), Some(arc));
            prop_assert!(arc.shrinkable_in_slab() <= arc.shrinkable());
        }
    }
}
