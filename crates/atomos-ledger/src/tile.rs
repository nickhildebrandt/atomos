// SPDX-License-Identifier: Apache-2.0

//! A tile's address and its hashes, as C2SP's tlog-tiles has them
//! (<https://c2sp.org/tlog-tiles>): the tree stored as tiles of 256
//! consecutive hashes, a tile at level `L` holding the hashes of the
//! perfect subtrees of `256^L` leaves -- at level 0 the leaves' own hashes
//! -- and the entries beside them in bundles addressed alike.
//!
//! A tile is named `tile/<L>/<N>`, an entry bundle `tile/entries/<N>`; `N`
//! in groups of three digits, every group but the last behind an `x`; a
//! tile not yet full -- the rightmost of each level -- with `.p/<W>` and
//! its width. A full tile never changes once written and a partial one is
//! the prefix of every tile that follows it at its index, so every name is
//! one content for ever: what makes the store's keys write-once.

use std::str::FromStr;

use crate::{
    decimal,
    hash::{Hash, SIZE},
};

/// How many hashes a full tile holds, and entries a full bundle: `2^8`.
pub const WIDTH: u64 = 256;

/// How many levels of the tree one tile spans.
pub const HEIGHT: u32 = 8;

/// The highest level a tile may have (tlog-tiles: 0 to 63).
pub const LEVELS: u8 = 63;

/// The most groups of an index's path before its last three digits, each
/// behind an `x`: an index of 64 bits has twenty digits, seven groups.
pub const GROUPS: usize = 6;

/// What a tile holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// Hashes, at this level: 0 for the leaves' own.
    Hashes(u8),
    /// The entries themselves, each behind its length.
    Entries,
}

impl Level {
    /// The level of the tree its positions count at: the entries' as the
    /// leaves'.
    #[must_use]
    pub fn height(self) -> u32 {
        match self {
            Self::Hashes(level) => u32::from(level) * HEIGHT,
            Self::Entries => 0,
        }
    }

    /// The directory its tiles lie below: `tile/<L>` or `tile/entries`.
    #[must_use]
    pub fn directory(self) -> String {
        match self {
            Self::Hashes(level) => format!("tile/{level}"),
            Self::Entries => "tile/entries".to_owned(),
        }
    }

    /// How many positions this level holds in a tree of `size` leaves:
    /// `floor(size / 256^L)`.
    #[must_use]
    pub fn positions(self, size: u64) -> u64 {
        size.checked_shr(self.height()).unwrap_or(0)
    }
}

/// A tile's address: its level, its index within the level and its width,
/// 256 for a full tile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tile {
    /// What it holds.
    pub level: Level,
    /// Its index within its level.
    pub index: u64,
    /// How many hashes or entries it holds: 1 to 256.
    pub width: u16,
}

impl Tile {
    /// The tile at `level` and `index` as a tree of `size` leaves has it:
    /// full, partial or -- where the tree has nothing there yet -- none.
    #[must_use]
    pub fn of(level: Level, index: u64, size: u64) -> Option<Self> {
        let start = index.checked_mul(WIDTH)?;
        let width = level.positions(size).checked_sub(start)?.min(WIDTH);
        (width > 0).then(|| Self {
            level,
            index,
            width: u16::try_from(width).unwrap_or(u16::MAX),
        })
    }

    /// Whether it is full.
    #[must_use]
    pub fn full(self) -> bool {
        u64::from(self.width) == WIDTH
    }

    /// Its path, as tlog-tiles names it below a log's prefix.
    #[must_use]
    pub fn path(self) -> String {
        let mut path = self.level.directory();
        path.push('/');
        path.push_str(&index_path(self.index));
        if !self.full() {
            path.push_str(".p/");
            path.push_str(&self.width.to_string());
        }
        path
    }

    /// The directory its partial forms lie in, `<path of the full tile>.p`.
    #[must_use]
    pub fn partials(self) -> String {
        let full = Self { width: 256, ..self };
        format!("{}.p", full.path())
    }
}

/// `index` in groups of three digits, every group but the last behind an
/// `x`: 1234067 as `x001/x234/067`.
fn index_path(index: u64) -> String {
    let digits = index.to_string();
    let padded = format!("{digits:0>width$}", width = digits.len().div_ceil(3) * 3);
    let groups: Vec<&str> = padded
        .as_bytes()
        .chunks(3)
        .map(|group| std::str::from_utf8(group).unwrap_or_default())
        .collect();
    let (last, rest) = groups.split_last().unwrap_or((&"000", &[]));
    let mut path = String::new();
    for group in rest {
        path.push('x');
        path.push_str(group);
        path.push('/');
    }
    path.push_str(last);
    path
}

atomos_error::error! {
    /// Why a path or a tile's bytes are not a tile.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The path is not a tile's.
        #[error("{path:?} is no tile's path as tlog-tiles names it")]
        Path {
            /// The path.
            path: String,
        },
        /// The bytes are not a whole number of hashes, or more than a tile
        /// holds.
        #[error("{bytes} bytes are no tile of up to 256 hashes")]
        Length {
            /// How many bytes there are.
            bytes: usize,
        },
    }
}

/// The tile a path names, as tlog-tiles writes it and in no other form: no
/// leading zero in a level or a width, a width of 1 to 255 for a partial
/// tile, the index in its shortest groups.
impl FromStr for Tile {
    type Err = Error;

    fn from_str(path: &str) -> Result<Self, Error> {
        let refused = || Error::Path {
            path: path.to_owned(),
        };
        let rest = path.strip_prefix("tile/").ok_or_else(refused)?;
        let (level, rest) = rest.split_once('/').ok_or_else(refused)?;
        let level = match level {
            "entries" => Level::Entries,
            level => Level::Hashes(
                decimal::read(level)
                    .and_then(|level| u8::try_from(level).ok())
                    .filter(|level| *level <= LEVELS)
                    .ok_or_else(refused)?,
            ),
        };
        let (index, width) = match rest.split_once(".p/") {
            Some((index, width)) => (
                index,
                decimal::read(width)
                    .and_then(|width| u16::try_from(width).ok())
                    .filter(|width| (1..256).contains(width))
                    .ok_or_else(refused)?,
            ),
            None => (rest, 256),
        };
        let mut number: u64 = 0;
        let groups: Vec<&str> = index.split('/').collect();
        for (place, group) in groups.iter().enumerate() {
            let digits = if place + 1 == groups.len() {
                *group
            } else {
                group.strip_prefix('x').ok_or_else(refused)?
            };
            if digits.len() != 3 || !digits.bytes().all(|digit| digit.is_ascii_digit()) {
                return Err(refused());
            }
            number = number
                .checked_mul(1000)
                .and_then(|number| number.checked_add(digits.parse().unwrap_or(0)))
                .ok_or_else(refused)?;
        }
        let tile = Tile {
            level,
            index: number,
            width,
        };
        // The shortest groups alone: `x000/001` is 1 written otherwise.
        if tile.path() == path {
            Ok(tile)
        } else {
            Err(refused())
        }
    }
}

/// The hashes a tile's bytes hold, in order.
///
/// # Errors
///
/// [`Error::Length`], where the bytes are no whole number of hashes, none,
/// or more than 256.
pub fn read(bytes: &[u8]) -> Result<Vec<Hash>, Error> {
    let length = || Error::Length { bytes: bytes.len() };
    if bytes.is_empty()
        || !bytes.len().is_multiple_of(SIZE)
        || bytes.len() as u64 > WIDTH * SIZE as u64
    {
        return Err(length());
    }
    Ok(bytes.as_chunks::<SIZE>().0.to_vec())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Error, Level, Tile, read};

    #[test]
    fn a_tile_is_named_as_tlog_tiles_names_it() {
        for (level, index, width, path) in [
            (Level::Hashes(0), 0, 256, "tile/0/000"),
            (Level::Hashes(0), 1_234_067, 256, "tile/0/x001/x234/067"),
            (Level::Hashes(1), 1, 17, "tile/1/001.p/17"),
            (Level::Hashes(63), 1000, 256, "tile/63/x001/000"),
            (Level::Entries, 273, 112, "tile/entries/273.p/112"),
        ] {
            let tile = Tile {
                level,
                index,
                width,
            };
            assert_eq!(tile.path(), path);
            assert_eq!(path.parse(), Ok(tile));
        }
        assert_eq!(
            Tile {
                level: Level::Hashes(2),
                index: 3,
                width: 9
            }
            .partials(),
            "tile/2/003.p"
        );
    }

    #[test]
    fn a_tree_of_70000_has_the_tiles_tlog_tiles_counts() {
        // The specification's own example.
        let size = 70_000;
        assert_eq!(
            Tile::of(Level::Hashes(0), 272, size).map(Tile::full),
            Some(true)
        );
        assert_eq!(
            Tile::of(Level::Hashes(0), 273, size).map(|tile| tile.width),
            Some(112)
        );
        assert_eq!(Tile::of(Level::Hashes(0), 274, size), None);
        assert_eq!(
            Tile::of(Level::Hashes(1), 0, size).map(Tile::full),
            Some(true)
        );
        assert_eq!(
            Tile::of(Level::Hashes(1), 1, size).map(|tile| tile.width),
            Some(17)
        );
        assert_eq!(
            Tile::of(Level::Hashes(2), 0, size).map(|tile| tile.width),
            Some(1)
        );
        assert_eq!(Tile::of(Level::Hashes(3), 0, size), None);
        // A tree of 256: a full tile at 0, and one hash at level 1.
        assert_eq!(
            Tile::of(Level::Hashes(1), 0, 256).map(|tile| tile.width),
            Some(1)
        );
        assert_eq!(Tile::of(Level::Entries, 0, 256).map(Tile::full), Some(true));
        assert_eq!(Tile::of(Level::Entries, 1, 256), None);
        assert_eq!(Tile::of(Level::Hashes(63), u64::MAX, u64::MAX), None);
    }

    #[test]
    fn a_path_in_any_other_form_is_no_tile() {
        for path in [
            "",
            "tile/0",
            "tile/0/",
            "tile/00/000",
            "tile/64/000",
            "tile/-1/000",
            "tile/0/0",
            "tile/0/0000",
            "tile/0/x000/001",
            "tile/0/001/002",
            "tile/0/x00a/002",
            "tile/0/000.p/0",
            "tile/0/000.p/256",
            "tile/0/000.p/017",
            "tile/0/000.p/",
            "tile/entries/000.p/x",
            "tile/sideways/000",
            "tile/0/x999/x999/x999/x999/x999/x999/x999/999",
            "checkpoint",
        ] {
            assert_eq!(
                path.parse::<Tile>(),
                Err(Error::Path {
                    path: path.to_owned()
                }),
                "{path}"
            );
        }
    }

    #[test]
    fn a_tile_s_bytes_are_one_to_256_whole_hashes() {
        let two = [[1u8; 32], [2u8; 32]];
        assert_eq!(read(two.as_flattened()), Ok(two.to_vec()));
        for bytes in [0, 31, 33, 257 * 32] {
            assert_eq!(read(&vec![0; bytes]), Err(Error::Length { bytes }));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_tile_s_path_reads_back_as_the_tile(
            level in 0u8..=63,
            entries in any::<bool>(),
            index in any::<u64>(),
            width in 1u16..=256,
        ) {
            let tile = Tile {
                level: if entries { Level::Entries } else { Level::Hashes(level) },
                index,
                width,
            };
            prop_assert_eq!(tile.path().parse(), Ok(tile));
        }
    }
}
