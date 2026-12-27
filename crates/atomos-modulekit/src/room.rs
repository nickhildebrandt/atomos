// SPDX-License-Identifier: Apache-2.0

//! How much a step's programs may write (Q-308, Q-303).
//!
//! What a program run in the build sandbox changes lands in the upper layer
//! of the overlay it runs on, and that layer is a tmpfs the kernel bounds:
//! so many bytes (`size=`) and so many files (`nr_inodes=`), and no more.
//! Every step that runs a program declares its room itself, as it declares
//! its [`crate::limit::Limit`]: there is no default to fall back on, and a
//! step that runs one without saying how much it may write is refused
//! ([`crate::step::Step::bounded`]). A room of a gibibyte or more is
//! a large room, and a large room carries the reason it is that large, so
//! that each is justified where it is set and can be listed where it is read
//! -- the memory and swap a build machine needs follow from the largest.

use std::fmt;
use std::num::NonZeroU64;

use atomos_config::schema::units::Size;

/// A mebibyte, the unit a room is counted in.
pub const MEBIBYTE: u64 = 1 << 20;

/// The same, as a count that is never nought.
const UNIT: NonZeroU64 = match NonZeroU64::new(MEBIBYTE) {
    Some(unit) => unit,
    None => panic!("a mebibyte is bytes"),
};

/// The most mebibytes a room may hold without a reason: just under a
/// gibibyte.
const SMALL: u64 = 1023;

/// What a step's programs may write: bytes and files, each bounded by the
/// kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Room {
    mebibytes: NonZeroU64,
    files: u64,
    why: Option<&'static str>,
}

impl Room {
    /// A room under a gibibyte: `mebibytes` of data in at most `files`
    /// files, directories and links. A constant of a gibibyte or more does
    /// not compile; those are [`Room::large`].
    ///
    /// # Panics
    ///
    /// At compile time, in a constant, for no bytes, no files, or a
    /// gibibyte or more; at run time otherwise.
    #[must_use]
    pub const fn mebibytes(mebibytes: u64, files: u64) -> Self {
        let Some(mebibytes) = NonZeroU64::new(mebibytes) else {
            panic!("a room of no bytes holds no run");
        };
        assert!(files > 0, "a room of no files holds no run");
        assert!(
            mebibytes.get() <= SMALL,
            "a room of a gibibyte or more is Room::large, with its reason"
        );
        Self {
            mebibytes,
            files,
            why: None,
        }
    }

    /// A room of a gibibyte or more, and why the step needs it.
    ///
    /// # Panics
    ///
    /// For less than a gibibyte, which is [`Room::mebibytes`], no files, or
    /// no reason.
    #[must_use]
    pub const fn large(mebibytes: u64, files: u64, why: &'static str) -> Self {
        let Some(mebibytes) = NonZeroU64::new(mebibytes) else {
            panic!("under a gibibyte is Room::mebibytes");
        };
        assert!(
            mebibytes.get() > SMALL,
            "under a gibibyte is Room::mebibytes"
        );
        assert!(files > 0, "a room of no files holds no run");
        assert!(!why.is_empty(), "a large room says why");
        Self {
            mebibytes,
            files,
            why: Some(why),
        }
    }

    /// The same room and so much more, for work that grows with what a
    /// step is asked to do -- the packages it installs: `bytes`, rounded up
    /// to a whole mebibyte, and `files`. What is added keeps the reason of
    /// a large room; a small one that grows past a gibibyte says it grew.
    #[must_use]
    pub fn and(self, (bytes, files): (u64, u64)) -> Self {
        let mebibytes = self.mebibytes.saturating_add(bytes.div_ceil(MEBIBYTE));
        Self {
            mebibytes,
            files: self.files.saturating_add(files),
            why: self.why.or_else(|| {
                (mebibytes.get() > SMALL)
                    .then_some("grown past a gibibyte by what the step installs")
            }),
        }
    }

    /// How many bytes, as the kernel bounds a tmpfs (`size=`): a whole
    /// number of mebibytes, and so of pages.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.mebibytes.saturating_mul(UNIT).get()
    }

    /// How many files, directories and links (`nr_inodes=`).
    #[must_use]
    pub const fn files(self) -> u64 {
        self.files
    }

    /// Why a large room is large; nothing for one under a gibibyte.
    #[must_use]
    pub const fn why(self) -> Option<&'static str> {
        self.why
    }
}

impl fmt::Display for Room {
    /// `512MiB in 65536 files`: the bytes in the spelling a size is written
    /// in everywhere ([`Size`]).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let size = Size::of_bytes(self.mebibytes.saturating_mul(UNIT));
        write!(f, "{size} in {} files", self.files)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{MEBIBYTE, Room};

    /// Verifies: Q-308. Technique: partition (small, large). Oracle: specification.
    /// A room per step, in bytes and files, says what it holds, and why only
    /// when large.
    #[test]
    fn a_room_says_what_it_holds_and_why_only_when_large() {
        const SMALL: Room = Room::mebibytes(512, 65_536);
        assert_eq!(SMALL.bytes(), 512 << 20);
        assert_eq!(SMALL.files(), 65_536);
        assert_eq!(SMALL.why(), None);
        assert_eq!(SMALL.to_string(), "512MiB in 65536 files");

        let large = Room::large(4096, 1 << 20, "a compiler's objects");
        assert_eq!(large.bytes(), 4 << 30);
        assert_eq!(large.why(), Some("a compiler's objects"));
        assert_eq!(large.to_string(), "4GiB in 1048576 files");
    }

    /// Verifies: Q-303, Q-308. Technique: boundary (at the gibibyte). Oracle: specification.
    /// A large bound is justified where it is set: what grows past a gibibyte
    /// says it grew, and a large room keeps its own reason.
    #[test]
    fn a_room_grows_with_the_work_and_says_so_past_a_gibibyte() {
        let grown = Room::mebibytes(1, 10).and((1, 5));
        assert_eq!(
            (grown.bytes(), grown.files()),
            (2 * MEBIBYTE, 15),
            "a byte more is a mebibyte more: the room is whole mebibytes"
        );
        assert_eq!(grown.why(), None);

        let at = Room::mebibytes(1022, 1).and((MEBIBYTE, 0));
        assert_eq!(at.bytes(), 1023 * MEBIBYTE);
        assert_eq!(at.why(), None, "just under a gibibyte is small");
        let past = at.and((1, 0));
        assert_eq!(past.bytes(), 1 << 30);
        assert_eq!(
            past.why(),
            Some("grown past a gibibyte by what the step installs")
        );
        assert_eq!(past.to_string(), "1GiB in 1 files");

        let large = Room::large(2048, 1, "why").and((1 << 30, 1));
        assert_eq!(large.why(), Some("why"));
        assert_eq!(Room::mebibytes(1, 1).and((0, 0)), Room::mebibytes(1, 1));
    }

    /// Verifies: Q-303, Q-308. Technique: boundary (a gibibyte). Oracle: specification.
    /// A room of a gibibyte made as a small one does not compile, nor run.
    #[test]
    #[should_panic(expected = "Room::large")]
    fn a_gibibyte_needs_a_reason() {
        let _ = Room::mebibytes(std::hint::black_box(1024), 1);
    }

    /// Verifies: Q-308. Technique: boundary (zero). Oracle: specification.
    /// A room of no bytes is no room.
    #[test]
    #[should_panic(expected = "no bytes")]
    fn no_bytes_is_no_room() {
        let _ = Room::mebibytes(std::hint::black_box(0), 1);
    }

    /// Verifies: Q-308. Technique: boundary (zero). Oracle: specification.
    /// A room of no files is no room: the programs could make nothing.
    #[test]
    #[should_panic(expected = "no files")]
    fn no_files_is_no_room() {
        let _ = Room::mebibytes(1, std::hint::black_box(0));
    }

    /// Verifies: Q-308. Technique: boundary (zero). Oracle: specification.
    /// A large room of no files is refused as a small one is.
    #[test]
    #[should_panic(expected = "no files")]
    fn a_large_room_of_no_files_is_refused() {
        let _ = Room::large(2048, std::hint::black_box(0), "why");
    }

    /// Verifies: Q-303, Q-308. Technique: partition (no reason). Oracle: specification.
    /// A large room says why it is large, where it is set.
    #[test]
    #[should_panic(expected = "says why")]
    fn a_large_room_without_a_reason_is_refused() {
        let _ = Room::large(std::hint::black_box(2048), 1, "");
    }

    /// Verifies: Q-303, Q-308. Technique: boundary (a mebibyte under a gibibyte). Oracle: specification.
    /// A room under a gibibyte is a small one, and needs no reason.
    #[test]
    #[should_panic(expected = "Room::mebibytes")]
    fn a_large_room_under_a_gibibyte_is_refused() {
        let _ = Room::large(std::hint::black_box(512), 1, "why");
    }

    /// Verifies: Q-308. Technique: boundary (zero). Oracle: specification.
    /// A large room of no bytes is refused as a small one is.
    #[test]
    #[should_panic(expected = "Room::mebibytes")]
    fn a_large_room_of_nothing_is_refused() {
        let _ = Room::large(std::hint::black_box(0), 1, "why");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: Q-308. Technique: property. Oracle: invariant (saturating addition rounded up to the unit).
        /// Growth never shrinks a room, holds at least what it is given, and less
        /// than a mebibyte more.
        #[test]
        fn growth_holds_what_it_is_given(
            mebibytes in 1u64..1024,
            files in 1u64..u64::MAX,
            bytes in 0u64..(1 << 50),
            more in any::<u64>(),
        ) {
            let room = Room::mebibytes(mebibytes, files);
            let grown = room.and((bytes, more));
            prop_assert!(grown.bytes() >= room.bytes() + bytes);
            prop_assert!(grown.bytes() < room.bytes() + bytes + MEBIBYTE);
            prop_assert_eq!(grown.files(), room.files().saturating_add(more));
            prop_assert!(grown >= room);
        }
    }
}
