// SPDX-License-Identifier: Apache-2.0

//! What each disk of a machine carries, by its role (decisions 0003 and
//! 0061 as amended 2026-12-20; Q-508; the storage design's §3, which the
//! owner confirmed the night of 2026-12-18): the boot region -- the ESP and
//! both slots with their verity -- on the disks of the **boot set** alone,
//! one to three of them; a pool's member after it where the disk carries
//! one; and a disk that carries a member and nothing else, the member
//! alone. "It wastes space, and a disk's layout must show plainly whether it
//! is a boot disk" (the owner).
//!
//! - [`Level`]: how many disks the boot set is -- the image's `boot.disks`,
//!   two where it says nothing, the standard;
//! - [`member`]: how large each member of a pool is made -- the smallest
//!   room among its disks, rounded down to a gibibyte, less one -- and
//!   [`room_for`], the least room that makes a member of a given size;
//! - [`TABLES`]: what a disk that carries a member alone holds beside it.
//!
//! Both the configuration, which says what a machine needs ([decision
//! 0099]), and the installer, which lays the disks out, read these: one
//! definition (§5d rule 28).
//!
//! [decision 0099]: ../../../docs/decisions/0099-hardware-requirements-per-image.md

/// A gibibyte: what a member's size is rounded down to, and the margin it
/// keeps below its smallest room.
pub const GIBIBYTE: u64 = 1 << 30;

/// What a disk that carries a pool's member alone holds beside it: its
/// partition table in the first mebibyte, and the backup table in the last,
/// where everything is aligned to a mebibyte -- as `atomos_image::disk`
/// places such a disk, in sectors of either size.
pub const TABLES: u64 = 2 << 20;

/// How many disks carry the boot region (Q-508; the storage design's §3.1,
/// in plain industry terms): the boot set's level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// One disk: a machine that does not start once it is lost. A weakening,
    /// written only with its acknowledgement.
    Single,
    /// Two disks, either of which starts the machine: the standard, which
    /// is never written (decision 0100).
    Mirrored,
    /// Three disks, any of which starts the machine: a strengthening.
    ThreeWay,
}

impl Level {
    /// The standard: what a machine whose image says nothing of its boot
    /// set has.
    pub const STANDARD: Self = Self::Mirrored;

    /// Every level, fewest disks first.
    pub const ALL: [Self; 3] = [Self::Single, Self::Mirrored, Self::ThreeWay];

    /// The level of `disks` disks: none for nought, or for four and more,
    /// which nothing gains (Q-508: "more than 3 senseless").
    #[must_use]
    pub fn of(disks: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|level| level.disks() == disks)
    }

    /// How many disks it is.
    #[must_use]
    pub fn disks(self) -> u32 {
        match self {
            Self::Single => 1,
            Self::Mirrored => 2,
            Self::ThreeWay => 3,
        }
    }

    /// How many of its disks the machine may lose and still start.
    #[must_use]
    pub fn survives(self) -> u32 {
        self.disks() - 1
    }

    /// As `validate` names it (the storage design's §3.1).
    #[must_use]
    pub fn said(self) -> &'static str {
        match self {
            Self::Single => "a single boot disk",
            Self::Mirrored => "mirrored boot",
            Self::ThreeWay => "three-way mirrored boot",
        }
    }
}

/// How large each member of a pool is made, in bytes, of the room each of
/// its disks gives one, `rooms` (decision 0061 as amended 2026-12-20,
/// roadmap M19.31): the smallest of them, rounded down to a whole
/// gibibyte, less one gibibyte -- so that a disk sold as the same size and
/// a few sectors smaller still takes a failed member's place (IDEMA
/// LBA1-03 makes sizes of one class agree to within its formula, and
/// OpenZFS refuses a replacement below the smallest member,
/// `vdev_get_min_asize`). Every member of the pool is that size; the rest
/// of a larger disk stays unused. Nought where the smallest room holds no
/// whole gibibyte more than the margin; nothing for a pool of no disks.
#[must_use]
pub fn member(rooms: impl IntoIterator<Item = u64>) -> Option<u64> {
    let smallest = rooms.into_iter().min()?;
    Some((smallest / GIBIBYTE).saturating_sub(1) * GIBIBYTE)
}

/// The least room a disk gives a member for [`member`] to make one of at
/// least `least` bytes: `least` rounded up to a whole gibibyte, and the
/// gibibyte kept below it.
#[must_use]
pub fn room_for(least: u64) -> u64 {
    least
        .div_ceil(GIBIBYTE)
        .saturating_add(1)
        .saturating_mul(GIBIBYTE)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{GIBIBYTE, Level, member, room_for};

    #[test]
    fn the_levels_are_one_to_three_disks_and_two_the_standard() {
        // Q-508: one the minimum, two the standard, three the best, more
        // senseless. Technique: partition of `boot.disks` 0..=5; oracle:
        // the storage design's §3.1 table.
        let levels: Vec<Option<u32>> = (0..=5)
            .map(|disks| Level::of(disks).map(Level::disks))
            .collect();
        assert_eq!(levels, [None, Some(1), Some(2), Some(3), None, None]);
        assert_eq!(Level::STANDARD, Level::Mirrored);
        assert_eq!(Level::STANDARD.survives(), 1);
        assert_eq!(
            Level::ALL.map(Level::said),
            [
                "a single boot disk",
                "mirrored boot",
                "three-way mirrored boot"
            ]
        );
        assert_eq!(Level::ALL.map(Level::survives), [0, 1, 2]);
    }

    #[test]
    fn a_member_is_the_smallest_room_to_a_gibibyte_less_one() {
        // M19.31's rule at its boundaries. Technique: boundary value;
        // oracle: the row's words.
        const MIB: u64 = 1 << 20;
        assert_eq!(member([]), None, "no disk, no member");
        assert_eq!(member([0]), Some(0));
        assert_eq!(member([2 * GIBIBYTE - 1]), Some(0), "below two gibibytes");
        assert_eq!(member([2 * GIBIBYTE]), Some(GIBIBYTE));
        assert_eq!(
            member([500 * GIBIBYTE + 700 * MIB, 480 * GIBIBYTE + 5]),
            Some(479 * GIBIBYTE),
            "the smallest decides"
        );
        assert_eq!(room_for(0), GIBIBYTE);
        assert_eq!(room_for(1), 2 * GIBIBYTE);
        assert_eq!(room_for(GIBIBYTE), 2 * GIBIBYTE);
        assert_eq!(room_for(u64::MAX), u64::MAX, "saturated, never wrapped");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Every member fits every disk of its pool, is whole gibibytes,
        /// keeps a gibibyte below the smallest room, and is the largest
        /// that does. Technique: property; oracle: the rule's three
        /// clauses.
        #[test]
        fn every_member_fits_every_disk_and_keeps_its_margin(
            rooms in prop::collection::vec(0..(1u64 << 44), 1..24),
        ) {
            let made = member(rooms.iter().copied()).expect("a pool of disks");
            let smallest = *rooms.iter().min().expect("one");
            prop_assert!(rooms.iter().all(|room| made <= *room));
            prop_assert_eq!(made % GIBIBYTE, 0);
            prop_assert!(made == 0 || made + GIBIBYTE <= smallest);
            prop_assert!(made + 2 * GIBIBYTE > smallest);
        }

        /// [`room_for`] is the least room whose member holds `least`: it
        /// does, and a gibibyte less does not. Technique: property at the
        /// boundary; oracle: [`member`] itself (metamorphic).
        #[test]
        fn the_room_for_a_member_is_the_least_that_makes_it(least in 1..(1u64 << 44)) {
            let room = room_for(least);
            prop_assert!(member([room]).expect("one") >= least);
            prop_assert!(member([room - GIBIBYTE]).expect("one") < least);
        }
    }
}
