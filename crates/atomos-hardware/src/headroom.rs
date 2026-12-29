// SPDX-License-Identifier: Apache-2.0

//! The room a pool keeps free of every dataset (Q-509, the owner's default
//! that costs capacity): a tenth of a pool of rotational disks and a
//! twentieth of one of flash, kept by a dataset of its own that holds
//! nothing and reserves that much (zfs-tuning §5.1). OpenZFS asks for more
//! than a tenth free and its allocator turns to its slow best fit once a
//! metaslab is down to about four per cent; copy-on-write needs room even to
//! delete. Flash finds free blocks without seeking, so a smaller share
//! keeps it as fast.
//!
//! The share is the members' medium's, read of their disks where the
//! headroom is made ([`share`]); `validate`, which knows a pool's count of
//! disks and not their medium, judges a written share against the most over
//! every medium ([`MOST`]), as it judges a written `survives`. Its bytes are
//! the share of the room the pool's datasets had before it ([`bytes`]),
//! kept by the dataset [`DATASET`] -- the one definition the configuration,
//! which plans a pool's room by it, and the pools' acts, which make it,
//! both read (§5d rule 28).

use crate::disk::Class;
use crate::fact::Reading;
use crate::redundancy::Medium;

/// The dataset of every pool that keeps its headroom: a name atomos keeps
/// for its own, which no dataset a configuration declares can have. It
/// holds nothing, is mounted nowhere, and reserves the headroom's bytes
/// (`refreservation`), which its pool's root counts as used and no other
/// dataset is given.
pub const DATASET: &str = "atomos-headroom";

/// The bytes a headroom of `share` per cent keeps of a pool whose datasets
/// have `room` bytes before it -- its root dataset's `used` and `available`
/// --, rounded down; a share is a hundred at most.
#[must_use]
pub fn bytes(room: u64, share: u8) -> u64 {
    // Each hundredth whole, then the rest's part: exact for every share of
    // a hundred or less, and never past a `u64` for any other.
    let share = u64::from(share);
    (room / 100)
        .saturating_mul(share)
        .saturating_add(room % 100 * share / 100)
}

/// The share of a pool kept free on rotational disks, in whole per cent.
pub const ROTATIONAL: u8 = 10;

/// The share of a pool kept free on flash, in whole per cent.
pub const SOLID_STATE: u8 = 5;

/// The most share any medium keeps: what `validate` holds a written share
/// below, as it knows no pool's medium.
pub const MOST: u8 = ROTATIONAL;

/// The share of a pool on `medium` kept free, in whole per cent.
#[must_use]
pub const fn of(medium: Medium) -> u8 {
    match medium {
        Medium::Rotational => ROTATIONAL,
        Medium::SolidState => SOLID_STATE,
    }
}

/// The medium a disk of `class` keeps its data on, as the table tells pools
/// apart: none for a disk another machine provides, whose medium is that
/// machine's.
#[must_use]
pub const fn medium(class: Class) -> Option<Medium> {
    match class {
        Class::Hdd => Some(Medium::Rotational),
        Class::Ssd | Class::Nvme => Some(Medium::SolidState),
        Class::Virtual => None,
    }
}

/// The share kept free of a pool whose members' disks are `classes`, as
/// each was read: the most any of them asks -- a pool is as slow to find
/// free blocks as its slowest member -- and [`MOST`] for a disk whose
/// medium is not known, one another machine provides or one whose class
/// was not read: a pool is never given less room than its medium may need.
/// [`MOST`] too for a pool of no members, which no pool is.
#[must_use]
pub fn share<'a>(classes: impl IntoIterator<Item = &'a Reading<Class>>) -> u8 {
    let mut most = None;
    for class in classes {
        let one = class.known().copied().and_then(medium).map_or(MOST, of);
        most = Some(most.map_or(one, |most: u8| most.max(one)));
    }
    most.unwrap_or(MOST)
}

#[cfg(test)]
mod tests {
    use super::{MOST, ROTATIONAL, SOLID_STATE, bytes, medium, of, share};
    use crate::disk::Class;
    use crate::fact::{Known, Reading};
    use crate::redundancy::Medium;

    /// A class read off its disk.
    fn read(class: Class) -> Reading<Class> {
        Reading::Known(Known::read(class))
    }

    /// Verifies: Q-509 (the headroom of 10 % on rotational disks and 5 % on
    /// flash). Technique: equivalence partitioning over every medium and
    /// every class a disk is read as. Oracle: specification (Q-509 as the
    /// owner said it, 2026-12-17; a disk another machine provides has no
    /// medium of the machine's own, `disk::Class::Virtual`).
    #[test]
    fn each_medium_keeps_the_share_the_owner_decided() {
        assert_eq!((ROTATIONAL, SOLID_STATE), (10, 5));
        assert_eq!(of(Medium::Rotational), 10);
        assert_eq!(of(Medium::SolidState), 5);
        assert_eq!(MOST, Medium::ALL.map(of).into_iter().max().unwrap_or(0));
        assert_eq!(medium(Class::Hdd), Some(Medium::Rotational));
        assert_eq!(medium(Class::Ssd), Some(Medium::SolidState));
        assert_eq!(medium(Class::Nvme), Some(Medium::SolidState));
        assert_eq!(medium(Class::Virtual), None);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: Q-509 (the headroom's bytes the share of the pool's
        /// room). Technique: property over any room and every share.
        /// Oracle: arithmetic (`room x share / 100`, rounded down, in
        /// numbers wide enough to hold it).
        #[test]
        fn the_bytes_are_the_share_of_the_room_rounded_down(
            room in proptest::prelude::any::<u64>(),
            share in 0_u8..=100,
        ) {
            proptest::prop_assert_eq!(
                u128::from(bytes(room, share)),
                u128::from(room) * u128::from(share) / 100
            );
        }
    }

    /// Verifies: Q-509 for a pool of several members. Technique: decision
    /// table over the members' classes, the unknown ones among them, and
    /// none. Oracle: invariant (a pool keeps the most share any of its
    /// members asks; a medium not known asks the most).
    #[test]
    fn a_pool_keeps_the_most_share_any_member_asks_and_the_most_where_one_is_not_known() {
        let flash = [read(Class::Ssd), read(Class::Nvme)];
        assert_eq!(share(&flash), SOLID_STATE);
        assert_eq!(share(&[read(Class::Hdd)]), ROTATIONAL);
        assert_eq!(share(&[read(Class::Nvme), read(Class::Hdd)]), ROTATIONAL);
        assert_eq!(share(&[read(Class::Ssd), read(Class::Virtual)]), MOST);
        let unread = Reading::Unread("queue/rotational: no such file".into());
        assert_eq!(share(&[read(Class::Ssd), unread]), MOST);
        assert_eq!(share(&[]), MOST);
    }
}
