// SPDX-License-Identifier: Apache-2.0

//! A pool's headroom (Q-509; [`atomos_hardware::headroom`]): the dataset
//! that keeps a share of the pool free of every other, made once where the
//! pool's record plans it -- a pool atomos creates plans it from its
//! creation on ([`crate::datasets::Record::created`]) -- with its
//! `refreservation` the share of the room the pool's datasets had then,
//! and never set again once its record says it was made. A pool made before carries no plan of it and is
//! given none (decision 0082: nothing left by an older image is mended); a
//! headroom taken away is lost as every dataset of the record is, said and
//! never made again ([`crate::datasets`]).
//!
//! The share is the configuration's where it writes one -- a weakening,
//! acknowledged (`pool-headroom-lowered`) -- and otherwise the members'
//! medium's, read of their disks where it is made ([`share`]).

use atomos_hardware::headroom::{self, DATASET};
use atomos_zfs_model::made::Made;
use atomos_zfs_model::state::Room;

use crate::Machine;

/// The share of a pool kept free, as its unit says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Share {
    /// The members' medium's ([`atomos_hardware::headroom::share`]).
    Standard,
    /// So many per cent, as the configuration writes it: from 1 to 100.
    Written(u8),
}

impl Share {
    /// The share `word` says: `standard`, or a whole number of per cent
    /// from 1 to 100.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        if word == STANDARD {
            return Some(Self::Standard);
        }
        word.parse::<u8>()
            .ok()
            .filter(|percent| (1..=100).contains(percent) && percent.to_string() == word)
            .map(Self::Written)
    }

    /// The word a unit says it with.
    #[must_use]
    pub fn word(self) -> String {
        match self {
            Self::Standard => STANDARD.to_owned(),
            Self::Written(percent) => percent.to_string(),
        }
    }
}

/// The word of [`Share::Standard`].
pub const STANDARD: &str = "standard";

/// The headroom's dataset of the pool `pool`, as ZFS names it.
#[must_use]
pub fn dataset(pool: &str) -> String {
    format!("{pool}/{DATASET}")
}

/// The share of the pool whose leaves are `devices` (as `/dev` names each,
/// `/dev/vdb1`) and `absent` more it cannot reach kept free on `machine`,
/// in whole per cent: `share`'s where it is written, else the most any
/// member's disk's medium asks -- the most there is for a disk sysfs does
/// not show, as for one whose medium is not known, and for a member
/// absent, whose medium nothing shows.
#[must_use]
pub fn share(machine: &Machine, (devices, absent): (&[&str], usize), share: Share) -> u8 {
    if let Share::Written(percent) = share {
        return percent;
    }
    let classes: Vec<_> = devices
        .iter()
        .map(|device| {
            crate::creating::disk_of(machine, device).map_or_else(
                |why| atomos_hardware::fact::Reading::Unread(atomos_error::said(&why).into()),
                |disk| atomos_hardware::disk::class(&disk),
            )
        })
        .chain(
            (0..absent).map(|_| atomos_hardware::fact::Reading::Unread("a member absent".into())),
        )
        .collect();
    headroom::share(&classes)
}

/// What the headroom of `percent` per cent is made with on a pool whose
/// root dataset says `room`: its `refreservation`, the share of all of it
/// -- of all the room a backed-up pool's bound was `read` of where the
/// bound's quota answers less (`crate::room::unbounded`; the review's
/// finding 6), as the check of its properties judges it.
#[must_use]
pub fn made((room, read): (Room, Option<crate::room::Read>), percent: u8) -> Made {
    let all = crate::room::whole(crate::room::unbounded(room, read));
    Made::Refreservation(headroom::bytes(all, percent))
}

#[cfg(test)]
mod tests {
    use atomos_hardware::headroom::{MOST, ROTATIONAL, SOLID_STATE};
    use atomos_zfs_model::made::Made;

    use super::{Room, Share, made, share};
    use crate::tests::{Faked, MIB};

    /// Verifies: REQ-STORAGE-119, Q-509 (the headroom by its members'
    /// media) and the review of poolhardening (a member absent at the first
    /// import gives its pool no smaller share). Technique: decision table
    /// over the members' media -- flash, a rotational disk among flash, a
    /// member absent, a disk sysfs does not show -- and a share written.
    /// Oracle: specification (the most any member's medium asks; the most
    /// there is where one is not known; a written share as written).
    #[test]
    fn a_pool_keeps_free_the_most_its_members_ask_and_the_most_there_is_for_one_not_known() {
        let faked = Faked::new();
        for disk in ["vdb", "vdc"] {
            faked.disk(disk, &[]);
            faked.partition(disk, (&format!("{disk}1"), 1), 80 * MIB, &[]);
        }
        let rotational = |disk: &str, switch: &str| {
            std::fs::write(
                faked
                    .machine()
                    .places
                    .block
                    .join(disk)
                    .join("queue/rotational"),
                switch,
            )
            .expect("written");
        };
        let members = ["/dev/vdb1", "/dev/vdc1"];
        let machine = faked.machine();
        rotational("vdb", "0\n");
        rotational("vdc", "0\n");
        assert_eq!(share(&machine, (&members, 0), Share::Standard), SOLID_STATE);
        rotational("vdc", "1\n");
        assert_eq!(share(&machine, (&members, 0), Share::Standard), ROTATIONAL);
        rotational("vdc", "0\n");
        assert_eq!(share(&machine, (&members, 1), Share::Standard), MOST);
        assert_eq!(share(&machine, (&["/dev/vdz1"], 0), Share::Standard), MOST);
        assert_eq!(share(&machine, (&members, 1), Share::Written(3)), 3);
    }

    /// Verifies: REQ-STORAGE-119, Q-509 (the headroom's reservation a share
    /// of all the room its pool's datasets have). Technique: boundary
    /// values. Oracle: arithmetic.
    #[test]
    fn the_headroom_is_made_with_its_share_of_the_whole_room() {
        let room = Room {
            used: 3 << 30,
            available: 7 << 30,
        };
        assert_eq!(made((room, None), 10), Made::Refreservation(1 << 30));
        assert_eq!(made((room, None), 0), Made::Refreservation(0));
    }

    /// Verifies: Q-509 under a backed-up pool's bound (the review's finding
    /// 6): a headroom made again at a later start, its pool's root bounded
    /// by a quota that ZFS answers as the root's room, is made of all the
    /// room the bound was read of, as the check of the pool's properties
    /// judges it. Technique: equivalence partitioning, bound and not.
    /// Oracle: arithmetic (a tenth of 10 GiB, not of the quota's 9 GiB).
    #[test]
    fn a_headroom_made_under_the_bound_is_of_all_the_room_it_was_read_of() {
        let bounded = Room {
            used: 3 << 30,
            available: 6 << 30,
        };
        let read = crate::room::Read {
            size: 11 << 30,
            whole: 10 << 30,
            bound: (10 << 30) - crate::room::FOR_SNAPSHOTS,
        };
        assert_eq!(
            made((bounded, Some(read)), 10),
            Made::Refreservation(1 << 30)
        );
        assert_ne!(made((bounded, Some(read)), 10), made((bounded, None), 10));
    }
}
