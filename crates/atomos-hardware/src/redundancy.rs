// SPDX-License-Identifier: Apache-2.0

//! How many of its disks a pool may lose and keep its data: the standard
//! by the members' medium and count, and the layout that keeps a number.
//!
//! **The standard** is the decision table of the ZFS research (zfs-tuning
//! §4.1, adopted by Q-507), with the owner's defaults that cost capacity
//! (Q-509): a three-way mirror at three disks, RAIDZ2 from four rotational
//! disks. It is a table of data, [`TABLE`], read by `validate` -- which
//! knows a pool's count and not its medium, so it judges a written
//! `survives` against every row the count may meet ([`bounds`]) -- and by
//! the installation's plan (M19.17), which knows both. A row's number is
//! the redundancy alone: the plan may lay a pool out for speed as well
//! (mirrors for a database), but never below the row's number unless the
//! image says so (Q-340: performance beneath safety; the storage design's
//! C4: every `survives` below the table acknowledged).
//!
//! **The layout** ([`Layout`]) is the one that survives a given number with
//! every member in one top-level device -- a stripe, a mirror of every
//! member, or one RAIDZ of every member -- the layout the machine creates a
//! pool with until the plan's widths, dRAID and auxiliary devices are
//! built (M19.18). Both `atomos-config`, which sizes a pool's room by it,
//! and `atomos-pools`, which lays a pool's members out by it, read this one
//! definition (§5d rule 28).

/// What a disk keeps its data on, as the table tells pools apart: their
/// resilvering time and their small-block performance differ by an order of
/// magnitude.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Medium {
    /// A spinning disk (`queue/rotational` 1): its resilver takes hours to
    /// days, during which a second failure is likelier.
    Rotational,
    /// A SATA or SAS solid-state disk, or an `NVMe` one: its resilver takes
    /// minutes.
    SolidState,
}

impl Medium {
    /// Every medium, in the table's order.
    pub const ALL: [Self; 2] = [Self::Rotational, Self::SolidState];

    /// As a message names its disks.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Rotational => "rotational disks",
            Self::SolidState => "solid-state disks",
        }
    }
}

/// The most disks any layout of OpenZFS loses and keeps its data, apart
/// from mirrors wider than four: RAIDZ3's and dRAID3's parity.
pub const MOST_PARITY: u8 = 3;

/// From how many members a rotational pool is laid out as dRAID, whose
/// rebuild writes to every disk at once (zfs-tuning §4.1: where the
/// resilver arithmetic of disks of 16 TB or more at 30 hours each tips).
pub const DECLUSTERED_FROM: u32 = 48;

/// From how many bytes a rotational member makes a dRAID pool's parity
/// triple: 16 TB, as its maker counts, whose resilver takes 30 hours or more.
pub const LARGE_MEMBER: u64 = 16_000_000_000_000;

/// The width of a RAIDZ3 vdev the table takes where no equal width of six to
/// ten divides a rotational pool's members (zfs-tuning §4.1, after Klara: an
/// eleven-wide RAIDZ3 beats a ten-wide RAIDZ2 and a spare).
pub const TRIPLE_PARITY_WIDTH: u32 = 11;

/// The widest RAIDZ2 of solid-state members the table lays out as one
/// vdev: its vdevs are six to eight wide (zfs-tuning §4.1), so five to
/// eight members are one, and more are several.
pub const WIDEST_SOLID_STATE: u32 = 8;

/// The widths of the RAIDZ2 vdevs of a rotational pool of twelve to 47
/// members: equal widths keep the stripe even, and ten keeps a resilver
/// short.
pub const DOUBLE_PARITY_WIDTHS: std::ops::RangeInclusive<u32> = 6..=10;

/// What the table says of a pool: how many of its disks it survives, and
/// how it is laid out for that, in a few words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standard {
    /// How many disks of a top-level device it may lose and keep its data.
    pub survives: u8,
    /// The layout, as a message names it.
    pub shape: &'static str,
    /// Whether every member is in one top-level device, as [`Layout`] lays
    /// a pool out, or the table spreads them over several.
    pub devices: Devices,
}

/// How many top-level devices the table lays a pool's members out in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Devices {
    /// One, holding every member: a single disk, a mirror, one RAIDZ.
    One,
    /// Several: mirrors side by side, RAIDZ vdevs of a width, dRAID's.
    Several,
}

/// Where a row departs from its own number, as the table says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refinement {
    /// None: the row's number holds for every count of it.
    None,
    /// RAIDZ3 vdevs of [`TRIPLE_PARITY_WIDTH`] where that is the one equal
    /// width that divides the count: survives three.
    ElevenWide,
    /// dRAID3 where the members hold [`LARGE_MEMBER`] bytes or more:
    /// survives three.
    LargeMembers,
}

/// One row of the table: the counts of members of one medium it covers,
/// what it says of them, and where it says otherwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    /// The members' medium.
    pub medium: Medium,
    /// The fewest members the row covers.
    pub from: u32,
    /// The most members the row covers.
    pub to: u32,
    /// What it says of them.
    pub standard: Standard,
    /// Where it says otherwise.
    pub refinement: Refinement,
}

/// A row, as the table writes it.
const fn row(
    medium: Medium,
    (from, to): (u32, u32),
    (survives, shape, devices): (u8, &'static str, Devices),
    refinement: Refinement,
) -> Row {
    Row {
        medium,
        from,
        to,
        standard: Standard {
            survives,
            shape,
            devices,
        },
        refinement,
    }
}

/// The decision table (zfs-tuning §4.1; Q-509): for each medium, every count
/// of members from one, each count in exactly one row.
pub const TABLE: &[Row] = &[
    row(
        Medium::Rotational,
        (1, 1),
        (0, "one disk", Devices::One),
        Refinement::None,
    ),
    row(
        Medium::Rotational,
        (2, 2),
        (1, "a mirror", Devices::One),
        Refinement::None,
    ),
    row(
        Medium::Rotational,
        (3, 3),
        (2, "a three-way mirror", Devices::One),
        Refinement::None,
    ),
    row(
        Medium::Rotational,
        (4, 10),
        (2, "RAIDZ2", Devices::One),
        Refinement::None,
    ),
    row(
        Medium::Rotational,
        (11, 11),
        (3, "RAIDZ3 of eleven", Devices::One),
        Refinement::None,
    ),
    row(
        Medium::Rotational,
        (12, DECLUSTERED_FROM - 1),
        (2, "RAIDZ2 vdevs of six to ten", Devices::Several),
        Refinement::ElevenWide,
    ),
    row(
        Medium::Rotational,
        (DECLUSTERED_FROM, u32::MAX),
        (2, "dRAID2", Devices::Several),
        Refinement::LargeMembers,
    ),
    row(
        Medium::SolidState,
        (1, 1),
        (0, "one disk", Devices::One),
        Refinement::None,
    ),
    row(
        Medium::SolidState,
        (2, 2),
        (1, "a mirror", Devices::One),
        Refinement::None,
    ),
    row(
        Medium::SolidState,
        (3, 3),
        (2, "a three-way mirror", Devices::One),
        Refinement::None,
    ),
    row(
        Medium::SolidState,
        (4, 4),
        (1, "two mirrors", Devices::Several),
        Refinement::None,
    ),
    row(
        Medium::SolidState,
        (5, WIDEST_SOLID_STATE),
        (2, "RAIDZ2", Devices::One),
        Refinement::None,
    ),
    row(
        Medium::SolidState,
        (WIDEST_SOLID_STATE + 1, 16),
        (2, "RAIDZ2 vdevs of six to eight", Devices::Several),
        Refinement::None,
    ),
    row(
        Medium::SolidState,
        (17, u32::MAX),
        (2, "RAIDZ2 vdevs of eight", Devices::Several),
        Refinement::None,
    ),
];

/// What the table says of a pool of `members` disks of `medium`, the
/// members `large` where each holds [`LARGE_MEMBER`] bytes or more. Nothing
/// of a pool of no disks, which no row covers.
#[must_use]
pub fn standard(medium: Medium, members: u32, large: bool) -> Option<Standard> {
    let row = TABLE
        .iter()
        .find(|row| row.medium == medium && (row.from..=row.to).contains(&members))?;
    let refined = match row.refinement {
        Refinement::None => None,
        Refinement::ElevenWide => (members.is_multiple_of(TRIPLE_PARITY_WIDTH)
            && !DOUBLE_PARITY_WIDTHS
                .clone()
                .any(|width| members.is_multiple_of(width)))
        .then_some(Standard {
            survives: 3,
            shape: "RAIDZ3 vdevs of eleven",
            devices: Devices::Several,
        }),
        Refinement::LargeMembers => large.then_some(Standard {
            survives: 3,
            shape: "dRAID3",
            devices: Devices::Several,
        }),
    };
    Some(refined.unwrap_or(row.standard))
}

/// Every standard a pool of `members` disks may meet, by medium and by its
/// members' size, in the table's order: what `validate` judges a written
/// `survives` against, as it knows the count alone.
#[must_use]
pub fn standards(members: u32) -> Vec<(Medium, Standard)> {
    let mut out: Vec<(Medium, Standard)> = Vec::new();
    for medium in Medium::ALL {
        for large in [false, true] {
            if let Some(standard) = standard(medium, members, large)
                && !out.contains(&(medium, standard))
            {
                out.push((medium, standard));
            }
        }
    }
    out
}

/// The least and the most a pool of `members` disks survives by the table,
/// over every medium and size its members may be: equal where the count
/// alone decides. Both nought for no disks.
#[must_use]
pub fn bounds(members: u32) -> (u8, u8) {
    standards(members)
        .iter()
        .map(|(_, standard)| standard.survives)
        .fold(None, |bounds: Option<(u8, u8)>, survives| {
            Some(bounds.map_or((survives, survives), |(least, most)| {
                (least.min(survives), most.max(survives))
            }))
        })
        .unwrap_or((0, 0))
}

/// The most of `members` disks any layout loses and keeps its data: one
/// less than the members, a mirror of every one -- at most
/// [`MOST_PARITY`].
#[must_use]
pub fn most(members: u32) -> u8 {
    u8::try_from(members.saturating_sub(1))
        .unwrap_or(MOST_PARITY)
        .min(MOST_PARITY)
}

/// Where the table lays `members` disks that survive `survives` of them out
/// otherwise than [`Layout`]'s one device: the first standard, in the
/// table's order, that spreads them over several devices and survives as
/// many or more -- which the installation's plan lays out, and one device
/// does not. Nothing for a stripe, every member its own device as the plan
/// lays it, nor where a standard spreads the disks for fewer than the pool
/// survives: the plan lays a pool held above it out in one device too.
#[must_use]
pub fn spread(members: u32, survives: u8) -> Option<(Medium, Standard)> {
    if survives == 0 {
        return None;
    }
    standards(members)
        .into_iter()
        .find(|(_, standard)| standard.devices == Devices::Several && standard.survives >= survives)
}

/// A pool's members in one top-level device that survives a given number of
/// them -- or each its own, surviving none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// Each member a top-level device of its own: every block once, and a
    /// pool that survives no disk.
    Stripe {
        /// How many members.
        members: u32,
    },
    /// One mirror of every member: each block on every disk, and a pool
    /// that survives all but one.
    Mirror {
        /// How many members.
        members: u32,
    },
    /// One RAIDZ of every member: `parity` disks' worth of each stripe
    /// computed from the rest, and a pool that survives that many.
    Parity {
        /// How many members.
        members: u32,
        /// How many of them it survives.
        parity: u8,
    },
}

impl Layout {
    /// The layout of `members` disks that survives `survives` of them: a
    /// stripe for none, a mirror where every member but one may fail, one
    /// RAIDZ of that parity otherwise. A number past [`most`] is the most
    /// the members give: `validate` refuses it before anything lays a pool
    /// out.
    #[must_use]
    pub fn of(members: u32, survives: u8) -> Self {
        let survives = survives.min(most(members));
        if survives == 0 {
            Self::Stripe { members }
        } else if members == u32::from(survives) + 1 {
            Self::Mirror { members }
        } else {
            Self::Parity {
                members,
                parity: survives,
            }
        }
    }

    /// How many of its disks it loses and keeps its data.
    #[must_use]
    pub fn survives(self) -> u8 {
        match self {
            Self::Stripe { .. } => 0,
            Self::Mirror { members } => most(members),
            Self::Parity { parity, .. } => parity,
        }
    }

    /// How many top-level devices the pool has, each as large as the
    /// members it is made of take together: what `zpool get size` counts.
    #[must_use]
    pub fn devices(self) -> u32 {
        match self {
            Self::Stripe { members } => members,
            Self::Mirror { .. } | Self::Parity { .. } => 1,
        }
    }

    /// How many members' room `zpool get size` counts: a stripe's and a
    /// RAIDZ's every member, parity among it; a mirror's one.
    #[must_use]
    pub fn sized_members(self) -> u32 {
        match self {
            Self::Stripe { members } | Self::Parity { members, .. } => members,
            Self::Mirror { .. } => 1,
        }
    }

    /// How many members' room its datasets have: every member's in a
    /// stripe, one member's in a mirror, the members' less the parity's in
    /// a RAIDZ.
    #[must_use]
    pub fn data_members(self) -> u32 {
        match self {
            Self::Stripe { members } => members,
            Self::Mirror { .. } => 1,
            Self::Parity { members, parity } => members - u32::from(parity),
        }
    }

    /// The word `zpool create` lays its members out with, before them: none
    /// for a stripe, `mirror`, or `raidz1` to `raidz3`.
    #[must_use]
    pub fn word(self) -> Option<String> {
        match self {
            Self::Stripe { .. } => None,
            Self::Mirror { .. } => Some("mirror".to_owned()),
            Self::Parity { parity, .. } => Some(format!("raidz{parity}")),
        }
    }

    /// As a message names it.
    #[must_use]
    pub fn said(self) -> String {
        match self {
            Self::Stripe { members: 1 } => "one disk".to_owned(),
            Self::Stripe { members } => format!("a stripe of {members} disks"),
            Self::Mirror { members } => format!("a {members}-way mirror"),
            Self::Parity { members, parity } => format!("RAIDZ{parity} of {members}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        DECLUSTERED_FROM, Devices, Layout, MOST_PARITY, Medium, Refinement, TABLE,
        WIDEST_SOLID_STATE, bounds, most, row, spread, standard, standards,
    };

    /// The decision table, as zfs-tuning §4.1 and Q-509 write it, column by
    /// column: the oracle the data in [`TABLE`] is held to.
    #[test]
    fn the_table_says_what_the_research_and_the_owner_decided() {
        // Partitions of the rotational column, each at its boundaries.
        let rotational = |members| {
            standard(Medium::Rotational, members, false)
                .expect("a row")
                .survives
        };
        assert_eq!(rotational(1), 0, "one disk survives nothing");
        assert_eq!(rotational(2), 1, "a mirror");
        assert_eq!(rotational(3), 2, "a three-way mirror (Q-509)");
        assert_eq!(rotational(4), 2, "RAIDZ2 from four (Q-509)");
        assert_eq!(rotational(10), 2);
        assert_eq!(rotational(11), 3, "RAIDZ3 of eleven");
        assert_eq!(rotational(12), 2);
        assert_eq!(rotational(DECLUSTERED_FROM - 1), 2);
        assert_eq!(rotational(DECLUSTERED_FROM), 2, "dRAID2");
        // Eleven-wide where nothing from six to ten divides the count.
        for members in [22, 33, 44] {
            assert_eq!(rotational(members), 3, "{members}");
        }
        for members in [24, 30, 40, 42] {
            assert_eq!(rotational(members), 2, "{members}");
        }
        // Members of 16 TB and more make a dRAID's parity triple; below
        // the dRAID rows their size changes nothing.
        let large = |members| {
            standard(Medium::Rotational, members, true)
                .expect("a row")
                .survives
        };
        assert_eq!(large(DECLUSTERED_FROM), 3);
        assert_eq!(large(DECLUSTERED_FROM - 1), 2);
        // The solid-state column: two mirrors at four, RAIDZ2 above.
        let solid = |members| {
            standard(Medium::SolidState, members, true)
                .expect("a row")
                .survives
        };
        assert_eq!(
            [1, 2, 3, 4, 5, 16, 17, 64].map(solid),
            [0, 1, 2, 1, 2, 2, 2, 2]
        );
        // No disks, no row.
        assert_eq!(standard(Medium::Rotational, 0, false), None);
        // How the rows lay their members out, where it decides whether one
        // device is the table's own: the solid-state column's two mirrors
        // at four, one RAIDZ2 to eight and vdevs above; the rotational
        // column's vdevs from twelve.
        let row_of = |medium, members| {
            TABLE
                .iter()
                .find(|row| row.medium == medium && (row.from..=row.to).contains(&members))
                .copied()
        };
        assert_eq!(
            row_of(Medium::SolidState, 4),
            Some(row(
                Medium::SolidState,
                (4, 4),
                (1, "two mirrors", Devices::Several),
                Refinement::None
            ))
        );
        assert_eq!(
            row_of(Medium::SolidState, 5),
            Some(row(
                Medium::SolidState,
                (5, WIDEST_SOLID_STATE),
                (2, "RAIDZ2", Devices::One),
                Refinement::None
            ))
        );
        assert_eq!(
            row_of(Medium::Rotational, 12),
            Some(row(
                Medium::Rotational,
                (12, DECLUSTERED_FROM - 1),
                (2, "RAIDZ2 vdevs of six to ten", Devices::Several),
                Refinement::ElevenWide
            ))
        );
    }

    #[test]
    fn a_count_meets_the_standards_of_every_medium_and_size() {
        assert_eq!(bounds(1), (0, 0));
        assert_eq!(bounds(3), (2, 2));
        // Four disks: two mirrors on solid-state disks, RAIDZ2 on rotational.
        assert_eq!(bounds(4), (1, 2));
        assert_eq!(standards(4).len(), 2);
        assert_eq!(bounds(11), (2, 3));
        assert_eq!(bounds(DECLUSTERED_FROM), (2, 3));
        assert_eq!(bounds(0), (0, 0));
    }

    #[test]
    fn a_layout_survives_what_it_is_made_for() {
        assert_eq!(Layout::of(1, 0), Layout::Stripe { members: 1 });
        assert_eq!(Layout::of(3, 0).devices(), 3);
        assert_eq!(Layout::of(3, 2).devices(), 1);
        assert_eq!(Layout::of(4, 2).devices(), 1);
        assert_eq!(Layout::of(2, 1), Layout::Mirror { members: 2 });
        assert_eq!(Layout::of(3, 2), Layout::Mirror { members: 3 });
        assert_eq!(
            Layout::of(4, 2),
            Layout::Parity {
                members: 4,
                parity: 2
            }
        );
        assert_eq!(Layout::of(4, 2).data_members(), 2);
        assert_eq!(Layout::of(4, 2).sized_members(), 4);
        assert_eq!(Layout::of(3, 2).sized_members(), 1);
        assert_eq!(Layout::of(3, 0).sized_members(), 3);
        assert_eq!(Layout::of(3, 1).word().as_deref(), Some("raidz1"));
        assert_eq!(Layout::of(3, 2).word().as_deref(), Some("mirror"));
        assert_eq!(Layout::of(3, 0).word(), None);
        // Past what the members give, the most they give.
        assert_eq!(Layout::of(2, 3), Layout::Mirror { members: 2 });
        assert_eq!(
            [
                Layout::of(1, 0).said(),
                Layout::of(2, 0).said(),
                Layout::of(3, 2).said(),
                Layout::of(6, 2).said()
            ],
            [
                "one disk",
                "a stripe of 2 disks",
                "a 3-way mirror",
                "RAIDZ2 of 6"
            ]
        );
        assert_eq!(Medium::SolidState.word(), "solid-state disks");
        assert_eq!(most(0), 0);
        assert_eq!(most(u32::MAX), MOST_PARITY);
    }

    #[test]
    fn one_device_is_the_table_s_layout_up_to_the_widths_it_spreads() {
        // Partitions by the pool's count and what it survives: one device
        // wherever every standard is one, or spreads the disks for fewer
        // than the pool survives; the first spreading standard otherwise.
        let spread_as = |members, survives| spread(members, survives).map(|(_, s)| s.shape);
        for members in [1, 2, 3, 5, WIDEST_SOLID_STATE] {
            assert_eq!(spread_as(members, most(members).min(2)), None, "{members}");
        }
        assert_eq!(spread_as(4, 2), None, "RAIDZ2 of four survives more");
        assert_eq!(spread_as(4, 1), Some("two mirrors"));
        assert_eq!(
            spread_as(4, 3),
            None,
            "only a mirror of four survives three"
        );
        assert_eq!(spread_as(4, 0), None, "a stripe is the plan's too");
        assert_eq!(spread_as(11, 3), None, "RAIDZ3 of eleven");
        assert_eq!(
            spread_as(WIDEST_SOLID_STATE + 1, 2),
            Some("RAIDZ2 vdevs of six to eight")
        );
        assert_eq!(spread_as(24, 2), Some("RAIDZ2 vdevs of six to ten"));
        assert_eq!(spread_as(22, 3), Some("RAIDZ3 vdevs of eleven"));
        assert_eq!(spread_as(DECLUSTERED_FROM, 3), Some("dRAID3"));
        assert_eq!(
            standard(Medium::SolidState, WIDEST_SOLID_STATE, false).map(|s| s.devices),
            Some(Devices::One)
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Every count of every medium is in exactly one row: the table
        /// says one thing of each pool.
        #[test]
        fn every_count_is_in_one_row(members in 1u32..=u32::MAX) {
            for medium in Medium::ALL {
                let rows = TABLE
                    .iter()
                    .filter(|row| row.medium == medium && (row.from..=row.to).contains(&members))
                    .count();
                prop_assert_eq!(rows, 1);
            }
        }

        /// The standard is a layout the members can have: it never asks a
        /// pool to survive more disks than [`most`] gives, and the layout of
        /// any number up to that survives exactly it, its room never more
        /// than its members'.
        #[test]
        fn every_standard_is_a_layout_the_members_have(members in 1u32..=64, survives in 0u8..=3) {
            for (_, standard) in standards(members) {
                prop_assert!(standard.survives <= most(members));
            }
            let layout = Layout::of(members, survives);
            prop_assert_eq!(layout.survives(), survives.min(most(members)));
            prop_assert!(layout.data_members() >= 1);
            prop_assert!(layout.data_members() <= layout.sized_members());
            prop_assert!(layout.sized_members() <= members);
            prop_assert!(layout.devices() <= members);
        }
    }
}
