// SPDX-License-Identifier: Apache-2.0

//! The room the journal's dataset keeps on the pool that holds the
//! machine's state (Q-287, decisions 0094 and 0100): what journald fills at
//! most, and above it the room OpenZFS charges journald's writes on a full
//! pool -- one function, [`reservation`], which the configuration's
//! claims and the program that sets the reservation (`atomos-pools
//! reserve`) both call, so that the room set and the room asked are one
//! reckoning (archreview r35).
//!
//! What OpenZFS charges a write on a full pool ([`INFLATION`], [`RECORD`],
//! [`MADE`], [`HELD`]) is reckoned here once, for the journal's rotation
//! and for every place's room the configuration sizes by its writers.

/// What OpenZFS charges every byte dirtied on a full pool while its
/// transaction group is in flight, and every byte a transaction holds:
/// `spa_asize_inflation`, 24 (`dmu_objset_willuse_space`,
/// `spa_get_worst_case_asize`, `dmu_tx_try_assign`).
pub const INFLATION: u64 = 24;

/// A record of a dataset, in bytes: OpenZFS's own `recordsize`, 128 KiB,
/// which every dataset of a state pool keeps.
pub const RECORD: u64 = 128 << 10;

/// What a file made dirties in its transaction group, in bytes: a new
/// dnode's block (16 KiB, `DNODE_BLOCK_SHIFT`), the meta-dnode's five
/// indirect blocks of 128 KiB (`DN_MAX_INDBLKSHIFT`; six levels address
/// 2^48 objects, `dmu_objset_create_impl`) and its directory's micro-ZAP
/// block, at most 128 KiB: 784 KiB.
pub const MADE: u64 = (16 << 10) + 5 * INDIRECT + MICRO_ZAP;

/// What a file's making holds in its transaction, in bytes: two ZAPs --
/// its directory and the attributes' layouts -- at the micro-ZAP's most
/// and a dnode each (`dmu_tx_hold_zap_impl`), and two bonus buffers of a
/// dnode: 258 KiB.
pub const HELD: u64 = 2 * (MICRO_ZAP + DNODE) + 2 * DNODE;

/// A dnode, in bytes: OpenZFS's `DNODE_MIN_SIZE`.
const DNODE: u64 = 512;

/// An indirect block, in bytes: OpenZFS's `DN_MAX_INDBLKSHIFT`, 128 KiB.
const INDIRECT: u64 = 128 << 10;

/// A micro-ZAP's block at its most, in bytes: 128 KiB.
const MICRO_ZAP: u64 = 128 << 10;

/// The largest file journald writes, in bytes (`SystemMaxFileSize=`): the
/// largest whose rotation, for the [`TESTED_JOURNALS`] journals a tested
/// machine rotates at once, OpenZFS's charge holds in [`ROOM_LEAST`]
/// ([`rotated`]: 127.3 MiB at 16 MiB, 163 MiB at 32 MiB). journald's own
/// rule -- an eighth of what it keeps at most, at most 128 MiB -- makes
/// files of 128 MiB on every pool of about 10 GiB and more, whose rotation
/// of three journals dirtied 14.30 MB in one transaction group (QEMU,
/// 2026-12-25, a pool of 12 GiB; [`rotated`]'s model says 14.6 MB),
/// charged 343 MB against the 295 MB the journal had left, and refused a
/// file made there 3 times in 8. The cost: a journal at journald's most of
/// 4 GiB is 256 files rather than 32, which `journalctl` merges as it
/// reads, each removed whole by its days (decision 0295) -- a departure
/// from journald's default that decision 0100 as amended 2026-12-25
/// records.
pub const FILE_MOST: u64 = 16 << 20;

/// How many journals a tested machine rotates at once with nobody of its
/// own logged in: the system's, and the files of the two persons
/// `journal:read_by_whom` writes as (`SplitMode=uid`), which every image
/// keeps once its claims were asked -- one build for every image.
pub const TESTED_JOURNALS: u64 = 3;

/// What OpenZFS charges against the journal's dataset, in bytes, while
/// journald rotates `journals` files at once, each of [`FILE_MOST`] at most
/// -- journald's `journalctl --rotate`, and `exhaustion:disk_fill`'s: each
/// journal archived and made anew. A file made carries its data hash table,
/// sized for the file at its most -- a sixteen-byte item for every 576
/// bytes of it (`journal_file_setup_data_hash_table`: one item per 768
/// bytes, three quarters full) -- zeroed at once through journald's mapping,
/// which the kernel hands to the pool in one transaction group: the table's
/// records of [`RECORD`] and one more where it straddles them; beside it
/// what any file made dirties and holds ([`MADE`], [`HELD`]), and the
/// archive's header, a record. All of it charged at [`INFLATION`] while its
/// group is in flight (decision 0094 as amended 2026-12-24): 1810 KiB a
/// file at 16 MiB, 42.4 MiB charged. Measured (QEMU, 2026-12-25, three
/// journals): 4.8 to 4.9 MB in the rotation's group at 16 MiB, where the
/// model says 4.77 MB; 14.30 MB at 128 MiB, where it says 14.6 MB.
///
/// What else OpenZFS limits leaves it as it is. Copies: the charge of 24
/// is already the worst a block's bytes become on any pool -- three copies
/// of it, each widened by a parity of three and doubled for gang blocks
/// (`spa_asize_inflation`) -- and the journal's dataset keeps one copy, so
/// what settles is the bytes written. The slop: the pool keeps it back
/// below every dataset (`spa_get_slop_space`), and the journal's
/// reservation is taken from what is left above it, so the slop never eats
/// the room. The pool's size: journald's share of it, a tenth and at most
/// 4 GiB, is what the reservation keeps beneath the room; the charge of a
/// rotation is that of its files' size alone, at most [`FILE_MOST`] however
/// large the pool, and the pool's size raises the room only by
/// [`ROOM_SHARE`]. The dirty data a pool lets be in flight
/// (`zfs_dirty_data_max`, a tenth of memory, at most 4 GiB) bounds a group
/// far above a rotation's 4.8 MB, so one rotation's files are dirtied in
/// one group, and it bounds no room: 24 times a group at that most is more
/// than any room. What the rest of a machine dirties beside the rotation on
/// a full pool is measured instead, and held to the configuration's
/// tripwire (`atomos_config::schema::journal::DIRTIED`), so that a change
/// that writes more is noticed before the room is outgrown.
#[must_use]
pub const fn rotated(journals: u64) -> u64 {
    let table = FILE_MOST * 4 / 768 / 3 * 16;
    let records = (table.div_ceil(RECORD) + 1) * RECORD;
    INFLATION
        .saturating_mul(journals)
        .saturating_mul(records + MADE + HELD + RECORD)
}

/// The least room the journal's dataset keeps above what journald fills,
/// in bytes: [`rotated`] for [`TESTED_JOURNALS`], 127.3 MiB, rounded up to
/// a power of two, 128 MiB. Measured (QEMU, 2026-12-25, a pool of 12 GiB,
/// journald's files of [`FILE_MOST`]): the claims' own load on a full pool
/// held at it 8 times of 8, five quiet and three beside four processes
/// spinning; and earlier on a pool of 2 GiB, whose files journald's own
/// rule keeps at 21 MiB, 8 times of 8 (2026-12-24).
pub const ROOM_LEAST: u64 = rotated(TESTED_JOURNALS).next_power_of_two();

/// The most room the journal's dataset keeps above what journald fills for
/// its share of the pool ([`ROOM_SHARE`]), in bytes, proven by runs: the
/// claims' own load with a service logging 200 lines a second besides,
/// which a busy server does, held at it 3 times of 3 beside four processes
/// spinning, on a pool of 2 GiB with the room set by hand (QEMU,
/// 2026-12-24), where [`ROOM_LEAST`] refused a file. A rotation of more
/// journals than it carries is given its own ([`room`]).
pub const ROOM_MOST: u64 = 512 << 20;

/// The share of the pool the journal's room above what journald fills is,
/// between [`ROOM_LEAST`] and [`ROOM_MOST`]: a hundredth, so that from a
/// pool of about 50 GiB on the journal holds sustained logging at hundreds
/// of lines a second on a full pool, at a price of 1 % at most.
pub const ROOM_SHARE: u64 = 100;

/// The share of its filesystem journald fills at most, as its own rule
/// sizes a journal it is told nothing about: one part in ten
/// (journald.conf(5), `SystemMaxUse=`, Q-136).
pub const FILLED_SHARE: u64 = 10;

/// The most journald fills of the journal's dataset, in bytes: journald's
/// own most for a journal it sizes itself, which is otherwise a tenth of
/// the filesystem ([`FILLED_SHARE`]; journald.conf(5), `SystemMaxUse=`).
pub const FILLED_MOST: u64 = 4 << 30;

/// The room the journal's dataset keeps above what journald fills on a pool
/// of `pool` bytes for `journals` journals: [`ROOM_SHARE`] of the pool, at
/// least [`ROOM_LEAST`] and at most [`ROOM_MOST`], and never less than a
/// rotation of every journal at once charges ([`rotated`]) -- OpenZFS
/// charging journald's writes, which dirty records all the time, at 24
/// times their bytes until their transaction groups are synced.
/// `journals` is a machine's [`TESTED_JOURNALS`] and one for each person
/// it declares (`atomos_config::schema::Config::journals`).
#[must_use]
pub const fn room(pool: u64, journals: u64) -> u64 {
    let share = pool / ROOM_SHARE;
    let shared = if share < ROOM_LEAST {
        ROOM_LEAST
    } else if share > ROOM_MOST {
        ROOM_MOST
    } else {
        share
    };
    let rotation = rotated(journals);
    if rotation > shared { rotation } else { shared }
}

/// What journald fills at most of the journal's dataset on a pool of
/// `pool` bytes: its own rule (journald.conf(5), `SystemMaxUse=`), a tenth
/// of the filesystem it is kept on ([`FILLED_SHARE`]), at most
/// [`FILLED_MOST`]. The size it reads is the dataset's referenced bytes and
/// what is available to it (`statvfs`, OpenZFS's `zfs_statvfs`), never more
/// than the pool, so journald fills a tenth of the pool at most.
#[must_use]
pub const fn filled(pool: u64) -> u64 {
    let filled = pool / FILLED_SHARE;
    if filled < FILLED_MOST {
        filled
    } else {
        FILLED_MOST
    }
}

/// The room the journal's dataset keeps on a pool of `pool` bytes -- as
/// `zpool get size` says it -- for `journals` journals: what journald fills
/// at most ([`filled`]) and the room of its writes above it ([`room`]), so
/// that a journal at its limit still rotates on a pool filled from above
/// (decisions 0094, 0100). The one reckoning the configuration's claims
/// and the act that sets the reservation share.
#[must_use]
pub const fn reservation(pool: u64, journals: u64) -> u64 {
    filled(pool).saturating_add(room(pool, journals))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        FILE_MOST, FILLED_MOST, FILLED_SHARE, HELD, MADE, ROOM_LEAST, ROOM_MOST, TESTED_JOURNALS,
        filled, reservation, room, rotated,
    };

    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;

    /// Verifies: Q-287, decisions 0094 and 0100 (the journal keeps what
    /// journald fills at most and the room of its writes above it).
    /// Technique: boundary values -- a tenth on each side of journald's
    /// most, a hundredth on each side of the room's least and most, a
    /// rotation of more journals than the least room holds. Oracle:
    /// journald.conf(5) of systemd 257.13 ("The first pair defaults to 10%
    /// ... capped to 4G") and the measured rooms.
    #[test]
    fn the_journal_keeps_what_journald_fills_at_most_and_the_room_of_its_writes_above_it() {
        assert_eq!(FILLED_SHARE, 10);
        assert_eq!(FILLED_MOST, 4 * GIB);
        assert_eq!(filled(40 * GIB - 10), 4 * GIB - 1);
        assert_eq!(filled(40 * GIB), 4 * GIB);
        assert_eq!(filled(40 * GIB + 10), 4 * GIB);
        assert_eq!(filled(0), 0);
        // The room of journald's writes: a hundredth of the pool, 128 MiB
        // on a pool under 12.5 GiB, 512 MiB from 50 GiB on.
        assert_eq!(ROOM_LEAST, 128 * MIB);
        assert_eq!(room(ROOM_LEAST * 100 - 100, TESTED_JOURNALS), ROOM_LEAST);
        assert_eq!(
            room(ROOM_LEAST * 100 + 100, TESTED_JOURNALS),
            ROOM_LEAST + 1
        );
        assert_eq!(room(25 * GIB, TESTED_JOURNALS), 256 * MIB);
        assert_eq!(room(ROOM_MOST * 100 - 100, TESTED_JOURNALS), ROOM_MOST - 1);
        assert_eq!(room(ROOM_MOST * 100 + 100, TESTED_JOURNALS), ROOM_MOST);
        assert_eq!(
            reservation(2 * GIB, TESTED_JOURNALS),
            2 * GIB / 10 + ROOM_LEAST
        );
        assert_eq!(
            reservation(40 * GIB, TESTED_JOURNALS),
            4 * GIB + 40 * GIB / 100
        );
        assert_eq!(reservation(u64::MAX, u64::MAX), u64::MAX);
        // Never less than a rotation of every journal at once charges: a
        // person more on the least pool is given the rotation's own room,
        // and so many persons that their rotation passes the most as well.
        assert_eq!(
            room(2 * GIB, TESTED_JOURNALS + 1),
            rotated(TESTED_JOURNALS + 1)
        );
        assert!(rotated(TESTED_JOURNALS) <= ROOM_LEAST);
        assert!(rotated(TESTED_JOURNALS + 1) > ROOM_LEAST);
        assert_eq!(room(50 * GIB, 64), rotated(64));
        assert!(rotated(64) > ROOM_MOST);
    }

    /// Verifies: decision 0094 as amended 2026-12-24 (a rotation's charge,
    /// 1810 KiB a file at 16 MiB). Technique: worked example. Oracle:
    /// arithmetic of OpenZFS 2.4.5's charges.
    #[test]
    fn a_rotation_is_charged_its_tables_records_and_a_file_made_at_24_times() {
        assert_eq!(FILE_MOST, 16 * MIB);
        assert_eq!(MADE, 784 << 10);
        assert_eq!(HELD, 258 << 10);
        assert_eq!(rotated(1), 24 * (1810 << 10));
        assert_eq!(rotated(0), 0);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: Q-287 (the journal's room). Technique: property-based
        /// testing over every pool's size and every count of journals.
        /// Oracle: specification -- what journald fills and the room above
        /// it, each within its bounds, the whole never falling as the pool
        /// or the journals grow.
        #[test]
        fn the_journal_s_room_is_within_its_bounds_and_grows_with_its_pool(
            pool in proptest::num::u64::ANY,
            more in proptest::num::u64::ANY,
            journals in 0_u64..1_000_000,
        ) {
            let kept = reservation(pool, journals);
            prop_assert_eq!(kept, filled(pool).saturating_add(room(pool, journals)));
            prop_assert!(filled(pool) <= FILLED_MOST && filled(pool) <= pool / 10);
            prop_assert!(room(pool, journals) >= ROOM_LEAST);
            prop_assert!(room(pool, journals) >= rotated(journals));
            prop_assert!(room(pool, journals) <= ROOM_MOST.max(rotated(journals)));
            let larger = pool.saturating_add(more);
            prop_assert!(reservation(larger, journals) >= kept);
            prop_assert!(reservation(pool, journals.saturating_add(1)) >= kept);
        }
    }
}
