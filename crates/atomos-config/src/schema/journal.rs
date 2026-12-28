// SPDX-License-Identifier: Apache-2.0

//! Where the journal keeps what it is told (Q-136), and for how long.
//!
//! Everything an atomos machine runs logs to the journal, the owner's rule:
//! there is nothing to switch on and nothing here to switch off. Where the
//! machine has a pool, the journal is kept there, in a dataset of its own on
//! the pool that holds the machine's state; where it has none, it is kept in memory for the boot, at most
//! [`IN_MEMORY`], which is not a field -- memory is the machine's, and a bigger
//! journal in it is the one thing nobody can sensibly want.
//!
//! How long it keeps an entry is no field of the machine's: the journal is
//! security evidence, kept for that class's period, which the project's
//! `retention` writes once for every machine of it (decision 0160,
//! [`super::retention`]). How much of the pool the journal takes is
//! atomos's standard and no field either: journald's own rule, a tenth of
//! the pool, at most 4 GiB, and always 15 % of it free.
//!
//! journald seals nothing (`Seal=no`): a machine's journal is not
//! tamper-evident until atomos seals it itself (roadmap M4.123; Q-439 as
//! amended 2026-12-22). Each person reads the entries of their own
//! programs, and the rest is for administrators (`SplitMode=uid`, Q-557).

/// The most the journal holds in memory, in bytes: on a machine without a
/// pool all of it, and on one with a pool what arrives before the pool is
/// mounted.
pub const IN_MEMORY: u64 = 64 << 20;

/// The dataset the journal is kept in, on the state pool: a name atomos
/// keeps for its own, which no dataset a configuration declares can have.
pub const DATASET: &str = "atomos-journal";

/// The most the pool may dirty in three transaction groups in a row under
/// the claims' own load on a full pool -- `exhaustion:disk_fill`: the
/// journal at journald's most, the pool filled from above, every place
/// written at once and one rotation --, in bytes: a measured tripwire, not
/// a bound derived. The rule: twice the worst measured with journald's
/// files at [`FILE_MOST`]. The runs (QEMU, 2026-12-25, on build machines
/// at a load of one to two and a half per core): the router on a pool,
/// 17622528, the worst; the flagship's gateway, 16324096; the pairwise
/// variant v1, 13424128; and the measurements on a pool of 12 GiB, 8104448
/// to 11123712 in 16 rounds, five quiet at the least room and the rest
/// beside processes spinning or a service logging 200 lines a second. One
/// more speaks for it: before the files were capped, a loaded v1 dirtied
/// 28137472, above the former bound of 28070912 (twice 14035456, the worst
/// on a pool of 2 GiB, 2026-12-24). The claim fails above it: a change that
/// writes more is noticed, and the rooms ([`ROOM_LEAST`], [`ROOM_MOST`])
/// are proven anew. What one rotation dirties is derived ([`rotated`]);
/// the rest of the dirt is every other place's writes and OpenZFS's own
/// metadata, which only runs measure.
pub const DIRTIED: u64 = 2 * 17_622_528;

/// The largest file journald writes, in bytes (`SystemMaxFileSize=`): the
/// largest whose rotation, for the [`TESTED_JOURNALS`] journals a tested
/// machine rotates at once, OpenZFS's charge holds in [`ROOM_LEAST`]
/// ([`rotated`]: 127.3 MiB at 16 MiB, 163 MiB at 32 MiB). journald's own
/// rule -- an eighth of what it keeps at most, at most 128 MiB -- makes
/// files of 128 MiB on every pool of about 10 GiB and more, whose rotation
/// of three journals dirtied 14.30 MB in one transaction group (QEMU,
/// 2026-12-25, a pool of 12 GiB; [`rotated`]'s model says 14.6 MB), charged
/// 343 MB against the 295 MB the journal had left, and refused a file made
/// there 3 times in 8. The cost: a journal at journald's most of 4 GiB is
/// 256 files rather than 32, which `journalctl` merges as it reads, each
/// removed whole by its days (decision 0295) -- a departure from journald's
/// default that decision 0100 as amended 2026-12-25 records.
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
/// records of [`crate::state::RECORD`] and one more where it straddles them;
/// beside it what any file made dirties and holds
/// ([`crate::state::MADE`], [`crate::state::HELD`]), and the archive's
/// header, a record. All of it charged at [`crate::state::INFLATION`] while
/// its group is in flight (decision 0094 as amended 2026-12-24): 1810 KiB a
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
/// reservation is taken from what is left above it
/// (`super::storage::reservable`), so the slop never eats the room. The
/// pool's size: journald's share of it, a tenth and at most 4 GiB, is what
/// the reservation keeps beneath the room; the charge of a rotation is that
/// of its files' size alone, at most [`FILE_MOST`] however large the pool,
/// and the pool's size raises the room only by [`ROOM_SHARE`]. The dirty
/// data a pool lets be in flight (`zfs_dirty_data_max`, a tenth of memory,
/// at most 4 GiB) bounds a group far above a rotation's 4.8 MB, so one
/// rotation's files are dirtied in one group, and it bounds no room: 24
/// times a group at that most is more than any room. What the rest of a
/// machine dirties beside the rotation on a full pool is measured instead,
/// and held to [`DIRTIED`], so that a change that writes more is noticed
/// before the room is outgrown.
#[must_use]
pub const fn rotated(journals: u64) -> u64 {
    use crate::state::{HELD, INFLATION, MADE, RECORD};
    let table = FILE_MOST * 4 / 768 / 3 * 16;
    let records = (table.div_ceil(RECORD) + 1) * RECORD;
    INFLATION * journals * (records + MADE + HELD + RECORD)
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

/// The room the journal's dataset keeps above what journald fills on a pool
/// of `pool` bytes for `journals` journals: [`ROOM_SHARE`] of the pool, at
/// least [`ROOM_LEAST`] and at most [`ROOM_MOST`], and never less than a
/// rotation of every journal at once charges ([`rotated`]) -- OpenZFS
/// charging journald's writes, which dirty records all the time, at 24
/// times their bytes until their transaction groups are synced. What
/// journald may fill is its own rule (journald.conf(5), `SystemMaxUse=`): a
/// tenth of the filesystem it is kept on, 4 GiB at most. The size it reads
/// is the dataset's referenced bytes and what is available to it
/// (`statvfs`, OpenZFS's `zfs_statvfs`), never more than the pool, so
/// journald fills a tenth of the pool at most, and the dataset keeps that
/// tenth and this above it (decisions 0094, 0100;
/// `super::storage::journal_reservation`). `journals` is a machine's
/// [`TESTED_JOURNALS`] and one for each person it declares
/// (`crate::schema::Config::journals`).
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

// The least room holds what OpenZFS charges one writer making files, as
// every place's room does: a smaller one does not build.
const _: () = assert!(crate::state::room(1) <= ROOM_LEAST);

/// Where journald keeps a journal that outlives a boot.
pub const DIRECTORY: &str = "/var/log/journal";

/// The diagnostic record's namespace of journald (decision 0352), whose
/// directory is `<machine-id>.atomos-record` beside the journal's.
pub const RECORD: &str = "atomos-record";

/// The diagnostic record's own dataset on the pool that keeps the journal,
/// where the image raises detail (decision 0352): with a quota and a
/// reservation of its own, so that it never takes the journal's room, and
/// left out of the pool's backups -- personal detail, bounded in age.
pub const RECORD_DATASET: &str = "atomos-record";

/// Where the record's dataset is mounted: a place of its own, as journald's
/// namespace keeps its files in a directory named by the machine's ID,
/// which no unit of a build can name -- that directory is a link to this
/// one, made at every start (`tmpfiles.d`'s `%m`).
pub const RECORD_DIRECTORY: &str = "/var/log/atomos-record";

/// The record's room on a pool: a tenth of the journal's largest, in whole
/// MiB -- its journald's bound, and its dataset's quota and reservation.
pub const RECORD_ROOM: u64 = super::storage::JOURNAL_RESERVATION_MOST / 10 / (1 << 20) * (1 << 20);

/// How long the record keeps an entry, at most: the longest raised detail
/// lasts ([`super::diagnostics::LONGEST_DAYS`]), kept by
/// `atomos-time retain-journal` as the journal's days are ([`RETENTION`]).
pub const RECORD_DAYS: i64 = super::diagnostics::LONGEST_DAYS;

/// Why a machine's journal proves nothing about itself, as every command
/// says it (Q-439 as amended 2026-12-22): journald seals nothing, and
/// atomos's own sealer is not built yet.
pub const NOT_TAMPER_EVIDENT: &str = "journald seals nothing, and atomos's own sealer is not \
                                      built (M4.123) -- until then a journal kept on a pool is \
                                      not tamper-evident: whoever becomes root on the machine \
                                      can change or remove an entry without a trace";

/// Where it keeps the journal in memory: on a machine with no pool all of
/// it, and on one with a pool what arrives before the pool is mounted.
pub const VOLATILE_DIRECTORY: &str = "/run/log/journal";

/// The unit that keeps the journal for the security evidence's period
/// (`retention.security_evidence`, decision 0160) by the clock as the time
/// service set it (decision 0295): `atomos-time retain-journal`,
/// now and then, in place of journald's own `MaxRetentionSec=`, which
/// judges an entry by the clock as it read when the entry came -- off by
/// the boot's step on a machine whose clock started wrong.
pub const RETENTION: &str = "atomos-time-retain-journal";

/// The group the journal's directory belongs to, which journald writes it
/// as and its readers read it through: systemd's own rule of `tmpfiles.d`
/// gives [`DIRECTORY`] to `root` and this group, setgid, as the machine
/// starts.
pub const GROUP: &str = "systemd-journal";

/// A size as journald reads one: a binary unit where it is a whole number of
/// one.
#[must_use]
pub fn for_journald(bytes: u64) -> String {
    for (unit, factor) in [
        ("T", 1u64 << 40),
        ("G", 1 << 30),
        ("M", 1 << 20),
        ("K", 1 << 10),
    ] {
        if bytes.is_multiple_of(factor) {
            return format!("{}{unit}", bytes / factor);
        }
    }
    bytes.to_string()
}
