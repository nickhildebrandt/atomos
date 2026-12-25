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
/// written at once and one rotation --, in bytes: twice the worst of eight
/// runs (QEMU, 2026-12-25, a pool of 2 GiB; five quiet, 12970496 to
/// 13347328, and three beside four processes spinning, 12298752 to
/// 14035456). The claim fails above it: a change that writes more is
/// noticed, and the rooms ([`ROOM_LEAST`], [`ROOM_MOST`]) are proven anew.
pub const DIRTIED: u64 = 2 * 14_035_456;

/// The least room the journal's dataset keeps above what journald fills,
/// in bytes, proven by runs: the claims' own load on a full pool, at most
/// [`DIRTIED`], held at it 8 times of 8, five quiet and three beside four
/// processes spinning (QEMU, 2026-12-24), and at 96 MiB 2 times of 2,
/// where at 64 MiB it was refused once in 2 (2026-12-25). OpenZFS's model
/// of that load ([`crate::state::room`]'s, every byte dirtied charged at 24
/// times as if three groups were in flight at once) says 1 GiB for it:
/// measured to be loose by eight times, and studied in roadmap M19.64.
pub const ROOM_LEAST: u64 = 128 << 20;

/// The most room the journal's dataset keeps above what journald fills,
/// in bytes, proven by runs: the claims' own load with a service logging
/// 200 lines a second besides, which a busy server does, held at it 3 times
/// of 3 beside four processes spinning, on a pool of 2 GiB with the room set
/// by hand (QEMU, 2026-12-24), where [`ROOM_LEAST`] refused a file.
pub const ROOM_MOST: u64 = 512 << 20;

/// The share of the pool the journal's room above what journald fills is,
/// between [`ROOM_LEAST`] and [`ROOM_MOST`]: a hundredth, so that from a
/// pool of about 50 GiB on the journal holds sustained logging at hundreds
/// of lines a second on a full pool, at a price of 1 % at most.
pub const ROOM_SHARE: u64 = 100;

/// The room the journal's dataset keeps above what journald fills on a pool
/// of `pool` bytes: [`ROOM_SHARE`] of it, at least [`ROOM_LEAST`] and at most
/// [`ROOM_MOST`] -- OpenZFS charging journald's writes, which dirty records
/// all the time, at 24 times their bytes until their transaction groups are
/// synced, and one rotation, as runs proved ([`ROOM_LEAST`]). What journald
/// may fill is its own rule (journald.conf(5), `SystemMaxUse=`): a tenth of
/// the filesystem it is kept on, 4 GiB at most. The size it reads is the
/// dataset's referenced bytes and what is available to it (`statvfs`,
/// OpenZFS's `zfs_statvfs`), never more than the pool, so journald fills a
/// tenth of the pool at most, and the dataset keeps that tenth and this
/// above it (decisions 0094, 0100; `super::storage::journal_reservation`).
#[must_use]
pub const fn room(pool: u64) -> u64 {
    let share = pool / ROOM_SHARE;
    if share < ROOM_LEAST {
        ROOM_LEAST
    } else if share > ROOM_MOST {
        ROOM_MOST
    } else {
        share
    }
}

// The least room holds what OpenZFS charges one writer making files, as
// every place's room does: a smaller one does not build. What journald's
// writes dirty above it the runs carry ([`ROOM_LEAST`], [`DIRTIED`]).
const _: () = assert!(crate::state::room(1) <= ROOM_LEAST);

/// Where journald keeps a journal that outlives a boot.
pub const DIRECTORY: &str = "/var/log/journal";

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
