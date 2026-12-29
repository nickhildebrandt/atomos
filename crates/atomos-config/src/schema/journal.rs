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
/// files at [`atomos_journal::room::FILE_MOST`]. The runs (QEMU, 2026-12-25, on build machines
/// at a load of one to two and a half per core): the router on a pool,
/// 17622528, the worst; the flagship's gateway, 16324096; the pairwise
/// variant v1, 13424128; and the measurements on a pool of 12 GiB, 8104448
/// to 11123712 in 16 rounds, five quiet at the least room and the rest
/// beside processes spinning or a service logging 200 lines a second. One
/// more speaks for it: before the files were capped, a loaded v1 dirtied
/// 28137472, above the former bound of 28070912 (twice 14035456, the worst
/// on a pool of 2 GiB, 2026-12-24). The claim fails above it: a change that
/// writes more is noticed, and the rooms
/// ([`atomos_journal::room::ROOM_LEAST`], [`atomos_journal::room::ROOM_MOST`])
/// are proven anew. What one rotation dirties is derived
/// ([`atomos_journal::room::rotated`]);
/// the rest of the dirt is every other place's writes and OpenZFS's own
/// metadata, which only runs measure.
pub const DIRTIED: u64 = 2 * 17_622_528;

// The least room holds what OpenZFS charges one writer making files, as
// every place's room does: a smaller one does not build.
const _: () = assert!(crate::state::room(1) <= atomos_journal::room::ROOM_LEAST);

/// Where journald keeps a journal that outlives a boot.
pub const DIRECTORY: &str = "/var/log/journal";

/// systemd's unit that moves the journal onto the pool as the machine
/// starts and asks journald to leave it as the machine stops.
pub const FLUSH: &str = "systemd-journal-flush.service";

/// The unit that has journald write the journal to the pool again once
/// the journal's mount is back (ESC-57): [`FLUSH`] stops with the mount it
/// requires, and its stop has journald leave the pool for memory; a start
/// of the mount pulls in nothing that requires it, so without this unit
/// journald kept writing to memory for the rest of the boot. The mount
/// wants it; it pulls nothing in, so no job of the mount's outlives the
/// transaction that had no other need of it.
pub const BACK: &str = "atomos-journal-back.service";

/// journalctl, by its path.
pub const JOURNALCTL: &str = "/usr/bin/journalctl";

/// What [`FLUSH`]'s stop asks of journald as the package ships it, the one
/// command of its unit (`ExecStop=journalctl --smart-relinquish-var`, by
/// systemd's search path): to leave the pool, and nothing before it.
pub const RELINQUISH: &str = "--smart-relinquish-var";

/// [`FLUSH`]'s stop where the journal is kept on a pool
/// (REQ-OBSERVE-391), a command each, word by word: journald synchronised
/// -- every record sent before it written -- and then asked to leave the
/// pool, as the package asks it ([`RELINQUISH`]).
pub const SYNCHRONISED_STOP: [&[&str]; 2] = [&[JOURNALCTL, "--sync"], &[JOURNALCTL, RELINQUISH]];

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
pub const RECORD_ROOM: u64 = atomos_journal::room::FILLED_MOST / 10 / (1 << 20) * (1 << 20);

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

/// What a run of [`RETENTION`] says last, and only, where it kept the
/// journal for `days` -- every file read, every archive past the days
/// removed, none held -- as the journal keeps the line: the run's own
/// verdict, which `journal:keep` reads, since systemd 257 may count the
/// run done while it still runs, kill it and record a success. The text of
/// the catalogue's `journal-kept` (`atomos_journal::message::time`) behind
/// the name a program's stream gives it at its head
/// (`atomos_journal::identity`) -- the retention's unit says its lines on
/// its stream, as its program ends by itself --, its words
/// `atomos_time::program::kept`'s, written here again because the
/// configuration depends on no program of the machine's, and held equal to
/// them by the journal module's test.
#[must_use]
pub fn retention_kept(days: u64) -> String {
    format!(
        "[{}] the journal is kept for {days} days: every archived file past them is removed, \
         and none is held",
        atomos_journal::message::time::journal_kept_id()
    )
}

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
