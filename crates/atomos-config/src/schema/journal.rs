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
