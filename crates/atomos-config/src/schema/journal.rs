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
//! A journal kept on a pool is sealed (Q-439, decision 0083), and nothing
//! here turns that off: see [`atomos_vault::sealing`].

/// The most the journal holds in memory, in bytes: on a machine without a
/// pool all of it, and on one with a pool what arrives before the pool is
/// mounted.
pub const IN_MEMORY: u64 = 64 << 20;

/// The dataset the journal is kept in, on the state pool: a name atomos
/// keeps for its own, which no dataset a configuration declares can have.
pub const DATASET: &str = "atomos-journal";

/// Where journald keeps a journal that outlives a boot.
pub const DIRECTORY: &str = "/var/log/journal";

/// The dataset the journal's sealing key is kept in where the journal is
/// sealed (Q-439): on the state pool, beside the journal's and never inside
/// it. journald reads the key at `<`[`DIRECTORY`]`>/<machine ID>/fss`, a
/// link here. Every copy of the key a snapshot or a backup kept would let a
/// root intruder take an older epoch's key and seal again whatever was
/// written since, so nothing snapshots this dataset and no backup takes it
/// ([`crate::schema::Config::never_snapshotted`]).
pub const SEALING_DATASET: &str = "atomos-journal-sealing";

/// Where [`SEALING_DATASET`] is mounted: root's alone.
pub const SEALING_DIRECTORY: &str = "/var/lib/atomos-journal-sealing";

/// Where an image whose journal is sealed lists the keys its verification
/// key is escrowed to (Q-439): one OpenSSH line each, every administrator
/// the project admits and its recovery key
/// ([`atomos_vault::sealing::recipients`]).
pub const RECIPIENTS: &str = "/etc/atomos/journal-recipients";

/// The unit that makes the journal's sealing key at the machine's first
/// start and escrows the key that verifies it (Q-439).
pub const SEALING: &str = "atomos-journal-seal";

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
