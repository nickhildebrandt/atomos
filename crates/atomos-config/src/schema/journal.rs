// SPDX-License-Identifier: Apache-2.0

//! How long the journal keeps what it is told (Q-136).
//!
//! Everything an atomos machine runs logs to the journal, the owner's rule:
//! there is nothing to switch on and nothing here to switch off. Where the
//! machine has a pool, the journal is kept there, in a dataset of its own on
//! the pool that holds the machine's state; where it has none, it is kept in memory for the boot, at most
//! [`IN_MEMORY`], which is not a field -- memory is the machine's, and a bigger
//! journal in it is the one thing nobody can sensibly want.
//!
//! ```yaml
//! journal:
//!   keep: 90d
//! ```
//!
//! journald seals nothing (`Seal=no`): a machine's journal is not
//! tamper-evident until atomos seals it itself (roadmap M4.123; Q-439 as
//! amended 2026-12-22). Each person reads the entries of their own
//! programs, and the rest is for administrators (`SplitMode=uid`, Q-557).
//!
//! `keep` is a choice, written on every machine (Q-518, decision 0100):
//! forensics against data minimisation (GDPR Art. 5(1)(e)), which a
//! project's purpose decides. [`RECOMMENDED`] days is what atomos
//! recommends: the BSI's minimum standard for logging (2.1, 2024) names
//! ninety days, long enough to look back at an attack found weeks later,
//! and what the journal knows about people -- their addresses, their names --
//! is kept no longer than that. How much of the pool the journal takes is
//! atomos's standard and no field: journald's own rule, a tenth of the pool,
//! at most 4 GiB, and always 15 % of it free.

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::removed::{JournalSize, Removed};
use super::units::Duration;
use crate::error::Error;

/// How many days atomos recommends an entry is kept: what `init` writes, and
/// a refusal of a machine that writes none proposes.
pub const RECOMMENDED: u32 = 90;

/// The longest `keep` may be: ten years, past which a number is a mistake
/// rather than a decision.
const LONGEST: u32 = 3650;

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

/// The unit that keeps the journal for [`Journal::keep`] by the clock as
/// the time service set it (decision 0295): `atomos-time retain-journal`,
/// now and then, in place of journald's own `MaxRetentionSec=`, which
/// judges an entry by the clock as it read when the entry came -- off by
/// the boot's step on a machine whose clock started wrong.
pub const RETENTION: &str = "atomos-time-retain-journal";

/// The group the journal's directory belongs to, which journald writes it
/// as and its readers read it through: systemd's own rule of `tmpfiles.d`
/// gives [`DIRECTORY`] to `root` and this group, setgid, as the machine
/// starts.
pub const GROUP: &str = "systemd-journal";

/// The block itself.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    /// How long an entry is kept: whole days, `90d`. The block's one field,
    /// which a block written says.
    pub keep: Spanned<Duration>,

    /// How much of the pool the journal may take: removed, and refused
    /// where written ([`JournalSize`]).
    #[serde(default)]
    pub size: Removed<JournalSize>,
}

impl Journal {
    /// How many whole days an entry is kept, a part of a day left out --
    /// the check of the file refuses a `keep` that is no whole number of
    /// days from one to ten years.
    #[must_use]
    pub fn keep_days(&self) -> u32 {
        u32::try_from(self.keep.value.milliseconds() / DAY).unwrap_or(u32::MAX)
    }
}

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

/// A day, in milliseconds.
const DAY: u64 = 86_400_000;

/// How many whole days a duration is, where it is a whole number of them.
fn days_of(keep: &Duration) -> Option<u32> {
    let milliseconds = keep.milliseconds();
    milliseconds
        .is_multiple_of(DAY)
        .then(|| u32::try_from(milliseconds / DAY).ok())
        .flatten()
}

/// Check the block's own field.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, journal: &Journal) -> Result<(), Error> {
    let keep = &journal.keep;
    if !days_of(&keep.value).is_some_and(|days| (1..=LONGEST).contains(&days)) {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(keep),
            field: "journal.keep".to_owned(),
            problem: "not a number of days the journal can keep".to_owned(),
            expected: "whole days, from 1d to 3650d: 30d, 90d, 365d".to_owned(),
            found: format!("{:?}", keep.value.to_string()),
            remedy: "write it in days; a week is 7d, a year 365d".to_owned(),
        }
        .at());
    }
    Ok(())
}
