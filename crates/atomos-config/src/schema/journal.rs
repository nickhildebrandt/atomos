// SPDX-License-Identifier: Apache-2.0

//! How long the journal keeps what it is told, and how much of a pool it may
//! take (Q-136).
//!
//! Everything an atomos machine runs logs to the journal, the owner's rule:
//! there is nothing to switch on and nothing here to switch off. Where the
//! machine has a pool, the journal is kept there, in a subvolume of its own on
//! the first one; where it has none, it is kept in memory for the boot, at most
//! [`IN_MEMORY`], which is not a field -- memory is the machine's, and a bigger
//! journal in it is the one thing nobody can sensibly want.
//!
//! ```yaml
//! journal:
//!   keep: 90d
//!   size: 2GiB
//! ```
//!
//! A journal kept on a pool is sealed (Q-439, decision 0083), and nothing
//! here turns that off: see [`atomos_vault::sealing`].
//!
//! Both are optional. Without `keep`, what is older than [`KEEP`] days goes:
//! the BSI's minimum standard for logging (2.1, 2024) names ninety days, long
//! enough to look back at an attack found weeks later, and what the journal
//! knows about people -- their addresses, their names -- is kept no longer
//! than that unless somebody decides otherwise. Without `size`, journald's own
//! rule: a tenth of the pool, at most 4 GiB, and always 15 % of it free.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use super::units::{Duration, Size};
use crate::error::Error;

/// How many days an entry is kept when `keep` is not written.
pub const KEEP: u32 = 90;

/// The longest `keep` may be: ten years, past which a number is a mistake
/// rather than a decision.
const LONGEST: u32 = 3650;

/// The most the journal holds in memory, in bytes: on a machine without a
/// pool all of it, and on one with a pool what arrives before the pool is
/// mounted.
pub const IN_MEMORY: u64 = 64 << 20;

/// The dataset the journal is kept in, on the first pool: a name atomos
/// keeps for its own, which no dataset a configuration declares can have.
pub const DATASET: &str = "atomos-journal";

/// Where journald keeps a journal that outlives a boot.
pub const DIRECTORY: &str = "/var/log/journal";

/// The dataset the journal's sealing key is kept in where the journal is
/// sealed (Q-439): on the first pool, beside the journal's and never inside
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

/// The block itself.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    /// How long an entry is kept: whole days, `90d`.
    #[serde(default)]
    pub keep: Option<Spanned<Duration>>,

    /// How much of the pool the journal may take: `2GiB`. Only where there
    /// is a pool; in memory the journal is at most [`IN_MEMORY`].
    #[serde(default)]
    pub size: Option<Spanned<Size>>,
}

impl Journal {
    /// How many days an entry is kept.
    #[must_use]
    pub fn keep_days(&self) -> u32 {
        self.keep
            .as_ref()
            .and_then(|keep| days_of(&keep.value))
            .unwrap_or(KEEP)
    }

    /// How many bytes of the pool it may take, where somebody said.
    #[must_use]
    pub fn size_bytes(&self) -> Option<u64> {
        self.size.as_ref().map(|size| size.value.bytes())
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

/// How many whole days a duration is, where it is a whole number of them.
fn days_of(keep: &Duration) -> Option<u32> {
    const DAY: u64 = 86_400_000;
    let milliseconds = keep.milliseconds();
    milliseconds
        .is_multiple_of(DAY)
        .then(|| u32::try_from(milliseconds / DAY).ok())
        .flatten()
}

/// Check the block's own fields; whether `size` has a pool to be on is the
/// coherence check's.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, journal: &Journal) -> Result<(), Error> {
    if let Some(keep) = &journal.keep
        && !days_of(&keep.value).is_some_and(|days| (1..=LONGEST).contains(&days))
    {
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
    if let Some(size) = &journal.size
        && size.value.bytes() < IN_MEMORY
    {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(size),
            field: "journal.size".to_owned(),
            problem: "smaller than the journal is kept in memory".to_owned(),
            expected: "64MiB at least: 512MiB, 2GiB".to_owned(),
            found: format!("{:?}", size.value.to_string()),
            remedy: "no smaller than the 64 MiB the journal holds in memory, or the pool would \
                     keep less of it than memory does"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}
