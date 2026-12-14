// SPDX-License-Identifier: Apache-2.0

//! `backup` (round 15, V6): where a machine's pools are backed up, how it is
//! let in there, the repository's key, and how often.
//!
//! A target is declared once, in the project's `backups` -- its SFTP address
//! and its host key -- and a machine's `backup` names it ([Q-297]): every
//! machine is one of a project ([Q-271]), and `to` is a name and nothing
//! else. restic does the backing up (round 15): what reaches the target is a
//! key from the vault, never a password, and the repository's own key --
//! which restic encrypts it with -- is a secret of the vault's as well.
//!
//! [Q-271]: ../../../../docs/QUESTIONS.md
//! [Q-297]: ../../../../docs/QUESTIONS.md

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::units::Duration;
use super::{VaultRef, at};
use crate::error::{Error, Location};

/// How often a machine backs up where its file says nothing: every day.
pub const EVERY_DAYS: u64 = 1;

/// The name of the ZFS snapshot each backup run takes of every dataset of
/// its pool, at one moment, and takes away again (M19.6): `<pool>/<dataset>@`
/// and this. One name, so that what a run cut short left is found by it.
pub const SNAPSHOT: &str = "atomos-backup";

/// Where a pool's snapshots are mounted for its backup, read-only, each at
/// `<pool>/<dataset>` below it, by systemd, for as long as the backup runs,
/// in a directory root's alone (M19.6): the one place restic reads, the same
/// at every run, so that what it keeps of the last run is found again and
/// only what changed is read.
pub const MOUNTED: &str = "/run/atomos-backup";

/// The dataset a restore's check restores a pool's newest backup into,
/// `<pool>/` and this, encrypted with a key of the moment, and destroyed
/// again (M19.6): on the pool, which has the room, and never on the
/// machine's memory.
pub const STAGING: &str = "atomos-restore-check";

/// The service account a restore and its check run as (§12b): a fixed
/// account of their own, made through the account module, with the powers
/// over files a restore takes -- never root, whose process systemd and D-Bus
/// take for an administrator, and never a user of the moment, whose uid
/// the next service is given with what a restore cut short left.
pub const ACCOUNT: &str = "atomos-restore";

/// What takes away what a backup run or a restore's check made on a pool --
/// its snapshots, its staging dataset, or both -- given the pool's name and
/// `snapshots`, `staging` or `everything`.
pub const RELEASES: &str = "/usr/lib/atomos/release-a-backup";

/// Where each pool's datasets the backup takes are listed, a file a pool
/// named for it, a line a dataset: its name, a space, and where it is
/// mounted.
pub const DATASETS: &str = "/etc/atomos/backup/datasets";

/// The unit that backs the pool `pool` up.
#[must_use]
pub fn backup_unit(pool: &str) -> String {
    format!("atomos-backup-{pool}.service")
}

/// The unit that takes a backup's snapshots of the pool `pool` and lets them
/// go once the backup has ended (M19.6): the one part of a backup that holds
/// the power to administer the system, and it reaches no network.
#[must_use]
pub fn snapshot_unit(pool: &str) -> String {
    format!("atomos-backup-snapshot-{pool}.service")
}

/// The unit that takes away, as the machine starts, what a backup run or a
/// restore's check of the pool `pool` left when the machine lost its power
/// in the middle of one.
#[must_use]
pub fn release_unit(pool: &str) -> String {
    format!("atomos-backup-release-{pool}.service")
}

/// What a backup run says once it has checked that restic read its pool's
/// snapshots and nothing else: each mounted read-only at its place, the run
/// holding no power to administer the system, and the backup restic made
/// naming that place alone.
pub const FROM_SNAPSHOTS: &str = "read from its datasets' snapshots alone";

/// The longest a machine may go between two backups, in days: systemd counts
/// a timer's days within a month, from its first, and a month holds a second
/// start 30 days after its first at the most.
pub const LONGEST_DAYS: u64 = 30;

/// When a timer starts a backup made every `days` days, as `OnCalendar=`
/// says it: `daily` and `weekly` for a day and a week; for any other number,
/// the first of each month and every `days` days after it, so that two
/// backups are never further apart than `days` -- a month's last stretch
/// may be shorter.
#[must_use]
pub fn calendar(days: u64) -> String {
    match days {
        1 => "daily".to_owned(),
        7 => "weekly".to_owned(),
        _ => format!("*-*-1/{days}"),
    }
}

/// A machine's backup, as its file writes it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    /// Where: the name of a target in the project's `backups`.
    pub to: Spanned<String>,
    /// The key the machine is let in at the target with: a vault reference
    /// -- or, unwritten, atomos's own entry ([`login_entry`]), which the
    /// build makes and whose public half it puts beside the project's keys,
    /// for the target to admit.
    #[serde(default)]
    pub login_key: Option<Spanned<VaultRef>>,
    /// The repository's key, which restic encrypts it with: a vault
    /// reference -- or, unwritten, atomos's own entry
    /// ([`repository_entry`]), which the build makes.
    #[serde(default)]
    pub repository_key: Option<Spanned<VaultRef>>,
    /// How often: a duration in whole days, `1d` unless written.
    #[serde(default)]
    pub every: Option<Spanned<Duration>>,
    /// The target `to` names, as the project declares it: never written,
    /// found as the project is assembled.
    #[serde(skip)]
    pub target: Option<Destination>,
}

/// The entry of the project's vault atomos makes for the key `machine` is let
/// in at its target with, where its file names none: `backup_login_<machine>`
/// -- with an underscore, which no name a person gives an entry has.
#[must_use]
pub fn login_entry(machine: &str) -> String {
    format!("backup_login_{machine}")
}

/// The entry atomos makes for `machine`'s repository key, where its file
/// names none: `backup_repository_<machine>`.
#[must_use]
pub fn repository_entry(machine: &str) -> String {
    format!("backup_repository_{machine}")
}

impl Backup {
    /// The entry the key `machine` is let in with is in: the one written,
    /// or atomos's own.
    #[must_use]
    pub fn login(&self, machine: &str) -> String {
        self.login_key.as_ref().map_or_else(
            || login_entry(machine),
            |written| written.value.entry().to_owned(),
        )
    }

    /// The entry `machine`'s repository key is in: the one written, or
    /// atomos's own.
    #[must_use]
    pub fn repository(&self, machine: &str) -> String {
        self.repository_key.as_ref().map_or_else(
            || repository_entry(machine),
            |written| written.value.entry().to_owned(),
        )
    }

    /// How many days apart it backs up: written, or every day.
    #[must_use]
    pub fn days(&self) -> u64 {
        self.every
            .as_ref()
            .and_then(|every| every.value.whole_days())
            .unwrap_or(EVERY_DAYS)
    }

    /// When its timer starts it, as `OnCalendar=` says it ([`calendar`]).
    #[must_use]
    pub fn calendar(&self) -> String {
        calendar(self.days())
    }
}

/// A target the project names: an SFTP server, written once for every
/// machine that backs up there.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    /// Its name, which a machine's `backup.to` says.
    pub name: Spanned<String>,
    /// Its address, a URL: `sftp://user@host/path`, a port after the host where it
    /// is not 22.
    pub url: Spanned<String>,
    /// Its host key: `<type> <base64>`, as its `ssh_host_*_key.pub` has it.
    pub host_key: Spanned<String>,
}

/// The host key types a server's key is: what an SSH client checks a server
/// by. ECDSA too, which a NAS often has -- it is the server's, not a login's.
const HOST_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
];

/// A machine's backup, on its own terms: a target it can name, and what that
/// takes. That the machine has a pool to back up is the coherence check's.
pub(super) fn validate(path: &str, backup: &Backup, machine: &str) -> Result<(), Error> {
    if let Some(every) = &backup.every {
        let duration = &every.value;
        if !duration
            .whole_days()
            .is_some_and(|days| (1..=LONGEST_DAYS).contains(&days))
        {
            return Err(invalid(
                path,
                at(every),
                "backup.every",
                "not an interval a backup is made at",
                &format!("a duration in whole days, 1d to {LONGEST_DAYS}d: 1d, 7d"),
                format!("{:?}", duration.to_string()),
                "a timer counts the days of a month from its first; past 30 a month holds no \
                 second start",
            ));
        }
    }
    // Every machine is one of a project (Q-271): an address is the project
    // target's, declared there once with the host key it is checked by.
    if backup.to.value.contains("://") {
        return Err(invalid(
            path,
            at(&backup.to),
            "backup.to",
            "an address where a target's name belongs",
            "the name of a target in the project's `backups`: nas",
            format!("{:?}", backup.to.value),
            "declare the target once in the project file -- `backups: [{name: nas, url: <this \
             address>, host_key: <its host key>}]` -- and name it here: `to: nas`",
        ));
    }
    if backup.target.is_none() {
        return Err(invalid(
            path,
            at(&backup.to),
            "backup.to",
            "a target nothing names",
            "the name of a target in the project's `backups`",
            format!("{:?}", backup.to.value),
            "declare the target in the project file, `backups: [{name, url, host_key}]`, \
             under the name written here",
        ));
    }
    // Each a reference, never the secret itself, and to an entry a person
    // names -- not one of atomos's own, each of which is one machine's: the
    // CA's key, a tunnel end's, a machine vault's passphrase.
    for (field, written, made) in [
        ("backup.login_key", &backup.login_key, login_entry(machine)),
        (
            "backup.repository_key",
            &backup.repository_key,
            repository_entry(machine),
        ),
    ] {
        match written {
            Some(written) => super::vault_ref::validate(path, field, written)?,
            // atomos's own entry, of the machine's name: one the vault takes.
            None if made.len() > LONGEST_ENTRY => {
                return Err(invalid(
                    path,
                    at(&backup.to),
                    field,
                    "a key atomos would keep under a name longer than the vault takes",
                    &format!("an entry's name of {LONGEST_ENTRY} characters at the most"),
                    format!("{made}, {} characters", made.len()),
                    "name the entry the key is in, as a `vault:` reference, or shorten the \
                     machine's name",
                ));
            }
            None => {}
        }
    }
    Ok(())
}

/// The longest name a vault entry may have.
const LONGEST_ENTRY: usize = 64;

/// The project's targets, each on its own terms and each named once.
///
/// # Errors
///
/// [`Error`] at the target that is not one.
pub fn validate_targets(path: &str, targets: &[Destination]) -> Result<(), Error> {
    for target in targets {
        super::units::named(
            path,
            "backups.name",
            &target.name,
            super::units::NAME,
            "a machine's `backup.to` names it",
        )?;
        sftp(path, &target.url, "backups.url")?;
        validate_host_key(path, &target.host_key, "backups.host_key")?;
    }
    let names: Vec<Spanned<String>> = targets.iter().map(|target| target.name.clone()).collect();
    super::once(path, &names, "backups.name", "backup target")
}

/// `sftp://user@host/path`, a port after the host where it is not 22: a user
/// of the account's characters, a host by name or IPv4 address, an absolute
/// path with nothing a shell or a URL would read into.
fn sftp(path: &str, to: &Spanned<String>, field: &str) -> Result<(), Error> {
    if sftp_parts(&to.value).is_some() {
        return Ok(());
    }
    Err(invalid(
        path,
        at(to),
        field,
        "not an SFTP address restic can back up to",
        "sftp://user@host/path, :port after the host where it is not 22: \
         sftp://restic@nas.example.com/srv/restic",
        format!("{:?}", to.value),
        "the account on the target, the target, and the directory the repository is in",
    ))
}

/// The user, the host, the port and the path of an SFTP address, if it is one.
#[must_use]
pub fn sftp_parts(address: &str) -> Option<(&str, &str, u16, &str)> {
    let rest = address.strip_prefix("sftp://")?;
    let (user, rest) = rest.split_once('@')?;
    let slash = rest.find('/')?;
    let (host, directory) = rest.split_at(slash);
    let (host, port) = match host.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok().filter(|port| *port > 0)?),
        None => (host, 22),
    };
    let user_fine = user
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && user.len() <= 32
        && user
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b));
    let host_fine = super::dns_name(host) || host.parse::<std::net::Ipv4Addr>().is_ok();
    let directory_fine = directory.len() > 1
        && !directory.contains("//")
        && directory
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b));
    (user_fine && host_fine && directory_fine).then_some((user, host, port, directory))
}

/// `<type> <base64>`, a server's key type, on one line.
fn validate_host_key(path: &str, key: &Spanned<String>, field: &str) -> Result<(), Error> {
    let value = key.value.trim();
    let mut parts = value.split_whitespace();
    let (kind, body) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    let fine = HOST_KEY_TYPES.contains(&kind)
        && body.len() >= 16
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        && !value.chars().any(char::is_control);
    if fine {
        return Ok(());
    }
    Err(invalid(
        path,
        at(key),
        field,
        "not a host key",
        &format!(
            "one of {}, then its base64 body, as the target's ssh_host_*_key.pub has it",
            HOST_KEY_TYPES.join(", ")
        ),
        format!("{:?}", value.chars().take(40).collect::<String>()),
        "read it off the target: `ssh-keyscan -t ed25519 <host>`, checked against what the \
         target says of itself",
    ))
}

fn invalid(
    path: &str,
    location: Location,
    field: &str,
    problem: &str,
    expected: &str,
    found: String,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}
