// SPDX-License-Identifier: Apache-2.0

//! `backup` ([Q-454], [decision 0058]): a project's machines backed up by ZFS
//! raw sends, pulled by the backup hub of their site, which holds no key.
//!
//! Nobody writes where a machine backs up. A pool that `holds: backups` makes
//! its machine its site's hub, and every single machine of that site with a
//! pool is backed up there: the hub pulls each of its datasets' snapshots as
//! a raw stream -- the blocks as they lie on the disk, encrypted with the
//! dataset's own key -- receives them into a dataset of its own and thins
//! them by `zfs destroy`, none of which needs the key. The project's
//! `backup` says how often and how long, and nothing else; its absence is
//! its defaults.
//!
//! [Q-454]: ../../../../docs/QUESTIONS.md
//! [decision 0058]: ../../../../docs/decisions/0058-the-backup-role.md

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use super::units::Duration;
use crate::error::{Error, Location};
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// How often atomos recommends a machine is backed up, in days: every day
/// -- the most data a loss may cost.
pub const EVERY_DAYS: u64 = 1;

/// The longest a machine may go between two backups, in days: systemd counts
/// a timer's days within a month, from its first, and a month holds a second
/// start 30 days after its first at the most.
pub const LONGEST_DAYS: u64 = 30;

/// How long atomos recommends a hub keeps a backup, in days: 90, a quarter
/// -- longer than an intrusion commonly goes unseen before the data it
/// encrypted is missed.
pub const KEEP_DAYS: u64 = 90;

/// The longest a hub may keep a backup, in days: ten years, the longest
/// retention duty commercial law commonly sets.
pub const LONGEST_KEEP_DAYS: u64 = 3650;

/// How long a machine keeps its own snapshots, in days: two weeks, the
/// window from which a single file comes back at once, without the hub.
pub const LOCAL_KEEP_DAYS: u64 = 14;

/// How long a machine keeps the bookmark of each of its snapshots, in days:
/// as long as a hub keeps a backup at the most, so that a hub that was away
/// for that long still continues its chain incrementally. A bookmark is a
/// few hundred bytes and holds no block.
pub const BOOKMARK_DAYS: u64 = LONGEST_KEEP_DAYS;

/// What every snapshot and bookmark of the backup's begins with, before the
/// moment it was taken, `YYYYMMDDTHHMMSSZ`: atomos's own spelling, which no
/// name the operator gives begins with.
pub const SNAPSHOT_PREFIX: &str = "atomos-";

/// The dataset of a hub's pool its backups are received below:
/// `<pool>/atomos-backups/<machine>/<its pool>/<dataset>/<generation>`, a
/// generation named for the snapshot it began with. Never mounted, and
/// read-only: what lies below it is ciphertext the hub cannot open.
pub const RECEIVED: &str = "atomos-backups";

/// The dataset of a machine's pool a restore receives its pool's backups
/// into, before they take the place of the live ones:
/// `<pool>/atomos-restore/<dataset>`.
pub const STAGING: &str = "atomos-restore";

/// The dataset of a machine's pool a restore moves the live datasets it
/// replaces into, `<pool>/atomos-replaced/<dataset>`: kept, never mounted,
/// until the restore is confirmed (`atomos restore --confirm`).
pub const REPLACED: &str = "atomos-replaced";

/// The TCP port every machine's backup endpoint answers on: its own SSH
/// server, which runs the backup's one program and nothing else.
pub const PORT: u16 = 2022;

/// The account the backup endpoint runs as, and the hub logs in as: it may
/// send a dataset's snapshots raw and nothing more (`zfs allow`).
pub const ENDPOINT_ACCOUNT: &str = "atomos-backup";

/// The account that takes a machine's snapshots, bookmarks and signs them,
/// and thins them: it reaches no network.
pub const SNAPSHOT_ACCOUNT: &str = "atomos-snapshot";

/// What the account a hub receives one machine's backups as begins with,
/// before the machine's place among the machines the hub pulls, from one
/// ([`receive_account`]).
pub const RECEIVE_ACCOUNTS: &str = "atomos-receive-";

/// The account a hub receives the backups of the machine at `position`
/// among those it pulls, from one, as: it may add a dataset and a snapshot
/// below that machine's part of [`RECEIVED`] alone, and never roll one back
/// or destroy one. Numbered rather than named for the machine: a machine's
/// name may be longer than an account's.
#[must_use]
pub fn receive_account(position: usize) -> String {
    format!("{RECEIVE_ACCOUNTS}{position}")
}

/// The account that thins what a hub received: it reaches no network.
pub const THIN_ACCOUNT: &str = "atomos-thin";

/// The account a restore fetches a pool's backups as, and takes them away
/// again: it holds no key.
pub const RESTORE_ACCOUNT: &str = "atomos-restore";

/// Every account of the backup's of a fixed name, each holding one power of
/// ZFS's through its delegation and nothing of root's; a hub's receiving
/// accounts are [`receive_account`]'s besides.
pub const ACCOUNTS: [&str; 4] = [
    ENDPOINT_ACCOUNT,
    SNAPSHOT_ACCOUNT,
    THIN_ACCOUNT,
    RESTORE_ACCOUNT,
];

/// The powers of ZFS's the endpoint's account holds on each dataset it
/// sends, as `zfs allow` grants and lists them: a raw stream of an encrypted
/// dataset and nothing in the clear (`send:encrypted`, which the kernel
/// holds whatever a receiver asks), and the holds that keep a snapshot while
/// it is sent.
pub const SENDS: &str = "hold,release,send:encrypted";

/// The powers the snapshots' account holds on each dataset: taking a
/// snapshot, its bookmark, its signature ([`SIGNED`]), and destroying what
/// is past keeping. `mount`, which ZFS asks beside `snapshot` and `destroy`,
/// mounts nothing on Linux, where only root mounts.
pub const SNAPSHOTS: &str = "bookmark,destroy,mount,snapshot,userprop";

/// The powers a hub's receiving account holds below its machine's part of
/// [`RECEIVED`]: adding a dataset and a snapshot, holding the newest, and
/// saying when it received one and how it was signed -- never `receive`,
/// which would roll one back (`-F`), and never `destroy`.
pub const RECEIVES: &str = "create,hold,mount,receive:append,release,userprop";

/// The powers a hub's thinning account holds below [`RECEIVED`]: destroying
/// what is past keeping, which a hold refuses it for the newest.
pub const THINS: &str = "destroy,mount";

/// The powers the restore's account holds below [`STAGING`]: receiving a
/// pool's backups there, saying which moment they are of, and taking them
/// away again. No key: the check that opens them is root's.
pub const RESTORES: &str = "create,destroy,mount,receive:append,userprop";

/// Where the backup's settings are kept, as `sh` reads them: names,
/// addresses and how many days a hub keeps a backup (`keep=`), never a
/// secret.
pub const SETTINGS: &str = "/etc/atomos/backup/settings";

/// Where each pool's datasets the backup takes are listed, a file a pool
/// named for it, a line a dataset: its name, a space, where it is mounted,
/// a space, and the key that opens it -- `pool` or `early`.
pub const DATASETS: &str = "/etc/atomos/backup/datasets";

/// Where an image carries the restore order of each pool it was built with
/// ([`Order`]), a file a pool named for it.
pub const ORDERS: &str = "/etc/atomos/backup/restore";

/// Whose signature a snapshot's is, as `ssh-keygen -Y verify` reads it: the
/// machine's own key ([`signer_entry`]), for the namespace [`NAMESPACE`].
pub const ALLOWED_SIGNERS: &str = "/etc/atomos/backup/allowed_signers";

/// The namespace of every signature of the backup's (SSHSIG), and the first
/// word of what it signs: `atomos-backup <machine> <pool>/<dataset>@<snapshot>
/// <guid>`.
pub const NAMESPACE: &str = "atomos-backup";

/// The directory of the moment marker ([`MOMENT_MARKER`]) below where each
/// dataset of a pool's key is mounted: the snapshots' account's own, made
/// right before each snapshot ([`mark_unit`]).
pub const MARKER_DIRECTORY: &str = ".atomos-backup";

/// The moment marker: the file each dataset of a pool's key holds, below
/// where it is mounted, written as the snapshot is taken --
/// `atomos-backup <machine> <pool>/<dataset>@<snapshot>`, the line a
/// signature covers but for the GUID. Inside the encrypted dataset, it is
/// covered by ZFS's MACs with the data, which a hub without the key can
/// neither forge nor alter: a snapshot sent back under another's name or
/// GUID names its own moment, which the check holds to the moment asked.
pub const MOMENT_MARKER: &str = ".atomos-backup/moment";

/// The directory of the [`MOMENT_MARKER`] of the dataset mounted at `path`.
#[must_use]
pub fn marker_directory(path: &str) -> String {
    format!("{}/{MARKER_DIRECTORY}", path.trim_end_matches('/'))
}

/// What the check says of a dataset whose moment marker names the moment
/// asked: the words a claim finds in the journal.
pub const MARKED_MOMENT: &str = "its moment marker names it";

/// The user property each snapshot of the backup's carries its signature
/// in, one line of base64: set by the machine as it takes it, and by the
/// hub as it receives it, from the machine's list.
pub const SIGNED: &str = "atomos:backup-signed";

/// The user property a hub keeps on each snapshot it received: when, by its
/// own clock, in seconds since the epoch -- what it thins by, never the time
/// the machine says it took the snapshot.
pub const RECEIVED_AT: &str = "atomos:backup-received";

/// The user property of a pool's [`STAGING`] that says which moment what it
/// holds is of.
pub const MOMENT: &str = "atomos:restore-moment";

/// The user property of a pool's [`STAGING`] that says which restore order
/// what it holds was fetched and checked for; of its [`REPLACED`], which
/// restore moved what it holds there.
pub const ORDERED: &str = "atomos:restore-order";

/// The user property of a pool that says the restore order it carried out
/// last.
pub const RESTORED: &str = "atomos:restored";

/// The user property of a pool that says the restore whose replaced datasets
/// were destroyed last, as confirmed.
pub const CONFIRMED: &str = "atomos:restore-confirmed";

/// What a backup run of a machine's says once it has taken its snapshots:
/// the words a claim finds in the journal.
pub const SNAPSHOTTED: &str = "are snapshotted at one moment";

/// What a hub's pull says of each dataset it brought up to date.
pub const PULLED: &str = "is backed up as of";

/// What a check says of each dataset it read whole.
pub const READ_WHOLE: &str = "files read whole";

/// The unit that makes the directories of the moment markers of the pool
/// `pool`, which its snapshot unit starts first.
#[must_use]
pub fn mark_unit(pool: &str) -> String {
    format!("atomos-backup-mark-{pool}.service")
}

/// The unit that takes the snapshots of the pool `pool`, bookmarks and
/// signs them and thins them, started by its timer.
#[must_use]
pub fn snapshot_unit(pool: &str) -> String {
    format!("atomos-backup-snapshot-{pool}.service")
}

/// The unit that gives the backup's accounts their powers over ZFS, as the
/// machine starts, once every pool is imported.
pub const DELEGATION_UNIT: &str = "atomos-backup-delegation.service";

/// The backup endpoint's unit: its SSH server, as [`ENDPOINT_ACCOUNT`].
pub const ENDPOINT_UNIT: &str = "atomos-backup-endpoint.service";

/// The unit by which a hub pulls the machine `machine`, started by its timer.
#[must_use]
pub fn pull_unit(machine: &str) -> String {
    format!("atomos-backup-pull-{machine}.service")
}

/// The unit that thins what a hub received, started by its timer.
pub const THIN_UNIT: &str = "atomos-backup-thin.service";

/// The unit that fetches the pool `pool`'s newest backups from the hub
/// into [`STAGING`], for a check.
#[must_use]
pub fn fetch_unit(pool: &str) -> String {
    format!("atomos-restore-fetch-{pool}.service")
}

/// The unit that checks what [`fetch_unit`] fetched: each dataset's GUID
/// one this machine took, and every file read with the pool's key.
#[must_use]
pub fn check_unit(pool: &str) -> String {
    format!("atomos-restore-check-{pool}.service")
}

/// The unit that takes away what a fetch left in [`STAGING`], after a check
/// and as the machine starts.
#[must_use]
pub fn release_unit(pool: &str) -> String {
    format!("atomos-restore-release-{pool}.service")
}

/// The unit that fetches what the pool `pool`'s restore order asks for, as
/// the machine starts, where it is not carried out yet.
#[must_use]
pub fn order_fetch_unit(pool: &str) -> String {
    format!("atomos-restore-order-fetch-{pool}.service")
}

/// The unit that checks what [`order_fetch_unit`] fetched, and marks it for
/// the order.
#[must_use]
pub fn order_check_unit(pool: &str) -> String {
    format!("atomos-restore-order-check-{pool}.service")
}

/// The unit that restarts the machine once [`order_check_unit`] marked what
/// it checked, so that [`restore_unit`] puts it in place.
#[must_use]
pub fn order_restart_unit(pool: &str) -> String {
    format!("atomos-restore-order-restart-{pool}.service")
}

/// The unit that carries out the pool `pool`'s restore order as the machine
/// starts, before anything of the pool's key is mounted: what was fetched
/// and checked put in the place of the live datasets, or, confirmed, what
/// they replaced destroyed.
#[must_use]
pub fn restore_unit(pool: &str) -> String {
    format!("atomos-restore-{pool}.service")
}

/// The entry of the project's vault the backup endpoint of `machine` proves
/// itself with: its SSH host key, `backup_host_<machine>`.
#[must_use]
pub fn host_entry(machine: &str) -> String {
    format!("backup_host_{machine}")
}

/// The entry the hub `hub` logs in at the machines it pulls with:
/// `backup_pull_<hub>`.
#[must_use]
pub fn pull_entry(hub: &str) -> String {
    format!("backup_pull_{hub}")
}

/// The entry `machine` logs in at its hub with to fetch its own backups
/// back: `backup_restore_<machine>`.
#[must_use]
pub fn restore_entry(machine: &str) -> String {
    format!("backup_restore_{machine}")
}

/// The entry `machine` signs each of its snapshots with, so that a restore
/// onto a pool that lost its bookmarks knows its own: `backup_signer_<machine>`.
#[must_use]
pub fn signer_entry(machine: &str) -> String {
    format!("backup_signer_{machine}")
}

/// The file beside the project's keys the public half of the backup's key
/// `entry` is kept in: its name with hyphens, `backup-host-files.pub`.
#[must_use]
pub fn public_file(entry: &str) -> String {
    format!("{}.pub", entry.replace('_', "-"))
}

/// The file in a machine's keys directory `atomos restore` writes its
/// restore orders into, and the build reads them from ([`Order`]).
pub const ORDER_FILE: &str = "restore.order";

/// What a moment of the backup's is written as, after [`SNAPSHOT_PREFIX`]:
/// `YYYYMMDDTHHMMSSZ`, in UTC.
#[must_use]
pub fn is_moment(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 16
        && bytes[8] == b'T'
        && bytes[15] == b'Z'
        && bytes[..8]
            .iter()
            .chain(&bytes[9..15])
            .all(u8::is_ascii_digit)
}

/// A pool's restore order, as `atomos restore` writes it and an image
/// carries it: a line `restore <pool> <order> <moment>` or `confirm <pool>
/// <order>`, the order named by the moment it was given ([`is_moment`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Order {
    /// Put the pool's backups as of `moment` -- or the newest -- in the
    /// place of its datasets.
    Restore {
        /// The pool.
        pool: String,
        /// The order's name.
        order: String,
        /// The moment, or `None` for the newest the hub holds.
        moment: Option<String>,
    },
    /// Destroy what the restore `order` replaced.
    Confirm {
        /// The pool.
        pool: String,
        /// The restore order confirmed.
        order: String,
    },
}

/// Why a line is no restore order.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unordered {
    /// Neither of the two shapes an order has.
    #[error("not `restore <pool> <order> <moment|newest>` or `confirm <pool> <order>`")]
    Unshaped,
    /// A pool's name that is none.
    #[error("{0:?} is not a pool's name")]
    NoPool(String),
    /// A moment that is none.
    #[error("{0:?} is not a moment, YYYYMMDDTHHMMSSZ")]
    NoMoment(String),
}

impl Order {
    /// The pool it is for.
    #[must_use]
    pub fn pool(&self) -> &str {
        match self {
            Self::Restore { pool, .. } | Self::Confirm { pool, .. } => pool,
        }
    }

    /// The order's line, without the pool, as the image carries it in the
    /// pool's file below [`ORDERS`]: `restore <order> <moment|newest>` or
    /// `confirm <order>`.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "a restore's moment as its command's word: no field of the schema"
    )]
    pub fn carried(&self) -> String {
        match self {
            Self::Restore { order, moment, .. } => {
                format!("restore {order} {}", moment.as_deref().unwrap_or("newest"))
            }
            Self::Confirm { order, .. } => format!("confirm {order}"),
        }
    }

    /// The order's line as [`ORDER_FILE`] holds it.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "a restore's moment as its command's word: no field of the schema"
    )]
    pub fn line(&self) -> String {
        match self {
            Self::Restore {
                pool,
                order,
                moment,
            } => format!(
                "restore {pool} {order} {}",
                moment.as_deref().unwrap_or("newest")
            ),
            Self::Confirm { pool, order } => format!("confirm {pool} {order}"),
        }
    }

    /// The order `line` says, or why it says none.
    ///
    /// # Errors
    ///
    /// What about the line is not an order.
    pub fn read(line: &str) -> Result<Self, Unordered> {
        let words: Vec<&str> = line.split(' ').collect();
        let named = |word: &str| -> Result<String, Unordered> {
            if is_moment(word) {
                Ok(word.to_owned())
            } else {
                Err(Unordered::NoMoment(word.to_owned()))
            }
        };
        let pool = |word: &str| -> Result<String, Unordered> {
            if !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            {
                Ok(word.to_owned())
            } else {
                Err(Unordered::NoPool(word.to_owned()))
            }
        };
        match words[..] {
            ["restore", name, order, "newest"] => Ok(Self::Restore {
                pool: pool(name)?,
                order: named(order)?,
                moment: None,
            }),
            ["restore", name, order, moment] => Ok(Self::Restore {
                pool: pool(name)?,
                order: named(order)?,
                moment: Some(named(moment)?),
            }),
            ["confirm", name, order] => Ok(Self::Confirm {
                pool: pool(name)?,
                order: named(order)?,
            }),
            _ => Err(Unordered::Unshaped),
        }
    }
}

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

/// What a pool holds besides its datasets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Holds {
    /// The backups of its site's machines: its machine is the site's hub.
    Backups,
    /// The machine's own state -- its journal, its runtime vault, what its
    /// services keep -- where it has several pools: a choice, written on
    /// one of them (Q-518). On a machine with one pool, its state is there,
    /// which follows.
    State,
}

impl Shaped for Holds {
    const SHAPE: Shape = {
        let (Some(Self::Backups | Self::State) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "backups",
                help: "The backups of its site's machines: its machine is the site's hub.",
            },
            Word {
                word: "state",
                help: "The machine's own state -- its journal, its runtime vault, what its \
                    services keep -- where it has several pools: a choice, written on one of them \
                    (Q-518). On a machine with one pool, its state is there, which follows.",
            },
        ]))
    };
}

/// The project's `backup`: how often its machines are backed up, and how
/// long a hub keeps what it received -- choices, each written where a pool
/// of the project holds backups (Q-518).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// How often: a duration in whole days.
    #[serde(default)]
    pub every: Option<Spanned<Duration>>,
    /// How long a hub keeps a backup: a duration in whole days.
    #[serde(default)]
    pub keep: Option<Spanned<Duration>>,
}

impl Described for Settings {
    const BLOCK: &'static Block = {
        let (every, keep) = match None::<&Self> {
            Some(Self { every, keep }) => (Some(every), Some(keep)),
            None => (None, None),
        };
        &Block {
            name: "Settings",
            help: "The project's `backup`: how often its machines are backed up, and how long a \
                hub keeps what it received -- choices, each written where a pool of the project \
                holds backups (Q-518).",
            closed: true,
            fields: &[
                Field::of(
                    every,
                    "every",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: where a pool of the project holds its site's backups; \
                            1d is recommended",
                    ),
                    "How often: a duration in whole days.",
                )
                .recommending(crate::choices::recommended_backup_every),
                Field::of(
                    keep,
                    "keep",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: where a pool of the project holds its site's backups; \
                            90d is recommended",
                    ),
                    "How long a hub keeps a backup: a duration in whole days.",
                )
                .recommending(crate::choices::recommended_backup_keep),
            ],
        }
    };
}

/// The project's `backup` on its own terms: `every` a whole number of days
/// up to [`LONGEST_DAYS`], and `keep` a whole number of days from `every`'s
/// to [`LONGEST_KEEP_DAYS`] -- a hub that kept a backup for less than the
/// time to the next would hold none in between.
///
/// # Errors
///
/// [`Error::Invalid`] at the field that is not one.
pub fn validate_settings(path: &str, settings: &Settings) -> Result<(), Error> {
    if let Some(every) = &settings.every
        && !every
            .value
            .whole_days()
            .is_some_and(|days| (1..=LONGEST_DAYS).contains(&days))
    {
        return Err(invalid(
            path,
            at(every),
            "backup.every",
            "not an interval a backup is made at",
            &format!("a duration in whole days, 1d to {LONGEST_DAYS}d: 1d, 7d"),
            format!("{:?}", every.value.to_string()),
            "a timer counts the days of a month from its first; past 30 a month holds no \
             second start",
        ));
    }
    if let Some(keep) = &settings.keep {
        let every = settings
            .every
            .as_ref()
            .map_or(1, |every| every.value.days());
        if !keep
            .value
            .whole_days()
            .is_some_and(|days| (every..=LONGEST_KEEP_DAYS).contains(&days))
        {
            return Err(invalid(
                path,
                at(keep),
                "backup.keep",
                "not a time a hub keeps a backup for",
                &format!(
                    "a duration in whole days, from {every}d -- how often a backup is made -- \
                     to {LONGEST_KEEP_DAYS}d: 30d, 365d"
                ),
                format!("{:?}", keep.value.to_string()),
                "a hub that kept a backup for less than the time to the next would hold none \
                 in between",
            ));
        }
    }
    Ok(())
}

/// What a machine of a project is told of the backup: derived as the project
/// is assembled ([`crate::project::assemble_every`]), never written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    /// How many days apart it is backed up.
    pub every: u64,
    /// How many days a hub keeps a backup.
    pub keep: u64,
    /// Where `backup.every` is written in the project file.
    pub every_at: Location,
    /// Where `backup.keep` is written in the project file.
    pub keep_at: Location,
    /// The hub the machine is backed up to: none for a hub, whose own data
    /// never goes to itself.
    pub to: Option<Hub>,
    /// What the machine holds as its site's hub: none for any other.
    pub holding: Option<Holding>,
    /// Where the machine is entered in the project file: what it is backed
    /// up for, its site being the hub's.
    pub entered: Location,
    /// The public half of the key the machine signs its snapshots with, as
    /// `allowed_signers` takes it, which the build reads from beside the
    /// project: none for a hub, and until a build made it.
    pub signer: Option<String>,
    /// The restore orders the build carries into the image, a pool's at
    /// most each, as `atomos restore` wrote them beside the machine's keys:
    /// none until the build read them.
    pub orders: Vec<Order>,
}

impl Backup {
    /// The vault's entries `machine`'s own units are given, each with the
    /// field it is derived from and that field's place: its endpoint's host
    /// key; as a hub, the key it pulls with; as a machine backed up -- the
    /// one other thing a backup is, a hub never pulling itself -- the key it
    /// fetches its backups back with and the one it signs its snapshots
    /// with.
    #[must_use]
    pub fn entries(&self, machine: &str) -> Vec<(&'static str, Location, String)> {
        match &self.holding {
            Some(holding) => vec![
                ("pools.holds", holding.at, host_entry(machine)),
                ("pools.holds", holding.at, pull_entry(machine)),
            ],
            None => vec![
                ("machines.site", self.entered, host_entry(machine)),
                ("machines.site", self.entered, restore_entry(machine)),
                ("machines.site", self.entered, signer_entry(machine)),
            ],
        }
    }

    /// The days between two backups, as `OnCalendar=` says them
    /// ([`calendar`]).
    #[must_use]
    pub fn calendar(&self) -> String {
        calendar(self.every)
    }
}

/// The hub a machine is backed up to, as the machine knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hub {
    /// The hub's name.
    pub name: String,
    /// Its address on a network the machine is on, without its prefix
    /// length: where the machine fetches its own backups back from.
    pub address: String,
    /// That network: where the machine's endpoint answers the hub.
    pub network: String,
    /// The public half of the key the hub logs in with, as `authorized_keys`
    /// takes it, which the build reads from beside the project: none until a
    /// build made it.
    pub key: Option<String>,
    /// The public half of the hub's endpoint's host key, as `known_hosts`
    /// takes it after the host: none until a build made it.
    pub host_key: Option<String>,
}

/// What a hub holds: its pool, and the machines it pulls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holding {
    /// The pool that holds the backups.
    pub pool: String,
    /// Where its `holds` is written, in the hub's own file.
    pub at: Location,
    /// Every machine it pulls, by name.
    pub sources: Vec<Source>,
}

/// A machine a hub pulls, as the hub knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    /// Its name.
    pub name: String,
    /// The account the hub receives its backups as ([`receive_account`]).
    pub account: String,
    /// Its address on a network the hub is on, without its prefix length.
    pub address: String,
    /// That network: where the hub's endpoint answers it.
    pub network: String,
    /// Its pools, each backed up whole.
    pub pools: Vec<String>,
    /// The public half of its endpoint's host key: none until a build made
    /// it.
    pub host_key: Option<String>,
    /// The public half of the key it fetches its own backups back with:
    /// none until a build made it.
    pub key: Option<String>,
}

/// A refusal of the backup's, at `location` in `path`.
#[must_use]
pub fn invalid(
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

#[cfg(test)]
mod tests {
    use super::{
        Order, calendar, host_entry, is_moment, pull_entry, receive_account, restore_entry,
        signer_entry,
    };

    #[test]
    fn a_backup_every_few_days_starts_on_the_first_and_every_so_many_days_after() {
        assert_eq!(calendar(1), "daily");
        assert_eq!(calendar(7), "weekly");
        assert_eq!(calendar(3), "*-*-1/3");
    }

    #[test]
    fn the_backup_s_keys_are_atomos_s_own_entries_named_for_their_machine() {
        assert_eq!(host_entry("files"), "backup_host_files");
        assert_eq!(pull_entry("keeper"), "backup_pull_keeper");
        assert_eq!(restore_entry("files"), "backup_restore_files");
        assert_eq!(signer_entry("files"), "backup_signer_files");
        assert_eq!(receive_account(2), "atomos-receive-2");
    }

    #[test]
    fn a_moment_is_utc_to_the_second_as_a_snapshot_s_name_says_it() {
        assert!(is_moment("20261215T020000Z"));
        for not in [
            "",
            "20261215T020000",
            "20261215 020000Z",
            "2026121xT020000Z",
            "20261215T02000aZ",
            "20261215T020000Z0",
        ] {
            assert!(!is_moment(not), "{not:?}");
        }
    }

    #[test]
    fn a_restore_order_reads_back_as_it_was_written_and_nothing_else_reads() {
        for line in [
            "restore data 20261215T103000Z newest",
            "restore data 20261215T103000Z 20261214T020000Z",
            "confirm data 20261215T103000Z",
        ] {
            let order = Order::read(line).expect(line);
            assert_eq!(order.line(), line);
            assert_eq!(order.pool(), "data");
        }
        let order = Order::read("restore data 20261215T103000Z newest").expect("an order");
        assert_eq!(order.carried(), "restore 20261215T103000Z newest");
        let order = Order::read("confirm tank 20261215T103000Z").expect("an order");
        assert_eq!(order.carried(), "confirm 20261215T103000Z");
        for (line, why) in [
            ("restore data 20261215T103000Z", "not `restore"),
            ("restore Data 20261215T103000Z newest", "not a pool's name"),
            ("restore data yesterday newest", "is not a moment"),
            ("restore data 20261215T103000Z 2026", "is not a moment"),
            ("confirm  20261215T103000Z", "not a pool's name"),
            ("confirm data now", "is not a moment"),
            ("forget data 20261215T103000Z", "not `restore"),
        ] {
            let told = atomos_error::said(&Order::read(line).expect_err(line));
            assert!(told.contains(why), "{line}: {told}");
        }
    }
}
