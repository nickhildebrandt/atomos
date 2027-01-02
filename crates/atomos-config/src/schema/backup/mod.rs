// SPDX-License-Identifier: Apache-2.0

//! `backup` ([Q-454], [decision 0058]): a project's machines backed up by ZFS
//! raw sends, pulled by the backup hub of their site, which holds no key.
//!
//! Nobody writes where a machine backs up. A pool that `holds: [backups]` makes
//! its machine its site's hub, and every single machine of that site with a
//! pool is backed up there: the hub pulls each of its datasets' snapshots as
//! a raw stream -- the blocks as they lie on the disk, encrypted with the
//! dataset's own key -- receives them into a dataset of its own and thins
//! them by `zfs destroy`, none of which needs the key. The project's
//! `backup` says how often and how long, and nothing else; its absence is
//! its defaults.
//!
//! What crosses the network between a machine and its hub is lines of one
//! grammar, each with one reader and one writer, in
//! [`atomos_backup_endpoint_interface`] -- the endpoint's interface crate,
//! which both sides and this configuration read alike: the request, the
//! answer, the list and the scope a key may ask in. A restore order
//! ([`Order`]) names its pool and its moments by the same rules.
//!
//! [Q-454]: ../../../../../docs/QUESTIONS.md
//! [decision 0058]: ../../../../../docs/decisions/0058-the-backup-role.md

pub mod schedule;
mod tree;

use atomos_backup_endpoint_interface::{RECEIVED, Volume, is_pool};
use atomos_backup_moment::Moment;
use atomos_backup_moment::keeping::MARKER_DIRECTORY;
use atomos_yaml::Spanned;
use atomos_zfs_model::delegation::{Permission, Permissions};
use serde::Deserialize;

use super::at;
use super::secret_floor::SecretField;
use super::units::Duration;
use crate::error::{Error, Location};
use crate::schema::registry::{Absence, Block, Described, Field, Kind};
use schedule::Schedule;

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

/// The bytes a machine's pool keeps free when the service of one dataset
/// backed up fills it to its quota (restorecheckshape's review, finding 1):
/// room for the snapshot of every dataset and the other datasets' moment
/// markers. Measured on real ZFS (2026-12-30): with seven datasets listed,
/// ZFS refused their snapshot with 1.98 MB free and took it with 4.14 MB;
/// with 47, at 3.84 MB and 8.39 MB. The room grows by about 0.1 MB a
/// dataset, and a marker writes up to 135 KB more: 64 MiB holds a pool of
/// some 250 datasets backed up.
pub const HEADROOM: u64 = 64 * 1024 * 1024;

/// How long a machine keeps the bookmark of each of its snapshots, in days:
/// as long as a hub keeps a backup at the most, so that a hub that was away
/// for that long still continues its chain incrementally. A bookmark is a
/// few hundred bytes and holds no block.
pub const BOOKMARK_DAYS: u64 = LONGEST_KEEP_DAYS;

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
pub const SENDS: Permissions = Permissions::of(&[
    Permission::Hold,
    Permission::Release,
    Permission::SendEncrypted,
]);

/// The powers the snapshots' account holds on each dataset: taking a
/// snapshot, its bookmark, its signature ([`SIGNED`]), and destroying what
/// is past keeping. `mount`, which ZFS asks beside `snapshot` and `destroy`,
/// mounts nothing on Linux, where only root mounts.
///
/// [`SIGNED`]: atomos_backup_moment::keeping::SIGNED
pub const SNAPSHOTS: Permissions = Permissions::of(&[
    Permission::Bookmark,
    Permission::Destroy,
    Permission::Mount,
    Permission::Snapshot,
    Permission::UserProp,
]);

/// The powers a hub's receiving account holds below its machine's part of
/// [`RECEIVED`]: adding a dataset and a snapshot, holding the newest, and
/// saying when it received one and how it was signed -- never `receive`,
/// which would roll one back (`-F`), and never `destroy`.
pub const RECEIVES: Permissions = Permissions::of(&[
    Permission::Create,
    Permission::Hold,
    Permission::Mount,
    Permission::ReceiveAppend,
    Permission::Release,
    Permission::UserProp,
]);

/// The powers a hub's thinning account holds below [`RECEIVED`]: destroying
/// what is past keeping, which a hold refuses it for the newest, and dating
/// a snapshot received while no time was trusted ([`RECEIVED_AT`]) by the
/// time it first trusts. `userprop` lets it set any property of a user's,
/// the signature a snapshot was received with ([`SIGNED`]) among them: a
/// thinning taken over could blank it, and every restore would then refuse
/// that copy. The coordinator accepted the power on 2026-12-27, as
/// `destroy`, which the thinning needs for its work, already lets it do
/// worse: destroy the copy itself.
///
/// [`SIGNED`]: atomos_backup_moment::keeping::SIGNED
pub const THINS: Permissions =
    Permissions::of(&[Permission::Destroy, Permission::Mount, Permission::UserProp]);

/// The powers the restore's account holds below [`STAGING`]: receiving a
/// pool's backups there, saying which moment they are of, and taking them
/// away again. No key: the check that opens them is root's.
///
/// [`STAGING`]: atomos_backup_moment::keeping::STAGING
pub const RESTORES: Permissions = Permissions::of(&[
    Permission::Create,
    Permission::Destroy,
    Permission::Mount,
    Permission::ReceiveAppend,
    Permission::UserProp,
]);

/// The directory of the [`MOMENT_MARKER`] of the dataset mounted at `path`.
///
/// [`MOMENT_MARKER`]: atomos_backup_moment::keeping::MOMENT_MARKER
#[must_use]
pub fn marker_directory(path: &str) -> String {
    format!("{}/{MARKER_DIRECTORY}", path.trim_end_matches('/'))
}

/// The user property a hub keeps on each snapshot it received: when, by the
/// time its time service trusts (decision 0207), in seconds since the epoch
/// -- what it thins by, never the time the machine says it took the
/// snapshot. One received while no time was trusted is dated by its
/// thinning's first trusted run, and kept from then.
pub const RECEIVED_AT: &str = "atomos:backup-received";

/// The user property a machine keeps on each snapshot it took: when, by
/// the time its time service trusts (decision 0207), in seconds since the
/// epoch -- what it thins its own snapshots by, never ZFS's `creation`, the
/// clock as it stood. One taken while no time was trusted is dated by the
/// first trusted run after, and kept from then.
pub const TAKEN_AT: &str = "atomos:backup-taken";

/// The user property a hub keeps on a snapshot it received while no time
/// was trusted, or the clock had jumped: its name is still to be judged
/// against a trusted time -- whether a clock that stood ahead named it --
/// which the hub's first pull of that machine with a trusted time does,
/// once, and then takes the property away.
pub const NAME_UNJUDGED: &str = "atomos:backup-name-unjudged";

/// The user property a hub keeps on its part of a machine
/// (`<holding>/atomos-backups/<machine>`): the datasets the machine listed
/// at its last pull, `<pool>/<dataset>` separated by a space -- the
/// sender's own word for what it sends (`Config::backed_up` on its side),
/// which the hub's claim judges the age of its backups by. What the hub
/// holds of a dataset it no longer lists is kept and said, never judged
/// stale (the coordinator, 2026-12-30, on the review of backedupset).
pub const DATASETS_SENT: &str = "atomos:backup-datasets";

/// The user property of a pool that says the restore whose replaced datasets
/// were destroyed last, as confirmed.
pub const CONFIRMED: &str = "atomos:restore-confirmed";

/// What a backup run of a machine's says once it has taken its snapshots:
/// the words a claim finds in the journal.
pub const SNAPSHOTTED: &str = "are snapshotted at one moment";

/// What a hub's pull says of each dataset it brought up to date.
pub const PULLED: &str = "is backed up as of";

/// The hold a hub's pull puts on the newest snapshot of a generation whose
/// chain the machine broke -- it holds neither the snapshot nor the
/// bookmark the next backup would go on from: a pool made anew, a restore
/// -- before it receives the new generation beside it (the owner's
/// D-20261225-0413-3: what a machine lost is never made again empty, and
/// its last copy is not let go unsaid). The thinning thins nothing of a
/// generation that carries it, and ZFS destroys no snapshot held; every
/// pull says it, an error, until a person lets the earlier generation age
/// out by releasing it.
pub const BROKEN_CHAIN: &str = "atomos-broken-chain";

/// What a hub's pull says of a generation kept whole under
/// [`BROKEN_CHAIN`]: the words a claim finds in the journal.
pub const KEPT_WHOLE: &str = "is kept whole: the chain";

/// How a fetch ends where the hub holds no moment at which it holds every
/// dataset of the pool yet -- nothing to fetch, which a later pull changes:
/// `EX_TEMPFAIL` of `sysexits.h`, apart from a fetch refused, which ends 1.
pub const NOTHING_TO_FETCH: u8 = 75;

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

/// The unit that says each break of the backups of the machine `machine`
/// no person has decided -- an earlier generation held whole -- and fails
/// while one stands, started after each of its pulls: the pull's own end
/// stays its own (the coordinator's decision 6 of 2026-12-30 on madeonce;
/// the owner's D-20261225-0413-3).
#[must_use]
pub fn undecided_unit(machine: &str) -> String {
    format!("atomos-backup-undecided-{machine}.service")
}

/// The claim that a hub pulled the machine `machine` (Q-454), which a test
/// asks of a hub it boots beside the machine each time the hub is to pull
/// it.
#[must_use]
pub fn pulled_claim(machine: &str) -> String {
    format!("backup:pulled/{machine}")
}

/// The unit that thins what a hub received, started by its timer.
pub const THIN_UNIT: &str = "atomos-backup-thin.service";

/// The unit that fetches the pool `pool`'s newest backups from the hub
/// into [`STAGING`], for a check.
///
/// [`STAGING`]: atomos_backup_moment::keeping::STAGING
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
///
/// [`STAGING`]: atomos_backup_moment::keeping::STAGING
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

/// The target reached once [`order_check_unit`] left its word that it
/// marked what it checked -- the file it writes last --, which starts
/// [`order_restart_unit`]: by the check's own result, never by systemd's
/// word that the check ended (the earlydone study, row S3).
#[must_use]
pub fn order_checked_target(pool: &str) -> String {
    format!("atomos-restore-order-checked-{pool}.target")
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
pub fn host_entry(machine: impl std::fmt::Display) -> String {
    format!("backup_host_{machine}")
}

/// The entry the hub `hub` logs in at the machines it pulls with:
/// `backup_pull_<hub>`.
#[must_use]
pub fn pull_entry(hub: impl std::fmt::Display) -> String {
    format!("backup_pull_{hub}")
}

/// The entry `machine` logs in at its hub with to fetch its own backups
/// back: `backup_restore_<machine>`.
#[must_use]
pub fn restore_entry(machine: impl std::fmt::Display) -> String {
    format!("backup_restore_{machine}")
}

/// The entry `machine` signs each of its snapshots with, so that a restore
/// onto a pool that lost its bookmarks knows its own: `backup_signer_<machine>`.
#[must_use]
pub fn signer_entry(machine: impl std::fmt::Display) -> String {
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

/// The dataset of a holding pool, beside
/// [`RECEIVED`], that holds the
/// replicated volumes' backups, each volume below it by its name: beside
/// the machines' and not among them, so that no machine's name is a
/// volume's place and no machine's receive account, delegated below its
/// part of [`RECEIVED`], reaches a volume.
pub const RECEIVED_VOLUMES: &str = "atomos-volume-backups";

/// Where a hub keeps what it received of a replicated volume, below its
/// holding pool: `atomos-volume-backups/<volume>`, the volume's and not a
/// machine's (replication-review §3.2) -- a volume moves between machines,
/// and a record kept by machine would begin anew at every move. Each chain
/// the hub received is a dataset below it, as below a machine's.
#[must_use]
pub fn volume_place(volume: &Volume) -> String {
    format!("{RECEIVED_VOLUMES}/{volume}")
}

/// A pool's restore order, as `atomos restore` writes it and an image
/// carries it: a line `restore <pool> <order> <moment>` or `confirm <pool>
/// <order>`, the order named by the moment it was given ([`Moment`]), the
/// pool's name and each moment by the rules the backup's other lines
/// follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Order {
    /// Put the pool's backups as of `moment` -- or the newest -- in the
    /// place of its datasets.
    Restore {
        /// The pool.
        pool: String,
        /// The order's name.
        order: Moment,
        /// The moment, or `None` for the machine's own newest that the
        /// hub holds, by the order the machine took them in.
        moment: Option<Moment>,
    },
    /// Destroy what the restore `order` replaced.
    Confirm {
        /// The pool.
        pool: String,
        /// The restore order confirmed.
        order: Moment,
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

/// A restore's moment as an order says it: `newest` where it names none.
fn newest_or(moment: Option<&Moment>) -> String {
    moment.map_or_else(|| "newest".to_owned(), ToString::to_string)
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
    ///
    /// [`ORDERS`]: atomos_backup_moment::keeping::ORDERS
    #[must_use]
    pub fn carried(&self) -> String {
        match self {
            Self::Restore { order, moment, .. } => {
                format!("restore {order} {}", newest_or(moment.as_ref()))
            }
            Self::Confirm { order, .. } => format!("confirm {order}"),
        }
    }

    /// The order's line as [`ORDER_FILE`] holds it.
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::Restore {
                pool,
                order,
                moment,
            } => format!("restore {pool} {order} {}", newest_or(moment.as_ref())),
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
        let named = |word: &str| -> Result<Moment, Unordered> {
            word.parse()
                .map_err(|_| Unordered::NoMoment(word.to_owned()))
        };
        let pool = |word: &str| -> Result<String, Unordered> {
            if is_pool(word) {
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
    if let Some(every) = &settings.every {
        scheduled(path, every)?;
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

/// The schedule of a backup made as `every` says ([`Schedule::every`]), in
/// the file at `path`.
///
/// # Errors
///
/// [`Error::Invalid`] where `every` is no whole number of days from 1 to
/// [`LONGEST_DAYS`].
pub fn scheduled(path: &str, every: &Spanned<Duration>) -> Result<Schedule, Error> {
    every
        .value
        .whole_days()
        .and_then(Schedule::every)
        .ok_or_else(|| {
            invalid(
                path,
                at(every),
                "backup.every",
                "not an interval a backup is made at",
                &format!("a duration in whole days, 1d to {LONGEST_DAYS}d: 1d, 7d"),
                format!("{:?}", every.value.to_string()),
                "a timer counts the days of a month from its first; past 30 a month holds no \
                 second start",
            )
        })
}

/// What a machine of a project is told of the backup: derived as the project
/// is assembled ([`crate::project::assemble_every`]), never written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    /// When it is backed up: its snapshots, its hub's pulls and the hub's
    /// thinning, `backup.every` days apart.
    pub schedule: Schedule,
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
    /// Where the machine's entry in the project file says its site -- its
    /// `site`, or its name where it writes none and the project has one
    /// site: what it is backed up for, its site being the hub's.
    pub entered: Location,
    /// The public half of the key the machine signs its snapshots with, as
    /// `allowed_signers` takes it, which the build reads from beside the
    /// project: none for a hub, and until a build made it.
    pub signer: Option<String>,
    /// The public half of the project's backup key, which the machine's
    /// pools' keys are to be deposited to (Q-397, `atomos_vault::deposit`)
    /// by the list's writer of roadmap M10.46, as the build reads it from
    /// beside the project: none for a hub, and until a build made it.
    pub deposit: Option<String>,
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
    pub fn entries(
        &self,
        machine: &crate::name::MachineName,
    ) -> Vec<(SecretField, Location, String)> {
        match &self.holding {
            Some(holding) => vec![
                (SecretField::PoolsHolds, holding.at, host_entry(machine)),
                (SecretField::PoolsHolds, holding.at, pull_entry(machine)),
            ],
            None => vec![
                (SecretField::MachinesSite, self.entered, host_entry(machine)),
                (
                    SecretField::MachinesSite,
                    self.entered,
                    restore_entry(machine),
                ),
                (
                    SecretField::MachinesSite,
                    self.entered,
                    signer_entry(machine),
                ),
            ],
        }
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
    /// The public half of the key the hub issues the certificate of each
    /// connection to this machine's endpoint under ([`pull_entry`]),
    /// `ssh-ed25519 <base64>`, which the build reads from beside the
    /// project: none until a build made it.
    pub key: Option<String>,
    /// The public half of the hub's endpoint's TLS key ([`host_entry`]), a
    /// public key in PEM, the one key the machine takes the hub's endpoint
    /// by: none until a build made it.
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
    /// The datasets its backup takes, each `<pool>/<dataset>` as its own
    /// configuration says them (`Config::backed_up`).
    pub datasets: Vec<String>,
    /// The public half of its endpoint's TLS key ([`host_entry`]), a public
    /// key in PEM, the one key the hub takes its endpoint by: none until a
    /// build made it.
    pub host_key: Option<String>,
    /// The public half of the key it issues the certificate of each
    /// connection to fetch its own backups back under ([`restore_entry`]),
    /// `ssh-ed25519 <base64>`: none until a build made it.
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
    use atomos_backup_endpoint_interface::Volume;

    use super::{
        Order, host_entry, order_checked_target, order_restart_unit, public_file, pull_entry,
        receive_account, restore_entry, signer_entry, volume_place,
    };

    #[test]
    fn the_backup_s_keys_are_atomos_s_own_entries_named_for_their_machine() {
        assert_eq!(host_entry("files"), "backup_host_files");
        assert_eq!(public_file("backup_pull_keeper"), "backup-pull-keeper.pub");
        assert_eq!(pull_entry("keeper"), "backup_pull_keeper");
        assert_eq!(restore_entry("files"), "backup_restore_files");
        assert_eq!(signer_entry("files"), "backup_signer_files");
        assert_eq!(receive_account(2), "atomos-receive-2");
    }

    /// Verifies: M10.57. Technique: example. Oracle: systemd.unit(5) -- a
    /// target's name ends `.target`, a service's `.service`.
    ///
    /// The restore order's restart and the target the check's word reaches,
    /// which wants it, named for their pool.
    #[test]
    fn the_order_s_restart_is_wanted_by_a_target_named_for_its_pool() {
        assert_eq!(
            order_checked_target("data"),
            "atomos-restore-order-checked-data.target"
        );
        assert_eq!(
            order_restart_unit("data"),
            "atomos-restore-order-restart-data.service"
        );
    }

    /// Verifies: REQ-BACKUP-8. Technique: partition, boundary. Oracle:
    /// specification -- the order's grammar as `Order`'s documentation
    /// states it, its pool and moments by the backup's rules of a pool's name
    /// and a moment.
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
            ("restore 1data 20261215T103000Z newest", "not a pool's name"),
            ("restore data- 20261215T103000Z newest", "not a pool's name"),
            (
                "restore p00000000000000000000000000000000 20261215T103000Z newest",
                "not a pool's name",
            ),
            ("restore data yesterday newest", "is not a moment"),
            ("restore data 20261215T103000Z 2026", "is not a moment"),
            (
                "restore data 20261215T103000Z 20260230T000000Z",
                "is not a moment",
            ),
            ("confirm  20261215T103000Z", "not a pool's name"),
            ("confirm data now", "is not a moment"),
            ("forget data 20261215T103000Z", "not `restore"),
        ] {
            let told = atomos_error::said(&Order::read(line).expect_err(line));
            assert!(told.contains(why), "{line}: {told}");
        }
    }

    /// Verifies: REQ-BACKUP-189. Technique: partition. Oracle:
    /// replication-review §3.2 -- a volume's place on the hub is its own,
    /// beside the machines' place and not within it, whatever a machine is
    /// named.
    #[test]
    fn a_volume_is_kept_on_the_hub_in_a_place_of_its_own() {
        let volume: Volume = "forgejo".parse().expect("a volume");
        assert_eq!(volume_place(&volume), "atomos-volume-backups/forgejo");
        assert_eq!(
            "Forgejo"
                .parse::<Volume>()
                .map_err(|refused| refused.expected),
            Err("a volume, a name")
        );
    }
}
