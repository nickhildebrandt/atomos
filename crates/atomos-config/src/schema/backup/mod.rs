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
//! grammar, each with one reader and one writer here: the request a client
//! asks the backup's endpoint ([`Request`]) and the list the endpoint
//! answers ([`List`], [`Listed`]), the machine's signed deposits of its keys
//! among them ([`deposits`]), in the scope the key it asks with is given
//! ([`Scope`]); a restore order ([`Order`]) names its pool and its moments
//! by the same rules. A dataset is named one way ([`Dataset`]), a moment
//! one way ([`Moment`]), and what one reader takes the writer writes again
//! as the very text it read.
//!
//! The same endpoint serves a replicated volume's copies and the hub's
//! backup of it (decision 0127; replication-review §3.2, §4: one code path,
//! no second replication beside the backup's): in the scope `copy
//! <volume>` its list names the volume, each snapshot with the generation
//! it was taken in ([`atomos_replication::generation`]) under the signature
//! of the machine that took it ([`Listed::signed`]), and a copy at another
//! site may ask a cut send resumed by OpenZFS's token ([`ResumeToken`]).
//!
//! [Q-454]: ../../../../../docs/QUESTIONS.md
//! [decision 0058]: ../../../../../docs/decisions/0058-the-backup-role.md

pub mod deposits;
pub mod resume;

use std::fmt;
use std::num::NonZeroU64;
use std::str::FromStr;

use atomos_backup_moment::Moment;
use atomos_brake::kept::{NAME, is_name};
use atomos_replication::copies::{self, Refusal};
use atomos_replication::generation::{self, Generation};
use atomos_replication::interval;
use atomos_vault::deposit::{self, Deposit, Place};
use atomos_yaml::Spanned;
use atomos_zfs_model::delegation::{Permission, Permissions};
use serde::Deserialize;

use super::at;
use super::storage::LONGEST_POOL_NAME;
use super::units::{Duration, Malformed};
use crate::error::{Error, Location};
use crate::schema::registry::{Absence, Block, Described, Field, Kind};
use deposits::Opens;
use resume::{ResumeToken, Unresumable};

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

/// How long a machine keeps the bookmark of each of its snapshots, in days:
/// as long as a hub keeps a backup at the most, so that a hub that was away
/// for that long still continues its chain incrementally. A bookmark is a
/// few hundred bytes and holds no block.
pub const BOOKMARK_DAYS: u64 = LONGEST_KEEP_DAYS;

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
pub const SENDS: Permissions = Permissions::of(&[
    Permission::Hold,
    Permission::Release,
    Permission::SendEncrypted,
]);

/// The powers the snapshots' account holds on each dataset: taking a
/// snapshot, its bookmark, its signature ([`SIGNED`]), and destroying what
/// is past keeping. `mount`, which ZFS asks beside `snapshot` and `destroy`,
/// mounts nothing on Linux, where only root mounts.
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
pub const THINS: Permissions =
    Permissions::of(&[Permission::Destroy, Permission::Mount, Permission::UserProp]);

/// The powers the restore's account holds below [`STAGING`]: receiving a
/// pool's backups there, saying which moment they are of, and taking them
/// away again. No key: the check that opens them is root's.
pub const RESTORES: Permissions = Permissions::of(&[
    Permission::Create,
    Permission::Destroy,
    Permission::Mount,
    Permission::ReceiveAppend,
    Permission::UserProp,
]);

/// Where an image carries the restore order of each pool it was built with
/// ([`Order`]), a file a pool named for it.
pub const ORDERS: &str = "/etc/atomos/backup/restore";

/// Whose signature a snapshot's is, as `ssh-keygen -Y verify` reads it: the
/// machine's own key ([`signer_entry`]), for the namespace [`NAMESPACE`].
pub const ALLOWED_SIGNERS: &str = "/etc/atomos/backup/allowed_signers";

/// The namespace of every signature of the backup's (SSHSIG), and the first
/// word of what it signs: `atomos-backup <machine> <pool>/<dataset>@<snapshot>
/// <guid>`, or a deposit's `atomos-backup <machine> deposit <opens> ...`
/// ([`atomos_vault::deposit::NAMESPACE`], the one it is).
pub const NAMESPACE: &str = deposit::NAMESPACE;

/// The first word of the text a replicated volume's snapshot is signed by
/// ([`Listed::signed`]), where a dataset's begins with [`NAMESPACE`]: the
/// two texts kept apart by construction, not by today's grammar of names.
pub const REPLICATED: &str = "atomos-replication";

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

/// The user property of a pool's [`STAGING`] that says which moment what it
/// holds is of.
pub const MOMENT: &str = "atomos:restore-moment";

/// The user property of a pool's own dataset that says which restore order
/// what its [`STAGING`] holds was fetched and checked for -- the order, the
/// moment and the GUID of each dataset read whole, set by root alone, never
/// below the staging, where the account that fetched may set one -- taken
/// away once the order is recorded carried out ([`RESTORED`]), or left,
/// naming an order carried out, where a stop came between; and of its
/// [`REPLACED`], which restore moved what it holds there.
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

/// How a fetch ends where the hub holds no moment at which it holds every
/// dataset of the pool yet -- nothing to fetch, which a later pull changes:
/// `EX_TEMPFAIL` of `sysexits.h`, apart from a fetch refused, which ends 1.
pub const NOTHING_TO_FETCH: u8 = 75;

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

/// The longest value a user property of ZFS's holds, in bytes: OpenZFS
/// refuses one of `ZAP_MAXVALUELEN` (8192) bytes or more (`E2BIG`), and a
/// snapshot's signature is kept in one ([`SIGNED`]).
pub const LONGEST_PROPERTY: usize = 8191;

/// Whether `text` has the shape of a pool's name: the one grammar of names
/// ([`is_name`]), [`LONGEST_POOL_NAME`] characters at most -- the shape
/// every pool the configuration lets be named has, and so every pool a
/// backup's line may name.
fn is_pool(text: &str) -> bool {
    is_name(text, LONGEST_POOL_NAME)
}

/// A dataset of the backup's as the machine names it, in either scope of
/// the endpoint: `<pool>/<dataset>`, a dataset right below the pool's root,
/// each part a name by the one grammar ([`is_name`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dataset {
    /// The pool.
    pool: String,
    /// The dataset's name below the pool's root.
    name: String,
}

impl Dataset {
    /// The pool it is of.
    #[must_use]
    pub fn pool(&self) -> &str {
        &self.pool
    }

    /// Its name below the pool's root.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl FromStr for Dataset {
    type Err = Malformed;

    /// A pool's name, `/`, and a dataset's name.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        match text.split_once('/') {
            Some((pool, name)) if is_pool(pool) && is_name(name, NAME) => Ok(Self {
                pool: pool.to_owned(),
                name: name.to_owned(),
            }),
            _ => Err(Malformed {
                expected: "a dataset, <pool>/<dataset>, each a name",
            }),
        }
    }
}

impl fmt::Display for Dataset {
    /// `data/files`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.pool, self.name)
    }
}

/// A snapshot's or a bookmark's GUID, as `zfs get -p guid` says it: a
/// whole number of 64 bits in decimal, without a leading zero, and never
/// zero, which ZFS gives nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Guid(NonZeroU64);

impl Guid {
    /// The number it is.
    #[must_use]
    pub fn number(self) -> u64 {
        self.0.get()
    }
}

impl FromStr for Guid {
    type Err = Malformed;

    /// Decimal digits, the first of them not `0`, up to 2^64 - 1.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        text.strip_prefix(|first: char| first.is_ascii_digit() && first != '0')
            .filter(|rest| rest.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|_| text.parse().ok())
            .map(Self)
            .ok_or(Malformed {
                expected: "a GUID, a whole number from 1 to 18446744073709551615 without a \
                           leading zero",
            })
    }
}

impl fmt::Display for Guid {
    /// `9216473215066402315`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

/// A snapshot's signature as the list carries it and [`SIGNED`] keeps it:
/// the armoured SSHSIG `ssh-keygen -Y sign` makes, its armour's lines taken
/// away and the rest joined -- standard base64, padded, written as it is
/// written again, and short enough for a user property
/// ([`LONGEST_PROPERTY`]). Whether it is the machine's is the check's to
/// verify; the list only carries it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Signature(String);

impl FromStr for Signature {
    type Err = Malformed;

    /// Base64 of one or more bytes, as [`atomos_cryptography::base64`]
    /// writes it.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        let written = !text.is_empty()
            && text.len() <= LONGEST_PROPERTY
            && atomos_cryptography::base64::decode(text).is_ok();
        if written {
            Ok(Self(text.to_owned()))
        } else {
            Err(Malformed {
                expected: "a signature, standard base64 of fewer than 8192 bytes",
            })
        }
    }
}

impl fmt::Display for Signature {
    /// The base64, whole.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A machine of the project as the backup's lines name it: a name by the
/// one grammar of names ([`is_name`]), as its configuration names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Machine(String);

impl FromStr for Machine {
    type Err = Malformed;

    /// A name.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        if is_name(text, NAME) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Malformed {
                expected: "a machine, a name",
            })
        }
    }
}

impl fmt::Display for Machine {
    /// `files`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A replicated volume as the backup's lines name it (decision 0127): a
/// name by the one grammar of names ([`is_name`]), never a dataset -- the
/// dataset it is on differs from machine to machine, and its copies,
/// signatures and place on the hub are the volume's, wherever it is held.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Volume(String);

impl FromStr for Volume {
    type Err = Malformed;

    /// A name.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        if is_name(text, NAME) {
            Ok(Self(text.to_owned()))
        } else {
            Err(Malformed {
                expected: "a volume, a name",
            })
        }
    }
}

impl fmt::Display for Volume {
    /// `forgejo-repositories`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The dataset of a holding pool, beside [`RECEIVED`], that holds the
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

/// What a key that reaches the backup's endpoint may ask, as its
/// `authorized_keys` line forces it and the endpoint is started with it:
/// `own`, `returned <machine>`, `copy <volume> [other-site]` or `hub
/// <volume>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// `own`: the machine's own datasets, for its hub.
    Own,
    /// `returned <machine>`: what the hub received of the machine, for the
    /// machine.
    Returned(Machine),
    /// `copy <volume>`, or `copy <volume> other-site`: a replicated volume
    /// the machine holds, for a copy of it -- at another site where it says
    /// so, the one path a cut send is resumed on
    /// ([`atomos_replication::resumption`]).
    Copy {
        /// The volume.
        volume: Volume,
        /// Where the client is, against the holder's site.
        path: interval::Scope,
    },
    /// `hub <volume>`: a replicated volume the machine holds, for a hub's
    /// backup of it, at its site or another -- which resumes no send
    /// (roadmap M10.24 as changed 2026-12-20): the hub pulls the newest
    /// alone, and a pull cut short is pulled again.
    Hub(Volume),
}

/// The word a scope's copy at another site ends with.
const OTHER_SITE: &str = "other-site";

/// Why a forced scope is none the endpoint has.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unscoped {
    /// Words not one space apart, or a space before the first or after the
    /// last.
    #[error("its words are not one space apart, with none before or after")]
    Spaced,
    /// No scope's word, or the wrong number of words after it.
    #[error("{} is no scope it has", asked_word(.0))]
    Unknown(String),
    /// A machine that is none.
    #[error("{} is no machine", printable(.0))]
    NoMachine(String),
    /// A volume that is none.
    #[error("{} is no volume", printable(.0))]
    NoVolume(String),
}

impl Scope {
    /// The scope `text` forces, or why it is none.
    ///
    /// # Errors
    ///
    /// [`Unscoped`], the first fault in the order the words come.
    pub fn read(text: &str) -> Result<Self, Unscoped> {
        if is_spaced(text) {
            return Err(Unscoped::Spaced);
        }
        let words: Vec<&str> = text.split(' ').collect();
        match words[..] {
            ["own"] => Ok(Self::Own),
            ["returned", machine] => machine
                .parse()
                .map(Self::Returned)
                .map_err(|_| Unscoped::NoMachine(machine.to_owned())),
            ["copy", volume] => Self::copy(volume, interval::Scope::Site),
            ["copy", volume, OTHER_SITE] => Self::copy(volume, interval::Scope::OtherSite),
            ["hub", volume] => volume
                .parse()
                .map(Self::Hub)
                .map_err(|_| Unscoped::NoVolume(volume.to_owned())),
            _ => Err(Unscoped::Unknown(text.to_owned())),
        }
    }

    /// The scope of a copy of `volume` on `path`.
    fn copy(volume: &str, path: interval::Scope) -> Result<Self, Unscoped> {
        Ok(Self::Copy {
            volume: volume
                .parse()
                .map_err(|_| Unscoped::NoVolume(volume.to_owned()))?,
            path,
        })
    }

    /// The scope's words, as [`Scope::read`] reads them back.
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::Own => "own".to_owned(),
            Self::Returned(machine) => format!("returned {machine}"),
            Self::Copy {
                volume,
                path: interval::Scope::Site,
            } => format!("copy {volume}"),
            Self::Copy {
                volume,
                path: interval::Scope::OtherSite,
            } => format!("copy {volume} {OTHER_SITE}"),
            Self::Hub(volume) => format!("hub {volume}"),
        }
    }

    /// Whose list an endpoint in this scope answers.
    #[must_use]
    pub fn sender(&self) -> Sender {
        match self {
            Self::Own => Sender::Machine,
            Self::Returned(_) => Sender::Hub,
            Self::Copy { volume, .. } | Self::Hub(volume) => Sender::Holder(volume.clone()),
        }
    }

    /// Whether the scope lets `request` be asked: a dataset only of a
    /// machine's own or what the hub returns, the scope's volume only of a
    /// copy's or the hub's scope of it, and a resumption only for a copy at
    /// another site.
    ///
    /// A resumption admitted here is admitted by its scope alone: whether
    /// its token stays within the dataset the holder serves and the
    /// snapshots it lists is `atomos_replication::resumption::resumable`'s,
    /// a second call. The code that runs `zfs send -t` is to take one type
    /// that holds both, so that neither is left out (the coordinator,
    /// 2026-12-30).
    ///
    /// # Errors
    ///
    /// [`Unrequested`], in the words the endpoint refuses with.
    pub fn admits(&self, request: &Request) -> Result<(), Unrequested> {
        match (self, request) {
            (_, Request::List)
            | (Self::Own | Self::Returned(_), Request::Send { .. })
            | (
                Self::Copy {
                    path: interval::Scope::OtherSite,
                    ..
                },
                Request::Resume(_),
            ) => Ok(()),
            (
                Self::Copy { volume, .. } | Self::Hub(volume),
                Request::SendVolume { volume: asked, .. },
            ) if asked == volume => Ok(()),
            (Self::Own | Self::Returned(_), Request::SendVolume { volume, .. }) => {
                Err(Unrequested::NoDataset(volume.to_string()))
            }
            (Self::Copy { .. } | Self::Hub(_), Request::SendVolume { volume, .. }) => {
                Err(Unrequested::NoVolume(volume.to_string()))
            }
            (Self::Copy { .. } | Self::Hub(_), Request::Send { dataset, .. }) => {
                Err(Unrequested::NoVolume(dataset.to_string()))
            }
            (_, Request::Resume(_)) => Err(Unrequested::InSite),
        }
    }
}

/// What a line of the backup's names: a dataset of a machine's, which
/// names its pool before a `/`, or a replicated volume, which names none.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Named<D, V> {
    /// A dataset, `<pool>/<dataset>`.
    Dataset(D),
    /// A volume, a name.
    Volume(V),
}

impl Named<Dataset, Volume> {
    /// What `word` names, or, of the kind it would name, the word that
    /// names none.
    fn read(word: &str) -> Result<Self, Named<String, String>> {
        if word.contains('/') {
            word.parse()
                .map(Self::Dataset)
                .map_err(|_| Named::Dataset(word.to_owned()))
        } else {
            word.parse()
                .map(Self::Volume)
                .map_err(|_| Named::Volume(word.to_owned()))
        }
    }
}

/// What a client asks the backup's endpoint, as `SSH_ORIGINAL_COMMAND`
/// carries it: a line of words, one space apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `list`: each backup snapshot of the scope's datasets with its GUID
    /// and its signature, on a machine each bookmark with its GUID, and the
    /// machine's deposits of its keys ([`List`]).
    List,
    /// `send <pool>/<dataset> <snapshot> [<guid>]`: the snapshot as a raw
    /// stream, whole, or from the bookmark or snapshot whose GUID is given.
    Send {
        /// The dataset, as the machine names it.
        dataset: Dataset,
        /// The moment of the snapshot, whose name is
        /// [`Moment::snapshot`]'s.
        moment: Moment,
        /// The GUID the stream goes on from: none for a stream whole.
        from: Option<Guid>,
    },
    /// `send <volume> <snapshot> [<guid>]`: a replicated volume's
    /// snapshot as a raw stream, whole or from the bookmark or snapshot
    /// whose GUID is given -- asked in the scope `copy <volume>`.
    SendVolume {
        /// The volume.
        volume: Volume,
        /// The moment of the snapshot, whose name is
        /// [`Moment::snapshot`]'s.
        moment: Moment,
        /// The GUID the stream goes on from: none for a stream whole.
        from: Option<Guid>,
    },
    /// `resume <token>`: the rest of a send a copy's receive was cut short
    /// in, as OpenZFS's token names it -- asked in the scope `copy <volume>
    /// other-site` alone.
    Resume(ResumeToken),
}

/// Why a line is no request the endpoint answers: in the words the endpoint
/// refuses it with.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unrequested {
    /// Words not one space apart, or a space before the first or after the
    /// last: a line of no one writing, whatever its words.
    #[error("its words are not one space apart, with none before or after")]
    Spaced,
    /// A first word that is no request's, or none.
    #[error("{} is no request it answers", asked_word(.0))]
    Unanswered(String),
    /// `list` with words after it.
    #[error("list takes nothing")]
    ListArity,
    /// `send` with fewer than two words after it, or more than three.
    #[error("send takes a dataset, a snapshot and a GUID")]
    SendArity,
    /// A dataset that is none.
    #[error("{} is no dataset of the scope", printable(.0))]
    NoDataset(String),
    /// A snapshot that is none of the backup's.
    #[error("{} is no snapshot of the backup's", printable(.0))]
    NoSnapshot(String),
    /// A GUID that is none.
    #[error("{} is no GUID", printable(.0))]
    NoGuid(String),
    /// A volume that is none, or not the scope's.
    #[error("{} is no volume of the scope", printable(.0))]
    NoVolume(String),
    /// `resume` with no word after it, or more than one.
    #[error("resume takes a token")]
    ResumeArity,
    /// A token that is none of OpenZFS's, or one atomos does not resume.
    #[error("its token is refused")]
    NoToken(#[source] Unresumable),
    /// `resume` in a scope that is no copy's at another site.
    #[error("a send is resumed only for a copy at another site")]
    InSite,
}

/// Whether a line's words are not one space apart, or a space stands before
/// the first or after the last: what no line of the backup's grammar is.
fn is_spaced(line: &str) -> bool {
    line.starts_with(' ') || line.ends_with(' ') || line.contains("  ")
}

/// The word a request was asked with, as a refusal says it: `nothing` for
/// none.
fn asked_word(word: &str) -> String {
    if word.is_empty() {
        "nothing".to_owned()
    } else {
        printable(word)
    }
}

/// A word of a client's as a refusal says it: as it is where it is printable
/// ASCII, which every request it answers is, and every other character
/// escaped as Rust writes it, so that a word read with a line feed or an
/// escape sequence in it writes no line of its own into a journal.
fn printable(word: &str) -> String {
    word.chars()
        .map(|character| {
            if character.is_ascii_graphic() {
                character.to_string()
            } else {
                character.escape_default().to_string()
            }
        })
        .collect()
}

impl Request {
    /// The request `line` asks, or why it asks none.
    ///
    /// # Errors
    ///
    /// What about the line is no request, in the order its words come.
    pub fn read(line: &str) -> Result<Self, Unrequested> {
        if is_spaced(line) {
            return Err(Unrequested::Spaced);
        }
        let mut words = line.split(' ');
        let asked = words.next().unwrap_or_default();
        let given: Vec<&str> = words.collect();
        match (asked, &given[..]) {
            ("list", []) => Ok(Self::List),
            ("list", _) => Err(Unrequested::ListArity),
            ("send", [named, snapshot]) => Self::send(named, snapshot, None),
            ("send", [named, snapshot, from]) => Self::send(named, snapshot, Some(from)),
            ("send", _) => Err(Unrequested::SendArity),
            ("resume", [token]) => ResumeToken::read(token)
                .map(Self::Resume)
                .map_err(Unrequested::NoToken),
            ("resume", _) => Err(Unrequested::ResumeArity),
            (word, _) => Err(Unrequested::Unanswered(word.to_owned())),
        }
    }

    /// A send of `named`'s `snapshot`, from `from`.
    fn send(named: &str, snapshot: &str, from: Option<&str>) -> Result<Self, Unrequested> {
        let named = Named::read(named).map_err(|refused| match refused {
            Named::Dataset(word) => Unrequested::NoDataset(word),
            Named::Volume(word) => Unrequested::NoVolume(word),
        })?;
        let moment = Moment::of_snapshot(snapshot)
            .ok_or_else(|| Unrequested::NoSnapshot(snapshot.to_owned()))?;
        let from = from
            .map(|from| {
                from.parse()
                    .map_err(|_| Unrequested::NoGuid(from.to_owned()))
            })
            .transpose()?;
        Ok(match named {
            Named::Dataset(dataset) => Self::Send {
                dataset,
                moment,
                from,
            },
            Named::Volume(volume) => Self::SendVolume {
                volume,
                moment,
                from,
            },
        })
    }

    /// The request's line, as [`Request::read`] reads it back.
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::List => "list".to_owned(),
            Self::Send {
                dataset,
                moment,
                from: None,
            } => format!("send {dataset} {}", moment.snapshot()),
            Self::Send {
                dataset,
                moment,
                from: Some(from),
            } => format!("send {dataset} {} {from}", moment.snapshot()),
            Self::SendVolume {
                volume,
                moment,
                from: None,
            } => format!("send {volume} {}", moment.snapshot()),
            Self::SendVolume {
                volume,
                moment,
                from: Some(from),
            } => format!("send {volume} {} {from}", moment.snapshot()),
            Self::Resume(token) => format!("resume {token}"),
        }
    }
}

/// A line of the backup's list: a snapshot, a deposit of the machine's key,
/// or, from a machine, a bookmark; in a copy's scope a replicated volume's
/// snapshot, with the generation it was taken in, or its bookmark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listed {
    /// `<pool>/<dataset>@<snapshot> <guid> <signature|->`.
    Snapshot {
        /// The dataset, as the machine names it.
        dataset: Dataset,
        /// The moment it was taken at.
        moment: Moment,
        /// Its GUID.
        guid: Guid,
        /// Its signature: none where the snapshot keeps none, `-`.
        signature: Option<Signature>,
    },
    /// `<pool>/<dataset>#<snapshot> <guid>`.
    Bookmark {
        /// The dataset, as the machine names it.
        dataset: Dataset,
        /// The moment of the snapshot it marks.
        moment: Moment,
        /// The GUID of the snapshot it marks.
        guid: Guid,
    },
    /// `<volume>@<snapshot> <guid> <generation> <signature>`: a replicated
    /// volume's snapshot, the generation its holder took it in, and that
    /// holder's signature over both ([`Listed::signed`]) -- never without
    /// either, so that no generation is listed but the one signed.
    VolumeSnapshot {
        /// The volume.
        volume: Volume,
        /// The moment it was taken at.
        moment: Moment,
        /// Its GUID.
        guid: Guid,
        /// The generation it was taken in.
        generation: Generation,
        /// The signature of the machine that took it.
        signature: Signature,
    },
    /// `<volume>#<snapshot> <guid>`: a replicated volume's bookmark.
    VolumeBookmark {
        /// The volume.
        volume: Volume,
        /// The moment of the snapshot it marks.
        moment: Moment,
        /// The GUID of the snapshot it marks.
        guid: Guid,
    },
    /// `deposit <pool>[/<dataset>] SHA256:<fingerprint> <share> <key>
    /// <signature>`: a key of the machine's wrapped to the project's backup
    /// key, and the machine's signature over it ([`Listed::signed`]) --
    /// never without it, so that no deposit but one the machine's backup
    /// signer signed is listed.
    Deposit {
        /// What the key opens on the machine.
        opens: Opens,
        /// The key, wrapped.
        deposit: Deposit,
        /// The signature of the machine whose key it is.
        signature: Signature,
    },
}

/// Why a line is none of the backup's list.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unlisted {
    /// None of the shapes a line has.
    #[error(
        "not `<pool>/<dataset>@atomos-<moment> <guid> <signature|->`, \
         `<pool>/<dataset>#atomos-<moment> <guid>`, \
         `<volume>@atomos-<moment> <guid> <generation> <signature>`, \
         `<volume>#atomos-<moment> <guid>` or \
         `deposit <pool>[/<dataset>] SHA256:<fingerprint> <share> <key> <signature>`"
    )]
    Unshaped,
    /// Words not one space apart, or a space before the first or after the
    /// last.
    #[error("its words are not one space apart, with none before or after")]
    Spaced,
    /// A dataset that is none.
    #[error("{0:?} is not a dataset as the machine names it, <pool>/<dataset>")]
    NoDataset(String),
    /// A volume that is none, or a dataset where only a volume's snapshot
    /// carries a generation.
    #[error("{0:?} is not a volume, a name")]
    NoVolume(String),
    /// A snapshot's or bookmark's name that is none of the backup's.
    #[error("{0:?} is not a name of the backup's, atomos-YYYYMMDDTHHMMSSZ")]
    NoSnapshot(String),
    /// A GUID that is none.
    #[error("{0:?} is not a GUID, a whole number from 1 without a leading zero")]
    NoGuid(String),
    /// A volume's snapshot listed without the generation it was taken in.
    #[error("a volume's snapshot is listed with the generation it was taken in")]
    Ungenerated,
    /// A generation that is none.
    #[error("{word:?} is not a generation")]
    NoGeneration {
        /// The word.
        word: String,
        /// Why.
        #[source]
        why: generation::Error,
    },
    /// A volume's snapshot listed without its signature, `-`.
    #[error("a volume's snapshot is listed with its signature, never `-`")]
    Unsigned,
    /// A deposit listed without the machine's signature, `-`.
    #[error("a deposit is listed with the signature of the machine whose key it is, never `-`")]
    UnsignedDeposit,
    /// A signature that is none: not quoted, as it may be long.
    #[error("its signature is neither `-` nor standard base64 of fewer than 8192 bytes")]
    NoSignature,
    /// What a deposit opens that is neither a pool nor a dataset.
    #[error(
        "{0:?} is neither a pool's name nor a dataset as the machine names it, <pool>/<dataset>"
    )]
    NoOpens(String),
    /// A deposit's last three words that are none: not quoted, as they are
    /// long.
    #[error(
        "its deposit is not a key's fingerprint, `SHA256:` and 43 characters of base64, then the \
         base64 of a share of 32 bytes and of a key wrapped in 48"
    )]
    NoDeposit,
}

/// The shape of a list's line, by its words after the name: a bookmark's
/// GUID alone, a dataset's snapshot's GUID and signature, a volume's
/// snapshot's GUID, generation and signature.
enum Shape<'a> {
    /// `<guid>`.
    Bookmark,
    /// `<guid> <signature|->`.
    Snapshot(&'a str),
    /// `<guid> <generation> <signature>`.
    VolumeSnapshot(&'a str, &'a str),
}

impl Listed {
    /// What `line` lists, or why it lists nothing.
    ///
    /// # Errors
    ///
    /// What about the line is none of the list's: its spacing, its shape,
    /// then its fields in their order.
    pub fn read(line: &str) -> Result<Self, Unlisted> {
        if is_spaced(line) {
            return Err(Unlisted::Spaced);
        }
        let words: Vec<&str> = line.split(' ').collect();
        // A deposit's line has six words, the first `deposit`; a
        // snapshot's line names it after `@`; a bookmark's, two words long,
        // after `#`.
        let (named, guid, shape) = match words[..] {
            [deposit::WORD, opens, recipient, share, key, signed] => {
                return Self::deposit(opens, &[recipient, share, key].join(" "), signed);
            }
            [deposit::WORD, ..] => return Err(Unlisted::Unshaped),
            [named, guid, generation, signed] => {
                (named, guid, Shape::VolumeSnapshot(generation, signed))
            }
            [named, guid, signed] => (named, guid, Shape::Snapshot(signed)),
            [named, guid] => (named, guid, Shape::Bookmark),
            _ => return Err(Unlisted::Unshaped),
        };
        let separator = if matches!(shape, Shape::Bookmark) {
            '#'
        } else {
            '@'
        };
        let (named, name) = named.split_once(separator).ok_or(Unlisted::Unshaped)?;
        let named = Named::read(named).map_err(|refused| match refused {
            Named::Dataset(word) => Unlisted::NoDataset(word),
            Named::Volume(word) => Unlisted::NoVolume(word),
        })?;
        let moment =
            Moment::of_snapshot(name).ok_or_else(|| Unlisted::NoSnapshot(name.to_owned()))?;
        let guid: Guid = guid
            .parse()
            .map_err(|_| Unlisted::NoGuid(guid.to_owned()))?;
        match (named, shape) {
            (Named::Dataset(dataset), Shape::Bookmark) => Ok(Self::Bookmark {
                dataset,
                moment,
                guid,
            }),
            (Named::Volume(volume), Shape::Bookmark) => Ok(Self::VolumeBookmark {
                volume,
                moment,
                guid,
            }),
            (Named::Dataset(dataset), Shape::Snapshot(signed)) => Ok(Self::Snapshot {
                dataset,
                moment,
                guid,
                signature: match signed {
                    "-" => None,
                    signed => Some(signed.parse().map_err(|_| Unlisted::NoSignature)?),
                },
            }),
            (Named::Volume(_), Shape::Snapshot(_)) => Err(Unlisted::Ungenerated),
            (Named::Dataset(dataset), Shape::VolumeSnapshot(..)) => {
                Err(Unlisted::NoVolume(dataset.to_string()))
            }
            (Named::Volume(volume), Shape::VolumeSnapshot(generation, signed)) => {
                Ok(Self::VolumeSnapshot {
                    volume,
                    moment,
                    guid,
                    generation: generation::read(generation).map_err(|why| {
                        Unlisted::NoGeneration {
                            word: generation.to_owned(),
                            why,
                        }
                    })?,
                    signature: match signed {
                        "-" => return Err(Unlisted::Unsigned),
                        signed => signed.parse().map_err(|_| Unlisted::NoSignature)?,
                    },
                })
            }
        }
    }

    /// The line, as [`Listed::read`] reads it back.
    #[must_use]
    pub fn line(&self) -> String {
        match self {
            Self::Snapshot {
                dataset,
                moment,
                guid,
                signature,
            } => format!(
                "{dataset}@{} {guid} {}",
                moment.snapshot(),
                signature
                    .as_ref()
                    .map_or_else(|| "-".to_owned(), ToString::to_string)
            ),
            Self::Bookmark {
                dataset,
                moment,
                guid,
            } => format!("{dataset}#{} {guid}", moment.snapshot()),
            Self::VolumeSnapshot {
                volume,
                moment,
                guid,
                generation,
                signature,
            } => format!(
                "{volume}@{} {guid} {generation} {signature}",
                moment.snapshot()
            ),
            Self::VolumeBookmark {
                volume,
                moment,
                guid,
            } => format!("{volume}#{} {guid}", moment.snapshot()),
            Self::Deposit {
                opens,
                deposit,
                signature,
            } => format!("{} {signature}", deposit.line(&opens.to_string())),
        }
    }

    /// The text a listed snapshot's signature is over, as `machine`, which
    /// took it, signs it in [`NAMESPACE`] (SSHSIG): a dataset's snapshot's
    /// begins with the namespace, a volume's with [`REPLICATED`], so that
    /// neither is ever the other's; then the machine, the snapshot's name
    /// and its GUID, and a volume's snapshot's generation after them, one
    /// space apart and ended by a line feed -- so that a signature binds the
    /// generation a holder took a snapshot in, and one made over a snapshot
    /// without it verifies no listed generation. None for a bookmark, which
    /// is not signed.
    #[must_use]
    pub fn signed(&self, machine: &Machine) -> Option<String> {
        match self {
            Self::Snapshot {
                dataset,
                moment,
                guid,
                ..
            } => Some(format!(
                "{NAMESPACE} {machine} {dataset}@{} {guid}\n",
                moment.snapshot()
            )),
            Self::VolumeSnapshot {
                volume,
                moment,
                guid,
                generation,
                ..
            } => Some(format!(
                "{REPLICATED} {machine} {volume}@{} {guid} {generation}\n",
                moment.snapshot()
            )),
            Self::Deposit { opens, deposit, .. } => Some(deposit.message(&Place {
                machine: &machine.to_string(),
                opens: &opens.to_string(),
            })),
            Self::Bookmark { .. } | Self::VolumeBookmark { .. } => None,
        }
    }
}

/// Whose endpoint answered a list: what it may hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sender {
    /// A machine's, scope `own`: its snapshots, its bookmarks and its
    /// deposits.
    Machine,
    /// The hub's, scope `returned <machine>`: what it received of that
    /// machine, its snapshots and the deposits it keeps beside them -- a hub
    /// keeps no bookmark of the backup's.
    Hub,
    /// A replicated volume's holder's, scope `copy <volume>`: the volume's
    /// snapshots, each with its generation, and its bookmarks.
    Holder(Volume),
}

/// The backup's list, as an endpoint answers `list`: a line each
/// ([`Listed`]), each ended by a line feed, the snapshots and bookmarks
/// oldest first by dataset; none where nothing is listed yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List {
    /// Its lines, in the order the endpoint gave them.
    pub entries: Vec<Listed>,
}

/// Why an answer to `list` is none of the backup's lists.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Mislisted {
    /// Its last line is not ended: an answer cut short.
    #[error("its last line has no end, as an answer cut short has none")]
    Unended,
    /// A line that is none of the list's.
    #[error("its line {number} is no line of a backup's list")]
    Line {
        /// The line, from one.
        number: usize,
        /// What about it.
        #[source]
        why: Unlisted,
    },
    /// A bookmark in the hub's list.
    #[error("its line {number} is a bookmark, which only a machine lists")]
    Bookmark {
        /// The line, from one.
        number: usize,
    },
    /// A line naming what the sender's scope does not reach: a volume in a
    /// machine's or the hub's list, a dataset, another volume or a deposit
    /// in a holder's.
    #[error("its line {number} names what the scope does not reach")]
    Foreign {
        /// The line, from one.
        number: usize,
    },
    /// A second deposit of what an earlier line's deposit opens: a list
    /// holds one deposit of each pool and of each dataset with a key of its
    /// own.
    #[error("its line {number} deposits the key of {opens} again, where a list holds one of each")]
    Deposited {
        /// The line, from one.
        number: usize,
        /// What both deposits open.
        opens: String,
    },
}

impl List {
    /// The list `text` is, as `sender`'s endpoint answers it, or why it is
    /// none.
    ///
    /// # Errors
    ///
    /// Its first line that is none of the list's, one its sender's scope
    /// does not reach, a second deposit of what one deposit opens, or an
    /// answer cut short.
    pub fn read(text: &str, sender: &Sender) -> Result<Self, Mislisted> {
        let Some(lines) = text.strip_suffix('\n') else {
            return if text.is_empty() {
                Ok(Self {
                    entries: Vec::new(),
                })
            } else {
                Err(Mislisted::Unended)
            };
        };
        let mut entries: Vec<Listed> = Vec::new();
        for (index, line) in lines.split('\n').enumerate() {
            let number = index + 1;
            let listed = Listed::read(line).map_err(|why| Mislisted::Line { number, why })?;
            match (sender, &listed) {
                (
                    Sender::Machine,
                    Listed::Snapshot { .. } | Listed::Bookmark { .. } | Listed::Deposit { .. },
                )
                | (Sender::Hub, Listed::Snapshot { .. } | Listed::Deposit { .. }) => {}
                (Sender::Hub, Listed::Bookmark { .. }) => {
                    return Err(Mislisted::Bookmark { number });
                }
                (
                    Sender::Holder(scope),
                    Listed::VolumeSnapshot { volume, .. } | Listed::VolumeBookmark { volume, .. },
                ) if volume == scope => {}
                _ => return Err(Mislisted::Foreign { number }),
            }
            listed.once_among(&entries, number)?;
            entries.push(listed);
        }
        Ok(Self { entries })
    }

    /// The list's text, as [`List::read`] reads it back.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = String::new();
        for listed in &self.entries {
            text.push_str(&listed.line());
            text.push('\n');
        }
        text
    }

    /// A holder's list as a chain ([`atomos_replication::copies::chain`]):
    /// its volume's snapshots in the order listed, oldest first, each with
    /// the generation it was taken in and its place in this list -- which
    /// the list carries no holder's count beside, so that it meets another
    /// list by GUID alone.
    ///
    /// # Errors
    ///
    /// [`Refusal::Inconsistent`] where a snapshot is of an earlier
    /// generation than one listed before it; [`Refusal::Unreadable`] where
    /// a GUID is nought.
    pub fn chain(&self) -> Result<Vec<copies::Listed>, Refusal> {
        copies::chain(self.entries.iter().filter_map(|listed| match listed {
            Listed::VolumeSnapshot {
                guid, generation, ..
            } => Some((*generation, guid.number())),
            _ => None,
        }))
    }

    /// The GUIDs of the bookmarks of the volume a holder's list names, in
    /// its order: what a pull may go on from besides its snapshots. A
    /// dataset's bookmarks are none of a volume's.
    #[must_use]
    pub fn bookmarks(&self) -> Vec<u64> {
        self.entries
            .iter()
            .filter_map(|listed| match listed {
                Listed::VolumeBookmark { guid, .. } => Some(guid.number()),
                _ => None,
            })
            .collect()
    }

    /// The snapshots of the volume a holder's list names, each by its name
    /// and GUID, in its order: what a resume token's target is held to
    /// ([`atomos_replication::resumption::Served`]). A dataset's snapshots
    /// are none of a volume's.
    #[must_use]
    pub fn snapshots(&self) -> Vec<(String, u64)> {
        self.entries
            .iter()
            .filter_map(|listed| match listed {
                Listed::VolumeSnapshot { moment, guid, .. } => {
                    Some((moment.snapshot(), guid.number()))
                }
                _ => None,
            })
            .collect()
    }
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
    ) -> Vec<(&'static str, Location, String)> {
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
    use atomos_replication::copies::{self, Refusal};
    use atomos_replication::generation;
    use atomos_replication::interval;

    use super::resume::tests::{cut_send, token_of};
    use super::{
        Dataset, Guid, LONGEST_PROPERTY, List, Listed, Machine, Mislisted, Moment, Order, Request,
        Scope, Sender, Signature, Unlisted, Unrequested, Unresumable, Unscoped, Volume, calendar,
        host_entry, order_checked_target, order_restart_unit, pull_entry, receive_account,
        restore_entry, signer_entry, volume_place,
    };

    /// A signature as the snapshots' program keeps it: `ssh-keygen -Y sign`
    /// over a snapshot's line, by a key made for this alone, its armour taken
    /// away.
    pub(super) const SIGNED: &str = "U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg+i76qsecC5O9EeN/H4w9YyOJDjCcCorrqNHKQcEn8pMAAAANYXRvbW9zLWJhY2t1cAAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEDgS6akbGrCEp/axc8g9VhWxoHC3NzQdWod23jdNve44Bi9vEpBlPmlUkOHNUKV/lTacNE8fADWXpK9Y/shnPcD";

    /// What a refusal says, whole.
    pub(super) fn said(refusal: &impl std::error::Error) -> String {
        atomos_error::said(refusal)
    }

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

    /// Verifies: REQ-BACKUP-1, REQ-BACKUP-6. Technique: partition, boundary.
    /// Oracle: specification -- a dataset right below its pool's root
    /// (docs/modules/backup.md), each part by the one grammar of names, a
    /// pool's 32 characters at most (Q-370) and a dataset's 63.
    #[test]
    fn a_dataset_is_a_pool_s_name_and_a_name_right_below_its_root() {
        let longest_pool = format!("p{}", "0".repeat(31));
        let longest_name = format!("d{}", "0".repeat(62));
        for (text, pool, name) in [
            ("data/files", "data", "files"),
            ("tank/atomos-journal", "tank", "atomos-journal"),
            (
                &format!("{}/{}", &longest_pool[..31], &longest_name[..62]),
                &longest_pool[..31],
                &longest_name[..62],
            ),
            (
                &format!("{longest_pool}/{longest_name}"),
                &longest_pool[..],
                &longest_name[..],
            ),
        ] {
            let dataset: Dataset = text.parse().expect(text);
            assert_eq!((dataset.pool(), dataset.name()), (pool, name));
            assert_eq!(dataset.to_string(), text);
        }
        for not in [
            "data",
            "data/",
            "/files",
            "data/files/more",
            "Data/files",
            "data/Files",
            "1data/files",
            "data-/files",
            "data/files-",
            &format!("{longest_pool}0/files"),
            &format!("data/{longest_name}0"),
        ] {
            let refused = not.parse::<Dataset>().expect_err(not);
            assert_eq!(
                said(&refused),
                "expected a dataset, <pool>/<dataset>, each a name"
            );
        }
    }

    /// Verifies: REQ-BACKUP-1, REQ-BACKUP-6. Technique: boundary,
    /// partition. Oracle: specification -- the unsigned 64-bit integers from
    /// 1, as `zfs get -p guid` prints them: decimal, without a leading zero
    /// or a sign.
    #[test]
    fn a_guid_is_a_whole_number_of_64_bits_written_one_way() {
        for (text, number) in [
            ("1", 1),
            ("2", 2),
            ("18446744073709551614", u64::MAX - 1),
            ("18446744073709551615", u64::MAX),
        ] {
            let guid: Guid = text.parse().expect(text);
            assert_eq!(guid.number(), number);
            assert_eq!(guid.to_string(), text);
        }
        for not in [
            "",
            "0",
            "01",
            "+1",
            "-1",
            "1a",
            " 1",
            "18446744073709551616",
        ] {
            let refused = not.parse::<Guid>().expect_err(not);
            assert!(said(&refused).starts_with("expected a GUID"), "{not:?}");
        }
    }

    /// Verifies: REQ-BACKUP-6. Technique: boundary, partition. Oracle:
    /// specification -- RFC 4648 section 4's base64, padded, in one writing,
    /// shorter than OpenZFS's `ZAP_MAXVALUELEN` (8192) of a user property.
    #[test]
    fn a_signature_is_base64_written_one_way_that_a_user_property_holds() {
        let longest = "A".repeat(LONGEST_PROPERTY - LONGEST_PROPERTY % 4);
        for text in [SIGNED, "QQ==", &longest, &longest[4..]] {
            let signature: Signature = text.parse().expect(text);
            assert_eq!(signature.to_string(), text);
        }
        for not in [
            "",
            "QQ",
            "QR==",
            "QQ==QQ==",
            "Q-_A",
            "QUJD\nREVG",
            &"A".repeat(LONGEST_PROPERTY + 1),
        ] {
            let refused = not.parse::<Signature>().expect_err(not);
            assert_eq!(
                said(&refused),
                "expected a signature, standard base64 of fewer than 8192 bytes"
            );
        }
    }

    /// Verifies: REQ-BACKUP-1, REQ-BACKUP-7. Technique: partition, syntax.
    /// Oracle: specification -- each production of the request
    /// (docs/modules/backup.md), its line written again as itself.
    #[test]
    fn each_request_the_endpoint_answers_reads_as_it_is_written() {
        let dataset: Dataset = "data/files".parse().expect("a dataset");
        let moment: Moment = "20261215T020000Z".parse().expect("a moment");
        for (line, request) in [
            ("list", Request::List),
            (
                "send data/files atomos-20261215T020000Z",
                Request::Send {
                    dataset: dataset.clone(),
                    moment: moment.clone(),
                    from: None,
                },
            ),
            (
                "send data/files atomos-20261215T020000Z 9216473215066402315",
                Request::Send {
                    dataset,
                    moment,
                    from: Some("9216473215066402315".parse().expect("a GUID")),
                },
            ),
        ] {
            assert_eq!(Request::read(line), Ok(request.clone()), "{line}");
            assert_eq!(request.line(), line);
        }
    }

    /// Verifies: REQ-BACKUP-1. Technique: partition, syntax. Oracle:
    /// specification -- the request's grammar, the first of several faults
    /// said, in the words `send-a-backup` refuses with (atomos-modules,
    /// `backup/programs/mod.rs`), a client's word printable. The grammar is
    /// stricter than that program's `set -- $request`: one space between
    /// words, none before or after, so that a request has one writing, and a
    /// line of other spaces is refused for its spaces.
    #[test]
    fn every_other_request_is_refused_in_the_endpoint_s_words() {
        for (line, refusal, words) in [
            (
                "",
                Unrequested::Unanswered(String::new()),
                "nothing is no request it answers",
            ),
            (
                "destroy data/files",
                Unrequested::Unanswered("destroy".to_owned()),
                "destroy is no request it answers",
            ),
            (
                " list",
                Unrequested::Spaced,
                "its words are not one space apart, with none before or after",
            ),
            (
                "list ",
                Unrequested::Spaced,
                "its words are not one space apart, with none before or after",
            ),
            (
                "send  data/files atomos-20261215T020000Z",
                Unrequested::Spaced,
                "its words are not one space apart, with none before or after",
            ),
            (
                "list data/files",
                Unrequested::ListArity,
                "list takes nothing",
            ),
            (
                "send data/files",
                Unrequested::SendArity,
                "send takes a dataset, a snapshot and a GUID",
            ),
            (
                "send data/files atomos-20261215T020000Z 1 2",
                Unrequested::SendArity,
                "send takes a dataset, a snapshot and a GUID",
            ),
            (
                "send data/ atomos-x 0",
                Unrequested::NoDataset("data/".to_owned()),
                "data/ is no dataset of the scope",
            ),
            (
                "send data/files 20261215T020000Z 0",
                Unrequested::NoSnapshot("20261215T020000Z".to_owned()),
                "20261215T020000Z is no snapshot of the backup's",
            ),
            (
                "send data/files atomos-20261215T020000Z 0",
                Unrequested::NoGuid("0".to_owned()),
                "0 is no GUID",
            ),
            (
                "send data/files atomos-20261215T020000Z ",
                Unrequested::Spaced,
                "its words are not one space apart, with none before or after",
            ),
            (
                "destroy\n<3>forged",
                Unrequested::Unanswered("destroy\n<3>forged".to_owned()),
                "destroy\\n<3>forged is no request it answers",
            ),
            (
                "send data/files\u{1b}[2J atomos-x",
                Unrequested::NoDataset("data/files\u{1b}[2J".to_owned()),
                "data/files\\u{1b}[2J is no dataset of the scope",
            ),
            (
                "send data/files atomos-\u{e9} 1",
                Unrequested::NoSnapshot("atomos-\u{e9}".to_owned()),
                "atomos-\\u{e9} is no snapshot of the backup's",
            ),
            (
                "send data/files atomos-20261215T020000Z 1\t",
                Unrequested::NoGuid("1\t".to_owned()),
                "1\\t is no GUID",
            ),
        ] {
            let refused = Request::read(line).expect_err(line);
            assert_eq!(refused, refusal, "{line:?}");
            assert_eq!(said(&refused), words, "{line:?}");
        }
    }

    /// Verifies: REQ-BACKUP-188. Technique: partition, syntax. Oracle:
    /// specification -- a copy's requests (docs/modules/backup.md): a
    /// volume's name by the one grammar of names, `resume` with one token,
    /// the first fault said in the endpoint's words.
    #[test]
    fn every_other_copy_s_request_is_refused_in_the_endpoint_s_words() {
        for (line, refusal, words) in [
            (
                "send Data atomos-x 0",
                Unrequested::NoVolume("Data".to_owned()),
                "Data is no volume of the scope",
            ),
            (
                "send data atomos-x 0",
                Unrequested::NoSnapshot("atomos-x".to_owned()),
                "atomos-x is no snapshot of the backup's",
            ),
            ("resume", Unrequested::ResumeArity, "resume takes a token"),
            (
                "resume 1-0-1-00 x",
                Unrequested::ResumeArity,
                "resume takes a token",
            ),
            (
                "resume 2-0-1-00",
                Unrequested::NoToken(Unresumable::Version("2".to_owned())),
                "its token is refused: its version is 2, where OpenZFS writes 1",
            ),
        ] {
            let refused = Request::read(line).expect_err(line);
            assert_eq!(refused, refusal, "{line:?}");
            assert_eq!(said(&refused), words, "{line:?}");
        }
    }

    /// Verifies: REQ-BACKUP-6, REQ-BACKUP-7, REQ-BACKUP-19. Technique:
    /// partition, syntax. Oracle: specification -- each production of a
    /// list's line (docs/modules/backup.md), a snapshot signed and unsigned
    /// and a bookmark, its line written again as itself; a deposit's are
    /// [`super::deposits`]'s.
    #[test]
    fn each_kind_of_line_a_list_has_reads_as_it_is_written() {
        let dataset: Dataset = "data/files".parse().expect("a dataset");
        let moment: Moment = "20261215T020000Z".parse().expect("a moment");
        let guid: Guid = "9216473215066402315".parse().expect("a GUID");
        for (line, listed) in [
            (
                format!("data/files@atomos-20261215T020000Z 9216473215066402315 {SIGNED}"),
                Listed::Snapshot {
                    dataset: dataset.clone(),
                    moment: moment.clone(),
                    guid,
                    signature: Some(SIGNED.parse().expect("a signature")),
                },
            ),
            (
                "data/files@atomos-20261215T020000Z 9216473215066402315 -".to_owned(),
                Listed::Snapshot {
                    dataset: dataset.clone(),
                    moment: moment.clone(),
                    guid,
                    signature: None,
                },
            ),
            (
                "data/files#atomos-20261215T020000Z 9216473215066402315".to_owned(),
                Listed::Bookmark {
                    dataset,
                    moment,
                    guid,
                },
            ),
        ] {
            assert_eq!(Listed::read(&line), Ok(listed.clone()), "{line}");
            assert_eq!(listed.line(), line);
        }
    }

    /// Verifies: REQ-BACKUP-6. Technique: partition, syntax. Oracle:
    /// specification -- the grammar of a list's line (docs/modules/backup.md),
    /// each field mutated in turn and the shapes' separators swapped, the
    /// first fault in the fields' order said.
    #[test]
    fn a_line_that_is_none_of_the_list_s_is_refused_for_its_first_fault() {
        for (line, refusal) in [
            ("", Unlisted::Unshaped),
            ("data/files@atomos-20261215T020000Z", Unlisted::Unshaped),
            (
                "data/files@atomos-20261215T020000Z 1 - x",
                Unlisted::NoVolume("data/files".to_owned()),
            ),
            ("data/files@atomos-20261215T020000Z 1", Unlisted::Unshaped),
            ("data/files#atomos-20261215T020000Z 1 -", Unlisted::Unshaped),
            ("data/files@atomos-20261215T020000Z  -", Unlisted::Spaced),
            (" data/files#atomos-20261215T020000Z 1", Unlisted::Spaced),
            ("data/files#atomos-20261215T020000Z 1 ", Unlisted::Spaced),
            (
                "data/@atomos-20261215T020000Z 0 x",
                Unlisted::NoDataset("data/".to_owned()),
            ),
            (
                "Data@atomos-20261215T020000Z 0 x",
                Unlisted::NoVolume("Data".to_owned()),
            ),
            (
                "data/files@20261215T020000Z 0 x",
                Unlisted::NoSnapshot("20261215T020000Z".to_owned()),
            ),
            (
                "data/files#atomos-20261215T020000Z#x 1",
                Unlisted::NoSnapshot("atomos-20261215T020000Z#x".to_owned()),
            ),
            (
                "data/files@atomos-20261215T020000Z 01 x",
                Unlisted::NoGuid("01".to_owned()),
            ),
            (
                "data/files@atomos-20261215T020000Z 1 x",
                Unlisted::NoSignature,
            ),
        ] {
            assert_eq!(Listed::read(line), Err(refusal), "{line:?}");
        }
        for (refusal, words) in [
            (
                Unlisted::NoDataset("data\n".to_owned()),
                "\"data\\n\" is not a dataset as the machine names it, <pool>/<dataset>",
            ),
            (
                Unlisted::NoSnapshot("now".to_owned()),
                "\"now\" is not a name of the backup's, atomos-YYYYMMDDTHHMMSSZ",
            ),
            (
                Unlisted::NoGuid("01".to_owned()),
                "\"01\" is not a GUID, a whole number from 1 without a leading zero",
            ),
            (
                Unlisted::Spaced,
                "its words are not one space apart, with none before or after",
            ),
            (
                Unlisted::NoSignature,
                "its signature is neither `-` nor standard base64 of fewer than 8192 bytes",
            ),
        ] {
            assert_eq!(said(&refusal), words);
        }
    }

    /// Verifies: REQ-BACKUP-6, REQ-BACKUP-7. Technique: partition,
    /// combinatorial. Oracle: specification -- the answer empty, whole, cut
    /// short or with a blank line, crossed with its sender: a bookmark from a
    /// machine alone (docs/modules/backup.md), a list written again as
    /// itself; a deposit's lines in a list are [`super::deposits`]'s.
    #[test]
    fn a_list_is_read_whole_as_its_sender_may_answer_it() {
        let snapshot = "data/files@atomos-20261215T020000Z 9216473215066402315 -\n";
        let bookmark = "data/files#atomos-20261215T020000Z 9216473215066402315\n";
        let machine = format!("{snapshot}{bookmark}");
        for (text, sender, entries) in [
            ("", Sender::Machine, 0),
            ("", Sender::Hub, 0),
            (snapshot, Sender::Hub, 1),
            (&machine[..], Sender::Machine, 2),
        ] {
            let list = List::read(text, &sender).expect(text);
            assert_eq!(list.entries.len(), entries);
            assert_eq!(list.text(), text);
        }
        assert_eq!(
            List::read(&machine, &Sender::Hub),
            Err(Mislisted::Bookmark { number: 2 })
        );
        let cut = machine.trim_end_matches('\n');
        assert_eq!(List::read(cut, &Sender::Machine), Err(Mislisted::Unended));
        let blank = format!("{snapshot}\n");
        let refused = List::read(&blank, &Sender::Machine).expect_err("a blank line");
        assert_eq!(
            refused,
            Mislisted::Line {
                number: 2,
                why: Unlisted::Unshaped
            }
        );
        assert!(
            said(&refused).starts_with("its line 2 is no line of a backup's list: not `"),
            "{}",
            said(&refused)
        );
        assert_eq!(
            said(&Mislisted::Unended),
            "its last line has no end, as an answer cut short has none"
        );
        assert_eq!(
            said(&Mislisted::Bookmark { number: 2 }),
            "its line 2 is a bookmark, which only a machine lists"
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

    // --- a replicated volume's copies (decision 0127) -------------------

    /// Verifies: REQ-BACKUP-182, REQ-BACKUP-7. Technique: partition,
    /// syntax. Oracle: specification -- the scope's grammar
    /// (docs/modules/backup.md): `own`, `returned <machine>`, `copy
    /// <volume>`, `copy <volume> other-site` and `hub <volume>`, each read
    /// and written again as itself, everything else refused for its first
    /// fault.
    #[test]
    fn a_scope_reads_as_its_key_forces_it_and_nothing_else_reads() {
        let forgejo: Volume = "forgejo".parse().expect("a volume");
        for (line, scope) in [
            ("own", Scope::Own),
            (
                "returned files",
                Scope::Returned("files".parse().expect("a machine")),
            ),
            (
                "copy forgejo",
                Scope::Copy {
                    volume: forgejo.clone(),
                    path: interval::Scope::Site,
                },
            ),
            (
                "copy forgejo other-site",
                Scope::Copy {
                    volume: forgejo.clone(),
                    path: interval::Scope::OtherSite,
                },
            ),
            ("hub forgejo", Scope::Hub(forgejo.clone())),
        ] {
            assert_eq!(Scope::read(line), Ok(scope.clone()), "{line}");
            assert_eq!(scope.line(), line);
        }
        for (line, refusal, words) in [
            (
                "",
                Unscoped::Unknown(String::new()),
                "nothing is no scope it has",
            ),
            (
                "own ",
                Unscoped::Spaced,
                "its words are not one space apart, with none before or after",
            ),
            (
                "copy",
                Unscoped::Unknown("copy".to_owned()),
                "copy is no scope it has",
            ),
            (
                "own files",
                Unscoped::Unknown("own files".to_owned()),
                "own files is no scope it has",
            ),
            (
                "copy forgejo elsewhere",
                Unscoped::Unknown("copy forgejo elsewhere".to_owned()),
                "copy forgejo elsewhere is no scope it has",
            ),
            (
                "returned ../x",
                Unscoped::NoMachine("../x".to_owned()),
                "../x is no machine",
            ),
            (
                "copy data/forgejo",
                Unscoped::NoVolume("data/forgejo".to_owned()),
                "data/forgejo is no volume",
            ),
            (
                "hub forgejo other-site",
                Unscoped::Unknown("hub forgejo other-site".to_owned()),
                "hub forgejo other-site is no scope it has",
            ),
            (
                "hub data/forgejo",
                Unscoped::NoVolume("data/forgejo".to_owned()),
                "data/forgejo is no volume",
            ),
            (
                "copy forgejo\n",
                Unscoped::NoVolume("forgejo\n".to_owned()),
                "forgejo\\n is no volume",
            ),
        ] {
            let refused = Scope::read(line).expect_err(line);
            assert_eq!(refused, refusal, "{line:?}");
            assert_eq!(said(&refused), words, "{line:?}");
        }
    }

    /// Verifies: REQ-BACKUP-186. Technique: decision-table over (scope) x
    /// (request). Oracle: specification -- a dataset only in a machine's
    /// own scope or what the hub returns, the scope's volume alone in a
    /// copy's or the hub's, `resume` only in a copy's at another site, never
    /// the hub's (replication-review §3.11 catch 7; roadmap M10.24 as
    /// changed 2026-12-20).
    #[test]
    fn a_scope_admits_its_own_requests_and_refuses_every_other_in_the_endpoint_s_words() {
        let own = Scope::Own;
        let returned = Scope::read("returned files").expect("a scope");
        let site = Scope::read("copy forgejo").expect("a scope");
        let other = Scope::read("copy forgejo other-site").expect("a scope");
        let hub = Scope::read("hub forgejo").expect("a scope");
        let dataset = Request::read("send data/files atomos-20261215T020000Z").expect("a request");
        let volume = Request::read("send forgejo atomos-20261215T020000Z 7").expect("a request");
        let another = Request::read("send immich atomos-20261215T020000Z").expect("a request");
        let resume =
            Request::read(&format!("resume {}", token_of(&cut_send()))).expect("a request");
        let admitted = |scope: &Scope, request: &Request| {
            scope.admits(request).map_err(|refused| said(&refused))
        };
        for scope in [&own, &returned, &site, &other, &hub] {
            assert_eq!(admitted(scope, &Request::List), Ok(()));
        }
        for scope in [&own, &returned] {
            assert_eq!(admitted(scope, &dataset), Ok(()));
            assert_eq!(
                admitted(scope, &volume),
                Err("forgejo is no dataset of the scope".to_owned())
            );
            assert_eq!(
                admitted(scope, &resume),
                Err("a send is resumed only for a copy at another site".to_owned())
            );
        }
        for scope in [&site, &other, &hub] {
            assert_eq!(admitted(scope, &volume), Ok(()));
            assert_eq!(
                admitted(scope, &another),
                Err("immich is no volume of the scope".to_owned())
            );
            assert_eq!(
                admitted(scope, &dataset),
                Err("data/files is no volume of the scope".to_owned())
            );
        }
        for scope in [&site, &hub] {
            assert_eq!(
                admitted(scope, &resume),
                Err("a send is resumed only for a copy at another site".to_owned())
            );
        }
        assert_eq!(admitted(&other, &resume), Ok(()));
        assert_eq!(own.sender(), Sender::Machine);
        assert_eq!(returned.sender(), Sender::Hub);
        for scope in [&site, &other, &hub] {
            assert_eq!(
                scope.sender(),
                Sender::Holder("forgejo".parse().expect("a volume"))
            );
        }
    }

    /// Verifies: REQ-BACKUP-188, REQ-BACKUP-7. Technique: partition. Oracle:
    /// specification -- a volume's send whole and from a GUID, and a
    /// resumption, read and written again as the very line.
    #[test]
    fn a_copy_s_requests_read_as_they_are_written() {
        let token = token_of(&cut_send());
        for line in [
            "send forgejo atomos-20261215T020000Z".to_owned(),
            "send forgejo atomos-20261215T020000Z 9216473215066402315".to_owned(),
            format!("resume {token}"),
        ] {
            let request = Request::read(&line).expect(&line);
            assert_eq!(request.line(), line);
        }
        assert!(matches!(
            Request::read("send forgejo atomos-20261215T020000Z 7"),
            Ok(Request::SendVolume { volume, from: Some(from), .. })
                if volume.to_string() == "forgejo" && from.number() == 7
        ));
    }

    /// Verifies: REQ-BACKUP-183, REQ-BACKUP-7. Technique: partition,
    /// syntax. Oracle: specification -- a holder's lines
    /// (docs/modules/backup.md): a volume's snapshot with its generation and
    /// its signature, a volume's bookmark; read and written as themselves,
    /// and a volume's snapshot without its generation or its signature, a
    /// dataset's with a generation and a generation that is none refused at
    /// the line.
    #[test]
    fn a_holder_lists_each_snapshot_with_its_generation_and_signature_or_not_at_all() {
        let volume: Volume = "forgejo".parse().expect("a volume");
        let moment: Moment = "20261215T020000Z".parse().expect("a moment");
        let guid: Guid = "9216473215066402315".parse().expect("a GUID");
        let generation = generation::read("0.7").expect("a generation");
        for (line, listed) in [
            (
                format!("forgejo@atomos-20261215T020000Z 9216473215066402315 0.7 {SIGNED}"),
                Listed::VolumeSnapshot {
                    volume: volume.clone(),
                    moment: moment.clone(),
                    guid,
                    generation,
                    signature: SIGNED.parse().expect("a signature"),
                },
            ),
            (
                "forgejo#atomos-20261215T020000Z 9216473215066402315".to_owned(),
                Listed::VolumeBookmark {
                    volume,
                    moment,
                    guid,
                },
            ),
        ] {
            assert_eq!(Listed::read(&line), Ok(listed.clone()), "{line}");
            assert_eq!(listed.line(), line);
        }
        for (line, refusal) in [
            (
                format!("forgejo@atomos-20261215T020000Z 1 {SIGNED}"),
                Unlisted::Ungenerated,
            ),
            (
                "forgejo@atomos-20261215T020000Z 1 -".to_owned(),
                Unlisted::Ungenerated,
            ),
            (
                "forgejo@atomos-20261215T020000Z 1 0.7 -".to_owned(),
                Unlisted::Unsigned,
            ),
            (
                "forgejo@atomos-20261215T020000Z 1 0.7 x".to_owned(),
                Unlisted::NoSignature,
            ),
            (
                format!("data/files@atomos-20261215T020000Z 1 0.7 {SIGNED}"),
                Unlisted::NoVolume("data/files".to_owned()),
            ),
            (
                format!("forgejo@atomos-20261215T020000Z 1 0.07 {SIGNED}"),
                Unlisted::NoGeneration {
                    word: "0.07".to_owned(),
                    why: generation::Error::Number {
                        part: generation::Part::InSite,
                    },
                },
            ),
            (
                format!("forgejo@atomos-20261215T020000Z 1 0.2147483648 {SIGNED}"),
                Unlisted::NoGeneration {
                    word: "0.2147483648".to_owned(),
                    why: generation::Error::Range {
                        part: generation::Part::InSite,
                        most: generation::MOST_IN_SITE,
                    },
                },
            ),
            (
                format!("forgejo@atomos-20261215T020000Z 1 -1.7 {SIGNED}"),
                Unlisted::NoGeneration {
                    word: "-1.7".to_owned(),
                    why: generation::Error::Number {
                        part: generation::Part::Site,
                    },
                },
            ),
        ] {
            assert_eq!(Listed::read(&line), Err(refusal), "{line:?}");
        }
    }

    /// Verifies: REQ-BACKUP-183. Technique: partition. Oracle: the
    /// refusals' own words, naming what a holder's line lacks.
    #[test]
    fn every_refusal_of_a_holder_s_line_says_what_it_lacks() {
        for (refusal, words) in [
            (
                Unlisted::Ungenerated,
                "a volume's snapshot is listed with the generation it was taken in",
            ),
            (
                Unlisted::Unsigned,
                "a volume's snapshot is listed with its signature, never `-`",
            ),
            (
                Unlisted::NoVolume("data/files".to_owned()),
                "\"data/files\" is not a volume, a name",
            ),
            (
                Unlisted::NoGeneration {
                    word: "0.07".to_owned(),
                    why: generation::Error::Number {
                        part: generation::Part::InSite,
                    },
                },
                "\"0.07\" is not a generation: the in-site part of a generation is no canonical decimal number",
            ),
        ] {
            assert_eq!(said(&refusal), words);
        }
    }

    /// Verifies: REQ-BACKUP-183. Technique: boundary. Oracle: decision 0127
    /// rule 2 -- the generation in a listed line by the one reader: its
    /// bounds (`MOST_IN_SITE`, `u32::MAX` for the site), a leading nought,
    /// a sign.
    #[test]
    fn a_listed_generation_is_read_to_its_bounds_and_not_beyond() {
        let line =
            |generation: &str| format!("forgejo@atomos-20261215T020000Z 1 {generation} {SIGNED}");
        for read in [
            "0.0",
            "0.2147483647",
            "4294967295.0",
            "4294967295.2147483647",
        ] {
            let listed = Listed::read(&line(read)).expect(read);
            assert_eq!(listed.line(), line(read));
        }
        for refused in [
            "0.2147483648",
            "4294967296.0",
            "00.1",
            "0.01",
            "+0.1",
            "0.-1",
            "0",
            "0.1.1",
        ] {
            assert!(
                matches!(
                    Listed::read(&line(refused)),
                    Err(Unlisted::NoGeneration { .. })
                ),
                "{refused}"
            );
        }
    }

    /// Verifies: REQ-BACKUP-183. Technique: partition, combinatorial over
    /// (sender) x (kind of line). Oracle: specification -- a machine lists
    /// its datasets, the hub their snapshots, a holder its volume's lines
    /// and no other's.
    #[test]
    fn each_sender_lists_only_what_its_scope_reaches() {
        let dataset = "data/files@atomos-20261215T020000Z 1 -\n".to_owned();
        let mark = "data/files#atomos-20261215T020000Z 1\n".to_owned();
        let volume = format!("forgejo@atomos-20261215T020000Z 1 0.7 {SIGNED}\n");
        let volume_mark = "forgejo#atomos-20261215T020000Z 1\n".to_owned();
        let another = format!("immich@atomos-20261215T020000Z 1 0.7 {SIGNED}\n");
        let holder = Sender::Holder("forgejo".parse().expect("a volume"));
        for (sender, line, read) in [
            (Sender::Machine, &dataset, Ok(())),
            (Sender::Machine, &mark, Ok(())),
            (
                Sender::Machine,
                &volume,
                Err(Mislisted::Foreign { number: 1 }),
            ),
            (
                Sender::Machine,
                &volume_mark,
                Err(Mislisted::Foreign { number: 1 }),
            ),
            (Sender::Hub, &dataset, Ok(())),
            (Sender::Hub, &mark, Err(Mislisted::Bookmark { number: 1 })),
            (Sender::Hub, &volume, Err(Mislisted::Foreign { number: 1 })),
            (holder.clone(), &volume, Ok(())),
            (holder.clone(), &volume_mark, Ok(())),
            (
                holder.clone(),
                &another,
                Err(Mislisted::Foreign { number: 1 }),
            ),
            (
                holder.clone(),
                &dataset,
                Err(Mislisted::Foreign { number: 1 }),
            ),
            (holder.clone(), &mark, Err(Mislisted::Foreign { number: 1 })),
        ] {
            assert_eq!(
                List::read(line, &sender).map(|_| ()),
                read,
                "{sender:?} {line}"
            );
        }
        assert_eq!(
            said(&Mislisted::Foreign { number: 3 }),
            "its line 3 names what the scope does not reach"
        );
    }

    /// Verifies: REQ-BACKUP-183. Technique: partition. Oracle: decision 0127
    /// rule 9 and replication-review §3.2 -- a holder's list read as the
    /// chain the copy's and the hub's plans take, its bookmarks and its
    /// snapshots' names beside it, and a list whose generation falls
    /// refused as contradicting itself.
    #[test]
    fn a_holder_s_list_is_the_chain_its_copies_and_the_hub_pull_by() {
        let text = format!(
            "forgejo#atomos-20261215T010000Z 10\n\
             forgejo@atomos-20261215T020000Z 11 0.1 {SIGNED}\n\
             forgejo@atomos-20261215T021500Z 20 0.2 {SIGNED}\n"
        );
        let list = List::read(&text, &Sender::Holder("forgejo".parse().expect("a volume")))
            .expect("a holder's list");
        let chain = list.chain().expect("a rising chain");
        let generations: Vec<String> = chain
            .iter()
            .map(|one| one.generation().to_string())
            .collect();
        assert_eq!(generations, ["0.1", "0.2"]);
        assert_eq!(
            chain
                .iter()
                .map(|one| (one.place().number(), one.guid()))
                .collect::<Vec<_>>(),
            [(1, 11), (2, 20)]
        );
        assert_eq!(copies::held_generation(&chain).to_string(), "0.2");
        assert_eq!(list.bookmarks(), [10]);
        assert_eq!(
            list.snapshots(),
            [
                ("atomos-20261215T020000Z".to_owned(), 11),
                ("atomos-20261215T021500Z".to_owned(), 20)
            ]
        );
        // A dataset's lines are none of a volume's, whatever list holds them.
        let own = List::read(
            &format!(
                "data/files#atomos-20261215T010000Z 10\n\
                 data/files@atomos-20261215T020000Z 11 {SIGNED}\n"
            ),
            &Sender::Machine,
        )
        .expect("a machine's list");
        assert!(own.snapshots().is_empty() && own.bookmarks().is_empty());
        let falling = format!(
            "forgejo@atomos-20261215T020000Z 11 0.2 {SIGNED}\n\
             forgejo@atomos-20261215T021500Z 20 0.1 {SIGNED}\n"
        );
        let list = List::read(
            &falling,
            &Sender::Holder("forgejo".parse().expect("a volume")),
        )
        .expect("a holder's list");
        assert_eq!(
            list.chain(),
            Err(Refusal::Inconsistent {
                why: "a snapshot of an earlier generation after a later one's"
            })
        );
    }

    /// Verifies: REQ-BACKUP-187. Technique: partition. Oracle: the
    /// snapshots' program's signed text (atomos-modules,
    /// `backup/programs.rs`, SNAPSHOT: `printf '%s\n' "atomos-backup
    /// $machine $one $guid"`) for a dataset's snapshot, and the same with
    /// [`REPLICATED`](super::REPLICATED) first, and the generation after
    /// it, for a volume's.
    #[test]
    fn a_snapshot_s_signature_is_over_its_machine_name_guid_and_generation() {
        let machine: Machine = "files".parse().expect("a machine");
        let dataset = Listed::read("data/files@atomos-20261215T020000Z 9 -").expect("a line");
        assert_eq!(
            dataset.signed(&machine).as_deref(),
            Some("atomos-backup files data/files@atomos-20261215T020000Z 9\n")
        );
        let volume = Listed::read(&format!("forgejo@atomos-20261215T020000Z 9 3.7 {SIGNED}"))
            .expect("a line");
        assert_eq!(
            volume.signed(&machine).as_deref(),
            Some("atomos-replication files forgejo@atomos-20261215T020000Z 9 3.7\n")
        );
        for bookmark in [
            "data/files#atomos-20261215T020000Z 9",
            "forgejo#atomos-20261215T020000Z 9",
        ] {
            assert_eq!(
                Listed::read(bookmark).expect("a line").signed(&machine),
                None
            );
        }
        assert_eq!(
            "Files"
                .parse::<Machine>()
                .map_err(|refused| refused.expected),
            Err("a machine, a name")
        );
        assert_eq!(
            "files"
                .parse::<Machine>()
                .map(|machine| machine.to_string()),
            Ok("files".to_owned())
        );
    }

    /// A real SSHSIG, made as `ssh-keygen -Y sign` makes it (atomos-vault's
    /// `administrator::Signature`), over `text` by `key`, joined as the list
    /// carries it.
    fn sshsig(key: &atomos_vault::administrator::PrivateKey, text: &str) -> Signature {
        let armoured =
            atomos_vault::administrator::Signature::made(key, super::NAMESPACE, text.as_bytes())
                .expect("signed")
                .to_string();
        let joined: String = armoured
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        joined.parse().expect("a signature the list carries")
    }

    /// Whether `signature`, as a list carries it, is `key`'s over `text`.
    fn verifies(signature: &Signature, text: &str) -> bool {
        let armoured =
            format!("-----BEGIN SSH SIGNATURE-----\n{signature}\n-----END SSH SIGNATURE-----\n");
        atomos_vault::administrator::Signature::read(&armoured)
            .and_then(|read| read.verify(super::NAMESPACE, text.as_bytes()))
            .is_ok()
    }

    /// Verifies: REQ-BACKUP-187. Technique: fault-injection, a forged
    /// signature in the list. Oracle: the roadmap's
    /// claim (M10.40, "a lower generation listed") -- a signature made over
    /// a snapshot's machine, name and GUID alone, or over a higher
    /// generation, verifies no listed generation; the holder's signature
    /// over the line's own text does.
    #[test]
    fn a_lower_generation_listed_under_another_signature_does_not_verify() {
        let key = atomos_vault::administrator::PrivateKey::generate().expect("a key");
        let machine: Machine = "holder".parse().expect("a machine");
        let listed = |generation: &str, signature: &Signature| {
            Listed::read(&format!(
                "forgejo@atomos-20261215T020000Z 9 {generation} {signature}"
            ))
            .expect("a line")
        };
        let honest = sshsig(
            &key,
            "atomos-replication holder forgejo@atomos-20261215T020000Z 9 0.7\n",
        );
        let line = listed("0.7", &honest);
        let text = line.signed(&machine).expect("a snapshot's text");
        assert!(verifies(&honest, &text));
        // Without the generation: the text the backup's snapshots sign.
        let without = sshsig(
            &key,
            "atomos-backup holder forgejo@atomos-20261215T020000Z 9\n",
        );
        assert!(!verifies(
            &without,
            &listed("0.7", &without).signed(&machine).expect("a text")
        ));
        // A lower generation listed under the higher one's signature.
        let lower = listed("0.6", &honest);
        assert!(!verifies(&honest, &lower.signed(&machine).expect("a text")));
        // Another machine's name in the text.
        let other: Machine = "copy".parse().expect("a machine");
        assert!(!verifies(&honest, &line.signed(&other).expect("a text")));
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
