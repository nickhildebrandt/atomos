// SPDX-License-Identifier: Apache-2.0

//! The accounts an image has that no configuration declares (Q-090).
//!
//! A copied file may belong to `www-data`, and a person may join `audio`,
//! although nothing in the file creates either: every Debian image has them.
//! Which names those are is known here, from two lists copied into this crate
//! -- the check step reaches no file at run time, and never the build
//! machine's, which is somebody else's Debian or no Debian at all:
//!
//! - **base-passwd's**, whole: the accounts every Debian image starts with,
//!   each with the id it always has (`www-data` is 33, `_apt` 42). An oracle
//!   holds the copy against base-passwd's own, so a change is found rather
//!   than carried.
//! - **The accounts packages create** when they are installed -- `postgres`,
//!   `redis`, `unbound` -- by name and the packages that create them, without
//!   an id: one is taken from 100 to 999 at install time and differs between
//!   machines, so the build resolves it in the image. Written by
//!   `data/package-accounts.py` from the archive's own files, and written
//!   again when the release changes.
//!
//! And the ids the accounts a configuration declares are given (Q-125,
//! amended 2026-12-24): each the entry's own -- the `uid` it writes, else
//! derived from its name -- so that an account keeps its id whatever other
//! account is added, removed or reordered: a pool or a mounted filesystem
//! holds owners as numbers, and keeps them across builds. Two that would meet
//! are refused.
//!
//! And what a project's own services are given ([`of_services`]): an account
//! each, and the groups atomos gives the devices they are granted -- declared
//! by the configuration as `users`' accounts are, and held to it by the build.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::{Range, RangeInclusive};
use std::sync::OnceLock;

use atomos_accounts::{Database, Identity, person};
use atomos_yaml::near;

use crate::schema::{Config, User};

/// Ids for people, as every Debian-derived system arranges them: Debian's
/// rule of a person's account, `UID_MIN` to `UID_MAX`
/// ([`atomos_accounts::person::Rule::Debian`]), as the range ids are
/// derived and handed out in.
pub const PEOPLE: Range<u32> = person::Rule::Debian.first()..person::Rule::Debian.last() + 1;

/// Ids for accounts that run something rather than log in.
pub const SERVICES: Range<u32> = 100..1000;

/// Where each person's range of subordinate user ids is (`subuid(5)`): the
/// ids a user namespace of the person's own maps beside the person's id, as
/// rootless containers need for the files of an image that other users
/// own (Q-575; the workflow suite proves such a namespace, M4.79).
pub const SUBORDINATE_UIDS: &str = "/etc/subuid";

/// The same for group ids (`subgid(5)`).
pub const SUBORDINATE_GIDS: &str = "/etc/subgid";

/// How many subordinate ids a person has: a whole 16-bit id space, what a
/// container image's files are owned within (shadow's own `SUB_UID_COUNT`,
/// and what systemd's `UIDS-GIDS.md` advises a container manager to give).
pub const SUBORDINATE_COUNT: u32 = 65_536;

/// The blocks of [`SUBORDINATE_COUNT`] ids a person's range is one of, by
/// their upper 16 bits, so that a range's lower 16 bits are the id inside
/// the container as `UIDS-GIDS.md` advises: the stretch systemd leaves
/// unused between its containers' ranges (up to `0x6FFFFFFF`, where
/// `systemd-nspawn` picks theirs) and 2^31, which
/// some kernel code reads as a signed number -- less its last two blocks,
/// where systemd 258 keeps its foreign range. Not shadow's `SUB_UID_MIN`
/// of 100000, whose ranges run into the containers' and past 2^31.
pub const SUBORDINATE_BLOCKS: Range<u32> = 0x7000..0x7FFE;

/// A person's range of subordinate ids: the block of [`SUBORDINATE_BLOCKS`]
/// their name leads to ([`derived`]). From the name rather than the id the
/// account is given, so that the range is the one at every build, also
/// where a package took the id the name leads to, and what a container left
/// in the person's home keeps its owners.
#[must_use]
pub fn subordinate(name: &str) -> Range<u32> {
    // A block below 2^15 times 2^16 ids, and one more, is below 2^31.
    let first = derived(name, SUBORDINATE_BLOCKS).saturating_mul(SUBORDINATE_COUNT);
    first..first.saturating_add(SUBORDINATE_COUNT)
}

/// Every person's range of subordinate ids, by name ([`subordinate`]). A
/// service account, which logs in nowhere, has none. Two persons whose
/// names lead to one block are refused by the check, naming both
/// ([`sharing_a_range`]), never one of them given another block: the range
/// would move whenever a person was declared or removed, and give the files
/// one person's container left to another.
#[must_use]
pub fn subordinates(users: &[User]) -> BTreeMap<String, Range<u32>> {
    users
        .iter()
        .filter(|user| !user.is_a_service())
        .map(|user| (user.name.value.clone(), subordinate(&user.name.value)))
        .collect()
}

/// Two declared persons whose names lead to one range of subordinate ids:
/// the first such pair in the order of the file, and the range.
#[derive(Debug, Clone)]
pub struct SharedRange<'a> {
    /// The person written first.
    pub first: &'a User,
    /// The person written after them.
    pub second: &'a User,
    /// The range both would have.
    pub range: Range<u32>,
}

/// The first two declared persons whose names lead to one range of
/// subordinate ids ([`subordinate`]), in the order of the file.
#[must_use]
pub fn sharing_a_range(users: &[User]) -> Option<SharedRange<'_>> {
    let ranged: Vec<(&User, Range<u32>)> = users
        .iter()
        .filter(|user| !user.is_a_service())
        .map(|user| (user, subordinate(&user.name.value)))
        .collect();
    ranged
        .iter()
        .enumerate()
        .find_map(|(at, &(second, ref range))| {
            ranged[..at]
                .iter()
                .find(|(_, other)| other == range)
                .map(|&(first, _)| SharedRange {
                    first,
                    second,
                    range: range.clone(),
                })
        })
}

/// The ids systemd hands its users of the moment (`DynamicUser=yes`), each
/// to the next service that starts once the last one to hold it stopped:
/// what it left behind is that one's (systemd's own range, `UIDS-GIDS.md`).
pub const OF_THE_MOMENT: RangeInclusive<u32> = 61_184..=65_519;

/// The accounts that are no person's, each as systemd's `ConditionUser=`
/// names them and with an account of them every image has, base-passwd's,
/// to ask: `@system`, every id up to the system range's end -- root's 0 to
/// Debian's `SYS_UID_MAX`, 999, where [`SERVICES`] are too -- asked of
/// `daemon` (1); and `nobody`, whose 65534 lies above that range, so that
/// systemd 257 does not count it a system account (`uid_is_system`,
/// `src/basic/uid-classification.c`) and it is named on its own. Besides
/// them a service manager runs as a person ([`PEOPLE`]); a user of the
/// moment ([`OF_THE_MOMENT`]) never opens a session.
pub const NO_PERSON: [(&str, &str); 2] = [("@system", "daemon"), ("nobody", "nobody")];

/// What a unit of a user of the moment says, positively, where it reaches
/// ZFS or may write a path beside its own directories: why it makes nothing
/// that outlasts it (§12b). A key systemd reads past -- every key that starts
/// `X-` is the unit's author's own (systemd.unit(5)) -- and the build's audit
/// of the finished image reads.
pub const LEAVES_NOTHING: &str = "X-AtomosLeavesNothing";

/// What a unit of root's written for the machine says, positively, where it
/// runs in the machine's PID namespace rather than one of its own
/// (`PrivatePIDs=yes`): why it needs the machine's process numbers (§12b) --
/// the keyring reading who asks it from `/proc/<pid>`, a password agent
/// asking whether the process that asks a question is still there. Read past
/// by systemd, as [`LEAVES_NOTHING`] is, and read by the build's audit.
pub const MACHINE_PIDS: &str = "X-AtomosMachinePIDs";

/// What a unit whose processes are each the first of a PID namespace of
/// its own (`PrivatePIDs=yes`) says, positively, where it is stopped by
/// `SIGTERM` rather than `SIGKILL`: why its program answers `SIGTERM` --
/// which the kernel gives such a process only where it asked for it,
/// a handler or a signalfd, so that a stop of one that did not waits for
/// its own end (measurement 0358). Read past by systemd, as
/// [`LEAVES_NOTHING`] is, and read by the build's audit, which refuses
/// every other such unit of every image that is not stopped by `SIGKILL`.
pub const STOP_ANSWERED: &str = "X-AtomosStopAnswered";

/// What a unit of root's written for the machine says, positively, where it
/// reaches systemd's manager over the system bus, which takes a process of
/// root's for an administrator whatever its capabilities: why it acts on
/// the manager -- the keyring restarting a unit whose credential it renewed.
/// Read past by systemd, as [`LEAVES_NOTHING`] is, and read by the claim
/// `hardening:manager_out_of_reach`, which holds every other unit of root's
/// that may open a local socket to reaching no bus at all.
pub const MANAGER_BY_BUS: &str = "X-AtomosManagerByBus";

/// What a unit written for the machine that keeps the baseline says,
/// positively, where it sees the whole of `/proc` rather than its own
/// processes (`ProcSubset=pid` lifted): why -- which only an exception
/// CONTRIBUTING §15 grants is, the browser's (§15.6), and the unit module
/// writes for it alone.
/// Read past by systemd, as [`LEAVES_NOTHING`] is, and read by the build's
/// audit, which refuses every other unit of every image that lifts it
/// (decision 0099).
pub const WHOLE_PROC: &str = "X-AtomosWholeProc";

/// A service account atomos's own modules make, which no configuration
/// declares (§12b), and the module that makes it: what the build holds the
/// image's accounts to names it as their cause (roadmap M15.108).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Own {
    /// Its name; for a family ([`ATOMOS_FAMILIES`]), what every member's
    /// name begins with.
    pub name: &'static str,
    /// The module that makes it, by the name the build log uses.
    pub module: &'static str,
}

/// The backup's endpoint, which an SSH login of a hub's reaches.
pub const BACKUP_ENDPOINT: Own = Own {
    name: crate::schema::backup::ENDPOINT_ACCOUNT,
    module: "backup",
};

/// The backup's account that takes, bookmarks, signs and thins snapshots.
pub const BACKUP_SNAPSHOT: Own = Own {
    name: crate::schema::backup::SNAPSHOT_ACCOUNT,
    module: "backup",
};

/// The backup's account that thins what a hub received.
pub const BACKUP_THIN: Own = Own {
    name: crate::schema::backup::THIN_ACCOUNT,
    module: "backup",
};

/// The backup's account a restore fetches a pool's backups as.
pub const BACKUP_RESTORE: Own = Own {
    name: crate::schema::backup::RESTORE_ACCOUNT,
    module: "backup",
};

/// The receiver of the versions an administrator pushes.
pub const UPDATE_RECEIVER: Own = Own {
    name: crate::schema::update::RECEIVE_ACCOUNT,
    module: "updates",
};

/// What asks a cluster's etcd whether a server's restart keeps the quorum,
/// and gives the cluster's turn back (roadmap M5.244).
pub const UPDATE_QUORUM: Own = Own {
    name: crate::schema::update::QUORUM_ACCOUNT,
    module: "updates",
};

/// What asks NetworkManager at every start whether the version's own
/// networks come up (REQ-UPDATE-247), over the system bus, which refuses a
/// user of the moment.
pub const UPDATE_NETWORKS: Own = Own {
    name: crate::schema::update::NETWORKS_ACCOUNT,
    module: "updates",
};

/// A graphical kiosk's compositor.
pub const KIOSK_SCREEN: Own = Own {
    name: crate::schema::kiosk::SCREEN_ACCOUNT,
    module: "kiosk",
};

/// The feeds' fetcher and loader.
pub const FEEDS_FETCHER: Own = Own {
    name: crate::threats::ACCOUNT,
    module: "threats",
};

/// The loader of the firewall's sets of the feeds.
pub const FEEDS_SETS: Own = Own {
    name: crate::threats::SETS,
    module: "threats",
};

/// The XDP ingress program's, for its pins.
pub const INGRESS: Own = Own {
    name: atomos_ingress_definition::units::ACCOUNT,
    module: "ingress",
};

/// The journal's shipper, for its cursor.
pub const JOURNAL_SHIPPER: Own = Own {
    name: crate::schema::telemetry::STATE,
    module: "telemetry",
};

/// The time service's synchronising process (decision 0207).
pub const TIME_SYNCHRONISER: Own = Own {
    name: crate::schema::time::ACCOUNT,
    module: "time",
};

/// The time service's steerer (decision 0207), whose records of the clock
/// the journal's retention takes by this account's number (decision 0295):
/// one of [`NUMBERED_BY_NAME`].
pub const TIME_STEERER: Own = Own {
    name: crate::schema::time::STEERER_ACCOUNT,
    module: "time",
};

/// The time service's server, for the machines it serves (roadmap M5.155).
pub const TIME_SERVER: Own = Own {
    name: crate::schema::time::SERVER_ACCOUNT,
    module: "time",
};

/// `wpa_supplicant`'s, on a machine with a wireless card.
pub const SUPPLICANT: Own = Own {
    name: crate::schema::hardware::SUPPLICANT_ACCOUNT,
    module: "drivers",
};

/// BlueZ's `bluetoothd`, on a machine with a Bluetooth controller
/// (roadmap M22.104).
pub const BLUETOOTH: Own = Own {
    name: crate::schema::hardware::BLUETOOTH_ACCOUNT,
    module: "drivers",
};

/// The grant of realtime scheduling's service, on a machine with the
/// desktop (decision 0253).
pub const REALTIME: Own = Own {
    name: "atomos-realtime",
    module: "desktop",
};

/// The signer, which uses a key the machine's TPM holds, in the TPM's group
/// (roadmap M4.69): `atomos_signer::USER`.
pub const SIGNER: Own = Own {
    name: "atomos-signer",
    module: "signer",
};

/// The feed of the search of a person's file names, its service's name, on
/// a machine with the desktop (decision 0262).
pub const SEARCH_FEED: Own = Own {
    name: "atomos-search-feed",
    module: "desktop",
};

/// The unit that finds what a machine with the desktop draws with, in the
/// render group (the coordinator's ruling of 2026-12-24).
pub const DRAWING: Own = Own {
    name: "atomos-drawing",
    module: "desktop",
};

/// The login screen and its compositor, on a machine with the desktop
/// that carries the greeter (roadmap M22.366): the account the login
/// daemon answers the login screen's unit as.
pub const GREETER: Own = Own {
    name: "atomos-greeter",
    module: "desktop",
};

/// The scan service, on a machine with the desktop (decision 0224): the
/// keys of the scanners a person confirmed are its own.
pub const SCANNER: Own = Own {
    name: "atomos-scand",
    module: "desktop",
};

/// The map service of a person's user namespaces (decision 0325 point 7,
/// decision 0298 section 6), on every machine that declares a person: the
/// account its instances run as, holding `CAP_SETUID` and `CAP_SETGID`
/// alone, until each takes its caller's ids. Made by the users module's
/// step that lays the service (`atomos_modules::idmap::laying`), the base
/// module `idmap` planning none of its own.
pub const IDMAP: Own = Own {
    name: "atomos-idmap",
    module: "users",
};

/// The atomos Network Manager, on a machine whose links it owns (decision
/// 0338): its model's socket is its group's, which a client of it is given.
pub const NETWORK_MANAGER: Own = Own {
    name: "atomos-network",
    module: "networks",
};

/// Every service account atomos's own modules make under a fixed name, and
/// nothing else: the account module makes one of atomos's own from an
/// entry of this list alone (`atomos_modules::account::Account::service`),
/// so that a module cannot make one the list does not name: an account by
/// a bare name is the users module's alone, which the modules' contract
/// test holds. No configuration declares one, nor puts an account in the
/// group of one (§12b): a declared account of the same name would be the
/// same account only by coincidence, and an account in its group would
/// reach what is that account's. An account in an image that is neither
/// Debian's, declared nor one of these is one nobody declared, which the
/// build refuses.
pub const ATOMOS: &[Own] = &[
    BACKUP_ENDPOINT,
    BACKUP_SNAPSHOT,
    BACKUP_THIN,
    BACKUP_RESTORE,
    UPDATE_RECEIVER,
    UPDATE_QUORUM,
    UPDATE_NETWORKS,
    KIOSK_SCREEN,
    FEEDS_FETCHER,
    FEEDS_SETS,
    INGRESS,
    JOURNAL_SHIPPER,
    TIME_SYNCHRONISER,
    TIME_STEERER,
    TIME_SERVER,
    SUPPLICANT,
    BLUETOOTH,
    REALTIME,
    SEARCH_FEED,
    DRAWING,
    GREETER,
    SCANNER,
    SIGNER,
    IDMAP,
    NETWORK_MANAGER,
];

/// The accounts of [`ATOMOS`] that always have the number their name leads
/// to ([`derived`], in [`SERVICES`]), which no other account is given: what
/// a reader judges by an account's number across updates -- the steerer's
/// records of the clock in older boots' journals, by `_UID` (decision
/// 0295) -- would count for nobody, or for another, once the number moved.
/// The account module makes one at that number or refuses the build, and
/// moves any other account off it: a declared account whose own number
/// ([`id`]) that is, is refused where its files outlive the image
/// ([`not_held`]), as one whose number any account of the image holds.
pub const NUMBERED_BY_NAME: &[Own] = &[TIME_STEERER];

/// Whether `name` is one of [`NUMBERED_BY_NAME`].
#[must_use]
pub fn numbered_by_name(name: &str) -> bool {
    NUMBERED_BY_NAME.iter().any(|own| own.name == name)
}

/// The numbers [`NUMBERED_BY_NAME`]'s accounts have, each with its name:
/// none another account is given.
#[must_use]
pub fn kept_numbers() -> BTreeMap<u32, &'static str> {
    NUMBERED_BY_NAME
        .iter()
        .map(|own| (derived(own.name, SERVICES), own.name))
        .collect()
}

/// A hub's receiving accounts, one a machine it pulls, each named
/// [`BACKUP_RECEIVERS`]'s name and the machine's place among them, from one
/// ([`crate::schema::backup::receive_account`]).
pub const BACKUP_RECEIVERS: Own = Own {
    name: crate::schema::backup::RECEIVE_ACCOUNTS,
    module: "backup",
};

/// The families of service accounts atomos's own modules make, numbered
/// after the name each begins with.
pub const ATOMOS_FAMILIES: &[Own] = &[BACKUP_RECEIVERS];

/// The service account atomos's own modules make under `name`: one of
/// [`ATOMOS`], or a member of a family of [`ATOMOS_FAMILIES`] -- its name
/// and a number from one.
#[must_use]
pub fn atomos(name: &str) -> Option<&'static Own> {
    ATOMOS.iter().find(|own| own.name == name).or_else(|| {
        ATOMOS_FAMILIES.iter().find(|family| {
            name.strip_prefix(family.name).is_some_and(|number| {
                number.starts_with(|first: char| ('1'..='9').contains(&first))
                    && number.chars().all(|digit| digit.is_ascii_digit())
            })
        })
    })
}

/// Whether atomos keeps `name` for a service account of its own, so that
/// no configuration declares it: a name of [`ATOMOS`], or any name that
/// begins as a family's of [`ATOMOS_FAMILIES`] -- the whole beginning is
/// kept, a member's number or not, so that a later member's name is never
/// a declared account's. Which names of a family atomos makes is
/// [`atomos`]'s, and the account module's.
#[must_use]
pub fn reserved(name: &str) -> bool {
    ATOMOS.iter().any(|own| own.name == name)
        || ATOMOS_FAMILIES
            .iter()
            .any(|family| name.starts_with(family.name))
}

/// The module that makes the accounts and groups a project's own services
/// are given ([`of_services`]), by the name the build log uses.
pub const SERVICES_MODULE: &str = "services";

/// The accounts and groups a project's own services are given (M3.22), as
/// its `services` declare them: the one declaration the services module
/// makes them by, and the build holds the image to (roadmap M15.108) --
/// as it holds the accounts `users` declares to theirs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OfServices {
    /// Each service's account, by the service's name, with the group of
    /// its own name: what it keeps outlives a start, and a user of the
    /// moment would leave it to whoever is given its uid next (§12b).
    pub accounts: BTreeSet<String>,
    /// Each group atomos gives the files of a device a service is granted,
    /// a group alone, no account of its name
    /// ([`crate::schema::devices::own_groups`]): `atomos-gpio`,
    /// `atomos-microphone`.
    pub groups: BTreeSet<&'static str>,
}

/// What `config`'s own services are given ([`OfServices`]): an account
/// each, and the groups atomos gives the devices their words grant.
#[must_use]
pub fn of_services(config: &Config) -> OfServices {
    let granted = config
        .services
        .iter()
        .flat_map(|service| service.devices.iter().map(|word| word.value));
    OfServices {
        accounts: config
            .services
            .iter()
            .map(|service| service.name.value.clone())
            .collect(),
        groups: crate::schema::devices::own_groups(granted)
            .into_iter()
            .map(|(group, _)| group)
            .collect(),
    }
}

/// base-passwd's accounts, as it ships them: decision 0026's first table,
/// which the build's composition reads as Debian's accounts
/// (`atomos_composition::Accounts`).
pub const PASSWD: &str = include_str!("../data/base-passwd/passwd.master");

/// And its groups.
pub const GROUP: &str = include_str!("../data/base-passwd/group.master");

/// What packages create: a name, `user`, `group` or both, and the packages,
/// a line each -- decision 0026's second table.
pub const PACKAGED: &str = include_str!("../data/package-accounts.tab");

/// A user or a group: two name spaces, which two lists keep apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An account in `/etc/passwd`.
    User,
    /// A group in `/etc/group`.
    Group,
}

impl Kind {
    /// The word for it, as a sentence uses it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Group => "group",
        }
    }
}

/// The accounts or the groups base-passwd's master file of this kind fixes,
/// each by its name and its id, read as entries of their database
/// (`atomos_accounts`): what every Debian system has, with those ids.
pub fn fixed(kind: Kind) -> impl Iterator<Item = (&'static str, u32)> {
    match kind {
        Kind::User => Database::Passwd.identities(PASSWD),
        Kind::Group => Database::Group.identities(GROUP),
    }
    .map(|identity: Identity<'static>| (identity.name, identity.id))
}

/// What makes an account no configuration declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Maker {
    /// base-passwd, on every Debian image, with this id.
    Fixed(u32),
    /// These packages, when one of them is installed.
    Packages(Vec<&'static str>),
}

/// What makes this user or group, if anything in Debian does.
///
/// Asked of the two tables as one index of each kind, made once: a
/// configuration's check asks it of every account and group of every
/// machine it assembles, and both tables read line by line for each name
/// were the largest part of that check (roadmap M15.144).
#[must_use]
pub fn maker(kind: Kind, name: &str) -> Option<Maker> {
    makers(kind).get(name).cloned()
}

/// Every name of `kind` something in Debian makes, by name, with what makes
/// it: both tables, base-passwd's above the packages' -- a name both make is
/// base-passwd's, with its fixed id; each table names a name of a kind once.
/// An index of constants, not a cache: built from the tables compiled into
/// this crate once per process, the first time it is asked, and never stale,
/// as the tables cannot change while the process runs.
fn makers(kind: Kind) -> &'static BTreeMap<&'static str, Maker> {
    static MAKERS: OnceLock<[BTreeMap<&'static str, Maker>; 2]> = OnceLock::new();
    let [users, groups] = MAKERS.get_or_init(|| {
        [Kind::User, Kind::Group].map(|kind| {
            let mut makers: BTreeMap<&'static str, Maker> = packaged(kind)
                .map(|(name, packages)| (name, Maker::Packages(packages.split(',').collect())))
                .collect();
            makers.extend(fixed(kind).map(|(name, id)| (name, Maker::Fixed(id))));
            makers
        })
    });
    match kind {
        Kind::User => users,
        Kind::Group => groups,
    }
}

/// The names Debian has of this kind nearest one it does not: what was
/// probably meant.
#[must_use]
pub fn nearest(kind: Kind, name: &str) -> Vec<&'static str> {
    near::nearest(
        name,
        fixed(kind)
            .map(|(fixed, _)| fixed)
            .chain(packaged(kind).map(|(listed, _)| listed)),
    )
}

/// Every account or group of this kind the packages create, with the
/// packages, separated by commas: decision 0026's second table, which gives
/// no ids -- a package's account is given one when it is installed.
pub fn packaged(kind: Kind) -> impl Iterator<Item = (&'static str, &'static str)> {
    PACKAGED
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(move |line| {
            let mut fields = line.split('\t');
            let (name, kinds, packages) = (fields.next()?, fields.next()?, fields.next()?);
            kinds
                .split(' ')
                .any(|listed| listed == kind.word())
                .then_some((name, packages))
        })
}

/// Which release the packages' list was written from, as it says.
#[must_use]
pub fn release() -> &'static str {
    PACKAGED
        .lines()
        .find_map(|line| line.strip_prefix("# release "))
        .unwrap_or("of unknown release")
}

/// The range a declared account's id is in.
#[must_use]
pub fn range_of(user: &User) -> Range<u32> {
    if user.is_a_service() {
        SERVICES
    } else {
        PEOPLE
    }
}

/// The number a name leads to in a range (Q-125): the first eight bytes of
/// its SHA-256, as a number, taken modulo the range's length. atomos's one
/// numbering by name: an account's id, a machine's host on a network of the
/// plan, a link's port ([`crate::project::Link::led`]).
///
/// A digest rather than a count, so that nothing about any other account,
/// machine or link goes into it; this one, because a later change of it
/// would renumber every account, host and link on every machine.
#[must_use]
pub fn derived(name: &str, range: Range<u32>) -> u32 {
    let digest = atomos_cryptography::digest::content(name.as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    let length = u64::from(range.end - range.start);
    // In range: a remainder is less than the length, which a u32 holds.
    range.start + u32::try_from(u64::from_be_bytes(first) % length).unwrap_or(0)
}

/// The first id from `from` on, round to the start of `range` again, that
/// `taken` does not hold.
#[must_use]
pub fn first_free(taken: &BTreeSet<u32>, range: Range<u32>, from: u32) -> Option<u32> {
    (from..range.end)
        .chain(range.start..from)
        .find(|id| !taken.contains(id))
}

/// A declared account's id: the one its entry writes (`uid`), or else the
/// one its name leads to (Q-125, amended 2026-12-24) -- of that entry alone,
/// so that no other account declared, removed or renamed ever moves it. Two
/// declared accounts with one id are refused by the check, naming both and
/// the `uid` that parts them ([`shared`]), never given another: a pool or a
/// mount holds its files' owners as numbers. An account the image
/// already has may hold the number too; that only the build sees, and it
/// says so.
#[must_use]
pub fn id(user: &User) -> u32 {
    user.uid.as_ref().map_or_else(
        || derived(&user.name.value, range_of(user)),
        |uid| uid.value,
    )
}

/// The id of the declared account called `name` ([`id`]), if one is.
#[must_use]
pub fn id_of(users: &[User], name: &str) -> Option<u32> {
    users.iter().find(|user| user.name.value == name).map(id)
}

/// Two declared accounts the one id each has would give to both: the first
/// such pair in the order of the file, and the id they share.
#[derive(Debug, Clone, Copy)]
pub struct Shared<'a> {
    /// The account written first.
    pub first: &'a User,
    /// The account written after it.
    pub second: &'a User,
    /// The id both would have.
    pub id: u32,
}

/// The first two declared accounts that would share an id ([`id`]), in the
/// order of the file. Each account's id worked out once.
#[must_use]
pub fn shared(users: &[User]) -> Option<Shared<'_>> {
    let numbered: Vec<(&User, u32)> = users.iter().map(|user| (user, id(user))).collect();
    numbered.iter().enumerate().find_map(|(at, &(second, id))| {
        numbered[..at]
            .iter()
            .find(|&&(_, other)| other == id)
            .map(|&(first, _)| Shared { first, second, id })
    })
}

/// The first id in `user`'s range from its own on, round to the range's
/// start again, that no other declared account has: the `uid` a refusal of
/// [`shared`] proposes.
#[must_use]
pub fn unshared(users: &[User], user: &User) -> Option<u32> {
    unheld(users, user, &BTreeSet::new())
}

/// [`unshared`], and no id of `held` either: the ids the accounts of an
/// image have that the file does not declare.
#[must_use]
pub fn unheld(users: &[User], user: &User, held: &BTreeSet<u32>) -> Option<u32> {
    let mut ids: BTreeSet<u32> = users
        .iter()
        .filter(|other| other.name.value != user.name.value)
        .map(id)
        .collect();
    ids.extend(held);
    let (range, from) = (range_of(user), id(user));
    (from..range.end)
        .chain(range.start..from)
        .find(|candidate| !ids.contains(candidate))
}

/// Where a refusal of `user`'s id points: its `uid` where written, else its
/// name.
fn anchored(user: &User) -> (crate::error::Location, &'static str) {
    user.uid.as_ref().map_or_else(
        || (crate::schema::at(&user.name), "users.name"),
        |uid| (crate::schema::at(uid), "users.uid"),
    )
}

/// The ids a built image gives the accounts of the file at `path`, as its
/// `/etc/passwd` names them (`given`), refused where an account the image
/// already had holds one's own -- on a machine with a pool or a mount
/// (`outlived`), whose files keep their owners as numbers across versions:
/// naming who holds it and a `uid` to write that no account of the image or
/// of the file has (REQ-PERM-184). Never given another: an id the image
/// holds is held for as long as the image does, and the next version
/// without it gives it back.
///
/// # Errors
///
/// [`crate::error::Error::Invalid`] at the first such account, its `uid`
/// where written, else its name.
pub fn not_held(
    path: &str,
    (users, outlived): (&[User], bool),
    given: &BTreeMap<String, u32>,
) -> Result<(), crate::error::Error> {
    if !outlived {
        return Ok(());
    }
    let declared: BTreeSet<&str> = users.iter().map(|user| user.name.value.as_str()).collect();
    let held: BTreeSet<u32> = given
        .iter()
        .filter(|(name, _)| !declared.contains(name.as_str()))
        .map(|(_, id)| *id)
        .collect();
    // The first account the tree gave another id than its own because an
    // account of the image's holds its own.
    let found = users.iter().find_map(|user| {
        let (name, own) = (&user.name.value, id(user));
        let has = given.get(name)?;
        if *has == own {
            return None;
        }
        given
            .iter()
            .find(|(holder, id)| **id == own && *holder != name)
            .map(|(holder, _)| (user, own, holder))
    });
    let Some((user, own, holder)) = found else {
        return Ok(());
    };
    let name = &user.name.value;
    let proposed = unheld(users, user, &held).map_or_else(
        || "every id of its range is another account's".to_owned(),
        |free| format!("`uid: {free}` is free"),
    );
    let (location, field) = anchored(user);
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: format!(
            "{name:?}'s id, {own}, is held by {holder:?}, which the image already has"
        ),
        expected: "an id no account of the image has: a pool or a mounted filesystem keeps its \
                   files' owners as numbers, and the id would pass to another account with the \
                   next version that changes who holds it"
            .to_owned(),
        found: format!("{own}, {holder}'s in the image"),
        remedy: format!("write a `uid` of its own on {name:?} -- {proposed}"),
    }
    .at())
}

/// The ids a built image gives the accounts of the file at `path`
/// (`given`), held to the ones the project's lock list keeps for the image
/// (`kept`): an account's id, once a build gave it, is its own, and a later
/// version that would give it another is refused, naming both and the
/// `uid` that keeps the first (REQ-PERM-185). An account the lock list does
/// not keep yet is given what its entry gives.
///
/// # Errors
///
/// [`crate::error::Error::Invalid`] at the first account that would move,
/// its `uid` where written, else its name.
pub fn kept(
    path: &str,
    users: &[User],
    (given, kept): (&BTreeMap<String, u32>, &BTreeMap<String, u32>),
) -> Result<(), crate::error::Error> {
    for user in users {
        let name = &user.name.value;
        let (Some(has), Some(was)) = (given.get(name), kept.get(name)) else {
            continue;
        };
        if has == was {
            continue;
        }
        let (location, field) = anchored(user);
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: field.to_owned(),
            problem: format!(
                "{name:?} would have the id {has}, and the project's lock list keeps {was} for it"
            ),
            expected: format!(
                "the id it was given, {was}: the files it owns on a pool or a mounted filesystem \
                 carry it"
            ),
            found: has.to_string(),
            remedy: format!(
                "write `uid: {was}` on {name:?}, which keeps the id its files carry; an account \
                 that is to have another id is a new one, and its files are given over by hand"
            ),
        }
        .at());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        Kind, Maker, PEOPLE, SERVICES, derived, first_free, fixed, id, maker, nearest, packaged,
        release, shared, unshared,
    };

    #[test]
    fn an_account_of_atomos_s_own_is_found_by_its_name_or_its_family_s_and_a_number() {
        assert_eq!(super::atomos("atomos-feeds"), Some(&super::FEEDS_FETCHER));
        assert_eq!(
            super::atomos("atomos-time"),
            Some(&super::TIME_SYNCHRONISER)
        );
        assert_eq!(
            super::atomos("atomos-time-serve"),
            Some(&super::TIME_SERVER)
        );
        assert_eq!(
            super::atomos("atomos-receive"),
            Some(&super::UPDATE_RECEIVER)
        );
        assert_eq!(
            super::atomos("atomos-receive-3"),
            Some(&super::BACKUP_RECEIVERS)
        );
        assert_eq!(
            super::atomos("atomos-receive-12"),
            Some(&super::BACKUP_RECEIVERS)
        );
        for not in [
            "atomos-receiver",
            "atomos-receive-",
            "atomos-receive-0",
            "atomos-receive-x",
            "atomos-receive-1x",
            "nick",
        ] {
            assert_eq!(super::atomos(not), None, "{not}");
        }
        // The configuration may declare none of a family's beginning, a
        // number after it or not.
        for kept in [
            "atomos-kiosk-screen",
            "atomos-receive-1",
            "atomos-receive-",
            "atomos-receive-0",
            "atomos-receive-01",
            "atomos-receive-x",
        ] {
            assert!(super::reserved(kept), "{kept}");
        }
        for free in ["atomos-receiver", "atomos-kiosk", "nick"] {
            assert!(!super::reserved(free), "{free}");
        }
        // Each name once.
        let names: std::collections::BTreeSet<&str> =
            super::ATOMOS.iter().map(|own| own.name).collect();
        assert_eq!(names.len(), super::ATOMOS.len());
    }

    fn users(source: &str) -> Vec<crate::schema::User> {
        crate::recommended::alone("gw.atomos.yaml", "gw", &format!("users:\n{source}"))
            .expect("parses")
            .users
    }

    /// The people's ids are Debian's, `UID_MIN` 1000 to `UID_MAX` 59999,
    /// asked of the one rule: `nobody`'s 65534 is none of them.
    #[test]
    fn people_s_ids_are_debian_s_and_nobody_s_is_none() {
        assert_eq!(PEOPLE, 1000..60_000);
        assert!(!PEOPLE.contains(&65_534));
    }

    #[test]
    fn a_name_leads_to_the_same_id_on_every_machine_and_in_every_release() {
        // Pinned: the digest is part of what a pool's owners mean, and a
        // change of it would renumber every account everywhere.
        assert_eq!(derived("alice", PEOPLE), 43_207);
        assert_eq!(derived("bob", PEOPLE), 17_650);
        assert_eq!(derived("metrics", SERVICES), 109);
        assert_eq!(derived("postgres", SERVICES), 669);
        for name in ["a", "alice", "z-very-long-name_of_an_account"] {
            assert!(PEOPLE.contains(&derived(name, PEOPLE)), "{name}");
            assert!(SERVICES.contains(&derived(name, SERVICES)), "{name}");
        }
    }

    /// Each account read on its own, so that two that would share a number
    /// stand side by side, as the check that refuses them sees them.
    fn apart(sources: &[&str]) -> Vec<crate::schema::User> {
        sources.iter().flat_map(|source| users(source)).collect()
    }

    /// Decision 0295's records, taken by the steerer's number: an account
    /// numbered by its name has the number its name leads to -- pinned, as
    /// the derivation is --, no account base-passwd fixes has it, and a
    /// declared account whose name leads there keeps that number as its own,
    /// written first or last, and is refused by the build where its files
    /// outlive the image, naming the account that keeps it.
    #[test]
    fn an_account_numbered_by_its_name_keeps_its_number_whatever_is_declared_beside_it() {
        assert_eq!(
            super::kept_numbers(),
            std::collections::BTreeMap::from([(469, "atomos-time-steer")])
        );
        assert!(
            fixed(Kind::User).all(|(_, id)| id != 469),
            "base-passwd fixes 469"
        );
        // svc709 leads to 469 among services, as the steerer's name does.
        assert_eq!(derived("svc709", SERVICES), 469);
        for source in [
            "  - name: svc709\n    service: true\n",
            "  - name: svc709\n    service: true\n  - name: aaa\n    service: true\n",
        ] {
            let declared = users(source);
            assert_eq!(super::id_of(&declared, "svc709"), Some(469), "{source}");
            // The image's account module gives it the next free one beside
            // the steerer; where its files outlive the image, the build
            // refuses that, naming the steerer.
            let given = std::collections::BTreeMap::from([
                ("svc709".to_owned(), 470),
                ("atomos-time-steer".to_owned(), 469),
            ]);
            let Err(refused) = super::not_held("gw.atomos.yaml", (&declared, true), &given) else {
                panic!("svc709 moved off its own number on a machine whose files outlive it");
            };
            let said = atomos_error::said(&refused);
            assert!(
                said.contains("held by \"atomos-time-steer\""),
                "{source}: {said}"
            );
            assert!(super::not_held("gw.atomos.yaml", (&declared, false), &given).is_ok());
        }
    }

    #[test]
    fn an_account_s_id_is_its_entry_s_alone_written_or_from_its_name() {
        // Partition: a person, a service, each with and without `uid`; the
        // account beside it changes nothing.
        let both =
            users("  - name: alice\n    service: false\n  - name: bob\n    service: false\n");
        let alone = users("  - name: bob\n    service: false\n");
        assert_eq!((id(&both[0]), id(&both[1])), (43_207, 17_650));
        assert_eq!(id(&alone[0]), id(&both[1]), "alice removed");
        assert_eq!(id(&users("  - name: metrics\n    service: true\n")[0]), 109);
        let written = users(
            "  - name: alice\n    service: false\n    uid: 43208\n  - name: metrics\n    \
             service: true\n    uid: 999\n",
        );
        assert_eq!((id(&written[0]), id(&written[1])), (43_208, 999));
    }

    /// Verifies: REQ-PERM-181. Technique: equivalence partition. Oracle: specification.
    #[test]
    fn two_accounts_that_would_share_an_id_are_found_with_a_free_one_proposed() {
        // svcaai and svcaal lead to 505 among services; akzd and alice to
        // 43207 among persons. Found in the order of the file, with what
        // they share; the id proposed is the next one nobody has.
        let services = apart(&[
            "  - name: svcaal\n    service: true\n",
            "  - name: svcaai\n    service: true\n",
        ]);
        let found = shared(&services).expect("505 twice");
        assert_eq!(
            (
                found.first.name.value.as_str(),
                found.second.name.value.as_str(),
                found.id
            ),
            ("svcaal", "svcaai", 505)
        );
        assert_eq!(unshared(&services, found.second), Some(506));
        let persons = apart(&[
            "  - name: alice\n    service: false\n",
            "  - name: akzd\n    service: false\n",
        ]);
        assert_eq!(shared(&persons).map(|found| found.id), Some(43_207));
        // Written apart, nothing is shared.
        let parted = apart(&[
            "  - name: alice\n    service: false\n",
            "  - name: akzd\n    service: false\n    uid: 43208\n",
        ]);
        assert!(shared(&parted).is_none(), "{:?}", shared(&parted));
    }

    /// Verifies: REQ-PERM-181. Technique: boundary. Oracle: specification.
    #[test]
    fn the_id_proposed_goes_round_to_the_start_of_the_range_and_a_full_one_has_none() {
        // The range's last id held by another: the first id of the range.
        let held = apart(&[
            "  - name: first\n    service: true\n    uid: 999\n",
            "  - name: second\n    service: true\n    uid: 999\n",
        ]);
        assert_eq!(unshared(&held, &held[1]), Some(100));
        let alone = users("  - name: svcaai\n    service: true\n");
        assert_eq!(unshared(&alone, &alone[0]), Some(505));
        let mut all: Vec<_> = SERVICES
            .flat_map(|uid| {
                users(&format!(
                    "  - name: s{uid}\n    service: true\n    uid: {uid}\n"
                ))
            })
            .collect();
        all.extend(users("  - name: svcaai\n    service: true\n"));
        let last = all.last().expect("the newcomer");
        assert_eq!(unshared(&all, last), None);
    }

    /// Requirement M3.22 (the coordinator's ruling 5 on train N): a
    /// project's own services are given an account each, by its name, and
    /// the groups atomos gives the devices their words grant -- the
    /// microphones' wherever the sound cards are granted -- each once; a
    /// file without services is given none. Technique: partition -- no
    /// service, one granted nothing, words needing each group, both twice,
    /// a word whose files are a distribution's group. Oracle: the
    /// vocabulary's own groups (`schema::devices::OWN_GROUPS`).
    #[test]
    fn a_project_s_services_are_given_an_account_each_and_their_devices_groups() {
        let of = |services: &str| {
            super::of_services(
                &crate::recommended::alone("gw.atomos.yaml", "gw", services).expect("parses"),
            )
        };
        assert_eq!(of(""), super::OfServices::default());
        let service = |name: &str, devices: &str| {
            format!("  - name: {name}\n    command: [/usr/bin/sleep, infinity]\n{devices}")
        };
        let given = of(&format!(
            "services:\n{}{}{}",
            service("store", ""),
            service("sensors", "    devices: [gpio, audio, serial]\n"),
            service("listener", "    devices: [microphone, gpio]\n"),
        ));
        assert_eq!(
            given.accounts,
            ["listener", "sensors", "store"]
                .map(str::to_owned)
                .into_iter()
                .collect()
        );
        assert_eq!(
            given.groups,
            [
                crate::schema::devices::GPIO_GROUP,
                crate::schema::devices::MICROPHONE_GROUP
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(super::SERVICES_MODULE, "services");
        // A word whose files are a distribution's group gives atomos none
        // to make.
        let distribution = of(&format!(
            "services:\n{}",
            service("console", "    devices: [serial]\n")
        ));
        assert!(distribution.groups.is_empty(), "{distribution:?}");
    }

    #[test]
    fn the_next_free_id_goes_round_to_the_start_of_the_range() {
        let taken = [998, 999].into_iter().collect();
        assert_eq!(first_free(&taken, SERVICES, 998), Some(100));
        assert_eq!(first_free(&taken, SERVICES, 500), Some(500));
        let full = SERVICES.collect();
        assert_eq!(first_free(&full, SERVICES, 100), None);
    }

    #[test]
    fn base_passwds_accounts_come_with_their_ids() {
        assert_eq!(maker(Kind::User, "www-data"), Some(Maker::Fixed(33)));
        assert_eq!(maker(Kind::User, "_apt"), Some(Maker::Fixed(42)));
        assert_eq!(maker(Kind::Group, "audio"), Some(Maker::Fixed(29)));
        assert_eq!(maker(Kind::Group, "nogroup"), Some(Maker::Fixed(65534)));
        // A group base-passwd has and no user of that name.
        assert_eq!(maker(Kind::User, "audio"), None);
    }

    #[test]
    fn a_packages_accounts_come_with_the_package() {
        assert_eq!(
            maker(Kind::User, "postgres"),
            Some(Maker::Packages(vec!["postgresql-common"]))
        );
        assert_eq!(
            maker(Kind::Group, "docker"),
            Some(Maker::Packages(vec!["docker.io"]))
        );
        // openssh-server's user has no group of its own.
        assert!(maker(Kind::User, "sshd").is_some());
        assert_eq!(maker(Kind::Group, "sshd"), None);
        assert_eq!(maker(Kind::User, "postgress"), None);
        assert_eq!(release(), "trixie");
    }

    #[test]
    fn both_tables_are_read_whole_by_name_with_their_ids_or_their_packages() {
        // base-passwd's, from its first line to its last, with their ids.
        assert_eq!(fixed(Kind::User).next(), Some(("root", 0)));
        assert_eq!(fixed(Kind::User).last(), Some(("nobody", 65534)));
        assert_eq!(fixed(Kind::Group).last(), Some(("nogroup", 65534)));
        // The packages', each kind of its own: Unbound's account and group,
        // made by its package; openssh-server's user without a group.
        assert!(packaged(Kind::User).any(|made| made == ("unbound", "unbound")));
        assert!(packaged(Kind::Group).any(|made| made == ("unbound", "unbound")));
        assert!(packaged(Kind::User).any(|(name, _)| name == "sshd"));
        assert!(!packaged(Kind::Group).any(|(name, _)| name == "sshd"));
        assert!(!packaged(Kind::User).any(|(name, _)| name.starts_with('#')));
    }

    /// Verifies: REQ-PERM-3. Technique: differential. Oracle:
    /// the two tables read whole, line by line -- base-passwd's first, then
    /// the packages' -- as the check step read them for each name before the
    /// index: every name either makes, of either kind, and names neither
    /// makes, are answered alike.
    #[test]
    fn the_index_answers_every_name_as_the_tables_read_whole_do() {
        let scanned = |kind: Kind, name: &str| {
            fixed(kind)
                .find(|(fixed, _)| *fixed == name)
                .map(|(_, id)| Maker::Fixed(id))
                .or_else(|| {
                    packaged(kind)
                        .find(|(listed, _)| *listed == name)
                        .map(|(_, packages)| Maker::Packages(packages.split(',').collect()))
                })
        };
        let mut names: Vec<&str> = [Kind::User, Kind::Group]
            .into_iter()
            .flat_map(|kind| {
                fixed(kind)
                    .map(|(name, _)| name)
                    .chain(packaged(kind).map(|(name, _)| name))
            })
            .collect();
        names.extend(["", "postgress", "Root", "www-data ", "nobody2"]);
        assert!(names.len() > 500, "{}", names.len());
        for kind in [Kind::User, Kind::Group] {
            for name in &names {
                assert_eq!(maker(kind, name), scanned(kind, name), "{kind:?} {name:?}");
            }
        }
    }

    #[test]
    fn what_was_meant_comes_from_both_lists() {
        assert_eq!(nearest(Kind::User, "postgress"), ["postgres"]);
        assert_eq!(nearest(Kind::Group, "audoi"), ["audio"]);
        assert!(nearest(Kind::User, "www-dat").contains(&"www-data"));
    }
}
