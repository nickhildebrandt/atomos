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
//! And the ids the accounts a configuration declares are given (Q-125): each
//! derived from its name, so that the same name keeps its number whatever
//! else is added, removed or reordered -- a pool or a mounted filesystem holds
//! owners as numbers, and keeps them across builds.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::{Range, RangeInclusive};

use atomos_accounts::{Database, Identity};

use crate::near;
use crate::schema::User;

/// Ids for people, as every Debian-derived system arranges them.
pub const PEOPLE: Range<u32> = 1000..60_000;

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

/// Every person's range of subordinate ids, by name: the block their name
/// leads to ([`derived`]), or -- on the rare collision -- the next free one
/// after it, given in the order of the names, as [`planned`] gives ids. From
/// the name rather than the id the account is given, so that the range is
/// the one at every build, also where a package took the id the name leads
/// to, and what a container left in the person's home keeps its owners. A
/// service account, which logs in nowhere, has none; nor has a person past
/// the 4094th, where the blocks are all taken.
#[must_use]
pub fn subordinates(users: &[User]) -> BTreeMap<String, Range<u32>> {
    let mut persons: Vec<&str> = users
        .iter()
        .filter(|user| !user.is_a_service())
        .map(|user| user.name.value.as_str())
        .collect();
    persons.sort_unstable();
    let mut taken = BTreeSet::new();
    persons
        .into_iter()
        .filter_map(|name| {
            let block = first_free(
                &taken,
                SUBORDINATE_BLOCKS,
                derived(name, SUBORDINATE_BLOCKS),
            )?;
            taken.insert(block);
            // A block below 2^15 times 2^16 ids, and one more, is below 2^31.
            let first = block.saturating_mul(SUBORDINATE_COUNT);
            Some((
                name.to_owned(),
                first..first.saturating_add(SUBORDINATE_COUNT),
            ))
        })
        .collect()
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

/// The scan service, on a machine with the desktop (decision 0224): the
/// keys of the scanners a person confirmed are its own.
pub const SCANNER: Own = Own {
    name: "atomos-scand",
    module: "desktop",
};

/// Every service account atomos's own modules make under a fixed name, and
/// nothing else: the account module makes one of atomos's own from an
/// entry of this list alone (`atomos_modules::account::Account::service`),
/// so that a module cannot make one the list does not name: an account by
/// a bare name is the users module's alone, which the modules' contract
/// test holds. A declared account of the same name would be the same
/// account only by coincidence, and an account in an image that is neither
/// Debian's, declared nor one of these is one nobody declared, which the
/// build refuses.
pub const ATOMOS: &[Own] = &[
    BACKUP_ENDPOINT,
    BACKUP_SNAPSHOT,
    BACKUP_THIN,
    BACKUP_RESTORE,
    UPDATE_RECEIVER,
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
    SCANNER,
    SIGNER,
];

/// The accounts of [`ATOMOS`] that always have the number their name leads
/// to ([`derived`], in [`SERVICES`]), which no other account is given: what
/// a reader judges by an account's number across updates -- the steerer's
/// records of the clock in older boots' journals, by `_UID` (decision
/// 0295) -- would count for nobody, or for another, once the number moved.
/// The account module makes one at that number or refuses the build, and
/// moves any other account off it, as [`planned`] does a declared one.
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

    /// The entries base-passwd's master file of this kind has, each read
    /// as an entry of its database (`atomos_accounts`).
    fn entries(self) -> impl Iterator<Item = Identity<'static>> {
        match self {
            Self::User => Database::Passwd.identities(PASSWD),
            Self::Group => Database::Group.identities(GROUP),
        }
    }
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
#[must_use]
pub fn maker(kind: Kind, name: &str) -> Option<Maker> {
    if let Some(identity) = kind.entries().find(|identity| identity.name == name) {
        return Some(Maker::Fixed(identity.id));
    }
    packaged(kind)
        .find(|(listed, _)| *listed == name)
        .map(|(_, packages)| Maker::Packages(packages.split(',').collect()))
}

/// The names Debian has of this kind nearest one it does not: what was
/// probably meant.
#[must_use]
pub fn nearest(kind: Kind, name: &str) -> Vec<&'static str> {
    near::nearest(
        name,
        kind.entries()
            .map(|identity| identity.name)
            .chain(packaged(kind).map(|(listed, _)| listed)),
    )
}

/// Every account of this kind the packages create, with the packages.
fn packaged(kind: Kind) -> impl Iterator<Item = (&'static str, &'static str)> {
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

/// The id a name leads to in a range (Q-125): the first eight bytes of its
/// SHA-256, as a number, taken modulo the range's length.
///
/// A digest rather than a count, so that nothing about any other account goes
/// into it; this one, because a later change of it would renumber every
/// account on every machine.
#[must_use]
pub fn derived(name: &str, range: Range<u32>) -> u32 {
    let digest = atomos_cryptography::digest::sha256(name.as_bytes());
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

/// Every declared account's id, by name: the one its name leads to, or -- on
/// the rare collision -- the next free one after it, given in the order of
/// the names, so that which of two gets its own does not depend on which was
/// written first. An account a package or the root has may hold the
/// number too; that only the build sees, and it says so.
#[must_use]
pub fn planned(users: &[User]) -> BTreeMap<String, u32> {
    let mut by_name: Vec<&User> = users.iter().collect();
    by_name.sort_by(|one, other| one.name.value.cmp(&other.name.value));
    // The numbers atomos keeps for its own accounts by their names are no
    // declared account's, whichever is made first.
    let mut taken: BTreeSet<u32> = kept_numbers().into_keys().collect();
    let mut planned = BTreeMap::new();
    for user in by_name {
        let range = range_of(user);
        let own = derived(&user.name.value, range.clone());
        // A range the declared accounts have filled leaves this one its own
        // number, and making it is where that is refused, as a range full.
        let id = first_free(&taken, range, own).unwrap_or(own);
        taken.insert(id);
        planned.insert(user.name.value.clone(), id);
    }
    planned
}

/// The declared accounts that did not get the id their name leads to, because
/// another declared account's name led there first: the one moved, its own
/// number, the number it has, and the account that has its own.
#[must_use]
pub fn displaced(users: &[User]) -> Vec<(&User, u32, u32, String)> {
    let planned = planned(users);
    let kept = kept_numbers();
    let holder: BTreeMap<u32, &str> = planned
        .iter()
        .map(|(name, id)| (*id, name.as_str()))
        .collect();
    users
        .iter()
        .filter_map(|user| {
            let name = &user.name.value;
            let own = derived(name, range_of(user));
            let given = *planned.get(name)?;
            (given != own).then(|| {
                let other = holder
                    .get(&own)
                    .or_else(|| kept.get(&own))
                    .copied()
                    .unwrap_or_default()
                    .to_owned();
                (user, own, given, other)
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        Kind, Maker, PEOPLE, SERVICES, derived, displaced, first_free, maker, nearest, planned,
        release,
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

    #[test]
    fn an_account_keeps_its_id_whatever_else_comes_goes_or_moves() {
        let both = planned(&users(
            "  - name: alice\n    service: false\n  - name: bob\n    service: false\n",
        ));
        let alone = planned(&users("  - name: bob\n    service: false\n"));
        let turned = planned(&users(
            "  - name: bob\n    service: false\n  - name: alice\n    service: false\n",
        ));
        assert_eq!(both["bob"], 17_650);
        assert_eq!(alone["bob"], both["bob"], "alice removed");
        assert_eq!(turned, both, "the order of the file");
        assert_eq!(
            planned(&users("  - name: metrics\n    service: true\n"))["metrics"],
            109
        );
    }

    /// Decision 0295's records, taken by the steerer's number: an account
    /// numbered by its name has the number its name leads to -- pinned, as
    /// the derivation is --, no account base-passwd fixes has it, and a
    /// declared account whose name leads there is given the next free one,
    /// written first or last, and said moved by the account that keeps it.
    #[test]
    fn an_account_numbered_by_its_name_keeps_its_number_whatever_is_declared_beside_it() {
        assert_eq!(
            super::kept_numbers(),
            std::collections::BTreeMap::from([(469, "atomos-time-steer")])
        );
        assert!(
            Kind::User.entries().all(|identity| identity.id != 469),
            "base-passwd fixes 469"
        );
        // svc709 leads to 469 among services, as the steerer's name does.
        assert_eq!(derived("svc709", SERVICES), 469);
        for source in [
            "  - name: svc709\n    service: true\n",
            "  - name: svc709\n    service: true\n  - name: aaa\n    service: true\n",
        ] {
            let declared = users(source);
            assert_eq!(planned(&declared)["svc709"], 470, "{source}");
            let moved: Vec<_> = displaced(&declared)
                .into_iter()
                .map(|(user, own, given, holder)| (user.name.value.as_str(), own, given, holder))
                .collect();
            assert_eq!(
                moved,
                [("svc709", 469, 470, "atomos-time-steer".to_owned())],
                "{source}"
            );
        }
    }

    #[test]
    fn of_two_names_that_lead_to_one_id_the_first_by_name_has_it() {
        // svcaai and svcaal lead to 505 among services; whichever is written
        // first, svcaai keeps it and svcaal is given the next free one.
        for source in [
            "  - name: svcaal\n    service: true\n  - name: svcaai\n    service: true\n",
            "  - name: svcaai\n    service: true\n  - name: svcaal\n    service: true\n",
        ] {
            let declared = users(source);
            let ids = planned(&declared);
            assert_eq!((ids["svcaai"], ids["svcaal"]), (505, 506), "{source}");
            let moved: Vec<_> = displaced(&declared)
                .into_iter()
                .map(|(user, own, given, holder)| (user.name.value.as_str(), own, given, holder))
                .collect();
            assert_eq!(moved, vec![("svcaal", 505, 506, "svcaai".to_owned())]);
        }
        assert!(
            displaced(&users(
                "  - name: alice\n    service: false\n  - name: bob\n    service: false\n"
            ))
            .is_empty()
        );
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
    fn what_was_meant_comes_from_both_lists() {
        assert_eq!(nearest(Kind::User, "postgress"), ["postgres"]);
        assert_eq!(nearest(Kind::Group, "audoi"), ["audio"]);
        assert!(nearest(Kind::User, "www-dat").contains(&"www-data"));
    }
}
