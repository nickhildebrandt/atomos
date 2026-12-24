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

/// The service accounts atomos's own modules make under a fixed name, which
/// no configuration declares (§12b): a declared account of the same name
/// would be the same account only by coincidence.
pub const ATOMOS: &[&str] = &[
    crate::schema::backup::ACCOUNTS[0],
    crate::schema::backup::ACCOUNTS[1],
    crate::schema::backup::ACCOUNTS[2],
    crate::schema::backup::ACCOUNTS[3],
    crate::schema::update::RECEIVE_ACCOUNT,
    crate::schema::kiosk::SCREEN_ACCOUNT,
    crate::schema::time::ACCOUNT,
    crate::schema::time::SERVER_ACCOUNT,
];

/// What the names of a family of service accounts atomos's own modules make
/// begin with, numbered after it: a hub's receiving accounts, one a machine
/// it pulls ([`crate::schema::backup::receive_account`]).
pub const ATOMOS_FAMILIES: &[&str] = &[crate::schema::backup::RECEIVE_ACCOUNTS];

/// Whether `name` is one atomos's own modules give a service account:
/// one of [`ATOMOS`], or a family's of [`ATOMOS_FAMILIES`].
#[must_use]
pub fn is_atomos(name: &str) -> bool {
    ATOMOS.contains(&name)
        || ATOMOS_FAMILIES
            .iter()
            .any(|family| name.starts_with(family))
}

/// base-passwd's accounts, as it ships them.
const PASSWD: &str = include_str!("../data/base-passwd/passwd.master");

/// And its groups.
const GROUP: &str = include_str!("../data/base-passwd/group.master");

/// What packages create: a name, `user`, `group` or both, and the packages,
/// a line each.
const PACKAGED: &str = include_str!("../data/package-accounts.tab");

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
    let mut taken = BTreeSet::new();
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
                let other = holder.get(&own).copied().unwrap_or_default().to_owned();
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
    fn every_account_atomos_s_modules_make_under_a_fixed_name_is_atomos_s_alone() {
        // The backup's, the account the receiver of pushed versions runs
        // as, a graphical kiosk's compositor's, and the time service's
        // synchronising process's (decision 0207) and its server's (roadmap
        // M5.155): each once, and nothing else.
        let made: Vec<&str> = crate::schema::backup::ACCOUNTS
            .into_iter()
            .chain([
                crate::schema::update::RECEIVE_ACCOUNT,
                crate::schema::kiosk::SCREEN_ACCOUNT,
                crate::schema::time::ACCOUNT,
                crate::schema::time::SERVER_ACCOUNT,
            ])
            .collect();
        assert_eq!(super::ATOMOS, made);
        assert!(super::is_atomos("atomos-receive"));
        assert!(super::is_atomos("atomos-kiosk-screen"));
        assert!(!super::is_atomos("atomos-receiver"));
        assert!(super::is_atomos("atomos-time"));
        assert!(super::is_atomos("atomos-time-serve"));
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
