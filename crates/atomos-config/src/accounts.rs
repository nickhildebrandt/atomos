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
//! derived from its name -- and a person's block of subordinate ids from that
//! id, so that an account keeps its numbers whatever other account is added,
//! removed or reordered: a pool or a mounted filesystem holds owners as
//! numbers, and keeps them across builds. Two that would meet are refused.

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

/// A person's range of subordinate ids: the block their id leads to, the id
/// modulo the blocks' count -- of the id [`id`] gives the entry, which is the
/// entry's own, so that no other account declared, removed or renamed moves
/// it, and what a container left in the person's home keeps its owners.
/// Modulo rather than a digest, so that ids written one after another
/// (`uid`) never share a block; two persons whose ids do are refused by the
/// check, naming both. A service account, which logs in nowhere, has none.
#[must_use]
pub fn subordinate(user: &User) -> Option<Range<u32>> {
    (!user.is_a_service()).then(|| block(id(user)))
}

/// The range of subordinate ids the block `id` leads to holds
/// ([`subordinate`]).
fn block(id: u32) -> Range<u32> {
    let blocks = SUBORDINATE_BLOCKS.end - SUBORDINATE_BLOCKS.start;
    // A block below 2^15 times 2^16 ids, and one more, is below 2^31.
    let first = (SUBORDINATE_BLOCKS.start + id % blocks).saturating_mul(SUBORDINATE_COUNT);
    first..first.saturating_add(SUBORDINATE_COUNT)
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

/// A declared account's id: the one its entry writes (`uid`), or else the
/// one its name leads to (Q-125, amended 2026-12-24) -- of that entry alone,
/// so that no other account declared, removed or renamed ever moves it. Two
/// declared accounts with one id are refused by the check, naming both and
/// the `uid` that parts them ([`shared`]), never given another: a pool or a
/// mounted home holds its files' owners as numbers. An account the image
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

/// Two declared accounts the one number each has would give to both: the
/// first such pair in the order of the file, and what they share.
#[derive(Debug, Clone, Copy)]
pub struct Shared<'a> {
    /// The account written first.
    pub first: &'a User,
    /// The account written after it.
    pub second: &'a User,
    /// What both would have.
    pub number: Number,
}

/// A number an account has of its entry alone: its id, or a person's block
/// of subordinate ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Number {
    /// The account's id.
    Id(u32),
    /// The block of subordinate ids, by its first id.
    Block(u32),
}

/// The first two declared accounts that would share an id, or two persons
/// a block of subordinate ids ([`id`], [`subordinate`]), in the order of
/// the file. Each account's numbers worked out once.
#[must_use]
pub fn shared(users: &[User]) -> Option<Shared<'_>> {
    let numbered: Vec<(&User, u32, Option<u32>)> = users
        .iter()
        .map(|user| {
            let id = id(user);
            let block = (!user.is_a_service()).then(|| block(id).start);
            (user, id, block)
        })
        .collect();
    numbered
        .iter()
        .enumerate()
        .find_map(|(at, &(second, id, block))| {
            numbered[..at]
                .iter()
                .find_map(|&(first, other_id, other_block)| {
                    let number = if other_id == id {
                        Number::Id(id)
                    } else {
                        Number::Block(block.filter(|start| Some(*start) == other_block)?)
                    };
                    Some(Shared {
                        first,
                        second,
                        number,
                    })
                })
        })
}

/// The first id in `user`'s range from its own on, round to the range's
/// start again, that no other declared account has, nor -- for a person --
/// leads to a block another person has: the `uid` a refusal of [`shared`]
/// proposes.
#[must_use]
pub fn unshared(users: &[User], user: &User) -> Option<u32> {
    unheld(users, user, &BTreeSet::new())
}

/// [`unshared`], and no id of `held` either: the ids the accounts of an
/// image have that the file does not declare.
#[must_use]
pub fn unheld(users: &[User], user: &User, held: &BTreeSet<u32>) -> Option<u32> {
    let others: Vec<&User> = users
        .iter()
        .filter(|other| other.name.value != user.name.value)
        .collect();
    let mut ids: BTreeSet<u32> = others.iter().map(|other| id(other)).collect();
    ids.extend(held);
    let blocks: BTreeSet<u32> = others
        .iter()
        .filter_map(|other| subordinate(other))
        .map(|range| range.start)
        .collect();
    let (range, from) = (range_of(user), id(user));
    (from..range.end)
        .chain(range.start..from)
        .find(|candidate| {
            !ids.contains(candidate)
                && (user.is_a_service() || !blocks.contains(&block(*candidate).start))
        })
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
    use std::collections::BTreeSet;

    use super::{
        Kind, Maker, Number, PEOPLE, SERVICES, block, derived, first_free, id, maker, nearest,
        release, shared, unshared,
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

    /// Each account read on its own, so that two that would share a number
    /// stand side by side, as the check that refuses them sees them.
    fn apart(sources: &[&str]) -> Vec<crate::schema::User> {
        sources.iter().flat_map(|source| users(source)).collect()
    }

    /// Verifies: REQ-PERM-181. Technique: equivalence partition. Oracle: specification.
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
                found.number
            ),
            ("svcaal", "svcaai", Number::Id(505))
        );
        assert_eq!(unshared(&services, found.second), Some(506));
        let persons = apart(&[
            "  - name: alice\n    service: false\n",
            "  - name: akzd\n    service: false\n",
        ]);
        assert_eq!(
            shared(&persons).map(|found| found.number),
            Some(Number::Id(43_207))
        );
        // Written apart, nothing is shared.
        let parted = apart(&[
            "  - name: alice\n    service: false\n",
            "  - name: akzd\n    service: false\n    uid: 43208\n",
        ]);
        assert!(shared(&parted).is_none(), "{:?}", shared(&parted));
    }

    /// Verifies: REQ-PERM-182. Technique: boundary. Oracle: specification.
    #[test]
    fn two_persons_whose_ids_lead_to_one_block_are_found_and_ids_in_a_row_never_are() {
        // co and da lead to 29879 and 42161, both block 0x74c5; the id
        // proposed for da is the next whose id and block are free. Ids
        // written one after another, 4094 of them, share no block: the
        // block is the id modulo the blocks' count.
        let persons = apart(&[
            "  - name: co\n    service: false\n",
            "  - name: da\n    service: false\n",
        ]);
        let found = shared(&persons).expect("block 0x74c5 twice");
        assert_eq!(found.number, Number::Block(0x74c5_0000));
        assert_eq!(unshared(&persons, found.second), Some(42_162));
        let blocks: BTreeSet<u32> = (1000..1000 + 4094).map(|id| block(id).start).collect();
        assert_eq!(blocks.len(), 4094);
        assert_eq!(block(1000), block(1000 + 4094));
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
