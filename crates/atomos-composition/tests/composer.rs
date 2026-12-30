// SPDX-License-Identifier: Apache-2.0

//! The accounts' aggregate (roadmap M3.140, M3.207): the identifiers its
//! owner gives around what the image's databases hold, each kept once
//! given (F-B (a)); the owner, which carries what the project's lock list
//! keeps; the composer that adds every contribution to the four account
//! databases the tree holds; and an account's identifiers read by the
//! resources that name it and no other.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_accounts::sysusers;
use atomos_accounts::tables::{self, GROUP, GSHADOW, PASSWD, SHADOW, Tables};
use atomos_composition::accounts_owner::{self, HOME, Unparameterised};
use atomos_composition::identifiers::{
    self, Allocation, Displaced, Doubled, GROUPS, HANDED_FROM, Kept, Unallocated, Unkept, allocate,
};
use atomos_composition::realise::{Body, Entry, Identifiers, Patch, Refusal, View};
use atomos_composition::realisers::{Realised, Realisers};
use atomos_composition::resource::{
    Account, Class, Content, File, Form, Group, Identifier, Mode, Owner, Owns, Piece, Structured,
    Value,
};
use atomos_composition::{Claim, Read, Resource};
use atomos_objects::{Aggregate, Name, NormalPath, Object, ProjectPath};
use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};

use common::{line, path, structured_of, valid_name};

/// Debian's base as base-passwd leaves it, shortened, and after it the
/// account a package's maintainer script made (dbus's `messagebus`, whose
/// own group is not at its number): what the composer adds to.
const BASE_PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
                           daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                           nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n\
                           messagebus:x:100:101::/nonexistent:/usr/sbin/nologin\n";

/// The base's groups: `shadow` and `video` among Debian's, `users` at the
/// very start of the services' range, and the package's `messagebus`.
const BASE_GROUP: &str = "root:x:0:\ndaemon:x:1:\nshadow:x:42:\nvideo:x:44:\nusers:x:100:\n\
                          nogroup:x:65534:\nmessagebus:x:101:\n";

/// The base's shadow(5), as base-passwd and the package dated it.
const BASE_SHADOW: &str = "root:*:20000:0:99999:7:::\ndaemon:*:20000:0:99999:7:::\n\
                           nobody:*:20000:0:99999:7:::\nmessagebus:!:20000::::::\n";

/// The base's gshadow(5).
const BASE_GSHADOW: &str = "root:*::\ndaemon:*::\nshadow:*::\nvideo:*::\nusers:*::\nnogroup:*::\n\
                            messagebus:!::\n";

/// Debian's `shadow` group, which owns the shadow files with root.
const SHADOW_GID: u32 = 42;

/// The image's databases before any contribution: [`BASE_PASSWD`] and its
/// companions.
fn debian() -> Tables {
    Tables::read(BASE_PASSWD, BASE_GROUP, BASE_SHADOW, BASE_GSHADOW)
        .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)))
}

/// A package's account made past the 100 packages' accounts take from:
/// `postgres` at 200, the first number atomos hands out itself, its own
/// group at 201, and `ssl-cert`'s group at 200 -- [`BASE_PASSWD`] and its
/// companions besides.
fn packaged() -> Tables {
    Tables::read(
        &format!("{BASE_PASSWD}postgres:x:200:201::/var/lib/postgresql:/bin/bash\n"),
        &format!("{BASE_GROUP}ssl-cert:x:200:\npostgres:x:201:\n"),
        &format!("{BASE_SHADOW}postgres:!:20000::::::\n"),
        &format!("{BASE_GSHADOW}ssl-cert:!::\npostgres:!::\n"),
    )
    .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)))
}

/// Why `accounts` and `groups` get no identifiers around `base` and `kept`.
fn refusal_on(base: &Tables, accounts: &[Account], groups: &[Group], kept: &Kept) -> Unallocated {
    match allocate(base, kept, accounts, groups) {
        Ok(allocation) => panic!("allocated {allocation:?}"),
        Err(error) => error,
    }
}

/// Whether the image's base holds `number` as a user or a group identifier.
fn held(base: &Tables, number: u32) -> bool {
    base.users().any(|user| user.uid == number) || base.group_of(number).is_some()
}

/// The mode `bits` are.
fn bits_mode(bits: u16) -> Mode {
    Mode::new(bits).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `kept`, keeping `identifiers` for the account `text` as well.
fn keep_account(kept: Kept, text: &str, identifiers: Identifiers) -> Kept {
    kept.account(valid_name(text), identifiers)
        .unwrap_or_else(|doubled| panic!("{}", atomos_error::said(&doubled)))
}

/// `kept`, keeping `gid` for the group `text` as well.
fn keep_group(kept: Kept, text: &str, gid: u32) -> Kept {
    kept.group(valid_name(text), gid)
        .unwrap_or_else(|doubled| panic!("{}", atomos_error::said(&doubled)))
}

/// An account of `class` named `text`, its identifier given by the owner.
fn account(text: &str, class: Class) -> Account {
    Account {
        name: valid_name(text),
        class,
        uid: Identifier::Allocated,
        groups: BTreeSet::new(),
        shell: path("/usr/sbin/nologin"),
        home: None,
        home_held: false,
    }
}

fn service(text: &str) -> Account {
    account(text, Class::System)
}

fn group(text: &str) -> Group {
    Group {
        name: valid_name(text),
        gid: Identifier::Allocated,
    }
}

/// The identifiers of `accounts` and `groups` around `base` and `kept`.
fn allocated_on(base: &Tables, accounts: &[Account], groups: &[Group], kept: &Kept) -> Allocation {
    allocate(base, kept, accounts, groups)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The identifiers of `accounts` and `groups` around Debian's base and
/// `kept`.
fn allocated(accounts: &[Account], groups: &[Group], kept: &Kept) -> Allocation {
    allocated_on(&debian(), accounts, groups, kept)
}

/// Why `accounts` and `groups` get no identifiers around Debian's base and
/// `kept`.
fn refusal(accounts: &[Account], groups: &[Group], kept: &Kept) -> Unallocated {
    refusal_on(&debian(), accounts, groups, kept)
}

/// The service's number `text` leads to (Q-125, from 200 on).
fn derived(text: &str) -> u32 {
    identifiers::own(text, Class::System)
}

/// Two service names Q-125 leads to one identifier the base does not hold,
/// the first of the two in the order of names: the pair whose second is
/// moved by the first's arrival where no lock list keeps it.
fn colliding() -> (String, String) {
    let base = debian();
    let mut seen: BTreeMap<u32, String> = BTreeMap::new();
    for index in 0..10_000 {
        let candidate = format!("svc{index}");
        let id = derived(&candidate);
        if held(&base, id) {
            continue;
        }
        if let Some(other) = seen.get(&id) {
            let (first, second) = if *other < candidate {
                (other.clone(), candidate)
            } else {
                (candidate, other.clone())
            };
            return (first, second);
        }
        seen.insert(id, candidate);
    }
    panic!("nine hundred numbers and ten thousand names collide");
}

/// Verifies: REQ-RESOURCE-56. Technique: scenario. Oracle: specification.
///
/// The measured defect of Q-125 alone (the primitivesplan study, section 2.9): an
/// account that sorts before an existing one and whose name leads to the
/// existing one's number takes it, and the existing one moves -- kept here
/// as the record of why the lock list keeps identifiers. With the lock
/// list, the existing one stays and the newcomer takes the next free.
#[test]
fn without_the_lock_list_a_newcomer_moves_an_account_and_with_it_none_moves() {
    let (first, second) = colliding();
    let own = derived(&second);
    let before = allocated(&[service(&second)], &[], &Kept::default());
    assert_eq!(before.accounts[&valid_name(&second)].uid, own);
    let unkept = allocated(&[service(&first), service(&second)], &[], &Kept::default());
    assert_eq!(
        unkept.accounts[&valid_name(&first)].uid,
        own,
        "Q-125 gives it"
    );
    assert_ne!(
        unkept.accounts[&valid_name(&second)],
        before.accounts[&valid_name(&second)],
        "and moves {second}"
    );
    let kept = allocated(&[service(&first), service(&second)], &[], &before.kept);
    assert_eq!(
        kept.accounts[&valid_name(&second)],
        before.accounts[&valid_name(&second)]
    );
    assert_ne!(kept.accounts[&valid_name(&first)].uid, own);
    // Each move is said at build time (Q-125), naming who has the number
    // the name leads to.
    assert_eq!(before.displaced, []);
    assert_eq!(
        unkept.displaced,
        [Displaced {
            what: "user",
            name: valid_name(&second),
            derived: own,
            given: unkept.accounts[&valid_name(&second)].uid,
            holder: first.clone(),
        }]
    );
    assert_eq!(
        kept.displaced,
        [Displaced {
            what: "user",
            name: valid_name(&first),
            derived: own,
            given: kept.accounts[&valid_name(&first)].uid,
            holder: second.clone(),
        }]
    );
    assert_eq!(
        kept.displaced[0].to_string(),
        format!(
            "{first} has the user identifier {}, not {own}, the one its name leads to, which \
             {second} has",
            kept.accounts[&valid_name(&first)].uid
        )
    );
    // A group's likewise.
    let readers = derived("readers");
    let holding = keep_account(
        Kept::default(),
        "other",
        Identifiers {
            uid: readers,
            gid: readers,
        },
    );
    let moved = allocated(&[], &[group("readers")], &holding);
    assert_eq!(moved.displaced.len(), 1);
    assert_eq!(
        (
            moved.displaced[0].what,
            moved.displaced[0].derived,
            moved.displaced[0].holder.as_str()
        ),
        ("group", readers, "other")
    );
}

/// The `/etc/passwd` the composer writes for `machine`.
fn passwd_of(machine: &mut Machine) -> String {
    let realised = machine
        .composed()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    file_text(&realised.patch, PASSWD)
}

/// Verifies: REQ-RESOURCE-56. Technique: scenario. Oracle: specification
/// (Q-125's measured defect, the primitivesplan study, section 2.9; F-B (a)).
///
/// An account added whose name sorts between two old ones and whose name
/// leads to the later one's number: without the lock list the later one
/// moves -- the defect measured on Q-125 alone -- and with what the lock
/// list kept, carried by the owner, both old ones keep their numbers, the
/// newcomer takes the next free, and the composer writes the old ones'
/// lines as they were.
#[test]
fn an_account_added_between_two_old_ones_moves_neither_with_the_lock_list() {
    let base = debian();
    let (newcomer, later) = colliding();
    let own = derived(&later);
    let earlier = (0..10_000)
        .map(|index| format!("sva{index}"))
        .find(|candidate| derived(candidate) != own && !held(&base, derived(candidate)))
        .expect("a name before the pair leads to another free number");
    assert!(
        earlier < newcomer && newcomer < later,
        "{earlier} {newcomer} {later}"
    );
    let old = [service(&earlier), service(&later)];
    let all = [service(&earlier), service(&newcomer), service(&later)];
    let ids = |allocation: &Allocation, text: &str| allocation.accounts[&valid_name(text)];
    let before = allocated(&old, &[], &Kept::default());
    // Without the lock list: the newcomer takes the later one's number,
    // and the later one moves.
    let unkept = allocated(&all, &[], &Kept::default());
    assert_eq!(ids(&unkept, &earlier), ids(&before, &earlier));
    assert_eq!(ids(&unkept, &newcomer).uid, own);
    assert_ne!(ids(&unkept, &later), ids(&before, &later), "{later} moves");
    // With it: neither old one moves; the newcomer is said displaced by the
    // later one.
    let kept = allocated(&all, &[], &before.kept);
    assert_eq!(ids(&kept, &earlier), ids(&before, &earlier));
    assert_eq!(ids(&kept, &later), ids(&before, &later));
    assert_ne!(ids(&kept, &newcomer).uid, own);
    assert_eq!(
        kept.displaced,
        [Displaced {
            what: "user",
            name: valid_name(&newcomer),
            derived: own,
            given: ids(&kept, &newcomer).uid,
            holder: later.clone(),
        }]
    );
    // The composer, its owner carrying the lock list, writes each old line
    // as it was; without the lock list one of them changes.
    let resources = |accounts: &[Account]| -> Vec<Resource> {
        accounts.iter().cloned().map(Resource::Account).collect()
    };
    let written = passwd_of(&mut Machine::of(resources(&old)));
    let locked = passwd_of(&mut Machine::on(
        base_files(),
        &before.kept,
        resources(&all),
    ));
    let unlocked = passwd_of(&mut Machine::of(resources(&all)));
    for old_line in written.lines() {
        assert!(
            locked.lines().any(|line| line == old_line),
            "{old_line} moved"
        );
    }
    assert!(
        !written
            .lines()
            .all(|old_line| unlocked.lines().any(|line| line == old_line)),
        "{unlocked}"
    );
}

/// The names of a project's accounts and groups: up to sixty services and
/// people, and up to ten groups, their names apart and none the base's.
fn contributions() -> impl Strategy<Value = (Vec<Account>, Vec<Group>)> {
    let class = prop_oneof![Just(Class::System), Just(Class::Person)];
    (
        proptest::collection::btree_map("a[a-z0-9]{0,6}", class, 0..60),
        proptest::collection::btree_set("g[a-z0-9]{0,6}", 0..10),
    )
        .prop_map(|(accounts, groups)| {
            (
                accounts
                    .into_iter()
                    .map(|(text, class)| account(&text, class))
                    .collect(),
                groups.iter().map(|text| group(text)).collect(),
            )
        })
}

/// Whether no two accounts and no two groups of `allocation` share a
/// number, none of them one the image's base has, and each account's in
/// its range.
fn sound(allocation: &Allocation, accounts: &[Account]) -> bool {
    let base = debian();
    let uids: Vec<u32> = allocation.accounts.values().map(|ids| ids.uid).collect();
    let gids: Vec<u32> = allocation
        .accounts
        .values()
        .map(|ids| ids.gid)
        .chain(allocation.groups.values().copied())
        .collect();
    let distinct = |numbers: &[u32]| numbers.iter().collect::<BTreeSet<_>>().len() == numbers.len();
    distinct(&uids)
        && distinct(&gids)
        && !uids
            .iter()
            .any(|uid| base.users().any(|user| user.uid == *uid))
        && !gids.iter().any(|gid| base.group_of(*gid).is_some())
        && accounts.iter().all(|account| {
            account
                .class
                .handed()
                .contains(&allocation.accounts[&account.name].uid)
        })
        && allocation.groups.values().all(|gid| GROUPS.contains(gid))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-RESOURCE-56. Technique: property. Oracle: invariant.
    ///
    /// F-B (a): for any accounts and groups and any added to them, with
    /// the lock list the first allocation left, no existing identifier
    /// moves; every identifier is another's nowhere, the image's never.
    #[test]
    fn no_identifier_given_moves_whatever_is_added(
        (accounts, groups) in contributions(),
        (added, added_groups) in contributions(),
        removed in proptest::collection::vec(proptest::bool::weighted(0.2), 60),
    ) {
        let first = allocated(&accounts, &groups, &Kept::default());
        prop_assert!(sound(&first, &accounts));
        // Some accounts removed: their numbers stay theirs.
        let staying: Vec<Account> = accounts
            .iter()
            .zip(&removed)
            .filter(|(_, removed)| !**removed)
            .map(|(account, _)| account.clone())
            .collect();
        let gone: BTreeSet<&Name> = accounts
            .iter()
            .map(|account| &account.name)
            .filter(|name| !staying.iter().any(|account| account.name == **name))
            .collect();
        let mut all = staying.clone();
        all.extend(added.into_iter().filter(|one| !accounts.iter().any(|other| other.name == one.name)));
        let mut every_group = groups.clone();
        every_group.extend(added_groups.into_iter().filter(|one| !groups.contains(one)));
        let second = allocated(&all, &every_group, &first.kept);
        prop_assert!(sound(&second, &all));
        for name in &gone {
            let theirs = first.accounts[*name];
            prop_assert!(
                second.accounts.iter().all(|(other, given)| other == *name
                    || (given.uid != theirs.uid && given.gid != theirs.gid)),
                "{}'s number given to another", name
            );
            prop_assert_eq!(second.kept.accounts().get(*name), Some(&theirs));
        }
        for (name, identifiers) in &first.accounts {
            if let Some(now) = second.accounts.get(name) {
                prop_assert_eq!(now, identifiers, "{} moved", name);
            }
        }
        for (name, gid) in &first.groups {
            prop_assert_eq!(second.groups.get(name), Some(gid), "{} moved", name);
        }
        // What the lock list keeps from now on holds the first's too.
        prop_assert_eq!(second.kept.with(&first.kept), Ok(second.kept.clone()));
    }

    /// Verifies: REQ-RESOURCE-56. Technique: metamorphic. Oracle: relation.
    ///
    /// The same contributions in another order give the same identifiers.
    #[test]
    fn the_order_of_the_contributions_changes_no_identifier(
        (accounts, groups) in contributions(),
    ) {
        let forwards = allocated(&accounts, &groups, &Kept::default());
        let mut reversed = accounts.clone();
        reversed.reverse();
        let mut groups_reversed = groups.clone();
        groups_reversed.reverse();
        prop_assert_eq!(allocated(&reversed, &groups_reversed, &Kept::default()), forwards);
    }

    /// Verifies: REQ-RESOURCE-56, REQ-RESOURCE-60. Technique: property.
    /// Oracle: round trip.
    ///
    /// Whatever an allocation leaves the lock list keeping, the owner
    /// carries it whole: read back from the owner, it is what was kept.
    #[test]
    fn the_owner_carries_whatever_the_lock_list_keeps_whole(
        (accounts, groups) in contributions(),
    ) {
        let kept = allocated(&accounts, &groups, &Kept::default()).kept;
        prop_assert_eq!(accounts_owner::kept(&owner_keeping(&kept)), Ok(kept));
    }
}

/// Verifies: REQ-RESOURCE-56. Technique: partition. Oracle: specification.
///
/// Each class of where an identifier comes from: kept by the lock list,
/// derived from the name, the next free one after a number the image or
/// the lock list has, fixed by the contribution; and an account's own group
/// at its number, or the next free one where a group has that number.
#[test]
fn an_identifier_is_the_kept_one_then_the_derived_one_then_the_next_free() {
    // Derived where free.
    let alone = allocated(&[service("kea")], &[], &Kept::default());
    let kea = derived("kea");
    assert_eq!(
        alone.accounts[&valid_name("kea")],
        Identifiers { uid: kea, gid: kea }
    );
    assert_eq!(
        alone.kept,
        keep_account(Kept::default(), "kea", Identifiers { uid: kea, gid: kea })
    );
    assert!(Kept::default().is_empty() && !alone.kept.is_empty());
    // Kept, whatever the name leads to.
    let kept = keep_account(Kept::default(), "kea", Identifiers { uid: 501, gid: 502 });
    assert_eq!(
        allocated(&[service("kea")], &[], &kept).accounts[&valid_name("kea")],
        Identifiers { uid: 501, gid: 502 }
    );
    // A kept number is no other's, the account there or not.
    let other = keep_account(Kept::default(), "other", Identifiers { uid: kea, gid: kea });
    let moved = allocated(&[service("kea")], &[], &other).accounts[&valid_name("kea")];
    assert_eq!(moved.uid, if kea == 999 { 200 } else { kea + 1 });
    // A group that has the account's number gives its own group the next.
    let numbered = keep_group(Kept::default(), "readers", kea);
    assert_eq!(
        allocated(&[service("kea")], &[], &numbered).accounts[&valid_name("kea")],
        Identifiers {
            uid: kea,
            gid: if kea == 999 { 200 } else { kea + 1 }
        }
    );
    // A number the image has is no contribution's: a name that leads to
    // 200, the package's `postgres`, takes 201, and its own group, since
    // `postgres`'s group has 201, the next free one -- said, naming the
    // image's account.
    let to_start = (0..10_000)
        .map(|index| format!("svc{index}"))
        .find(|candidate| derived(candidate) == HANDED_FROM)
        .expect("a name leads to 200");
    let past = allocated_on(&packaged(), &[service(&to_start)], &[], &Kept::default());
    assert_eq!(
        past.accounts[&valid_name(&to_start)],
        Identifiers { uid: 201, gid: 202 }
    );
    assert_eq!(
        past.displaced,
        [Displaced {
            what: "user",
            name: valid_name(&to_start),
            derived: 200,
            given: 201,
            holder: "the image's postgres".to_owned(),
        }]
    );
    // Fixed by the contribution, and a fixed group.
    let mut pinned = service("steerer");
    pinned.uid = Identifier::Fixed(345);
    let fixed_group = Group {
        name: valid_name("pinned"),
        gid: Identifier::Fixed(346),
    };
    let given = allocated(&[pinned], &[fixed_group], &Kept::default());
    assert_eq!(
        given.accounts[&valid_name("steerer")],
        Identifiers { uid: 345, gid: 345 }
    );
    assert_eq!(given.groups[&valid_name("pinned")], 346);
    // A group derived from its name in the system's range.
    let readers = allocated(&[], &[group("readers")], &Kept::default());
    assert_eq!(readers.groups[&valid_name("readers")], derived("readers"));
    // A group's number kept, and one already kept wins over a later word.
    assert_eq!(
        allocated(&[], &[group("readers")], &numbered).groups[&valid_name("readers")],
        kea
    );
    assert_eq!(
        numbered
            .clone()
            .group(valid_name("readers"), 7)
            .map(|kept| kept.groups()[&valid_name("readers")]),
        Ok(kea)
    );
}

/// Verifies: REQ-RESOURCE-57. Technique: boundary. Oracle: specification.
///
/// The ranges are Debian's, inclusive: 100 and 999 for services, 1000 and
/// 59999 for people; atomos hands a service's account and a group out from
/// 200 on, the numbers below being the packages'; a probe past a range's
/// end goes round to 200; what the image's base has there -- a package's
/// `postgres` at 200 and its group at 201, `ssl-cert` at 200 -- is no
/// contribution's; a full range is an error naming the range.
#[test]
fn the_ranges_are_inclusive_and_a_full_one_is_refused_naming_it() {
    assert_eq!(Class::System.range(), 100..=999);
    assert_eq!(Class::Person.range(), 1000..=59_999);
    assert_eq!(HANDED_FROM, 200);
    assert_eq!(Class::System.handed(), 200..=999);
    assert_eq!(Class::Person.handed(), Class::Person.range());
    assert_eq!(GROUPS, 200..=999);
    let keeping = |numbers: std::ops::RangeInclusive<u32>, what: &str| {
        numbers.fold(Kept::default(), |kept, number| {
            keep_account(
                kept,
                &format!("{what}{number}"),
                Identifiers {
                    uid: number,
                    gid: number,
                },
            )
        })
    };
    let full = |error: Unallocated| match error {
        Unallocated::Full { what, range, name } => (what, range, name),
        other => panic!("{other}"),
    };
    // Everything from 201 kept, on a tree with no accounts yet: the one left
    // is 200, which a probe from anywhere reaches round the end -- never
    // one below it.
    let start = keeping(201..=999, "x");
    assert_eq!(
        allocated_on(&Tables::default(), &[service("kea")], &[], &start).accounts
            [&valid_name("kea")],
        Identifiers { uid: 200, gid: 200 }
    );
    // Where a package's `postgres` has 200: none is left.
    assert_eq!(
        full(refusal_on(&packaged(), &[service("kea")], &[], &start)),
        ("user", 200..=999, valid_name("kea"))
    );
    // Everything from 202 kept: 201 is free as a user identifier, but
    // `postgres`'s group has it as a group's and `ssl-cert` has 200, so the
    // account's own group gets none.
    let past = keeping(202..=999, "x");
    assert_eq!(
        full(refusal_on(&packaged(), &[service("kea")], &[], &past)),
        ("group", 200..=999, valid_name("kea"))
    );
    // Everything from 200 to 998 kept: the one left is the range's end.
    let end = keeping(200..=998, "x");
    assert_eq!(
        allocated(&[service("kea")], &[], &end).accounts[&valid_name("kea")],
        Identifiers { uid: 999, gid: 999 }
    );
    // People's range: its ends.
    let people_start = keeping(1001..=59_999, "p");
    assert_eq!(
        allocated(&[account("alice", Class::Person)], &[], &people_start).accounts
            [&valid_name("alice")],
        Identifiers {
            uid: 1000,
            gid: 1000
        }
    );
    let people_end = keeping(1000..=59_998, "p");
    assert_eq!(
        allocated(&[account("alice", Class::Person)], &[], &people_end).accounts
            [&valid_name("alice")],
        Identifiers {
            uid: 59_999,
            gid: 59_999
        }
    );
    // Full: every number of the range kept.
    let full_range = keeping(200..=999, "x");
    let error = refusal(&[service("kea")], &[], &full_range);
    assert_eq!(
        error.to_string(),
        "every user identifier from 200 to 999 is taken, so kea gets none: the project's lock \
         list keeps a removed account's identifier until its line is dropped"
    );
    let error = refusal(&[], &[group("readers")], &full_range);
    assert!(
        error
            .to_string()
            .starts_with("every group identifier from 200 to 999 is taken, so readers"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-RESOURCE-57. Technique: partition. Oracle: specification
/// (the coordinator's ruling of 2026-12-30).
///
/// A service declared after the packages' accounts gets 200 or more: a
/// name that leads to a number below 200 in the system's range is led to
/// the one it derives from 200 on, a name that leads to one from 200 on
/// keeps it, and nothing atomos hands out lies below 200 whatever the
/// packages took from 100.
#[test]
fn a_service_declared_after_the_packages_gets_200_or_more() {
    let low = (0..10_000)
        .map(|index| format!("svc{index}"))
        .find(|candidate| identifiers::derived(candidate, &Class::System.range()) < HANDED_FROM)
        .expect("a name leads below 200");
    let high = (0..10_000)
        .map(|index| format!("svc{index}"))
        .find(|candidate| identifiers::derived(candidate, &Class::System.range()) >= HANDED_FROM)
        .expect("a name leads to 200 or more");
    assert_eq!(
        identifiers::own(&low, Class::System),
        identifiers::derived(&low, &Class::System.handed())
    );
    assert_eq!(
        identifiers::own(&high, Class::System),
        identifiers::derived(&high, &Class::System.range())
    );
    assert_eq!(
        identifiers::own("alice", Class::Person),
        identifiers::derived("alice", &Class::Person.range())
    );
    // Every number from 100 to 199 a package's: still from 200 on.
    let mut passwd = BASE_PASSWD.to_owned();
    let mut group_file = BASE_GROUP.to_owned();
    for number in 102..HANDED_FROM {
        use std::fmt::Write as _;
        let _ = writeln!(
            passwd,
            "pkg{number}:x:{number}:{number}::/nonexistent:/bin/false"
        );
        let _ = writeln!(group_file, "pkg{number}:x:{number}:");
    }
    let packages = Tables::read(&passwd, &group_file, "", "")
        .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)));
    let given = allocated_on(
        &packages,
        &[service(&low), service(&high)],
        &[group("readers")],
        &Kept::default(),
    );
    for name in [&low, &high] {
        let ids = given.accounts[&valid_name(name)];
        assert_eq!(ids.uid, derived(name), "{name}");
        assert!(ids.uid >= HANDED_FROM && ids.gid >= HANDED_FROM, "{name}");
    }
    assert!(given.groups[&valid_name("readers")] >= HANDED_FROM);
}

/// Verifies: REQ-RESOURCE-57. Technique: partition. Oracle: specification
/// (the coordinator's ruling of 2026-12-30).
///
/// A number the lock list keeps that a package's account or group has come
/// to hold is refused, naming the remedy: never given another silently, for
/// the files of the machines own it.
#[test]
fn a_package_that_takes_a_kept_identifier_is_refused_naming_the_remedy() {
    let kept = keep_account(Kept::default(), "kea", Identifiers { uid: 200, gid: 202 });
    let error = refusal_on(&packaged(), &[service("kea")], &[], &kept);
    assert_eq!(
        error,
        Unallocated::Packaged {
            what: "user",
            name: valid_name("kea"),
            identifier: 200,
            holder: "postgres".to_owned(),
        }
    );
    assert_eq!(
        error.to_string(),
        "the project's lock list keeps the user identifier 200 for kea, and the image's postgres \
         has it now, which a package made: drop the lock list's line of kea so that it is given \
         another, and give that one the files its old number owns on each machine"
    );
    // The account's own group, and a group kept alone.
    let own_group = keep_account(Kept::default(), "kea", Identifiers { uid: 300, gid: 201 });
    assert_eq!(
        refusal_on(&packaged(), &[service("kea")], &[], &own_group),
        Unallocated::Packaged {
            what: "group",
            name: valid_name("kea"),
            identifier: 201,
            holder: "postgres".to_owned(),
        }
    );
    let readers = keep_group(Kept::default(), "readers", 200);
    assert_eq!(
        refusal_on(&packaged(), &[], &[group("readers")], &readers),
        Unallocated::Packaged {
            what: "group",
            name: valid_name("readers"),
            identifier: 200,
            holder: "ssl-cert".to_owned(),
        }
    );
    // Without the package, each is given what is kept.
    assert_eq!(
        allocated(&[service("kea")], &[], &kept).accounts[&valid_name("kea")],
        Identifiers { uid: 200, gid: 202 }
    );
}

/// Verifies: REQ-RESOURCE-56, REQ-RESOURCE-86. Technique: partition.
/// Oracle: specification.
///
/// What cannot be given: a name the image has -- its base's or a
/// package's, as an account or a group; a name contributed as both; a
/// fixed number the image, another contribution or the lock list for
/// another has; a fixed number other than the one the lock list keeps.
#[test]
fn what_the_image_or_another_holds_is_refused_naming_both() {
    let none = Kept::default();
    let made = |name: &str, identifier| Unallocated::Made {
        name: valid_name(name),
        identifier,
    };
    // An account of the base, a group's name as an account's, a package's
    // account, and an account's name as a group's.
    assert_eq!(refusal(&[service("root")], &[], &none), made("root", 0));
    assert_eq!(refusal(&[service("video")], &[], &none), made("video", 44));
    assert_eq!(
        refusal(&[service("messagebus")], &[], &none),
        made("messagebus", 100)
    );
    assert_eq!(
        refusal(&[], &[group("nobody")], &none),
        made("nobody", 65_534)
    );
    assert_eq!(
        refusal(&[], &[group("users")], &none).to_string(),
        "the image already has an account or a group called users, with id 100: two of one name \
         are the same only by coincidence, so a module needs the one there rather than making it \
         again"
    );
    assert_eq!(
        refusal(&[service("kea")], &[group("kea")], &none).to_string(),
        "kea is contributed as an account and as a group, and an account's own group takes the \
         account's name"
    );
    let mut superuser = service("admin");
    superuser.uid = Identifier::Fixed(0);
    assert_eq!(
        refusal(&[superuser], &[], &none).to_string(),
        "admin is to have the user identifier 0, which the image's root has"
    );
    let at_video = Group {
        name: valid_name("watchers"),
        gid: Identifier::Fixed(44),
    };
    assert_eq!(
        refusal(&[], &[at_video], &none),
        Unallocated::Taken {
            what: "group",
            name: valid_name("watchers"),
            identifier: 44,
            holder: "the image's video".to_owned(),
        }
    );
    let mut one = service("one");
    one.uid = Identifier::Fixed(300);
    let mut two = service("two");
    two.uid = Identifier::Fixed(300);
    assert!(matches!(
        refusal(&[one.clone(), two], &[], &none),
        Unallocated::Taken {
            identifier: 300,
            ..
        }
    ));
    let other = keep_account(Kept::default(), "other", Identifiers { uid: 300, gid: 300 });
    assert_eq!(
        refusal(&[one.clone()], &[], &other).to_string(),
        "one is to have the user identifier 300, which other has"
    );
    let own = keep_account(Kept::default(), "one", Identifiers { uid: 301, gid: 301 });
    assert_eq!(
        refusal(&[one], &[], &own).to_string(),
        "one is to have the user identifier 300, and the project's lock list keeps 301 for it: \
         an identifier given stays until the project drops its line"
    );
    let fixed_group = Group {
        name: valid_name("readers"),
        gid: Identifier::Fixed(400),
    };
    let readers = keep_group(Kept::default(), "readers", 401);
    assert!(matches!(
        refusal(&[], &[fixed_group], &readers),
        Unallocated::Changed {
            what: "group",
            kept: 401,
            ..
        }
    ));
}

/// Verifies: REQ-RESOURCE-60. Technique: partition. Oracle: specification.
///
/// Two names at one number cannot be kept: the lock list keeps each number
/// for one name, among the user identifiers and among the group
/// identifiers, an account's own group's among them; one name kept again
/// stays as it was kept.
#[test]
fn one_number_is_kept_for_one_name_alone() {
    let kept = keep_account(Kept::default(), "a", Identifiers { uid: 300, gid: 300 });
    let doubled = |what, name: &str, holder: &str, identifier| Doubled {
        what,
        name: valid_name(name),
        holder: valid_name(holder),
        identifier,
    };
    assert_eq!(
        kept.clone()
            .account(valid_name("b"), Identifiers { uid: 300, gid: 301 }),
        Err(doubled("user", "b", "a", 300))
    );
    assert_eq!(
        kept.clone()
            .account(valid_name("b"), Identifiers { uid: 301, gid: 300 }),
        Err(doubled("group", "b", "a", 300))
    );
    assert_eq!(
        kept.clone().group(valid_name("g"), 300),
        Err(doubled("group", "g", "a", 300))
    );
    let grouped = keep_group(Kept::default(), "g", 400);
    assert_eq!(
        grouped.clone().group(valid_name("h"), 400),
        Err(doubled("group", "h", "g", 400))
    );
    assert_eq!(
        grouped
            .clone()
            .account(valid_name("b"), Identifiers { uid: 400, gid: 400 }),
        Err(doubled("group", "b", "g", 400))
    );
    // One name kept again, at any number: what is kept stays.
    assert_eq!(
        kept.clone()
            .account(valid_name("a"), Identifiers { uid: 9, gid: 9 }),
        Ok(kept.clone())
    );
    // An account and a group of one name share the name's group number.
    assert!(kept.clone().group(valid_name("a"), 300).is_ok());
    assert_eq!(
        kept.with(&grouped).and_then(|both| both.with(&kept)),
        Ok(keep_group(kept.clone(), "g", 400))
    );
    assert_eq!(
        kept.with(&keep_account(
            Kept::default(),
            "c",
            Identifiers { uid: 300, gid: 302 }
        )),
        Err(doubled("user", "c", "a", 300))
    );
    assert_eq!(
        kept.with(&keep_group(Kept::default(), "h", 300)),
        Err(doubled("group", "h", "a", 300))
    );
    assert_eq!(
        doubled("user", "b", "a", 300).to_string(),
        "b and a are both kept at the user identifier 300: the lock list keeps a number for one \
         name alone"
    );
    // What a later list keeps beyond an earlier one: each name new, or at
    // another number.
    let later = keep_group(
        keep_account(kept.clone(), "c", Identifiers { uid: 301, gid: 301 }),
        "g",
        400,
    );
    let earlier = keep_group(kept.clone(), "g", 401);
    assert_eq!(
        later.beyond(&earlier),
        keep_group(
            keep_account(Kept::default(), "c", Identifiers { uid: 301, gid: 301 }),
            "g",
            400
        )
    );
    assert_eq!(later.beyond(&later), Kept::default());
}

/// Verifies: REQ-RESOURCE-57. Technique: boundary, partition. Oracle:
/// specification.
///
/// What the account databases cannot hold is refused before a number is
/// given: a name systemd does not take -- the longest it takes, 31 bytes, is
/// given -- and a fixed identifier Linux reserves.
#[test]
fn what_no_database_holds_or_is_said_twice_is_refused() {
    let none = Kept::default();
    let base = debian();
    let longest = "a".repeat(31);
    assert!(
        allocated(&[service(&longest)], &[], &none)
            .accounts
            .contains_key(&valid_name(&longest))
    );
    for text in [
        format!("{longest}a"),
        "a@b".to_owned(),
        "a.b".to_owned(),
        "1a".to_owned(),
    ] {
        assert_eq!(
            refusal(&[service(&text)], &[], &none),
            Unallocated::Unwritable {
                name: valid_name(&text),
                error: sysusers::Error::Name(text.clone()),
            },
        );
        assert!(matches!(
            refusal(&[], &[group(&text)], &none),
            Unallocated::Unwritable { .. }
        ));
    }
    for (reserved, admitted) in [
        (65_533, true),
        (65_535, false),
        (65_536, true),
        (u32::MAX, false),
    ] {
        let mut pinned = service("pinned");
        pinned.uid = Identifier::Fixed(reserved);
        let fixed_group = Group {
            name: valid_name("held"),
            gid: Identifier::Fixed(reserved),
        };
        assert_eq!(
            allocate(&base, &none, &[pinned], &[]).is_ok(),
            admitted,
            "{reserved}"
        );
        assert_eq!(
            allocate(&base, &none, &[], &[fixed_group]).is_ok(),
            admitted,
            "{reserved}"
        );
    }
    let mut pinned = service("pinned");
    pinned.uid = Identifier::Fixed(65_535);
    assert_eq!(
        refusal(&[pinned], &[], &none).to_string(),
        "pinned cannot be written into the account databases"
    );
}

/// Verifies: REQ-RESOURCE-56. Technique: partition. Oracle: specification.
///
/// A contribution made twice alike is one, a name made twice differently is
/// refused; and a fixed number outside its class's range keeps its own
/// group where it can and takes the first free one atomos hands out where
/// it cannot -- 200, past every number the packages take.
#[test]
fn a_contribution_twice_is_one_or_refused_and_a_number_below_the_range_keeps_its_group() {
    let none = Kept::default();
    let kea = service("kea");
    assert_eq!(
        allocated(
            &[kea.clone(), kea.clone()],
            &[group("readers"), group("readers")],
            &none
        ),
        allocated(std::slice::from_ref(&kea), &[group("readers")], &none)
    );
    let mut person = account("kea", Class::Person);
    person.home = Some(path("/home/kea"));
    assert_eq!(
        refusal(&[kea.clone(), person, kea], &[], &none).to_string(),
        "kea is contributed twice, differently: one contribution of a name, or the same again"
    );
    let pinned_group = Group {
        name: valid_name("readers"),
        gid: Identifier::Fixed(400),
    };
    assert_eq!(
        refusal(&[], &[group("readers"), pinned_group], &none),
        Unallocated::Twice {
            name: valid_name("readers")
        }
    );
    // A number fixed below the range: its own group where free, else the
    // first free one from 200.
    let mut low = service("low");
    low.uid = Identifier::Fixed(50);
    assert_eq!(
        allocated(&[low.clone()], &[], &none).accounts[&valid_name("low")],
        Identifiers { uid: 50, gid: 50 }
    );
    let at_fifty = Group {
        name: valid_name("fifty"),
        gid: Identifier::Fixed(50),
    };
    assert_eq!(
        allocated(&[low], &[at_fifty], &none).accounts[&valid_name("low")],
        Identifiers { uid: 50, gid: 200 }
    );
}

/// Verifies: REQ-RESOURCE-56, REQ-RESOURCE-86. Technique: combinatorial
/// (exhaustive). Oracle: specification.
///
/// Every contribution of each kind, each name -- one of every name the
/// image's databases hold, and one they do not -- and each identifier --
/// given, or fixed at every number the databases hold and at one they do
/// not -- is refused exactly where it claims a name or a number of the
/// image's: an account where its name is an account's or a group's there or
/// its user identifier is a user's, a group where its name is either or its
/// group identifier is a group's.
#[test]
fn a_name_or_number_the_image_has_is_refused_and_no_other_in_every_combination() {
    let base = debian();
    let names: Vec<String> = base
        .users()
        .map(|user| user.name.to_owned())
        .chain(base.groups().map(|group| group.name.to_owned()))
        .chain(["kea".to_owned()])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let numbers: BTreeSet<u32> = base
        .users()
        .map(|user| user.uid)
        .chain(base.groups().map(|group| group.gid))
        .chain([345])
        .collect();
    let identifiers: Vec<Identifier> = [Identifier::Allocated]
        .into_iter()
        .chain(numbers.iter().map(|number| Identifier::Fixed(*number)))
        .collect();
    let made = |name: &str| base.user(name).is_some() || base.group(name).is_some();
    let mut cases = 0;
    for name in &names {
        for identifier in &identifiers {
            let fixed_at = |taken: &dyn Fn(u32) -> bool| match identifier {
                Identifier::Fixed(number) => taken(*number),
                Identifier::Allocated => false,
            };
            let mut contributed = service(name);
            contributed.uid = *identifier;
            let account_refused =
                made(name) || fixed_at(&|number| base.users().any(|user| user.uid == number));
            assert_eq!(
                allocate(&base, &Kept::default(), &[contributed], &[]).is_err(),
                account_refused,
                "account {name} at {identifier:?}"
            );
            let contributed = Group {
                name: valid_name(name),
                gid: *identifier,
            };
            let group_refused = made(name) || fixed_at(&|number| base.group_of(number).is_some());
            assert_eq!(
                allocate(&base, &Kept::default(), &[], &[contributed]).is_err(),
                group_refused,
                "group {name} at {identifier:?}"
            );
            cases += 2;
        }
    }
    // Nine names by nine identifiers, each as an account and as a group.
    assert_eq!(cases, 9 * 9 * 2);
}

/// The owner of the accounts carrying `kept`.
fn owner_keeping(kept: &Kept) -> Owns {
    accounts_owner::owner(kept).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The owner of the accounts, the lock list keeping nothing yet.
fn owns() -> Owns {
    owner_keeping(&Kept::default())
}

/// The owner's parameters keeping `lines` under `kept`.
fn keeping_lines(lines: Vec<Structured>) -> Structured {
    structured_of(Form::Map(BTreeMap::from([(
        line("kept"),
        structured_of(Form::List(lines)),
    )])))
}

/// The structured text `text` is.
fn text_of(text: &str) -> Structured {
    structured_of(Form::Text(line(text)))
}

/// Verifies: REQ-RESOURCE-56, REQ-RESOURCE-60. Technique: partition.
/// Oracle: specification.
///
/// The owner carries what the lock list keeps, a line an identifier --
/// every account's, then every group's, each in the order of the names --
/// and reads it back; a lock list moving a number moves the owner, and so
/// its key. Parameters that hold no list of lines, a line that is none and
/// one number kept for two names are refused.
#[test]
fn the_owner_carries_what_the_lock_list_keeps_and_refuses_what_is_none() {
    let kept = keep_group(
        keep_account(Kept::default(), "kea", Identifiers { uid: 500, gid: 501 }),
        "readers",
        400,
    );
    assert_eq!(kept.lines(), ["account kea 500 501", "group readers 400"]);
    let carrier = owner_keeping(&kept);
    assert_eq!(carrier.aggregate, Aggregate::Accounts);
    let paths: Vec<&str> = carrier.paths.iter().map(NormalPath::text).collect();
    assert_eq!(
        paths,
        ["/etc/group", "/etc/gshadow", "/etc/passwd", "/etc/shadow"]
    );
    assert_eq!(
        carrier.parameters,
        keeping_lines(vec![
            text_of("account kea 500 501"),
            text_of("group readers 400")
        ])
    );
    assert_eq!(accounts_owner::kept(&carrier), Ok(kept.clone()));
    assert_eq!(owns().parameters, keeping_lines(Vec::new()));
    assert_eq!(accounts_owner::kept(&owns()), Ok(Kept::default()));
    let moved = keep_group(
        keep_account(Kept::default(), "kea", Identifiers { uid: 500, gid: 502 }),
        "readers",
        400,
    );
    assert_ne!(owner_keeping(&moved), carrier);
    // Parameters that hold no list of lines.
    for parameters in [
        Form::List(Vec::new()),
        Form::Map(BTreeMap::new()),
        Form::Map(BTreeMap::from([(
            line("table"),
            structured_of(Form::List(Vec::new())),
        )])),
        Form::Map(BTreeMap::from([(
            line("kept"),
            structured_of(Form::Integer(1)),
        )])),
        Form::Map(BTreeMap::from([(
            line("kept"),
            structured_of(Form::List(vec![structured_of(Form::Integer(1))])),
        )])),
    ] {
        let bare = Owns {
            parameters: structured_of(parameters),
            ..carrier.clone()
        };
        assert_eq!(
            accounts_owner::kept(&bare),
            Err(Unparameterised::Parameters)
        );
    }
    // A line that is none: too few or too many words, another word first, a
    // number that is none or past a u32.
    for unread in [
        "",
        "account kea 500",
        "account kea 500 501 502",
        "group readers",
        "user kea 500 501",
        "account kea five 501",
        "account kea 500 -1",
        "account kea 500 4294967296",
        "group readers 400 ",
    ] {
        let carrying = Owns {
            parameters: keeping_lines(vec![text_of(unread)]),
            ..carrier.clone()
        };
        assert_eq!(
            accounts_owner::kept(&carrying),
            Err(Unparameterised::Kept(Unkept::Line(unread.to_owned()))),
            "{unread:?}"
        );
    }
    // One number kept for two names.
    let doubled = Owns {
        parameters: keeping_lines(vec![text_of("account a 300 300"), text_of("group g 300")]),
        ..carrier
    };
    assert_eq!(
        accounts_owner::kept(&doubled),
        Err(Unparameterised::Kept(Unkept::Doubled(Doubled {
            what: "group",
            name: valid_name("g"),
            holder: valid_name("a"),
            identifier: 300,
        })))
    );
    assert_eq!(
        atomos_error::said(&Unparameterised::Parameters),
        "the accounts' owner's parameters are no list of the identifiers the lock list keeps"
    );
    assert_eq!(
        atomos_error::said(&Unparameterised::Kept(Unkept::Line("x".to_owned()))),
        "the accounts' owner's parameters keep no identifiers: \"x\" is no identifier the lock \
         list keeps: `account <name> <uid> <gid>` or `group <name> <gid>`"
    );
}

/// Verifies: REQ-RESOURCE-59, REQ-RESOURCE-86. Technique: scenario. Oracle:
/// specification.
///
/// The base is the tree's, read at realisation, not known when the plan is
/// made: the owner claims the aggregate and its four paths alone, no
/// account or group of the base, and reads each of the four databases
/// beside the contributions -- no build date, since nothing it writes is
/// dated. A contribution of an account the image has claims its object
/// unmet at plan, and is refused at realisation as one the image has.
#[test]
fn the_owner_reads_the_four_databases_and_claims_no_account_of_the_base() {
    let footprint = Resource::Owns(owns()).footprint();
    let databases: Vec<NormalPath> = tables::FILES.into_iter().map(path).collect();
    let claims: BTreeSet<Claim> = [Object::Aggregate(Aggregate::Accounts)]
        .into_iter()
        .chain(databases.iter().cloned().map(Object::Path))
        .map(Claim::Exclusive)
        .collect();
    assert_eq!(footprint.claims, claims);
    let reads: BTreeSet<Read> = [Read::Contributions(Aggregate::Accounts)]
        .into_iter()
        .chain(databases.into_iter().map(Read::Path))
        .collect();
    assert_eq!(footprint.reads, reads);
    let root = Resource::Account(service("root"));
    assert!(root.footprint().claims.contains(&Claim::Contributes {
        to: Aggregate::Accounts,
        at: Object::Account(valid_name("root")),
    }));
    let mut machine = Machine::of(Vec::new());
    machine.resources.push(root);
    assert_eq!(
        unmet_by(&mut machine),
        atomos_error::said(&Unallocated::Made {
            name: valid_name("root"),
            identifier: 0,
        })
    );
}

/// A composition as a realiser reads it: the contributions to the
/// accounts, the four databases its tree holds, and the identifiers one
/// allocation gave around them.
struct Machine {
    /// The accounts' owner the composer realises.
    owns: Owns,
    /// The machine's resources, the accounts' owner among them: its
    /// catalogue.
    resources: Vec<Resource>,
    /// What a view hands beside the contributions its catalogue makes: what
    /// a faulty one would.
    handed: Vec<Resource>,
    /// What the tree holds, by path.
    files: BTreeMap<NormalPath, Entry>,
    /// The identifiers every account's realiser reads.
    allocation: Allocation,
}

/// A database of the tree: `text`, `mode`, root's and the group `gid`'s.
fn database(text: &[u8], bits: u16, gid: u32) -> Entry {
    Entry {
        body: Body::File(text.to_vec()),
        mode: bits_mode(bits),
        uid: 0,
        gid,
    }
}

/// Debian's base as a tree holds it: `/etc/passwd` and `/etc/group` every
/// account's to read, the shadow files root's and `shadow`'s, `0640`.
fn base_files() -> BTreeMap<NormalPath, Entry> {
    BTreeMap::from([
        (path(PASSWD), database(BASE_PASSWD.as_bytes(), 0o644, 0)),
        (path(GROUP), database(BASE_GROUP.as_bytes(), 0o644, 0)),
        (
            path(SHADOW),
            database(BASE_SHADOW.as_bytes(), 0o640, SHADOW_GID),
        ),
        (
            path(GSHADOW),
            database(BASE_GSHADOW.as_bytes(), 0o640, SHADOW_GID),
        ),
    ])
}

impl Machine {
    /// `contributions` on Debian's base, the lock list keeping nothing yet.
    fn of(contributions: Vec<Resource>) -> Self {
        Self::on(base_files(), &Kept::default(), contributions)
    }

    /// `contributions` on a tree holding `files`, the lock list keeping
    /// `kept`.
    fn on(files: BTreeMap<NormalPath, Entry>, kept: &Kept, contributions: Vec<Resource>) -> Self {
        let text = |at: &str| match files.get(&path(at)) {
            None => String::new(),
            Some(Entry {
                body: Body::File(bytes),
                ..
            }) => String::from_utf8(bytes.clone()).expect("a database is text"),
            Some(other) => panic!("{at}: {other:?}"),
        };
        let base = Tables::read(&text(PASSWD), &text(GROUP), &text(SHADOW), &text(GSHADOW))
            .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)));
        let accounts: Vec<&Account> = contributions
            .iter()
            .filter_map(|resource| match resource {
                Resource::Account(account) => Some(account),
                _ => None,
            })
            .collect();
        let groups: Vec<&Group> = contributions
            .iter()
            .filter_map(|resource| match resource {
                Resource::Group(group) => Some(group),
                _ => None,
            })
            .collect();
        let allocation = allocate(&base, kept, accounts, groups)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let owns = owner_keeping(kept);
        let mut resources = vec![Resource::Owns(owns.clone())];
        resources.extend(contributions);
        Self {
            owns,
            resources,
            handed: Vec::new(),
            files,
            allocation,
        }
    }

    /// The composer's realisation of its owner.
    fn composed(&mut self) -> Result<Realised, Refusal> {
        let owner = Resource::Owns(self.owns.clone());
        Realisers::built().realise(&owner, self)
    }
}

impl View for Machine {
    fn account(&mut self, name: &Name) -> Option<Identifiers> {
        self.allocation.accounts.get(name).copied()
    }

    fn group(&mut self, name: &Name) -> Option<u32> {
        self.allocation.groups.get(name).copied()
    }

    /// No realiser of the accounts asks a digest: the composer reads each
    /// database whole ([`View::entry`]).
    fn path(&mut self, _path: &NormalPath) -> Option<[u8; 32]> {
        None
    }

    fn entry(&mut self, path: &NormalPath) -> Option<Entry> {
        self.files.get(path).cloned()
    }

    fn listing(&mut self, _path: &NormalPath) -> Option<Vec<String>> {
        None
    }

    fn absent(&mut self, path: &NormalPath) -> bool {
        !self.files.contains_key(path)
    }

    fn project(&mut self, _path: &ProjectPath) -> Option<Vec<u8>> {
        None
    }

    /// Every resource whose footprint contributes to `aggregate` -- read
    /// from the footprints, as the executor reads them -- and what the view
    /// hands beside.
    fn contributions(&mut self, aggregate: &Aggregate) -> Vec<Resource> {
        self.resources
            .iter()
            .filter(|resource| {
                resource
                    .footprint()
                    .claims
                    .iter()
                    .any(|claim| matches!(claim, Claim::Contributes { to, .. } if to == aggregate))
            })
            .chain(&self.handed)
            .cloned()
            .collect()
    }

    fn pin(&mut self, _download: &Name) -> Option<[u8; 32]> {
        None
    }

    fn download(&mut self, _download: &Name) -> Option<Vec<u8>> {
        None
    }

    /// No realiser of the accounts reads the build's date.
    fn source_date(&mut self) -> u64 {
        0
    }
}

/// A project's contributions: a service in a group the base has, a person
/// with a home and a shell, in a contributed group, and that group.
fn office() -> Vec<Resource> {
    let mut kea = service("kea");
    kea.groups = BTreeSet::from([valid_name("video")]);
    let mut alice = account("alice", Class::Person);
    alice.shell = path("/usr/bin/bash");
    alice.home = Some(path("/home/alice"));
    alice.groups = BTreeSet::from([valid_name("readers")]);
    vec![
        Resource::Account(kea),
        Resource::Account(alice),
        Resource::Group(group("readers")),
    ]
}

/// The text of the file at `at` of `patch`.
fn file_text(patch: &Patch, at: &str) -> String {
    match patch.entries().get(&path(at)) {
        Some(Entry {
            body: Body::File(bytes),
            ..
        }) => String::from_utf8(bytes.clone())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        other => panic!("{at}: {other:?}"),
    }
}

/// Each entry of `patch`: its path, mode and owner.
fn modes_written(patch: &Patch) -> Vec<(&str, u16, u32, u32)> {
    patch
        .entries()
        .iter()
        .map(|(at, entry)| (at.text(), entry.mode.bits(), entry.uid, entry.gid))
        .collect()
}

/// Verifies: REQ-RESOURCE-59, REQ-RESOURCE-86. Technique: scenario.
/// Oracle: specification (passwd(5), group(5), shadow(5), gshadow(5)).
///
/// The four databases are what the tree holds, byte for byte, then each
/// contributed group, then each account with a group of its own, each in
/// the order of the names, with the identifiers the owner gave: its comment
/// its name, a home of its own or `/nonexistent`, no password -- `!` and no
/// ageing in shadow(5), `!` in gshadow(5) -- and every membership joined in
/// both halves of its group, the base's and a contributed one. Each file
/// keeps the mode and owner the tree gave it -- the shadow files root's and
/// `shadow`'s -- and the realisation read the contributions and the four
/// databases, nothing else.
#[test]
fn the_four_databases_are_the_base_byte_for_byte_and_every_contribution_after_it() {
    let mut world = Machine::of(office());
    let ids = |text: &str| world.allocation.accounts[&valid_name(text)];
    let (kea, alice) = (ids("kea"), ids("alice"));
    let readers = world.allocation.groups[&valid_name("readers")];
    let realised = world
        .composed()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let patch = &realised.patch;
    assert_eq!(
        file_text(patch, PASSWD),
        format!(
            "{BASE_PASSWD}alice:x:{}:{}:alice:/home/alice:/usr/bin/bash\n\
             kea:x:{}:{}:kea:/nonexistent:/usr/sbin/nologin\n",
            alice.uid, alice.gid, kea.uid, kea.gid
        )
    );
    assert_eq!(
        file_text(patch, GROUP),
        format!(
            "root:x:0:\ndaemon:x:1:\nshadow:x:42:\nvideo:x:44:kea\nusers:x:100:\n\
             nogroup:x:65534:\nmessagebus:x:101:\nreaders:x:{readers}:alice\nalice:x:{}:\n\
             kea:x:{}:\n",
            alice.gid, kea.gid
        )
    );
    assert_eq!(
        file_text(patch, SHADOW),
        format!("{BASE_SHADOW}alice:!:::::::\nkea:!:::::::\n")
    );
    assert_eq!(
        file_text(patch, GSHADOW),
        "root:*::\ndaemon:*::\nshadow:*::\nvideo:*::kea\nusers:*::\nnogroup:*::\nmessagebus:!::\n\
         readers:!::alice\nalice:!::\nkea:!::\n"
    );
    assert_eq!(
        modes_written(patch),
        [
            ("/etc/group", 0o644, 0, 0),
            ("/etc/gshadow", 0o640, 0, SHADOW_GID),
            ("/etc/passwd", 0o644, 0, 0),
            ("/etc/shadow", 0o640, 0, SHADOW_GID),
        ]
    );
    let reads: BTreeSet<Read> = [Read::Contributions(Aggregate::Accounts)]
        .into_iter()
        .chain(tables::FILES.into_iter().map(|at| Read::Path(path(at))))
        .collect();
    assert_eq!(realised.reads, reads);
    // An account the lock list keeps with its own group at another number
    // than its user's: its group at its own number, the owner carrying it.
    let kept = keep_account(Kept::default(), "kea", Identifiers { uid: 500, gid: 501 });
    let mut apart = Machine::on(base_files(), &kept, vec![Resource::Account(service("kea"))]);
    let patch = apart
        .composed()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .patch;
    assert_eq!(
        file_text(&patch, PASSWD),
        format!("{BASE_PASSWD}kea:x:500:501:kea:/nonexistent:/usr/sbin/nologin\n")
    );
    assert_eq!(
        file_text(&patch, GROUP),
        format!("{BASE_GROUP}kea:x:501:\n")
    );
}

/// Verifies: REQ-RESOURCE-59. Technique: partition (each database there or
/// not). Oracle: specification (Debian's modes of the four files).
///
/// A database the tree has not got is written from nothing, root's: the
/// accounts and groups every account's to read, `0644`, the shadow files
/// root's and its group's alone, `0640`; a membership joins the half a
/// group has, and a group with no line of gshadow(5) gets none.
#[test]
fn a_database_the_tree_has_not_is_made_root_s_with_its_mode() {
    let files: BTreeMap<NormalPath, Entry> = base_files()
        .into_iter()
        .filter(|(at, _)| [PASSWD, GROUP].contains(&at.text()))
        .collect();
    let mut world = Machine::on(files, &Kept::default(), office());
    let patch = world
        .composed()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .patch;
    assert_eq!(
        modes_written(&patch),
        [
            ("/etc/group", 0o644, 0, 0),
            ("/etc/gshadow", 0o640, 0, 0),
            ("/etc/passwd", 0o644, 0, 0),
            ("/etc/shadow", 0o640, 0, 0),
        ]
    );
    assert_eq!(file_text(&patch, SHADOW), "alice:!:::::::\nkea:!:::::::\n");
    assert_eq!(
        file_text(&patch, GSHADOW),
        "readers:!::alice\nalice:!::\nkea:!::\n"
    );
    assert!(file_text(&patch, GROUP).contains("\nvideo:x:44:kea\n"));
    // A tree with no database at all: the contributions alone.
    let mut bare = Machine::on(
        BTreeMap::new(),
        &Kept::default(),
        vec![Resource::Account(service("kea"))],
    );
    let kea = bare.allocation.accounts[&valid_name("kea")];
    let patch = bare
        .composed()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .patch;
    let texts: Vec<String> = tables::FILES
        .into_iter()
        .map(|at| file_text(&patch, at))
        .collect();
    assert_eq!(
        texts,
        [
            format!(
                "kea:x:{}:{}:kea:/nonexistent:/usr/sbin/nologin\n",
                kea.uid, kea.gid
            ),
            format!("kea:x:{}:\n", kea.gid),
            "kea:!:::::::\n".to_owned(),
            "kea:!::\n".to_owned(),
        ]
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-RESOURCE-59. Technique: metamorphic. Oracle: relation.
    ///
    /// The contributions in any order give the same four files.
    #[test]
    fn the_contributions_in_any_order_give_the_same_databases(
        (contributed, order) in contributions().prop_flat_map(|(accounts, groups)| {
            let mut contributed: Vec<Resource> = office();
            // Office's own names stay its own.
            contributed.extend(
                accounts
                    .into_iter()
                    .filter(|account| !["alice", "kea"].contains(&account.name.text()))
                    .map(Resource::Account),
            );
            contributed.extend(groups.into_iter().map(Resource::Group));
            (Just(contributed.clone()), Just(contributed).prop_shuffle())
        }),
    ) {
        let shuffled = Machine::of(order).composed().map(|realised| realised.patch);
        let sorted = Machine::of(contributed).composed().map(|realised| realised.patch);
        prop_assert!(shuffled.is_ok(), "{:?}", shuffled);
        prop_assert_eq!(shuffled, sorted);
    }
}

/// Why the composer refuses `machine`'s owner.
fn unmet_by(machine: &mut Machine) -> String {
    match machine.composed() {
        Err(Refusal::Unmet(why)) => why,
        other => panic!("{other:?}"),
    }
}

/// Verifies: REQ-RESOURCE-59, REQ-RESOURCE-86. Technique: partition.
/// Oracle: specification.
///
/// What the composer refuses: an owner of other files, or whose parameters
/// keep no identifiers; a contribution of another kind, another owner among
/// them; a name the image has; a membership of a group nobody has; a
/// database that is no file, no text, or holds a line that is no entry; an
/// aggregate with no composer.
#[test]
fn what_makes_no_one_set_of_accounts_is_refused_saying_why() {
    let mut elsewhere = Machine::of(office());
    elsewhere.owns.paths = BTreeSet::from([path(PASSWD)]);
    assert!(unmet_by(&mut elsewhere).contains("and these alone"));
    let mut bare = Machine::of(office());
    bare.owns.parameters = structured_of(Form::Map(BTreeMap::new()));
    assert_eq!(
        unmet_by(&mut bare),
        "the accounts' owner's parameters are no list of the identifiers the lock list keeps"
    );
    let mut unread = Machine::of(office());
    unread.owns.parameters = keeping_lines(vec![text_of("account kea")]);
    assert_eq!(
        unmet_by(&mut unread),
        "the accounts' owner's parameters keep no identifiers: \"account kea\" is no identifier \
         the lock list keeps: `account <name> <uid> <gid>` or `group <name> <gid>`"
    );
    let mut other = Machine::of(office());
    let sysctl = Resource::read("(sysctl kernel.sysrq 0)")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    other.handed.push(sysctl);
    assert_eq!(
        unmet_by(&mut other),
        "(sysctl kernel.sysrq 0) is no contribution to the accounts"
    );
    // Another owner of the accounts, handed as a contribution, is none: the
    // owner passes over itself alone.
    let mut second = Machine::of(office());
    let another = owner_keeping(&keep_account(
        Kept::default(),
        "kea",
        Identifiers { uid: 500, gid: 500 },
    ));
    second.handed.push(Resource::Owns(another.clone()));
    assert_eq!(
        unmet_by(&mut second),
        format!(
            "{} is no contribution to the accounts",
            Resource::Owns(another).canonical()
        )
    );
    // A name a package's maintainer script made already.
    let mut packaged = Machine::of(office());
    packaged
        .resources
        .push(Resource::Account(service("messagebus")));
    assert_eq!(
        unmet_by(&mut packaged),
        "the image already has an account or a group called messagebus, with id 100: two of one \
         name are the same only by coincidence, so a module needs the one there rather than \
         making it again"
    );
    // A membership of a group neither the image nor a contribution has.
    let mut joining = service("kea");
    joining.groups = BTreeSet::from([valid_name("nowhere")]);
    assert_eq!(
        unmet_by(&mut Machine::of(vec![Resource::Account(joining)])),
        "kea joins nowhere, and there is no such group"
    );
    // Databases the composer cannot add to: no file, no text, a line that
    // is no entry, a line of gshadow(5) without its four fields.
    let directory = Entry {
        body: Body::Directory,
        mode: bits_mode(0o755),
        uid: 0,
        gid: 0,
    };
    for (at, entry, says) in [
        (
            GROUP,
            directory,
            "/etc/group is no file, and an account database is one",
        ),
        (
            SHADOW,
            database(&[0xff, 0xfe, b'\n'], 0o640, SHADOW_GID),
            "/etc/shadow is no text, and an account database is one",
        ),
        (
            PASSWD,
            database(b"root:x:0:0:root:/root:/bin/bash\nbroken\n", 0o644, 0),
            "/etc/passwd: its line 2 is no entry",
        ),
        (
            GSHADOW,
            database(b"root:*::\nvideo:*:\n", 0o640, SHADOW_GID),
            "/etc/gshadow: its line 2 has 3 fields, and an entry of gshadow(5) has four \
             separated by colons",
        ),
    ] {
        let mut broken = Machine::of(office());
        broken.files.insert(path(at), entry);
        let why = unmet_by(&mut broken);
        assert!(why.starts_with(says), "{at}: {why}");
    }
    let mut firewall = Machine::of(Vec::new());
    firewall.owns.aggregate = Aggregate::Firewall;
    assert_eq!(
        unmet_by(&mut firewall),
        "the aggregate firewall has no composer among the realisers"
    );
}

/// Verifies: REQ-RESOURCE-59. Technique: partition. Oracle: specification.
///
/// An account with a home of its own makes it, `0700` and its own; one
/// without, and a group, make nothing beside the composer's databases.
/// That each realiser makes its own kind alone is the registry's, which
/// hands it nothing else (`realisers`' own tests).
#[test]
fn an_account_s_home_is_its_own_and_nothing_else_is_made_beside_the_databases() {
    let mut world = Machine::of(office());
    let alice = world.allocation.accounts[&valid_name("alice")];
    let realisers = Realisers::built();
    let realised = |world: &mut Machine, resource: &Resource| {
        realisers
            .realise(resource, world)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .patch
    };
    let home = realised(&mut world, &office()[1]);
    assert_eq!(
        home.entries().get(&path("/home/alice")),
        Some(&Entry {
            body: Body::Directory,
            mode: bits_mode(HOME),
            uid: alice.uid,
            gid: alice.gid,
        })
    );
    assert_eq!(home.entries().len(), 1);
    assert_eq!(realised(&mut world, &office()[0]), Patch::new());
    assert_eq!(realised(&mut world, &office()[2]), Patch::new());
    let mut nobody = Machine::of(Vec::new());
    assert_eq!(
        realisers.realise(&office()[1], &mut nobody),
        Err(Refusal::Unmet(
            "the accounts' owner gave alice no identifiers".to_owned()
        ))
    );
}

/// A file of root's whose one line names the user identifier of `whose`.
fn naming(whose: &Name) -> Resource {
    Resource::File(File {
        path: path(&format!("/etc/atomos/{whose}")),
        content: Content::Lines(vec![Value(vec![Piece::Uid(whose.clone())])]),
        mode: bits_mode(0o644),
        owner: Owner {
            user: valid_name("root"),
            group: valid_name("root"),
        },
        replaces: false,
    })
}

/// What enters a resource's key of the accounts: each account it reads,
/// with the identifiers `allocation` gave it.
fn keyed(resource: &Resource, allocation: &Allocation) -> BTreeMap<Name, Option<Identifiers>> {
    resource
        .footprint()
        .reads
        .iter()
        .filter_map(|read| match read {
            Read::Object(Object::Account(account)) => {
                Some((account.clone(), allocation.accounts.get(account).copied()))
            }
            _ => None,
        })
        .collect()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-RESOURCE-61. Technique: property. Oracle: invariant.
    ///
    /// Decision 0275 point 2: a resource that names an account's identifier
    /// reads that account alone, so that an account added elsewhere -- with
    /// the lock list, which keeps every number -- changes the key of no
    /// resource that names another: only of those that name it.
    #[test]
    fn an_account_added_changes_the_key_only_of_what_names_it(
        (accounts, _) in contributions(),
        added in "b[a-z0-9]{0,6}",
    ) {
        let before = allocated(&accounts, &[], &Kept::default());
        let mut all = accounts.clone();
        all.push(service(&added));
        let after = allocated(&all, &[], &before.kept);
        for account in &all {
            let resource = naming(&account.name);
            let reads = keyed(&resource, &after);
            prop_assert_eq!(reads.keys().collect::<Vec<_>>(), vec![&account.name]);
            let changed = keyed(&resource, &before) != reads;
            prop_assert_eq!(changed, account.name.text() == added);
        }
    }
}
