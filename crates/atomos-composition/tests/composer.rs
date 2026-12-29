// SPDX-License-Identifier: Apache-2.0

//! The accounts' aggregate (roadmap M3.140): the identifiers its owner
//! gives, each kept once given (F-B (a)); the base's fixed table as a
//! claimant of its own; the composer that writes the four account
//! databases; and an account's identifiers read by the resources that name
//! it and no other.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_accounts::sysusers;
use atomos_composition::accounts_owner::{self as composer, HOME, Untabled};
use atomos_composition::identifiers::{
    self, Allocation, Displaced, Doubled, GROUPS, Kept, Unallocated, allocate,
};
use atomos_composition::realise::{Body, Entry, Identifiers, Patch, Refusal, View};
use atomos_composition::realisers::Realisers;
use atomos_composition::resource::{
    Account, Class, Content, File, Form, Group, Identifier, Mode, Owner, Owns, Piece, Structured,
    Value,
};
use atomos_composition::{Claim, Read, Resource};
use atomos_objects::{Aggregate, Name, NormalPath, Object, ProjectPath};
use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof, proptest};

use common::{line, path, structured_of, valid_name};

/// A base's table as systemd's `basic.conf` begins it: root, nobody, two
/// groups in the range of services' -- `users` at its very start -- and a
/// membership.
const TABLE: &str = "# The superuser\n\
                     g root    0       -            -\n\
                     u root    0:0     \"Super User\" /root\n\
                     g nobody 65534 - -\n\
                     u! nobody\t65534:65534 \"Kernel Overflow User\" -\n\
                     g video   44 - -\n\
                     g users   100 - -\n\
                     m nobody video\n";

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

/// The accounts the owner's table makes.
fn fixed() -> sysusers::Accounts {
    composer::table(&owns())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .1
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

fn allocated(accounts: &[Account], groups: &[Group], kept: &Kept) -> Allocation {
    allocate(&owns(), kept, accounts, groups)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

fn refusal(accounts: &[Account], groups: &[Group], kept: &Kept) -> Unallocated {
    match allocate(&owns(), kept, accounts, groups) {
        Ok(allocation) => panic!("allocated {allocation:?}"),
        Err(error) => error,
    }
}

/// Two service names Q-125 leads to one identifier, the first of the two
/// in the order of names: the pair whose second is moved by the first's
/// arrival where no lock list keeps it.
fn colliding() -> (String, String) {
    let mut seen: BTreeMap<u32, String> = BTreeMap::new();
    for index in 0..10_000 {
        let candidate = format!("svc{index}");
        let id = identifiers::derived(&candidate, &Class::System.range());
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
/// The measured defect of Q-125 alone (the primitivesplan study §2.9): an
/// account that sorts before an existing one and whose name leads to the
/// existing one's number takes it, and the existing one moves -- kept here
/// as the record of why the lock list keeps identifiers. With the lock
/// list, the existing one stays and the newcomer takes the next free.
#[test]
fn without_the_lock_list_a_newcomer_moves_an_account_and_with_it_none_moves() {
    let (first, second) = colliding();
    let own = identifiers::derived(&second, &Class::System.range());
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
    let readers = identifiers::derived("readers", &GROUPS);
    let held = keep_account(
        Kept::default(),
        "other",
        Identifiers {
            uid: readers,
            gid: readers,
        },
    );
    let moved = allocated(&[], &[group("readers")], &held);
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

/// The names of a project's accounts and groups: up to sixty services and
/// people, and up to ten groups, their names apart.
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
/// number, none of them the table's, and each account's in its range.
fn sound(allocation: &Allocation, accounts: &[Account]) -> bool {
    let table = fixed();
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
            .any(|uid| table.users().any(|(_, its, _)| its == *uid))
        && !gids
            .iter()
            .any(|gid| table.groups().any(|(_, its)| its == *gid))
        && accounts.iter().all(|account| {
            account
                .class
                .range()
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
    /// moves; every identifier is another's nowhere, the table's never.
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
}

/// Verifies: REQ-RESOURCE-56. Technique: partition. Oracle: specification.
///
/// Each class of where an identifier comes from: kept by the lock list,
/// derived from the name, the next free one after a number the table has,
/// fixed by the contribution; and an account's own group at its number, or
/// the next free one where a group has that number.
#[test]
fn an_identifier_is_the_kept_one_then_the_derived_one_then_the_next_free() {
    let range = Class::System.range();
    let derived = |text: &str| identifiers::derived(text, &range);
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
    assert_eq!(moved.uid, if kea == 999 { 100 } else { kea + 1 });
    // A group that has the account's number gives its own group the next.
    let numbered = keep_group(Kept::default(), "readers", kea);
    assert_eq!(
        allocated(&[service("kea")], &[], &numbered).accounts[&valid_name("kea")],
        Identifiers {
            uid: kea,
            gid: if kea == 999 { 100 } else { kea + 1 }
        }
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
/// 59999 for people; a probe past a range's end goes round to its start;
/// the table's `users` at 100 is no account's own group; a full range is
/// an error naming the range.
#[test]
fn the_ranges_are_inclusive_and_a_full_one_is_refused_naming_it() {
    assert_eq!(Class::System.range(), 100..=999);
    assert_eq!(Class::Person.range(), 1000..=59_999);
    assert_eq!(GROUPS, 100..=999);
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
    // Everything but 100 taken: the one left is the range's start, which
    // a probe from anywhere reaches round the end; `users` has 100 as a
    // group, so the account's own group takes the next free one -- none.
    let start = keeping(101..=999, "x");
    match refusal(&[service("kea")], &[], &start) {
        Unallocated::Full {
            what,
            range,
            name: whose,
        } => {
            assert_eq!(
                (what, range, whose),
                ("group", 100..=999, valid_name("kea"))
            );
        }
        other => panic!("{other}"),
    }
    // Everything but 999 taken: the one left is the range's end.
    let end = keeping(100..=998, "x");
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
    let full = keeping(100..=999, "x");
    let error = refusal(&[service("kea")], &[], &full);
    assert_eq!(
        error.to_string(),
        "every user identifier from 100 to 999 is taken, so kea gets none: the project's lock \
         list keeps a removed account's identifier until its line is dropped"
    );
    let error = refusal(&[], &[group("readers")], &full);
    assert!(
        error
            .to_string()
            .starts_with("every group identifier from 100 to 999 is taken, so readers"),
        "{}",
        atomos_error::said(&error)
    );
}

/// Verifies: REQ-RESOURCE-58. Technique: partition. Oracle: specification.
///
/// What cannot be given: a name the base's table makes, as an account or a
/// group; a name contributed as both; a fixed number the table, another
/// contribution or the lock list for another has; a fixed number other than
/// the one the lock list keeps; two lines of the lock list at one number.
#[test]
fn what_the_table_or_another_holds_is_refused_naming_both() {
    let none = Kept::default();
    assert_eq!(
        refusal(&[service("root")], &[], &none),
        Unallocated::Made {
            name: valid_name("root"),
            identifier: 0
        }
    );
    assert_eq!(
        refusal(&[service("video")], &[], &none),
        Unallocated::Made {
            name: valid_name("video"),
            identifier: 44
        }
    );
    assert_eq!(
        refusal(&[], &[group("users")], &none).to_string(),
        "users is made by the base's fixed table, at 100: a module needs it rather than making \
         it again"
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
        "admin is to have the user identifier 0, which root of the base's fixed table has"
    );
    let at_video = Group {
        name: valid_name("watchers"),
        gid: Identifier::Fixed(44),
    };
    assert!(matches!(
        refusal(&[], &[at_video], &none),
        Unallocated::Taken {
            what: "group",
            identifier: 44,
            ..
        }
    ));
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
            allocate(&owns(), &none, &[pinned], &[]).is_ok(),
            admitted,
            "{reserved}"
        );
        assert_eq!(
            allocate(&owns(), &none, &[], &[fixed_group]).is_ok(),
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

/// Verifies: REQ-RESOURCE-58. Technique: partition. Oracle: specification.
///
/// A contribution made twice alike is one, a name made twice differently is
/// refused; the owner's table is the one read; and a fixed number outside
/// its class's range keeps its own group where it can and takes the range's
/// first free where it cannot.
#[test]
fn a_contribution_twice_is_one_or_refused_and_the_owner_s_table_is_read() {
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
    // The owner's table, read: one that holds none is refused.
    let bare = Owns {
        parameters: structured_of(Form::Map(BTreeMap::new())),
        ..owns()
    };
    assert_eq!(
        allocate(&bare, &none, &[], &[]),
        Err(Unallocated::Table(Untabled::Parameters))
    );
    assert_eq!(
        atomos_error::said(&Unallocated::Table(Untabled::Parameters)),
        "the accounts' owner carries no table to give identifiers around: the accounts' owner's \
         parameters are no table of declarations"
    );
    // A number fixed below the range: its own group where free, else the
    // range's first free one -- 100 is the table's `users`.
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
        Identifiers { uid: 50, gid: 101 }
    );
}

/// Verifies: REQ-RESOURCE-58. Technique: combinatorial (exhaustive).
/// Oracle: specification.
///
/// Every contribution of each kind, each name -- one of every name the
/// table makes, and one it does not -- and each identifier -- given, or
/// fixed at every number the table has and at one it does not -- is
/// refused exactly where it claims a name or a number of the table's: an
/// account where its name is the table's or its user identifier is, a
/// group where its name or its group identifier is.
#[test]
fn a_claim_of_the_table_s_is_refused_and_no_other_in_every_combination() {
    let table = fixed();
    let names: Vec<String> = table
        .users()
        .map(|(name, _, _)| name.to_owned())
        .chain(table.groups().map(|(name, _)| name.to_owned()))
        .chain(["kea".to_owned()])
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let numbers: BTreeSet<u32> = table
        .users()
        .map(|(_, uid, _)| uid)
        .chain(table.groups().map(|(_, gid)| gid))
        .chain([345])
        .collect();
    let identifiers: Vec<Identifier> = [Identifier::Allocated]
        .into_iter()
        .chain(numbers.iter().map(|number| Identifier::Fixed(*number)))
        .collect();
    let made = |name: &str| table.uid(name).is_some() || table.gid(name).is_some();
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
                made(name) || fixed_at(&|number| table.users().any(|(_, uid, _)| uid == number));
            assert_eq!(
                allocate(&owns(), &Kept::default(), &[contributed], &[]).is_err(),
                account_refused,
                "account {name} at {identifier:?}"
            );
            let contributed = Group {
                name: valid_name(name),
                gid: *identifier,
            };
            let group_refused =
                made(name) || fixed_at(&|number| table.groups().any(|(_, gid)| gid == number));
            assert_eq!(
                allocate(&owns(), &Kept::default(), &[], &[contributed]).is_err(),
                group_refused,
                "group {name} at {identifier:?}"
            );
            cases += 2;
        }
    }
    // Five names by six identifiers, each as an account and as a group.
    assert_eq!(cases, 5 * 6 * 2);
}

/// The owner of the accounts with [`TABLE`].
fn owns() -> Owns {
    composer::owner(TABLE).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: REQ-RESOURCE-58. Technique: combinatorial. Oracle:
/// specification.
///
/// The base's table is a claimant of its own: the owner claims, at the
/// accounts' aggregate, each of its accounts and groups with their
/// identifiers and each membership; and a contribution of an account named
/// `root`, of an account at uid 0, of a group at a gid the table has,
/// claims the very object the owner does, so the two claims meet.
#[test]
fn the_base_s_table_is_a_claimant_whose_objects_a_contribution_meets() {
    let footprint = Resource::Owns(owns()).footprint();
    let at = |object: Object| Claim::Contributes {
        to: Aggregate::Accounts,
        at: object,
    };
    for object in [
        Object::Account(valid_name("root")),
        Object::Uid(0),
        Object::Account(valid_name("nobody")),
        Object::Uid(65_534),
        Object::Group(valid_name("video")),
        Object::Gid(44),
        Object::Gid(100),
        Object::Member {
            group: valid_name("video"),
            account: valid_name("nobody"),
        },
    ] {
        assert!(footprint.claims.contains(&at(object.clone())), "{object}");
    }
    assert!(footprint.reads.contains(&Read::SourceDate));
    let root = service("root");
    let mut superuser = service("admin");
    superuser.uid = Identifier::Fixed(0);
    let at_users = Group {
        name: valid_name("staff"),
        gid: Identifier::Fixed(100),
    };
    for (contribution, object) in [
        (Resource::Account(root), Object::Account(valid_name("root"))),
        (Resource::Account(superuser), Object::Uid(0)),
        (Resource::Group(at_users), Object::Gid(100)),
    ] {
        assert!(
            contribution
                .footprint()
                .claims
                .contains(&at(object.clone())),
            "{object}"
        );
        assert!(footprint.claims.contains(&at(object.clone())), "{object}");
    }
    // Parameters that hold no table claim nothing of the aggregate: their
    // composer refuses them.
    let bare = Owns {
        parameters: structured_of(Form::Map(BTreeMap::new())),
        ..owns()
    };
    assert!(
        Resource::Owns(bare)
            .footprint()
            .claims
            .iter()
            .all(|claim| matches!(claim, Claim::Exclusive(_)))
    );
}

/// Verifies: REQ-RESOURCE-58. Technique: partition. Oracle: specification.
///
/// The owner carries the table's declarations, a tab as a blank, comments
/// and empty lines left out, and reads them back; a table that does not
/// read or resolve, and parameters that hold none, are refused.
#[test]
fn the_owner_carries_the_table_s_declarations_and_refuses_what_is_none() {
    let owns = owns();
    assert_eq!(owns.aggregate, Aggregate::Accounts);
    let paths: Vec<&str> = owns.paths.iter().map(NormalPath::text).collect();
    assert_eq!(
        paths,
        ["/etc/group", "/etc/gshadow", "/etc/passwd", "/etc/shadow"]
    );
    let Form::Map(entries) = owns.parameters.form() else {
        panic!("a map");
    };
    let Some(Form::List(lines)) = entries.get(&line("table")).map(Structured::form) else {
        panic!("a list");
    };
    assert_eq!(lines.len(), 7);
    assert_eq!(
        lines[3].form(),
        &Form::Text(line("u! nobody 65534:65534 \"Kernel Overflow User\" -"))
    );
    assert_eq!(
        composer::table(&owns).map(|(declarations, _)| declarations),
        Ok(sysusers::read(TABLE).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))))
    );
    assert!(matches!(composer::owner("u root"), Err(Untabled::Read(_))));
    assert!(matches!(
        composer::owner("u a 7\nu b 7\n"),
        Err(Untabled::Resolve(_))
    ));
    for parameters in [
        Form::List(Vec::new()),
        Form::Map(BTreeMap::new()),
        Form::Map(BTreeMap::from([(
            line("table"),
            structured_of(Form::Integer(1)),
        )])),
        Form::Map(BTreeMap::from([(
            line("table"),
            structured_of(Form::List(vec![structured_of(Form::Integer(1))])),
        )])),
    ] {
        let bare = Owns {
            parameters: structured_of(parameters),
            ..owns.clone()
        };
        assert_eq!(composer::table(&bare), Err(Untabled::Parameters));
    }
    let unread = Owns {
        parameters: structured_of(Form::Map(BTreeMap::from([(
            line("table"),
            structured_of(Form::List(vec![structured_of(Form::Text(line("u root")))])),
        )]))),
        ..owns.clone()
    };
    assert!(matches!(composer::table(&unread), Err(Untabled::Read(_))));
    let unresolved = Owns {
        parameters: structured_of(Form::Map(BTreeMap::from([(
            line("table"),
            structured_of(Form::List(vec![
                structured_of(Form::Text(line("u a 7"))),
                structured_of(Form::Text(line("u b 7"))),
            ])),
        )]))),
        ..owns
    };
    assert!(matches!(
        composer::table(&unresolved),
        Err(Untabled::Resolve(_))
    ));
    for (untabled, says) in [
        (Untabled::Parameters, "parameters are no table"),
        (
            Untabled::Read(sysusers::read("u root").expect_err("no id")),
            "does not read",
        ),
    ] {
        assert!(untabled.to_string().contains(says), "{says}");
    }
}

/// A composition as a realiser reads it: the contributions to the
/// accounts, their identifiers as one allocation gave them, and the
/// build's `SOURCE_DATE_EPOCH`.
struct Machine {
    /// The machine's resources, the accounts' owner among them: its
    /// catalogue.
    resources: Vec<Resource>,
    /// What a view hands beside the contributions its catalogue makes: what
    /// a faulty one would.
    handed: Vec<Resource>,
    allocation: Allocation,
    source_date: u64,
}

impl Machine {
    fn of(contributions: Vec<Resource>) -> Self {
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
        let allocation = allocate(&owns(), &Kept::default(), accounts, groups)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let mut resources = vec![Resource::Owns(owns())];
        resources.extend(contributions);
        Self {
            resources,
            handed: Vec::new(),
            allocation,
            source_date: 1_766_000_000,
        }
    }
}

impl View for Machine {
    fn account(&mut self, name: &Name) -> Option<Identifiers> {
        self.allocation.accounts.get(name).copied()
    }

    fn group(&mut self, name: &Name) -> Option<u32> {
        self.allocation.groups.get(name).copied()
    }

    fn path(&mut self, _path: &NormalPath) -> Option<[u8; 32]> {
        None
    }

    fn listing(&mut self, _path: &NormalPath) -> Option<Vec<String>> {
        None
    }

    fn absent(&mut self, _path: &NormalPath) -> bool {
        true
    }

    fn project(&mut self, _path: &ProjectPath) -> Option<Vec<u8>> {
        None
    }

    /// Every resource whose footprint contributes to `aggregate` -- read
    /// from the footprints, as the executor reads them, the owner's own
    /// among them -- and what the view hands beside.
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

    fn source_date(&mut self) -> u64 {
        self.source_date
    }
}

/// A project's contributions: a service in a group the table makes, a
/// person with a home and a shell, in a contributed group, and that group.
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

/// Verifies: REQ-RESOURCE-59. Technique: scenario. Oracle: specification.
///
/// The four databases are the base's table, then each contributed group,
/// then each account with its own group, as `systemd-sysusers` writes
/// them: the identifiers the owner gave, no password, a home of its own or
/// `/nonexistent`, every membership on both halves of its group, the
/// shadow files root's alone and dated the build's day; the realisation
/// read nothing but what the owner's footprint declares.
#[test]
fn the_four_databases_are_the_table_and_every_contribution_as_sysusers_writes_them() {
    let mut world = Machine::of(office());
    let ids = |text: &str| world.allocation.accounts[&valid_name(text)];
    let (kea, alice) = (ids("kea"), ids("alice"));
    let readers = world.allocation.groups[&valid_name("readers")];
    let realised = Realisers::built()
        .realise(&Resource::Owns(owns()), &mut world)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let patch = &realised.patch;
    assert_eq!(
        file_text(patch, "/etc/passwd"),
        format!(
            "root:x:0:0:Super User:/root:/bin/sh\n\
             nobody:x:65534:65534:Kernel Overflow User:/:/usr/sbin/nologin\n\
             alice:x:{}:{}::/home/alice:/usr/bin/bash\n\
             kea:x:{}:{}::/nonexistent:/usr/sbin/nologin\n",
            alice.uid, alice.gid, kea.uid, kea.gid
        )
    );
    assert_eq!(
        file_text(patch, "/etc/group"),
        format!(
            "root:x:0:\nnobody:x:65534:\nvideo:x:44:kea,nobody\nusers:x:100:\n\
             readers:x:{readers}:alice\nalice:x:{}:\nkea:x:{}:\n",
            alice.gid, kea.gid
        )
    );
    let day = 1_766_000_000 / 86_400;
    assert_eq!(
        file_text(patch, "/etc/shadow"),
        format!(
            "root:!unprovisioned:{day}::::::\nnobody:!*:{day}:::::1:\nalice:!*:{day}::::::\n\
             kea:!*:{day}::::::\n"
        )
    );
    assert_eq!(
        file_text(patch, "/etc/gshadow"),
        "root:!*::\nnobody:!*::\nvideo:!*::kea,nobody\nusers:!*::\nreaders:!*::alice\n\
         alice:!*::\nkea:!*::\n"
    );
    let modes: Vec<(&str, u16, u32, u32)> = patch
        .entries()
        .iter()
        .map(|(at, entry)| (at.text(), entry.mode.bits(), entry.uid, entry.gid))
        .collect();
    assert_eq!(
        modes,
        [
            ("/etc/group", 0o644, 0, 0),
            ("/etc/gshadow", 0, 0, 0),
            ("/etc/passwd", 0o644, 0, 0),
            ("/etc/shadow", 0, 0, 0),
        ]
    );
    let reads: BTreeSet<Read> = [
        Read::Contributions(Aggregate::Accounts),
        Read::Object(Object::Account(valid_name("alice"))),
        Read::Object(Object::Account(valid_name("kea"))),
        Read::Object(Object::Group(valid_name("readers"))),
        Read::SourceDate,
    ]
    .into_iter()
    .collect();
    assert_eq!(realised.reads, reads);
    // An account whose own group the owner gave another number than its
    // user's: the group declared before the user, at its own number.
    let mut apart = Machine::of(Vec::new());
    apart.resources.push(Resource::Account(service("kea")));
    apart
        .allocation
        .accounts
        .insert(valid_name("kea"), Identifiers { uid: 500, gid: 501 });
    let patch = Realisers::built()
        .realise(&Resource::Owns(owns()), &mut apart)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .patch;
    assert!(
        file_text(&patch, "/etc/passwd")
            .ends_with("kea:x:500:501::/nonexistent:/usr/sbin/nologin\n")
    );
    assert!(file_text(&patch, "/etc/group").ends_with("users:x:100:\nkea:x:501:\n"));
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
        let mut given = Machine::of(order);
        let mut sorted = Machine::of(contributed);
        let owner = Resource::Owns(owns());
        let realisers = Realisers::built();
        let shuffled = realisers.realise(&owner, &mut given).map(|realised| realised.patch);
        prop_assert_eq!(shuffled, realisers.realise(&owner, &mut sorted).map(|realised| realised.patch));
    }
}

/// Verifies: REQ-RESOURCE-59. Technique: partition. Oracle: specification.
///
/// What the composer refuses: an owner of other files, or of no table; a
/// contribution of another kind; one the view gives no identifiers; a
/// membership of a group nothing makes; an aggregate with no composer.
#[test]
fn what_makes_no_one_set_of_accounts_is_refused_saying_why() {
    let owner = |owns: Owns| Resource::Owns(owns);
    let unmet = |world: &mut Machine, resource: &Resource| match Realisers::built()
        .realise(resource, world)
    {
        Err(Refusal::Unmet(why)) => why,
        other => panic!("{other:?}"),
    };
    let elsewhere = Owns {
        paths: BTreeSet::from([path("/etc/passwd")]),
        ..owns()
    };
    assert!(unmet(&mut Machine::of(office()), &owner(elsewhere)).contains("and these alone"));
    let bare = Owns {
        parameters: structured_of(Form::Map(BTreeMap::new())),
        ..owns()
    };
    assert_eq!(
        unmet(&mut Machine::of(office()), &owner(bare)),
        "the accounts' owner's parameters are no table of declarations"
    );
    let clashing = Owns {
        parameters: structured_of(Form::Map(BTreeMap::from([(
            line("table"),
            structured_of(Form::List(vec![
                structured_of(Form::Text(line("u a 7"))),
                structured_of(Form::Text(line("u b 7"))),
            ])),
        )]))),
        ..owns()
    };
    assert_eq!(
        unmet(&mut Machine::of(Vec::new()), &owner(clashing)),
        "the base's table of accounts does not make one set of accounts: a and b are given one \
         id, 7"
    );
    // A name the databases cannot hold, which no allocation gives: the
    // composer holds every declaration to what a line may say.
    let unwritable = service("a@b");
    let mut written = Machine::of(Vec::new());
    written
        .allocation
        .accounts
        .insert(unwritable.name.clone(), Identifiers { uid: 500, gid: 500 });
    written.resources.push(Resource::Account(unwritable));
    assert_eq!(
        unmet(&mut written, &owner(owns())),
        "the base's table and the contributions do not make one set of accounts: a declaration \
         is none a line of sysusers.d(5) holds: \"a@b\" is no account name: a letter or \
         underscore, then letters, digits, underscores and hyphens, at most 31 in all, not digits \
         alone"
    );
    let mut stray = Machine::of(office());
    stray.resources.push(Resource::Group(group("unknown")));
    assert_eq!(
        unmet(&mut stray, &owner(owns())),
        "the accounts' owner gave unknown no identifier"
    );
    let mut homeless = Machine::of(office());
    homeless
        .resources
        .push(Resource::Account(service("unallocated")));
    assert_eq!(
        unmet(&mut homeless, &owner(owns())),
        "the accounts' owner gave unallocated no identifiers"
    );
    let mut other = Machine::of(office());
    let sysctl = Resource::read("(sysctl kernel.sysrq 0)")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    other.handed.push(sysctl);
    assert_eq!(
        unmet(&mut other, &owner(owns())),
        "(sysctl kernel.sysrq 0) is no contribution to the accounts"
    );
    // Another owner of the accounts, handed as a contribution, is none: the
    // owner passes over itself alone.
    let mut second = Machine::of(office());
    let elsewhere = composer::owner("g root 0 -\nu root 0 - /root\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    second.handed.push(Resource::Owns(elsewhere.clone()));
    assert_eq!(
        unmet(&mut second, &owner(owns())),
        format!(
            "{} is no contribution to the accounts",
            Resource::Owns(elsewhere).canonical()
        )
    );
    let mut joining = service("kea");
    joining.groups = BTreeSet::from([valid_name("nowhere")]);
    let mut lost = Machine::of(vec![Resource::Account(joining)]);
    assert!(
        unmet(&mut lost, &owner(owns()))
            .starts_with("the base's table and the contributions do not make one set of accounts"),
    );
    let firewall = Owns {
        aggregate: Aggregate::Firewall,
        ..owns()
    };
    assert_eq!(
        unmet(&mut Machine::of(Vec::new()), &owner(firewall)),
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
            mode: Mode::new(HOME).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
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
        mode: Mode::new(0o644).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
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
