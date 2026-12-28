// SPDX-License-Identifier: Apache-2.0

//! The rule where a project's administrator list and its Identity meet,
//! over its whole table: every entry an active person of the directory by
//! its mail address, and a membership of the proposing group a proposal
//! until an administrator has signed the person's entry.

mod common;

use std::collections::BTreeSet;

use atomos_identity::administrators::{Judgement, Listed, Proposal, Stray, Unmatched, judge};
use atomos_identity::records::{LifeCycle, Person, PersonIdentifier};

use common::{account, display, mail, person};

/// A person of the directory, `ada`, with this address and life cycle.
fn directory_person(address: Option<&str>, life_cycle: LifeCycle) -> Person {
    Person {
        name: account("ada"),
        display_name: display("Ada Lovelace"),
        mail: address.map(mail),
        life_cycle,
    }
}

/// An entry of the list, `ada`, with this address.
fn entry(address: &str, admitted: bool) -> Listed<'_> {
    Listed {
        name: "ada",
        mail: address,
        admitted,
    }
}

/// [`judge`] of one entry, where there is one, against a directory of one
/// person, where there is one, who is a member of the proposing group or not.
fn judged<'a>(listed: Option<Listed<'a>>, known: Option<&Person>, member: bool) -> Judgement<'a> {
    let proposing: BTreeSet<PersonIdentifier> = if member {
        BTreeSet::from([person(1)])
    } else {
        BTreeSet::new()
    };
    judge(listed, known.map(|known| (person(1), known)), &proposing)
}

/// Verifies: REQ-IDENTITY-326. Technique: exhaustive. Oracle: specification.
#[test]
fn an_entry_stands_for_the_active_person_of_its_address_or_is_an_error() {
    // Every state of the directory for the entry's address, in every case
    // of its letters, the entry admitted or not.
    for admitted in [false, true] {
        for written in ["ada@example.org", "Ada@Example.ORG"] {
            let listed = entry(written, admitted);
            let label = format!("{written}, admitted {admitted}");

            let nobody = judged(Some(listed), None, false);
            assert_eq!(
                nobody.strays,
                [Stray {
                    entry: listed,
                    why: Unmatched::NoPerson
                }],
                "{label}: no person"
            );

            let other = directory_person(Some("grace@example.org"), LifeCycle::Active);
            let elsewhere = judged(Some(listed), Some(&other), false);
            assert_eq!(
                elsewhere.strays,
                [Stray {
                    entry: listed,
                    why: Unmatched::NoPerson
                }],
                "{label}: another address"
            );

            let without = directory_person(None, LifeCycle::Active);
            let unaddressed = judged(Some(listed), Some(&without), false);
            assert_eq!(
                unaddressed.strays,
                [Stray {
                    entry: listed,
                    why: Unmatched::NoPerson
                }],
                "{label}: a person with no address"
            );

            let disabled = directory_person(Some("ada@example.org"), LifeCycle::Disabled);
            let gone = judged(Some(listed), Some(&disabled), false);
            assert_eq!(
                gone.strays,
                [Stray {
                    entry: listed,
                    why: Unmatched::Disabled(person(1))
                }],
                "{label}: disabled"
            );

            let active = directory_person(Some("ada@example.org"), LifeCycle::Active);
            let matched = judged(Some(listed), Some(&active), false);
            assert!(matched.strays.is_empty(), "{label}: active");
            assert!(
                matched.proposals.is_empty(),
                "{label}: no member, no proposal"
            );
        }
    }
}

/// Verifies: REQ-IDENTITY-327. Technique: exhaustive. Oracle: specification.
#[test]
fn a_membership_is_a_proposal_until_an_administrator_has_signed_the_entry() {
    // Every member's life cycle and address, against every state of the
    // list for that address, in either case of its letters.
    let address = "ada@example.org";
    for listed_as in ["ada@example.org", "ADA@example.org"] {
        let lists: [(Option<Listed<'_>>, Proposal); 3] = [
            (None, Proposal::Unlisted),
            (Some(entry(listed_as, false)), Proposal::Unsigned),
            (Some(entry(listed_as, true)), Proposal::Signed),
        ];
        for (listed, expected) in lists {
            let label = format!("{listed:?}");
            let active = directory_person(Some(address), LifeCycle::Active);
            assert_eq!(
                judged(listed, Some(&active), true).proposals,
                [(person(1), expected)],
                "{label}: an active member"
            );
            assert!(
                judged(listed, Some(&active), false).proposals.is_empty(),
                "{label}: no member, no proposal"
            );

            let without = directory_person(None, LifeCycle::Active);
            assert_eq!(
                judged(listed, Some(&without), true).proposals,
                [(person(1), Proposal::WithoutMail)],
                "{label}: a member with no address"
            );

            // A disabled member holds no role, so proposes nothing; an entry
            // of theirs is an error of its own.
            let disabled = directory_person(Some(address), LifeCycle::Disabled);
            let gone = judged(listed, Some(&disabled), true);
            assert!(gone.proposals.is_empty(), "{label}: a disabled member");
            assert_eq!(
                gone.strays.len(),
                usize::from(listed.is_some()),
                "{label}: a disabled member's entry"
            );
        }
    }
}

/// Verifies: REQ-IDENTITY-326, REQ-IDENTITY-327. Technique: scenario.
/// Oracle: specification.
#[test]
fn a_directory_and_a_list_are_judged_entry_by_entry_and_member_by_member() {
    let ada = directory_person(Some("ada@example.org"), LifeCycle::Active);
    let grace = Person {
        name: account("grace"),
        display_name: display("Grace Hopper"),
        mail: Some(mail("grace@example.org")),
        life_cycle: LifeCycle::Active,
    };
    let linus = Person {
        name: account("linus"),
        display_name: display("Linus"),
        mail: Some(mail("linus@example.org")),
        life_cycle: LifeCycle::Active,
    };
    let list = [
        Listed {
            name: "ada",
            mail: "ada@example.org",
            admitted: true,
        },
        Listed {
            name: "grace",
            mail: "grace@example.org",
            admitted: false,
        },
        Listed {
            name: "mallory",
            mail: "mallory@example.org",
            admitted: true,
        },
    ];
    // Ada and Grace are members; Linus, a person who is none, is proposed
    // by nothing.
    let judgement = judge(
        list,
        [(person(3), &linus), (person(2), &grace), (person(1), &ada)],
        &BTreeSet::from([person(1), person(2)]),
    );
    assert_eq!(
        judgement.strays,
        [Stray {
            entry: list[2],
            why: Unmatched::NoPerson
        }]
    );
    assert_eq!(
        judgement.proposals,
        [
            (person(1), Proposal::Signed),
            (person(2), Proposal::Unsigned)
        ]
    );
}

/// Verifies: REQ-IDENTITY-326. Technique: partition. Oracle: specification.
#[test]
fn a_stray_entry_says_whose_it_is_and_both_ways_out() {
    let listed = entry("ada@example.org", true);
    let nobody = Stray {
        entry: listed,
        why: Unmatched::NoPerson,
    }
    .to_string();
    assert_eq!(
        nobody,
        "ada's entry in the administrator list names ada@example.org, and no person of the \
         project's Identity has that address: an administrator of a project with Identity is \
         one of its persons -- add ada to Identity with that address, or take the entry out \
         with `atomos admin remove ada`"
    );
    let disabled = Stray {
        entry: listed,
        why: Unmatched::Disabled(person(1)),
    }
    .to_string();
    assert_eq!(
        disabled,
        "ada's entry in the administrator list names ada@example.org, the address of a person \
         Identity has disabled: a disabled person holds no role, and so no administrator's \
         right -- enable them in Identity, or take the entry out with `atomos admin remove ada`"
    );
}

/// Verifies: REQ-IDENTITY-326. Technique: partition. Oracle: specification.
#[test]
fn an_entry_of_a_project_s_file_is_read_as_the_rule_reads_it() {
    let file = "name: gw\nmachines:\n  - name: gw\n    instances: one\nadministrators:\n  - \
                name: ada\n    mail: Ada@example.org\n    key: ssh-ed25519 \
                AAAAC3NzaC1lZDI1NTE5AAAAID6DYPdutFFRzyN7Dd21NItmXusqxONngsVrKPwy3VOk\n    \
                created: 2026-12-12\n    expires: 2027-12-12\n";
    let project =
        atomos_config::project::read("atomos.project.yaml", file).expect("the project reads");
    let listed: Vec<Listed<'_>> = project.administrators.iter().map(Listed::from).collect();
    assert_eq!(
        listed,
        [Listed {
            name: "ada",
            mail: "Ada@example.org",
            admitted: false
        }]
    );
}
