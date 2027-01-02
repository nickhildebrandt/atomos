// SPDX-License-Identifier: Apache-2.0

//! Who may sign in on a machine: the one judgement held to its decision
//! table and to its rule over any table, and the machine's table to its
//! form, written and read back.

use atomos_access::record::Source;
use atomos_access::sign_in::{
    Ground, IN_IMAGE, Person, Role, Session, Table, Unreadable, Unwritable, VERB, Written,
    may_sign_in,
};
use atomos_access::verdict::{Grade, Verdict};
use atomos_vault::administrator::rights::{Grant, Grants, Held, Place, Right, Scope};
use proptest::prelude::*;

/// The machine the rights are judged on.
const HERE: Place<'static> = Place {
    machine: "devserver",
    site: Some("berlin"),
};

/// A role at line `line` of the project's file, held by `groups`.
fn role(name: &str, line: u64, groups: &[&str]) -> Role {
    Role {
        name: name.to_owned(),
        at: Written {
            file: "atomos.project.yaml".to_owned(),
            line,
        },
        groups: groups.iter().map(|group| (*group).to_owned()).collect(),
    }
}

/// What the credential of the project's owner holds here.
fn owner() -> Held {
    Grants::full().on(HERE)
}

/// What an administrator who holds every right but `full` holds here.
fn every_right_but_full() -> Held {
    let grants = Right::ALL
        .into_iter()
        .filter(|right| right.scoped())
        .map(|right| Grant {
            right,
            scope: Scope::Project,
        })
        .collect();
    Grants::new(grants).expect("grants").on(HERE)
}

/// `groups` as a person's memberships.
fn memberships(groups: &[&str]) -> Vec<String> {
    groups.iter().map(|group| (*group).to_owned()).collect()
}

/// Verifies: REQ-SEC-287, D-20261229-2201-2, D-20261229-2325 and Q-364 as
/// changed 2026-12-23 (administrators where root is theirs). Technique:
/// decision table -- the image's session (a person's, none) x the roles that
/// name the machine (none, one whose group the person is in, one whose group
/// they are not in) x the administrator's rights (none presented, every right
/// but `full`, `full`). Oracle: specification -- root is theirs first; then a
/// role's group; then, where no role names it, every person with a person's
/// session and administrators alone without one.
#[test]
fn the_decision_table_of_session_roles_membership_and_rights() {
    let mine = memberships(&["developers"]);
    let person = Person {
        account: "alice",
        memberships: &mine,
    };
    let named = vec![role("developers", 41, &["developers"])];
    let others = vec![role("reception", 46, &["front-desk"])];
    for session in Session::ALL {
        for (roles, kind) in [
            (Vec::new(), "none"),
            (named.clone(), "member"),
            (others.clone(), "not a member"),
        ] {
            let table = Table {
                session,
                roles: roles.clone(),
            };
            for (held, root) in [
                (Held::default(), false),
                (every_right_but_full(), false),
                (owner(), true),
            ] {
                let ground = may_sign_in(&table, &person, &held);
                let expected = match (root, kind, session) {
                    (true, ..) => Ground::Administrator,
                    (false, "member", _) => Ground::Role {
                        role: &table.roles[0],
                        group: "developers",
                    },
                    (false, "not a member", _) => Ground::NoRole {
                        roles: &table.roles,
                    },
                    (false, _, Session::Person) => Ground::EveryPerson,
                    (false, _, Session::None) => Ground::AdministratorsAlone,
                };
                assert_eq!(ground, expected, "{session:?}, {kind}, root {root}");
            }
        }
    }
}

/// Verifies: REQ-SEC-287 (a refusal names the role, its file and line, and
/// the group that would admit). Technique: each ground said. Oracle:
/// specification -- the words a person and the journal read.
#[test]
fn each_ground_says_what_admitted_or_what_would_admit() {
    let reception = role("reception", 46, &["front-desk", "night-shift"]);
    let planned = role("planned", 50, &[]);
    let developers = role("developers", 41, &["developers"]);
    let roles = [developers.clone(), reception, planned];
    assert_eq!(
        Ground::NoRole { roles: &roles }.to_string(),
        "the roles that let people sign in here are developers \
         (atomos.project.yaml:41, held by the group developers); reception \
         (atomos.project.yaml:46, held by the groups front-desk, night-shift); planned \
         (atomos.project.yaml:50, no group holds it here), and the person is a member of none \
         of their groups"
    );
    assert_eq!(
        Ground::Role {
            role: &developers,
            group: "developers"
        }
        .to_string(),
        "the role developers (atomos.project.yaml:41) lets the group developers sign in here"
    );
    assert_eq!(
        Ground::Administrator.to_string(),
        "an administrator to whom root on this machine is given"
    );
    assert!(
        Ground::EveryPerson
            .to_string()
            .contains("every person of the project")
    );
    assert!(
        Ground::AdministratorsAlone
            .to_string()
            .contains("its administrators alone sign in")
    );
}

/// Verifies: REQ-SEC-4 (one verdict) and REQ-SEC-10 (one record) for the
/// judgement. Technique: partition of the grounds into those that admit
/// and those that refuse. Oracle: specification -- an admitting ground is
/// an allowed verdict and record, a refusing one a refused verdict and
/// record, each with the ground said; a role or an administrator is the
/// project's, the rule where nothing names the machine the default.
#[test]
fn a_ground_is_one_verdict_and_one_record() {
    let developers = role("developers", 41, &["developers"]);
    let roles = [developers.clone()];
    let grounds = [
        (Ground::Administrator, true, Source::Project),
        (
            Ground::Role {
                role: &developers,
                group: "developers",
            },
            true,
            Source::Project,
        ),
        (Ground::EveryPerson, true, Source::Default),
        (Ground::NoRole { roles: &roles }, false, Source::Project),
        (Ground::AdministratorsAlone, false, Source::Default),
    ];
    for (ground, admits, source) in grounds {
        assert_eq!(ground.admits(), admits, "{ground}");
        assert_eq!(ground.source(), source, "{ground}");
        let verdict: Verdict<()> = ground.verdict();
        let grade = if admits { Grade::Allow } else { Grade::Refuse };
        assert_eq!(verdict.grade(), grade);
        assert_eq!(verdict.reason(), ground.to_string());
        let record = ground.record("alice", "screen");
        assert_eq!(
            (
                record.subject.as_str(),
                record.object.as_str(),
                record.verb.as_str()
            ),
            ("alice", "screen", VERB)
        );
        assert_eq!((record.verdict, record.source), (grade, source));
        assert!(!record.present);
    }
}

/// Verifies: decision 0367 for the table. Technique: a known table
/// written and read back. Oracle: specification -- the form the module's
/// documentation shows.
#[test]
fn the_table_is_written_as_the_image_carries_it_and_reads_back() {
    let table = Table {
        session: Session::Person,
        roles: vec![
            role("developers", 41, &["developers"]),
            role("reception", 46, &["front-desk", "night-shift"]),
            role("planned", 50, &[]),
        ],
    };
    let written = table.written().expect("written");
    assert_eq!(
        written,
        "# Written by atomos: who may sign in on this machine.\nsession person\nrole developers \
         atomos.project.yaml:41 developers\nrole reception atomos.project.yaml:46 front-desk \
         night-shift\nrole planned atomos.project.yaml:50\n"
    );
    assert_eq!(Table::read(written.as_bytes()), Ok(table));
    let none = Table {
        session: Session::None,
        roles: Vec::new(),
    };
    let written = none.written().expect("written");
    assert!(written.ends_with("\nsession none\n"));
    assert_eq!(Table::read(written.as_bytes()), Ok(none));
    assert_eq!(IN_IMAGE, "/etc/atomos/sign-in");
}

/// Verifies: decision 0367 for the table. Technique: equivalence
/// partition of the lines that are none of its settings. Oracle:
/// specification -- each refused at its line, as the form or the table
/// says.
#[test]
fn a_table_that_is_not_one_is_refused_at_its_line() {
    let refused = |text: &str| Table::read(text.as_bytes()).expect_err(text);
    assert_eq!(
        refused("session person\nsession none\n"),
        Unreadable::Lines(atomos_setting_lines::Error::Repeated {
            line: 2,
            name: "session"
        })
    );
    assert_eq!(
        refused("role a f:1 g\n"),
        Unreadable::Lines(atomos_setting_lines::Error::Missing { name: "session" })
    );
    assert_eq!(refused("session people\n"), Unreadable::Session { line: 1 });
    for role in [
        "role developers",
        "role developers atomos.project.yaml",
        "role developers atomos.project.yaml:0 g",
        "role developers atomos.project.yaml:012 g",
        "role developers atomos.project.yaml:+12 g",
        "role developers atomos.project.yaml:x g",
        "role developers :12 g",
        "role developers atomos.project.yaml:12  g",
        "role developers atomos.project.yaml:12 g ",
    ] {
        let text = format!("session person\n{role}\n");
        let error = refused(&text);
        assert!(
            error == Unreadable::Role { line: 2 }
                || error == Unreadable::Lines(atomos_setting_lines::Error::Padded { line: 2 }),
            "{role:?}: {}",
            atomos_error::said(&error)
        );
    }
    assert_eq!(
        refused("session person\nrole a f:1 g\nrole a f:2 h\n"),
        Unreadable::Repeated {
            line: 3,
            name: "a".to_owned()
        }
    );
    assert_eq!(
        refused("session person\nrule a f:1\n"),
        Unreadable::Lines(atomos_setting_lines::Error::Unknown {
            line: 2,
            name: "rule".to_owned()
        })
    );
    assert!(atomos_error::said(&Unreadable::Role { line: 2 }).starts_with("line 2 is no role"));
}

/// Verifies: decision 0367 for the table (the writer writes only what
/// reads back). Technique: equivalence partition of the words a role can
/// have. Oracle: specification -- a name, file or group empty or with a
/// space, a file with a colon, a line of nought, refused by name.
#[test]
fn a_role_that_would_not_read_back_is_not_written() {
    let written = |role: Role| {
        Table {
            session: Session::Person,
            roles: vec![role],
        }
        .written()
    };
    for bad in [
        role("", 1, &["g"]),
        role("two words", 1, &["g"]),
        role("a", 1, &["a group"]),
        role("a", 1, &[""]),
        Role {
            at: Written {
                file: "a:b.yaml".to_owned(),
                line: 1,
            },
            ..role("a", 1, &["g"])
        },
        Role {
            at: Written {
                file: String::new(),
                line: 1,
            },
            ..role("a", 1, &["g"])
        },
    ] {
        let name = bad.name.clone();
        assert_eq!(written(bad), Err(Unwritable::Word { role: name }));
    }
    assert_eq!(
        Table {
            session: Session::None,
            roles: vec![role("a", 1, &["g"]), role("a", 2, &["h"])],
        }
        .written(),
        Err(Unwritable::Repeated {
            role: "a".to_owned()
        })
    );
    assert_eq!(
        written(role("a", 0, &["g"])),
        Err(Unwritable::Line {
            role: "a".to_owned()
        })
    );
    assert_eq!(
        written(role("a\u{7f}", 1, &["g"])),
        Err(Unwritable::Lines(
            atomos_setting_lines::Unwritable::Setting {
                name: "role".to_owned()
            }
        ))
    );
}

/// A word of the table: a role's name, a file or a group.
fn word() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9-]{0,8}"
}

/// Any table the writer takes.
fn table() -> impl Strategy<Value = Table> {
    table_of(word)
}

/// A word that spells no word of the language: a letter and digits, so
/// that a text holding it holds no word it did not hold without it.
fn short() -> impl Strategy<Value = String> {
    "[a-z][0-9]{0,3}"
}

/// Any table the writer takes, its names and groups of `word`.
fn table_of<S: Strategy<Value = String>>(word: fn() -> S) -> impl Strategy<Value = Table> {
    (
        proptest::sample::select(Session::ALL.to_vec()),
        proptest::collection::btree_map(
            word(),
            (1..10_000u64, proptest::collection::vec(word(), 0..3)),
            0..4,
        ),
    )
        .prop_map(|(session, roles)| Table {
            session,
            roles: roles
                .into_iter()
                .map(|(name, (line, groups))| Role {
                    name,
                    at: Written {
                        file: "atomos.project.yaml".to_owned(),
                        line,
                    },
                    groups,
                })
                .collect(),
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: decision 0367 for the table. Technique: property over
    /// any table. Oracle: round trip -- what is written reads back as the
    /// table it was written from.
    #[test]
    fn any_table_reads_back_as_written(table in table()) {
        let written = table.written().expect("written");
        prop_assert_eq!(Table::read(written.as_bytes()), Ok(table));
    }

    /// Verifies: D-20261229-2201-2, D-20261229-2325. Technique: property
    /// over any table, memberships and rights. Oracle: specification, the
    /// rule said independently -- admitted iff root is theirs, or a role
    /// naming the machine is held by a group of theirs, or no role names it
    /// and the image opens a person's session; one ground, the first that
    /// applies in that order, and no other input (the device's holder is
    /// none) can change it.
    #[test]
    fn the_answer_is_the_rule_whatever_the_table_and_the_person(
        table in table(),
        groups in proptest::collection::vec(word(), 0..4),
        root in any::<bool>(),
    ) {
        let held = if root { owner() } else { every_right_but_full() };
        let person = Person { account: "alice", memberships: &groups };
        let ground = may_sign_in(&table, &person, &held);
        let member = table
            .roles
            .iter()
            .any(|role| role.groups.iter().any(|group| groups.contains(group)));
        let admitted = root
            || member
            || (table.roles.is_empty() && table.session == Session::Person);
        prop_assert_eq!(ground.admits(), admitted);
        let first = table
            .roles
            .iter()
            .find(|role| role.groups.iter().any(|group| groups.contains(group)));
        let expected = match (root, first, table.roles.is_empty(), table.session) {
            (true, _, _, _) => "administrator",
            (false, Some(_), _, _) => "role",
            (false, None, true, Session::Person) => "every person",
            (false, None, true, Session::None) => "administrators alone",
            (false, None, false, _) => "no role",
        };
        let answered = match &ground {
            Ground::Administrator => "administrator",
            Ground::Role { role, group } => {
                prop_assert_eq!(Some(*role), first);
                prop_assert!(role.groups.iter().any(|held| held == group));
                prop_assert!(groups.iter().any(|mine| mine == group));
                "role"
            }
            Ground::EveryPerson => "every person",
            Ground::AdministratorsAlone => "administrators alone",
            Ground::NoRole { roles } => {
                prop_assert_eq!(roles.len(), table.roles.len());
                "no role"
            }
        };
        prop_assert_eq!(answered, expected);
        // The same person asked again, with their memberships in another
        // order, is answered the same: the judgement is a function of its
        // inputs alone.
        let mut reversed = groups.clone();
        reversed.reverse();
        let again = may_sign_in(&table, &Person { account: "alice", memberships: &reversed }, &held);
        prop_assert_eq!(again.admits(), ground.admits());
        prop_assert_eq!(again.source(), ground.source());
    }

    /// Verifies: D-20261229-2306-5, D-20261229-2325 (assigning a device
    /// gives no sign-in). Technique: property over any table, memberships
    /// and rights. Oracle: specification -- no ground's source or words
    /// name a holder, an owner or an assignment: the project's or the
    /// default's alone. That a holder changes no answer is guarded by the
    /// judgement's signature: its inputs, the table, the person's
    /// memberships and the rights presented, have no place for a holder.
    #[test]
    fn no_ground_names_a_holder_or_an_assignment(
        table in table_of(short),
        groups in proptest::collection::vec(short(), 0..4),
        root in any::<bool>(),
    ) {
        let held = if root { owner() } else { every_right_but_full() };
        let person = Person { account: "alice", memberships: &groups };
        let ground = may_sign_in(&table, &person, &held);
        let said = ground.to_string();
        let record = ground.record("alice", "greeter");
        prop_assert!(
            [Source::Project, Source::Default].contains(&record.source),
            "{:?}",
            record.source
        );
        for word in ["assign", "holder", "owner", "device"] {
            prop_assert!(!said.contains(word), "{}", said);
        }
    }
}
