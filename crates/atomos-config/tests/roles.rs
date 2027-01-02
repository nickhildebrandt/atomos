// SPDX-License-Identifier: Apache-2.0

//! The project's roles (Q-356, roadmap M3.34; docs/schema/rules.md, "Roles
//! and groups"): the catalogue read as the project's file writes it, each
//! role named by the grammar of names, by no word of the administrators'
//! rights and once, refused at its line otherwise -- and, while nothing
//! holds a role, every machine of a project that writes one held by
//! `unbuilt-roles` until the project acknowledges it.

mod common;

use atomos_config::error::Error;
use atomos_config::schema::Config;
use atomos_vault::administrator::rights::Right;
use proptest::prelude::*;

use common::projects::{held_by, of_a_project, on};
use common::refusals::refused_at;

/// The project's `roles` block of `entries`, each a role's lines below its
/// `- `.
fn catalogue(entries: &[&str]) -> String {
    let mut out = String::from("roles:\n");
    for entry in entries {
        out.push_str("  - ");
        out.push_str(&entry.replace('\n', "\n    "));
        out.push('\n');
    }
    out
}

/// A role's `name` line for the name `name`, written in double quotes so
/// that it is read as text whatever YAML reads the plain word as: a role
/// may be named `null`, which written plain is no value
/// (`a_role_may_be_named_null_where_its_name_is_written_as_text`).
fn named(name: &str) -> String {
    format!("name: \"{name}\"")
}

/// The field and the line `blocks` is refused at.
fn field_and_line(blocks: &str) -> (String, u64) {
    match of_a_project(blocks) {
        Err(Error::Invalid(invalid)) => (invalid.field.clone(), invalid.location.line),
        Err(other) => (refused_at(&other), 0),
        Ok(_) => panic!("{blocks:?} is taken"),
    }
}

/// The roles of `config` as Identity reads the catalogue: each name, and its
/// description where it has one.
fn read_back(config: &Config) -> Vec<(String, Option<String>)> {
    config
        .roles
        .iter()
        .map(|role| {
            (
                role.name.value.clone(),
                role.description
                    .as_ref()
                    .map(|description| description.value.clone()),
            )
        })
        .collect()
}

/// Verifies: REQ-SEC-27. Technique: partition. Oracle: specification.
/// The valid class (Q-356; docs/schema/rules.md, "Roles and groups"): a
/// role is its name and, where written, one line for whoever assigns it --
/// read as written, in the project as in each machine assembled from it,
/// which the catalogue Identity's assignments are to name is (M6.10).
#[test]
fn a_catalogue_is_read_as_the_project_s_file_writes_it() {
    let blocks = catalogue(&[
        "name: household\ndescription: The people who run the house's automation",
        "name: accounting",
    ]);
    let config = of_a_project(&blocks).expect("taken");
    assert_eq!(
        read_back(&config),
        [
            (
                "household".to_owned(),
                Some("The people who run the house's automation".to_owned())
            ),
            ("accounting".to_owned(), None),
        ]
    );
    // The project's own reading.
    let project = atomos_config::project::read(
        "atomos.project.yaml",
        &common::projects::project_of(&blocks),
    )
    .expect("read");
    let names: Vec<&str> = project
        .roles
        .iter()
        .map(|role| role.name.value.as_str())
        .collect();
    assert_eq!(names, ["household", "accounting"]);
    assert_eq!(project.roles[0].name.defined.line(), 2);
}

/// Verifies: REQ-SEC-27. Technique: boundary, partition. Oracle: specification.
/// The grammar of names (docs/schema/rules.md, "Names"): lowercase letters,
/// digits and hyphens, a letter first, no hyphen last, one character at
/// least and 63 at most; an underscore is atomos's own spelling.
#[test]
fn a_role_s_name_is_held_to_the_grammar_of_names_at_its_line() {
    let longest = format!("a{}", "b".repeat(62));
    let config = of_a_project(&catalogue(&[
        &format!("name: {longest}"),
        "name: r2-d2",
        "name: a",
    ]))
    .expect("the longest name, the shortest and digits are names");
    assert_eq!(config.roles[0].name.value.len(), 63);
    assert_eq!(config.roles[2].name.value, "a");
    for name in [
        format!("a{}", "b".repeat(63)),
        "Household".to_owned(),
        "observers_home".to_owned(),
        "2nd-floor".to_owned(),
        "household-".to_owned(),
        "\"\"".to_owned(),
    ] {
        let blocks = catalogue(&["name: accounting", &format!("name: {name}")]);
        assert_eq!(
            field_and_line(&blocks),
            ("roles.name".to_owned(), 3),
            "{name} is not a name"
        );
    }
}

/// Verifies: REQ-SEC-27. Technique: boundary. Oracle: specification.
/// The word `null` is a name by the grammar of names and no right's word,
/// so a role may be named so; written plain, YAML reads it as no value
/// (docs/schema/rules.md, "Names"; atomos-yaml's core schema), refused at
/// its line with the reader's remedy, and written in quotes it is the
/// role `null` -- the form the catalogue's properties write every name in.
#[test]
fn a_role_may_be_named_null_where_its_name_is_written_as_text() {
    let Err(Error::Parse {
        location, message, ..
    }) = of_a_project(&catalogue(&["name: accounting", "name: null"]))
    else {
        panic!("a plain null read as a name");
    };
    assert_eq!(location.map(|at| at.line), Some(3), "{message}");
    assert!(
        message.starts_with("expected a value here, and found none"),
        "{message}"
    );
    let config = of_a_project(&catalogue(&["name: accounting", &named("null")]))
        .expect("a quoted null is a name");
    assert_eq!(
        read_back(&config),
        [("accounting".to_owned(), None), ("null".to_owned(), None)]
    );
}

/// Verifies: REQ-SEC-26. Technique: partition, boundary. Oracle: specification.
/// Every right of the administrators' catalogue once, and a name that holds
/// a right's word without being it (Q-482, Q-392: a right is the control
/// plane's, a role the operational plane's, and a role never reads as one).
#[test]
fn a_role_named_with_a_right_s_word_is_refused_whatever_the_right() {
    for right in Right::ALL {
        let blocks = catalogue(&["name: accounting", &format!("name: {}", right.word())]);
        let Err(Error::Invalid(refusal)) = of_a_project(&blocks) else {
            panic!("{} taken", right.word());
        };
        assert_eq!(refusal.field, "roles.name");
        assert_eq!(refusal.location.line, 3);
        assert!(
            refusal
                .problem
                .contains(&format!("administrators' right `{}`", right.word())),
            "{refusal:?}"
        );
        assert!(
            refusal
                .expected
                .contains("full, rollout, enrol, diagnostics, lock"),
            "{refusal:?}"
        );
        assert!(refusal.remedy.contains("Q-482"), "{refusal:?}");
    }
    let config = of_a_project(&catalogue(&[
        "name: diagnostics-readers",
        "name: full-time",
    ]))
    .expect("a name that holds a right's word is not the word");
    assert_eq!(config.roles.len(), 2);
}

/// Verifies: REQ-SEC-27. Technique: partition. Oracle: specification.
/// A role twice (docs/schema/rules.md, "Nothing is said twice": a list
/// names nothing twice, the second refused).
#[test]
fn a_role_named_twice_is_refused_at_the_second() {
    let blocks = catalogue(&[
        "name: household",
        "name: accounting",
        "name: household\ndescription: again",
    ]);
    assert_eq!(field_and_line(&blocks), ("roles.name".to_owned(), 4));
}

/// Verifies: REQ-SEC-27. Technique: partition. Oracle: specification.
/// A description of more than one line, and one with a tab: one line is
/// what the rules take.
#[test]
fn a_description_on_more_than_one_line_is_refused_at_it() {
    for (description, problem) in [
        ("|\n  two\n  lines", "more than one line"),
        ("\"a\\ttab\"", "a tab or another control character"),
    ] {
        let blocks = catalogue(&[&format!("name: household\ndescription: {description}")]);
        let Err(Error::Invalid(refusal)) = of_a_project(&blocks) else {
            panic!("{description} taken");
        };
        assert_eq!(refusal.field, "roles.description");
        assert_eq!(refusal.location.line, 3);
        assert_eq!(refusal.problem, problem);
    }
}

/// Verifies: REQ-SEC-27. Technique: partition. Oracle: specification.
/// What a role may not write (Q-356, Q-392: the organisation's people are
/// runtime data, never the configuration's; decision 0388: a person holds
/// a role by a group's membership alone; Q-482: an administrator's right
/// is the administrator list's): a role holds its name, its description,
/// where its people sign in and the groups that hold it where no plane runs
/// Identity (`tests/sign_in.rs`), and the reader refuses any other key --
/// a person, a right -- at its line.
#[test]
fn a_role_writes_no_person_and_no_right() {
    for (key, word) in [
        ("members: [ada]", "members"),
        ("users: [ada]", "users"),
        ("rights: [full]", "rights"),
    ] {
        let blocks = catalogue(&[&format!("name: household\n{key}")]);
        let Err(Error::Parse {
            location, message, ..
        }) = of_a_project(&blocks)
        else {
            panic!("{key} taken");
        };
        assert_eq!(location.map(|at| at.line), Some(3), "{key}: {message}");
        assert!(message.contains(word), "{key}: {message}");
    }
}

/// Verifies: REQ-SEC-27. Technique: partition. Oracle: specification.
/// Where `roles` is written (docs/schema/rules.md, P2: the project's nouns
/// are the project file's): a machine's file has no `roles`, and an empty
/// list is the absent field with more letters (D1).
#[test]
fn a_catalogue_is_the_project_s_alone_and_never_written_empty() {
    let Err(error) = on("", "roles:\n  - name: household\n") else {
        panic!("a machine's roles taken");
    };
    assert_eq!(refused_at(&error), "syntax");
    let Err(error) = of_a_project("roles: []\n") else {
        panic!("an empty catalogue taken");
    };
    assert_eq!(refused_at(&error), "roles");
    // Absent, no role.
    assert!(of_a_project("").expect("taken").roles.is_empty());
}

/// Verifies: REQ-SEC-28. Technique: state-transition. Oracle: specification.
/// No catalogue, one written and held, the same acknowledged (CONTRIBUTING
/// §6a: a field accepted and not acted on is said; decision 0154: a held
/// finding of the project's lines is acknowledged once in its file).
#[test]
fn a_written_catalogue_holds_every_machine_until_the_project_acknowledges_it() {
    let written = catalogue(&["name: household", "name: accounting"]);
    let config = of_a_project(&written).expect("taken");
    let unbuilt = held_by(&config, "unbuilt-roles").expect("held");
    assert!(unbuilt.in_the_project, "{unbuilt:?}");
    assert_eq!(
        unbuilt
            .warning
            .at
            .as_ref()
            .map(|(field, location)| (field.as_str(), location.line)),
        Some(("roles.name", 2))
    );
    assert!(
        unbuilt.warning.text.starts_with(
            "roles is not built yet: no Identity assigns a role to a group yet (M6.10)"
        ),
        "{unbuilt:?}"
    );
    let item = unbuilt
        .warning
        .acknowledgement_item("Identity assigns the roles once it is built");
    let acknowledged: String = std::iter::once(format!("{written}acknowledge:\n"))
        .chain(item.lines().map(|line| format!("  {line}\n")))
        .collect();
    let config = of_a_project(&acknowledged).expect("read");
    assert!(held_by(&config, "unbuilt-roles").is_none());
    // No catalogue: nothing to hold, and nothing said.
    let config = of_a_project("").expect("taken");
    assert!(
        atomos_config::unbuilt::derive(&config)
            .iter()
            .all(|part| part.about != "roles")
    );
}

/// One role as a property draws it: a name from every class -- a name, an
/// administrator's right's word, a word out of the grammar, a name another
/// entry may repeat -- with a description of one line, of two, or none.
fn role() -> impl Strategy<Value = (String, Option<&'static str>)> {
    let name = prop_oneof![
        4 => "[a-z][a-z0-9-]{0,6}[a-z0-9]",
        1 => prop::sample::select(Right::ALL.map(Right::word).to_vec()).prop_map(str::to_owned),
        1 => prop::sample::select(vec!["Upper", "under_score", "9lives", "dash-"])
            .prop_map(str::to_owned),
        2 => prop::sample::select(vec!["household", "accounting"]).prop_map(str::to_owned),
    ];
    let description = prop_oneof![
        3 => Just(None),
        2 => Just(Some("the people of the front desk")),
        1 => Just(Some("|\n  two\n  lines")),
    ];
    (name, description)
}

/// Whether `name` is a role's name the rules take on its own: the grammar
/// of names, and none of the rights' words.
fn a_role_name(name: &str) -> bool {
    atomos_brake::kept::is_name(name, 63) && Right::read(name).is_none()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-SEC-26, REQ-SEC-27. Technique: property. Oracle: specification.
    /// Random catalogues, every class of name and description mixed, held
    /// to the rules as a model: each role in the file's order refused at
    /// the first of its fields out of the rules, else the first role named
    /// a second time refused there, else every role read, in order, none
    /// dropped and none added.
    #[test]
    fn any_catalogue_is_read_whole_or_refused_at_a_line_never_cut_short(
        roles in prop::collection::vec(role(), 1..8)
    ) {
        let mut entries = Vec::new();
        let mut lines = Vec::new();
        let mut line = 2;
        for (name, description) in &roles {
            lines.push(line);
            line += 1;
            entries.push(match description {
                Some(description) => {
                    line += 1 + u64::from(description.contains('\n')) * 2;
                    format!("{}\ndescription: {description}", named(name))
                }
                None => named(name),
            });
        }
        let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
        let blocks = catalogue(&entries);
        let first_refused = roles.iter().zip(&lines).find_map(|((name, description), line)| {
            if !a_role_name(name) {
                Some(("roles.name", *line))
            } else if description.is_some_and(|text| text.contains('\n')) {
                Some(("roles.description", line + 1))
            } else {
                None
            }
        });
        let twice = roles.iter().enumerate().find_map(|(index, (name, _))| {
            roles[..index]
                .iter()
                .any(|(earlier, _)| earlier == name)
                .then(|| ("roles.name", lines[index]))
        });
        match (first_refused.or(twice), of_a_project(&blocks)) {
            (Some((field, line)), Err(Error::Invalid(refusal))) => {
                prop_assert_eq!(refusal.field.as_str(), field);
                prop_assert_eq!(refusal.location.line, line);
            }
            (None, Ok(config)) => {
                let read: Vec<String> =
                    read_back(&config).into_iter().map(|(name, _)| name).collect();
                let written: Vec<String> = roles.iter().map(|(name, _)| name.clone()).collect();
                prop_assert_eq!(read, written);
            }
            (expected, got) => prop_assert!(false, "{expected:?} but {got:?}"),
        }
    }

    /// Verifies: REQ-SEC-28. Technique: metamorphic. Oracle: relation.
    /// A catalogue renamed, reordered or cut to one role (decision 0154, a
    /// finding's facts): that the roles give nobody anything yet is one
    /// fact whatever the catalogue, so its digest -- and the acknowledgement
    /// that answers it -- stays; where it is said follows the first role.
    #[test]
    fn the_unbuilt_finding_answers_any_catalogue_by_one_digest(
        names in prop::collection::btree_set("[a-z][a-z0-9]{0,8}", 1..6),
        turn in 0..6_usize,
    ) {
        let names: Vec<&String> = names
            .iter()
            .filter(|name| Right::read(name).is_none())
            .collect();
        prop_assume!(!names.is_empty());
        let mut turned = names.clone();
        turned.rotate_left(turn % names.len());
        let digest = |names: &[&String]| {
            let entries: Vec<String> = names.iter().map(|name| named(name)).collect();
            let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
            let config = of_a_project(&catalogue(&entries)).expect("taken");
            let unbuilt = held_by(&config, "unbuilt-roles").expect("held");
            prop_assert_eq!(
                unbuilt.warning.at.as_ref().map(|(_, location)| location.line),
                Some(2)
            );
            Ok(unbuilt.warning.digest())
        };
        let renamed: Vec<String> = names.iter().map(|name| format!("{name}-x")).collect();
        let renamed: Vec<&String> = renamed.iter().collect();
        prop_assert_eq!(digest(&names)?, digest(&turned)?);
        prop_assert_eq!(digest(&names)?, digest(&renamed)?);
        prop_assert_eq!(digest(&names)?, digest(&names[..1])?);
    }
}
