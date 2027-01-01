// SPDX-License-Identifier: Apache-2.0

//! The rule of a person's app's number (decision 0396): the user and group
//! of a row of the table of apps, `<short name>-<p>`, said by that row's
//! template alone, as `<short name>-%i`; and the template run as them or as
//! the person, `%i`, and as nobody else.

use atomos_engine::audit;

use super::{SHIPPED, WRITTEN, unit_files};

/// The Calculator's template, as the image writes a person's app's unit.
const CALCULATOR: &str = "app-de.ts13.atomos.Calculator@.service";

/// What the rule says of a tree of `files`: the unit, the line and why, or
/// nothing.
fn another_apps_number(files: &[(&str, &str)]) -> Option<(String, String, String)> {
    match audit::who_the_services_run_as(&unit_files(files)) {
        Ok(()) => None,
        Err(audit::Carries::AnotherAppsNumber { unit, line, why }) => Some((unit, line, why)),
        Err(error) => panic!("refused for something else: {}", atomos_error::said(&error)),
    }
}

/// Asserts each of `cases` -- a unit's name, its text, the line refused and
/// what the refusal says, in part -- refused, naming its unit and its line.
fn refused_each(cases: &[(&str, &str, &str, &str)]) {
    for (unit, text, line, says) in cases {
        let path = format!("{WRITTEN}/{unit}");
        let (found, said, why) =
            another_apps_number(&[(&path, text)]).unwrap_or_else(|| panic!("{unit}: let through"));
        assert_eq!((found.as_str(), said.as_str()), (path.as_str(), *line));
        assert!(why.contains(says), "{why}\n  does not say: {says}");
    }
}

/// Verifies: R18.1. Technique: partition. Oracle: specification (decision
/// 0396 point 3: an app's unit runs as `<short name>-%i`).
///
/// An app's template that runs as its row's user and group, or as the
/// person, and a unit of no app's that runs as an account of its own or a
/// person, are let through.
#[test]
fn an_app_s_template_runs_as_its_own_number_or_as_the_person() {
    for (path, text) in [
        (
            format!("{WRITTEN}/{CALCULATOR}"),
            "[Service]\nUser=calculator-%i\nGroup=calculator-%i\nSupplementaryGroups=apps-%i \
             render\nExecStart=/usr/bin/calc\n",
        ),
        (
            format!("{WRITTEN}/app-de.ts13.atomos.Files@.service"),
            "[Service]\nUser=%i\nExecStart=/usr/bin/files\n",
        ),
        (
            format!("{WRITTEN}/site.service"),
            "[Service]\nUser=site\nGroup=site-1\nExecStart=/usr/lib/site/serve\n",
        ),
        (
            format!("{SHIPPED}/thing.service"),
            "[Service]\nExecStart=/usr/bin/thing\n",
        ),
        // Numbers just outside the rule's.
        (
            format!("{WRITTEN}/numbered.service"),
            "[Service]\nUser=1900999999\nGroup=1960000000\nSupplementaryGroups=1000\n\
             ExecStart=/usr/lib/numbered/serve\n",
        ),
    ] {
        assert_eq!(another_apps_number(&[(&path, text)]), None, "{path}");
    }
}

/// Verifies: R18.1. Technique: partition. Oracle: specification (decision
/// 0396 point 3: an app's unit runs as `<short name>-%i`).
///
/// Every way a unit could run as an app's number but its own template, and
/// a template run as anybody but its app or the person, is refused, naming
/// the line -- a drop-in's over the template among them.
#[test]
fn an_app_s_number_said_by_another_unit_or_its_template_run_as_another_is_refused() {
    let cases: [(&str, &str, &str, &str); 7] = [
        // Another unit runs as the Calculator of a person.
        (
            "site.service",
            "[Service]\nUser=calculator-1000\nExecStart=/usr/lib/site/serve\n",
            "User=calculator-1000",
            "it names the user of de.ts13.atomos.Calculator, which only \
             app-de.ts13.atomos.Calculator@.service says, as its User= and Group=, \
             calculator-%i",
        ),
        // Another unit in the Calculator's group.
        (
            "site.service",
            "[Service]\nUser=site\nGroup=calculator-%i\nExecStart=/usr/lib/site/serve\n",
            "Group=calculator-%i",
            "it names the group of de.ts13.atomos.Calculator",
        ),
        // Another app's template under the Calculator's number.
        (
            "app-de.ts13.atomos.Weather@.service",
            "[Service]\nUser=calculator-%i\nExecStart=/usr/bin/weather\n",
            "User=calculator-%i",
            "only app-de.ts13.atomos.Calculator@.service says",
        ),
        // The Calculator's template under one person's number alone.
        (
            CALCULATOR,
            "[Service]\nUser=calculator-1000\nExecStart=/usr/bin/calc\n",
            "User=calculator-1000",
            "as its User= and Group=, calculator-%i",
        ),
        // Its template as an account of another's.
        (
            CALCULATOR,
            "[Service]\nUser=site\nExecStart=/usr/bin/calc\n",
            "User=site",
            "it is the template of de.ts13.atomos.Calculator, which runs as calculator-%i, its \
             user and group, or as the person, %i",
        ),
        // Its template as its app's user, but in no group of its app's.
        (
            CALCULATOR,
            "[Service]\nUser=calculator-%i\nExecStart=/usr/bin/calc\n",
            "User=calculator-%i and no Group=",
            "it is the template of de.ts13.atomos.Calculator, which runs as calculator-%i, its \
             user and group, or as the person, %i",
        ),
        // Its template as root, by saying no user (in a PID namespace of
        // its own, which root's units written for the machine keep).
        (
            CALCULATOR,
            "[Service]\nPrivatePIDs=yes\nExecStart=/usr/bin/calc\n",
            "no User=, which is root",
            "it is the template of de.ts13.atomos.Calculator",
        ),
    ];
    refused_each(&cases);
    // A drop-in over the template is read as systemd reads it.
    let (_, said, _) = another_apps_number(&[
        (
            &format!("{WRITTEN}/{CALCULATOR}"),
            "[Service]\nUser=calculator-%i\nExecStart=/usr/bin/calc\n",
        ),
        (
            &format!("{WRITTEN}/{CALCULATOR}.d/over.conf"),
            "[Service]\nUser=weather-%i\n",
        ),
    ])
    .expect("refused");
    assert_eq!(said, "User=weather-%i");
    // A name that only looks like an app's -- no row's short name, or no
    // person after it -- is no app's.
    for user in [
        "calculators-1000",
        "calculator-",
        "calculator-10x0",
        "calculator",
    ] {
        let text = format!("[Service]\nUser={user}\nExecStart=/usr/lib/site/serve\n");
        assert_eq!(
            another_apps_number(&[(&format!("{WRITTEN}/site.service"), &text)]),
            None,
            "{user}"
        );
    }
}

/// Verifies: R18.1. Technique: partition. Oracle: specification (decision
/// 0396 points 3 and 6: an app's template runs as its user and group both;
/// the group of the person's apps opens the person's session to them).
///
/// An app's template that mixes its app's number with the person's, an
/// app's group among the supplementary groups of any unit, and the group of
/// a person's apps but in an app's template running as its app, and any of
/// the rule's numbers said by its number, are refused, naming the line.
#[test]
fn an_app_s_groups_and_the_group_of_the_person_s_apps_are_said_by_its_own_unit_alone() {
    let cases: [(&str, &str, &str, &str); 10] = [
        // The rule's numbers, which systemd takes as well as names, in each
        // key of a unit of no app's and in an app's own template: person
        // 1000's Calculator, and the group of person 1000's apps.
        (
            "site.service",
            "[Service]\nUser=1901000001\nExecStart=/usr/lib/site/serve\n",
            "User=1901000001",
            "it names by its number, 1901000001",
        ),
        (
            "site.service",
            "[Service]\nUser=site\nGroup=1901000001\nExecStart=/usr/lib/site/serve\n",
            "Group=1901000001",
            "a user or group of the rule of a person's apps",
        ),
        (
            "site.service",
            "[Service]\nUser=site\nSupplementaryGroups=video 1901000999\n\
             ExecStart=/usr/lib/site/serve\n",
            "SupplementaryGroups=1901000999",
            "it names by its number, 1901000999",
        ),
        (
            CALCULATOR,
            "[Service]\nUser=1901000001\nGroup=calculator-%i\nExecStart=/usr/bin/calc\n",
            "User=1901000001",
            "which a unit says by its name alone",
        ),
        // Its template as its app's user in the person's group, and the
        // person in its app's group.
        (
            CALCULATOR,
            "[Service]\nUser=calculator-%i\nGroup=%i\nExecStart=/usr/bin/calc\n",
            "Group=%i",
            "which runs as calculator-%i, its user and group",
        ),
        (
            CALCULATOR,
            "[Service]\nUser=%i\nGroup=calculator-%i\nExecStart=/usr/bin/calc\n",
            "Group=calculator-%i",
            "which runs as calculator-%i, its user and group",
        ),
        // An app's group among another unit's supplementary groups, and
        // its own template's.
        (
            "site.service",
            "[Service]\nUser=site\nSupplementaryGroups=video calculator-1000\n\
             ExecStart=/usr/lib/site/serve\n",
            "SupplementaryGroups=calculator-1000",
            "it names the group of de.ts13.atomos.Calculator",
        ),
        (
            CALCULATOR,
            "[Service]\nUser=calculator-%i\nGroup=calculator-%i\n\
             SupplementaryGroups=calculator-%i\nExecStart=/usr/bin/calc\n",
            "SupplementaryGroups=calculator-%i",
            "as its User= and Group=",
        ),
        // The group of a person's apps, which opens the person's session to
        // them, in a unit of no app's, and in an app's template run as the
        // person.
        (
            "site.service",
            "[Service]\nUser=site\nSupplementaryGroups=apps-1000\nExecStart=/usr/lib/site/serve\n",
            "SupplementaryGroups=apps-1000",
            "it names the group of a person's apps",
        ),
        (
            CALCULATOR,
            "[Service]\nUser=%i\nSupplementaryGroups=apps-%i\nExecStart=/usr/bin/calc\n",
            "SupplementaryGroups=apps-%i",
            "which only an app's template running as its app says",
        ),
    ];
    refused_each(&cases);
}
