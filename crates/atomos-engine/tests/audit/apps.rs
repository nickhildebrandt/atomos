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
    for user in ["calculators-1000", "calculator-10x0", "calculator"] {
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

/// The specifiers systemd knows of a unit (systemd.unit(5), "Specifiers"),
/// `%%` aside.
const SPECIFIERS: &str = "aAbBCdDEfgGhHiIjJlLmMnNopPqsStTuUvVwWyY";

/// Those a service of the machine's named `site.service` fills in itself:
/// its name and its parts, and the machine's directories. Every other only
/// the machine fills in -- a template's instance among them.
const FILLED_BY_ITS_NAME: &str = "nNpjtSCLEhTV";

/// Verifies: R18.1. Technique: decision table -- each specifier systemd
/// knows, and the person's place empty, signed, with a leading zero and
/// longer than any number. Oracle: specification (decision 0396 point 3;
/// systemd.unit(5), "Specifiers"; a user is named by a name or a number,
/// systemd.exec(5)).
///
/// A name is read as systemd reads it: the person after an app's short
/// name, or after `apps-`, is judged wherever it may be a person's -- a
/// specifier only the machine fills in, a number in any spelling, or none
/// -- and a specifier the unit's name fills in is filled in first, the
/// part before the person too.
#[test]
fn an_app_s_name_is_read_with_its_specifiers_and_every_spelling_of_a_person() {
    assert_eq!(SPECIFIERS.len(), 39, "systemd.unit(5) knows thirty-nine");
    let site = format!("{WRITTEN}/site.service");
    let verdict = |unit: &str, key: &str, value: &str| {
        let text = format!("[Service]\nUser=site\n{key}={value}\nExecStart=/usr/lib/site/serve\n");
        let text = text.replacen("User=site\nUser=", "User=", 1);
        another_apps_number(&[(unit, &text)])
    };
    for letter in SPECIFIERS.chars() {
        let filled = FILLED_BY_ITS_NAME.contains(letter);
        for (key, value) in [
            ("User", format!("calculator-%{letter}")),
            ("Group", format!("document-scanner-%{letter}")),
            ("SupplementaryGroups", format!("apps-%{letter}")),
        ] {
            let found = verdict(&site, key, &value);
            if filled {
                assert_eq!(found, None, "{key}={value}: filled in by the unit's name");
            } else {
                let (unit, line, _) = found.unwrap_or_else(|| panic!("{key}={value}: let through"));
                assert_eq!(
                    (unit.as_str(), line),
                    (site.as_str(), format!("{key}={value}"))
                );
            }
        }
    }
    // The person's place in every spelling systemd or a reader may take.
    for person in [
        "",
        "+1000",
        "-1000",
        "01000",
        "99999999999999999999",
        "%I",
        "%U%i",
    ] {
        let value = format!("calculator-{person}");
        let (_, line, why) =
            verdict(&site, "User", &value).unwrap_or_else(|| panic!("{value}: let through"));
        assert_eq!(line, format!("User={value}"));
        assert!(
            why.contains("the user of de.ts13.atomos.Calculator"),
            "{why}"
        );
    }
    // The rule's numbers in every spelling systemd reads a number in.
    for number in ["+1901000001", "01901000001"] {
        let (_, _, why) =
            verdict(&site, "Group", number).unwrap_or_else(|| panic!("{number}: let through"));
        assert!(why.contains("it names by its number, 1901000001"), "{why}");
    }
    // The part before the person: filled in by the unit's name, an app's
    // short name; or one only the machine fills in, which may be any.
    let (_, _, why) = verdict(
        &format!("{WRITTEN}/site-calculator.service"),
        "User",
        "%j-1000",
    )
    .expect("the short name its name fills in");
    assert!(
        why.contains("the user of de.ts13.atomos.Calculator"),
        "{why}"
    );
    let (_, _, why) = verdict(&site, "User", "%H-%i").expect("a name only the machine fills in");
    assert!(why.contains("only the machine fills in"), "{why}");
    // What no account of the rule can be: a person who is no number, a
    // percent sign systemd keeps, the unit's own name in the person's place.
    for value in [
        "calculator-10x0",
        "calculator-%%i",
        "calculator-%n",
        "%%i-1000",
    ] {
        assert_eq!(verdict(&site, "User", value), None, "{value}");
    }
}

/// Verifies: R18.1. Technique: partition -- each directory systemd reads a
/// unit's drop-ins from: an instance's own, its template's, a prefix's
/// ending in a dash, every service's; the machine's and a package's.
/// Oracle: specification (decision 0396 point 3; systemd.unit(5),
/// "Description": the drop-ins of `foo-bar@baz.service`).
///
/// What a drop-in says of who a unit runs as is judged as the unit's own
/// line, in every directory systemd reads it from -- the drop-in a module
/// writes for one person's instance of a template among them, which no
/// file of the instance's own stands beside.
#[test]
fn a_drop_in_over_an_app_s_unit_is_judged_wherever_systemd_reads_it() {
    let calculator = format!("{WRITTEN}/{CALCULATOR}");
    let own = "[Service]\nUser=calculator-%i\nGroup=calculator-%i\nSupplementaryGroups=apps-%i\n\
               ExecStart=/usr/bin/calc\n";
    let instance = "app-de.ts13.atomos.Calculator@1000.service";
    // An instance's drop-in that leaves who it runs as alone is its own.
    assert_eq!(
        another_apps_number(&[
            (&calculator, own),
            (
                &format!("{WRITTEN}/{instance}.d/50-a.conf"),
                "[Service]\nNice=5\n"
            ),
        ]),
        None
    );
    for (drop_in, says, unit, line) in [
        // The instance's own, the machine's and a package's.
        (
            format!("{WRITTEN}/{instance}.d/50-a.conf"),
            "[Service]\nUser=weather-%i\nGroup=weather-%i\n",
            format!("{WRITTEN}/{instance}"),
            "User=weather-%i",
        ),
        (
            format!("{SHIPPED}/{instance}.d/50-a.conf"),
            "[Service]\nGroup=calculator-1001\n",
            format!("{WRITTEN}/{instance}"),
            "Group=calculator-1001",
        ),
        // A user of the moment, in place of its number.
        (
            format!("{WRITTEN}/{instance}.d/50-a.conf"),
            "[Service]\nDynamicUser=yes\n",
            format!("{WRITTEN}/{instance}"),
            "DynamicUser=yes",
        ),
        // Its template's, a prefix's and every service's.
        (
            format!("{WRITTEN}/{CALCULATOR}.d/50-a.conf"),
            "[Service]\nDynamicUser=on\n",
            calculator.clone(),
            "DynamicUser=on",
        ),
        (
            format!("{SHIPPED}/app-.service.d/50-a.conf"),
            "[Service]\nGroup=files-%i\n",
            calculator.clone(),
            "Group=files-%i",
        ),
        (
            format!("{WRITTEN}/service.d/50-a.conf"),
            "[Service]\nSupplementaryGroups=clocks-%i\n",
            calculator.clone(),
            "SupplementaryGroups=clocks-%i",
        ),
    ] {
        let found = another_apps_number(&[(&calculator, own), (&drop_in, says)]);
        let (found, said, _) = found.unwrap_or_else(|| panic!("{drop_in}: let through"));
        assert_eq!(
            (found.as_str(), said.as_str()),
            (unit.as_str(), line),
            "{drop_in}"
        );
    }
    // An instance's drop-in over a template of no app's: the group of a
    // person's apps, and an app's user by the instance's own name.
    let getty = format!("{SHIPPED}/site@.service");
    for (says, line) in [
        (
            "[Service]\nSupplementaryGroups=apps-%i\n",
            "SupplementaryGroups=apps-%i",
        ),
        ("[Service]\nUser=calculator-%i\n", "User=calculator-%i"),
    ] {
        let (found, said, _) = another_apps_number(&[
            (
                &getty,
                "[Service]\nUser=site\nExecStart=/usr/lib/site/serve\n",
            ),
            (&format!("{WRITTEN}/site@1000.service.d/50-a.conf"), says),
        ])
        .unwrap_or_else(|| panic!("{says}: let through"));
        assert_eq!(
            (found.as_str(), said.as_str()),
            (format!("{SHIPPED}/site@1000.service").as_str(), line)
        );
    }
    // A drop-in directory of an instance whose template the image lacks
    // loads nothing.
    assert_eq!(
        another_apps_number(&[(
            &format!("{WRITTEN}/gone@1000.service.d/50-a.conf"),
            "[Service]\nUser=calculator-%i\n",
        )]),
        None
    );
}
