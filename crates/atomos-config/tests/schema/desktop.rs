// SPDX-License-Identifier: Apache-2.0

//! A desktop session: the people it is for, each once; the applications it
//! takes, said one way, each once; and nothing else; and the manual's
//! desktop part, every page of which a desktop machine claims.

use super::expect_unreadable;
use crate::common::projects::alone;
use crate::common::refusals::expect_invalid;

/// Ada, a person, and `desktop` after her.
fn person(desktop: &str) -> String {
    format!("users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n{desktop}")
}

#[test]
fn a_desktop_session_names_the_people_it_is_for() {
    let config = alone(&person("desktop:\n  users: [ada]\n"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let desktop = config.desktop.expect("a desktop session");
    assert_eq!(desktop.value.users[0].value, "ada");
    // And a machine that writes none has none.
    assert!(
        alone(&person(""))
            .expect("no desktop session")
            .desktop
            .is_none()
    );
}

#[test]
fn a_person_is_named_once_and_the_block_says_nothing_else() {
    let invalid = expect_invalid(&person("desktop:\n  users: [ada, ada]\n"));
    assert_eq!(invalid.field, "desktop.users");
    assert!(invalid.problem.contains("twice"), "{}", invalid.problem);
    // A session for nobody is no session: refused, and never read as none.
    let nobody = expect_invalid(&person("desktop:\n  users: []\n"));
    assert_eq!(nobody.field, "desktop.users");
    assert_eq!(nobody.problem, "a desktop session for nobody");
    assert_eq!(nobody.found, "[]");

    let unknown = expect_unreadable(&person("desktop:\n  users: [ada]\n  browser: firefox\n"));
    assert!(unknown.contains("browser"), "{unknown}");
    // The people are what the block is written for.
    let missing = expect_unreadable(&person("desktop:\n  {}\n"));
    assert!(missing.contains("users"), "{missing}");
}

/// Verifies: M22.16. Technique: equivalence partitioning -- the block's
/// one person, a person it does not name. Oracle: decisions-r110 R110-1:
/// the session opens at boot for the block's one person, no field or
/// setting selecting it.
#[test]
fn the_session_opens_at_boot_for_the_block_s_one_person() {
    let config = alone(&person("desktop:\n  users: [ada]\n"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let desktop = config.desktop.expect("a desktop session");
    assert_eq!(
        desktop
            .value
            .opened_at_boot()
            .map(|person| person.value.as_str()),
        Some("ada")
    );
    assert!(desktop.value.logs_in("ada"));
    assert!(!desktop.value.logs_in("ben"));
}

/// Verifies: R23.11. Technique: exhaustive. Oracle: specification.
#[test]
fn the_manual_s_own_desktop_part_lists_every_page_of_its_directory_once() {
    // Each app's page is `desktop/<app>` (R23.11), held there by the app's
    // own conformance test, so the part holding the directory whole holds
    // every app's page, and a desktop machine claims each.
    let pages = atomos_config::schema::desktop::pages();
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../manual/src/desktop");
    let mut written: Vec<String> = std::fs::read_dir(directory)
        .expect("the manual's desktop directory")
        .map(|entry| entry.expect("an entry").file_name())
        .filter_map(|name| {
            let page = name.to_str()?.strip_suffix(".md")?;
            Some(format!("desktop/{page}.html"))
        })
        .collect();
    written.sort();
    let mut listed = pages.clone();
    listed.sort();
    assert_eq!(listed, written);
    assert_eq!(
        pages.first().map(String::as_str),
        Some("desktop/index.html")
    );
}

/// The title of the manual's page `page` and the first paragraph under it.
fn opening(source: &std::path::Path, page: &str) -> (String, String) {
    let text = std::fs::read_to_string(source.join(page))
        .unwrap_or_else(|error| panic!("{page}: {}", atomos_error::said(&error)));
    let mut blocks = text
        .split("\n\n")
        .skip_while(|block| !block.starts_with("# "));
    let title = blocks
        .next()
        .and_then(|block| block.strip_prefix("# "))
        .unwrap_or_else(|| panic!("{page} has no title"));
    let first = blocks
        .next()
        .unwrap_or_else(|| panic!("{page} has nothing under its title"));
    (title.to_owned(), first.to_owned())
}

#[test]
fn the_manual_s_apps_are_what_a_desktop_has_and_an_app_no_image_carries_says_so() {
    // Requirement: the manual's apps table lists what a desktop has, and
    // the page of an app no image carries says at its top that it is not
    // in the images yet, and why, in one sentence (the coordinator,
    // 2026-12-28, on the review of appservices, finding 1 (a)). Technique:
    // equivalence classes -- an app an image carries, and one built that
    // no image carries. Oracle: atomos's one table of programs, its
    // applications and `carried`; an app's page is `desktop/<word>.md`
    // (R23.11).
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../manual/src");
    let index = std::fs::read_to_string(source.join("desktop/index.md"))
        .unwrap_or_else(|error| panic!("the index: {}", atomos_error::said(&error)));
    // The apps table's rows alone: from its head to the first line that is
    // no row of it.
    let mut listed: Vec<&str> = index
        .lines()
        .skip_while(|line| *line != "| App | What it does |")
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .filter_map(|line| line.strip_prefix("| ["))
        .filter_map(|row| row.split_once("](")?.1.split_once(".md)"))
        .map(|(page, _)| page)
        .collect();
    listed.sort_unstable();
    let mut carried: Vec<&str> = atomos_programs::applications()
        .into_iter()
        .map(atomos_programs::Program::word)
        .collect();
    carried.sort_unstable();
    assert_eq!(listed, carried);

    let apps: Vec<&atomos_programs::Program> = atomos_programs::PROGRAMS
        .iter()
        .filter(|program| program.set.is_some())
        .collect();
    assert!(
        apps.iter().any(|app| !app.carried()),
        "an app no image carries"
    );
    for app in apps {
        let (title, opening) = opening(&source, &format!("desktop/{}.md", app.word()));
        let said = opening
            .strip_prefix(&format!("**{title} is not in the images yet:** "))
            .and_then(|why| why.strip_suffix('.'))
            .filter(|sentence| !sentence.contains('.'));
        assert_eq!(said.is_some(), !app.carried(), "{}: {opening}", app.name);
    }
}

/// The applications `desktop` takes, by the names a configuration writes.
fn chosen(desktop: &str) -> Vec<&'static str> {
    let config =
        alone(&person(desktop)).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    config
        .desktop
        .expect("a desktop session")
        .value
        .chosen()
        .into_iter()
        .map(atomos_programs::Program::word)
        .collect()
}

#[test]
fn a_desktop_takes_every_application_or_the_ones_named_or_all_but_those_left_out() {
    // Requirement: one choice said one of two ways or not at all -- every
    // application absent, these alone with `applications`, every one but
    // these with `without`, `[]` the session alone (the owner, 2026-12-22:
    // the desktop in sensible blocks). Technique: equivalence classes of
    // the choice, each against the table. Oracle: the table's applications,
    // in its order.
    let every: Vec<&str> = atomos_programs::applications()
        .into_iter()
        .map(atomos_programs::Program::word)
        .collect();
    assert_eq!(chosen("desktop:\n  users: [ada]\n"), every);
    assert_eq!(
        chosen("desktop:\n  users: [ada]\n  applications: []\n"),
        Vec::<&str>::new()
    );
    // In the table's order, whatever the order written.
    assert_eq!(
        chosen("desktop:\n  users: [ada]\n  applications: [text_editor, files]\n"),
        ["files", "text-editor"]
    );
    let but: Vec<&str> = every
        .iter()
        .copied()
        .filter(|word| *word != "text-editor")
        .collect();
    assert_eq!(
        chosen("desktop:\n  users: [ada]\n  without: [text_editor]\n"),
        but
    );
}

#[test]
fn the_applications_are_said_one_way_each_once_and_by_a_name_the_table_has() {
    // Requirement: a choice is said once (rules.md: one source per field,
    // nothing said twice); a name the table does not have is refused with
    // the nearest and every name there is (decision 0282, E1). Technique:
    // a breaker per refusal. Oracle: the rulebook's refusals.
    let both = expect_invalid(&person(
        "desktop:\n  users: [ada]\n  applications: [files]\n  without: [clocks]\n",
    ));
    assert_eq!(both.field, "desktop.without");
    assert_eq!(
        both.expected,
        "`applications` or `without`, or neither for every application"
    );
    let twice = expect_invalid(&person(
        "desktop:\n  users: [ada]\n  applications: [files, files]\n",
    ));
    assert_eq!(twice.field, "desktop.applications");
    assert_eq!(twice.problem, "the same application twice");
    let left_twice = expect_invalid(&person(
        "desktop:\n  users: [ada]\n  without: [clocks, clocks]\n",
    ));
    assert_eq!(left_twice.field, "desktop.without");
    // `without` written empty says nothing an absent one does not, where
    // `applications: []` says the session alone.
    let nothing_left = expect_invalid(&person("desktop:\n  users: [ada]\n  without: []\n"));
    assert_eq!(nothing_left.field, "desktop.without");
    assert_eq!(nothing_left.problem, "written with nothing in it");
    // A name of no application, the nearest named; a part of the session,
    // which every desktop has, is no application to name.
    let unknown = expect_unreadable(&person(
        "desktop:\n  users: [ada]\n  applications: [text-editor]\n",
    ));
    assert!(
        unknown.contains(
            "`text-editor` is no application of the atomos Desktop, did you mean \
                          `text_editor`?"
        ),
        "{unknown}"
    );
    assert!(unknown.contains("`calculator`"), "{unknown}");
    let session = expect_unreadable(&person(
        "desktop:\n  users: [ada]\n  without: [system_settings]\n",
    ));
    assert!(
        session.contains("`system_settings` is no application of the atomos Desktop"),
        "{session}"
    );
}
