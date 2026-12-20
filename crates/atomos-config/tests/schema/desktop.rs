// SPDX-License-Identifier: Apache-2.0

//! A desktop session: the people it is for, each once, and nothing else.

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
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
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
    // The block's one field is what it was written for.
    let missing = expect_unreadable(&person("desktop:\n  {}\n"));
    assert!(missing.contains("users"), "{missing}");
}
