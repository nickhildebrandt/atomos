// SPDX-License-Identifier: Apache-2.0

//! A desktop session against the accounts it names and the screen it is on.

use super::accepts;
use crate::common::refusals::expect_contradiction;

#[test]
fn a_desktop_session_is_for_declared_people() {
    let desktop = |users: &str| format!("{users}desktop:\n  users: [ada]\n");
    let person = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n";
    accepts(&desktop(person));

    // Named, never made up -- and the people there are are offered.
    let error = expect_contradiction(&desktop(""));
    assert!(
        error.to_string().contains("no account declares"),
        "{}",
        atomos_journal::said(&error)
    );
    assert!(
        error
            .to_string()
            .contains("declare the person under `users`"),
        "{}",
        atomos_journal::said(&error)
    );
    assert_eq!(error.primary.field, "desktop.users");
    let error = expect_contradiction(&desktop(
        "users:\n  - name: ben\n    service: false\n    shell: /bin/bash\n  - name: web\n    \
         service: true\n",
    ));
    assert!(
        error.to_string().contains("the people declared are: ben."),
        "only the people are offered: {}",
        atomos_journal::said(&error)
    );

    // A service's account is nobody who sits at a screen.
    let error = expect_contradiction(&desktop("users:\n  - name: ada\n    service: true\n"));
    assert!(
        error.to_string().contains("a service's account"),
        "{}",
        atomos_journal::said(&error)
    );
    assert_eq!(error.related[0].field, "users.name");
}

#[test]
fn a_desktop_session_shares_no_screen_with_a_kiosk() {
    let error = expect_contradiction(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n  - name: kiosk\n    \
         service: true\nkiosk:\n  user: kiosk\n  url: https://example.com/\ndesktop:\n  \
         users: [ada]\n",
    );
    assert!(
        error
            .to_string()
            .contains("a desktop session beside a kiosk"),
        "{}",
        atomos_journal::said(&error)
    );
    assert_eq!(error.primary.field, "desktop");
    assert_eq!(error.related[0].field, "kiosk");
}

#[test]
fn a_desktop_session_is_for_one_person_until_the_login_screen_exists() {
    let error = expect_contradiction(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n  - name: ben\n    \
         service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada, ben]\n",
    );
    assert!(
        error
            .to_string()
            .contains("a desktop session for more than one person, which has no login screen yet"),
        "{}",
        atomos_journal::said(&error)
    );
    assert!(
        error.to_string().contains("roadmap M22.17"),
        "{}",
        atomos_journal::said(&error)
    );
    assert_eq!(error.primary.field, "desktop.users");
    assert_eq!(error.related.len(), 0, "{:?}", error.related);
}
