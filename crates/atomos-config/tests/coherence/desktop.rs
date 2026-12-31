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
        atomos_error::said(&error)
    );
    assert!(
        error
            .to_string()
            .contains("declare the person under `users`"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.primary.field, "desktop.users");
    let error = expect_contradiction(&desktop(
        "users:\n  - name: ben\n    service: false\n    shell: /bin/bash\n  - name: web\n    \
         service: true\n",
    ));
    assert!(
        error.to_string().contains("the people declared are: ben."),
        "only the people are offered: {}",
        atomos_error::said(&error)
    );

    // A service's account is nobody who sits at a screen.
    let error = expect_contradiction(&desktop("users:\n  - name: ada\n    service: true\n"));
    assert!(
        error.to_string().contains("a service's account"),
        "{}",
        atomos_error::said(&error)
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
        atomos_error::said(&error)
    );
    assert_eq!(error.primary.field, "desktop");
    assert_eq!(error.related[0].field, "kiosk");
}

/// Verifies: REQ-LOGIN-175. Technique: partition, boundary. Oracle: specification.
///
/// The number of persons a session names, at its boundary and beyond it:
/// one is accepted; two and three are refused at the second, by the row
/// that names the walls between persons, not by the login screen.
#[test]
fn a_desktop_session_is_for_one_person_until_the_walls_between_persons_stand() {
    let declared = ["ada", "ben", "cyd"]
        .map(|name| format!("  - name: {name}\n    service: false\n    shell: /bin/bash\n"))
        .concat();
    let desktop = |names: &[&str]| {
        format!(
            "users:\n{declared}desktop:\n  users:\n    - {}\n",
            names.join("\n    - ")
        )
    };
    accepts(&desktop(&["ada"]));
    for names in [&["ada", "ben"][..], &["ada", "ben", "cyd"]] {
        let error = expect_contradiction(&desktop(names));
        let said = atomos_error::said(&error);
        assert!(
            error.to_string().contains(
                "a desktop session for more than one person, before the walls between persons \
                 stand"
            ),
            "{said}"
        );
        assert!(error.to_string().contains("(REQ-LOGIN-175)"), "{said}");
        assert_eq!(error.primary.field, "desktop.users");
        // The second person is named, on the line after the first's.
        assert_eq!(error.primary.location.line, 14, "{said}");
        assert_eq!(error.related.len(), 0, "{:?}", error.related);
    }
}
