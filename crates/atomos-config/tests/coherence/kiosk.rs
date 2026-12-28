// SPDX-License-Identifier: Apache-2.0

//! A kiosk against what it can be shown on and the account it runs as.

use super::accepts;
use crate::common::projects::alone;
use crate::common::refusals::expect_contradiction;

#[test]
fn a_kiosk_runs_as_a_declared_service_account() {
    // A requirement, named and never made up; and a service account, because
    // the kiosk is shown to whoever walks past.
    let kiosk =
        |users: &str| format!("{users}kiosk:\n  user: kiosk\n  url: https://example.com/\n");
    accepts(&kiosk("users:\n  - name: kiosk\n    service: true\n"));

    let error = expect_contradiction(&kiosk(""));
    assert!(
        error.to_string().contains("no account declares"),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("service: true"),
        "and how: {}",
        atomos_error::said(&error)
    );
    assert_eq!(error.primary.field, "kiosk.user");

    let error = expect_contradiction(&kiosk(
        "users:\n  - name: screen\n    service: true\n  - name: kiosky\n    service: false\n",
    ));
    assert!(
        error
            .to_string()
            .contains("the service users declared are: screen."),
        "only the service accounts are offered: {}",
        atomos_error::said(&error)
    );

    let error = expect_contradiction(&kiosk("users:\n  - name: kiosk\n    service: false\n"));
    assert!(
        error.to_string().contains("a person's account"),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(error.related[0].field, "users.name");
}

#[test]
fn a_kiosk_shows_one_thing_on_what_it_can_be_shown_on() {
    let kiosk = |body: &str| {
        format!(
            "users:\n  - name: kiosk\n    service: true\nkiosk:\n  \
             user: kiosk\n{body}"
        )
    };
    for (body, problem) in [
        (
            "  url: https://example.com/\n  command: [/usr/bin/foot]\n",
            "shows a page and an application",
        ),
        ("  display: graphical\n", "the kiosk shows nothing"),
        (
            "  command: [/usr/bin/foot]\n  allow: [https://cdn.example.com]\n",
            "where a page may go, for a kiosk that shows no page",
        ),
        (
            "  command: [/usr/bin/foot]\n  deny: [https://cdn.example.com]\n",
            "where a page may go, for a kiosk that shows no page",
        ),
        // Its own page denied: by a wildcard over its domain that says no
        // less than its origin, and by a path that says more.
        (
            "  url: https://intranet.example.com/lobby\n  deny: [\"https://intranet.example.com\"]\n",
            "the page the kiosk shows is one `deny` keeps it from",
        ),
        (
            "  url: https://intranet.example.com/lobby\n  deny: [\"https://intranet.example.com/lob\"]\n",
            "the page the kiosk shows is one `deny` keeps it from",
        ),
        (
            "  url: https://example.com/\n  display: text\n",
            "a web page on a console",
        ),
        // The administrator's key and the blanking are the compositor's: a
        // console has none.
        (
            "  command: [/usr/bin/htop]\n  display: text\n  administrator_key: Ctrl+Alt+F12\n",
            "a graphical screen's setting, for a kiosk on the console",
        ),
        (
            "  command: [/usr/bin/htop]\n  display: text\n  blank_after: 10min\n",
            "a graphical screen's setting, for a kiosk on the console",
        ),
        // And so are the fonts a screen draws with: the console draws with
        // its own (REQ-IMAGE-358).
        (
            "  command: [/usr/bin/htop]\n  display: text\n  fonts:\n    - file: Acme.otf\n      \
             licence: OFL-1.1\n      embedding: installable\n",
            "a graphical screen's setting, for a kiosk on the console",
        ),
    ] {
        let refused = expect_contradiction(&kiosk(body));
        assert!(
            refused.problem.contains(problem),
            "{body}: {}",
            refused.problem
        );
    }
    accepts(&kiosk("  command: [/usr/bin/htop]\n  display: text\n"));
    accepts(&kiosk(
        "  command: [/usr/bin/foot]\n  display: graphical\n  administrator_key: \
         Ctrl+Alt+F12\n  blank_after: 10min\n  fonts:\n    - file: Acme.otf\n      licence: \
         OFL-1.1\n      embedding: installable\n",
    ));
    accepts(&kiosk(
        "  url: https://example.com/\n  administrator_key: Ctrl+Super+F1\n  blank_after: 1s\n",
    ));
    accepts(&kiosk(
        "  url: https://example.com/\n  allow: [https://cdn.example.com]\n",
    ));
}

#[test]
fn a_kiosk_runs_as_its_account_and_never_as_root() {
    accepts(
        "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
         command: [/usr/bin/console-app]\n  display: text\n",
    );
    // Root is no account a kiosk may name (Q-226): neither by the field that
    // once said so, which no longer exists, nor by its name.
    let said =
        alone("kiosk:\n  needs_root: true\n  command: [/usr/bin/console-app]\n  display: text\n")
            .expect_err("needs_root is gone");
    assert!(
        said.to_string().contains("needs_root"),
        "{}",
        atomos_error::said(&said)
    );
    let as_root = expect_contradiction(
        "kiosk:\n  user: root\n  command: [/usr/bin/console-app]\n  display: text\n",
    );
    assert!(as_root.problem.contains("\"root\""), "{}", as_root.problem);
    // Nor as nobody in particular: the account is a field the kiosk has.
    let nobody = alone("kiosk:\n  command: [/usr/bin/console-app]\n  display: text\n")
        .expect_err("a kiosk names its account");
    assert!(
        matches!(&nobody, atomos_config::error::Error::Parse { message, .. }
            if message.contains("missing field `user`")),
        "{}",
        atomos_error::said(&nobody)
    );
}
