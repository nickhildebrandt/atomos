// SPDX-License-Identifier: Apache-2.0

//! A desktop session: its pages of the manual, and the application a page
//! handed to the desktop opens in -- Chromium, the image's browser, or the
//! one a project's own list of defaults names (Q-528).

use atomos_config::expectations::{Breaker, Check};

use super::common::claims::claims;

/// Ada at a desktop, and `files` after her.
fn a_desktop_with(files: &str) -> String {
    format!(
        "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
         desktop:\n  users: [ada]\n{files}"
    )
}

/// The claim of what `text/html` opens in, of `source`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own text or lookup: no field of the schema"
)]
fn opens(source: &str) -> (Option<String>, Breaker) {
    let claim = claims(source)
        .into_iter()
        .find(|expectation| expectation.id == "desktop:opens/text/html")
        .unwrap_or_else(|| panic!("no claim of what text/html opens in"));
    let Check::DefaultApplication { media_type, entry } = claim.check else {
        panic!("a default application: {:?}", claim.check);
    };
    assert_eq!(media_type, "text/html");
    (entry, claim.breaker)
}

#[test]
fn a_page_opens_in_chromium_unless_the_project_lays_its_own_defaults() {
    let (entry, breaker) = opens(&a_desktop_with(""));
    assert_eq!(entry.as_deref(), Some("chromium.desktop"));
    // Every entry hidden, whichever the defaults name.
    assert!(
        matches!(&breaker, Breaker::Commands { breaks, mends }
            if breaks.contains("tmpfs") && breaks.ends_with("/usr/share/applications")
                && mends == "umount /usr/share/applications"),
        "{breaker:?}"
    );
    // A file elsewhere, or a list in a directory GIO does not read, leaves
    // Chromium the default.
    for to in ["/etc/thing", "/opt/mimeapps.list"] {
        let files = format!("files:\n  - from: ./f\n    to: {to}\n");
        assert_eq!(
            opens(&a_desktop_with(&files)).0.as_deref(),
            Some("chromium.desktop"),
            "{to}"
        );
    }
    // The project's own list, a desktop's own, or a tree copied where GIO
    // reads lists: any application installed there will do.
    for to in [
        "/etc/xdg/mimeapps.list",
        "/etc/xdg/gnome-mimeapps.list",
        "/usr/local/share/applications/mimeapps.list",
        "/etc/xdg\n    recursive: true\n    dot_files: false",
    ] {
        let files = format!("files:\n  - from: ./f\n    to: {to}\n");
        assert_eq!(opens(&a_desktop_with(&files)).0, None, "{to}");
    }
}

#[test]
fn a_machine_without_a_desktop_session_claims_neither() {
    assert!(
        !claims("")
            .iter()
            .any(|expectation| expectation.id.starts_with("desktop:"))
    );
}
