// SPDX-License-Identifier: Apache-2.0

//! A desktop session's image: the browser, and the browser as what a page
//! opens in (Q-465, M12.16).
//!
//! What is written for it, run against an in-memory image with a stand-in
//! for the sandbox. Whether a page opens in it on a running machine, and
//! whether the manual is there whole, are the claims' to ask of a booted one.

mod common;

use common::build;
use common::files::text;
use common::sandboxes::Recording;

/// The distribution's defaults of what a type opens in.
const DEFAULTS: &str = "/usr/share/applications/mimeapps.list";

/// A desktop session for Ada, with whatever else the machine is.
fn desktop(rest: &str) -> String {
    format!(
        "{rest}users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
         users: [ada]\n"
    )
}

#[test]
fn a_machine_without_a_desktop_session_carries_no_browser_and_no_defaults() {
    let sandbox = Recording::default();
    let image = build("", &sandbox);
    assert!(!image.exists(DEFAULTS));
    let asked = sandbox.installed();
    assert!(!asked.iter().any(|word| word == "chromium"), "{asked:?}");
}

#[test]
fn a_desktop_session_s_pages_open_in_the_browser() {
    let defaults = text(&build(&desktop(""), &Recording::default()), DEFAULTS);
    assert!(
        defaults.starts_with("# Written by atomos: what a page opens in on the desktop session"),
        "{defaults}"
    );
    assert!(
        defaults.ends_with(
            "[Default Applications]\ntext/html=chromium.desktop\napplication/xhtml+xml=\
             chromium.desktop\nx-scheme-handler/http=chromium.desktop\nx-scheme-handler/\
             https=chromium.desktop\n"
        ),
        "{defaults}"
    );
    // And by the claim's own entry: the one the image is held to.
    assert!(
        defaults.contains(&format!(
            "text/html={}\n",
            atomos_config::schema::desktop::BROWSER
        )),
        "{defaults}"
    );
}

#[test]
fn the_browser_comes_with_its_languages_whatever_the_locale() {
    // The owner, 2026-12-20: Chromium's languages always beside it.
    for system in ["locale: de_DE.UTF-8\n", "locale: en_US.UTF-8\n", ""] {
        let sandbox = Recording::default();
        let _ = build(&desktop(system), &sandbox);
        let asked = sandbox.installed();
        for package in ["chromium", "chromium-l10n"] {
            assert!(
                asked.iter().any(|word| word == package),
                "{system:?}: {asked:?}"
            );
        }
    }
}
