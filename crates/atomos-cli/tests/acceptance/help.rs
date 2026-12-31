// SPDX-License-Identifier: Apache-2.0

//! What F1 opens on a machine with a desktop session (roadmap M12.16): the
//! atomos Manual's HTML at /usr/share/doc/atomos/html, claimed whole by the
//! machine itself -- every page of its desktop part, what it loads and links
//! to, its search index -- and a page handed to the desktop opening in
//! Chromium, as GIO resolves it.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use atomos_testkit_machines::qemu::Transcript;

use super::booted::{reported, tail};

/// The claims of the manual's desktop part and of the browser that opens
/// it, read back as the machine's test daemon `said` them, its transcript:
/// every page answered with its search index, and text/html opening in
/// Chromium.
pub(crate) fn the_manual_and_its_browser_answered(said: &impl AsRef<Transcript>) {
    let said = said.as_ref();
    // Every page of the desktop part, and the browser, answered -- each line
    // read back as the daemon said it: what a page loads, its search index,
    // and what text/html opens in. The part is the manual's desktop
    // directory whole, each app's page among it (R23.11: atomos-config's
    // `the_manual_s_own_desktop_part_lists_every_page_of_its_directory_once`
    // and each app's conformance test), so every app's page is answered
    // here, after the part's overview.
    let pages = atomos_config::schema::desktop::pages();
    assert_eq!(
        pages.first().map(String::as_str),
        Some("desktop/index.html"),
        "the manual's desktop part begins with its overview: {pages:?}"
    );
    for page in &pages {
        let line = reported(said)
            .into_iter()
            .find(|line| line.starts_with(&format!("TESTD ok desktop:manual/{page} ")))
            .unwrap_or_else(|| panic!("{page} was not answered:\n{}", tail(said)));
        assert!(
            line.contains("and its search index, /usr/share/doc/atomos/html/searchindex"),
            "{line}"
        );
        println!("{line}");
    }
    let opens = reported(said)
        .into_iter()
        .find(|line| line.starts_with("TESTD ok desktop:opens/text/html "))
        .unwrap_or_else(|| panic!("text/html was not answered:\n{}", tail(said)));
    assert!(
        opens.contains(
            "text/html opens in chromium.desktop (/usr/share/applications/chromium.desktop), \
             which runs /usr/bin/chromium, the default /usr/share/applications/mimeapps.list names"
        ),
        "{opens}"
    );
    println!("{opens}");
}
