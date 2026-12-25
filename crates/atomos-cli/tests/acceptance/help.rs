// SPDX-License-Identifier: Apache-2.0

//! What F1 opens on a desktop machine (roadmap M12.16): the atomos Manual's
//! HTML at /usr/share/doc/atomos/html, claimed whole by the machine itself
//! -- every page of its desktop part, what it loads and links to, its
//! search index -- and a page handed to the desktop opening in Chromium, as
//! GIO resolves it.

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use super::booted::{reported, tail};

/// The claims of the manual's desktop part and of the browser that opens
/// it, read back as the machine's test daemon `answered` them on its own
/// line (`Machine::answered`): every page answered with its search index,
/// and text/html opening in Chromium.
pub(crate) fn the_manual_and_its_browser_answered(answered: &str) {
    // Every page of the desktop part, and the browser, answered -- each line
    // read back as the daemon said it: what a page loads, its search index,
    // and what text/html opens in.
    let pages = atomos_config::schema::desktop::pages();
    for page in [
        "calculator",
        "clocks",
        "sound-recorder",
        "archive-manager",
        "files",
    ] {
        assert!(
            pages.contains(&format!("desktop/{page}.html")),
            "the manual's desktop part has no page for the {page}: {pages:?}"
        );
    }
    for page in &pages {
        let line = reported(answered)
            .into_iter()
            .find(|line| line.starts_with(&format!("TESTD ok desktop:manual/{page} ")))
            .unwrap_or_else(|| panic!("{page} was not answered:\n{}", tail(answered)));
        assert!(
            line.contains("and its search index, /usr/share/doc/atomos/html/searchindex"),
            "{line}"
        );
        println!("{line}");
    }
    let opens = reported(answered)
        .into_iter()
        .find(|line| line.starts_with("TESTD ok desktop:opens/text/html "))
        .unwrap_or_else(|| panic!("text/html was not answered:\n{}", tail(answered)));
    assert!(
        opens.contains(
            "text/html opens in chromium.desktop (/usr/share/applications/chromium.desktop), \
             which runs /usr/bin/chromium, the default /usr/share/applications/mimeapps.list names"
        ),
        "{opens}"
    );
    println!("{opens}");
}
