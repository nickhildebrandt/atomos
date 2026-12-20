// SPDX-License-Identifier: Apache-2.0

//! The desktop session, claimed on the running machine (Q-465): what every
//! app's Help opens is there, and opens.
//!
//! **The manual's desktop pages** -- each page of its part The atomos
//! Desktop, the pages Help opens among them -- are there whole: the page,
//! what it loads and links to, and the search index it names, so that the
//! page shows and its search works with no network. The pages are the
//! manual's own list ([`crate::schema::desktop::pages`]), never a second.
//!
//! **A page handed to the desktop opens in the browser**: `text/html`
//! resolves to Chromium's desktop entry as GIO resolves it for
//! `GtkUriLauncher`, with its program there to run. Chromium is the desktop
//! image's browser and owns `text/html` (Q-528); a project that lays a
//! `mimeapps.list` of its own (`files`) chooses another, and the claim is
//! then that the type opens in an application installed on the machine,
//! whichever the project's list names.
//!
//! A machine without a desktop session is claimed to have neither by having
//! no claim of either: what it does not carry is the image's business, and
//! the image tree's test holds it.

use super::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::desktop::{BROWSER, MANUAL, pages};
use crate::schema::{Config, FileCopy};

/// The directories GIO reads a `mimeapps.list` from on a machine, as the
/// MIME applications associations specification gives them: the
/// administrator's and the distribution's.
const DEFAULTS_READ_FROM: [&str; 3] = [
    "/etc/xdg",
    "/usr/local/share/applications",
    "/usr/share/applications",
];

/// The applications directory a breaker hides: where Chromium's entry and
/// every other browser's Debian package puts its own.
const APPLICATIONS: &str = "/usr/share/applications";

/// Whether a project's own files lay a list of defaults GIO reads: a
/// `mimeapps.list` -- or a desktop's own `<desktop>-mimeapps.list` -- in a
/// directory it reads, or a tree copied into one.
fn lays_its_own_defaults(files: &[FileCopy]) -> bool {
    files.iter().any(|file| {
        let to = std::path::Path::new(&file.to.value);
        let named = to
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == "mimeapps.list" || name.ends_with("-mimeapps.list"));
        let into_read = |path: &std::path::Path| {
            DEFAULTS_READ_FROM
                .iter()
                .any(|dir| path == std::path::Path::new(dir))
        };
        (named && to.parent().is_some_and(into_read)) || into_read(to)
    })
}

/// What a desktop session's machine claims.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(desktop) = &config.desktop else {
        return Vec::new();
    };
    let origin = || Origin::placed("desktop", desktop);
    let mut out: Vec<Expectation> = pages()
        .into_iter()
        .map(|page| {
            let path = format!("{MANUAL}/{page}");
            // Removed: what a missing page is, and what Help then says.
            let aside = format!("/run/atomos-broken-{}", page.replace('/', "-"));
            Expectation {
                breaker: Breaker::Commands {
                    breaks: format!("mv {path} {aside}"),
                    mends: format!("mv {aside} {path}"),
                },
                id: format!("desktop:manual/{page}"),
                level: Level::Two,
                origin: origin(),
                check: Check::ManualPage { path },
            }
        })
        .collect();
    // The browser's program moved aside: an entry GIO passes over, so that
    // the type opens in nothing.
    out.push(Expectation {
        // Every application's entry hidden, the browser's among them,
        // whichever the defaults name: the type opens in nothing.
        breaker: Breaker::Commands {
            breaks: format!(
                "mount -t tmpfs -o mode=0755 atomos-broken-applications {APPLICATIONS}"
            ),
            mends: format!("umount {APPLICATIONS}"),
        },
        id: "desktop:opens/text/html".to_owned(),
        level: Level::Three,
        origin: origin(),
        check: Check::DefaultApplication {
            media_type: "text/html".to_owned(),
            entry: (!lays_its_own_defaults(&config.files)).then(|| BROWSER.to_owned()),
        },
    });
    out
}
