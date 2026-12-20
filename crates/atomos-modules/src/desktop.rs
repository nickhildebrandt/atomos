// SPDX-License-Identifier: Apache-2.0

//! `desktop` — what a desktop session needs of the image (Q-465): the
//! browser, and the browser as what a page opens in.
//!
//! The seed of the atomos Desktop's module (roadmap M12.1), which grows it by
//! the compositor, the login and the session's units. What it does today is
//! what every app's Help needs (M12.16, the owner, 2026-12-20: no Help app,
//! no online fallback): F1 hands the app's page of the manual,
//! `file:///usr/share/doc/atomos/html/<page>.html`, to `GtkUriLauncher`, and
//! the page has to open in a browser, offline, with the manual's own search.
//!
//! - **The browser**: Chromium with its languages, as every module installs
//!   it ([`crate::browser`]).
//! - **The browser as the default** for web pages, the freedesktop way: a
//!   `mimeapps.list` in `/usr/share/applications`, the place the MIME
//!   applications associations specification gives the distribution's
//!   defaults, naming Chromium's desktop entry for `text/html`,
//!   `application/xhtml+xml` and the `http` and `https` schemes. GIO reads it
//!   for every person of the machine; a person's own choice, in their
//!   `~/.config/mimeapps.list`, comes before it, as the specification has it.
//! - **The manual** itself is not a module's: it is atomos's own, laid into
//!   the image from beside the program that builds it, as its own programs
//!   are, at `atomos_config::schema::desktop::MANUAL`.

use atomos_config::schema::Config;
use atomos_config::schema::desktop::BROWSER;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "desktop";

/// The distribution's defaults of what a type opens in.
pub const DEFAULTS: &str = "/usr/share/applications/mimeapps.list";

/// What opens in the browser: a page, as a file and by its address.
const OPENED: &[&str] = &[
    "text/html",
    "application/xhtml+xml",
    "x-scheme-handler/http",
    "x-scheme-handler/https",
];

/// The module.
#[derive(Debug)]
pub struct Desktop;

impl Module for Desktop {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(desktop) = &config.desktop else {
            return Ok(Vec::new());
        };
        let packages = crate::browser::PACKAGES;
        Ok(vec![
            apt::installing(
                Step::new(
                    ID,
                    "Install desktop session's browser, the default for web pages",
                    crate::limits::INSTALLS,
                ),
                packages.iter().copied(),
            )
            .writes(Place::path(DEFAULTS))
            .declared("desktop", atomos_config::schema::at(desktop))
            // The run installs what the step declared.
            .with("packages", packages.join(" ")),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        apt::install(build, &Request::declared(step)?)?;
        systemfile::install(
            build.image,
            &SystemFile {
                path: DEFAULTS.to_owned(),
                contents: defaults(),
                because: "what a page opens in on the desktop session (desktop)".to_owned(),
            },
        )
    }
}

/// The defaults: every type a page is, opened in the browser.
fn defaults() -> String {
    std::iter::once("[Default Applications]".to_owned())
        .chain(OPENED.iter().map(|opened| format!("{opened}={BROWSER}")))
        .map(|line| line + "\n")
        .collect()
}
