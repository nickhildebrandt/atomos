// SPDX-License-Identifier: Apache-2.0

//! A desktop session on the machine's screen, for the people it names
//! (Q-465: a desktop is what a configuration with a desktop session is,
//! never a label).
//!
//! Absent means the machine has no desktop session: nothing graphical, no
//! browser, no manual in HTML. Present, the block says the one thing nothing
//! else in the file can: **who** sits at the machine -- `users`, persons'
//! accounts the file's `users` declares. What every desktop session carries
//! follows from the block being there, and is not written:
//!
//! - **the atomos Manual**, built as HTML with its own offline search, at
//!   [`MANUAL`], where every app's Help opens its page (the owner,
//!   2026-12-20: no Help app, no online fallback);
//! - **a browser** that opens it, Chromium, the default for `text/html` the
//!   freedesktop way, so that a page handed to the desktop opens in it;
//! - **the Clocks' alarms**: the service of each person's session that rings
//!   them, [`ALARMS`], and the broker that wakes the suspended machine for
//!   them, [`WAKE`] (decision 0138).
//! - **the person's secrets**: atomos's own Secret Service, [`SECRETS`],
//!   which keeps every app's passwords and keys sealed and hands them out
//!   on the session bus only encrypted (decision 0242).
//! - **realtime scheduling**: the service that grants it to the
//!   compositor's and the sound server's threads of the person at the
//!   screen, [`REALTIME`] (decision 0253).
//!
//! - **the atomos Desktop**: the person's session at boot -- the compositor,
//!   at [`COMPOSITOR`], and every app of the kit, [`APPS`], with their
//!   settings schemas at [`SCHEMAS`] (roadmap M12.1), and the helpers an
//!   app starts, Files's thumbnailer at [`FILES_THUMBNAILER`], the Archive
//!   Manager's archive reader at [`ARCHIVE_READER`] (decision 0139) and the
//!   decode helper at [`PICTURE_LOADER`] (decision 0247).
//!
//! Until the login screen exists (M22.17) the session opens at boot, for
//! the block's **one** person.

use atomos_yaml::Spanned;
use serde::Deserialize;

use crate::error::Error;

/// Where the atomos Manual's HTML is on a machine with a desktop session: the
/// path Debian's package lays it at too (Q-407), and the one every app's Help
/// opens a page under (`atomos_desktop_kit::help::DIRECTORY`).
pub const MANUAL: &str = "/usr/share/doc/atomos/html";

/// The browser's desktop entry, which a desktop session's `text/html` opens
/// in: Chromium's, as Debian's package installs it.
pub const BROWSER: &str = "chromium.desktop";

/// Where the build puts the service of a person's session that rings the
/// Clocks' alarms and timers while the Clocks are closed (decision 0138):
/// beside atomos's other programs.
pub const ALARMS: &str = "/usr/lib/atomos/atomos-clocks-alarms";

/// Where the build puts the broker that wakes the suspended machine for a
/// person's alarm (decision 0138): beside atomos's other programs.
pub const WAKE: &str = "/usr/lib/atomos/atomos-wake";

/// Where the build puts the service that grants realtime scheduling to
/// the compositor's and the sound server's threads (decision 0253): beside
/// atomos's other programs.
pub const REALTIME: &str = "/usr/lib/atomos/atomos-realtime";

/// The alarm service's user unit, the one unit the broker that wakes the
/// machine answers (`atomos_wake::peer::SERVICE`).
pub const ALARMS_UNIT: &str = "atomos-clocks-alarms.service";

/// The name the alarm service owns on the person's session bus, and the
/// identity its notifications are shown under: the GPL crate's
/// `interface::NAME`, written here again because an Apache crate depends on
/// none of the GPL's (CONTRIBUTING §11), and held equal to it by that
/// crate's test.
pub const ALARMS_BUS_NAME: &str = "de.ts13.atomos.Clocks.Alarms";

/// The Clocks app's identifier: its icon's name, which the alarm service's
/// notifications show, its unit's (`app-<identifier>.service`) and its name
/// on the session bus, which the alarm service activates it by for a
/// ringing alarm where no notification server runs. The GPL crates'
/// `interface::CLOCKS`, written here again and held equal to it by the
/// alarm service's test, as [`ALARMS_BUS_NAME`] is.
pub const CLOCKS: &str = "de.ts13.atomos.Clocks";

/// Where the build puts atomos's own Secret Service, the provider of
/// `org.freedesktop.secrets` in each person's session (decision 0242):
/// beside atomos's other programs.
pub const SECRETS: &str = "/usr/lib/atomos/atomos-secret-service";

/// The compositor, as the image carries it: atomos's own program, which no
/// person starts by name, so under `/usr/lib/atomos` with the others.
pub const COMPOSITOR: &str = "/usr/lib/atomos/atomos-compositor";

/// Files's thumbnailer, as the image carries it: the confined helper Files
/// starts to decode a picture (decisions 0139 and 0235), which no person
/// starts by name. The GPL crate's `application::THUMBNAILER`, written here
/// again because an Apache crate depends on none of the GPL's (CONTRIBUTING
/// §11), and held equal to it by Files's test.
pub const FILES_THUMBNAILER: &str = "/usr/libexec/atomos/atomos-files-thumbnailer";
/// `atomos-init`, as a machine with a desktop session carries it in its
/// root: run by [`CONSOLES_UNIT`] with [`CONSOLES_WORD`], it puts every
/// console back on the screen that the kernel's line keeps them off
/// (decision 0269), so that a failure never leaves the firmware's logo
/// standing. `atomos_init::boot::IN_THE_ROOT`, written here again for the
/// build and held equal to it by the build's test.
pub const CONSOLES_PROGRAM: &str = "/usr/lib/atomos/atomos-init";

/// The word [`CONSOLES_PROGRAM`] is run with:
/// `atomos_init::boot::CONSOLES_ONTO_THE_SCREEN`, held equal to it alike.
pub const CONSOLES_WORD: &str = "consoles-onto-the-screen";

/// The unit that runs it, as root, where a failure starts it: emergency
/// and rescue mode, and the desktop's session once it failed for good.
/// `atomos_init::boot::CONSOLES_UNIT`, held equal to it alike.
pub const CONSOLES_UNIT: &str = "atomos-consoles.service";

/// The units systemd's emergency and rescue modes run their shell in, over
/// each of which the desktop's module lays a drop-in that starts
/// [`CONSOLES_UNIT`] before it. `atomos_init::slot::RESCUE_UNITS`, held
/// equal to it by the build's test.
pub const RESCUE_UNITS: [&str; 2] = ["emergency.service", "rescue.service"];

/// The Archive Manager's archive reader, as the image carries it: the
/// confined helper that parses each archive the app opens, in a process of
/// its own (decisions 0114 and 0139), which no person starts by name. The
/// GPL crate's `application::READER`, written here again because an Apache
/// crate depends on none of the GPL's (CONTRIBUTING §11), and held equal to
/// it by that crate's test.
pub const ARCHIVE_READER: &str = "/usr/libexec/atomos/atomos-archive-reader";

/// The decode helper, as the image carries it: the confined helper a
/// program starts to decode a picture it must not trust (decisions 0139
/// and 0247) -- the Settings, the person's picture -- which no person
/// starts by name. The GPL crate's `client::PROGRAM` (`atomos-picture`),
/// written here again because an Apache crate depends on none of the GPL's
/// (CONTRIBUTING §11), and held equal to it by that crate's test.
pub const PICTURE_LOADER: &str = "/usr/libexec/atomos/atomos-picture-loader";

/// The atomos Desktop's internal programs, as the Filesystem Hierarchy
/// Standard has `/usr/lib`'s and `/usr/libexec`'s: those a unit runs and no
/// person starts by name -- the compositor, the broker that wakes the
/// machine, the alarm service, the Secret Service and the grant of realtime
/// scheduling, under `/usr/lib/atomos` with atomos's others -- and the
/// helpers an app runs, Files's thumbnailer, the Archive Manager's archive
/// reader and the decode helper, under `/usr/libexec/atomos`; each
/// delivered with the desktop and laid into every image with a desktop
/// session. The one list of them: the packaging, the manual's bundle, the
/// release's flags and the package check all read it.
pub const INTERNAL_PROGRAMS: [&str; 8] = [
    COMPOSITOR,
    WAKE,
    ALARMS,
    SECRETS,
    REALTIME,
    FILES_THUMBNAILER,
    ARCHIVE_READER,
    PICTURE_LOADER,
];

/// What of the atomos Desktop an image carries, by what its screen shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carried {
    /// All of it: a desktop session's.
    Whole,
    /// The compositor alone, at [`COMPOSITOR`]: a graphical kiosk's, which
    /// shows one program in it and has no shell, no app and no service of
    /// a person's session (the owner, 2026-12-22).
    Compositor,
}

/// What of the atomos Desktop `config`'s image carries: all of it for a
/// desktop session, the compositor alone for a kiosk on a graphical
/// display, and nothing else -- a kiosk on the console, or no screen of the
/// machine's own.
#[must_use]
pub fn carried(config: &crate::schema::Config) -> Option<Carried> {
    if config.desktop.is_some() {
        return Some(Carried::Whole);
    }
    config
        .kiosk
        .as_ref()
        .filter(|kiosk| kiosk.value.shown_on() == crate::schema::kiosk::Display::Graphical)
        .map(|_| Carried::Compositor)
}

/// Where the kit's compiled settings schemas are, with the schema files
/// they are compiled from: a directory of the atomos Desktop's own, named
/// to GLib by `GSETTINGS_SCHEMA_DIR`, so that Debian's
/// `/usr/share/glib-2.0/schemas/gschemas.compiled`, which its packages'
/// triggers compile, stays theirs.
pub const SCHEMAS: &str = "/usr/share/atomos/desktop/schemas";

/// One app of the atomos Desktop's kit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct App {
    /// Its program, by its name: in `/usr/bin`, which a person starts it by.
    pub program: &'static str,
    /// Its application identifier: its desktop entry's and its icon's name,
    /// its settings schema's and its D-Bus name.
    pub identifier: &'static str,
}

/// Every app of the kit on this atomos, in the order the session starts
/// them: what a machine with a desktop session carries, each with its
/// desktop entry, icons, settings schema and message catalogues.
pub const APPS: [App; 10] = [
    App {
        program: "atomos-text-editor",
        identifier: "de.ts13.atomos.TextEditor",
    },
    App {
        program: "atomos-calculator",
        identifier: "de.ts13.atomos.Calculator",
    },
    App {
        program: "atomos-clocks",
        identifier: "de.ts13.atomos.Clocks",
    },
    App {
        program: "atomos-sound-recorder",
        identifier: "de.ts13.atomos.SoundRecorder",
    },
    App {
        program: "atomos-archive-manager",
        identifier: "de.ts13.atomos.ArchiveManager",
    },
    App {
        program: "atomos-system-settings",
        identifier: "de.ts13.atomos.SystemSettings",
    },
    App {
        program: "atomos-files",
        identifier: "de.ts13.atomos.Files",
    },
    App {
        program: "atomos-console",
        identifier: "de.ts13.atomos.Console",
    },
    App {
        program: "atomos-camera",
        identifier: "de.ts13.atomos.Camera",
    },
    App {
        program: "atomos-system-monitor",
        identifier: "de.ts13.atomos.SystemMonitor",
    },
];

/// The manual's table of contents, as the build that made this atomos read
/// it: what [`pages`] reads the desktop's pages from, so that the pages a
/// machine is held to carry are the manual's own list, never a second one.
const SUMMARY: &str = include_str!("../../../../manual/src/SUMMARY.md");

/// The heading of the manual's part about the desktop, in [`SUMMARY`].
const PART: &str = "# The atomos Desktop";

/// The desktop session.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Desktop {
    /// The people who sit at the machine: persons' accounts `users`
    /// declares, each once -- one, until the login screen exists. The
    /// block's one field, so required.
    pub users: Vec<Spanned<String>>,
}

/// The HTML pages of the manual's desktop part, relative to [`MANUAL`],
/// in the order its table of contents lists them: `desktop/index.html`, the
/// overview, then a page each app's Help opens, `desktop/calculator.html`.
///
/// Read from the manual's own table of contents, its part `The atomos
/// Desktop`: a page listed there is a page the build makes (mdBook writes
/// `<page>.md` as `<page>.html`), and a page added there is one every
/// desktop is held to carry, with nothing else to change.
#[must_use]
pub fn pages() -> Vec<String> {
    pages_of(SUMMARY)
}

/// [`pages`], of the table of contents `summary`.
fn pages_of(summary: &str) -> Vec<String> {
    summary
        .lines()
        .skip_while(|line| line.trim() != PART)
        .skip(1)
        .take_while(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let (_, link) = line.trim_start().strip_prefix("- [")?.split_once("](")?;
            let page = link.strip_suffix(')')?.strip_suffix(".md")?;
            Some(format!("{page}.html"))
        })
        .collect()
}

/// Check the block on its own terms: somebody named, each person once.
/// Whether each is a person `users` declares, and what the block goes with,
/// is coherence.
///
/// # Errors
///
/// [`Error::Invalid`] at a block that names nobody, or at an account named
/// twice.
pub(super) fn validate(path: &str, desktop: &Spanned<Desktop>) -> Result<(), Error> {
    if desktop.value.users.is_empty() {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: super::at(desktop),
            field: "desktop.users".to_owned(),
            problem: "a desktop session for nobody".to_owned(),
            expected: "the persons' accounts that sit at the machine: users: [ada]".to_owned(),
            found: "[]".to_owned(),
            remedy: "name the people the machine's screen is for, each a person `users` \
                     declares; a machine whose screen is for nobody writes no `desktop`"
                .to_owned(),
        }
        .at());
    }
    super::once(path, &desktop.value.users, "desktop.users", "account")
}

#[cfg(test)]
mod tests {
    use super::pages_of;

    #[test]
    fn the_pages_are_the_desktop_part_of_the_table_of_contents_and_nothing_else() {
        let summary = "# Summary\n\n- [Introduction](index.md)\n\n# The atomos Desktop\n\n\
                       - [The atomos Desktop](desktop/index.md)\n  - [Calculator](desktop/\
                       calculator.md)\n  - [Draft]()\n\n# Reference\n\n- [Commands](reference/\
                       commands.md)\n";
        assert_eq!(
            pages_of(summary),
            ["desktop/index.html", "desktop/calculator.html"]
        );
        // A table of contents without the part names no page.
        assert_eq!(
            pages_of("# Summary\n\n- [Introduction](index.md)\n"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn the_manual_s_own_desktop_part_names_every_app_s_page() {
        let pages = super::pages();
        for app in [
            "calculator",
            "clocks",
            "sound-recorder",
            "archive-manager",
            "files",
        ] {
            assert!(
                pages.contains(&format!("desktop/{app}.html")),
                "{app} in {pages:?}"
            );
        }
        assert_eq!(
            pages.first().map(String::as_str),
            Some("desktop/index.html")
        );
    }
}
