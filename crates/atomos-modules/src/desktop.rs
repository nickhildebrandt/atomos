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
//! - **The Clocks' alarms** (decision 0138): each person's alarm service, a
//!   user unit of the session's infrastructure (`session.slice`) started
//!   with the graphical session and by its bus name, D-Bus activating it
//!   through systemd -- with a hidden desktop entry, so that its
//!   notifications carry the Clocks' name and icon; and the broker that
//!   wakes the suspended machine for them, `atomos-wake`, a user of the
//!   moment whose one capability is `CAP_WAKE_ALARM`, started by its socket.
//!   The two programs are atomos's own, laid by the build beside the
//!   others; the units and files that run them are this module's, with the
//!   libraries the service links (GLib, GIO, `GStreamer`), the plugins that
//!   play the bell's Ogg Vorbis, and the session's bus.

use atomos_config::schema::Config;
use atomos_config::schema::desktop::{ALARMS, ALARMS_BUS_NAME, ALARMS_UNIT, BROWSER, CLOCKS_ICON};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd::{self, Capability, Listening, Network, Service};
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

/// The packages the alarm service needs: the libraries it links -- GLib,
/// GObject and GIO in one, `GStreamer` -- the plugins that play the bell's
/// Ogg Vorbis to the session's sound (`oggdemux`, `vorbisdec`,
/// `audioconvert` in the base set, `autoaudiosink`'s sinks in the good
/// one), and the session's bus, which a person's service manager starts and
/// the service owns its name on.
pub const ALARMS_PACKAGES: [&str; 5] = [
    "libglib2.0-0t64",
    "libgstreamer1.0-0",
    "gstreamer1.0-plugins-base",
    "gstreamer1.0-plugins-good",
    "dbus-user-session",
];

/// The alarm service's unit's name, without `.service`.
const ALARMS_UNIT_NAME: &str = "atomos-clocks-alarms";

/// The session bus's file that starts the service for its name, through
/// systemd.
pub const ALARMS_BUS_FILE: &str = "/usr/share/dbus-1/services/de.ts13.atomos.Clocks.Alarms.service";

/// The hidden desktop entry the service's notifications are shown under.
pub const ALARMS_ENTRY: &str = "/usr/share/applications/de.ts13.atomos.Clocks.Alarms.desktop";

/// The broker's service, without `.service`; its socket has its name.
pub const BROKER: &str = "atomos-wake";

/// What marks the step of the alarms, among the module's.
const PART: &str = "part";

/// The step of the alarms.
const ALARMS_PART: &str = "alarms";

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
        let alarms = apt::installing(
            Step::new(
                ID,
                "Install the Clocks' alarm service and the broker that wakes the machine for it",
                crate::limits::INSTALLS,
            ),
            ALARMS_PACKAGES.iter().copied(),
        );
        let alarms = systemd::written_by(&broker())
            .into_iter()
            .chain(alarms_unit().written())
            .fold(alarms, Step::writes)
            .writes(Place::path(ALARMS_BUS_FILE))
            .writes(Place::path(ALARMS_ENTRY))
            .declared("desktop", atomos_config::schema::at(desktop))
            .with(PART, ALARMS_PART)
            .with("packages", ALARMS_PACKAGES.join(" "));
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
            alarms,
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        apt::install(build, &Request::declared(step)?)?;
        if step.inputs.get(PART).map(String::as_str) == Some(ALARMS_PART) {
            return alarms_laid(build);
        }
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

/// The broker that wakes the suspended machine for a person's alarm
/// (decision 0138): a user of the moment whose one capability is
/// `CAP_WAKE_ALARM`, started by its socket's first connection and handed
/// the socket, reaching local sockets alone, reading logind's records of
/// the people -- under the whole baseline, `ProtectProc=invisible` among
/// it, as it reads which processes are the alarm service from the control
/// groups' files. One process, one thread, a descriptor for each
/// connection and each timer.
#[must_use]
pub fn broker() -> Service {
    Service {
        capabilities: vec![Capability::WakeAlarm],
        readable: vec!["/run/systemd/users".to_owned()],
        listening: Some(Listening {
            path: atomos_wake::serving::SOCKET.to_owned(),
            mode: 0o666,
        }),
        limits: systemd::Limits {
            memory: Some("32M".to_owned()),
            tasks: Some(2),
            ..systemd::Limits::default()
        },
        ..Service::new(
            BROKER,
            "Wake the suspended machine when a person's alarm or timer is due",
        )
        .running(&[atomos_wake::serving::PROGRAM])
        .reaching(Network::Unix)
    }
}

/// The alarm service's user unit: a D-Bus service of the session's
/// infrastructure, started with the graphical session or by its name, its
/// process in the control group the broker answers.
#[must_use]
pub fn alarms_unit() -> systemd::UserService<'static> {
    systemd::UserService {
        name: ALARMS_UNIT_NAME,
        description: "The Clocks' alarms and timers, rung while the Clocks are closed",
        bus_name: ALARMS_BUS_NAME,
        program: ALARMS,
        slice: "session.slice",
        with: "graphical-session.target",
        because: &[
            "The session's infrastructure, where the broker that wakes the",
            "machine looks for it (decision 0138).",
        ],
    }
}

/// The session bus's file that starts the alarm service for its name: by
/// systemd, never by the bus itself.
#[must_use]
pub fn alarms_bus_file() -> String {
    format!(
        "[D-BUS Service]\n\
         Name={ALARMS_BUS_NAME}\n\
         Exec=/bin/false\n\
         SystemdService={ALARMS_UNIT}\n"
    )
}

/// The alarm service's desktop entry: hidden from every list, there so
/// that its notifications carry the Clocks' name and icon.
#[must_use]
pub fn alarms_entry() -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Clocks\n\
         Icon={CLOCKS_ICON}\n\
         Exec={ALARMS}\n\
         NoDisplay=true\n\
         X-GNOME-UsesNotifications=true\n"
    )
}

/// The alarms' units and files laid into the image: the broker's, through
/// the unit module, and the service's, which no system unit is.
fn alarms_laid(build: &mut Build<'_>) -> Result<(), Error> {
    systemd::install(build.image, &broker())?;
    systemd::install_user(build.image, &alarms_unit())?;
    for (path, contents, because) in [
        (
            ALARMS_BUS_FILE,
            alarms_bus_file(),
            "the alarm service started for its name on the session bus (desktop)",
        ),
        (
            ALARMS_ENTRY,
            alarms_entry(),
            "the name and icon of the alarm service's notifications (desktop)",
        ),
    ] {
        systemfile::install(
            build.image,
            &SystemFile {
                path: path.to_owned(),
                contents,
                because: because.to_owned(),
            },
        )?;
    }
    Ok(())
}
