// SPDX-License-Identifier: Apache-2.0

//! `desktop` — the atomos Desktop on the machine's screen, for the person
//! the configuration names (Q-465, roadmap M12.1).
//!
//! The desktop's own programs -- `atomos-compositor` and the kit's apps --
//! and what each needs beside its program, its desktop entry, icons,
//! catalogues and compiled settings schema, are atomos's own, and the build
//! lays them once the steps have run (`atomos_engine::desktop`), as it lays
//! its other programs. What this module does is everything around them:
//!
//! - **The libraries and what they load**, by Debian's packages: GTK 4,
//!   libadwaita, GtkSourceView and GStreamer for the apps, libinput, GBM and
//!   EGL for the compositor; Mesa's drivers, the keymaps, the fonts, the
//!   Adwaita and hicolor icon themes, the MIME database, the SVG loader the
//!   themes' symbolic icons need, and dconf, which keeps a person's
//!   settings (GStreamer's plugins and PipeWire, which the Sound Recorder
//!   records through, decision 0111, are the `media` module's on every
//!   desktop, decision 0220); and the person's own **session bus**
//!   (`dbus-user-session`), which every GLib app's GDBus talks on
//!   (decision 0150).
//! - **The session** ([`SESSION`]): a unit of atomos's that opens a login
//!   session for the person on the first console, through PAM, as logind
//!   keeps every session, and runs the compositor in it. logind starts the
//!   person's own service manager beside the session, with the session bus
//!   in it. The compositor runs under the baseline every unit of atomos's
//!   carries, as the person, never as root; it takes the graphics card and
//!   every input device from logind by their numbers, read from `/sys`, and
//!   its `/dev` holds none of them ([`systemd::Screen::NodesFromLogind`]):
//!   the one descriptor it has of a card or a keyboard is the one logind
//!   hands over and takes back while another session is in front. What its
//!   `/dev` holds are the GPUs' render nodes, which it draws on, sharing
//!   each frame with logind's open of the card to scan it out.
//!   Of the person's runtime directory, which the baseline hides, it has
//!   the session bus's socket alone, bound in read-only at
//!   `/run/atomos-desktop/bus`: the bus its privileged interfaces are
//!   served on (decision 0219).
//! - **The apps**, each a unit of the person's service manager
//!   (`app-<identifier>.service`, the freedesktop naming of an app's unit),
//!   started once the compositor serves -- a path unit watches for its
//!   socket ([`SOCKET`]) and starts the session's target, which binds
//!   `graphical-session.target` -- with the compositor's socket and the
//!   kit's settings schemas in the service manager's environment
//!   ([`ENVIRONMENT`]).
//! - **The browser** that a page opens in, Chromium, the default for
//!   `text/html` the freedesktop way (M12.16): a `mimeapps.list` in
//!   `/usr/share/applications` naming Chromium's entry.
//! - **The Clocks' alarms** (decision 0138): each person's alarm service, a
//!   user unit of the session's infrastructure (`session.slice`) started
//!   with the graphical session and by its bus name, D-Bus activating it
//!   through systemd -- with a hidden desktop entry, so that its
//!   notifications carry the Clocks' name and icon; and the broker that
//!   wakes the suspended machine for them, `atomos-wake`, a user of the
//!   moment whose one capability is `CAP_WAKE_ALARM`, started by its socket.
//!   The two programs are internal programs of the atomos Desktop, laid by
//!   the build from its bundle with the compositor; the units and files
//!   that run them are this module's, with the libraries the service links
//!   (GLib, GIO, `GStreamer`), the plugins that play the bell's Ogg Vorbis,
//!   and the session's bus.
//! - **The person's secrets** (decision 0242): atomos's own Secret Service,
//!   a user unit of the session's infrastructure started with the graphical
//!   session and by its bus name, `org.freedesktop.secrets` -- an internal
//!   program of the atomos Desktop, as the alarm service is -- with
//!   OpenSSL, which it links, and libsecret's `secret-tool`, the person's
//!   own client of it.
//! - **The scanners** (decision 0224): atomos's scan service,
//!   `atomos-scand`, the one owner of every scanner of the local networks,
//!   serving `org.atomos.Scanner` to the apps over Varlink -- a system
//!   service of an account of its own, with no capability, started by its
//!   socket ([`scan_service`]) and ending after a minute nobody asked; its
//!   reach over IP held by the kernel to the local networks and the
//!   multicast DNS groups a browse asks at (`atomos_scand::found`). An
//!   internal program of the atomos Desktop, as the alarms' two are, with
//!   OpenSSL, which it links.
//! - **The person's account's memory** (Q-229, measurement 0193): their
//!   account's slice held to what every login together may, where every
//!   other account holds a quarter ([`atomos_config::memory`]).
//!
//! ## What stands in for what is not built yet
//!
//! Said plainly, as the roadmap's rows of the desktop are each built:
//!
//! - **The login** (M22.16, M22.17: the login daemon and the greeter):
//!   there is no login screen yet, so the session opens at boot for the
//!   machine's **one** person, with nothing asked -- an automatic login.
//!   The check step refuses a desktop for more than one person until the
//!   greeter exists. Whoever reaches the machine's keyboard is that person,
//!   and nothing warns of it yet: whether the risk analysis warns of an
//!   automatic login, by the machine's physical security, is the owner's
//!   open question (F49.1, Q-338).
//! - **The shell** (the dock and the overview, M22's shell rows): there is
//!   nothing yet to start an app from, so the session starts every app of
//!   the kit and starts one again two seconds after it is closed; the
//!   person can always reach each.
//! - **The notifications** (M22.12, the shell's notification daemon): no
//!   notification server runs in the session yet, so the notification an
//!   alarm or a timer sends reaches nobody. For a ringing alarm, which asks
//!   the person to Stop or Snooze it, the alarm service opens the Clocks
//!   instead -- by their name on the session bus, which this module's
//!   [`CLOCKS_BUS_FILE`] starts them for by their unit -- whose ringing page
//!   has both. Whether the bell is heard is not yet measured in QEMU.
//! - **The apps' own confinement** (M22.3, the sandbox helper): an app runs
//!   as the person, in the person's service manager, unconfined, as a
//!   GNOME app does -- and so reaches a scanner of the local network
//!   itself, past the scan service; its sandbox without a route to scanners
//!   waits for that helper.
//! - **The scan service's reach held to the scanners found** (M22.130): it
//!   may reach every address of the local networks, where a browse's
//!   answer could point it at any device of them for a TLS `ClientHello`,
//!   until a map of the addresses each browse admitted holds it to those.
//!
//! ## What it takes from where it already lives
//!
//! The keyboard is the machine's (`keyboard`), which the compositor reads
//! from `/etc/default/keyboard`; the language is the machine's locale, which
//! every app reads; the person is a person `users` declares, with a home.

use atomos_config::error::Location;
use atomos_config::memory::Shares;
use atomos_config::schema::desktop::{
    ALARMS, ALARMS_BUS_NAME, ALARMS_UNIT, APPS, BROWSER, CLOCKS, COMPOSITOR, SCAND, SCAND_SOCKET,
    SCHEMAS, SECRETS, WAKE,
};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::person::{self, Unit};
use crate::systemd::{
    self, Amount, Bounded, Capability, Framing, Kind, Listening, Network, PersonBus, Protection,
    Restart, Screen, Service, Session, User,
};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "desktop";

/// The distribution's defaults of what a type opens in.
pub const DEFAULTS: &str = "/usr/share/applications/mimeapps.list";

/// The session's unit: the person logged in on the first console, and the
/// compositor in the session.
pub const SESSION: &str = "atomos-desktop";

/// The PAM service the session is opened through, and its file.
const PAM: &str = "atomos-desktop";

/// Where it is.
const PAM_FILE: &str = "/etc/pam.d/atomos-desktop";

/// The console the session is on.
const CONSOLE: u8 = 1;

/// The compositor's runtime directory: the session unit's own, which
/// systemd makes before the confinement exists -- the one logind makes under
/// `/run/user` comes after it, and inside the confinement it is not there --
/// the person's alone (mode 0700), and gone when the session ends.
const RUNTIME: &str = "/run/atomos-desktop";

/// Where the compositor finds the person's session bus: its socket, bound
/// into the runtime directory from the person's own (decision 0219).
const BUS: &str = "/run/atomos-desktop/bus";

/// The compositor's socket: the first name it binds in a runtime directory
/// that is new at every start, which the apps connect to by its path.
pub const SOCKET: &str = "/run/atomos-desktop/wayland-1";

/// The person's service manager's environment, from the image: what every
/// app started in it reads.
pub const ENVIRONMENT: &str = "/etc/environment.d/60-atomos-desktop.conf";

/// The name of the person's units of the session: the path unit that
/// starts the session's target once the compositor serves, and the target,
/// which starts every app of the kit and binds `graphical-session.target`.
const UNITS: &str = "atomos-desktop";

/// How many files the compositor may hold open, soft and hard alike: the
/// DMA-BUF planes of 256 clients each at its whole quota
/// (`atomos_wayland::quota::DMABUF_PLANES`, 256 a client), and systemd's
/// own 1024 for everything else -- its sockets, the devices logind hands
/// it, its clients' pools and keymaps. At systemd's 1024 alone, four
/// clients at their quota left no descriptor for the next to connect. The
/// 256 clients are a size, not a bound: the compositor takes any number,
/// and backs off at its ceiling (the accepting socket's F-3).
const COMPOSITOR_FILES: u32 = 256 * 256 + 1024;

/// What an app is started again after, once it was closed or ended.
const RESTARTED_AFTER: &str = "2s";

/// What the desktop installs beside the browser: the libraries its programs
/// link and what those load while they run, each named by Debian's package.
pub const PACKAGES: &[&str] = &[
    // The apps' toolkit, their editor widget, and their sound.
    "libgtk-4-1",
    "libadwaita-1-0",
    "libgtksourceview-5-0",
    "libgstreamer1.0-0",
    "libgstreamer-plugins-base1.0-0",
    // The kit's About and release notes read AppStream data.
    "libappstream5",
    // The Calculator's numbers (decision 0131).
    "libmpc3",
    // The compositor: input, buffers, and the drawing.
    "libinput10",
    "libgbm1",
    "libegl1",
    "libgles2",
    "libxkbcommon0",
    // Mesa's drivers, the software rasteriser among them, for a machine
    // whose graphics has no driver of its own; and the keymaps.
    "libegl-mesa0",
    "libgl1-mesa-dri",
    "xkb-data",
    // The fonts, the icons, the types of files, and the loader the icon
    // themes' symbolic SVG pictures are drawn by.
    "fonts-cantarell",
    "fonts-dejavu-core",
    "adwaita-icon-theme",
    "hicolor-icon-theme",
    "shared-mime-info",
    "librsvg2-common",
    // The person's settings, kept; and the person's own bus.
    "dconf-gsettings-backend",
    "dbus-user-session",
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

/// The session bus's file that starts the Clocks app for its name, through
/// systemd: what the alarm service activates for a ringing alarm where no
/// notification server runs (the stand-in for M22.12).
pub const CLOCKS_BUS_FILE: &str = "/usr/share/dbus-1/services/de.ts13.atomos.Clocks.service";

/// The hidden desktop entry the service's notifications are shown under.
pub const ALARMS_ENTRY: &str = "/usr/share/applications/de.ts13.atomos.Clocks.Alarms.desktop";

/// The broker's service, without `.service`; its socket has its name.
pub const BROKER: &str = "atomos-wake";

/// The packages the Secret Service needs: OpenSSL, which it links (the
/// store's seal, the transfer's exchange and cipher), the session's bus,
/// which it owns `org.freedesktop.secrets` on, and libsecret's
/// `secret-tool`, the person's own client of the secrets -- the libsecret
/// every app of the person's keeps its secrets through.
pub const SECRETS_PACKAGES: [&str; 3] = ["libssl3t64", "dbus-user-session", "libsecret-tools"];

/// The Secret Service's unit's name, without `.service`.
pub const SECRETS_UNIT_NAME: &str = "atomos-secret-service";

/// The name the Secret Service owns on the session bus: the
/// specification's.
pub const SECRETS_BUS_NAME: &str = "org.freedesktop.secrets";

/// The session bus's file that starts the Secret Service for its name,
/// through systemd.
pub const SECRETS_BUS_FILE: &str = "/usr/share/dbus-1/services/org.freedesktop.secrets.service";

/// The packages the scan service needs: OpenSSL, which it links -- the
/// TLS a scanner is spoken to over, held to the key a person confirmed
/// (decision 0224).
pub const SCAN_PACKAGES: [&str; 1] = ["libssl3t64"];

/// The scan service's unit's name, without `.service`: its socket's and its
/// account's too.
pub const SCAN_SERVICE: &str = "atomos-scand";

/// What the scan service may hold in memory at most: SC-5's 48 MiB of a
/// scan at its largest, and room above it. A page is never held whole: it
/// is read from the scanner 64 KiB at a time (`atomos-escl`'s client) and
/// written into the app's pipe 4 KiB at a time (the service's `PIECE`);
/// the service's peak in the desktop machine's scans is measurement 0228's.
const SCAN_MEMORY: &str = "64M";

/// How many tasks the scan service may have: twice the threads it runs at
/// most as it counts them (`atomos_scand::serving::MOST_THREADS`). The
/// service counts a thread out as its work ends, a moment before the
/// kernel does, so the threads counted and as many again that have only
/// their exit left are the most it meets; a limit of the count alone would
/// end the service in that moment. A thread past the limit is the
/// service's end (its `serving`), and systemd starts it again at the next
/// connection.
const SCAN_THREADS: usize = 2 * atomos_scand::serving::MOST_THREADS;

/// What marks the step of the alarms, the step of the session's unit, the
/// step of the Secret Service and the step of the scan service, among the
/// module's.
const PART: &str = "part";

/// The step of the alarms.
const ALARMS_PART: &str = "alarms";

/// The step of the session's unit: one of its own, which reads the
/// person's account for the id whose bus it binds, and so runs once the
/// account is made -- after the packages, whose installing could write
/// any file, the account database among them.
const SESSION_PART: &str = "session";

/// The step of the Secret Service.
const SECRETS_PART: &str = "secrets";

/// The step of the scan service: one of its own, which makes its account,
/// and so reads and writes the account database.
const SCANS_PART: &str = "scans";

/// The step that holds the person's account to what every login together
/// may hold (Q-229, measurement 0193): one of its own for the same reason,
/// as the account's slice is named by its id. Not the memory module's,
/// whose step comes before this module's packages, which come before every
/// account.
const ACCOUNT_PART: &str = "account";

/// The account step's input carrying the id the plan gives the person's
/// account (Q-125), which its drop-in is declared by.
const UID: &str = "uid";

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
        // After the memory module, whose package opens the session. The
        // session's unit, which binds the person's bus by the account's id,
        // is a step that reads the account database: the plan puts it after
        // the account is made. And the scan service's account is made as
        // every account is.
        &[
            systemfile::ID,
            systemd::ID,
            apt::ID,
            account::ID,
            crate::memory::ID,
        ]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(desktop) = &config.desktop else {
            return Ok(Vec::new());
        };
        // The one person the session opens for: the check step refused a
        // desktop for more than one until the login screen exists.
        let planned = atomos_config::accounts::planned(&config.users);
        let shares = Shares::of(config);
        Ok(desktop
            .value
            .users
            .iter()
            .take(1)
            .flat_map(|person| {
                let declared = at(desktop);
                // The session's unit and the account's bound last: they wait
                // for the account, which waits for both installs. A person
                // the file declares no account for is the check's to refuse.
                [
                    session_step(&person.value, declared),
                    alarms_step(&person.value, declared),
                    secrets_step(&person.value, declared),
                    scans_step(&person.value, declared),
                    opened_step(&person.value, declared),
                ]
                .into_iter()
                .chain(
                    planned
                        .get(&person.value)
                        .map(|uid| held_step(&person.value, *uid, shares, declared)),
                )
            })
            .collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let person = step
            .inputs
            .get("person")
            .ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: "a step with no person in it, which the planner does not produce"
                    .to_owned(),
            })?;
        apt::install(build, &Request::declared(step)?)?;
        match step.inputs.get(PART).map(String::as_str) {
            Some(ALARMS_PART) => return alarms_laid(build, person),
            Some(SESSION_PART) => return opened(build, person),
            Some(SECRETS_PART) => return secrets_laid(build, person),
            Some(SCANS_PART) => return scans_laid(build),
            Some(ACCOUNT_PART) => return held(build, person, step),
            _ => {}
        }
        for file in files() {
            systemfile::install(build.image, &file)?;
        }
        for unit in units() {
            person::install(build.image, person, &unit)?;
        }
        Ok(())
    }
}

/// The step that installs the atomos Desktop and opens `person`'s session,
/// declared by the block at `declared`.
fn session_step(person: &str, declared: Location) -> Step {
    let packages = installed();
    written()
        .into_iter()
        .fold(
            apt::installing(
                Step::new(
                    ID,
                    format!("Install the atomos Desktop, {person}'s session, and the browser"),
                    crate::limits::INSTALLS,
                ),
                packages.iter().copied(),
            ),
            Step::writes,
        )
        .declared("desktop", declared)
        .with("person", person.to_owned())
        // The run installs what the step declared.
        .with("packages", packages.join(" "))
}

/// The step that opens `person`'s session at boot, declared by the block at
/// `declared`: the session's unit, with the bus of the person's account.
fn opened_step(person: &str, declared: Location) -> Step {
    systemd::written_by(&unit(person, None))
        .into_iter()
        .fold(
            Step::new(
                ID,
                format!("Open {person}'s session of the atomos Desktop at boot"),
                crate::limits::WRITES,
            )
            .reads(Place::path(crate::account::PASSWD)),
            Step::writes,
        )
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, SESSION_PART)
}

/// The session's unit for `person`, whose account's id it reads in the
/// image.
fn opened(build: &mut Build<'_>, person: &str) -> Result<(), Error> {
    let uid = crate::account::uid(build.image, person).ok_or_else(|| Error::Unsupported {
        module: ID,
        problem: format!(
            "a session for {person:?}, and the image has no such account: the account is made \
             before its session"
        ),
    })?;
    systemd::install(build.image, &unit(person, Some(uid)))
}

/// The drop-in over the slice of the account of id `uid`.
fn held_drop_in(uid: u32) -> String {
    format!("/etc/systemd/system/user-{uid}.slice.d/30-atomos-person.conf")
}

/// The step that holds `person`'s account, of the id `uid` the plan gives
/// it, to what every login together may hold, `shares`, declared by the
/// block at `declared`.
fn held_step(person: &str, uid: u32, shares: Shares, declared: Location) -> Step {
    Step::new(
        ID,
        format!("Hold {person}'s account to what the logins of a desktop session may hold"),
        crate::limits::WRITES,
    )
    .reads(Place::path(crate::account::PASSWD))
    .writes(Place::path(held_drop_in(uid)))
    .declared("desktop", declared)
    .with("person", person.to_owned())
    .with(PART, ACCOUNT_PART)
    .with(UID, uid.to_string())
    .with(crate::memory::SHARES, shares.to_string())
}

/// `person`'s account held to what every login together may, as `step`
/// says: their id as the image has it, which must be the one the plan
/// declared the drop-in by.
fn held(build: &mut Build<'_>, person: &str, step: &Step) -> Result<(), Error> {
    let shares = step
        .inputs
        .get(crate::memory::SHARES)
        .and_then(|said| Shares::said(said));
    let planned = step.inputs.get(UID).and_then(|uid| uid.parse::<u32>().ok());
    let (Some(shares), Some(planned)) = (shares, planned) else {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "a step for {person:?} without the shares and the id of their account, which \
                 the planner does not produce"
            ),
        });
    };
    let uid = crate::account::uid(build.image, person).ok_or_else(|| Error::Unsupported {
        module: ID,
        problem: format!(
            "a desktop session for {person:?}, and the image has no such account: the account \
             is made before its bound"
        ),
    })?;
    if uid != planned {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{person:?} has the id {uid} in the image, and the plan bound the slice of \
                 {planned}: an account the image already had holds the id the name leads to. \
                 Give the person another name"
            ),
        });
    }
    let because = [
        format!(
            "{person}, the desktop session's person: their account holds {}% of the",
            shares.logins
        ),
        format!(
            "memory and {}% more in swap, {}% of it protected, as every login together",
            shares.logins_swapped, shares.logins_protected
        ),
        "may, rather than an account's own (Q-229, measurement 0193).".to_owned(),
    ];
    let because: Vec<&str> = because.iter().map(String::as_str).collect();
    systemd::bound(
        build.image,
        &Bounded {
            unit: &format!("user-{uid}.slice"),
            name: "30-atomos-person",
            because: &because,
            limit: Some(shares.logins),
            swap_limit: Some(shares.logins_swapped),
            protection: Some(Protection::BestEffort(Amount::Share(
                shares.logins_protected,
            ))),
        },
    )
}

/// The step that installs the Clocks' alarm service for `person` and the
/// broker that wakes the machine for it, declared by the block at
/// `declared`.
fn alarms_step(person: &str, declared: Location) -> Step {
    systemd::written_by(&broker())
        .into_iter()
        .chain(person::written_by(&alarms_unit()))
        .fold(
            apt::installing(
                Step::new(
                    ID,
                    "Install the Clocks' alarm service and the broker that wakes the machine \
                     for it",
                    crate::limits::INSTALLS,
                ),
                ALARMS_PACKAGES.iter().copied(),
            ),
            Step::writes,
        )
        .writes(Place::path(ALARMS_BUS_FILE))
        .writes(Place::path(CLOCKS_BUS_FILE))
        .writes(Place::path(ALARMS_ENTRY))
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, ALARMS_PART)
        .with("packages", ALARMS_PACKAGES.join(" "))
}

/// The step that installs the Secret Service for `person`, declared by the
/// block at `declared`.
fn secrets_step(person: &str, declared: Location) -> Step {
    person::written_by(&secrets_unit())
        .into_iter()
        .fold(
            apt::installing(
                Step::new(
                    ID,
                    format!("Install {person}'s Secret Service"),
                    crate::limits::INSTALLS,
                ),
                SECRETS_PACKAGES.iter().copied(),
            ),
            Step::writes,
        )
        .writes(Place::path(SECRETS_BUS_FILE))
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, SECRETS_PART)
        .with("packages", SECRETS_PACKAGES.join(" "))
}

/// The step that installs the scan service, its socket and its account,
/// declared by the block at `declared`: one for the machine, carried with
/// the session's `person`, as the alarms' broker's is.
fn scans_step(person: &str, declared: Location) -> Step {
    let installing = apt::installing(
        Step::new(
            ID,
            "Install the scan service, its socket and its account",
            crate::limits::INSTALLS,
        ),
        SCAN_PACKAGES.iter().copied(),
    );
    // The four account files it reads to choose the account's ids and
    // writes its lines into.
    let step = account::DATABASES.iter().fold(installing, |step, file| {
        step.reads(Place::path(file)).writes(Place::path(file))
    });
    systemd::written_by(&scan_service())
        .into_iter()
        .fold(step, Step::writes)
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, SCANS_PART)
        .with("packages", SCAN_PACKAGES.join(" "))
}

/// The scan service (decision 0224): an account of its own, which owns the
/// scanners' keys a person confirmed in its state directory
/// (`atomos_scand::keys::FILE`), with no capability; started by its
/// socket's first connection and handed the socket -- a stream, Varlink's
/// messages framing themselves -- everyone's to connect to, as it judges
/// each caller by the kernel's word itself (`SO_PEERCRED`, decision 0216).
/// It reaches the local networks alone over IP: their addresses, and the
/// multicast DNS groups a browse asks at, each `atomos_scand::found`'s --
/// and netlink, which glibc asks the interfaces' names over -- and no
/// device: a `/dev` of its own. Nothing wants it: its socket starts it, and
/// it ends after a minute nobody asked.
#[must_use]
pub fn scan_service() -> Service {
    let mut service = Service::new(
        SCAN_SERVICE,
        "Scan with the scanners of the local networks, for the desktop's apps",
    )
    .running(&[SCAND])
    .reaching(Network::Local {
        networks: &atomos_scand::found::LOCAL_NETWORKS,
        groups: &atomos_scand::found::MDNS_GROUPS,
    });
    service.kind = Kind::Notify;
    service.user = User::Fixed(SCAN_SERVICE.to_owned());
    service.netlink = true;
    // No device of the machine's: a /dev of its own, with the pseudo
    // devices in it alone.
    service.private_devices = true;
    // The program and its socket from one source, the configuration's,
    // which names both for the expectations of the finished image: a unit
    // that took one from the configuration and the other from the program
    // would be held to two lists, which the desktop's test holds equal to
    // the program's own (`atomos_scand::serving`).
    service.listening = Some(Listening {
        path: SCAND_SOCKET.to_owned(),
        mode: 0o666,
        framing: Framing::Stream,
    });
    service.directories.state = vec![SCAN_SERVICE.to_owned()];
    service.limits = systemd::Limits {
        memory: Some(SCAN_MEMORY.to_owned()),
        tasks: u32::try_from(SCAN_THREADS).ok(),
        ..systemd::Limits::default()
    };
    service
}

/// The scan service laid into the image: its account, then its unit and
/// its socket.
fn scans_laid(build: &mut Build<'_>) -> Result<(), Error> {
    account::install(build.image, &Account::service(SCAN_SERVICE))?;
    systemd::install(build.image, &scan_service())
}

/// What the desktop installs: the browser, and the desktop's packages.
fn installed() -> Vec<&'static str> {
    crate::browser::PACKAGES
        .iter()
        .chain(PACKAGES)
        .copied()
        .collect()
}

/// Every file the module writes but the units: the browser's defaults, the
/// session's PAM service, and the person's service manager's environment.
fn files() -> Vec<SystemFile> {
    vec![
        SystemFile {
            path: DEFAULTS.to_owned(),
            contents: defaults(),
            because: "what a page opens in on the desktop session (desktop)".to_owned(),
        },
        SystemFile {
            path: PAM_FILE.to_owned(),
            contents: pam(),
            because: "the desktop's session, opened at boot for its person (desktop.users)"
                .to_owned(),
        },
        SystemFile {
            path: ENVIRONMENT.to_owned(),
            contents: environment(),
            because: "what the desktop's apps find the compositor and their settings by \
                      (desktop)"
                .to_owned(),
        },
    ]
}

/// Every place the step writes, the packages it installs aside.
fn written() -> Vec<Place> {
    let mut places: Vec<Place> = files()
        .into_iter()
        .map(|file| Place::path(file.path))
        .collect();
    places.extend(units().iter().flat_map(person::written_by));
    places
}

/// The defaults: every type a page is, opened in the browser.
fn defaults() -> String {
    const OPENED: &[&str] = &[
        "text/html",
        "application/xhtml+xml",
        "x-scheme-handler/http",
        "x-scheme-handler/https",
    ];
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
            framing: Framing::Records,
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
        .running(&[WAKE])
        .reaching(Network::Unix)
    }
}

/// The alarm service's unit, of the person's service manager: a D-Bus
/// service of the session's infrastructure, started with the graphical
/// session or by its name, its process in the control group the broker
/// answers.
#[must_use]
pub fn alarms_unit() -> Unit {
    Unit::Infrastructure {
        name: ALARMS_UNIT_NAME.to_owned(),
        description: "The Clocks' alarms and timers, rung while the Clocks are closed".to_owned(),
        bus_name: ALARMS_BUS_NAME.to_owned(),
        program: ALARMS.to_owned(),
        because: vec![
            "The session's infrastructure, where the broker that wakes the".to_owned(),
            "machine looks for it (decision 0138).".to_owned(),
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

/// The session bus's file that starts the Clocks app for its name: by
/// systemd, as the session starts it -- its unit,
/// `app-de.ts13.atomos.Clocks.service` -- never by the bus itself. What
/// stands in for the notification server (M22.12): the alarm service
/// activates the Clocks for a ringing alarm where none runs.
#[must_use]
pub fn clocks_bus_file() -> String {
    format!(
        "[D-BUS Service]\n\
         Name={CLOCKS}\n\
         Exec=/bin/false\n\
         SystemdService=app-{CLOCKS}.service\n"
    )
}

/// The alarm service's desktop entry: hidden from every list, there so
/// that its notifications carry the Clocks' name and icon, and so that the
/// shell knows it for the provider of the timers' and the alarms' live
/// items it is (`Implements=`, decision 0262; the interface's name written
/// again here, as §11 has the Apache side write the GPL side's names).
#[must_use]
pub fn alarms_entry() -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Clocks\n\
         Icon={CLOCKS}\n\
         Exec={ALARMS}\n\
         NoDisplay=true\n\
         X-GNOME-UsesNotifications=true\n\
         Implements=de.ts13.atomos.Shell.LiveItems1;\n"
    )
}

/// The Secret Service's unit, of the person's service manager: a D-Bus
/// service of the session's infrastructure, started with the graphical
/// session or by its name.
#[must_use]
pub fn secrets_unit() -> Unit {
    Unit::Infrastructure {
        name: SECRETS_UNIT_NAME.to_owned(),
        description: "The person's secrets, atomos's own Secret Service".to_owned(),
        bus_name: SECRETS_BUS_NAME.to_owned(),
        program: SECRETS.to_owned(),
        because: vec![
            "The session's infrastructure, beside the Secret portal's front end".to_owned(),
            "it answers (decision 0242).".to_owned(),
        ],
    }
}

/// The session bus's file that starts the Secret Service for its name: by
/// systemd, never by the bus itself.
#[must_use]
pub fn secrets_bus_file() -> String {
    format!(
        "[D-BUS Service]\n\
         Name={SECRETS_BUS_NAME}\n\
         Exec=/bin/false\n\
         SystemdService={SECRETS_UNIT_NAME}.service\n"
    )
}

/// The Secret Service's unit and its bus file laid into the image: a unit
/// of `person`'s service manager.
fn secrets_laid(build: &mut Build<'_>, person: &str) -> Result<(), Error> {
    person::install(build.image, person, &secrets_unit())?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: SECRETS_BUS_FILE.to_owned(),
            contents: secrets_bus_file(),
            because: "the Secret Service started for its name on the session bus (desktop)"
                .to_owned(),
        },
    )
}

/// The alarms' units and files laid into the image: the broker's, a unit
/// of the system's, and the service's, a unit of `person`'s service
/// manager.
fn alarms_laid(build: &mut Build<'_>, person: &str) -> Result<(), Error> {
    systemd::install(build.image, &broker())?;
    person::install(build.image, person, &alarms_unit())?;
    for (path, contents, because) in [
        (
            ALARMS_BUS_FILE,
            alarms_bus_file(),
            "the alarm service started for its name on the session bus (desktop)",
        ),
        (
            CLOCKS_BUS_FILE,
            clocks_bus_file(),
            "the Clocks started for their name on the session bus, for a ringing alarm \
             where no notification server runs (desktop)",
        ),
        (
            ALARMS_ENTRY,
            alarms_entry(),
            "the name and icon of the alarm service's notifications, and its live items in the \
             shell (desktop)",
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

/// The PAM service: the account checked as `login` checks it, and a session
/// logind knows about -- which is what gives it the screen and starts the
/// person's own service manager. Nothing asks for a password: there is no
/// login screen yet, and the session opens at boot.
fn pam() -> String {
    "account  required  pam_unix.so\n\
     session  required  pam_unix.so\n\
     session  required  pam_systemd.so\n"
        .to_owned()
}

/// The person's service manager's environment: the compositor's socket,
/// by its path, and the kit's settings schemas beside Debian's.
fn environment() -> String {
    format!(
        "WAYLAND_DISPLAY={SOCKET}\n\
         XDG_SESSION_TYPE=wayland\n\
         GSETTINGS_SCHEMA_DIR={SCHEMAS}\n"
    )
}

/// The person's units of the session: the path unit that starts the
/// session's target once the compositor's socket is there, which is once it
/// serves; the target, which starts every app of the kit and binds the
/// graphical session; and each app, started again two seconds after it
/// ended -- the stand-in for the shell's dock, which is not built yet.
fn units() -> Vec<Unit> {
    let apps = APPS.iter().map(|app| Unit::App {
        identifier: app.identifier.to_owned(),
        description: format!("{}, an app of the atomos Desktop", app.program),
        program: format!("/usr/bin/{}", app.program),
        restarted_after: RESTARTED_AFTER.to_owned(),
    });
    let session = Unit::Session {
        name: UNITS.to_owned(),
        description: "The atomos Desktop's session".to_owned(),
        wants: apps.clone().map(|app| app.file()).collect(),
    };
    let watch = Unit::Watch {
        name: UNITS.to_owned(),
        description: "The atomos Desktop's compositor, serving".to_owned(),
        exists: SOCKET.to_owned(),
        unit: session.file(),
    };
    [watch, session].into_iter().chain(apps).collect()
}

/// The session's unit: the person logged in on the first console, and the
/// compositor in the session, under the baseline -- with the session bus of
/// user `uid`, the person's, where it is given.
fn unit(person: &str, uid: Option<u32>) -> Service {
    let mut service = Service::new(SESSION, format!("The atomos Desktop, {person}'s session"))
        // No network: the clients reach it by its socket, and udev says over
        // netlink that a screen or a keyboard came or went -- which it says in
        // the machine's own network namespace alone.
        .reaching(Network::Kernel)
        .wanted_by("multi-user.target");
    // The compositor's runtime directory is the unit's own; the session's
    // variable for one is set last of all, by PAM, which is why it is set
    // again here, in front of the compositor.
    // So is the bus's address, which PAM sets to the socket in the person's
    // runtime directory, hidden here.
    service.start = vec![
        "/usr/bin/env".to_owned(),
        format!("XDG_RUNTIME_DIR={RUNTIME}"),
        format!("DBUS_SESSION_BUS_ADDRESS=unix:path={BUS}"),
        COMPOSITOR.to_owned(),
    ];
    service.kind = Kind::Simple;
    service.limits.files = Some(COMPOSITOR_FILES);
    service.user = User::Fixed(person.to_owned());
    service.restart = Restart::Always;
    service.session = Some(Session {
        pam: PAM.to_owned(),
        console: CONSOLE,
        screen: Screen::NodesFromLogind,
        bus: uid.map(|uid| PersonBus {
            uid,
            at: BUS.to_owned(),
        }),
    });
    service
        .directories
        .runtime
        .push(RUNTIME.trim_start_matches("/run/").to_owned());
    service.environment = [
        // A person's session on the seat, which logind starts the person's
        // own service manager beside.
        ("XDG_SESSION_CLASS", "user"),
        ("XDG_SESSION_TYPE", "wayland"),
        ("XDG_SESSION_DESKTOP", "atomos"),
        // Where the machine's graphics has no driver of its own, Mesa draws
        // in software: by softpipe, which interprets, never by llvmpipe,
        // which compiles each shader into machine code while it runs and so
        // needs memory both writable and executable -- what
        // `MemoryDenyWriteExecute` forbids, and llvmpipe dies of (measured,
        // the block's report). A graphics card's own driver compiles for the
        // card, and is not touched by this.
        ("GALLIUM_DRIVER", "softpipe"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect();
    service
}

#[cfg(test)]
mod tests {
    //! What the module writes, by itself; what it does to an image is
    //! `tests/desktop.rs`'s.

    use atomos_config::schema::desktop::APPS;

    use super::{SOCKET, environment, units};
    use crate::systemd::person::Unit;

    #[test]
    fn the_session_s_target_starts_every_app_once_the_compositor_serves() {
        let units = units();
        let [watch, session, apps @ ..] = units.as_slice() else {
            panic!("{units:?}");
        };
        assert!(
            matches!(watch, Unit::Watch { exists, unit, .. }
                if exists == SOCKET && *unit == session.file()),
            "{watch:?}"
        );
        let Unit::Session { wants, .. } = session else {
            panic!("{session:?}");
        };
        assert_eq!(apps.len(), APPS.len());
        assert_eq!(
            *wants,
            apps.iter().map(Unit::file).collect::<Vec<_>>(),
            "{session:?}"
        );
        assert!(environment().starts_with(&format!("WAYLAND_DISPLAY={SOCKET}\n")));
    }
}
