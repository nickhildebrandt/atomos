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
//!   (`app-<identifier>.service`, systemd's convention for an app's unit,
//!   named by `atomos_peer::unit::app_unit`)
//!   that owns the app's identifier on the session bus, started once the
//!   compositor serves -- the compositor, its session's display server,
//!   starts the session's target on the session bus, which binds
//!   `graphical-session.target`, as its end stops the graphical session
//!   (roadmap M0.203) -- with the compositor's socket ([`SOCKET`]) and the
//!   kit's settings schemas in the
//!   service manager's environment ([`ENVIRONMENT`]); and each app's file
//!   of the session bus ([`bus_file`]), by which the bus starts the app's
//!   unit for a launcher -- Files, and the dock and the shell when they come
//!   -- that asks it to show itself or open files by D-Bus activation
//!   (decisions 0238 and 0239).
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
//! - **The apps' inhibitions and the session's end** (decision 0209,
//!   roadmap M22.94): atomos's own session manager, a unit of the system
//!   manager run as the person in their account's slice, holding
//!   `org.gnome.SessionManager` on their bus before the session starts
//!   ([`SESSION_MANAGER`]).
//! - **The person's search of their files' names** (decision 0205, roadmap
//!   M22.48): the person's search service, `atomos-search serve`, a user
//!   unit of the session's infrastructure started with the graphical
//!   session and by its bus name, which opens local sockets alone -- with a
//!   hidden desktop entry that declares it the shell's provider of the
//!   overview's file results, under Files' name and icon; and the one
//!   privileged step it asks for the changes of the person's home,
//!   `atomos-search-feed`, started by its socket for each connection, a
//!   user of the moment whose one capability is `CAP_SYS_ADMIN`, which
//!   every person may connect to and none more than twice at once. Both
//!   are internal programs of the atomos Desktop, laid by the build with
//!   the compositor.
//! - **The person's account's memory** (Q-229, measurement 0193): their
//!   account's slice held to what every login together may, where every
//!   other account holds a quarter ([`atomos_config::memory`]).
//! - **Realtime scheduling** (decision 0253): the service that grants it,
//!   `atomos-realtime`, a system service of its own account whose one
//!   capability is `CAP_SYS_NICE`, started by the system bus through systemd
//!   for its name's first call -- RealtimeKit's,
//!   `org.freedesktop.RealtimeKit1`, which PipeWire asks for its data
//!   threads and the compositor's KMS thread is to ask -- with the bus's
//!   policy that lets its account alone own the name and everybody call it.
//!   It grants a bounded `SCHED_RR` to a thread of the compositor of the
//!   session at the screen and of that person's sound server, and to nobody
//!   else.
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
//!   instead -- by their name on the session bus, which their
//!   [`bus_file`] starts them for by their unit -- whose ringing page has
//!   both. Whether the bell is heard is not yet measured in QEMU.
//! - **The apps' own confinement** (M22.3, the sandbox helper): an app runs
//!   as the person, in the person's service manager, under no more than an
//!   unprivileged process lays on itself (no new privileges, no other
//!   personality, no realtime scheduling, no set-user programs, the native
//!   system calls alone, the dynamic loader's variables unset from the
//!   manager's environment), which a GNOME app started by its shell does
//!   not; the sandbox M22.3 brings, which builds the app's environment
//!   itself, is laid on the same unit.
//!
//! ## What it takes from where it already lives
//!
//! The keyboard is the machine's (`keyboard`), which the compositor reads
//! from `/etc/default/keyboard`; the language is the machine's locale, which
//! every app reads; the person is a person `users` declares, with a home.

use atomos_config::error::Location;
use atomos_config::memory::Shares;
use atomos_config::schema::desktop::{
    ALARMS_BUS_NAME, ALARMS_UNIT, BROWSER, CLOCKS, CONSOLES_PROGRAM, CONSOLES_UNIT, CONSOLES_WORD,
    RESCUE_UNITS, SCHEMAS,
};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::person::{self, Unit};
use crate::systemd::{
    self, Accepting, Address, Amount, Answers, Bounded, Capability, Device, Exception, Kind,
    Listening, Network, Output, PersonBus, Protection, Restart, Root, Screen, Service, Session,
    User,
};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("desktop");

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
/// the person's alone (mode 0700), and gone when the session ends. systemd
/// names it to the compositor in `$RUNTIME_DIRECTORY`, which PAM leaves
/// alone, where it sets the session's `XDG_RUNTIME_DIR` last of all.
const RUNTIME: &str = "/run/atomos-desktop";

/// Where the compositor finds the person's session bus: its socket, bound
/// into the runtime directory from the person's own (decision 0219), and
/// named on the compositor's command line by its address, `unix:path=`
/// and the path.
const BUS: &str = "/run/atomos-desktop/bus";

/// The session manager's unit (decision 0209, roadmap M22.94): the apps'
/// inhibitions held and forwarded to logind, and the session's end.
pub const SESSION_MANAGER: &str = "atomos-session-manager";

/// The session manager's runtime directory, its own as the compositor's is.
const SESSION_MANAGER_RUNTIME: &str = "atomos-session-manager";

/// Where the session manager finds the person's session bus: its socket,
/// bound into its runtime directory from the person's own.
const SESSION_MANAGER_BUS: &str = "/run/atomos-session-manager/bus";

/// The compositor's socket: the first name it binds in a runtime directory
/// that is new at every start, which the apps connect to by its path.
pub const SOCKET: &str = "/run/atomos-desktop/wayland-1";

/// The person's service manager's environment, from the image: what every
/// app started in it reads.
pub const ENVIRONMENT: &str = "/etc/environment.d/60-atomos-desktop.conf";

/// The name of the person's session's target, which starts every app of
/// the kit and binds `graphical-session.target`, and which the compositor
/// starts once it serves.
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

/// What the atomos Desktop's compositor needs to run, each named by
/// Debian's package: input, buffers and the drawing, Mesa's drivers -- the
/// software rasteriser among them, for a machine whose graphics has no
/// driver of its own -- and the keymaps. All a kiosk installs of the
/// desktop ([`crate::kiosk`]): the compositor alone, with no shell and no
/// app; its pointer is the program's own.
pub const COMPOSITOR_PACKAGES: &[&str] = &[
    "libinput10",
    "libgbm1",
    "libegl1",
    "libgles2",
    "libxkbcommon0",
    "libegl-mesa0",
    "libgl1-mesa-dri",
    "xkb-data",
];

/// What the desktop installs beside the browser and the compositor's
/// ([`COMPOSITOR_PACKAGES`]): the libraries its programs link and what
/// those load while they run, each named by Debian's package.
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
    // The Console's terminal widget (M22.24).
    "libvte-2.91-gtk4-0",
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

/// Where the session bus finds the services it starts by their names.
pub const BUS_SERVICES: &str = "/usr/share/dbus-1/services";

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

/// The grant of realtime scheduling's service, without `.service`, and its
/// account.
pub const REALTIME_SERVICE: &str = "atomos-realtime";

/// The system bus's policy of the grant's name: its account owns it, and
/// everybody may call it.
pub const REALTIME_POLICY: &str = "/usr/share/dbus-1/system.d/atomos-realtime.conf";

/// The system bus's file that starts the grant for its name, through
/// systemd: named for the name, as the system bus asks.
pub const REALTIME_BUS_FILE: &str =
    "/usr/share/dbus-1/system-services/org.freedesktop.RealtimeKit1.service";

/// The search service's unit's name, without `.service`.
pub const SEARCH_UNIT_NAME: &str = "atomos-search";

/// The name the search service owns on the session bus, by which the
/// shell asks it for file results.
pub const SEARCH_BUS_NAME: &str = "de.ts13.atomos.Search";

/// The session bus's file that starts the search service for its name,
/// through systemd.
pub const SEARCH_BUS_FILE: &str = "/usr/share/dbus-1/services/de.ts13.atomos.Search.service";

/// The search service's hidden desktop entry, which declares it the
/// shell's provider of file results (decision 0262 point 1).
pub const SEARCH_ENTRY: &str = "/usr/share/applications/de.ts13.atomos.Search.desktop";

/// The feed's service, without `@.service`; its socket has its name.
pub const SEARCH_FEED_NAME: &str = "atomos-search-feed";

/// Where the feed's socket is: `atomos_search_feed::SOCKET`, built here
/// again by the one macro of atomos's namespace (decision 0319) so that the
/// build links nothing of the feed's (held equal to it by this crate's
/// test).
pub const SEARCH_FEED_SOCKET: &str =
    atomos_namespace::varlink_socket!("atomos-search-feed", "SearchFeed");

/// How many feeds one person may hold at once: their session's search
/// service's, and one more, for a service started again while the feed of
/// the one before it still ends.
pub const FEEDS_PER_PERSON: u32 = 2;

/// How many feeds the machine serves at once, each an instance of the
/// feed's service: 32 people's two -- far more people than a desktop has
/// sessions at once -- and a bound on what every instance together holds,
/// each at most 32 MiB (its memory bound).
pub const FEEDS: u32 = 64;

/// What one feed may hold in memory: its own few MiB, and the kernel's
/// queue of its group's events, charged to it -- at most 16384 (fanotify(7),
/// `max_queued_events`), each with a file handle and a name of up to 255
/// bytes, under 6 MiB together.
const FEED_MEMORY: &str = "32M";

/// What marks the step of the alarms, the step of the session's unit, the
/// step of the Secret Service, the step of the grant, the step of the
/// search and the account's step, among the module's.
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

/// The step of the grant of realtime scheduling.
const REALTIME_PART: &str = "realtime";

/// The step of the search service and its feed.
const SEARCH_PART: &str = "search";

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
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes through, and the account module, whose
        // databases the grant's account joins. The session's unit, which
        // binds the person's bus by the account's id, is a step that reads
        // the account database: the plan puts it after the account is made.
        &[systemfile::ID, systemd::ID, apt::ID, account::ID]
    }

    fn same_machine(&self) -> &'static [ModuleId] {
        // The memory module, whose package opens the session: a desktop
        // has no session without it, and its steps come first.
        &[crate::memory::ID]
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
                // The alarm service and the broker that wakes the machine
                // are the Clocks' needs (decision 0138): laid where the
                // Desktop root takes the Clocks, and nowhere else.
                [
                    Some(session_step(&person.value, declared)),
                    taken(&atomos_programs::CLOCKS_ALARMS)
                        .then(|| alarms_step(&person.value, declared)),
                    Some(secrets_step(&person.value, declared)),
                    taken(&atomos_programs::REALTIME)
                        .then(|| realtime_step(&person.value, declared)),
                    taken(&atomos_programs::SEARCH).then(|| search_step(&person.value, declared)),
                    Some(opened_step(&person.value, declared)),
                ]
                .into_iter()
                .flatten()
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
            Some(SEARCH_PART) => return search_laid(build, person),
            Some(ACCOUNT_PART) => return held(build, person, step),
            Some(REALTIME_PART) => return realtime_laid(build),
            _ => {}
        }
        for file in files() {
            systemfile::install(build.image, &file)?;
        }
        for unit in units() {
            person::install(build.image, person, &unit)?;
        }
        consoles_laid(build.image)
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
        .chain(systemd::written_by(&session_manager(person, None)))
        .fold(
            systemd::presets::deciding(Step::new(
                ID,
                format!("Open {person}'s session of the atomos Desktop at boot"),
                crate::limits::WRITES,
            ))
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
    systemd::install(build.image, ID, &session_manager(person, Some(uid)))?;
    systemd::install(build.image, ID, &unit(person, Some(uid)))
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

/// The step that installs the grant of realtime scheduling, declared by
/// the block at `declared`: its account, its unit, and the system bus's
/// policy and activation file of its name. `person` names the step as the
/// session's does; the grant is the machine's, whoever is at its screen.
fn realtime_step(person: &str, declared: Location) -> Step {
    let step = Step::new(
        ID,
        "Install the grant of realtime scheduling to the compositor and the sound server",
        crate::limits::INSTALLS,
    );
    let step = account::DATABASES.iter().fold(step, |step, file| {
        step.reads(Place::path(file)).writes(Place::path(file))
    });
    systemd::written_by(&realtime())
        .into_iter()
        .fold(step, Step::writes)
        .writes(Place::path(REALTIME_POLICY))
        .writes(Place::path(REALTIME_BUS_FILE))
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, REALTIME_PART)
}

/// The step that installs `person`'s search service and the feed of their
/// home's changes, declared by the block at `declared`. It installs no
/// package: the programs link nothing beyond the C library, and the session
/// bus is the session step's (`dbus-user-session`, [`PACKAGES`]).
fn search_step(person: &str, declared: Location) -> Step {
    // The feed's unit starts at boot, which the preset decides.
    let step = systemd::presets::deciding(Step::new(
        ID,
        format!(
            "Install {person}'s search of their files' names and the feed of their home's \
             changes"
        ),
        crate::limits::WRITES,
    ));
    // The feed's account, written beside the others.
    let step = account::DATABASES.iter().fold(step, |step, file| {
        step.reads(Place::path(file)).writes(Place::path(file))
    });
    systemd::written_by(&search_feed())
        .into_iter()
        .chain(person::written_by(&search_unit()))
        .chain([Place::path(SEARCH_BUS_FILE), Place::path(SEARCH_ENTRY)])
        .fold(step, Step::writes)
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, SEARCH_PART)
}

/// What the desktop installs: the browser, the compositor's packages, and
/// the desktop's.
fn installed() -> Vec<&'static str> {
    crate::browser::PACKAGES
        .iter()
        .chain(COMPOSITOR_PACKAGES)
        .chain(PACKAGES)
        .copied()
        .collect()
}

/// Every file the module writes but the units: the browser's defaults, the
/// session's PAM service, the person's service manager's environment, and
/// each app's file of the session bus.
fn files() -> Vec<SystemFile> {
    let apps = apps().into_iter().map(|app| {
        let identifier = app.identifier.unwrap_or_default();
        SystemFile {
            path: format!("{BUS_SERVICES}/{identifier}.service"),
            contents: bus_file(identifier),
            because: format!(
                "{} started for its name on the session bus, by its unit (desktop)",
                app.name
            ),
        }
    });
    let mut files = vec![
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
    ];
    files.extend(apps);
    files
}

/// Every place the step writes, the packages it installs aside.
fn written() -> Vec<Place> {
    let mut places: Vec<Place> = files()
        .into_iter()
        .map(|file| Place::path(file.path))
        .collect();
    places.extend(units().iter().flat_map(person::written_by));
    places.extend(systemd::written_by(&consoles()));
    places.extend(RESCUE_UNITS.iter().map(|unit| {
        Place::path(format!(
            "{}/{unit}.d/{CONSOLES_DROP_IN}.conf",
            systemd::DIRECTORY
        ))
    }));
    places
}

/// The drop-in over each of [`RESCUE_UNITS`], without `.conf`.
pub const CONSOLES_DROP_IN: &str = "20-atomos-consoles";

/// The unit that puts every console back on the screen of a desktop
/// machine, whose kernel line keeps them off it until the compositor shows
/// the session (decision 0269): `atomos-init`'s one word, run once as root
/// with no capability and the first framebuffer alone of the devices
/// ([`Root::Consoles`]), what it says on the console as well, and none of
/// systemd's default dependencies -- emergency mode, which runs where the
/// boot's own units failed, starts it all the same. What starts it is a
/// failure: emergency and rescue mode ([`RESCUE_UNITS`]) and the session
/// once it failed for good.
#[must_use]
pub fn consoles() -> Service {
    let mut service = Service::new(
        CONSOLES_UNIT.trim_end_matches(".service"),
        "Put every console back on the screen",
    )
    .running(&[CONSOLES_PROGRAM, CONSOLES_WORD]);
    service.kind = Kind::Oneshot;
    service.user = User::Root(Root::Consoles);
    service.restart = Restart::Never;
    service.devices = vec![Device::Framebuffer];
    service.standard_error = Output::JournalAndConsole;
    service.early = true;
    service
}

/// [`consoles`]'s unit, and over each of [`RESCUE_UNITS`] the drop-in that
/// starts it before their shell, so that the shell's prompt and every word
/// before it are read on the screen.
fn consoles_laid(image: &mut atomos_modulekit::rootfs::Rootfs) -> Result<(), Error> {
    systemd::install(image, ID, &consoles())?;
    for unit in RESCUE_UNITS {
        systemd::change(
            image,
            &systemd::Changed {
                unit,
                slice: None,
                name: CONSOLES_DROP_IN,
                because: &[
                    "The consoles on the screen first (decision 0269): the shell's prompt,",
                    "and every word before it, are read there.",
                ],
                description: None,
                requires: &[],
                after: &[CONSOLES_UNIT],
                bound_to: &[],
                wants: &[CONSOLES_UNIT],
                part_of: &[],
                start_before: &[],
                start: &[],
                then: &[],
                credentials: &[],
                environment: &[],
                groups: &[],
                reloaded: &[],
            },
        )?;
    }
    Ok(())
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
            owner: None,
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
        .running(&[atomos_programs::WAKE.path])
        .reaching(Network::Unix)
    }
}

/// The grant of realtime scheduling (decision 0253): a service of its own
/// account, which the bus policy names as the one that may own its name,
/// whose one capability is `CAP_SYS_NICE` -- under the baseline but for
/// what setting another user's thread's realtime policy and reading the
/// caller's `/proc/<pid>` cannot live with ([`systemd::Exception::RealtimeGrant`]),
/// reaching local sockets alone, the system bus's among them. Started by
/// the bus through systemd for its name's first call, and ready once the
/// name is its own. One process, three threads -- the one that answers,
/// the starvation canary and its watchdog ([`atomos_realtime::canary`]) --
/// and one task spare, as the broker has.
///
/// Its memory holds a call of the system bus's largest size, 32 MiB, the
/// calls its connection keeps while it waits on the bus (16 MiB), and the
/// program: any person may call it, and a call that cannot be held must
/// not end it. Should it end all the same, it is started again after a
/// wait that grows, never given up on ([`Restart::Recovering`]): the sound
/// server asks each time it starts, and a grant stopped for good would
/// leave every later one unanswered.
#[must_use]
pub fn realtime() -> Service {
    let mut service = Service {
        capabilities: vec![Capability::RaisePriority],
        limits: systemd::Limits {
            memory: Some("96M".to_owned()),
            tasks: Some(4),
            ..systemd::Limits::default()
        },
        ..Service::new(
            REALTIME_SERVICE,
            "Grant realtime scheduling to the compositor and the sound server of the person at \
             the screen",
        )
        .running(&[atomos_programs::REALTIME.path])
        .reaching(Network::Unix)
        .excepted(systemd::Exception::RealtimeGrant)
    };
    service.kind = Kind::Notify;
    service.user = User::Fixed(REALTIME_SERVICE.to_owned());
    service.restart = Restart::Recovering(REALTIME_RECOVERY);
    service
}

/// The waits before the grant is started again after a failure: from a
/// second to a minute.
const REALTIME_RECOVERY: systemd::Recovery = systemd::Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// The system bus's policy of the grant's name: its account alone may own
/// it, and every account may call it -- who is granted anything is the
/// service's to judge, by the caller's pidfd.
#[must_use]
pub fn realtime_policy() -> String {
    atomos_realtime::service::policy(REALTIME_SERVICE)
}

/// The system bus's file that starts the grant for its name: by systemd,
/// never by the bus itself, as its account.
#[must_use]
pub fn realtime_bus_file() -> String {
    format!(
        "[D-BUS Service]\n\
         Name={}\n\
         Exec=/bin/false\n\
         User={REALTIME_SERVICE}\n\
         SystemdService={REALTIME_SERVICE}.service\n",
        atomos_realtime::service::NAME
    )
}

/// The grant laid into the image: its account, its unit, and the bus's
/// policy and activation file of its name.
fn realtime_laid(build: &mut Build<'_>) -> Result<(), Error> {
    account::install(build.image, &Account::service(REALTIME_SERVICE))?;
    systemd::install(build.image, ID, &realtime())?;
    // XML, which a line of `#` would make no configuration at all: the
    // policy says its origin in a comment of its own.
    systemfile::install_value(
        build.image,
        &SystemFile {
            path: REALTIME_POLICY.to_owned(),
            contents: realtime_policy(),
            because: "who may own and call the grant of realtime scheduling's name on the \
                      system bus (desktop)"
                .to_owned(),
        },
    )?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: REALTIME_BUS_FILE.to_owned(),
            contents: realtime_bus_file(),
            because: "the grant of realtime scheduling started for its name on the system bus \
                      (desktop)"
                .to_owned(),
        },
    )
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
        program: atomos_programs::CLOCKS_ALARMS.path.to_owned(),
        arguments: Vec::new(),
        local_sockets_only: false,
        excepted: None,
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

/// The session bus's file that starts the app `identifier` for its name
/// (decision 0239): by systemd, through the app's own unit,
/// `app-<identifier>.service` as `atomos_peer::unit::app_unit` names it,
/// which the session starts it by too -- never
/// by the bus itself, whose `Exec=` the specification asks for and nothing
/// runs. A launcher's `Activate`, `Open` or `ActivateAction` reaches the
/// app by it where it does not run; so does the alarm service, which opens
/// the Clocks for a ringing alarm where no notification server runs (the
/// stand-in for M22.12).
#[must_use]
pub fn bus_file(identifier: &str) -> String {
    format!(
        "[D-BUS Service]\n\
         Name={identifier}\n\
         Exec=/bin/false\n\
         SystemdService={}\n",
        atomos_peer::unit::app_unit(identifier)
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
         Exec={alarms}\n\
         NoDisplay=true\n\
         X-GNOME-UsesNotifications=true\n\
         Implements=de.ts13.atomos.Shell.LiveItems1;\n",
        alarms = atomos_programs::CLOCKS_ALARMS.path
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
        program: atomos_programs::SECRET_SERVICE.path.to_owned(),
        arguments: Vec::new(),
        local_sockets_only: false,
        excepted: None,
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
    systemd::install(build.image, ID, &broker())?;
    person::install(build.image, person, &alarms_unit())?;
    for (path, contents, because) in [
        (
            ALARMS_BUS_FILE,
            alarms_bus_file(),
            "the alarm service started for its name on the session bus (desktop)",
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

/// The feed of a person's home's changes (decision 0205 point 6): an
/// instance for each connection to its socket, which every person may
/// connect to -- it judges the caller by `SO_PEERCRED` itself -- and none
/// more than [`FEEDS_PER_PERSON`] times at once; an account of its own,
/// [`SEARCH_FEED_NAME`], whose one capability is `CAP_SYS_ADMIN`, ambient,
/// which alone may mark a whole file system, and which it gives up once the
/// mark is made; no socket of its own at all, its connection handed to it;
/// under the baseline, with the calls of fanotify, every home there to be
/// opened, none written, and `openat2(2)` there to open them with
/// ([`Exception::ChangeFeed`]). It writes nowhere -- no directory of its
/// own, no writable path -- which is what makes the lift harmless. One
/// thread.
#[must_use]
pub fn search_feed() -> Service {
    let mut service = Service {
        capabilities: vec![Capability::Administer],
        accepting: Some(Accepting {
            at: Address::Shared {
                path: SEARCH_FEED_SOCKET.to_owned(),
                per_account: FEEDS_PER_PERSON,
            },
            connections: FEEDS,
            // It speaks Varlink over the connection itself, and says its
            // lines on its standard error.
            answers: Answers::InTheJournal,
        }),
        limits: systemd::Limits {
            memory: Some(FEED_MEMORY.to_owned()),
            tasks: Some(1),
            ..systemd::Limits::default()
        },
        // An instance started again would hold the connection mid-feed,
        // reading frames' asks as Varlink: ended, its peer sees the end at
        // once and asks again with a connection of its own.
        restart: Restart::Never,
        ..Service::new(
            SEARCH_FEED_NAME,
            "Feed a person's search service the changes of their home",
        )
        .running(&[atomos_programs::SEARCH_FEED.path])
        .reaching(Network::None)
        .excepted(Exception::ChangeFeed)
    };
    // An account of its own rather than a user of the moment: systemd lays
    // `RestrictSUIDSGID=` on every unit of a user of the moment
    // (`DynamicUser=` implies it), which the case lifts.
    service.user = User::Fixed(SEARCH_FEED_NAME.to_owned());
    service
}

/// The search service's unit, of the person's service manager: a D-Bus
/// service of the session's infrastructure, started with the graphical
/// session or by its name, as `atomos-search serve`, opening local sockets
/// alone.
#[must_use]
pub fn search_unit() -> Unit {
    Unit::Infrastructure {
        name: SEARCH_UNIT_NAME.to_owned(),
        description: "The person's search of their files' names".to_owned(),
        bus_name: SEARCH_BUS_NAME.to_owned(),
        program: atomos_programs::SEARCH.path.to_owned(),
        arguments: vec!["serve".to_owned()],
        local_sockets_only: true,
        excepted: Some(person::Exception::NamesIndex),
        because: vec![
            "The session's infrastructure: the person's index of names, and the".to_owned(),
            "shell's provider of file names (decision 0205, roadmap M22.48).".to_owned(),
        ],
    }
}

/// The session bus's file that starts the search service for its name: by
/// systemd, never by the bus itself.
#[must_use]
pub fn search_bus_file() -> String {
    format!(
        "[D-BUS Service]\n\
         Name={SEARCH_BUS_NAME}\n\
         Exec=/bin/false\n\
         SystemdService={SEARCH_UNIT_NAME}.service\n"
    )
}

/// Files's application identifier, its icon's name: the search service's
/// entry heads its results by Files's name and icon, as GNOME's does. Files
/// has one in the table of programs, or the build fails here.
const FILES_IDENTIFIER: &str = match atomos_programs::FILES.identifier {
    Some(identifier) => identifier,
    None => panic!("Files has an application identifier in the table of programs"),
};

/// The search service's desktop entry: hidden from every list, there so
/// that the shell knows it for the provider of the overview's file results
/// it is (`Implements=`, decision 0262 point 1), headed as GNOME heads them,
/// by Files' name and icon.
#[must_use]
pub fn search_entry() -> String {
    let search = atomos_programs::SEARCH.path;
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Files\n\
         Icon={FILES_IDENTIFIER}\n\
         Exec={search} serve\n\
         NoDisplay=true\n\
         Implements=org.gnome.Shell.SearchProvider2;\n"
    )
}

/// The search's units and files laid into the image: the feed's, units of
/// the system's, and the search service's, a unit of `person`'s service
/// manager.
fn search_laid(build: &mut Build<'_>, person: &str) -> Result<(), Error> {
    account::install(build.image, &Account::service(SEARCH_FEED_NAME))?;
    systemd::install(build.image, ID, &search_feed())?;
    person::install(build.image, person, &search_unit())?;
    for (path, contents, because) in [
        (
            SEARCH_BUS_FILE,
            search_bus_file(),
            "the search service started for its name on the session bus (desktop)",
        ),
        (
            SEARCH_ENTRY,
            search_entry(),
            "the search service, the shell's provider of the overview's file results (desktop)",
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

/// Whether the Desktop root takes `program` (`atomos_programs::desktop`).
fn taken(program: &atomos_programs::Program) -> bool {
    atomos_programs::desktop().contains(&program)
}

/// The apps the Desktop root takes, in the table's order: each a unit the
/// session starts.
fn apps() -> Vec<&'static atomos_programs::Program> {
    atomos_programs::desktop()
        .into_iter()
        .filter(|program| program.role == atomos_programs::Role::App)
        .collect()
}

/// The person's units of the session: the target, which the compositor
/// starts once it serves, which starts every app of the kit and binds the
/// graphical session; and each app, started again two seconds after it
/// ended -- the stand-in for the shell's dock, which is not built yet.
fn units() -> Vec<Unit> {
    let apps = apps().into_iter().map(|app| Unit::App {
        identifier: app.identifier.unwrap_or_default().to_owned(),
        description: format!("{}, an app of the atomos Desktop", app.name),
        program: app.path.to_owned(),
        restarted_after: RESTARTED_AFTER.to_owned(),
    });
    let session = Unit::Session {
        name: UNITS.to_owned(),
        description: "The atomos Desktop's session".to_owned(),
        wants: apps.clone().map(|app| app.file()).collect(),
    };
    std::iter::once(session).chain(apps).collect()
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
    // The compositor binds in the unit's own runtime directory, which
    // systemd names to it; the bus it serves its interfaces on is told it
    // here, where the person's is bound in. Neither is the session's
    // variable, which PAM sets last of all to the person's runtime
    // directory, hidden here (`Session`).
    let bus = uid.map(|uid| PersonBus {
        uid,
        at: BUS.to_owned(),
    });
    service.start = vec![atomos_programs::COMPOSITOR.path.to_owned()];
    // The session's target it starts there once it serves (roadmap M0.203).
    if let Some(bus) = &bus {
        service.start.extend([
            "--bus".to_owned(),
            format!("unix:path={}", bus.at),
            "--session-target".to_owned(),
            format!("{UNITS}.target"),
        ]);
    }
    service.kind = Kind::Simple;
    service.limits.files = Some(COMPOSITOR_FILES);
    service.user = User::Fixed(person.to_owned());
    service.restart = Restart::Always;
    // A session that cannot start -- its restarts past systemd's start
    // limit -- leaves no picture of its own: the consoles are put back on
    // the screen, with systemd's word of the failure on them, rather than
    // the firmware's logo left standing (decision 0269).
    service.on_failure = vec![CONSOLES_UNIT.to_owned()];
    service.session = Some(Session {
        pam: PAM.to_owned(),
        console: CONSOLE,
        screen: Screen::NodesFromLogind,
    });
    service.person_bus = bus;
    service
        .directories
        .runtime
        .push(RUNTIME.trim_start_matches("/run/").to_owned());
    // How Mesa draws is the session's confinement's to say
    // (`systemd::MESA_ENVIRONMENT`).
    service.environment = [
        // A person's session on the seat, which logind starts the person's
        // own service manager beside.
        ("XDG_SESSION_CLASS", "user"),
        ("XDG_SESSION_TYPE", "wayland"),
        ("XDG_SESSION_DESKTOP", "atomos"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
    .collect();
    service
}

/// The session manager's unit, for `person` of user `uid` where it is
/// known (decision 0209, roadmap M22.94): a unit of the system manager that
/// runs as the person in their account's slice, as the owner decided a
/// person's session's programs run (2026-12-23, 07:20 and 08:22), bound to
/// their runtime directory and shown their session bus alone of it.
///
/// It is ready once it holds its name, and the session's unit starts after
/// it: GTK looks for `org.gnome.SessionManager` once, as each app starts
/// up, and an app that started before the name was held would hold nothing
/// for its whole life. It starts the person's service manager it needs --
/// whose socket the person's bus is -- itself, before the session does, as
/// logind would start it with the session.
fn session_manager(person: &str, uid: Option<u32>) -> Service {
    let mut service = Service::new(
        SESSION_MANAGER,
        format!("{person}'s session manager: the apps' inhibitions held, the session's end asked"),
    )
    // The person's session bus, and the system bus to logind: local
    // sockets alone.
    .reaching(Network::Unix)
    .wanted_by(&format!("{SESSION}.service"));
    service.start = vec![atomos_programs::SESSION_MANAGER.path.to_owned()];
    service.kind = Kind::Notify;
    service.watchdog = Some("120s".to_owned());
    service.user = User::Fixed(person.to_owned());
    service.before = vec![format!("{SESSION}.service")];
    service
        .directories
        .runtime
        .push(SESSION_MANAGER_RUNTIME.to_owned());
    service.environment = [(
        "DBUS_SESSION_BUS_ADDRESS".to_owned(),
        format!("unix:path={SESSION_MANAGER_BUS}"),
    )]
    .into_iter()
    .collect();
    if let Some(uid) = uid {
        let manager = format!("user@{uid}.service");
        let runtime = format!("user-runtime-dir@{uid}.service");
        service.wants = vec![manager.clone()];
        service.after = vec![runtime.clone(), manager];
        service.bound_to = vec![runtime];
        service.slice = Some(format!("user-{uid}.slice"));
        service.person_bus = Some(PersonBus {
            uid,
            at: SESSION_MANAGER_BUS.to_owned(),
        });
    }
    service
}

#[cfg(test)]
mod tests {
    //! What the module writes, by itself; what it does to an image is
    //! `tests/desktop.rs`'s.

    use super::{SESSION, SOCKET, UNITS, environment, session_manager, unit, units};
    use crate::systemd::person::Unit;
    use crate::systemd::{Kind, User};

    #[test]
    fn the_session_s_unit_starts_the_compositor_itself_told_the_person_s_bus() {
        // The compositor's own program first, never a wrapper; the bus
        // bound in for the person's id, by its address, and the session's
        // target it starts there.
        assert_eq!(
            unit("ada", Some(1000)).start,
            [
                atomos_programs::COMPOSITOR.path,
                "--bus",
                "unix:path=/run/atomos-desktop/bus",
                "--session-target",
                "atomos-desktop.target"
            ]
        );
        // As the plan writes it, before the account's id is known: no bus
        // bound, and none told.
        assert_eq!(unit("ada", None).start, [atomos_programs::COMPOSITOR.path]);
    }

    #[test]
    fn the_session_s_target_starts_every_app_once_the_compositor_serves() {
        let units = units();
        let [session, apps @ ..] = units.as_slice() else {
            panic!("{units:?}");
        };
        // The target the compositor is told to start.
        assert_eq!(session.file(), format!("{UNITS}.target"));
        assert!(
            unit("ada", Some(1000))
                .start
                .ends_with(&["--session-target".to_owned(), session.file()])
        );
        let Unit::Session { wants, .. } = session else {
            panic!("{session:?}");
        };
        assert_eq!(apps.len(), super::apps().len());
        assert_eq!(
            *wants,
            apps.iter().map(Unit::file).collect::<Vec<_>>(),
            "{session:?}"
        );
        assert!(environment().starts_with(&format!("WAYLAND_DISPLAY={SOCKET}\n")));
    }

    #[test]
    fn the_session_manager_holds_its_name_before_the_session_starts_in_the_person_s_slice() {
        // Requirement (decision 0209, M22.94; GTK asks for the session
        // manager once, as an app starts up): ready once its name is held,
        // the session's unit ordered after it; the person's program in
        // their account's slice (the owner, 2026-12-23 07:20), ending with
        // their runtime directory.
        let service = session_manager("ada", Some(1000));
        assert_eq!(service.kind, Kind::Notify);
        assert_eq!(service.before, [format!("{SESSION}.service")]);
        assert_eq!(service.wanted_by, [format!("{SESSION}.service")]);
        assert_eq!(service.user, User::Fixed("ada".to_owned()));
        assert_eq!(service.slice.as_deref(), Some("user-1000.slice"));
        assert_eq!(service.bound_to, ["user-runtime-dir@1000.service"]);
        assert_eq!(
            service.after,
            ["user-runtime-dir@1000.service", "user@1000.service"]
        );
        assert_eq!(service.wants, ["user@1000.service"]);
        assert_eq!(service.start, [atomos_programs::SESSION_MANAGER.path]);
    }
}
