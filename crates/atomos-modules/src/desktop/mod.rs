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
//! - **The libraries and what they load**, by Debian's packages: GTK 4 and
//!   libadwaita for the apps -- and what an application links beyond them,
//!   its editor widget, its numbers or its sound, where it is chosen, as
//!   its manifest names it (`atomos_programs::Program::packages`) --,
//!   libinput, GBM and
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
//!   every input device from logind by their numbers, read from `/sys`
//!   ([`atomos_program_manifest::Screen::NodesFromLogind`]): the one descriptor
//!   it has of a card or a keyboard is the one logind hands over and takes
//!   back while another session is in front, and it draws and scans out on
//!   that card's descriptor. Its `/dev` holds no input device; it holds the
//!   GPUs' nodes, the cards' -- which Mesa names the card's driver by, and
//!   which no person opens (decision 0293, rule 1) -- and the render nodes.
//!   Of the person's runtime directory, which the baseline hides, it has
//!   the session bus's socket alone, bound in read-only at
//!   `/run/atomos-desktop/bus`: the bus its privileged interfaces are
//!   served on (decision 0219).
//! - **The apps** the configuration chooses, and the session's own, the
//!   Settings: of the programs the Desktop root takes with the applications
//!   chosen ([`atomos_config::schema::desktop::carried`]), each a unit of
//!   the person's service manager
//!   (`app-<identifier>.service`, systemd's convention for an app's unit,
//!   named by `atomos_app_id::app_unit`)
//!   that owns the app's identifier on the session bus, started once the
//!   compositor serves -- the compositor, its session's display server,
//!   starts the session's target on the session bus, which binds
//!   `graphical-session.target`, as its end stops the graphical session
//!   (roadmap M0.203) -- each told the session's environment by its unit,
//!   the compositor's socket ([`SOCKET`]) and the kit's settings schemas
//!   among it, from the one list every unit of the session is written with
//!   ([`session_environment`]); and each app's file
//!   of the session bus ([`bus_file`]), by which the bus starts the app's
//!   unit for a launcher -- Files, and the dock and the shell when they come
//!   -- that asks it to show itself or open files by D-Bus activation
//!   (decisions 0238 and 0239).
//! - **The shell** (`atomos-shell`): its top bar, its overview with the
//!   dock and the window switcher's list, each a system unit of its own
//!   (`shell_units`) run as the person in the person's session slice,
//!   started by the system's service manager once the compositor serves
//!   -- the session's unit is up when the compositor says so
//!   (`Type=notify`) and upholds each -- stopped with it, started again
//!   after growing waits whenever it ends by itself, each such end a
//!   failure, never given up; never started by the compositor, which
//!   grants each its role by that unit (decisions D-20261222-2030,
//!   D-20261223-0720-3, D-20261223-0822). The top bar first: its unit is
//!   up once its first frame is committed, and the switcher, the close
//!   dialog and the clipboard history start after it (`AFTER_THE_BAR`),
//!   the overview beside it, held ready (block barbeside). Each sees of
//!   the person's own their runtime directory -- the bus, the settings'
//!   notification file -- and their settings' database, and the shell's
//!   schema and catalogues are laid with the rest of the Desktop's.
//! - **The browser** that a page opens in, Chromium, the default for
//!   `text/html` the freedesktop way (M12.16): a `mimeapps.list` in
//!   `/usr/share/applications` naming Chromium's entry.
//! - **The faces of every script, and colour emoji**, laid by the step the
//!   fonts library plans and does ([`crate::fonts::faces_step`]), with the
//!   image's one order of the faces ([`crate::fonts::ORDER`]), and the
//!   serif faces the PDF engine draws a document's fonts from where it
//!   embeds none ([`crate::fonts::DOCUMENT_FACES`]; decision 0254 section
//!   5): the library is the image's one source of Noto (one technology once,
//!   D-20261226-2153), and no package of the desktop's lays a face of
//!   Noto's.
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
//!   a user unit of the session's infrastructure started by its bus name
//!   alone, `org.freedesktop.secrets`, at the first call for it -- an
//!   internal program of the atomos Desktop, as the alarm service is --
//!   with OpenSSL, which it links. Its clients are the apps, over the
//!   session bus, and no command-line client is laid.
//! - **The scanners** (decision 0224): atomos's scan service,
//!   `atomos-scand`, the one owner of every scanner of the local networks,
//!   serving `de.ts13.atomos.Scanner` to the apps over Varlink -- a system
//!   service of an account of its own, with no capability, started by its
//!   socket ([`scan_service`]) and ending after a minute nobody asked; its
//!   reach over IP held by the kernel to the local networks and the
//!   multicast DNS groups a browse asks at (`atomos_scand::found`). An
//!   internal program of the atomos Desktop, as the alarms' two are, with
//!   OpenSSL, which it links.
//! - **The apps' inhibitions and the session's end** (decision 0209,
//!   roadmap M22.94): atomos's own session manager, a unit of the system
//!   manager run as the person in their session slice, holding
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
//!   else. It stands in the base, in the agent's layer (decision 0152): its
//!   canary guards the machine's processors, and a guard in the workload
//!   starves with what it guards against.
//!
//! ## What stands in for what is not built yet
//!
//! Said plainly, as the roadmap's rows of the desktop are each built:
//!
//! - **The login** (M22.16, M22.17: the login daemon and the greeter):
//!   there is no login screen yet, so the session opens at boot for the
//!   machine's **one** person, with nothing asked -- an automatic login.
//!   The check step refuses a second person until the walls between persons
//!   stand (REQ-LOGIN-175), the greeter alone lifting nothing. Whoever
//!   holds the machine is that person, and the risk analysis says so on
//!   every machine where a session opens so, read from no physical fact,
//!   which atomos keeps none of (D-20261230-0028-4; decision 0080, amended
//!   2026-12-30): the finding `session-opens-unasked`, held until the
//!   configuration acknowledges it (Q-338 as confirmed by Q-479), for the
//!   one person `Desktop::opened_at_boot` names -- the person the session's
//!   units here are laid for.
//! - **Apps started on use** (M22.430, rulebook R22.63): no app starts
//!   at login. The dock, a file opened in an app, or another program starts
//!   an app by D-Bus activation, its unit running it as a `GApplication`
//!   service, which shows the window its call asks and no other; an app the
//!   person closed stays closed, and one that ended by a fault is said in
//!   the journal and not started again, until the session's one restart
//!   form is decided (an open question of the owner's). The apps' units stay
//!   units of the person's service manager until the block that lays every
//!   program of the session in the person's slice moves them.
//! - **The notifications** (M22.382: the shell's notification daemon,
//!   `atomos-notifications`, is built, and its unit in the session is not
//!   built until that row): no notification server runs in the session,
//!   so the notification an alarm or a timer sends reaches nobody. For a ringing alarm, which asks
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
//!   itself, is laid on the same unit. Until then an app reaches a scanner
//!   of the local network itself, past the scan service.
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

mod consoles;
mod drawing;
mod scans;
mod search;
mod watched;

use std::num::NonZeroU8;

use atomos_app_id::AppId;
use atomos_app_profile::AppProfile;
use atomos_composition::Need;
use atomos_config::error::Location;
use atomos_config::layers::Layer;
use atomos_config::memory::Shares;
use atomos_config::schema::desktop::{
    ALARMS_BUS_NAME, BROWSER, CLOCKS, CONSOLES_UNIT, SCHEMAS, compositor_watchdog_span,
};
use atomos_config::schema::{Config, at};
use atomos_config::seat::SeatSession;
use atomos_desktop_entry::entry;
use atomos_desktop_entry::keyfile::{KeyFile, Unwritable, Value};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Capability, Device, Kind, NO_ACCESSIBILITY, Network, Patience, PersonBus, PersonsOwn,
    Preserved, ProgramManifest, RUNTIME_DIRECTORY, Recovery, Restart, SCHEMA_DIRECTORY,
    SESSION_BUS, SESSION_CLASS, SESSION_DESKTOP, SESSION_TYPE, SHADER_CACHE, SHADER_CACHE_BOUND,
    Screen, Session, SessionEnvironment, Slice, User, WAYLAND_DISPLAY,
};

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::person::{self, Starter, Unit};
use crate::systemd::{self, Framing, Listening, Service, Stage, Starts};
use crate::systemfile::{self, SystemFile};
use crate::tries::{SESSION_STOPPED, STOPPED, TRIED};
use consoles::{consoles_first, consoles_laid};
use drawing::{drawing_laid, drawing_step};
use scans::{scans_laid, scans_step};
use search::search_laid;

pub use consoles::{CONSOLES_DROP_IN, consoles, consoles_halted};
pub use scans::{SCAN_PACKAGES, SCAN_SERVICE, scan_service};
pub use search::{search_bus_file, search_entry, search_feed, search_unit};
pub use watched::watched_units;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("desktop");

/// The distribution's defaults of what a type opens in.
pub const DEFAULTS: &str = "/usr/share/applications/mimeapps.list";

/// The session's unit: the person logged in on the first console, and the
/// compositor in the session.
pub const SESSION: &str = atomos_config::schema::desktop::SESSION;

/// The unit that finds what the machine draws with -- its GPU, or Mesa's
/// software rasteriser -- before the session's drawing units start, as
/// the compositor finds it (its `drawing` module; the coordinator's ruling
/// of 2026-12-24): the compositor's own program, `--drawing`, as an
/// account of its own in the render group. The account's name too.
pub const DRAWING: &str = atomos_config::accounts::DRAWING.name;

/// The file it writes, which systemd reads into the compositor's unit and
/// each of the shell's parts' (`EnvironmentFile=`): empty for the GPU, or
/// Mesa's softpipe and GTK's cairo renderer where the machine draws in
/// software -- nothing else.
pub const DRAWING_FILE: &str = "/run/atomos-drawing/drawing.env";

/// The PAM service the session is opened through, named as the desktop's
/// session is known by every service that judges its caller, and its file
/// in `/etc/pam.d`.
const PAM: &str = atomos_peer::DESKTOP_SESSION.service;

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
/// named on the compositor's command line by its address ([`BUS_ADDRESS`]).
const BUS: &str = "/run/atomos-desktop/bus";

/// [`BUS`]'s address, as the compositor is told it: a fixed one, written
/// out, as the system bus's is (`atomos_dbus::address::SYSTEM_BUS`) -- the
/// path holds no byte an address escapes.
const BUS_ADDRESS: &str = "unix:path=/run/atomos-desktop/bus";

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

/// The login screen's compositor's unit (roadmap M22.366): a session of
/// the greeter class on the first console, as the login screen's account,
/// the compositor in it serving the login screen's unit alone
/// (`--greeter`). Installed, not started at boot: what boots to the login
/// screen is the login daemon's block's (M22.16).
pub const GREETER_SESSION: &str = "atomos-greeter-session";

/// The login screen: its account, its PAM service, and its unit's name
/// without `.service` -- the greeter's program's name, by which the login
/// daemon and the greeter's compositor know its unit
/// (`atomos_peer::unit::session_program`; Q-652 answered 2026-12-25).
pub const GREETER: &str = atomos_programs::GREETER.name;

/// The login screen's PAM service's file.
const GREETER_PAM_FILE: &str = "/etc/pam.d/atomos-greeter";

/// The greeter's compositor's socket: the first name it binds in its
/// unit's runtime directory, the login screen's to connect to by its path.
pub const GREETER_SOCKET: &str = "/run/atomos-greeter-session/wayland-1";

/// The login daemon's socket, which the login screen connects to itself
/// (`atomos_login::protocol::SOCKET`).
const LOGIN_SOCKET: &str = atomos_namespace::varlink_socket!("atomos-login", "Login");

/// How long after its failure the login screen is started again: longer
/// than the 100 ms after which its compositor is (systemd's default
/// `RestartSec=`), so that a crash of the compositor, which ends the login
/// screen too, starts the compositor first.
const GREETER_RESTARTED_AFTER: &str = "1s";

/// How often the login screen may start: three times in a minute, its own
/// restarts among them, then failed (DQ-18) -- what follows its failure,
/// the consoles, is the login daemon's block's to say (`OnFailure=`).
const GREETER_STARTS: Starts = Starts::AtMost {
    starts: 3,
    seconds: 60,
};

/// The person's service manager's environment (`environment.d(5)`), for as
/// long as a part of the session -- its apps, its bus, the Console's tabs --
/// runs under that manager: the session's environment, rendered from the one
/// list every unit of the session takes ([`session_environment`]), so that
/// an app a person starts from the Console finds its settings.
pub const ENVIRONMENT: &str = "/etc/environment.d/60-atomos-desktop.conf";

/// The name of the person's session's target, which binds
/// `graphical-session.target` -- and so starts the session's
/// infrastructure, never an app -- and which the compositor starts once it
/// serves and its first frame is on every monitor.
const UNITS: &str = "atomos-desktop";

/// How many files the compositor may hold open, soft and hard alike, as
/// its unit says it: `atomos_wayland::quota::DESCRIPTOR_LIMIT` -- every
/// descriptor its clients may have it hold at once, each of its
/// `CONNECTIONS` at its bound of `DESCRIPTORS` kept, its own three and what
/// waits to be sent it with one event's past that bound, one read's
/// installed before it is counted, and every security context's, and its
/// own besides --, derived there and nowhere else, so that the clients'
/// bounds and the compositor's own never exceed it: no client can fill its
/// table by any road the bounds close and keep another's descriptor from
/// arriving (roadmap M22.5, closing the porting record's D-1). The test
/// that holds the compositor at every bound at once runs it under the same
/// number (`atomos-wayland`'s `descriptors_full`).
#[expect(
    clippy::cast_possible_truncation,
    reason = "held to u32's range by the assertion before it, which the constant's evaluation runs"
)]
const COMPOSITOR_FILES: u32 = {
    let files = atomos_wayland::quota::DESCRIPTOR_LIMIT;
    // systemd reads a limit as a 32-bit number: a count past it fails the
    // build, never the machine.
    assert!(files <= u32::MAX as usize, "a limit systemd can read");
    // Above what the session's own programs can leave in flight, and so
    // above the apps' too (rulebook R22.64): the compositor passes its
    // clients descriptors whatever any other program of the person's holds.
    assert!(
        files > (person::SESSION_FILES + person::MESSAGE_DESCRIPTORS) as usize,
        "the compositor passes descriptors above what the session can hold in flight"
    );
    files as u32
};

/// How many descriptors systemd keeps for the compositor across a restart:
/// one, its lock's record (`atomos_compositor::lock_record`), a byte the
/// compositor writes locked before a lock engages, so that a compositor
/// that crashed while the session was locked comes back locked.
const KEPT_DESCRIPTORS: NonZeroU8 = NonZeroU8::MIN;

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

/// What every desktop installs beside the browser and the compositor's
/// ([`COMPOSITOR_PACKAGES`]): the toolkit every app of it links, the
/// Settings' among them, and what those load while they run, each named by
/// Debian's package. What an application links beyond them is its own,
/// installed where it is chosen ([`atomos_programs::Program::packages`]).
pub const PACKAGES: &[&str] = &[
    // The apps' toolkit.
    "libgtk-4-1",
    "libadwaita-1-0",
    // The catalogue of GLib's messages, which every app's toolkit asks
    // and no package the desktop installs depends on: libglib2.0-0t64
    // only recommends it, and recommends are never installed. The desktop
    // is always fully translated (decision 0105; the owner, 2026-12-20,
    // Q12), which the claim `desktop:translated/glib20` holds on the
    // machine (roadmap M12.36).
    "libglib2.0-data",
    // The kit's About and release notes read AppStream data.
    "libappstream5",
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

/// What the alarm service uses: the libraries it links -- GLib, GObject
/// and GIO, `GStreamer` and the two of its base libraries whose types its
/// start registers (`atomos_gstreamer`) -- and the elements that play the bell's Ogg Vorbis
/// to the session's sound (`oggdemux`, `vorbisdec`, `audioconvert`,
/// `autoaudiosink`; verified only, as the media module ships every codec's
/// plugins). What meets each is the composition's (`atomos_engine::needs`),
/// never named here. GLib's and `GStreamer`'s go with the port of the alarm
/// service off GLib (the owner, 2026-12-26: atomos's own UI library).
#[must_use]
pub fn alarms_needs() -> Vec<Need> {
    let libraries = [
        "libglib-2.0.so.0",
        "libgobject-2.0.so.0",
        "libgio-2.0.so.0",
        "libgstreamer-1.0.so.0",
        "libgstvideo-1.0.so.0",
        "libgstpbutils-1.0.so.0",
    ]
    .map(Need::soname);
    let elements = ["oggdemux", "vorbisdec", "audioconvert", "autoaudiosink"].map(Need::element);
    libraries.into_iter().chain(elements).collect()
}

/// Debian's packages that meet [`alarms_needs`] in an image laid from
/// Debian's packages -- GLib, GObject and GIO in one, `GStreamer` and its
/// base libraries, the base and the good set of its plugins -- and the session's bus, which a
/// person's service manager starts and the service owns its name on: the
/// desktop's own, a root of its intent ([`PACKAGES`] names it too). The one
/// place they are named for the alarm service; they go with the image laid
/// from Debian's packages (decision 0300; roadmap M24.21, M24.29).
pub const ALARMS_PACKAGES: [&str; 6] = [
    "libglib2.0-0t64",
    "libgstreamer1.0-0",
    "libgstreamer-plugins-base1.0-0",
    "gstreamer1.0-plugins-base",
    "gstreamer1.0-plugins-good",
    "dbus-user-session",
];

/// The session bus's file that starts the service for its name, through
/// systemd.
pub const ALARMS_BUS_FILE: &str = concat!(
    "/usr/share/dbus-1/services/",
    atomos_namespace::reverse_domain!("Clocks", "Alarms"),
    ".service"
);

/// Where the session bus finds the services it starts by their names.
pub const BUS_SERVICES: &str = "/usr/share/dbus-1/services";

/// The hidden desktop entry the service's notifications are shown under.
pub const ALARMS_ENTRY: &str = concat!(
    "/usr/share/applications/",
    atomos_namespace::reverse_domain!("Clocks", "Alarms"),
    ".desktop"
);

/// The broker's service, without `.service`; its socket has its name.
pub const BROKER: &str = "atomos-wake";

/// The packages the Secret Service needs: OpenSSL, which it links (the
/// store's seal, the transfer's exchange and cipher), and the session's
/// bus, which it owns `org.freedesktop.secrets` on. Its clients are the
/// apps, and no command-line client is laid.
pub const SECRETS_PACKAGES: [&str; 2] = ["libssl3t64", "dbus-user-session"];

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
pub const REALTIME_SERVICE: &str = atomos_config::accounts::REALTIME.name;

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
pub const SEARCH_BUS_NAME: atomos_namespace::ReverseDomainName = atomos_namespace::name!("Search");

/// The session bus's file that starts the search service for its name,
/// through systemd.
pub const SEARCH_BUS_FILE: &str = concat!(
    "/usr/share/dbus-1/services/",
    atomos_namespace::reverse_domain!("Search"),
    ".service"
);

/// The search service's hidden desktop entry, which declares it the
/// shell's provider of file results (decision 0262 point 1).
pub const SEARCH_ENTRY: &str = concat!(
    "/usr/share/applications/",
    atomos_namespace::reverse_domain!("Search"),
    ".desktop"
);

/// The feed's service, without `@.service`; its socket has its name.
pub const SEARCH_FEED_NAME: &str = atomos_config::accounts::SEARCH_FEED.name;

/// Where the feed's socket is: `atomos_search_feed_interface::SOCKET`, built here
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
/// step of the Secret Service, the step of the grant, the step of the scan
/// service, the drawing unit's step, the step of the search, the login
/// screen's step and the account's step, among the module's.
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

/// The step of the scan service: one of its own, which makes its account,
/// and so reads and writes the account database.
const SCANS_PART: &str = "scans";
/// The step of the search service and its feed.
const SEARCH_PART: &str = "search";

/// The step of the drawing unit and its account.
const DRAWING_PART: &str = "drawing";

/// The step of the login screen: its account, its PAM service and its two
/// units.
const GREETER_PART: &str = "greeter";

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
        // And the scan service's account is made as every account is.
        &[systemfile::ID, systemd::ID, apt::ID, account::ID]
    }

    fn same_machine(&self) -> &'static [ModuleId] {
        // The memory module, whose package opens the session: a desktop
        // has no session without it, and its steps come first.
        &[crate::memory::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Desktop {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(desktop) = &config.desktop else {
            return Ok(Vec::new());
        };
        let programs = atomos_config::schema::desktop::carried(config)
            .map_or_default(|carried| carried.programs());
        // The one person the session opens for at boot (`opened_at_boot`),
        // whom the finding `session-opens-unasked` names too: the check
        // step refused a second until the walls between persons stand
        // (REQ-LOGIN-175).
        let shares = Shares::of(config);
        let keyed = systemd::Keyed::of(config);
        // The system bus's policy the grant's step writes, compiled here by
        // the bus's own compiler wherever a desktop is planned -- its text is
        // the module's own, of no input -- so that no plan passes that a
        // build would refuse (`bus::compiled_policy`).
        crate::bus::compiled_policy(ID, REALTIME_POLICY, &realtime_policy())?;
        let written = written(&programs)?;
        Ok(desktop
            .value
            .opened_at_boot()
            .into_iter()
            .flat_map(|person| {
                let declared = at(desktop);
                // The session's unit and the account's bound last: they wait
                // for the account, which waits for both installs. A person
                // the file declares no account for is the check's to refuse.
                persons_steps(&person.value, declared, &programs, written.clone(), &keyed).chain(
                    atomos_config::accounts::id_of(&config.users, &person.value).map(|uid| {
                        crate::memory::held_step(
                            ID,
                            (&person.value, uid),
                            SeatSession::Desktop(desktop),
                            shares,
                        )
                    }),
                )
            })
            .collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if crate::memory::holds(step) {
            return crate::memory::held(build, ID, step);
        }
        if crate::fonts::lays(step) {
            return crate::fonts::laid(build, step);
        }
        let person = step
            .inputs
            .get("person")
            .ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: "a step with no person in it, which the planner does not produce"
                    .to_owned(),
            })?;
        let part = step.inputs.get(PART).map(String::as_str);
        // The session's step -- the one of no part -- names its programs;
        // read before anything is installed, so that a step naming none is
        // refused with nothing done.
        let programs = match part {
            None => carried(step)?,
            Some(_) => Vec::new(),
        };
        apt::install(build, &Request::declared(step)?)?;
        match part {
            Some(ALARMS_PART) => return alarms_laid(build, person),
            Some(SESSION_PART) => return opened(build, person, systemd::Keyed::declared(step)?),
            Some(SECRETS_PART) => return secrets_laid(build, person),
            Some(SCANS_PART) => return scans_laid(build),
            Some(SEARCH_PART) => return search_laid(build, person),
            Some(REALTIME_PART) => return realtime_laid(build),
            Some(DRAWING_PART) => return drawing_laid(build),
            Some(GREETER_PART) => return greeter_laid(build),
            _ => {}
        }
        for file in files(&programs) {
            systemfile::install(build.image, &file)?;
        }
        // JSON, which takes no comment at all.
        systemfile::install_value(build.image, &crate::browser::policy())?;
        for unit in units(&programs)? {
            person::install(build.image, person, &unit, &session_environment())?;
        }
        consoles_laid(build.image)
    }
}

/// The step input that names the programs of the atomos Desktop the image
/// carries, by their names, each once in the table's order: what the
/// session's step lays the units and the bus files of.
const PROGRAMS: &str = "programs";

/// The programs of the atomos Desktop `step` names ([`PROGRAMS`]).
fn carried(step: &Step) -> Result<Vec<&'static atomos_programs::Program>, Error> {
    step.inputs
        .get(PROGRAMS)
        .ok_or_else(|| Error::Unsupported {
            module: ID,
            problem: "a step with no programs in it, which the planner does not produce".to_owned(),
        })?
        .split_whitespace()
        .map(|name| {
            atomos_programs::program(name).ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!(
                    "a step naming {name}, no program of atomos's, which the planner does not \
                     produce"
                ),
            })
        })
        .collect()
}

/// The steps of `person`'s session where the Desktop root takes
/// `programs`, its own step writing `written` ([`written`]), declared by
/// the block at `declared`, but the one that binds the account's share: the
/// session's own, each service's that a program of `programs` needs, and
/// the faces of every script (the fonts library). The alarm service and
/// the broker that wakes the machine are the Clocks' needs (decision
/// 0138), the realtime grant the sound server's, the scan service its own
/// program's, and the login screen and the search their own: each laid
/// where the root takes its program, and nowhere else.
fn persons_steps(
    person: &str,
    declared: Location,
    programs: &[&'static atomos_programs::Program],
    written: Vec<Place>,
    keyed: &systemd::Keyed,
) -> impl Iterator<Item = Step> {
    let taken = |program: &'static atomos_programs::Program| programs.contains(&program);
    [
        Some(session_step(person, declared, programs, written)),
        taken(&atomos_programs::CLOCKS_ALARMS).then(|| alarms_step(person, declared)),
        Some(secrets_step(person, declared)),
        taken(&atomos_programs::REALTIME).then(|| realtime_step(person, declared)),
        taken(&atomos_programs::SCAND).then(|| scans_step(person, declared)),
        Some(drawing_step(person, declared)),
        taken(&atomos_programs::GREETER).then(|| greeter_step(person, declared)),
        taken(&atomos_programs::SEARCH).then(|| search_step(person, declared)),
        // The faces of every script and colour emoji the session draws (the
        // fonts library), after the step that installs and before the steps
        // that wait for the account.
        Some(crate::fonts::faces_step(
            ID,
            "desktop",
            declared,
            crate::fonts::Shown::ScreenAndDocuments,
        )),
        Some(keyed.carry(opened_step(person, declared))),
    ]
    .into_iter()
    .flatten()
}

/// The step that installs the atomos Desktop of `programs` and opens
/// `person`'s session, declared by the block at `declared`, which writes
/// `written`.
fn session_step(
    person: &str,
    declared: Location,
    programs: &[&'static atomos_programs::Program],
    written: Vec<Place>,
) -> Step {
    let packages = installed(programs);
    written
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
        .with(
            PROGRAMS,
            programs
                .iter()
                .map(|program| program.name)
                .collect::<Vec<_>>()
                .join(" "),
        )
}

/// The step that opens `person`'s session at boot, declared by the block at
/// `declared`: the session's unit, with the bus of the person's account.
fn opened_step(person: &str, declared: Location) -> Step {
    systemd::written_by(&unit(person, None))
        .into_iter()
        .chain(
            session_services(person, None)
                .iter()
                .flat_map(systemd::written_by),
        )
        .chain(systemd::written_by(&session_manager(person, None)))
        .chain([Place::path(format!(
            "{}/{AFTER_THE_BAR}",
            systemd::DIRECTORY
        ))])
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

/// The session's unit for `person`, by its account's id, its home mounted
/// (Q-499), the units of its parts, and the point of its start after its
/// top bar ([`bar_point`]).
fn opened(build: &mut Build<'_>, person: &str, keyed: systemd::Keyed) -> Result<(), Error> {
    let uid = crate::account::uid(build.image, person).ok_or_else(|| Error::Unsupported {
        module: ID,
        problem: format!(
            "a session for {person:?}, and the image has no such account: the account is made \
             before its session"
        ),
    })?;
    systemd::install(build.image, ID, &session_manager(person, Some(uid)))?;
    systemd::install(build.image, ID, &unit(person, Some(uid)).on_keyed(keyed))?;
    for part in session_services(person, Some(uid)) {
        systemd::install(build.image, ID, &part)?;
    }
    bar_point(build.image)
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
                )
                .using(alarms_needs()),
                ALARMS_PACKAGES.iter().copied(),
            ),
            Step::writes,
        )
        .writes(Place::path(ALARMS_BUS_FILE))
        .writes(Place::path(ALARMS_ENTRY))
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, ALARMS_PART)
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

/// The step that lays the login screen, declared by the block at
/// `declared`: its account -- the four account files read to choose its
/// ids, and written with its lines --, its PAM service, and the units of
/// its compositor and of itself. `person` names the step as the session's
/// does; the login screen is the machine's, whoever logs in.
fn greeter_step(person: &str, declared: Location) -> Step {
    let step = Step::new(
        ID,
        "Install the login screen: its account, its PAM service, its compositor's unit and its own",
        crate::limits::WRITES,
    );
    let step = account::DATABASES.iter().fold(step, |step, file| {
        step.reads(Place::path(file)).writes(Place::path(file))
    });
    systemd::written_by(&greeter_session())
        .into_iter()
        .chain(systemd::written_by(&login_screen(None)))
        .chain([Place::path(GREETER_PAM_FILE)])
        .fold(step, Step::writes)
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, GREETER_PART)
}

/// The login screen laid into the image: its account, then its PAM
/// service, and the units -- the login screen's in the session slice of
/// the id its account was made with.
fn greeter_laid(build: &mut Build<'_>) -> Result<(), Error> {
    let made = account::install(
        build.image,
        &Account::service(&atomos_config::accounts::GREETER),
    )?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: GREETER_PAM_FILE.to_owned(),
            contents: pam(),
            because: "the login screen's session, opened by its compositor's unit (desktop)"
                .to_owned(),
        },
    )?;
    systemd::install(build.image, ID, &greeter_session())?;
    systemd::install(build.image, ID, &login_screen(Some(made.uid)))
}

/// What the desktop of `programs` installs: the browser, the compositor's
/// packages, the desktop's, and what each of `programs` needs of its own,
/// each once.
fn installed(programs: &[&'static atomos_programs::Program]) -> Vec<&'static str> {
    let mut installed: Vec<&'static str> = Vec::new();
    for package in crate::browser::PACKAGES
        .iter()
        .chain(COMPOSITOR_PACKAGES)
        .chain(PACKAGES)
        .chain(programs.iter().flat_map(|program| program.packages))
    {
        if !installed.contains(package) {
            installed.push(package);
        }
    }
    installed
}

/// Every file the module writes but the units: the browser's defaults, the
/// session's PAM service, the person's service manager's environment, and
/// each app's of `programs` file of the session bus.
fn files(programs: &[&'static atomos_programs::Program]) -> Vec<SystemFile> {
    let apps = apps(programs).into_iter().map(|app| {
        let identifier = app
            .identifier
            .map_or("", atomos_namespace::ReverseDomainName::word);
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
            path: format!("/etc/pam.d/{PAM}"),
            contents: pam(),
            because: "the desktop's session, opened at boot for its person (desktop.users)"
                .to_owned(),
        },
        SystemFile {
            path: ENVIRONMENT.to_owned(),
            contents: environment(),
            because: "what the apps of the person's own service manager find the \
                      compositor and their settings by (desktop)"
                .to_owned(),
        },
    ];
    files.extend(apps);
    files
}

/// Every place the step of `programs` writes, the packages it installs
/// aside.
///
/// # Errors
///
/// [`units`]'s.
fn written(programs: &[&'static atomos_programs::Program]) -> Result<Vec<Place>, Error> {
    let mut places: Vec<Place> = files(programs)
        .into_iter()
        .chain([crate::browser::policy()])
        .map(|file| Place::path(file.path))
        .collect();
    places.extend(units(programs)?.iter().flat_map(person::written_by));
    places.extend(systemd::written_by(&consoles()));
    places.extend(systemd::written_by(&consoles_halted()));
    places.extend(consoles_first().iter().map(|unit| {
        Place::path(format!(
            "{}/{unit}.d/{CONSOLES_DROP_IN}.conf",
            systemd::DIRECTORY
        ))
    }));
    Ok(places)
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
    let mut service = Service::declared(ProgramManifest {
        capabilities: vec![Capability::WakeAlarm],
        readable: vec!["/run/systemd/users".to_owned()],
        limits: atomos_program_manifest::Limits {
            memory: Some("32M".to_owned()),
            tasks: Some(2),
            ..atomos_program_manifest::Limits::default()
        },
        ..ProgramManifest::new(
            BROKER,
            "Wake the suspended machine when a person's alarm or timer is due",
        )
        .program(&atomos_programs::WAKE, &[])
        .reaching(Network::Unix)
    });
    service.listening = Some(Listening {
        path: atomos_wake_interface::SOCKET.to_owned(),
        mode: 0o666,
        owner: None,
        framing: Framing::Records,
    });
    service
}

/// The grant of realtime scheduling (decision 0253): a service of its own
/// account, which the bus policy names as the one that may own its name,
/// whose one capability is `CAP_SYS_NICE` -- under the baseline but for
/// what setting another user's thread's realtime policy and reading the
/// caller's `/proc/<pid>` cannot live with
/// ([`atomos_program_manifest::Exception::RealtimeGrant`]),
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
///
/// **It stands in the base, in the agent's layer** (decision 0152, what
/// looks after the machine): its canary is the machine's guard against
/// realtime threads that keep the processors from ordinary ones, and it is
/// to see those threads alone. Left in the workload, where a unit nobody
/// placed stands, it shared the workload's processors, tasks and memory
/// with whatever floods them: beside the exhaustion claims' fork bomb its
/// canary went unheard past its 750 ms in 10 of 20 storms -- which demotes
/// every thread granted and refuses grants for five minutes, with no
/// realtime thread at fault -- and it left 265 of 400 calls unanswered
/// within that bound; in the base it answered every call within 67 ms and
/// its canary waited 4.2 ms at most (measurement 0424). Nothing below it waits for
/// it: its callers, the compositor and the sound server, ask it over the
/// system bus, and the bus starts it.
#[must_use]
pub fn realtime() -> Service {
    Service::declared(ProgramManifest {
        kind: Kind::Notify,
        user: User::Fixed(REALTIME_SERVICE.to_owned()),
        restart: Restart::Recovering(REALTIME_RECOVERY),
        capabilities: vec![Capability::RaisePriority],
        limits: atomos_program_manifest::Limits {
            memory: Some("96M".to_owned()),
            tasks: Some(4),
            ..atomos_program_manifest::Limits::default()
        },
        ..ProgramManifest::new(
            REALTIME_SERVICE,
            "Grant realtime scheduling to the compositor and the sound server of the person at \
             the screen",
        )
        .program(&atomos_programs::REALTIME, &[])
        .reaching(Network::Unix)
        .excepted(atomos_program_manifest::Exception::RealtimeGrant)
    })
    .in_layer(Layer::Agent)
}

/// The waits before the grant is started again after a failure: from a
/// second to a minute.
const REALTIME_RECOVERY: atomos_program_manifest::Recovery = atomos_program_manifest::Recovery {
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
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::REALTIME),
    )?;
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
        name: atomos_wake_interface::UNIT.to_owned(),
        description: "The Clocks' alarms and timers, rung while the Clocks are closed".to_owned(),
        bus_name: ALARMS_BUS_NAME.word().to_owned(),
        program: &atomos_programs::CLOCKS_ALARMS,
        arguments: Vec::new(),
        local_sockets_only: false,
        unswapped: false,
        starter: Starter::GraphicalSession {
            because: vec![
                "The session's infrastructure, where the broker that wakes the".to_owned(),
                "machine looks for it (decision 0138).".to_owned(),
            ],
        },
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
         SystemdService={}\n",
        atomos_wake_interface::SERVICE
    )
}

/// The session bus's file that starts the app `identifier` for its name
/// (decision 0239): by systemd, through the app's own unit,
/// `app-<identifier>.service` as `atomos_app_id::app_unit` names it,
/// the one way an app is started -- never by the bus itself, whose `Exec=`
/// the specification asks for and nothing runs. A launcher's `Activate`,
/// `Open` or `ActivateAction` reaches the app by it where it does not run;
/// so does the alarm service, which opens the Clocks for a ringing alarm
/// where no notification server runs in the session (the stand-in until
/// M22.382).
#[must_use]
pub fn bus_file(identifier: &str) -> String {
    format!(
        "[D-BUS Service]\n\
         Name={identifier}\n\
         Exec=/bin/false\n\
         SystemdService={}\n",
        atomos_app_id::app_unit(identifier)
    )
}

/// The alarm service's desktop entry: hidden from every list, there so
/// that its notifications carry the Clocks' name and icon, and so that the
/// shell knows it for the provider of the timers' and the alarms' live
/// items it is (`Implements=`, decision 0262; the interface's name written
/// again here, as the Apache side writes the GPL side's names, so that no
/// program of its is conveyed under the GPL for one, §11).
///
/// # Errors
///
/// [`Error::Unsupported`] where the one writer of the format refuses a
/// value or a key, which these keys and values never make it.
pub fn alarms_entry() -> Result<String, Error> {
    let string = |text: &str| Value::from_string(text);
    entry_of(&[
        ("Type", string("Application")),
        ("Name", string("Clocks")),
        ("Icon", string(CLOCKS.word())),
        ("Exec", string(atomos_programs::CLOCKS_ALARMS.path)),
        ("NoDisplay", string("true")),
        ("X-GNOME-UsesNotifications", string("true")),
        (
            "Implements",
            Value::from_list(&[atomos_namespace::reverse_domain!(
                "DesktopShell",
                "LiveItems1"
            )]),
        ),
    ])
}

/// The desktop entry of `pairs`, each a key of `[Desktop Entry]` and its
/// value, written by the one writer of the format (decision 0342).
///
/// # Errors
///
/// [`Error::Unsupported`] where a value cannot be written, or the writer
/// refuses a key.
fn entry_of(pairs: &[(&str, Result<Value, Unwritable>)]) -> Result<String, Error> {
    let refused = |error: Unwritable| Error::Unsupported {
        module: ID,
        problem: format!(
            "a desktop entry it cannot write: {}",
            atomos_error::said(&error)
        ),
    };
    let mut written = Vec::with_capacity(pairs.len());
    for (key, value) in pairs {
        written.push((*key, value.clone().map_err(refused)?));
    }
    let file = KeyFile::of_group(entry::GROUP, written).map_err(refused)?;
    Ok(file.to_string())
}

/// The Console's host-spawn service's unit, of the person's service
/// manager (DQ-23, roadmap M22.24): started by its name on the session bus
/// when the Console first asks for a shell, by the activation file its
/// crate carries, and ending after a minute without a call once no shell
/// it started runs. Named by its program, as the Console holds the owner
/// of the service's name to that unit (R22.35).
#[must_use]
pub fn console_host_unit() -> Unit {
    let host = &atomos_programs::CONSOLE_HOST;
    Unit::HostSpawn {
        name: host.name.to_owned(),
        description: "Shells of the Console".to_owned(),
        bus_name: host
            .identifier
            .map_or("", atomos_namespace::ReverseDomainName::word)
            .to_owned(),
        program: host,
    }
}

/// The Secret Service's unit, of the person's service manager: a D-Bus
/// service of the session's infrastructure, started by its name alone
/// ([`secrets_bus_file`]) at the first call of a program for the person's
/// secrets -- no session starts it before one asks (decision 0242 as
/// amended 2027-01-01).
#[must_use]
pub fn secrets_unit() -> Unit {
    Unit::Infrastructure {
        name: SECRETS_UNIT_NAME.to_owned(),
        description: "The person's secrets, atomos's own Secret Service".to_owned(),
        bus_name: SECRETS_BUS_NAME.to_owned(),
        program: &atomos_programs::SECRET_SERVICE,
        arguments: Vec::new(),
        local_sockets_only: false,
        // Its secrets are in secret memory, which is never swapped; what
        // passes through its other memory on the way -- a message on the
        // bus, a secret being sealed -- stays there too.
        unswapped: true,
        starter: Starter::BusName,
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
    person::install(build.image, person, &secrets_unit(), &session_environment())?;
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
    person::install(build.image, person, &alarms_unit(), &session_environment())?;
    for (path, contents, because) in [
        (
            ALARMS_BUS_FILE,
            alarms_bus_file(),
            "the alarm service started for its name on the session bus (desktop)",
        ),
        (
            ALARMS_ENTRY,
            alarms_entry()?,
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

/// What every program of the session is told of it: the compositor's
/// socket, by its path, the kit's settings schemas beside Debian's, the
/// decoders no player may autoplug (R22.18), and GTK and Chromium without
/// their accessibility (`atomos_program_manifest::NO_ACCESSIBILITY`,
/// `NO_PLATFORM_ACCESSIBILITY`, attack-r62-1) -- the one list every unit of
/// the session is written with.
#[must_use]
pub fn session_environment() -> SessionEnvironment {
    SessionEnvironment {
        display: SOCKET.to_owned(),
        schemas: SCHEMAS.to_owned(),
        decoder_ranks: crate::media::decoder_ranks(),
    }
}

/// What [`ENVIRONMENT`] holds: each variable of [`session_environment`] on
/// a line of its own, in its order.
fn environment() -> String {
    let mut text = String::new();
    for (variable, value) in session_environment().variables() {
        text.push_str(variable.word());
        text.push('=');
        text.push_str(&value);
        text.push('\n');
    }
    text
}

/// The apps of `programs`, in the table's order: each a unit the bus starts
/// when it is used.
fn apps(programs: &[&'static atomos_programs::Program]) -> Vec<&'static atomos_programs::Program> {
    programs
        .iter()
        .copied()
        .filter(|program| program.role == atomos_programs::Role::App)
        .collect()
}

/// The person's units of the session of `programs`: the target, which the
/// compositor starts once it serves and its first frame is on every
/// monitor, and which binds the graphical session; each app ([`app_unit`]),
/// which the bus starts when it is used and nothing starts at login
/// (M22.430); and the Console's host-spawn service where `programs` take it,
/// which the bus starts by its name.
///
/// # Errors
///
/// [`app_unit`]'s.
fn units(programs: &[&'static atomos_programs::Program]) -> Result<Vec<Unit>, Error> {
    let apps = apps(programs)
        .into_iter()
        .map(app_unit)
        .collect::<Result<Vec<_>, _>>()?;
    let session = Unit::Session {
        name: UNITS.to_owned(),
        description: "The atomos Desktop's session".to_owned(),
    };
    Ok(std::iter::once(session)
        .chain(apps)
        .chain(
            programs
                .contains(&&atomos_programs::CONSOLE_HOST)
                .then(console_host_unit),
        )
        .collect())
}

/// The unit of the app `app`, with its profile (Q-591): the app's one
/// description in the build, from which its unit and its profile are
/// written together (decision 0323) -- every section of the profile at the
/// closed end until the block that owns it fills it: the bus's (roadmap
/// M22.37), the confinement's (M22.3) and the network's (M22.157), each
/// for this app here.
///
/// # Errors
///
/// [`Error::Unsupported`] where the app has no identifier in the table of
/// programs, or one that is no app's ID, which its unit, its name on the
/// bus and its profile would all be named by.
fn app_unit(app: &'static atomos_programs::Program) -> Result<Unit, Error> {
    let identifier = app.identifier.map_or("", |identifier| identifier.word());
    let id: AppId = match identifier.parse() {
        Ok(id) => id,
        Err(why) => {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "{} is an app of the atomos Desktop whose identifier in the table of \
                     programs names neither its unit nor its profile: {why}",
                    app.name
                ),
            });
        }
    };
    Ok(Unit::App {
        profile: AppProfile::new(id),
        description: format!("{}, an app of the atomos Desktop", app.name),
        program: app,
    })
}

/// The waits before each start of a part of the shell's that failed: the
/// first after 100 ms, so that a part's first crashes in a session are back
/// within their wait and 0.9 s (M22.12), the waits growing to 5 s in six
/// steps, and never given up -- the bar
/// and Alt+Tab's list are to be on the screen whatever ended them, and one
/// start in 5 s costs nothing (the coordinator's ruling of 2026-12-23
/// 22:15: a start limit would leave a session begun
/// within its window with no part at all). systemd counts the waits from
/// each start of the unit that is not its own restart: a part is stopped
/// with its session, as the compositor says it stops (`STOPPING=1`), and
/// the session's next start starts it anew, so each session begins at the
/// first wait again. Within one session the count never falls: no stable
/// run resets it (systemd's `n_restarts`), so a part's fifth end in a
/// session and every one after wait 1.4 s and longer, up to 5 s.
const SHELL_RECOVERY: Recovery = Recovery {
    first: "100ms",
    steps: 6,
    last: "5s",
};

/// The shell's parts for `person`, of the id `uid` where the account is
/// made: one unit for each of the shell's components
/// (`atomos_programs::SHELL_PARTS`), each run as the person in the person's
/// session slice and started by the system's service manager with the
/// session, never by the compositor (decisions D-20261222-2030,
/// D-20261223-0720-3, D-20261223-0822). The compositor grants each its
/// role by that unit's name in that slice (its `shell::grant`).
fn shell_units(person: &str, uid: Option<u32>) -> Vec<Service> {
    atomos_programs::SHELL_PARTS
        .into_iter()
        .map(|part| shell_unit(person, part, uid))
        .collect()
}

/// The services the session upholds for `person`, of the id `uid` where
/// the account is made: each of the shell's parts ([`shell_units`]) and
/// the clipboard history ([`clipboard_history_unit`]).
fn session_services(person: &str, uid: Option<u32>) -> Vec<Service> {
    shell_units(person, uid)
        .into_iter()
        .chain([clipboard_history_unit(person, uid)])
        .collect()
}

/// The clipboard history's unit for `person`, of the id `uid` where the
/// account is made: `atomos-clipboard-history.service`, run as the person
/// in the person's session slice and started by the system's service
/// manager with the session, as each part of the shell's is, so that the
/// compositor grants it the history's role by that unit's name in that
/// slice (its `shell::grant`); it keeps what was copied after its program
/// closed (D-20261224-1413-13). It reaches the compositor's socket alone:
/// no device, no settings of the person's, no file; and none of its memory
/// leaves it -- no swap, no core -- as what it holds is what the person
/// copied ("held in memory").
fn clipboard_history_unit(person: &str, uid: Option<u32>) -> Service {
    let own = &atomos_programs::CLIPBOARD_HISTORY;
    let unit = atomos_peer::unit::session_program(own.name);
    let session = format!("{SESSION}.service");
    let mut program = ProgramManifest::new(
        unit.strip_suffix(".service").unwrap_or(&unit),
        "The atomos Desktop's clipboard history: what was copied kept after its program closed",
    )
    .reaching(Network::Unix);
    program.start = vec![own.path.to_owned()];
    program.kind = Kind::Exec;
    program.user = User::Fixed(person.to_owned());
    // Started again after the shell's waits whenever it ends by itself,
    // and stopped with the session.
    program.restart = Restart::Recovering(SHELL_RECOVERY);
    // Told the session's environment, as every unit of the session is: the
    // compositor's socket among it.
    program.environment = session_environment().variables().into_iter().collect();
    program.limits.unswapped = true;
    // It passes the compositor what was copied whatever the apps leave in
    // flight (rulebook R22.64).
    program.limits.files = Some(person::SESSION_FILES);
    if let Some(uid) = uid {
        program.slice = Slice::Session(uid);
        program.oom_score_adjust = Some(SESSION_OOM_SCORE_ADJUST);
    }
    let mut service = Service::declared(program);
    service.bound_to.push(session.clone());
    service.after.push(session);
    if let Some(uid) = uid {
        let runtime = format!("user-runtime-dir@{uid}.service");
        service.bound_to.push(runtime.clone());
        service.after.push(runtime);
    }
    // Nothing asks for the history before a person copies: it starts after
    // the bar's first frame.
    Order::After.place(&mut service);
    service
}

/// How much the kernel weighs the session's own processes -- the
/// compositor's and the shell's parts' -- when it picks what to kill for
/// memory, in thousandths of the bound met (`OOMScoreAdjust=`): the system
/// manager's own weight, below the 200 the person's service manager gives
/// each app (its own 100, `user@.service`'s, and its default of 100 more
/// for its units, measurement 0193), so that under the person's account's
/// bound an app falls before the session it runs in, as the coordinator
/// ruled on 2026-12-24. Not lower: a part that grows
/// without end is still the one killed once it outgrows the apps.
const SESSION_OOM_SCORE_ADJUST: i16 = 0;

/// The point of the session's start after its top bar (block barbeside,
/// speed-r1-1): reached once the panel's start ended -- its first frame
/// committed, as the panel says (`READY=1`), or its start failed, past
/// [`PANEL_PATIENCE`] at the latest -- and stopped with the session, so
/// that each start of the session reaches it anew ([`bar_point`]). The
/// parts that start after the bar ([`Order::After`]) want it and start
/// after it, so that the bar's first frame is drawn without their starts
/// beside it; one started again while it is reached -- in a session,
/// whatever the panel does then -- waits for nothing.
const AFTER_THE_BAR: &str = "atomos-desktop-bar.target";

/// The longest the panel's start may take, from its unit's start to its
/// first frame committed (`TimeoutStartSec=`), and so the longest the parts
/// after the bar wait for it ([`AFTER_THE_BAR`]). Sized for the slow disk,
/// not the quick start (speed-r17-3): on a boot disk held to 4 MiB and 60
/// operations a second, the panel's first frame came 21.1 and 22.1 s after
/// the session served, against about 0.8 s unthrottled (measurement 0607); a
/// minute passes a disk about a third as fast again. A panel that hangs
/// holds the switcher, the close dialog and the clipboard history that long
/// at a session's start -- the windows are placed without the bar's room
/// after the compositor's own wait, and the overview opens. A bound that
/// fails leaves the person the bar later, not none: systemd ends the panel,
/// the parts after the bar start at once, and the panel is started again
/// after the shell's first wait ([`SHELL_RECOVERY`]), reading from the page
/// cache what its first start read from the disk.
const PANEL_PATIENCE: &str = "1min";

/// Where a part of the shell's starts, against the top bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    /// The panel, the bar itself: ready once its first frame is committed
    /// (`Type=notify`), within [`PANEL_PATIENCE`].
    Bar,
    /// Beside the bar: the overview, held ready before the bar is revealed,
    /// as it opens whole at the first press (the owner, 2026-12-29,
    /// M22.738).
    Beside,
    /// After the bar ([`AFTER_THE_BAR`]): the switcher and the close dialog,
    /// which nothing asks for before a person's first press, and the
    /// clipboard history ([`clipboard_history_unit`]).
    After,
}

impl Order {
    /// Where the shell's part `part` starts.
    fn of(part: &str) -> Self {
        match part {
            "panel" => Self::Bar,
            "overview" => Self::Beside,
            _ => Self::After,
        }
    }

    /// `service`, a part's unit, ordered where it starts: after the bar's
    /// point where it starts after the bar.
    fn place(self, service: &mut Service) {
        if self == Self::After {
            service.wants.push(AFTER_THE_BAR.to_owned());
            service.after.push(AFTER_THE_BAR.to_owned());
        }
    }
}

/// Writes the point of the session's start after its top bar
/// ([`AFTER_THE_BAR`]): after the panel's unit, bound to the session's.
fn bar_point(rootfs: &mut atomos_modulekit::rootfs::Rootfs) -> Result<(), Error> {
    let session = format!("{SESSION}.service");
    let panel = atomos_peer::unit::session_part(atomos_programs::SHELL.name, "panel");
    systemd::start_point(
        rootfs,
        &systemd::StartPoint {
            name: AFTER_THE_BAR,
            description: "The atomos Desktop's top bar first: what starts after its first frame",
            after: &[&panel],
            bound_to: &[&session],
            because: "the point of the session's start after its top bar's first frame",
        },
    )
}

/// The unit of the shell's part `part` for `person`, of the id `uid`.
fn shell_unit(person: &str, part: &str, uid: Option<u32>) -> Service {
    let unit = atomos_peer::unit::session_part(atomos_programs::SHELL.name, part);
    let name = unit.strip_suffix(".service").unwrap_or(&unit).to_owned();
    let session = format!("{SESSION}.service");
    // Its sockets are local ones alone: the compositor's and the bus.
    let mut program = ProgramManifest::new(name.clone(), format!("The desktop shell, its {part}"))
        .reaching(Network::Unix);
    program.start = vec![atomos_programs::SHELL.path.to_owned(), part.to_owned()];
    let order = Order::of(part);
    if order == Order::Bar {
        program.kind = Kind::Notify;
        program.start_patience = Some(Patience::Span(PANEL_PATIENCE));
    } else {
        program.kind = Kind::Exec;
    }
    program.user = User::Fixed(person.to_owned());
    // Started again after its waits whenever it ends by itself -- killed,
    // crashed, or its connection ended, the compositor's crash among it --,
    // each a failure; at the session's end it is stopped first, and the next
    // session starts it afresh.
    program.restart = Restart::Recovering(SHELL_RECOVERY);
    program.directories.runtime.push(name);
    program.directories.alone.runtime = true;
    // It draws -- its buffers passed to the compositor -- whatever the apps
    // leave in flight (rulebook R22.64).
    program.limits.files = Some(person::SESSION_FILES);
    // It draws on the GPU's render node, where the machine has one.
    program.devices.push(Device::GraphicsCompute);
    program.environment = session_environment().variables().into_iter().collect();
    // How it draws, as the machine draws: the file as it stands at each of
    // its starts -- one alone after it ended by itself among them -- which
    // the drawing unit wrote before the compositor started.
    program.environment_file = Some(DRAWING_FILE.to_owned());
    if part == OVERVIEW {
        shaders_kept(&mut program, person);
    }
    if let Some(uid) = uid {
        program.slice = Slice::Session(uid);
        program.oom_score_adjust = Some(SESSION_OOM_SCORE_ADJUST);
        program.persons_own = Some(PersonsOwn {
            uid,
            home: atomos_config::schema::home_of(person),
            places: &atomos_programs::SHELL_HOME_PLACES,
            runtime: true,
        });
    }
    let mut service = Service::declared(program);
    // With the compositor once it serves, and gone with it.
    service.bound_to.push(session.clone());
    service.after.push(session);
    service.after.push(format!("{DRAWING}.service"));
    // The places of the home it sees, made by the person before it starts
    // (D-20261226-1659): it binds each where it is there, and a place not
    // made -- the person's unit failed, saying why -- is one it does not
    // see, its defaults in its stead: wanted, never required, so that the
    // shell is there whatever became of a place.
    let places = atomos_config::schema::desktop::places_unit(person);
    service.wants.push(places.clone());
    service.after.push(places);
    if let Some(uid) = uid {
        let runtime = format!("user-runtime-dir@{uid}.service");
        service.bound_to.push(runtime.clone());
        service.after.push(runtime);
    }
    order.place(&mut service);
    service
}

/// The part of the shell's whose first picture is drawn unseen at each of
/// its starts, before the first press of Super (roadmap M22.738): the one
/// that keeps the shaders it compiled for it ([`shaders_kept`]).
const OVERVIEW: &str = "overview";

/// `program`, the overview's, given a place to keep the shaders Mesa
/// compiled for its first picture in, so that a later start of it takes
/// them rather than compile them again: a start without them spends 1.47
/// times the processor time on the desktop's QEMU machine drawn with virgl
/// (measurement 0588; its first picture, drawn unseen at the start, is
/// what the first press of Super shows, roadmap M22.738). The place is a
/// runtime directory of `person`'s own, named by the person
/// ([`atomos_programs::overview_shaders`]), which its unit keeps past each
/// run ([`Preserved::Yes`]) so that a restart finds it, and withholds from
/// every other process of the person's; systemd makes it for the person the
/// unit runs as and gives it to no other, so that what one person's
/// overview compiled is never another person's, in the same boot as well
/// (the coordinator's ruling of 2027-01-01): a shader a program of hers
/// planted there would be one the overview's driver ran -- the reason the
/// compositor keeps none (measurement 0237) -- so the place is systemd's
/// private one below `/run/private`, which no process of the account passes
/// into by a path. Through the overview's own root, `/proc/<pid>/root`, a
/// process of hers that sees it in `/proc` reaches every place the overview
/// writes, this one among them; the shell's program is not made undumpable
/// to close it, as the compositor, under `ProtectProc=invisible`, would then
/// see no part to grant its role (measurement 0588). Mesa is told the place
/// and the most it keeps there ([`SHADER_CACHE_BOUND`]); it is in memory,
/// as `/run` is, and made again at each boot.
fn shaders_kept(program: &mut ProgramManifest, person: &str) {
    program
        .directories
        .runtime
        .push(atomos_programs::overview_shaders(person));
    program.directories.runtime_preserved = Preserved::Yes;
    program.directories.alone.withheld = true;
    program
        .environment
        .insert(SHADER_CACHE, atomos_programs::overview_shaders_kept(person));
    let (bound, most) = SHADER_CACHE_BOUND;
    program.environment.insert(bound, most.to_owned());
}

/// What the compositor reads beside its own processes: `/proc/stat`, the
/// processors' steal it leaves out of what a client is charged
/// (`atomos_wayland::clients::machine`), which the baseline's
/// `ProcSubset=pid` hides -- opened for it by its manager before its walls
/// stand and handed in by name (`OpenFile=`), the walls kept
/// (REQ-COMPOSITOR-24; the coordinator's ruling of 2026-12-29 on F-14).
/// Every unit the compositor serves clients in takes it: the person's
/// session, the login screen's, the kiosk's.
pub(crate) fn compositor_reads(program: &mut ProgramManifest) {
    let processors = atomos_wayland::clients::machine::PROCESSORS;
    program.proc_reads = vec![processors.to_owned()];
    program.open_files = vec![(
        atomos_wayland::clients::machine::PROCESSORS_HANDED.to_owned(),
        processors.to_owned(),
    )];
}

/// The session's unit: the person logged in on the first console, and the
/// compositor in the session, under the baseline -- with the session bus of
/// user `uid`, the person's, where it is given.
fn unit(person: &str, uid: Option<u32>) -> Service {
    let mut program =
        ProgramManifest::new(SESSION, format!("The atomos Desktop, {person}'s session"))
            // No network: the clients reach it by its socket, and udev says
            // over netlink that a screen or a keyboard came or went -- which
            // it says in the machine's own network namespace alone.
            .reaching(Network::Kernel);
    // The compositor binds in the unit's own runtime directory, which
    // systemd names to it; the bus it serves its interfaces on is told it
    // here, where the person's is bound in. Neither is the session's
    // variable, which PAM sets last of all to the person's runtime
    // directory, hidden here (`Session`).
    let bus = uid.map(|uid| PersonBus {
        uid,
        at: BUS.to_owned(),
    });
    program.start = vec![atomos_programs::COMPOSITOR.path.to_owned()];
    // The session's target it starts there once it serves and its first
    // frame is on every monitor (roadmap M0.203).
    if bus.is_some() {
        program.start.extend([
            "--bus".to_owned(),
            BUS_ADDRESS.to_owned(),
            "--session-target".to_owned(),
            format!("{UNITS}.target"),
        ]);
    }
    // The places of the person's windows, kept in the person's home: the
    // compositor reads them as it starts and keeps them as they change
    // (decision 0361). It sees that place of the home alone, below its
    // runtime directory, as a program of the person's session sees the
    // person's own (`PersonsOwn`): bound there, and made the person's and
    // closed before the session starts, from one list
    // (`atomos_programs::COMPOSITOR_HOME_PLACES`) -- and it sees nothing of
    // the person's runtime directory but the bus.
    let [state] = atomos_programs::COMPOSITOR_HOME_PLACES;
    program
        .start
        .extend(["--state".to_owned(), state.seen_below(RUNTIME)]);
    program.persons_own = uid.map(|uid| PersonsOwn {
        uid,
        home: atomos_config::schema::home_of(person),
        places: &atomos_programs::COMPOSITOR_HOME_PLACES,
        runtime: false,
    });
    // Up once it serves (`READY=1`): the shell's parts, ordered after it,
    // find its socket there. Alive while its loop works (`WATCHDOG=1`, every
    // half of the watchdog's time; at rest it says so once), as the kiosk's
    // compositor is: one whose working loop stands still -- stopped by a
    // signal, or caught in a turn -- is ended by systemd; `Restart=` follows.
    program.kind = Kind::Notify;
    program.watchdog = Some(compositor_watchdog_span());
    // A compositor that never serves is given up after its tries, and the
    // consoles take the screen (`OnFailure=`), rather than started again
    // for ever before a black one.
    program.start_patience = Some(Patience::Tried(TRIED));
    program.stopped = SESSION_STOPPED;
    program.limits.files = Some(COMPOSITOR_FILES);
    program.user = User::Fixed(person.to_owned());
    program.oom_score_adjust = Some(SESSION_OOM_SCORE_ADJUST);
    program.restart = Restart::Always;
    program.kept_descriptors = Some(KEPT_DESCRIPTORS);
    program.session = Some(Session {
        pam: PAM.to_owned(),
        console: CONSOLE,
        screen: Screen::NodesFromLogind,
    });
    // Force Quit ends an app's whole unit by writing its group's
    // `cgroup.kill` (atomos-compositor's `desktop::termination`, measurement
    // 0423): the subtree of the person's own service manager, which it makes
    // the person's, is writable here and no other group -- every file of it,
    // `cgroup.procs`, `cgroup.freeze`, `memory.max` too, no more than the
    // person's own processes may write; narrower it cannot be, as `app.slice`
    // may not be there yet when the view is laid. Where the manager does not
    // run yet, systemd leaves the path out (`-`); a manager started anew
    // under a running session leaves the old path bound until the session's
    // restart. Force Quit then ends the app's process alone, and says why.
    if let Some(uid) = uid {
        program.writable.push(format!(
            "-{}{}",
            atomos_peer::Roots::machine().groups.display(),
            atomos_peer::manager_group(uid)
        ));
    }
    program.person_bus = bus;
    compositor_reads(&mut program);
    program
        .directories
        .runtime
        .push(RUNTIME.trim_start_matches("/run/").to_owned());
    // How Mesa draws is the session's confinement's to say
    // (`atomos_program_manifest::MESA_ENVIRONMENT`).
    program.environment = [
        // A person's session on the seat, which logind starts the person's
        // own service manager beside: of the class every service that
        // judges a desktop's caller reads it by.
        (SESSION_CLASS, atomos_peer::DESKTOP_SESSION.class),
        (SESSION_TYPE, "wayland"),
        (SESSION_DESKTOP, "atomos"),
    ]
    .into_iter()
    .map(|(name, value)| (name, value.to_owned()))
    .collect();
    // What it draws with, found again before each of its starts -- its own
    // restarts among them: a start job of this unit, the one its
    // `Restart=` queues as well, pulls in a start job of what it requires,
    // and the drawing unit, exited, runs again. Where the machine draws in software, by softpipe, which
    // interprets, never by llvmpipe, which compiles each shader into
    // machine code while it runs and so needs memory both writable and
    // executable -- what `MemoryDenyWriteExecute` forbids, and llvmpipe
    // dies of. Without the file it does not start.
    program.environment_file = Some(DRAWING_FILE.to_owned());
    let mut service = Service::declared(program).at_boot(
        Stage::MultiUser,
        "the machine's person is logged in on its first console as it starts",
    );
    let drawing = format!("{DRAWING}.service");
    service.requires.push(drawing.clone());
    service.after.push(drawing);
    // The person's home holds the compositor's state: the session starts
    // once the home is mounted, where a dataset holds it, and not on the
    // layer underneath.
    service.mounts.push(atomos_config::schema::home_of(person));
    // The place of its state, made by the person before it starts
    // (D-20261226-1659), as the shell's parts' are: bound where it is there,
    // and wanted, never required -- a place the person's unit did not make
    // is one the compositor keeps no state in, and the session starts all
    // the same.
    let places = atomos_config::schema::desktop::places_unit(person);
    service.wants.push(places.clone());
    service.after.push(places);
    // A session that cannot start -- its restarts past its start limit,
    // whether its compositor ends at each start or never serves within
    // its tries ([`TRIED`]) -- leaves no picture of its own: the consoles
    // are put back on the screen, with systemd's word of the failure on
    // them, rather than the firmware's logo left standing (decision 0269).
    service.on_failure = vec![CONSOLES_UNIT.to_owned()];
    // After the power service, which every image runs (the sleep module's):
    // the row of the boot -- the profile kept, or balanced's on battery --
    // is written before the desktop's first frame (roadmap M5.27, M12.50),
    // and the Settings and the settings daemon find it answering.
    service
        .after
        .push(format!("{}.service", crate::sleep::power::SERVICE));
    // The shell's parts, each a unit of its own, started with the session
    // -- again with each start of it, and again whenever one is found
    // ended while it serves -- and stopped with it.
    service.upholds = session_services(person, uid)
        .iter()
        .map(|part| format!("{}.service", part.program.name))
        .collect();
    // The person's PulseAudio server started before the compositor, which
    // starts every app only once it serves.
    if let Some(uid) = uid {
        crate::media::after_the_sound_server(&mut service, uid);
    }
    service
}

/// The login screen's compositor's unit: a session of the greeter class on
/// the first console, as the login screen's account and through its PAM
/// service, and the compositor in it serving the login screen's unit alone
/// (`--greeter`), which it starts and ends with -- each bound to the other
/// (`BindsTo=`): the login screen's end, or its failure past its start
/// limit, stops the compositor, and the compositor's stop stops the login
/// screen. A login screen that crashed is started again alone, its
/// compositor kept. A compositor that crashed is started again directly
/// (`RestartMode=direct`, as it starts others on its failure), which
/// systemd passes to no unit bound to it: the login screen ends of itself,
/// its display gone -- GTK exits at a lost connection --, and is started
/// again after the compositor, a start of its three; one that cannot start
/// puts the consoles back on the screen, as the person's session does
/// (decision 0269). It starts no program of its own: the system manager
/// starts both (Q-652 answered 2026-12-25).
fn greeter_session() -> Service {
    let mut program = ProgramManifest::new(
        GREETER_SESSION,
        "The atomos Desktop's login screen, its compositor in a session of its own",
    )
    // No network: the login screen reaches it by its socket, and udev says
    // over netlink that a screen or a keyboard came or went.
    .reaching(Network::Kernel);
    program.start = vec![
        atomos_programs::COMPOSITOR.path.to_owned(),
        "--greeter".to_owned(),
    ];
    // Up once it serves (`READY=1`): the login screen, ordered after it,
    // finds its socket there.
    program.kind = Kind::Notify;
    // A compositor that never serves is given up after its tries, and the
    // consoles take the screen (`OnFailure=`), rather than started again
    // for ever before a black one -- as the person's session's is.
    program.start_patience = Some(Patience::Tried(TRIED));
    program.stopped = SESSION_STOPPED;
    program.limits.files = Some(COMPOSITOR_FILES);
    program.user = User::Fixed(GREETER.to_owned());
    program.oom_score_adjust = Some(SESSION_OOM_SCORE_ADJUST);
    program.restart = Restart::OnFailure;
    program.session = Some(Session {
        pam: GREETER.to_owned(),
        console: CONSOLE,
        screen: Screen::NodesFromLogind,
    });
    program.directories.runtime.push(GREETER_SESSION.to_owned());
    compositor_reads(&mut program);
    program.environment = [
        // A session of the login screen's on the seat: logind's greeter
        // class, which no person's account is.
        (SESSION_CLASS, "greeter"),
        (SESSION_TYPE, "wayland"),
        (SESSION_DESKTOP, "atomos"),
    ]
    .into_iter()
    .map(|(name, value)| (name, value.to_owned()))
    .collect();
    // What it draws with, as the person's session's compositor finds it.
    program.environment_file = Some(DRAWING_FILE.to_owned());
    let mut service = Service::declared(program);
    service.on_failure = vec![CONSOLES_UNIT.to_owned()];
    let screen = format!("{GREETER}.service");
    service.wants.push(screen.clone());
    service.bound_to.push(screen);
    let drawing = format!("{DRAWING}.service");
    service.requires.push(drawing.clone());
    service.after.push(drawing);
    service
}

/// The login screen's unit, for its account of the id `uid` where the
/// account is made: the greeter, as that account, in the account's session
/// slice -- the place by which the login daemon and the greeter's
/// compositor know it (`atomos_peer::Rule::SystemUnit`), which
/// no other process of the account's is in. A client of its compositor by
/// the compositor's socket, and of the login daemon by the daemon's;
/// started again when it failed, three times in a minute at most, and
/// failed then (DQ-18); started and stopped with its compositor.
fn login_screen(uid: Option<u32>) -> Service {
    let mut program = ProgramManifest::new(GREETER, "The atomos Desktop's login screen")
        // Its sockets are local ones alone: its compositor's and the login
        // daemon's.
        .reaching(Network::Unix);
    program.start = vec![
        atomos_programs::GREETER.path.to_owned(),
        "--login-socket".to_owned(),
        LOGIN_SOCKET.to_owned(),
    ];
    program.kind = Kind::Exec;
    program.user = User::Fixed(GREETER.to_owned());
    // Started again a second after it failed: a compositor that crashed,
    // which ends it too, is started again directly after 100 ms, and the
    // login screen's start, ordered after its compositor's, then waits for
    // it rather than finding no socket and spending another of its starts.
    // And alone (`RestartMode=direct`): its compositor, bound to it, keeps
    // its session -- in systemd's normal mode a restart of the login screen
    // would restart every unit bound to it.
    program.restart = Restart::OnFailureAfter(GREETER_RESTARTED_AFTER);
    program.directories.runtime.push(GREETER.to_owned());
    program.directories.alone.runtime = true;
    // It draws on the GPU's render node, where the machine has one.
    program.devices.push(Device::GraphicsCompute);
    // Its runtime directory its own, where GTK keeps what it keeps for a
    // run; its compositor's socket named by its path; and GTK without its
    // accessibility, as every GTK program of a person's session is
    // (`atomos_program_manifest::NO_ACCESSIBILITY`).
    let runtime = format!("/run/{GREETER}");
    program.environment = [
        (WAYLAND_DISPLAY, GREETER_SOCKET),
        (SESSION_TYPE, "wayland"),
        (RUNTIME_DIRECTORY, runtime.as_str()),
        (SCHEMA_DIRECTORY, SCHEMAS),
        NO_ACCESSIBILITY,
    ]
    .into_iter()
    .map(|(variable, value)| (variable, value.to_owned()))
    .collect();
    program.environment_file = Some(DRAWING_FILE.to_owned());
    if let Some(uid) = uid {
        program.slice = Slice::Session(uid);
        program.oom_score_adjust = Some(SESSION_OOM_SCORE_ADJUST);
    }
    let mut service = Service::declared(program);
    service.starts = GREETER_STARTS;
    let compositor = format!("{GREETER_SESSION}.service");
    service.bound_to.push(compositor.clone());
    service.after.push(compositor);
    // And after the login daemon, which says it is ready once its socket is
    // bound and served (`Type=notify`): started together, the login screen
    // connects to a socket there, rather than finding none and spending its
    // starts. An order alone -- the daemon's unit and its start are the login
    // wiring's -- and one on a unit not installed orders nothing.
    service
        .after
        .push(format!("{}.service", atomos_programs::LOGIN.name));
    service.after.push(format!("{DRAWING}.service"));
    service
}

/// The session manager's unit, for `person` of user `uid` where it is
/// known (decision 0209, roadmap M22.94): a unit of the system manager that
/// runs as the person in their session slice, as the owner decided a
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
    let mut program = ProgramManifest::new(
        SESSION_MANAGER,
        format!("{person}'s session manager: the apps' inhibitions held, the session's end asked"),
    )
    // The person's session bus, and the system bus to logind: local
    // sockets alone.
    .reaching(Network::Unix);
    program.start = vec![atomos_programs::SESSION_MANAGER.path.to_owned()];
    program.kind = Kind::Notify;
    program.start_patience = Some(Patience::Tried(TRIED));
    program.stopped = STOPPED;
    // Alive while it works; at rest it says so once (REQ-OBSERVE-392).
    program.watchdog = Some("120s".to_owned());
    program.user = User::Fixed(person.to_owned());
    // It passes descriptors on the person's bus whatever the apps leave in
    // flight (rulebook R22.64).
    program.limits.files = Some(person::SESSION_FILES);
    program
        .directories
        .runtime
        .push(SESSION_MANAGER_RUNTIME.to_owned());
    // Told the session's environment, as every unit of the session is,
    // and its bus.
    program.environment = session_environment().variables().into_iter().collect();
    program
        .environment
        .insert(SESSION_BUS, format!("unix:path={SESSION_MANAGER_BUS}"));
    if let Some(uid) = uid {
        // A program of the person's session, in the person's session slice
        // with the shell's parts (D-20261223-0720-3, D-20261223-0822).
        program.slice = Slice::Session(uid);
        program.person_bus = Some(PersonBus {
            uid,
            at: SESSION_MANAGER_BUS.to_owned(),
        });
    }
    let mut service = Service::declared(program).with(
        &format!("{SESSION}.service"),
        "the session's apps ask for its name as they start up",
    );
    service.before = vec![format!("{SESSION}.service")];
    if let Some(uid) = uid {
        // The person's bus is the person's own manager's until the bus
        // leaves it with the apps (01-sessionunits2): it holds its name
        // there, so it waits for that manager.
        let manager = format!("user@{uid}.service");
        let runtime = format!("user-runtime-dir@{uid}.service");
        service.wants = vec![manager.clone()];
        service.after = vec![runtime.clone(), manager];
        service.bound_to = vec![runtime];
    }
    service
}

#[cfg(test)]
mod tests;
