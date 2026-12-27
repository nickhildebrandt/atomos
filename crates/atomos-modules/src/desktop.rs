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
//!   every input device from logind by their numbers, read from `/sys`, and
//!   its `/dev` holds none of them ([`atomos_program_manifest::Screen::NodesFromLogind`]):
//!   the one descriptor it has of a card or a keyboard is the one logind
//!   hands over and takes back while another session is in front. What its
//!   `/dev` holds are the GPUs' render nodes, which it draws on, sharing
//!   each frame with logind's open of the card to scan it out.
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
//!   (roadmap M0.203) -- with the compositor's socket ([`SOCKET`]) and the
//!   kit's settings schemas in the
//!   service manager's environment ([`ENVIRONMENT`]); and each app's file
//!   of the session bus ([`bus_file`]), by which the bus starts the app's
//!   unit for a launcher -- Files, and the dock and the shell when they come
//!   -- that asks it to show itself or open files by D-Bus activation
//!   (decisions 0238 and 0239).
//! - **The shell** (`atomos-shell`): its top bar, its overview with the
//!   dock and the window switcher's list, each a system unit of its own
//!   (`shell_units`) run as the person in the person's session slice,
//!   started by the system's service manager once the compositor serves --
//!   the session's unit is up when the compositor says so (`Type=notify`)
//!   and upholds each -- stopped with it, started again after growing waits
//!   whenever it ends by itself, each such end a failure, never given up;
//!   never started by the compositor, which grants each its
//!   role by that unit (decisions D-20261222-2030, D-20261223-0720-3,
//!   D-20261223-0822). Each sees of the person's own their runtime
//!   directory -- the bus, the settings' notification file -- and their
//!   settings' database, and the shell's schema and catalogues are laid
//!   with the rest of the Desktop's.
//! - **The browser** that a page opens in, Chromium, the default for
//!   `text/html` the freedesktop way (M12.16): a `mimeapps.list` in
//!   `/usr/share/applications` naming Chromium's entry.
//! - **The order of the fonts** ([`FONT_ORDER`]): the Noto faces are there
//!   for the PDF engine (decision 0254 section 5), and fontconfig's
//!   `60-latin.conf` would rank `Noto Sans` and `Noto Serif` before
//!   `DejaVu Sans` and `DejaVu Serif` for `sans-serif` and `serif` -- and so
//!   for the interface's own font, `Adwaita Sans` (GNOME 48's default of
//!   `org.gnome.desktop.interface`'s `font-name`), which the image does not
//!   carry and fontconfig answers by `sans-serif`. A rule read before it
//!   ranks the two `DejaVu` faces first, so that the session looks as it
//!   did without the Noto faces, which draw what those lack: a script of
//!   their own.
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
//!   OpenSSL, which it links. Its clients are the apps, over the session
//!   bus or the Secret portal, and no command-line client is laid.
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
//!   The check step refuses a desktop for more than one person until the
//!   greeter exists. Whoever reaches the machine's keyboard is that person,
//!   and nothing warns of it yet: whether the risk analysis warns of an
//!   automatic login, by the machine's physical security, is the owner's
//!   open question (F49.1, Q-338).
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

use std::num::NonZeroU8;

use atomos_composition::Need;use atomos_app_id::AppId;
use atomos_app_profile::AppProfile;
use atomos_config::error::Location;
use atomos_config::layers::Layer;
use atomos_config::memory::Shares;
use atomos_config::schema::desktop::{
    ALARMS_BUS_NAME, BROWSER, CLOCKS, COMPOSITOR_WATCHDOG, CONSOLES_UNIT, CONSOLES_WORD,
    RESCUE_UNITS, SCAND_SOCKET, SCHEMAS,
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
    Capability, Device, Exception, Kind, Limits, Network, Output, PersonBus, PersonsOwn,
    ProgramManifest, Recovery, Restart, Root, Screen, Session, Slice, User,
};

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::person::{self, Unit};
use crate::systemd::{
    self, Accepting, Address, Answers, Framing, Listening, Service, Stage, Starts,
};
use crate::systemfile::{self, SystemFile};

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

/// The person's service manager's environment, from the image: what every
/// app started in it reads.
pub const ENVIRONMENT: &str = "/etc/environment.d/60-atomos-desktop.conf";

/// fontconfig's rule of the generic families' order, from the image: read
/// before Debian's `60-latin.conf`, whose order of the same families it
/// goes before, so that the interface keeps `DejaVu Sans` and `DejaVu
/// Serif` beside the Noto faces.
pub const FONT_ORDER: &str = "/etc/fonts/conf.d/59-atomos-desktop.conf";

/// The name of the person's session's target, which binds
/// `graphical-session.target` -- and so starts the session's
/// infrastructure, never an app -- and which the compositor starts once it
/// serves and its first frame is on every monitor.
const UNITS: &str = "atomos-desktop";

/// The descriptors the compositor opens of its own, beside those its
/// clients have it hold: its listening socket and its lock, the event
/// loop's, the devices logind hands it, its bus, the shell's processes and
/// Mesa's -- systemd's own soft limit for a service, which is what the
/// compositor ran within before its clients' descriptors were counted.
const COMPOSITOR_OWN_FILES: usize = 1024;

/// How many files the compositor may hold open, soft and hard alike: every
/// descriptor its clients may have it hold at once
/// (`atomos_wayland::quota::HELD_DESCRIPTORS`: each of its
/// `CONNECTIONS` at its bound of `DESCRIPTORS` kept, its own two and what
/// waits to be sent it with one event's past that bound, one read's
/// installed before it is counted, and every security context's), and its
/// own besides. Derived here and nowhere else, so that the clients' bounds and
/// the compositor's own never exceed it: no client can fill its table by
/// any road the bounds close and keep another's descriptor from arriving --
/// the descriptors a client sends beside messages that take none among
/// them, which wait counted against its bound (roadmap M22.5, closing the
/// porting record's D-1).
#[expect(
    clippy::cast_possible_truncation,
    reason = "held to u32's range by the assertion before it, which the constant's evaluation runs"
)]
const COMPOSITOR_FILES: u32 = {
    let files = atomos_wayland::quota::HELD_DESCRIPTORS + COMPOSITOR_OWN_FILES;
    // systemd reads a limit as a 32-bit number: a count past it fails the
    // build, never the machine.
    assert!(files <= u32::MAX as usize, "a limit systemd can read");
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
    // The kit's About and release notes read AppStream data.
    "libappstream5",
    // The fonts, the icons, the types of files, and the loader the icon
    // themes' symbolic SVG pictures are drawn by.
    "fonts-cantarell",
    "fonts-dejavu-core",
    // Noto's faces for the scripts beyond Latin, which the PDF engine
    // draws a document's fonts from where the document embeds none
    // (decision 0254 section 5, Q10), from Debian 13's two narrowest
    // packages until fonts come from their own releases (decision 0300,
    // point 2): Noto Sans and Serif with their Greek and Cyrillic, Hebrew,
    // Arabic, Devanagari and Thai families (`fonts-noto-core`: 11.6 MiB
    // to fetch, 41.6 MiB installed, and the 1.1 MiB of `fonts-noto-mono`
    // it depends on), and Noto Sans, Sans Mono and Serif CJK for Japan,
    // Korea and simplified and traditional Chinese (`fonts-noto-cjk`:
    // 54.0 MiB to fetch, 89.1 MiB installed).
    "fonts-noto-core",
    "fonts-noto-cjk",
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

/// The packages the scan service needs: OpenSSL, which it links -- the
/// TLS a scanner is spoken to over, held to the key a person confirmed
/// (decision 0224).
pub const SCAN_PACKAGES: [&str; 1] = ["libssl3t64"];

/// The scan service's unit's name, without `.service`: its socket's and its
/// account's too.
pub const SCAN_SERVICE: &str = atomos_config::accounts::SCANNER.name;

/// What the scan service may hold in memory at most: SC-5's 48 MiB of a
/// scan at its largest, and room above it. A page is never held whole: it
/// is read from the scanner 64 KiB at a time (`atomos-escl`'s client) and
/// written into the app's pipe 4 KiB at a time (the service's `PIECE`);
/// the service's peak in the desktop machine's scans is measurement 0328's.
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
        // The one person the session opens for: the check step refused a
        // desktop for more than one until the login screen exists.
        let shares = Shares::of(config);
        // The system bus's policy the grant's step writes, compiled here by
        // the bus's own compiler wherever a desktop is planned -- its text is
        // the module's own, of no input -- so that no plan passes that a
        // build would refuse (`bus::compiled_policy`).
        crate::bus::compiled_policy(ID, REALTIME_POLICY, &realtime_policy())?;        let written = written(&programs)?;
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
                persons_steps(&person.value, declared, &programs, written.clone()).chain(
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
            Some(SESSION_PART) => return opened(build, person),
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
        // XML, which takes no `#` line before its declaration: its header is
        // a comment of its own.
        systemfile::install_value(build.image, &font_order())?;
        for unit in units(&programs)? {
            person::install(build.image, person, &unit)?;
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
/// the block at `declared`, but the one that binds
/// the account's share: the session's own, and each service's that a
/// program of `programs` needs. The alarm service and the broker that wakes
/// the machine are the Clocks' needs (decision 0138), the realtime grant
/// the sound server's, the scan service its own program's, and the login
/// screen and the search their own: each laid where the root takes its
/// program, and nowhere else.
fn persons_steps(
    person: &str,
    declared: Location,
    programs: &[&'static atomos_programs::Program],
    written: Vec<Place>,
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
        Some(opened_step(person, declared)),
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
        // The run installs what the step declared.
        .with("packages", packages.join(" "))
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
    systemd::install(build.image, ID, &unit(person, Some(uid)))?;
    for part in session_services(person, Some(uid)) {
        systemd::install(build.image, ID, &part)?;
    }
    Ok(())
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
    let mut program = ProgramManifest::new(
        SCAN_SERVICE,
        "Scan with the scanners of the local networks, for the desktop's apps",
    )
    .program(&atomos_programs::SCAND, &[])
    .reaching(Network::Local {
        networks: atomos_scand::found::LOCAL_NETWORKS.as_slice(),
        groups: &atomos_scand::found::MDNS_GROUPS,
    });
    program.kind = Kind::Notify;
    program.user = User::Fixed(SCAN_SERVICE.to_owned());
    program.netlink = true;
    // No device of the machine's: a /dev of its own, with the pseudo
    // devices in it alone.
    program.private_devices = true;
    program.directories.state = vec![SCAN_SERVICE.to_owned()];
    program.limits = Limits {
        memory: Some(SCAN_MEMORY.to_owned()),
        tasks: u32::try_from(SCAN_THREADS).ok(),
        ..Limits::default()
    };
    let mut service = Service::declared(program);
    // The program and its socket from one source, the configuration's,
    // which names both for the expectations of the finished image: a unit
    // that took one from the configuration and the other from the program
    // would be held to two lists, which the desktop's test holds equal to
    // the program's own (`atomos_scand::serving`).
    service.listening = Some(Listening {
        path: SCAND_SOCKET.to_owned(),
        mode: 0o666,
        owner: None,
        framing: Framing::Stream,
    });
    service
}

/// The scan service laid into the image: its account, then its unit and
/// its socket.
fn scans_laid(build: &mut Build<'_>) -> Result<(), Error> {
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::SCANNER),
    )?;
    systemd::install(build.image, ID, &scan_service())
}

/// The step that lays the drawing unit and makes its account, declared by
/// the block at `declared`: the four account files read to choose its ids,
/// and written with its lines.
fn drawing_step(person: &str, declared: Location) -> Step {
    let step = Step::new(
        ID,
        "Install the unit that finds what the machine draws with",
        crate::limits::WRITES,
    );
    let step = account::DATABASES.iter().fold(step, |step, file| {
        step.reads(Place::path(file)).writes(Place::path(file))
    });
    systemd::written_by(&drawing_unit())
        .into_iter()
        .fold(step, Step::writes)
        .declared("desktop", declared)
        .with("person", person.to_owned())
        .with(PART, DRAWING_PART)
}

/// The drawing unit, and the account it runs as.
fn drawing_laid(build: &mut Build<'_>) -> Result<(), Error> {
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::DRAWING),
    )?;
    systemd::install(build.image, ID, &drawing_unit())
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

/// Every place the step of `programs` writes, the packages it installs
/// aside.
///
/// # Errors
///
/// [`units`]'s.
fn written(programs: &[&'static atomos_programs::Program]) -> Result<Vec<Place>, Error> {
    let mut places: Vec<Place> = files(programs)
        .into_iter()
        .chain([font_order()])
        .map(|file| Place::path(file.path))
        .collect();
    places.extend(units(programs)?.iter().flat_map(person::written_by));
    places.extend(systemd::written_by(&consoles()));
    places.extend(RESCUE_UNITS.iter().map(|unit| {
        Place::path(format!(
            "{}/{unit}.d/{CONSOLES_DROP_IN}.conf",
            systemd::DIRECTORY
        ))
    }));
    Ok(places)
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
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Oneshot,
        user: User::Root(Root::Consoles),
        restart: Restart::Never,
        devices: vec![Device::Framebuffer],
        standard_error: Output::JournalAndConsole,
        ..ProgramManifest::new(
            CONSOLES_UNIT.trim_end_matches(".service"),
            "Put every console back on the screen",
        )
        .program(&atomos_programs::INIT, &[CONSOLES_WORD])
    });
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
        program: atomos_programs::CLOCKS_ALARMS.path.to_owned(),
        arguments: Vec::new(),
        local_sockets_only: false,
        excepted: None,
        unswapped: false,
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
        program: host.path.to_owned(),
    }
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
        // Its secrets are in secret memory, which is never swapped; what
        // passes through its other memory on the way -- a message on the
        // bus, a secret being sealed -- stays there too.
        unswapped: true,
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
    let program = ProgramManifest {
        capabilities: vec![Capability::Administer],
        limits: Limits {
            memory: Some(FEED_MEMORY.to_owned()),
            tasks: Some(1),
            ..Limits::default()
        },
        // An instance started again would hold the connection mid-feed,
        // reading frames' asks as Varlink: ended, its peer sees the end at
        // once and asks again with a connection of its own.
        restart: Restart::Never,
        // An account of its own rather than a user of the moment: systemd
        // lays `RestrictSUIDSGID=` on every unit of a user of the moment
        // (`DynamicUser=` implies it), which the case lifts.
        user: User::Fixed(SEARCH_FEED_NAME.to_owned()),
        ..ProgramManifest::new(
            SEARCH_FEED_NAME,
            "Feed a person's search service the changes of their home",
        )
        .running(&[atomos_programs::SEARCH_FEED.path])
        .reaching(Network::None)
        .excepted(Exception::ChangeFeed)
    };
    Service {
        accepting: Some(Accepting {
            at: Address::Shared {
                path: SEARCH_FEED_SOCKET.to_owned(),
                per_account: FEEDS_PER_PERSON,
            },
            connections: FEEDS,
            // It speaks Varlink over the connection itself, and says its
            // lines on its standard error.
            answers: Answers::InTheJournal,
            together: None,
        }),
        ..Service::declared(program)
    }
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
        bus_name: SEARCH_BUS_NAME.word().to_owned(),
        program: atomos_programs::SEARCH.path.to_owned(),
        arguments: vec!["serve".to_owned()],
        local_sockets_only: true,
        excepted: Some(person::Exception::NamesIndex),
        unswapped: false,
        because: vec![
            "The session's infrastructure: the person's index of names, and the".to_owned(),
            "desktop shell's provider of file names (decision 0205, roadmap M22.48).".to_owned(),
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
    Some(identifier) => identifier.word(),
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
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::SEARCH_FEED),
    )?;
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
            "the search service, the desktop shell's provider of the overview's file results \
             (desktop)",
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

/// The rule [`FONT_ORDER`] holds: `DejaVu Sans` before every other face
/// for `sans-serif`, `DejaVu Serif` for `serif`. fontconfig's `<prefer>`
/// puts its families before the generic one, after those an earlier rule
/// put there, so a rule read before `60-latin.conf` ranks the `DejaVu`
/// faces before the Noto faces that file names first; `monospace`, whose
/// first there is `DejaVu Sans Mono` already, is left as it is. XML, its
/// header the comment every system file starts with, after the
/// declaration: the file [`FONT_ORDER_WRITTEN`], which the Pango positions
/// of `atomos-desktop-testkit` lay the desktop's strings out with, as the
/// image's own configuration of fontconfig.
fn font_order() -> SystemFile {
    SystemFile {
        path: FONT_ORDER.to_owned(),
        contents: FONT_ORDER_WRITTEN.to_owned(),
        because: FONT_ORDER_BECAUSE.to_owned(),
    }
}

/// Why the image holds [`FONT_ORDER`], as its header says.
const FONT_ORDER_BECAUSE: &str =
    "the session's fonts as they were before the PDF engine's Noto faces (desktop)";

/// What [`FONT_ORDER`] holds, byte for byte: this crate's data, which
/// another crate's test reads as the image's file.
const FONT_ORDER_WRITTEN: &str = include_str!("../data/desktop/59-atomos-desktop.conf");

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
        program: app.path.to_owned(),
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
    program.environment = [("WAYLAND_DISPLAY".to_owned(), SOCKET.to_owned())]
        .into_iter()
        .collect();
    program.limits.unswapped = true;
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

/// The unit of the shell's part `part` for `person`, of the id `uid`.
fn shell_unit(person: &str, part: &str, uid: Option<u32>) -> Service {
    let unit = atomos_peer::unit::session_part(atomos_programs::SHELL.name, part);
    let name = unit.strip_suffix(".service").unwrap_or(&unit).to_owned();
    let session = format!("{SESSION}.service");
    // Its sockets are local ones alone: the compositor's and the bus.
    let mut program = ProgramManifest::new(name.clone(), format!("The desktop shell, its {part}"))
        .reaching(Network::Unix);
    program.start = vec![atomos_programs::SHELL.path.to_owned(), part.to_owned()];
    program.kind = Kind::Exec;
    program.user = User::Fixed(person.to_owned());
    // Started again after its waits whenever it ends by itself -- killed,
    // crashed, or its connection ended, the compositor's crash among it --,
    // each a failure; at the session's end it is stopped first, and the next
    // session starts it afresh.
    program.restart = Restart::Recovering(SHELL_RECOVERY);
    program.directories.runtime.push(name);
    program.directories.alone.runtime = true;
    // It draws on the GPU's render node, where the machine has one.
    program.devices.push(Device::GraphicsCompute);
    program.environment = [
        ("WAYLAND_DISPLAY", SOCKET),
        ("XDG_SESSION_TYPE", "wayland"),
        ("GSETTINGS_SCHEMA_DIR", SCHEMAS),
    ]
    .into_iter()
    .map(|(variable, value)| (variable.to_owned(), value.to_owned()))
    .collect();
    // How it draws, as the machine draws: the file as it stands at each of
    // its starts -- one alone after it ended by itself among them -- which
    // the drawing unit wrote before the compositor started.
    program.environment_file = Some(DRAWING_FILE.to_owned());
    if let Some(uid) = uid {
        program.slice = Slice::Session(uid);
        program.oom_score_adjust = Some(SESSION_OOM_SCORE_ADJUST);
        program.persons_own = Some(PersonsOwn {
            uid,
            home: atomos_config::schema::home_of(person),
            places: &atomos_programs::SHELL_HOME_PLACES,
        });
    }
    let mut service = Service::declared(program);
    // With the compositor once it serves, and gone with it.
    service.bound_to.push(session.clone());
    service.after.push(session);
    service.after.push(format!("{DRAWING}.service"));
    if let Some(uid) = uid {
        let runtime = format!("user-runtime-dir@{uid}.service");
        service.bound_to.push(runtime.clone());
        service.after.push(runtime);
    }
    service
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
    // Up once it serves (`READY=1`): the shell's parts, ordered after it,
    // find its socket there. Alive while its loop says so (`WATCHDOG=1`,
    // every half of the watchdog's time), as the kiosk's compositor is: one
    // whose loop stands still -- stopped by a signal, or caught in a turn --
    // is ended by systemd, and `Restart=` below decides what follows.
    program.kind = Kind::Notify;
    program.watchdog = Some(COMPOSITOR_WATCHDOG.to_owned());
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
    // Force Quit ends an app's whole unit by the kernel, writing its
    // group's `cgroup.kill` (atomos-compositor's `desktop::termination`,
    // measurement 0423): the groups of the person's own service manager,
    // which it makes the person's, are writable here and no other group.
    // The manager runs once logind opened the session the unit asks for,
    // before its view is laid; where it does not, systemd leaves the path
    // out (`-`), and Force Quit ends the app's process alone and says why.
    // Every file of the subtree is writable so -- its units' `cgroup.procs`,
    // `cgroup.freeze`, `memory.max` too --, no more than the person's own
    // processes may write; it cannot be narrower, as `app.slice` may not be
    // there yet when the view is laid. A manager started anew under a
    // running session leaves the old path bound until the session's
    // restart: Force Quit ends the process alone then, as an error.
    if let Some(uid) = uid {
        program.writable.push(format!(
            "-{}{}",
            atomos_peer::Roots::machine().groups.display(),
            atomos_peer::manager_group(uid)
        ));
    }
    program.person_bus = bus;
    program
        .directories
        .runtime
        .push(RUNTIME.trim_start_matches("/run/").to_owned());
    // How Mesa draws is the session's confinement's to say
    // (`atomos_program_manifest::MESA_ENVIRONMENT`).
    program.environment = [
        // A person's session on the seat, which logind starts the person's
        // own service manager beside.
        ("XDG_SESSION_CLASS", "user"),
        ("XDG_SESSION_TYPE", "wayland"),
        ("XDG_SESSION_DESKTOP", "atomos"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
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
    // A session that cannot start -- its restarts past systemd's start
    // limit -- leaves no picture of its own: the consoles are put back on
    // the screen, with systemd's word of the failure on them, rather than
    // the firmware's logo left standing (decision 0269).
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
    program.environment = [
        // A session of the login screen's on the seat: logind's greeter
        // class, which no person's account is.
        ("XDG_SESSION_CLASS", "greeter"),
        ("XDG_SESSION_TYPE", "wayland"),
        ("XDG_SESSION_DESKTOP", "atomos"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value.to_owned()))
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
/// compositor know it (`atomos_peer::Rule::SessionUnit`), which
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
    // run; its compositor's socket named by its path.
    let runtime = format!("/run/{GREETER}");
    program.environment = [
        ("WAYLAND_DISPLAY", GREETER_SOCKET),
        ("XDG_SESSION_TYPE", "wayland"),
        ("XDG_RUNTIME_DIR", runtime.as_str()),
        ("GSETTINGS_SCHEMA_DIR", SCHEMAS),
    ]
    .into_iter()
    .map(|(variable, value)| (variable.to_owned(), value.to_owned()))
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

/// The unit that finds what the machine draws with before the session's
/// drawing units start, and writes it to [`DRAWING_FILE`]: the
/// compositor's own program, `--drawing`, deciding as the compositor
/// decides as it opens its screen -- the card's render node, opened as an
/// account of its own in the render group, and a renderer made on it --
/// and waiting, at most ten seconds and only while the machine boots, for
/// a GPU's card where none is there yet or the firmware's framebuffer
/// stands alone. Once its file is written it tells systemd it is ready,
/// and the session starts; it holds the render node it opened until the
/// compositor has the card, then exits -- the kernel puts its console's
/// own picture on the screen at a DRM device's last close, which its exit
/// before the compositor's open would be. A session that fails for good no
/// longer needs it, and systemd stops it (`StopWhenUnneeded=`): the last
/// close then gives the screen to the consoles. Having exited, it runs again
/// with each start of the session's unit, which requires it -- a restart
/// of its own among them: the session's unit restarts directly
/// (`RestartMode=direct`), which propagates no restart to a unit part of
/// it, but its start job pulls in a start job of each unit it requires,
/// and starting an exited unit runs it. Its file outlasts the run
/// (`RuntimeDirectoryPreserve=`), which a user of the moment may not keep
/// (§12b): it runs as an account of its own.
fn drawing_unit() -> Service {
    let session = format!("{SESSION}.service");
    // No network: udev says over netlink that a card came, in the
    // machine's own network namespace alone; it tells systemd it is ready
    // over a local socket (`Kind::Holding`).
    let mut program = ProgramManifest::new(
        DRAWING,
        "What the atomos Desktop draws with: its GPU, or Mesa's software rasteriser",
    )
    .reaching(Network::Kernel);
    program.start = vec![
        atomos_programs::COMPOSITOR.path.to_owned(),
        "--drawing".to_owned(),
        DRAWING_FILE.to_owned(),
    ];
    program.kind = Kind::Holding;
    // Its wait for a card, ten seconds at most, and a renderer made, bounded
    // until it is ready: a renderer that never comes fails it, and the
    // session's start with it, rather than leave the session waiting. Its
    // hold after that is unbounded: it ends at the compositor's open, or
    // at systemd's stop once nothing needs it. Never started again by
    // itself: the session's next start runs it.
    program.limits.time = Some("30s".to_owned());
    program.restart = Restart::Never;
    program.user = User::Fixed(DRAWING.to_owned());
    program.groups.push("render".to_owned());
    program.devices.push(Device::GraphicsCompute);
    program.directories.runtime.push(DRAWING.to_owned());
    program.directories.runtime_preserved = atomos_program_manifest::Preserved::Yes;
    // The renderer it makes to ask Mesa: on a render node Mesa has no
    // driver for, its software rasteriser answers, which here, as in the
    // session's units, must not compile code.
    program.environment = [("GALLIUM_DRIVER".to_owned(), "softpipe".to_owned())]
        .into_iter()
        .collect();
    let mut service = Service::declared(program);
    // Started once by each start of the session, however often that comes:
    // the session's own start limit is the one that ends a crash loop, its
    // unit then failed for good (decision 0269). A limit of its own would
    // end the loop first, by dependency, and leave the session's unit
    // waiting to restart, failed never. Its failure -- a driver that
    // crashes or hangs as the renderer is made -- fails the session's start
    // job by dependency, which systemd answers with the session's
    // `OnFailure=` as it answers a failure of the session's own (src/core/job.c,
    // `job_finish_and_invalidate`): the consoles, never the logo left
    // standing.
    service.starts = Starts::Unlimited;
    service
        .after
        .push("systemd-user-sessions.service".to_owned());
    service.before.push(session);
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
    let mut program = ProgramManifest::new(
        SESSION_MANAGER,
        format!("{person}'s session manager: the apps' inhibitions held, the session's end asked"),
    )
    // The person's session bus, and the system bus to logind: local
    // sockets alone.
    .reaching(Network::Unix);
    program.start = vec![atomos_programs::SESSION_MANAGER.path.to_owned()];
    program.kind = Kind::Notify;
    program.watchdog = Some("120s".to_owned());
    program.user = User::Fixed(person.to_owned());
    program
        .directories
        .runtime
        .push(SESSION_MANAGER_RUNTIME.to_owned());
    program.environment = [(
        "DBUS_SESSION_BUS_ADDRESS".to_owned(),
        format!("unix:path={SESSION_MANAGER_BUS}"),
    )]
    .into_iter()
    .collect();
    if let Some(uid) = uid {
        program.slice = Slice::Account(uid);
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
        let manager = format!("user@{uid}.service");
        let runtime = format!("user-runtime-dir@{uid}.service");
        service.wants = vec![manager.clone()];
        service.after = vec![runtime.clone(), manager];
        service.bound_to = vec![runtime];
    }
    service
}

#[cfg(test)]
mod tests {
    //! What the module writes, by itself; what it does to an image is
    //! `tests/desktop.rs`'s.

    use atomos_desktop_entry::keyfile::{Unwritable, Value};
    use atomos_modulekit::effects::Place;
    use atomos_modulekit::module::Error;
    use atomos_program_manifest::{Kind, PersonsOwn, Restart, Slice, User};

    use super::{
        BUS, BUS_ADDRESS, FONT_ORDER_BECAUSE, SESSION, SHELL_RECOVERY, SOCKET, UNITS, alarms_entry,
        app_unit, clipboard_history_unit, entry_of, environment, font_order, persons_steps,
        scans_step, session_manager, shell_units, unit, units,
    };
    use crate::systemd::person::{self, Unit};

    /// Verifies: REQ-PERM-269. Technique: partition. Oracle: specification.
    ///
    /// An app is described with its profile, its ID the table's identifier
    /// -- the unit's name, the bus name and the profile's `app` one ID --
    /// and an app with no app's ID is refused before anything of it is
    /// written, naming the app and what an ID is. The table's identifiers
    /// are names in reverse-domain notation, checked as they are compiled,
    /// so the app without one is the one left to refuse.
    #[test]
    fn an_app_is_described_with_its_profile_and_refused_without_an_app_s_id() {
        static UNNAMED: atomos_programs::Program = atomos_programs::Program {
            identifier: None,
            ..atomos_programs::CLOCKS
        };
        let Ok(Unit::App { profile, .. }) = app_unit(&atomos_programs::CLOCKS) else {
            panic!("the Clocks' unit");
        };
        assert_eq!(profile.app.as_str(), "de.ts13.atomos.Clocks");
        assert_eq!(
            profile,
            atomos_app_profile::AppProfile::new(profile.app.clone())
        );
        let refusal = app_unit(&UNNAMED).expect_err("no app's ID");
        assert_eq!(
            refusal.to_string(),
            "desktop: atomos-clocks is an app of the atomos \
             Desktop whose identifier in the table of programs names neither its unit nor its \
             profile: \"\" is no app's ID: two or more elements of ASCII letters, digits, \
             `_` and `-`, separated by `.`, none empty and none beginning with a digit, and every \
             name of its unit 255 bytes at most"
        );
    }

    #[test]
    fn the_order_of_the_fonts_says_why_it_is_there_as_every_system_file_does() {
        // Requirement: the file the image's order of the families is read
        // from -- this crate's data, which another crate's test reads as
        // the image's -- opens as every system file atomos writes does: the
        // XML declaration, then a comment naming atomos and the reason the
        // module gives. Technique: example. Oracle: the module's own reason.
        let written = font_order();
        assert!(
            written.contents.starts_with(&format!(
                "<?xml version=\"1.0\"?>\n<!DOCTYPE fontconfig SYSTEM \
                 \"urn:fontconfig:fonts.dtd\">\n<!-- Written by atomos: {FONT_ORDER_BECAUSE}.\n"
            )),
            "{}",
            written.contents
        );
        assert_eq!(written.because, FONT_ORDER_BECAUSE);
    }

    #[test]
    fn a_service_s_step_is_laid_where_the_root_takes_its_program_and_nowhere_else() {
        // Requirement: the scan service's step is a session's where the
        // Desktop root takes the scan service, and no session's where it
        // does not -- the step is the program's, as the alarms' and the
        // power service's are theirs. No configuration takes it yet
        // (M22.130), so the root's programs are given. Technique:
        // equivalence partitioning, the program taken or not. Oracle: the
        // scan service's own step, by its summary.
        let declared = atomos_config::error::Location { line: 1, column: 1 };
        let scans = scans_step("ada", declared).summary;
        let summaries = |programs: &[&'static atomos_programs::Program]| -> Vec<String> {
            persons_steps("ada", declared, programs, Vec::new())
                .map(|step| step.summary)
                .collect()
        };
        let without = summaries(&[&atomos_programs::COMPOSITOR]);
        let with = summaries(&[&atomos_programs::COMPOSITOR, &atomos_programs::SCAND]);
        assert!(!without.contains(&scans), "{without:?}");
        assert_eq!(with.iter().filter(|summary| **summary == scans).count(), 1);
        assert_eq!(with.len(), without.len() + 1, "{with:?}");
    }

    #[test]
    fn the_session_s_unit_starts_the_compositor_itself_told_the_person_s_bus() {
        // The compositor's own program first, never a wrapper; the bus
        // bound in for the person's id, by its address, and the session's
        // target it starts there.
        assert_eq!(
            unit("ada", Some(1000)).program.start,
            [
                atomos_programs::COMPOSITOR.path,
                "--bus",
                "unix:path=/run/atomos-desktop/bus",
                "--session-target",
                "atomos-desktop.target"
            ]
        );
        // The address is the socket's: the path the bus is bound at, which
        // holds no byte an address escapes.
        assert_eq!(BUS_ADDRESS.strip_prefix("unix:path="), Some(BUS));
        assert!(
            BUS.bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_/.".contains(&byte)),
            "{BUS}"
        );
        // As the plan writes it, before the account's id is known: no bus
        // bound, and none told.
        assert_eq!(
            unit("ada", None).program.start,
            [atomos_programs::COMPOSITOR.path]
        );
    }

    /// Requirement: the compositor may end an app's unit by its group's
    /// `cgroup.kill` (Force Quit, measurement 0423), and may write no other
    /// group: the person's own manager's subtree is its one control group
    /// path written, left out where it is not there. Technique: the unit
    /// with the account's id and before it is known. Oracle: systemd's
    /// placement of a person's manager, `user@<uid>.service` in
    /// `user-<uid>.slice` of `user.slice`.
    #[test]
    fn the_session_s_unit_writes_the_groups_of_the_person_s_own_manager_alone() {
        assert_eq!(
            unit("ada", Some(1000)).program.writable,
            ["-/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service"]
        );
        assert_eq!(unit("ada", None).program.writable, Vec::<String>::new());
    }

    /// Requirement: each of the shell's components is a system unit of its
    /// own, run as the person in the person's session slice, started with
    /// the session once the compositor serves and stopped with it, started
    /// again after growing waits whenever it ends by itself (D-20261222-2030,
    /// D-20261223-0720-3, D-20261223-0822; M22.12: back within its wait and 0.9 s;
    /// the coordinator's ruling of 2026-12-23 22:15: never given up). Technique: property
    /// over every component. Oracle: the decisions' form, and the one name
    /// and slice atomos-peer writes, which the compositor grants by.
    #[test]
    fn each_component_of_the_shell_is_a_unit_of_the_person_s_session_bound_to_it() {
        let session = unit("ada", Some(1000));
        // Up once it serves, which each part is ordered after.
        assert_eq!(session.program.kind, Kind::Notify);
        let parts = shell_units("ada", Some(1000));
        assert_eq!(parts.len(), atomos_programs::SHELL_PARTS.len());
        for (part, word) in parts.iter().zip(atomos_programs::SHELL_PARTS) {
            assert_eq!(
                format!("{}.service", part.program.name),
                atomos_peer::unit::session_part(atomos_programs::SHELL.name, word)
            );
            assert_eq!(part.program.start, [atomos_programs::SHELL.path, word]);
            assert_eq!(part.program.user, User::Fixed("ada".to_owned()));
            assert_eq!(part.program.slice, Slice::Session(1000));
            assert_eq!(
                part.program.persons_own,
                Some(PersonsOwn {
                    uid: 1000,
                    home: "/home/ada".to_owned(),
                    places: &atomos_programs::SHELL_HOME_PLACES,
                })
            );
            assert_eq!(part.program.restart, Restart::Recovering(SHELL_RECOVERY));
            // Handed no descriptor beyond its standard streams: no socket,
            // no file opened for it, no store -- so none is left for it to
            // take (`atomos_syscall::io::take_inherited`), and it connects to
            // the compositor by `WAYLAND_DISPLAY` itself.
            let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
            crate::systemd::install(&mut rootfs, crate::systemd::ID, part)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let file = format!("/etc/systemd/system/{}.service", part.program.name);
            let text = String::from_utf8_lossy(rootfs.read(&file).expect("its unit")).into_owned();
            for handing in [
                "Sockets=",
                "OpenFile=",
                "StandardInput=socket",
                "StandardInput=fd",
                "StandardOutput=fd",
                "FileDescriptorStoreMax=",
            ] {
                assert!(!text.contains(handing), "{handing} in {text}");
            }
            assert_eq!(
                part.bound_to,
                ["atomos-desktop.service", "user-runtime-dir@1000.service"]
            );
            // And after the drawing unit, whose file it reads as it stands.
            assert_eq!(
                part.after,
                [
                    "atomos-desktop.service",
                    "atomos-drawing.service",
                    "user-runtime-dir@1000.service"
                ]
            );
            assert_eq!(
                part.program.environment_file.as_deref(),
                Some(super::DRAWING_FILE)
            );
            assert!(!part.program.environment.contains_key("GALLIUM_DRIVER"));
            assert_eq!(part.program.environment["WAYLAND_DISPLAY"], SOCKET);
            assert!(
                session
                    .upholds
                    .contains(&format!("{}.service", part.program.name)),
                "{:?}",
                session.upholds
            );
        }
        assert_eq!(session.upholds.len(), parts.len() + 1);
        // As the plan writes them, before the account's id is known: the
        // same units, by the same names.
        let planned = shell_units("ada", None);
        assert_eq!(
            planned
                .iter()
                .map(|part| &part.program.name)
                .collect::<Vec<_>>(),
            parts
                .iter()
                .map(|part| &part.program.name)
                .collect::<Vec<_>>()
        );
        assert!(
            planned
                .iter()
                .all(|part| part.program.slice == Slice::Layer)
        );
    }

    /// Verifies: M22.634. Technique: partition. Oracle: specification,
    /// `systemd.service(5)` (`WatchdogSec=` watches a unit of
    /// `Type=notify` whose main process notifies). A hung compositor of a
    /// person's session is found by systemd's watchdog as the kiosk's is --
    /// one program, one loop, one time (`COMPOSITOR_WATCHDOG`) -- and its
    /// unit's own restart policy acts on it.
    #[test]
    fn the_session_s_compositor_is_watched_as_the_kiosk_s_is() {
        let session = unit("ada", Some(1000));
        assert_eq!(session.program.kind, Kind::Notify);
        assert_eq!(
            session.program.watchdog.as_deref(),
            Some(atomos_config::schema::desktop::COMPOSITOR_WATCHDOG)
        );
        assert_eq!(session.program.restart, Restart::Always);
        // As the plan writes it, before the account's id is known: watched
        // alike.
        assert_eq!(unit("ada", None).program.watchdog, session.program.watchdog);
    }

    /// Verifies: D-20261224-1413-13 (copied text stays after its program
    /// is closed, held in memory) and decision 0303, item 6 (the history's
    /// role granted by its unit). Technique: specification-based, the unit
    /// as written with and without the account's id. Oracle: the one name
    /// and slice atomos-peer writes, which the compositor grants by, and the
    /// decision's "held in memory".
    #[test]
    fn the_clipboard_history_is_a_unit_of_the_person_s_session_whose_memory_never_leaves_it() {
        let session = unit("ada", Some(1000));
        let history = clipboard_history_unit("ada", Some(1000));
        assert_eq!(
            format!("{}.service", history.program.name),
            atomos_peer::unit::session_program("atomos-clipboard-history")
        );
        assert!(
            session
                .upholds
                .contains(&"atomos-clipboard-history.service".to_owned())
        );
        assert_eq!(
            history.program.start,
            [atomos_programs::CLIPBOARD_HISTORY.path]
        );
        assert_eq!(history.program.user, User::Fixed("ada".to_owned()));
        assert_eq!(history.program.slice, Slice::Session(1000));
        assert_eq!(history.program.restart, Restart::Recovering(SHELL_RECOVERY));
        assert_eq!(
            history.bound_to,
            ["atomos-desktop.service", "user-runtime-dir@1000.service"]
        );
        assert_eq!(history.program.environment["WAYLAND_DISPLAY"], SOCKET);
        assert_eq!(history.program.environment.len(), 1);
        // No swap, no compressed swap, no core: what it holds stays in
        // memory.
        assert!(history.program.limits.unswapped);
        // It draws nothing and reads none of the person's places.
        assert_eq!(history.program.devices, []);
        assert_eq!(history.program.persons_own, None);
        assert_eq!(history.program.environment_file, None);
        // As the plan writes it, before the account's id is known.
        let planned = clipboard_history_unit("ada", None);
        assert_eq!(planned.program.name, history.program.name);
        assert_eq!(planned.program.slice, Slice::Layer);
    }

    /// Verifies: REQ-SEC-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_desktop_entry_it_writes_is_the_one_writer_s_or_refused() {
        let written = alarms_entry().expect("the alarms' entry");
        let read = atomos_desktop_entry::entry::read(&written).expect("an entry");
        assert_eq!(
            read.key_file()
                .value("Desktop Entry", "Implements")
                .map(Value::raw),
            Some("de.ts13.atomos.DesktopShell.LiveItems1;")
        );
        for refused in [
            entry_of(&[("Name", Value::from_string("a\u{7}"))]),
            entry_of(&[("Na=me", Value::from_string("a"))]),
        ] {
            assert!(
                matches!(&refused, Err(Error::Unsupported { problem, .. })
                    if problem.starts_with("a desktop entry it cannot write")),
                "{refused:?}"
            );
        }
        assert_eq!(
            Value::from_string("a\u{7}"),
            Err(Unwritable::Control('\u{7}'))
        );
    }

    /// Verifies: R22.63. Technique: partition. Oracle: specification -- the
    /// session's units write their files alone, so that no target starts
    /// an app.
    #[test]
    fn the_session_s_target_starts_the_graphical_session_and_no_app() {
        let units = units(&atomos_programs::desktop()).expect("every app's ID");
        let [session, rest @ ..] = units.as_slice() else {
            panic!("{units:?}");
        };
        let apps: Vec<&Unit> = rest
            .iter()
            .filter(|unit| matches!(unit, Unit::App { .. }))
            .collect();
        // The target the compositor is told to start.
        assert_eq!(session.file(), format!("{UNITS}.target"));
        assert!(
            unit("ada", Some(1000))
                .program
                .start
                .ends_with(&["--session-target".to_owned(), session.file()])
        );
        assert_eq!(apps.len(), super::apps(&atomos_programs::desktop()).len());
        // What the session's units write is each one's file alone: no link
        // has a target start any of them, so the session starts the
        // graphical session it binds, and with it the infrastructure's
        // services alone; each app is started when it is used.
        assert_eq!(
            units
                .iter()
                .flat_map(person::written_by)
                .collect::<Vec<_>>(),
            units
                .iter()
                .map(|unit| Place::path(format!("{}/{}", person::DIRECTORY, unit.file())))
                .collect::<Vec<_>>()
        );
        assert!(environment().starts_with(&format!("WAYLAND_DISPLAY={SOCKET}\n")));
    }

    /// Requirement: wherever the Console is carried, its host-spawn
    /// service is too, with a unit of the person's service manager that
    /// the bus starts it by and the Console holds its owner to (roadmap
    /// M22.24, R22.35). Technique: the units the session writes, against
    /// the table's facts of the host. Oracle: the host's program, place and
    /// name on the bus as the table declares them, and the name the
    /// activation file the host's crate carries asks systemd for.
    #[test]
    fn the_console_s_host_is_a_unit_of_the_person_s_wherever_the_console_is() {
        let host = &atomos_programs::CONSOLE_HOST;
        assert!(atomos_programs::CONSOLE.needs.contains(&host));
        assert!(atomos_programs::desktop().contains(&host));
        let units = units(&atomos_programs::desktop()).expect("every app's ID");
        let spawn: Vec<&Unit> = units
            .iter()
            .filter(|unit| matches!(unit, Unit::HostSpawn { .. }))
            .collect();
        assert_eq!(spawn, [&super::console_host_unit()]);
        let Unit::HostSpawn {
            name,
            bus_name,
            program,
            ..
        } = super::console_host_unit()
        else {
            panic!("the host's unit is a host-spawn service's");
        };
        assert_eq!(
            (name.as_str(), Some(bus_name.as_str()), program.as_str()),
            (
                host.name,
                host.identifier
                    .map(atomos_namespace::ReverseDomainName::word),
                host.path
            )
        );
        assert_eq!(
            super::console_host_unit().file(),
            "atomos-console-host.service"
        );
    }

    /// The highest exposure `systemd-analyze security` may score the
    /// Console's host's unit, in tenths: 5.7, which it scored on 2026-12-21
    /// (systemd 257) as a system unit -- the person's manager's scope cannot
    /// be read below another root -- which differs from a person's unit in
    /// one default alone, `KeyringMode`, which the unit sets.
    const HOST_SPAWN_EXPOSURE: u32 = 57;

    /// Requirement: the Console's host-spawn service is confined under the
    /// ceiling its unit was measured at (roadmap M22.24: 5.7). Technique:
    /// the unit as the session writes it, scored. Oracle: `systemd-analyze
    /// security`, systemd's own exposure score, against
    /// [`HOST_SPAWN_EXPOSURE`].
    #[test]
    #[ignore = "an oracle: needs the pinned systemd-analyze, and the mechanism stage runs it"]
    #[expect(
        clippy::disallowed_macros,
        reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
    )]
    fn systemd_analyze_scores_the_console_s_host_under_its_ceiling() {
        let unit = super::console_host_unit();
        let score = crate::systemd::tests::scored(&unit.file(), &unit.render("ada"));
        eprintln!("{}: {score}", unit.file());
        assert!(
            score <= HOST_SPAWN_EXPOSURE,
            "{}: {score} over {HOST_SPAWN_EXPOSURE}",
            unit.file()
        );
    }

    /// The scan service's step, which the plan carries where the Desktop
    /// root takes the service (decision 0224), run on an empty image: its
    /// package installed by a stand-in index, and what the step lays itself.
    mod scanning {
        use atomos_config::error::Location;
        use atomos_modulekit::build::Build;
        use atomos_modulekit::module::Legacy;
        use atomos_modulekit::packages::{Chosen, Packages, Variant};
        use atomos_modulekit::rootfs::Rootfs;
        use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox, Wanted};
        use atomos_modulekit::sources::Sources;
        use atomos_modulekit::written::Written;

        use super::super::{Desktop, SCAN_PACKAGES, SCAN_SERVICE, scans_step};

        /// A sandbox whose runs are nothing, its index the stand-in's.
        struct Installing;

        impl Sandbox for Installing {
            fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
                Ok(())
            }

            fn packages(&self) -> Option<&dyn Packages> {
                Some(&Index)
            }
        }

        /// An index that chooses every package named, and lays the release
        /// apt reads first.
        struct Index;

        impl Packages for Index {
            fn root(&self, _: Variant) -> Result<atomos_modulekit::packages::Root, Refusal> {
                Ok(atomos_modulekit::packages::Root {
                    essential: vec![package("base-files")],
                    rest: Vec::new(),
                })
            }

            fn resolve(&self, _: &Rootfs, names: &[String]) -> Result<Vec<Vec<Chosen>>, Refusal> {
                Ok(vec![names.iter().map(|name| package(name)).collect()])
            }

            fn extract(&self, image: &mut Rootfs, _: &[Chosen]) -> Result<Vec<String>, Refusal> {
                image
                    .write(
                        "/usr/lib/os-release",
                        b"ID=debian\nVERSION_CODENAME=trixie\n",
                        0o644,
                    )
                    .expect("written");
                Ok(vec!["usr/lib/os-release".to_owned()])
            }
        }

        /// The package `name`, as the stand-in index chooses every one.
        fn package(name: &str) -> Chosen {
            let file = format!("{name}_1_amd64.deb");
            Chosen {
                name: name.to_owned(),
                version: "1".to_owned(),
                architecture: "amd64".to_owned(),
                file: Wanted {
                    path: format!("debian/pool/main/{file}"),
                    file,
                    size: 0,
                },
            }
        }

        /// The text of the image's file at `path`.
        fn text(image: &Rootfs, path: &str) -> String {
            String::from_utf8(
                image
                    .read(path)
                    .unwrap_or_else(|| panic!("{path}"))
                    .to_vec(),
            )
            .expect("text")
        }

        /// Requirement: the scan service is laid with an account of its
        /// own, no login and no home; its unit started by its socket alone,
        /// as a notifying service handed the socket, under its memory and
        /// thread bounds, reaching the local networks and the multicast DNS
        /// groups alone over IP, with no capability and no device; its
        /// socket a stream everyone may connect to (decision 0224, SC-5,
        /// SC-18, roadmap M22.96). Technique: one case, the step as the
        /// plan carries it. Oracle: systemd.service(5), systemd.socket(5)
        /// and systemd.resource-control(5); the service's own lists
        /// (`atomos_scand::found`) and its count of its threads.
        #[test]
        fn the_scan_service_s_step_lays_its_account_its_unit_and_its_socket() {
            let step = scans_step("ada", Location { line: 1, column: 1 });
            assert_eq!(step.inputs.get("person").map(String::as_str), Some("ada"));
            assert_eq!(
                step.inputs.get("packages").map(String::as_str),
                Some(SCAN_PACKAGES.join(" ").as_str())
            );
            let mut image = Rootfs::new();
            Desktop
                .run(
                    &step,
                    &mut Build {
                        image: &mut image,
                        sources: &Sources::new("/nonexistent"),
                        sandbox: &Installing,
                        written: &Written::default(),
                    },
                )
                .unwrap_or_else(|error| panic!("laid: {}", atomos_error::said(&error)));
            // Its account, which owns the keys a person confirmed: no home
            // and no login, a service's account (section 12b).
            let uid = crate::account::uid(&image, SCAN_SERVICE).expect("its account");
            let passwd = text(&image, "/etc/passwd");
            let account = passwd
                .lines()
                .find(|line| line.starts_with(&format!("{SCAN_SERVICE}:x:{uid}:")))
                .unwrap_or_else(|| panic!("{passwd}"));
            assert!(
                account.ends_with(":/nonexistent:/usr/sbin/nologin"),
                "{account}"
            );
            let unit = text(&image, "/etc/systemd/system/atomos-scand.service");
            let allowed = atomos_scand::found::LOCAL_NETWORKS
                .iter()
                .map(ToString::to_string)
                .chain(
                    atomos_scand::found::MDNS_GROUPS
                        .iter()
                        .map(ToString::to_string),
                )
                .collect::<Vec<_>>()
                .join(" ");
            for line in [
                "Requires=atomos-scand.socket\n".to_owned(),
                "After=atomos-scand.socket\n".to_owned(),
                // A workload, as every service not declared in the base is
                // (decision 0152), killed for the machine's memory first.
                "Type=notify\nSlice=workload.slice\nOOMScoreAdjust=500\nStandardInput=socket\n\
                 StandardOutput=journal\nStandardError=journal\n"
                    .to_owned(),
                "ExecStart=/usr/lib/atomos/atomos-scand\n".to_owned(),
                "Restart=on-failure\n".to_owned(),
                "User=atomos-scand\nGroup=atomos-scand\n".to_owned(),
                "StateDirectory=atomos-scand\n".to_owned(),
                // SC-5's 48 MiB and room above it; the service's own count
                // of its threads, `serving::MOST_THREADS = 1 + 2 *
                // MOST_CONNECTIONS + INSTANCES_KEPT`: one that accepts, two
                // for each of its sixteen connections at most, and one that
                // stops a job for each of the 64 scanners a browse keeps at
                // most -- twice that, for the threads counted out whose
                // exit the kernel has not seen yet.
                "MemoryMax=64M\nTasksMax=194\n".to_owned(),
                format!("IPAddressDeny=any\nIPAddressAllow={allowed}\n"),
                "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n".to_owned(),
                "CapabilityBoundingSet=\n".to_owned(),
                "PrivateDevices=yes\n".to_owned(),
                "NoNewPrivileges=yes\n".to_owned(),
                "SystemCallFilter=@system-service memfd_secret\n".to_owned(),
            ] {
                assert!(unit.contains(&line), "{line:?} in {unit}");
            }
            // The machine's own network namespace, whose cards the networks
            // are on; no ambient capability; nothing that wants it.
            for absent in ["PrivateNetwork=", "AmbientCapabilities=", "[Install]"] {
                assert!(!unit.contains(absent), "{absent:?} in {unit}");
            }
            let socket = text(&image, "/etc/systemd/system/atomos-scand.socket");
            assert!(
                socket.contains(
                    "[Socket]\nListenStream=/run/atomos-scand/de.ts13.atomos.Scanner\n\
                     SocketMode=0666\nDirectoryMode=0755\nAccept=no\n\n[Install]\n\
                     WantedBy=sockets.target\n"
                ),
                "{socket}"
            );
            assert!(image.exists("/etc/systemd/system/sockets.target.wants/atomos-scand.socket"));
            // Its socket starts it, and no target: no link names the service.
            let wanting: Vec<&String> = image
                .entries()
                .keys()
                .filter(|path| path.ends_with("/atomos-scand.service"))
                .collect();
            assert_eq!(wanting, ["etc/systemd/system/atomos-scand.service"]);
        }
    }

    #[test]
    fn the_session_manager_holds_its_name_before_the_session_starts_in_the_person_s_slice() {
        // Requirement (decision 0209, M22.94; GTK asks for the session
        // manager once, as an app starts up): ready once its name is held,
        // the session's unit ordered after it; the person's program in
        // their account's slice (the owner, 2026-12-23 07:20), ending with
        // their runtime directory.
        let service = session_manager("ada", Some(1000));
        assert_eq!(service.program.kind, Kind::Notify);
        assert_eq!(service.before, [format!("{SESSION}.service")]);
        assert_eq!(service.activation.at_boot, None);
        assert_eq!(
            service.activation.wanted_by(),
            [format!("{SESSION}.service")]
        );
        assert_eq!(
            service.activation.reasons(),
            ["the session's apps ask for its name as they start up"]
        );
        assert_eq!(service.program.user, User::Fixed("ada".to_owned()));
        assert_eq!(service.program.slice, Slice::Account(1000));
        assert_eq!(service.bound_to, ["user-runtime-dir@1000.service"]);
        assert_eq!(
            service.after,
            ["user-runtime-dir@1000.service", "user@1000.service"]
        );
        assert_eq!(service.wants, ["user@1000.service"]);
        assert_eq!(
            service.program.start,
            [atomos_programs::SESSION_MANAGER.path]
        );
    }
}
