// SPDX-License-Identifier: Apache-2.0

//! A login session on one of the machine's consoles, as a service's unit
//! runs in it (Q-109): what the session is, how its program meets the
//! screen ([`Screen`]), and what its confinement holds of the machine --
//! its devices, in a mount namespace of its own (Q-154), and, for a
//! compositor, how Mesa draws in it ([`MESA_ENVIRONMENT`]); and the
//! person's bus a unit of the person's session is shown ([`PersonBus`]), a
//! session's or not.

use std::fmt::Write as _;

use super::Variable;

/// A login session on one of the machine's consoles, which is what a program
/// that draws on the screen runs in (Q-109).
///
/// logind gives the session's account the console's display and input devices
/// and takes them away again when the session ends, so the service holds no
/// grant to any device for it: what it draws on is handed over, not opened.
/// The session is the account's, which is why it needs a [`User::Fixed`](super::User::Fixed) one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The PAM service the session is opened through, a file under
    /// `/etc/pam.d` the caller writes.
    pub pam: String,
    /// The virtual console, by number: `1` is `/dev/tty1`. Its getty makes way.
    pub console: u8,
    /// What draws on the screen, and so what of the seat's devices its
    /// `/dev` holds.
    pub screen: Screen,
}

/// The person's session bus in a unit's confinement
/// ([`Service::person_bus`](super::Service::person_bus)): the socket of the
/// person's bus, under `/run/user/<uid>` -- which `ProtectHome` hides with
/// the rest of the person's runtime directory, its other sockets among
/// them -- bound in read-only at a path of the unit's own, and nothing else
/// of that directory (`BindReadOnlyPaths=`). Left out where the socket is
/// not there as the session starts: the program then runs without the
/// bus, and says so. systemd binds it as root and follows a link of the
/// person's in its place, so the program judges the socket bound, not the
/// path, before it connects (`atomos_syscall::fs::handed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonBus {
    /// The person's user id, whose runtime directory the socket is in.
    pub uid: u32,
    /// Where the program finds it.
    pub at: String,
}

/// The variables PAM sets in a session that name what its confinement
/// hides -- the person's runtime directory under `/run/user`, and the bus's
/// socket in it -- which a session's unit takes out of its program's
/// environment once PAM has set them (`UnsetEnvironment=`). That takes a
/// value of the unit's own with it, so no session's service sets one.
pub(super) const SESSION_UNSET: [Variable; 2] = [RUNTIME_DIRECTORY, SESSION_BUS];

/// Where a program finds its runtime directory: the person's under
/// `/run/user` as PAM sets it, or one a unit names of its own -- where a
/// client of a compositor finds its socket.
pub const RUNTIME_DIRECTORY: Variable = match Variable::new("XDG_RUNTIME_DIR") {
    Ok(variable) => variable,
    Err(_) => panic!("XDG_RUNTIME_DIR is a variable a unit sets"),
};

/// Where a program finds the person's session bus (`sd_bus_open_user(3)`).
pub const SESSION_BUS: Variable = match Variable::new("DBUS_SESSION_BUS_ADDRESS") {
    Ok(variable) => variable,
    Err(_) => panic!("DBUS_SESSION_BUS_ADDRESS is a variable a unit sets"),
};

/// What draws on a session's screen.
///
/// logind opens the seat's devices for the session -- a graphics card's
/// primary node and every input device -- and hands each descriptor to the
/// session's controller, which it takes back while another session is in
/// front. What differs is how the program names a device to logind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    /// A program that draws in text on the console: what it writes is the
    /// screen, and it opens no device but the console.
    Text,
    /// A compositor that reads each device's numbers from `/sys` and takes
    /// it from logind by them alone: no card and no input device is in its
    /// `/dev`, so the one descriptor it holds of a card or a keyboard is the
    /// one logind hands over and takes back at a switch -- never one it
    /// opened itself, with the rights a person in front of the seat has to
    /// the nodes: the atomos Desktop's compositor (M12.1), a desktop's and
    /// a kiosk's. What its `/dev` does hold are the GPUs' render nodes
    /// ([`RENDER_NODES`]), which it draws on: the interface for drawing
    /// alone, which sets no mode and shows nothing on a screen.
    NodesFromLogind,
}

/// The render nodes a compositor that takes its devices from logind
/// ([`Screen::NodesFromLogind`]) draws on, bound into its `/dev` where they
/// are: every number DRM gives a GPU's render node, `renderD128` to
/// `renderD191`, one per GPU in the order the kernel found them. Mesa
/// names a GPU's driver by the node of the descriptor it draws on, which
/// libdrm looks for in `/dev/dri`; with none there, it falls back to a
/// software rasteriser (measured on the test laptop, the inputlag block's
/// report).
pub const RENDER_NODES: std::ops::RangeInclusive<u16> = 128..=191;

/// The class of the login session logind makes for a unit's session
/// (`pam_systemd(8)`): `user` for one that can hold the screen.
pub const SESSION_CLASS: Variable = match Variable::new("XDG_SESSION_CLASS") {
    Ok(variable) => variable,
    Err(_) => panic!("XDG_SESSION_CLASS is a variable a unit sets"),
};

/// The type of the login session logind makes for a unit's session
/// (`pam_systemd(8)`): `wayland` or `tty`.
pub const SESSION_TYPE: Variable = match Variable::new("XDG_SESSION_TYPE") {
    Ok(variable) => variable,
    Err(_) => panic!("XDG_SESSION_TYPE is a variable a unit sets"),
};

/// The compositor's socket a Wayland client connects to, by its name in
/// the runtime directory (`wl_display_connect(3)`).
pub const WAYLAND_DISPLAY: Variable = match Variable::new("WAYLAND_DISPLAY") {
    Ok(variable) => variable,
    Err(_) => panic!("WAYLAND_DISPLAY is a variable a unit sets"),
};

/// The software rasteriser Mesa draws with where a program draws in
/// software under `MemoryDenyWriteExecute`: softpipe, which interprets,
/// never llvmpipe, which compiles each shader into machine code as it runs
/// and so needs memory both writable and executable, and dies of the
/// directive. Mesa (25.0.7) reads `GALLIUM_DRIVER` only where it makes a
/// software screen (`sw_screen_create_vk`) -- a GPU without a driver, or
/// with no render node -- and, where a GPU's driver failed, to skip the
/// fallback to zink (`eglapi.c`). A GPU's own driver is named by its render
/// node's kernel driver and never reads it: on the test laptop the
/// compositor draws with iris while it is set (measurement 0237). Said by
/// a compositor's confinement ([`MESA_ENVIRONMENT`]) and by the kiosk's
/// application, which runs under the same directive.
pub const SOFTWARE_RASTERISER: (Variable, &str) = (
    match Variable::new("GALLIUM_DRIVER") {
        Ok(variable) => variable,
        Err(_) => panic!("GALLIUM_DRIVER is a variable a unit sets"),
    },
    "softpipe",
);

/// How Mesa draws in the confinement of a compositor that takes its devices
/// from logind ([`Screen::NodesFromLogind`]) -- the desktop's and the
/// kiosk's, and the greeter's once it exists -- said in its unit's
/// environment, after the unit's own (measurement 0237). The software
/// rasteriser is not among it: the desktop's drawing unit says it where
/// the machine draws in software (`desktop::DRAWING_FILE`), and the
/// kiosk's compositor says it itself ([`SOFTWARE_RASTERISER`]).
///
/// - **No shader cache on disk**, said rather than left to fail at each
///   start: `ProtectHome` hides the home Mesa would keep it in. A cache
///   kept elsewhere gains nothing measurable -- on the test laptop's GPU a
///   warm one brought the first frame no sooner beyond chance -- and
///   `/var`, where it could be, is memory, empty at every boot. On the
///   desktop it would be a risk besides: the person's apps run as the
///   compositor's account, so a directory the compositor writes is one they
///   could write, and a shader binary planted there would be run by the
///   compositor's driver. (A kiosk's compositor has an account of its own,
///   so there the first two reasons alone stand.)
pub const MESA_ENVIRONMENT: [(Variable, &str); 1] = [(
    match Variable::new("MESA_SHADER_CACHE_DISABLE") {
        Ok(variable) => variable,
        Err(_) => panic!("MESA_SHADER_CACHE_DISABLE is a variable a unit sets"),
    },
    "true",
)];

/// What a unit's confinement holds of a session and of the person's bus:
/// the session's devices where it is one, the person's bus where it is
/// shown one.
pub(super) fn session_and_bus_confined(
    out: &mut String,
    session: Option<&Session>,
    bus: Option<&PersonBus>,
) {
    if let Some(session) = session {
        session_confined(out, session);
    }
    if let Some(bus) = bus {
        person_bus_shown(out, bus);
    }
}

/// What a session's confinement holds of the machine (`session`): its
/// devices, and, for a compositor, how Mesa draws in it
/// ([`MESA_ENVIRONMENT`]).
fn session_confined(out: &mut String, session: &Session) {
    // A session's console is the one device it opens itself: the screen and
    // the input are handed over by logind, opened by logind, and need no
    // grant. The policy is the
    // unit's cgroup's, which the session's processes leave for logind's scope
    // (Q-154).
    //
    // So what they may open is held where they cannot leave it, in their
    // mount namespace: a `/dev` of their own with nothing in it but the
    // pseudo devices and the console. A compositor reads each device's
    // numbers from `/sys` ([`Screen::NodesFromLogind`]): what it holds of
    // the seat is what logind hands over, and the GPUs' render nodes, which
    // it draws on and which set no mode. Not the machine's disks, its
    // memory or anything else plugged in (Q-154). How Mesa draws in that
    // confinement follows from it, and is said with it
    // ([`MESA_ENVIRONMENT`]).
    let _ = writeln!(out, "DeviceAllow=/dev/tty{} rw", session.console);
    let _ = writeln!(out, "PrivateDevices=yes");
    let _ = writeln!(out, "BindPaths=/dev/tty{}", session.console);
    match session.screen {
        Screen::NodesFromLogind => {
            let nodes: Vec<String> = RENDER_NODES
                .map(|number| format!("-/dev/dri/renderD{number}"))
                .collect();
            let _ = writeln!(out, "BindPaths={}", nodes.join(" "));
            for (name, value) in MESA_ENVIRONMENT {
                let _ = writeln!(out, "Environment={name}={value}");
            }
        }
        Screen::Text => {}
    }
}

/// The person's bus shown to a unit (`bus`), alone of their runtime
/// directory.
fn person_bus_shown(out: &mut String, bus: &PersonBus) {
    let _ = writeln!(
        out,
        "BindReadOnlyPaths=-/run/user/{}/bus:{}",
        bus.uid, bus.at
    );
}
