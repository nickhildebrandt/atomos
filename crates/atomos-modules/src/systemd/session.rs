// SPDX-License-Identifier: Apache-2.0

//! A login session on one of the machine's consoles, as a service's unit
//! runs in it (Q-109): what the session is, how its program meets the
//! screen ([`Screen`]), and what its confinement holds of the machine --
//! its devices, in a mount namespace of its own (Q-154), and, for a
//! compositor, how Mesa draws in it ([`MESA_ENVIRONMENT`]); and the
//! person's bus a unit of the person's session is shown ([`PersonBus`]), a
//! session's or not.

use std::fmt::Write as _;

use atomos_config::layers::Layer;

use super::{GroupAccess, Kind, Restart, Root, Service, User};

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
pub(super) const SESSION_UNSET: [&str; 2] = ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];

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
pub const SOFTWARE_RASTERISER: (&str, &str) = ("GALLIUM_DRIVER", "softpipe");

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
pub const MESA_ENVIRONMENT: [(&str, &str); 1] = [("MESA_SHADER_CACHE_DISABLE", "true")];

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
    // A program that draws in text opens one device itself, its console:
    // the screen and the input are handed over by logind, opened by logind,
    // and need no grant. The policy is the unit's cgroup's, which the
    // session's processes leave for logind's scope (Q-154).
    //
    // So what they may open is held where they cannot leave it, in their
    // mount namespace: a `/dev` of their own with nothing in it but the
    // pseudo devices and, for text, the console. A compositor reads each
    // device's numbers from `/sys` ([`Screen::NodesFromLogind`]): what it
    // holds of the seat is what logind hands over, and the GPUs' render
    // nodes, which it draws on and which set no mode -- not its console,
    // which its holder holds (decision 0293, rule 2). Not the machine's
    // disks, its memory or anything else plugged in (Q-154). How Mesa draws
    // in that confinement follows from it, and is said with it
    // ([`MESA_ENVIRONMENT`]).
    match session.screen {
        Screen::NodesFromLogind => {
            let _ = writeln!(out, "PrivateDevices=yes");
            let nodes: Vec<String> = RENDER_NODES
                .map(|number| format!("-/dev/dri/renderD{number}"))
                .collect();
            let _ = writeln!(out, "BindPaths={}", nodes.join(" "));
            for (name, value) in MESA_ENVIRONMENT {
                let _ = writeln!(out, "Environment={name}={value}");
            }
        }
        Screen::Text => console_reached(out, session.console),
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

/// The word `atomos-init` holds a console by (`atomos_init::boot`'s
/// `HOLD_THE_CONSOLE`): the program the holder runs is the init, which the
/// root of every machine with a compositor carries.
pub(super) const HOLD_THE_CONSOLE: &str = "hold-the-console";

/// The holder of the console of a compositor's session, which `service`'s
/// unit is bound to: `None` for any other service.
///
/// A compositor holds no terminal (decision 0293, rule 2). Were it the
/// leader of its console's session, its end -- or its giving the console up
/// -- would leave the console to no session, and the kernel hands such a
/// console to the first leader of a session without one that opens it:
/// one of the person's processes, to which logind made the console's file
/// the person's, and which could then switch the machine's consoles. So
/// the console is held by a unit of root's ([`Root::ConsoleHolder`]),
/// `atomos-init`'s word, the leader of a session of its own whose
/// controlling terminal it is, for as long as the session lives: it holds
/// the console's descriptor and nothing else -- no device of the seat, no
/// input, no socket, no answer to anyone. The session's unit is bound to
/// it (`BindsTo=`): the holder gone, the session ends; and it follows a
/// stop or restart of the session's unit asked for (`PartOf=`), which it
/// outlives by its order. An end of the session's own -- a logout, which
/// the compositor says to systemd (`STOPPING=1`), or a crash -- that the
/// session's restart answers leaves it holding the console:
/// `StopPropagatedFrom=` stopped it at such an end as well, and its stop,
/// through `BindsTo=`, put a stop job on the session's unit, which no
/// restart then answers (the desktop session's QEMU test, logged out and
/// never in again). Its unit
/// resets and hangs up the console, which the session's unit leaves
/// alone. It stands in the agent's layer (decision 0152), beside the
/// logins it keeps a way in for, and not in the workload's with its
/// session: a workload killed whole by its slice -- the kiosk's browser,
/// the session's unit -- took it along, and its failure put the consoles
/// back on the screen (`OnFailure=`), where they stayed after the session
/// came back (the memory test's `desktop:screen/console`, and the kiosk's
/// restart).
pub(super) fn console_holder(service: &Service) -> Option<Service> {
    let session = service
        .session
        .as_ref()
        .filter(|session| session.screen == Screen::NodesFromLogind)?;
    let mut holder = Service::new(
        holder_name(&service.name),
        format!(
            "Hold tty{} for the session of {}",
            session.console, service.name
        ),
    )
    .running(&[atomos_programs::INIT.path, HOLD_THE_CONSOLE])
    .in_layer(Layer::Agent);
    // Started once its terminal is its own: before that, systemd's child
    // has taken it.
    holder.kind = Kind::Exec;
    holder.user = User::Root(Root::ConsoleHolder);
    // Its end is the session's: a holder started again would hold a
    // console that was some other session's for a while.
    holder.restart = Restart::Never;
    holder.console = Some(session.console);
    holder.part_of = vec![format!("{}.service", service.name)];
    holder.on_failure.clone_from(&service.on_failure);
    Some(holder)
}

/// The name of the unit that holds the console of `session`'s unit.
pub(super) fn holder_name(session: &str) -> String {
    format!("{session}-console")
}

/// What the unit of a console's holder says of its console: its path, the
/// terminal reset, hung up and cleared at the start and the stop, and taken
/// as the controlling terminal of the holder's session or not started at
/// all; what it says goes to the journal, never onto the console. And the
/// holder out of the out-of-memory killer's reach (`OOMScoreAdjust=-1000`,
/// [`UNKILLED`]), so that root alone can end it.
pub(super) fn console_held(out: &mut String, console: u8) {
    let _ = writeln!(out, "TTYPath=/dev/tty{console}");
    for directive in ["TTYReset", "TTYVHangup", "TTYVTDisallocate"] {
        let _ = writeln!(out, "{directive}=yes");
    }
    let _ = writeln!(out, "StandardInput=tty-fail");
    let _ = writeln!(out, "StandardOutput=journal");
    let _ = writeln!(out, "StandardError=journal");
    let _ = writeln!(out, "# {UNKILLED}");
    let _ = writeln!(out, "OOMScoreAdjust=-1000");
}

/// Why the console's holder is out of the out-of-memory killer's reach, as
/// its unit says it.
const UNKILLED: &str = "Out of the out-of-memory killer's reach (decision 0293): the \
    holder's end leaves the console free for a moment before its session ends, which \
    root alone may then cause; it holds one descriptor and no data, so its end would free \
    nothing.";

/// What a unit that holds a console reaches of the machine's devices: its
/// console alone, in a `/dev` of its own.
pub(super) fn console_reached(out: &mut String, console: u8) {
    let _ = writeln!(out, "DeviceAllow=/dev/tty{console} rw");
    let _ = writeln!(out, "PrivateDevices=yes");
    let _ = writeln!(out, "BindPaths=/dev/tty{console}");
}

/// A session opened through PAM on its console: what logind needs to make
/// the session the console's, and to hand it the screen. PAM is told the
/// console by its path (`TTYPath=`), which is what makes the session the
/// console's for logind. A program that draws in text holds the console as
/// its terminal; a compositor holds none -- the console's holder does
/// ([`console_holder`], decision 0293, rule 2), and the session's
/// unit leaves the console alone: a hang-up of its own would take the
/// console from the holder.
pub(super) fn on_its_console(out: &mut String, session: &Session, group_access: GroupAccess) {
    let tty = format!("tty{}", session.console);
    let _ = writeln!(out, "PAMName={}", session.pam);
    let _ = writeln!(out, "TTYPath=/dev/{tty}");
    if session.screen == Screen::Text {
        for directive in ["TTYReset", "TTYVHangup", "TTYVTDisallocate"] {
            let _ = writeln!(out, "{directive}=yes");
        }
        // It has to be the console's, or it is not the session on the screen.
        let _ = writeln!(out, "StandardInput=tty-fail");
    }
    // What it makes under /run is the account's alone, as a session's runtime
    // directory is -- but where its group is given more, in its directories.
    if group_access == GroupAccess::None {
        let _ = writeln!(out, "RuntimeDirectoryMode=0700");
    }
    let _ = writeln!(
        out,
        "StandardOutput={}",
        if session.screen == Screen::Text {
            "tty"
        } else {
            "journal"
        }
    );
    let _ = writeln!(out, "StandardError=journal");
    let _ = writeln!(out, "UtmpIdentifier={tty}");
    let _ = writeln!(out, "UtmpMode=user");
    // PAM sets the session's runtime directory and bus last of all, over
    // the unit's own variables, to the person's under /run/user, which the
    // baseline hides from the session (`ProtectHome=`). systemd takes them
    // out again once PAM's environment is merged, so that the program is
    // told of nothing it cannot reach: its own runtime directory systemd
    // names in `$RUNTIME_DIRECTORY`, and a bus is given on its command line.
    // `UnsetEnvironment=` takes the unit's own `Environment=` of those names
    // with it (systemd.exec(5)), which is why a session's service sets
    // neither (`sayable`).
    let _ = writeln!(out, "UnsetEnvironment={}", SESSION_UNSET.join(" "));
}

#[cfg(test)]
mod tests {
    /// The word the holder's unit runs the init with is the init's own.
    #[test]
    fn the_holder_s_word_is_the_init_s() {
        assert_eq!(super::HOLD_THE_CONSOLE, atomos_init::boot::HOLD_THE_CONSOLE);
    }
}
