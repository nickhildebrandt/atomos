// SPDX-License-Identifier: Apache-2.0

//! A login session on one of the machine's consoles, as a service's unit
//! runs in it (Q-109): what the session is, how its program meets the
//! screen ([`Screen`]), the person's bus it is given ([`PersonBus`]), and
//! what its confinement holds of the machine -- its devices and that bus,
//! in a mount namespace of its own (Q-154).

use std::fmt::Write as _;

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
    /// The person's own bus, which the program serves on or calls: `None`
    /// for one that speaks to none.
    pub bus: Option<PersonBus>,
}

/// The person's session bus in a session's confinement: the socket of the
/// person's bus, under `/run/user/<uid>` -- which `ProtectHome` hides with
/// the rest of the person's runtime directory, its other sockets among
/// them -- bound in read-only at a path of the unit's own, and nothing else
/// of that directory (`BindReadOnlyPaths=`). Left out where the socket is
/// not there as the session starts: the program then runs without the
/// bus, and says so.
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
    /// it from logind by them: the one descriptor it holds of a card or a
    /// keyboard is the one logind hands over and takes back at a switch --
    /// never one it opened itself: the atomos Desktop's compositor (M12.1),
    /// a desktop's and a kiosk's. No input device is in its `/dev`. Its
    /// `/dev` does hold the GPUs' nodes, each where it is: every card's
    /// primary node, `card0` to `card63`, which is root's and the video
    /// group's and no person's (decision 0293, rule 1) -- the compositor's
    /// account opens none of them, and Mesa finds by them the driver of the
    /// card logind handed over, as libdrm looks for a descriptor's node in
    /// `/dev/dri`, and draws on that descriptor --; and every render node,
    /// `renderD128` to `renderD191`, the interface for drawing alone,
    /// which sets no mode.
    NodesFromLogind,
}

/// The primary nodes of the GPUs, by the numbers DRM gives them, `card0`
/// to `card63`, one per GPU in the order the kernel found them.
const CARD_NODES: std::ops::RangeInclusive<u16> = 0..=63;

/// The render nodes of the GPUs, by the numbers DRM gives them,
/// `renderD128` to `renderD191`, one per GPU in the same order.
const RENDER_NODES: std::ops::RangeInclusive<u16> = 128..=191;

/// What a compositor that takes its devices from logind
/// ([`Screen::NodesFromLogind`]) has of `/dev/dri`, each bound into its
/// `/dev` where it is: every card's primary node ([`CARD_NODES`]) and every
/// render node ([`RENDER_NODES`]), and nothing else. Mesa names a GPU's
/// driver by the node of the descriptor it draws on, which libdrm looks
/// for in `/dev/dri`; with none there, it falls back to a software
/// rasteriser (measured on the test laptop, the inputlag block's report).
/// The primary nodes are root's and the video group's, which no person
/// is in, and carry no person's access since decision 0293's rule 1: the
/// compositor finds them, and opens none.
fn drawing_nodes() -> Vec<String> {
    CARD_NODES
        .map(|number| format!("/dev/dri/card{number}"))
        .chain(RENDER_NODES.map(|number| format!("/dev/dri/renderD{number}")))
        .collect()
}

/// What a session's confinement holds of the machine (`session`): its
/// devices, and the person's bus where it is given.
pub(super) fn session_confined(out: &mut String, session: &Session) {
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
    // the seat is what logind hands over; the GPUs' nodes are there for
    // Mesa to name their drivers by, the cards' refused to it and the
    // render nodes, which set no mode, its own to draw on. Not the input,
    // the machine's disks, its memory or anything else plugged in (Q-154).
    let _ = writeln!(out, "DeviceAllow=/dev/tty{} rw", session.console);
    let _ = writeln!(out, "PrivateDevices=yes");
    let _ = writeln!(out, "BindPaths=/dev/tty{}", session.console);
    match session.screen {
        Screen::NodesFromLogind => {
            let nodes: Vec<String> = drawing_nodes()
                .into_iter()
                .map(|node| format!("-{node}"))
                .collect();
            let _ = writeln!(out, "BindPaths={}", nodes.join(" "));
        }
        Screen::Text => {}
    }
    if let Some(bus) = &session.bus {
        let _ = writeln!(
            out,
            "BindReadOnlyPaths=-/run/user/{}/bus:{}",
            bus.uid, bus.at
        );
    }
}
