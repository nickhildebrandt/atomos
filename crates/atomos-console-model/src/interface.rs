// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The service's interface on the session bus: its name, object and
//! methods, and the options of [`OPEN`]. The errors it answers with are the
//! D-Bus specification's own, which the host names by `atomos-dbus`'s
//! `specified` constants as every program speaking through that client
//! does; of the specification's names this crate keeps [`PEER`] alone, for
//! the Console, which calls through GIO and links no `atomos-dbus`. So it
//! has no error of its own to name:
//!
//! ```compile_fail,E0425
//! let _ = atomos_console_model::interface::ACCESS_DENIED;
//! ```
//!
//! ```text
//! de.ts13.atomos.ConsoleHost1
//!   Open(a{sv} options) -> (h terminal, s unit)
//!   Inspect(s unit) -> (u status, as running)
//!   signal Exited(s unit, i code, i status)
//! ```
//!
//! The name is not under the Console's application identifier: a name
//! below an app's own is one the app may own itself under a portal's or a
//! broker's rules, and this one is the host's.

use atomos_namespace::{ReverseDomainName, Standard};

/// The service's well-known name.
pub const NAME: ReverseDomainName = atomos_namespace::name!("ConsoleHost");

/// Its one object.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("ConsoleHost");

/// Its interface.
pub const INTERFACE: ReverseDomainName = atomos_namespace::name!("ConsoleHost1");

/// Starts a shell: `Open(a{sv} options) -> (h terminal, s unit)`, the
/// pseudo-terminal's controlling side and the name of the shell's unit.
pub const OPEN: &str = "Open";

/// What runs in a shell's unit: `Inspect(s unit) -> (u status, as
/// running)`, the bits of [`crate::status::Status`] and the
/// titles of the commands running beside the shell.
pub const INSPECT: &str = "Inspect";

/// The shell of a unit ended: `Exited(s unit, i code, i status)`, sent
/// as the main process of a unit the service started ends, though other
/// processes may still hold its terminal open. `code` is how it ended, as
/// `waitid(2)` says it ([`EXITED`], [`KILLED`], [`DUMPED`]); `status` its
/// exit status, or the signal that ended it. The service runs as long as
/// a shell it started does, so that the signal is sent.
pub const EXITED_SIGNAL: &str = "Exited";

/// [`EXITED_SIGNAL`]'s `code` of a process that exited (`CLD_EXITED`).
pub const EXITED: i32 = 1;

/// [`EXITED_SIGNAL`]'s `code` of a process a signal killed (`CLD_KILLED`).
pub const KILLED: i32 = 2;

/// [`EXITED_SIGNAL`]'s `code` of a process a signal killed with a core
/// dump (`CLD_DUMPED`).
pub const DUMPED: i32 = 3;

/// The number a shell gives for how a program ended (`$?`, POSIX's "Exit
/// Status for Commands"), from [`EXITED_SIGNAL`]'s `code` and `status`:
/// its exit status, or 128 and the number of the signal that ended it.
/// Upstream's banner printed the raw wait status, where `exit 3` reads 768;
/// the Console says what the person's shell would.
#[must_use]
pub const fn exit_status(code: i32, status: i32) -> i32 {
    if code == EXITED {
        status
    } else {
        status.saturating_add(128)
    }
}

/// The interface every peer answers, on any object (the D-Bus
/// specification's `org.freedesktop.DBus.Peer`): the Console's, which calls
/// through GIO; the host takes `atomos-dbus`'s.
pub const PEER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.DBus.Peer");

/// [`PEER`]'s method that answers nothing, and asks nobody who called: a
/// call to the service's name starts the service where it does not run,
/// which is what the Console calls it for.
pub const PING: &str = "Ping";

/// [`OPEN`]'s option of the directory the shell starts in: `s`, an absolute
/// path. Without it, or where it is not there, the shell starts in the
/// person's home.
pub const DIRECTORY: &str = "directory";

/// [`OPEN`]'s option of the command to run in place of the shell: `as`, the
/// program and its arguments; a program without a slash is found by the
/// person's shell, on the person's own `PATH`.
pub const COMMAND: &str = "command";

/// [`OPEN`]'s option of the version of the terminal the shell runs in, as
/// VTE numbers it (`VTE_VERSION`, 8001 for 0.80.1): `u`. VTE's shell
/// integration (`/etc/profile.d/vte-2.91.sh`) reports the working directory
/// only where it is set.
pub const TERMINAL_VERSION: &str = "terminal-version";

/// [`OPEN`]'s option of software flow control: `b`. Without it, or false,
/// Ctrl+S and Ctrl+Q reach the programs in the terminal rather than
/// stopping and starting its output (`IXON` and `IXOFF` cleared, as
/// upstream's `software-flow-control` setting defaults to).
pub const FLOW_CONTROL: &str = "flow-control";
