// SPDX-License-Identifier: GPL-3.0-or-later

//! The service's interface on the session bus: its name, object and
//! methods, the options of [`OPEN`], and the errors it answers with.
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

use atomos_namespace::ReverseDomainName;

/// The service's well-known name.
pub const NAME: ReverseDomainName = atomos_namespace::name!("ConsoleHost");

/// Its one object.
pub const PATH: &str = "/de/ts13/atomos/ConsoleHost";

/// Its interface.
pub const INTERFACE: &str = atomos_namespace::reverse_domain!("ConsoleHost1");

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
/// specification's `org.freedesktop.DBus.Peer`).
pub const PEER: &str = "org.freedesktop.DBus.Peer";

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

/// The error of a caller that may not call.
pub const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

/// The error of options or arguments of the wrong form.
pub const INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";

/// The error of a method the interface does not have.
pub const UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";

/// The error of a shell that could not be started.
pub const FAILED: &str = "org.freedesktop.DBus.Error.Failed";
