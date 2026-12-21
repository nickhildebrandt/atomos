// SPDX-License-Identifier: Apache-2.0

//! The login daemon of the atomos Desktop (roadmap M22.16): the small
//! privileged process between the greeter and PAM.
//!
//! The greeter, an unprivileged GTK 4 program in the compositor's greeter
//! mode, lists the machine's people and hands the daemon what a person
//! typed; the daemon runs PAM's transaction (`authentication`) for the
//! account, counts every failed attempt against the machine's lockout
//! (`lockout`), and once the person is authenticated asks systemd to start
//! that person's session unit (`session`). A session's lock screen asks the
//! same daemon whether its own person's password is right, and nobody else
//! is answered (`caller`). The interface is Varlink, `io.atomos.Login`
//! (`protocol`).
//!
//! A library beside the program so that the fuzz target reads calls as the
//! daemon does, and a test can serve the daemon on a socket and a bus of
//! its own with a PAM stack of its own. The program is `main.rs`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use atomos_journal::Priority;

pub mod authentication;
pub mod caller;
pub mod lockout;
pub mod people;
pub mod protocol;
pub mod server;
pub mod session;

/// The shared objects the program is linked against, beside the loader:
/// Debian's, by the names decision 0039 gives them -- PAM's library among
/// them (DQ-12).
pub const LINKED: [&str; 3] = ["libc.so.6", "libgcc_s.so.1", "libpam.so.0"];

/// Says `text` to the journal at `priority`, on standard error, which
/// journald reads: the one place the daemon writes a line (§5d rule 27).
pub fn say(priority: Priority, text: impl std::fmt::Display) {
    eprintln!("{priority}atomos-login: {text}");
}

/// [`say()`], the words written as `format!` takes them.
#[macro_export]
macro_rules! say {
    ($priority:expr, $($words:tt)+) => {
        $crate::say($priority, ::std::format_args!($($words)+))
    };
}
