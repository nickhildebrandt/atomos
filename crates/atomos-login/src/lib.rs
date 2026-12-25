// SPDX-License-Identifier: Apache-2.0

//! The login daemon of the atomos Desktop (roadmap M22.16): the small
//! privileged process between the greeter and PAM.
//!
//! The greeter, an unprivileged GTK 4 program in the compositor's greeter
//! mode, lists the machine's people and hands the daemon what a person
//! typed; the daemon runs PAM's transaction (`authentication`) for the
//! account with the answer in its normal form, counts every failed attempt
//! against that account in the project's password policy's throttle
//! (`atomos-password-policy`, decision 0270), and once the person is
//! authenticated asks systemd to start that person's session unit
//! (`session`). A session's lock screen asks the same daemon whether its
//! own person's password is right, and so does every other service of the
//! machine's through PAM (`verify`): the console's `login` and polkit's
//! helper; nobody else is answered (`caller`). The interface is Varlink,
//! `de.ts13.atomos.Login` (`protocol`).
//!
//! A library beside the program so that the fuzz target reads calls as the
//! daemon does, and a test can serve the daemon on a socket and a bus of
//! its own with a PAM stack of its own. The program is `main.rs`.

#![forbid(unsafe_code)]

use atomos_journal::Priority;

pub mod authentication;
pub mod caller;
pub mod people;
pub mod protocol;
pub mod server;
pub mod session;
pub mod verify;

/// The shared objects the program is linked against, beside the loader:
/// Debian's, by the names decision 0039 gives them -- PAM's library among
/// them (DQ-12), and OpenSSL's, whose SHA-256 the list of compromised
/// passwords is looked up by (decision 0270).
pub const LINKED: [&str; 4] = [
    "libc.so.6",
    "libcrypto.so.3",
    "libgcc_s.so.1",
    "libpam.so.0",
];

/// Says `text` to the journal at `priority`, through the process's
/// journal (decision 0256), from the line that calls it: the one place the
/// daemon writes a line (§5d rule 27).
#[track_caller]
pub fn say(priority: Priority, text: impl std::fmt::Display) {
    atomos_journal::say(priority, &format!("atomos-login: {text}"));
}

/// Says `text` to the journal at `priority` as an instance of the
/// catalogue's `message`, `fields` beside it (decision 0256): an entry a
/// reader finds by its identity, not its words -- an authentication's
/// outcome, which a security receiver takes by it (`atomos_node::security`).
#[track_caller]
pub fn record(
    priority: Priority,
    message: &'static atomos_journal::message::Message,
    fields: &[(atomos_journal::entry::FieldName, &str)],
    text: impl std::fmt::Display,
) {
    let text = format!("atomos-login: {text}");
    atomos_journal::record(
        &atomos_journal::entry::Entry::new(priority, &text)
            .of(message)
            .with(fields),
    );
}

/// [`say()`], the words written as `format!` takes them.
#[macro_export]
macro_rules! say {
    ($priority:expr, $($words:tt)+) => {
        $crate::say($priority, ::std::format_args!($($words)+))
    };
}
