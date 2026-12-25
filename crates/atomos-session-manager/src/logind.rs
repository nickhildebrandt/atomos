// SPDX-License-Identifier: Apache-2.0

//! What the session manager asks of logind on the system bus, and what it
//! reads of its answers: messages made and read, no connection of their
//! own.
//!
//! - **An inhibition forwarded** is the manager's `Inhibit` in `block` mode
//!   (decision 0209: a `delay` buys seconds, and a write half done after a
//!   suspend of hours is what the owner asked to prevent), one for each
//!   inhibition the session holds, named by the app that asked and in its
//!   words: so `systemd-inhibit --list` says who holds the machine and why,
//!   and the settings daemon, which honours logind's block inhibitors
//!   (decision 0215), holds its idle and its suspend off for an app's
//!   inhibition by the one input it already reads. logind answers with a
//!   descriptor; the inhibitor holds while it is open.
//! - **The person's graphical session** is logind's `Display` property of
//!   the person's user, as gnome-settings-daemon and atomos-settingsd find
//!   it: the service runs outside the session's scope, so `GetSessionByPID`
//!   of its own process names none.
//! - **The ends**: the session's `Terminate`, which logind lets the
//!   session's owner call, and the manager's `PowerOff` and `Reboot`,
//!   interactive, and `CanPowerOff` and `CanReboot`, which say whether
//!   polkit would let the person.

use atomos_dbus::message::{self, Message};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, Standard};

/// logind's name on the system bus.
pub const LOGIND: &str = "org.freedesktop.login1";

/// logind's manager.
pub const MANAGER_PATH: &str = "/org/freedesktop/login1";

/// The manager's interface.
pub const MANAGER: ReverseDomainName = freedesktop("org.freedesktop.login1.Manager");

/// A user's interface.
pub const USER: ReverseDomainName = freedesktop("org.freedesktop.login1.User");

/// A session's interface.
pub const SESSION: ReverseDomainName = freedesktop("org.freedesktop.login1.Session");

/// `name`, one of freedesktop.org's: an interface of logind's.
const fn freedesktop(name: &'static str) -> ReverseDomainName {
    ReverseDomainName::standard(Standard::FreeDesktop, name)
}

/// The path logind names where there is no session.
const NO_SESSION: &str = "/";

/// A call of `member` of `interface` on logind's object at `path`, with
/// `body`.
fn call(
    path: &str,
    interface: ReverseDomainName,
    member: &str,

    body: Vec<Value>,
) -> Result<Message, message::Error> {
    Message::method_call(path, member)?
        .with_interface(interface)?
        .with_destination(LOGIND)?
        .with_body(body)
}

/// The manager's `Inhibit` of `what` in `block` mode, held for `who` and
/// saying `why`.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn inhibit(what: &str, who: &str, why: &str) -> Result<Message, message::Error> {
    call(
        MANAGER_PATH,
        MANAGER,
        "Inhibit",
        vec![what.into(), who.into(), why.into(), "block".into()],
    )
}

/// The manager's `GetUser` of the person `uid`.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn user(uid: u32) -> Result<Message, message::Error> {
    call(MANAGER_PATH, MANAGER, "GetUser", vec![uid.into()])
}

/// The path of the person's graphical session, out of the `Display`
/// property's value, `(so)`: `None` where the person has none.
#[must_use]
pub fn display(value: &Value) -> Option<String> {
    let path = value.fields()?.get(1)?.object_path()?;
    let path: &str = path;
    (path != NO_SESSION).then(|| path.to_owned())
}

/// The session's `Terminate`, of the session at `session`.
///
/// # Errors
///
/// [`message::Error`] where `session` breaks a path's grammar.
pub fn terminate(session: &str) -> Result<Message, message::Error> {
    call(session, SESSION, "Terminate", Vec::new())
}

/// The manager's call that restarts the machine where `restart`, or powers
/// it off, asked interactively.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn machine_end(restart: bool) -> Result<Message, message::Error> {
    let member = if restart { "Reboot" } else { "PowerOff" };
    call(MANAGER_PATH, MANAGER, member, vec![true.into()])
}

/// The manager's call that says whether the machine may be restarted
/// where `restart`, or powered off: `CanReboot` or `CanPowerOff`.
///
/// # Errors
///
/// None in practice: every name in it is fixed.
pub fn can(restart: bool) -> Result<Message, message::Error> {
    let member = if restart { "CanReboot" } else { "CanPowerOff" };
    call(MANAGER_PATH, MANAGER, member, Vec::new())
}

/// Whether logind's answer `word` to `CanPowerOff` or `CanReboot` lets
/// the person: `yes`, or `challenge`, where polkit asks for a password
/// first -- as gnome-session reads it.
#[must_use]
pub fn allowed(word: &str) -> bool {
    matches!(word, "yes" | "challenge")
}

#[cfg(test)]
mod tests {
    //! The interfaces of logind's the session calls, each made at run time
    //! as the constants are made at compile time, where no test reaches
    //! the making.

    use atomos_namespace::{ReverseDomainName, Standard};

    use super::{MANAGER, SESSION, USER, freedesktop};

    /// Verifies: REQ-NAMESPACE-11. Technique: partition (each of logind's
    /// interfaces the session names). Oracle: specification, logind's
    /// `org.freedesktop.login1(5)`.
    #[test]
    fn logind_s_interfaces_are_freedesktop_s_names_as_logind_gives_them() {
        for (made, name) in [
            (MANAGER, "org.freedesktop.login1.Manager"),
            (USER, "org.freedesktop.login1.User"),
            (SESSION, "org.freedesktop.login1.Session"),
        ] {
            let named = freedesktop(name);
            assert_eq!(named, made);
            assert_eq!(named.word(), name);
            assert_eq!(
                named,
                ReverseDomainName::standard(Standard::FreeDesktop, name)
            );
        }
    }
}
