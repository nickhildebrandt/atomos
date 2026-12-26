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
//!   session's owner call.
//! - **The machine's actions** -- power off, restart, suspend -- each
//!   asked of logind by the calls one row of [`Action::calls`] names and by
//!   no other: whether logind lets the person (`CanPowerOff`, `CanReboot`,
//!   `CanSuspend`, its word read as gnome-session main reads it,
//!   [`availability_of`]), and the action itself, interactive
//!   (`PowerOff`, `Reboot`, `Suspend`, each with `true`).
//!
//! **The table is what the session manager's grant is made from.** logind
//! answers these calls for root alone by itself; for any other caller it
//! asks polkit (systemd 257's `logind-dbus.c`, `bus_test_polkit` and
//! `bus_verify_polkit_async`), and where polkit's name has no owner it
//! refuses as `EACCES`: `org.freedesktop.DBus.Error.AccessDenied`,
//! "Permission denied" -- what every non-root caller is answered on an
//! image without polkit's daemon, the panel's journal on the laptop among
//! them. The grant is not made here: it is atomos's own authority's
//! (roadmap M4.125, brief 01-authority item 6, still to be built), which
//! is to make it from [`Action::calls`] -- the polkit actions each row
//! names (`org.freedesktop.login1.power-off`, `.reboot`, `.suspend`, each
//! with its `-multiple-sessions` and `-ignore-inhibit`, which logind checks
//! instead where another user has a session or an inhibitor blocks, as
//! systemd 257's `org.freedesktop.login1.policy` declares them) for
//! `atomos-session-manager.service` alone. That is the least grant only
//! together with the session manager's own check: logind sees the session
//! manager as its caller, so the session manager takes a suspend, a
//! power-off and a restart from the shell's top bar's unit alone
//! ([`crate::caller`], read of the caller's credentials on the session
//! bus) -- else it would pass the grant on to every client of the
//! session's bus. Until then the session manager passes logind's refusal on, and says in
//! the journal which polkit actions logind checks.

use atomos_dbus::availability::ActionAvailability;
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

/// An action on the machine the session manager asks logind for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// The machine powered off.
    PowerOff,
    /// The machine restarted.
    Restart,
    /// The machine suspended.
    Suspend,
}

/// The calls one [`Action`] is asked by, and the polkit actions logind
/// checks for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Calls {
    /// The session manager's own method that says whether it may be
    /// taken, gnome-session's.
    pub asked_as: &'static str,
    /// logind's manager's method that says whether it may be taken.
    pub can: &'static str,
    /// logind's manager's method that takes it, asked with `true`.
    pub act: &'static str,
    /// The polkit actions logind checks a caller other than root for:
    /// the action's own; where another user has a session; and where an
    /// inhibitor blocks it (`logind-dbus.c`'s `method_can_shutdown_or_sleep`
    /// and `verify_shutdown_creds`).
    pub polkit: [&'static str; 3],
    /// What the machine does, as the journal says it: `whether the machine
    /// may <verb>`.
    pub verb: &'static str,
}

impl Action {
    /// Every action, in the table's order.
    pub const ALL: [Self; 3] = [Self::PowerOff, Self::Restart, Self::Suspend];

    /// The table: the calls this action is asked by, and the polkit actions
    /// logind checks for them -- the one place each is named.
    #[must_use]
    pub const fn calls(self) -> Calls {
        match self {
            Self::PowerOff => Calls {
                asked_as: "CanShutdown",
                can: "CanPowerOff",
                act: "PowerOff",
                polkit: [
                    "org.freedesktop.login1.power-off",
                    "org.freedesktop.login1.power-off-multiple-sessions",
                    "org.freedesktop.login1.power-off-ignore-inhibit",
                ],
                verb: "power off",
            },
            Self::Restart => Calls {
                asked_as: "CanReboot",
                can: "CanReboot",
                act: "Reboot",
                polkit: [
                    "org.freedesktop.login1.reboot",
                    "org.freedesktop.login1.reboot-multiple-sessions",
                    "org.freedesktop.login1.reboot-ignore-inhibit",
                ],
                verb: "restart",
            },
            Self::Suspend => Calls {
                asked_as: "CanSuspend",
                can: "CanSuspend",
                act: "Suspend",
                polkit: [
                    "org.freedesktop.login1.suspend",
                    "org.freedesktop.login1.suspend-multiple-sessions",
                    "org.freedesktop.login1.suspend-ignore-inhibit",
                ],
                verb: "suspend",
            },
        }
    }

    /// The action whose session manager's method is `member`, where one
    /// is.
    #[must_use]
    pub fn of_method(member: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|action| action.calls().asked_as == member)
    }

    /// logind's call that says whether it may be taken.
    ///
    /// # Errors
    ///
    /// None in practice: every name in it is fixed.
    pub fn can(self) -> Result<Message, message::Error> {
        call(MANAGER_PATH, MANAGER, self.calls().can, Vec::new())
    }

    /// logind's call that takes it, interactively.
    ///
    /// # Errors
    ///
    /// None in practice: every name in it is fixed.
    pub fn act(self) -> Result<Message, message::Error> {
        call(MANAGER_PATH, MANAGER, self.calls().act, vec![true.into()])
    }
}

/// logind's word `word` for a `Can` method, as gnome-session main reads
/// it (`can_take_action` in `gsm-systemd.c`) into its `ActionAvailability`
/// (atomos-dbus's one definition, which the shell reads too); none for a
/// word it does not know, which it answers as unavailable.
#[must_use]
pub fn availability_of(word: &str) -> Option<ActionAvailability> {
    match word {
        "yes" => Some(ActionAvailability::Available),
        "challenge" | "inhibited" => Some(ActionAvailability::Challenge),
        "inhibitor-blocked" | "challenge-inhibitor-blocked" => Some(ActionAvailability::Blocked),
        "no" | "na" => Some(ActionAvailability::Unavailable),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    //! The table and logind's words, read without a bus.

    use atomos_dbus::availability::ActionAvailability as Availability;
    use atomos_dbus::value::Value;

    use super::{Action, MANAGER, MANAGER_PATH, availability_of};

    /// Verifies: R23.15. Technique: partition. Oracle: specification.
    #[test]
    fn each_word_of_logind_is_read_as_gnome_session_main_reads_it() {
        // Technique: partition over logind's words, each class and a word
        // of none. Oracle: gnome-session main's `can_take_action`
        // (gsm-systemd.c) and `GsmActionAvailability`'s numbers.
        for (word, availability, number) in [
            ("yes", Availability::Available, 3),
            ("challenge", Availability::Challenge, 2),
            ("inhibited", Availability::Challenge, 2),
            ("inhibitor-blocked", Availability::Blocked, 1),
            ("challenge-inhibitor-blocked", Availability::Blocked, 1),
            ("no", Availability::Unavailable, 0),
            ("na", Availability::Unavailable, 0),
        ] {
            assert_eq!(availability_of(word), Some(availability), "{word}");
            assert_eq!(availability.number(), number, "{word}");
        }
        assert_eq!(availability_of("maybe"), None);
        assert_eq!(availability_of(""), None);
    }

    /// Verifies: R23.15. Technique: decision-table. Oracle: specification.
    #[test]
    fn each_action_is_asked_by_its_row_s_calls_and_named_by_its_method() {
        // Technique: decision table, one row an action. Oracle: systemd
        // 257's logind-dbus.c (the methods and the polkit actions each
        // checks) and org.freedesktop.login1.policy, and gnome-session
        // main's org.gnome.SessionManager.xml.
        for (action, asked_as, can, act, polkit) in [
            (
                Action::PowerOff,
                "CanShutdown",
                "CanPowerOff",
                "PowerOff",
                "power-off",
            ),
            (
                Action::Restart,
                "CanReboot",
                "CanReboot",
                "Reboot",
                "reboot",
            ),
            (
                Action::Suspend,
                "CanSuspend",
                "CanSuspend",
                "Suspend",
                "suspend",
            ),
        ] {
            let calls = action.calls();
            assert_eq!((calls.asked_as, calls.can, calls.act), (asked_as, can, act));
            assert_eq!(
                calls.polkit,
                [
                    format!("org.freedesktop.login1.{polkit}"),
                    format!("org.freedesktop.login1.{polkit}-multiple-sessions"),
                    format!("org.freedesktop.login1.{polkit}-ignore-inhibit"),
                ]
            );
            assert_eq!(Action::of_method(asked_as), Some(action));
            let asked = action.can().expect("a call");
            assert_eq!(asked.member().map(|name| -> &str { name }), Some(can));
            assert_eq!(
                asked.path().map(|path| -> &str { path }),
                Some(MANAGER_PATH)
            );
            assert_eq!(
                asked.interface().map(|name| -> &str { name }),
                Some(MANAGER)
            );
            assert_eq!(asked.body().expect("a body"), []);
            let taken = action.act().expect("a call");
            assert_eq!(taken.member().map(|name| -> &str { name }), Some(act));
            assert_eq!(taken.body().expect("a body"), [Value::Boolean(true)]);
        }
        assert_eq!(Action::of_method("Shutdown"), None);
    }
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
