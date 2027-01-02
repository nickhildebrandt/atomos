// SPDX-License-Identifier: GPL-3.0-or-later

//! `de.ts13.atomos.Compositor.Lock` (D-20261230-1224-2, the coordinator's
//! ruling r144-2): whether the session is locked, as the compositor's own
//! lock state says -- the one producer of "locked" for every reader of
//! atomos.
//!
//! logind's `LockedHint` is an output only: systemd lets the session's
//! owner set it without polkit, so any process of the person could say the
//! screen unlocked while it is locked, or locked while it is not. Nothing
//! of atomos reads it; a reader asks this interface instead.
//!
//! - `Locked() -> (b locked)`: whether the session is locked now. Answered
//!   to anybody on the session's bus: the person's own lock state is no
//!   secret of the person's, and it names nothing on the screen.
//! - the signal `Changed(b locked)`: sent at every change of it, and once
//!   when the interfaces are first served, so that a reader that asked
//!   before then hears where it stands.
//!
//! **The reader judges the holder, not the interface.** Any process of the
//! person can own a name on the person's bus. A reader therefore takes the
//! answer and the signal only of the unique name that holds
//! `de.ts13.atomos.Compositor` and whose process -- its pidfd, the bus's
//! `GetConnectionCredentials` -- is the leader of the person's desktop
//! session (`atomos_peer::Rule::Session` of the desktop's kind with
//! `Role::Leader`, as the login daemon judges the compositor): the system
//! unit's main process that opened the session, which no process of the
//! person can be. Never `Role::Member` (the compositor's children are
//! members), the person's own service manager's units, or the uid.

use atomos_dbus::message::{self, Message};
use atomos_namespace::ReverseDomainName;

/// The interface's name.
pub const INTERFACE: ReverseDomainName = atomos_namespace::name!("Compositor", "Lock");

/// The method that says whether the session is locked.
pub const LOCKED: &str = "Locked";

/// The signal sent at each change of the lock.
pub const CHANGED: &str = "Changed";

atomos_error::error! {
    /// Why a call is not one of the interface's.
    #[derive(Debug)]
    pub enum Error {
        /// The interface has no such method.
        #[error("the interface {INTERFACE} has no method {0}")]
        UnknownMethod(String),
        /// The method was given arguments; it takes none.
        #[error("{LOCKED} takes no arguments, not ({0})")]
        InvalidArgs(String),
    }
}

/// The answer to a call of `member` with `signature` while the session is
/// `locked`.
///
/// # Errors
///
/// [`Error`] where the call is no call of [`LOCKED`] without arguments;
/// the message's own error where the answer cannot be made, wrapped by the
/// caller.
pub fn answer(
    call: &Message,
    member: &str,
    signature: &str,
    locked: bool,
) -> Result<Result<Message, message::Error>, Error> {
    if member != LOCKED {
        return Err(Error::UnknownMethod(member.to_owned()));
    }
    if !signature.is_empty() {
        return Err(Error::InvalidArgs(signature.to_owned()));
    }
    Ok(Message::method_return(call).and_then(|answer| answer.with_body(vec![locked.into()])))
}

/// The signal that the session is now `locked`, or not, at `path`.
///
/// # Errors
///
/// The message's own error where it cannot be made.
pub fn changed(path: &str, locked: bool) -> Result<Message, message::Error> {
    Message::signal(path, INTERFACE, CHANGED)?.with_body(vec![locked.into()])
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use atomos_dbus::message::Kind;
    use atomos_dbus::value::Value;

    use super::{CHANGED, Error, INTERFACE, LOCKED, Message, answer, changed};

    const PATH: &str = "/de/ts13/atomos/Compositor";

    /// A call of `member`, as the bus hands it over: sent, with its serial.
    fn call(member: &str) -> Message {
        let call = Message::method_call(PATH, member)
            .and_then(|call| call.with_sender(":1.9"))
            .expect("a call");
        Message::read(&call.encode(NonZeroU32::MIN).expect("encoded")).expect("read")
    }

    /// Verifies: REQ-LOGIN-190. Technique: partition (locked, unlocked;
    /// the method, another, arguments given). Oracle: the interface's
    /// description in the module's documentation.
    ///
    /// Breaker: an answer of a fixed `false` fails the locked case.
    #[test]
    fn locked_answers_the_lock_as_it_is_and_nothing_else_is_a_method() {
        for locked in [true, false] {
            let answer = answer(&call(LOCKED), LOCKED, "", locked)
                .expect("a method")
                .expect("an answer");
            assert_eq!(answer.kind(), Kind::MethodReturn);
            assert_eq!(answer.body().expect("a body"), &[Value::from(locked)][..]);
        }
        assert!(matches!(
            answer(&call("Unlock"), "Unlock", "", true),
            Err(Error::UnknownMethod(member)) if member == "Unlock"
        ));
        assert!(matches!(
            answer(&call(LOCKED), LOCKED, "b", true),
            Err(Error::InvalidArgs(given)) if given == "b"
        ));
    }

    /// Verifies: REQ-LOGIN-190. Technique: partition (locked, unlocked).
    /// Oracle: the interface's description.
    ///
    /// Breaker: a signal of the screenshot's interface fails the name.
    #[test]
    fn the_change_is_a_signal_of_the_interface_carrying_the_lock() {
        for locked in [true, false] {
            let signal = changed(PATH, locked).expect("a signal");
            assert_eq!(signal.kind(), Kind::Signal);
            assert_eq!(
                signal.interface().map(ToString::to_string).as_deref(),
                Some(INTERFACE.word())
            );
            assert_eq!(
                signal.member().map(ToString::to_string).as_deref(),
                Some(CHANGED)
            );
            assert_eq!(
                signal.path().map(ToString::to_string).as_deref(),
                Some(PATH)
            );
            assert_eq!(signal.body().expect("a body"), &[Value::from(locked)][..]);
        }
    }
}
