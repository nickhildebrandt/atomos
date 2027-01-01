// SPDX-License-Identifier: MIT OR Apache-2.0

//! An error said: whole, as one line, each cause under it once (§5d rule
//! 39) -- the one way an error becomes text, for a program's last word, a
//! line for the journal, a refusal in a report, a test's failure.
//!
//! ## An error made
//!
//! Every error type of the workspace is declared in [`error!`], which
//! writes its `Display`, its `Error` and its `From` from the declaration
//! (§5d rule 22, decision 0455); the command line's error, with what was
//! being done said over it, is [`Error`], and [`Context`] says it.
//!
//! ## Why it is a crate of its own
//!
//! Every crate says its errors this way, and the CI's driver among them;
//! the driver must build while a product crate does not (decision 0059), so
//! the function is in a leaf that depends on nothing (decision 0200). Every
//! caller names it here, as `atomos_error::said`: a crate does not hand on
//! another workspace crate's item (§5d rule 11).
//!
//! ## On whose side a fault lies
//!
//! An error of one connection served -- a call refused, a message that is
//! none, a peer gone -- is the peer's, or the program's own; which one
//! decides how a program started for that one connection ends: an
//! instance systemd starts for each connection (`Accept=yes`) fails its
//! unit only for a fault of its own, never for what any peer may send it
//! ([`Side`], [`Sided`]; the exit and the line's priority are
//! `atomos_journal::per_connection`'s). It is here, beside [`said`], so
//! that every crate whose error a connection's end is -- a protocol's
//! reader beneath the journal's crate too -- says it of its own type.

#![forbid(unsafe_code)]

mod context;
mod made;

pub use context::{Context, Error};
#[doc(hidden)]
pub use made::{Beneath, Boxed, Cause, Held, Optional, OptionalBox, Present};

/// The four ways a field is returned as an error's `source()`, brought
/// into scope together by the code [`error!`] writes: a glob of them is
/// used whenever one of them is. Public because [`error!`] expands to it
/// in its caller's crate.
#[doc(hidden)]
pub mod sources {
    pub use crate::made::{Boxed as _, Optional as _, OptionalBox as _, Present as _};
}

/// On whose side the fault behind an error of a connection lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The other end's: what it asked or sent -- a call refused or not
    /// known, a message that is none -- or that it went, or stayed silent
    /// past the time it had. Any peer may cause it at will, so it is
    /// answered and said, and is no fault of the program's.
    Peer,
    /// The program's own, or its machine's: a step of its own the kernel
    /// refused, a table it could not read, a stream it could not take.
    Own,
}

impl Side {
    /// The side of `error`, a stream's failure: the peer's where the other
    /// end ended the connection under the program -- reset or broken
    /// (`ECONNRESET`, `EPIPE`), ended in the middle of what was read -- or
    /// was not there to be connected to or dropped it (`ECONNREFUSED`,
    /// `ECONNABORTED`), or a connection's own timer gave up on it
    /// (`ETIMEDOUT`); the program's own otherwise. A wait a program bounds
    /// itself is no stream's failure: its error says the peer's silence by
    /// its own variant. A network's refusals -- a host or a network not
    /// reached -- are no stream's of a local socket, and are decided where
    /// a program served over the network goes over to this.
    #[must_use]
    pub fn of_stream(error: &std::io::Error) -> Self {
        use std::io::ErrorKind;
        match error.kind() {
            ErrorKind::BrokenPipe
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionRefused
            | ErrorKind::UnexpectedEof
            | ErrorKind::TimedOut => Self::Peer,
            _ => Self::Own,
        }
    }
}

/// An error that says on whose side its fault lies, by its type: each
/// variant decided where it is declared, never by its text.
pub trait Sided: std::error::Error {
    /// On whose side.
    fn side(&self) -> Side;
}

/// An error and every cause under it, as one line: for the places an error
/// stops being an error and becomes text -- a line for the journal, a
/// sandbox's refusal, a cache's complaint in the build report, a program's
/// last word, a test's failure. An error says its cause once, and in
/// `source()` when the cause is an error (§6), so its own message alone
/// leaves out why; this is the one way an error is shown whole (§5d rule
/// 39).
///
/// Each cause is said once. A layer of another crate's that writes its
/// source into its own message and returns it as `source()` too -- which
/// §6 forbids atomos's own -- would say it twice: a cause whose whole text
/// the layer directly above it holds is passed over, and the walk goes on
/// beneath it. Only that layer is asked: a short cause -- "gone", "timed
/// out" -- that a message further up happens to contain is still said.
#[must_use]
pub fn said(error: &dyn std::error::Error) -> String {
    said_by(error, ToString::to_string)
}

/// `error` with every cause under it, each said by `text` -- its message,
/// or what a caller says in its place: `atomos_journal::foreign::said` says
/// an error of GLib's by its code's name, never its message (CONTRIBUTING
/// §12d) -- and
/// joined as [`said`] joins them, each cause said once: the one walk down
/// a chain, which [`said`] takes with each error's message.
#[must_use]
pub fn said_by<'e>(
    error: &(dyn std::error::Error + 'e),
    text: impl Fn(&(dyn std::error::Error + 'e)) -> String,
) -> String {
    let mut line = text(error);
    let mut above = line.clone();
    let mut cause = error.source();
    while let Some(next) = cause {
        let said = text(next);
        if !above.contains(&said) {
            line.push_str(": ");
            line.push_str(&said);
        }
        above = said;
        cause = next.source();
    }
    line
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;

    use super::{Side, said, said_by};

    /// Verifies: REQ-SEC-250. Technique: partition -- a chain said by each
    /// error's message, and by a word of the caller's in place of one
    /// error's. Oracle: [`said`]'s rule, one walk: the caller's word stands
    /// where the error stood, and a cause its parent's text holds is said
    /// once.
    #[test]
    fn a_chain_is_said_by_the_caller_s_words_for_each_error() {
        atomos_error::error! {
            #[error("the file could not be read")]
            #[derive(Debug)]
            struct Unread(#[source] std::io::Error);
        }
        let error = Unread(std::io::Error::other("/home/ada/quillwort.txt is gone"));
        let withheld = |cause: &(dyn std::error::Error + 'static)| {
            if cause.is::<std::io::Error>() {
                "an error of the system's".to_owned()
            } else {
                cause.to_string()
            }
        };
        assert_eq!(
            said_by(&error, withheld),
            "the file could not be read: an error of the system's"
        );
        assert_eq!(said_by(&error, ToString::to_string), said(&error));
        // The caller's word repeated beneath: said once, as a message is.
        assert_eq!(said_by(&error, |_| "lost".to_owned()), "lost");
    }

    #[test]
    fn a_stream_the_other_end_ended_or_left_silent_is_the_peer_s_fault() {
        for kind in [
            ErrorKind::BrokenPipe,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionRefused,
            ErrorKind::UnexpectedEof,
            ErrorKind::TimedOut,
        ] {
            assert_eq!(
                Side::of_stream(&std::io::Error::from(kind)),
                Side::Peer,
                "{kind:?}"
            );
        }
        // EPIPE and ECONNRESET, as the kernel numbers them.
        for errno in [32, 104] {
            assert_eq!(
                Side::of_stream(&std::io::Error::from_raw_os_error(errno)),
                Side::Peer,
                "{errno}"
            );
        }
    }

    #[test]
    fn a_stream_the_program_could_not_use_is_its_own_fault() {
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::OutOfMemory,
            ErrorKind::InvalidInput,
            ErrorKind::NotFound,
            ErrorKind::Other,
        ] {
            assert_eq!(
                Side::of_stream(&std::io::Error::from(kind)),
                Side::Own,
                "{kind:?}"
            );
        }
        // EBADF and ENOTSOCK: no connection to take.
        for errno in [9, 88] {
            assert_eq!(
                Side::of_stream(&std::io::Error::from_raw_os_error(errno)),
                Side::Own,
                "{errno}"
            );
        }
    }

    crate::error! {
        #[error("the vault does not open")]
        #[derive(Debug)]
        struct Refused(#[source] std::io::Error);
    }

    crate::error! {
        #[error("the keyring stopped")]
        #[derive(Debug)]
        struct Stopped(#[source] Refused);
    }

    /// A layer as another crate may write one: its source in its message,
    /// and returned as `source()` too -- by hand, as §6 lets no error of
    /// atomos's own be written, and as `error!` writes none.
    #[derive(Debug)]
    struct Repeating(Refused);

    impl std::fmt::Display for Repeating {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "the store failed: {}", self.0)
        }
    }

    impl std::error::Error for Repeating {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    crate::error! {
        #[error("the build stopped")]
        #[derive(Debug)]
        struct Halted(#[source] Repeating);
    }

    #[test]
    fn a_failure_is_said_with_each_cause_under_it_once() {
        let failure = Stopped(Refused(std::io::Error::other("the disk is gone")));
        assert_eq!(
            said(&failure),
            "the keyring stopped: the vault does not open: the disk is gone"
        );
        assert_eq!(said(&std::io::Error::other("alone")), "alone");
    }

    #[test]
    fn a_cause_a_message_already_says_is_not_said_again() {
        let failure = Halted(Repeating(Refused(std::io::Error::other(
            "the disk is gone",
        ))));
        assert_eq!(
            said(&failure),
            "the build stopped: the store failed: the vault does not open: the disk is gone"
        );
    }

    crate::error! {
        /// A layer that names where it failed, its path ending in a word its
        /// cause's message is.
        #[error("the cache at /var/cache/gone")]
        #[derive(Debug)]
        struct Placed(#[source] Refused);
    }

    #[test]
    fn a_cause_a_layer_further_up_happens_to_contain_is_still_said() {
        let failure = Placed(Refused(std::io::Error::other("gone")));
        assert_eq!(
            said(&failure),
            "the cache at /var/cache/gone: the vault does not open: gone"
        );
    }

    #[test]
    fn an_operating_system_error_is_said_with_its_number() {
        let full = Refused(std::io::Error::from_raw_os_error(28));
        assert_eq!(
            said(&full),
            "the vault does not open: No space left on device (os error 28)"
        );
    }
}
