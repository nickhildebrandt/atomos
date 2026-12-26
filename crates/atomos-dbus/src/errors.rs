// SPDX-License-Identifier: Apache-2.0

//! The D-Bus Specification's errors a caller tells apart, and whose word
//! each is: one reading for every program that passes a call's error on or
//! shows it -- the session manager, which answers for logind, and the
//! shell, which shows why an entry of its power menu cannot be chosen
//! (roadmap M22.377) -- so that the two never read a name differently.
//!
//! **Whose word.** An error answered to a call is the bus's own where the
//! call reached nobody who answered it: no owner of its destination
//! (`ServiceUnknown`, `NameHasNoOwner`), its callee gone before it
//! answered (`NoReply`), the connection gone (`Disconnected`), or its time
//! spent (`Timeout`, `TimedOut`) -- and where no name came at all, as a
//! transport's failure names none. Every other error is the callee's: it
//! serves no such method, interface or object (`UnknownMethod`,
//! `UnknownInterface`, `UnknownObject`), it refuses the caller
//! (`AccessDenied`), or it failed in a way of its own.

use crate::connection::{NAME_HAS_NO_OWNER, NO_REPLY, SERVICE_UNKNOWN};

/// The callee refuses the caller.
pub const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

/// The connection is gone.
pub const DISCONNECTED: &str = "org.freedesktop.DBus.Error.Disconnected";

/// The call's time was spent (libdbus's word).
pub const TIMEOUT: &str = "org.freedesktop.DBus.Error.Timeout";

/// The call's time was spent (GDBus's word).
pub const TIMED_OUT: &str = "org.freedesktop.DBus.Error.TimedOut";

/// The callee serves no such method.
pub const UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";

/// The callee serves no such interface.
pub const UNKNOWN_INTERFACE: &str = "org.freedesktop.DBus.Error.UnknownInterface";

/// The callee serves no such object.
pub const UNKNOWN_OBJECT: &str = "org.freedesktop.DBus.Error.UnknownObject";

/// The errors by which the bus answers for a callee the call never
/// reached, or that never answered.
pub const UNDELIVERED: [&str; 6] = [
    SERVICE_UNKNOWN,
    NAME_HAS_NO_OWNER,
    NO_REPLY,
    DISCONNECTED,
    TIMEOUT,
    TIMED_OUT,
];

/// The errors by which a callee says it serves nothing of the call.
pub const UNSERVED: [&str; 3] = [UNKNOWN_METHOD, UNKNOWN_INTERFACE, UNKNOWN_OBJECT];

/// Whose word an error a call was answered with is, and what it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Word {
    /// The bus's, or no word at all: the call reached nobody who answered
    /// it ([`UNDELIVERED`], or no name).
    Undelivered,
    /// The callee's: it serves no such method, interface or object
    /// ([`UNSERVED`]).
    Unserved,
    /// The callee's: it refuses the caller ([`ACCESS_DENIED`]).
    Refused,
    /// The callee's own error, of any other name.
    Failed,
}

impl Word {
    /// Whose word the error named `name` is; an empty name, which no error
    /// the bus or a callee answers carries, is no word.
    #[must_use]
    pub fn of(name: &str) -> Self {
        if name.is_empty() || UNDELIVERED.contains(&name) {
            Self::Undelivered
        } else if UNSERVED.contains(&name) {
            Self::Unserved
        } else if name == ACCESS_DENIED {
            Self::Refused
        } else {
            Self::Failed
        }
    }

    /// Whether it is the callee's own word -- served, refused or failed --,
    /// which a program answering for the callee passes on as it is.
    #[must_use]
    pub const fn callee_s(self) -> bool {
        !matches!(self, Self::Undelivered | Self::Unserved)
    }
}

#[cfg(test)]
mod tests {
    //! Requirement: one reading of the Specification's errors (roadmap
    //! M22.377). Technique: equivalence partitioning of the names, each
    //! class by every name of it and by one name of none. Oracle: the D-Bus
    //! Specification's error names and libdbus's and GDBus's words for a
    //! spent time.

    use super::{UNDELIVERED, UNSERVED, Word};

    #[test]
    fn each_error_is_read_as_whose_word_it_is() {
        for name in UNDELIVERED.into_iter().chain([""]) {
            assert_eq!(Word::of(name), Word::Undelivered, "{name}");
            assert!(!Word::of(name).callee_s(), "{name}");
        }
        for name in UNSERVED {
            assert_eq!(Word::of(name), Word::Unserved, "{name}");
            assert!(!Word::of(name).callee_s(), "{name}");
        }
        assert_eq!(
            Word::of("org.freedesktop.DBus.Error.AccessDenied"),
            Word::Refused
        );
        assert!(Word::Refused.callee_s());
        for name in [
            "org.gnome.SessionManager.GeneralError",
            "org.freedesktop.DBus.Error.Failed",
            "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired",
        ] {
            assert_eq!(Word::of(name), Word::Failed, "{name}");
            assert!(Word::of(name).callee_s(), "{name}");
        }
        // Spelled out once more, from the Specification, so that a name
        // dropped from a list is seen.
        assert_eq!(
            UNDELIVERED.map(|name| name.rsplit('.').next().unwrap_or_default()),
            [
                "ServiceUnknown",
                "NameHasNoOwner",
                "NoReply",
                "Disconnected",
                "Timeout",
                "TimedOut"
            ]
        );
    }
}
