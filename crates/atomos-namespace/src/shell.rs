// SPDX-License-Identifier: Apache-2.0

//! The desktop shell's own name on the session bus, and the contract of
//! the end-session dialog it serves the session manager under that name:
//! stated once, in this crate every one of them links, for the shell that
//! owns them and each service that asks or answers it alone -- the
//! notification daemon answers the name's owner alone, the session manager
//! asks it the dialog -- so that no service links the shell's own crates
//! for two names (decision 0319).
//!
//! The dialog's contract is the interface's description as the shell's
//! peers speak it: its name, its object, its method `Open` with its
//! signature ([`OPEN_SIGNATURE`]: the end's kind, a timestamp, the seconds
//! to stay open, the objects of the inhibitors listed), its method
//! `Close`, and the signals that answer it -- a confirmed end of each kind,
//! or the session kept ([`CANCELLED`], [`CLOSED`]).

use crate::{ReverseDomainName, Standard};

/// The name the shell owns on the session bus, its application
/// identifier.
pub const NAME: ReverseDomainName = crate::name!("DesktopShell");

/// The end-session dialog's interface.
pub const END_SESSION_DIALOG: ReverseDomainName =
    ReverseDomainName::standard(Standard::Gnome, "org.gnome.SessionManager.EndSessionDialog");

/// The end-session dialog's object.
pub const END_SESSION_DIALOG_PATH: &str = "/org/gnome/SessionManager/EndSessionDialog";

/// The method that opens the dialog.
pub const OPEN: &str = "Open";

/// [`OPEN`]'s signature: `u` the end's kind, `u` a timestamp, `u` the
/// seconds to stay open, `ao` the inhibitors' objects.
pub const OPEN_SIGNATURE: &str = "uuuao";

/// The method that closes the dialog unanswered.
pub const CLOSE: &str = "Close";

/// The signal of a logout confirmed.
pub const CONFIRMED_LOGOUT: &str = "ConfirmedLogout";

/// The signal of a power-off confirmed.
pub const CONFIRMED_SHUTDOWN: &str = "ConfirmedShutdown";

/// The signal of a restart confirmed.
pub const CONFIRMED_REBOOT: &str = "ConfirmedReboot";

/// The signal of the person's cancelling.
pub const CANCELLED: &str = "Canceled";

/// The signal of the dialog closed.
pub const CLOSED: &str = "Closed";

#[cfg(test)]
mod tests {
    use super::{
        CANCELLED, CLOSE, CLOSED, CONFIRMED_LOGOUT, CONFIRMED_REBOOT, CONFIRMED_SHUTDOWN,
        END_SESSION_DIALOG, END_SESSION_DIALOG_PATH, NAME, OPEN, OPEN_SIGNATURE,
    };

    /// Verifies: R21.6, REQ-NAMESPACE-1. Technique: specification (the
    /// names as the bus and the dialog's peers spell them). Oracle:
    /// specification (decision 0319's namespace; the interface description
    /// of `org.gnome.SessionManager.EndSessionDialog`).
    #[test]
    fn the_shell_s_names_are_its_own_and_the_dialog_s_contract() {
        assert_eq!(NAME.word(), "de.ts13.atomos.DesktopShell");
        assert_eq!(
            END_SESSION_DIALOG.word(),
            "org.gnome.SessionManager.EndSessionDialog"
        );
        assert_eq!(
            END_SESSION_DIALOG_PATH,
            "/org/gnome/SessionManager/EndSessionDialog"
        );
        assert_eq!((OPEN, OPEN_SIGNATURE, CLOSE), ("Open", "uuuao", "Close"));
        assert_eq!(
            [
                CONFIRMED_LOGOUT,
                CONFIRMED_SHUTDOWN,
                CONFIRMED_REBOOT,
                CANCELLED,
                CLOSED
            ],
            [
                "ConfirmedLogout",
                "ConfirmedShutdown",
                "ConfirmedReboot",
                "Canceled",
                "Closed"
            ]
        );
    }
}
