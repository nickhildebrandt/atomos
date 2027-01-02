// SPDX-License-Identifier: Apache-2.0

//! What the notification daemon and those who notify and show
//! notifications speak on the session bus, each interface described once
//! ([`atomos_dbus::description`]): the daemon serves them from these
//! descriptions, and every program of atomos's that notifies, and the
//! shell that shows the notifications, calls them by them, never by a
//! copy of their names (CONTRIBUTING §5d rule 4).
//!
//! - [`freedesktop`]: the Desktop Notifications Specification's
//!   `org.freedesktop.Notifications`, which every program notifies by --
//!   a notification's call and its hints written and read once
//!   ([`freedesktop::Notify`]);
//! - [`gtk`]: GLib's `org.gtk.Notifications`, which `GNotification`
//!   sends;
//! - [`shell`]: the daemon's own `de.ts13.atomos.Notifications1`, which
//!   the shell's UI reads the notifications and Do Not Disturb by, and
//!   [`shell::SHELL`], the name whose owner alone it answers.
//!
//! ```
//! use atomos_notifications_interface::freedesktop::{Hints, Notify, Urgency};
//!
//! let notice = Notify {
//!     app_name: "Power".to_owned(),
//!     summary: "Low Battery".to_owned(),
//!     hints: Hints {
//!         urgency: Some(Urgency::Normal),
//!         transient: true,
//!         ..Hints::default()
//!     },
//!     ..Notify::default()
//! };
//! let call = notice.call()?;
//! // The daemon reads the call as it was made.
//! assert_eq!(Notify::read(call.body()?), Ok(notice));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod freedesktop;
pub mod gtk;
pub mod shell;

use atomos_dbus::message::Unreturned;

/// Why an answer or a signal, or a value in it, is not what the interface
/// says.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// The answer is a refusal, no answer, or not of its signature.
    #[error(transparent)]
    Answer(#[from] Unreturned),
    /// The signal or the value is not of the signature its description
    /// gives it.
    #[error("the value is not of the signature ({0})")]
    Value(&'static str),
}
