// SPDX-License-Identifier: Apache-2.0

//! Who asks the portal: the app a caller is, told by the bus and the
//! kernel, never by the caller (decision 0227).
//!
//! **How.** The bus says who sent a message by its unique name, and asked
//! (`GetConnectionCredentials`) it hands over the sender's user and a pidfd
//! of its process (`ProcessFD`, which `dbus-daemon` 1.16 and atomos's own
//! broker give): a descriptor that names that process whatever reuses its
//! number. `atomos-peer` reads the unit the process runs in of the person's
//! own manager, and checks the process is still there
//! ([`atomos_peer::unit::whereabouts`]). A process of an app runs in a unit
//! of the app's in `app.slice`, named by systemd's convention -- its own
//! service, `app-<id>.service` (decision 0239, roadmap M22.3), or an
//! instance or a scope of the app's ([`unit::Placement::app`]): that is
//! [`Principal::App`], the app `<id>`. Anything else in the apps' slice,
//! and an app's unit anywhere else, is refused
//! ([`atomos_peer::unit::Unidentified::NoPrincipal`]): it fails closed,
//! never the host. Every other process of the person -- a terminal's, a
//! unit of the session's -- is [`Principal::Host`], unconfined and able to
//! do all the person may.
//!
//! **Why no `.flatpak-info`, no number and no registration.** xdg-desktop-
//! portal identifies a confined app by the file Flatpak lays into its
//! sandbox, read through `/proc/<pid>/root` -- a file another sandbox
//! than Flatpak's would have to impersonate -- and lets an unconfined
//! program name itself (`org.freedesktop.host.portal.Registry`), which
//! the portal does not serve. A process number alone may be another's by
//! the time it is read, and a bus that hands over no pidfd is refused
//! rather than trusted by its number.
//!
//! **What it holds** (decision 0216): within one user the group is a
//! hurdle, not a boundary. A process in an app's unit is held to what the
//! app may: a confined app cannot leave its group, and an unconfined
//! process that moves itself into one only restricts itself. Being
//! [`Principal::Host`] grants nothing a process of the person's could not do
//! anyway.

use std::path::Path;

use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_peer::unit::{self, Principal};

/// Why a caller could not be told.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bus did not answer who the sender is.
    #[error("the bus did not say who {sender} is")]
    Unanswered {
        /// The sender's unique name.
        sender: String,
        /// Why.
        #[source]
        source: atomos_dbus::connection::Error,
    },
    /// The sender is not identified as the person's: another user, a
    /// process whose place cannot be read, or one where apps run that is
    /// no app ([`unit::Unidentified`]).
    #[error("{sender} could not be told")]
    Unidentified {
        /// The sender's unique name.
        sender: String,
        /// Why.
        #[source]
        source: unit::Unidentified,
    },
}

/// A caller: the connection a call came on, by the unique name the bus
/// gave it, and the app that connection was told as. A request or a
/// session is its caller's ([`crate::handle`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The connection's unique name.
    pub name: String,
    /// The app.
    pub app: Principal,
}

/// Who sent `call`, asked of the bus on `connection` within `within`: a
/// process of user `uid`'s, its files under `processes`, told by
/// [`unit::whereabouts`] and read as the app it is asked for only this
/// time ([`unit::Whereabouts::principal`]).
///
/// # Errors
///
/// [`Error::Unanswered`] where the bus does not say who sent it, and
/// [`Error::Unidentified`] where the sender is another user, where it runs
/// cannot be read, or it runs as no app where apps run.
pub fn of(
    connection: &mut Connection,
    call: &Message,
    uid: u32,
    processes: &Path,
    within: std::time::Duration,
) -> Result<Caller, Error> {
    let sender = call.sender().map_or_else(String::new, ToString::to_string);
    let credentials = match connection.credentials(&sender, within) {
        Ok(credentials) => credentials,
        Err(source) => return Err(Error::Unanswered { sender, source }),
    };
    match unit::whereabouts(credentials.user, &credentials.process, uid, processes)
        .and_then(|whereabouts| whereabouts.principal())
    {
        Ok(app) => Ok(Caller { name: sender, app }),
        Err(source) => Err(Error::Unidentified { sender, source }),
    }
}
