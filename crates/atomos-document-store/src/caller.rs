// SPDX-License-Identifier: Apache-2.0

//! Who asks the store: the app a caller is, told by the bus and the
//! kernel, never by the caller -- one reading with the portal's (decision
//! 0227): the bus hands over the sender's user and a pidfd of its process
//! ([`Connection::credentials`]), and `atomos-peer` reads the unit the
//! process runs in ([`atomos_peer::unit::app_of`]). A process in an app's
//! own unit, `app-<id>.service` in `app.slice` (decision 0239), is that
//! app; anything else in the apps' slice, and an app's unit anywhere else,
//! is refused -- it fails closed, never the host; every other process of
//! the person's is the host. Within one user the group is a hurdle, not a
//! boundary (decision 0216): a confined app cannot leave its unit, and an
//! unconfined process that moves itself into one only restricts itself.

use std::path::Path;
use std::time::Duration;

use atomos_dbus::connection::Connection;
use atomos_peer::Refusal;
use atomos_peer::unit::{self, Principal};

atomos_error::error! {
    /// Why a caller could not be told; the caller's name is the asker's to
    /// say beside it.
    #[derive(Debug)]
    pub enum Error {
        /// The bus did not say who the sender is.
        #[error("the bus did not say who it is")]
        Unanswered(#[source] atomos_dbus::connection::Error),
        /// The sender runs as another user than the store's.
        #[error("it runs as user {0}, not the store's")]
        Stranger(u32),
        /// Where the process runs could not be read.
        #[error("where it runs could not be read")]
        Unplaced(#[source] Refusal),
        /// The process runs where an app runs, and as no app.
        #[error("it runs as no app where apps run")]
        Unrecognised(#[source] unit::Error),
    }
}

/// The caller `sender` is, asked of the bus on `connection` within
/// `within`: a process of user `uid`'s, its files under `processes`.
///
/// # Errors
///
/// [`Error`] where the bus does not say who it is, it is another user,
/// where it runs cannot be read, or it runs as no app where apps run.
pub fn of(
    connection: &mut Connection,
    sender: &str,
    uid: u32,
    processes: &Path,
    within: Duration,
) -> Result<Principal, Error> {
    let credentials = connection
        .credentials(sender, within)
        .map_err(Error::Unanswered)?;
    // The store is its person's alone: another user's caller, root among
    // them, is refused before where it runs is read.
    if credentials.uid != uid {
        return Err(Error::Stranger(credentials.uid));
    }
    match unit::app_of(&credentials.process, uid, processes) {
        Ok(app) => Ok(Principal::from(app)),
        Err(Refusal::NoApp(source)) => Err(Error::Unrecognised(source)),
        Err(source) => Err(Error::Unplaced(source)),
    }
}
