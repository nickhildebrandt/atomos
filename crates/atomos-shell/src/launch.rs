// SPDX-License-Identifier: GPL-3.0-or-later

//! An app launched by D-Bus activation (decision 0238): the shell forks
//! nothing and makes no unit. It asks the app itself, on the session bus,
//! to come up -- `org.freedesktop.Application.Activate` with the activation
//! token, at the name and path the app's desktop file ID makes -- by the
//! desktop's one launcher, [`atomos_activation`] (decision 0239), which
//! Files opens a file in its app by too. gnome-shell launched through GIO's
//! `g_app_info_launch`, which activates an entry that says
//! `DBusActivatable=true` the same way (`js/ui/appDisplay.js`,
//! `Shell.App.launch`).
//!
//! Where the app does not run, the bus starts it through its own installed
//! user unit (decision 0239), which its D-Bus service file names
//! (`SystemdService=`): nothing of the shell's -- its environment, its
//! private socket least of all -- reaches the app. An entry that is not
//! activatable is neither offered in the dock or the search nor started.

use atomos_activation::Request;

atomos_error::error! {
    /// Why an app could not be started.
    #[derive(Debug)]
    pub enum Error {
        /// No desktop entry has the identifier.
        #[error("no desktop entry {id}")]
        Entry {
            /// The desktop identifier.
            id: String,
        },
        /// The entry does not say `DBusActivatable=true`, or its identifier is
        /// no well-known name: no launcher of the desktop starts it.
        #[error("the desktop entry {id} is not D-Bus activatable")]
        Activatable {
            /// The desktop identifier.
            id: String,
        },
        /// The session bus has not been reached.
        #[error("the session bus has not been reached")]
        Bus,
        /// The app could not be started, or refused.
        #[error("{name} did not come up")]
        Activate {
            /// The app's name on the bus.
            name: String,
            /// The bus's reason.
            #[source]
            source: glib::Error,
        },
    }
}

/// Asks the app named `name` on `bus` to come up, handed the activation
/// `token` where there is one.
///
/// # Errors
///
/// [`Error::Activate`], with the bus's reason.
pub async fn activate(
    bus: &gio::DBusConnection,
    name: &str,
    token: Option<&str>,
) -> Result<(), Error> {
    atomos_activation::ask_on(bus, name, Request::Activate, token)
        .await
        .map_err(|source| Error::Activate {
            name: name.to_owned(),
            source,
        })
}
