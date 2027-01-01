// SPDX-License-Identifier: Apache-2.0

//! Who asks the portal: the app a caller is, told by the bus and the
//! kernel, never by the caller (decision 0227).
//!
//! **How.** The bus says who sent a message by its unique name, and asked
//! (`GetConnectionCredentials`, [`Connection::credentials`]) it hands over
//! the sender's user and a pidfd
//! of its process (`ProcessFD`, which `dbus-daemon` 1.16 and atomos's own
//! broker give): a descriptor that names that process whatever reuses its
//! number. `atomos-peer` admits the caller first -- any process of the
//! person the portal serves, by the user the bus names ([`CALLERS`], the
//! person's-user bound) --, then reads the unit the process runs in of the
//! person's own manager, and checks the process is still there
//! ([`atomos_peer::unit::app_of`]). A process of an app runs in a unit of
//! the app's in `app.slice`, named by systemd's convention -- its own
//! service, `app-<id>.service` (decision 0239, roadmap M22.3), or an
//! instance or a scope of the app's (`atomos_peer::unit::Placement::app`): that is
//! [`App::Confined`], the app `<id>`. Anything else in the apps' slice,
//! and an app's unit anywhere else, is refused
//! ([`Error::Unrecognised`]): it fails closed, never the host. Every
//! other process of the person -- a terminal's, a unit of the session's --
//! is [`App::Host`], unconfined and able to do all the person may.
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
//! [`App::Host`] grants nothing a process of the person's could not do
//! anyway.

use std::path::Path;

use atomos_app_id::AppId;
use atomos_dbus::connection::{Connection, Credentials};
use atomos_dbus::message::Message;
use atomos_peer::unit;
use atomos_peer::{PersonService, Refusal, Roots, Rule};

/// Who may ask the portal, of the person it serves: any process of theirs
/// ([`PersonService`]), told then as an app or the host.
pub const CALLERS: [Rule<'static>; 1] = [Rule::AnyUser];

atomos_error::error! {
    /// Why a caller could not be told.
    #[derive(Debug)]
    pub enum Error {
        /// The bus did not say who the sender is: it refused -- as for a
        /// sender gone --, or named no pidfd of its process.
        #[error("the bus did not say who {sender} is")]
        Unanswered {
            /// The sender's unique name.
            sender: String,
            /// Why.
            #[source]
            source: atomos_dbus::connection::Error,
        },
        /// The sender is not admitted: of another user than the portal's
        /// person ([`CALLERS`]).
        #[error("{sender} may not ask the portal")]
        Unadmitted {
            /// The sender's unique name.
            sender: String,
            /// Why.
            #[source]
            source: Refusal,
        },
        /// Where the process runs could not be read.
        #[error("where {sender} runs could not be read")]
        Unplaced {
            /// The sender's unique name.
            sender: String,
            /// Why.
            #[source]
            source: Refusal,
        },
        /// The process runs where an app runs, and as no app.
        #[error("{sender} runs as no app where apps run")]
        Unrecognised {
            /// The sender's unique name.
            sender: String,
            /// Where.
            #[source]
            source: unit::Error,
        },
    }
}

/// What a caller is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum App {
    /// A process of the person's outside every app's unit: unconfined.
    Host,
    /// The app of this id, in its own unit.
    Confined(String),
}

impl From<Option<AppId>> for App {
    /// The app `app` names, the host for none ([`unit::app_of`]).
    fn from(app: Option<AppId>) -> Self {
        app.map_or(Self::Host, |id| Self::Confined(id.to_string()))
    }
}

impl std::fmt::Display for App {
    /// `the host`, or `app <id>`.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Host => formatter.write_str("the host"),
            Self::Confined(id) => write!(formatter, "app {id}"),
        }
    }
}

/// A caller: the connection a call came on, by the unique name the bus
/// gave it, and the app that connection was told as. A request or a
/// session is its caller's ([`crate::handle`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The connection's unique name.
    pub name: String,
    /// The app.
    pub app: App,
}

/// Who sent `call`, asked of the bus on `connection` within `within`
/// ([`Connection::credentials`]): a process of user `uid`'s, its files
/// under `processes`.
///
/// # Errors
///
/// [`Error`] where the bus does not say who sent it, the sender is
/// another user, where it runs cannot be read, or it runs as no app where
/// apps run.
pub fn of(
    connection: &mut Connection,
    call: &Message,
    uid: u32,
    processes: &Path,
    within: std::time::Duration,
) -> Result<Caller, Error> {
    let sender = call.sender().map_or_else(String::new, ToString::to_string);
    identified(
        connection.credentials(&sender, within),
        sender,
        uid,
        processes,
    )
}

/// The caller `sender` is, by the bus's word on it, `told`: a process
/// admitted as the person `uid`'s ([`CALLERS`]), its files under
/// `processes` ([`unit::app_of`]).
fn identified(
    told: Result<Credentials, atomos_dbus::connection::Error>,
    sender: String,
    uid: u32,
    processes: &Path,
) -> Result<Caller, Error> {
    let credentials = match told {
        Ok(credentials) => credentials,
        Err(source) => return Err(Error::Unanswered { sender, source }),
    };
    // A rule of the user alone reads no file: the machine's places are
    // never opened.
    if let Err(source) = PersonService::new(uid, &CALLERS).admitted_pidfd(
        &credentials.process,
        credentials.uid,
        &Roots::machine(),
    ) {
        return Err(Error::Unadmitted { sender, source });
    }
    match unit::app_of(&credentials.process, uid, processes) {
        Ok(app) => Ok(Caller {
            name: sender,
            app: App::from(app),
        }),
        Err(Refusal::NoApp(source)) => Err(Error::Unrecognised { sender, source }),
        Err(source) => Err(Error::Unplaced { sender, source }),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_app_id::AppId;
    use atomos_dbus::connection::Credentials;

    use super::{App, Caller, Error, Refusal, identified};

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0227: an app's unit is the app, said `app <id>`; every other
    /// process of the person's is the host.
    #[test]
    fn an_app_is_told_by_its_id_and_none_is_the_host() {
        let calculator: AppId = "org.gnome.Calculator".parse().expect("an app's id");
        assert_eq!(
            App::from(Some(calculator)),
            App::Confined("org.gnome.Calculator".to_owned())
        );
        assert_eq!(App::from(None), App::Host);
        assert_eq!(App::Confined("org.x".to_owned()).to_string(), "app org.x");
        assert_eq!(App::Host.to_string(), "the host");
    }

    /// What the bus says of this process: user `uid` and a pidfd of it.
    fn this_process(uid: u32) -> Credentials {
        let pid = atomos_syscall::process::getpid().expect("ours");
        let process =
            atomos_syscall::process::pidfd_open(pid, atomos_syscall::process::PidfdFlags::empty())
                .expect("a pidfd");
        Credentials { uid, process }
    }

    /// Process files under `directory` that say this process runs in
    /// `group` of user 1000's manager.
    fn running_in(directory: &Path, group: &str) -> PathBuf {
        let processes = directory.join(group.replace('/', "_"));
        let process = processes.join(std::process::id().to_string());
        std::fs::create_dir_all(&process).expect("made");
        std::fs::write(
            process.join("cgroup"),
            format!("0::/user.slice/user-1000.slice/user@1000.service/{group}\n"),
        )
        .expect("written");
        processes
    }

    /// Verifies: R22.35, REQ-PERM-290. Technique: partition -- an app's own unit, the
    /// host, where apps run as no app, another user, a sender the bus did
    /// not say, files that do not read. Oracle: specification -- decision
    /// 0227: a caller is the portal's person's process alone, an app's
    /// unit is the app, every other process of the person's the host.
    #[test]
    fn the_bus_s_word_and_the_unit_name_the_caller_of_the_portal_s_own_user_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = |group: &str| running_in(directory.path(), group);
        let maps = at("app.slice/app-org.gnome.Maps.service");
        let named = |caller: Result<Caller, Error>| caller.map(|caller| (caller.name, caller.app));
        assert_eq!(
            named(identified(
                Ok(this_process(1000)),
                ":1.7".to_owned(),
                1000,
                &maps
            ))
            .expect("told"),
            (
                ":1.7".to_owned(),
                App::Confined("org.gnome.Maps".to_owned())
            )
        );
        let session = at("session.slice/atomos-clocks-alarms.service");
        assert_eq!(
            named(identified(
                Ok(this_process(1000)),
                ":1.7".to_owned(),
                1000,
                &session
            ))
            .expect("told"),
            (":1.7".to_owned(), App::Host)
        );
        assert!(matches!(
            identified(
                Ok(this_process(1000)),
                ":1.7".to_owned(),
                1000,
                &at("app.slice/run-u7.scope")
            ),
            Err(Error::Unrecognised { sender, .. }) if sender == ":1.7"
        ));
        // Another user's process in an app's unit is no caller, never the
        // host: refused by the person's-user bound.
        assert!(matches!(
            identified(Ok(this_process(1000)), ":1.7".to_owned(), 1001, &maps),
            Err(Error::Unadmitted {
                sender,
                source: Refusal::Unserved { rule: 0, user: atomos_peer::Stranger::Another },
            }) if sender == ":1.7"
        ));
        assert!(matches!(
            identified(Ok(this_process(0)), ":1.7".to_owned(), 1000, &maps),
            Err(Error::Unadmitted {
                source: Refusal::Unserved {
                    rule: 0,
                    user: atomos_peer::Stranger::Root
                },
                ..
            })
        ));
        assert!(matches!(
            identified(
                Err(atomos_dbus::connection::Error::NoProcessFd),
                ":1.7".to_owned(),
                1000,
                &maps
            ),
            Err(Error::Unanswered {
                sender,
                source: atomos_dbus::connection::Error::NoProcessFd
            }) if sender == ":1.7"
        ));
        assert!(matches!(
            identified(
                Ok(this_process(1000)),
                ":1.7".to_owned(),
                1000,
                &directory.path().join("none")
            ),
            Err(Error::Unplaced { sender, .. }) if sender == ":1.7"
        ));
    }
}
