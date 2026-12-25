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
//! ([`atomos_peer::unit::placed`]). A process of an app runs in a unit of
//! the app's in `app.slice`, named by systemd's convention -- its own
//! service, `app-<id>.service` (decision 0239, roadmap M22.3), or an
//! instance or a scope of the app's ([`Placement::app`]): that is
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

use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_dbus::connection::Connection;
use atomos_dbus::message::Message;
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_dbus::value::Value;
use atomos_peer::Refusal;
use atomos_peer::unit::{self, Placement};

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
    /// The bus's answer names no user or no pidfd of the sender.
    #[error("the bus named no user and no process of {0}")]
    Unnamed(String),
    /// The sender runs as another user than the portal's.
    #[error("{sender} runs as user {uid}, not the portal's")]
    Stranger {
        /// The sender's unique name.
        sender: String,
        /// Its user.
        uid: u32,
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

/// What a caller is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum App {
    /// A process of the person's outside every app's unit: unconfined.
    Host,
    /// The app of this id, in its own unit.
    Confined(String),
}

impl App {
    /// The app a process placed so is.
    ///
    /// # Errors
    ///
    /// [`unit::Error::NoApp`] for a placement in the apps' slice that is no
    /// app's own unit, or an app's unit outside it ([`Placement::app`]).
    pub fn of(placement: Option<&Placement>) -> Result<Self, unit::Error> {
        let id = placement.map(Placement::app).transpose()?.flatten();
        Ok(id.map_or(Self::Host, |id| Self::Confined(id.to_string())))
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

/// Who sent `call`, asked of the bus on `connection` within `within`: a
/// process of user `uid`'s, its files under `processes`.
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
    let unanswered = |source| Error::Unanswered {
        sender: sender.clone(),
        source,
    };
    let question = Message::method_call(BUS_PATH, "GetConnectionCredentials")
        .and_then(|question| question.with_interface(BUS))
        .and_then(|question| question.with_destination(BUS.word()))
        .and_then(|question| question.with_body(vec![sender.as_str().into()]))
        .map_err(atomos_dbus::connection::Error::Message);
    let mut answer = question
        .and_then(|question| connection.call(&question, within))
        .map_err(unanswered)?;
    let fds = answer.take_fds();
    let pidfd = credentials(answer.body().unwrap_or_default(), fds, &sender, uid)?;
    let placement = match unit::placed(&pidfd, uid, processes) {
        Ok(placement) => placement,
        Err(source) => return Err(Error::Unplaced { sender, source }),
    };
    match App::of(placement.as_ref()) {
        Ok(app) => Ok(Caller { name: sender, app }),
        Err(source) => Err(Error::Unrecognised { sender, source }),
    }
}

/// The pidfd, of `fds`, that the answer `body` of `GetConnectionCredentials`
/// about `sender` names, where it names user `uid`.
fn credentials(
    body: &[Value],
    fds: Vec<OwnedFd>,
    sender: &str,
    uid: u32,
) -> Result<OwnedFd, Error> {
    let unnamed = || Error::Unnamed(sender.to_owned());
    let Some(Value::Array(credentials)) = body.first() else {
        return Err(unnamed());
    };
    let inner = |key| credentials.entry(key).and_then(Value::variant);
    let (Some(Value::Uint32(user)), Some(Value::UnixFd(index))) =
        (inner("UnixUserID"), inner("ProcessFD"))
    else {
        return Err(unnamed());
    };
    if *user != uid {
        return Err(Error::Stranger {
            sender: sender.to_owned(),
            uid: *user,
        });
    }
    usize::try_from(*index)
        .ok()
        .and_then(|index| fds.into_iter().nth(index))
        .ok_or_else(unnamed)
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};
    use atomos_peer::unit::{self, Placement};

    use super::{App, Error, credentials};

    /// An answer of `GetConnectionCredentials` of `entries`.
    fn answer(entries: Vec<(&str, Value)>) -> Vec<Value> {
        let entries = entries
            .into_iter()
            .map(|(key, value)| (Value::from(key), Value::Variant(Box::new(value))))
            .collect();
        vec![Value::Array(
            Array::dictionary(Type::String, Type::Variant, entries).expect("a dictionary"),
        )]
    }

    /// A placement in `slices`, of `unit`.
    fn placed(slices: &[&str], unit: &str) -> Placement {
        Placement {
            slices: slices.iter().map(|slice| (*slice).to_owned()).collect(),
            unit: unit.to_owned(),
        }
    }

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0227 as amended: the unit the image names an app's by, and
    /// an instance or a scope of the app's named by systemd's convention,
    /// in the apps' slice, are that app.
    #[test]
    fn an_app_s_unit_in_the_apps_slice_names_the_app() {
        for name in [
            unit::app_unit("org.gnome.Calculator"),
            "app-org.gnome.Calculator@2.service".to_owned(),
            "app-org.gnome.Calculator-2.scope".to_owned(),
        ] {
            assert_eq!(
                App::of(Some(&placed(&["app.slice"], &name))),
                Ok(App::Confined("org.gnome.Calculator".to_owned())),
                "{name}"
            );
        }
        assert_eq!(App::Confined("org.x".to_owned()).to_string(), "app org.x");
    }

    #[test]
    fn a_process_outside_the_apps_slice_and_no_app_s_unit_is_the_host() {
        let session = placed(&["session.slice"], "org.gnome.Terminal.service");
        assert_eq!(App::of(Some(&session)), Ok(App::Host));
        // A terminal's shell, in the apps' slice: the host (Q-575).
        let shell = format!("{}{}.service", unit::TERMINAL_PREFIX, "7f".repeat(16));
        assert_eq!(
            App::of(Some(&placed(&["app.slice"], &shell))),
            Ok(App::Host)
        );
        assert_eq!(App::of(None), Ok(App::Host));
        assert_eq!(App::Host.to_string(), "the host");
    }

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0227: what runs where apps run as no app, and an app's unit
    /// outside the apps' slice, is refused, never the host.
    #[test]
    fn a_process_where_apps_run_as_no_app_is_refused_never_the_host() {
        for placement in [
            placed(&["app.slice"], "run-u7.scope"),
            placed(&["app.slice", "app-org.x.slice"], "run-u7.scope"),
            placed(&["app.slice"], "app-chromium-12.scope"),
            placed(&["session.slice"], "app-org.x.service"),
        ] {
            assert!(
                matches!(App::of(Some(&placement)), Err(unit::Error::NoApp(_))),
                "{placement:?}"
            );
        }
    }

    #[test]
    fn credentials_name_the_process_of_the_portal_s_own_user() {
        let fds = || -> Vec<OwnedFd> {
            ["/dev/null", "/"]
                .iter()
                .map(|path| std::fs::File::open(path).expect("opened").into())
                .collect()
        };
        let told = answer(vec![
            ("UnixUserID", Value::Uint32(1000)),
            ("ProcessFD", Value::UnixFd(1)),
        ]);
        let pidfd = credentials(&told, fds(), ":1.7", 1000).expect("told");
        assert!(
            std::fs::File::from(pidfd)
                .metadata()
                .expect("its status")
                .is_dir()
        );
        assert!(matches!(
            credentials(&told, fds(), ":1.7", 1001),
            Err(Error::Stranger { sender, uid: 1000 }) if sender == ":1.7"
        ));
        let beyond = answer(vec![
            ("UnixUserID", Value::Uint32(1000)),
            ("ProcessFD", Value::UnixFd(2)),
        ]);
        assert!(matches!(
            credentials(&beyond, fds(), ":1.7", 1000),
            Err(Error::Unnamed(_))
        ));
    }

    #[test]
    fn credentials_without_a_user_or_a_process_name_nobody() {
        for told in [
            Vec::new(),
            vec![Value::from("UnixUserID")],
            answer(vec![("UnixUserID", Value::Uint32(1000))]),
            answer(vec![("ProcessFD", Value::UnixFd(0))]),
            answer(vec![
                ("UnixUserID", Value::from("1000")),
                ("ProcessFD", Value::UnixFd(0)),
            ]),
        ] {
            assert!(
                matches!(credentials(&told, Vec::new(), ":1.7", 1000), Err(Error::Unnamed(sender)) if sender == ":1.7"),
                "{told:?}"
            );
        }
    }
}
