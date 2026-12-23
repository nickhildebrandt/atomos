// SPDX-License-Identifier: Apache-2.0

//! Fakes of the services a desktop session's apps ask, on the display's
//! own session bus ([`crate::display`]): GNOME's session manager, which
//! GTK asks an application's inhibitions of (`gtk::Application::inhibit`)
//! and the shell asks the session's end of (gnome-session's `Logout`,
//! `Reboot`, `Shutdown`, `CanReboot`, `CanShutdown`), and the notification
//! server. A test reads back what each was asked, and which inhibitions
//! the session manager still holds; it makes the session manager serve the
//! session's end or not ([`Ending`]), and leave the bus and come back
//! ([`Services::leave`], [`Services::come_back`]).
//!
//! The fakes run on a thread, a connection and a main context of their own:
//! GTK asks the session manager synchronously, which the test's main thread
//! could not answer while it waits. They are started once per process, on
//! the first [`Services::get`], before the application whose asking they
//! answer is registered: GTK looks for the session manager as the
//! application starts up.

use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, mpsc};

use atomos_testkit::timeout::Timeout;
use gtk::gio;
use gtk::glib;
use gtk::prelude::*;

/// The fake session manager's interface: what GTK asks of GNOME's.
const SESSION_MANAGER: &str = r#"<node>
  <interface name="org.gnome.SessionManager">
    <method name="Inhibit">
      <arg type="s" direction="in"/>
      <arg type="u" direction="in"/>
      <arg type="s" direction="in"/>
      <arg type="u" direction="in"/>
      <arg type="u" direction="out"/>
    </method>
    <method name="Uninhibit">
      <arg type="u" direction="in"/>
    </method>
    <method name="Logout">
      <arg type="u" direction="in"/>
    </method>
    <method name="Shutdown"/>
    <method name="Reboot"/>
    <method name="CanShutdown">
      <arg type="u" direction="out"/>
    </method>
    <method name="CanReboot">
      <arg type="u" direction="out"/>
    </method>
  </interface>
</node>"#;

/// The fake notification server's interface: what GIO's freedesktop
/// back-end asks.
const NOTIFICATIONS: &str = r#"<node>
  <interface name="org.freedesktop.Notifications">
    <method name="Notify">
      <arg type="s" direction="in"/>
      <arg type="u" direction="in"/>
      <arg type="s" direction="in"/>
      <arg type="s" direction="in"/>
      <arg type="s" direction="in"/>
      <arg type="as" direction="in"/>
      <arg type="a{sv}" direction="in"/>
      <arg type="i" direction="in"/>
      <arg type="u" direction="out"/>
    </method>
  </interface>
</node>"#;

/// One of the session manager's inhibitions, as GTK asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inhibition {
    /// The application's identifier.
    pub application: String,
    /// Why, in the application's words.
    pub why: String,
    /// What it holds off: GTK's `ApplicationInhibitFlags`, as bits.
    pub flags: u32,
}

/// How the fake session manager answers the inhibitions asked of it from
/// now on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Answer {
    /// It holds the inhibition and hands out its cookie.
    #[default]
    Held,
    /// It refuses with an error, as a session manager that cannot hold it
    /// does.
    Refused,
}

/// How the fake session manager answers the session's end from now on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Ending {
    /// It serves the inhibitions alone: each of the session's end's
    /// methods is refused as unknown, as a session manager without them
    /// refuses it.
    #[default]
    Unserved,
    /// It serves gnome-session's methods, answering `CanReboot` with
    /// `reboot` and `CanShutdown` with `shutdown` (gnome-session's
    /// `ActionAvailability`), and taking `Logout`, `Reboot` and `Shutdown`.
    Served {
        /// What `CanReboot` answers.
        reboot: u32,
        /// What `CanShutdown` answers.
        shutdown: u32,
    },
}

/// The session manager's name, which the fakes own while it is there.
const SESSION_MANAGER_NAME: &str = "org.gnome.SessionManager";

/// What the fakes were asked, in order.
#[derive(Debug, Default)]
struct Asked {
    /// How the session manager answers.
    answer: Answer,
    /// How the session manager answers the session's end.
    ending: Ending,
    /// Each of the session's end's methods it was asked, with its
    /// parameters, as `GVariant`'s text: `Logout(uint32 0,)`.
    ended: Vec<String>,
    /// Every inhibition the session manager was asked for, held or not.
    inhibited: Vec<Inhibition>,
    /// The inhibitions the session manager holds, by their cookies.
    held: Vec<(u32, Inhibition)>,
    /// Each of the session manager's cookies given back.
    uninhibited: Vec<u32>,
    /// The last cookie the session manager handed out.
    cookie: u32,
    /// Each notification: its summary and body.
    notified: Vec<(String, String)>,
}

/// Why the fakes could not be served.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// A connection, an interface or a name could not be had on the
    /// display's buses.
    #[error("the session's fakes could not be served on the display's buses")]
    Unserved(#[source] glib::Error),
    /// They did not say they serve in an answer's time.
    #[error("the session's fakes did not say they serve in an answer's time")]
    Silent(#[source] mpsc::RecvTimeoutError),
}

/// The fakes of a test's process.
#[derive(Debug, Clone)]
pub struct Services {
    asked: Arc<Mutex<Asked>>,
    serving: Arc<Serving>,
    /// The fakes' connection, which owns their names.
    connection: gio::DBusConnection,
}

/// The fakes' loop, which [`ended`] stops, and the channel their thread
/// said it serves on: it disconnects as the thread's work has ended.
#[derive(Debug)]
struct Serving {
    main_loop: glib::MainLoop,
    started: Mutex<mpsc::Receiver<Result<gio::DBusConnection, glib::Error>>>,
}

/// The fakes of the process, once started.
static SERVICES: OnceLock<Result<Services, Error>> = OnceLock::new();

impl Services {
    /// The fakes, started on the first call of the process and stopped by
    /// the harness as its tests have run.
    ///
    /// # Errors
    ///
    /// [`Error`] where they could not be served on the display's buses, or
    /// did not say so in an answer's time: every later call says the same.
    pub fn get() -> Result<Self, Error> {
        SERVICES.get_or_init(Self::started).clone()
    }

    /// Starts the fakes on a thread of their own, and returns once they
    /// serve.
    fn started() -> Result<Self, Error> {
        let asked = Arc::new(Mutex::new(Asked::default()));
        let main_loop = glib::MainLoop::new(Some(&glib::MainContext::new()), false);
        let (ready, started) = mpsc::channel();
        // The thread keeps `ready` until its work has ended.
        std::thread::spawn({
            let asked = asked.clone();
            let main_loop = main_loop.clone();
            move || serve(&asked, &main_loop, &ready)
        });
        let connection = started
            .recv_timeout(Timeout::Answer.duration())
            .map_err(Error::Silent)?
            .map_err(Error::Unserved)?;
        Ok(Self {
            asked,
            serving: Arc::new(Serving {
                main_loop,
                started: Mutex::new(started),
            }),
            connection,
        })
    }

    /// What the fakes were asked, locked.
    fn asked(&self) -> MutexGuard<'_, Asked> {
        self.asked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes the session manager answer the inhibitions asked from now on
    /// as `answer` says.
    pub fn answer(&self, answer: Answer) {
        self.asked().answer = answer;
    }

    /// Every inhibition the session manager was asked for since the last
    /// [`Services::forget`], held, refused or given back since.
    #[must_use]
    pub fn inhibited(&self) -> Vec<Inhibition> {
        self.asked().inhibited.clone()
    }

    /// The inhibitions the session manager holds now: asked for, held, and
    /// not given back.
    #[must_use]
    pub fn held(&self) -> Vec<Inhibition> {
        self.asked()
            .held
            .iter()
            .map(|(_, inhibition)| inhibition.clone())
            .collect()
    }

    /// The session manager's cookies given back since the last
    /// [`Services::forget`].
    #[must_use]
    pub fn uninhibited(&self) -> Vec<u32> {
        self.asked().uninhibited.clone()
    }

    /// Makes the session manager answer the session's end from now on as
    /// `ending` says.
    pub fn end(&self, ending: Ending) {
        self.asked().ending = ending;
    }

    /// Each of the session's end's methods the session manager was asked
    /// since the last [`Services::forget`], with its parameters, served or
    /// not: `CanShutdown()`, `Logout(uint32 0,)`.
    #[must_use]
    pub fn asked_to_end(&self) -> Vec<String> {
        self.asked().ended.clone()
    }

    /// The session manager leaves the bus: its name loses its owner, as a
    /// session manager's that ended.
    ///
    /// # Errors
    ///
    /// The bus's refusal to release the name.
    pub fn leave(&self) -> Result<(), glib::Error> {
        self.connection
            .call_sync(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "ReleaseName",
                Some(&(SESSION_MANAGER_NAME,).to_variant()),
                None,
                gio::DBusCallFlags::NONE,
                -1,
                gio::Cancellable::NONE,
            )
            .map(drop)
    }

    /// The session manager comes back on the bus: its name owned again;
    /// nothing where it is there.
    ///
    /// # Errors
    ///
    /// The bus's refusal to hand the name over.
    pub fn come_back(&self) -> Result<(), glib::Error> {
        named(&self.connection, SESSION_MANAGER_NAME)
    }

    /// The cookie the session manager handed out last.
    #[must_use]
    pub fn cookie(&self) -> u32 {
        self.asked().cookie
    }

    /// The notifications sent since the last [`Services::forget`]: each
    /// one's summary and body.
    #[must_use]
    pub fn notified(&self) -> Vec<(String, String)> {
        self.asked().notified.clone()
    }

    /// Forgets what was asked -- not what the session manager still holds,
    /// nor whether it is on the bus -- and makes it answer as it does by
    /// default: a test starts afresh.
    pub fn forget(&self) {
        let mut asked = self.asked();
        asked.answer = Answer::default();
        asked.ending = Ending::default();
        asked.ended.clear();
        asked.inhibited.clear();
        asked.uninhibited.clear();
        asked.notified.clear();
    }
}

/// A connection of the fakes' own to the display's session bus.
fn connected() -> Result<gio::DBusConnection, glib::Error> {
    let address =
        gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)?;
    gio::DBusConnection::for_address_sync(
        &address,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
}

/// Serves the fakes on connections and a main context of this thread's
/// own, says whether they serve, and runs their loop while they do.
fn serve(
    asked: &Arc<Mutex<Asked>>,
    main_loop: &glib::MainLoop,
    ready: &mpsc::Sender<Result<gio::DBusConnection, glib::Error>>,
) {
    let ran = main_loop.context().with_thread_default(|| {
        let served = set_up(asked);
        let _ = ready.send(served.clone());
        // The connection lives as long as the loop runs.
        served.map(|_connection| main_loop.run())
    });
    // Where the context could not be made the thread's default, the
    // receiver hears nothing, and says so when its time is up.
    drop(ran);
}

/// Stops the fakes where the process started them, and waits until their
/// thread has ended: the harness's child, as its tests have run, so that no
/// thread of the fakes outlives the tests.
pub(crate) fn ended() {
    if let Some(Ok(services)) = SERVICES.get() {
        // Quit from the loop's own context: a loop quit before it runs
        // would run on.
        let main_loop = services.serving.main_loop.clone();
        main_loop.context().invoke(move || main_loop.quit());
        // Nothing more is sent: the channel disconnects as the thread's
        // work has ended, at once where an earlier call waited for it.
        let _ = services
            .serving
            .started
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv_timeout(Timeout::Answer.duration());
    }
}

/// The fakes' connection, each interface served and each name taken.
fn set_up(asked: &Arc<Mutex<Asked>>) -> Result<gio::DBusConnection, glib::Error> {
    let session = connected()?;
    served(
        &session,
        asked,
        SESSION_MANAGER,
        "/org/gnome/SessionManager",
    )?;
    served(
        &session,
        asked,
        NOTIFICATIONS,
        "/org/freedesktop/Notifications",
    )?;
    for name in [SESSION_MANAGER_NAME, "org.freedesktop.Notifications"] {
        named(&session, name)?;
    }
    Ok(session)
}

/// Takes `name` on `connection`, replacing nobody: the display's buses
/// have no other owner of it. Taken already, it stays the connection's.
fn named(connection: &gio::DBusConnection, name: &str) -> Result<(), glib::Error> {
    connection.call_sync(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "RequestName",
        Some(&(name, 4_u32).to_variant()),
        None,
        gio::DBusCallFlags::NONE,
        -1,
        gio::Cancellable::NONE,
    )?;
    Ok(())
}

/// Serves the one interface of `node` at `path`, writing what it is asked
/// into `asked`.
fn served(
    connection: &gio::DBusConnection,
    asked: &Arc<Mutex<Asked>>,
    node: &str,
    path: &str,
) -> Result<(), glib::Error> {
    let info = gio::DBusNodeInfo::for_xml(node)?;
    let interfaces = info.interfaces();
    let asked = asked.clone();
    let mut registration = connection.register_object(path, &interfaces[0]);
    registration =
        registration.method_call(move |_, _, _, interface, method, parameters, invocation| {
            let mut asked = asked.lock().unwrap_or_else(PoisonError::into_inner);
            match (interface, method) {
                (_, "Inhibit") => inhibited(&mut asked, &parameters, invocation),
                (_, "Uninhibit") => {
                    let (cookie,) = parameters.get::<(u32,)>().unwrap_or_default();
                    asked.held.retain(|(held, _)| *held != cookie);
                    asked.uninhibited.push(cookie);
                    invocation.return_value(None);
                }
                (_, "Logout" | "Shutdown" | "Reboot" | "CanShutdown" | "CanReboot") => {
                    ending(&mut asked, method, &parameters, invocation);
                }
                _ => {
                    let summary = parameters
                        .child_value(3)
                        .get::<String>()
                        .unwrap_or_default();
                    let body = parameters
                        .child_value(4)
                        .get::<String>()
                        .unwrap_or_default();
                    asked.notified.push((summary, body));
                    invocation.return_value(Some(&(1_u32,).to_variant()));
                }
            }
        });
    registration.build()?;
    Ok(())
}

/// Answers one of the session's end's methods, `method` with `parameters`,
/// as [`Asked::ending`] says, and writes it down.
fn ending(
    asked: &mut Asked,
    method: &str,
    parameters: &glib::Variant,
    invocation: gio::DBusMethodInvocation,
) {
    asked.ended.push(format!("{method}{parameters}"));
    match (asked.ending, method) {
        (Ending::Unserved, _) => invocation.return_gerror(glib::Error::new(
            gio::DBusError::UnknownMethod,
            "the session manager serves the inhibitions alone",
        )),
        (Ending::Served { reboot, .. }, "CanReboot") => {
            invocation.return_value(Some(&(reboot,).to_variant()));
        }
        (Ending::Served { shutdown, .. }, "CanShutdown") => {
            invocation.return_value(Some(&(shutdown,).to_variant()));
        }
        (Ending::Served { .. }, _) => invocation.return_value(None),
    }
}

/// Answers the session manager's `Inhibit(app_id, toplevel_xid, reason,
/// flags)` as [`Asked::answer`] says: a cookie of an inhibition it holds,
/// or a refusal.
fn inhibited(asked: &mut Asked, parameters: &glib::Variant, invocation: gio::DBusMethodInvocation) {
    let (application, _, why, flags) = parameters
        .get::<(String, u32, String, u32)>()
        .unwrap_or_default();
    let inhibition = Inhibition {
        application,
        why,
        flags,
    };
    asked.inhibited.push(inhibition.clone());
    match asked.answer {
        Answer::Held => {
            asked.cookie += 1;
            asked.held.push((asked.cookie, inhibition));
            invocation.return_value(Some(&(asked.cookie,).to_variant()));
        }
        Answer::Refused => invocation.return_gerror(glib::Error::new(
            gio::DBusError::AccessDenied,
            "the session cannot hold it",
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;
    use std::sync::mpsc;

    use gtk::{gio, glib};

    use super::Error;

    #[test]
    fn a_failure_says_what_failed_with_its_cause() {
        let unserved = Error::Unserved(glib::Error::new(gio::DBusError::ServiceUnknown, "no bus"));
        assert_eq!(
            atomos_error::said(&unserved),
            "the session's fakes could not be served on the display's buses: no bus"
        );
        let silent = Error::Silent(mpsc::RecvTimeoutError::Timeout);
        assert!(silent.source().is_some());
        assert!(
            atomos_error::said(&silent)
                .starts_with("the session's fakes did not say they serve in an answer's time: ")
        );
    }
}
