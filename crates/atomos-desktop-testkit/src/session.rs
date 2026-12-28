// SPDX-License-Identifier: Apache-2.0

//! Fakes of the services a desktop session's apps ask, on the display's
//! own session bus ([`crate::display`]): GNOME's session manager, which
//! GTK asks an application's inhibitions of (`gtk::Application::inhibit`)
//! and the shell asks the session's end of (gnome-session's `Logout`,
//! `Reboot`, `Shutdown`, `CanReboot`, `CanShutdown`) and reads what holds
//! it off of, as GNOME Shell's end-session dialog reads it
//! (`GetInhibitors`, each inhibitor's object, `InhibitedActions` and the
//! signals that announce them), and the notification server. A test reads
//! back what each was asked -- the session manager's requests in the order
//! they came, each inhibition with the cookie it was answered -- and which
//! inhibitions the session manager still holds; it makes the session
//! manager serve the session's end or not ([`Ending`]), and leave the bus
//! and come back ([`Services::leave`], [`Services::come_back`]).
//!
//! The fakes run on a thread, a connection and a main context of their own:
//! GTK asks the session manager synchronously, which the test's main thread
//! could not answer while it waits. They are started once per process, on
//! the first [`Services::get`], before the application whose asking they
//! answer is registered: GTK looks for the session manager as the
//! application starts up. Each call they answer is announced to the
//! default main context, where the test waits ([`crate::wait::announce`]):
//! no wait for what they were asked is woken only by its bound
//! ([`crate::wait`]).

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
    <method name="Suspend"/>
    <method name="CanShutdown">
      <arg type="u" direction="out"/>
    </method>
    <method name="CanReboot">
      <arg type="u" direction="out"/>
    </method>
    <method name="CanSuspend">
      <arg type="u" direction="out"/>
    </method>
    <method name="GetInhibitors">
      <arg type="ao" direction="out"/>
    </method>
    <signal name="InhibitorAdded">
      <arg type="o"/>
    </signal>
    <signal name="InhibitorRemoved">
      <arg type="o"/>
    </signal>
    <property name="InhibitedActions" type="u" access="read"/>
  </interface>
</node>"#;

/// An inhibition's object's interface, as GNOME Shell's dialog reads it.
const INHIBITOR: &str = r#"<node>
  <interface name="org.gnome.SessionManager.Inhibitor">
    <method name="GetAppId">
      <arg type="s" direction="out"/>
    </method>
    <method name="GetReason">
      <arg type="s" direction="out"/>
    </method>
    <method name="GetFlags">
      <arg type="u" direction="out"/>
    </method>
  </interface>
</node>"#;

/// The session manager's object.
const SESSION_MANAGER_PATH: &str = "/org/gnome/SessionManager";

/// gnome-session's `GSM_INHIBITOR_FLAG_LOGOUT`: an inhibition that holds
/// the session's end off.
const LOGOUT: u32 = 1;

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
    /// It answers the cookie 0, holding nothing: GTK's answer where it
    /// could not inhibit, which an app takes for no hold.
    Unheld,
    /// It refuses with an error, as a session manager that cannot hold it
    /// does.
    Refused,
    /// It holds the inhibition and hands out its cookie, announcing
    /// nothing of it -- neither the inhibitor added nor the actions held
    /// off --: a hold the shell missed, as one made while it was not yet
    /// listening. Given back, its removal is announced as any is.
    Unannounced,
}

/// What the session manager was asked, in the order it came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// An inhibition, and the cookie it was answered: 0 where it was not
    /// held, answered so ([`Answer::Unheld`]) or refused.
    Inhibit {
        /// The inhibition asked for.
        inhibition: Inhibition,
        /// The cookie answered.
        cookie: u32,
    },
    /// An inhibition given back, by its cookie.
    Uninhibit(u32),
}

/// How the fake session manager answers the session's end from now on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Ending {
    /// It serves the inhibitions alone: each of the session's end's
    /// methods is refused as unknown, as a session manager without them
    /// refuses it.
    #[default]
    Unserved,
    /// It serves gnome-session main's methods, answering `CanSuspend` with
    /// `suspend`, `CanReboot` with `reboot` and `CanShutdown` with
    /// `shutdown` (gnome-session's `ActionAvailability`), and taking
    /// `Suspend`, `Logout`, `Reboot` and `Shutdown`.
    Served {
        /// What `CanSuspend` answers.
        suspend: u32,
        /// What `CanReboot` answers.
        reboot: u32,
        /// What `CanShutdown` answers.
        shutdown: u32,
    },
    /// It serves them, and logind refuses it every question whether an
    /// action may be taken, as logind refuses a caller other than root
    /// where no authority answers for it: `CanSuspend`, `CanReboot`,
    /// `CanShutdown` and `Suspend` refused with logind's `AccessDenied`,
    /// passed on as atomos's session manager passes it on; the rest taken.
    Refused,
    /// It serves them and offers each action (`ActionAvailability` 3), and
    /// logind refuses each when it is taken -- `Suspend`, `Logout`,
    /// `Reboot` and `Shutdown` refused with logind's `AccessDenied`,
    /// passed on as atomos's session manager passes it on --, as logind
    /// refuses an act its authority does not grant though it answered the
    /// question.
    Ungranted,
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
    /// What the session manager was asked, in order.
    requests: Vec<Request>,
    /// The inhibitions the session manager holds, by their cookies.
    held: Vec<(u32, Inhibition)>,
    /// Each held inhibition's object, by its cookie.
    objects: Vec<(u32, gio::RegistrationId)>,
    /// The last cookie the session manager handed out.
    cookie: u32,
    /// Each notification: its summary and body.
    notified: Vec<(String, String)>,
}

impl Asked {
    /// The session manager asked for `inhibition`: the cookie it answers,
    /// as [`Asked::answer`] says, or `None` where it refuses.
    fn inhibit(&mut self, inhibition: Inhibition) -> Option<u32> {
        let cookie = match self.answer {
            Answer::Held | Answer::Unannounced => {
                self.cookie += 1;
                self.held.push((self.cookie, inhibition.clone()));
                self.cookie
            }
            Answer::Unheld | Answer::Refused => 0,
        };
        self.requests.push(Request::Inhibit { inhibition, cookie });
        (self.answer != Answer::Refused).then_some(cookie)
    }

    /// The session manager asked to give back the inhibition of `cookie`.
    fn uninhibit(&mut self, cookie: u32) {
        self.held.retain(|(held, _)| *held != cookie);
        self.requests.push(Request::Uninhibit(cookie));
    }

    /// What the held inhibitions hold off together: the session manager's
    /// `InhibitedActions`.
    fn inhibited_actions(&self) -> u32 {
        self.held
            .iter()
            .fold(0, |actions, (_, inhibition)| actions | inhibition.flags)
    }
}

/// The object path of the inhibition `cookie`.
fn inhibitor_path(cookie: u32) -> String {
    format!("{SESSION_MANAGER_PATH}/Inhibitor{cookie}")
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

    /// What the session manager was asked since the last
    /// [`Services::forget`], in the order it came.
    #[must_use]
    pub fn requests(&self) -> Vec<Request> {
        self.asked().requests.clone()
    }

    /// Every inhibition the session manager was asked for since the last
    /// [`Services::forget`], held, refused or given back since.
    #[must_use]
    pub fn inhibited(&self) -> Vec<Inhibition> {
        self.asked()
            .requests
            .iter()
            .filter_map(|request| match request {
                Request::Inhibit { inhibition, .. } => Some(inhibition.clone()),
                Request::Uninhibit(_) => None,
            })
            .collect()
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
        self.asked()
            .requests
            .iter()
            .filter_map(|request| match request {
                Request::Uninhibit(cookie) => Some(*cookie),
                Request::Inhibit { .. } => None,
            })
            .collect()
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
        asked.requests.clear();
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
    served(&session, asked, SESSION_MANAGER, SESSION_MANAGER_PATH)?;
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
    let properties = asked.clone();
    let asked = asked.clone();
    let mut registration = connection.register_object(path, &interfaces[0]);
    registration = registration
        .method_call(move |_, _, _, interface, method, parameters, invocation| {
            let mut asked = asked.lock().unwrap_or_else(PoisonError::into_inner);
            match (interface, method) {
                (_, "Inhibit") => inhibited(&mut asked, &parameters, invocation),
                (_, "Uninhibit") => {
                    let (cookie,) = parameters.get::<(u32,)>().unwrap_or_default();
                    let before = asked.inhibited_actions();
                    asked.uninhibit(cookie);
                    let connection = invocation.connection();
                    let (gone, kept) = std::mem::take(&mut asked.objects)
                        .into_iter()
                        .partition::<Vec<_>, _>(|(held, _)| *held == cookie);
                    asked.objects = kept;
                    for (_, object) in gone {
                        let _ = connection.unregister_object(object);
                        announced(&connection, "InhibitorRemoved", cookie, &asked, before);
                    }
                    invocation.return_value(None);
                }
                (_, "GetInhibitors") => {
                    let paths: Vec<glib::variant::ObjectPath> = asked
                        .held
                        .iter()
                        .filter_map(|(cookie, _)| {
                            glib::variant::ObjectPath::try_from(inhibitor_path(*cookie)).ok()
                        })
                        .collect();
                    invocation.return_value(Some(&(paths,).to_variant()));
                }
                (
                    _,
                    "Logout" | "Shutdown" | "Reboot" | "Suspend" | "CanShutdown" | "CanReboot"
                    | "CanSuspend",
                ) => {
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
            drop(asked);
            // What a test waits for on its main context changed here, on
            // the fakes' own.
            crate::wait::announce();
        })
        .property(move |_, _, _, _, _| {
            let asked = properties.lock().unwrap_or_else(PoisonError::into_inner);
            asked.inhibited_actions().to_variant()
        });
    registration.build()?;
    Ok(())
}

/// Announces on `connection` the inhibition `cookie` added or removed --
/// `member` -- and, where what is held off changed from `before`, the
/// session manager's `InhibitedActions`, as gnome-session announces them:
/// the property first, so that a reader of the signal finds it changed.
fn announced(
    connection: &gio::DBusConnection,
    member: &str,
    cookie: u32,
    asked: &Asked,
    before: u32,
) {
    let now = asked.inhibited_actions();
    if now != before {
        let changed = glib::VariantDict::new(None);
        changed.insert_value("InhibitedActions", &now.to_variant());
        let _ = connection.emit_signal(
            None,
            SESSION_MANAGER_PATH,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            Some(&glib::Variant::tuple_from_iter([
                SESSION_MANAGER_NAME.to_variant(),
                changed.end(),
                Vec::<String>::new().to_variant(),
            ])),
        );
    }
    let _ = glib::variant::ObjectPath::try_from(inhibitor_path(cookie)).map(|path| {
        connection.emit_signal(
            None,
            SESSION_MANAGER_PATH,
            SESSION_MANAGER_NAME,
            member,
            Some(&(path,).to_variant()),
        )
    });
}

/// Serves the object of the inhibition `cookie`, `inhibition`, on
/// `connection`: what it holds off and why, as GNOME Shell's dialog reads
/// it.
fn inhibitor_served(
    connection: &gio::DBusConnection,
    cookie: u32,
    inhibition: Inhibition,
) -> Result<gio::RegistrationId, glib::Error> {
    let info = gio::DBusNodeInfo::for_xml(INHIBITOR)?;
    let interfaces = info.interfaces();
    connection
        .register_object(&inhibitor_path(cookie), &interfaces[0])
        .method_call(move |_, _, _, _, method, _, invocation| {
            let value = match method {
                "GetAppId" => inhibition.application.to_variant(),
                "GetReason" => inhibition.why.to_variant(),
                _ => inhibition.flags.to_variant(),
            };
            invocation.return_value(Some(&glib::Variant::tuple_from_iter([value])));
        })
        .build()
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
    // As atomos's session manager refuses an end that busy apps hold off
    // where the shell did not ask the person, before it asks logind; a
    // forced log out (mode 2) heeds nothing.
    let heeding = method != "Logout" || parameters.get::<(u32,)>() != Some((2,));
    let held = heeding && asked.inhibited_actions() & LOGOUT != 0;
    match (asked.ending, method) {
        (
            Ending::Served { .. } | Ending::Refused | Ending::Ungranted,
            "Logout" | "Reboot" | "Shutdown",
        ) if held => {
            invocation.return_dbus_error(
                "org.gnome.SessionManager.GeneralError",
                "busy apps hold the end off, and the desktop shell did not ask the person",
            );
        }
        (Ending::Unserved, _) => invocation.return_gerror(glib::Error::new(
            gio::DBusError::UnknownMethod,
            "the session manager serves the inhibitions alone",
        )),
        (Ending::Refused, "CanSuspend" | "CanReboot" | "CanShutdown" | "Suspend")
        | (Ending::Ungranted, "Suspend" | "Logout" | "Reboot" | "Shutdown") => invocation
            .return_dbus_error(
                "org.freedesktop.DBus.Error.AccessDenied",
                "Permission denied",
            ),
        (Ending::Ungranted, _) => invocation.return_value(Some(&(3_u32,).to_variant())),
        (Ending::Served { suspend, .. }, "CanSuspend") => {
            invocation.return_value(Some(&(suspend,).to_variant()));
        }
        (Ending::Served { reboot, .. }, "CanReboot") => {
            invocation.return_value(Some(&(reboot,).to_variant()));
        }
        (Ending::Served { shutdown, .. }, "CanShutdown") => {
            invocation.return_value(Some(&(shutdown,).to_variant()));
        }
        (Ending::Served { .. } | Ending::Refused, _) => invocation.return_value(None),
    }
}

/// Answers the session manager's `Inhibit(app_id, toplevel_xid, reason,
/// flags)` as [`Asked::answer`] says: a cookie, or a refusal.
fn inhibited(asked: &mut Asked, parameters: &glib::Variant, invocation: gio::DBusMethodInvocation) {
    let (application, _, why, flags) = parameters
        .get::<(String, u32, String, u32)>()
        .unwrap_or_default();
    let inhibition = Inhibition {
        application,
        why,
        flags,
    };
    let before = asked.inhibited_actions();
    match asked.inhibit(inhibition.clone()) {
        Some(0) => invocation.return_value(Some(&(0_u32,).to_variant())),
        Some(cookie) => {
            // Its object served and announced before the call is answered,
            // as gnome-session announces it.
            let connection = invocation.connection();
            asked.objects.extend(
                inhibitor_served(&connection, cookie, inhibition)
                    .ok()
                    .map(|object| (cookie, object)),
            );
            if asked.answer == Answer::Held {
                announced(&connection, "InhibitorAdded", cookie, asked, before);
            }
            invocation.return_value(Some(&(cookie,).to_variant()));
        }
        None => invocation.return_gerror(glib::Error::new(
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

    use super::{Answer, Asked, Error, Inhibition, Request};

    fn asked_by(application: &str) -> Inhibition {
        Inhibition {
            application: application.to_owned(),
            why: String::from("Unsaved"),
            flags: 1,
        }
    }

    #[test]
    fn the_session_manager_answers_each_inhibition_as_told_and_records_every_request_in_order() {
        let mut asked = Asked::default();
        assert_eq!(asked.inhibit(asked_by("held")), Some(1));
        asked.answer = Answer::Unheld;
        assert_eq!(asked.inhibit(asked_by("unheld")), Some(0));
        asked.answer = Answer::Refused;
        assert_eq!(asked.inhibit(asked_by("refused")), None);
        asked.answer = Answer::Held;
        assert_eq!(asked.inhibit(asked_by("again")), Some(2));
        asked.uninhibit(1);
        assert_eq!(
            asked.requests,
            [
                Request::Inhibit {
                    inhibition: asked_by("held"),
                    cookie: 1
                },
                Request::Inhibit {
                    inhibition: asked_by("unheld"),
                    cookie: 0
                },
                Request::Inhibit {
                    inhibition: asked_by("refused"),
                    cookie: 0
                },
                Request::Inhibit {
                    inhibition: asked_by("again"),
                    cookie: 2
                },
                Request::Uninhibit(1),
            ]
        );
        assert_eq!(asked.held, [(2, asked_by("again"))]);
        assert_eq!(asked.cookie, 2);
    }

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
