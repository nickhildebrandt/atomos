// SPDX-License-Identifier: GPL-3.0-or-later

//! The services the pages are fed by, played in the tests' process: a
//! Varlink service on a socket in the kit's directory of the test's own
//! (CONTRIBUTING §5d rule 31: the program connects to it by its path) that
//! answers each call with the replies a test gives it and records what it
//! was asked; the time service, its interface served by its own server
//! (`atomos-time-interface`'s, the one the time service serves it by), what
//! it says what a test publishes; and systemd's localed and accountsservice
//! as objects on the harness's private bus, their properties what a test
//! sets -- localed leaving the bus and coming back as it does when idle,
//! accountsservice refusing the account where a test says.

use std::cell::{Cell, RefCell};
use std::io::{BufRead as _, BufReader, ErrorKind, Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use atomos_desktop_testkit::wait;
use atomos_testkit::timeout::Timeout;
use atomos_time_interface::server::Product;
use atomos_time_interface::serving::Serving;
use atomos_time_interface::{Standing, Synchronisation};
use atomos_varlink::message::{self, Call, Message, Reply};
use gio::prelude::*;

use super::said;

/// What a service answers a call with: its replies, in order.
pub(crate) type Answering = dyn Fn(&Call) -> Vec<Reply> + Send + Sync;

/// Where a service of the test's own listens: a directory of the test's,
/// its socket's address known before the service starts.
pub(crate) struct Place {
    /// The directory, removed with it: the kit's directory (§5d rule 31),
    /// whose path is short wherever it lies, as the program under test
    /// connects to the socket by the path it is given.
    directory: atomos_testkit::shallow::Directory,
    /// Its socket, where it listens before its service starts.
    listener: Option<UnixListener>,
    /// The connections taken off the socket's queue before the service
    /// started, which the service serves as it starts.
    waiting: RefCell<Vec<UnixStream>>,
}

impl Place {
    /// A new place, no socket in it yet.
    pub(crate) fn new() -> Self {
        Self {
            directory: atomos_testkit::shallow::directory("settings")
                .unwrap_or_else(|error| panic!("{}", said(&error))),
            listener: None,
            waiting: RefCell::default(),
        }
    }

    /// A new place whose socket listens, no service accepting on it yet:
    /// what systemd's socket unit holds before it starts its service, each
    /// connection queued until the service accepts it (systemd.socket(5)).
    pub(crate) fn bound() -> Self {
        let mut place = Self::new();
        let listener =
            UnixListener::bind(place.address()).unwrap_or_else(|error| panic!("{}", said(&error)));
        listener
            .set_nonblocking(true)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        place.listener = Some(listener);
        place
    }

    /// Whether a call waits in the socket's queue: one found is taken off
    /// it, and served first as the service starts.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    pub(crate) fn called(&self) -> bool {
        let Some(listener) = &self.listener else {
            return false;
        };
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_nonblocking(false)
                    .unwrap_or_else(|error| panic!("{}", said(&error)));
                self.waiting.borrow_mut().push(stream);
                true
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                !self.waiting.borrow().is_empty()
            }
            Err(error) => panic!("{}", said(&error)),
        }
    }

    /// Where its service is reached.
    pub(crate) fn address(&self) -> PathBuf {
        self.directory.path().join("socket")
    }
}

/// A Varlink service of the test's own.
pub(crate) struct Service {
    /// Where it listens.
    place: Place,
    /// The calls it was asked, in order.
    calls: Arc<Mutex<Vec<Call>>>,
    /// Whether it is to stop.
    stopping: Arc<AtomicBool>,
}

impl Service {
    /// A service that answers each call with what `answering` gives; a
    /// call it gives nothing for is left unanswered.
    pub(crate) fn start(answering: impl Fn(&Call) -> Vec<Reply> + Send + Sync + 'static) -> Self {
        Self::start_at(Place::new(), answering)
    }

    /// The service of [`Service::start`], listening at `place`: on its
    /// socket where it is bound already ([`Place::bound`]), the calls that
    /// wait there served first.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    pub(crate) fn start_at(
        mut place: Place,
        answering: impl Fn(&Call) -> Vec<Reply> + Send + Sync + 'static,
    ) -> Self {
        let listener = place.listener.take().unwrap_or_else(|| {
            UnixListener::bind(place.address()).unwrap_or_else(|error| panic!("{}", said(&error)))
        });
        listener
            .set_nonblocking(false)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let waiting = place.waiting.take();
        let calls: Arc<Mutex<Vec<Call>>> = Arc::default();
        let stopping: Arc<AtomicBool> = Arc::default();
        let answering: Arc<Answering> = Arc::new(answering);
        let service = Self {
            place,
            calls: calls.clone(),
            stopping: stopping.clone(),
        };
        std::thread::spawn(move || {
            for stream in waiting {
                let calls = calls.clone();
                let answering = answering.clone();
                std::thread::spawn(move || served(stream, &calls, answering.as_ref()));
            }
            for stream in listener.incoming() {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let calls = calls.clone();
                let answering = answering.clone();
                std::thread::spawn(move || served(stream, &calls, answering.as_ref()));
            }
        });
        service
    }

    /// Where it is reached.
    pub(crate) fn address(&self) -> PathBuf {
        self.place.address()
    }

    /// The methods it was asked, in order, each with its parameters.
    pub(crate) fn asked(&self) -> Vec<(String, atomos_json::Value)> {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|call| {
                (
                    call.method.clone(),
                    atomos_json::Value::Object(call.parameters.clone()),
                )
            })
            .collect()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        // The listener waits in accept: a connection wakes it to see it is
        // to stop.
        let _ = UnixStream::connect(self.address());
    }
}

/// Serves one connection: each call read, recorded and answered, until the
/// client ends it.
fn served(stream: UnixStream, calls: &Mutex<Vec<Call>>, answering: &Answering) {
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    loop {
        let mut bytes = Vec::new();
        match reader.read_until(0, &mut bytes) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        bytes.pop();
        let Ok(Message::Call(call)) = message::read(&bytes) else {
            return;
        };
        let replies = answering(&call);
        calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(call);
        for reply in replies {
            let mut written = reply.json();
            written.push(0);
            if writer.write_all(&written).is_err() {
                return;
            }
        }
    }
}

/// A reply with `parameters`, a JSON object; `continues` where more follow.
pub(crate) fn reply(parameters: &str, continues: bool) -> Reply {
    let atomos_json::Value::Object(parameters) =
        atomos_json::from_str(parameters).unwrap_or_else(|error| panic!("{}", said(&error)))
    else {
        panic!("{parameters} is no object");
    };
    Reply {
        parameters,
        continues,
        error: None,
    }
}

/// The time service of the test's own: its interface, `de.ts13.atomos.Time`,
/// served at a place of the test's by the one server the time service
/// serves it by (`atomos_time_interface::serving`), saying what the test
/// publishes; and what that server said of the connections it held, which
/// a wait that missed tells.
pub(crate) struct TimeService {
    /// Where it listens.
    place: Place,
    /// Its socket, bound once and held listening while the service is
    /// stopped, as systemd holds a socket-activated service's.
    listening: Option<UnixListener>,
    /// The server, while the service runs.
    serving: Option<Serving>,
    /// What the server said: a connection refused or ended, and why.
    notes: Arc<Mutex<Vec<String>>>,
}

impl TimeService {
    /// The service started, saying `now` until a test publishes another.
    pub(crate) fn start(now: Synchronisation) -> Self {
        let mut service = Self {
            place: Place::new(),
            listening: None,
            serving: None,
            notes: Arc::default(),
        };
        service.started(now);
        service
    }

    /// Where it is reached.
    pub(crate) fn address(&self) -> PathBuf {
        self.place.address()
    }

    /// `now` published: sent to every watcher, as the time service sends
    /// each change.
    pub(crate) fn publish(&self, now: Synchronisation) {
        self.serving
            .as_ref()
            .unwrap_or_else(|| panic!("the time service is stopped"))
            .publish(now);
    }

    /// The service stopped: its server's thread ended with every
    /// connection, its socket held listening, as systemd holds a stopped
    /// service's socket: a connection made meanwhile waits in it until the
    /// service is started again (decision 0217 as amended 2026-12-24).
    pub(crate) fn stop(&mut self) {
        self.serving = None;
    }

    /// The service started, or started again, on its socket, saying `now`.
    pub(crate) fn started(&mut self, now: Synchronisation) {
        let address = self.address();
        let held = self.listening.get_or_insert_with(|| {
            UnixListener::bind(&address).unwrap_or_else(|error| panic!("{}", said(&error)))
        });
        let listener = held
            .try_clone()
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let notes = Arc::clone(&self.notes);
        self.serving = Some(
            Serving::started(
                listener,
                Product {
                    name: "the tests' time service",
                    version: "0",
                },
                now,
                Box::new(move |(priority, message, line)| {
                    notes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(format!("{priority:?} {}: {line}", message.id));
                }),
            )
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        );
    }

    /// What its server said of the connections it held, in order, as a
    /// wait that missed tells it -- whether the service runs or not.
    pub(crate) fn told(&self) -> impl Fn() -> String + use<> {
        let notes = Arc::clone(&self.notes);
        move || {
            format!(
                "the time service said: {:?}",
                notes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            )
        }
    }
}

/// What the time service says of a clock that stands as `standing`: the
/// rest of what it says that of a clock nothing is known of.
pub(crate) fn standing(standing: Standing) -> Synchronisation {
    Synchronisation {
        standing,
        ..Synchronisation::default()
    }
}

/// localed's and accountsservice's objects on the run's system bus, their
/// properties what a test sets.
pub(crate) struct Buses {
    /// The connection they are on.
    connection: gio::DBusConnection,
    /// localed's properties.
    locale: Arc<Mutex<Vec<(String, glib::Variant)>>>,
    /// localed's name's ownership, while it holds the name.
    owner: Rc<RefCell<Option<gio::OwnerId>>>,
    /// The objects whose every call is refused, read on the bus's own
    /// thread, and how many calls were.
    refused: Arc<Refused>,
    /// The person's properties, as accountsservice says them.
    person: Rc<RefCell<Vec<(String, String)>>>,
    /// Whether accountsservice refuses to find the person.
    refusing: Rc<Cell<bool>>,
}

/// The objects of the tests' services whose every call is refused, and
/// how many calls were.
#[derive(Default)]
struct Refused {
    /// The objects' paths.
    paths: Mutex<Vec<&'static str>>,
    /// How many calls were refused.
    count: AtomicUsize,
}

impl Refused {
    /// Whether the object at `path` is refused.
    fn holds(&self, path: &str) -> bool {
        self.paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&path)
    }

    /// The object at `path` refused, or no longer.
    fn set(&self, path: &'static str, refusing: bool) {
        let mut paths = self
            .paths
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        paths.retain(|held| *held != path);
        if refusing {
            paths.push(path);
        }
    }
}

/// accountsservice's name and interface.
pub(crate) const ACCOUNTS: &str = "org.freedesktop.Accounts";

/// accountsservice's object.
const ACCOUNTS_PATH: &str = "/org/freedesktop/Accounts";

/// The person's object, which `FindUserByName` answers with.
const PERSON_PATH: &str = "/org/freedesktop/Accounts/User1000";

/// The person's interface.
const PERSON: &str = "org.freedesktop.Accounts.User";

/// accountsservice's interfaces, the parts the page asks and reads.
const ACCOUNTS_XML: &str = r#"<node><interface name="org.freedesktop.Accounts">
  <method name="FindUserByName">
    <arg name="name" direction="in" type="s"/>
    <arg name="user" direction="out" type="o"/>
  </method>
</interface><interface name="org.freedesktop.Accounts.User">
  <property name="RealName" type="s" access="read"/>
  <property name="UserName" type="s" access="read"/>
  <property name="IconFile" type="s" access="read"/>
  <signal name="Changed"/>
</interface></node>"#;

/// The person accountsservice says first: a name, an account, no picture.
pub(crate) const PERSON_NAME: &str = "Ada Lovelace";

/// localed's name and interface.
pub(crate) const LOCALE: &str = "org.freedesktop.locale1";

/// localed's object.
const LOCALE_PATH: &str = "/org/freedesktop/locale1";

/// localed's interface, the part the page reads.
const LOCALE_XML: &str = r#"<node><interface name="org.freedesktop.locale1">
  <property name="X11Layout" type="s" access="read"/>
  <property name="X11Variant" type="s" access="read"/>
</interface></node>"#;

thread_local! {
    /// The object, registered once per process: the bus refuses a second
    /// registration of a path.
    static BUSES: Buses = Buses::registered();
}

impl Buses {
    /// The object of this process.
    pub(crate) fn get() -> Self {
        BUSES.with(|buses| Self {
            connection: buses.connection.clone(),
            locale: buses.locale.clone(),
            owner: buses.owner.clone(),
            refused: Arc::clone(&buses.refused),
            person: buses.person.clone(),
            refusing: buses.refusing.clone(),
        })
    }

    /// The object registered and its name owned.
    fn registered() -> Self {
        // A connection of its own, as localed is another process: the
        // window's proxy then follows another sender, as it does on a
        // machine.
        let address =
            gio::dbus_address_get_for_bus_sync(gio::BusType::System, gio::Cancellable::NONE)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        let connection = gio::DBusConnection::for_address_sync(
            &address,
            gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
                | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
            None,
            gio::Cancellable::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)));
        let locale = Arc::new(Mutex::new(vec![
            (String::from("X11Layout"), "de,us".to_variant()),
            (String::from("X11Variant"), "nodeadkeys,".to_variant()),
        ]));
        let info = gio::DBusNodeInfo::for_xml(LOCALE_XML)
            .unwrap_or_else(|error| panic!("{}", said(&error)))
            .lookup_interface(LOCALE)
            .unwrap_or_else(|| panic!("no interface {LOCALE}"));
        let properties = locale.clone();
        connection
            .register_object(LOCALE_PATH, &info)
            .property(move |_, _, _, _, property| {
                properties
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .iter()
                    .find(|(name, _)| name == property)
                    .map_or_else(|| String::new().to_variant(), |(_, value)| value.clone())
            })
            .build()
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let buses = Self {
            connection,
            locale,
            owner: Rc::default(),
            refused: Arc::default(),
            person: Rc::new(RefCell::new(vec![
                (String::from("RealName"), String::from(PERSON_NAME)),
                (String::from("UserName"), String::from("ada")),
                (String::from("IconFile"), String::new()),
            ])),
            refusing: Rc::default(),
        };
        buses.refusing_by_policy();
        buses.accountsservice();
        buses.localed_returns();
        buses
    }

    /// A refusal as a bus's policy says it: every call of a refused object
    /// answered `AccessDenied` before the object sees it, which a
    /// property's reader cannot answer.
    fn refusing_by_policy(&self) {
        let refused = Arc::clone(&self.refused);
        self.connection
            .add_filter(move |connection, message, incoming| {
                if incoming
                    && message.message_type() == gio::DBusMessageType::MethodCall
                    && message
                        .path()
                        .is_some_and(|path| refused.holds(path.as_str()))
                {
                    let refusal = message.new_method_error_literal(
                        "org.freedesktop.DBus.Error.AccessDenied",
                        "the tests' service refuses",
                    );
                    let _ = connection.send_message(&refusal, gio::DBusSendMessageFlags::NONE);
                    refused.count.fetch_add(1, Ordering::SeqCst);
                    return None;
                }
                Some(message.clone())
            });
    }

    /// accountsservice's objects registered, its name owned: the
    /// person found by any name, as the one person of the tests' machine,
    /// or refused where a test says.
    fn accountsservice(&self) {
        let info = gio::DBusNodeInfo::for_xml(ACCOUNTS_XML)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let accounts = info
            .lookup_interface(ACCOUNTS)
            .unwrap_or_else(|| panic!("no interface {ACCOUNTS}"));
        let refusing = self.refusing.clone();
        self.connection
            .register_object(ACCOUNTS_PATH, &accounts)
            .method_call(move |_, _, _, _, _, _, invocation| {
                if refusing.get() {
                    invocation.return_dbus_error(
                        "org.freedesktop.DBus.Error.AccessDenied",
                        "the tests' accountsservice refuses",
                    );
                } else {
                    let path = glib::variant::ObjectPath::try_from(PERSON_PATH)
                        .unwrap_or_else(|error| panic!("{}", said(&error)));
                    invocation.return_value(Some(&(path,).to_variant()));
                }
            })
            .build()
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        let person = info
            .lookup_interface(PERSON)
            .unwrap_or_else(|| panic!("no interface {PERSON}"));
        let properties = self.person.clone();
        self.connection
            .register_object(PERSON_PATH, &person)
            .property(move |_, _, _, _, property| {
                properties
                    .borrow()
                    .iter()
                    .find(|(name, _)| name == property)
                    .map_or_else(String::new, |(_, value)| value.clone())
                    .to_variant()
            })
            .build()
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        gio::bus_own_name_on_connection(
            &self.connection,
            ACCOUNTS,
            gio::BusNameOwnerFlags::NONE,
            |_, _| {},
            |_, _| {},
        );
    }

    /// Sets accountsservice's `name` of the person to `value`, and says so
    /// as accountsservice does.
    pub(crate) fn person(&self, name: &str, value: &str) {
        self.person_held(name, value);
        self.changed(PERSON_PATH, PERSON, name, &value.to_variant());
    }

    /// Sets accountsservice's `name` of the person to `value`, and says
    /// only that the person changed, by accountsservice's own `Changed`
    /// signal, as it does where it writes a picture anew at its place.
    pub(crate) fn person_rewritten(&self, name: &str, value: &str) {
        self.person_held(name, value);
        self.connection
            .emit_signal(None, PERSON_PATH, PERSON, "Changed", None)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }

    /// Holds `value` as the person's `name`.
    fn person_held(&self, name: &str, value: &str) {
        let mut held = self.person.borrow_mut();
        held.retain(|(held, _)| held != name);
        held.push((name.to_owned(), value.to_owned()));
    }

    /// Whether accountsservice refuses this account the person's object.
    pub(crate) fn person_refusing(&self, refusing: bool) {
        self.refused.set(PERSON_PATH, refusing);
    }

    /// How many calls the refused objects were asked.
    pub(crate) fn refusals(&self) -> usize {
        self.refused.count.load(Ordering::SeqCst)
    }

    /// Runs the main context until every call the window's connection sent
    /// before now has been answered by these services, and the answers
    /// taken in: these services are pinged from that connection
    /// ([`wait::answered_through`]).
    pub(crate) fn answered(&self) {
        let name = self
            .connection
            .unique_name()
            .unwrap_or_else(|| panic!("the services' connection has no name"));
        let window = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        wait::answered_through(&window, &name);
    }

    /// Whether accountsservice refuses to find the person.
    pub(crate) fn refusing(&self, refusing: bool) {
        self.refusing.set(refusing);
    }

    /// Says that `object`'s `interface`'s `name` changed to `value`.
    fn changed(&self, object: &str, interface: &str, name: &str, value: &glib::Variant) {
        let changed = glib::VariantDict::new(None);
        changed.insert_value(name, value);
        let empty: Vec<String> = Vec::new();
        self.connection
            .emit_signal(
                None,
                object,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                Some(&glib::Variant::tuple_from_iter([
                    interface.to_variant(),
                    changed.end(),
                    empty.to_variant(),
                ])),
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }

    /// localed takes its name: it starts, or comes back.
    pub(crate) fn localed_returns(&self) {
        let owner = gio::bus_own_name_on_connection(
            &self.connection,
            LOCALE,
            gio::BusNameOwnerFlags::NONE,
            |_, _| {},
            |_, _| {},
        );
        self.owner.replace(Some(owner));
    }

    /// localed gives its name up, as it does when it has been idle a while
    /// (systemd's `bus_event_loop_with_idle`).
    pub(crate) fn localed_exits(&self) {
        if let Some(owner) = self.owner.take() {
            gio::bus_unown_name(owner);
        }
    }

    /// Whether localed's name has an owner, as a proxy of the test's own
    /// on the bus sees it.
    pub(crate) fn localed_owned() -> bool {
        gio::DBusProxy::for_bus_sync(
            gio::BusType::System,
            gio::DBusProxyFlags::DO_NOT_LOAD_PROPERTIES | gio::DBusProxyFlags::DO_NOT_AUTO_START,
            None,
            LOCALE,
            LOCALE_PATH,
            LOCALE,
            gio::Cancellable::NONE,
        )
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .name_owner()
        .is_some()
    }

    /// Sets localed's `name` to `value`, and says so as localed does.
    pub(crate) fn locale(&self, name: &str, value: &str) {
        self.held(name, value);
        self.changed(LOCALE_PATH, LOCALE, name, &value.to_variant());
    }

    /// Sets localed's `name` to `value` without saying so: what it reads
    /// as it starts again.
    pub(crate) fn held(&self, name: &str, value: &str) {
        let mut held = self
            .locale
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.retain(|(held, _)| held != name);
        held.push((name.to_owned(), value.to_variant()));
    }
}

/// A listener's thread of the test's own, playing a time service that cuts
/// its first watcher off (the Date & Time page's window test of a watch
/// watched again), ended and waited for as it is dropped, however the test
/// ends: told to end, the connections it took shut down -- a read of a
/// call the page never wrote, its main loop no longer turning as a failed
/// test unwinds, ends -- and its wait in accept woken by a connection.
pub(crate) struct Listening {
    /// Where it listens.
    address: PathBuf,
    /// The watches it was asked for.
    pub(crate) accepted: Arc<AtomicUsize>,
    /// What it says on a connection that asks [`PROBE`].
    count: mpsc::Receiver<(usize, usize)>,
    /// Whether it is to end.
    ending: Arc<AtomicBool>,
    /// The connections it took.
    taken: Arc<Mutex<Vec<UnixStream>>>,
    /// The thread.
    thread: Option<JoinHandle<()>>,
}

impl Listening {
    /// A listener at `address` that answers the first watch with a
    /// synchronised clock and ends it, as the time service's server cuts
    /// off a watcher fallen behind, and answers each later one alike and
    /// holds it open, as a watch is.
    pub(crate) fn started(address: PathBuf) -> Self {
        let listener =
            UnixListener::bind(&address).unwrap_or_else(|error| panic!("{}", said(&error)));
        let accepted = Arc::new(AtomicUsize::new(0));
        let ending = Arc::new(AtomicBool::new(false));
        let taken = Arc::new(Mutex::new(Vec::new()));
        let (counted, count) = mpsc::channel();
        let thread = {
            let accepted = Arc::clone(&accepted);
            let ending = Arc::clone(&ending);
            let taken = Arc::clone(&taken);
            std::thread::spawn(move || listened(&listener, &accepted, &ending, &taken, &counted))
        };
        Self {
            address,
            accepted,
            count,
            ending,
            taken,
            thread: Some(thread),
        }
    }

    /// The watches the listener was asked for, and how many of those it
    /// holds the page holds open, asked on a connection of the test's own:
    /// the listener takes connections in the order they came, so that it
    /// answers after any watch asked before.
    pub(crate) fn probed(&self) -> (usize, usize) {
        let mut probe =
            UnixStream::connect(&self.address).unwrap_or_else(|error| panic!("{}", said(&error)));
        probe
            .write_all(PROBE)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        self.count
            .recv_timeout(Timeout::Answer.duration())
            .unwrap_or_else(|error| panic!("the listener did not say its count: {}", said(&error)))
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        {
            // Under the lock the thread keeps a connection by: one it takes
            // from now on is not read.
            let taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
            self.ending.store(true, Ordering::SeqCst);
            for taken in taken.iter() {
                let _ = taken.shutdown(Shutdown::Both);
            }
        }
        let _ = UnixStream::connect(&self.address);
        let _ = self.thread.take().map(JoinHandle::join);
    }
}

/// What a test asks a [`Listening`] on a connection of its own: how many
/// watches it was asked for by then.
const PROBE: &[u8] = b"how many watches\0";

/// The listener's thread: each connection `listener` takes kept in `taken`
/// until `ending`, its call read; [`PROBE`] answered on `counted`, each
/// watch counted in `accepted` and answered.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn listened(
    listener: &UnixListener,
    accepted: &AtomicUsize,
    ending: &AtomicBool,
    taken: &Mutex<Vec<UnixStream>>,
    counted: &mpsc::Sender<(usize, usize)>,
) {
    let mut held = Vec::new();
    for stream in listener.incoming() {
        let stream = stream.unwrap_or_else(|error| panic!("{}", said(&error)));
        {
            let mut taken = taken.lock().unwrap_or_else(PoisonError::into_inner);
            if ending.load(Ordering::SeqCst) {
                return;
            }
            if let Ok(kept) = stream.try_clone() {
                taken.push(kept);
            }
        }
        let mut call = Vec::new();
        BufReader::new(&stream)
            .read_until(0, &mut call)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        if call == PROBE {
            let open = held.iter().filter(|held| still_open(held)).count();
            let _ = counted.send((accepted.load(Ordering::SeqCst), open));
            held.push(stream);
            continue;
        }
        // Counted before the answer is written: the page's reading of it,
        // on the main loop, comes after the count, and the wait on the
        // count is woken by that reading.
        let watches = accepted.fetch_add(1, Ordering::SeqCst);
        let mut written = standing(Standing::Synchronised).reply(true).json();
        written.push(0);
        (&stream)
            .write_all(&written)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        // The first watch ended as the server cuts one off -- shut down, its
        // kept twin holding it open otherwise -- the next held open, as a
        // watch is.
        if watches > 0 {
            held.push(stream);
        } else {
            stream
                .shutdown(Shutdown::Both)
                .unwrap_or_else(|error| panic!("{}", said(&error)));
        }
    }
}

/// Whether the page holds `watch` open: nothing to read, and no end.
fn still_open(watch: &UnixStream) -> bool {
    watch.set_nonblocking(true).is_ok()
        && matches!(
            (&*watch).read(&mut [0_u8; 1]),
            Err(error) if error.kind() == ErrorKind::WouldBlock
        )
}
