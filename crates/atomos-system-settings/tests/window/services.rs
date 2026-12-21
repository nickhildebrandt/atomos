// SPDX-License-Identifier: GPL-3.0-or-later

//! The services the pages are fed by, played in the tests' process: a
//! Varlink service on a socket in a shallow directory of the test's own
//! (CONTRIBUTING §5d rule 31: the program connects to it by its path) that
//! answers each call with the replies a test gives it and records what it
//! was asked; and systemd's localed as an object on the harness's private
//! bus, its properties what a test sets, which leaves the bus and comes
//! back as localed does when idle.

use std::cell::RefCell;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use atomos_varlink::message::{self, Call, Message, Reply};
use gio::prelude::*;

use super::said;

/// What a service answers a call with: its replies, in order.
pub(crate) type Answering = dyn Fn(&Call) -> Vec<Reply> + Send + Sync;

/// Where a service of the test's own listens: a directory of the test's,
/// its socket's address known before the service starts.
pub(crate) struct Place {
    /// The directory, removed with it: a shallow one, as the program under
    /// test connects to the socket by the path it is given (§5d rule 31).
    directory: tempfile::TempDir,
}

impl Place {
    /// A new place, no service in it yet.
    pub(crate) fn new() -> Self {
        Self {
            directory: atomos_testkit::shallow::directory("settings")
                .unwrap_or_else(|error| panic!("{}", said(&error))),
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

    /// The service of [`Service::start`], listening at `place`.
    pub(crate) fn start_at(
        place: Place,
        answering: impl Fn(&Call) -> Vec<Reply> + Send + Sync + 'static,
    ) -> Self {
        let listener =
            UnixListener::bind(place.address()).unwrap_or_else(|error| panic!("{}", said(&error)));
        let calls: Arc<Mutex<Vec<Call>>> = Arc::default();
        let stopping: Arc<AtomicBool> = Arc::default();
        let answering: Arc<Answering> = Arc::new(answering);
        let service = Self {
            place,
            calls: calls.clone(),
            stopping: stopping.clone(),
        };
        std::thread::spawn(move || {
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
    pub(crate) fn asked(&self) -> Vec<(String, serde_json::Value)> {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|call| {
                (
                    call.method.clone(),
                    serde_json::Value::Object(call.parameters.clone()),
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
    let serde_json::Value::Object(parameters) =
        serde_json::from_str(parameters).unwrap_or_else(|error| panic!("{}", said(&error)))
    else {
        panic!("{parameters} is no object");
    };
    Reply {
        parameters,
        continues,
        error: None,
    }
}

/// localed's object on the private bus, its properties what a test sets.
pub(crate) struct Buses {
    /// The connection it is on.
    connection: gio::DBusConnection,
    /// localed's properties.
    locale: Arc<Mutex<Vec<(String, glib::Variant)>>>,
    /// Its name's ownership, while it holds the name.
    owner: Rc<RefCell<Option<gio::OwnerId>>>,
}

/// localed's name and interface.
const LOCALE: &str = "org.freedesktop.locale1";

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
        })
    }

    /// The object registered and its name owned.
    fn registered() -> Self {
        // A connection of its own, as localed is another process: the
        // window's proxy then follows another sender, as it does on a
        // machine.
        let address =
            gio::dbus_address_get_for_bus_sync(gio::BusType::Session, gio::Cancellable::NONE)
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
        };
        buses.localed_returns();
        buses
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
            gio::BusType::Session,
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
        let changed = glib::VariantDict::new(None);
        changed.insert_value(name, &value.to_variant());
        let empty: Vec<String> = Vec::new();
        self.connection
            .emit_signal(
                None,
                LOCALE_PATH,
                "org.freedesktop.DBus.Properties",
                "PropertiesChanged",
                Some(&glib::Variant::tuple_from_iter([
                    LOCALE.to_variant(),
                    changed.end(),
                    empty.to_variant(),
                ])),
            )
            .unwrap_or_else(|error| panic!("{}", said(&error)));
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
