// SPDX-License-Identifier: Apache-2.0

//! The program on a session bus of the test's own (atomos's broker) and on
//! its own socket: a secret stored on the socket and read on the bus, with
//! a monitor of the bus that finds the secret nowhere in what the bus
//! carried -- the breaker -- and finds the item's attribute there, the
//! control that it saw the traffic; every caller told by the unit its
//! process runs in, the Secret portal's back end answering its front end's
//! alone; a change kept before it is answered, and undone where it cannot
//! be; the store kept across a restart, sealed; one provider at a time; and
//! each start that cannot be, said.

mod common;

use std::cell::RefCell;
use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::num::NonZeroU32;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Instant;

use atomos_cryptography::secret_service::{Exchange, TransferKey};
use atomos_dbus::authentication::{Client, GREETING};
use atomos_dbus::connection::{Connection, Credentials, Error};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{BUS, BUS_PATH, MONITORING, PEER};
use atomos_dbus::value::{Array, Value};
use atomos_journal::entry::FieldName;
use atomos_journal::message::journal::CONNECTION_CLOSED_AS_IT_CAME;
use atomos_journal::message::secret_service::{
    APP, COLLECTION as COLLECTION_FIELD, CONNECTION, ITEM, PROGRAM, SECRET_SERVICE_CHANGE_UNDONE,
    SECRET_SERVICE_CONNECTION_NOT_AUTHENTICATED, SECRET_SERVICE_ENDED, SECRET_SERVICE_NOT_STARTED,
    SECRET_SERVICE_PORTAL_REFUSED, SECRET_SERVICE_PORTAL_SECRET_HANDED,
    SECRET_SERVICE_PORTAL_SECRET_MADE, SECRET_SERVICE_SECRET_GIVEN, SECRET_SERVICE_SECRET_KEPT,
    SECRET_SERVICE_SERVING, SECRET_STORE_LOST,
};
use atomos_journal::notify::Systemd;
use atomos_journal::{Priority, Recorded, Recording, Sending};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::unit::Placement;
use atomos_secret_service::program::{
    self, CALLERS, MOST_CONNECTIONS, NAME, Places, SOCKET, Unidentified, identified,
    identified_peer, refusal, serve, told,
};
use atomos_secret_service::service::Program;
use atomos_secret_service::store::{FILE, MAGIC};
use atomos_secret_service::transfer::{byte_array, bytes_value};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_testkit::peers::own_uid;

use common::{
    Bus, DEFAULT, DH, PATIENCE, SERVICE, attributes, connected, item_properties, object_paths,
    path, paths_of, secret, watched_bus,
};

const SERVICE_INTERFACE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";
const PORTAL: &str = "org.freedesktop.impl.portal.Secret";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";

/// The value of `entry`'s field `name`, where it has it.
fn field<'a>(entry: &'a Recorded, name: &FieldName) -> Option<&'a str> {
    entry
        .fields
        .iter()
        .find(|(field, _)| field == name.word())
        .map(|(_, value)| value.as_str())
}

/// Whether `entry` is an audit record of the item numbered `number` in
/// `login` -- said at info, as an audit record -- for the program `program`
/// on the connection `connection`.
fn of_the_item(entry: &Recorded, number: &str, program: &str, connection: &str) -> bool {
    entry.audit
        && entry.priority == Priority::Info
        && field(entry, &PROGRAM) == Some(program)
        && field(entry, &CONNECTION) == Some(connection)
        && field(entry, &COLLECTION_FIELD) == Some("login")
        && field(entry, &ITEM) == Some(number)
}

/// A monitor of a bus: everything it carries, copied.
struct Monitor(Connection);

impl Monitor {
    /// A monitor of `bus`, made before anything it is to see.
    fn of(bus: &Bus) -> Self {
        let mut connection = connected(bus);
        let rules = Array::new(Type::String, Vec::new()).expect("no rules: everything");
        let monitor = Message::method_call(BUS_PATH, "BecomeMonitor")
            .and_then(|call| call.with_interface(MONITORING))
            .and_then(|call| call.with_destination(BUS.word()))
            .and_then(|call| call.with_body(vec![rules.into(), 0_u32.into()]))
            .expect("a call");
        connection
            .call(&monitor, PATIENCE)
            .expect("a monitor of the bus");
        Self(connection)
    }

    /// Every message the bus carried until one that `last` holds of, each
    /// as its bytes.
    fn until(&mut self, last: impl Fn(&Message) -> bool) -> Vec<Vec<u8>> {
        let mut seen = Vec::new();
        loop {
            let message = self
                .0
                .receive(PATIENCE)
                .expect("the bus")
                .expect("the message waited for came");
            seen.push(
                message
                    .encode(NonZeroU32::MIN)
                    .expect("a message carried is written again"),
            );
            if last(&message) {
                return seen;
            }
        }
    }

    /// Until the provider took its name.
    fn provider_named(&mut self) {
        self.until(|message| {
            message
                .member()
                .is_some_and(|member| member.as_ref() == "NameOwnerChanged")
                && message.body().is_ok_and(|body| {
                    body.first().and_then(Value::string) == Some(NAME.word())
                        && body
                            .get(2)
                            .and_then(Value::string)
                            .is_some_and(|owner| !owner.is_empty())
                })
        });
    }
}

/// What the provider said, heard as it was said on its own thread, and
/// kept: each read is everything said so far.
struct Heard {
    receiver: mpsc::Receiver<Recorded>,
    kept: RefCell<Recording>,
}

impl Heard {
    /// Everything said so far, in order.
    fn recording(&self) -> Recording {
        let mut kept = self.kept.borrow_mut();
        kept.entries.extend(self.receiver.try_iter());
        kept.clone()
    }
}

/// The provider, serving on its own thread.
struct Provider {
    said: Heard,
    ended: mpsc::Receiver<u8>,
    socket: PathBuf,
}

/// The machine's processes, where every caller is told as it runs.
fn machine() -> PathBuf {
    PathBuf::from("/proc")
}

/// A tree of processes under `directory` where the test's own process --
/// every caller of a test is -- runs in `unit` of the person's manager
/// (as `app.slice/app-org.example.App.service`): its root.
fn placed_in(directory: &Path, unit: &str) -> PathBuf {
    let processes = directory.join("processes");
    let own = processes.join(std::process::id().to_string());
    std::fs::create_dir_all(&own).expect("the process's directory");
    let uid = own_uid();
    std::fs::write(
        own.join("cgroup"),
        format!("0::/user.slice/user-{uid}.slice/user@{uid}.service/{unit}\n"),
    )
    .expect("its group");
    processes
}

/// Where a provider keeps things: a shallow directory, as a socket's path
/// is short.
fn places(directory: &Path, bus: &Bus) -> Places {
    Places {
        data: directory.join("data"),
        runtime: directory.join("run"),
        bus: bus.address().to_owned(),
    }
}

impl Provider {
    /// A provider at `places` on `bus`, telling its callers by their
    /// processes under `processes`, serving once this returns: its name
    /// taken, and a call on the bus answered, as a client of the socket
    /// makes sure of it (decision 0242 point 2).
    fn start(places: Places, processes: PathBuf, bus: &Bus, monitor: &mut Monitor) -> Self {
        let provider = Self::named(places, processes, monitor);
        let mut client = connected(bus);
        let ping = Message::method_call(SERVICE, "Ping")
            .and_then(|call| call.with_interface(PEER))
            .and_then(|call| call.with_destination(NAME.word()))
            .expect("a call");
        client.call(&ping, PATIENCE).expect("the provider answers");
        provider
    }

    /// A provider at `places` on the bus `monitor` watches, telling its
    /// callers by their processes under `processes`, returned the moment
    /// the bus says its name is taken, and nothing more waited for.
    fn named(places: Places, processes: PathBuf, monitor: &mut Monitor) -> Self {
        let (saying, receiver) = mpsc::channel();
        let said = Heard {
            receiver,
            kept: RefCell::default(),
        };
        let mut journal = Sending(saying);
        let socket = places.runtime.join(SOCKET);
        let (sender, ended) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(serve(
                &places,
                &processes,
                &mut Systemd::default(),
                &mut journal,
            ));
        });
        monitor.provider_named();
        Self {
            said,
            ended,
            socket,
        }
    }

    /// A connection to its socket.
    fn direct(&self) -> PeerConnection {
        PeerConnection::open(&format!("unix:path={}", self.socket.display()), PATIENCE)
            .expect("a connection to the socket")
    }

    /// The exit code, once its bus went.
    fn ended(&self) -> u8 {
        self.ended
            .recv_timeout(PATIENCE)
            .expect("the provider ends")
    }
}

/// `member` of `interface` -- one of freedesktop.org's, the Secret Service
/// specification's or D-Bus's own -- on `path`, with `body`, as a call to
/// the provider.
fn method(path: &str, interface: &'static str, member: &str, body: Vec<Value>) -> Message {
    Message::method_call(path, member)
        .and_then(|call| {
            call.with_interface(ReverseDomainName::standard(
                Standard::FreeDesktop,
                interface,
            ))
        })
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// The body of the answer to `call` on the socket.
fn on_the_socket(direct: &mut PeerConnection, call: &Message) -> Vec<Value> {
    direct
        .call(call, PATIENCE)
        .expect("an answer")
        .body()
        .expect("a body")
        .to_vec()
}

/// Whether somebody owns the provider's name on `bus`, as the bus says.
fn name_owned(bus: &Bus) -> bool {
    let owned = on_the_bus(
        &mut connected(bus),
        &Message::method_call(BUS_PATH, "NameHasOwner")
            .and_then(|call| call.with_interface(BUS))
            .and_then(|call| call.with_destination(BUS.word()))
            .and_then(|call| call.with_body(vec![NAME.word().into()]))
            .expect("a call"),
    );
    owned[0]
        .boolean()
        .unwrap_or_else(|| panic!("a boolean, not {owned:?}"))
}

/// The body of the answer to `call` on the bus.
fn on_the_bus(client: &mut Connection, call: &Message) -> Vec<Value> {
    client
        .call(call, PATIENCE)
        .expect("an answer")
        .body()
        .expect("a body")
        .to_vec()
}

/// The name of the error `call` is answered with on the bus.
fn refused_on_the_bus(client: &mut Connection, call: &Message) -> String {
    match client.call(call, PATIENCE) {
        Err(Error::Refused { name, .. }) => name,
        other => panic!("a refusal, not {other:?}"),
    }
}

/// An encrypted session opened on the bus: its path, and its key.
fn encrypted(client: &mut Connection) -> (String, TransferKey) {
    let exchange = Exchange::new().expect("a pair");
    let opened = on_the_bus(
        client,
        &method(
            SERVICE,
            SERVICE_INTERFACE,
            "OpenSession",
            vec![
                DH.into(),
                Value::Variant(Box::new(bytes_value(&exchange.public().expect("public")))),
            ],
        ),
    );
    let theirs = byte_array(opened[0].variant().expect("a variant")).expect("their value");
    (
        opened[1].string_or_path().expect("a session").to_owned(),
        exchange.agree(&theirs).expect("agreed"),
    )
}

/// `secret`, stored on the socket with an attribute `purpose`, plain: the
/// item's path.
fn stored(direct: &mut PeerConnection, label: &str, purpose: &str, value: &[u8]) -> String {
    let opened = on_the_socket(
        direct,
        &method(
            SERVICE,
            SERVICE_INTERFACE,
            "OpenSession",
            vec!["plain".into(), Value::Variant(Box::new("".into()))],
        ),
    );
    let session = opened[1].string_or_path().expect("a session").to_owned();
    let made = on_the_socket(
        direct,
        &method(
            DEFAULT,
            COLLECTION,
            "CreateItem",
            vec![
                item_properties(label, &[("purpose", purpose)]),
                secret(&session, b"", value, "text/plain"),
                true.into(),
            ],
        ),
    );
    made[0].string_or_path().expect("an item").to_owned()
}

/// A secret no other message of a test carries.
const SECRET: &[u8] = b"the breaker's secret, 7d1e0c52a9f4b3e8";

/// The attribute the secret is found by, which is no secret and crosses
/// the bus: the breaker's control.
const PURPOSE: &str = "the breaker's control, 52a9f4b3e87d1e0c";

/// Holds `provider`'s records of the item at `item`, handed out on the
/// connection `unique` and kept on the socket's: each caller named by the
/// unit its process runs in, and the item by its collection and its number
/// there -- never by its label, the person's words (CONTRIBUTING §12d,
/// REQ-SEC-250).
fn said_by_its_number(provider: &Provider, item: &str, unique: &str) {
    let breaker = "app.slice/app-org.example.Breaker.service";
    let number = item.rsplit('/').next().expect("the item's number");
    let recording = provider.said.recording();
    for (message, connection) in [
        (&SECRET_SERVICE_SECRET_GIVEN, unique.to_owned()),
        (&SECRET_SERVICE_SECRET_KEPT, "1".to_owned()),
    ] {
        let said = recording.of(message);
        assert!(
            said.iter()
                .any(|entry| of_the_item(entry, number, breaker, &connection)),
            "{said:?}"
        );
    }
    assert!(
        recording.entries.iter().all(|entry| {
            !entry.text.contains("\"Breaker\"")
                && entry.fields.iter().all(|(_, value)| value != "Breaker")
        }),
        "{recording:?}"
    );
}

#[test]
fn a_secret_stored_on_the_socket_and_read_on_the_bus_never_crosses_the_bus_unencrypted() {
    let bus = watched_bus();
    let mut monitor = Monitor::of(&bus);
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let provider = Provider::start(
        places(directory.path(), &bus),
        placed_in(
            directory.path(),
            "app.slice/app-org.example.Breaker.service",
        ),
        &bus,
        &mut monitor,
    );
    let mut direct = provider.direct();
    let item = stored(&mut direct, "Breaker", PURPOSE, SECRET);

    // On the bus: plain refused, then a session of the encrypted transfer.
    let mut client = connected(&bus);
    let plain = method(
        SERVICE,
        SERVICE_INTERFACE,
        "OpenSession",
        vec!["plain".into(), Value::Variant(Box::new("".into()))],
    );
    assert_eq!(
        refused_on_the_bus(&mut client, &plain),
        "org.freedesktop.DBus.Error.NotSupported"
    );
    let (session, key) = encrypted(&mut client);
    let found = on_the_bus(
        &mut client,
        &method(
            SERVICE,
            SERVICE_INTERFACE,
            "SearchItems",
            vec![attributes(&[("purpose", PURPOSE)])],
        ),
    );
    assert_eq!(paths_of(&found[0]), std::slice::from_ref(&item));
    let secrets = on_the_bus(
        &mut client,
        &method(
            SERVICE,
            SERVICE_INTERFACE,
            "GetSecrets",
            vec![object_paths(&[&item]), path(&session)],
        ),
    );
    let handed = secrets[0]
        .array()
        .expect("a dictionary")
        .items()
        .iter()
        .find_map(|entry| match entry {
            Value::DictEntry(entry) if entry.0.string_or_path() == Some(item.as_str()) => {
                entry.1.fields()
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("the item's secret in {secrets:?}"))
        .to_vec();
    let iv = byte_array(&handed[1]).expect("its parameters");
    let iv: [u8; 16] = iv.try_into().expect("an IV");
    let read = key
        .decrypt(&iv, &byte_array(&handed[2]).expect("its value"))
        .expect("decrypted");
    assert_eq!(read.expose_secret(), SECRET);

    // Everything the bus carried, until the answer to GetSecrets.
    let unique = client.unique_name().to_string();
    let seen = monitor.until(|message| {
        message.kind() == Kind::MethodReturn
            && message
                .destination()
                .is_some_and(|to| to.to_string() == unique)
            && message.signature().as_ref() == "a{o(oayays)}"
    });
    let carries = |needle: &[u8]| {
        seen.iter()
            .any(|bytes| bytes.windows(needle.len()).any(|at| at == needle))
    };
    assert!(
        carries(PURPOSE.as_bytes()),
        "the monitor saw the search: the control"
    );
    assert!(!carries(SECRET), "the secret crossed the bus unencrypted");

    said_by_its_number(&provider, &item, &unique);
}

#[test]
fn the_secret_portal_s_back_end_answers_its_front_end_alone() {
    let bus = watched_bus();
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    // At first where the test's process runs cannot be read: no file.
    let processes = directory.path().join("processes");
    std::fs::create_dir_all(&processes).expect("the processes' directory");
    // The monitor goes once the provider serves: a monitor is handed a copy
    // of every descriptor a message carries, and one it never reads would
    // hold the pipe's end open.
    let provider = Provider::start(
        places(directory.path(), &bus),
        processes,
        &bus,
        &mut Monitor::of(&bus),
    );
    let mut client = connected(&bus);
    let retrieve = |client: &mut Connection| -> Result<Vec<u8>, String> {
        let (mut reader, writer) = std::io::pipe().expect("a pipe");
        let options = Array::dictionary(Type::String, Type::Variant, Vec::new()).expect("options");
        let call = method(
            PORTAL_PATH,
            PORTAL,
            "RetrieveSecret",
            vec![
                path("/org/freedesktop/portal/desktop/request/1_1/t"),
                "org.example.App".into(),
                Value::UnixFd(0),
                Value::Array(options),
            ],
        )
        .with_fds(vec![OwnedFd::from(writer)]);
        match client.call(&call, PATIENCE) {
            Ok(answer) => {
                assert_eq!(answer.body().expect("a body")[0], Value::from(0_u32));
                drop(call);
                let mut secret = Vec::new();
                reader.read_to_end(&mut secret).expect("the secret");
                Ok(secret)
            }
            Err(Error::Refused { name, .. }) => Err(name),
            Err(error) => panic!("an answer, not {}", atomos_error::said(&error)),
        }
    };
    assert_eq!(
        retrieve(&mut client),
        Err("org.freedesktop.DBus.Error.AccessDenied".to_owned())
    );
    // Told as a process that could not be told -- `untold`, and why in the
    // text.
    let recording = provider.said.recording();
    let refused = recording.of(&SECRET_SERVICE_PORTAL_REFUSED);
    assert!(
        refused.len() == 1
            && refused[0].audit
            && refused[0].priority == Priority::Info
            && field(refused[0], &PROGRAM) == Some("untold")
            && refused[0]
                .text
                .contains("where its process runs could not be read: ")
            && field(refused[0], &CONNECTION) == Some(client.unique_name().to_string().as_str()),
        "{refused:?}"
    );
    // The test's process is the front end: the bus hands over its pidfd,
    // and it runs in the front end's unit -- the same connection, asked
    // again, as what could not be told is not remembered.
    placed_in(directory.path(), "session.slice/atomos-portal.service");
    let first = retrieve(&mut client).expect("the front end is answered");
    assert_eq!(first.len(), 64);
    assert_eq!(
        retrieve(&mut client).expect("again"),
        first,
        "an app's secret is kept"
    );
    // Made once, and handed each time, each said by the app's id.
    let apps = |message| -> Vec<Option<String>> {
        provider
            .said
            .recording()
            .of(message)
            .iter()
            .map(|entry| {
                assert!(entry.audit && entry.priority == Priority::Info, "{entry:?}");
                field(entry, &APP).map(str::to_owned)
            })
            .collect()
    };
    let app = Some("org.example.App".to_owned());
    assert_eq!(
        apps(&SECRET_SERVICE_PORTAL_SECRET_MADE),
        std::slice::from_ref(&app)
    );
    assert_eq!(
        apps(&SECRET_SERVICE_PORTAL_SECRET_HANDED),
        [app.clone(), app]
    );

    // The control: a caller in an app's unit -- a connection of its own,
    // as a sender is told once.
    placed_in(directory.path(), "app.slice/app-org.example.App.service");
    let mut app = connected(&bus);
    assert_eq!(
        retrieve(&mut app),
        Err("org.freedesktop.DBus.Error.AccessDenied".to_owned())
    );
    let recording = provider.said.recording();
    let refused = recording.of(&SECRET_SERVICE_PORTAL_REFUSED);
    assert!(
        refused.len() == 2
            && refused[1].audit
            && field(refused[1], &PROGRAM) == Some("app.slice/app-org.example.App.service")
            && field(refused[1], &CONNECTION) == Some(app.unique_name().to_string().as_str()),
        "{refused:?}"
    );
    // The front end, told when it first called, is answered still.
    assert_eq!(retrieve(&mut client).expect("again"), first);
}

/// Verifies: REQ-SECRETS-85, REQ-SECRETS-96. Technique: scenario. Oracle:
/// specification.
///
/// Kept, ended and started again: the store sealed on disk, its file and
/// the key's the person's alone (`0600`) in directories the provider made
/// hers alone (`0700`), and read back by the next start; a second start
/// while one serves refused, on the bus's name or on the runtime directory
/// the first holds, and the first's socket left to it.
#[test]
fn the_secrets_are_kept_sealed_across_a_restart_and_one_provider_serves_at_a_time() {
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let (item, said) = {
        let mut bus = watched_bus();
        let mut monitor = Monitor::of(&bus);
        let provider = Provider::start(
            places(directory.path(), &bus),
            machine(),
            &bus,
            &mut monitor,
        );
        let mut direct = provider.direct();
        let item = stored(&mut direct, "Kept", "kept", SECRET);
        // The provider made its process undumpable: the test's, here.
        assert!(!atomos_syscall::process::dumpable().expect("asked"));

        // A second provider on the same bus starts not.
        assert_eq!(
            not_started(&places(&directory.path().join("other"), &bus)),
            atomos_error::said(&program::Error::Taken)
        );
        // Nor does one in the same runtime directory, which the first holds:
        // the socket the first serves on is left to it.
        assert_eq!(
            not_started(&places(directory.path(), &bus)),
            atomos_error::said(&program::Error::Held)
        );
        let mut again = provider.direct();
        let opened = on_the_socket(
            &mut again,
            &method(
                SERVICE,
                SERVICE_INTERFACE,
                "OpenSession",
                vec!["plain".into(), Value::Variant(Box::new("".into()))],
            ),
        );
        assert!(opened[1].string_or_path().is_some(), "{opened:?}");

        bus.stop();
        assert_eq!(provider.ended(), 1);
        let recording = provider.said.recording();
        let ended = recording.of(&SECRET_SERVICE_ENDED);
        assert!(
            ended.len() == 1 && ended[0].priority == Priority::Error,
            "{recording:?}"
        );
        (item, format!("{recording:?}"))
    };

    // Sealed on disk: the secret is not in the file, and the store, the key
    // and the directories they are in are the person's alone.
    let data = directory.path().join("data");
    let sealed = std::fs::read(data.join(FILE)).unwrap_or_else(|error| {
        panic!(
            "the store: {}; the provider said:\n{said}",
            atomos_error::said(&error)
        )
    });
    assert!(sealed.starts_with(MAGIC));
    assert!(!sealed.windows(SECRET.len()).any(|at| at == SECRET));
    let mode = |path: &Path| {
        let found = std::fs::metadata(path).expect("there");
        std::os::unix::fs::PermissionsExt::mode(&found.permissions()) & 0o777
    };
    assert_eq!(mode(&data.join("key")), 0o600, "the key");
    assert_eq!(mode(&data.join(FILE)), 0o600, "the store");
    assert_eq!(mode(&data), 0o700, "the data directory");
    assert_eq!(
        mode(&directory.path().join("run")),
        0o700,
        "the runtime directory"
    );

    let bus = watched_bus();
    let mut monitor = Monitor::of(&bus);
    let provider = Provider::start(
        places(directory.path(), &bus),
        machine(),
        &bus,
        &mut monitor,
    );
    let mut direct = provider.direct();
    let opened = on_the_socket(
        &mut direct,
        &method(
            SERVICE,
            SERVICE_INTERFACE,
            "OpenSession",
            vec!["plain".into(), Value::Variant(Box::new("".into()))],
        ),
    );
    let session = opened[1].string_or_path().expect("a session").to_owned();
    let read = on_the_socket(
        &mut direct,
        &method(
            &item,
            "org.freedesktop.Secret.Item",
            "GetSecret",
            vec![path(&session)],
        ),
    );
    let fields = read[0].fields().expect("a secret");
    assert_eq!(byte_array(&fields[2]).expect("its value"), SECRET);
    serving_said_by_its_place(&provider);
}

/// Verifies: REQ-SECRETS-69. Technique: scenario. Oracle: specification
/// (decision 0242 point 2).
///
/// The moment the bus says the provider's name is taken, its socket
/// listens: connected to at once, with no call on the bus answered first,
/// and a call on it answered -- the provider asks for the name last.
/// Escape: ESC-140.
#[test]
fn the_socket_listens_once_the_name_is_taken() {
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let bus = watched_bus();
    let mut monitor = Monitor::of(&bus);
    let provider = Provider::named(places(directory.path(), &bus), machine(), &mut monitor);
    let mut direct = provider.direct();
    let opened = on_the_socket(
        &mut direct,
        &method(
            SERVICE,
            SERVICE_INTERFACE,
            "OpenSession",
            vec!["plain".into(), Value::Variant(Box::new("".into()))],
        ),
    );
    assert!(opened[1].string_or_path().is_some(), "{opened:?}");
}

/// What a start at `places` that cannot be says, once, as its failure,
/// at error: its one line.
fn not_started(places: &Places) -> String {
    let mut journal = Recording::default();
    assert_eq!(
        serve(places, &machine(), &mut Systemd::default(), &mut journal),
        1
    );
    assert_eq!(
        journal.said(),
        [SECRET_SERVICE_NOT_STARTED.id],
        "{journal:?}"
    );
    assert_eq!(journal.entries[0].priority, Priority::Error);
    journal.entries[0].text.clone()
}

/// Holds `provider`'s one line that it serves, said at info, with its
/// socket said by its place in the runtime directory, never by a path that
/// names the person (CONTRIBUTING §12d, REQ-SEC-250).
fn serving_said_by_its_place(provider: &Provider) {
    let recording = provider.said.recording();
    let serving = recording.of(&SECRET_SERVICE_SERVING);
    assert!(
        serving.len() == 1 && serving[0].priority == Priority::Info,
        "{serving:?}"
    );
    assert_eq!(
        serving[0].text,
        "serves the person's 1 secrets in 1 collections, as org.freedesktop.secrets on the \
         session bus and on its socket, atomos-secret-service/socket in the person's runtime \
         directory"
    );
}

#[test]
fn a_caller_that_leaves_takes_its_sessions_and_the_socket_takes_so_many_people() {
    let bus = watched_bus();
    let mut monitor = Monitor::of(&bus);
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let provider = Provider::start(
        places(directory.path(), &bus),
        machine(),
        &bus,
        &mut monitor,
    );

    // A caller on the bus opens a session and leaves; another is answered
    // after.
    let mut leaving = connected(&bus);
    let exchange = Exchange::new().expect("a pair");
    let dh = method(
        SERVICE,
        SERVICE_INTERFACE,
        "OpenSession",
        vec![
            DH.into(),
            Value::Variant(Box::new(bytes_value(&exchange.public().expect("public")))),
        ],
    );
    on_the_bus(&mut leaving, &dh);
    let left = leaving.unique_name().to_string();
    drop(leaving);
    monitor.until(|message| {
        message
            .member()
            .is_some_and(|member| member.as_ref() == "NameOwnerChanged")
            && message
                .body()
                .is_ok_and(|body| body.first().and_then(Value::string) == Some(left.as_str()))
    });
    let mut staying = connected(&bus);
    on_the_bus(&mut staying, &dh);

    // On the socket: one that does not authenticate, one that breaks the
    // protocol after it did, and then as many as may be at once.
    // Each is waited for until the provider hangs up on it.
    let hung_up = |mut stream: UnixStream| {
        let mut rest = Vec::new();
        stream
            .read_to_end(&mut rest)
            .expect("read until the provider hung up");
    };
    let mut silent = UnixStream::connect(&provider.socket).expect("connected");
    silent.write_all(b"\0NOT D-BUS\r\n").expect("written");
    silent.shutdown(std::net::Shutdown::Write).expect("shut");
    hung_up(silent);
    let mut broken = provider.direct();
    let ping = method(SERVICE, "org.freedesktop.DBus.Peer", "Ping", Vec::new());
    on_the_socket(&mut broken, &ping);
    let mut raw = UnixStream::from(broken.as_fd().try_clone_to_owned().expect("a copy"));
    raw.set_nonblocking(false).expect("blocking");
    raw.write_all(b"B\x01\0\x01garbage that is no message")
        .expect("written");
    hung_up(raw);
    let mut held: Vec<PeerConnection> = (0..MOST_CONNECTIONS.get())
        .map(|_| provider.direct())
        .collect();
    for connection in &mut held {
        on_the_socket(connection, &ping);
    }
    hung_up(UnixStream::connect(&provider.socket).expect("connected"));
    on_the_bus(&mut staying, &dh);
    let recording = provider.said.recording();
    let unauthenticated = recording.of(&SECRET_SERVICE_CONNECTION_NOT_AUTHENTICATED);
    assert!(
        !unauthenticated.is_empty()
            && unauthenticated
                .iter()
                .all(|entry| entry.priority == Priority::Warning),
        "{recording:?}"
    );
    // The one past the most there may be, closed as it came for that
    // reason: the reason as the serving loop gives it.
    let full = format!(
        "a connection was closed as it came, 1 time(s) in a row: the service holds its most \
         connections, {MOST_CONNECTIONS} (user {})",
        own_uid()
    );
    let recording = provider.said.recording();
    let closed = recording.of(&CONNECTION_CLOSED_AS_IT_CAME);
    assert!(
        closed
            .iter()
            .any(|entry| entry.priority == Priority::Warning && entry.text.ends_with(&full)),
        "{closed:?}"
    );
}

/// A caller's sessions close when the bus says its name left, and on
/// nobody else's word: a stranger's `NameOwnerChanged` saying so -- to
/// everyone, to the provider by name (which no match rule stops), and so
/// saying it is the bus's (a sender the bus writes over) -- closes none of
/// them.
#[test]
fn a_caller_s_sessions_close_on_the_bus_s_word_alone() {
    let bus = watched_bus();
    let mut monitor = Monitor::of(&bus);
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let _provider = Provider::start(
        places(directory.path(), &bus),
        machine(),
        &bus,
        &mut monitor,
    );
    let mut caller = connected(&bus);
    let (session, _) = encrypted(&mut caller);
    let caller_s = caller.unique_name().to_string();
    let mut stranger = connected(&bus);
    let left = || {
        Message::signal(BUS_PATH, BUS, "NameOwnerChanged").and_then(|signal| {
            signal.with_body(vec![
                caller_s.as_str().into(),
                caller_s.as_str().into(),
                "".into(),
            ])
        })
    };
    let forged = [
        left(),
        left().and_then(|signal| signal.with_destination(NAME.word())),
        left()
            .and_then(|signal| signal.with_destination(NAME.word()))
            .and_then(|signal| signal.with_sender(BUS.word())),
    ];
    for message in forged {
        stranger
            .send(&message.expect("a signal"), PATIENCE)
            .expect("sent");
        // Routed once the bus answers the stranger's next call: it handles
        // a connection's messages in their order, so the provider reads
        // each before the caller's call below.
        stranger
            .name_owner(NAME.word(), PATIENCE)
            .expect("the bus answers");
    }
    let close = method(
        &session,
        "org.freedesktop.Secret.Session",
        "Close",
        Vec::new(),
    );
    assert_eq!(on_the_bus(&mut caller, &close), Vec::<Value>::new());
}

/// Two calls of a caller new to the provider, written to the bus at once:
/// the bus routes both before it reads the provider's question who the
/// caller is, so the provider's connection holds the second while the
/// question waits, and its socket shows nothing more. Both are answered:
/// the loop waits only once nothing is held.
#[test]
fn a_call_the_bus_brought_while_the_provider_asked_is_answered() {
    let bus = watched_bus();
    let mut monitor = Monitor::of(&bus);
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let _provider = Provider::start(
        places(directory.path(), &bus),
        machine(),
        &bus,
        &mut monitor,
    );
    let mut caller = connected(&bus);
    let ping = |serial: u32| {
        method(SERVICE, "org.freedesktop.DBus.Peer", "Ping", Vec::new())
            .encode(NonZeroU32::new(serial).expect("a serial"))
            .expect("encoded")
    };
    // Serials far past the few the connection took to say hello.
    let mut stream = UnixStream::from(caller.as_fd().try_clone_to_owned().expect("a copy"));
    stream.set_nonblocking(false).expect("blocking");
    stream
        .write_all(&[ping(1000), ping(1001)].concat())
        .expect("written");
    stream.set_nonblocking(true).expect("as it was");
    let mut answered = Vec::new();
    while answered.len() < 2 {
        let message = caller
            .receive(PATIENCE)
            .expect("a message")
            .expect("within the patience");
        // The bus's own word to a new connection, its name acquired.
        if message.kind() == Kind::Signal {
            continue;
        }
        assert_eq!(message.kind(), Kind::MethodReturn);
        answered.push(message.reply_serial().map(NonZeroU32::get));
    }
    assert_eq!(answered, [Some(1000), Some(1001)]);
}

/// A blocking copy of `connection`'s socket, to write raw bytes into.
fn raw(connection: &PeerConnection) -> UnixStream {
    let stream = UnixStream::from(connection.as_fd().try_clone_to_owned().expect("a copy"));
    stream.set_nonblocking(false).expect("blocking");
    stream
}

/// What `write` writes down `stream`, read by its peer, within
/// [`PATIENCE`]. The kernel frees what a Unix stream socket wrote as its
/// peer reads it, and then says the writer has room again
/// (`unix_write_space`, `net/unix/af_unix.c`): an edge that an
/// edge-triggered epoll(7) watch of `EPOLLOUT` tells each time it comes.
/// An edge says only that something written was read, so at each the
/// socket is asked what is still unread (`SIOCOUTQ`, unix(7)), and the
/// wait ends at nought; it is waited for before `write` writes too, so
/// that what was read is what `write` wrote, not an earlier write.
fn read_by_the_peer(stream: &UnixStream, write: impl FnOnce()) {
    use atomos_syscall::event::epoll::{self, Event, EventFlags, Events};
    let watch = epoll::create().expect("an epoll descriptor");
    epoll::add(
        &watch,
        stream,
        Event {
            flags: EventFlags::OUT | EventFlags::EDGE_TRIGGERED,
            data: 0,
        },
    )
    .expect("the socket watched");
    let mut events = Events::with_capacity(1);
    let deadline = Instant::now() + PATIENCE;
    let mut all_read = || loop {
        let unsent = atomos_syscall::net::ioctl_siocoutq(stream)
            .unwrap_or_else(|error| panic!("what is unread: {}", atomos_error::said(&error)));
        if unsent == 0 {
            return;
        }
        let told = atomos_testkit::polled::within(deadline, |left| {
            epoll::wait(&watch, &mut events, Some(left))
        })
        .unwrap_or_else(|error| panic!("the peer's read: {}", atomos_error::said(&error)));
        assert_eq!(
            told, 1,
            "the peer did not read what was written: {unsent} unread"
        );
    };
    all_read();
    write();
    all_read();
}

/// `ping` written down `stream`, a peer's socket that reads no more: the
/// provider's answer fails and it lets the peer go -- its end closed hangs
/// the socket up -- and what the peer writes then is refused.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn let_go_once_deaf(mut stream: UnixStream, ping: &[u8]) {
    stream
        .shutdown(std::net::Shutdown::Read)
        .expect("hears no more");
    stream.write_all(ping).expect("written");
    // Nothing asked for: a hang-up is said unasked, and a socket that
    // reads no more is readable at once.
    let mut polled = [atomos_syscall::event::PollFd::new(
        &stream,
        atomos_syscall::event::PollFlags::empty(),
    )];
    let ready = atomos_syscall::event::poll(
        &mut polled,
        Some(&atomos_syscall::time::Timespec::from(PATIENCE)),
    )
    .expect("polled");
    assert_eq!(ready, 1, "the peer is let go");
    assert!(
        polled[0]
            .revents()
            .contains(atomos_syscall::event::PollFlags::HUP),
        "{:?}",
        polled[0].revents()
    );
    assert!(stream.write_all(ping).is_err(), "refused once let go");
}

#[test]
fn a_peer_s_messages_are_answered_however_they_arrive_and_one_that_hears_no_more_is_let_go() {
    let bus = watched_bus();
    let mut monitor = Monitor::of(&bus);
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let provider = Provider::start(
        places(directory.path(), &bus),
        machine(),
        &bus,
        &mut monitor,
    );
    let ping = |serial: u32| {
        method(SERVICE, "org.freedesktop.DBus.Peer", "Ping", Vec::new())
            .encode(NonZeroU32::new(serial).expect("a serial"))
            .expect("encoded")
    };
    let answered = |connection: &mut PeerConnection| {
        let answer = connection
            .receive(PATIENCE)
            .expect("an answer")
            .expect("a message");
        assert_eq!(answer.kind(), Kind::MethodReturn);
    };

    // A message in two parts, the first read alone before the second is
    // written: answered once whole.
    let mut parted = provider.direct();
    let mut stream = raw(&parted);
    let first = ping(1);
    read_by_the_peer(&stream, || {
        (&stream).write_all(&first[..10]).expect("written");
    });
    stream.write_all(&first[10..]).expect("written");
    stream.set_nonblocking(true).expect("as it was");
    answered(&mut parted);

    // Two messages in one write: both answered.
    let mut stream = raw(&parted);
    stream
        .write_all(&[ping(2), ping(3)].concat())
        .expect("written");
    stream.set_nonblocking(true).expect("as it was");
    answered(&mut parted);
    answered(&mut parted);

    // A peer that hears no more: its answer fails, and it is let go.
    let deaf = provider.direct();
    let_go_once_deaf(raw(&deaf), &ping(4));

    // A store that cannot be kept: the change is undone and answered
    // Failed, and said as an error -- before the answer is sent.
    let kept_at = directory.path().join("data").join(FILE);
    // The first store, written with its key at the start, taken away and a
    // directory put in its place.
    std::fs::remove_file(&kept_at).expect("the first store");
    std::fs::create_dir(&kept_at).expect("a directory in its place");
    let mut direct = provider.direct();
    let opened = on_the_socket(
        &mut direct,
        &method(
            SERVICE,
            SERVICE_INTERFACE,
            "OpenSession",
            vec!["plain".into(), Value::Variant(Box::new("".into()))],
        ),
    );
    let session = opened[1].string_or_path().expect("a session").to_owned();
    let create = method(
        DEFAULT,
        COLLECTION,
        "CreateItem",
        vec![
            item_properties("Unkept", &[("purpose", "unkept")]),
            secret(&session, b"", b"one", "text/plain"),
            true.into(),
        ],
    );
    match direct.call(&create, PATIENCE) {
        Err(Error::Refused { name, .. }) => {
            assert_eq!(name, "org.freedesktop.DBus.Error.Failed");
        }
        other => panic!("a refusal, not {other:?}"),
    }
    let recording = provider.said.recording();
    let undone = recording.of(&SECRET_SERVICE_CHANGE_UNDONE);
    assert!(
        undone.len() == 1 && undone[0].priority == Priority::Error,
        "{recording:?}"
    );
    let found = on_the_socket(
        &mut direct,
        &method(
            SERVICE,
            SERVICE_INTERFACE,
            "SearchItems",
            vec![attributes(&[("purpose", "unkept")])],
        ),
    );
    assert_eq!(paths_of(&found[0]), Vec::<String>::new());
    std::fs::remove_dir(&kept_at).expect("out of the way");
    stored(&mut direct, "Kept", "kept now", b"two");
    let kept = std::fs::read(directory.path().join("data").join(FILE)).expect("kept");
    assert!(kept.starts_with(MAGIC));
    on_the_socket(
        &mut parted,
        &method(SERVICE, "org.freedesktop.DBus.Peer", "Ping", Vec::new()),
    );
}

/// Verifies: REQ-SECRETS-76. Technique: fault-injection. Oracle: specification.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn a_peer_s_first_call_written_with_its_authentication_is_answered() {
    // A client may send its first call right behind `BEGIN`, and the
    // provider reads whatever came by then in one read: the call is read
    // with the end of the authentication, and the peer's socket never says
    // it again. Here both go in one write, so the call is always read so.
    let bus = watched_bus();
    let mut monitor = Monitor::of(&bus);
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let provider = Provider::start(
        places(directory.path(), &bus),
        machine(),
        &bus,
        &mut monitor,
    );
    let mut stream = UnixStream::connect(&provider.socket).expect("connected");
    let ping = method(SERVICE, "org.freedesktop.DBus.Peer", "Ping", Vec::new())
        .encode(NonZeroU32::MIN)
        .expect("encoded");
    let bytes = [GREETING, &ping].concat();
    assert_eq!(
        stream.write(&bytes).expect("written"),
        bytes.len(),
        "written in one"
    );
    // The provider's replies to the authentication, read as a client
    // reads them, then its answer; every read waited for until one
    // deadline.
    let deadline = Instant::now() + PATIENCE;
    let mut client = Client::new();
    let mut heard = Vec::new();
    let mut messages: Option<Vec<u8>> = None;
    let answer = loop {
        if let Some(bytes) = &messages
            && let Some(length) = Message::length(bytes).expect("a message's start")
            && bytes.len() >= length
        {
            break Message::read(&bytes[..length]).expect("a message");
        }
        let mut polled = [PollFd::new(&stream, PollFlags::IN)];
        let left = Timespec::from(deadline.saturating_duration_since(Instant::now()));
        let ready = atomos_syscall::event::poll(&mut polled, Some(&left)).expect("polled");
        assert_eq!(
            ready,
            1,
            "the provider did not answer within {PATIENCE:?} the call it read with the \
             authentication, after it said {:?}",
            String::from_utf8_lossy(&heard)
        );
        let mut chunk = [0_u8; 4096];
        let count = stream.read(&mut chunk).expect("read");
        assert_ne!(
            count,
            0,
            "the provider hung up after it said {:?}",
            String::from_utf8_lossy(&heard)
        );
        heard.extend_from_slice(&chunk[..count]);
        if let Some(bytes) = messages.as_mut() {
            bytes.extend_from_slice(&chunk[..count]);
        } else {
            messages = client
                .receive(&chunk[..count])
                .expect("the provider's replies to the authentication")
                .map(|authenticated| authenticated.rest);
        }
    };
    assert_eq!(answer.kind(), Kind::MethodReturn, "{answer:?}");
    assert_eq!(answer.reply_serial(), Some(NonZeroU32::MIN));
}

/// Verifies: REQ-PERM-168, REQ-PERM-290. Technique: partition. Oracle:
/// specification.
///
/// A connection to the provider's own socket is admitted by atomos-peer's
/// rule of any process bound to the person (the person's-user bound,
/// coretech-r46 B1): another user and a peer the kernel cannot name are
/// refused, each said -- a full socket is the socket's caps', which the
/// provider's own test of a flood holds it to.
#[test]
fn a_connection_is_refused_to_a_stranger_and_an_untold_user() {
    let (ours, _theirs) = UnixStream::pair().expect("a pair");
    let caller = atomos_peer::Caller::of(&ours).expect("named");
    let uid = own_uid();
    let stranger = uid.wrapping_add(1);
    assert_eq!(CALLERS, [atomos_peer::Rule::AnyUser]);
    // The test's own user, as another person's provider sees it.
    let kind = atomos_peer::Stranger::of(uid);
    assert_eq!(
        refusal(Ok(&caller), stranger),
        Some(format!(
            "the caller rule 0 admits runs as {kind}, not as the person the service serves"
        ))
    );
    let untold = atomos_peer::Refusal::Untold(std::io::Error::other("no peer"));
    assert_eq!(
        refusal(Err(&untold), uid).as_deref(),
        Some("the kernel could not say who connected: no peer")
    );
    assert_eq!(refusal(Ok(&caller), uid), None);
}

/// Requirement: the owner's D-20261225-0413-3 -- what the person kept is
/// never made again, empty: a store whose key is there and which is not is
/// lost, said, and the provider serves nothing in its place. Technique: a
/// provider's first start over the real file system and a real session bus
/// makes key and store together; its store taken away, the next start,
/// on a bus of its own, is watched. Oracle: the brief of madeonce, item 5
/// ("key present, store absent: a loss, said to the person and in the
/// journal at error, and the provider serves nothing rather than an empty
/// store") -- `secret-store-lost` at the error level naming the store, no
/// store written, no socket bound and `org.freedesktop.secrets` owned by
/// nobody on the bus.
/// Verifies: D-20261225-0413-3
#[test]
fn a_store_lost_beside_its_key_is_said_and_nothing_is_served_in_its_place() {
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let data = directory.path().join("data");
    {
        let mut bus = watched_bus();
        let mut monitor = Monitor::of(&bus);
        let provider = Provider::start(
            places(directory.path(), &bus),
            machine(),
            &bus,
            &mut monitor,
        );
        bus.stop();
        assert_eq!(provider.ended(), 1);
    }
    assert!(data.join("key").is_file(), "the first start made the key");
    std::fs::remove_file(data.join(FILE)).expect("the first start made the store");

    let bus = watched_bus();
    let mut journal = Recording::default();
    // A runtime directory of this start's own: the first start's socket is
    // left in its own.
    let runtime = directory.path().join("run-again");
    assert_eq!(
        serve(
            &Places {
                runtime: runtime.clone(),
                ..places(directory.path(), &bus)
            },
            &machine(),
            &mut Systemd::default(),
            &mut journal
        ),
        1
    );
    assert_eq!(journal.said(), [SECRET_STORE_LOST.id], "{journal:?}");
    assert_eq!(journal.entries[0].priority, Priority::Error);
    // Named by its role, never by its path below the person's home
    // (CONTRIBUTING §12d).
    assert!(
        journal.entries[0]
            .text
            .contains("the secrets' store is not there, and the key it was sealed under is")
            && !journal.entries[0]
                .text
                .contains(&directory.path().display().to_string()),
        "{journal:?}"
    );
    // One way back, the person's backups: a new key and store made beside a
    // store the backups hold would leave that store under no key (the
    // review of madeonce, finding 8).
    assert!(
        journal.entries[0].text.ends_with(
            "No store is made again, empty: the provider serves nothing until the store is put \
             back from the person's backups"
        ),
        "{journal:?}"
    );
    assert_eq!(
        SECRET_STORE_LOST.logged.map(|logged| logged.remedy),
        Some(
            "Put the store back from the person's backups, the file secrets beside its key in \
             the provider's directory, and log in again."
        )
    );
    // Nothing made in the store's place, nothing listening, no name taken.
    assert!(!data.join(FILE).exists());
    assert!(!runtime.join(SOCKET).exists());
    assert!(!name_owned(&bus));
}

/// Verifies: REQ-SEC-250. Technique: partition -- a data directory below a
/// file, a bus not there, a short key, a foreign store, a runtime directory
/// below a file, the sockets in the way and one directory for both. Oracle:
/// the journal's content rule (CONTRIBUTING §12d): each is said, the
/// provider's own files by their roles -- its data or runtime directory,
/// the store's key, the secrets' store --, never by a path below the
/// person's home.
#[test]
fn a_start_that_cannot_be_says_why() {
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let base = directory.path();
    // Each said once, as the start's failure, naming what failed
    // (`not_started`).
    let names = |text: String, path: &Path| text.contains(&path.display().to_string());
    std::fs::write(base.join("file"), "a file").expect("a file");
    let nowhere = Places {
        data: base.join("file/data"),
        runtime: base.join("run"),
        bus: "unix:path=/nonexistent".to_owned(),
    };
    let data = not_started(&nowhere);
    assert!(
        data.starts_with(
            "the provider's data directory could not be taken as the person's alone: it could \
             not be made: "
        ) && !names(data.clone(), base),
        "{data}"
    );

    let unbussed = Places {
        data: base.join("data"),
        ..nowhere.clone()
    };
    assert!(not_started(&unbussed).contains("unix:path=/nonexistent"));

    std::fs::write(base.join("data/key"), "short").expect("a short key");
    assert_eq!(
        not_started(&unbussed),
        "the store's key could not be had: the store's key is 5 bytes long, not a key's 32"
    );
    std::fs::remove_file(base.join("data/key")).expect("removed");

    std::fs::write(base.join("data/key"), [7_u8; 32]).expect("a key");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the key file this test wrote, given its mode"
    )]
    std::fs::set_permissions(
        base.join("data/key"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("the person's alone");
    std::fs::write(base.join("data").join(FILE), "no store").expect("no store");
    assert_eq!(
        not_started(&unbussed),
        "the secrets' store could not be opened: the secrets' store is not of the provider's \
         format"
    );
    // Key and store taken away together: the next start's are the
    // person's first, never a store lost (D-20261225-0413-3).
    std::fs::remove_file(base.join("data").join(FILE)).expect("removed");
    std::fs::remove_file(base.join("data/key")).expect("removed");

    // Each on a bus of its own: a name an earlier start took would be the
    // bus's to free, once it saw that start's connection go.
    let bus = Bus::start("secrets");
    let unrun = Places {
        runtime: base.join("file/run"),
        bus: bus.address().to_owned(),
        ..unbussed.clone()
    };
    let runtime = not_started(&unrun);
    assert!(
        runtime.starts_with(
            "the provider's runtime directory could not be taken as the person's alone: it \
             could not be made: "
        ) && !names(runtime.clone(), base),
        "{runtime}"
    );
    std::fs::create_dir_all(base.join("run").join(SOCKET).join("full")).expect("a directory");
    // The runtime directory the person's alone, as the provider takes it.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the runtime directory this test made, the person's alone"
    )]
    std::fs::set_permissions(
        base.join("run"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("the person's alone");
    let bus = Bus::start("secrets");
    let blocked = Places {
        runtime: base.join("run"),
        bus: bus.address().to_owned(),
        ..unrun
    };
    assert!(names(not_started(&blocked), &base.join("run").join(SOCKET)));

    // A runtime directory so deep that no socket's address holds the path
    // of one in it (108 bytes): no socket bound, whoever runs the test --
    // a directory it may not write in would not stop root.
    let deep = base.join("d".repeat(120));
    let bus = Bus::start("secrets");
    let unbound = Places {
        runtime: deep.clone(),
        bus: bus.address().to_owned(),
        ..blocked
    };
    assert!(names(not_started(&unbound), &deep.join(SOCKET)));

    // One directory for the data and the runtime: refused before the
    // store's key is read or made, and before any socket.
    let one = Places {
        data: base.join("one"),
        runtime: base.join("one"),
        ..unbound
    };
    assert_eq!(
        not_started(&one),
        atomos_error::said(&program::Error::OneDirectory)
    );
    assert!(!base.join("one").join("key").exists());
    assert!(!base.join("one").join(SOCKET).exists());
}

/// Verifies: C-HELPERS-2. Technique: partition. Oracle: specification.
///
/// The two refusals a start's directories bring -- another start holding
/// the runtime directory, one directory for both -- held to CONTRIBUTING
/// §5d rule 27 (decision 0256): a message carries its explanation and its
/// remedy, so each cause the entry's explanation names has its mend in the
/// remedy.
#[test]
fn a_start_refused_for_its_directories_is_told_how_to_mend_it() {
    let remedy = SECRET_SERVICE_NOT_STARTED
        .logged
        .map(|logged| logged.remedy)
        .expect("a remedy");
    assert!(
        remedy.contains(
            "another start of the provider still running (end it, or give a nested session a \
             runtime directory of its own)"
        ),
        "{remedy}"
    );
    assert!(
        remedy.contains(
            "a data directory (XDG_DATA_HOME) that leads to the runtime directory \
             (XDG_RUNTIME_DIR: set them apart)"
        ),
        "{remedy}"
    );
}

/// Verifies: REQ-SECRETS-84. Technique: state-transition. Oracle:
/// specification.
///
/// A directory of the provider's opened to its group since it was made, then
/// closed again by the person: the start's one line names the directory by
/// its role, never its path below the home (CONTRIBUTING §12d), and both
/// modes, the mode after the start is the one found ("detect and warn,
/// never self-repair"); closed again, the start goes on past it.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn a_directory_of_the_provider_s_opened_to_others_is_refused_as_it_is_found() {
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let opened = directory.path().join("opened");
    std::fs::create_dir(&opened).expect("a directory");
    let mode = |bits| {
        std::fs::set_permissions(&opened, std::os::unix::fs::PermissionsExt::from_mode(bits))
            .expect("a mode");
    };
    let found = Places {
        data: opened.clone(),
        runtime: directory.path().join("run"),
        bus: "unix:path=/nonexistent".to_owned(),
    };
    mode(0o750);
    assert_eq!(
        not_started(&found),
        "the provider's data directory could not be taken as the person's alone: its mode is \
         0750, not 0700 (its owner's alone), and is left as it is: its owner sets it back with \
         `chmod 700`"
    );
    let left = std::fs::metadata(&opened).expect("there");
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&left.permissions()) & 0o777,
        0o750
    );
    // The person's alone again, as only they set it: the start goes on to
    // the next place, the bus.
    mode(0o700);
    assert!(not_started(&found).contains("unix:path=/nonexistent"));
}

#[test]
fn a_caller_is_told_by_the_unit_its_process_runs_in_and_never_by_its_word() {
    let uid = own_uid();
    let directory = tempfile::tempdir().expect("a directory");
    // The test's process, as the bus would hand its pidfd over: a socket's
    // peer is the test itself.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let pidfd =
        || atomos_syscall::net::sockopt::socket_peerpidfd(&ours).expect("the test's own pidfd");
    let told_by = |uid: u32, process: OwnedFd, processes: &Path| {
        told(identified(
            &Credentials { uid, process },
            own_uid(),
            processes,
        ))
    };
    let app = placed_in(directory.path(), "app.slice/app-org.example.App.service");
    let in_app = Program::Unit(Placement {
        slices: vec!["app.slice".to_owned()],
        unit: "app-org.example.App.service".to_owned(),
    });
    assert_eq!(told_by(uid, pidfd(), &app), in_app);
    // A socket's peer, by the kernel's pidfd of it.
    assert_eq!(
        told(identified_peer(atomos_peer::Caller::of(&theirs), &app)),
        in_app
    );
    // Outside the person's manager.
    let own = app.join(std::process::id().to_string());
    std::fs::write(own.join("cgroup"), "0::/system.slice/cron.service\n").expect("written");
    assert_eq!(told_by(uid, pidfd(), &app), Program::Outside);
    // Another user's process, named so by the bus, and one whose user the
    // bus did not say: a program the provider does not serve, whose every
    // call it refuses.
    let other = uid.wrapping_add(1);
    let kind = atomos_peer::Stranger::of(other);
    assert_eq!(
        told_by(other, pidfd(), &app),
        Program::Unadmitted(format!(
            "it may not call: the caller rule 0 admits runs as {kind}, not as the person the \
             service serves"
        ))
    );
    assert!(matches!(
        told(Err(Unidentified::Unasked(Error::NoProcessFd))),
        Program::Unadmitted(why)
            if why.starts_with("the bus did not say who it is: the bus handed no pidfd")
    ));
    // What cannot be told says why: a descriptor that is no pidfd, and a
    // peer that is no socket's.
    let untold = |program: Program| match program {
        Program::Untold(why) => why,
        other => panic!("untold, not {other}"),
    };
    let (reader, _writer) = std::io::pipe().expect("a pipe");
    assert!(
        untold(told_by(uid, OwnedFd::from(reader), &app))
            .starts_with("where its process runs could not be read")
    );
    let (reader, _writer) = std::io::pipe().expect("a pipe");
    assert!(
        untold(told(identified_peer(
            atomos_peer::Caller::of(&reader),
            &app
        )))
        .starts_with("the kernel named no process at the socket's other end")
    );
}

#[test]
fn the_provider_s_places_are_the_session_s_base_directories() {
    let of = |pairs: &[(&str, &str)]| {
        Places::of_the_session(&|name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(*value))
        })
        .map_err(|unplaced| atomos_error::said(&unplaced))
    };
    assert_eq!(
        of(&[("XDG_RUNTIME_DIR", "/run/user/1000"), ("HOME", "/home/ada")]),
        Ok(Places {
            data: PathBuf::from("/home/ada/.local/share/atomos-secret-service"),
            runtime: PathBuf::from("/run/user/1000/atomos-secret-service"),
            bus: "unix:path=/run/user/1000/bus".to_owned(),
        })
    );
    // A runtime directory holding a comma, which ends a value of an
    // address unescaped: written as the D-Bus Specification escapes it.
    assert_eq!(
        of(&[("XDG_RUNTIME_DIR", "/run/a,b"), ("HOME", "/home/ada")]).map(|places| places.bus),
        Ok("unix:path=/run/a%2Cb/bus".to_owned())
    );
    assert_eq!(
        of(&[
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("XDG_DATA_HOME", "/data"),
            ("HOME", "/home/ada"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/elsewhere"),
        ]),
        Ok(Places {
            data: PathBuf::from("/data/atomos-secret-service"),
            runtime: PathBuf::from("/run/user/1000/atomos-secret-service"),
            bus: "unix:path=/elsewhere".to_owned(),
        })
    );
    // A relative directory is none: the base directories' specification
    // says to ignore it.
    assert_eq!(
        of(&[("XDG_RUNTIME_DIR", "run"), ("HOME", "/home/ada")]),
        Err("the session names no runtime directory (XDG_RUNTIME_DIR): the provider runs in a person's session".to_owned())
    );
    assert_eq!(
        of(&[
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("XDG_DATA_HOME", "data")
        ]),
        Err("the session names no home (HOME): the provider runs in a person's session".to_owned())
    );
    // A bus's address that is no text: refused, not taken for none.
    assert_eq!(
        Places::of_the_session(&|name| match name {
            "XDG_RUNTIME_DIR" => Some(OsString::from("/run/user/1000")),
            "HOME" => Some(OsString::from("/home/ada")),
            "DBUS_SESSION_BUS_ADDRESS" => {
                Some(OsString::from_vec(b"unix:path=/a\xff".to_vec()))
            }
            _ => None,
        })
        .map_err(|unplaced| atomos_error::said(&unplaced)),
        Err(
            "DBUS_SESSION_BUS_ADDRESS holds no UTF-8 text: invalid utf-8 sequence of 1 bytes \
             from index 12"
                .to_owned()
        )
    );
}
