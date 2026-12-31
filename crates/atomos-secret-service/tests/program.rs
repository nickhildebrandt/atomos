// SPDX-License-Identifier: Apache-2.0

//! The program on a session bus of the test's own (atomos's broker): a
//! secret stored by one connection and read by another, with a monitor of
//! the bus that finds the secret nowhere in what the bus carried -- the
//! breaker -- and finds the item's attribute there, the control that it
//! saw the traffic; every caller told by the unit its process runs in; a
//! change kept before it is answered, and undone where it cannot be; the
//! store kept across a restart, sealed; one provider at a time; and each
//! start that cannot be, said.

mod common;

use std::cell::RefCell;
use std::ffi::OsString;
use std::io::Write as _;
use std::num::NonZeroU32;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::ffi::OsStringExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use atomos_cryptography::secret_service::{Exchange, TransferKey};
use atomos_dbus::connection::{Connection, Credentials, Error};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{BUS, BUS_PATH, MONITORING, PEER};
use atomos_dbus::value::{Array, Value};
use atomos_journal::entry::FieldName;
use atomos_journal::message::secret_service::{
    COLLECTION as COLLECTION_FIELD, CONNECTION, ITEM, PROGRAM, SECRET_SERVICE_CHANGE_UNDONE,
    SECRET_SERVICE_ENDED, SECRET_SERVICE_NOT_STARTED, SECRET_SERVICE_SECRET_GIVEN,
    SECRET_SERVICE_SECRET_KEPT, SECRET_SERVICE_SERVING, SECRET_STORE_LOST,
};
use atomos_journal::notify::Systemd;
use atomos_journal::{Priority, Recorded, Recording, Sending};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::unit::Placement;
use atomos_secret_service::program::{self, NAME, Places, Unidentified, identified, serve, told};
use atomos_secret_service::service::Program;
use atomos_secret_service::store::{FILE, MAGIC};
use atomos_secret_service::transfer::{byte_array, bytes_value};
use atomos_syscall_process::process::Signal;
use atomos_testkit::peers::own_uid;

use common::{
    Bus, DEFAULT, DH, PATIENCE, SERVICE, attributes, carried, connected, decrypted,
    item_properties, object_paths, path, paths_of, watched_bus,
};

const SERVICE_INTERFACE: &str = "org.freedesktop.Secret.Service";
const COLLECTION: &str = "org.freedesktop.Secret.Collection";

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

/// Where a provider keeps things, in `directory`, on `bus`.
fn places(directory: &Path, bus: &Bus) -> Places {
    Places {
        data: directory.join("data"),
        bus: bus.address().to_owned(),
    }
}

impl Provider {
    /// A provider at `places` on `bus`, telling its callers by their
    /// processes under `processes`, serving once this returns: its name
    /// taken, and a call answered -- which the loop does once it serves.
    fn start(places: Places, processes: PathBuf, bus: &Bus, monitor: &mut Monitor) -> Self {
        let (saying, receiver) = mpsc::channel();
        let said = Heard {
            receiver,
            kept: RefCell::default(),
        };
        let mut journal = Sending(saying);
        let (sender, ended) = mpsc::channel();
        std::thread::spawn(move || {
            // No stop signal ends it, on a thread beside the test's: the
            // session's bus does (tests/stop.rs stops it).
            let _ = sender.send(serve(
                &places,
                &processes,
                &mut Systemd::default(),
                &mut journal,
                &[],
            ));
        });
        monitor.provider_named();
        let mut client = connected(bus);
        let ping = Message::method_call(SERVICE, "Ping")
            .and_then(|call| call.with_interface(PEER))
            .and_then(|call| call.with_destination(NAME.word()))
            .expect("a call");
        client.call(&ping, PATIENCE).expect("the provider answers");
        Self { said, ended }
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

/// The call that keeps `value` labelled `label`, with an attribute
/// `purpose`, through the encrypted `session` whose key is `key`.
fn create(
    label: &str,
    purpose: &str,
    value: &[u8],
    (session, key): &(String, TransferKey),
) -> Message {
    method(
        DEFAULT,
        COLLECTION,
        "CreateItem",
        vec![
            item_properties(label, &[("purpose", purpose)]),
            carried(session, key, value, "text/plain"),
            true.into(),
        ],
    )
}

/// `value`, stored on the bus by `client` through a session of its own
/// with an attribute `purpose`: the item's path.
fn stored(client: &mut Connection, label: &str, purpose: &str, value: &[u8]) -> String {
    let session = encrypted(client);
    let made = on_the_bus(client, &create(label, purpose, value, &session));
    made[0].string_or_path().expect("an item").to_owned()
}

/// A secret no other message of a test carries.
const SECRET: &[u8] = b"the breaker's secret, 7d1e0c52a9f4b3e8";

/// The attribute the secret is found by, which is no secret and crosses
/// the bus: the breaker's control.
const PURPOSE: &str = "the breaker's control, 52a9f4b3e87d1e0c";

/// Holds `provider`'s records of the item at `item`, handed out on the
/// connection `unique` and kept on the connection `keeping`: each caller
/// named by the unit its process runs in, and the item by its collection
/// and its number there -- never by its label, the person's words
/// (CONTRIBUTING §12d, REQ-SEC-250).
fn said_by_its_number(provider: &Provider, item: &str, unique: &str, keeping: &str) {
    let breaker = "app.slice/app-org.example.Breaker.service";
    let number = item.rsplit('/').next().expect("the item's number");
    let recording = provider.said.recording();
    for (message, connection) in [
        (&SECRET_SERVICE_SECRET_GIVEN, unique),
        (&SECRET_SERVICE_SECRET_KEPT, keeping),
    ] {
        let said = recording.of(message);
        assert!(
            said.iter()
                .any(|entry| of_the_item(entry, number, breaker, connection)),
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
fn a_secret_stored_and_read_on_the_bus_never_crosses_it_unencrypted() {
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
    // Kept by one connection, and read by another.
    let mut keeping = connected(&bus);
    let item = stored(&mut keeping, "Breaker", PURPOSE, SECRET);

    // plain refused, then a session of the encrypted transfer.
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

    // Everything the bus carried, until the answer to GetSecrets: the
    // secret kept and read by the two connections.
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

    said_by_its_number(&provider, &item, &unique, keeping.unique_name().as_ref());
}

/// Verifies: REQ-SECRETS-85. Technique: scenario. Oracle: specification.
///
/// Kept, ended and started again: the store sealed on disk, its file and
/// the key's the person's alone (`0600`) in directories the provider made
/// hers alone (`0700`), and read back by the next start.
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
        let item = stored(&mut connected(&bus), "Kept", "kept", SECRET);
        // The provider made its process undumpable: the test's, here.
        assert!(!atomos_syscall::process::dumpable().expect("asked"));

        // A second provider on the same bus starts not.
        let other = directory.path().join("other");
        let mut journal = Recording::default();
        assert_eq!(
            serve(
                &places(&other, &bus),
                &machine(),
                &mut Systemd::default(),
                &mut journal,
                &[],
            ),
            1
        );
        assert_eq!(
            journal.said(),
            [SECRET_SERVICE_NOT_STARTED.id],
            "{journal:?}"
        );
        assert_eq!(
            journal.entries[0].text,
            atomos_error::said(&program::Error::Taken)
        );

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

    let bus = watched_bus();
    let mut monitor = Monitor::of(&bus);
    let provider = Provider::start(
        places(directory.path(), &bus),
        machine(),
        &bus,
        &mut monitor,
    );
    let mut client = connected(&bus);
    let (session, key) = encrypted(&mut client);
    let read = on_the_bus(
        &mut client,
        &method(
            &item,
            "org.freedesktop.Secret.Item",
            "GetSecret",
            vec![path(&session)],
        ),
    );
    assert_eq!(decrypted(&key, &read[0]), SECRET);
    let recording = provider.said.recording();
    let serving = recording.of(&SECRET_SERVICE_SERVING);
    assert!(
        serving.len() == 1 && serving[0].priority == Priority::Info,
        "{serving:?}"
    );
    // Said by its name on the bus, never by a path that names the person
    // (CONTRIBUTING §12d, REQ-SEC-250).
    assert_eq!(
        serving[0].text,
        "serves the person's 1 secrets in 1 collections, as org.freedesktop.secrets on the \
         session bus"
    );
}

#[test]
fn a_caller_that_leaves_takes_its_sessions() {
    let bus = watched_bus();
    let mut monitor = Monitor::of(&bus);
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let _provider = Provider::start(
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
}

/// A store that cannot be kept: the change is undone and answered Failed,
/// and said as an error -- before the answer is sent; once the disk takes
/// it again, the next change is kept.
#[test]
fn a_change_the_disk_cannot_keep_is_undone_and_said() {
    let bus = watched_bus();
    let mut monitor = Monitor::of(&bus);
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let provider = Provider::start(
        places(directory.path(), &bus),
        machine(),
        &bus,
        &mut monitor,
    );
    let kept_at = directory.path().join("data").join(FILE);
    // The first store, written with its key at the start, taken away and a
    // directory put in its place.
    std::fs::remove_file(&kept_at).expect("the first store");
    std::fs::create_dir(&kept_at).expect("a directory in its place");
    let mut client = connected(&bus);
    let session = encrypted(&mut client);
    match client.call(&create("Unkept", "unkept", b"one", &session), PATIENCE) {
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
    let found = on_the_bus(
        &mut client,
        &method(
            SERVICE,
            SERVICE_INTERFACE,
            "SearchItems",
            vec![attributes(&[("purpose", "unkept")])],
        ),
    );
    assert_eq!(paths_of(&found[0]), Vec::<String>::new());
    std::fs::remove_dir(&kept_at).expect("out of the way");
    stored(&mut client, "Kept", "kept now", b"two");
    let kept = std::fs::read(directory.path().join("data").join(FILE)).expect("kept");
    assert!(kept.starts_with(MAGIC));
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

/// Requirement: the owner's D-20261225-0413-3 -- what the person kept is
/// never made again, empty: a store whose key is there and which is not is
/// lost, said, and the provider serves nothing in its place. Technique: a
/// provider's first start over the real file system and a real session bus
/// makes key and store together; its store taken away, the next start, on
/// a bus of its own, is watched. Oracle: the brief of madeonce, item 5
/// ("key present, store absent: a loss, said to the person and in the
/// journal at error, and the provider serves nothing rather than an empty
/// store") -- `secret-store-lost` at the error level naming the store, no
/// store written and `org.freedesktop.secrets` owned by nobody on the bus.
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
    assert_eq!(
        serve(
            &places(directory.path(), &bus),
            &machine(),
            &mut Systemd::default(),
            &mut journal,
            &[]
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
        SECRET_STORE_LOST.logged().map(|logged| logged.remedy),
        Some(
            "Put the store back from the person's backups, the file secrets beside its key in \
             the provider's directory, and log in again."
        )
    );
    // Nothing made in the store's place, no name taken.
    assert!(!data.join(FILE).exists());
    let owned = on_the_bus(
        &mut connected(&bus),
        &Message::method_call(BUS_PATH, "NameHasOwner")
            .and_then(|call| call.with_interface(BUS))
            .and_then(|call| call.with_destination(BUS.word()))
            .and_then(|call| call.with_body(vec![NAME.word().into()]))
            .expect("a call"),
    );
    assert_eq!(owned[0].boolean(), Some(false), "{owned:?}");
}

/// Verifies: REQ-SEC-250. Technique: partition. Oracle: the journal's
/// content rule (CONTRIBUTING §12d).
///
/// A stop signal's source made beside another thread -- libtest's -- is
/// refused before anything else: one sent to the process could reach a
/// thread that does not block it. Nothing of the provider's is made.
#[test]
fn a_stop_signal_beside_another_thread_is_refused_before_anything() {
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let base = directory.path();
    let mut journal = Recording::default();
    let unbussed = Places {
        data: base.join("data"),
        bus: "unix:path=/nonexistent".to_owned(),
    };
    let stoppable = serve(
        &unbussed,
        &machine(),
        &mut Systemd::default(),
        &mut journal,
        &[Signal::TERM],
    );
    assert_eq!(stoppable, 1);
    assert_eq!(journal.said(), [SECRET_SERVICE_NOT_STARTED.id]);
    let text = &journal.entries[0].text;
    assert!(
        text.starts_with("the provider's loop could not be made: ")
            && text.contains("the signals cannot be blocked in every thread"),
        "{journal:?}"
    );
    assert!(!base.join("data").exists());
}

/// What a start at `places` that cannot be says: said once, as the start's
/// failure, at the priority of an error, naming what failed.
fn started(places: &Places) -> String {
    let mut journal = Recording::default();
    assert_eq!(
        serve(
            places,
            &machine(),
            &mut Systemd::default(),
            &mut journal,
            &[]
        ),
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

/// Verifies: REQ-SEC-250. Technique: partition -- a data directory below a
/// file, a bus not there, a short key and a foreign store. Oracle: the
/// journal's content rule (CONTRIBUTING §12d): each is said, the provider's
/// own files by their roles -- its data directory, the store's key, the
/// secrets' store --, never by a path below the person's home.
#[test]
fn a_start_that_cannot_be_says_why() {
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let base = directory.path();
    let names = |text: String, path: &Path| text.contains(&path.display().to_string());
    std::fs::write(base.join("file"), "a file").expect("a file");
    let nowhere = Places {
        data: base.join("file/data"),
        bus: "unix:path=/nonexistent".to_owned(),
    };
    let data = started(&nowhere);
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
    assert!(started(&unbussed).contains("unix:path=/nonexistent"));

    std::fs::write(base.join("data/key"), "short").expect("a short key");
    assert_eq!(
        started(&unbussed),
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
        started(&unbussed),
        "the secrets' store could not be opened: the secrets' store is not of the provider's \
         format"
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
    let started = |places: &Places| {
        let mut journal = Recording::default();
        assert_eq!(
            serve(
                places,
                &machine(),
                &mut Systemd::default(),
                &mut journal,
                &[]
            ),
            1
        );
        assert_eq!(
            journal.said(),
            [SECRET_SERVICE_NOT_STARTED.id],
            "{journal:?}"
        );
        journal.entries[0].text.clone()
    };
    let found = Places {
        data: opened.clone(),
        bus: "unix:path=/nonexistent".to_owned(),
    };
    mode(0o750);
    assert_eq!(
        started(&found),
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
    assert!(started(&found).contains("unix:path=/nonexistent"));
}

/// Verifies: REQ-PERM-290. Technique: partition -- a process in an app's
/// unit, one outside the person's manager, another user's, one whose user
/// the bus did not say, and one that cannot be placed. Oracle:
/// specification -- each told by the unit its pidfd's process runs in, and
/// a caller of another user refused, the rule and the kind of user named.
#[test]
fn a_caller_is_told_by_the_unit_its_process_runs_in_and_never_by_its_word() {
    let uid = own_uid();
    let directory = tempfile::tempdir().expect("a directory");
    // The test's process, as the bus would hand its pidfd over: a socket's
    // peer is the test itself.
    let (ours, _theirs) = UnixStream::pair().expect("a pair");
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
    // What cannot be told says why: a descriptor that is no pidfd.
    let untold = |program: Program| match program {
        Program::Untold(why) => why,
        other => panic!("untold, not {other}"),
    };
    let (reader, _writer) = std::io::pipe().expect("a pipe");
    assert!(
        untold(told_by(uid, OwnedFd::from(reader), &app))
            .starts_with("where its process runs could not be read")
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
            bus: "unix:path=/elsewhere".to_owned(),
        })
    );
    // A relative directory is none: the base directories' specification
    // says to ignore it, and then nothing names the session bus.
    assert_eq!(
        of(&[("XDG_RUNTIME_DIR", "run"), ("HOME", "/home/ada")]),
        Err(
            "neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR names the session bus".to_owned()
        )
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
