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

use std::io::{Read as _, Write};
use std::num::NonZeroU32;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use atomos_cryptography::secret_service::{Exchange, TransferKey};
use atomos_dbus::authentication::{Client, GREETING};
use atomos_dbus::connection::{BUS, BUS_PATH, Connection, Error};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_peer::unit::Placement;
use atomos_secret_service::program::{
    MOST_CONNECTIONS, NAME, Places, SOCKET, identified, identified_peer, refusal, serve, told,
};
use atomos_secret_service::service::Program;
use atomos_secret_service::store::{FILE, MAGIC};
use atomos_secret_service::transfer::{byte_array, bytes_value};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::io::retry_on_intr;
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

/// What the provider says, as the journal would read it.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("the lines").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Lines {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("the lines").clone()).expect("text")
    }
}

/// A monitor of a bus: everything it carries, copied.
struct Monitor(Connection);

impl Monitor {
    /// A monitor of `bus`, made before anything it is to see.
    fn of(bus: &Bus) -> Self {
        let mut connection = connected(bus);
        let rules = Array::new(Type::String, Vec::new()).expect("no rules: everything");
        let monitor = Message::method_call(BUS_PATH, "BecomeMonitor")
            .and_then(|call| call.with_interface("org.freedesktop.DBus.Monitoring"))
            .and_then(|call| call.with_destination(BUS))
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
                    body.first().and_then(Value::string) == Some(NAME)
                        && body
                            .get(2)
                            .and_then(Value::string)
                            .is_some_and(|owner| !owner.is_empty())
                })
        });
    }
}

/// The provider, serving on its own thread.
struct Provider {
    lines: Lines,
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
    /// taken, and a call answered -- which the loop does once the socket
    /// listens.
    fn start(places: Places, processes: PathBuf, bus: &Bus, monitor: &mut Monitor) -> Self {
        let lines = Lines::default();
        let mut journal = lines.clone();
        let socket = places.runtime.join(SOCKET);
        let (sender, ended) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(serve(&places, &processes, &mut journal));
        });
        monitor.provider_named();
        let mut client = connected(bus);
        let ping = Message::method_call(SERVICE, "Ping")
            .and_then(|call| call.with_interface("org.freedesktop.DBus.Peer"))
            .and_then(|call| call.with_destination(NAME))
            .expect("a call");
        client.call(&ping, PATIENCE).expect("the provider answers");
        Self {
            lines,
            ended,
            socket,
        }
    }

    /// A connection to its socket.
    fn direct(&self) -> PeerConnection {
        PeerConnection::open(&format!("unix:path={}", self.socket.display()), PATIENCE)
            .expect("a connection to the socket")
    }

    /// [`Provider::direct`], and a copy of its socket, to write raw bytes
    /// into or to stop reading.
    fn direct_keeping_its_socket(&self) -> (PeerConnection, OwnedFd) {
        let socket = UnixStream::connect(&self.socket).expect("connected to the socket");
        socket.set_nonblocking(true).expect("not blocking");
        let copy = OwnedFd::from(socket.try_clone().expect("a copy"));
        let connection =
            PeerConnection::client(OwnedFd::from(socket), PATIENCE).expect("authenticated");
        (connection, copy)
    }

    /// The exit code, once its bus went.
    fn ended(&self) -> u8 {
        self.ended
            .recv_timeout(PATIENCE)
            .expect("the provider ends")
    }
}

/// `member` of `interface` on `path`, with `body`, as a call to the
/// provider.
fn method(path: &str, interface: &str, member: &str, body: Vec<Value>) -> Message {
    Message::method_call(path, member)
        .and_then(|call| call.with_interface(interface))
        .and_then(|call| call.with_destination(NAME))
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
    assert_eq!(read.expose_secret().as_slice(), SECRET);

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

    let said = provider.lines.text();
    // Each caller named by the unit its process runs in.
    assert!(
        said.contains(&format!(
            "gave the secret of \"Breaker\" in login to \
             app.slice/app-org.example.Breaker.service as {unique} on the session bus"
        )),
        "{said}"
    );
    assert!(
        said.contains(
            "kept the secret of \"Breaker\" in login for \
             app.slice/app-org.example.Breaker.service as connection 1 to the \
             provider's socket"
        ),
        "{said}"
    );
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
    let said = provider.lines.text();
    assert!(
        said.contains(
            "refused a process that could not be told (where its process runs could not be \
             read: "
        ) && said.contains(&format!(
            "as {} on the session bus the Secret portal's back end",
            client.unique_name()
        )),
        "{said}"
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

    // The control: a caller in an app's unit -- a connection of its own,
    // as a sender is told once.
    placed_in(directory.path(), "app.slice/app-org.example.App.service");
    let mut app = connected(&bus);
    assert_eq!(
        retrieve(&mut app),
        Err("org.freedesktop.DBus.Error.AccessDenied".to_owned())
    );
    let said = provider.lines.text();
    assert!(
        said.contains(&format!(
            "refused app.slice/app-org.example.App.service as {} on the session bus \
             the Secret portal's back end: it is not its front end",
            app.unique_name()
        )),
        "{said}"
    );
    // The front end, told when it first called, is answered still.
    assert_eq!(retrieve(&mut client).expect("again"), first);
}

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
        let other = directory.path().join("other");
        let mut journal = Lines::default();
        assert_eq!(serve(&places(&other, &bus), &machine(), &mut journal), 1);
        assert!(
            journal
                .text()
                .contains("another program holds org.freedesktop.secrets"),
            "{}",
            journal.text()
        );

        bus.stop();
        assert_eq!(provider.ended(), 1);
        assert!(
            provider.lines.text().contains("the session bus went away"),
            "{}",
            provider.lines.text()
        );
        (item, provider.lines.text())
    };

    // Sealed on disk: the secret is not in the file, and the key is the
    // person's alone.
    let data = directory.path().join("data");
    let sealed = std::fs::read(data.join(FILE)).unwrap_or_else(|error| {
        panic!(
            "the store: {}; the provider said:\n{said}",
            atomos_error::said(&error)
        )
    });
    assert!(sealed.starts_with(MAGIC));
    assert!(!sealed.windows(SECRET.len()).any(|at| at == SECRET));
    let permissions = std::fs::metadata(data.join("key")).expect("the key");
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&permissions.permissions()) & 0o777,
        0o600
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
    assert!(
        provider
            .lines
            .text()
            .contains("serves the person's 1 secrets in 1 collections")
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
    let (mut broken, copy) = provider.direct_keeping_its_socket();
    let ping = method(SERVICE, "org.freedesktop.DBus.Peer", "Ping", Vec::new());
    on_the_socket(&mut broken, &ping);
    let mut raw = raw(copy);
    raw.write_all(b"B\x01\0\x01garbage that is no message")
        .expect("written");
    hung_up(raw);
    let mut held: Vec<PeerConnection> = (0..MOST_CONNECTIONS).map(|_| provider.direct()).collect();
    for connection in &mut held {
        on_the_socket(connection, &ping);
    }
    hung_up(UnixStream::connect(&provider.socket).expect("connected"));
    on_the_bus(&mut staying, &dh);
    let said = provider.lines.text();
    assert!(
        said.contains("a connection to the socket did not authenticate"),
        "{said}"
    );
    assert!(
        said.contains(&format!(
            "{MOST_CONNECTIONS} are open, the most there may be"
        )),
        "{said}"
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
        left().and_then(|signal| signal.with_destination(NAME)),
        left()
            .and_then(|signal| signal.with_destination(NAME))
            .and_then(|signal| signal.with_sender(BUS)),
    ];
    for message in forged {
        stranger
            .send(&message.expect("a signal"), PATIENCE)
            .expect("sent");
        // Routed once the bus answers the stranger's next call: it handles
        // a connection's messages in their order, so the provider reads
        // each before the caller's call below.
        stranger
            .name_owner(NAME, PATIENCE)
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

/// `copy`, a copy of a connection's socket, made to block, to write raw
/// bytes into: the connection's socket blocks too, until it is made not to
/// again.
fn raw(copy: OwnedFd) -> UnixStream {
    let stream = UnixStream::from(copy);
    stream.set_nonblocking(false).expect("blocking");
    stream
}

/// `ping` written down `stream`, a peer's socket that reads no more: the
/// provider's answer fails and it lets the peer go -- its end closed hangs
/// the socket up -- and what the peer writes then is refused.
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

    // A message in two parts, a pause between: answered once whole.
    let (mut parted, copy) = provider.direct_keeping_its_socket();
    let mut stream = raw(copy.try_clone().expect("a copy"));
    let first = ping(1);
    stream.write_all(&first[..10]).expect("written");
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/pauses.tsv): a message's first part let be read alone, 200 ms before the rest is written; the event would be the provider's read of the part, which it says to nobody"
    )]
    std::thread::sleep(std::time::Duration::from_millis(200));
    stream.write_all(&first[10..]).expect("written");
    stream.set_nonblocking(true).expect("as it was");
    answered(&mut parted);

    // Two messages in one write: both answered.
    let mut stream = raw(copy);
    stream
        .write_all(&[ping(2), ping(3)].concat())
        .expect("written");
    stream.set_nonblocking(true).expect("as it was");
    answered(&mut parted);
    answered(&mut parted);

    // A peer that hears no more: its answer fails, and it is let go.
    let (_deaf, copy) = provider.direct_keeping_its_socket();
    let_go_once_deaf(raw(copy), &ping(4));

    // A store that cannot be kept: the change is undone and answered
    // Failed, and said as an error -- before the answer is sent.
    let kept_at = directory.path().join("data").join(FILE);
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
    let said = provider.lines.text();
    assert!(
        said.contains("<3>atomos-secret-service: the change ")
            && said.contains("asked for could not be kept on disk, and was undone: "),
        "{said}"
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
        let ready = retry_on_intr(|| {
            let left = Timespec::from(deadline.saturating_duration_since(Instant::now()));
            atomos_syscall::event::poll(&mut polled, Some(&left))
        })
        .expect("polled");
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

/// Verifies: REQ-SECRETS-77. Technique: fault-injection, partition. Oracle:
/// specification.
#[test]
fn a_peer_whose_header_breaks_the_protocol_with_its_authentication_is_let_go_at_once() {
    // The header goes in the same write as `BEGIN`, so it is read with the
    // end of the authentication and the peer's socket never says it again:
    // the provider lets the peer go all the same, without waiting for more
    // of its bytes, and goes on serving the others. One header for each
    // way a header's start breaks the protocol: an order no byte names, a
    // header's fields longer than an array may be, a message longer than
    // a message may be.
    let bus = watched_bus();
    let mut monitor = Monitor::of(&bus);
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let provider = Provider::start(
        places(directory.path(), &bus),
        machine(),
        &bus,
        &mut monitor,
    );
    let header = |order: u8, body: u32, fields: u32| {
        let mut header = vec![order, 1, 0, 1];
        header.extend(body.to_le_bytes());
        header.extend(1_u32.to_le_bytes());
        header.extend(fields.to_le_bytes());
        header
    };
    for broken in [
        header(b'x', 0, 0),
        header(b'l', 0, (64 << 20) + 1),
        header(b'l', 128 << 20, 0),
    ] {
        let mut stream = UnixStream::connect(&provider.socket).expect("connected");
        let bytes = [GREETING, &broken].concat();
        assert_eq!(
            stream.write(&bytes).expect("written"),
            bytes.len(),
            "written in one"
        );
        let deadline = Instant::now() + PATIENCE;
        let mut heard = Vec::new();
        loop {
            let mut polled = [PollFd::new(&stream, PollFlags::IN)];
            let ready = retry_on_intr(|| {
                let left = Timespec::from(deadline.saturating_duration_since(Instant::now()));
                atomos_syscall::event::poll(&mut polled, Some(&left))
            })
            .expect("polled");
            assert_eq!(
                ready,
                1,
                "the provider kept the peer for {PATIENCE:?} after it said {:?}",
                String::from_utf8_lossy(&heard)
            );
            let mut chunk = [0_u8; 4096];
            let count = stream.read(&mut chunk).expect("read");
            if count == 0 {
                break;
            }
            heard.extend_from_slice(&chunk[..count]);
        }
        let said = String::from_utf8_lossy(&heard);
        assert!(said.contains("\r\nOK "), "authenticated first: {said:?}");
    }
    let mut staying = provider.direct();
    on_the_socket(
        &mut staying,
        &method(SERVICE, "org.freedesktop.DBus.Peer", "Ping", Vec::new()),
    );
}

#[test]
fn a_connection_is_refused_to_a_stranger_an_untold_user_and_a_full_socket() {
    let untold = atomos_peer::Refusal::Untold(std::io::Error::other("no peer"));
    let refused = |user, open| refusal(user, 1000, open);
    assert_eq!(
        refused(Ok(1001), 0).as_deref(),
        Some("user 1001 is not the person")
    );
    assert_eq!(
        refused(Err(&untold), 0).as_deref(),
        Some("the kernel could not say who connected: no peer")
    );
    assert_eq!(
        refused(Ok(1000), MOST_CONNECTIONS).as_deref(),
        Some("64 are open, the most there may be")
    );
    assert_eq!(refused(Ok(1000), MOST_CONNECTIONS - 1), None);
}

#[test]
fn a_start_that_cannot_be_says_why() {
    let directory = atomos_testkit::shallow::directory("secrets").expect("a directory");
    let base = directory.path();
    let started = |places: &Places| {
        let mut journal = Lines::default();
        assert_eq!(serve(places, &machine(), &mut journal), 1);
        journal.text()
    };
    std::fs::write(base.join("file"), "a file").expect("a file");
    let nowhere = Places {
        data: base.join("file/data"),
        runtime: base.join("run"),
        bus: "unix:path=/nonexistent".to_owned(),
    };
    assert!(started(&nowhere).contains("could not be made"));

    let unbussed = Places {
        data: base.join("data"),
        ..nowhere.clone()
    };
    assert!(
        started(&unbussed).contains("the session bus unix:path=/nonexistent could not be reached")
    );

    std::fs::write(base.join("data/key"), "short").expect("a short key");
    assert!(started(&unbussed).contains("key"));
    std::fs::remove_file(base.join("data/key")).expect("removed");

    std::fs::write(base.join("data/key"), [7_u8; 32]).expect("a key");
    std::fs::set_permissions(
        base.join("data/key"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("the person's alone");
    std::fs::write(base.join("data").join(FILE), "no store").expect("no store");
    assert!(started(&unbussed).contains("is no secret store of the provider's"));
    std::fs::remove_file(base.join("data").join(FILE)).expect("removed");

    // Each on a bus of its own: the name an earlier start took is the
    // bus's to free, once it saw that start's connection go.
    let bus = Bus::start("secrets");
    let unrun = Places {
        runtime: base.join("file/run"),
        bus: bus.address().to_owned(),
        ..unbussed.clone()
    };
    assert!(started(&unrun).contains("could not be made"));
    std::fs::create_dir_all(base.join("run").join(SOCKET).join("full")).expect("a directory");
    let bus = Bus::start("secrets");
    let blocked = Places {
        runtime: base.join("run"),
        bus: bus.address().to_owned(),
        ..unrun
    };
    assert!(started(&blocked).contains("could not be taken away"));

    // A runtime directory so deep that no socket's address holds the path
    // of one in it (108 bytes): no socket bound, whoever runs the test --
    // a directory it may not write in would not stop root.
    let deep = base.join("d".repeat(120));
    let bus = Bus::start("secrets");
    let unbound = Places {
        runtime: deep,
        bus: bus.address().to_owned(),
        ..blocked
    };
    assert!(started(&unbound).contains("could not be bound"));
}

#[test]
fn a_caller_is_told_by_the_unit_its_process_runs_in_and_never_by_its_word() {
    let uid = own_uid();
    let directory = tempfile::tempdir().expect("a directory");
    let call = common::call(
        SERVICE,
        Some(SERVICE_INTERFACE),
        "SearchItems",
        Vec::new(),
        1,
        Some(":1.9"),
    );
    // The test's process, as the bus would hand its pidfd over: a socket's
    // peer is the test itself.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let pidfd =
        || atomos_syscall::net::sockopt::socket_peerpidfd(&ours).expect("the test's own pidfd");
    let told_by = |entries: Vec<(&str, Value)>, fds: Vec<OwnedFd>, processes: &Path| {
        let credentials = Array::dictionary(
            Type::String,
            Type::Variant,
            entries
                .into_iter()
                .map(|(key, value)| (Value::from(key), Value::Variant(Box::new(value))))
                .collect(),
        )
        .expect("credentials");
        let mut answer = Message::method_return(&call)
            .and_then(|answer| answer.with_body(vec![Value::Array(credentials)]))
            .expect("an answer")
            .with_fds(fds);
        told(identified(&mut answer, uid, processes))
    };
    let app = placed_in(directory.path(), "app.slice/app-org.example.App.service");
    let in_app = Program::Unit(Placement {
        slices: vec!["app.slice".to_owned()],
        unit: "app-org.example.App.service".to_owned(),
    });
    let named = |fds: Vec<OwnedFd>| {
        (
            vec![("UnixUserID", uid.into()), ("ProcessFD", Value::UnixFd(0))],
            fds,
        )
    };
    let (entries, fds) = named(vec![pidfd()]);
    assert_eq!(told_by(entries, fds, &app), in_app);
    // A socket's peer, by the kernel's pidfd of it.
    assert_eq!(
        told(identified_peer(atomos_peer::Caller::of(&theirs), &app)),
        in_app
    );
    // Outside the person's manager.
    let own = app.join(std::process::id().to_string());
    std::fs::write(own.join("cgroup"), "0::/system.slice/cron.service\n").expect("written");
    let (entries, fds) = named(vec![pidfd()]);
    assert_eq!(told_by(entries, fds, &app), Program::Outside);
    // What cannot be told says why: no user, another user, no pidfd, a
    // descriptor that is no pidfd, and a peer that is no socket's.
    let untold = |program: Program| match program {
        Program::Untold(why) => why,
        other => panic!("untold, not {other}"),
    };
    assert!(untold(told_by(Vec::new(), Vec::new(), &app)).contains("as user None"));
    let other = uid.wrapping_add(1);
    assert!(
        untold(told_by(
            vec![("UnixUserID", other.into())],
            Vec::new(),
            &app
        ))
        .contains(&format!("as user Some({other})"))
    );
    assert!(
        untold(told_by(vec![("UnixUserID", uid.into())], Vec::new(), &app))
            .contains("the bus handed over no pidfd of it")
    );
    let (reader, _writer) = std::io::pipe().expect("a pipe");
    let (entries, fds) = named(vec![OwnedFd::from(reader)]);
    assert!(
        untold(told_by(entries, fds, &app)).starts_with("where its process runs could not be read")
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
                .map(|(_, value)| (*value).to_owned())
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
}
