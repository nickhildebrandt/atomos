// SPDX-License-Identifier: Apache-2.0

//! The program around the service, on a socket of the test's own, MET
//! stood for by a publisher on the loopback: a forecast asked over Varlink
//! and given for the cell, the position never past the call; what is held
//! given without a request; the service interface answered; a call it
//! refuses answered with why; a caller that breaks the protocol ended;
//! connections past a user's bound answered `TooMany`; and the end once nobody
//! connected for the idle time -- and what it is started with read, or why
//! not said.

mod common;

use std::io::Write as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_forecasts::cache::{HELD_FOR, Kept};
use atomos_forecasts::program::{CONNECTIONS_A_USER, LONGEST_RUN, Serving, run, serve};
use atomos_forecasts::service::Service;
use atomos_forecasts_interface::forecast::{Forecast, Step};
use atomos_forecasts_interface::{DEFINITION, INTERFACE};
use atomos_journal::Priority;
use atomos_journal::message::forecasts::FORECASTS_SERVICE_NOT_STARTED;
use atomos_journal::message::journal::SOCKET_SHUT;
use atomos_journal::message::user_database::USER_RECORDS_REFUSED;
use atomos_json::{Value, json};
use atomos_testkit::published::Published;
use atomos_testkit::timeout::Timeout;
use atomos_user_database::multiplexer::{Multiplexer, Records, user};
use atomos_user_database::{Database, WITHIN};
use atomos_varlink::client::Client;
use atomos_varlink::connection::Error as Broken;
use atomos_varlink::message::{Call, Reply};

use common::{Moved, PATH, Said, forecast_document, oslo, path_of, service, unchecked};

/// How long the loop waits for a connection before it ends, here.
const IDLE: Duration = Duration::from_secs(1);

/// The error of a forecast not held, as the interface's description names
/// it.
const NOT_HELD: &str = "de.ts13.atomos.Forecasts.NotHeld";

/// How long a run serves, here: until idle, never as long as its longest.
const SERVING: Serving = Serving {
    idle: IDLE,
    longest: LONGEST_RUN,
};

/// The loop, serving on a socket of a directory of its own.
struct Served {
    directory: atomos_testkit::shallow::Directory,
    socket: PathBuf,
    first: Option<Client>,
    thread: JoinHandle<()>,
}

impl Served {
    /// The loop with `service`, and one client connected before it starts
    /// -- so that it does not end before the test calls.
    fn start(service: Service, said: &Said) -> Self {
        // The kit's directory (CONTRIBUTING.md §5d rule 31), whose path is
        // short wherever it lies: the client and the loop reach the socket by
        // its path, which must fit an address.
        let directory = atomos_testkit::shallow::directory("forecasts").expect("a directory");
        let socket = directory.path().join("socket");
        let listener = UnixListener::bind(&socket).expect("the socket");
        let first = Client::connect(&socket, 1 << 20, Timeout::Answer.duration())
            .expect("the first client");
        let journal = said.journal();
        let thread = std::thread::spawn(move || {
            serve(&listener, &Arc::new(service), SERVING, &journal);
        });
        Self {
            directory,
            socket,
            first: Some(first),
            thread,
        }
    }

    /// Another client.
    fn client(&self) -> Client {
        Client::connect(&self.socket, 1 << 20, Timeout::Answer.duration()).expect("a client")
    }

    /// The client connected first.
    fn first(&mut self) -> Client {
        self.first.take().expect("the first client, once")
    }

    /// The loop's end once every client is gone.
    fn ended(mut self) -> atomos_testkit::shallow::Directory {
        drop(self.first.take());
        self.thread.join().expect("the loop");
        self.directory
    }
}

/// A call of `method` with `parameters`.
fn call(method: &str, parameters: &Value) -> Call {
    let Value::Object(parameters) = parameters.clone() else {
        panic!("an object");
    };
    Call::new(method, parameters)
}

/// `call` sent and its reply.
fn asked(client: &mut Client, call: &Call) -> Reply {
    client
        .call(call, Vec::new(), Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .reply
}

/// A forecast's call for a position as precise as a phone gives.
fn precise(method: &str) -> Call {
    call(
        &format!("{INTERFACE}.{method}"),
        &json!({ "latitude": 59.913_868_4, "longitude": 10.752_245_1 }),
    )
}

/// A service whose MET is `published`, its cache in a directory of its
/// own.
fn serving(published: &Published, said: &Said) -> (Served, tempfile::TempDir) {
    let cache = tempfile::tempdir().expect("a directory");
    let service = service(cache.path(), published, &Moved::new(), said);
    (Served::start(service, said), cache)
}

#[test]
fn a_forecast_is_asked_over_varlink_and_given_for_the_cell_alone() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let said = Said::default();
    let (mut served, _cache) = serving(&published, &said);
    let mut client = served.first();
    let held = asked(&mut client, &precise("Held"));
    assert_eq!(held.error.as_deref(), Some(NOT_HELD));
    let reply = asked(&mut client, &precise("Forecast"));
    assert_eq!(reply.error, None, "{reply:?}");
    let forecast = &reply.parameters["forecast"];
    assert_eq!(
        (&forecast["latitude"], &forecast["longitude"]),
        (&json!(59.92), &json!(10.76))
    );
    assert_eq!(forecast["altitude"], json!(3.0));
    assert_eq!(forecast["steps"][0]["periods"][1]["symbol"], json!("fog"));
    assert_eq!(
        published
            .heard()
            .into_iter()
            .map(|heard| heard.path)
            .collect::<Vec<_>>(),
        [format!("{PATH}?lat=59.92&lon=10.76")]
    );
    // What is held now is given by Held, as Forecast gave it, to the user
    // who asked -- the kernel's peer of each connection, this test's.
    let mut other = served.client();
    assert_eq!(
        asked(&mut other, &precise("Held")).parameters,
        reply.parameters
    );
    assert_eq!(published.heard().len(), 1);
    drop((client, other));
    served.ended();
    assert!(
        !said.every_text().contains("59.913"),
        "{}",
        said.every_text()
    );
}

#[test]
fn the_service_interface_is_answered_and_a_call_it_refuses_says_why() {
    let said = Said::default();
    let (mut served, _cache) = serving(&Published::start(), &said);
    let mut client = served.first();
    // A call that wants no reply is given none: the next reply is GetInfo's.
    let mut quiet = precise("Held");
    quiet.oneway = true;
    client
        .send(&quiet, Vec::new(), Timeout::Answer.duration())
        .expect("sent");
    let info = asked(
        &mut client,
        &call("org.varlink.service.GetInfo", &json!({})),
    );
    assert_eq!(info.parameters["product"], json!("atomos-forecasts"));
    assert_eq!(info.parameters["vendor"], json!("atomos"));
    assert_eq!(info.parameters["version"], json!(atomos_version::STATED));
    assert_eq!(info.parameters["url"], json!("https://atomos.ts13.de"));
    assert_eq!(
        info.parameters["interfaces"],
        json!(["org.varlink.service", INTERFACE])
    );
    let description = asked(
        &mut client,
        &call(
            "org.varlink.service.GetInterfaceDescription",
            &json!({ "interface": INTERFACE }),
        ),
    );
    assert_eq!(
        description.parameters["description"],
        json!(DEFINITION.description())
    );
    for (method, parameters, error, named) in [
        (
            "de.ts13.atomos.Forecasts.Forecast",
            json!({ "latitude": 91.0, "longitude": 0.0 }),
            "org.varlink.service.InvalidParameter",
            json!({ "parameter": "latitude" }),
        ),
        (
            "de.ts13.atomos.Forecasts.Held",
            json!({ "latitude": 1.0 }),
            "org.varlink.service.InvalidParameter",
            json!({ "parameter": "longitude" }),
        ),
        (
            "de.ts13.atomos.Forecasts.Watch",
            json!({}),
            "org.varlink.service.MethodNotFound",
            json!({ "method": "de.ts13.atomos.Forecasts.Watch" }),
        ),
        (
            "de.ts13.atomos.Location.Watch",
            json!({}),
            "org.varlink.service.InterfaceNotFound",
            json!({ "interface": "de.ts13.atomos.Location" }),
        ),
    ] {
        let reply = asked(&mut client, &call(method, &parameters));
        assert_eq!(reply.error.as_deref(), Some(error), "{method}");
        assert_eq!(Value::Object(reply.parameters), named, "{method}");
    }
    drop(client);
    served.ended();
}

/// Whether `client`'s connection was ended by the service.
fn ended(client: &mut Client) -> bool {
    matches!(
        client.receive(Timeout::Answer.duration()),
        Err(Broken::Ended | Broken::Socket(_))
    )
}

#[test]
fn a_caller_that_breaks_the_protocol_is_ended() {
    let said = Said::default();
    let (mut served, _cache) = serving(&Published::start(), &said);
    // A reply where calls are answered.
    let mut replying = served.first();
    let mut stream = UnixStream::connect(&served.socket).expect("connected");
    stream.write_all(b"{\"parameters\":{}}\0").expect("written");
    let mut reading = Client::over(stream, 1 << 16);
    assert!(ended(&mut reading));
    // No JSON.
    let mut stream = UnixStream::connect(&served.socket).expect("connected");
    stream.write_all(b"{\0").expect("written");
    assert!(ended(&mut Client::over(stream, 1 << 16)));
    // A call longer than the service reads, its NUL not yet sent.
    let mut stream = UnixStream::connect(&served.socket).expect("connected");
    stream
        .write_all(&vec![b' '; atomos_forecasts::interface::LONGEST + 1])
        .expect("written");
    assert!(ended(&mut Client::over(stream, 1 << 16)));
    // The first, which broke nothing, is answered still.
    let info = asked(
        &mut replying,
        &call("org.varlink.service.GetInfo", &json!({})),
    );
    assert_eq!(info.error, None);
    drop(replying);
    served.ended();
}

#[test]
fn connections_past_a_user_s_bound_are_answered_too_many_and_closed() {
    let said = Said::default();
    let (mut served, _cache) = serving(&Published::start(), &said);
    let mut open = vec![served.first()];
    open.extend((1..CONNECTIONS_A_USER).map(|_| served.client()));
    // Each answered, so that each is held by a thread of its own.
    for client in &mut open {
        let info = asked(client, &call("org.varlink.service.GetInfo", &json!({})));
        assert_eq!(info.error, None);
    }
    let mut past = served.client();
    let reply = past
        .receive(Timeout::Answer.duration())
        .expect("its reply")
        .reply;
    assert_eq!(
        reply.error.as_deref(),
        Some("de.ts13.atomos.Forecasts.TooMany")
    );
    assert!(ended(&mut past));
    // One gone, room for one more.
    drop(open.pop());
    let deadline = std::time::Instant::now() + Timeout::Answer.duration();
    loop {
        // Refused, it may be closed before the call is sent.
        let answered = served
            .client()
            .call(
                &call("org.varlink.service.GetInfo", &json!({})),
                Vec::new(),
                Timeout::Answer.duration(),
            )
            .map(|answer| answer.reply);
        if answered.is_ok_and(|reply| reply.error.is_none()) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "no room came");
        std::thread::yield_now();
    }
    drop(open);
    served.ended();
}

/// The text of the one entry `said` holds, an error of a start refused.
fn not_started(said: &Said) -> String {
    assert_eq!(said.said(), [FORECASTS_SERVICE_NOT_STARTED.id]);
    said.texts(&FORECASTS_SERVICE_NOT_STARTED, Priority::Error)
        .swap_remove(0)
}

/// The program run as its `main` runs it, serving as [`SERVING`] says, of
/// a forecast service the test stands up itself.
fn serving_alone(
    listener: Option<UnixListener>,
    held: (Option<PathBuf>, &Database),
    journal: &atomos_forecasts::service::Journal,
) -> u8 {
    run(listener, held, SERVING, unchecked(), journal)
}

/// What it says of the record of `tester_s_accounts` systemd's rules
/// refuse, before the refusal itself.
const LEFT_OUT: &str = "1 account(s) of the user database left out, their records refused by \
                        systemd's rules; the first: ";

/// A user database in `directory` of `users`.
fn accounts_of(directory: &std::path::Path, users: Vec<Value>) -> Multiplexer {
    Multiplexer::serving(
        &directory.join("io.systemd.Multiplexer"),
        Records {
            users,
            ..Records::default()
        },
    )
    .expect("the multiplexer serving")
}

/// The record of a person's account, `tester`'s of `uid`.
fn tester(uid: u32) -> Value {
    let mut tester = user("tester", uid);
    tester["disposition"] = "regular".into();
    tester
}

/// A user database in `directory` of one account, `tester`'s of `uid`,
/// beside a record systemd's rules refuse.
fn tester_s_accounts(directory: &std::path::Path, uid: u32) -> Multiplexer {
    accounts_of(directory, vec![tester(uid), user("-", uid.wrapping_add(2))])
}

#[test]
fn a_run_whose_accounts_all_read_says_nothing_of_them() {
    // The kit's directory (CONTRIBUTING.md §5d rule 31), whose path is
    // short wherever it lies: the client and the loop reach the socket by
    // its path, which must fit an address.
    let directory = atomos_testkit::shallow::directory("forecasts").expect("a directory");
    let socket = directory.path().join("socket");
    let cache = directory.path().join("cache");
    std::fs::create_dir(&cache).expect("made");
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&cache).expect("its owner"));
    let multiplexer = accounts_of(directory.path(), vec![tester(uid)]);
    let accounts = Database::at(multiplexer.socket().to_path_buf(), WITHIN);
    let listener = UnixListener::bind(&socket).expect("the socket");
    let mut client =
        Client::connect(&socket, 1 << 16, Timeout::Answer.duration()).expect("a client");
    let said = Said::default();
    let journal = said.journal();
    let running = std::thread::spawn(move || {
        serving_alone(Some(listener), (Some(cache), &accounts), &journal)
    });
    let reply = asked(&mut client, &precise("Held"));
    assert_eq!(reply.error.as_deref(), Some(NOT_HELD));
    drop(client);
    assert_eq!(running.join().expect("ran"), 0);
    assert_eq!(said.said(), Vec::<&str>::new());
}

#[test]
fn the_program_is_started_by_its_socket_with_its_cache_or_says_why_not() {
    let said = Said::default();
    // The kit's directory (CONTRIBUTING.md §5d rule 31), whose path is
    // short wherever it lies: the client and the loop reach the socket by
    // its path, which must fit an address.
    let directory = atomos_testkit::shallow::directory("forecasts").expect("a directory");
    let socket = directory.path().join("socket");
    // The machine's user database, which these first starts never ask.
    let unasked = Database::at(directory.path().join("userdb"), WITHIN);
    assert_eq!(serving_alone(None, (None, &unasked), &said.journal()), 1);
    not_started(&said);
    let said = Said::default();
    assert_eq!(
        serving_alone(
            Some(UnixListener::bind(&socket).expect("the socket")),
            (None, &unasked),
            &said.journal()
        ),
        1
    );
    // Said by the variable systemd names it by.
    let refused = not_started(&said);
    assert!(refused.contains("(CACHE_DIRECTORY)"), "{refused}");
    // Handed both, it first takes away a forecast its person last asked
    // for a day ago, and the person's directory left empty, then serves --
    // what is held, which asks MET nothing -- and ends once idle. The
    // person is this test's user, whom the kernel names as the peer.
    std::fs::remove_file(&socket).expect("removed");
    let cache = directory.path().join("cache");
    std::fs::create_dir(&cache).expect("made");
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&cache).expect("its owner"));
    // The machine's accounts, as this test's user database answers for
    // them: its user, and no other. The directory of the number another
    // account had before, and the directory of an account removed, are
    // taken away whole.
    let multiplexer = tester_s_accounts(directory.path(), uid);
    let accounts = Database::at(multiplexer.socket().to_path_buf(), WITHIN);
    let before = cache.join(format!("{uid}-before"));
    let removed = cache.join(format!("{}-removed", uid.wrapping_add(1)));
    for gone in [&before, &removed] {
        std::fs::create_dir(gone).expect("made");
        std::fs::write(gone.join(oslo().file_name()), b"{}").expect("written");
    }
    let person = cache.join(format!("{uid}-tester"));
    std::fs::create_dir(&person).expect("made");
    let file = person.join(oslo().file_name());
    let now = atomos_forecasts::time::since_1970(std::time::SystemTime::now());
    let kept = Kept {
        forecast: Forecast {
            latitude: oslo().latitude(),
            longitude: oslo().longitude(),
            altitude: None,
            updated: now,
            fetched: now,
            expires: now,
            steps: vec![Step {
                time: now,
                temperature: 3.4,
                ..Step::default()
            }],
        },
        modified: None,
    };
    std::fs::write(&file, kept.json()).expect("written");
    std::fs::File::options()
        .write(true)
        .open(&file)
        .and_then(|written| written.set_modified(atomos_forecasts::time::at(now - HELD_FOR - 60)))
        .expect("its time");
    let said = Said::default();
    assert_eq!(
        serving_alone(
            Some(UnixListener::bind(&socket).expect("the socket")),
            (Some(cache.clone()), &unasked),
            &said.journal()
        ),
        1
    );
    // Said as the start it refuses: the socket the database is asked on,
    // which nothing answers.
    let refused = not_started(&said);
    assert!(
        refused.starts_with(&format!(
            "it holds forecasts for the persons of the machine's accounts, and the user \
             database at {} cannot be reached: ",
            unasked.socket().display()
        )),
        "{refused}"
    );
    // Accounts it could not ask end it before it sweeps: nothing is taken.
    for kept in [&before, &removed, &person] {
        assert!(kept.join(oslo().file_name()).exists());
    }
    std::fs::remove_file(&socket).expect("removed");
    let listener = UnixListener::bind(&socket).expect("the socket");
    let mut client =
        Client::connect(&socket, 1 << 16, Timeout::Answer.duration()).expect("a client");
    let said = Said::default();
    let journal = said.journal();
    let running = std::thread::spawn(move || {
        serving_alone(Some(listener), (Some(cache), &accounts), &journal)
    });
    let reply = asked(&mut client, &precise("Held"));
    assert_eq!(reply.error.as_deref(), Some(NOT_HELD));
    drop(client);
    assert_eq!(running.join().expect("ran"), 0);
    // The record systemd's rules refuse is said, first and once, and
    // every other read.
    assert_eq!(said.said().first(), Some(&USER_RECORDS_REFUSED.id));
    let left_out = said.texts(&USER_RECORDS_REFUSED, Priority::Warning);
    assert!(
        left_out.len() == 1 && left_out[0].starts_with(LEFT_OUT),
        "{left_out:?}"
    );
    for gone in [&file, &person, &before, &removed] {
        assert!(!gone.exists(), "{}", gone.display());
    }
}

#[test]
fn a_run_ends_at_its_longest_once_its_calls_ended_and_the_next_serves_what_waits() {
    let said = Said::default();
    let cache = tempfile::tempdir().expect("a directory");
    let service = Arc::new(service(
        cache.path(),
        &Published::start(),
        &Moved::new(),
        &said,
    ));
    // The kit's directory (CONTRIBUTING.md §5d rule 31), whose path is
    // short wherever it lies: the client and the loop reach the socket by
    // its path, which must fit an address.
    let directory = atomos_testkit::shallow::directory("forecasts").expect("a directory");
    let socket = directory.path().join("socket");
    let listener = UnixListener::bind(&socket).expect("the socket");
    // Long idle, a short run: only the run's end ends it.
    let short = Serving {
        idle: Timeout::Answer.duration(),
        longest: Duration::from_millis(300),
    };
    let mut open = Client::connect(&socket, 1 << 16, Timeout::Answer.duration()).expect("a client");
    // Each run's journal says to the test's, on the run's thread.
    let journal = said.journal();
    let began = std::time::Instant::now();
    std::thread::scope(|scope| {
        // The run's end, said by its thread as it comes.
        let (ended, end) = std::sync::mpsc::channel();
        let (listener, service, journal) = (&listener, &service, &journal);
        let running = scope.spawn(move || {
            serve(listener, service, short, journal);
            let _ = ended.send(());
        });
        let reply = asked(&mut open, &precise("Held"));
        assert_eq!(
            reply.error.as_deref(),
            Some("de.ts13.atomos.Forecasts.NotHeld")
        );
        // Past its longest, it ends only once the call open ends: no end
        // within twice its longest, the window the claim is about.
        assert_eq!(
            end.recv_timeout(short.longest * 2),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "the run ended with a call open"
        );
        drop(open);
        running.join().expect("served");
    });
    assert!(began.elapsed() < short.idle);
    // A connection after the end waits in the socket, and the next run
    // -- systemd's next start -- serves it.
    let mut waiting =
        Client::connect(&socket, 1 << 16, Timeout::Answer.duration()).expect("a client");
    std::thread::scope(|scope| {
        let running = scope.spawn(|| serve(&listener, &service, short, &journal));
        let reply = asked(&mut waiting, &precise("Held"));
        assert_eq!(
            reply.error.as_deref(),
            Some("de.ts13.atomos.Forecasts.NotHeld")
        );
        drop(waiting);
        running.join().expect("served");
    });
}

#[test]
fn a_socket_that_listens_no_more_is_said_once_and_left_at_once() {
    // A connected socket whose peer is gone: always ready, and no listening
    // socket -- its accept fails `EINVAL`, which no pause mends.
    let (socket, peer) = UnixStream::pair().expect("a pair");
    drop(peer);
    let listener = UnixListener::from(std::os::fd::OwnedFd::from(socket));
    let said = Said::default();
    let cache = tempfile::tempdir().expect("a directory");
    let service = service(cache.path(), &Published::start(), &Moved::new(), &said);
    let began = std::time::Instant::now();
    serve(&listener, &Arc::new(service), SERVING, &said.journal());
    // Left at once, not at the idle time: said once, a warning, by the
    // socket and the cause -- never as a run of failures waited out.
    assert!(began.elapsed() < SERVING.idle);
    assert_eq!(said.said(), [SOCKET_SHUT.id]);
    assert_eq!(
        said.texts(&SOCKET_SHUT, Priority::Warning),
        [format!(
            "its socket: the socket is no listening socket any more: {}",
            std::io::Error::from_raw_os_error(22)
        )]
    );
}

#[test]
fn nobody_connecting_ends_the_program_after_the_idle_time() {
    let said = Said::default();
    let (served, _cache) = serving(&Published::start(), &said);
    let began = std::time::Instant::now();
    served.ended();
    assert!(began.elapsed() >= IDLE);
}

/// The image's `varlinkctl` -- Debian's, pinned (decision 0077) -- with
/// `arguments`: whether it succeeded, and what it printed and said.
fn varlinkctl(arguments: &[&str]) -> (bool, String) {
    let pinned = atomos_testkit::oracle::words("varlinkctl");
    let output = atomos_testkit::run::Run::new(&pinned[0])
        .args(&pinned[1..])
        .args(arguments)
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        output.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

#[test]
#[ignore = "an oracle: needs the pinned varlinkctl, and the mechanism stage runs it"]
fn systemd_s_varlinkctl_speaks_with_the_socket() {
    let published = Published::start();
    published.publish(&path_of(&oslo()), forecast_document());
    let said = Said::default();
    let (mut served, _cache) = serving(&published, &said);
    let address = format!("unix:{}", served.socket.display());
    // Its information, its description and its methods, as systemd reads
    // them, while the first client holds the loop open.
    let (answered, info) = varlinkctl(&["info", &address]);
    assert!(answered, "{info}");
    assert!(info.contains("atomos-forecasts"), "{info}");
    let (answered, introspected) = varlinkctl(&["introspect", &address, INTERFACE]);
    assert!(answered, "{introspected}");
    assert!(introspected.contains("method Held("), "{introspected}");
    // A forecast, its reply checked by systemd against the description.
    let (answered, forecast) = varlinkctl(&[
        "call",
        &address,
        "de.ts13.atomos.Forecasts.Forecast",
        r#"{"latitude":59.9138,"longitude":10.7522}"#,
    ]);
    assert!(answered, "{forecast}");
    let forecast: Value = atomos_json::from_str(&forecast).expect("JSON");
    assert_eq!(
        (
            &forecast["forecast"]["latitude"],
            &forecast["forecast"]["longitude"]
        ),
        (&json!(59.92), &json!(10.76))
    );
    let (answered, refused) = varlinkctl(&[
        "call",
        "--graceful=de.ts13.atomos.Forecasts.NotHeld",
        &address,
        "de.ts13.atomos.Forecasts.Held",
        r#"{"latitude":0,"longitude":0}"#,
    ]);
    assert!(answered, "{refused}");
    drop(served.first());
    served.ended();
}
