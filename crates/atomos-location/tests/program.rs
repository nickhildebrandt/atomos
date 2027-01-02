// SPDX-License-Identifier: Apache-2.0

//! The program around the service, on a socket of the test's own: a
//! session given its position coarsened or exact by its grant, the uses
//! told to their watchers at each change, a lookup made on a thread and its
//! answer given, a failed one said by its host, a machine no source
//! measures telling its applications nothing, the service interface
//! answered, a call it refuses answered with why, a caller that is no
//! process of a logged-in person's unit that may call refused as it
//! connects, a caller that breaks the protocol or reads no more ended, the bounds held, the offset moved on to
//! the hour and kept, and the end once nobody asked for the idle time; and
//! what it is started with -- settings, the key, the kept offset -- read,
//! or why not said.

use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use atomos_cryptography::tls::revocation::{Checked, Unchecked};
use atomos_error::said;
use atomos_journal::message::journal::{ACCEPTING_AGAIN, CONNECTION_NOT_ACCEPTED};
use atomos_journal::message::location::{
    LOCATION_CALLER_REFUSED, LOCATION_LOOKUP_FAILED, LOCATION_LOOKUP_WITHOUT_SERVICE,
    LOCATION_OFFSET_DRAWN_AFRESH, LOCATION_OFFSET_NOT_MOVED, LOCATION_SERVICE_NOT_STARTED,
    LOCATION_SERVICE_STARTED, LOCATION_SESSION_STARTED,
};
use atomos_journal::{Priority, Recording};
use atomos_json::{Map, Value, json};
use atomos_location::access_point::AccessPoint;
use atomos_location::asking;
use atomos_location::coarsening::Offset;
use atomos_location::interface::{INTERFACE, TOO_MANY};
use atomos_location::lookup::{Answer, Query, request};
use atomos_location::position::Position;
use atomos_location::program::{
    CONNECTIONS, Look, Places, Running, SLICE, SOCKET, Unkeyed, credential, hour_of, kept_offset,
    run, serve,
};
use atomos_location::service::{SESSIONS, Service, WATCHERS};
use atomos_location::settings::{Caller, Method};
use atomos_peer::{Roots, UserUnit, group_of};
use atomos_serving::accepting::FIRST_PAUSE;
use atomos_testkit::peers::{own_uid, written};
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::connection::Error as Broken;
use atomos_varlink::message::{Call, Reply};

/// How long the loop waits for a connection before it ends, here.
const IDLE: Duration = Duration::from_secs(1);

/// The unit the tests' callers run in: this process, as the files under a
/// test's directory say.
const CALLER: &str = "atomos-portal.service";

/// Where the tests' stand-in lookup service finds the machine.
fn found() -> Position {
    Position::new(52.52, 13.405, 100.0).expect("a place")
}

/// A stand-in lookup service that finds the machine at [`found`] by its
/// address, whatever it is asked.
fn finds() -> Look {
    Arc::new(|_: &[u8]| {
        Ok(Answer::Found {
            position: found(),
            by_address: true,
        })
    })
}

/// `unit`, which may call `methods`.
fn caller(unit: &str, methods: &[Method]) -> Caller {
    Caller {
        unit: unit.to_owned(),
        methods: methods.to_vec(),
    }
}

/// Roots under `directory` that say this process runs in [`CALLER`] of a
/// person in logind's `state`.
fn peers(directory: &Path, state: Option<&str>) -> Roots {
    let uid = own_uid();
    let group = group_of(
        uid,
        &UserUnit {
            slice: SLICE,
            name: CALLER,
        },
    );
    let written = written(directory, (uid, std::process::id()), &[&group], state);
    Roots {
        groups: written.groups,
        users: written.users,
        sessions: written.sessions,
    }
}

/// Some access points around, three of an office.
fn around() -> Vec<AccessPoint> {
    (1..=3)
        .map(|last| AccessPoint {
            bssid: [0x00, 0x1a, 0x2b, 0x3c, 0x4d, last],
            ssid: b"office".to_vec(),
            signal: -60,
            age: Duration::ZERO,
            hotspot: false,
        })
        .collect()
}

/// The offset of this hour.
fn offset() -> Offset {
    Offset::drawn(hour_of(SystemTime::now()), [7; 16])
}

/// The texts of the entries of `message` that `said` holds, in order, each
/// asserted said at `priority`: what a test reads of an entry besides its
/// identity is the data its text carries.
fn texts<'a>(
    said: &'a Recording,
    message: &atomos_catalogue::Entry,
    priority: Priority,
) -> Vec<&'a str> {
    said.of(message)
        .into_iter()
        .map(|entry| {
            assert_eq!(entry.priority, priority, "{entry:?}");
            entry.text.as_str()
        })
        .collect()
}

/// The loop, serving on a socket of a directory of its own.
struct Served {
    directory: atomos_testkit::shallow::Directory,
    socket: PathBuf,
    first: Option<Client>,
    thread: JoinHandle<(u8, Recording)>,
}

impl Served {
    /// The loop with `service`, `look` and the offset kept at `kept`
    /// (the directory's own where none), and one client connected before
    /// it starts -- so that it does not end before the test calls; this
    /// process a caller of a person logged in.
    fn start(service: Service, look: Option<Look>, kept: Option<PathBuf>) -> Self {
        Self::judging(
            service,
            (look, kept),
            &[caller(CALLER, &[Method::Watch, Method::Uses])],
            Some("active"),
        )
    }

    /// [`Served::start`], the callers `callers` and this process's person
    /// in logind's `state`.
    fn judging(
        service: Service,
        (look, kept): (Option<Look>, Option<PathBuf>),
        callers: &[Caller],
        state: Option<&str>,
    ) -> Self {
        let directory =
            atomos_testkit::shallow::directory("location").expect("a directory of the test's own");
        let socket = directory.path().join("socket");
        let listener = UnixListener::bind(&socket).expect("the socket");
        let first = Client::connect(&socket, 1 << 16, Timeout::Answer.duration())
            .expect("the first client");
        let running = Running {
            offset: kept.unwrap_or_else(|| directory.path().join("offset")),
            look,
            idle: IDLE,
            callers: callers.to_vec(),
            peers: peers(directory.path(), state),
        };
        assert!(format!("{running:?}").starts_with("Running { offset: "));
        let thread = std::thread::spawn(move || {
            let mut journal = Recording::default();
            let code = serve(listener, service, &running, None, &mut journal);
            (code, journal)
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
        Client::connect(&self.socket, 1 << 16, Timeout::Answer.duration()).expect("a client")
    }

    /// The client connected first.
    fn first(&mut self) -> Client {
        self.first.take().expect("the first client, once")
    }

    /// The loop's end once every client is gone: its status and what it
    /// said.
    fn ended(mut self) -> (u8, Recording, atomos_testkit::shallow::Directory) {
        drop(self.first.take());
        let (code, said) = self.thread.join().expect("the loop");
        (code, said, self.directory)
    }
}

/// A call of `method` on the location interface with `parameters`,
/// answered with more where `more`.
fn call(method: &str, parameters: &Value, more: bool) -> Call {
    let Value::Object(parameters) = parameters.clone() else {
        panic!("an object");
    };
    Call {
        method: format!("{INTERFACE}.{method}"),
        parameters,
        more,
        ..Call::default()
    }
}

/// A session of `application` with `grant` and `accuracy`.
fn watch(application: &str, grant: &str, accuracy: &str) -> Call {
    call(
        "Watch",
        &json!({
            "application": application,
            "grant": grant,
            "accuracy": accuracy,
            "distance": 0,
            "interval": 0,
        }),
        true,
    )
}

/// `call` sent and its first reply.
fn asked(client: &mut Client, call: &Call) -> Reply {
    client
        .call(call, Vec::new(), Timeout::Answer.duration())
        .expect("a reply")
        .reply
}

/// The next reply on `client`.
fn next(client: &mut Client) -> Reply {
    client
        .receive(Timeout::Answer.duration())
        .expect("a reply")
        .reply
}

/// A fix's position and its source, which a coarsened one does not say.
fn fix(reply: &Reply) -> (Position, Option<String>) {
    let fix = &reply.parameters["fix"];
    let number = |name: &str| fix[name].as_f64().expect("a number");
    (
        Position::new(number("latitude"), number("longitude"), number("radius")).expect("a place"),
        fix.get("source")
            .map(|source| source.as_str().expect("a source").to_owned()),
    )
}

/// A uses reply's applications.
fn uses(reply: &Reply) -> Vec<String> {
    reply.parameters["uses"]
        .as_array()
        .expect("uses")
        .iter()
        .map(|using| {
            format!(
                "{} {} {}",
                using["application"].as_str().expect("a name"),
                using["grant"].as_str().expect("a grant"),
                using["accuracy"].as_str().expect("an accuracy")
            )
        })
        .collect()
}

#[test]
fn a_session_is_given_the_position_coarsened_for_an_approximate_grant_and_exact_for_a_precise_one()
{
    let mut served = Served::start(Service::new(offset()), Some(finds()), None);
    let mut approximate = served.first();
    let reply = asked(
        &mut approximate,
        &watch("org.example.Weather", "approximate", "exact"),
    );
    assert!(reply.continues && reply.error.is_none(), "{reply:?}");
    let (given, source) = fix(&reply);
    // Neither where it came from nor when: that would tell when another
    // application's precise lookup was made.
    assert_eq!(source, None);
    assert_eq!(reply.parameters["fix"].get("age"), None);
    // A city's worth: within the grid's reach, its radius widened to say so.
    assert!(given.radius() > 2_000.0, "{given:?}");
    assert!(given.distance(&found()) < 2_000.0 * 2.5, "{given:?}");
    let mut precise = served.client();
    let reply = asked(&mut precise, &watch("org.example.Maps", "precise", "exact"));
    assert_eq!(fix(&reply), (found(), Some("address".to_owned())));
    assert!(reply.parameters["fix"]["age"].is_u64(), "{reply:?}");
    drop((approximate, precise));
    let (code, said, _directory) = served.ended();
    assert_eq!(code, 0, "{said:?}");
    // Each session said with the application it is of, in order.
    let asking = texts(&said, &LOCATION_SESSION_STARTED, Priority::Info);
    assert_eq!(asking.len(), 2, "{said:?}");
    assert!(asking[0].starts_with("org.example.Weather "), "{said:?}");
    assert!(asking[1].starts_with("org.example.Maps "), "{said:?}");
}

#[test]
fn the_uses_are_told_to_their_watchers_at_every_change() {
    let mut served = Served::start(Service::new(offset()), Some(finds()), None);
    let mut watcher = served.first();
    let reply = asked(&mut watcher, &call("Uses", &json!({}), true));
    assert!(reply.continues, "{reply:?}");
    assert_eq!(uses(&reply), Vec::<String>::new());
    let mut session = served.client();
    asked(
        &mut session,
        &watch("org.example.Maps", "approximate", "street"),
    );
    assert_eq!(
        uses(&next(&mut watcher)),
        ["org.example.Maps approximate city"]
    );
    drop(session);
    assert_eq!(uses(&next(&mut watcher)), Vec::<String>::new());
    drop(watcher);
    assert_eq!(served.ended().0, 0);
}

#[test]
fn the_service_interface_is_answered_and_a_call_that_wants_no_reply_is_given_none() {
    let mut served = Served::start(Service::new(offset()), None, None);
    let mut client = served.first();
    // Neither of these is answered: the next reply is GetInfo's.
    let mut quiet = watch("org.example.Maps", "precise", "exact");
    quiet.oneway = true;
    client
        .send(&quiet, Vec::new(), Timeout::Answer.duration())
        .expect("sent");
    let quiet = Call {
        method: "org.varlink.service.GetInfo".to_owned(),
        oneway: true,
        ..Call::default()
    };
    client
        .send(&quiet, Vec::new(), Timeout::Answer.duration())
        .expect("sent");
    let info = asked(
        &mut client,
        &Call {
            method: "org.varlink.service.GetInfo".to_owned(),
            ..Call::default()
        },
    );
    assert_eq!(info.parameters["product"], json!("atomos-location"));
    assert_eq!(info.parameters["vendor"], json!("atomos"));
    assert_eq!(info.parameters["version"], json!(atomos_version::STATED));
    assert_eq!(info.parameters["url"], json!("https://atomos.ts13.de"));
    assert_eq!(
        info.parameters["interfaces"],
        json!(["org.varlink.service", INTERFACE])
    );
    let description = asked(
        &mut client,
        &Call {
            method: "org.varlink.service.GetInterfaceDescription".to_owned(),
            parameters: Map::from_iter([("interface".to_owned(), json!(INTERFACE))]),
            ..Call::default()
        },
    );
    assert_eq!(
        description.parameters["description"],
        json!(atomos_location::interface::DESCRIPTION)
    );
    // The connection still calls: the oneway Watch opened no session.
    let refused = asked(&mut client, &call("Watch", &json!({}), false));
    assert_eq!(
        refused.error.as_deref(),
        Some("org.varlink.service.InvalidParameter")
    );
    let refused = asked(&mut client, &call("Uses", &json!({}), false));
    assert_eq!(
        refused.error.as_deref(),
        Some("org.varlink.service.ExpectedMore")
    );
    let refused = asked(&mut client, &call("Where", &json!({}), true));
    assert_eq!(
        refused.error.as_deref(),
        Some("org.varlink.service.MethodNotFound")
    );
    drop(client);
    assert_eq!(served.ended().0, 0);
}

#[test]
fn a_lookup_is_made_on_a_thread_and_its_answer_given() {
    let asked_of = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked_of);
    let look: Look = Arc::new(move |body: &[u8]| {
        assert_eq!(body, request(Query::Address));
        counted.fetch_add(1, Ordering::SeqCst);
        Ok(Answer::Found {
            position: Position::new(48.8566, 2.3522, 5_000.0).expect("a place"),
            by_address: true,
        })
    });
    let mut served = Served::start(Service::new(offset()), Some(look), None);
    let mut session = served.first();
    let reply = asked(&mut session, &watch("org.example.Maps", "precise", "exact"));
    let (given, source) = fix(&reply);
    assert_eq!(source.as_deref(), Some("address"));
    assert_eq!(
        (given.latitude(), given.longitude(), given.radius()),
        (48.8566, 2.3522, 5_000.0)
    );
    // A second session is given what the first's lookup found, unasked.
    let mut other = served.client();
    assert_eq!(
        fix(&asked(
            &mut other,
            &watch("org.example.Weather", "precise", "exact")
        ))
        .1
        .as_deref(),
        Some("address")
    );
    drop((session, other));
    assert_eq!(served.ended().0, 0);
    assert_eq!(asked_of.load(Ordering::SeqCst), 1);
}

#[test]
fn the_access_points_are_asked_of_for_a_precise_grant_and_an_answer_by_the_address_is_none() {
    let asked_of = Arc::new(std::sync::Mutex::new(Vec::new()));
    let heard = Arc::clone(&asked_of);
    let look: Look = Arc::new(move |body: &[u8]| {
        let wireless = String::from_utf8_lossy(body).contains("wifiAccessPoints");
        heard.lock().expect("the list").push(wireless);
        Ok(Answer::Found {
            position: Position::new(48.8566, 2.3522, 5_000.0).expect("a place"),
            by_address: true,
        })
    });
    let mut service = Service::new(offset());
    service.seen(around());
    let mut served = Served::start(service, Some(look), None);
    let mut session = served.first();
    // The access points first; the service found the address alone, which
    // is no wireless fix: the address is asked as itself, and given.
    let reply = asked(&mut session, &watch("org.example.Maps", "precise", "exact"));
    assert_eq!(fix(&reply).1.as_deref(), Some("address"));
    drop(session);
    assert_eq!(served.ended().0, 0);
    assert_eq!(*asked_of.lock().expect("the list"), [true, false]);
}

#[test]
fn a_failed_lookup_is_said_by_its_host_and_the_next_source_asked() {
    // The access points' lookup fails; the address's answers.
    let look: Look = Arc::new(|body: &[u8]| {
        if String::from_utf8_lossy(body).contains("wifiAccessPoints") {
            Err(asking::Error::Status {
                host: "api.example.net".to_owned(),
                status: 503,
            })
        } else {
            Ok(Answer::Found {
                position: found(),
                by_address: true,
            })
        }
    });
    let mut service = Service::new(offset());
    service.seen(around());
    let mut served = Served::start(service, Some(look), None);
    let mut session = served.first();
    let reply = asked(&mut session, &watch("org.example.Maps", "precise", "exact"));
    assert_eq!(fix(&reply), (found(), Some("address".to_owned())));
    drop(session);
    let (code, said, _directory) = served.ended();
    assert_eq!(code, 0);
    // Said by its host and its status, and nothing of what was asked.
    let failed = texts(&said, &LOCATION_LOOKUP_FAILED, Priority::Warning);
    assert_eq!(failed.len(), 1, "{said:?}");
    assert!(
        failed[0].ends_with(": api.example.net answered with HTTP 503"),
        "{said:?}"
    );
}

#[test]
fn a_lookup_asked_of_no_service_is_said_and_found_nothing() {
    let mut service = Service::new(offset());
    service.seen(around());
    let mut served = Served::start(service, None, None);
    let mut watcher = served.first();
    asked(&mut watcher, &call("Uses", &json!({}), true));
    let mut session = served.client();
    session
        .send(
            &watch("org.example.Maps", "precise", "exact"),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    // The step that tells the watcher of the session is the one that asks
    // of the access points, and says it was asked of no service.
    assert_eq!(
        uses(&next(&mut watcher)),
        ["org.example.Maps precise exact"]
    );
    told_nothing(&served, &mut session);
    drop((watcher, session));
    let (code, said, _directory) = served.ended();
    assert_eq!(code, 0);
    // Said for each lookup asked: the access points', and the address's
    // after it, where the loop asked it before it ended.
    assert!(
        (1..=2).contains(&texts(&said, &LOCATION_LOOKUP_WITHOUT_SERVICE, Priority::Error).len()),
        "{said:?}"
    );
}

/// That `session` was sent nothing up to now: a call made after the loop
/// last answered `session`, or told a watcher of it, is answered once the
/// loop has sent everything that step sent -- a fix of the session's, or
/// uses told to it, among it; so nothing waiting on the session's socket
/// then is nothing sent.
fn told_nothing(served: &Served, session: &mut Client) {
    let mut later = served.client();
    let info = asked(
        &mut later,
        &Call {
            method: "org.varlink.service.GetInfo".to_owned(),
            ..Call::default()
        },
    );
    assert_eq!(info.parameters["product"], json!("atomos-location"));
    drop(later);
    let quiet = session.receive(Duration::ZERO);
    assert!(matches!(quiet, Err(Broken::TimedOut(_))), "{quiet:?}");
}

#[test]
fn a_caller_that_is_no_process_of_a_logged_in_person_s_caller_is_refused_as_it_connects() {
    // This process runs in the portal's unit of a person logged in; the
    // service lets the shell's call, the person is closing, or nobody may
    // call: each connection is closed before a byte of it is read, and the
    // refusal said.
    let outside = format!(
        "process {} of user {} is admitted by none of the rules",
        std::process::id(),
        own_uid()
    );
    for (callers, state, refusal) in [
        (
            vec![caller("atomos-shell.service", &[Method::Uses])],
            Some("active"),
            format!("{outside}: not in atomos-shell.service"),
        ),
        (
            vec![caller(CALLER, &[Method::Watch])],
            Some("closing"),
            format!(
                "{outside}: user {} is not logged in: logind says closing",
                own_uid()
            ),
        ),
        (
            Vec::new(),
            Some("active"),
            format!(
                "a process of user {} is admitted by none of the rules",
                own_uid()
            ),
        ),
    ] {
        let mut served = Served::judging(Service::new(offset()), (None, None), &callers, state);
        let mut impostor = served.first();
        let ended = impostor.call(
            &watch("org.example.Maps", "precise", "exact"),
            Vec::new(),
            Timeout::Answer.duration(),
        );
        assert!(ended.is_err(), "{callers:?} {state:?}: answered {ended:?}");
        drop(impostor);
        let (code, said, _directory) = served.ended();
        assert_eq!(code, 0, "{said:?}");
        // The refusal alone was said, with its count and its reason: no
        // session opened.
        assert_eq!(said.said(), [LOCATION_CALLER_REFUSED.id], "{said:?}");
        let refused = texts(&said, &LOCATION_CALLER_REFUSED, Priority::Warning);
        assert!(
            refused[0].ends_with(&format!(" 1 so far: {refusal}")),
            "{said:?}"
        );
    }
}

#[test]
fn a_unit_calls_what_it_may_and_is_denied_the_rest() {
    // The shell's: the uses, and no session.
    let mut served = Served::judging(
        Service::new(offset()),
        (None, None),
        &[caller(CALLER, &[Method::Uses])],
        Some("active"),
    );
    let mut shell = served.first();
    let denied = asked(&mut shell, &watch("org.example.Maps", "precise", "exact"));
    assert_eq!(
        denied.error.as_deref(),
        Some("org.varlink.service.PermissionDenied")
    );
    let reply = asked(&mut shell, &call("Uses", &json!({}), true));
    assert!(reply.continues && reply.error.is_none(), "{reply:?}");
    drop(shell);
    assert_eq!(served.ended().0, 0);
    // The portal's: sessions, and not the uses.
    let mut served = Served::judging(
        Service::new(offset()),
        (Some(finds()), None),
        &[caller(CALLER, &[Method::Watch])],
        Some("active"),
    );
    let mut portal = served.first();
    let denied = asked(&mut portal, &call("Uses", &json!({}), true));
    assert_eq!(
        denied.error.as_deref(),
        Some("org.varlink.service.PermissionDenied")
    );
    let reply = asked(&mut portal, &watch("org.example.Maps", "precise", "exact"));
    assert_eq!(fix(&reply).1.as_deref(), Some("address"));
    drop(portal);
    assert_eq!(served.ended().0, 0);
}

/// A journal as the loop under test wrote it, each write noted with when
/// the loop began and ended it: the loop's own times, which a reader that
/// comes late to the pipe does not move.
#[derive(Default)]
struct Stamps {
    /// The text written so far.
    text: String,
    /// For each write, where its part of `text` ends, when it began and
    /// when it ended.
    writes: Vec<JournalWrite>,
}

/// One write of the journal: where its part of the text ends, and when the
/// loop began and ended it.
struct JournalWrite {
    ends: usize,
    began: Instant,
    ended: Instant,
}

impl Stamps {
    /// The write that completed the text up to `end`.
    fn completing(&self, end: Option<usize>, what: &str) -> &JournalWrite {
        end.and_then(|end| self.writes.iter().find(|write| write.ends >= end))
            .unwrap_or_else(|| panic!("{what:?} was not written: {}", self.text))
    }

    /// When the loop began the write that completed the first `words`.
    fn began(&self, words: &str) -> Instant {
        let end = self.text.find(words).map(|at| at + words.len());
        self.completing(end, words).began
    }

    /// When the loop ended the write that completed the line holding the
    /// first `words`, its line feed included.
    fn ended_line_of(&self, words: &str) -> Instant {
        let end = self
            .text
            .find(words)
            .and_then(|at| self.text[at..].find('\n').map(|feed| at + feed + 1));
        self.completing(end, words).ended
    }
}

/// A pipe a journal is written to, each write noted in [`Stamps`] on the
/// writer's own thread.
struct Stamped {
    /// The pipe.
    pipe: std::io::PipeWriter,
    /// What was written, and when.
    stamps: Arc<std::sync::Mutex<Stamps>>,
}

impl std::io::Write for Stamped {
    /// Writes `bytes` to the pipe with the stamps held, so that a reader
    /// that finds them in the pipe finds their stamp too: the loop writes
    /// each entry whole, in one write, and a reader that came between the
    /// pipe and the stamp would read the words before they were stamped.
    /// The reader takes the stamps only between its reads of the pipe, and
    /// a few lines never fill it, so the write never waits on the reader
    /// while it holds them.
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut stamps = self
            .stamps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let began = Instant::now();
        let written = std::io::Write::write(&mut self.pipe, bytes)?;
        stamps
            .text
            .push_str(&String::from_utf8_lossy(&bytes[..written]));
        let ends = stamps.text.len();
        stamps.writes.push(JournalWrite {
            ends,
            began,
            ended: Instant::now(),
        });
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::Write::flush(&mut self.pipe)
    }
}

/// Set in a run of one test alone ([`ran_alone`]).
const ALONE: &str = "ATOMOS_LOCATION_TEST_ALONE";

/// Whether the test `name` was run again alone, in a process of its own --
/// one whose table of descriptors it may hold full -- and passed there:
/// `false` in that run itself, which then goes on with the test.
fn ran_alone(name: &str) -> bool {
    if std::env::var_os(ALONE).is_some() {
        return false;
    }
    let output = atomos_testkit::run::Run::new(std::env::current_exe().expect("the test binary"))
        .args(["--exact", name, "--test-threads=1"])
        .env(ALONE, "1")
        .timeout(Timeout::Start)
        .stderr_to_stdout()
        .output()
        .expect("the test again");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    true
}

/// A connection the loop cannot accept for want of a descriptor is waited
/// out and said at each doubling. Its oracle for the pause is the test's
/// own stamps around the loop's journal writes ([`Stamped`]), not a wait
/// the program reports of itself, which a loop that never slept could
/// report all the same. The want is the process's table of descriptors
/// held full (`EMFILE`), in a run of the test of its own: a socket that
/// does not listen is no such failure, but one no pause mends
/// (`atomos_serving::accepting::BROKEN`), which ends the loop.
#[test]
fn a_connection_that_cannot_be_accepted_is_waited_out_and_said() {
    if ran_alone("a_connection_that_cannot_be_accepted_is_waited_out_and_said") {
        return;
    }
    let directory =
        atomos_testkit::shallow::directory("location").expect("a directory of the test's own");
    let path = directory.path().join("socket");
    let listener = UnixListener::bind(&path).expect("listening");
    let running = Running {
        offset: directory.path().join("offset"),
        look: None,
        idle: IDLE,
        callers: vec![caller(CALLER, &[Method::Watch, Method::Uses])],
        peers: peers(directory.path(), Some("active")),
    };
    // The journal is a pipe, read as the loop says it. Each write is
    // stamped as the loop begins and ends it, so the pause between two
    // lines is the loop's: a reader that finds both in the pipe at once, as
    // under coverage, reads them a moment apart however far apart they were
    // said. The stamps are the test's, taken around the loop's writes, not
    // a wait the program reports of itself: a loop that never slept could
    // report one all the same, and cannot move a stamp.
    let (journal, pipe) = std::io::pipe().expect("a pipe");
    let stamps = Arc::new(std::sync::Mutex::new(Stamps::default()));
    let mut written = Stamped {
        pipe,
        stamps: Arc::clone(&stamps),
    };
    let thread = std::thread::spawn(move || {
        serve(
            listener,
            Service::new(offset()),
            &running,
            None,
            &mut written,
        )
    });
    let info = |client: &mut Client| {
        let info = asked(
            client,
            &Call {
                method: "org.varlink.service.GetInfo".to_owned(),
                ..Call::default()
            },
        );
        assert_eq!(info.parameters["product"], json!("atomos-location"));
    };
    // Answered once: the loop and every descriptor it keeps are made. The
    // client stays connected while the table is held full: one the loop
    // closed then would free a descriptor its next accept takes.
    let mut first = Client::connect(&path, 1 << 16, Timeout::Answer.duration()).expect("a client");
    info(&mut first);
    // The next caller's socket made, then the table held full: its
    // connection waits, and the loop has no descriptor to take it with.
    let waiting = atomos_syscall::net::socket(
        atomos_syscall::net::AddressFamily::UNIX,
        atomos_syscall::net::SocketType::STREAM,
        None,
    )
    .expect("a socket");
    let full = atomos_testkit::descriptors::Full::held();
    atomos_syscall::net::connect(
        &waiting,
        &atomos_syscall::net::SocketAddrUnix::new(&path).expect("an address"),
    )
    .expect("connected");
    let mut journal = std::io::BufReader::new(journal);
    let mut said = String::new();
    let mut read_until = |words: &str| {
        while !said.contains(words) {
            let read = std::io::BufRead::read_line(&mut journal, &mut said).expect("the journal");
            assert_ne!(read, 0, "the loop ended first: {said}");
        }
    };
    // The first failure and the second: the loop waited the first pause
    // between saying them rather than asking again at once. The third is
    // not said, the fourth is.
    read_until("2 time(s) in a row");
    // From the end of the first line's last write to the beginning of the
    // second's: a first write held up by a full pipe counts for nothing.
    let waited = {
        let stamps = stamps
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        stamps
            .began("2 time(s) in a row")
            .duration_since(stamps.ended_line_of("1 time(s) in a row"))
    };
    assert!(waited >= FIRST_PAUSE, "{waited:?}");
    read_until("4 time(s) in a row");
    assert!(!said.contains("3 time(s) in a row"), "{said}");
    let (mut journal, mut said) = (journal, said);
    // The table as it was: the connection that waited is taken, and a new
    // caller answered.
    drop(full);
    let mut client = Client::connect(&path, 1 << 16, Timeout::Answer.duration()).expect("a client");
    info(&mut client);
    drop((client, waiting, first));
    let code = thread.join().expect("the loop");
    std::io::Read::read_to_string(&mut journal, &mut said).expect("the journal");
    assert_eq!(code, 0, "{said}");
    // On a stream an entry is its priority and its message's name, then the
    // text, which names the socket: the first failure an error -- the
    // process's want of a descriptor -- and the run's end said.
    let failed = format!("<3>[{}] {SOCKET}: ", CONNECTION_NOT_ACCEPTED.id);
    assert!(said.lines().any(|line| line.starts_with(&failed)), "{said}");
    let again = format!("<6>[{}] {SOCKET}: ", ACCEPTING_AGAIN.id);
    assert!(said.lines().any(|line| line.starts_with(&again)), "{said}");
}

#[test]
fn a_session_of_no_connection_is_given_nothing() {
    let mut service = Service::new(offset());
    let Ok(atomos_location::interface::Request::Watch(session)) =
        atomos_location::interface::called(&watch("org.example.Gone", "precise", "exact"))
    else {
        panic!("a session");
    };
    service.watch(1_000, own_uid(), session).expect("a session");
    let mut served = Served::start(service, Some(finds()), None);
    let mut watcher = served.first();
    let reply = asked(&mut watcher, &call("Uses", &json!({}), true));
    assert_eq!(uses(&reply), ["org.example.Gone precise exact"]);
    // A session of a connection: its fix is given by the step that gives
    // the one of no connection its own, or by a later one -- and the loop
    // carries on.
    let mut session = served.client();
    let reply = asked(&mut session, &watch("org.example.Maps", "precise", "exact"));
    assert_eq!(fix(&reply), (found(), Some("address".to_owned())));
    drop((watcher, session));
    assert_eq!(served.ended().0, 0);
}

#[test]
fn a_caller_that_breaks_the_protocol_or_reads_no_more_is_ended() {
    use std::io::Write as _;
    let mut served = Served::start(Service::new(offset()), Some(finds()), None);
    let mut watcher = served.first();
    asked(&mut watcher, &call("Uses", &json!({}), true));
    // A session that calls again while it is answered.
    let mut session = served.client();
    asked(&mut session, &watch("org.example.Maps", "precise", "exact"));
    assert_eq!(
        uses(&next(&mut watcher)),
        ["org.example.Maps precise exact"]
    );
    session
        .send(
            &call("Uses", &json!({}), true),
            Vec::new(),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    assert!(matches!(
        session.receive(Timeout::Answer.duration()),
        Err(Broken::Ended)
    ));
    assert_eq!(uses(&next(&mut watcher)), Vec::<String>::new());
    // A reply where calls are answered, and what is no message.
    for sent in [&br#"{"parameters":{}}"#[..], b"{"] {
        let mut stream = UnixStream::connect(&served.socket).expect("a connection");
        stream.write_all(sent).expect("sent");
        stream.write_all(&[0]).expect("its end");
        let mut client = Client::over(stream, 1 << 16);
        assert!(matches!(
            client.receive(Timeout::Answer.duration()),
            Err(Broken::Ended)
        ));
    }
    // A session whose caller reads nothing more: ended as its first fix
    // cannot be sent, which the watcher sees as the use gone again.
    let stream = UnixStream::connect(&served.socket).expect("a connection");
    stream
        .shutdown(std::net::Shutdown::Read)
        .expect("its reading ended");
    let mut deaf = Client::over(stream, 1 << 16);
    deaf.send(
        &watch("org.example.Deaf", "precise", "exact"),
        Vec::new(),
        Timeout::Answer.duration(),
    )
    .expect("sent");
    assert_eq!(
        uses(&next(&mut watcher)),
        ["org.example.Deaf precise exact"]
    );
    assert_eq!(uses(&next(&mut watcher)), Vec::<String>::new());
    drop((watcher, deaf));
    let (code, said, _directory) = served.ended();
    assert_eq!(code, 0);
    assert!(
        texts(&said, &LOCATION_SESSION_STARTED, Priority::Info)
            .iter()
            .any(|text| text.starts_with("org.example.Deaf ")),
        "{said:?}"
    );
}

#[test]
fn a_watcher_that_reads_slowly_holds_nobody_back_and_one_that_reads_nothing_is_ended() {
    let mut served = Served::start(Service::new(offset()), Some(finds()), None);
    let mut slow = served.first();
    asked(&mut slow, &call("Uses", &json!({}), true));
    // Every session given its fix at once, while the uses -- some 600 KiB
    // of them, more than the socket holds -- wait for the watcher.
    let name = |index: usize| format!("org.example.{index:0>240}");
    let mut sessions: Vec<Client> = (0..SESSIONS)
        .map(|index| {
            let mut session = served.client();
            assert_eq!(
                fix(&asked(
                    &mut session,
                    &watch(&name(index), "precise", "exact")
                ))
                .1
                .as_deref(),
                Some("address")
            );
            session
        })
        .collect();
    for index in 0..SESSIONS {
        assert_eq!(uses(&next(&mut slow)).len(), index + 1);
    }
    // A watcher that reads nothing, while sessions come and go: ended
    // once more than the program keeps for it waits.
    let mut deaf = served.client();
    asked(&mut deaf, &call("Uses", &json!({}), true));
    drop(slow);
    for _ in 0..4 {
        sessions.clear();
        sessions = (0..SESSIONS)
            .map(|index| {
                let mut session = served.client();
                asked(&mut session, &watch(&name(index), "precise", "exact"));
                session
            })
            .collect();
    }
    let ended = loop {
        match deaf.receive(Timeout::Answer.duration()) {
            Ok(_) => {}
            Err(error) => break error,
        }
    };
    assert!(matches!(ended, Broken::Ended), "{ended:?}");
    drop((sessions, deaf));
    assert_eq!(served.ended().0, 0);
}

#[test]
fn the_service_holds_its_bounds_and_says_too_many() {
    let mut served = Served::start(Service::new(offset()), Some(finds()), None);
    let mut held = vec![served.first()];
    let first = held.first_mut().expect("the first");
    asked(first, &call("Uses", &json!({}), true));
    for _ in 1..WATCHERS {
        let mut watcher = served.client();
        asked(&mut watcher, &call("Uses", &json!({}), true));
        held.push(watcher);
    }
    let mut one_more = served.client();
    let refused = asked(&mut one_more, &call("Uses", &json!({}), true));
    assert_eq!(refused.error.as_deref(), Some(TOO_MANY));
    held.push(one_more);
    for _ in 0..SESSIONS {
        let mut session = served.client();
        asked(&mut session, &watch("org.example.Maps", "precise", "exact"));
        held.push(session);
    }
    let mut one_more = served.client();
    let refused = asked(
        &mut one_more,
        &watch("org.example.Maps", "precise", "exact"),
    );
    assert_eq!(refused.error.as_deref(), Some(TOO_MANY));
    held.push(one_more);
    let info = Call {
        method: "org.varlink.service.GetInfo".to_owned(),
        ..Call::default()
    };
    while held.len() < CONNECTIONS {
        let mut client = served.client();
        asked(&mut client, &info);
        held.push(client);
    }
    // One connection more is closed at once.
    let mut refused = served.client();
    assert!(
        refused
            .call(&info, Vec::new(), Timeout::Answer.duration())
            .is_err()
    );
    drop((held, refused));
    assert_eq!(served.ended().0, 0);
}

#[test]
fn the_offset_is_moved_on_to_the_hour_and_kept_or_stands_and_is_said() {
    let stale = Offset::drawn(0, [7; 16]);
    let served = Served::start(Service::new(stale), None, None);
    let (code, said, directory) = served.ended();
    assert_eq!(code, 0, "{said:?}");
    let kept = std::fs::read_to_string(directory.path().join("offset")).expect("the kept offset");
    let kept = Offset::read(&kept).expect("an offset");
    assert_eq!(kept.hour(), hour_of(SystemTime::now()));
    // Where it cannot be kept, the loop goes on answering by the offset as
    // it stood -- the one its start found kept, never one the disk does not
    // hold -- says so once, and tries again the next hour.
    let nowhere = PathBuf::from("/nonexistent/atomos-location/offset");
    let served = Served::start(Service::new(stale), None, Some(nowhere));
    let (code, said, _directory) = served.ended();
    assert_eq!(code, 0, "{said:?}");
    assert_eq!(said.said(), [LOCATION_OFFSET_NOT_MOVED.id], "{said:?}");
    let unmoved = texts(&said, &LOCATION_OFFSET_NOT_MOVED, Priority::Warning);
    assert!(
        unmoved[0].starts_with("the offset stands unmoved, since it could not be kept: "),
        "{said:?}"
    );
}

/// The places of a directory of the test's own, `settings` written, and
/// this process a caller of a person logged in.
fn places(directory: &Path, settings: &str, key: Option<&str>) -> Places {
    std::fs::write(directory.join("location"), settings).expect("the settings");
    let credentials = key.map(|key| {
        let credentials = directory.join("credentials");
        std::fs::create_dir(&credentials).expect("the credentials");
        std::fs::write(credentials.join(atomos_location::CREDENTIAL), key).expect("the key");
        credentials
    });
    Places {
        settings: directory.join("location"),
        offset: directory.join("offset"),
        credentials,
        peers: peers(directory, Some("active")),
    }
}

/// `run` on a socket in `directory` with `places`, one client calling
/// `GetInfo` where it starts: its status and what it said.
fn ran(directory: &Path, places: &Places) -> (u8, Recording) {
    let socket = directory.join("socket");
    let listener = UnixListener::bind(&socket).expect("the socket");
    let mut client =
        Client::connect(&socket, 1 << 16, Timeout::Answer.duration()).expect("a client");
    let places = places.clone();
    let thread = std::thread::spawn(move || {
        let mut journal = Recording::default();
        let code = run(
            Some(listener),
            &places,
            IDLE,
            (Checked::Not(Unchecked::TestAuthority), None),
            &mut journal,
        );
        (code, journal)
    });
    // A program that ended at its start ends the connection unanswered.
    let _ = client.call(
        &Call {
            method: "org.varlink.service.GetInfo".to_owned(),
            ..Call::default()
        },
        Vec::new(),
        Timeout::Answer.duration(),
    );
    drop(client);
    thread.join().expect("the program")
}

/// The text of the one entry of a start refused that `said` holds, an
/// error, said last.
fn why_not_started(said: &Recording) -> &str {
    let refused = texts(said, &LOCATION_SERVICE_NOT_STARTED, Priority::Error);
    assert_eq!(refused.len(), 1, "{said:?}");
    assert_eq!(
        said.said().last(),
        Some(&LOCATION_SERVICE_NOT_STARTED.id),
        "{said:?}"
    );
    refused[0]
}

#[test]
fn the_program_starts_with_its_settings_key_and_offset_or_says_why_not() {
    let directory =
        atomos_testkit::shallow::directory("location").expect("a directory of the test's own");
    let mut journal = Recording::default();
    let machine = Places::machine();
    assert_eq!(machine.settings, PathBuf::from("/etc/atomos/location"));
    assert_eq!(machine.peers, Roots::machine());
    assert_eq!(
        run(
            None,
            &machine,
            IDLE,
            (Checked::Not(Unchecked::TestAuthority), None),
            &mut journal
        ),
        1
    );
    assert_eq!(journal.said(), [LOCATION_SERVICE_NOT_STARTED.id]);
    // Free of a key: its start said with what the settings told it.
    let beacondb = places(
        directory.path(),
        "service beacondb\nurl https://api.beacondb.net/v1/geolocate\n",
        None,
    );
    let (code, said) = ran(directory.path(), &beacondb);
    assert_eq!(code, 0, "{said:?}");
    let started = texts(&said, &LOCATION_SERVICE_STARTED, Priority::Info);
    assert_eq!(started.len(), 1, "{said:?}");
    assert!(
        started[0].contains(" beacondb at https://api.beacondb.net/v1/geolocate"),
        "{said:?}"
    );
    assert!(Offset::read(&std::fs::read_to_string(&beacondb.offset).expect("kept")).is_ok());
    std::fs::remove_file(directory.path().join("socket")).expect("the socket gone");
    // Keyed, and handed its key.
    let google = places(
        directory.path(),
        "service google\nurl https://www.googleapis.com/geolocation/v1/geolocate\n",
        Some("a-key\n"),
    );
    let (code, said) = ran(directory.path(), &google);
    assert_eq!(code, 0, "{said:?}");
    std::fs::remove_file(directory.path().join("socket")).expect("the socket gone");
    // Keyed, and handed none: said by why, the key's own error.
    let unkeyed = Places {
        credentials: None,
        ..google.clone()
    };
    let (code, said) = ran(directory.path(), &unkeyed);
    assert_eq!(code, 1);
    assert_eq!(
        why_not_started(&said),
        atomos_error::said(&Unkeyed::Unhanded)
    );
    // Its settings read, and not started: its start is said only once it
    // serves.
    assert_eq!(
        texts(&said, &LOCATION_SERVICE_STARTED, Priority::Info),
        Vec::<&str>::new(),
        "{said:?}"
    );
    std::fs::remove_file(directory.path().join("socket")).expect("the socket gone");
    // Settings that are not there, and that do not read: said by their
    // file's role, never its path, which is below the person's home.
    let missing = Places {
        settings: directory.path().join("missing"),
        ..unkeyed.clone()
    };
    let (code, said) = ran(directory.path(), &missing);
    assert_eq!(code, 1);
    // Each file named by what it is, never by its path (C-JOURNAL-3).
    assert!(
        why_not_started(&said).starts_with("the location's settings could not be read: "),
        "{said:?}"
    );
    std::fs::remove_file(directory.path().join("socket")).expect("the socket gone");
    let unread = places(directory.path(), "lookup everywhere\n", None);
    let (code, said) = ran(directory.path(), &unread);
    assert_eq!(code, 1);
    assert!(
        why_not_started(&said).starts_with("the location's settings could not be read: "),
        "{said:?}"
    );
    std::fs::remove_file(directory.path().join("socket")).expect("the socket gone");
    // An offset that cannot be kept: said by what it is, never where.
    let unkept = Places {
        offset: directory.path().join("nowhere").join("offset"),
        ..places(
            directory.path(),
            "service beacondb\nurl https://api.beacondb.net/v1/geolocate\n",
            None,
        )
    };
    let (code, said) = ran(directory.path(), &unkept);
    assert_eq!(code, 1);
    assert!(
        why_not_started(&said).starts_with("the offset could not be kept: "),
        "{said:?}"
    );
}

#[test]
fn the_key_is_its_credential_s_line_and_nothing_a_query_would_change() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join(atomos_location::CREDENTIAL);
    let with = |key: &str| {
        std::fs::write(&path, key).expect("the key");
        credential(Some(directory.path()))
            .map(|key| key.expose_secret().to_owned())
            .map_err(|unkeyed| said(&unkeyed))
    };
    assert_eq!(with("AIza-Sy_0\n"), Ok("AIza-Sy_0".to_owned()));
    assert_eq!(with("plain"), Ok("plain".to_owned()));
    assert_eq!(with(&"k".repeat(256)), Ok("k".repeat(256)));
    // Said with the file's name alone, never with what it holds.
    let refusal = format!(
        "{} is no key a service is asked with: letters, digits, - and _ alone, at most 256 of \
         them",
        path.display()
    );
    for refused in ["", "\n", "a b", "a&b=c", "a\n\n", &"k".repeat(257)] {
        assert_eq!(with(refused), Err(refusal.clone()), "{refused:?}");
    }
    std::fs::remove_file(&path).expect("the key gone");
    let unread = said(&credential(Some(directory.path())).expect_err("none"));
    assert!(
        unread.starts_with(&format!("{} could not be read: ", path.display())),
        "{unread}"
    );
    assert_eq!(
        credential(None).err().map(|unkeyed| said(&unkeyed)),
        Some("the service is asked with a key, and systemd handed no credential key".to_owned())
    );
}

#[test]
fn the_offset_is_kept_across_starts_and_drawn_afresh_only_where_none_reads() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("offset");
    let mut journal = Recording::default();
    // None kept: drawn, and kept readable by the service alone.
    let first = kept_offset(&path, 100, &mut journal).expect("drawn");
    assert_eq!(first.hour(), 100);
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(&path).expect("kept").permissions(),
    );
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(journal, Recording::default());
    // Kept: the same in the same hour, and nothing written -- the file the
    // one replacement would have put in its place is the one there, its
    // inode the same -- moved on in a later one.
    let inode = || std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&path).expect("kept"));
    let written = inode();
    assert_eq!(kept_offset(&path, 100, &mut journal).expect("kept"), first);
    assert_eq!(inode(), written);
    let later = kept_offset(&path, 103, &mut journal).expect("moved on");
    assert_eq!(later.hour(), 103);
    assert_ne!(later, first);
    assert_eq!(journal, Recording::default());
    // What does not read: drawn afresh, and said.
    std::fs::write(&path, "north 1\n").expect("broken");
    let fresh = kept_offset(&path, 104, &mut journal).expect("drawn afresh");
    assert_eq!(fresh.hour(), 104);
    assert_eq!(journal.said(), [LOCATION_OFFSET_DRAWN_AFRESH.id]);
    assert_eq!(
        texts(&journal, &LOCATION_OFFSET_DRAWN_AFRESH, Priority::Warning).len(),
        1
    );
    // What cannot be read at all: refused.
    let mut journal = Recording::default();
    assert!(kept_offset(directory.path(), 104, &mut journal).is_err());
}

/// Verifies: REQ-FILE-13. Technique: fault-injection. Oracle:
/// specification -- a place that takes no new name: the offset kept
/// answers, unmoved and said, and a fresh one is never answered unkept.
#[test]
fn an_offset_kept_stands_where_its_move_cannot_be_kept_and_a_fresh_one_is_refused() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory.path().join("offset");
    let mut journal = Recording::default();
    let first = kept_offset(&path, 100, &mut journal).expect("drawn");
    // A place that takes no new name, as a full one: the move on to a later
    // hour cannot be kept, so the offset kept answers, unmoved, said -- and
    // the file holds it still. And one with none kept there: a fresh offset
    // is never answered by unkept.
    let empty = tempfile::tempdir().expect("another directory");
    let closed = atomos_testkit::read_only::ReadOnly::of([
        directory.path().to_owned(),
        empty.path().to_owned(),
    ])
    .expect("closed");
    let standing = kept_offset(&path, 103, &mut journal);
    let held = std::fs::read_to_string(&path).expect("the offset kept");
    let mut refused = Recording::default();
    let fresh = kept_offset(&empty.path().join("offset"), 103, &mut refused);
    drop(closed);
    let standing = standing.expect("served unmoved");
    assert_eq!(standing.draw(), first.draw());
    assert_eq!(standing.hour(), 103);
    assert_eq!(Offset::read(&held).expect("reads"), first);
    assert_eq!(journal.said(), [LOCATION_OFFSET_NOT_MOVED.id]);
    assert_eq!(
        texts(&journal, &LOCATION_OFFSET_NOT_MOVED, Priority::Warning).len(),
        1
    );
    assert!(fresh.is_err());
    assert_eq!(refused, Recording::default());
    // Room again: the next hour moves it on from where it stood.
    let moved = kept_offset(&path, 104, &mut Recording::default()).expect("moved on");
    assert_eq!(moved.hour(), 104);
    assert_ne!(moved.draw(), first.draw());
}

#[test]
fn the_hour_is_counted_from_1970() {
    assert_eq!(hour_of(SystemTime::UNIX_EPOCH), 0);
    assert_eq!(
        hour_of(SystemTime::UNIX_EPOCH + Duration::from_secs(7_199)),
        1
    );
    assert_eq!(hour_of(SystemTime::UNIX_EPOCH - Duration::from_secs(1)), 0);
}
