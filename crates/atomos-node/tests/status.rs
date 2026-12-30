// SPDX-License-Identifier: Apache-2.0

//! The status socket over a real socket (decision 0302): what each tier is
//! told, root's checks and a person's, subscriptions, refusals and the
//! bounds of one user's connections. Each round is made by the test's own
//! thread -- a call written, the round served, the reply read -- so that
//! nothing waits on another thread's timing.
//!
//! The tiers of two users at once -- root and a person, on one socket --
//! are read in a user namespace of the test's own that maps the person's
//! subordinate IDs, where the test is root and a process it starts runs
//! as another user (`ci/machine-bound.tsv`).

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_catalogue::status::Verdict;
use atomos_journal::Recording;
use atomos_journal::notify::Told;
use atomos_json::{Value as Json, json};
use atomos_node::status::server::{CHECKED, NOTES, PER_USER, QUEUE, QUIET, Server};
use atomos_serving::accepting::{Accepted, Accepting, Polled};
use atomos_status::table::{self, ItemId, Spec};
use atomos_status::{
    Agent, Fact, Item, Reading, Stated, Status, Tier, Timestamp, Value, Via, judge, wire,
};
use atomos_testkit::peers::readable_within;
use atomos_time_interface::client::ANSWERED_WITHIN;
use atomos_time_interface::server::Product;
use atomos_time_interface::serving::Serving;
use atomos_time_interface::{Standing, Synchronisation};

/// How long a test waits for a reply that is already sent.
const WITHIN: Duration = atomos_testkit::timeout::Timeout::Answer.duration();

/// The most a round of the person's call waits for the person's end before
/// it takes what is ready: its calls are answered within a slice of it.
const SLICE: Duration = Duration::from_millis(20);

/// What only root is to read: the site of the machine, a value of root's
/// row `machine.place`.
const SECRET: &str = "secret-site-7f3a";

/// A moment `seconds` after the tests' first.
fn at(seconds: i64) -> Timestamp {
    Timestamp::from_second(1_798_293_720 + seconds).expect("a moment")
}

/// The item of row `spec` read at `read` saying `facts`, fine.
fn fine_item(spec: &'static Spec, facts: Vec<Fact>, read: Timestamp) -> Item {
    let rule = Stated {
        freshness: atomos_node::status::evaluator::FRESHNESS,
    };
    let reading = Reading::Read {
        value: facts,
        at: read,
        as_of: None,
    };
    Item::new(
        ItemId::of(spec).expect("one item"),
        judge(&reading, &rule, read),
    )
}

/// A status evaluated at `moment`: the machine's name, anyone's, and its
/// site, root's, saying `site`.
fn status(moment: Timestamp, site: &str) -> Status {
    Status {
        machine: "laptop".to_owned(),
        version: "20261227T0000Z".to_owned(),
        via: Via::Here,
        tier: Tier::Root,
        at: moment,
        agent: Agent::Answered,
        items: vec![
            fine_item(
                &table::MACHINE,
                vec![Fact {
                    term: "name".into(),
                    value: Value::Name("laptop".to_owned()),
                }],
                moment,
            ),
            fine_item(
                &table::MACHINE_PLACE,
                vec![Fact {
                    term: "site".into(),
                    value: Value::Name(site.to_owned()),
                }],
                moment,
            ),
        ],
    }
}

/// A socket of the test's own, and the agent's server of its connections,
/// each connection taken as the loop's accepting path hands it over.
struct Socket {
    directory: atomos_testkit::shallow::Directory,
    /// The socket, its connections accepted as every service of atomos's
    /// accepts them (`atomos_serving::accepting`, decision 0381).
    accepting: Polled<UnixListener>,
    server: Server,
    /// Each connection held, by its number, and a second descriptor of it to
    /// wait on, as the loop's source of it waits.
    held: Vec<(u64, UnixStream)>,
}

impl Socket {
    /// A socket in a directory of the test's own, open to every user as
    /// the unit makes it.
    fn new() -> Self {
        let directory = atomos_testkit::shallow::directory("node-status").expect("a directory");
        let listener = UnixListener::bind(directory.path().join("status")).expect("the socket");
        listener
            .set_nonblocking(true)
            .expect("a socket that does not wait");
        let accepting =
            Polled::new(Accepting::new(listener, "status")).expect("the socket's own loop");
        Self {
            directory,
            accepting,
            server: Server::default(),
            held: Vec::new(),
        }
    }

    fn path(&self) -> PathBuf {
        self.directory.path().join("status")
    }

    /// A connection to it, each reply waited for within the deadline
    /// ([`reply`]).
    fn connect(&self) -> UnixStream {
        UnixStream::connect(self.path()).expect("a connection")
    }

    /// One round served of `status` at `now`, and what it sent flushed;
    /// whether a check waits for an evaluation. Every connection waiting is
    /// taken first, in the batches of `AT_ONCE` one readiness of the socket
    /// accepts, as the loop's turns would take them.
    fn round(&mut self, status: &Status, now: Timestamp) -> bool {
        loop {
            let taken = self.accepting.taken().expect("the socket looked at");
            if taken.is_empty() {
                break;
            }
            for accepted in taken {
                let Accepted::Connection(stream) = accepted else {
                    panic!("the test's socket refused a connection: {accepted:?}");
                };
                let watched = stream.try_clone().expect("a second descriptor");
                if let Some((id, _)) = self.server.admit(stream, now) {
                    self.held.push((id, watched));
                }
            }
        }
        let wanted = self.server.serve(status, now);
        self.server.flush();
        let server = &self.server;
        self.held
            .retain(|(id, _)| server.turn(*id) != atomos_serving::Turn::Ended);
        wanted
    }
}

/// `method` of the interface called on `stream` with `parameters`, more
/// replies asked where `more`.
fn call(stream: &mut UnixStream, method: &str, parameters: Json, more: bool) {
    let mut message = json!({ "method": format!("de.ts13.atomos.Status.{method}") });
    message["parameters"] = parameters;
    if more {
        message["more"] = json!(true);
    }
    let mut bytes = atomos_json::to_vec(&message).expect("a call");
    bytes.push(0);
    stream.write_all(&bytes).expect("the call sent");
}

/// `method` of the interface called on `stream` one way: no reply asked.
fn one_way(stream: &mut UnixStream, method: &str) {
    let message = json!({
        "method": format!("de.ts13.atomos.Status.{method}"),
        "oneway": true,
    });
    let mut bytes = atomos_json::to_vec(&message).expect("a call");
    bytes.push(0);
    stream.write_all(&bytes).expect("the call sent");
}

/// The next message on `stream`, read whole.
fn reply(stream: &mut UnixStream) -> Json {
    let deadline = std::time::Instant::now() + WITHIN;
    let mut bytes = Vec::new();
    let mut byte = [0_u8];
    loop {
        // Each byte waited for within what is left of the deadline: an
        // agent that never answers fails the test, never hangs it.
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(
            atomos_testkit::peers::readable_within(&*stream, left),
            "no reply within {WITHIN:?}"
        );
        stream.read_exact(&mut byte).expect("a reply");
        if byte[0] == 0 {
            return atomos_json::from_slice(&bytes).expect("a reply in JSON");
        }
        bytes.push(byte[0]);
    }
}

/// Whether nothing waits on `stream` to be read.
fn quiet(stream: &UnixStream) -> bool {
    stream.set_nonblocking(true).expect("not waiting");
    let mut byte = [0_u8];
    let quiet = matches!(
        (&*stream).read(&mut byte),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
    );
    stream.set_nonblocking(false).expect("waiting again");
    quiet
}

/// The status a reply carries, read back as a caller reads it.
fn read_back(reply: &Json) -> Status {
    wire::read(
        reply["parameters"]["status"].clone(),
        atomos_catalogue::runtime::entries::entry,
    )
    .expect("a status")
}

/// The tier the test's own process reads at: root's where it runs as
/// root, anyone's otherwise.
fn own_tier() -> Tier {
    if atomos_syscall::process::geteuid().as_raw() == 0 {
        Tier::Root
    } else {
        Tier::Anyone
    }
}

/// Verifies: REQ-STATUS-16, REQ-STATUS-17. Technique: partition -- each
/// tier's view, every verdict. Oracle: decision 0302 (every verdict is
/// anyone's, a value its tier's).
#[test]
fn a_caller_reads_every_verdict_and_the_values_of_its_tier_alone() {
    let mut socket = Socket::new();
    let mut stream = socket.connect();
    let evaluated = status(at(0), SECRET);
    call(&mut stream, "Get", json!({}), false);
    assert!(!socket.round(&evaluated, at(1)));
    let answer = reply(&mut stream);
    let back = read_back(&answer);
    let tier = own_tier();
    assert_eq!(back.tier, tier);
    assert_eq!(back.items.len(), 2);
    assert!(
        back.items
            .iter()
            .all(|item| item.verdict() == Some(Verdict::Fine))
    );
    assert_eq!(answer.to_string().contains(SECRET), tier == Tier::Root);
    // A category, and a row by itself, answer theirs alone.
    call(
        &mut stream,
        "Get",
        json!({"category": "machine", "item": "machine.place"}),
        false,
    );
    socket.round(&evaluated, at(1));
    let place = read_back(&reply(&mut stream));
    assert_eq!(place.items.len(), 1);
    assert_eq!(place.items[0].id().spec().title, "Place");
    // What names nothing is refused with the protocol's error.
    call(&mut stream, "Get", json!({"item": "weather"}), false);
    socket.round(&evaluated, at(1));
    assert_eq!(
        reply(&mut stream)["error"],
        "org.varlink.service.InvalidParameter"
    );
    call(&mut stream, "Set", json!({}), false);
    socket.round(&evaluated, at(1));
    assert_eq!(
        reply(&mut stream)["error"],
        "org.varlink.service.MethodNotFound"
    );
    // The service interface's own answer names this one.
    let mut info =
        atomos_json::to_vec(&json!({"method": "org.varlink.service.GetInfo"})).expect("a call");
    info.push(0);
    stream.write_all(&info).expect("sent");
    socket.round(&evaluated, at(1));
    let info = reply(&mut stream);
    assert_eq!(info["parameters"]["product"], "atomos-node");
    assert!(
        info["parameters"]["interfaces"]
            .as_array()
            .expect("its interfaces")
            .contains(&json!("de.ts13.atomos.Status"))
    );
}

/// Verifies: REQ-STATUS-19. Technique: partition, boundary -- a second
/// before and at CHECKED. Oracle: decision 0302 (a person gets the last
/// evaluation; root's check is coalesced and limited).
#[test]
fn a_check_is_evaluated_for_root_alone_and_answered_with_the_last_evaluation_otherwise() {
    let mut socket = Socket::new();
    let mut stream = socket.connect();
    let evaluated = status(at(0), SECRET);
    let checked = i64::try_from(CHECKED.as_secs()).expect("seconds");
    // Within CHECKED of the last evaluation root's check waits; anyone's
    // is answered with the last evaluation at once.
    call(&mut stream, "Check", json!({}), false);
    let due = socket.round(&evaluated, at(checked - 1));
    if own_tier() == Tier::Root {
        assert!(!due);
        assert!(quiet(&stream));
        // A second check of root's on another connection waits with it.
        let mut again = socket.connect();
        call(&mut again, "Check", json!({}), false);
        assert!(!socket.round(&evaluated, at(checked - 1)));
        assert!(quiet(&again));
        // Due CHECKED after the last evaluation, and both answered by the
        // one evaluation made for them.
        assert!(socket.round(&evaluated, at(checked)));
        socket.server.evaluated(&status(at(checked), SECRET));
        socket.server.flush();
        for stream in [&mut stream, &mut again] {
            let answer = reply(stream);
            assert_eq!(answer["parameters"]["checked"], true);
            assert_eq!(read_back(&answer).at, at(checked));
        }
        assert!(!socket.round(&status(at(checked), SECRET), at(checked)));
    } else {
        assert!(!due);
        let answer = reply(&mut stream);
        assert_eq!(answer["parameters"]["checked"], false);
        assert_eq!(read_back(&answer).at, at(0));
        call(&mut stream, "Check", json!({}), false);
        assert!(!socket.round(&evaluated, at(60)));
        let answer = reply(&mut stream);
        assert_eq!(answer["parameters"]["checked"], false);
        assert_eq!(read_back(&answer).at, at(0));
    }
}

/// Verifies: REQ-STATUS-20. Technique: state-transition -- unchanged,
/// changed, changed again. Oracle: specification (each change once, in
/// order; a new reading of the same is no change).
#[test]
fn a_subscriber_is_told_each_change_once_and_in_order() {
    let mut socket = Socket::new();
    let mut stream = socket.connect();
    call(&mut stream, "Subscribe", json!({}), true);
    socket.round(&status(at(0), "first"), at(0));
    let first = reply(&mut stream);
    assert_eq!(first["continues"], true);
    assert_eq!(first["parameters"]["changed"], json!([]));
    // Read again, the same: nothing is sent.
    socket.server.evaluated(&status(at(60), "first"));
    socket.server.flush();
    assert!(quiet(&stream));
    // Two changes, each said once, in order -- to anyone, the site is a
    // value it does not see, so only root is told of it.
    let mut second = status(at(120), "second");
    second.items[0] = fine_item(
        &table::MACHINE,
        vec![Fact {
            term: "name".into(),
            value: Value::Name("renamed".to_owned()),
        }],
        at(120),
    );
    socket.server.evaluated(&second);
    socket.server.evaluated(&status(at(180), "third"));
    socket.server.flush();
    let told = reply(&mut stream);
    assert_eq!(told["continues"], true);
    let changed = |reply: &Json| reply["parameters"]["changed"].clone();
    let root = own_tier() == Tier::Root;
    if root {
        assert_eq!(changed(&told), json!(["machine", "machine.place"]));
    } else {
        assert_eq!(changed(&told), json!(["machine"]));
    }
    assert_eq!(read_back(&told).at, at(120));
    let again = reply(&mut stream);
    assert_eq!(changed(&again), changed(&told));
    assert_eq!(read_back(&again).at, at(180));
    assert!(quiet(&stream));
}

/// Verifies: REQ-STATUS-21. Technique: boundary -- a subscriber that
/// reads nothing until its queue is past its bound, and one gone before a
/// change is sent. Oracle: decision 0202 (a subscriber past the bound is
/// ended and said, the others served).
#[test]
fn a_subscriber_too_far_behind_or_gone_is_ended_and_said() {
    let mut socket = Socket::new();
    let mut behind = socket.connect();
    let mut gone = socket.connect();
    // Beside them, one that asked nothing, and one that subscribed once:
    // neither is told of a change.
    let idle = socket.connect();
    let mut once = socket.connect();
    call(&mut behind, "Subscribe", json!({}), true);
    call(&mut gone, "Subscribe", json!({}), true);
    call(&mut once, "Subscribe", json!({}), false);
    socket.round(&status(at(0), SECRET), at(0));
    reply(&mut behind);
    reply(&mut gone);
    assert_eq!(reply(&mut once)["continues"], json!(null));
    drop(gone);
    // Each evaluation a change anyone sees, its machine renamed, which the
    // subscriber that reads nothing queues until its bound.
    let renamed = |round: i64| {
        let mut renamed = status(at(round), SECRET);
        renamed.items[0] = fine_item(
            &table::MACHINE,
            vec![Fact {
                term: "name".into(),
                value: Value::Name(format!("laptop {round}")),
            }],
            at(round),
        );
        renamed
    };
    let mut notes = Vec::new();
    let mut writing = false;
    // At most as many changes as the queue holds bytes: each is longer.
    for round in 1..=i64::try_from(QUEUE).expect("a count") {
        socket.server.evaluated(&renamed(round));
        socket.server.flush();
        // What waits to be sent is queued, and its connection's source waits
        // for room to write it until the connection takes it.
        writing |= socket.held.iter().any(|(id, _)| {
            matches!(
                socket.server.turn(*id),
                atomos_serving::Turn::Going { queued } if queued > 0
            )
        });
        notes.extend(socket.server.notes().into_iter().map(|(_, note)| note));
        if notes.iter().any(|note| note.contains("bytes behind")) {
            break;
        }
    }
    assert!(
        notes.iter().any(|note| note.contains("bytes behind")),
        "{notes:?}"
    );
    // Gone at the first change, said with why, before the one behind.
    assert!(notes.len() >= 2, "{notes:?}");
    assert!(writing);
    assert!(quiet(&idle));
    assert!(quiet(&once));
}

/// Verifies: REQ-STATUS-21. Technique: boundary -- one user's connections
/// at and past their bound, and the socket's lines at and past theirs. Oracle: decision 0302 (a connection past the
/// bound is refused and said; the others are served).
#[test]
fn a_user_s_connections_past_their_bound_are_ended_and_said_and_the_rest_served() {
    let mut socket = Socket::new();
    let evaluated = status(at(0), SECRET);
    let mut held: Vec<UnixStream> = (0..PER_USER).map(|_| socket.connect()).collect();
    socket.round(&evaluated, at(0));
    let mut past = socket.connect();
    socket.round(&evaluated, at(0));
    let mut byte = [0_u8];
    assert_eq!(past.read(&mut byte).expect("the end"), 0);
    let notes = socket.server.notes();
    assert!(
        notes
            .iter()
            .any(|(_, note)| note.contains("was ended at once")),
        "{notes:?}"
    );
    // The connections within the bound are served.
    call(&mut held[0], "Get", json!({}), false);
    socket.round(&evaluated, at(0));
    assert!(reply(&mut held[0])["parameters"]["status"].is_object());
    // A flood of connections past it is said within the bound of the
    // socket's lines, and how many more there were once.
    let flood: Vec<UnixStream> = (0..=NOTES).map(|_| socket.connect()).collect();
    socket.round(&evaluated, at(0));
    let notes = socket.server.notes();
    assert_eq!(notes.len(), NOTES + 1, "{notes:?}");
    assert!(notes[NOTES].1.starts_with("1 more lines"), "{notes:?}");
    drop(flood);
}

/// Verifies: REQ-STATUS-21. Technique: boundary -- a connection quiet
/// just short of its bound and at it, beside a subscriber as quiet.
/// Oracle: decision 0302 as amended 2026-12-29 (a connection that holds
/// no stream and asks nothing for its bound is ended and said; a
/// subscriber never is).
#[test]
fn a_connection_quiet_for_its_bound_is_ended_and_a_subscriber_is_not() {
    let mut socket = Socket::new();
    let evaluated = status(at(0), SECRET);
    let mut idle = socket.connect();
    let mut subscriber = socket.connect();
    call(&mut subscriber, "Subscribe", json!({}), true);
    socket.round(&evaluated, at(0));
    assert_eq!(reply(&mut subscriber)["continues"], true);
    assert_eq!(socket.server.quiet_until(at(0), Duration::MAX), QUIET);
    let bound = i64::try_from(QUIET.as_secs()).expect("seconds");
    socket.round(&evaluated, at(bound - 1));
    assert!(
        !socket
            .server
            .notes()
            .iter()
            .any(|(_, note)| note.contains("asked nothing")),
        "ended before its bound"
    );
    socket.round(&evaluated, at(bound));
    let mut byte = [0_u8];
    assert_eq!(idle.read(&mut byte).expect("the end"), 0);
    let notes = socket.server.notes();
    let ended: Vec<&String> = notes
        .iter()
        .map(|(_, note)| note)
        .filter(|note| note.contains("asked nothing"))
        .collect();
    assert_eq!(ended.len(), 1, "{notes:?}");
    // The subscriber alone is held, which no quiet ends.
    assert_eq!(
        socket.server.quiet_until(at(bound), Duration::MAX),
        Duration::MAX
    );
    drop(subscriber);
}

/// Verifies: REQ-STATUS-16. Technique: partition -- what is no call.
/// Oracle: specification (a connection that sends no call is ended and
/// said; a refused call that wants no reply is said).
#[test]
fn a_connection_that_sends_no_call_is_ended_and_said() {
    let mut socket = Socket::new();
    let evaluated = status(at(0), SECRET);
    let mut oneway = socket.connect();
    let mut refused = atomos_json::to_vec(
        &json!({"method": "de.ts13.atomos.Status.Get", "parameters": {"item": 1}, "oneway": true}),
    )
    .expect("a call");
    refused.push(0);
    oneway.write_all(&refused).expect("sent");
    let mut replying = socket.connect();
    replying.write_all(b"{\"parameters\": {}}\0").expect("sent");
    socket.round(&evaluated, at(0));
    let mut byte = [0_u8];
    assert_eq!(replying.read(&mut byte).expect("the end"), 0);
    assert!(quiet(&oneway));
    let notes: Vec<String> = socket
        .server
        .notes()
        .into_iter()
        .map(|(_, note)| note)
        .collect();
    assert!(
        notes.iter().any(|note| note.contains("was refused")),
        "{notes:?}"
    );
    assert!(
        notes
            .iter()
            .any(|note| note.contains("a reply where calls are answered")),
        "{notes:?}"
    );
}

/// Set where the two users' test runs in its namespace, and naming the
/// socket where it runs as the person.
const INSIDE: &str = "ATOMOS_NODE_STATUS_INSIDE";

/// The person's uid in the test's namespace: one the subordinate IDs map.
const PERSON: u32 = 1000;

/// Verifies: REQ-STATUS-17. Technique: scenario, a breaker -- root and a person on one
/// socket at once. Oracle: decision 0302 (a person's connection never
/// receives a root value, and always every verdict).
#[test]
fn a_person_beside_root_on_one_socket_never_reads_a_value_of_root_s() {
    match std::env::var(INSIDE).ok().as_deref() {
        None => namespaced(),
        Some("") => beside_root(),
        Some(socket) => as_the_person(Path::new(socket)),
    }
}

/// The test run again as root of a user namespace that maps the person's
/// subordinate IDs.
fn namespaced() {
    let out = atomos_testkit::run::command("timeout")
        .args(["120", "unshare", "--map-root-user", "--map-auto"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args([
            "--exact",
            "a_person_beside_root_on_one_socket_never_reads_a_value_of_root_s",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, "")
        .output()
        .expect("timeout and unshare are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
}

/// Inside: the agent's server, root's call, and the person's from a
/// process of its own.
fn beside_root() {
    let mut socket = Socket::new();
    // The unit makes the socket every user's, in a directory every user
    // passes through.
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens the socket and its directory it just made, as the unit does"
    )]
    std::fs::set_permissions(
        socket.directory.path(),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("the directory opened");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens the socket and its directory it just made, as the unit does"
    )]
    std::fs::set_permissions(socket.path(), std::fs::Permissions::from_mode(0o666))
        .expect("the socket opened");
    let evaluated = status(at(0), SECRET);
    let mut root = socket.connect();
    call(&mut root, "Get", json!({}), false);
    socket.round(&evaluated, at(1));
    let root_s = reply(&mut root);
    assert!(root_s.to_string().contains(SECRET));
    assert_eq!(read_back(&root_s).tier, Tier::Root);
    // Root's check, held until CHECKED after the last evaluation, then
    // answered by the one made for it.
    call(&mut root, "Check", json!({}), false);
    assert!(!socket.round(&evaluated, at(1)));
    assert!(quiet(&root));
    let checked = at(i64::try_from(CHECKED.as_secs()).expect("seconds"));
    assert!(socket.round(&evaluated, checked));
    socket.server.evaluated(&status(checked, SECRET));
    socket.server.flush();
    let answer = reply(&mut root);
    assert_eq!(answer["parameters"]["checked"], true);
    assert_eq!(read_back(&answer).at, checked);
    // Root's check one way: an evaluation is owed, and nothing answered.
    one_way(&mut root, "Check");
    socket.round(&evaluated, checked);
    assert!(socket.server.checking());
    socket.server.evaluated(&status(checked, SECRET));
    assert!(!socket.server.checking());
    socket.server.flush();
    assert!(quiet(&root));
    root_s_check_in_the_service();
    // The tests whose answers turn on the caller's tier, run where the
    // caller is root: outside, where the test is a person, they hold
    // anyone's branch; here, root's -- the subscriber told of the place
    // it alone sees, and two of root's checks on two connections answered
    // by one evaluation.
    a_check_is_evaluated_for_root_alone_and_answered_with_the_last_evaluation_otherwise();
    a_subscriber_is_told_each_change_once_and_in_order();
    let view = the_person_s_view(&mut socket, &evaluated);
    assert!(!view.contains(SECRET), "{view}");
    let answer: Json = atomos_json::from_str(&view).expect("JSON");
    let back = read_back(&answer);
    assert_eq!(back.tier, Tier::Anyone);
    assert_eq!(back.items.len(), 2);
    assert!(
        back.items
            .iter()
            .all(|item| item.verdict() == Some(Verdict::Fine))
    );
}

/// The view the person's process was answered on `socket`, served
/// `evaluated` while the person waits.
fn the_person_s_view(socket: &mut Socket, evaluated: &Status) -> String {
    // The person runs a copy of the test's binary beside the socket: the
    // build directory the binary lies in need not be the person's to pass
    // through (the coverage build's is not).
    let program = socket.directory.path().join("test");
    atomos_testkit::executable::write(
        &program,
        std::fs::read(std::env::current_exe().expect("the test's own binary"))
            .expect("the test's own binary read"),
        0o755,
    );
    let mut person = atomos_testkit::run::command("setpriv")
        .args([
            &format!("--reuid={PERSON}"),
            &format!("--regid={PERSON}"),
            "--clear-groups",
        ])
        .arg(&program)
        .args([
            "--exact",
            "a_person_beside_root_on_one_socket_never_reads_a_value_of_root_s",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, socket.path())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("setpriv is installed");
    // Rounds until the person's process ends, each waiting for its socket
    // or its end, at most what is left of the deadline.
    let ended = atomos_syscall::process::pidfd_open(
        atomos_syscall_process::process::Pid::from_raw(
            i32::try_from(person.id()).expect("a process ID"),
        )
        .expect("a process ID"),
        atomos_syscall::process::PidfdFlags::empty(),
    )
    .expect("the person's process");
    let deadline = std::time::Instant::now() + WITHIN;
    while person.try_wait().expect("its state").is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "the person's call was not answered"
        );
        // The person's end, or a slice of what is left for its calls to
        // come: each round then takes what is ready and waits on nothing.
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let _ended = atomos_testkit::peers::readable_within(&ended, left.min(SLICE));
        socket.round(evaluated, at(1));
    }
    let out = person.wait_with_output().expect("its output");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    said.lines()
        .find_map(|line| line.strip_prefix("VIEW "))
        .unwrap_or_else(|| {
            panic!(
                "the person's view: {said}{}",
                String::from_utf8_lossy(&out.stderr)
            )
        })
        .to_owned()
}

/// As the person: the status asked of the socket at `path`, and said on
/// the standard output for root's process to read.
fn as_the_person(path: &Path) {
    assert_eq!(atomos_syscall::process::geteuid().as_raw(), PERSON);
    let mut stream = UnixStream::connect(path).expect("a connection");
    call(&mut stream, "Get", json!({}), false);
    let answer = reply(&mut stream);
    #[expect(
        clippy::print_stdout,
        reason = "the person's process tells root's test what it was answered on its standard output, which the test reads"
    )]
    {
        // On a line of its own: the harness began its line of the test
        // before it.
        println!("\nVIEW {answer}");
    }
}

/// Whether an entry the agent said to `heard` holds `said` in its text.
fn holds(heard: &Recording, said: &str) -> bool {
    heard.entries.iter().any(|entry| entry.text.contains(said))
}

/// The clock stood still at a moment: no round falls due.
struct Still(Timestamp);

impl atomos_node::status::Clock for Still {
    fn now(&self) -> Timestamp {
        self.0
    }
}

/// A clock a round further on at each reading: every round falls due.
struct Stepping(std::sync::atomic::AtomicI64);

impl Stepping {
    /// The next reading: a round on from the last.
    fn next(&self) -> i64 {
        let round = i64::try_from(atomos_node::status::ROUND.as_secs()).expect("seconds");
        // Ordering: Relaxed -- the count orders nothing else; each reading only steps it on
        self.0
            .fetch_add(round, std::sync::atomic::Ordering::Relaxed)
    }
}

impl atomos_node::status::Clock for Stepping {
    fn now(&self) -> Timestamp {
        at(self.next())
    }
}

/// A socket systemd handed the agent, or why it handed none.
type Handed = Result<std::os::fd::OwnedFd, std::io::Error>;

/// Where the time service's interface is under `root`: its socket, in a
/// directory of its own, which the time service makes.
fn interface(root: &Path) -> PathBuf {
    root.join("atomos-time")
        .join(atomos_time_interface::INTERFACE)
}

/// The machine's places under `root`: no power supply, no time service nor
/// its directory, and its state the directory.
fn places(root: &Path) -> atomos_node::status::readings::Places {
    atomos_node::status::readings::Places {
        sysfs: root.join("sys"),
        time: interface(root),
        state: root.to_owned(),
    }
}

/// The agent's service run in a thread of its own, on a socket of the
/// test's own, until systemd's word to stop.
struct Running {
    /// Where its socket and places are.
    root: atomos_testkit::shallow::Directory,
    /// systemd's word to stop, said by writing to it.
    stop: UnixStream,
    /// What it told systemd.
    told: Told,
    /// Its exit status and what it said, once it ended.
    ended: std::sync::mpsc::Receiver<(u8, Recording)>,
}

impl Running {
    /// The agent started reading the time by `clock`, and ready.
    fn started(clock: impl atomos_node::status::Clock + Send + 'static) -> Self {
        Self::started_at(clock, places)
    }

    /// The agent started reading the time by `clock` and the machine at
    /// the places `at` makes under its directory, and ready.
    fn started_at(
        clock: impl atomos_node::status::Clock + Send + 'static,
        at: impl FnOnce(&Path) -> atomos_node::status::readings::Places,
    ) -> Self {
        Self::watched(clock, at, WITHIN)
    }

    /// The agent started as [`started_at`](Self::started_at) says, its
    /// watchdog's time `watchdog`.
    fn watched(
        clock: impl atomos_node::status::Clock + Send + 'static,
        at: impl FnOnce(&Path) -> atomos_node::status::readings::Places,
        watchdog: Duration,
    ) -> Self {
        let root = atomos_testkit::shallow::directory("node-status").expect("a directory");
        let socket = std::os::fd::OwnedFd::from(
            UnixListener::bind(root.path().join("status")).expect("the socket"),
        );
        let (stop, stopped) = UnixStream::pair().expect("a pair");
        let told = Told::watched(watchdog);
        let mut supervisor = told.clone();
        let (end, ended) = std::sync::mpsc::channel();
        let places = at(root.path());
        std::thread::spawn(move || {
            let mut heard = Recording::default();
            let code = atomos_node::status::serve(
                &places,
                Ok(socket),
                &mut supervisor,
                atomos_node::status::Kernel::over(std::os::fd::OwnedFd::from(stopped)),
                &clock,
                &mut heard,
                &[],
            );
            // The test waits for it within its deadline, or has failed.
            let _ = end.send((code, heard));
        });
        let ready = told.awaited("READY=1", WITHIN).expect("ready");
        assert_eq!(ready.first().map(String::as_str), Some("READY=1"));
        Self {
            root,
            stop,
            told,
            ended,
        }
    }

    /// A connection to its socket.
    fn connect(&self) -> UnixStream {
        UnixStream::connect(self.root.path().join("status")).expect("a connection")
    }

    /// Asked to stop: its exit status, what it said, and what it told
    /// systemd.
    fn stopped(self) -> (u8, Recording, Vec<String>) {
        (&self.stop)
            .write_all(&[1])
            .expect("systemd's word to stop");
        let (code, heard) = self.ended.recv_timeout(WITHIN).expect("the agent ended");
        assert!(
            holds(&heard, "systemd asked it to stop"),
            "{:?}",
            heard.entries
        );
        // What it told after it was ready.
        (
            code,
            heard,
            self.told.states().into_iter().skip(1).collect(),
        )
    }
}

/// `count` calls of `method` with `parameters` on `stream`, sent at once.
fn calls(stream: &mut UnixStream, method: &str, parameters: &Json, count: usize) {
    let mut message = json!({ "method": format!("de.ts13.atomos.Status.{method}") });
    message["parameters"] = parameters.clone();
    let mut bytes = Vec::new();
    for _ in 0..count {
        bytes.extend(atomos_json::to_vec(&message).expect("a call"));
        bytes.push(0);
    }
    stream.write_all(&bytes).expect("the calls sent");
}

/// Verifies: REQ-STATUS-16, REQ-STATUS-18. Technique: scenario -- the
/// agent's service whole: handed a socket as systemd hands it, ready, a
/// category and a row asked and answered, more calls at once than a round
/// takes, never told alive before half the watchdog's time has passed
/// however many rounds the calls make, and stopped by systemd's word.
/// Oracle: decisions 0302 and 0202 (a socket's service and its loop).
#[test]
fn the_agent_answers_on_its_socket_until_systemd_asks_it_to_stop() {
    let agent = Running::started(Still(at(0)));
    let mut stream = agent.connect();
    call(&mut stream, "Get", json!({"category": "time"}), false);
    let time = reply(&mut stream);
    let items = time["parameters"]["status"]["items"]
        .as_array()
        .expect("items");
    assert!(!items.is_empty(), "{time}");
    assert!(
        items.iter().all(|item| item["category"] == "time"),
        "{time}"
    );
    call(&mut stream, "Get", json!({"item": "storage.pool"}), false);
    let pools = reply(&mut stream);
    assert!(
        pools["parameters"]["status"]["items"]
            .as_array()
            .expect("items")
            .iter()
            .all(|item| item["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("storage.pool."))),
        "{pools}"
    );
    // More calls at once than a round takes: the rest are taken at once
    // after, without a wait.
    let more = atomos_node::status::server::CALLS + 1;
    calls(&mut stream, "Get", &json!({"category": "time"}), more);
    for _ in 0..more {
        reply(&mut stream);
    }
    // A call refused right before systemd's word to stop, said as it
    // stops: taken before the call after it is answered.
    one_way(&mut stream, "Forget");
    call(&mut stream, "Get", json!({}), false);
    reply(&mut stream);
    let (code, heard, told) = agent.stopped();
    assert_eq!(code, 0, "{:?}", heard.entries);
    assert!(holds(&heard, "was refused"), "{:?}", heard.entries);
    // However many rounds the calls made, it was told nothing but that it
    // is alive, at each half of the watchdog's time the loop's own timer
    // counts (atomos-serving's), and the stop, last.
    assert_eq!(
        told.last().map(String::as_str),
        Some("STOPPING=1"),
        "{told:?}"
    );
    assert!(
        told.iter()
            .all(|state| state == "WATCHDOG=1" || state == "STOPPING=1"),
        "{told:?}"
    );
}

/// Verifies: REQ-STATUS-16, REQ-STATUS-21. Technique: state-transition --
/// a round due at each wait and half the watchdog's time passed, a call
/// refused between two. Oracle: decision
/// 0302 (evaluated every round; what the socket says, said at each
/// evaluation).
#[test]
fn the_agent_evaluates_each_round_due_and_says_what_its_socket_heard() {
    // A watchdog of a short time, which the loop's timer tells at each
    // half of it as the rounds go on.
    let agent = Running::watched(
        Stepping(std::sync::atomic::AtomicI64::new(0)),
        places,
        Duration::from_millis(20),
    );
    let mut stream = agent.connect();
    one_way(&mut stream, "Forget");
    call(&mut stream, "Get", json!({}), false);
    let later = reply(&mut stream);
    agent
        .told
        .awaited("WATCHDOG=1", WITHIN)
        .expect("told it is alive");
    let (code, heard, told) = agent.stopped();
    assert_eq!(code, 0, "{:?}", heard.entries);
    assert!(holds(&heard, "was refused"), "{:?}", heard.entries);
    // Evaluated again since the first: read later than the moment it began.
    assert!(read_back(&later).at > at(0), "{later}");
    // Half the watchdog's time on: told it is alive.
    assert!(told.iter().any(|state| state == "WATCHDOG=1"), "{told:?}");
}

/// The verdict the item `id` of the status `reply` carries says.
fn verdict_of(reply: &Json, id: &str) -> Json {
    reply["parameters"]["status"]["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|item| item["id"] == id)
        .map_or(Json::Null, |item| item["verdict"].clone())
}

/// The time service serving `now` at `socket`, on a thread of the test's,
/// as `atomos-time serve` serves its interface.
fn served(socket: &Path, now: Synchronisation) -> Serving {
    Serving::started(
        UnixListener::bind(socket).expect("the time service's socket"),
        Product {
            name: "a test",
            version: "0",
        },
        now,
        Box::new(|_| {}),
    )
    .expect("served")
}

/// A clock synchronised `offset` nanoseconds off, as the time service says
/// it, taken at the tests' first moment.
fn synchronised(offset: i64) -> Synchronisation {
    Synchronisation {
        standing: Standing::Synchronised,
        offset: Some(offset),
        updated: Some(i64::try_from(at(0).as_nanosecond()).expect("a moment")),
        ..Synchronisation::default()
    }
}

/// Verifies: REQ-STATUS-18. Technique: state-transition -- no service, a
/// service that says the clock synchronised, then two seconds off, the
/// service gone, and started again. Oracle: the brief (evaluated on a
/// schedule and on events: what the time service says judged as soon as
/// it says it, never a round later) and the coordinator's ruling on
/// nodestatus (the clock read through the time service's interface alone).
#[test]
fn what_the_time_service_says_is_judged_as_soon_as_it_says_it() {
    let agent = Running::started(Still(at(0)));
    let mut stream = agent.connect();
    // The verdict asked until it is `wanted`, at most until the deadline:
    // a call that came in the round before the service said it is answered
    // from that round, and the next from what it said.
    let deadline = std::time::Instant::now() + WITHIN;
    let mut get = |wanted: &str| loop {
        call(&mut stream, "Get", json!({"category": "time"}), false);
        let verdict = verdict_of(&reply(&mut stream), "time");
        if verdict == wanted || std::time::Instant::now() >= deadline {
            break verdict;
        }
    };
    let socket = interface(agent.root.path());
    std::fs::create_dir(socket.parent().expect("its directory")).expect("the directory made");
    // No service: the clock unknown.
    let mut verdicts = vec![get("unknown")];
    let serving = served(&socket, synchronised(0));
    verdicts.push(get("fine"));
    // Two seconds off: the clock's fault, judged at once.
    serving.publish(synchronised(2_000_000_000));
    verdicts.push(get("fault"));
    // The service stopped, its socket refusing: nothing known of the clock.
    drop(serving);
    verdicts.push(get("unknown"));
    // Started again on a socket made anew: followed still.
    std::fs::remove_file(&socket).expect("the old socket taken away");
    let _serving = served(&socket, synchronised(0));
    verdicts.push(get("fine"));
    let (code, heard, _) = agent.stopped();
    assert_eq!(code, 0, "{:?}", heard.entries);
    assert_eq!(
        verdicts,
        ["unknown", "fine", "fault", "unknown", "fine"],
        "{:?}",
        heard.entries
    );
}

/// Verifies: REQ-STATUS-18. Technique: fault injection -- a time service
/// that takes the connection and the call and never answers. Oracle: the
/// coordinator's ruling on nodestatus (a time service that does not answer
/// is unknown to the agent within its deadline, never fine) and the
/// client's bound, `ANSWERED_WITHIN`.
#[test]
fn a_time_service_that_does_not_answer_is_unknown_within_its_deadline() {
    let agent = Running::started(Still(at(0)));
    let socket = interface(agent.root.path());
    std::fs::create_dir(socket.parent().expect("its directory")).expect("the directory made");
    let listener = UnixListener::bind(&socket).expect("a socket that never answers");
    listener
        .set_nonblocking(true)
        .expect("a socket that does not wait");
    let mut silent =
        Polled::new(Accepting::new(listener, "a silent time service")).expect("its own loop");
    // The agent's connection, taken as every server of atomos's takes one.
    let mut taken = loop {
        assert!(readable_within(&silent, WITHIN), "no connection in time");
        let connection =
            (silent.taken().expect("taken").into_iter()).find_map(|accepted| match accepted {
                Accepted::Connection(stream) => Some(stream),
                _ => None,
            });
        if let Some(stream) = connection {
            break stream;
        }
    };
    taken
        .set_nonblocking(false)
        .expect("a connection that waits");
    // Its call, read whole, and never answered.
    let mut byte = [0_u8; 1];
    loop {
        assert!(readable_within(&taken, WITHIN), "no call in time");
        taken.read_exact(&mut byte).expect("its call");
        if byte[0] == 0 {
            break;
        }
    }
    // The agent gives up on it at its deadline: the connection ended.
    assert!(
        readable_within(&taken, ANSWERED_WITHIN + WITHIN),
        "waited past its deadline"
    );
    assert_eq!(taken.read(&mut byte).expect("the end"), 0, "ended");
    let mut stream = agent.connect();
    call(&mut stream, "Get", json!({"category": "time"}), false);
    let time = reply(&mut stream);
    assert_eq!(verdict_of(&time, "time"), "unknown", "{time}");
    assert!(time.to_string().contains("gave no answer"), "{time}");
    let (code, heard, _) = agent.stopped();
    assert_eq!(code, 0, "{:?}", heard.entries);
}

/// Root's check in the agent's service, in the test's namespace where the
/// test is root: the agent waits for it no longer than the check's time.
fn root_s_check_in_the_service() {
    let agent = Running::started(Still(at(0)));
    let mut root = agent.connect();
    call(&mut root, "Check", json!({}), false);
    // A call answered after the check was taken: the round that took it
    // has gone on to its wait.
    let mut other = agent.connect();
    call(&mut other, "Get", json!({}), false);
    reply(&mut other);
    let (code, heard, _) = agent.stopped();
    assert_eq!(code, 0, "{:?}", heard.entries);
    // A clock a round on at each reading: the check is due as it is taken,
    // and answered by the evaluation the service made for it.
    let agent = Running::started(Stepping(std::sync::atomic::AtomicI64::new(0)));
    let mut root = agent.connect();
    call(&mut root, "Check", json!({}), false);
    assert_eq!(reply(&mut root)["parameters"]["checked"], true);
    let (code, heard, _) = agent.stopped();
    assert_eq!(code, 0, "{:?}", heard.entries);
}

/// Verifies: REQ-STATUS-16. Technique: scenario -- the system's clocks.
/// Oracle: the clocks themselves (now is no earlier than a moment read
/// before; the boot clock never goes back).
#[test]
fn the_system_s_clock_reads_now() {
    use atomos_node::status::Clock as _;
    let before = Timestamp::now();
    assert!(atomos_node::status::SystemClock.now() >= before);
}

/// Verifies: REQ-STATUS-16. Technique: partition -- no socket handed, one
/// that does not listen, no timer, and a loop that cannot be made: its stop
/// signal asked of a process that runs other threads, which one of them
/// could take. Oracle: decision 0202 (a service that cannot serve ends
/// with 1 and says why).
#[test]
fn the_agent_ends_with_one_and_says_why_where_it_cannot_serve() {
    use atomos_node::status::Kernel;
    let root = atomos_testkit::shallow::directory("node-status").expect("a directory");
    let places = places(root.path());
    let listening = |name: &str| {
        Ok(std::os::fd::OwnedFd::from(
            UnixListener::bind(root.path().join(name)).expect("the socket"),
        ))
    };
    let (one, _) = UnixStream::pair().expect("a pair");
    let term = [atomos_syscall_process::process::Signal::TERM];
    let cases: Vec<(
        &str,
        Handed,
        Result<Kernel, atomos_node::status::Error>,
        &[_],
    )> = vec![
        (
            "systemd's socket could not be taken",
            Err(std::io::Error::other("none")),
            Kernel::open(),
            &[],
        ),
        (
            "systemd's socket was not handed",
            Ok(std::os::fd::OwnedFd::from(one)),
            Kernel::open(),
            &[],
        ),
        (
            "a timer of the boot clock could not be made",
            listening("timer"),
            Err(atomos_node::status::Error::Timer(
                atomos_syscall_process::Errno::NOENT,
            )),
            &[],
        ),
        (
            "could not be waited for",
            listening("wait"),
            Kernel::open(),
            &term,
        ),
    ];
    for (why, socket, kernel, stop_on) in cases {
        let mut heard = Recording::default();
        // No watchdog: the agent tells systemd only that it is ready.
        let code = atomos_node::status::serve(
            &places,
            socket,
            &mut Told::default(),
            kernel,
            &Still(at(0)),
            &mut heard,
            stop_on,
        );
        assert_eq!(code, 1, "{why}");
        assert!(holds(&heard, why), "{why}: {:?}", heard.entries);
    }
}
