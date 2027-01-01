// SPDX-License-Identifier: Apache-2.0

//! The service on a socket of the test's own, hosting the client against
//! a BlueZ of the test's own: what Settings and the shell are told and
//! may ask, a pairing asked and answered over the interface, the
//! invitation, what it refuses and whom, and a watcher that falls behind.

mod common;

use std::io::Write as _;
use std::net::Shutdown;
use std::os::fd::AsRawFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_bluetooth::client::Bluetooth;
use atomos_bluetooth::service::{
    Askers, CALLS, CONNECTIONS, DESCRIPTION, INTERFACE, SETTINGS, Service,
};
use atomos_dbus::value::Value as DbusValue;
use atomos_journal::message::settingsd::{
    SETTINGSD_BLUETOOTH_CALLER_UNPLACED, SETTINGSD_BLUETOOTH_CONNECTION_ENDED,
    SETTINGSD_BLUETOOTH_CONNECTION_NOT_TAKEN, SETTINGSD_BLUETOOTH_CONNECTION_REFUSED,
    SETTINGSD_BLUETOOTH_PAIRING_ALLOWED, SETTINGSD_BLUETOOTH_PAIRING_WITHHELD,
    SETTINGSD_BLUETOOTH_SEARCH_NOT_CHANGED,
};
use atomos_journal::{Priority, Said};
use atomos_json::{Map, Value, json};
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::process::geteuid;
use atomos_syscall::time::Timespec;
use atomos_syscall_process::limit::{Resource, Rlimit, getrlimit, setrlimit};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_varlink::client::Client;
use atomos_varlink::connection::Error as ConnectionError;
use atomos_varlink::message::{Call, Reply};

use common::bluez::{FAR_AWAY, HCI0, HEADSET, Mock, PATIENCE, Pairing, add};
use common::bus::{Bus, started};
use common::values::path;

/// The longest message a test's client reads.
const LIMIT: usize = 1 << 22;

/// How long one round waits for something to come at most.
const ROUND: Duration = Duration::from_millis(20);

/// A device the tests add.
const PHONE: &str = "/org/bluez/hci0/dev_00_1A_7D_DA_71_16";

/// The group of the person's service manager a test's process is said to
/// run in, below `user@<uid>.service`: Settings' own unit.
const IN_SETTINGS: &str = "app.slice/app-de.ts13.atomos.SystemSettings.service";

/// Another unit of the person's: the shell's quick settings, or any
/// other program of theirs.
const IN_ANOTHER: &str = "session.slice/atomos-shell.service";

/// A scope in the apps' slice named after Settings, which is not Settings'
/// own unit: a program of the person's that only borrows the name.
const NAMED_AS_SETTINGS: &str = "app.slice/app-de.ts13.atomos.SystemSettings-4711.scope";

/// Another app's own unit.
const IN_AN_APP: &str = "app.slice/app-org.gnome.Calculator.service";

/// A shell a terminal of the person's started, in the apps' slice and the
/// person's own: no app.
const IN_A_TERMINAL: &str =
    "app.slice/app-atomos-console-shell-0123456789abcdef0123456789abcdef.service";

/// Who may call a service served in `directory` to user `person`, the
/// test's process said to run in `group` of the person's manager: a
/// `cgroup` file of its own under `processes/<pid>`, read in `/proc`'s
/// place.
fn askers(directory: &std::path::Path, person: u32, group: &str) -> Askers {
    let processes = directory.join("processes");
    let own = processes.join(std::process::id().to_string());
    std::fs::create_dir_all(&own).expect("the process's directory");
    std::fs::write(
        own.join("cgroup"),
        format!("0::/user.slice/user-{person}.slice/user@{person}.service/{group}\n"),
    )
    .expect("the process's control group");
    Askers {
        person,
        pairing: SETTINGS,
        processes,
    }
}

/// The settings daemon's part, as a test plays it: the client, the
/// service on a socket in a directory of the test's own, and the BlueZ
/// and the bus they reach. Dropped in this order: BlueZ leaves before
/// its bus.
struct Hosted {
    service: Service,
    bluetooth: Bluetooth,
    mock: Option<Mock>,
    bus: Bus,
    path: PathBuf,
    _held: std::fs::File,
    directory: tempfile::TempDir,
}

impl Hosted {
    /// The service, served to the test's own user, BlueZ pairing as
    /// `pairing`, its callers Settings.
    fn of(pairing: Pairing) -> Self {
        Self::placed(pairing, geteuid().as_raw(), IN_SETTINGS)
    }

    /// The service, served to user `owner`, its callers in `group` of the
    /// person's manager.
    fn placed(pairing: Pairing, owner: u32, group: &str) -> Self {
        let bus = started();
        let mock = Mock::start(&bus, pairing);
        let bluetooth = Bluetooth::open(bus.address())
            .unwrap_or_else(|error| panic!("the client: {}", atomos_error::said(&error)));
        let directory = tempfile::Builder::new()
            .prefix("atomos-bluetooth-service-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the test's own");
        // Bound through the directory's descriptor (§5d rule 31): its own
        // path may be longer than a socket's address holds.
        let held = std::fs::File::open(directory.path()).expect("the directory");
        let path = PathBuf::from(format!("/proc/self/fd/{}/bluetooth", held.as_raw_fd()));
        let listener = UnixListener::bind(&path).expect("the socket");
        let service = Service::listening(
            listener,
            askers(directory.path(), owner, group),
            "atomos-settingsd",
        )
        .expect("the service");
        Self {
            service,
            bluetooth,
            mock: Some(mock),
            bus,
            path,
            _held: held,
            directory,
        }
    }

    /// BlueZ, as the test holds it.
    fn mock(&self) -> &Mock {
        self.mock.as_ref().expect("BlueZ")
    }

    /// A client of the service.
    fn client(&self) -> Client {
        Client::connect(&self.path, LIMIT, Timeout::Answer.duration()).expect("a client")
    }

    /// One round as the settings daemon makes it: waited in `poll(2)` on
    /// the client's descriptor and the service's, no longer than the
    /// client wakes, or not at all while the service is ready.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
    )]
    fn turn(&mut self) {
        let longest = self
            .service
            .longest(&self.bluetooth, Instant::now())
            .map_or(ROUND, |longest| longest.min(ROUND));
        let timeout = Timespec {
            tv_sec: 0,
            tv_nsec: i64::from(longest.subsec_nanos()),
        };
        let served = self.service.watched();
        let mut watched = vec![PollFd::new(&self.bluetooth, PollFlags::IN)];
        watched.extend(
            served
                .iter()
                .map(|(descriptor, flags)| PollFd::new(descriptor, *flags)),
        );
        poll(&mut watched, Some(&timeout)).expect("poll");
        drop(watched);
        drop(served);
        self.service
            .round(&mut self.bluetooth)
            .unwrap_or_else(|error| panic!("a round: {}", atomos_error::said(&error)));
    }

    /// The next reply `client` is sent, rounds made meanwhile.
    fn next(&mut self, client: &mut Client) -> Reply {
        let deadline = Instant::now() + PATIENCE;
        loop {
            self.turn();
            match client.receive(Duration::ZERO) {
                Ok(answer) => return answer.reply,
                Err(ConnectionError::TimedOut(_)) => {}
                Err(error) => panic!("a reply: {}", atomos_error::said(&error)),
            }
            assert!(Instant::now() < deadline, "no reply came");
        }
    }

    /// `method` of the interface called by `client` with `parameters`,
    /// and its reply.
    fn ask(&mut self, client: &mut Client, method: &str, parameters: Value) -> Reply {
        client
            .send(&call(method, parameters), Vec::new(), PATIENCE)
            .expect("sent");
        self.next(client)
    }

    /// The states `watcher` is sent up to the first that `wanted`
    /// matches, that one.
    fn until(
        &mut self,
        watcher: &mut Client,
        wanted: impl Fn(&Map<String, Value>) -> bool,
    ) -> Map<String, Value> {
        loop {
            let reply = self.next(watcher);
            assert_eq!(reply.error, None, "{reply:?}");
            assert!(reply.continues, "{reply:?}");
            if wanted(&reply.parameters) {
                return reply.parameters;
            }
        }
    }

    /// The session held as `locked`, or not, as the settings daemon says
    /// it, and what the service noted of it alone.
    fn locked(&mut self, locked: bool) -> Vec<Said> {
        self.service.notes();
        self.service
            .lock(locked, &mut self.bluetooth)
            .unwrap_or_else(|error| panic!("locked: {}", atomos_error::said(&error)));
        self.service.notes()
    }

    /// The connections the service holds, after rounds enough for one
    /// that ended to be seen.
    fn held(&mut self, connections: usize) {
        let deadline = Instant::now() + PATIENCE;
        while self.service.watched().len() != connections + 1 {
            self.turn();
            assert!(
                Instant::now() < deadline,
                "{} held",
                self.service.watched().len() - 1
            );
        }
    }
}

/// A call of the interface's `method`.
fn call(method: &str, parameters: Value) -> Call {
    let Value::Object(parameters) = parameters else {
        panic!("parameters are an object");
    };
    Call {
        method: if method.contains('.') {
            method.to_owned()
        } else {
            format!("{INTERFACE}.{method}")
        },
        parameters,
        ..Call::default()
    }
}

/// A watcher: a client whose `Watch` asked for more, and its first state.
fn watching(hosted: &mut Hosted) -> (Client, Map<String, Value>) {
    let mut watcher = hosted.client();
    let mut watch = call("Watch", json!({}));
    watch.more = true;
    watcher.send(&watch, Vec::new(), PATIENCE).expect("sent");
    let reply = hosted.next(&mut watcher);
    assert!(reply.continues);
    (watcher, reply.parameters)
}

/// `reply` as the test compares it: its error, and its parameters.
fn said(reply: &Reply) -> (Option<String>, Value) {
    (reply.error.clone(), Value::Object(reply.parameters.clone()))
}

/// The error `name` of the interface's, with `parameters`.
fn refused(name: &str, parameters: Value) -> (Option<String>, Value) {
    (Some(format!("{INTERFACE}.{name}")), parameters)
}

/// The parameters of an answer to the question `state` shows: accepted or
/// not, with `passkey`.
fn answer_to(state: &Map<String, Value>, accept: bool, passkey: Option<u32>) -> Value {
    json!({
        "question": state["question"]["id"],
        "accept": accept,
        "passkey": passkey,
    })
}

/// The device of `state` at `object`.
fn listed<'a>(state: &'a Map<String, Value>, object: &str) -> Option<&'a Value> {
    state["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .find(|device| device["object"] == object)
}

#[test]
fn the_service_says_what_it_is_and_describes_its_interface() {
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let mut client = hosted.client();
    let info = hosted.ask(&mut client, "org.varlink.service.GetInfo", json!({}));
    assert_eq!(info.parameters["product"], "atomos-settingsd");
    assert_eq!(info.parameters["vendor"], "atomos");
    assert_eq!(info.parameters["version"], atomos_version::STATED);
    assert_eq!(info.parameters["url"], "https://atomos.ts13.de");
    assert_eq!(
        info.parameters["interfaces"],
        json!(["org.varlink.service", INTERFACE])
    );
    let described = hosted.ask(
        &mut client,
        "org.varlink.service.GetInterfaceDescription",
        json!({ "interface": INTERFACE }),
    );
    assert_eq!(described.parameters["description"], DESCRIPTION);
}

#[test]
fn a_watch_is_what_bluez_holds_and_with_more_it_is_said_again_on_each_change() {
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let mut client = hosted.client();
    let once = hosted.ask(&mut client, "Watch", json!({}));
    assert!(!once.continues);
    assert_eq!(once.parameters["present"], true);
    assert_eq!(
        once.parameters["adapters"],
        json!([{
            "object": HCI0,
            "address": "00:1A:7D:DA:71:00",
            "name": "laptop",
            "powered": false,
            "visible": false,
            "discovering": false,
        }])
    );
    let headset = listed(&once.parameters, HEADSET).expect("the headset");
    assert_eq!(headset["label"], "Headset");
    assert_eq!(headset["paired"], false);
    for nothing in ["question", "notice", "outcome"] {
        assert_eq!(once.parameters[nothing], Value::Null, "{nothing}");
    }
    let (mut watcher, first) = watching(&mut hosted);
    assert_eq!(first["adapters"], once.parameters["adapters"]);
    // Changed on another connection, told the watcher.
    let switched = hosted.ask(
        &mut client,
        "SetPowered",
        json!({ "adapter": HCI0, "powered": true }),
    );
    assert_eq!(said(&switched), (None, json!({})));
    hosted.until(&mut watcher, |state| {
        state["adapters"][0]["powered"] == true
    });
    // A device that gave no name is no device to show.
    add(hosted.mock(), PHONE, "00:1A:7D:DA:71:16", "");
    add(
        hosted.mock(),
        FAR_AWAY_DEVICE,
        "00:1A:7D:DA:71:17",
        FAR_AWAY,
    );
    let state = hosted.until(&mut watcher, |state| {
        listed(state, FAR_AWAY_DEVICE).is_some()
    });
    assert_eq!(listed(&state, PHONE), None);
}

/// A device the tests add, out of reach.
const FAR_AWAY_DEVICE: &str = "/org/bluez/hci0/dev_00_1A_7D_DA_71_17";

#[test]
fn a_pairing_is_asked_answered_and_ended_over_the_interface() {
    let mut hosted = Hosted::of(Pairing::Compare(482_913));
    let (mut watcher, _) = watching(&mut hosted);
    let mut client = hosted.client();
    let paired = hosted.ask(&mut client, "Pair", json!({ "device": HEADSET }));
    assert_eq!(said(&paired), (None, json!({})));
    let asked = hosted.until(&mut watcher, |state| !state["question"].is_null());
    assert_eq!(
        asked["question"],
        json!({
            "id": 1,
            "device": HEADSET,
            "label": "Headset",
            "kind": "compare",
            "passkey": 482_913,
        })
    );
    // A second pairing while one runs is refused.
    let again = hosted.ask(&mut client, "Pair", json!({ "device": HEADSET }));
    assert_eq!(said(&again), refused("PairingRuns", json!({})));
    // A comparison accepted without its digits leaves the question asked.
    let bare = hosted.ask(&mut client, "Answer", answer_to(&asked, true, None));
    assert_eq!(said(&bare), refused("Unanswerable", json!({})));
    let yes = hosted.ask(
        &mut client,
        "Answer",
        answer_to(&asked, true, Some(482_913)),
    );
    assert_eq!(said(&yes), (None, json!({})));
    let answered = hosted.until(&mut watcher, |state| state["question"].is_null());
    assert_eq!(answered["outcome"], Value::Null);
    let ended = hosted.until(&mut watcher, |state| !state["outcome"].is_null());
    assert_eq!(
        ended["outcome"],
        json!({ "device": HEADSET, "kind": "paired", "failure": null, "said": null })
    );
    // Nothing is asked any more.
    let late = hosted.ask(
        &mut client,
        "Answer",
        answer_to(&asked, true, Some(482_913)),
    );
    assert_eq!(said(&late), refused("Unanswerable", json!({})));
}

#[test]
fn an_answer_to_a_question_replaced_since_it_was_seen_approves_nothing() {
    let mut hosted = Hosted::of(Pairing::Compare(482_913));
    let (mut watcher, _) = watching(&mut hosted);
    let mut client = hosted.client();
    hosted.ask(&mut client, "Pair", json!({ "device": HEADSET }));
    let seen = hosted.until(&mut watcher, |state| !state["question"].is_null());
    // BlueZ withdraws the question the person sees, and the same device
    // asks again, with the same digits: another question.
    hosted.mock().control("Withdraw", Vec::new());
    hosted.until(&mut watcher, |state| {
        state["outcome"]["kind"] == "notPaired"
    });
    hosted.ask(&mut client, "Pair", json!({ "device": HEADSET }));
    let asked = hosted.until(&mut watcher, |state| !state["question"].is_null());
    assert_ne!(asked["question"]["id"], seen["question"]["id"]);
    assert_eq!(asked["question"]["passkey"], seen["question"]["passkey"]);
    // The answer to what was seen comes late: it approves nothing.
    let stale = hosted.ask(&mut client, "Answer", answer_to(&seen, true, Some(482_913)));
    assert_eq!(said(&stale), refused("Unanswerable", json!({})));
    let declined = hosted.ask(&mut client, "Answer", answer_to(&seen, false, None));
    assert_eq!(said(&declined), refused("Unanswerable", json!({})));
    let now = hosted.ask(&mut client, "Watch", json!({}));
    assert_eq!(now.parameters["question"], asked["question"]);
    // The question asked now is the person's to answer.
    let yes = hosted.ask(
        &mut client,
        "Answer",
        answer_to(&asked, true, Some(482_913)),
    );
    assert_eq!(said(&yes), (None, json!({})));
    let ended = hosted.until(&mut watcher, |state| !state["outcome"].is_null());
    assert_eq!(ended["outcome"]["kind"], "paired");
}

#[test]
fn a_comparison_confirmed_with_other_digits_than_it_showed_approves_nothing() {
    let mut hosted = Hosted::of(Pairing::Compare(482_913));
    let (mut watcher, _) = watching(&mut hosted);
    let mut client = hosted.client();
    hosted.ask(&mut client, "Pair", json!({ "device": HEADSET }));
    let asked = hosted.until(&mut watcher, |state| !state["question"].is_null());
    for other in [482_914, 0, 999_999] {
        let wrong = hosted.ask(&mut client, "Answer", answer_to(&asked, true, Some(other)));
        assert_eq!(said(&wrong), refused("Unanswerable", json!({})), "{other}");
    }
    let now = hosted.ask(&mut client, "Watch", json!({}));
    assert_eq!(now.parameters["question"], asked["question"]);
    let yes = hosted.ask(
        &mut client,
        "Answer",
        answer_to(&asked, true, Some(482_913)),
    );
    assert_eq!(said(&yes), (None, json!({})));
}

#[test]
fn digits_to_enter_are_answered_with_the_digits_typed_and_a_no_declines() {
    let mut hosted = Hosted::of(Pairing::Enter);
    let (mut watcher, _) = watching(&mut hosted);
    let mut client = hosted.client();
    hosted.ask(&mut client, "Pair", json!({ "device": HEADSET }));
    let asked = hosted.until(&mut watcher, |state| !state["question"].is_null());
    assert_eq!(asked["question"]["kind"], "enter");
    assert_eq!(asked["question"]["passkey"], Value::Null);
    let typed = hosted.ask(
        &mut client,
        "Answer",
        answer_to(&asked, true, Some(123_456)),
    );
    assert_eq!(said(&typed), (None, json!({})));
    let ended = hosted.until(&mut watcher, |state| !state["outcome"].is_null());
    assert_eq!(ended["outcome"]["kind"], "paired");
    // Once more, declined.
    hosted.ask(&mut client, "Forget", json!({ "device": HEADSET }));
    add(hosted.mock(), HEADSET, "00:1A:7D:DA:71:13", "Headset");
    hosted.until(&mut watcher, |state| {
        listed(state, HEADSET).is_some_and(|headset| headset["paired"] == false)
    });
    hosted.ask(&mut client, "Pair", json!({ "device": HEADSET }));
    let asked = hosted.until(&mut watcher, |state| !state["question"].is_null());
    let no = hosted.ask(&mut client, "Answer", answer_to(&asked, false, None));
    assert_eq!(said(&no), (None, json!({})));
    let ended = hosted.until(&mut watcher, |state| !state["outcome"].is_null());
    assert_eq!(ended["outcome"]["kind"], "notPaired");
    assert_eq!(ended["outcome"]["device"], HEADSET);
    assert!(ended["outcome"]["said"].is_string(), "{ended:?}");
}

#[test]
fn a_device_that_asks_to_pair_with_nothing_compared_is_the_person_s_to_allow() {
    let mut hosted = Hosted::of(Pairing::Allow);
    let (mut watcher, _) = watching(&mut hosted);
    let mut client = hosted.client();
    hosted.ask(&mut client, "Pair", json!({ "device": HEADSET }));
    let asked = hosted.until(&mut watcher, |state| !state["question"].is_null());
    assert_eq!(
        asked["question"],
        json!({ "id": 1, "device": HEADSET, "label": "Headset", "kind": "allow", "passkey": null })
    );
    hosted.ask(&mut client, "Answer", answer_to(&asked, true, None));
    let ended = hosted.until(&mut watcher, |state| !state["outcome"].is_null());
    assert_eq!(ended["outcome"]["kind"], "paired");
}

#[test]
fn digits_shown_stay_shown_until_the_pairing_ends() {
    let mut hosted = Hosted::of(Pairing::Show(271_828));
    let (mut watcher, _) = watching(&mut hosted);
    let mut client = hosted.client();
    hosted.ask(&mut client, "Pair", json!({ "device": HEADSET }));
    let shown = hosted.until(&mut watcher, |state| !state["notice"].is_null());
    assert_eq!(shown["notice"]["passkey"], 271_828);
    assert_eq!(shown["notice"]["label"], "Headset");
    hosted.mock().control("Typed", Vec::new());
    let ended = hosted.until(&mut watcher, |state| !state["outcome"].is_null());
    assert_eq!(ended["outcome"]["kind"], "paired");
    assert_eq!(ended["notice"], Value::Null);
}

#[test]
fn every_ask_reaches_bluez_and_each_refusal_is_named() {
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let (mut watcher, _) = watching(&mut hosted);
    let mut client = hosted.client();
    for (method, parameters) in [
        ("SetPowered", json!({ "adapter": HCI0, "powered": true })),
        ("MakeVisible", json!({ "adapter": HCI0, "seconds": 60 })),
        ("Hide", json!({ "adapter": HCI0 })),
        ("Connect", json!({ "device": HEADSET })),
    ] {
        let reply = hosted.ask(&mut client, method, parameters);
        assert_eq!(said(&reply), (None, json!({})), "{method}");
    }
    let connected = hosted.until(&mut watcher, |state| !state["outcome"].is_null());
    assert_eq!(connected["outcome"]["kind"], "connected");
    let reply = hosted.ask(&mut client, "Disconnect", json!({ "device": HEADSET }));
    assert_eq!(said(&reply), (None, json!({})));
    let calls = hosted.mock().calls();
    for asked in ["org.bluez.Device1.Connect", "org.bluez.Device1.Disconnect"] {
        assert!(calls.contains(&asked.to_owned()), "{asked}: {calls:?}");
    }
    // A device out of reach does not connect.
    add(
        hosted.mock(),
        FAR_AWAY_DEVICE,
        "00:1A:7D:DA:71:17",
        FAR_AWAY,
    );
    hosted.until(&mut watcher, |state| {
        listed(state, FAR_AWAY_DEVICE).is_some()
    });
    hosted.ask(&mut client, "Connect", json!({ "device": FAR_AWAY_DEVICE }));
    let failed = hosted.until(&mut watcher, |state| !state["outcome"].is_null());
    assert_eq!(failed["outcome"]["kind"], "notConnected");
    assert_eq!(failed["outcome"]["failure"], "unreachable");
    // What BlueZ does not hold, what it refuses, and bounds.
    let unknown = hosted.ask(&mut client, "Pair", json!({ "device": PHONE }));
    assert_eq!(
        said(&unknown),
        refused("UnknownObject", json!({ "object": PHONE }))
    );
    let unknown = hosted.ask(&mut client, "Hide", json!({ "adapter": "/org/bluez/hci1" }));
    assert_eq!(
        said(&unknown),
        refused("UnknownObject", json!({ "object": "/org/bluez/hci1" }))
    );
    let bounds = hosted.ask(
        &mut client,
        "MakeVisible",
        json!({ "adapter": HCI0, "seconds": 0 }),
    );
    assert_eq!(
        said(&bounds),
        refused("OutOfBounds", json!({ "longest": 300 }))
    );
    hosted
        .mock()
        .control("Refuse", vec![DbusValue::from("Power")]);
    let refusal = hosted.ask(
        &mut client,
        "SetPowered",
        json!({ "adapter": HCI0, "powered": false }),
    );
    assert_eq!(
        refusal.error.as_deref(),
        Some("de.ts13.atomos.Bluetooth.Refused")
    );
    assert!(
        refusal.parameters["said"]
            .as_str()
            .is_some_and(|said| said.contains("org.bluez.Error.Blocked")),
        "{refusal:?}"
    );
    let cancelled = hosted.ask(&mut client, "CancelPairing", json!({ "device": HEADSET }));
    assert_eq!(said(&cancelled), (None, json!({})));
    let forgotten = hosted.ask(&mut client, "Forget", json!({ "device": HEADSET }));
    assert_eq!(said(&forgotten), (None, json!({})));
    assert!(
        hosted
            .mock()
            .calls()
            .contains(&"org.bluez.Adapter1.RemoveDevice".to_owned())
    );
}

#[test]
fn a_search_lasts_as_long_as_its_call_and_while_the_adapter_is_on() {
    // Requirement (M22.106): Settings searches while its page is open, and
    // a Settings that ends leaves no search behind. Technique: state
    // transitions -- a search asked while the adapter is off, switched on,
    // the caller hanging up, off and on again. Oracle: BlueZ's calls and
    // the adapter's `discovering`.
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let (mut watcher, _) = watching(&mut hosted);
    let mut client = hosted.client();
    let started = |hosted: &Hosted| {
        hosted
            .mock()
            .calls()
            .iter()
            .filter(|call| *call == "org.bluez.Adapter1.StartDiscovery")
            .count()
    };
    let searching = |hosted: &mut Hosted| {
        let mut searcher = hosted.client();
        let mut search = call("Discover", json!({ "adapter": HCI0 }));
        search.more = true;
        searcher.send(&search, Vec::new(), PATIENCE).expect("sent");
        let reply = hosted.next(&mut searcher);
        assert_eq!(said(&reply), (None, json!({})));
        assert!(reply.continues, "the search goes on");
        searcher
    };
    // Off: nothing searched until it is on.
    let searcher = searching(&mut hosted);
    for _ in 0..5 {
        hosted.turn();
    }
    assert_eq!(started(&hosted), 0);
    let on = hosted.ask(
        &mut client,
        "SetPowered",
        json!({ "adapter": HCI0, "powered": true }),
    );
    assert_eq!(said(&on), (None, json!({})));
    hosted.until(&mut watcher, |state| {
        state["adapters"][0]["discovering"] == true
    });
    assert_eq!(started(&hosted), 1);
    // The caller hangs up: the search stops.
    drop(searcher);
    let deadline = Instant::now() + PATIENCE;
    while !hosted
        .mock()
        .calls()
        .contains(&"org.bluez.Adapter1.StopDiscovery".to_owned())
    {
        assert!(Instant::now() < deadline, "the search never stopped");
        hosted.turn();
    }
    // Switched off and on again under a search, the search starts again.
    let _searcher = searching(&mut hosted);
    assert_eq!(started(&hosted), 2);
    for powered in [false, true] {
        let reply = hosted.ask(
            &mut client,
            "SetPowered",
            json!({ "adapter": HCI0, "powered": powered }),
        );
        assert_eq!(said(&reply), (None, json!({})));
        hosted.until(&mut watcher, |state| {
            state["adapters"][0]["powered"] == powered
        });
    }
    assert_eq!(started(&hosted), 3);
    // A search BlueZ refuses to start is said, and asked again as the
    // adapter is switched off and on.
    hosted.service.notes();
    hosted
        .mock()
        .control("Refuse", vec![DbusValue::from("Discovery")]);
    for powered in [false, true] {
        let reply = hosted.ask(
            &mut client,
            "SetPowered",
            json!({ "adapter": HCI0, "powered": powered }),
        );
        assert_eq!(said(&reply), (None, json!({})));
        hosted.until(&mut watcher, |state| {
            state["adapters"][0]["powered"] == powered
        });
    }
    assert_eq!(started(&hosted), 4);
    let notes = hosted.service.notes();
    assert!(
        notes.iter().any(
            |(_, message, note)| *message == &SETTINGSD_BLUETOOTH_SEARCH_NOT_CHANGED
                && note.starts_with("the search on /org/bluez/hci0 could not be started: ")
        ),
        "{notes:?}"
    );
    // A search that asks for no more replies would end as it is answered;
    // one of an adapter BlueZ does not hold is refused.
    let once = hosted.ask(&mut client, "Discover", json!({ "adapter": HCI0 }));
    assert_eq!(
        said(&once),
        (
            Some("org.varlink.service.ExpectedMore".to_owned()),
            json!({})
        )
    );
    let mut elsewhere = hosted.client();
    let mut search = call("Discover", json!({ "adapter": "/org/bluez/hci1" }));
    search.more = true;
    elsewhere.send(&search, Vec::new(), PATIENCE).expect("sent");
    assert_eq!(
        said(&hosted.next(&mut elsewhere)),
        refused("UnknownObject", json!({ "object": "/org/bluez/hci1" }))
    );
}

#[test]
fn a_call_outside_the_interface_or_its_parameters_is_refused_naming_what_is_wrong() {
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let mut client = hosted.client();
    for (method, parameters, expected) in [
        (
            "de.ts13.atomos.Other.Watch",
            json!({}),
            (
                "org.varlink.service.InterfaceNotFound",
                json!({ "interface": "de.ts13.atomos.Other" }),
            ),
        ),
        (
            "Nothing",
            json!({}),
            (
                "org.varlink.service.MethodNotFound",
                json!({ "method": "de.ts13.atomos.Bluetooth.Nothing" }),
            ),
        ),
        (
            "Watch",
            json!({ "since": 1 }),
            (
                "org.varlink.service.InvalidParameter",
                json!({ "parameter": "since" }),
            ),
        ),
        (
            "SetPowered",
            json!({ "adapter": "hci0", "powered": true }),
            (
                "org.varlink.service.InvalidParameter",
                json!({ "parameter": "adapter" }),
            ),
        ),
        (
            "SetPowered",
            json!({ "adapter": HCI0, "powered": "yes" }),
            (
                "org.varlink.service.InvalidParameter",
                json!({ "parameter": "powered" }),
            ),
        ),
        (
            "MakeVisible",
            json!({ "adapter": HCI0, "seconds": -1 }),
            (
                "org.varlink.service.InvalidParameter",
                json!({ "parameter": "seconds" }),
            ),
        ),
        (
            "Answer",
            json!({ "question": 1, "accept": true, "passkey": "123456" }),
            (
                "org.varlink.service.InvalidParameter",
                json!({ "parameter": "passkey" }),
            ),
        ),
        (
            "Answer",
            json!({ "question": 1, "accept": true, "passkey": 4_294_967_296_u64 }),
            (
                "org.varlink.service.InvalidParameter",
                json!({ "parameter": "passkey" }),
            ),
        ),
    ] {
        let reply = hosted.ask(&mut client, method, parameters);
        assert_eq!(
            said(&reply),
            (Some(expected.0.to_owned()), expected.1),
            "{method}"
        );
    }
    // A watch that wants no reply is none: the next call is read.
    let mut silent = call("Watch", json!({}));
    (silent.oneway, silent.more) = (true, true);
    client.send(&silent, Vec::new(), PATIENCE).expect("sent");
    let read = hosted.ask(&mut client, "Watch", json!({}));
    assert!(!read.continues);
    assert_eq!(read.error, None);
    // A call that wants no reply is made all the same, and sent none.
    let mut oneway = call("SetPowered", json!({ "adapter": HCI0, "powered": true }));
    oneway.oneway = true;
    client.send(&oneway, Vec::new(), PATIENCE).expect("sent");
    let deadline = Instant::now() + PATIENCE;
    while !hosted.bluetooth.objects().adapters[&path(HCI0)].powered {
        hosted.turn();
        assert!(Instant::now() < deadline, "not powered");
    }
    let next = hosted.ask(&mut client, "Watch", json!({}));
    assert_eq!(next.parameters["adapters"][0]["powered"], true);
}

#[test]
fn a_device_that_asks_while_the_machine_is_visible_is_answered_over_the_interface() {
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let (mut watcher, _) = watching(&mut hosted);
    let mut client = hosted.client();
    add(hosted.mock(), PHONE, "00:1A:7D:DA:71:16", "Phone");
    hosted.until(&mut watcher, |state| listed(state, PHONE).is_some());
    let visible = hosted.ask(
        &mut client,
        "MakeVisible",
        json!({ "adapter": HCI0, "seconds": 60 }),
    );
    assert_eq!(said(&visible), (None, json!({})));
    hosted.until(&mut watcher, |state| {
        state["adapters"][0]["visible"] == true
    });
    let answered = std::thread::scope(|scope| {
        let mock = hosted.mock.take().expect("BlueZ");
        let asking = scope.spawn(move || {
            mock.control(
                "Ask",
                vec![
                    DbusValue::ObjectPath(path(PHONE)),
                    DbusValue::from("RequestConfirmation"),
                ],
            );
            mock
        });
        let asked = hosted.until(&mut watcher, |state| !state["question"].is_null());
        assert_eq!(
            asked["question"],
            json!({ "id": 1, "device": PHONE, "label": "Phone", "kind": "compare", "passkey": 1 })
        );
        let yes = hosted.ask(&mut client, "Answer", answer_to(&asked, true, Some(1)));
        assert_eq!(said(&yes), (None, json!({})));
        while !asking.is_finished() {
            hosted.turn();
        }
        hosted.mock = Some(asking.join().expect("asked"));
        hosted
            .mock()
            .seen
            .lock()
            .expect("seen")
            .unsolicited
            .last()
            .cloned()
    });
    assert_eq!(answered.as_deref(), Some("ok"));
    let paired = hosted.until(&mut watcher, |state| !state["outcome"].is_null());
    assert_eq!(paired["outcome"]["kind"], "paired");
    assert_eq!(paired["outcome"]["device"], PHONE);
    // The invitation ends with the pairing: the machine hidden again.
    hosted.until(&mut watcher, |state| {
        state["adapters"][0]["visible"] == false
    });
}

#[test]
fn the_invitation_ends_when_its_time_is_up_though_nothing_comes() {
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let mut client = hosted.client();
    let visible = hosted.ask(
        &mut client,
        "MakeVisible",
        json!({ "adapter": HCI0, "seconds": 1 }),
    );
    assert_eq!(said(&visible), (None, json!({})));
    assert!(hosted.bluetooth.wakes().is_some());
    let deadline = Instant::now() + PATIENCE;
    while hosted.bluetooth.wakes().is_some() {
        hosted.turn();
        assert!(Instant::now() < deadline, "the invitation stays open");
    }
    // Its agent released with it.
    let deadline = Instant::now() + PATIENCE;
    while hosted.mock().seen.lock().expect("seen").agent.is_some() {
        hosted.turn();
        assert!(Instant::now() < deadline, "the agent stays registered");
    }
}

#[test]
fn bluez_leaving_is_told_every_watcher() {
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let (mut watcher, first) = watching(&mut hosted);
    assert_eq!(first["present"], true);
    drop(hosted.mock.take());
    let gone = hosted.until(&mut watcher, |state| !state["outcome"].is_null());
    assert_eq!(
        gone["outcome"],
        json!({ "device": null, "kind": "gone", "failure": null, "said": null })
    );
    assert_eq!(gone["present"], false);
    assert_eq!(gone["adapters"], json!([]));
}

/// How many devices the test that leaves a watcher behind adds: each
/// says the state again, larger each time, and the states together are
/// several times what a watcher may fall behind by and a socket holds.
const CROWD: u32 = 300;

/// Devices `first` to `last` of the crowd added, and followed until the
/// client holds them: rounds made meanwhile, and how many.
fn crowded(hosted: &mut Hosted, first: u32, last: u32) -> usize {
    for number in first..=last {
        let (high, low) = (number / 256, number % 256);
        add(
            hosted.mock(),
            &format!("/org/bluez/hci0/dev_00_1A_7D_DA_{high:02X}_{low:02X}"),
            &format!("00:1A:7D:DA:{high:02X}:{low:02X}"),
            &format!("Device {number:04}"),
        );
    }
    let deadline = Instant::now() + PATIENCE;
    let mut rounds = 0;
    while hosted.bluetooth.objects().devices.len() <= usize::try_from(last).expect("few") {
        hosted.turn();
        rounds += 1;
        assert!(Instant::now() < deadline, "not all added");
    }
    rounds
}

#[test]
fn what_changed_in_a_round_is_told_once() {
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let (mut watcher, _) = watching(&mut hosted);
    let rounds = crowded(&mut hosted, 1, 10);
    let mut states = 0;
    let last = loop {
        let reply = hosted.next(&mut watcher);
        states += 1;
        if reply.parameters["devices"].as_array().map(Vec::len) == Some(11) {
            break reply;
        }
    };
    assert!(states <= rounds, "{states} states in {rounds} rounds");
    assert_eq!(last.parameters["outcome"], Value::Null);
}

#[test]
fn a_watcher_too_far_behind_is_told_so_and_may_watch_again() {
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let (mut watcher, _) = watching(&mut hosted);
    // Each device followed in a round of its own, the watcher reading
    // none of it meanwhile.
    for number in 1..=CROWD {
        crowded(&mut hosted, number, number);
    }
    assert!(hosted.service.watched()[1].1.contains(PollFlags::OUT));
    let told = loop {
        let reply = hosted.next(&mut watcher);
        if reply.error.is_some() {
            break reply;
        }
    };
    assert_eq!(said(&told), refused("Behind", json!({})));
    assert!(!told.continues);
    // Watching again starts afresh, with everything.
    let mut watch = call("Watch", json!({}));
    watch.more = true;
    watcher.send(&watch, Vec::new(), PATIENCE).expect("sent");
    let again = hosted.next(&mut watcher);
    assert!(again.continues);
    assert_eq!(
        again.parameters["devices"].as_array().map(Vec::len),
        Some(usize::try_from(CROWD).expect("few") + 1)
    );
}

#[test]
fn only_the_person_s_own_processes_are_served_and_so_many_at_most() {
    let mut stranger = Hosted::placed(Pairing::Compare(1), geteuid().as_raw() + 1, IN_SETTINGS);
    let _client = stranger.client();
    stranger.turn();
    assert_eq!(stranger.service.watched().len(), 1);
    assert_eq!(
        stranger.service.notes(),
        [(
            Priority::Warning,
            &SETTINGSD_BLUETOOTH_CONNECTION_REFUSED,
            format!(
                "a connection was ended at once: uid {} is not the person's: only their own processes may call",
                geteuid().as_raw()
            )
        )]
    );
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let clients: Vec<Client> = (0..=CONNECTIONS).map(|_| hosted.client()).collect();
    hosted.turn();
    assert_eq!(hosted.service.watched().len(), CONNECTIONS + 1);
    assert_eq!(
        hosted.service.notes(),
        [(
            Priority::Warning,
            &SETTINGSD_BLUETOOTH_CONNECTION_REFUSED,
            format!("a connection was ended at once: {CONNECTIONS} are held already")
        )]
    );
    drop(clients);
    hosted.held(0);
    assert_eq!(hosted.service.notes(), []);
}

#[test]
fn an_app_other_than_settings_and_a_unit_bearing_an_app_s_name_are_not_served() {
    // Requirement (decision 0274): an app uses Bluetooth only once the
    // person allows it, which no service asks yet; and an app is told by
    // atomos-peer alone, which fails closed. Technique: equivalence classes
    // -- another app's own unit, a scope that only bears Settings' name.
    // Oracle: the connection ended at once, said with why.
    for (group, why) in [
        (
            IN_AN_APP,
            "org.gnome.Calculator is an app, and an app uses Bluetooth only once the person allows it",
        ),
        (NAMED_AS_SETTINGS, "its unit is no app's own: "),
    ] {
        let mut hosted = Hosted::placed(Pairing::Compare(1), geteuid().as_raw(), group);
        let _client = hosted.client();
        hosted.turn();
        assert_eq!(hosted.service.watched().len(), 1, "{group}");
        let notes = hosted.service.notes();
        assert!(
            matches!(notes.as_slice(), [(Priority::Warning, message, note)]
                if *message == &SETTINGSD_BLUETOOTH_CONNECTION_REFUSED
                    && note.starts_with(&format!("a connection was ended at once: {why}"))),
            "{group}: {notes:?}"
        );
    }
}

#[test]
fn only_settings_pairs_invites_or_answers_and_another_program_of_the_person_does_the_rest() {
    // Requirement (decision 0226, Q-594): pairing only from Settings.
    // Technique: equivalence classes of the callers -- Settings' unit,
    // another unit of the person's, a shell of a terminal of theirs, a
    // process whose unit cannot be read -- each held to every method that
    // could bond a device and to one that cannot. Oracle: the interface's
    // error, and BlueZ never asked.
    let denied = (
        Some("org.varlink.service.PermissionDenied".to_owned()),
        json!({}),
    );
    for (group, unplaced) in [
        (IN_ANOTHER, false),
        (IN_A_TERMINAL, false),
        (IN_ANOTHER, true),
    ] {
        let mut hosted = Hosted::placed(Pairing::Compare(1), geteuid().as_raw(), group);
        if unplaced {
            let own = hosted.directory.path().join("processes");
            std::fs::remove_dir_all(&own).expect("the processes' files removed");
        }
        let mut client = hosted.client();
        for (method, parameters) in [
            ("Pair", json!({ "device": HEADSET })),
            ("MakeVisible", json!({ "adapter": HCI0, "seconds": 60 })),
            (
                "Answer",
                json!({ "question": 1, "accept": true, "passkey": 1 }),
            ),
            ("Answer", json!({ "question": 1, "accept": false })),
        ] {
            let reply = hosted.ask(&mut client, method, parameters);
            assert_eq!(
                said(&reply),
                denied,
                "{method}, {group}, unplaced {unplaced}"
            );
        }
        for (method, parameters) in [
            ("SetPowered", json!({ "adapter": HCI0, "powered": true })),
            ("Hide", json!({ "adapter": HCI0 })),
        ] {
            let reply = hosted.ask(&mut client, method, parameters);
            assert_eq!(
                said(&reply),
                (None, json!({})),
                "{method}, unplaced {unplaced}"
            );
        }
        let calls = hosted.mock().calls();
        assert!(
            !calls.iter().any(|call| call == "org.bluez.Device1.Pair"
                || call == "org.bluez.AgentManager1.RegisterAgent"),
            "{calls:?}"
        );
        let notes = hosted.service.notes();
        assert_eq!(
            notes
                .iter()
                .any(|(priority, message, note)| *priority == Priority::Notice
                    && *message == &SETTINGSD_BLUETOOTH_CALLER_UNPLACED
                    && note
                        .starts_with("a caller's unit could not be read, and it may not pair: ")),
            unplaced,
            "{notes:?}"
        );
    }
}

#[test]
fn nothing_pairs_while_the_session_is_locked() {
    // Requirement (Q-594, decision 0226): nothing pairs while locked.
    // Technique: state transitions -- a pairing asked, then the lock; the
    // machine visible, then the lock; then every bonding call while
    // locked, and the unlock. Oracle: the question withdrawn and the
    // pairing ended as BlueZ says it, the machine hidden, the interface's
    // `Locked`, pairing possible again once unlocked, and each change of
    // the hold noted for the journal once.
    let held = [(
        Priority::Info,
        &SETTINGSD_BLUETOOTH_PAIRING_WITHHELD,
        "the session is held as locked: nothing pairs".to_owned(),
    )];
    let mut hosted = Hosted::of(Pairing::Compare(482_913));
    let (mut watcher, _) = watching(&mut hosted);
    let mut client = hosted.client();
    let paired = hosted.ask(&mut client, "Pair", json!({ "device": HEADSET }));
    assert_eq!(said(&paired), (None, json!({})));
    let asked = hosted.until(&mut watcher, |state| !state["question"].is_null());
    assert_eq!(hosted.locked(true), held);
    let ended = hosted.until(&mut watcher, |state| !state["outcome"].is_null());
    assert_eq!(ended["question"], Value::Null);
    assert_eq!(ended["outcome"]["kind"], "notPaired");
    assert_eq!(ended["outcome"]["device"], HEADSET);
    let late = hosted.ask(
        &mut client,
        "Answer",
        answer_to(&asked, true, Some(482_913)),
    );
    assert_eq!(said(&late), refused("Locked", json!({})));
    for (method, parameters) in [
        ("Pair", json!({ "device": HEADSET })),
        ("MakeVisible", json!({ "adapter": HCI0, "seconds": 60 })),
    ] {
        let reply = hosted.ask(&mut client, method, parameters);
        assert_eq!(said(&reply), refused("Locked", json!({})), "{method}");
    }
    // A no bonds nothing: it is answered as it would be unlocked.
    let no = hosted.ask(&mut client, "Answer", answer_to(&asked, false, None));
    assert_eq!(said(&no), refused("Unanswerable", json!({})));
    let powered = hosted.ask(
        &mut client,
        "SetPowered",
        json!({ "adapter": HCI0, "powered": true }),
    );
    assert_eq!(said(&powered), (None, json!({})));
    // Unlocked, the machine is made visible again at the person's word,
    // and the lock hides it.
    assert_eq!(
        hosted.locked(false),
        [(
            Priority::Info,
            &SETTINGSD_BLUETOOTH_PAIRING_ALLOWED,
            "the session is held as unlocked: pairing may be asked again".to_owned()
        )]
    );
    let visible = hosted.ask(
        &mut client,
        "MakeVisible",
        json!({ "adapter": HCI0, "seconds": 60 }),
    );
    assert_eq!(said(&visible), (None, json!({})));
    hosted.until(&mut watcher, |state| {
        state["adapters"][0]["visible"] == true
    });
    assert_eq!(hosted.locked(true), held);
    hosted.until(&mut watcher, |state| {
        state["adapters"][0]["visible"] == false
    });
    // Locked twice is locked once: nothing is withdrawn or noted again.
    let before = hosted.mock().calls().len();
    assert_eq!(hosted.locked(true), []);
    assert_eq!(hosted.mock().calls().len(), before);
}

#[test]
fn a_connection_that_sends_what_is_no_call_is_ended_and_said() {
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let mut replying = UnixStream::connect(&hosted.path).expect("a stream");
    replying
        .write_all(b"{\"parameters\":{}}\0")
        .expect("written");
    let mut long = UnixStream::connect(&hosted.path).expect("a stream");
    long.write_all(&vec![b' '; 5000]).expect("written");
    // Taken, read and ended.
    hosted.turn();
    hosted.held(0);
    let mut notes = hosted.service.notes();
    notes.sort_by(|one, other| one.2.cmp(&other.2));
    assert_eq!(
        notes,
        [
            (
                Priority::Notice,
                &SETTINGSD_BLUETOOTH_CONNECTION_ENDED,
                "a connection was ended: a message is longer than the 4096 bytes the connection takes".to_owned()
            ),
            (
                Priority::Notice,
                &SETTINGSD_BLUETOOTH_CONNECTION_ENDED,
                "a connection was ended: a reply came where calls are answered".to_owned()
            ),
        ]
    );
}

#[test]
fn a_connection_whose_socket_takes_nothing_more_is_ended_and_said() {
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let mut deaf = UnixStream::connect(&hosted.path).expect("a stream");
    let mut sent = call("Watch", json!({})).json();
    sent.push(0);
    deaf.write_all(&sent).expect("written");
    // It reads nothing more: the answer cannot be sent.
    deaf.shutdown(Shutdown::Read).expect("shut");
    hosted.turn();
    hosted.held(0);
    assert_eq!(
        hosted.service.notes(),
        [(
            Priority::Notice,
            &SETTINGSD_BLUETOOTH_CONNECTION_ENDED,
            "a connection was ended: the connection's socket failed: Broken pipe (os error 32)"
                .to_owned()
        )]
    );
}

#[test]
fn calls_past_a_round_s_share_wait_for_the_next_round_which_comes_at_once() {
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let mut sent = Vec::new();
    for _ in 0..=CALLS {
        sent.extend(call("Watch", json!({})).json());
        sent.push(0);
    }
    let mut stream = UnixStream::connect(&hosted.path).expect("a stream");
    stream.write_all(&sent).expect("written");
    // Taken and read whole, but one call waits.
    hosted.turn();
    assert!(hosted.service.ready(&hosted.bluetooth));
    hosted.turn();
    assert!(!hosted.service.ready(&hosted.bluetooth));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn calls_are_answered_in_a_round_whose_client_failed() {
    let bus = started();
    let bluetooth = Bluetooth::open(bus.address())
        .unwrap_or_else(|error| panic!("the client: {}", atomos_error::said(&error)));
    let directory = tempfile::Builder::new()
        .prefix("atomos-bluetooth-service-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let held = std::fs::File::open(directory.path()).expect("the directory");
    let path = PathBuf::from(format!("/proc/self/fd/{}/bluetooth", held.as_raw_fd()));
    let service = Service::listening(
        UnixListener::bind(&path).expect("the socket"),
        askers(directory.path(), geteuid().as_raw(), IN_SETTINGS),
        "atomos-settingsd",
    )
    .expect("the service");
    let mut hosted = Hosted {
        service,
        bluetooth,
        mock: None,
        bus,
        path,
        _held: held,
        directory,
    };
    // What the bus said the client as it connected, followed first.
    while hosted.bluetooth.pending() {
        hosted
            .service
            .round(&mut hosted.bluetooth)
            .expect("a round");
    }
    // BlueZ comes, and what it holds cannot be read.
    let mock = Mock::start(&hosted.bus, Pairing::Compare(1));
    mock.control("Refuse", vec![DbusValue::from("Objects")]);
    hosted.mock = Some(mock);
    // The bus's word of it has come; a call comes beside it, and the one
    // round that reads both fails reading what BlueZ holds, and answers
    // the call.
    let patience = Timespec {
        tv_sec: i64::try_from(PATIENCE.as_secs()).expect("seconds"),
        tv_nsec: 0,
    };
    let mut came = [PollFd::new(&hosted.bluetooth, PollFlags::IN)];
    assert_eq!(poll(&mut came, Some(&patience)).expect("poll"), 1);
    let mut client = hosted.client();
    client
        .send(&call("Watch", json!({})), Vec::new(), PATIENCE)
        .expect("sent");
    assert!(hosted.service.round(&mut hosted.bluetooth).is_err());
    let answered = client.receive(PATIENCE).expect("answered all the same");
    assert_eq!(answered.reply.error, None);
}

/// Set in the test binary run again by
/// [`a_connection_that_cannot_be_taken_is_said`], which lowers its own
/// descriptor limit.
const CHILD: &str = "ATOMOS_BLUETOOTH_SERVICE_TEST_CHILD";

#[test]
fn a_connection_that_cannot_be_taken_is_said() {
    if std::env::var_os(CHILD).is_none() {
        let output = Run::new(std::env::current_exe().expect("the test binary"))
            .args([
                "--exact",
                "a_connection_that_cannot_be_taken_is_said",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .timeout(Timeout::Answer)
            .stderr_to_stdout()
            .output()
            .expect("the test again");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        return;
    }
    let mut hosted = Hosted::of(Pairing::Compare(1));
    let _stream = UnixStream::connect(&hosted.path).expect("a stream");
    let before = getrlimit(Resource::Nofile).expect("the limit");
    // No descriptor past the standard three.
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(3),
            maximum: before.maximum,
        },
    )
    .expect("lowered");
    hosted
        .service
        .round(&mut hosted.bluetooth)
        .expect("a round");
    setrlimit(Resource::Nofile, before).expect("restored");
    assert_eq!(
        hosted.service.notes(),
        [(
            Priority::Error,
            &SETTINGSD_BLUETOOTH_CONNECTION_NOT_TAKEN,
            "a connection could not be taken: Too many open files (os error 24)".to_owned()
        )]
    );
    hosted.held(1);
}
