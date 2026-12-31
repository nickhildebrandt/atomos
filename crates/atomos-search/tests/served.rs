// SPDX-License-Identifier: Apache-2.0

//! The person's search service as the shell meets it (decision 0205,
//! decision 0262, roadmap M22.48): the provider served on a session bus
//! of the test's own -- atomos's own broker, as the images run it -- asked
//! by a connection of the test's own as the shell asks, each method of
//! `de.ts13.atomos.DesktopShell.SearchProvider1` answered from an index of a home of
//! the test's own; a result opened and the search launched by asking
//! Files, which a connection of the test's own stands in for; and the
//! index followed by the person's own marks and kept at the session's
//! end.

mod common;

use std::fs;
use std::os::fd::AsFd as _;
use std::path::Path;
use std::sync::mpsc;
use std::sync::{Arc, RwLock};

use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::specified::{INTROSPECTABLE, PEER};
use atomos_dbus::value::Value;
use atomos_journal::Priority;
use atomos_namespace::ReverseDomainName;
use atomos_search::follower::{self, CatchingUp, Source};
use atomos_search::home::Home;
use atomos_search::index::{Index, OwnGroup};
use atomos_search::names::Names;
use atomos_search::{serving, store};
use atomos_search_interface::{CATCH_UP, FILES, INDEX, NAME, PATH, TERMS};
use atomos_testkit::bus::Bus;
use atomos_testkit::timeout::Timeout;

use common::{opened, strings};

/// A home of the test's own: a folder of music with a name the folding
/// changes, a file at its top and a hidden one.
fn home() -> tempfile::TempDir {
    let home = tempfile::tempdir().expect("a home");
    fs::create_dir(home.path().join("Music")).expect("made");
    fs::write(home.path().join("Music/Caf\u{e9} del mar.flac"), b"").expect("written");
    fs::write(home.path().join("cafe.txt"), b"").expect("written");
    home
}

/// The home at `path` walked into an index.
fn walked(path: &Path) -> Arc<RwLock<Index>> {
    let mut index = Index::new(Home::new(opened(path)), Names::new(), 2);
    index.rescan();
    Arc::new(RwLock::new(index))
}

/// The provider served on `bus` from `index` of `home` on a thread, until
/// the stop handed back is written; the thread's end. No follower runs:
/// a call to catch up waits for ever.
fn served(
    bus: &Bus,
    index: &Arc<RwLock<Index>>,
    home: &Path,
) -> (
    std::os::fd::OwnedFd,
    std::thread::JoinHandle<Result<(), serving::Error>>,
) {
    let mut connection = bus.connect();
    serving::named(&mut connection).expect("the name taken");
    let stop = serving::stop().expect("a stop");
    let theirs = stop.try_clone().expect("cloned");
    let (index, home) = (Arc::clone(index), home.to_path_buf());
    let serving = std::thread::spawn(move || {
        let catching_up = CatchingUp::new().expect("the descriptors of catching up");
        serving::serve(
            &mut connection,
            &index,
            &home,
            &catching_up,
            &[theirs.as_fd()],
        )
    });
    (stop, serving)
}

/// The interface the shell asks: its search's, atomos's own (decision
/// 0262's amendment below point 3, proposed, awaits the owner, Q-736).
const SEARCH_PROVIDER: ReverseDomainName =
    atomos_namespace::name!("DesktopShell", "SearchProvider1");

/// A call of the provider's `member` with `body`.
fn asked(member: &str, body: Vec<Value>) -> Message {
    Message::method_call(PATH, member)
        .and_then(|call| call.with_interface(SEARCH_PROVIDER))
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// The next message of `kind` that comes to `connection`: what the bus
/// says to every connection (`NameAcquired`) passed over.
fn next_of(connection: &mut atomos_dbus::connection::Connection, kind: Kind) -> Message {
    loop {
        let message = connection
            .receive(Timeout::Answer.duration())
            .expect("received")
            .expect("a message");
        if message.kind() == kind {
            return message;
        }
    }
}

/// The texts of an answer's first value, an `as`.
fn texts(answer: &Message) -> Vec<String> {
    answer.body().expect("a body")[0]
        .array()
        .expect("an array")
        .items()
        .iter()
        .map(|item| item.string().expect("a text").to_owned())
        .collect()
}

/// The URI of `path` beneath `home`, as the provider writes it.
fn uri(home: &Path, path: &str) -> String {
    format!("file://{}/{path}", home.display())
}

/// Requirement: each method of `de.ts13.atomos.DesktopShell.SearchProvider1` is
/// answered on the session bus from the index (decision 0262: GNOME's
/// semantics kept; decision 0205, point 8; roadmap M22.48). Technique:
/// equivalence partitioning -- one call of each method, a narrower query,
/// a query with no word. Oracle: decision 0205's provider semantics -- a
/// result is its file's URI, best first, the narrower query searched
/// again; a meta its name, its folder as `~/...` and its kind's icon.
#[test]
fn every_method_of_the_provider_is_answered_on_the_bus_from_the_index() {
    let home = home();
    let index = walked(home.path());
    let bus = Bus::start("search-served");
    let (stop, serving) = served(&bus, &index, home.path());
    let mut shell = bus.connect();

    let found = shell
        .call(
            &asked("GetInitialResultSet", vec![strings(&["CAFE"])]),
            Timeout::Answer.duration(),
        )
        .expect("answered");
    let both = vec![
        uri(home.path(), "cafe.txt"),
        uri(home.path(), "Music/Caf%C3%A9%20del%20mar.flac"),
    ];
    assert_eq!(texts(&found), both);
    let narrower = shell
        .call(
            &asked(
                "GetSubsearchResultSet",
                vec![
                    strings(&both.iter().map(String::as_str).collect::<Vec<_>>()),
                    strings(&["caf", "mar"]),
                ],
            ),
            Timeout::Answer.duration(),
        )
        .expect("answered");
    assert_eq!(texts(&narrower), both[1..]);
    // Words past the eighth are left out, as the pattern leaves them: the
    // query is answered, not refused.
    let wordy = shell
        .call(
            &asked(
                "GetInitialResultSet",
                vec![strings(&[
                    "caf", "del", "mar", "flac", "ca", "de", "ma", "fl", "nowhere",
                ])],
            ),
            Timeout::Answer.duration(),
        )
        .expect("answered");
    assert_eq!(texts(&wordy), both[1..]);
    let nothing = shell
        .call(
            &asked("GetInitialResultSet", vec![strings(&[])]),
            Timeout::Answer.duration(),
        )
        .expect("answered");
    assert_eq!(texts(&nothing), [] as [String; 0]);

    let music = uri(home.path(), "Music");
    let described = shell
        .call(
            &asked(
                "GetResultMetas",
                vec![strings(&[&both[1], &music, "file:///elsewhere"])],
            ),
            Timeout::Answer.duration(),
        )
        .expect("answered");
    assert_eq!(described.signature().to_string(), "aa{sv}");
    let metas: Vec<Vec<(String, String)>> = described.body().expect("a body")[0]
        .array()
        .expect("an array")
        .items()
        .iter()
        .map(|meta| {
            meta.array()
                .expect("a dictionary")
                .items()
                .iter()
                .map(|entry| {
                    let (key, value) = entry.pair().expect("an entry");
                    let text = value.variant().and_then(Value::string).expect("a text");
                    (key.string().expect("a key").to_owned(), text.to_owned())
                })
                .collect()
        })
        .collect();
    let entry = |key: &str, value: &str| (key.to_owned(), value.to_owned());
    assert_eq!(
        metas,
        [
            vec![
                entry("id", &both[1]),
                entry("name", "Caf\u{e9} del mar.flac"),
                entry("description", "~/Music"),
                entry("gicon", "text-x-generic"),
            ],
            vec![
                entry("id", &music),
                entry("name", "Music"),
                entry("description", "~"),
                entry("gicon", "folder"),
            ],
        ],
        "an identifier the provider did not give is passed over"
    );

    serving::stopped(&stop).expect("stopped");
    serving.join().expect("served").expect("ended as asked");
}

/// What Files was asked: the action, its parameter, and the platform
/// data's strings by their keys.
type AskedOfFiles = (String, Value, Vec<(String, String)>);

/// The strings of a platform data's `a{sv}`, by their keys, in order.
fn texts_of(platform: &Value) -> Vec<(String, String)> {
    platform
        .array()
        .expect("platform data")
        .items()
        .iter()
        .map(|entry| {
            let Value::DictEntry(entry) = entry else {
                panic!("no entry: {entry:?}")
            };
            let (key, value) = &**entry;
            (
                key.string().expect("a key").to_owned(),
                value
                    .variant()
                    .and_then(Value::string)
                    .expect("a text")
                    .to_owned(),
            )
        })
        .collect()
}

/// Requirement: a result is opened, and the search launched, by Files --
/// the provider links no GLib (decision 0238: an app asked through
/// `org.freedesktop.Application`; roadmap M22.48) -- and an identifier the
/// provider did not give opens nothing. Technique: partitions -- a
/// result, an identifier of another home, the launch. Oracle: Files is
/// asked `ActivateAction("open-file", [(<uri>, <token>)], {})` and
/// `ActivateAction("search", [<terms>], {activation-token: <token>, ..})`
/// without waiting for an answer, the token of the person's act the shell
/// handed going on whole (the rulebook's R22.88); the foreign identifier
/// is refused as `InvalidArgs`.
#[test]
fn a_result_is_opened_and_the_search_launched_by_files() {
    let home = home();
    let index = walked(home.path());
    let bus = Bus::start("search-opened");
    let (stop, serving) = served(&bus, &index, home.path());
    let mut files = bus.connect();
    assert_eq!(
        files
            .request_name(FILES, 4, Timeout::Answer.duration())
            .expect("named"),
        1,
        "Files' name"
    );
    let mut shell = bus.connect();
    let result = uri(home.path(), "cafe.txt");
    let opened = shell
        .call(
            &asked(
                "ActivateResult",
                vec![result.as_str().into(), strings(&["cafe"]), "token-1".into()],
            ),
            Timeout::Answer.duration(),
        )
        .expect("answered");
    assert_eq!(opened.kind(), Kind::MethodReturn);
    let refused = shell
        .call(
            &asked(
                "ActivateResult",
                vec![
                    "file:///home/somebody/x".into(),
                    strings(&[]),
                    "token-2".into(),
                ],
            ),
            Timeout::Answer.duration(),
        )
        .expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("org.freedesktop.DBus.Error.InvalidArgs"),
        "{said}"
    );
    shell
        .call(
            &asked(
                "LaunchSearch",
                vec![strings(&["caf", "mar"]), "token-3".into()],
            ),
            Timeout::Answer.duration(),
        )
        .expect("answered");
    let asked_of_files: Vec<AskedOfFiles> = (0..2)
        .map(|_| {
            let call = next_of(&mut files, Kind::MethodCall);
            assert_eq!(
                call.interface().map(ToString::to_string).as_deref(),
                Some("org.freedesktop.Application")
            );
            assert_eq!(
                call.member().map(ToString::to_string).as_deref(),
                Some("ActivateAction")
            );
            let body = call.body().expect("a body");
            let action = body[0].string().expect("an action").to_owned();
            let parameter = body[1].array().expect("parameters").items()[0]
                .variant()
                .expect("a parameter")
                .clone();
            (action, parameter, texts_of(&body[2]))
        })
        .collect();
    assert_eq!(
        asked_of_files,
        [
            (
                "open-file".to_owned(),
                Value::Struct(vec![result.as_str().into(), "token-1".into()]),
                Vec::new()
            ),
            (
                "search".to_owned(),
                Value::from("caf mar"),
                vec![
                    ("activation-token".to_owned(), "token-3".to_owned()),
                    ("desktop-startup-id".to_owned(), "token-3".to_owned()),
                ]
            ),
        ],
        "the foreign identifier asked nothing of Files"
    );
    serving::stopped(&stop).expect("stopped");
    serving.join().expect("served").expect("ended as asked");
}

/// Requirement: the object answers what every D-Bus object answers and
/// refuses what it is not (D-Bus Specification, standard interfaces and
/// errors; roadmap M22.48). Technique: partitions of path, interface and
/// method, and calls that ask for no answer. Oracle: `Introspect` names
/// the interface, `Ping` returns, the standard errors `UnknownObject`,
/// `UnknownInterface`, `UnknownMethod`, `InvalidArgs` and
/// `LimitsExceeded` name what is wrong, and a call flagged
/// `NO_REPLY_EXPECTED` is answered by nothing.
#[test]
fn the_object_answers_the_standard_interfaces_and_refuses_what_it_is_not() {
    let home = home();
    let index = walked(home.path());
    let bus = Bus::start("search-object");
    let (stop, serving) = served(&bus, &index, home.path());
    let mut shell = bus.connect();
    let standard = |interface: ReverseDomainName, member: &str| {
        Message::method_call(PATH, member)
            .and_then(|call| call.with_interface(interface))
            .and_then(|call| call.with_destination(NAME.word()))
            .expect("a call")
    };
    let described = shell
        .call(
            &standard(INTROSPECTABLE, "Introspect"),
            Timeout::Answer.duration(),
        )
        .expect("answered");
    assert!(
        described.body().expect("a body")[0]
            .string()
            .is_some_and(|xml| xml.contains("de.ts13.atomos.DesktopShell.SearchProvider1"))
    );
    shell
        .call(&standard(PEER, "Ping"), Timeout::Answer.duration())
        .expect("answered");
    // Ping is the connection's, answered at every path.
    let pinged = Message::method_call("/elsewhere", "Ping")
        .and_then(|call| call.with_destination(NAME.word()))
        .expect("a call");
    shell
        .call(&pinged, Timeout::Answer.duration())
        .expect("answered");
    let elsewhere = Message::method_call("/elsewhere", "Introspect")
        .and_then(|call| call.with_destination(NAME.word()))
        .expect("a call");
    let many: Vec<&str> = vec!["a"; TERMS + 1];
    for (call, named) in [
        (elsewhere, "UnknownObject"),
        (
            standard(atomos_namespace::name!("Other"), "Ping"),
            "UnknownInterface",
        ),
        (standard(PEER, "Quit"), "UnknownMethod"),
        (asked("Quit", Vec::new()), "UnknownMethod"),
        (
            asked("GetInitialResultSet", vec!["a".into()]),
            "InvalidArgs",
        ),
        (
            asked("GetInitialResultSet", vec![strings(&many)]),
            "LimitsExceeded",
        ),
    ] {
        let said = atomos_error::said(
            &shell
                .call(&call, Timeout::Answer.duration())
                .expect_err("refused"),
        );
        assert!(said.contains(named), "{named}: {said}");
    }
    // Calls that ask for no answer are given none: the next answer that
    // comes is the call's after them.
    for quiet in [
        standard(PEER, "Ping"),
        asked("GetInitialResultSet", vec![strings(&["cafe"])]),
        asked("GetInitialResultSet", vec!["a".into()]),
        asked(
            "ActivateResult",
            vec!["file:///elsewhere".into(), strings(&[]), "".into()],
        ),
        asked("LaunchSearch", vec![strings(&["x"]), "".into()]),
    ] {
        shell
            .send(
                &quiet.with_flags(Flags::NO_REPLY_EXPECTED),
                Timeout::Answer.duration(),
            )
            .expect("sent");
    }
    let last = shell
        .send(&standard(PEER, "Ping"), Timeout::Answer.duration())
        .expect("sent");
    let answer = next_of(&mut shell, Kind::MethodReturn);
    assert_eq!(answer.reply_serial(), Some(last));
    serving::stopped(&stop).expect("stopped");
    serving.join().expect("served").expect("ended as asked");
}

/// The answers to the calls `serials` of `shell`, in the calls' order.
fn answers_to(
    shell: &mut atomos_dbus::connection::Connection,
    serials: &[std::num::NonZeroU32],
) -> Vec<Message> {
    let mut answers: Vec<(usize, Message)> = Vec::new();
    while answers.len() < serials.len() {
        let answer = loop {
            let message = shell
                .receive(Timeout::Answer.duration())
                .expect("received")
                .expect("a message");
            if matches!(message.kind(), Kind::MethodReturn | Kind::Error) {
                break message;
            }
        };
        let place = serials
            .iter()
            .position(|serial| Some(*serial) == answer.reply_serial())
            .expect("an answer to a call sent");
        answers.push((place, answer));
    }
    answers.sort_by_key(|(place, _)| *place);
    answers.into_iter().map(|(_, answer)| answer).collect()
}

/// Requirement: a query typed over is given up and the last one answered
/// whole (roadmap M22.48: generations and cancellation of a stale query;
/// decision 0262, point 6). Technique: state transition -- queries of one
/// sender sent back to back, as the shell sends one a keystroke, while the
/// index is held, so that each is handed to the searcher before any is
/// searched; a `Ping` after them, answered by the thread that hands them
/// over, says when. Oracle: every query but the last is answered empty,
/// given up, and the last with the full result set.
#[test]
fn queries_typed_over_are_given_up_and_the_last_one_answered_whole() {
    let home = home();
    let index = walked(home.path());
    let bus = Bus::start("search-stale");
    let (stop, serving) = served(&bus, &index, home.path());
    let mut shell = bus.connect();
    let held = index.write().expect("held");
    let typed = ["c", "ca", "caf", "cafe"];
    let serials: Vec<std::num::NonZeroU32> = typed
        .iter()
        .map(|text| {
            shell
                .send(
                    &asked("GetInitialResultSet", vec![strings(&[text])]),
                    Timeout::Answer.duration(),
                )
                .expect("sent")
        })
        .collect();
    let pinged = Message::method_call(PATH, "Ping")
        .and_then(|call| call.with_destination(NAME.word()))
        .expect("a call");
    shell
        .call(&pinged, Timeout::Answer.duration())
        .expect("answered");
    drop(held);
    let answers: Vec<Vec<String>> = answers_to(&mut shell, &serials).iter().map(texts).collect();
    let whole = vec![
        uri(home.path(), "cafe.txt"),
        uri(home.path(), "Music/Caf%C3%A9%20del%20mar.flac"),
    ];
    assert_eq!(answers, [vec![], vec![], vec![], whole]);
    serving::stopped(&stop).expect("stopped");
    serving.join().expect("served").expect("ended as asked");
}

/// Requirement: what callers make the service hold is bounded (roadmap
/// M22.48): at most `serving::SEARCHES` searches wait for their answers,
/// and a query past them is refused at once, not queued. Technique:
/// boundary value -- the bound's searches and one more, sent while the
/// index is held. Oracle: the one more refused with `LimitsExceeded`,
/// the bound's answered once the index is let go. The searches are of
/// results' metas, which every one reads the index for: a result set
/// typed over is answered without the index, so that the searcher, where
/// it took the queries only after several came, would answer the stale
/// ones at once and the bound be met by none.
#[test]
fn queries_past_the_searches_that_wait_are_refused() {
    let home = home();
    let index = walked(home.path());
    let bus = Bus::start("search-bound");
    let (stop, serving) = served(&bus, &index, home.path());
    let mut shell = bus.connect();
    let held = index.write().expect("held");
    let described = uri(home.path(), "cafe.txt");
    let serials: Vec<std::num::NonZeroU32> = (0..=serving::SEARCHES)
        .map(|_| {
            shell
                .send(
                    &asked("GetResultMetas", vec![strings(&[&described])]),
                    Timeout::Answer.duration(),
                )
                .expect("sent")
        })
        .collect();
    let refused = next_of(&mut shell, Kind::Error);
    assert_eq!(refused.reply_serial(), serials.last().copied());
    assert_eq!(
        refused.error_name().map(ToString::to_string).as_deref(),
        Some("org.freedesktop.DBus.Error.LimitsExceeded")
    );
    drop(held);
    let answers = answers_to(&mut shell, &serials[..serving::SEARCHES]);
    assert!(
        answers
            .iter()
            .all(|answer| answer.kind() == Kind::MethodReturn)
    );
    let last = &answers[serving::SEARCHES - 1];
    assert_eq!(last.signature().to_string(), "aa{sv}");
    assert_eq!(
        last.body().expect("a body")[0]
            .array()
            .map(|metas| metas.items().len()),
        Some(1)
    );
    serving::stopped(&stop).expect("stopped");
    serving.join().expect("served").expect("ended as asked");
}

/// Requirement: a home that is no home dataset is followed by the
/// service's own marks, and the index is kept at the session's end with
/// what changed until then (decision 0205, points 5 to 7; roadmap M22.48).
/// Technique: state transition -- walked, a file made, a directory made
/// and a file in it, one removed, then the end. Oracle: the file kept
/// holds exactly the home's names as the file system has them at the end.
#[test]
fn a_home_followed_by_its_own_marks_is_kept_with_what_changed_until_the_end() {
    let home = home();
    let root = home.path();
    let group = OwnGroup::new().expect("a group of the test's own");
    let index = RwLock::new(Index::new(
        Home::with_own_marks(opened(root), group.group()),
        Names::new(),
        2,
    ));
    let kept_in = tempfile::tempdir().expect("a cache");
    let kept = kept_in.path().join("atomos/search/names");
    let stop = serving::stop().expect("a stop");
    let (said, heard) = mpsc::channel::<(Priority, String)>();
    let said = std::sync::Mutex::new(said);
    let say = move |priority: Priority,
                    message: &'static atomos_catalogue::Entry,
                    text: &str,
                    _: &[atomos_journal::field::Field]| {
        let _ = said
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .send((priority, format!("[{}] {text}", message.id)));
    };
    std::thread::scope(|scope| {
        let following = scope.spawn(|| {
            follower::follow(
                &index,
                Some(Source::Own(group)),
                stop.as_fd(),
                &CatchingUp::new().expect("the descriptors of catching up"),
                &kept,
                follower::KEPT_AFTER,
                &say,
            )
        });
        let (_, walked) = heard
            .recv_timeout(Timeout::Answer.duration())
            .expect("the walk said");
        assert!(
            walked.starts_with("[search-home-walked] walked: 3 names"),
            "{walked}"
        );
        fs::write(root.join("made.txt"), b"").expect("made");
        fs::create_dir(root.join("new")).expect("made");
        fs::write(root.join("new/inner.txt"), b"").expect("made");
        fs::remove_file(root.join("cafe.txt")).expect("removed");
        serving::stopped(&stop).expect("stopped");
        following.join().expect("followed").expect("ended as asked");
    });
    let names = store::read(&fs::read(&kept).expect("kept")).expect("an index");
    let mut paths: Vec<String> = names
        .in_order()
        .map(|node| String::from_utf8_lossy(&names.path(node)).into_owned())
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        [
            "Music",
            "Music/Caf\u{e9} del mar.flac",
            "made.txt",
            "new",
            "new/inner.txt"
        ]
    );
    assert_eq!(
        index.read().expect("read").home().unmarked(),
        0,
        "every directory marked"
    );
}

/// A call of the service's own `member` with `body`, of its interface
/// where `interface` says so.
fn of_the_index(member: &str, interface: bool, body: Vec<Value>) -> Message {
    let call = Message::method_call(PATH, member).expect("a call");
    let call = if interface {
        call.with_interface(ReverseDomainName::atomos(INDEX))
            .expect("an interface")
    } else {
        call
    };
    call.with_destination(NAME.word())
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// Verifies: R21.6. Technique: scenario. Oracle: specification.
///
/// A file made in a home followed by the service's own marks is found by
/// one search once a call to catch up is answered -- the caller waits on
/// that answer, never on a search asked again (decision 0205, points 6
/// and 8) -- with the interface named and without, as D-Bus lets a caller
/// leave it out; the provider and the follower run as the program runs
/// them, sharing what it catches up by.
#[test]
fn a_file_made_is_found_by_one_search_once_the_index_caught_up() {
    let home = home();
    let root = home.path();
    let group = OwnGroup::new().expect("a group of the test's own");
    let index = Arc::new(RwLock::new(Index::new(
        Home::with_own_marks(opened(root), group.group()),
        Names::new(),
        2,
    )));
    let kept_in = tempfile::tempdir().expect("a cache");
    let kept = kept_in.path().join("names");
    let bus = Bus::start("search-caught-up");
    let mut connection = bus.connect();
    serving::named(&mut connection).expect("the name taken");
    let (stop, ended) = (
        serving::stop().expect("a stop"),
        serving::stop().expect("a stop"),
    );
    let catching_up = CatchingUp::new().expect("the descriptors of catching up");
    let say = |_: Priority,
               _: &'static atomos_catalogue::Entry,
               _: &str,
               _: &[atomos_journal::field::Field]| {};
    std::thread::scope(|scope| {
        let following = scope.spawn(|| {
            follower::follow(
                &index,
                Some(Source::Own(group)),
                stop.as_fd(),
                &catching_up,
                &kept,
                follower::KEPT_AFTER,
                &say,
            )
        });
        let serving = scope.spawn(|| {
            serving::serve(
                &mut connection,
                &index,
                root,
                &catching_up,
                &[ended.as_fd()],
            )
        });
        let mut shell = bus.connect();
        for (made, interface) in [("first-made.txt", true), ("second-made.txt", false)] {
            fs::write(root.join(made), b"").expect("made");
            let caught = shell
                .call(
                    &of_the_index(CATCH_UP, interface, Vec::new()),
                    Timeout::Answer.duration(),
                )
                .expect("caught up");
            assert_eq!(caught.signature().to_string(), "", "nothing answered");
            let found = shell
                .call(
                    &asked("GetInitialResultSet", vec![strings(&[made])]),
                    Timeout::Answer.duration(),
                )
                .expect("answered");
            assert_eq!(texts(&found), [uri(root, made)]);
        }
        serving::stopped(&ended).expect("stopped");
        serving.join().expect("served").expect("ended as asked");
        serving::stopped(&stop).expect("stopped");
        following.join().expect("followed").expect("ended as asked");
    });
}

/// Verifies: R18.2. Technique: boundary-value. Oracle: specification.
///
/// What callers make the service hold is bounded, and its own interface
/// read strictly (decision 0262, point 7): at most `serving::CATCHING_UP`
/// calls to catch up wait for the follower, and one more is refused at
/// once; a call with arguments, and a method the interface has not, are
/// refused with the standard errors; a call that asks for no answer is
/// given none, and waits for nothing; and `Introspect` names the
/// interface.
#[test]
fn calls_to_catch_up_past_the_bound_or_of_another_shape_are_refused() {
    let home = home();
    let index = walked(home.path());
    let bus = Bus::start("search-catching-up");
    let (stop, serving) = served(&bus, &index, home.path());
    let mut shell = bus.connect();
    let described = shell
        .call(
            &Message::method_call(PATH, "Introspect")
                .and_then(|call| call.with_interface(INTROSPECTABLE))
                .and_then(|call| call.with_destination(NAME.word()))
                .expect("a call"),
            Timeout::Answer.duration(),
        )
        .expect("answered");
    assert!(
        described.body().expect("a body")[0]
            .string()
            .is_some_and(|xml| xml.contains(&format!("<interface name=\"{INDEX}\">")))
    );
    for (call, named) in [
        (
            of_the_index(CATCH_UP, true, vec![strings(&["a"])]),
            "InvalidArgs",
        ),
        (of_the_index("Forget", true, Vec::new()), "UnknownMethod"),
    ] {
        let said = atomos_error::said(
            &shell
                .call(&call, Timeout::Answer.duration())
                .expect_err("refused"),
        );
        assert!(said.contains(named), "{named}: {said}");
    }
    // Quiet, it is no call that waits: the bound's calls are all made after
    // it, and the next answer that comes is the one past the bound's.
    shell
        .send(
            &of_the_index(CATCH_UP, true, Vec::new()).with_flags(Flags::NO_REPLY_EXPECTED),
            Timeout::Answer.duration(),
        )
        .expect("sent");
    let serials: Vec<std::num::NonZeroU32> = (0..=serving::CATCHING_UP)
        .map(|_| {
            shell
                .send(
                    &of_the_index(CATCH_UP, true, Vec::new()),
                    Timeout::Answer.duration(),
                )
                .expect("sent")
        })
        .collect();
    let refused = next_of(&mut shell, Kind::Error);
    assert_eq!(refused.reply_serial(), serials.last().copied());
    assert_eq!(
        refused.error_name().map(ToString::to_string).as_deref(),
        Some("org.freedesktop.DBus.Error.LimitsExceeded")
    );
    serving::stopped(&stop).expect("stopped");
    serving.join().expect("served").expect("ended as asked");
}
