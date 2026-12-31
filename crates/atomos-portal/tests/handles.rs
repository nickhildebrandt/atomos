// SPDX-License-Identifier: Apache-2.0

//! The request and session objects (the XDG Desktop Portal specification's
//! `Request` and `Session`) on a bus of the test's own, atomos's broker,
//! through a portal that asks as every asking portal does
//! (`common::asking`): a request at the path its caller's token names,
//! answered to its caller alone, closed by its caller alone; a session held
//! by its connection told as its app; both ended when their caller leaves
//! the bus, and by no forged word of it.

mod common;

use atomos_dbus::connection::Connection;
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::owner;
use atomos_dbus::specified::{
    ACCESS_DENIED, BUS, BUS_PATH, INTROSPECTABLE, INVALID_ARGS, PROPERTIES, UNKNOWN_OBJECT,
};
use atomos_dbus::value::{Array, Value};
use atomos_portal::call::EXISTS;
use atomos_portal::caller::{App, Caller};
use atomos_portal::handle::{self, Ended, Objects, TOKEN_LENGTH};
use atomos_portal::request::Response;
use atomos_portal::{request, session};
use atomos_testkit::timeout::Timeout;

use common::asking::{ASKING, Telling, ask, asking, call_at, handle_of, options, path_of};
use common::bus::{Bus, PATIENCE, refusal};
use common::portal::{HOST, directory, running_in};

/// A portal that asks, on a bus of the test's own, its callers the host:
/// the bus, the home the callers' placement is written in, and the
/// portal's thread.
fn started() -> (Bus, tempfile::TempDir, std::thread::JoinHandle<()>) {
    let bus = Bus::start("handles");
    let home = directory();
    let telling = Telling {
        uid: atomos_syscall::process::getuid().as_raw(),
        processes: running_in(home.path(), HOST),
    };
    let portal = asking(&bus, telling);
    (bus, home, portal)
}

/// The bus stopped, and the portal's end waited for.
fn stopped(mut bus: Bus, portal: std::thread::JoinHandle<()>) {
    bus.stop();
    portal.join().expect("the portal ended");
}

/// The values of the answer to `call`.
fn values_of(connection: &mut Connection, call: &Message) -> Vec<Value> {
    let answer = connection
        .call(call, PATIENCE)
        .unwrap_or_else(|error| panic!("answered: {}", atomos_error::said(&error)));
    answer.body().expect("a body").to_vec()
}

/// The next message `connection` receives, within [`Timeout::Answer`].
fn received(connection: &mut Connection) -> Message {
    connection
        .receive(Timeout::Answer.duration())
        .expect("received")
        .expect("a message in time")
}

/// The next message `connection` receives from another connection than
/// the bus: the bus tells each connection the name it acquired, at its
/// start.
fn next(connection: &mut Connection) -> Message {
    loop {
        let message = received(connection);
        if message
            .sender()
            .is_none_or(|sender| **sender != *BUS.word())
        {
            return message;
        }
    }
}

/// The rule for the signal `member` of `interface` from the object at
/// `path`, from anybody.
fn signals(interface: &str, member: &str, path: &str) -> MatchRule {
    MatchRule::new()
        .kind(Kind::Signal)
        .interface(interface)
        .and_then(|rule| rule.member(member))
        .and_then(|rule| rule.path(path))
        .expect("a rule")
}

/// The rule for the test portal's mark.
fn marks() -> MatchRule {
    signals(ASKING.word(), "Marked", atomos_portal::call::PATH)
}

/// The member of `message`.
fn member(message: &Message) -> String {
    message
        .member()
        .map_or_else(String::new, ToString::to_string)
}

/// The texts of the one array `values` holds.
fn texts(values: &[Value]) -> Vec<String> {
    match values {
        [Value::Array(items)] => items
            .items()
            .iter()
            .filter_map(Value::string)
            .map(str::to_owned)
            .collect(),
        other => panic!("texts, not {other:?}"),
    }
}

/// What the portal says ended by a caller's `Close` or departure since it
/// was last asked.
fn ended_by_callers(person: &mut Connection) -> Vec<String> {
    texts(&values_of(person, &ask("Ended", Vec::new())))
}

/// `connection`, which followed departures, waits for the bus to say that
/// `name` left: the portal, which follows them too, was told before.
fn departure_of(connection: &mut Connection, name: &str) {
    while owner::left(&received(connection))
        .as_ref()
        .map(AsRef::as_ref)
        != Some(name)
    {}
}

#[test]
fn a_request_s_response_reaches_its_caller_alone_at_the_path_its_token_named() {
    let (bus, _home, portal) = started();
    let mut caller = bus.connect();
    let mut stranger = bus.connect();
    let mut person = bus.connect();
    // The caller follows its handle's Response before it asks, as the
    // specification says: the path its own unique name and token make.
    let handle = handle_of(request::ROOT, caller.unique_name().as_ref(), "gtk1");
    let responses = signals(request::INTERFACE.word(), "Response", &handle);
    caller.add_match(&responses, PATIENCE).expect("followed");
    // Another connection follows the same path, and the mark.
    stranger.add_match(&responses, PATIENCE).expect("followed");
    stranger.add_match(&marks(), PATIENCE).expect("followed");
    let path = path_of(
        &mut caller,
        &ask(
            "Ask",
            vec![
                "pick".into(),
                options(vec![(request::TOKEN, "gtk1".into())]),
            ],
        ),
    );
    assert_eq!(&*path, handle);
    // The person answers; then the portal marks.
    assert_eq!(
        values_of(
            &mut person,
            &ask(
                "Answer",
                vec![Value::ObjectPath(path.clone()), 0_u32.into()]
            )
        ),
        [Value::Boolean(true)]
    );
    values_of(&mut person, &ask("Mark", Vec::new()));
    let response = next(&mut caller);
    assert_eq!(member(&response), "Response");
    assert_eq!(
        response.path().map(ToString::to_string),
        Some(handle.clone())
    );
    let body = response.body().expect("a body");
    assert_eq!(body[0], Value::Uint32(0));
    let Value::Array(results) = &body[1] else {
        panic!("results, not {body:?}")
    };
    assert_eq!(
        results.entry("answered"),
        Some(&Value::Variant(Box::new(Value::Boolean(true))))
    );
    // The stranger's first message is the mark the portal sent after the
    // Response: the Response, addressed to the caller, never came to it.
    assert_eq!(member(&next(&mut stranger)), "Marked");
    // Answered once, the request is gone: a second answer says nothing.
    assert_eq!(
        values_of(
            &mut person,
            &ask("Answer", vec![Value::ObjectPath(path), 1_u32.into()])
        ),
        [Value::Boolean(false)]
    );
    stopped(bus, portal);
}

#[test]
fn a_caller_closes_its_request_and_no_response_follows_and_another_cannot_close_it() {
    let (bus, _home, portal) = started();
    let mut caller = bus.connect();
    let mut stranger = bus.connect();
    let mut person = bus.connect();
    let path = path_of(
        &mut caller,
        &ask("Ask", vec!["pick".into(), options(Vec::new())]),
    );
    // Issued where the caller named no token.
    assert_eq!(
        &*path,
        handle_of(request::ROOT, caller.unique_name().as_ref(), "t1")
    );
    caller
        .add_match(
            &signals(request::INTERFACE.word(), "Response", &path),
            PATIENCE,
        )
        .expect("followed");
    caller.add_match(&marks(), PATIENCE).expect("followed");
    // Another connection finds no object there, as where nothing lives.
    for (interface, member) in [
        (request::INTERFACE, "Close"),
        (INTROSPECTABLE, "Introspect"),
    ] {
        assert_eq!(
            refusal(
                &mut stranger,
                &call_at(&path, interface, member, Vec::new())
            ),
            UNKNOWN_OBJECT.word()
        );
    }
    assert_eq!(ended_by_callers(&mut person), Vec::<String>::new());
    assert_eq!(
        values_of(
            &mut caller,
            &call_at(&path, INTROSPECTABLE, "Introspect", Vec::new())
        ),
        [Value::from(request::INTROSPECTION)]
    );
    assert_eq!(
        values_of(
            &mut caller,
            &call_at(&path, request::INTERFACE, "Close", Vec::new())
        ),
        []
    );
    // Closed: the portal was handed what it waited for, and the person's
    // answer after it sends no Response.
    assert_eq!(ended_by_callers(&mut person), ["pick"]);
    assert_eq!(
        values_of(
            &mut person,
            &ask(
                "Answer",
                vec![Value::ObjectPath(path.clone()), 0_u32.into()]
            )
        ),
        [Value::Boolean(false)]
    );
    values_of(&mut person, &ask("Mark", Vec::new()));
    assert_eq!(member(&next(&mut caller)), "Marked");
    assert_eq!(
        refusal(
            &mut caller,
            &call_at(&path, request::INTERFACE, "Close", Vec::new())
        ),
        UNKNOWN_OBJECT.word()
    );
    stopped(bus, portal);
}

#[test]
fn a_token_is_held_to_its_grammar_and_a_live_one_is_not_taken_twice() {
    let (bus, _home, portal) = started();
    let mut caller = bus.connect();
    let name = caller.unique_name().to_string();
    let asked = |token: Value| {
        ask(
            "Ask",
            vec!["t".into(), options(vec![(request::TOKEN, token)])],
        )
    };
    // Boundary: one byte past the longest, none, and characters no element
    // of a path holds.
    for token in [
        Value::from("x".repeat(TOKEN_LENGTH + 1)),
        Value::from(""),
        Value::from("a-b"),
        Value::from("a.b"),
        Value::Uint32(7),
    ] {
        assert_eq!(
            refusal(&mut caller, &asked(token.clone())),
            INVALID_ARGS.word(),
            "{token:?}"
        );
    }
    let longest = "x".repeat(TOKEN_LENGTH);
    assert_eq!(
        &*path_of(&mut caller, &asked(longest.as_str().into())),
        handle_of(request::ROOT, &name, &longest)
    );
    assert_eq!(
        refusal(&mut caller, &asked(longest.as_str().into())),
        EXISTS.word()
    );
    // A session's token is held alike, by its own option.
    let begun = |token: &str| {
        ask(
            "Begin",
            vec!["s".into(), options(vec![(session::TOKEN, token.into())])],
        )
    };
    assert_eq!(refusal(&mut caller, &begun("a b")), INVALID_ARGS.word());
    assert_eq!(
        &*path_of(&mut caller, &begun("gtk1")),
        handle_of(session::ROOT, &name, "gtk1")
    );
    stopped(bus, portal);
}

#[test]
fn a_caller_that_leaves_the_bus_ends_its_requests_and_sessions_and_a_forged_word_ends_none() {
    let (bus, _home, portal) = started();
    let mut leaving = bus.connect();
    let mut impostor = bus.connect();
    let mut person = bus.connect();
    let name = leaving.unique_name().to_string();
    let request = path_of(
        &mut leaving,
        &ask("Ask", vec!["asked".into(), options(Vec::new())]),
    );
    let session = path_of(
        &mut leaving,
        &ask("Begin", vec!["begun".into(), options(Vec::new())]),
    );
    // A client says the bus's word, to the portal: passed over.
    let forged = Message::signal(BUS_PATH, BUS, "NameOwnerChanged")
        .and_then(|signal| signal.with_destination(atomos_portal::service::NAME.word()))
        .and_then(|signal| {
            signal.with_body(vec![name.as_str().into(), name.as_str().into(), "".into()])
        })
        .expect("a signal");
    impostor.send(&forged, PATIENCE).expect("sent");
    // Asked on the impostor's own connection, whose messages come in order:
    // the forgery came first, and ended nothing; the session is still the
    // caller's.
    assert_eq!(ended_by_callers(&mut impostor), Vec::<String>::new());
    assert_eq!(
        values_of(
            &mut leaving,
            &ask("Use", vec![Value::ObjectPath(session.clone())])
        ),
        [Value::from("begun")]
    );
    // The caller leaves.
    handle::follow(&mut person, PATIENCE).expect("followed");
    drop(leaving);
    departure_of(&mut person, &name);
    assert_eq!(ended_by_callers(&mut person), ["asked", "begun"]);
    // Ended: the person's answer and the portal's end say nothing.
    for asked in [
        ask("Answer", vec![Value::ObjectPath(request), 0_u32.into()]),
        ask("End", vec![Value::ObjectPath(session)]),
    ] {
        assert_eq!(values_of(&mut person, &asked), [Value::Boolean(false)]);
    }
    stopped(bus, portal);
}

#[test]
fn a_session_is_used_and_closed_by_its_caller_alone() {
    let (bus, _home, portal) = started();
    let mut caller = bus.connect();
    let mut stranger = bus.connect();
    let mut person = bus.connect();
    let session = path_of(
        &mut caller,
        &ask(
            "Begin",
            vec!["cast".into(), options(vec![(session::TOKEN, "s1".into())])],
        ),
    );
    assert_eq!(
        &*session,
        handle_of(session::ROOT, caller.unique_name().as_ref(), "s1")
    );
    let used = ask("Use", vec![Value::ObjectPath(session.clone())]);
    assert_eq!(values_of(&mut caller, &used), [Value::from("cast")]);
    // Named by another connection, it is refused; its object is not there.
    assert_eq!(refusal(&mut stranger, &used), ACCESS_DENIED.word());
    let version = call_at(
        &session,
        PROPERTIES,
        "Get",
        vec![session::INTERFACE.word().into(), "version".into()],
    );
    let close = call_at(&session, session::INTERFACE, "Close", Vec::new());
    assert_eq!(refusal(&mut stranger, &version), UNKNOWN_OBJECT.word());
    assert_eq!(refusal(&mut stranger, &close), UNKNOWN_OBJECT.word());
    assert_eq!(
        values_of(&mut caller, &version),
        [Value::Variant(Box::new(Value::Uint32(session::VERSION)))]
    );
    assert_eq!(
        values_of(
            &mut caller,
            &call_at(&session, INTROSPECTABLE, "Introspect", Vec::new())
        ),
        [Value::from(session::INTROSPECTION)]
    );
    assert_eq!(ended_by_callers(&mut person), Vec::<String>::new());
    caller
        .add_match(
            &signals(session::INTERFACE.word(), "Closed", &session),
            PATIENCE,
        )
        .expect("followed");
    caller.add_match(&marks(), PATIENCE).expect("followed");
    assert_eq!(values_of(&mut caller, &close), []);
    assert_eq!(ended_by_callers(&mut person), ["cast"]);
    // Closed by its caller, it says no Closed, and is used no more.
    values_of(&mut person, &ask("Mark", Vec::new()));
    assert_eq!(member(&next(&mut caller)), "Marked");
    assert_eq!(refusal(&mut caller, &used), ACCESS_DENIED.word());
    assert_eq!(
        values_of(&mut person, &ask("End", vec![Value::ObjectPath(session)])),
        [Value::Boolean(false)]
    );
    stopped(bus, portal);
}

#[test]
fn the_portal_s_end_of_a_session_says_closed_to_its_caller_alone() {
    let (bus, _home, portal) = started();
    let mut caller = bus.connect();
    let mut stranger = bus.connect();
    let mut person = bus.connect();
    let session = path_of(
        &mut caller,
        &ask("Begin", vec!["cast".into(), options(Vec::new())]),
    );
    let closed = signals(session::INTERFACE.word(), "Closed", &session);
    caller.add_match(&closed, PATIENCE).expect("followed");
    stranger.add_match(&closed, PATIENCE).expect("followed");
    stranger.add_match(&marks(), PATIENCE).expect("followed");
    assert_eq!(
        values_of(
            &mut person,
            &ask("End", vec![Value::ObjectPath(session.clone())])
        ),
        [Value::Boolean(true)]
    );
    values_of(&mut person, &ask("Mark", Vec::new()));
    let said = next(&mut caller);
    assert_eq!(member(&said), "Closed");
    let [Value::Array(details)] = said.body().expect("a body") else {
        panic!("details")
    };
    assert_eq!(
        details.entry("ended"),
        Some(&Value::Variant(Box::new("by the portal".into())))
    );
    assert_eq!(member(&next(&mut stranger)), "Marked");
    // Ended by the portal: nothing ended by its caller, and it is used no
    // more.
    assert_eq!(ended_by_callers(&mut person), Vec::<String>::new());
    assert_eq!(
        refusal(&mut caller, &ask("Use", vec![Value::ObjectPath(session)])),
        ACCESS_DENIED.word()
    );
    stopped(bus, portal);
}

#[test]
fn a_session_is_refused_to_its_own_connection_once_told_as_another_app() {
    let (bus, home, portal) = started();
    let mut caller = bus.connect();
    let session = path_of(
        &mut caller,
        &ask("Begin", vec!["cast".into(), options(Vec::new())]),
    );
    let used = ask("Use", vec![Value::ObjectPath(session)]);
    assert_eq!(values_of(&mut caller, &used), [Value::from("cast")]);
    // The same connection's process, now in an app's unit: another subject.
    running_in(home.path(), "app.slice/app-org.x.service");
    assert_eq!(refusal(&mut caller, &used), ACCESS_DENIED.word());
    running_in(home.path(), HOST);
    assert_eq!(values_of(&mut caller, &used), [Value::from("cast")]);
    stopped(bus, portal);
}

#[test]
fn a_session_survives_no_reconnection_of_its_caller() {
    let (bus, _home, portal) = started();
    let mut person = bus.connect();
    handle::follow(&mut person, PATIENCE).expect("followed");
    let mut first = bus.connect();
    let name = first.unique_name().to_string();
    let session = path_of(
        &mut first,
        &ask("Begin", vec!["cast".into(), options(Vec::new())]),
    );
    drop(first);
    departure_of(&mut person, &name);
    assert_eq!(ended_by_callers(&mut person), ["cast"]);
    // The same process, connected again: a new unique name, and no session.
    let mut again = bus.connect();
    assert_eq!(
        refusal(
            &mut again,
            &ask("Use", vec![Value::ObjectPath(session.clone())])
        ),
        ACCESS_DENIED.word()
    );
    assert_eq!(
        refusal(
            &mut again,
            &call_at(&session, session::INTERFACE, "Close", Vec::new())
        ),
        UNKNOWN_OBJECT.word()
    );
    stopped(bus, portal);
}

#[test]
fn the_bus_names_which_owners_left_where_their_departure_may_have_been_missed() {
    let bus = Bus::start("handles");
    let mut asking = bus.connect();
    let staying = bus.connect();
    let leaving = bus.connect();
    let caller = |connection: &Connection| Caller {
        name: connection.unique_name().to_string(),
        app: App::Host,
    };
    // The portal's registry, its departures missed: it followed none.
    let mut objects = Objects::<&str, &str>::new();
    let none = Array::variant_dictionary(Vec::<(String, Value)>::new());
    let kept = objects
        .requests()
        .open(caller(&staying), &none, "staying")
        .expect("opened");
    objects
        .sessions()
        .open(caller(&leaving), &none, "leaving")
        .expect("opened");
    let mut follower = bus.connect();
    handle::follow(&mut follower, PATIENCE).expect("followed");
    let name = leaving.unique_name().to_string();
    drop(leaving);
    departure_of(&mut follower, &name);
    assert_eq!(
        objects.resync(&mut asking, PATIENCE).expect("asked"),
        [Ended::Session("leaving")]
    );
    assert_eq!(objects.resync(&mut asking, PATIENCE).expect("asked"), []);
    assert!(
        objects
            .requests()
            .respond(&kept, Response::Success, Vec::new())
            .expect("a signal")
            .is_some()
    );
    drop(staying);
}
