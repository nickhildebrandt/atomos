// SPDX-License-Identifier: Apache-2.0

//! The one portal client (`atomos_portal_interface::client`) against the
//! portal, on a bus of the test's own, driven by atomos's event loop on a
//! clock the test moves: a request answered, taken back as its handle is
//! dropped, ended by the portal, past its deadline, and its caller gone; a
//! session opened, told, closed by the portal and by its holder; no word
//! of a stranger's taken for the portal's; the Settings and the Trash
//! through their typed calls. The asking portal is `common::asking`'s,
//! which answers through `atomos_portal::request` and
//! `atomos_portal::session`; the Settings and the Trash are the real
//! portal's, `common::portal`'s.

mod common;

use std::cell::{Cell, RefCell};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::rc::Rc;
use std::time::{Duration, Instant};

use atomos_dbus::authentication::Guid;
use atomos_dbus::connection::{self, Connection};
use atomos_dbus::dispatch::{Dispatcher, Signalled};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_dbus::value::Value;
use atomos_event_loop::EventLoop;
use atomos_monotonic::Moved;
use atomos_namespace::ReverseDomainName;
use atomos_portal::handle;
use atomos_portal_interface::client::{Call, Error, Event, Portal, Session};
use atomos_portal_interface::desktop::PATH;
use atomos_portal_interface::request::{Responded, Response};
use atomos_portal_interface::settings::{self, Appearance, Changed, ColorScheme, Namespaces};
use atomos_portal_interface::trash::Trashed;
use atomos_portal_interface::{request, session};

use common::asking::{
    ASKING, ask, departure_of, ended_by_callers, options, started, stopped, texts, values_of,
};
use common::bus::{Bus, PATIENCE};
use common::portal::{directory, places, serving};

/// A program's side: its loop, on a clock of the test's own, its
/// connection driven by the loop, and the portal client over it.
struct Client {
    event_loop: EventLoop<()>,
    clock: Rc<Moved>,
    dispatcher: Dispatcher,
    portal: Portal,
}

impl Client {
    /// A client on `bus`, once the bus said who owns the portal's name.
    fn on(bus: &Bus) -> Self {
        let clock = Rc::new(Moved::new());
        let event_loop = EventLoop::on(Rc::clone(&clock)).expect("a loop");
        let handle = event_loop.handle();
        let dispatcher = Dispatcher::on_bus(bus.connect(), &handle, |_| {}).expect("dispatched");
        let portal = Portal::new(&dispatcher, &handle)
            .unwrap_or_else(|error| panic!("a client: {}", atomos_error::said(&error)));
        let mut client = Self {
            event_loop,
            clock,
            dispatcher,
            portal,
        };
        client.settled();
        client
    }

    /// Every answer the bus owed the connection handed on: the bus answers
    /// one connection in order, so its answers of the portal's owner came
    /// before this one.
    fn settled(&mut self) {
        let id = Message::method_call(BUS_PATH, "GetId")
            .and_then(|call| call.with_interface(BUS))
            .and_then(|call| call.with_destination(BUS.word()))
            .expect("a call");
        self.answered(id);
    }

    /// The loop turned until `holds`, within an answer's time: whether it
    /// came.
    fn turned_until(&mut self, holds: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + PATIENCE;
        while !holds() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            self.event_loop
                .dispatch(Some(left), &mut ())
                .expect("a turn");
        }
        true
    }

    /// The values of the answer to `call`, sent on the client's own
    /// connection: whatever its callee sent the client before it was
    /// handed on first.
    fn answered(&mut self, call: Message) -> Vec<Value> {
        let answer: Rc<RefCell<Option<Result<Message, connection::Error>>>> = Rc::default();
        let kept = Rc::clone(&answer);
        let pending = self
            .dispatcher
            .call(call, PATIENCE, move |outcome| {
                *kept.borrow_mut() = Some(outcome);
            })
            .expect("sent");
        assert!(
            self.turned_until(|| answer.borrow().is_some()),
            "answered in time"
        );
        drop(pending);
        let outcome = answer.borrow_mut().take().expect("an answer");
        let reply =
            outcome.unwrap_or_else(|error| panic!("answered: {}", atomos_error::said(&error)));
        reply.body().expect("a body").to_vec()
    }

    /// The test portal's `member`, of no arguments, asked on the client's
    /// own connection ([`Client::answered`]).
    fn in_order(&mut self, member: &str) -> Vec<Value> {
        self.answered(ask(member, Vec::new()))
    }

    /// The clock moved on `by`, and the timers it passed fired.
    fn past(&mut self, by: Duration) {
        self.clock.advance(by);
        self.event_loop
            .dispatch(Some(Duration::ZERO), &mut ())
            .expect("a turn");
    }

    /// The unique name the bus gave the client.
    fn name(&self) -> String {
        self.dispatcher.unique_name().expect("on a bus").to_string()
    }
}

/// What a request's callback was handed, kept.
type Answers = Rc<RefCell<Vec<Result<Responded, Error>>>>;

/// A callback that keeps what it is handed in `answers`.
fn keeping(answers: &Answers) -> impl FnOnce(Result<Responded, Error>) + 'static {
    let answers = Rc::clone(answers);
    move |answer| answers.borrow_mut().push(answer)
}

/// What a session's holder was told, kept.
type Events = Rc<RefCell<Vec<Event>>>;

/// A holder that keeps what it is told in `events`.
fn holding(events: &Events) -> impl FnMut(Event) + 'static {
    let events = Rc::clone(events);
    move |event| events.borrow_mut().push(event)
}

/// What a typed call's callback was handed, kept.
type Kept<T> = Rc<RefCell<Vec<Result<T, Error>>>>;

/// A callback that keeps what it is handed in `kept`.
fn kept_in<T: 'static>(kept: &Kept<T>) -> impl FnMut(Result<T, Error>) + 'static {
    let kept = Rc::clone(kept);
    move |outcome| kept.borrow_mut().push(outcome)
}

/// The test portal's `member`, which makes a request or a session,
/// labelled `label`.
fn labelled(member: &str, label: &str) -> Call {
    Call::new(ASKING, member).with_arguments(vec![label.into()])
}

/// The one answer `answers` hold, a response.
fn responded(answers: &Answers) -> Responded {
    let mut answers = answers.borrow_mut();
    assert_eq!(answers.len(), 1, "one answer");
    answers
        .remove(0)
        .unwrap_or_else(|error| panic!("a response: {}", atomos_error::said(&error)))
}

/// The one answer `answers` hold, a failure.
fn failed(answers: &Answers) -> Error {
    let mut answers = answers.borrow_mut();
    assert_eq!(answers.len(), 1, "one answer");
    match answers.remove(0) {
        Err(failure) => failure,
        Ok(answer) => panic!("a failure, not {answer:?}"),
    }
}

/// The signal `member` of `interface` at `path` holding `body`, sent by
/// `sender` to `destination` alone, or, where none, to whom it matches.
fn forged(
    sender: &mut Connection,
    destination: Option<&str>,
    (path, interface, member): (&str, ReverseDomainName, &str),
    body: Vec<Value>,
) {
    let mut signal = Message::signal(path, interface, member)
        .and_then(|signal| signal.with_body(body))
        .expect("a signal");
    if let Some(destination) = destination {
        signal = signal.with_destination(destination).expect("a destination");
    }
    sender.send(&signal, PATIENCE).expect("sent");
}

/// The stranger's mark, `Synced`, sent after what it sent before and
/// heard by `client`: every word of the stranger's before it was handed
/// on.
fn synced(client: &mut Client, stranger: &mut Connection) {
    let heard = Rc::new(Cell::new(false));
    let hearing = Rc::clone(&heard);
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .interface(ASKING.word())
        .and_then(|rule| rule.member("Synced"))
        .expect("a rule");
    let _synced = client
        .dispatcher
        .subscribe(rule, move |signalled| {
            if matches!(signalled, Signalled::Signal(_)) {
                hearing.set(true);
            }
        })
        .expect("subscribed");
    let name = client.name();
    forged(stranger, Some(&name), (PATH, ASKING, "Synced"), Vec::new());
    assert!(client.turned_until(|| heard.get()), "the mark heard");
}

/// Verifies: REQ-PERM-296, REQ-PERM-177. Technique: state transition
/// (asked, made, answered), partition (each response). Oracle:
/// specification -- the `Response` the person's answer makes, handed on
/// once.
#[test]
fn a_request_s_answer_reaches_its_callback_once_as_the_person_gave_it() {
    let (bus, _home, portal) = started();
    let mut client = Client::on(&bus);
    let mut person = bus.connect();
    for (code, response) in [
        (0_u32, Response::Success),
        (1, Response::Cancelled),
        (2, Response::Other),
    ] {
        let answers = Answers::default();
        let asked = client
            .portal
            .request(labelled("Ask", "pick"), PATIENCE, keeping(&answers))
            .expect("asked");
        client.in_order("Mark");
        let path = asked.path();
        assert!(path.starts_with(&format!("{}/", request::ROOT)), "{path}");
        assert!(format!("{asked:?}").starts_with("Request"));
        assert!(!asked.ended());
        assert_eq!(
            values_of(
                &mut person,
                &ask("Answer", vec![Value::ObjectPath(path.clone()), code.into()])
            ),
            [Value::Boolean(true)]
        );
        assert!(client.turned_until(|| !answers.borrow().is_empty()));
        let answer = responded(&answers);
        assert_eq!(answer.response, response);
        assert_eq!(answer.results.boolean("answered"), Ok(Some(true)));
        assert!(asked.ended());
        // Answered once, the request is gone: nothing more is handed on.
        assert_eq!(
            values_of(
                &mut person,
                &ask("Answer", vec![Value::ObjectPath(path), 0_u32.into()])
            ),
            [Value::Boolean(false)]
        );
        client.in_order("Mark");
        assert_eq!(answers.borrow().len(), 0);
    }
    stopped(bus, portal);
}

/// Verifies: REQ-PERM-296. Technique: fault injection -- the portal sends
/// its `Response` before its reply to the call; the breaker, the same
/// order heard by a `Response` followed only once the reply came. Oracle:
/// specification -- followed before the call, the answer is heard;
/// followed after the reply, it is lost.
#[test]
fn a_response_sent_before_the_call_s_reply_is_heard_and_lost_to_one_followed_after_it() {
    let (bus, _home, portal) = started();
    let mut client = Client::on(&bus);
    let answers = Answers::default();
    let asked = client
        .portal
        .request(
            labelled("AskAnswered", "early"),
            PATIENCE,
            keeping(&answers),
        )
        .expect("asked");
    assert!(client.turned_until(|| !answers.borrow().is_empty()));
    let answer = responded(&answers);
    assert_eq!(answer.response, Response::Success);
    assert_eq!(answer.results.boolean("answered"), Ok(Some(true)));
    assert!(asked.ended());
    // The breaker: the same call, its Response followed once the reply
    // came, as a client that subscribes after it calls does.
    let reply = client.answered(ask(
        "AskAnswered",
        vec![
            "late".into(),
            options(vec![(request::TOKEN, "late".into())]),
        ],
    ));
    let [Value::ObjectPath(path)] = reply.as_slice() else {
        panic!("a path, not {reply:?}")
    };
    let heard = Rc::new(Cell::new(0_u32));
    let hearing = Rc::clone(&heard);
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .interface(request::INTERFACE.word())
        .and_then(|rule| rule.member(request::RESPONSE))
        .and_then(|rule| rule.path(path))
        .expect("a rule");
    let _late = client
        .dispatcher
        .subscribe(rule, move |_| hearing.set(hearing.get() + 1))
        .expect("subscribed");
    // The portal's answer to a later call: its Response came before.
    client.in_order("Mark");
    assert_eq!(
        heard.get(),
        0,
        "a Response followed after the reply is lost"
    );
    stopped(bus, portal);
}

/// Verifies: REQ-PERM-296, REQ-PERM-174. Technique: fault injection --
/// two clients on one connection, as the app layer and the rights view
/// each make one. Oracle: specification -- each request at a path of its
/// own, and each answer to its own callback alone.
#[test]
fn two_clients_on_one_connection_never_follow_one_path() {
    let (bus, _home, portal) = started();
    let mut client = Client::on(&bus);
    let mut person = bus.connect();
    let handle = client.event_loop.handle();
    let other = Portal::new(&client.dispatcher, &handle).expect("a second client");
    client.settled();
    let (first, second) = (Answers::default(), Answers::default());
    let one = client
        .portal
        .request(labelled("Ask", "first"), PATIENCE, keeping(&first))
        .expect("asked");
    let two = other
        .request(labelled("Ask", "second"), PATIENCE, keeping(&second))
        .expect("asked");
    client.in_order("Mark");
    assert_ne!(one.path(), two.path());
    for (asked, answers, code, response) in [
        (&two, &second, 1_u32, Response::Cancelled),
        (&one, &first, 0, Response::Success),
    ] {
        assert_eq!(
            values_of(
                &mut person,
                &ask("Answer", vec![Value::ObjectPath(asked.path()), code.into()])
            ),
            [Value::Boolean(true)]
        );
        assert!(client.turned_until(|| !answers.borrow().is_empty()));
        assert_eq!(responded(answers).response, response);
    }
    client.in_order("Mark");
    assert_eq!((first.borrow().len(), second.borrow().len()), (0, 0));
    stopped(bus, portal);
}

/// Verifies: REQ-PERM-298, REQ-PERM-178. Technique: state transition --
/// dropped before its call's reply, and made and dropped before its
/// answer. Oracle: specification -- the portal told `Close` for each, and
/// no answer handed on after.
#[test]
fn a_request_dropped_before_its_answer_is_closed_at_the_portal_and_its_callback_never_runs() {
    let (bus, _home, portal) = started();
    let mut client = Client::on(&bus);
    let mut person = bus.connect();
    let answers = Answers::default();
    drop(
        client
            .portal
            .request(labelled("Ask", "at once"), PATIENCE, keeping(&answers))
            .expect("asked"),
    );
    // The Close followed the call on the client's connection, and the
    // portal's answer to `Ended` both.
    assert_eq!(texts(&client.in_order("Ended")), ["at once"]);
    let asked = client
        .portal
        .request(labelled("Ask", "made"), PATIENCE, keeping(&answers))
        .expect("asked");
    client.in_order("Mark");
    let path = asked.path();
    drop(asked);
    assert_eq!(texts(&client.in_order("Ended")), ["made"]);
    assert_eq!(
        values_of(
            &mut person,
            &ask("Answer", vec![Value::ObjectPath(path), 0_u32.into()])
        ),
        [Value::Boolean(false)]
    );
    client.in_order("Mark");
    assert_eq!(answers.borrow().len(), 0);
    stopped(bus, portal);
}

/// Verifies: REQ-PERM-298. Technique: state transition -- the clock moved
/// half way to the deadline, then to it; a request made, and a call never
/// replied. Oracle: specification -- past its deadline a request is told
/// so once and closed.
#[test]
fn a_request_unanswered_by_its_deadline_is_told_so_once_and_closed() {
    let (bus, _home, portal) = started();
    let mut client = Client::on(&bus);
    let within = PATIENCE;
    let answers = Answers::default();
    let asked = client
        .portal
        .request(labelled("Ask", "slow"), within, keeping(&answers))
        .expect("asked");
    client.in_order("Mark");
    // Half of it passed: nothing. The rest: past it.
    let half = within / 2;
    client.past(half);
    assert_eq!(answers.borrow().len(), 0);
    client.past(within.checked_sub(half).expect("the rest"));
    assert!(matches!(failed(&answers), Error::TimedOut(passed) if passed == within));
    assert!(asked.ended());
    assert_eq!(texts(&client.in_order("Ended")), ["slow"]);
    let never = client
        .portal
        .request(labelled("Later", "never"), within, keeping(&answers))
        .expect("asked");
    client.in_order("Mark");
    client.past(within);
    assert!(matches!(failed(&answers), Error::TimedOut(passed) if passed == within));
    assert!(never.ended());
    client.past(within);
    assert_eq!(answers.borrow().len(), 0, "told once");
    stopped(bus, portal);
}

/// Verifies: REQ-PERM-296, REQ-PERM-298. Technique: fault injection -- the
/// portal refuses a request's call, replies with another path than the
/// token makes, replies with no path. Oracle: specification -- each
/// handed on once; what the portal made closed, at the path it answered
/// and the token's, and nothing closed where the call was refused.
#[test]
fn a_refused_or_misanswered_call_is_handed_on_once_and_what_it_made_closed() {
    let (bus, _home, portal) = started();
    let mut client = Client::on(&bus);
    let elsewhere = |root: &str| format!("{root}/0_0/t1");
    let answers = Answers::default();
    let _refused = client
        .portal
        .request(labelled("Refuse", "refused"), PATIENCE, keeping(&answers))
        .expect("asked");
    assert!(client.turned_until(|| !answers.borrow().is_empty()));
    assert!(matches!(
        failed(&answers),
        Error::Call(connection::Error::Refused { .. })
    ));
    // The portal made nothing: nothing is closed.
    assert_eq!(texts(&client.in_order("Closes")), Vec::<String>::new());
    let asked = client
        .portal
        .request(
            labelled("AskElsewhere", "elsewhere"),
            PATIENCE,
            keeping(&answers),
        )
        .expect("asked");
    assert!(client.turned_until(|| !answers.borrow().is_empty()));
    match failed(&answers) {
        Error::Path { expected, answered } => {
            assert_eq!(expected, asked.path().to_string());
            assert_eq!(answered, elsewhere(request::ROOT));
        }
        other => panic!("another path, not {other:?}"),
    }
    let unshaped = client
        .portal
        .request(
            labelled("Unshaped", "unshaped"),
            PATIENCE,
            keeping(&answers),
        )
        .expect("asked");
    assert!(client.turned_until(|| !answers.borrow().is_empty()));
    assert!(matches!(failed(&answers), Error::Malformed(_)));
    // Where it answered another path, both; where it answered none, the
    // token's.
    assert_eq!(
        texts(&client.in_order("Closes")),
        [
            elsewhere(request::ROOT),
            asked.path().to_string(),
            unshaped.path().to_string()
        ]
    );
    // The request made at the token's path alone was closed.
    assert_eq!(texts(&client.in_order("Ended")), ["elsewhere"]);
    stopped(bus, portal);
}

/// Verifies: REQ-PERM-296, REQ-PERM-298. Technique: fault injection -- the
/// portal refuses the call that makes a session, replies with another path
/// than the token makes, replies with no path. Oracle: specification --
/// each session ended once, told why; what the portal made closed, and
/// nothing closed where the call was refused.
#[test]
fn a_refused_or_misanswered_session_is_ended_once_and_what_it_made_closed() {
    let (bus, _home, portal) = started();
    let mut client = Client::on(&bus);
    let elsewhere = |root: &str| format!("{root}/0_0/t1");
    let events = Events::default();
    let _refused = client
        .portal
        .session(labelled("Refuse", "refused"), PATIENCE, holding(&events))
        .expect("asked");
    let apart = client
        .portal
        .session(
            labelled("BeginElsewhere", "apart"),
            PATIENCE,
            holding(&events),
        )
        .expect("asked");
    let unshaped = client
        .portal
        .session(labelled("Unshaped", "unshaped"), PATIENCE, holding(&events))
        .expect("asked");
    assert!(client.turned_until(|| events.borrow().len() == 3));
    {
        let events = events.borrow();
        assert!(
            matches!(
                events[0],
                Event::Ended(Error::Call(connection::Error::Refused { .. }))
            ),
            "{events:?}"
        );
        assert!(
            matches!(&events[1], Event::Ended(Error::Path { expected, answered })
                if *expected == apart.path().to_string() && *answered == elsewhere(session::ROOT)),
            "{events:?}"
        );
        assert!(
            matches!(events[2], Event::Ended(Error::Malformed(_))),
            "{events:?}"
        );
    }
    assert!(apart.ended());
    assert_eq!(texts(&client.in_order("Ended")), ["apart"]);
    assert_eq!(
        texts(&client.in_order("Closes")),
        [
            elsewhere(session::ROOT),
            apart.path().to_string(),
            unshaped.path().to_string()
        ]
    );
    stopped(bus, portal);
}

/// Verifies: REQ-PERM-297. Technique: fault injection -- another
/// connection sends a request's `Response`, before the portal replied and
/// after, a session's `Closed` and a signal of its interface naming it.
/// Oracle:
/// specification, and GLib's CVE-2024-34397 -- none is handed on, and the
/// portal's own are.
#[test]
fn a_stranger_s_response_closed_or_signal_is_never_taken_for_the_portal_s() {
    let (bus, _home, portal) = started();
    let mut client = Client::on(&bus);
    let mut person = bus.connect();
    let mut stranger = bus.connect();
    let answers = Answers::default();
    let asked = client
        .portal
        .request(labelled("Ask", "genuine"), PATIENCE, keeping(&answers))
        .expect("asked");
    let events = Events::default();
    let held = client
        .portal
        .session(labelled("Begin", "held"), PATIENCE, holding(&events))
        .expect("asked");
    // A request the portal has not replied to yet: only the owner of its
    // name is believed.
    let unreplied = Answers::default();
    let waiting = client
        .portal
        .request(
            labelled("Later", "unreplied"),
            PATIENCE,
            keeping(&unreplied),
        )
        .expect("asked");
    client.in_order("Mark");
    let name = client.name();
    let waiting_path = waiting.path().to_string();
    forged(
        &mut stranger,
        Some(&name),
        (&waiting_path, request::INTERFACE, request::RESPONSE),
        vec![Value::Uint32(0), options(Vec::new())],
    );
    let (request_path, session_path) = (asked.path().to_string(), held.path().to_string());
    forged(
        &mut stranger,
        Some(&name),
        (&request_path, request::INTERFACE, request::RESPONSE),
        vec![Value::Uint32(0), options(vec![("forged", true.into())])],
    );
    forged(
        &mut stranger,
        Some(&name),
        (&session_path, session::INTERFACE, session::CLOSED),
        vec![options(Vec::new())],
    );
    forged(
        &mut stranger,
        Some(&name),
        (PATH, ASKING, "Told"),
        vec![Value::ObjectPath(held.path()), Value::Uint32(99)],
    );
    synced(&mut client, &mut stranger);
    assert_eq!(answers.borrow().len(), 0);
    assert_eq!(unreplied.borrow().len(), 0);
    assert!(!waiting.ended());
    assert_eq!(events.borrow().len(), 1, "{:?}", events.borrow());
    assert!(matches!(events.borrow()[0], Event::Opened));
    assert!(!asked.ended());
    assert!(!held.ended());
    // The portal's own.
    assert_eq!(
        values_of(
            &mut person,
            &ask(
                "Answer",
                vec![Value::ObjectPath(asked.path()), 0_u32.into()]
            )
        ),
        [Value::Boolean(true)]
    );
    assert_eq!(
        values_of(
            &mut person,
            &ask("Tell", vec![Value::ObjectPath(held.path()), 7_u32.into()])
        ),
        [Value::Boolean(true)]
    );
    assert!(client.turned_until(|| { answers.borrow().len() == 1 && events.borrow().len() == 2 }));
    let answer = responded(&answers);
    assert_eq!(answer.response, Response::Success);
    assert_eq!(answer.results.boolean("forged"), Ok(None));
    assert!(
        matches!(&events.borrow()[1], Event::Told(told)
            if told.session == held.path() && told.arguments == [Value::Uint32(7)]),
        "{:?}",
        events.borrow()
    );
    stopped(bus, portal);
}

/// Verifies: REQ-PERM-297. Technique: fault injection -- another
/// connection says a setting changed. Oracle: specification, and GLib's
/// CVE-2024-34397 -- its word is not handed on, the portal's is.
#[test]
fn a_stranger_s_setting_change_is_never_taken_for_the_portal_s() {
    let (bus, _home, portal) = started();
    let mut client = Client::on(&bus);
    let mut person = bus.connect();
    let mut stranger = bus.connect();
    let changes: Kept<Changed> = Rc::default();
    let _following = client
        .portal
        .follow_settings(kept_in(&changes))
        .expect("followed");
    // The bus holds the rule before it passes on the client's next call.
    client.in_order("Mark");
    let contrast = |number: u32| {
        vec![
            settings::APPEARANCE.into(),
            "contrast".into(),
            Value::Variant(Box::new(Value::Uint32(number))),
        ]
    };
    forged(
        &mut stranger,
        None,
        (PATH, settings::INTERFACE, settings::CHANGED),
        contrast(1),
    );
    synced(&mut client, &mut stranger);
    assert_eq!(changes.borrow().len(), 0);
    values_of(
        &mut person,
        &ask("Change", vec!["contrast".into(), 1_u32.into()]),
    );
    assert!(client.turned_until(|| changes.borrow().len() == 1));
    let change = changes.borrow_mut().remove(0);
    assert_eq!(
        change.ok(),
        Some(Changed {
            namespace: settings::APPEARANCE.to_owned(),
            key: "contrast".to_owned(),
            value: Value::Uint32(1),
        })
    );
    stopped(bus, portal);
}

/// Verifies: REQ-PERM-296, REQ-PERM-297, REQ-PERM-298, REQ-PERM-177,
/// REQ-PERM-178. Technique: state transition -- opened, told, closed by
/// the portal; opened and dropped; a call never replied, past its
/// deadline. Oracle: specification -- each event handed to its own
/// session's holder alone, in order; a session dropped or past its
/// deadline closed, and one the portal closed not closed again.
#[test]
fn a_session_is_opened_told_and_closed_each_to_its_own_holder() {
    let (bus, _home, portal) = started();
    let mut client = Client::on(&bus);
    let mut person = bus.connect();
    let (one_events, other_events) = (Events::default(), Events::default());
    let one = client
        .portal
        .session(labelled("Begin", "one"), PATIENCE, holding(&one_events))
        .expect("asked");
    let other = client
        .portal
        .session(labelled("Begin", "other"), PATIENCE, holding(&other_events))
        .expect("asked");
    client.in_order("Mark");
    assert!(one.path().starts_with(&format!("{}/", session::ROOT)));
    assert!(format!("{one:?}").starts_with("Session"));
    let mut tell = |session: &Session, number: u32| {
        values_of(
            &mut person,
            &ask(
                "Tell",
                vec![Value::ObjectPath(session.path()), number.into()],
            ),
        )
    };
    for (session, number) in [(&one, 1_u32), (&other, 2), (&one, 3)] {
        assert_eq!(tell(session, number), [Value::Boolean(true)]);
    }
    assert!(
        client.turned_until(|| {
            one_events.borrow().len() == 3 && other_events.borrow().len() == 2
        })
    );
    let told = |events: &Events| -> Vec<Vec<Value>> {
        events
            .borrow()
            .iter()
            .filter_map(|event| match event {
                Event::Opened => None,
                Event::Told(told) => Some(told.arguments.clone()),
                other => panic!("opened or told, not {other:?}"),
            })
            .collect()
    };
    assert_eq!(told(&one_events), [[Value::Uint32(1)], [Value::Uint32(3)]]);
    assert_eq!(told(&other_events), [[Value::Uint32(2)]]);
    // Closed by the portal.
    assert_eq!(
        values_of(
            &mut person,
            &ask("End", vec![Value::ObjectPath(one.path())])
        ),
        [Value::Boolean(true)]
    );
    assert!(client.turned_until(|| one_events.borrow().len() == 4));
    assert!(
        matches!(&one_events.borrow()[3], Event::Closed(closed)
            if closed.details.string("ended") == Ok(Some("by the portal"))),
        "{:?}",
        one_events.borrow()
    );
    assert!(one.ended());
    assert!(!other.ended());
    drop(one);
    // Dropped by its holder.
    drop(other);
    assert_eq!(texts(&client.in_order("Ended")), ["other"]);
    assert_eq!(other_events.borrow().len(), 2);
    // A call never replied: past its deadline, closed.
    let within = PATIENCE;
    let slow_events = Events::default();
    let slow = client
        .portal
        .session(labelled("Later", "slow"), within, holding(&slow_events))
        .expect("asked");
    client.in_order("Mark");
    client.past(within);
    assert!(
        matches!(
            slow_events.borrow()[..],
            [Event::Ended(Error::Call(connection::Error::TimedOut(_)))]
        ),
        "{:?}",
        slow_events.borrow()
    );
    assert!(slow.ended());
    assert_eq!(
        texts(&client.in_order("Closes")).last(),
        Some(&slow.path().to_string())
    );
    stopped(bus, portal);
}

/// Verifies: REQ-PERM-298, REQ-PERM-178. Technique: state transition --
/// a session's holder drops it within the event that tells it. Oracle:
/// specification -- closed at the portal, and told nothing more.
#[test]
fn a_session_its_holder_drops_as_it_is_told_is_closed_and_told_nothing_more() {
    let (bus, _home, portal) = started();
    let mut client = Client::on(&bus);
    let mut person = bus.connect();
    let (kept, dropping_events) = (Rc::new(RefCell::new(None::<Session>)), Events::default());
    let dropping = {
        let (kept, events) = (Rc::clone(&kept), Rc::clone(&dropping_events));
        move |event: Event| {
            let told = matches!(event, Event::Told(_));
            events.borrow_mut().push(event);
            if told {
                drop(kept.borrow_mut().take());
            }
        }
    };
    let held = client
        .portal
        .session(labelled("Begin", "dropping"), PATIENCE, dropping)
        .expect("asked");
    let path = held.path();
    *kept.borrow_mut() = Some(held);
    client.in_order("Mark");
    assert_eq!(
        values_of(
            &mut person,
            &ask("Tell", vec![Value::ObjectPath(path.clone()), 8_u32.into()])
        ),
        [Value::Boolean(true)]
    );
    assert!(client.turned_until(|| dropping_events.borrow().len() == 2));
    // The Close it sent as it was dropped came before this call.
    assert_eq!(texts(&client.in_order("Ended")), ["dropping"]);
    assert_eq!(
        values_of(
            &mut person,
            &ask("Tell", vec![Value::ObjectPath(path), 9_u32.into()])
        ),
        [Value::Boolean(false)]
    );
    assert!(
        matches!(
            dropping_events.borrow()[..],
            [Event::Opened, Event::Told(_)]
        ),
        "{:?}",
        dropping_events.borrow()
    );
    stopped(bus, portal);
}

/// Verifies: REQ-PERM-297. Technique: state transition -- the portal that
/// made a request and a session leaves the bus. Oracle: specification --
/// both end, each told so once.
#[test]
fn a_request_and_a_session_end_as_the_portal_that_made_them_leaves_the_bus() {
    let (bus, _home, portal) = started();
    let mut client = Client::on(&bus);
    let mut person = bus.connect();
    let answers = Answers::default();
    let _asked = client
        .portal
        .request(labelled("Ask", "left behind"), PATIENCE, keeping(&answers))
        .expect("asked");
    let events = Events::default();
    let held = client
        .portal
        .session(labelled("Begin", "left too"), PATIENCE, holding(&events))
        .expect("asked");
    client.in_order("Mark");
    values_of(&mut person, &ask("Leave", Vec::new()));
    assert!(client.turned_until(|| { answers.borrow().len() == 1 && events.borrow().len() == 2 }));
    assert!(matches!(failed(&answers), Error::Gone));
    assert!(
        matches!(events.borrow()[1], Event::Ended(Error::Gone)),
        "{:?}",
        events.borrow()
    );
    assert!(held.ended());
    stopped(bus, portal);
}

/// Verifies: REQ-PERM-298, REQ-PERM-179. Technique: state transition --
/// the client's connection closed with a request made, a call waiting for
/// its reply, and a session open. Oracle: specification -- the portal
/// ends what the connection made as the bus says it left; the client
/// tells the call waiting at once, and the request made at its deadline.
#[test]
fn a_caller_that_closes_its_connection_is_told_and_what_it_made_ends_at_the_portal() {
    let (bus, _home, portal) = started();
    let mut client = Client::on(&bus);
    let mut person = bus.connect();
    handle::follow(&mut person, PATIENCE).expect("followed");
    let within = PATIENCE;
    let (made, waiting) = (Answers::default(), Answers::default());
    let made_request = client
        .portal
        .request(labelled("Ask", "made"), within, keeping(&made))
        .expect("asked");
    let waiting_request = client
        .portal
        .request(labelled("Later", "waiting"), within, keeping(&waiting))
        .expect("asked");
    let events = Events::default();
    let held = client
        .portal
        .session(labelled("Begin", "held"), within, holding(&events))
        .expect("asked");
    client.in_order("Mark");
    let name = client.name();
    client.dispatcher.close();
    assert!(matches!(
        failed(&waiting),
        Error::Call(connection::Error::Closed)
    ));
    // No word reaches the request made now: it ends at its deadline.
    assert_eq!(made.borrow().len(), 0);
    client.past(within);
    assert!(matches!(failed(&made), Error::TimedOut(_)));
    // The socket closes with the last handle of the connection, the
    // requests' and the session's among them, as a program's do as it
    // ends; the portal ends what it made as the bus says it left.
    drop((made_request, waiting_request, held, client));
    departure_of(&mut person, &name);
    let mut ended = ended_by_callers(&mut person);
    ended.sort();
    assert_eq!(ended, ["held", "made"]);
    assert_eq!(events.borrow().len(), 1, "{:?}", events.borrow());
    stopped(bus, portal);
}

/// Verifies: REQ-PERM-296, REQ-PERM-298. Technique: fault injection -- no
/// portal on the bus; the connection closed before the bus answered the
/// rules that follow a request, a session and the settings; then closed.
/// Oracle: specification -- the bus's refusal handed on once; what the bus
/// would not send its signals of ends, told so; nothing is sent on a
/// closed connection.
#[test]
fn without_a_portal_or_a_bus_that_sends_its_signals_a_call_ends_told_why() {
    let mut bus = Bus::start("client");
    let mut client = Client::on(&bus);
    let answers = Answers::default();
    let _nobody = client
        .portal
        .request(labelled("Ask", "nobody"), PATIENCE, keeping(&answers))
        .expect("asked");
    let values: Kept<Option<Value>> = Rc::default();
    let _value = client
        .portal
        .read_one(settings::APPEARANCE, "contrast", PATIENCE, kept_in(&values))
        .expect("asked");
    assert!(client.turned_until(|| { answers.borrow().len() == 1 && values.borrow().len() == 1 }));
    assert!(matches!(
        failed(&answers),
        Error::Call(connection::Error::Refused { .. })
    ));
    assert!(matches!(
        values.borrow()[0],
        Err(Error::Call(connection::Error::Refused { .. }))
    ));
    let events = Events::default();
    let changes: Kept<Changed> = Rc::default();
    let _unheard = client
        .portal
        .request(labelled("Ask", "unheard"), PATIENCE, keeping(&answers))
        .expect("asked");
    let _held = client
        .portal
        .session(labelled("Begin", "unheard"), PATIENCE, holding(&events))
        .expect("asked");
    let _following = client
        .portal
        .follow_settings(kept_in(&changes))
        .expect("followed");
    // A client closed before the bus said who owns the portal's name:
    // it believes nobody the portal.
    let handle = client.event_loop.handle();
    let early = Dispatcher::on_bus(bus.connect(), &handle, |_| {}).expect("dispatched");
    let _early = Portal::new(&early, &handle).expect("a client");
    early.close();
    client.dispatcher.close();
    assert!(matches!(
        failed(&answers),
        Error::Unheard(connection::Error::Closed)
    ));
    assert!(
        matches!(
            events.borrow()[..],
            [Event::Ended(Error::Unheard(connection::Error::Closed))]
        ),
        "{:?}",
        events.borrow()
    );
    assert!(matches!(
        changes.borrow()[..],
        [Err(Error::Unheard(connection::Error::Closed))]
    ));
    // Closed: nothing is sent, and no callback runs.
    assert!(matches!(
        client
            .portal
            .request(labelled("Ask", "closed"), PATIENCE, |_| {}),
        Err(Error::Sent(_))
    ));
    assert!(matches!(
        client
            .portal
            .session(labelled("Begin", "closed"), PATIENCE, |_| {}),
        Err(Error::Sent(_))
    ));
    assert!(matches!(
        client.portal.read_all(&[], PATIENCE, |_| {}),
        Err(Error::Sent(_))
    ));
    bus.stop();
}

/// Verifies: REQ-PERM-296. Technique: partition -- a connection to a peer
/// without a bus. Oracle: specification -- no portal is there, and no
/// unique name to make a handle's path of: refused.
#[test]
fn a_connection_to_a_peer_without_a_bus_has_no_portal() {
    let (server, client) = UnixStream::pair().expect("a pair");
    // Made not to block by its maker, as `client` takes it.
    client.set_nonblocking(true).expect("not blocking");
    let accepting = std::thread::spawn(move || {
        PeerConnection::accept(OwnedFd::from(server), Guid::new([0x5a; 16]), PATIENCE)
            .expect("accepted")
    });
    let peer = PeerConnection::client(OwnedFd::from(client), PATIENCE).expect("authenticated");
    let _server = accepting.join().expect("the server");
    let event_loop = EventLoop::<()>::new().expect("a loop");
    let handle = event_loop.handle();
    let dispatcher = Dispatcher::to_peer(peer, &handle, |_| {}).expect("dispatched");
    assert!(matches!(
        Portal::new(&dispatcher, &handle),
        Err(Error::Peer)
    ));
}

/// Verifies: REQ-PERM-296. Technique: scenario -- the real portal over
/// the fixtures. Oracle: specification (the Settings portal, version 2),
/// and the fixtures' values as `tests/portal.rs` reads them: dark, the
/// default contrast.
#[test]
fn the_settings_are_read_whole_and_one_by_one_through_the_client() {
    let mut bus = Bus::start("client");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = Client::on(&bus);
    assert!(format!("{:?}", client.portal).starts_with("Portal"));
    let all: Kept<Namespaces> = Rc::default();
    let _all = client
        .portal
        .read_all(&[settings::APPEARANCE], PATIENCE, kept_in(&all))
        .expect("asked");
    assert!(client.turned_until(|| all.borrow().len() == 1));
    let namespaces = all
        .borrow_mut()
        .remove(0)
        .unwrap_or_else(|error| panic!("read: {}", atomos_error::said(&error)));
    assert_eq!(
        namespaces.names().collect::<Vec<_>>(),
        [settings::APPEARANCE]
    );
    let appearance = Appearance::read(
        namespaces
            .namespace(settings::APPEARANCE)
            .expect("the appearance"),
    )
    .expect("read");
    assert_eq!(appearance.color_scheme, ColorScheme::Dark);
    assert!(appearance.accent.is_some());
    assert!(!appearance.reduced_motion);
    let values: Kept<Option<Value>> = Rc::default();
    let _contrast = client
        .portal
        .read_one(settings::APPEARANCE, "contrast", PATIENCE, kept_in(&values))
        .expect("asked");
    // A namespace the portal does not serve: no such setting.
    let _unserved = client
        .portal
        .read_one(
            "org.gnome.desktop.background",
            "picture-uri",
            PATIENCE,
            kept_in(&values),
        )
        .expect("asked");
    assert!(client.turned_until(|| values.borrow().len() == 2));
    let values: Vec<Option<Value>> = values
        .borrow_mut()
        .drain(..)
        .map(|value| value.unwrap_or_else(|error| panic!("read: {}", atomos_error::said(&error))))
        .collect();
    assert_eq!(values, [Some(Value::Uint32(0)), None]);
    bus.stop();
    portal.join().expect("the portal ended");
}

/// Verifies: REQ-PERM-296. Technique: partition -- a file the portal moves
/// to the trash, and one with no place of its own, which it keeps. Oracle:
/// specification (the Trash portal) -- 1 and 0, typed.
#[test]
fn a_file_is_trashed_through_the_client_and_one_without_a_place_kept() {
    let mut bus = Bus::start("client");
    let home = directory();
    let portal = serving(&bus, places(home.path()));
    let mut client = Client::on(&bus);
    let documents = home.path().join("Documents");
    std::fs::create_dir_all(&documents).expect("made");
    let path = documents.join("notes.txt");
    std::fs::write(&path, "notes").expect("written");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("opened");
    let outcomes: Kept<Trashed> = Rc::default();
    let _moved = client
        .portal
        .trash_file(file.into(), PATIENCE, kept_in(&outcomes))
        .expect("asked");
    let root = std::fs::File::open("/").expect("the root");
    let _kept = client
        .portal
        .trash_file(root.into(), PATIENCE, kept_in(&outcomes))
        .expect("asked");
    assert!(client.turned_until(|| outcomes.borrow().len() == 2));
    let outcomes: Vec<Option<Trashed>> = outcomes.borrow_mut().drain(..).map(Result::ok).collect();
    assert_eq!(outcomes, [Some(Trashed::Moved), Some(Trashed::Kept)]);
    assert!(!path.exists());
    bus.stop();
    portal.join().expect("the portal ended");
}
