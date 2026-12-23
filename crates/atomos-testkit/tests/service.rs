// SPDX-License-Identifier: Apache-2.0

//! A service the test stands in for (`atomos_testkit::bus::Service`), on a
//! bus of the test's own: each call kept and answered, a name waited for
//! in the bus's queue, signals heard and sent in order, and its failures
//! said. Its own process: these tests hold buses and connections, which a
//! test binary's descriptors are shared by.

use std::time::Duration;

use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::value::Value;
use atomos_testkit::bus::{Bus, Call, Configuration, Service, answer, refusal};
use atomos_testkit::changed::Changed;
use atomos_testkit::timeout::Timeout;

/// A call of `member` on `org.example.Service`'s `/`, with `body`.
fn call(member: &str, body: Vec<Value>) -> Message {
    Message::method_call("/", member)
        .and_then(|call| call.with_interface("org.example.Service"))
        .and_then(|call| call.with_destination("org.example.Service"))
        .and_then(|call| call.with_body(body))
        .expect("a call")
}

/// The answerer of the tests: `Echo` answered with its arguments,
/// `Refuse` refused, `Ahead` answered behind a signal, anything else
/// never.
fn echoing(asked: &Message) -> Vec<Message> {
    let body = asked.body().expect("its body").to_vec();
    match asked.member().map(AsRef::as_ref) {
        Some("Echo") => vec![answer(asked, body)],
        Some("Refuse") => vec![refusal(
            asked,
            "org.freedesktop.DBus.Error.AccessDenied",
            "Permission denied",
        )],
        Some("Ahead") => vec![
            Message::signal("/", "org.example.Service", "Before")
                .and_then(|signal| signal.with_destination(asked.sender().expect("a sender")))
                .expect("a signal"),
            answer(asked, Vec::new()),
        ],
        _ => Vec::new(),
    }
}

/// The next message `client` reads but the bus's `NameAcquired` of its
/// own unique name, which the bus sends every connection at its start.
fn next(client: &mut Connection) -> Message {
    loop {
        let message = client
            .receive(Timeout::Answer.duration())
            .expect("read")
            .expect("a message in time");
        if message.member().map(AsRef::as_ref) != Some("NameAcquired") {
            return message;
        }
    }
}

/// The system bus of these tests, `org.example.Service` its only owned
/// name.
fn service_bus() -> Bus {
    Bus::configured(
        "service-test",
        Configuration::system().owning("org.example.Service"),
    )
}

/// Verifies: a stand-in answers each call as its answerer says --
/// answered, refused, answered behind what it sends first, or never --
/// and keeps every call in order with its caller. Technique: partition
/// over the answers. Oracle: the answerer's own words.
#[test]
fn each_call_is_kept_and_answered_as_the_answerer_says() {
    let bus = service_bus();
    let service = Service::start(&bus, &["org.example.Service"], echoing);
    let mut client = bus.connect();
    let patience = Timeout::Answer.duration();
    let echoed = client
        .call(&call("Echo", vec![7_u32.into()]), patience)
        .expect("echoed");
    assert_eq!(echoed.body().expect("its body"), [7_u32.into()]);
    let refused = client
        .call(&call("Refuse", Vec::new()), patience)
        .expect_err("refused");
    assert!(
        matches!(&refused, Error::Refused { name, .. } if name == "org.freedesktop.DBus.Error.AccessDenied"),
        "{refused:?}"
    );
    client
        .call(&call("Ahead", Vec::new()), patience)
        .expect("answered");
    let before = next(&mut client);
    assert_eq!(before.member().map(AsRef::as_ref), Some("Before"));
    let unanswered = client
        .call(&call("Never", Vec::new()), Duration::from_millis(100))
        .expect_err("never answered");
    assert!(matches!(unanswered, Error::TimedOut(_)), "{unanswered:?}");
    let me = client.unique_name().to_string();
    assert_eq!(service.bodies("Echo"), [vec![Value::from(7_u32)]]);
    let described = format!("{service:?}");
    assert!(
        described.starts_with("Service { calls: ") && described.contains("member: \"Echo\""),
        "{described}"
    );
    assert_eq!(service.callers("Refuse"), std::slice::from_ref(&me));
    assert_eq!(
        service.calls().last(),
        Some(&Call {
            sender: me,
            path: "/".to_owned(),
            interface: Some("org.example.Service".to_owned()),
            member: "Never".to_owned(),
            body: Vec::new(),
        })
    );
}

/// Verifies: a stand-in tells its changes -- a signal it heard, a call it
/// kept and never answered -- and a wait on them ends with the one it
/// waited for, on the stand-in's own [`Changed`] and on the one the test
/// handed it, the same. Technique: state transition (heard, asked).
/// Oracle: what its hearer counted and the calls it kept.
#[test]
fn a_wait_on_a_stand_in_ends_as_it_tells_what_it_did() {
    let bus = service_bus();
    let changed = Changed::new();
    let heard = std::sync::Arc::new(std::sync::Mutex::new(0_usize));
    let service = Service::telling(&bus, &["org.example.Service"], &changed, echoing, {
        let heard = std::sync::Arc::clone(&heard);
        move |signal: &Message| {
            // The bus's word that the very name is the stand-in's: not
            // its word of the connection's own unique name.
            if signal.member().map(AsRef::as_ref) == Some("NameAcquired")
                && signal
                    .body()
                    .ok()
                    .and_then(|body| body.first()?.string().map(ToOwned::to_owned))
                    .as_deref()
                    == Some("org.example.Service")
            {
                *heard.lock().expect("heard") += 1;
            }
            Vec::new()
        }
    });
    let patience = Timeout::Answer.duration();
    // The bus's word that the name is the stand-in's, heard and told.
    service
        .changed()
        .awaited("the name's word heard", patience, || {
            *heard.lock().expect("heard") > 0
        });
    // A call never answered: nothing comes back to wait on but the tell.
    let mut client = bus.connect();
    client
        .send(&call("Never", Vec::new()), patience)
        .expect("sent");
    changed.awaited("the unanswered call kept", patience, || {
        service.bodies("Never").len() == 1
    });
    assert_eq!(service.calls().len(), 1);
}

/// Verifies: what a test hands a stand-in goes out in order -- a
/// signal, then its name let go -- and a stopped stand-in's name is
/// free. Technique: state transition (owned, signalled, released;
/// owned, stopped). Oracle: the bus's own `NameOwnerChanged`.
#[test]
fn a_signal_goes_out_in_order_and_a_name_let_go_is_free() {
    let bus = service_bus();
    let service = Service::start(&bus, &["org.example.Service"], echoing);
    let mut client = bus.connect();
    let patience = Timeout::Answer.duration();
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .interface("org.example.Service")
        .expect("a rule");
    client.add_match(&rule, patience).expect("matched");
    let owners = MatchRule::new()
        .kind(Kind::Signal)
        .member("NameOwnerChanged")
        .expect("a rule");
    client.add_match(&owners, patience).expect("matched");
    service.send(Message::signal("/", "org.example.Service", "Said").expect("a signal"));
    service.release("org.example.Service");
    let said = next(&mut client);
    assert_eq!(said.member().map(AsRef::as_ref), Some("Said"));
    let gone = next(&mut client);
    assert_eq!(gone.member().map(AsRef::as_ref), Some("NameOwnerChanged"));
    assert_eq!(gone.body().expect("its body")[2], Value::from(""));
    assert_eq!(
        client
            .name_owner("org.example.Service", patience)
            .expect("asked"),
        None
    );
}

/// Verifies: a stand-in started while the last one still holds its
/// name waits its turn in the bus's queue and takes the name once the
/// last one is gone -- as when a test starts a service again right
/// after stopping one. Technique: state transition (queued, acquired).
/// Oracle: the specification's `RequestName` queue and `NameAcquired`.
#[test]
fn a_stand_in_started_while_the_last_one_holds_its_name_takes_it_once_let_go() {
    let bus = service_bus();
    let first = Service::start(&bus, &["org.example.Service"], echoing);
    std::thread::scope(|scope| {
        let second = scope.spawn(|| Service::start(&bus, &["org.example.Service"], echoing));
        // The second asks while the first holds the name.
        let mut watcher = bus.connect();
        let asked = std::time::Instant::now();
        let queued = loop {
            // No signal says a name has one more in its queue: asked
            // again, within the time a start may take.
            std::thread::yield_now();
            let listed = watcher
                .call(
                    &Message::method_call("/org/freedesktop/DBus", "ListQueuedOwners")
                        .and_then(|call| call.with_interface("org.freedesktop.DBus"))
                        .and_then(|call| call.with_destination("org.freedesktop.DBus"))
                        .and_then(|call| call.with_body(vec!["org.example.Service".into()]))
                        .expect("a call"),
                    Timeout::Answer.duration(),
                )
                .expect("listed");
            let owners = listed.body().expect("its body")[0]
                .array()
                .expect("an array")
                .items()
                .len();
            assert!(
                owners == 2 || !second.is_finished(),
                "the second never waited"
            );
            assert!(
                owners == 2 || asked.elapsed() < Timeout::Start.duration(),
                "the second never queued"
            );
            if owners == 2 {
                break owners;
            }
        };
        assert_eq!(queued, 2);
        drop(first);
        let second = second.join().expect("the second started");
        let mut client = bus.connect();
        client
            .call(&call("Echo", Vec::new()), Timeout::Answer.duration())
            .expect("the second answers");
        assert_eq!(second.bodies("Echo").len(), 1);
    });
}

/// Verifies: a stand-in whose bus ends stops answering without
/// failing its test, and a name the policy does not grant is refused at
/// its start. Technique: fault injection (the bus gone; the policy).
/// Oracle: decision 0240's ownership.
#[test]
fn a_stand_in_outlives_its_bus_and_is_refused_a_name_not_its_own() {
    let mut bus = service_bus();
    let service = Service::start(&bus, &["org.example.Service"], echoing);
    bus.stop();
    drop(service);
    let bus = service_bus();
    let refused = std::panic::catch_unwind(|| {
        let _ = Service::start(&bus, &["org.example.Other"], echoing);
    })
    .expect_err("refused");
    let said = refused.downcast_ref::<String>().expect("the panic's words");
    assert!(said.contains("org.example.Other"), "{said}");
    let _ = Connection::open(bus.address(), Timeout::Answer.duration()).expect("the bus lives");
}

/// Verifies: a stand-in hears the signals its match rules route to it,
/// and what it sends for one goes out; a word handed from another
/// thread goes out in turn. Technique: state transition (matched,
/// heard, answered). Oracle: the bus's routing by match rule.
#[test]
fn a_stand_in_hears_what_it_matched_and_sends_what_another_thread_hands_it() {
    let bus = service_bus();
    let service = Service::hearing(
        &bus,
        &["org.example.Service"],
        |asked: &Message| {
            // Asked to listen: a match rule of the bus's -- whose
            // answer comes back to the stand-in, and is let be -- then
            // the answer.
            let rule = Message::method_call("/org/freedesktop/DBus", "AddMatch")
                .and_then(|call| call.with_interface("org.freedesktop.DBus"))
                .and_then(|call| call.with_destination("org.freedesktop.DBus"))
                .and_then(|call| call.with_body(vec!["type='signal',member='Ping'".into()]))
                .expect("a call");
            vec![rule, answer(asked, Vec::new())]
        },
        // The bus's own words to the stand-in -- its name acquired --
        // are heard too, and left unanswered.
        |heard: &Message| {
            (heard.member().map(AsRef::as_ref) == Some("Ping"))
                .then(|| {
                    Message::signal("/", "org.example.Service", "Pong")
                        .and_then(|pong| pong.with_body(heard.body().expect("its body").to_vec()))
                        .expect("a signal")
                })
                .into_iter()
                .collect()
        },
    );
    let mut client = bus.connect();
    let patience = Timeout::Answer.duration();
    let rule = MatchRule::new()
        .kind(Kind::Signal)
        .member("Pong")
        .expect("a rule");
    client.add_match(&rule, patience).expect("matched");
    client
        .call(&call("Listen", Vec::new()), patience)
        .expect("listening");
    let ping = Message::signal("/", "org.example.Client", "Ping")
        .and_then(|ping| ping.with_body(vec![5_u32.into()]))
        .expect("a signal");
    client.send(&ping, patience).expect("sent");
    let answered = next(&mut client);
    assert_eq!(answered.member().map(AsRef::as_ref), Some("Pong"));
    assert_eq!(answered.body().expect("its body"), [5_u32.into()]);
    let outbox = service.outbox();
    std::thread::spawn(move || {
        assert!(
            outbox.send(Message::signal("/", "org.example.Service", "Pong").expect("a signal"))
        );
    })
    .join()
    .expect("handed");
    assert_eq!(next(&mut client).member().map(AsRef::as_ref), Some("Pong"));
    // Only calls are kept.
    assert_eq!(service.calls().len(), 1);
    drop(service);
}

/// Verifies: an answerer's failure fails the test that stops its
/// stand-in, with the answerer's own words, and a word handed after
/// the stand-in ended is said to have nowhere to go. Technique: fault
/// injection. Oracle: the answerer's panic.
#[test]
fn an_answerer_s_failure_fails_the_test_with_its_words() {
    let bus = service_bus();
    let mut service = Service::start(&bus, &["org.example.Service"], |_: &Message| {
        panic!("the answerer failed")
    });
    let mut client = bus.connect();
    let _ = client.call(&call("Fail", Vec::new()), Duration::from_millis(200));
    let outbox = service.outbox();
    let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| service.stop()))
        .expect_err("the answerer's panic");
    assert_eq!(stopped.downcast_ref::<&str>(), Some(&"the answerer failed"));
    // The thread joined: nothing takes a word any more.
    assert!(!outbox.send(Message::signal("/", "org.example.Service", "Late").expect("a signal")));
}
