// SPDX-License-Identifier: Apache-2.0

//! A Varlink service the test stands in for
//! (`atomos_testkit::varlink::Service`), on a socket of the test's own,
//! asked by atomos-varlink's own client: each call handed to the answerer
//! kept and answered as it says, the service interface answered from the
//! descriptions, a connection's end kept with the call it held, and two
//! stand-ins of one process apart.

use std::io::Write;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;

use atomos_json::{Map, Value, json};
use atomos_namespace::name;
use atomos_testkit::changed::Changed;
use atomos_testkit::timeout::Timeout;
use atomos_testkit::varlink::{Answer, Asked, Ended, Service};
use atomos_varlink::client::Client;
use atomos_varlink::connection::Error;
use atomos_varlink::message::{Call, Reply};
use atomos_varlink::service::{DESCRIPTION, Interface};

/// The interface the tests' stand-ins serve.
const THING: Interface = Interface::new(
    name!("Thing"),
    "interface de.ts13.atomos.Thing\n\nmethod Ask(what: string) -> (answer: string)\n\
     method Hold() -> ()\n\nerror NoSuchThing (what: string)\n",
);

/// The interfaces of the tests' stand-ins.
const SERVED: &[Interface] = &[THING];

/// The longest reply the tests' clients read.
const LONGEST: usize = 1 << 16;

/// An object of `value`.
fn object_of(value: Value) -> Map<String, Value> {
    let Value::Object(object) = value else {
        panic!("an object");
    };
    object
}

/// A call of `member` of [`THING`] with `parameters`.
fn thing_call(member: &str, parameters: Value) -> Call {
    Call::new(
        &format!("de.ts13.atomos.Thing.{member}"),
        object_of(parameters),
    )
}

/// The answerer of the tests: `Ask` answered with what it asked for,
/// `Hold` never, anything else with the interface's error.
fn thing_answer(call: &Call) -> Answer {
    match call.method.rsplit_once('.').map(|(_, member)| member) {
        Some("Ask") => Answer::Reply(Reply::new(object_of(json!({
            "answer": call.parameters.get("what").cloned().unwrap_or(Value::Null),
        })))),
        Some("Hold") => Answer::Held,
        _ => Answer::Reply(Reply::failed(
            "de.ts13.atomos.Thing.NoSuchThing",
            object_of(json!({ "what": call.method })),
        )),
    }
}

/// A client of `service`, connected.
fn client_of(service: &Service) -> Client {
    Client::connect(service.path(), LONGEST, Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `call` made on `client`: its reply.
fn replied(client: &mut Client, call: &Call) -> Reply {
    client
        .call(call, Vec::new(), Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .reply
}

/// `call` sent on `client`, its answer not waited for.
fn unawaited(client: &mut Client, call: &Call) {
    client
        .send(call, Vec::new(), Timeout::Answer.duration())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// Verifies: REQ-TEST-912.
/// A stand-in answers each call of its interfaces as its
/// answerer says -- a reply, the interface's error, nothing to a one-way
/// call -- and keeps every call in order with its connection. Technique:
/// partition over the answers. Oracle: the answerer's own words.
#[test]
fn each_call_is_kept_and_answered_as_the_answerer_says() {
    let service = Service::start("varlink-answered", "a thing", SERVED, thing_answer);
    let mut client = client_of(&service);
    let mut told = thing_call("Ask", json!({ "what": "sense" }));
    told.oneway = true;
    unawaited(&mut client, &told);
    let asked = thing_call("Ask", json!({ "what": "more" }));
    // The one-way call's reply never sent: the first read is the next's.
    assert_eq!(
        replied(&mut client, &asked),
        Reply::new(object_of(json!({ "answer": "more" })))
    );
    let unknown = thing_call("Other", json!({}));
    assert_eq!(
        replied(&mut client, &unknown),
        Reply::failed(
            "de.ts13.atomos.Thing.NoSuchThing",
            object_of(json!({ "what": "de.ts13.atomos.Thing.Other" }))
        )
    );
    let calls = service.calls();
    let connection = calls[0].connection;
    assert_eq!(
        calls,
        [told, asked, unknown].map(|call| Asked { connection, call })
    );
    assert_eq!(service.ended(), [] as [Ended; 0]);
    assert_eq!(service.said(), [] as [String; 0]);
    let described = format!("{service:?}");
    assert!(
        described.starts_with("Service { path: ") && described.ends_with(".. }"),
        "{described}"
    );
}

/// Verifies: REQ-TEST-912.
/// The service interface is answered from the descriptions the
/// stand-in serves, as every service of atomos's answers it, and a call of
/// an interface it does not serve is refused by name -- none of them
/// handed to the answerer. Technique: partition over the service
/// interface's methods. Oracle: the Varlink specification's
/// `org.varlink.service` and the interface's own description.
#[test]
fn the_service_interface_is_answered_from_the_descriptions() {
    let service = Service::start("varlink-described", "a thing", SERVED, thing_answer);
    let mut client = client_of(&service);
    let info = replied(
        &mut client,
        &Call::new("org.varlink.service.GetInfo", Map::new()),
    );
    assert_eq!(info.error, None);
    assert_eq!(info.parameters["product"], json!("a thing"));
    assert_eq!(
        info.parameters["interfaces"],
        json!(["org.varlink.service", "de.ts13.atomos.Thing"])
    );
    let description = |interface: &str| {
        replied(
            &mut client_of(&service),
            &Call::new(
                "org.varlink.service.GetInterfaceDescription",
                object_of(json!({ "interface": interface })),
            ),
        )
    };
    assert_eq!(
        description("de.ts13.atomos.Thing").parameters["description"],
        json!(THING.description())
    );
    assert_eq!(
        description("org.varlink.service").parameters["description"],
        json!(DESCRIPTION)
    );
    let unserved = replied(
        &mut client,
        &Call::new("de.ts13.atomos.Other.Ask", Map::new()),
    );
    assert_eq!(
        unserved,
        Reply::failed(
            "org.varlink.service.InterfaceNotFound",
            object_of(json!({ "interface": "de.ts13.atomos.Other" }))
        )
    );
    assert_eq!(service.calls(), [] as [Asked; 0]);
}

/// Verifies: REQ-TEST-912.
/// A peer that leaves while its call is held is kept as a
/// connection that ended holding it, one that leaves between its calls as
/// one that held none, and one that breaks a bound -- a descriptor beside
/// its call, which no stand-in takes -- as one the stand-in ended, said
/// why; each told, so that the test waits on it. Technique: state
/// transition (asked, held, gone). Oracle: the connections' own numbers
/// and the server form's refusal.
#[test]
fn a_connection_s_end_is_kept_with_the_call_it_held() {
    let changed = Changed::new();
    let service = Service::telling("varlink-ended", "a thing", SERVED, &changed, thing_answer);
    let patience = Timeout::Answer.duration();
    let mut holding = client_of(&service);
    unawaited(&mut holding, &thing_call("Hold", json!({})));
    changed.awaited("the held call", Timeout::Answer, || {
        service.calls().len() == 1
    });
    let held = service.calls()[0].connection;
    drop(holding);
    changed.awaited("the held call's end", Timeout::Answer, || {
        service.ended().len() == 1
    });
    let mut idle = client_of(&service);
    replied(&mut idle, &thing_call("Ask", json!({ "what": "once" })));
    let asked = service.calls()[1].connection;
    drop(idle);
    changed.awaited("the idle connection's end", Timeout::Answer, || {
        service.ended().len() == 2
    });
    assert_eq!(
        service.ended(),
        [
            Ended {
                connection: held,
                holding: true,
                why: None
            },
            Ended {
                connection: asked,
                holding: false,
                why: None
            },
        ]
    );
    let (kept, beside) = UnixStream::pair().expect("a socket pair");
    let mut handing = client_of(&service);
    handing
        .send(
            &thing_call("Ask", json!({ "what": "with a descriptor" })),
            vec![OwnedFd::from(beside)],
            patience,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    changed.awaited("the refused connection's end", Timeout::Answer, || {
        service.ended().len() == 3
    });
    let refused = &service.ended()[2];
    assert!(!refused.holding, "{refused:?}");
    assert!(
        refused.why.as_deref().is_some_and(|why| !why.is_empty()),
        "{refused:?}"
    );
    assert_eq!(service.calls().len(), 2);
    drop(kept);
}

/// Verifies: REQ-TEST-912.
/// A connection whose socket fails as the stand-in sends its reply --
/// its peer shut its side for reading, its writing side still open, so
/// the call is read whole and no end of file comes first -- is kept as
/// one the stand-in ended, said why, and told. Technique: fault injection
/// (a peer that shut its side for reading before it called). Oracle: the
/// kernel's `EPIPE`, as the server form says a socket's failure.
#[test]
fn a_connection_whose_reply_cannot_be_sent_is_kept_as_ended_and_said_why() {
    let changed = Changed::new();
    let service = Service::telling("varlink-unsent", "a thing", SERVED, &changed, thing_answer);
    let (mut stream, _) = client_of(&service).upgraded();
    stream.shutdown(Shutdown::Read).expect("shut for reading");
    let asked = thing_call("Ask", json!({ "what": "unheard" }));
    stream
        .write_all(&[asked.json(), vec![0]].concat())
        .expect("the call written");
    changed.awaited("the unsent reply's end", Timeout::Answer, || {
        service.ended().len() == 1
    });
    let calls = service.calls();
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_eq!(calls[0].call, asked);
    assert_eq!(
        service.ended(),
        [Ended {
            connection: calls[0].connection,
            holding: false,
            why: Some("the connection's socket failed: Broken pipe (os error 32)".to_owned()),
        }]
    );
    drop(stream);
}

/// Verifies: REQ-TEST-912.
/// Two stand-ins of one process, of one topic, share nothing:
/// each its own socket, and each keeps the calls made of it alone.
/// Technique: partition (the one asked, the other). Oracle: the calls each
/// kept.
#[test]
fn two_stand_ins_of_one_process_do_not_see_each_other() {
    let one = Service::start("varlink-apart", "one", SERVED, thing_answer);
    let other = Service::start("varlink-apart", "other", SERVED, thing_answer);
    assert_ne!(one.path(), other.path());
    let asked = thing_call("Ask", json!({ "what": "one" }));
    replied(&mut client_of(&one), &asked);
    let info = replied(
        &mut client_of(&other),
        &Call::new("org.varlink.service.GetInfo", Map::new()),
    );
    assert_eq!(info.parameters["product"], json!("other"));
    assert_eq!(one.calls().len(), 1);
    assert_eq!(one.calls()[0].call, asked);
    assert_eq!(other.calls(), [] as [Asked; 0]);
}

/// Verifies: REQ-TEST-912.
/// A stand-in holds 16 connections at once, and a 17th is
/// closed as it came and said -- as a service's socket past its caps does.
/// Technique: boundary (16, 17). Oracle: atomos-serving's line of a
/// connection closed as it came.
#[test]
fn a_connection_past_the_stand_in_s_sixteen_is_closed_and_said() {
    let service = Service::start("varlink-caps", "a thing", SERVED, thing_answer);
    let patience = Timeout::Answer.duration();
    let held: Vec<Client> = (0..16)
        .map(|_| {
            let mut client = client_of(&service);
            unawaited(&mut client, &thing_call("Hold", json!({})));
            client
        })
        .collect();
    service
        .changed()
        .awaited("16 held calls", Timeout::Answer, || {
            service.calls().len() == 16
        });
    let mut past = client_of(&service);
    service
        .changed()
        .awaited("the line of the 17th", Timeout::Answer, || {
            !service.said().is_empty()
        });
    let said = service.said();
    assert!(
        said.len() == 1
            && said[0].starts_with("varlink: a connection was closed as it came, 1 time(s)"),
        "{said:?}"
    );
    let closed = past.call(
        &thing_call("Ask", json!({ "what": "x" })),
        Vec::new(),
        patience,
    );
    assert!(
        matches!(closed, Err(Error::Ended | Error::Socket(_))),
        "{closed:?}"
    );
    assert_eq!(service.calls().len(), 16);
    drop(held);
}

/// Verifies: REQ-TEST-912.
/// A stand-in stopped is gone -- its socket refuses -- and an
/// answerer's panic is the test's, resumed where the test stops it.
/// Technique: error guessing (an answerer that fails). Oracle: the
/// panic's own words.
#[test]
fn an_answerer_s_panic_is_the_test_s_at_its_stop() {
    let mut service = Service::start("varlink-panic", "a thing", SERVED, |call: &Call| {
        assert!(call.method.ends_with(".Ask"), "the answerer broke");
        Answer::Held
    });
    let patience = Timeout::Answer.duration();
    let mut client = client_of(&service);
    let broken = client.call(&thing_call("Break", json!({})), Vec::new(), patience);
    assert!(matches!(broken, Err(Error::Ended)), "{broken:?}");
    let resumed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| service.stop()))
        .expect_err("the answerer's panic");
    let words = resumed
        .downcast_ref::<&str>()
        .map(ToString::to_string)
        .or_else(|| resumed.downcast_ref::<String>().cloned());
    assert_eq!(words.as_deref(), Some("the answerer broke"));
    assert!(Client::connect(service.path(), LONGEST, patience).is_err());
    // Stopped once, it is stopped: the drop does nothing more.
    service.stop();
}
