// SPDX-License-Identifier: Apache-2.0

//! The client Files asks the search's index by, over a session bus of the
//! test's own -- atomos's own broker, as the images run it -- with a
//! service of the test's own in the search's place that answers each
//! question as the test tells it: an answer read, a refusal, an answer that
//! is none the service gives.

use std::sync::mpsc;

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::LIMITS_EXCEEDED;
use atomos_dbus::value::Value;
use atomos_search_interface::find::{self, Error, Find, Found, Malformed};
use atomos_search_interface::{FIND, INDEX, NAME};
use atomos_testkit::timeout::Timeout;
use atomos_testkit_bus::bus::Bus;

/// `RequestName`'s `DO_NOT_QUEUE`: the name now, or not at all.
const DO_NOT_QUEUE: u32 = 4;

/// How the service of the test's own answers a question.
enum Answering {
    /// With what the index found.
    Found(Found),
    /// With a refusal.
    Refused,
    /// With an answer of another signature.
    Askew,
}

/// Verifies: R18.2. Technique: partition. Oracle: specification.
///
/// Files asks the index by its own question and reads the answer strictly
/// (roadmap M22.54), a refusal and an answer of another shape said as
/// such: the service's answers held, not held, refused and of another
/// signature, against the interface's `basbas` and the question the
/// service was asked, read back as it was made.
#[test]
fn the_client_asks_its_question_and_reads_each_answer_for_what_it_is() {
    let bus = Bus::start("search-interface-asked");
    let mut service = bus.connect();
    let named = service
        .request_name(NAME, DO_NOT_QUEUE, Timeout::Answer.duration())
        .expect("the name asked for");
    assert_eq!(named, 1, "the name taken");
    let (telling, told) = mpsc::channel::<Answering>();
    let (hearing, heard) = mpsc::channel::<Find>();
    let answering = std::thread::spawn(move || {
        while let Ok(answering) = told.recv() {
            let call = loop {
                let message = service
                    .receive(Timeout::Answer.duration())
                    .expect("received")
                    .expect("a call");
                if message.kind() == Kind::MethodCall {
                    break message;
                }
            };
            assert_eq!(
                call.interface().map(ToString::to_string).as_deref(),
                Some(INDEX)
            );
            assert_eq!(
                call.member().map(ToString::to_string).as_deref(),
                Some(FIND)
            );
            hearing
                .send(find::read(call.body().unwrap_or(&[])).expect("a question"))
                .expect("heard");
            let answer = match answering {
                Answering::Found(found) => find::answer(&call, &found).expect("an answer"),
                Answering::Refused => {
                    Message::error(&call, LIMITS_EXCEEDED, "too many").expect("a refusal")
                }
                Answering::Askew => Message::method_return(&call)
                    .and_then(|answer| answer.with_body(vec![Value::Boolean(true)]))
                    .expect("an answer"),
            };
            service
                .send(&answer, Timeout::Answer.duration())
                .expect("answered");
        }
    });
    let mut files = bus.connect();
    let question = Find {
        folder: "file:///home/ada/Documents".to_owned(),
        text: "report".to_owned(),
        hidden: true,
    };
    let held = Found::Held {
        found: vec!["file:///home/ada/Documents/report.odt".to_owned()],
        complete: true,
        closed: vec!["file:///home/ada/Documents/.git".to_owned()],
    };
    for found in [held, Found::Unheld] {
        telling.send(Answering::Found(found.clone())).expect("told");
        let answered = find::asked(&mut files, &question, Timeout::Answer.duration());
        assert_eq!(answered.expect("answered"), found);
        assert_eq!(heard.recv().expect("heard"), question);
    }
    telling.send(Answering::Refused).expect("told");
    let refused = find::asked(&mut files, &question, Timeout::Answer.duration());
    assert!(matches!(refused, Err(Error::Bus(_))), "{refused:?}");
    telling.send(Answering::Askew).expect("told");
    let askew = find::asked(&mut files, &question, Timeout::Answer.duration());
    assert!(
        matches!(
            askew,
            Err(Error::Malformed(Malformed::Signature { ref given })) if given == "b"
        ),
        "{askew:?}"
    );
    drop(telling);
    answering.join().expect("the service ended");
}
