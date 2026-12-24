// SPDX-License-Identifier: Apache-2.0

//! The follower of a name's owner (`atomos_dbus::owner`) on a connection:
//! through atomos's own broker -- the name taken, a stranger's signal and a
//! stranger's forgery beside the owner's, the owner gone -- and against a
//! bus of the test's own, which says the name's changes while the follower
//! waits for its answer, as no real bus can be made to at will.

#[expect(
    dead_code,
    reason = "the crate's test programs share the helpers, and this one uses some of them"
)]
mod common;

use atomos_dbus::connection::{Connection, Error, QUEUED_BYTES};
use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::BusName;
use atomos_dbus::owner::{Followed, Heard, NAME_OWNER_CHANGED};
use atomos_dbus::specified::{BUS, BUS_PATH};
use atomos_namespace::{ReverseDomainName, name};
use atomos_testkit::bus::{Client, Scripted};

use common::bus::{Bus, PATIENCE, connected};

/// The name followed.
const SERVICE: &str = "de.ts13.atomos.Test";

/// The service's interface.
const INTERFACE: ReverseDomainName = name!("Test");

/// `RequestName`'s `DO_NOT_QUEUE`.
const DO_NOT_QUEUE: u32 = 4;

/// A signal of the service's interface, broadcast or sent to `to`.
fn signal(to: Option<&str>) -> Message {
    let signal = Message::signal("/a", INTERFACE, "Changed").expect("a signal");
    match to {
        Some(to) => signal.with_destination(to).expect("addressed"),
        None => signal,
    }
}

/// The bus's `NameOwnerChanged` of [`SERVICE`], from `old` to `new`, as
/// `sender` sends it.
fn changed(sender: &str, old: &str, new: &str) -> Message {
    Message::signal(BUS_PATH, BUS, NAME_OWNER_CHANGED)
        .and_then(|signal| signal.with_sender(sender))
        .and_then(|signal| signal.with_body(vec![SERVICE.into(), old.into(), new.into()]))
        .expect("a signal")
}

/// What the next message on `connection` is to `followed`, and who sent it.
fn next(connection: &mut Connection, followed: &mut Followed) -> (Heard, Option<String>) {
    let message = connection
        .receive(PATIENCE)
        .unwrap_or_else(|error| panic!("received: {}", atomos_error::said(&error)))
        .expect("a message in time");
    let sender = message.sender().map(ToString::to_string);
    (followed.heard(&message), sender)
}

/// `connection` as the follower says the owner: its unique name.
fn owner(connection: &Connection) -> BusName {
    connection.unique_name().clone()
}

/// Verifies: REQ-DBUS-1, REQ-DBUS-2. Technique: scenario. Oracle: specification.
#[test]
fn a_name_is_followed_through_the_broker_and_its_owner_alone_believed() {
    let bus = Bus::start("dbus-owner");
    let mut listener = connected(&bus);
    let mut followed = Followed::follow(&mut listener, SERVICE, PATIENCE)
        .unwrap_or_else(|error| panic!("followed: {}", atomos_error::said(&error)));
    assert_eq!(followed.owner(), None);
    assert_eq!(followed.name().as_ref(), SERVICE);
    // The bus's word to the listener of its own name, kept while the
    // follower's calls waited: the bus's, and nothing of the name's.
    let (heard, sender) = next(&mut listener, &mut followed);
    assert_eq!((heard, sender.as_deref()), (Heard::Other, Some(BUS.word())));
    let interface = MatchRule::new()
        .kind(Kind::Signal)
        .interface(INTERFACE.word())
        .expect("a rule");
    listener.add_match(&interface, PATIENCE).expect("listened");
    let mut service = connected(&bus);
    assert_eq!(
        service
            .request_name(name!("Test"), DO_NOT_QUEUE, PATIENCE)
            .expect("asked"),
        1
    );
    assert_eq!(
        next(&mut listener, &mut followed).0,
        Heard::Owner(Some(owner(&service)))
    );
    assert_eq!(
        followed.heeded(),
        [BUS.word().to_owned(), service.unique_name().to_string()]
    );
    // A stranger's broadcast of the service's interface, one sent to the
    // follower alone past every rule, and the bus's signal forged: each
    // its own, none the service's.
    let mut stranger = connected(&bus);
    let to_follower = listener.unique_name().to_string();
    for message in [
        signal(None),
        signal(Some(&to_follower)),
        changed(BUS.word(), service.unique_name(), stranger.unique_name())
            .with_destination(&to_follower)
            .expect("addressed"),
    ] {
        stranger.send(&message, PATIENCE).expect("sent");
        let (heard, sender) = next(&mut listener, &mut followed);
        assert_eq!(heard, Heard::Other);
        assert_eq!(sender.as_deref(), Some(stranger.unique_name().as_ref()));
        assert_eq!(followed.owner(), Some(&owner(&service)));
    }
    service.send(&signal(None), PATIENCE).expect("sent");
    assert_eq!(next(&mut listener, &mut followed).0, Heard::FromOwner);
    // The service gone: nobody owns the name, and its last word is said.
    drop(service);
    assert_eq!(next(&mut listener, &mut followed).0, Heard::Owner(None));
    assert_eq!(followed.heeded(), [BUS.word().to_owned()]);
    // A name that is no bus name is refused before the bus is asked.
    assert!(matches!(
        Followed::follow(&mut listener, "not a name", PATIENCE),
        Err(Error::Rule(_))
    ));
}

/// The fake bus's answer to the call `asked`, of `body`.
fn answer(peer: &mut Client, asked: &Message, body: Vec<atomos_dbus::value::Value>) {
    let answer = Message::method_return(asked)
        .and_then(|answer| answer.with_sender(BUS.word()))
        .and_then(|answer| answer.with_body(body))
        .expect("an answer");
    peer.send(&answer);
}

/// Verifies: REQ-DBUS-3. Technique: state-transition. Oracle: specification.
///
/// The bus says the name's changes before it answers who owns it, and a
/// change is lost later: the answer is the owner now, each message the
/// follower hears is judged by the owner it came under -- the queue's by the
/// owner before the first change in it, not by the answer -- and asked
/// again, it learns the change lost.
#[test]
fn what_came_before_the_answer_is_judged_by_the_owner_it_came_under() {
    let fake = Scripted::serve(|peer| {
        assert!(peer.authenticate(true).unix_fds);
        peer.welcome();
        let added = peer.message();
        assert_eq!(added.member().map(AsRef::as_ref), Some("AddMatch"));
        assert_eq!(
            added.body().expect("its body"),
            [format!(
                "type='signal',sender='{BUS}',interface='{BUS}',member='{NAME_OWNER_CHANGED}',\
                 path='{BUS_PATH}',arg0='{SERVICE}'"
            )
            .into()]
        );
        answer(peer, &added, Vec::new());
        let asked = peer.message();
        assert_eq!(asked.member().map(AsRef::as_ref), Some("GetNameOwner"));
        // While the follower waits: a word of the service's name's owner
        // to come, its arrival, and its word as the owner.
        let said = |sender: &str| {
            signal(Some(Scripted::UNIQUE))
                .with_sender(sender)
                .expect("from the service")
        };
        peer.send(&said(":1.4"));
        peer.send(&changed(BUS.word(), "", ":1.4"));
        peer.send(&said(":1.4"));
        answer(peer, &asked, vec![":1.4".into()]);
        // Asked again later, the name changed hands meanwhile, its word
        // lost.
        let asked = peer.message();
        assert_eq!(asked.member().map(AsRef::as_ref), Some("GetNameOwner"));
        answer(peer, &asked, vec![":1.7".into()]);
        let asked = peer.message();
        answer(peer, &asked, vec![":1.7".into()]);
    });
    let mut connection = Connection::open(fake.address(), PATIENCE).expect("opened");
    let mut followed = Followed::follow(&mut connection, SERVICE, PATIENCE)
        .unwrap_or_else(|error| panic!("followed: {}", atomos_error::said(&error)));
    // The answer owns the name now; the queue came under nobody, and the
    // arrival in it is past.
    let arrived = BusName::read(":1.4").ok();
    assert_eq!(followed.owner(), arrived.as_ref());
    for expected in [Heard::Other, Heard::Other, Heard::FromOwner] {
        assert_eq!(next(&mut connection, &mut followed).0, expected);
    }
    let lost = BusName::read(":1.7").ok();
    assert_eq!(
        followed
            .ask_again(&mut connection, PATIENCE)
            .expect("asked"),
        Heard::Owner(lost.clone())
    );
    assert_eq!(followed.owner(), lost.as_ref());
    assert_eq!(
        followed
            .ask_again(&mut connection, PATIENCE)
            .expect("asked"),
        Heard::Other
    );
    fake.ended();
}

/// Verifies: REQ-DBUS-2, REQ-DBUS-3. Technique: fault-injection. Oracle: specification.
///
/// More comes while the follower waits for its answer than the connection
/// keeps, and a message is let go: it may have been the change the owner's
/// word before it came under -- the owner leaving -- so that word is
/// nobody's, and what came after the loss is judged by the answer's chain.
#[test]
fn what_came_before_a_message_let_go_is_nobody_s() {
    let fake = Scripted::serve(|peer| {
        assert!(peer.authenticate(true).unix_fds);
        peer.welcome();
        let added = peer.message();
        answer(peer, &added, Vec::new());
        let asked = peer.message();
        let said = |sender: &str| {
            signal(Some(Scripted::UNIQUE))
                .with_sender(sender)
                .expect("from the service")
        };
        peer.send(&changed(BUS.word(), "", ":1.4"));
        peer.send(&said(":1.4"));
        // A stranger's flood: the last of it is more than is kept.
        let loud = signal(Some(Scripted::UNIQUE))
            .with_sender(":1.8")
            .and_then(|loud| loud.with_body(vec!["x".repeat(1 << 20).into()]))
            .expect("a loud signal");
        for _ in 0..QUEUED_BYTES >> 20 {
            peer.send(&loud);
        }
        peer.send(&changed(BUS.word(), ":1.4", ":1.9"));
        peer.send(&said(":1.9"));
        answer(peer, &asked, vec![":1.9".into()]);
    });
    let mut connection = Connection::open(fake.address(), PATIENCE).expect("opened");
    let mut followed = Followed::follow(&mut connection, SERVICE, PATIENCE)
        .unwrap_or_else(|error| panic!("followed: {}", atomos_error::said(&error)));
    assert_eq!(connection.let_go(), 1, "one message let go");
    assert_eq!(followed.owner(), BusName::read(":1.9").ok().as_ref());
    // The arrival, the owner's word and the flood kept: before the loss.
    let kept = 2 + (QUEUED_BYTES >> 20) - 1;
    for _ in 0..kept {
        assert_eq!(next(&mut connection, &mut followed).0, Heard::Other);
    }
    // The change after the loss, past; the new owner's word, its own.
    assert_eq!(next(&mut connection, &mut followed).0, Heard::Other);
    assert_eq!(
        next(&mut connection, &mut followed),
        (Heard::FromOwner, Some(":1.9".to_owned()))
    );
    fake.ended();
}
