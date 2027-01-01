// SPDX-License-Identifier: Apache-2.0

//! The observation read against a compositor of the test's own: the other
//! end of a socket pair, which writes the replies the compositor writes.

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use atomos_compositor_interface::observation::{
    Acknowledgement, Area, Event, Focus, MONOTONIC, Overview, Presentation, Shown, Window,
};
use atomos_json::{Map, Value};
use atomos_testkit::timeout::Timeout;
use atomos_varlink::message::Reply;

use super::{Error, Observer, SOCKET, Seen, Told, now};
use crate::keyboard::tests::Answer;

/// The compositor's end of an observer's connection.
#[derive(Debug)]
pub(crate) struct Compositor {
    stream: UnixStream,
}

impl Compositor {
    /// `event` told, as one more reply to come.
    pub(crate) fn tell(&mut self, event: &Event) {
        self.write(&reply_telling(event));
    }

    /// `reply` written whole, with its NUL.
    pub(crate) fn write(&mut self, reply: &Reply) {
        self.stream.write_all(&framed(reply)).expect("written");
    }

    /// `events` told once `key` is pressed, and not before.
    pub(crate) fn told_when_pressed(&self, key: u16, events: &[Event]) -> Answer {
        Answer {
            key,
            to: self.stream.try_clone().expect("a second handle"),
            bytes: events
                .iter()
                .flat_map(|event| framed(&reply_telling(event)))
                .collect(),
        }
    }

    /// The call the observer sent, without its NUL.
    pub(crate) fn asked(&mut self) -> String {
        let mut asked = Vec::new();
        let mut byte = [0_u8];
        loop {
            self.stream.read_exact(&mut byte).expect("read");
            if byte[0] == 0 {
                return String::from_utf8(asked).expect("UTF-8");
            }
            asked.push(byte[0]);
        }
    }
}

/// The reply that tells `event`, one more to come.
fn reply_telling(event: &Event) -> Reply {
    Reply {
        parameters: event.parameters(),
        continues: true,
        error: None,
    }
}

/// `reply` as it is written: its JSON and its NUL.
fn framed(reply: &Reply) -> Vec<u8> {
    let mut bytes = reply.json();
    bytes.push(0);
    bytes
}

/// An observer, and the compositor it observes.
pub(crate) fn observed() -> (Observer, Compositor) {
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let observer = Observer::over(ours, Timeout::Answer.duration()).expect("asked");
    (observer, Compositor { stream: theirs })
}

/// App window `number` of `app`, on one output.
pub(crate) fn window(number: u32, app: &str) -> Window {
    Window {
        number,
        app: Some(app.to_owned()),
        unit: Some(format!("app-{app}.service")),
        shown: vec![Shown {
            output: "Virtual-1".to_owned(),
            area: Area {
                x: 10,
                y: 20,
                width: 640,
                height: 480,
            },
        }],
    }
}

/// Window `number`'s first frame, presented at `at` on the monotonic
/// clock.
pub(crate) fn presented(number: u32, at: Duration) -> Event {
    Event::Presented(Presentation {
        number,
        seconds: at.as_secs(),
        nanoseconds: at.subsec_nanos(),
        clock: MONOTONIC,
    })
}

#[test]
fn the_observer_asks_for_every_event_to_come() {
    let (_observer, mut compositor) = observed();
    let asked: Value = atomos_json::from_str(&compositor.asked()).expect("JSON");
    assert_eq!(
        asked,
        atomos_json::json!({
            "method": "de.ts13.atomos.Compositor.Observation.Observe",
            "parameters": {},
            "more": true
        })
    );
    assert_eq!(
        SOCKET,
        "/run/atomos-desktop/de.ts13.atomos.Compositor.Observation"
    );
}

#[test]
fn every_event_told_is_read_into_what_is_seen() {
    let (mut observer, mut compositor) = observed();
    assert_eq!(*observer.seen(), Seen::default());
    let mut moved = window(3, "de.ts13.atomos.Calculator");
    moved.shown[0].area.x = 99;
    let acknowledgement = Acknowledgement {
        number: 3,
        serial: 7,
        width: 640,
        height: 480,
    };
    let overview = Overview {
        open: true,
        search_focused: true,
    };
    let events = [
        Event::Locked(false),
        Event::Mapped(window(3, "de.ts13.atomos.Calculator")),
        Event::Mapped(window(4, "de.ts13.atomos.Files")),
        Event::Placed(moved.clone()),
        presented(3, Duration::from_millis(1_500)),
        Event::Acknowledged(acknowledgement),
        Event::Focus(Focus::Window(3)),
        Event::Overview(overview),
        Event::Idle(true),
    ];
    let before = now().expect("the clock");
    for event in &events {
        compositor.tell(event);
    }
    for event in &events {
        let Told { event: told, at } = observer
            .next("an event", Timeout::Answer.duration())
            .expect("told");
        assert_eq!(&told, event);
        assert!(at >= before);
    }
    let seen = observer.seen();
    assert_eq!(seen.locked, Some(false));
    assert_eq!(seen.windows[&3], moved);
    assert_eq!(seen.presented[&3].seconds, 1);
    assert_eq!(seen.acknowledged[&3], acknowledgement);
    assert_eq!(seen.focus, Some(Focus::Window(3)));
    assert_eq!(seen.overview, Some(overview));
    assert_eq!(seen.idle, Some(true));
    assert_eq!(
        seen.windows_of("de.ts13.atomos.Files")
            .map(|window| window.number)
            .collect::<Vec<_>>(),
        [4]
    );
    // A window unmapped takes what was seen of it along.
    compositor.tell(&Event::Unmapped(3));
    observer
        .next("an unmapping", Timeout::Answer.duration())
        .expect("told");
    let seen = observer.seen();
    assert_eq!(seen.windows.keys().copied().collect::<Vec<_>>(), [4]);
    assert!(seen.presented.is_empty());
    assert!(seen.acknowledged.is_empty());
    assert_eq!(seen.windows_of("de.ts13.atomos.Calculator").count(), 0);
}

#[test]
fn a_wait_reads_until_what_it_waits_for_is_seen() {
    let (mut observer, mut compositor) = observed();
    compositor.tell(&Event::Idle(false));
    compositor.tell(&Event::Locked(true));
    compositor.tell(&Event::Locked(false));
    compositor.tell(&Event::Idle(true));
    let unlocked = observer
        .until("the session unlocked", Timeout::Answer.duration(), |seen| {
            (seen.locked == Some(false)).then_some("unlocked")
        })
        .expect("unlocked");
    assert_eq!(unlocked, "unlocked");
    // It read no further than the event it waited for.
    assert_eq!(observer.seen().idle, Some(false));
    // What is seen already ends a wait at once, nothing read.
    let again = observer
        .until("the session unlocked", Duration::ZERO, |seen| seen.locked)
        .expect("seen already");
    assert!(!again);
    assert_eq!(observer.seen().idle, Some(false));
}

/// Requirement: the driver types on a virtual device only once the
/// session took it -- the compositor's word that libinput added the
/// node's device, told after the observer saw the session as
/// it is -- and never on a word of another node, or of the same node taken
/// before. Technique: equivalence partitioning of what is told. Oracle:
/// the nodes told, in order.
#[test]
fn a_device_is_known_taken_by_the_compositor_s_word_for_its_node_alone() {
    let (mut observer, mut compositor) = observed();
    compositor.tell(&Event::Locked(false));
    compositor.tell(&Event::Idle(true));
    observer
        .observing(Timeout::Answer.duration())
        .expect("the session as it is");
    // A node taken before the device was made, and another node, are
    // not its take.
    compositor.tell(&Event::Attached("event5".to_owned()));
    observer.caught_up().expect("read");
    let before = observer.seen().attached.len();
    assert_eq!(before, 1);
    compositor.tell(&Event::Attached("event6".to_owned()));
    let untold = observer
        .took("event5", before, Duration::ZERO)
        .expect_err("not its take");
    assert_eq!(
        untold.to_string(),
        "not told within 0 ms: the session's take of event5"
    );
    compositor.tell(&Event::Attached("event5".to_owned()));
    observer
        .took("event5", before, Timeout::Answer.duration())
        .expect("taken");
    assert_eq!(observer.seen().attached, ["event5", "event6", "event5"]);
}

#[test]
fn a_wait_whose_bound_passes_says_what_was_not_told() {
    let (mut observer, mut compositor) = observed();
    compositor.tell(&Event::Locked(true));
    let untold = observer
        .until("the session unlocked", Duration::ZERO, |seen| {
            (seen.locked == Some(false)).then_some(())
        })
        .expect_err("untold");
    assert!(matches!(&untold, Error::Untold { within, .. } if within.is_zero()));
    assert_eq!(
        untold.to_string(),
        "not told within 0 ms: the session unlocked"
    );
    let untold = observer
        .next("anything", Duration::ZERO)
        .expect_err("untold");
    assert_eq!(untold.to_string(), "not told within 0 ms: anything");
}

#[test]
fn a_refusal_an_end_and_what_is_no_event_end_the_observation() {
    let (mut observer, mut compositor) = observed();
    compositor.write(&Reply::failed(
        "org.varlink.service.ExpectedMore",
        Map::new(),
    ));
    let refused = observer
        .next("an event", Timeout::Answer.duration())
        .expect_err("refused");
    assert_eq!(
        refused.to_string(),
        "the compositor refused the observation with org.varlink.service.ExpectedMore"
    );

    let (mut observer, mut compositor) = observed();
    let mut parameters = Map::new();
    parameters.insert("weather".to_owned(), Value::Bool(true));
    compositor.write(&Reply {
        parameters,
        continues: true,
        error: None,
    });
    let malformed = observer
        .next("an event", Timeout::Answer.duration())
        .expect_err("malformed");
    assert!(matches!(malformed, Error::Malformed(_)));
    assert_eq!(
        malformed.to_string(),
        "the compositor told what is no event"
    );

    // A last reply ends the observation, its event unread.
    let (mut observer, mut compositor) = observed();
    compositor.write(&Reply::new(Event::Idle(true).parameters()));
    let ended = observer
        .next("an event", Timeout::Answer.duration())
        .expect_err("ended");
    assert!(matches!(ended, Error::Ended));
    assert_eq!(observer.seen().idle, None);

    let (mut observer, compositor) = observed();
    drop(compositor);
    let ended = observer
        .until("anything", Timeout::Answer.duration(), |_| None::<()>)
        .expect_err("ended");
    assert_eq!(ended.to_string(), "the compositor ended the observation");

    // A message that is no Varlink reply fails the connection.
    let (mut observer, mut compositor) = observed();
    compositor.stream.write_all(b"no reply\0").expect("written");
    let failed = observer
        .next("an event", Timeout::Answer.duration())
        .expect_err("failed");
    assert!(matches!(failed, Error::Connection(_)), "{failed:?}");
}

#[test]
fn an_observation_no_compositor_serves_is_unreached() {
    let directory = atomos_testkit::shallow::directory("observer").expect("a directory");
    let path = directory.path().join("observation");
    let unreached = Observer::connect(&path, Timeout::Answer.duration()).expect_err("unreached");
    assert_eq!(
        unreached.to_string(),
        format!(
            "the compositor's observation at {} could not be reached",
            path.display()
        )
    );
    // A socket that answers is reached, and the observation asked of it as
    // of any connection: with more to come.
    let _listening = std::os::unix::net::UnixListener::bind(&path).expect("bound");
    drop(Observer::connect(&path, Timeout::Answer.duration()).expect("connected"));
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    let observer = Observer::over(ours, Timeout::Answer.duration()).expect("asked");
    let mut compositor = Compositor { stream: theirs };
    assert!(compositor.asked().contains("\"more\":true"));
    drop(observer);
    // A connection that fails on a write says so.
    let (ours, theirs) = UnixStream::pair().expect("a pair");
    drop(theirs);
    let failed = Observer::over(ours, Timeout::Answer.duration()).expect_err("failed");
    assert!(matches!(failed, Error::Connection(_)));
    assert_eq!(failed.to_string(), "the compositor's observation failed");
    assert_eq!(
        Error::Clock(atomos_syscall_process::Errno::INVAL).to_string(),
        "the monotonic clock was not read"
    );
}
