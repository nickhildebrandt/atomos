// SPDX-License-Identifier: Apache-2.0

//! An app opened as a person opens it, against a compositor of the test's
//! own that tells beforehand what a session tells as it is typed into,
//! and a keyboard that keeps what it sent.

use std::time::Duration;

use atomos_compositor_interface::observation::{Event, Overview, Presentation};
use atomos_syscall::uinput::{KEY_A, KEY_D, KEY_ENTER, KEY_LEFT_META, KEY_LEFT_SHIFT};
use atomos_testkit::timeout::Timeout;

use super::{App, Error, Refusal, open_as_a_person};
use crate::keyboard::Keyboard;
use crate::keyboard::tests::{Keeping, Kept};
use crate::observer::tests::{Compositor, observed, presented, window};
use crate::observer::{self, Observer, now};

/// The app the tests open: a name of one capital and one small letter.
const APP: App<'static> = App {
    name: "Da",
    id: "de.ts13.atomos.Da",
};

/// The overview, `open` or not, its search focused where it is.
const fn overview(open: bool) -> Event {
    Event::Overview(Overview {
        open,
        search_focused: open,
    })
}

/// A keyboard that keeps what it sent, an observer, and its compositor.
fn person() -> (Keeping, Observer, Compositor) {
    let (observer, compositor) = observed();
    (Keeping::default(), observer, compositor)
}

/// The keyboard `maker` makes.
fn typing(maker: &Keeping) -> Keyboard<Kept> {
    Keyboard::made_by(maker).expect("made")
}

/// `before` told now, and `after` once Return is pressed: a session that
/// answers Return as the compositor does.
fn tells(maker: &Keeping, compositor: &mut Compositor, before: &[Event], after: &[Event]) {
    for event in before {
        compositor.tell(event);
    }
    maker
        .answer
        .replace(Some(compositor.told_when_pressed(KEY_ENTER, after)));
}

/// What the keys of `Da` and Return are, pressed and let go.
fn typed_da() -> Vec<(u16, bool)> {
    vec![
        (KEY_LEFT_SHIFT, true),
        (KEY_D, true),
        (KEY_D, false),
        (KEY_LEFT_SHIFT, false),
        (KEY_A, true),
        (KEY_A, false),
        (KEY_ENTER, true),
        (KEY_ENTER, false),
    ]
}

#[test]
fn an_app_is_opened_by_super_its_name_and_return_and_its_moments_are_recorded() {
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    // An hour on: a presentation time after Return, whenever it is pressed.
    let later = now().expect("the clock") + Duration::from_hours(1);
    tells(
        &maker,
        &mut compositor,
        &[
            Event::Mapped(window(2, APP.id)),
            Event::Locked(false),
            overview(false),
            overview(true),
            Event::Idle(false),
        ],
        &[
            overview(false),
            Event::Mapped(window(9, "de.ts13.atomos.Files")),
            Event::Placed(window(2, APP.id)),
            Event::Mapped(window(5, APP.id)),
            presented(2, later),
            presented(5, later),
        ],
    );
    let opened = open_as_a_person(
        &mut keyboard,
        &mut observer,
        APP,
        Timeout::Answer.duration(),
    )
    .expect("opened");
    assert_eq!(opened.window, window(5, APP.id));
    let spans = opened.spans;
    assert!(spans.overview_closed <= spans.mapped);
    assert!(spans.mapped <= spans.told_presented);
    // The presentation time is the compositor's, not the moment it was
    // read: an hour after the test began, here.
    assert!(spans.told_presented < spans.presented);
    assert!(spans.presented <= Duration::from_hours(1));
    let mut sent = vec![(KEY_LEFT_META, true), (KEY_LEFT_META, false)];
    sent.extend(typed_da());
    assert_eq!(*maker.sent.borrow(), sent);
    assert!(keyboard.held().is_empty());
}

#[test]
fn an_overview_open_with_its_search_focused_is_typed_into_without_super() {
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    let later = now().expect("the clock") + Duration::from_hours(1);
    tells(
        &maker,
        &mut compositor,
        &[Event::Locked(false), overview(true)],
        &[
            presented(5, later),
            Event::Mapped(window(5, APP.id)),
            overview(false),
        ],
    );
    let opened = open_as_a_person(
        &mut keyboard,
        &mut observer,
        APP,
        Timeout::Answer.duration(),
    )
    .expect("opened");
    assert_eq!(opened.window.number, 5);
    // The overview was read closed after the window was mapped.
    assert!(opened.spans.mapped <= opened.spans.overview_closed);
    assert_eq!(*maker.sent.borrow(), typed_da());
}

#[test]
fn a_compositor_that_ends_after_the_name_was_typed_ends_the_opening() {
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    // It ended once Return was pressed, the window not yet told: the
    // opening ends with it, its keys typed and let go.
    tells(
        &maker,
        &mut compositor,
        &[Event::Locked(false), overview(true)],
        &[overview(false)],
    );
    drop(compositor);
    let ended = open_as_a_person(
        &mut keyboard,
        &mut observer,
        APP,
        Timeout::Answer.duration(),
    )
    .expect_err("ended");
    assert!(
        matches!(ended, Error::Observation(observer::Error::Ended)),
        "{ended:?}"
    );
    assert_eq!(*maker.sent.borrow(), typed_da());
    assert!(keyboard.held().is_empty());
}

#[test]
fn a_locked_session_is_typed_nothing_into() {
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    compositor.tell(&Event::Locked(true));
    compositor.tell(&overview(false));
    drop(compositor);
    let refused = open_as_a_person(
        &mut keyboard,
        &mut observer,
        APP,
        Timeout::Answer.duration(),
    )
    .expect_err("refused");
    assert!(matches!(refused, Error::Refused(Refusal::Locked)));
    assert_eq!(refused.to_string(), "the app was not opened");
    assert_eq!(
        Refusal::Locked.to_string(),
        "the session is locked, so nothing is typed: its keys would go to the lock screen"
    );
    assert!(maker.sent.borrow().is_empty());
}

#[test]
fn a_session_locked_while_the_name_is_typed_is_never_pressed_return_into() {
    // Locked once the name's first key is pressed: the rest of the name
    // is typed before it is read, Return never.
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    compositor.tell(&Event::Locked(false));
    compositor.tell(&overview(true));
    maker.answer.replace(Some(
        compositor.told_when_pressed(KEY_LEFT_SHIFT, &[Event::Locked(true), overview(false)]),
    ));
    let refused = open_as_a_person(
        &mut keyboard,
        &mut observer,
        APP,
        Timeout::Answer.duration(),
    )
    .expect_err("refused");
    assert!(
        matches!(refused, Error::Refused(Refusal::Locked)),
        "{refused:?}"
    );
    let typed = typed_da();
    assert_eq!(*maker.sent.borrow(), typed[..typed.len() - 2]);
    assert!(keyboard.held().is_empty());
}

#[test]
fn a_search_that_lost_the_keyboard_while_the_name_is_typed_is_never_pressed_return_into() {
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    compositor.tell(&Event::Locked(false));
    compositor.tell(&overview(true));
    let unfocused = Overview {
        open: true,
        search_focused: false,
    };
    maker.answer.replace(Some(
        compositor.told_when_pressed(KEY_A, &[Event::Overview(unfocused)]),
    ));
    let refused = open_as_a_person(
        &mut keyboard,
        &mut observer,
        APP,
        Timeout::Answer.duration(),
    )
    .expect_err("refused");
    assert!(
        matches!(refused, Error::Refused(Refusal::NoSearch(Some(overview))) if overview == unfocused),
        "{refused:?}"
    );
    assert!(!maker.sent.borrow().contains(&(KEY_ENTER, true)));
    assert!(keyboard.held().is_empty());
    // A compositor that ended while the name was typed: no Return either.
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    compositor.tell(&Event::Locked(false));
    compositor.tell(&overview(true));
    compositor.write(&atomos_varlink::message::Reply::new(
        Event::Idle(true).parameters(),
    ));
    let ended = open_as_a_person(
        &mut keyboard,
        &mut observer,
        APP,
        Timeout::Answer.duration(),
    )
    .expect_err("ended");
    assert!(
        matches!(ended, Error::Observation(observer::Error::Ended)),
        "{ended:?}"
    );
    assert!(!maker.sent.borrow().contains(&(KEY_ENTER, true)));
}

#[test]
fn an_overview_whose_search_is_not_focused_is_typed_nothing_into() {
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    compositor.tell(&Event::Locked(false));
    compositor.tell(&overview(false));
    drop(compositor);
    let refused = open_as_a_person(
        &mut keyboard,
        &mut observer,
        APP,
        Timeout::Answer.duration(),
    )
    .expect_err("refused");
    let Error::Refused(refusal) = refused else {
        panic!("not a refusal: {refused:?}");
    };
    assert_eq!(
        refusal.to_string(),
        "the overview was not told open with its search focused, so nothing is typed: it was \
         closed"
    );
    // Super alone was pressed, and let go.
    assert_eq!(
        *maker.sent.borrow(),
        [(KEY_LEFT_META, true), (KEY_LEFT_META, false)]
    );
    for (overview, said) in [
        (None, "never told"),
        (
            Some(Overview {
                open: true,
                search_focused: false,
            }),
            "open, its search not focused",
        ),
        (
            Some(Overview {
                open: true,
                search_focused: true,
            }),
            "open, its search focused",
        ),
    ] {
        assert!(Refusal::NoSearch(overview).to_string().ends_with(said));
    }
}

#[test]
fn a_session_that_says_nothing_is_no_refusal_but_its_silence() {
    // A session never told locked or not: the wait's own error.
    let (maker, mut observer, compositor) = person();
    let mut keyboard = typing(&maker);
    drop(compositor);
    let ended = open_as_a_person(
        &mut keyboard,
        &mut observer,
        APP,
        Timeout::Answer.duration(),
    )
    .expect_err("ended");
    assert!(matches!(ended, Error::Observation(observer::Error::Ended)));
    assert_eq!(
        ended.to_string(),
        "the compositor's observation did not tell the app opened"
    );
    // Unlocked, the overview never told.
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    compositor.tell(&Event::Locked(false));
    drop(compositor);
    let ended = open_as_a_person(
        &mut keyboard,
        &mut observer,
        APP,
        Timeout::Answer.duration(),
    )
    .expect_err("ended");
    assert!(matches!(ended, Error::Observation(observer::Error::Ended)));
    // The overview told open, its search never focused, and a reply that
    // is no event: the observation's failure, not a refusal.
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    compositor.tell(&Event::Locked(false));
    compositor.tell(&Event::Overview(Overview {
        open: true,
        search_focused: false,
    }));
    compositor.write(&atomos_varlink::message::Reply {
        parameters: atomos_json::Map::new(),
        continues: true,
        error: None,
    });
    let malformed = open_as_a_person(
        &mut keyboard,
        &mut observer,
        APP,
        Timeout::Answer.duration(),
    )
    .expect_err("malformed");
    assert!(matches!(
        malformed,
        Error::Observation(observer::Error::Malformed(_))
    ));
    assert!(maker.sent.borrow().is_empty());
}

#[test]
fn a_name_without_keys_is_refused_before_any_key_or_read() {
    let (maker, mut observer, _compositor) = person();
    let mut keyboard = typing(&maker);
    let refused = open_as_a_person(
        &mut keyboard,
        &mut observer,
        App {
            name: "2048",
            id: "de.ts13.atomos.Game",
        },
        Duration::ZERO,
    )
    .expect_err("untypable");
    assert!(matches!(refused, Error::Untypable(_)));
    assert_eq!(refused.to_string(), "the app's name cannot be typed");
    assert!(maker.sent.borrow().is_empty());
}

#[test]
fn an_app_not_told_open_within_the_bound_says_what_was_not_told() {
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    tells(
        &maker,
        &mut compositor,
        &[Event::Locked(false), overview(true)],
        &[overview(false)],
    );
    let untold =
        open_as_a_person(&mut keyboard, &mut observer, APP, Duration::ZERO).expect_err("untold");
    let Error::Observation(untold) = untold else {
        panic!("not the observation's: {untold:?}");
    };
    assert_eq!(
        untold.to_string(),
        "not told within 0 ms: de.ts13.atomos.Da: its window mapped, its first frame presented"
    );
    assert_eq!(*maker.sent.borrow(), typed_da());
    // Nothing told after Return at all.
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    compositor.tell(&Event::Locked(false));
    compositor.tell(&overview(true));
    let untold =
        open_as_a_person(&mut keyboard, &mut observer, APP, Duration::ZERO).expect_err("untold");
    let Error::Observation(observer::Error::Untold { what, .. }) = untold else {
        panic!("not untold: {untold:?}");
    };
    assert_eq!(
        what,
        "de.ts13.atomos.Da: the overview closed, its window mapped, its first frame presented"
    );
}

#[test]
fn a_presentation_on_another_clock_gives_no_span() {
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    tells(
        &maker,
        &mut compositor,
        &[Event::Locked(false), overview(true)],
        &[
            overview(false),
            Event::Mapped(window(5, APP.id)),
            Event::Presented(Presentation {
                number: 5,
                seconds: 1,
                nanoseconds: 0,
                clock: 0,
            }),
        ],
    );
    let other = open_as_a_person(
        &mut keyboard,
        &mut observer,
        APP,
        Timeout::Answer.duration(),
    )
    .expect_err("another clock");
    assert!(matches!(other, Error::Clock(0)));
    assert_eq!(
        other.to_string(),
        "the compositor presented on clock 0, not on the monotonic one"
    );
}

#[test]
fn a_key_the_device_refuses_is_said_and_every_key_is_let_go_again() {
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    keyboard.device().refused.borrow_mut().push(KEY_LEFT_META);
    compositor.tell(&Event::Locked(false));
    compositor.tell(&overview(false));
    let refused = open_as_a_person(
        &mut keyboard,
        &mut observer,
        APP,
        Timeout::Answer.duration(),
    )
    .expect_err("refused");
    assert!(matches!(refused, Error::Injector(_)));
    assert_eq!(refused.to_string(), "a key was not typed");
    // Super is held still, tried again on the way out, and let go once
    // the device takes it.
    assert_eq!(
        keyboard.held().iter().copied().collect::<Vec<_>>(),
        [KEY_LEFT_META]
    );
    keyboard.device().refused.borrow_mut().clear();
    drop(keyboard);
    assert_eq!(maker.sent.borrow().last(), Some(&(KEY_LEFT_META, false)));
}

#[test]
fn an_app_opened_whose_key_stays_held_says_so() {
    let (maker, mut observer, mut compositor) = person();
    let mut keyboard = typing(&maker);
    let later = now().expect("the clock") + Duration::from_hours(1);
    tells(
        &maker,
        &mut compositor,
        &[Event::Locked(false), overview(true)],
        &[
            overview(false),
            Event::Mapped(window(5, APP.id)),
            presented(5, later),
        ],
    );
    // Shift pressed before, and never let go by the device: the app opens,
    // and the key still held is said.
    keyboard.press(KEY_LEFT_SHIFT).expect("pressed");
    keyboard.device().refused.borrow_mut().push(KEY_LEFT_SHIFT);
    let held = open_as_a_person(
        &mut keyboard,
        &mut observer,
        App {
            name: "a",
            id: APP.id,
        },
        Timeout::Answer.duration(),
    )
    .expect_err("held");
    assert!(matches!(held, Error::Injector(_)));
    keyboard.device().refused.borrow_mut().clear();
}
