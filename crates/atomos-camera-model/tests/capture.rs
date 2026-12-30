// SPDX-License-Identifier: GPL-3.0-or-later

//! The capture's states: the table of commands each allows, the moves
//! each event makes, the countdown and the code mode, and what holds over
//! any sequence of events.

use atomos_camera_model::capture::{Command, Event, Mode, State, after, allows};
use proptest::prelude::*;

#[test]
fn every_state_has_a_word_of_its_own_which_the_window_says() {
    // The words as the journal reads them, in the order of the table.
    let words = State::ALL.map(State::word);
    assert_eq!(
        words,
        [
            "asking",
            "unserved",
            "refused",
            "absent",
            "opening",
            "viewing",
            "counting",
            "photographing",
            "recording",
            "finishing",
            "failed"
        ]
    );
    // One definition of the words for the window and its readers: the
    // journal catalogue's, said by the window and heard by a reader.
    assert_eq!(words, atomos_journal::message::camera::state::ALL);
    for state in State::ALL {
        assert_eq!(
            atomos_journal::message::camera::heard_window_state(&state.said()),
            Some(state.word())
        );
    }
    assert_eq!(State::Viewing.said(), "the window's state: viewing");
}

#[test]
fn every_state_allows_the_commands_of_its_row() {
    // The module's table: picture, start, stop, switch, mode, count,
    // cancel.
    let rows: [(State, [bool; 7]); 11] = [
        (State::Asking, [false; 7]),
        (
            State::Unserved,
            [false, false, false, false, true, false, false],
        ),
        (State::Refused, [false; 7]),
        (
            State::Absent,
            [false, false, false, false, true, false, false],
        ),
        (
            State::Opening,
            [false, false, false, true, true, false, false],
        ),
        (State::Viewing, [true, true, false, true, true, true, false]),
        (
            State::Counting,
            [false, false, false, false, false, false, true],
        ),
        (State::Photographing, [false; 7]),
        (
            State::Recording,
            [false, false, true, false, false, false, false],
        ),
        (State::Finishing, [false; 7]),
        (
            State::Failed,
            [false, false, false, true, true, false, false],
        ),
    ];
    assert_eq!(rows.map(|(state, _)| state), State::ALL);
    for (state, allowed) in rows {
        for (command, expected) in Command::ALL.into_iter().zip(allowed) {
            // A picture only in picture mode, a video only in video mode,
            // a countdown in either and never in the code mode.
            let in_mode = |mode| allows(state, mode, command);
            let wanted = match command {
                Command::TakePicture => [expected, false, false],
                Command::StartRecording => [false, expected, false],
                Command::Count => [expected, expected, false],
                _ => [expected, expected, expected],
            };
            assert_eq!(Mode::ALL.map(in_mode), wanted, "{state:?} {command:?}");
        }
    }
}

#[test]
fn every_event_moves_the_state_as_the_module_says() {
    use Command::{StartRecording, StopRecording, TakePicture};
    use Mode::{Picture, Video};
    let rows = [
        (
            State::Asking,
            Picture,
            Event::Granted { cameras: 0 },
            State::Absent,
        ),
        (
            State::Asking,
            Picture,
            Event::Granted { cameras: 2 },
            State::Opening,
        ),
        (State::Asking, Picture, Event::Denied, State::Refused),
        (State::Asking, Picture, Event::Unserved, State::Unserved),
        (State::Unserved, Video, Event::Served, State::Asking),
        (State::Opening, Picture, Event::Streaming, State::Viewing),
        (
            State::Viewing,
            Picture,
            Event::Command(TakePicture),
            State::Photographing,
        ),
        (
            State::Viewing,
            Video,
            Event::Command(TakePicture),
            State::Viewing,
        ),
        (
            State::Photographing,
            Picture,
            Event::Written,
            State::Viewing,
        ),
        (
            State::Viewing,
            Video,
            Event::Command(StartRecording),
            State::Recording,
        ),
        (
            State::Viewing,
            Picture,
            Event::Command(StartRecording),
            State::Viewing,
        ),
        (
            State::Recording,
            Video,
            Event::Command(StopRecording),
            State::Finishing,
        ),
        (State::Finishing, Video, Event::Written, State::Viewing),
    ];
    for (state, mode, event, expected) in rows {
        assert_eq!(
            after(state, mode, event),
            expected,
            "{state:?} {mode:?} {event:?}"
        );
    }
    assert_eq!(State::default(), State::Asking);
    assert_eq!(Mode::default(), Mode::Picture);
    assert_eq!(
        Mode::ALL.map(Mode::word),
        ["picture", "video", "qr-detection"]
    );
}

#[test]
fn a_mode_is_read_from_its_nick_and_any_other_is_the_picture_mode() {
    for mode in Mode::ALL {
        assert_eq!(Mode::of(mode.word()), mode);
    }
    assert_eq!(Mode::of("panorama"), Mode::Picture);
    assert_eq!(Mode::of(""), Mode::Picture);
}

#[test]
fn a_countdown_defers_the_shutter_s_command_and_takes_nothing_else() {
    use Command::{Cancel, ChangeMode, Count, StartRecording, SwitchCamera, TakePicture};
    use Mode::{Code, Picture, Video};
    let rows = [
        (
            State::Viewing,
            Picture,
            Event::Command(Count),
            State::Counting,
        ),
        (
            State::Viewing,
            Video,
            Event::Command(Count),
            State::Counting,
        ),
        (State::Viewing, Code, Event::Command(Count), State::Viewing),
        (State::Counting, Picture, Event::Elapsed, State::Viewing),
        (
            State::Counting,
            Video,
            Event::Command(Cancel),
            State::Viewing,
        ),
        (State::Viewing, Picture, Event::Elapsed, State::Viewing),
        (
            State::Viewing,
            Picture,
            Event::Command(Cancel),
            State::Viewing,
        ),
        (
            State::Counting,
            Picture,
            Event::Command(TakePicture),
            State::Counting,
        ),
        (
            State::Counting,
            Video,
            Event::Command(StartRecording),
            State::Counting,
        ),
        (
            State::Counting,
            Picture,
            Event::Command(SwitchCamera),
            State::Counting,
        ),
        (
            State::Counting,
            Picture,
            Event::Command(ChangeMode),
            State::Counting,
        ),
        (
            State::Counting,
            Picture,
            Event::Command(Count),
            State::Counting,
        ),
        (State::Counting, Picture, Event::Failure, State::Failed),
        (
            State::Counting,
            Picture,
            Event::Lost { cameras: 0 },
            State::Absent,
        ),
        (
            State::Counting,
            Video,
            Event::Lost { cameras: 1 },
            State::Opening,
        ),
        (State::Counting, Picture, Event::Cameras(0), State::Absent),
        (State::Counting, Picture, Event::Cameras(2), State::Counting),
        (State::Counting, Picture, Event::Streaming, State::Counting),
        (State::Recording, Video, Event::Elapsed, State::Recording),
    ];
    for (state, mode, event, expected) in rows {
        assert_eq!(
            after(state, mode, event),
            expected,
            "{state:?} {mode:?} {event:?}"
        );
    }
}

#[test]
fn the_code_mode_takes_no_capture_and_keeps_the_camera_s_moves() {
    use Command::{SwitchCamera, TakePicture};
    use Mode::Code;
    assert_eq!(
        after(State::Viewing, Code, Event::Command(TakePicture)),
        State::Viewing
    );
    assert_eq!(
        after(State::Viewing, Code, Event::Command(SwitchCamera)),
        State::Opening
    );
    assert!(allows(State::Viewing, Code, Command::ChangeMode));
    assert!(!allows(State::Viewing, Code, Command::StartRecording));
}

#[test]
fn cameras_coming_and_going_switching_and_failures_move_the_state() {
    use Command::SwitchCamera;
    use Mode::{Picture, Video};
    let rows = [
        (State::Viewing, Picture, Event::Cameras(0), State::Absent),
        (State::Opening, Picture, Event::Cameras(0), State::Absent),
        (State::Failed, Picture, Event::Cameras(0), State::Absent),
        (State::Absent, Picture, Event::Cameras(0), State::Absent),
        (State::Recording, Video, Event::Cameras(0), State::Recording),
        (State::Absent, Picture, Event::Cameras(1), State::Opening),
        (State::Failed, Picture, Event::Cameras(1), State::Opening),
        (State::Viewing, Picture, Event::Cameras(3), State::Viewing),
        (
            State::Viewing,
            Picture,
            Event::Command(SwitchCamera),
            State::Opening,
        ),
        (
            State::Failed,
            Video,
            Event::Command(SwitchCamera),
            State::Opening,
        ),
        (
            State::Opening,
            Video,
            Event::Command(SwitchCamera),
            State::Opening,
        ),
        (State::Opening, Picture, Event::Failure, State::Failed),
        (State::Viewing, Picture, Event::Failure, State::Failed),
        (State::Photographing, Picture, Event::Failure, State::Failed),
        (State::Recording, Video, Event::Failure, State::Failed),
        (State::Recording, Video, Event::Written, State::Viewing),
        (State::Asking, Picture, Event::Failure, State::Failed),
        (
            State::Viewing,
            Picture,
            Event::Lost { cameras: 0 },
            State::Absent,
        ),
        (
            State::Recording,
            Video,
            Event::Lost { cameras: 2 },
            State::Opening,
        ),
        (
            State::Failed,
            Picture,
            Event::Lost { cameras: 1 },
            State::Opening,
        ),
        (
            State::Absent,
            Picture,
            Event::Lost { cameras: 1 },
            State::Absent,
        ),
        (
            State::Refused,
            Picture,
            Event::Lost { cameras: 1 },
            State::Refused,
        ),
        (State::Finishing, Video, Event::Failure, State::Failed),
        (State::Absent, Picture, Event::Failure, State::Absent),
        (
            State::Refused,
            Picture,
            Event::Granted { cameras: 1 },
            State::Refused,
        ),
        (
            State::Viewing,
            Picture,
            Event::Command(Command::ChangeMode),
            State::Viewing,
        ),
    ];
    for (state, mode, event, expected) in rows {
        assert_eq!(
            after(state, mode, event),
            expected,
            "{state:?} {mode:?} {event:?}"
        );
    }
}

/// Any event.
fn any_event() -> impl Strategy<Value = Event> {
    prop_oneof![
        (0_usize..3).prop_map(|cameras| Event::Granted { cameras }),
        Just(Event::Denied),
        Just(Event::Unserved),
        Just(Event::Served),
        (0_usize..3).prop_map(Event::Cameras),
        Just(Event::Streaming),
        prop::sample::select(Command::ALL.to_vec()).prop_map(Event::Command),
        Just(Event::Written),
        Just(Event::Failure),
        Just(Event::Elapsed),
        (0_usize..3).prop_map(|cameras| Event::Lost { cameras }),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn over_any_events_the_capture_keeps_its_invariants(
        events in prop::collection::vec((any_event(), prop::sample::select(Mode::ALL.to_vec())), 0..40)
    ) {
        let mut state = State::Asking;
        for (event, mode) in events {
            let next = after(state, mode, event);
            // Refused takes nothing back.
            if state == State::Refused {
                prop_assert_eq!(next, State::Refused);
            }
            // A video starts only from the viewfinder in video mode, a
            // picture only in picture mode.
            if next == State::Recording && state != State::Recording {
                prop_assert_eq!((state, mode, event), (State::Viewing, Mode::Video, Event::Command(Command::StartRecording)));
            }
            if next == State::Photographing && state != State::Photographing {
                prop_assert_eq!((state, mode, event), (State::Viewing, Mode::Picture, Event::Command(Command::TakePicture)));
            }
            // A countdown starts only from the viewfinder, never in the
            // code mode, and ends only in the viewfinder or as the camera
            // goes.
            if next == State::Counting && state != State::Counting {
                prop_assert_eq!((state, event), (State::Viewing, Event::Command(Command::Count)));
                prop_assert!(mode != Mode::Code);
            }
            if state == State::Counting && next != State::Counting {
                prop_assert!(matches!(next, State::Viewing | State::Failed | State::Absent | State::Opening));
            }
            // A bus without the portal is known only by asking it, and is
            // left only for asking the portal that came: nothing else the
            // window hears moves it.
            if next == State::Unserved && state != State::Unserved {
                prop_assert_eq!((state, event), (State::Asking, Event::Unserved));
            }
            if state == State::Unserved && next != State::Unserved {
                prop_assert_eq!((event, next), (Event::Served, State::Asking));
            }
            // A video's end, once written, returns to the viewfinder.
            if state == State::Finishing && event == Event::Written {
                prop_assert_eq!(next, State::Viewing);
            }
            // A command is allowed exactly where it moves the state, or
            // switches away from a camera that opens.
            if let Event::Command(command) = event
                && command != Command::ChangeMode
                && !(command == Command::SwitchCamera && state == State::Opening)
            {
                prop_assert_eq!(allows(state, mode, command), next != state);
            }
            state = next;
        }
    }
}
