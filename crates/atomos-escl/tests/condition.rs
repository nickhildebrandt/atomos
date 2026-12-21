// SPDX-License-Identifier: Apache-2.0

//! What stops a job (SC-21): total over every state and every feeder's,
//! each condition said with what to do -- a feeder's own first where the
//! job takes its paper from it, never where it scans from the glass.

use atomos_escl::capabilities::Input;
use atomos_escl::condition::{Condition, of};
use atomos_escl::status::{Feeder, State, Status};

const STATES: [State; 5] = [
    State::Idle,
    State::Processing,
    State::Testing,
    State::Stopped,
    State::Down,
];

fn feeders() -> [Option<Feeder>; 7] {
    [
        None,
        Some(Feeder::Loaded),
        Some(Feeder::Empty),
        Some(Feeder::Jam),
        Some(Feeder::Open),
        Some(Feeder::Mispick),
        Some(Feeder::Other("ScannerAdfProcessing".to_owned())),
    ]
}

/// What a scanner's state alone says.
fn of_state(state: State) -> Option<Condition> {
    match state {
        State::Idle => None,
        State::Processing => Some(Condition::Busy),
        State::Testing => Some(Condition::Calibrating),
        State::Stopped => Some(Condition::Stopped),
        State::Down => Some(Condition::Down),
    }
}

#[test]
fn every_state_and_feeders_state_comes_to_a_condition_or_none() {
    for state in STATES {
        for feeder in feeders() {
            let status = Status {
                state,
                feeder: feeder.clone(),
                jobs: Vec::new(),
            };
            assert_eq!(
                of(&status, Input::Platen),
                of_state(state),
                "{state:?} {feeder:?}"
            );
            let fed = match feeder {
                Some(Feeder::Empty) => Some(Condition::FeederEmpty),
                Some(Feeder::Jam) => Some(Condition::FeederJammed),
                Some(Feeder::Open) => Some(Condition::FeederOpen),
                Some(Feeder::Mispick) => Some(Condition::FeederMispick),
                _ => of_state(state),
            };
            for input in [Input::Feeder, Input::FeederDuplex] {
                assert_eq!(of(&status, input), fed, "{state:?} {feeder:?} {input:?}");
            }
        }
    }
}

#[test]
fn every_condition_has_a_word_and_says_what_to_do() {
    for (condition, word) in [
        (Condition::Busy, "busy"),
        (Condition::FeederEmpty, "feederEmpty"),
        (Condition::FeederJammed, "feederJammed"),
        (Condition::FeederOpen, "feederOpen"),
        (Condition::FeederMispick, "feederMispick"),
        (Condition::Calibrating, "calibrating"),
        (Condition::Stopped, "stopped"),
        (Condition::Down, "down"),
    ] {
        assert_eq!(condition.word(), word);
        let said = condition.to_string();
        assert!(said.ends_with("then scan again"), "{said}");
        assert!(!said.contains("error"), "{said}");
    }
    assert_eq!(
        Condition::FeederJammed.to_string(),
        "paper is jammed in the document feeder; clear it, then scan again"
    );
}
