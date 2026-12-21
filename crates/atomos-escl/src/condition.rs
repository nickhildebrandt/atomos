// SPDX-License-Identifier: Apache-2.0

//! What stops a job on a scanner now, each condition with the sentence
//! that tells a person what to do (SC-21) -- never an "I/O error". Total
//! over what a status says: every state and every feeder's state comes to
//! a condition or to none.
//!
//! A feeder's own condition is said first where the job takes its paper
//! from the feeder, being the more precise -- a jammed feeder stops a
//! scanner, which then says it has stopped too -- and not at all where the
//! job scans from the platen: some devices say a jam of an empty feeder
//! (sane-airscan's `quirk_check_adf_state`: the Canon `MF410` and the Xerox
//! `WorkCentre 3345`), which stops no scan from the glass.

use std::fmt;

use crate::capabilities::Input;
use crate::status::{Feeder, State, Status};

/// A condition that stops a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Condition {
    /// The scanner is scanning another job.
    Busy,
    /// The feeder holds no paper.
    FeederEmpty,
    /// Paper is jammed in the feeder.
    FeederJammed,
    /// The feeder's door or hatch is open.
    FeederOpen,
    /// The feeder failed to take a sheet.
    FeederMispick,
    /// The scanner is calibrating, warming up or testing itself
    /// (`Testing`).
    Calibrating,
    /// The scanner stopped for something a person has to see to.
    Stopped,
    /// The scanner is out of service.
    Down,
}

impl Condition {
    /// The word the condition is named with where it is no sentence -- the
    /// scan service's Varlink answer, a log's field -- in the interface's
    /// camel case: the one spelling, used everywhere.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::FeederEmpty => "feederEmpty",
            Self::FeederJammed => "feederJammed",
            Self::FeederOpen => "feederOpen",
            Self::FeederMispick => "feederMispick",
            Self::Calibrating => "calibrating",
            Self::Stopped => "stopped",
            Self::Down => "down",
        }
    }
}

impl fmt::Display for Condition {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Busy => {
                "the scanner is busy with another scan; wait until it is done, then scan again"
            }
            Self::FeederEmpty => "the document feeder is empty; load the pages, then scan again",
            Self::FeederJammed => {
                "paper is jammed in the document feeder; clear it, then scan again"
            }
            Self::FeederOpen => "the document feeder's cover is open; close it, then scan again",
            Self::FeederMispick => {
                "the document feeder did not take a page; straighten the pages and load them \
                 again, then scan again"
            }
            Self::Calibrating => {
                "the scanner is warming up or calibrating; wait a moment, then scan again"
            }
            Self::Stopped => {
                "the scanner has stopped; look at its panel or display for what it needs, then \
                 scan again"
            }
            Self::Down => {
                "the scanner is out of service; switch it off and on again, then scan again"
            }
        })
    }
}

/// The condition `status` shows that stops a job on `input` now, if any.
#[must_use]
pub fn of(status: &Status, input: Input) -> Option<Condition> {
    let feeder = match (input, &status.feeder) {
        (Input::Platen, _) | (_, None) => None,
        (Input::Feeder | Input::FeederDuplex, Some(feeder)) => match feeder {
            Feeder::Empty => Some(Condition::FeederEmpty),
            Feeder::Jam => Some(Condition::FeederJammed),
            Feeder::Open => Some(Condition::FeederOpen),
            Feeder::Mispick => Some(Condition::FeederMispick),
            Feeder::Loaded | Feeder::Other(_) => None,
        },
    };
    feeder.or(match status.state {
        State::Idle => None,
        State::Processing => Some(Condition::Busy),
        State::Testing => Some(Condition::Calibrating),
        State::Stopped => Some(Condition::Stopped),
        State::Down => Some(Condition::Down),
    })
}
