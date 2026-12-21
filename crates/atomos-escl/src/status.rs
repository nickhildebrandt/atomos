// SPDX-License-Identifier: Apache-2.0

//! What a scanner says it is doing, from its `ScannerStatus`: its state,
//! its feeder's where it has one, and the jobs it knows of.

use crate::Malformed;
use crate::xml::{self, Space};

/// A scanner's state, `pwg:State`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum State {
    /// Waiting for a job.
    Idle,
    /// Scanning a job.
    Processing,
    /// Testing or calibrating itself, warming up among it.
    Testing,
    /// Stopped by something a person has to see to.
    Stopped,
    /// Out of service.
    Down,
}

/// Every state, in the order of [`State`].
const STATES: [State; 5] = [
    State::Idle,
    State::Processing,
    State::Testing,
    State::Stopped,
    State::Down,
];

impl State {
    /// The word eSCL writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Processing => "Processing",
            Self::Testing => "Testing",
            Self::Stopped => "Stopped",
            Self::Down => "Down",
        }
    }
}

/// The state of a scanner's document feeder, `scan:AdfState`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Feeder {
    /// Paper is loaded (`ScannerAdfLoaded`).
    Loaded,
    /// No paper is loaded (`ScannerAdfEmpty`).
    Empty,
    /// Paper is jammed (`ScannerAdfJam`), or more than one sheet was taken
    /// at once (`ScannerAdfMultipickDetected`), which is cleared as a jam
    /// is.
    Jam,
    /// Its door or hatch is open (`ScannerAdfDoorOpen`,
    /// `ScannerAdfHatchOpen`).
    Open,
    /// It failed to take a sheet (`ScannerAdfMispick`).
    Mispick,
    /// Any other word, as the scanner wrote it.
    Other(String),
}

impl Feeder {
    /// The state a scanner writes as `word`.
    #[must_use]
    pub fn of(word: &str) -> Self {
        match word {
            "ScannerAdfLoaded" => Self::Loaded,
            "ScannerAdfEmpty" => Self::Empty,
            "ScannerAdfJam" | "ScannerAdfMultipickDetected" => Self::Jam,
            "ScannerAdfDoorOpen" | "ScannerAdfHatchOpen" => Self::Open,
            "ScannerAdfMispick" => Self::Mispick,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// A job a scanner knows of, `scan:JobInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// Its address on the scanner, as the scanner writes it: a path, as a
    /// job's `Location` is.
    pub uri: String,
    /// Its state, as the scanner writes it (`Pending`, `Processing`,
    /// `Completed`, `Canceled`, `Aborted`).
    pub state: String,
    /// The reasons the scanner gives for its state, each as written.
    pub reasons: Vec<String>,
}

/// What a scanner says it is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Its state.
    pub state: State,
    /// Its feeder's, where it says one.
    pub feeder: Option<Feeder>,
    /// The jobs it knows of, in the order it names them.
    pub jobs: Vec<Job>,
}

/// A scanner's status, from its `ScannerStatus`.
///
/// # Errors
///
/// [`Malformed`] where `input` is no XML the crate's reader takes, its root
/// is no `scan:ScannerStatus`, it names no state or one eSCL does not
/// name, or a job no address or state.
pub fn read(input: &[u8]) -> Result<Status, Malformed> {
    let root = xml::read(input)?;
    if (root.space, root.name.as_str()) != (Space::Scan, "ScannerStatus") {
        return Err(Malformed::Unexpected {
            expected: "scan:ScannerStatus",
        });
    }
    let word = root
        .text_of(Space::Pwg, "State")
        .ok_or(Malformed::Missing {
            element: "pwg:State",
        })?;
    let state = STATES
        .into_iter()
        .find(|state| state.word() == word)
        .ok_or(Malformed::Invalid {
            element: "pwg:State",
        })?;
    let feeder = root
        .text_of(Space::Scan, "AdfState")
        .filter(|word| !word.is_empty())
        .map(Feeder::of);
    let mut jobs = Vec::new();
    let infos = root
        .child(Space::Scan, "Jobs")
        .into_iter()
        .flat_map(|jobs| jobs.all(Space::Scan, "JobInfo"));
    for info in infos {
        let text = |name: &str, element: &'static str| {
            info.text_of(Space::Pwg, name)
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
                .ok_or(Malformed::Missing { element })
        };
        jobs.push(Job {
            uri: text("JobUri", "pwg:JobUri")?,
            state: text("JobState", "pwg:JobState")?,
            reasons: info
                .child(Space::Pwg, "JobStateReasons")
                .into_iter()
                .flat_map(|reasons| reasons.all(Space::Pwg, "JobStateReason"))
                .map(|reason| reason.text.trim().to_owned())
                .collect(),
        });
    }
    Ok(Status {
        state,
        feeder,
        jobs,
    })
}
